#!/usr/bin/env bash
# Shared OS and package-management support for AWG Console.
# No network or disk changes occur when this file is sourced.
awg31_die() { printf '[AWG31 ERROR] %s\n' "$*" >&2; exit 1; }
awg31_detect_os() {
  [[ -r /etc/os-release ]] || awg31_die 'Cannot read /etc/os-release'
  . /etc/os-release
  AWG31_DISTRO="${ID:-}"
  AWG31_OS_VERSION="${VERSION_ID:-}"
  AWG31_OS_FAMILY=''
  case "$AWG31_DISTRO:$AWG31_OS_VERSION" in
    ubuntu:24.04|ubuntu:26.04) AWG31_OS_FAMILY=deb ;;
    rocky:9.*|rocky:10.*|rocky:9|rocky:10) AWG31_OS_FAMILY=rpm ;;
    *) awg31_die "Unsupported OS: ${PRETTY_NAME:-$AWG31_DISTRO $AWG31_OS_VERSION}. Tested target families: Ubuntu 24.04/26.04, Rocky Linux 9/10. Rocky 8 requires separate validation." ;;
  esac
  export AWG31_DISTRO AWG31_OS_VERSION AWG31_OS_FAMILY
  case "$(uname -m)" in x86_64|aarch64) ;; *) awg31_die 'Supported CPUs: x86_64, aarch64' ;; esac
}
awg31_secure_boot() {
  local result
  if ! command -v mokutil >/dev/null 2>&1; then printf 'unknown\n'; return 0; fi
  result="$(mokutil --sb-state 2>&1 || :)"
  case "$result" in
    *'SecureBoot enabled'*) printf 'enabled\n' ;;
    *'SecureBoot disabled'*) printf 'disabled\n' ;;
    *) printf 'unknown\n' ;;
  esac
}
awg31_rocky_repos() {
  [[ "$AWG31_OS_FAMILY" == rpm ]] || return 0
  # CRB is required by EPEL dependency chains. Do not suppress repo failures.
  dnf -y install dnf-plugins-core
  dnf config-manager --set-enabled crb
  dnf -y install epel-release
  dnf -y makecache
}
# Rocky keeps xt_conntrack, which the VPN's forwarding rules need, in kernel-modules-extra. That package comes with
# iptables as a dependency of ANY version: right after a kernel release a mirror can still offer the one of the
# previous kernel, and awg0 then fails to start with "RULE_INSERT failed". Ask for the running kernel's own (1.16.1).
awg31_kernel_extra() {
  local kernel attempt
  kernel="$(uname -r)"
  rpm -q "kernel-core-$kernel" >/dev/null 2>&1 || return 0      # not a stock kernel: nothing to look up
  for attempt in 1 2 3; do
    if modinfo -k "$kernel" xt_conntrack >/dev/null 2>&1; then return 0; fi
    if [[ "$attempt" != 1 ]]; then dnf clean metadata >/dev/null 2>&1 || :; sleep "${AWG31_RETRY_PAUSE:-20}"; fi
    dnf -y install "kernel-modules-extra-$kernel" || :
  done
  modinfo -k "$kernel" xt_conntrack >/dev/null 2>&1 && return 0
  awg31_die "kernel-modules-extra-$kernel is not on the mirror yet, and the VPN needs its xt_conntrack module. Nothing is broken: run the installation again in an hour or two. / Пакета kernel-modules-extra-$kernel ещё нет на зеркале, а без модуля xt_conntrack из него VPN не запустится. Ничего не сломано: запустите установку ещё раз через час-два."
}
# 2.0: what a management panel needs; no compiler, no kernel headers, no module.
awg31_install_panel_packages() {
  if [[ "$AWG31_OS_FAMILY" == deb ]]; then
    apt-get -o Acquire::ForceIPv4=true update
    DEBIAN_FRONTEND=readline apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
      curl ca-certificates python3 python3-venv python3-pip iproute2 iptables sudo gnupg openssl
  else
    awg31_rocky_repos
    dnf -y install curl ca-certificates python3 python3-pip iproute iptables sudo gnupg2 openssl tar
  fi
  python3 -c 'import venv, ensurepip' || awg31_die 'Python venv/ensurepip unavailable on this OS image'
}
awg31_install_packages() {
  [[ -d "/lib/modules/$(uname -r)/build" || -d "/usr/src/kernels/$(uname -r)" ]] || :
  if [[ "$AWG31_OS_FAMILY" == deb ]]; then
    apt-get -o Acquire::ForceIPv4=true update
    DEBIAN_FRONTEND=readline apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
      git curl ca-certificates build-essential make gcc dkms mokutil \
      "linux-headers-$(uname -r)" python3 python3-venv python3-pip \
      iproute2 iputils-ping iptables sudo gnupg
    # The line above covers only the running kernel. The meta package of the same
    # flavour (generic, virtual, aws, azure...) brings headers for every future
    # kernel, so DKMS can rebuild the module after an update. Best effort.
    local flavour
    flavour="$(uname -r)"; flavour="${flavour##*-}"
    if apt-cache show "linux-headers-$flavour" >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
        "linux-headers-$flavour" || echo "[AWG31 WARNING] linux-headers-$flavour not installed: after a kernel update install matching headers yourself" >&2
    fi
  else
    awg31_rocky_repos
    # Exact running-kernel package is essential: upgrading kernel-devel alone can
    # leave DKMS compiling for a different kernel without user noticing.
    dnf -y install "kernel-devel-$(uname -r)" || awg31_die 'Matching kernel-devel unavailable: update kernel packages, reboot, then retry'
    dnf -y install git curl ca-certificates gcc make dkms mokutil \
      python3 python3-pip iproute iproute-tc iputils iptables sudo gnupg2 tar
    awg31_kernel_extra
  fi
  [[ -d "/lib/modules/$(uname -r)/build" ]] || awg31_die "Missing build tree for running kernel $(uname -r). Reboot after installing the matching kernel-devel package."
  python3 -c 'import venv, ensurepip' || awg31_die 'Python venv/ensurepip unavailable on this OS image'
}

# The Python for the panel's own environment (0.38): 3.11 or newer. Rocky Linux 9 ships 3.9, for which
# FastAPI, Starlette, Pillow and friends no longer publish fixed releases (72 known vulnerabilities in the
# last versions that still support it), so its AppStream python3.12 is installed next to the system one.
# The system Python is left alone: the controller, the manager and the menu keep using it.
# Prints the interpreter; returns 1 when only an older one is available (it is printed all the same).
awg31_panel_python() {
  local py
  for py in python3 python3.14 python3.13 python3.12 python3.11; do
    if command -v "$py" >/dev/null 2>&1 &&
       "$py" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 11))' >/dev/null 2>&1; then
      command -v "$py"; return 0
    fi
  done
  if command -v dnf >/dev/null 2>&1; then
    dnf -y -q install python3.12 python3.12-pip >/dev/null 2>&1 || :
    if command -v python3.12 >/dev/null 2>&1 && python3.12 -c 'import venv, ensurepip' >/dev/null 2>&1; then
      command -v python3.12; return 0
    fi
  fi
  command -v python3
  return 1
}

# Wait until the panel answers on localhost. `systemctl start` returns as soon
# as the process is spawned, while uvicorn needs a moment to import the
# application and bind the port; an immediate request is refused.
# Usage: awg31_wait_panel PORT [SECONDS]; returns 1 on timeout or a failed unit.
awg31_wait_panel() {
  local port="$1" deadline=$((SECONDS + ${2:-45}))
  while ((SECONDS < deadline)); do
    if curl --noproxy '*' -4fsS --connect-timeout 2 --max-time 5 "http://127.0.0.1:$port/health" >/dev/null 2>&1; then
      return 0
    fi
    # A crashed unit will not recover by waiting: stop early and show why.
    if systemctl is-failed --quiet awg31-panel.service 2>/dev/null; then break; fi
    sleep 1
  done
  printf '[AWG31 ERROR] Panel does not answer on 127.0.0.1:%s. Last service log lines:\n' "$port" >&2
  journalctl -u awg31-panel.service -n 25 --no-pager >&2 2>/dev/null || :
  return 1
}

# 1.23: what the panel and the bot may not do. They reach the controller through the helper's socket,
# so they need neither sudo nor any privilege, and may write only to their own state directory.
AWG31_SERVICE_LIMITS=(
    NoNewPrivileges=true CapabilityBoundingSet= AmbientCapabilities=
    ProtectSystem=strict PrivateDevices=true
    ProtectKernelTunables=true ProtectKernelModules=true ProtectKernelLogs=true ProtectControlGroups=true
    ProtectClock=true ProtectHostname=true LockPersonality=true RestrictRealtime=true RestrictSUIDSGID=true
    RestrictNamespaces=true RemoveIPC=true SystemCallArchitectures=native
    SystemCallFilter=@system-service SystemCallErrorNumber=EPERM
    'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK'
)
# awg31_service_limits UNIT: writes them; without a running helper the unit keeps its way through sudo.
awg31_service_limits() {
    local unit="$1" line
    [[ -f "$unit" ]] || return 0
    if [[ ! -S "${AWG31_HELPER_SOCKET:-/run/awg31/control.sock}" ]]; then awg31_service_limits_off "$unit"; return 0; fi
    for line in "${AWG31_SERVICE_LIMITS[@]}"; do
        grep -q "^${line%%=*}=" "$unit" || sed -i "/^ProtectHome=true\$/a $line" "$unit"
    done
}
# Back to a service that can use sudo: where the limits do not work (some containers) or the helper does not start.
awg31_service_limits_off() {
    local unit="$1" line
    [[ -f "$unit" ]] || return 0
    for line in "${AWG31_SERVICE_LIMITS[@]}"; do
        [[ "$line" == RestrictAddressFamilies=* ]] || sed -i "/^${line%%=*}=/d" "$unit"
    done
    sed -i '/^ProtectHome=true$/a ProtectControlGroups=true' "$unit"
    awg31_unit_compat "$unit"
}
# awg31_start_limited UNIT CHECK...: (re)starts the service with the limits, and without them if CHECK fails.
awg31_start_limited() {
    local unit="$1"; shift
    awg31_service_limits "/etc/systemd/system/$unit"
    systemctl daemon-reload
    if systemctl restart "$unit" && "$@"; then return 0; fi
    grep -q '^NoNewPrivileges=true' "/etc/systemd/system/$unit" || return 1
    echo "[AWG31 WARNING] $unit does not start with the new limits here; it goes on without them" >&2
    awg31_service_limits_off "/etc/systemd/system/$unit"
    systemctl daemon-reload
    systemctl reset-failed "$unit" 2>/dev/null || :
    systemctl restart "$unit" && "$@"
}

awg31_bot_runs() { sleep 2; systemctl is-active --quiet awg31-bot.service; }

# systemd older than 254 (Rocky Linux 9, Ubuntu 22.04, Debian 12) turns on "no new privileges" for a
# non-root service that uses RestrictAddressFamilies. A service that needs sudo goes without it there.
awg31_unit_compat() {
    local unit="$1" version
    version="$(systemctl --version 2>/dev/null | awk 'NR==1 {print $2}')"
    [[ "$version" =~ ^[0-9]+$ ]] || version=0
    if (( version < 254 )) && [[ -f "$unit" ]]; then
        sed -i '/^RestrictAddressFamilies=/d' "$unit"
    fi
}


# The control helper: a root service the panel and the bot reach over
# /run/awg31/control.sock instead of starting `sudo awg31mgr` for every call.
# It grants exactly what the sudo rules grant (it reads them), so sudo stays the
# single list of permissions and also the fallback while the helper is down.
awg31_control_group() {
    getent group awg31ctl >/dev/null 2>&1 || groupadd --system awg31ctl
    local user
    for user in awgpanel awgbot; do
        if id "$user" >/dev/null 2>&1; then usermod -a -G awg31ctl "$user"; fi
    done
}

awg31_install_helper() {
    local source_dir="$1" attempt
    [[ -f "$source_dir/src/awg31helper" && -f "$source_dir/scripts/awg31-helper.service" ]] || return 1
    awg31_control_group
    install -o root -g root -m 755 "$source_dir/src/awg31helper" /usr/local/sbin/awg31helper
    install -o root -g root -m 644 "$source_dir/src/awg31client.py" /opt/awg31-panel/awg31client.py
    install -o root -g root -m 644 "$source_dir/scripts/awg31-helper.service" /etc/systemd/system/awg31-helper.service
    systemctl daemon-reload
    systemctl enable awg31-helper.service >/dev/null 2>&1 || :
    systemctl restart awg31-helper.service || return 1
    for ((attempt = 0; attempt < 50; attempt++)); do
        [[ -S /run/awg31/control.sock ]] && return 0
        sleep 0.2
    done
    return 1
}

# Kernel network settings for a VPN router: a loose reverse-path filter (strict
# mode drops replies that come back over another path), no ICMP redirects, no
# source routing, SYN cookies. One file of ours; the admin may override it with a
# later file in /etc/sysctl.d.
# A free random 10.x.y.0/24 for the first server ("random subnet" in the wizard):
# it must not overlap any IPv4 route of the host.
awg31_random_subnet() {
    python3 - "$(ip -j -4 route show table main 2>/dev/null || echo '[]')" <<'PY'
import ipaddress, json, secrets, sys
taken = []
for route in json.loads(sys.argv[1] or '[]'):
    dst = route.get('dst')
    if dst and dst != 'default':
        try: taken.append(ipaddress.ip_network(dst, strict=False))
        except ValueError: pass
for _ in range(256):
    net = ipaddress.ip_network(f'10.{secrets.randbelow(254) + 1}.{secrets.randbelow(256)}.0/24')
    if not any(net.overlaps(other) for other in taken):
        print(net); break
else:
    print('10.77.10.0/24')
PY
}

awg31_network_sysctl() {
    cat > /etc/sysctl.d/96-awg31-network.conf <<'CONF'
# AmneziaWG 3.1 Console: kernel network settings for VPN routing (sudo awg31 uninstall removes this file)
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
CONF
    chmod 644 /etc/sysctl.d/96-awg31-network.conf
    sysctl -q -p /etc/sysctl.d/96-awg31-network.conf >/dev/null 2>&1 || :
}
