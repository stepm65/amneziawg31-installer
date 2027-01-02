#!/usr/bin/env bash
# AmneziaWG 3.1 Console — one-command installer and updater.
#
#   bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh)
#   bash <(curl -Ls .../install.sh) v0.9.6        a specific release
#   bash <(curl -Ls .../install.sh) dev-latest    rolling build from main
#   bash <(curl -Ls .../install.sh) dev           newest signed build of the dev branch (dev-N: that one)
#   bash <(curl -Ls .../install.sh) --upgrade     update panel + controller only
#   bash <(curl -Ls .../install.sh) --doctor      read-only diagnostics
#   bash <(curl -Ls .../install.sh) --uninstall [--purge]
#   bash <(curl -Ls .../install.sh) --answers FILE  install without questions from a wizard answers file
#   bash <(curl -Ls .../install.sh) --dry-run     check and ask everything, change nothing
#
# Unattended installation (no questions): set AWG31_UNATTENDED=1 and, when the
# defaults do not fit, AWG31_SUBNET, AWG31_PORT, AWG31_MTU, AWG31_ENDPOINT,
# AWG31_DNS, AWG31_MODE, AWG31_UPLINK, AWG31_PANEL_PORT, AWG31_FIRST_CLIENT,
# AWG31_PASSWORD_FILE, AWG31_OPEN_FIREWALL=no, AWG31_RANDOM_SUBNET=1 (a random
# 10.x.y.0/24 unless AWG31_SUBNET is given). AWG31_ROLE=manager installs a management panel
# without a VPN (2.0): only the sign-in, HTTPS, firewall, backup and Telegram answers count.
#
# Run it as root. Release archives are verified against the SHA256 sum
# published next to them; a mismatch aborts before anything is unpacked.
set -Eeuo pipefail
umask 077
REPO=stepm65/amneziawg31-installer
RAW="https://raw.githubusercontent.com/$REPO/main/install.sh"
say(){ printf '\n[AWG31] %s\n' "$*"; }
die(){ printf '[AWG31 ERROR] %s\n' "$*" >&2; exit 1; }
usage(){
    cat <<EOF
AmneziaWG 3.1 Console installer

  bash <(curl -Ls $RAW)              install the latest release
  bash <(curl -Ls $RAW) v0.9.6       install a specific release
  bash <(curl -Ls $RAW) dev-latest   install the rolling build from main
  bash <(curl -Ls $RAW) dev          install the newest signed build of the dev branch (dev-N: that one)
  ... --upgrade [VERSION]            update panel and controller, VPN untouched
  ... --doctor                       read-only diagnostics
  ... --uninstall [--purge]          remove the console (and, with --purge, all VPN data)
  ... --allow-downgrade              let --upgrade install an older version
  ... --answers FILE                 install without questions from an answers file
                                     (the wizard saves one to /root/awg31-answers.env)
  ... --dry-run                      check the server and ask (or read the answers), change nothing
  AWG31_UNATTENDED=1 ...             install without questions (see the README)
EOF
}

MODE=install
TARGET="${AWG31_VERSION:-}"
UNATTENDED="${AWG31_UNATTENDED:-0}"
ALLOW_DOWNGRADE=0
PURGE=0
ANSWERS=''
DRY_RUN="${AWG31_DRY_RUN:-0}"
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    arg="${args[i]}"
    case "$arg" in
        --answers) i=$((i + 1)); ANSWERS="${args[i]:-}"; [[ -n "$ANSWERS" ]] || { usage >&2; die '--answers needs a file'; } ;;
        --answers=*) ANSWERS="${arg#--answers=}" ;;
        --dry-run) DRY_RUN=1 ;;
        --install) MODE=install ;;
        --upgrade|--update) MODE=upgrade ;;
        --doctor) MODE=doctor ;;
        --uninstall) MODE=uninstall ;;
        --purge) PURGE=1 ;;
        --allow-downgrade) ALLOW_DOWNGRADE=1 ;;
        -h|--help) usage; exit 0 ;;
        dev-latest|dev|dev-[1-9]*) TARGET="$arg" ;;
        v[0-9]*) TARGET="$arg" ;;
        *) usage >&2; die "Unknown argument: $arg" ;;
    esac
done

# An answers file: AWG31_* lines as the wizard writes them (and the unattended variables in the README).
# It is read as data, never run: only known names, one value per line.
read_answers() {
    local line key value n=0
    [[ -f "$1" && -r "$1" ]] || die "Cannot read the answers file: $1"
    while IFS= read -r line || [[ -n "$line" ]]; do
        n=$((n + 1)); line="${line%$'\r'}"
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        [[ "$line" =~ ^(export[[:space:]]+)?(AWG31_[A-Z_]+)=(.*)$ ]] || die "Answers file, line $n: expected AWG31_NAME=value"
        key="${BASH_REMATCH[2]}" value="${BASH_REMATCH[3]}"
        case "$key" in
            AWG31_ROLE|AWG31_LANG|AWG31_SUBNET|AWG31_RANDOM_SUBNET|AWG31_PORT|AWG31_MTU|AWG31_ENDPOINT|AWG31_ENDPOINT_DOMAIN|AWG31_DNS|\
            AWG31_MODE|AWG31_UPLINK|AWG31_PANEL_PORT|AWG31_FIRST_CLIENT|AWG31_ADMIN_NAME|AWG31_PASSWORD_FILE|\
            AWG31_OPEN_FIREWALL|AWG31_PUBLIC_SUBSCRIPTIONS|AWG31_BACKUP_ENCRYPTION|AWG31_NGINX_CHOICE|AWG31_NGINX_HOST|AWG31_NGINX_HTTPS_PORT|AWG31_NGINX_CERT|\
            AWG31_NGINX_KEY|AWG31_NGINX_ALLOW|AWG31_TELEGRAM_TOKEN|AWG31_TELEGRAM_ADMINS|AWG31_TELEGRAM_LANG|\
            AWG31_TELEGRAM_NOTIFY|AWG31_VERSION) ;;
            *) die "Answers file, line $n: unknown setting $key" ;;
        esac
        if [[ "$value" =~ ^\'(.*)\'[[:space:]]*$ || "$value" =~ ^\"(.*)\"[[:space:]]*$ ]]; then value="${BASH_REMATCH[1]}"; fi
        [[ "$value" != *[\'\"\`\$\\]* ]] || die "Answers file, line $n: quotes, \$, \` and backslashes are not allowed in values"
        printf -v "$key" '%s' "$value"
        export "${key?}"
    done < "$1"
}
if [[ -n "$ANSWERS" ]]; then
    read_answers "$ANSWERS"
    UNATTENDED=1
    TARGET="${TARGET:-${AWG31_VERSION:-}}"
fi
export AWG31_UNATTENDED="$UNATTENDED" AWG31_DRY_RUN="$DRY_RUN"
if [[ -n "$TARGET" && ! "$TARGET" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|dev|dev-latest|dev-[1-9][0-9]{0,6})$ ]]; then
    die "Invalid version '$TARGET': use a release tag such as v0.9.6, dev, dev-N or dev-latest"
fi
if [[ "$DRY_RUN" == 1 && "$MODE" != install ]]; then die '--dry-run is for a new installation only'; fi

if [[ ${EUID} -ne 0 ]]; then
    cat >&2 <<EOF
[AWG31 ERROR] Root is required. Become root first, then repeat the command:

  sudo -i
  bash <(curl -Ls $RAW)${*:+ $*}

or, without a root shell:

  curl -Ls $RAW | sudo bash${*:+ -s -- $*}
EOF
    exit 1
fi
[[ -r /etc/os-release ]] || die 'Cannot read /etc/os-release'
# os-release defines NAME, VERSION, ID...: keep our own variables distinct (TARGET).
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:24.04|ubuntu:26.04|rocky:9|rocky:9.*|rocky:10|rocky:10.*) ;;
    *) die 'Supported: Ubuntu 24.04/26.04, Rocky Linux 9/10' ;;
esac
# The wizard asks questions on the terminal; everything else runs without one.
if [[ "$UNATTENDED" == 1 ]]; then
    TTY=/dev/null
else
    TTY=/dev/tty
    if [[ "$MODE" == install ]] && ! { : <"$TTY"; } 2>/dev/null; then
        die 'No terminal to ask questions on. Run from an interactive shell, or set AWG31_UNATTENDED=1.'
    fi
fi

# The language comes first, for everything that follows: this installer, the module build and the
# wizard (AWG31_LANG=ru|en skips the question). Only a fresh interactive installation asks.
AWG31_LANG="${AWG31_LANG:-}"
if [[ "$AWG31_LANG" != ru && "$AWG31_LANG" != en ]]; then
    AWG31_LANG=ru
    if [[ "$MODE" == install && "$UNATTENDED" != 1 && ! -f /etc/awg31-panel/auth.json ]]; then
        if command -v whiptail >/dev/null 2>&1 && [[ "${AWG31_UI:-auto}" != text && "${TERM:-dumb}" != dumb ]]; then
            AWG31_LANG="$(whiptail --title 'Язык / Language' --notags --menu 'Язык установки / Installation language' 12 60 2 \
                          ru 'Русский' en 'English' 3>&1 1>&2 2>&3 <"$TTY" >"$TTY")" || exit 1
        else
            read -r -p 'Язык / Language: 1) Русский  2) English [1]: ' reply <"$TTY"
            [[ "$reply" == 2 || "${reply,,}" == en* ]] && AWG31_LANG=en
        fi
    fi
fi
export AWG31_LANG
L(){ if [[ "$AWG31_LANG" == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

# `bash <(curl ...)` and `curl ... | bash` have no project directory: BASH_SOURCE
# is /dev/fd/N or empty. Never treat the caller's working directory as ours.
SCRIPT_DIR=''
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
    # 1.23: a copy of this script in /tmp: what lies beside it can be put there by any user of the server.
    if [[ -n "$(find "$SCRIPT_DIR" -maxdepth 0 -perm -0002)" ]]; then SCRIPT_DIR=''; fi
fi
valid_project(){
    [[ -f "$1/scripts/setup-wizard.sh" && -f "$1/src/awg31ctl" && -f "$1/src/web.py" && -f "$1/scripts/uninstall.sh" &&
       -f "$1/scripts/prepare-awg31.sh" && -f "$1/scripts/upgrade-core.sh" && -f "$1/VERSION" ]]
}

WORK=''
cleanup(){ [[ -z "$WORK" ]] || rm -rf -- "$WORK"; }
trap cleanup EXIT

fetch(){  # url output max-seconds
    curl --fail --location --silent --show-error --retry 2 --connect-timeout 8 --max-time "$3" "$1" -o "$2"
}

ready_releases(){
    # 1.27.2: the tags in an answer of the GitHub API that may be installed: no draft, no pre-release, and the
    # archive, its sum and (since 1.23) its signature are uploaded. The links of the files follow their release.
    awk 'function flush(){ if (tag != "" && !bad && (tag in tgz) && (tag in sum) && (sig[tag] || old)) print tag }
        match($0, /^[[:space:]]*"tag_name"[[:space:]]*:[[:space:]]*"/) {
            flush(); tag = substr($0, RSTART + RLENGTH); sub(/".*/, "", tag); bad = tag !~ /^v[0-9]+\.[0-9]+\.[0-9]+$/
            split(substr(tag, 2), n, "."); old = n[1] + 0 < 1 || (n[1] + 0 == 1 && n[2] + 0 < 23) }
        /^[[:space:]]*"(draft|prerelease)"[[:space:]]*:[[:space:]]*true/ { bad = 1 }
        match($0, /^[[:space:]]*"browser_download_url"[[:space:]]*:[[:space:]]*"/) {
            url = substr($0, RSTART + RLENGTH); sub(/".*/, "", url); sub(/.*\//, "", url)
            if (url == "awg31-console-" tag ".tar.gz") tgz[tag] = 1
            if (url == "awg31-console-" tag ".tar.gz.sha256") sum[tag] = 1
            if (url == "awg31-console-" tag ".tar.gz.sigstore.json") sig[tag] = 1 }
        END { flush() }'
}

latest_release(){
    # Prints the newest release tag, or nothing when none is published.
    # The highest vX.Y.Z among the published releases decides, not GitHub's "Latest" mark:
    # an older version published later takes that mark (0.32.1).
    local body tag=''
    body="$(curl --fail --silent --location --connect-timeout 8 --max-time 20 \
              -H 'Accept: application/vnd.github+json' \
              "https://api.github.com/repos/$REPO/releases?per_page=50" 2>/dev/null || :)"
    tag="$(printf '%s\n' "$body" | ready_releases | sort -V | tail -n1)"
    if [[ -z "$tag" ]]; then
        body="$(curl --fail --silent --location --connect-timeout 8 --max-time 20 \
                  -H 'Accept: application/vnd.github+json' \
                  "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null || :)"
        tag="$(printf '%s\n' "$body" | ready_releases | head -n1)"
    fi
    if [[ -z "$tag" ]]; then
        # API rate limit or outage: the web redirect names the tag as well.
        tag="$(curl --silent --head --connect-timeout 8 --max-time 20 -o /dev/null -w '%{redirect_url}' \
                 "https://github.com/$REPO/releases/latest" 2>/dev/null | sed -nE 's#.*/releases/tag/([^/?]+).*#\1#p' || :)"
    fi
    if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then printf '%s\n' "$tag"; fi
}

latest_dev(){
    # 1.26: the newest build of the dev branch, "dev-57 1.26.0", or nothing. They lie on one page marked as a pre-release.
    curl --fail --silent --location --connect-timeout 8 --max-time 20 -H 'Accept: application/vnd.github+json' \
         "https://api.github.com/repos/$REPO/releases/tags/dev-build" 2>/dev/null |
        sed -nE 's/^[[:space:]]*"name"[[:space:]]*:[[:space:]]*"(dev-[1-9][0-9]{0,6}) \(([0-9]+\.[0-9]+\.[0-9]+)\)".*/\1 \2/p' | head -n1 || :
}

on_dev_channel(){  # chosen in Maintenance -> Update of the panel
    grep -Eqs '"channel"[[:space:]]*:[[:space:]]*"dev"' "${AWG31_UPDATE_SETTINGS:-/etc/awg31-panel/update-check.json}"
}

# 1.23: who built the archive. The sum lies next to it and could be replaced together with it; the signature is
# made by GitHub Actions for this repository and this tag. AWG31_ATTESTATION=skip goes on without the check.
signature_tools(){ command -v python3 >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1; }

verify_signature(){  # archive tag
    local tool=/usr/local/libexec/awg31/scripts/verify-release.py status=0 output branch=main
    if [[ "${AWG31_ATTESTATION:-}" == skip ]]; then say 'WARNING: the signature of the release is not checked (AWG31_ATTESTATION=skip)'; return 0; fi
    # An update checks with the program that is installed already, a first installation with the one from where this script came.
    if [[ ! -f "$tool" && -n "$SCRIPT_DIR" ]]; then tool="$SCRIPT_DIR/scripts/verify-release.py"; fi
    # A program older than 1.26 does not know the builds of dev: the first one is checked with the program from that branch.
    if [[ "$2" == dev-* ]]; then
        branch=dev
        if [[ -f "$tool" ]] && ! grep -q 'refs/heads/dev' "$tool"; then tool=''; fi
    fi
    if [[ ! -f "$tool" ]]; then
        tool="$WORK/verify-release.py"
        fetch "https://raw.githubusercontent.com/$REPO/$branch/scripts/verify-release.py" "$tool" 60 || die 'Cannot download the program that checks the signature'
    fi
    if ! signature_tools; then
        # 1.27.2: the console needs both anyway. A dry run changes nothing and installs nothing.
        if [[ "$DRY_RUN" == 1 ]]; then say 'WARNING: no python3 or openssl here, so this dry run did not check the signature of the release'; return 0; fi
        say 'Installing python3 and openssl: they check the signature of the release'
        if command -v apt-get >/dev/null 2>&1; then
            { DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 -qq update && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 -y -qq install python3 openssl; } </dev/null >/dev/null 2>&1 || :
        elif command -v dnf >/dev/null 2>&1; then dnf -y -q install python3 openssl </dev/null >/dev/null 2>&1 || :; fi
        hash -r
        signature_tools || die 'python3 and openssl are needed to check the signature of the release and could not be installed. Install them and start again. Nothing was installed. To go on without this check: AWG31_ATTESTATION=skip'
    fi
    output="$(python3 -I "$tool" "$1" "$2" --repo "$REPO" 2>&1)" || status=$?
    [[ "$status" == 0 ]] || die "$output. Nothing was installed. To go on without this check: AWG31_ATTESTATION=skip"
    say "$output"
}

download_project(){
    local tag="$1" asset url
    for tool in curl tar sha256sum; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
    done
    WORK="$(mktemp -d /tmp/awg31-install.XXXXXXXX)"
    mkdir "$WORK/project"
    if [[ "$tag" == dev-latest ]]; then
        [[ "${AWG31_ATTESTATION:-}" != require ]] || die 'The rolling build (dev-latest) has no attestation; choose a release'
        say "Downloading the rolling build from main (not a release, no checksum pinning)"
        fetch "https://github.com/$REPO/archive/refs/heads/main.tar.gz" "$WORK/main.tar.gz" 180 ||
            die 'Cannot download the main branch from GitHub'
        tar -xzf "$WORK/main.tar.gz" -C "$WORK/project" --strip-components=1 --no-same-owner --no-same-permissions
    else
        asset="awg31-console-$tag.tar.gz"
        url="https://github.com/$REPO/releases/download/$tag"
        if [[ "$tag" == dev-* ]]; then
            url="https://github.com/$REPO/releases/download/dev-build"
            say "Downloading $tag, a build of the dev branch (not a release), and its SHA256 sum"
        else
            say "Downloading release $tag and its SHA256 sum"
        fi
        fetch "$url/$asset" "$WORK/$asset" 180 || die "Release $tag not found, or its files are still being uploaded: then try again in a few minutes"
        fetch "$url/$asset.sha256" "$WORK/$asset.sha256" 30 || die "SHA256 file for $tag is missing; refusing to install"
        [[ "$(wc -l < "$WORK/$asset.sha256")" -le 1 ]] || die 'Malformed checksum file'
        grep -Eq "^[0-9a-f]{64}  ${asset//./\\.}\$" "$WORK/$asset.sha256" || die 'Unexpected checksum format'
        (cd "$WORK" && sha256sum --check --status "$asset.sha256") || die 'SHA256 mismatch: the archive is damaged or was replaced. Nothing was installed.'
        say "SHA256 verified: $(cut -c1-16 "$WORK/$asset.sha256")…"
        verify_signature "$WORK/$asset" "$tag"
        tar -xzf "$WORK/$asset" -C "$WORK/project" --strip-components=1 --no-same-owner --no-same-permissions
    fi
    PROJECT="$WORK/project"
    valid_project "$PROJECT" || die 'Downloaded archive has an unexpected layout'
}

if [[ -z "$TARGET" && -n "$SCRIPT_DIR" ]] && valid_project "$SCRIPT_DIR"; then
    PROJECT="$SCRIPT_DIR"
    say "Using the local project directory ($(cat "$PROJECT/VERSION"))"
else
    if [[ "$TARGET" == dev ]]; then
        TARGET="$(latest_dev)"; TARGET="${TARGET%% *}"
        [[ -n "$TARGET" ]] || die 'No build of the dev branch is published, or GitHub did not answer'
    elif [[ -z "$TARGET" ]]; then
        TARGET="$(latest_release)"
        if on_dev_channel; then
            # The channel of this server: the newest build, unless a release has gone past it.
            newest_dev="$(latest_dev)"
            if [[ -n "$newest_dev" && "$(printf '%s\n' "${TARGET#v}" "${newest_dev#* }" | sort -V | tail -n1)" == "${newest_dev#* }" ]]; then TARGET="${newest_dev%% *}"; fi
        fi
        if [[ -z "$TARGET" ]]; then
            say 'No published release found; falling back to the rolling build (dev-latest)'
            TARGET=dev-latest
        fi
    fi
    download_project "$TARGET"
    say "Version to install: $(cat "$PROJECT/VERSION")${TARGET:+ ($TARGET)}"
fi

install_menu(){
    if [[ -f "$PROJECT/scripts/awg31-menu" ]]; then
        install -o root -g root -m 755 "$PROJECT/scripts/awg31-menu" /usr/local/bin/awg31
    fi
    # `awg31 update` runs this verified copy instead of fetching a script from main.
    install -d -o root -g root -m 755 /usr/local/libexec/awg31/scripts
    install -o root -g root -m 755 "$PROJECT/install.sh" /usr/local/libexec/awg31/install.sh
    install -o root -g root -m 755 "$PROJECT/scripts/uninstall.sh" /usr/local/libexec/awg31/scripts/uninstall.sh
}

if [[ "$MODE" == doctor ]]; then
    bash "$PROJECT/scripts/doctor.sh"
    exit 0
fi

if [[ "$MODE" == uninstall ]]; then
    args=()
    if ((PURGE)); then args+=(--purge); fi
    if [[ "$UNATTENDED" == 1 ]]; then args+=(--yes); fi
    if [[ "$UNATTENDED" == 1 ]]; then
        bash "$PROJECT/scripts/uninstall.sh" "${args[@]}"
    else
        bash "$PROJECT/scripts/uninstall.sh" "${args[@]}" <"$TTY"
    fi
    exit $?
fi

# Three states, judged by what a finished installation always leaves behind:
#   complete     the service unit, the credentials and the code are all present
#   interrupted  VPN data exists, but the panel was never finished
#   fresh        neither; stray program files from a failed first attempt do not count
panel_installed=0
if [[ -f /etc/systemd/system/awg31-panel.service && -f /etc/awg31-panel/auth.json &&
      -f /opt/awg31-panel/web.py && -f /usr/local/sbin/awg31ctl ]]; then
    panel_installed=1
fi
vpn_data=0
if [[ -f /var/lib/awg31-panel/state.sqlite3 || -e /etc/amnezia/amneziawg/awg0.conf || -d /var/lib/awg31-panel/servers || -f /etc/awg31-panel/role.json ]]; then
    vpn_data=1
fi

if [[ "$DRY_RUN" == 1 && ( $panel_installed -eq 1 || $vpn_data -eq 1 ) ]]; then
    die "$(L 'Пробный запуск — только для новой установки, а здесь консоль уже есть (или её данные)' 'A dry run is for a new installation only: the console (or its data) is already here')"
fi
if [[ "$MODE" == install && $panel_installed -eq 1 ]]; then
    say 'AmneziaWG 3.1 Console is already installed here: switching to update mode'
    MODE=upgrade
fi

if [[ "$MODE" == upgrade ]]; then
    [[ $panel_installed -eq 1 ]] || die 'Nothing to update: the console is not (fully) installed. Run the installer without --upgrade.'
    current="$(tr -d '[:space:]' < /opt/awg31-panel/VERSION 2>/dev/null || :)"
    wanted="$(tr -d '[:space:]' < "$PROJECT/VERSION")"
    if [[ -n "$current" && "$current" != "$wanted" && $ALLOW_DOWNGRADE -eq 0 ]] &&
       [[ "$(printf '%s\n%s\n' "$current" "$wanted" | sort -V | head -n1)" == "$wanted" ]]; then
        die "Installed version $current is newer than $wanted. Older code may not understand the current databases. Add --allow-downgrade to do it anyway."
    fi
    say "Updating panel and controller${current:+ from $current} to $wanted; VPN interfaces, keys and clients are not touched"
    bash "$PROJECT/scripts/upgrade-core.sh"
    install_menu
    # 1.0.1: a kernel without the AmneziaWG module (a kernel update whose DKMS build failed, or the
    # running one) gets it here, from the pinned source fitted to that kernel's headers.
    if [[ -f "$PROJECT/scripts/kmod-compat.py" ]] && command -v dkms >/dev/null; then
        newest="$(ls -1 /lib/modules 2>/dev/null | sort -V | tail -n1)"
        for k in $(printf '%s\n%s\n' "$(uname -r)" "$newest" | sort -u); do
            [[ -n "$k" && -d "/lib/modules/$k/build" ]] || continue
            modinfo -k "$k" -F version amneziawg >/dev/null 2>&1 && continue
            say "No AmneziaWG module for kernel $k: building it"
            AWG31_KERNEL="$k" bash "$PROJECT/scripts/prepare-awg31.sh" <"$TTY" ||
                say "WARNING: the module for kernel $k could not be built; do not reboot into it before this is fixed (sudo awg31 doctor)"
        done
    fi
    # 1.1: a newer pinned AmneziaWG module than the loaded one is not swapped here (that pauses the VPN).
    if [[ -f "$PROJECT/scripts/module-update.sh" && ! -f /etc/awg31-panel/role.json ]]; then
        set +e; bash "$PROJECT/scripts/module-update.sh" --check >/dev/null 2>&1; module_state=$?; set -e
        if [[ "$module_state" == 10 ]]; then
            say "A newer AmneziaWG kernel module is pinned: sudo awg31 module-update (or Maintenance -> Update in the panel); the VPN pauses for a few seconds"
        fi
    fi
    say "Update finished: $wanted. Menu: sudo awg31"
    exit 0
fi

# 0.46: the wizard keeps its answers until it finishes; with them an interrupted installation goes on.
if [[ $vpn_data -eq 1 && -f /var/lib/awg31-install/answers.sh ]] && grep -q 'scripts/prepare-awg31.sh' "$PROJECT/scripts/setup-wizard.sh"; then
    say "$(L 'Найдена прерванная установка с сохранёнными ответами: продолжаем её' 'An interrupted installation with saved answers was found: continuing it')"
    vpn_data=0
fi
if [[ $vpn_data -eq 1 ]]; then
    cat >&2 <<EOF
[AWG31 ERROR] VPN data exists here, but the panel is not installed (an interrupted
installation, or an uninstall that kept the data). Nothing was overwritten.
  Start over, deleting that data:   run this installer with  --uninstall --purge
  Finish an interrupted setup:      see "Interrupted installation" in the README
EOF
    exit 1
fi
if [[ -e /opt/awg31-panel || -e /usr/local/sbin/awg31ctl ]]; then
    say "$(L 'Найдены файлы программы от прерванной попытки (данных VPN нет): устанавливаем поверх' 'Found program files from an unfinished earlier attempt (no VPN data): installing over them')"
fi
# The wizard checks the server and asks everything first; the kernel module and tools are built
# (scripts/prepare-awg31.sh) only after the person confirms the summary, as the first install step.
# Releases before 0.44 expect them ready before their wizard starts.
if [[ "$DRY_RUN" == 1 ]] && ! grep -q 'AWG31_DRY_RUN' "$PROJECT/scripts/setup-wizard.sh"; then
    die "$(L 'Эта версия не поддерживает пробный запуск (нужна 0.46 или новее)' 'This version has no dry run (0.46 or newer is needed)')"
fi
if ! grep -q 'scripts/prepare-awg31.sh' "$PROJECT/scripts/setup-wizard.sh"; then
    say 'Preparing the AmneziaWG 3.1 kernel module and tools (no PPA, no Docker)'
    bash "$PROJECT/scripts/prepare-awg31.sh" <"$TTY" ||
        die 'Prerequisites are not ready. If Secure Boot asked for MOK enrolment, enrol the key and run the same command again.'
fi
if [[ "$UNATTENDED" == 1 ]]; then
    say "$(L 'Установка VPN и веб-панели без вопросов' 'Starting the unattended VPN and web panel setup')"
else
    say "$(L 'Запускаем мастер установки VPN и веб-панели' 'Starting the interactive VPN and web panel setup')"
fi
AWG31_UNATTENDED="$UNATTENDED" bash "$PROJECT/scripts/setup-wizard.sh" <"$TTY"
if [[ "$DRY_RUN" == 1 ]]; then exit 0; fi
install_menu
