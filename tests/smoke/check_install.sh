#!/usr/bin/env bash
# End-to-end check of a real installation. Runs on a disposable machine only
# (the GitHub Actions runner): it installs, reconfigures and finally purges.
# Usage: sudo bash tests/smoke/check_install.sh   (from a repository checkout)
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
step(){ printf '\n=== %s ===\n' "$*"; }
fail(){ printf 'SMOKE FAILED: %s\n' "$*" >&2; exit 1; }
[[ ${EUID} -eq 0 ]] || fail 'run as root'
[[ "${CI:-}" == true || "${AWG31_SMOKE_ALLOW:-}" == yes ]] || fail 'refusing to run outside CI (set AWG31_SMOKE_ALLOW=yes on a disposable machine)'
export AWG31_UNATTENDED=1 AWG31_ENDPOINT=203.0.113.10 AWG31_PANEL_PORT=18080 AWG31_FIRST_CLIENT=ci-client
MGR=/usr/local/sbin/awg31mgr
CONF=/etc/amnezia/amneziawg/awg0.conf
panel(){ curl --noproxy '*' -fsS --max-time 10 "http://127.0.0.1:$1/health" >/dev/null; }
forward(){ iptables -w -S FORWARD; }

if [[ -n "${AWG31_SMOKE_FROM:-}" ]]; then
    # Update from the previous release, roll back to it, and update again: the
    # rest of the checks then run on an installation that went through all three.
    step "Installing the previous release $AWG31_SMOKE_FROM from GitHub"
    bash "$ROOT/install.sh" "$AWG31_SMOKE_FROM"
    [[ "v$(awg31 version)" == "$AWG31_SMOKE_FROM" ]] || fail "the previous release is not installed: $(awg31 version)"
    clients_before="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(sorted((c["name"],c["public_key"]) for c in json.load(sys.stdin)["clients"]))')"
    conf_before="$(sha256sum "$CONF" | cut -d' ' -f1)"
    step "Updating $AWG31_SMOKE_FROM to $(cat "$ROOT/VERSION")"
    bash "$ROOT/install.sh"
    [[ "$(awg31 version)" == "$(cat "$ROOT/VERSION")" ]] || fail 'the update did not install the new version'
    panel 18080 || fail 'panel is down after the update from the previous release'
    # 0.38: an environment on Python 3.9 (Rocky Linux 9) moves to a newer Python during the update.
    /opt/awg31-panel/.venv/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || fail 'the update left the panel on an old Python'
    [[ ! -e /opt/awg31-panel/.venv.old ]] || fail 'the old Python environment was left behind'
    [[ "$(sha256sum "$CONF" | cut -d' ' -f1)" == "$conf_before" ]] || fail 'the update changed the VPN configuration'
    clients_now="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(sorted((c["name"],c["public_key"]) for c in json.load(sys.stdin)["clients"]))')"
    [[ "$clients_now" == "$clients_before" ]] || fail 'clients changed during the update'
    awg31 update-check; awg31 update-check | grep -q 'everything is as it was' || fail 'the check after the update from the previous release found something'
    # A rollback goes one update back; across many releases (AWG31_SMOKE_ROLLBACK=no) only the update is checked.
    if [[ "${AWG31_SMOKE_ROLLBACK:-yes}" == yes ]]; then
        step "Rolling back to $AWG31_SMOKE_FROM"
        awg31 rollback --yes || fail 'rollback to the previous release failed'
        [[ "v$(awg31 version)" == "$AWG31_SMOKE_FROM" ]] || fail "rollback did not bring back $AWG31_SMOKE_FROM: $(awg31 version)"
        panel 18080 || fail 'panel is down after the rollback'
        runuser -u awgpanel -- sudo -n "$MGR" servers </dev/null >/dev/null || fail 'panel sudo permission broken after the rollback'
        [[ "$(sha256sum "$CONF" | cut -d' ' -f1)" == "$conf_before" ]] || fail 'the rollback changed the VPN configuration'
        step 'Updating again to the version under test'
        bash "$ROOT/install.sh"
        [[ "$(awg31 version)" == "$(cat "$ROOT/VERSION")" ]] || fail 'the second update did not install the new version'
    fi
    step 'Unattended installation (done through the update above)'
else
    step 'Unattended installation'
    AWG31_BACKUP_ENCRYPTION=yes bash "$ROOT/install.sh"
    # 1.23: encrypted from the first backup, the passphrase in a file for root only.
    [[ "$(stat -c '%U %a' /root/awg31-backup-passphrase.txt)" == 'root 600' ]] || fail 'the passphrase file has wrong owner or mode'
    cmp /root/awg31-backup-passphrase.txt /etc/awg31-panel/backup-passphrase || fail 'the shown passphrase is not the one in use'
    grep -q 'awg31-backup-passphrase.txt' /root/awg31-install-summary.txt || fail 'the summary does not name the passphrase file'
    awg31 backup-encryption off >/dev/null
fi

# 1.1: the pinned AmneziaWG module. A previous release brings an older module: a failed load goes back to
# it with the VPN up again, then the update swaps it. A fresh installation has the pinned one already.
step 'AmneziaWG kernel module: pinned version, module-update with a rollback'
pinned="$(sed -n 's/^EXPECTED_VERSION=//p' /usr/local/libexec/awg31/scripts/module-pins.sh)"
[[ "$pinned" == "$(sed -n 's/^EXPECTED_VERSION=//p' "$ROOT/scripts/module-pins.sh")" ]] || fail 'module-pins.sh is not installed'
set +e; awg31 module-update --check; module_state=$?; set -e
if [[ "$module_state" == 10 ]]; then
    old_module="$(cat /sys/module/amneziawg/version)"
    peers_before="$(awg show awg0 peers | sort)"; conf_module="$(sha256sum "$CONF" | cut -d' ' -f1)"
    if AWG31_MODULE_UPDATE_TEST_FAIL=load awg31 module-update --yes; then fail 'a module that did not load was reported as updated'; fi
    [[ "$(cat /sys/module/amneziawg/version)" == "$old_module" ]] || fail 'the old module did not come back after a failed load'
    systemctl is-active --quiet awg-quick@awg0 && awg show awg0 >/dev/null || fail 'awg0 is not up after the module rollback'
    [[ "$(awg show awg0 peers | sort)" == "$peers_before" ]] || fail 'the rollback changed the peers'
    grep -q '"state": "failed"' /var/lib/awg31-panel/module-update.json || fail 'the failed module update was not recorded'
    awg31 module-update --yes || fail 'the module update failed'
    [[ "$(cat /sys/module/amneziawg/version)" == "$pinned" ]] || fail "the module update did not load $pinned"
    [[ "$(modinfo -k "$(uname -r)" -F version amneziawg)" == "$pinned" ]] || fail 'DKMS keeps the old module for the next boot'
    systemctl is-active --quiet awg-quick@awg0 && awg show awg0 >/dev/null || fail 'awg0 is not up after the module update'
    [[ "$(awg show awg0 peers | sort)" == "$peers_before" ]] || fail 'the module update changed the peers'
    [[ "$(sha256sum "$CONF" | cut -d' ' -f1)" == "$conf_module" ]] || fail 'the module update changed the VPN configuration'
    grep -q '"state": "done"' /var/lib/awg31-panel/module-update.json || fail 'the module update was not recorded'
    echo "module: $old_module -> $pinned, with a rollback before"
else
    [[ "$module_state" == 0 && "$(cat /sys/module/amneziawg/version)" == "$pinned" ]] || fail "the pinned module $pinned is not loaded"
fi
nothing="$(awg31 module-update --yes)" || fail 'module-update with nothing to do'
grep -q "$pinned" <<<"$nothing" || fail "module-update with nothing to do said: $nothing"
set +e; awg31 module-update --check >/dev/null; module_state=$?; set -e
[[ "$module_state" == 0 ]] || fail 'module-update --check after the update'
echo '{}' | "$MGR" module-status | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["due"] is False and s["loaded"] == s["pinned"], s'
awg show awg0 >/dev/null || fail 'awg0 is not up'
panel 18080 || fail 'panel does not answer'
[[ -s /root/awg31-initial-password.txt && "$(stat -c %a /root/awg31-initial-password.txt)" == 600 ]] || fail 'password file missing or not 0600'
[[ "$(awg31 version)" == "$(cat "$ROOT/VERSION")" ]] || fail 'awg31 version mismatch'
systemctl is-active --quiet awg31-sampler.timer awg31-kernel-check.timer || fail 'timers are not active'

step 'Primary server has random obfuscation'
grep -E '^(Jc|S1|H1|H2|H3|H4) = ' "$CONF"
if grep -qE '^H1 = 1$' "$CONF"; then fail 'H1 is the plain WireGuard value'; fi

step 'The panel runs on Python 3.11 or newer, with the pinned packages'
/opt/awg31-panel/.venv/bin/python3 -c 'import sys; print(sys.version); sys.exit(sys.version_info < (3, 11))' || fail 'the panel is on an old Python'
/opt/awg31-panel/.venv/bin/python3 -m pip check --disable-pip-version-check || fail 'the panel packages do not fit together'

step 'Firewall rules of a full-tunnel server'
input_before="$(iptables -w -S INPUT)"
echo '{"interface":"awg0"}' | runuser -u awgpanel -- sudo -n "$MGR" port-status \
    | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["live"] == s["port"] and s["local"] == "18080", s'
step 'Read-only firewall sample and dashboard inventory'
systemctl cat awg31-sampler.service | grep -q 'awg31-firewall.py monitor' || fail 'missing port sampler'
python3 /usr/local/libexec/awg31/scripts/awg31-firewall.py monitor
"$MGR" servers | python3 -c 'import json,sys
s = next(s for s in json.load(sys.stdin)["servers"] if s["interface"] == "awg0")
assert s["port_health"]["live"] == str(s["port"]), s'
firewall_report="$(awg31 firewall --check)"
printf '%s\n' "$firewall_report"
[[ "$firewall_report" == *"awg0 · "*"UDP $(awg show awg0 listen-port)"* ]] || fail 'firewall check missed the live VPN port'
[[ "$(iptables -w -S INPUT)" == "$input_before" ]] || fail 'firewall check modified INPUT'
[[ ! -e /etc/awg31-panel/firewall.json ]] || fail 'automatic iptables management was not requested'
forward
forward | grep -q -- '-d 169.254.0.0/16 -i awg0 -j DROP' || fail 'metadata service is not blocked'
forward | grep -q -- '-i awg0 -o awg0 -j ACCEPT' || fail 'client-to-client rule missing'
iptables -w -t nat -S POSTROUTING | grep -q MASQUERADE || fail 'NAT rule missing'
[[ "$(sysctl -n net.ipv4.ip_forward)" == 1 ]] || fail 'forwarding is off'

step 'Panel: sign in, create a client, download its configuration'
python3 - <<'PY'
import http.cookiejar, json, re, urllib.parse, urllib.request
base = 'http://127.0.0.1:18080'
password = open('/root/awg31-initial-password.txt').read().strip()
class Jar(http.cookiejar.CookieJar):
    def set_cookie(self, cookie):
        cookie.secure = False          # the panel marks cookies Secure; this check talks plain HTTP on loopback
        super().set_cookie(cookie)
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(Jar()))
def post(path, **fields):
    return opener.open(base + path, urllib.parse.urlencode(fields).encode(), timeout=30)
assert post('/login', password='wrong-password-123').geturl().endswith('/login')
assert json.load(open('/etc/awg31-panel/auth.json')).get('name', 'admin') == 'admin', 'unexpected sign-in name'  # older installs have none
post('/login', password=password)
# 1.23: the stronger hash, unless a version that cannot read it is kept for a rollback.
import glob
older = [m for m in glob.glob('/var/backups/awg31-upgrade.*/manifest.json') if tuple(map(int, json.load(open(m))['version'].split('.'))) < (1, 23, 0)]
cost = json.load(open('/etc/awg31-panel/auth.json')).get('password_cost')
assert cost == (None if older else 5), f'password cost {cost}, older snapshots: {older}'
page = opener.open(base + '/servers/awg0/clients', timeout=30).read().decode()
assert 'ci-client' in page, 'first client is not listed'
token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
value = __import__('json').load(opener.open(base + '/api/cps/generate?preset=quictls&host=www.example.com', timeout=30))['value']
post('/servers/awg0/clients', csrf=token, name='smoke', i_enabled='1', i1=value, quota_gib='0', comment='smoke test')
config = opener.open(base + '/servers/awg0/clients/smoke/download', timeout=30).read().decode()
assert 'AllowedIPs = 0.0.0.0/0' in config and 'I1 = <b 0x' in config and 'PrivateKey' in config
home = opener.open(base + '/', timeout=30).read().decode()
installed = open('/opt/awg31-panel/VERSION').read().strip()
assert f'<span>v{installed}</span>' in home, 'the installed version is not shown in the sidebar'
opener.open(base + '/logout', timeout=30)
try:
    final = opener.open(base + '/servers/awg0/clients', timeout=30).geturl()
except Exception as exc:
    final = str(exc)
assert '/login' in final, 'still signed in after logout: ' + final
print('panel checks passed')
PY
awg show awg0 | grep -c '^peer' | grep -qx 2 || fail 'expected two peers on awg0'

step 'Control helper: socket, permissions, fallback, speed'
systemctl is-active --quiet awg31-helper.service || fail 'control helper is not running'
[[ "$(stat -c '%U:%G %a' /run/awg31/control.sock)" == 'root:awg31ctl 660' ]] || fail 'helper socket has wrong owner or mode'
id -nG awgpanel | tr ' ' '\n' | grep -qx awg31ctl || fail 'awgpanel is not in awg31ctl'
panel_pid="$(systemctl show -p MainPID --value awg31-panel.service)"
grep -qw "$(getent group awg31ctl | cut -d: -f3)" <(grep '^Groups:' "/proc/$panel_pid/status") || fail 'the running panel has not got the awg31ctl group'
cat >/tmp/awg31-probe.py <<'PY'
import json, statistics, sys, time
sys.path.insert(0, '/opt/awg31-panel')
import awg31client
mode, op = sys.argv[1], sys.argv[2]
data = json.dumps({'interface': 'awg0'})
if mode == 'helper-only':
    def no_sudo(*args):
        raise SystemExit('fell back to sudo')
    awg31client.via_sudo = no_sudo
    code, out, err = awg31client.call(op, data)
    print(code, (out or err).strip()[:200])
    sys.exit(0)
call = awg31client.call if mode == 'helper' else awg31client.via_sudo
times = []
for _ in range(15):
    started = time.perf_counter()
    code, out, err = call(op, data)
    times.append((time.perf_counter() - started) * 1000)
    assert code == 0, err
print(f'{statistics.median(times):.1f}')
PY
chmod 644 /tmp/awg31-probe.py
probe(){ runuser -u "$1" -- /opt/awg31-panel/.venv/bin/python3 /tmp/awg31-probe.py "${@:2}"; }
probe awgpanel helper-only list | grep -q '^0 ' || fail 'the panel user does not reach the controller through the helper'
probe awgpanel helper-only password-reset | grep -q 'Operation not permitted' || fail 'the helper ran a console-only operation for the panel'
probe awgpanel helper-only totp-reset | grep -q 'Operation not permitted' || fail 'the helper ran totp-reset for the panel'
if runuser -u nobody -- python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect("/run/awg31/control.sock")' 2>/dev/null; then
    fail 'an unrelated user can connect to the helper socket'
fi
via_sudo_ms="$(probe awgpanel sudo list)"
via_helper_ms="$(probe awgpanel helper list)"
servers_sudo_ms="$(probe awgpanel sudo servers)"
servers_helper_ms="$(probe awgpanel helper servers)"
echo "median of 15 calls: list ${via_sudo_ms} ms via sudo, ${via_helper_ms} ms via helper; servers ${servers_sudo_ms} ms via sudo, ${servers_helper_ms} ms via helper"
python3 -c "import sys; sys.exit(0 if float('$via_helper_ms') < float('$via_sudo_ms') else 1)" || fail 'the helper is not faster than sudo'
# 1.23: the panel may not gain privileges, holds none and cannot write to the system. The helper is its only way.
limited(){ # limited UNIT
    local pid; pid="$(systemctl show -p MainPID --value "$1")"
    grep -q '^NoNewPrivs:[[:space:]]*1' "/proc/$pid/status" || fail "$1 may gain privileges"
    grep -Eq '^CapBnd:[[:space:]]*0+$' "/proc/$pid/status" || fail "$1 keeps capabilities"
    grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "$1 has no filter of system calls"
    nsenter -t "$pid" -m sh -c 'findmnt -no OPTIONS / | grep -qE "(^|,)ro(,|$)"' || fail "$1 can write to the system"
    systemd-analyze security "$1" --no-pager 2>/dev/null | tail -n1 || :
}
limited awg31-panel.service
systemd-analyze security awg31-helper.service --no-pager 2>/dev/null | tail -n1 || :
nnp(){ runuser -u awgpanel -- setpriv --no-new-privs /opt/awg31-panel/.venv/bin/python3 -c 'import sys; sys.path.insert(0,"/opt/awg31-panel"); import awg31client; sys.exit(awg31client.call("servers")[0])'; }
systemctl stop awg31-helper.service
[[ ! -e /run/awg31/control.sock ]] || fail 'socket left behind after stop'
if out="$(nnp 2>&1)"; then fail 'a service without privileges got through without the helper'; fi
grep -q 'The control helper does not answer' <<<"$out" || fail "no clear answer while the helper is stopped: $out"
(sleep 2; systemctl start awg31-helper.service) &
nnp || fail 'a call did not wait for the helper to come back'
wait
systemctl stop awg31-helper.service
probe awgpanel sudo list >/dev/null || fail 'the sudo rules do not work'
systemctl start awg31-helper.service
for _ in $(seq 1 25); do [[ -S /run/awg31/control.sock ]] && break; sleep 0.2; done
probe awgpanel helper-only servers | grep -q '^0 ' || fail 'helper did not come back'

step 'Isolate clients, close private networks'
echo '{"interface":"awg0","client_to_client":"off","private_access":"off"}' | "$MGR" settings
forward
forward | grep -q -- '-i awg0 -o awg+ -j DROP' || fail 'isolation rule missing'
forward | grep -q -- '-d 10.0.0.0/8 -i awg0' || forward | grep -q -- '-d 10.0.0.0/8 .*-j DROP' || fail 'private network rule missing'
if forward | grep -q -- '-i awg0 -o awg0 -j ACCEPT'; then fail 'allow rule survived isolation'; fi
echo '{"interface":"awg0","client_to_client":"on","private_access":"on"}' | "$MGR" settings
if forward | grep -q -- '-o awg+ -j DROP'; then fail 'isolation rule survived'; fi

if [[ "${CI:-}" == true && -z "${AWG31_SMOKE_FROM:-}" ]]; then
    step 'The access switches with real packets'
    python3 "$ROOT/tests/smoke/check_access.py" /usr/local/sbin/awg31ctl
fi

step 'Server services closed to clients; client IPv6 blocked'
echo '{"interface":"awg0","host_access":"off","ipv6_block":"on"}' | "$MGR" settings >/dev/null
iptables -w -S INPUT | grep awg0
first="$(iptables -w -S INPUT | grep -n -- '-i awg0' | head -n1)"
last="$(iptables -w -S INPUT | grep -n -- '-i awg0' | tail -n1)"
grep -q 'ESTABLISHED' <<<"$first" || fail 'replies to the server are not allowed first'
grep -q -- '-i awg0 -j DROP' <<<"$last" || fail 'the DROP rule for clients is not last'
echo '{"interface":"awg0","name":"ci-client"}' | "$MGR" download | grep -q 'AllowedIPs = 0.0.0.0/0, ::/0' || fail 'IPv6 is not routed into the tunnel'
awg show awg0 >/dev/null || fail 'awg0 went down after the switches'
echo '{"interface":"awg0","host_access":"on","ipv6_block":"off"}' | "$MGR" settings >/dev/null
if iptables -w -S INPUT | grep -q -- '-i awg0'; then fail 'INPUT rules survived host_access=on'; fi
if iptables -w -t mangle -S INPUT | grep -q -- '-i awg0'; then fail 'mangle rules survived host_access=on'; fi
echo '{"interface":"awg0"}' | "$MGR" access-live | python3 -c '
import json,sys
s=json.load(sys.stdin); assert s["running"] and set(s["switches"].values()) <= {"on","off"} and len(s["switches"])==4, s'
for view in worse mass sites; do
    echo "{\"interface\":\"awg0\",\"view\":\"$view\",\"days\":7}" | runuser -u awgpanel -- sudo -n "$MGR" insight >/dev/null || fail "insight $view does not work"
done
# 1.21.1: when to look for a new release: written by the helper, read by the panel, announced once.
echo '{"login":true,"schedule":"daily","hour":4,"minute":30,"weekday":0,"telegram":true}' | runuser -u awgpanel -- sudo -n "$MGR" update-check-set >/dev/null
runuser -u awgpanel -- cat /etc/awg31-panel/update-check.json | grep -q '"schedule": "daily"' || fail 'the panel cannot read when to look for a new release'
echo '{"tag":"v99.0.0"}' | runuser -u awgpanel -- sudo -n "$MGR" update-found | grep -q '"new": true' || fail 'a new release is not announced'
echo '{"tag":"v99.0.0"}' | "$MGR" update-found | grep -q '"new": false' || fail 'a new release is announced twice'
rm -f /etc/awg31-panel/update-check.json /var/lib/awg31-panel/update-found
# 1.21: the map of all servers asks each of them about the others.
echo '{"interface":"awg0","action":"access","others":[{"interface":"awg1","subnet":"10.99.1.0/24"}]}' | runuser -u awgpanel -- sudo -n "$MGR" world \
  | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["reach"]["awg1"] in ("accept","drop","unknown") and s["running"], s' || fail 'the server does not answer about the others'
# 1.20.1: a rule above the ones between the clients is noticed too.
iptables -w -I FORWARD 1 -i awg0 -o awg0 -j DROP
echo '{"interface":"awg0"}' | "$MGR" access-live | grep -q '"client_to_client": "differs"' || fail 'a rule above the clients rules was not noticed'
iptables -w -D FORWARD -i awg0 -o awg0 -j DROP
iptables -w -I INPUT 1 -i awg0 -j DROP
echo '{"interface":"awg0"}' | "$MGR" access-live | grep -q '"host_access": "differs"' || fail 'a foreign rule was not noticed'
echo '{"interface":"awg0"}' | "$MGR" access-apply >/dev/null
echo '{"interface":"awg0"}' | "$MGR" access-live | grep -q '"host_access": "on"' || fail 'the rules were not put back'

step 'Speed limit of one client'
echo '{"interface":"awg0","name":"ci-client","speed_limit_mbit":10}' | "$MGR" client-policy >/dev/null
tc -s qdisc show dev awg0
tc class show dev awg0 | grep -qi 'rate 10Mbit' || fail 'no HTB class for the limited client'
# 0.31: the upload goes through the ifb device awg0-up and is queued there like the download.
ip link show awg0-up >/dev/null || fail 'no ifb device for the upload limit'
tc filter show dev awg0 parent ffff: | grep -qi 'mirred' || fail 'the upload is not redirected to the ifb device'
tc class show dev awg0-up | grep -qi 'rate 10Mbit' || fail 'no HTB class for the upload on the ifb device'
if tc filter show dev awg0 parent ffff: | grep -qi 'police'; then fail 'the policer is used although ifb works'; fi
echo '{"interface":"awg0"}' | "$MGR" diagnostics | grep -q '"upload_shaping": {"ok": true, "output": "ifb"}' || fail 'diagnostics do not show the ifb shaping'
echo '{"interface":"awg0"}' | "$MGR" server-restart >/dev/null
ip link show awg0-up >/dev/null || fail 'the ifb device is lost after a restart'
awg show awg0 >/dev/null || fail 'awg0 did not come back with a speed limit configured'
tc class show dev awg0 | grep -qi 'rate 10Mbit' || fail 'the limit is lost after a restart'
# Download and upload apart: 20 Mbit/s to the client, upload not limited, then the other way round.
echo '{"interface":"awg0","name":"ci-client","speed_limit_mbit":20,"speed_up_mbit":0}' | "$MGR" client-policy >/dev/null
tc class show dev awg0 | grep -qi 'rate 20Mbit' || fail 'no HTB class for the download limit'
if tc filter show dev awg0 parent ffff: | grep -qiE 'police|mirred'; then fail 'an upload rule without an upload limit'; fi
if ip link show awg0-up >/dev/null 2>&1; then fail 'the ifb device stays without an upload limit'; fi
echo '{"interface":"awg0","name":"ci-client","speed_limit_mbit":0,"speed_up_mbit":5}' | "$MGR" client-policy >/dev/null
tc class show dev awg0-up | grep -qi 'rate 5Mbit' || fail 'no queue for the upload limit'
if tc class show dev awg0 | grep -qi 'rate 20Mbit'; then fail 'the download class stays without a download limit'; fi
echo '{"interface":"awg0","name":"ci-client","speed_limit_mbit":0,"speed_up_mbit":0}' | "$MGR" client-policy >/dev/null
if tc qdisc show dev awg0 | grep -q htb; then fail 'shaping stays after the limit was removed'; fi
if ip link show awg0-up >/dev/null 2>&1; then fail 'the ifb device stays after the limit was removed'; fi


step 'Several clients at once'
echo '{"interface":"awg0","prefix":"team","count":3,"quota_period":"monthly","traffic_limit_bytes":1073741824}' | "$MGR" add-batch \
  | python3 -c 'import json,sys; c=json.load(sys.stdin)["clients"]; assert [x["name"] for x in c]==["team-01","team-02","team-03"] and all("PrivateKey" in x["config"] for x in c)'
awg show awg0 | grep -c '^peer' | grep -qx 5 || fail 'expected five peers after the batch'

step 'Extra [Interface] lines for router clients'
echo '{"interface":"awg0","names":["team-01","team-02"],"mode":"replace","extra_lines":"postup = echo up\nTable = 200"}' \
  | runuser -u awgpanel -- sudo -n "$MGR" client-extra | grep -q '"team-01"' || fail 'the panel cannot set extra lines'
echo '{"interface":"awg0","name":"team-01"}' | "$MGR" download | python3 -c '
import json, sys
x = json.load(sys.stdin)
head = x["config"].split("[Peer]")[0]
assert "PostUp = echo up" in head and "Table = 200" in head, head
assert "PostUp" not in x["link_config"] and "Table" not in x["link_config"]'
echo '{"interface":"awg0","names":["team-01"],"extra_lines":"[Peer]"}' | "$MGR" client-extra >/dev/null 2>&1 \
  && fail 'a section in the extra lines was accepted'
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}; assert c["team-01"]["extra_lines"] and not c["team-03"]["extra_lines"]'

step 'Bulk actions, key replacement and invitations through the panel rule'
panel_mgr(){ runuser -u awgpanel -- sudo -n "$MGR" "$@"; }
echo '{"interface":"awg0","names":["team-01","team-02"],"action":"disable"}' | panel_mgr client-batch \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["disabled"]==["team-01","team-02"], r'
awg show awg0 peers | wc -l | grep -qx 3 || fail 'bulk disable did not remove the peers'
echo '{"interface":"awg0","names":["team-01","team-02"],"action":"enable"}' | panel_mgr client-batch | grep -q '"enabled": \["team-01", "team-02"\]' \
  || fail 'bulk enable failed'

step 'Logs: the real journal, a limit, clean-up and forwarding to a syslog server'
echo '{"source":"all","level":"all","hours":24}' | panel_mgr logs-view | python3 -c '
import json,sys
r=json.load(sys.stdin); found={e["source"] for e in r["entries"]}
assert {"panel","server:awg0"} <= found, found
assert r["usage"] > 0, r["usage"]'
echo '{}' | panel_mgr logs-storage | python3 -c '
import json,sys
r=json.load(sys.stdin); assert r["journal"]["bytes"] > 0 and r["journal"]["oldest"] > 0 and r["audit"]["rows"] > 0, r'
if echo '{"what":"journal","keep":168}' | panel_mgr logs-clean >/dev/null 2>&1; then fail 'the journal was cleaned without the panel password'; fi
echo '{"mb":300,"days":60}' | "$MGR" logs-limits >/dev/null
grep -q '^SystemMaxUse=300M$' /etc/systemd/journald.conf.d/90-awg31.conf || fail 'no journal limit written'
systemctl is-active --quiet systemd-journald.service || fail 'journald did not come back'
echo '{"what":"journal","keep":168}' | "$MGR" logs-clean | grep -q '"ok": true' || fail 'journal clean-up failed'
grep -q 'logs_cleaned' /var/log/awg31-panel/audit.jsonl || fail 'the clean-up is not in the audit log'
python3 - >/tmp/awg31-syslog.txt 2>&1 <<'PY' &
import socket
s = socket.create_server(('127.0.0.1', 15514)); s.settimeout(120)
for _ in range(2):
    c, _a = s.accept()
    while data := c.recv(65536): print(data.decode(), end='', flush=True)
PY
syslog_pid=$!
sleep 1
echo '{"host":"127.0.0.1","port":15514,"proto":"tcp","level":"all","sources":["panel","vpn","audit"],"test":true}' | "$MGR" logs-forward-set >/dev/null
echo '{"host":"127.0.0.1","port":15514,"proto":"tcp","level":"all","sources":["panel","vpn","audit"]}' | "$MGR" logs-forward-set >/dev/null
systemctl restart awg31-panel.service
wait "$syslog_pid" || { cat /tmp/awg31-syslog.txt; echo '{}' | "$MGR" logs-forward-status; fail 'the sampler did not forward the logs'; }
grep -q 'test message' /tmp/awg31-syslog.txt || fail 'no test message at the syslog server'
grep -q 'awg31-panel - - - ' /tmp/awg31-syslog.txt && grep -q 'awg31-audit - - - event=' /tmp/awg31-syslog.txt || fail "forwarded lines are missing: $(cat /tmp/awg31-syslog.txt)"
echo '{"off":true}' | "$MGR" logs-forward-set >/dev/null
[[ ! -e /etc/awg31-panel/log-forward.json ]] || fail 'forwarding is still on'
for _ in $(seq 1 30); do curl -fs http://127.0.0.1:18080/health >/dev/null 2>&1 && break; sleep 1; done
echo '{"interface":"awg0","names":["team-03"],"action":"extend","days":30}' | panel_mgr client-batch | grep -q '"no_expiry"' \
  || fail 'a client without expiry was extended'
old_key="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print({c["name"]:c["public_key"] for c in json.load(sys.stdin)["clients"]}["team-03"])')"
# 1.16: the monitoring history follows the client to its new key.
history_of(){ python3 - "$1" "${2:-}" <<'PY'
import hashlib, sqlite3, sys
db = sqlite3.connect('/var/lib/awg31-panel/state.sqlite3', timeout=15)
key = hashlib.sha256(sys.argv[1].encode()).hexdigest()
if sys.argv[2]:
    with db:
        db.execute("INSERT OR IGNORE INTO link_series(peer,target) VALUES(?,'192.0.2.77')", (key,))
        db.execute("INSERT INTO link_points SELECT id,strftime('%s','now')-90,60,4321,0,0,10 FROM link_series WHERE peer=? AND target='192.0.2.77'", (key,))
print(db.execute("SELECT COUNT(*) FROM link_view WHERE peer=? AND target='192.0.2.77'", (key,)).fetchone()[0])
PY
}
[[ "$(history_of "$old_key" seed)" == 1 ]] || fail 'could not add a measurement'
echo '{"interface":"awg0","name":"team-03"}' | panel_mgr client-rekey | grep -q 'PrivateKey = ' || fail 'key replacement returned no configuration'
new_key="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print({c["name"]:c["public_key"] for c in json.load(sys.stdin)["clients"]}["team-03"])')"
[[ "$new_key" != "$old_key" ]] || fail 'the public key did not change'
[[ "$(history_of "$new_key") $(history_of "$old_key")" == '1 0' ]] || fail 'the monitoring history did not follow the new key'
awg show awg0 peers | grep -qxF "$new_key" || fail 'the new key is not on the interface'
if awg show awg0 peers | grep -qxF "$old_key"; then fail 'the old key still works'; fi
INVITE="$(echo '{"interface":"awg0","name":"team-03","days":1,"export":true}' | panel_mgr client-invite | python3 -c 'import json,sys; print(json.load(sys.stdin)["code"])')"
if grep -rqF "$INVITE" /var/lib/awg31-panel; then fail 'the invitation code is stored in clear'; fi
if echo "{\"interface\":\"awg0\",\"code\":\"$INVITE\",\"telegram_id\":\"555000111\"}" | panel_mgr invite-redeem >/dev/null 2>&1; then
    fail 'the panel user may redeem an invitation'
fi

step 'Router subscription, masking profile, rotation, packet check, MSS and sysctl'
grep -q '^net.ipv4.tcp_syncookies = 1' /etc/sysctl.d/96-awg31-network.conf || fail 'the network sysctl file is missing'
[[ "$(sysctl -n net.ipv4.conf.all.rp_filter)" == 2 ]] || fail 'rp_filter is not loose'
# New servers start with MSS clamping on; a server made by an older release keeps
# what it had (off before 0.17), so the rules must match the stored switch.
mss="$("$MGR" status <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(json.load(sys.stdin).get("mss_clamp","off"))')"
[[ -n "${AWG31_SMOKE_FROM:-}" || "$mss" == on ]] || fail 'a new server should start with MSS clamping on'
if [[ "$mss" == on ]]; then
    iptables -w -t mangle -S FORWARD | grep -q -- '-o awg0 .*TCPMSS --clamp-mss-to-pmtu' || fail 'MSS clamping is on but has no rule'
elif iptables -w -t mangle -S FORWARD | grep -q TCPMSS; then
    fail 'MSS clamping is off but a rule is there'
fi
step 'MTU diagnostics, offline peer and local ICMP probe'
echo '{"interface":"awg0","name":"team-03"}' | panel_mgr client-check | python3 -c 'import json,sys
s=json.load(sys.stdin)
assert s["live_mtu"] == int(s["mtu"]) and s["live_mss"] == s["mss_clamp"], (s["live_mtu"],s["live_mss"])'
echo '{"interface":"awg0","name":"team-03"}' | panel_mgr client-mtu | python3 -c 'import json,sys
assert json.load(sys.stdin)["status"] == "offline"'
if command -v ping >/dev/null; then
    python3 - <<'PY'
import runpy
probe=runpy.run_path('/usr/local/sbin/awg31ctl')['mtu_search']
probe.__globals__['IFACE']='lo'
assert probe('127.0.0.1',1280)['status']=='pass'
PY
fi
if [[ -z "${AWG31_SMOKE_FROM:-}" ]]; then
    step 'MTU through a real local AmneziaWG peer in a separate network namespace'
    (
        # The client interface keeps its original namespace for the outer UDP socket.
        # Only its inner address goes into the isolated namespace. No external traffic.
        ip netns add mtu-client
        trap 'ip netns del mtu-client' EXIT
        ip link add mtupeer type amneziawg
        ip link set mtupeer netns mtu-client
        peer='{"interface":"awg0","name":"team-03"}'
        echo '{"interface":"awg0","name":"team-03","routed_subnets":"192.0.2.8/29"}' | panel_mgr client-network >/dev/null
        addr="$(echo "$peer" | panel_mgr download | python3 -c 'import json,sys; print(json.load(sys.stdin)["ip"])')"
        listen="$(awg show awg0 listen-port)"
        echo "$peer" | panel_mgr download | python3 -c '
import json,sys
for line in json.load(sys.stdin)["config"].splitlines():
    if line.startswith(("Address =", "DNS =", "MTU =")): continue
    print("Endpoint = 127.0.0.1:"+sys.argv[1] if line.startswith("Endpoint =") else line)' "$listen" \
            | ip netns exec mtu-client awg setconf mtupeer /dev/stdin
        ip -n mtu-client addr add "$addr/32" dev mtupeer
        ip -n mtu-client link set lo up
        ip -n mtu-client addr add 192.0.2.9/32 dev lo
        ip -n mtu-client link set mtupeer mtu 1420 up
        ip -n mtu-client route add default dev mtupeer
        gateway="$(ip -4 -o addr show dev awg0 | awk 'NR==1 {split($4,a,"/");print a[1]}')"
        ip netns exec mtu-client ping -4 -n -c 5 -W 2 "$gateway" >/dev/null
        # 1.20: with "IPv6: block" the client's configuration has ::/0, so IPv6 enters the tunnel and ends at the server.
        ip netns exec mtu-client awg set mtupeer peer "$(awg show awg0 public-key)" allowed-ips 0.0.0.0/0,::/0
        ip -n mtu-client -6 addr add 2001:db8:5::5/128 dev lo
        ip -n mtu-client -6 route add default dev mtupeer
        sent="$(ip netns exec mtu-client awg show mtupeer transfer | awk '{print $3}')"
        if ip netns exec mtu-client ping -6 -n -c 3 -W 1 2001:db8:1::1 >/dev/null 2>&1; then fail 'IPv6 got an answer through an IPv4 server'; fi
        now="$(ip netns exec mtu-client awg show mtupeer transfer | awk '{print $3}')"
        ((now > sent)) || fail "IPv6 did not enter the tunnel ($sent, $now)"
        echo "$peer" | panel_mgr client-mtu | python3 -c 'import json,sys
s=json.load(sys.stdin)
assert s["status"]=="pass" and s["samples"][-1]==[s["live"],3], (s["status"],s.get("samples"))'
        step 'Extended and adaptive MTU measurements for a routed address'
        for mode in extended optimize; do
            printf '{"interface":"awg0","name":"team-03","mode":"%s","host":"192.0.2.9"}\n' "$mode" | panel_mgr client-mtu \
                | python3 -c 'import json,sys
s=json.load(sys.stdin)
assert s["status"]=="pass" and s["target"]=="192.0.2.9" and len(s["samples"])>=5, s
assert all(ms is not None and ms >= 0 for ms in s["latency"]),s
assert s["candidate"]==s["live"] and s["samples"][-1]==[s["live"],3],s'
        done
        step 'Temporary MTU above the current limit with systemd rollback'
        initial=$(cat /sys/class/net/awg0/mtu)
        config_hash=$(sha256sum /etc/amnezia/amneziawg/awg0.conf)
        request=$(echo "$peer" | panel_mgr client-check | python3 -c '
import hashlib,json,sys
s=json.load(sys.stdin)
p=next(x for x in s["clients"] if x["name"]=="team-03")
print(json.dumps(dict(interface="awg0",name=p["name"],trial="start",original=s["mtu"],confirmed=True,
                      ip=p["ip"],peer_id=hashlib.sha256(p["public_key"].encode()).hexdigest()[:16])))')
        poll=$(echo "$request" | panel_mgr client-mtu | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert s["status"]=="starting",s
print(json.dumps(dict(interface="awg0",name="team-03",trial="status",id=s["id"])))')
        for _ in {1..65}; do
            sleep 1
            result=$(echo "$poll" | panel_mgr client-mtu)
            if ! grep -Eq '"status": *"(starting|running)"' <<<"$result"; then break; fi
        done
        python3 -c 'import json,sys
s=json.load(sys.stdin)
assert s["status"]=="complete" and s["restored"] and s["best"]==1420 and [1420,10] in s["samples"],s' <<<"$result"
        [[ $(cat /sys/class/net/awg0/mtu) == "$initial" ]] || fail 'MTU not restored'
        [[ $(sha256sum /etc/amnezia/amneziawg/awg0.conf) == "$config_hash" ]] || fail 'MTU trial changed config'
        step 'Connection quality and persisted MTU history through the isolated peer'
        echo '{"interface":"awg0","name":"team-03","quality":true,"host":"192.0.2.9"}' | panel_mgr client-mtu | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert s["status"]=="ok",s'
        echo '{"interface":"awg0","name":"team-03","history":0}' | panel_mgr client-check | python3 -c '
import json,sys
s=json.load(sys.stdin)
q=s["quality"]
assert q["reference"]==20 and q["received"]==20 and len(q["values"])==20 and q["jitter"]>=0,q
assert q["target"]=="192.0.2.9" and any(m.get("mode")=="trial" and m["best"]==1420 for m in s["measurements"])'
        step 'Scheduled VPN and LAN monitoring through the isolated peer'
        revision=$(echo '{"interface":"awg0","name":"team-03","edit_network":true}' | panel_mgr download \
            | python3 -c 'import json,sys; print(json.load(sys.stdin)["network_revision"])')
        monitor_peer(){
            printf '{"interface":"awg0","name":"team-03","revision":"%s","host":"192.0.2.9","enabled":%s,"notify":false,"interval":60,"rtt":150,"loss":10}\n' \
                "$revision" "$1" | panel_mgr monitor-set >/dev/null
        }
        monitor_peer true
        "$MGR" monitor-all
        echo '{"interface":"awg0","name":"team-03","monitor":"1h"}' | panel_mgr client-check | python3 -c '
import json,sys
targets=json.load(sys.stdin)["link"]["targets"]
assert len(targets)==2 and "192.0.2.9" in targets,targets
assert all(d["summary"][1] for d in targets.values()),targets'
        step 'Manual VPN and LAN check through the panel permission'
        echo '{"interface":"awg0"}' | panel_mgr list | python3 -c '
import json,sys
peer=next(p for p in json.load(sys.stdin)["clients"] if p["name"]=="team-03")
print(json.dumps(dict(interface="awg0",selection={"team-03":peer["monitor_revision"]})))' \
            | panel_mgr monitor-now | python3 -c '
import json,sys
result=json.load(sys.stdin)["results"]["team-03"]
assert set(result)=={"VPN","LAN"} and all(s["avg"] is not None for s in result.values()),result'
        monitor_peer false
        [[ $(sha256sum /etc/amnezia/amneziawg/awg0.conf) == "$config_hash" ]] || fail 'monitor changed config'
        step 'Automatic peer path, server pings and forwarded counters in both directions'
        ip netns add path-client
        trap 'ip netns del path-client; ip netns del mtu-client' EXIT
        ip link add pathpeer type amneziawg
        ip link set pathpeer netns path-client
        other='{"interface":"awg0","name":"ci-client"}'
        remote_ip="$(echo "$other" | panel_mgr download | python3 -c 'import json,sys; print(json.load(sys.stdin)["ip"])')"
        echo "$other" | panel_mgr download | python3 -c '
import json,sys
for line in json.load(sys.stdin)["config"].splitlines():
    if line.startswith(("Address =", "DNS =", "MTU =")): continue
    print("Endpoint = 127.0.0.1:"+sys.argv[1] if line.startswith("Endpoint =") else line)' "$listen" \
            | ip netns exec path-client awg setconf pathpeer /dev/stdin
        ip -n path-client addr add "$remote_ip/32" dev pathpeer
        ip -n path-client link set lo up
        ip -n path-client link set pathpeer mtu 1420 up
        ip -n path-client route add default dev pathpeer
        ip netns exec path-client ping -4 -n -c 3 -W 2 "$gateway" >/dev/null
        (
            sleep 5
            ip netns exec mtu-client ping -4 -n -c 4 -i 0.4 -W 2 "$remote_ip" >/dev/null
        ) &
        ping_pid=$!
        echo '{"interface":"awg0","source":"team-03","destination":"ci-client","path":"check","token":"0123456789abcdef0123456789abcdef"}' \
            | panel_mgr client-mtu | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert s["status"]=="done" and s["forward"] and s["routes"],s
assert s["counts"]==[4,4] and [p["received"] for p in s["pings"]]==[10,10],s
assert s["firewall"]==["accept","accept"],s'
        wait "$ping_pid"
        step '1.15: verify scoped LAN checks and site transit counters through the helper'
        systemctl is-active --quiet awg31-network.service || fail 'site observer is not active'
        echo '{"interface":"awg0","action":"nx-smart","a":"team-03","aip":"192.0.2.9","ping":true,"lan":true,"routes":true,"count":10}' \
            | panel_mgr monitor-now | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert s["status"]=="done" and s["routes"]==[True,True],s
assert [v["received"] for v in s["echoes"]]==[10,10],s'
        (
            sleep 4
            ip netns exec mtu-client ping -4 -n -c 3 -i 0.4 -W 2 "$remote_ip" >/dev/null
        ) &
        ping_pid=$!
        echo '{"interface":"awg0","action":"nx-route","kind":"vpn","a":"team-03","b":"ci-client","count":10,"ping":true,"routes":true,"firewall":true}' \
            | panel_mgr monitor-now | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert s["status"]=="done" and s["forward"] and s["routes"]==[True,True],s
assert [v["received"] for v in s["echoes"]]==[10,10],s
assert all(n==3 and size>=3*64 and last>0 for n,size,last in s["flows"]),s'
        wait "$ping_pid"
        step 'Observe the same VPN pair in the connectivity matrix'
        (
            sleep 4
            ip netns exec mtu-client ping -4 -n -c 3 -W 2 "$remote_ip" >/dev/null
        ) &
        ping_pid=$!
        echo '{"interface":"awg0","matrix":true}' | panel_mgr monitor-now | python3 -c '
import json,sys
s=json.load(sys.stdin)
peers=[p[0] for p in s["peers"]]
a,b=peers.index("team-03"),peers.index("ci-client")
assert [a,b] in s["flows"] and [b,a] in s["flows"],s'
        wait "$ping_pid"
        echo '{"interface":"awg0","name":"team-03","routed_subnets":""}' | panel_mgr client-network >/dev/null
    )
fi
SUB="$(echo '{"interface":"awg0","name":"team-03"}' | panel_mgr sub-token | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
# 1.2: the link is kept for "Show the link" only in the clients database, which only root can read
# (it holds the clients' private keys anyway); routers are still found by its digest.
only_in_db(){ local file; while IFS= read -r file; do
    [[ "$file" == /var/lib/awg31-panel/state.sqlite3* ]] || fail "$2 is stored outside the clients database: $file"
  done < <(grep -rlF "$1" /var/lib/awg31-panel || :); }
[[ "$(stat -c '%U %a' /var/lib/awg31-panel/state.sqlite3)" == 'root 600' ]] || fail 'the clients database is readable by others'
only_in_db "$SUB" 'the subscription link'
said="$(echo '{"interface":"awg0","name":"team-03","action":"show"}' | panel_mgr sub-token)"; grep -qF "\"token\": \"$SUB\"" <<<"$said" || fail 'the panel cannot show the subscription link again'
echo "{\"interface\":\"awg0\",\"token\":\"$SUB\",\"addr\":\"198.51.100.7\"}" | panel_mgr sub-fetch \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["found"] and "PrivateKey = " in r["config"] and len(r["etag"]) == 32, r'
# 1.3: the traffic card's figures come with the fetch (headers) and alone for /info, which counts nothing.
fetches_before="$(echo '{"interface":"awg0","name":"team-03"}' | panel_mgr download | python3 -c 'import json,sys; print(json.load(sys.stdin)["subscription"]["fetches"])')"
echo "{\"interface\":\"awg0\",\"token\":\"$SUB\",\"info\":true}" | panel_mgr sub-fetch \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); u=r["usage"]; assert r["found"] and "config" not in r and u["state"] == "active" and u["upload"] + u["download"] == u["used"] and isinstance(u["expire"], int) and u["source"] == "client", r' \
  || fail 'the subscription has no traffic card'
fetches_after="$(echo '{"interface":"awg0","name":"team-03"}' | panel_mgr download | python3 -c 'import json,sys; print(json.load(sys.stdin)["subscription"]["fetches"])')"
[[ "$fetches_before" == "$fetches_after" ]] || fail 'asking for the traffic card counted as a fetch'
echo '{"interface":"awg0","token":"0000000000000000000000000000000000000000000"}' | panel_mgr sub-fetch | grep -q '"found": false' \
  || fail 'an unknown subscription token was accepted'
ONCE="$(echo '{"interface":"awg0","name":"team-03","hours":1,"uses":1}' | panel_mgr once-link | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
only_in_db "$ONCE" 'the one-time link'
said="$(echo '{"interface":"awg0","name":"team-03","action":"show"}' | panel_mgr once-link)"; grep -qF "\"token\": \"$ONCE\"" <<<"$said" || fail 'the panel cannot show the one-time link again'
echo "{\"interface\":\"awg0\",\"token\":\"$ONCE\",\"peek\":true}" | panel_mgr once-fetch | grep -q '"uses": 1' || fail 'a one-time link preview failed'
echo "{\"interface\":\"awg0\",\"token\":\"$ONCE\"}" | panel_mgr once-fetch \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["found"] and "PrivateKey = " in r["config"] and r["uses_left"] == 0, r'
echo "{\"interface\":\"awg0\",\"token\":\"$ONCE\"}" | panel_mgr once-fetch | grep -q '"found": false' || fail 'a used one-time link still works'
echo '{"interface":"awg0","name":"team-03","window":"24h"}' | panel_mgr client-history | grep -q '"bucket": 3600' || fail 'client traffic history failed'
echo '{"interface":"awg0","profile":"stun","i1":{"team-01":"<b 0x000100002112a442><r 12>"}}' | panel_mgr mask-apply >/dev/null
echo '{"interface":"awg0","name":"team-01"}' | "$MGR" download | grep -q 'I1 = <b 0x000100002112a442><r 12>' || fail 'the masking profile did not set I1'
old_port="$(awg show awg0 listen-port)"
old_h1="$(grep '^H1 = ' "$CONF")"
echo '{"interface":"awg0","parts":["port","obfuscation"]}' | panel_mgr rotate | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["ok"] and r["port"] != r["old_port"], r'
new_port="$(awg show awg0 listen-port)"
[[ "$new_port" != "$old_port" ]] || fail 'the port did not change on the interface'
grep -q "^ListenPort = $new_port$" "$CONF" || fail 'the configuration file has the old port'
[[ "$(grep '^H1 = ' "$CONF")" != "$old_h1" ]] || fail 'the obfuscation did not change'
awg show awg0 peers | grep -q . || fail 'clients were lost by the rotation'
echo "{\"interface\":\"awg0\",\"token\":\"$SUB\"}" | panel_mgr sub-fetch | grep -q "Endpoint = 203.0.113.10:$new_port" \
  || fail 'the subscription does not hand out the new port'
sub_key="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print({c["name"]:c["public_key"] for c in json.load(sys.stdin)["clients"]}["team-03"])')"
other_key="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print({c["name"]:c["public_key"] for c in json.load(sys.stdin)["clients"]}["team-01"])')"
echo '{"interface":"awg0","parts":["client_keys"]}' | panel_mgr rotate | grep -q '"clients_rekeyed": \["team-03"\]' || fail 'the subscribed client was not rekeyed'
if awg show awg0 peers | grep -qxF "$sub_key"; then fail 'the old key of the subscribed client still works'; fi
awg show awg0 peers | grep -qxF "$other_key" || fail 'a client without a subscription lost its key'
echo '{"interface":"awg0","days":7,"parts":["port"]}' | panel_mgr rotate-schedule | grep -q '"days": 7' || fail 'rotation schedule not saved'
echo '{"interface":"awg0","days":0}' | panel_mgr rotate-schedule >/dev/null
# 1.17: a preview changes nothing, client-only settings restart nothing, unconfirmed settings go back by themselves.
started(){ systemctl show awg-quick@awg0 -p ActiveEnterTimestampMonotonic --value; }
settings(){ echo "{\"interface\":\"awg0\",$1}" | panel_mgr settings; }
port_now(){ "$MGR" status <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["port"])'; }
before_port="$(port_now)"; before_start="$(started)"
settings '"action":"preview","port":"40112","dns":"9.9.9.9"' \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["restart"] and {c["key"] for c in r["changes"]}=={"port","dns"}, r'
settings '"dns":"9.9.9.9"' | grep -q '"restarted": false' || fail 'a DNS change restarted the server'
[[ "$(port_now)" == "$before_port" && "$(started)" == "$before_start" ]] || fail 'the preview or the DNS change touched the running server'
settings '"port":"40112","trial":true' | grep -q '"trial_until": [1-9]' || fail 'no time to confirm was set'
awg show awg0 listen-port | grep -qx 40112 || fail 'the new port is not in use'
if settings '"dns":"1.1.1.1"' 2>/dev/null; then fail 'a second change was accepted before the first was confirmed'; fi
python3 - <<'PY'
import json, sqlite3
with sqlite3.connect('/var/lib/awg31-panel/state.sqlite3', timeout=15) as db:
    trial = json.loads(db.execute("SELECT value FROM maintenance WHERE key='settings_trial'").fetchone()[0])
    db.execute("UPDATE maintenance SET value=? WHERE key='settings_trial'", (json.dumps(dict(trial, until=1)),))
PY
for _ in $(seq 15); do "$MGR" sample-all </dev/null >/dev/null || :; [[ "$(port_now)" == "$before_port" ]] && break; sleep 2; done
awg show awg0 listen-port | grep -qx "$before_port" || fail 'unconfirmed settings did not go back'
for _ in $(seq 10); do grep -q 'server_settings_reverted' /var/log/awg31-panel/audit.jsonl && break; sleep 1; done
grep -q 'server_settings_reverted' /var/log/awg31-panel/audit.jsonl || fail 'the way back is not in the audit log'
settings '"action":"log"' | python3 -c 'import json,sys; r=json.load(sys.stdin)["log"]; assert [x["source"] for x in r[:2]]==["timeout","panel"], r[:3]'
settings '"dns":"1.1.1.1"' >/dev/null
# A scheduled rotation when the same run has already written to the database (it used to wait for itself).
echo '{"interface":"awg0","days":1,"parts":["port"]}' | panel_mgr rotate-schedule >/dev/null
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/var/lib/awg31-panel/state.sqlite3', timeout=15) as db:
    db.execute("UPDATE config SET value='2020-01-01T00:00:00+00:00' WHERE key IN ('rotated_at','rotate_since')")
    db.execute("UPDATE clients SET quota_period='monthly', quota_month='2020-01' WHERE name='team-01'")
PY
for _ in $(seq 15); do timeout 60 "$MGR" sample-all </dev/null >/dev/null || :; [[ "$(port_now)" != "$before_port" ]] && break; sleep 2; done
[[ "$(port_now)" != "$before_port" ]] || fail 'the scheduled rotation did not run'
echo '{"interface":"awg0","days":0}' | panel_mgr rotate-schedule >/dev/null
python3 - <<'PY'
import sqlite3
with sqlite3.connect('/var/lib/awg31-panel/state.sqlite3', timeout=15) as db:
    db.execute("UPDATE clients SET quota_period='' WHERE name='team-01'")
PY
settings "\"port\":\"$before_port\"" >/dev/null || fail 'the former port was not restored'
# An optional domain in the client configurations instead of the IP (0.19.8).
echo '{"interface":"awg0","endpoint_domain":"vpn.smoke.invalid","use_domain":"on"}' | panel_mgr settings \
  | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["configs_changed"] > 0 and r["domain_warning"] == "unresolved", r'
echo '{"interface":"awg0","name":"team-01"}' | "$MGR" download | grep -q "Endpoint = vpn.smoke.invalid:$new_port\\\\n" \
  || fail 'the configuration does not use the server domain'
echo "{\"interface\":\"awg0\",\"token\":\"$SUB\"}" | panel_mgr sub-fetch | grep -q "Endpoint = vpn.smoke.invalid:$new_port" \
  || fail 'the subscription does not hand out the domain'
echo '{"interface":"awg0","use_domain":"off"}' | panel_mgr settings >/dev/null
echo '{"interface":"awg0","name":"team-01"}' | "$MGR" download | grep -q "Endpoint = 203.0.113.10:$new_port\\\\n" \
  || fail 'switching the domain off did not bring the IP back'
(sleep 2; python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b'x'*200, ('127.0.0.1', $new_port)) for _ in range(3)]") &
echo '{"interface":"awg0","seconds":5}' | panel_mgr probe | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["incoming"] >= 3 and r["sizes"], r'
wait

step 'Client groups and the blocking signal'
echo '{"interface":"awg0","names":["team-01","team-02"],"action":"group","group":"office"}' | panel_mgr client-batch | grep -q '"changed": \["team-01", "team-02"\]' \
  || fail 'the group was not set'
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x.get("group_name") for x in json.load(sys.stdin)["clients"]}; assert c["team-01"]=="office" and c["team-03"]=="", c'
echo '{"interface":"awg0","minutes":15,"rotate":false}' | panel_mgr watch-set | grep -q '"minutes": 15' || fail 'the blocking signal was not saved'
"$MGR" status <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; w=json.load(sys.stdin)["watch"]; assert w["minutes"]==15 and w["rotate"]=="off", w'
"$MGR" sample-all </dev/null | python3 -c 'import json,sys; r=json.load(sys.stdin); assert "watch" in r["servers"]["awg0"], r'

step 'Second server next to the first one'
uplink="$(ip -4 route show default | awk '{print $5; exit}')"
echo "{\"interface\":\"awg1\",\"subnet\":\"10.88.0.0/24\",\"port\":\"51999\",\"mtu\":\"1280\",\"endpoint\":\"203.0.113.10\",\"dns\":\"1.1.1.1\",\"mode\":\"split\",\"uplink\":\"$uplink\"}" | "$MGR" server-create >/dev/null
awg show awg1 >/dev/null || fail 'awg1 is not up'
echo '{"interface":"awg1","name":"second"}' | "$MGR" add | grep -q '10.88.0.' || fail 'client of awg1 has no address from its subnet'
grep -q '^H1 = ' /etc/amnezia/amneziawg/awg1.conf
[[ "$(grep '^H1 = ' /etc/amnezia/amneziawg/awg1.conf)" != "$(grep '^H1 = ' "$CONF")" ]] || fail 'both servers share H1'
"$MGR" servers | grep -q '"awg1"' || fail 'awg1 is not listed'
step 'Move a client between servers; a random subnet for a new server'
moving_key="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print({c["name"]:c["public_key"] for c in json.load(sys.stdin)["clients"]}["team-03"])')"
# 1.15.1: monitoring settings and history move with the client: add one measurement to follow.
link_state(){ python3 - "$1" "$moving_key" "${2:-}" <<'PY'
import hashlib, json, sqlite3, sys
path = '/var/lib/awg31-panel/state.sqlite3' if sys.argv[1] == 'awg0' else f'/var/lib/awg31-panel/servers/{sys.argv[1]}.sqlite3'
db = sqlite3.connect(path, timeout=15)
key = hashlib.sha256(sys.argv[2].encode()).hexdigest()
ip, active, saved = db.execute('SELECT ip,monitor,monitor_saved FROM clients WHERE public_key=?', (sys.argv[2],)).fetchone()
if sys.argv[3]:
    with db:
        db.execute('INSERT OR IGNORE INTO link_series(peer,target) VALUES(?,?)', (key, ip))
        db.execute("INSERT INTO link_points SELECT id,strftime('%s','now')-60,60,1234,56,0,10 FROM link_series WHERE peer=? AND target=?", (key, ip))
print((json.loads(active) or json.loads(saved)).get('interval', 0),
      db.execute('SELECT avg,packets FROM link_view WHERE peer=? AND target=?', (key, ip)).fetchall())
PY
}
link_before="$(link_state awg0 seed)"
echo '{"interface":"awg0","name":"team-03","target":"awg1"}' | panel_mgr client-move | grep -q '"ip": "10.88.0.' || fail 'client-move failed'
link_after="$(link_state awg1)"; echo "monitoring before the move: $link_before, after: $link_after"
[[ "$link_after" == "$link_before" && "$link_after" == *'(12.34, 10)'* ]] || fail 'monitoring did not move with the client'
awg show awg1 peers | grep -qxF "$moving_key" || fail 'the moved client is not on awg1'
if awg show awg0 peers | grep -qxF "$moving_key"; then fail 'the moved client is still on awg0'; fi
echo "{\"interface\":\"awg1\",\"token\":\"$SUB\"}" | panel_mgr sub-fetch | grep -q 'Endpoint = 203.0.113.10:51999' \
  || fail 'the subscription does not follow the moved client'
echo '{"interface":"awg1","name":"team-03","target":"awg0"}' | panel_mgr client-move >/dev/null || fail 'moving back failed'
awg show awg0 peers | grep -qxF "$moving_key" || fail 'the client did not come back to awg0'
# Owners (0.20): devices on two servers, a shared term and a device maximum.
owner="$(echo '{"name":"Smoke owner","expires_at":"2020-01-01","max_devices":2}' | panel_mgr owner-set \
  | python3 -c 'import json,sys; r=json.load(sys.stdin)["owner"]; assert r["blocked"]=="expired", r; print(r["id"])')"
[[ "$(stat -c %a /var/lib/awg31-panel/owners.sqlite3)" == 600 ]] || fail 'the owners database is readable by others'
echo "{\"interface\":\"awg0\",\"name\":\"own-a\",\"owner_id\":\"$owner\"}" | panel_mgr add >/dev/null
echo "{\"interface\":\"awg1\",\"name\":\"own-b\",\"owner_id\":\"$owner\"}" | panel_mgr add >/dev/null
if echo "{\"interface\":\"awg0\",\"name\":\"own-c\",\"owner_id\":\"$owner\"}" | panel_mgr add >/dev/null 2>&1; then
    fail 'the device maximum of an owner was ignored'
fi
own_key="$("$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print({c["name"]:c["public_key"] for c in json.load(sys.stdin)["clients"]}["own-a"])')"
"$MGR" sample-all </dev/null >/dev/null
if awg show awg0 peers | grep -qxF "$own_key"; then fail 'a device of an expired owner still works'; fi
"$MGR" list <<<'{"interface":"awg1"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}["own-b"]; assert not c["enabled"] and c["disabled_reason"]=="owner_expired", c'
echo "{\"id\":\"$owner\",\"expires_at\":\"\"}" | panel_mgr owner-set >/dev/null
awg show awg0 peers | grep -qxF "$own_key" || fail 'the device did not come back when the owner was extended'
panel_mgr owners </dev/null | python3 -c 'import json,sys; o=json.load(sys.stdin)["owners"]; assert o[0]["device_count"]==2 and o[0]["blocked"]=="", o'
echo "{\"id\":\"$owner\"}" | panel_mgr owner-delete >/dev/null
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}["own-a"]; assert c["owner_id"]=="" and c["enabled"], c'
echo '{"interface":"awg0","name":"own-a"}' | "$MGR" delete >/dev/null
# Client groups (1.26): made empty, filled, renamed and deleted by the panel's user.
echo '{"action":"create","name":"Smoke office"}' | panel_mgr group-set >/dev/null || fail 'a group was not created'
echo '{"action":"members","name":"Smoke office","add":[{"interface":"awg0","name":"team-03"}]}' | panel_mgr group-set >/dev/null
echo '{"action":"rename","name":"Smoke office","new_name":"Smoke home"}' | panel_mgr group-set >/dev/null
panel_mgr groups </dev/null | python3 -c 'import json,sys; r=json.load(sys.stdin); assert "Smoke home" in r["groups"] and "Smoke office" not in r["groups"] and [c["name"] for c in r["clients"] if c["group"]=="Smoke home"]==["team-03"], r' \
  || fail 'the group did not keep its client after a rename'
echo '{"action":"delete","name":"Smoke home"}' | panel_mgr group-set >/dev/null
if panel_mgr groups </dev/null | grep -q 'Smoke home'; then fail 'the group was not deleted'; fi
# Clients from another panel (0.21): a wg-easy 14 file and a plain .conf, from the console.
imp_dir="$(mktemp -d)"
imp_priv="$(awg genkey)"; imp_pub="$(printf '%s' "$imp_priv" | awg pubkey)"
papa_priv="$(awg genkey)"; papa_pub="$(printf '%s' "$papa_priv" | awg pubkey)"
cat >"$imp_dir/wg0.json" <<JSON
{"server": {"privateKey": "$(awg genkey)", "publicKey": "x", "address": "10.8.0.1"},
 "clients": {"a": {"name": "Мама", "address": "10.77.10.200", "privateKey": "$imp_priv", "publicKey": "$imp_pub", "enabled": true},
             "b": {"name": "papa", "address": "10.8.0.3", "privateKey": "$papa_priv", "publicKey": "$papa_pub", "enabled": false}}}
JSON
awg31 import --server awg0 --yes "$imp_dir/wg0.json" | grep -q 'Imported 2 clients' || fail 'the wg-easy import failed'
awg show awg0 peers | grep -qxF "$imp_pub" || fail 'the imported client kept no key'
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}; assert c["Mama"]["ip"]=="10.77.10.200" and not c["papa"]["enabled"], c'
printf '[Interface]\nPrivateKey = %s\n### Client laptop\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.9.0.2/32\n' "$(awg genkey)" "$(awg genkey | awg pubkey)" >"$imp_dir/wg0.conf"
awg31 import --server awg0 --yes "$imp_dir/wg0.conf" | grep -q 'Imported 1 clients' || fail 'the .conf import failed'
if awg31 import --server awg0 --yes "$imp_dir/wg0.json" | grep -q 'Imported 2'; then fail 'the same keys were imported twice'; fi
rm -rf "$imp_dir"
for name in Mama papa laptop; do echo "{\"interface\":\"awg0\",\"name\":\"$name\"}" | "$MGR" delete >/dev/null; done
echo "{\"interface\":\"awg2\",\"subnet\":\"\",\"random_subnet\":true,\"port\":\"51998\",\"mtu\":\"1280\",\"endpoint\":\"203.0.113.10\",\"dns\":\"1.1.1.1\",\"mode\":\"split\",\"uplink\":\"$uplink\"}" \
  | panel_mgr server-create >/dev/null || fail 'a server with a random subnet was not created'
"$MGR" servers | python3 -c 'import json,sys,re; s={x["interface"]:x for x in json.load(sys.stdin)["servers"]}; assert re.fullmatch(r"10\.[0-9]+\.[0-9]+\.0/24", s["awg2"]["subnet"]) and s["awg2"]["subnet"] != "10.77.10.0/24", s'
echo '{"interface":"awg2","confirm":"awg2"}' | "$MGR" server-delete >/dev/null
echo '{"interface":"awg1","confirm":"awg1"}' | "$MGR" server-delete >/dev/null
if ip link show awg1 >/dev/null 2>&1; then fail 'awg1 still exists after deletion'; fi
awg show awg0 >/dev/null || fail 'deleting awg1 hurt awg0'

step 'Change the panel port'
awg31 port 18081
panel 18081 || fail 'panel does not answer on the new port'

step 'Two-factor sign-in and its console reset'
python3 - <<'PY'
import base64, hashlib, hmac, json, os, subprocess, time, urllib.parse, urllib.request
password = open('/root/awg31-initial-password.txt').read().strip()
secret = base64.b32encode(os.urandom(20)).decode()
def code(shift=0):
    step = int(time.time() // 30) + shift
    digest = hmac.new(base64.b32decode(secret), step.to_bytes(8, 'big'), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f'{(int.from_bytes(digest[offset:offset+4], "big") & 0x7fffffff) % 1000000:06d}'
def manager(op, payload):
    return subprocess.run(['/usr/local/sbin/awg31mgr', op], input=json.dumps(payload), text=True, capture_output=True)
assert manager('totp-enable', {'password': 'wrong-password-1', 'secret': secret, 'code': code()}).returncode != 0
assert manager('totp-enable', {'password': password, 'secret': secret, 'code': '000000'}).returncode != 0
assert manager('totp-enable', {'password': password, 'secret': secret, 'code': code()}).returncode == 0
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs): return None
def signed_in(**fields):
    opener = urllib.request.build_opener(Stay)
    try:
        opener.open('http://127.0.0.1:18081/login', urllib.parse.urlencode({'password': password, **fields}).encode(), timeout=30)
        return False                     # 200 = the form again
    except urllib.error.HTTPError as reply:
        return reply.code == 303
assert 'name="code"' in urllib.request.urlopen('http://127.0.0.1:18081/login', timeout=30).read().decode()
assert not signed_in(), 'password alone must not be enough'
assert signed_in(code=code(1)), 'password and code must work'
subprocess.run(['awg31', 'totp-off'], check=True)
assert signed_in(), 'console reset must bring back password-only sign-in'
print('two-factor checks passed')
PY

step 'Backup and verification'
name="$("$MGR" backup-create | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
awg31 restore-check "$name" | tee /tmp/holds; grep -q 'awg0: [1-9][0-9]* clients' /tmp/holds || fail 'the contents of the backup are not shown'
echo "{\"name\":\"$name\"}" | "$MGR" backup-check >/dev/null
echo '{"interface":"awg0","name":"afterbackup"}' | "$MGR" add >/dev/null
echo "{\"name\":\"$name\"}" | "$MGR" backup-report | python3 -c 'import json,sys; r=json.load(sys.stdin); s=r["servers"][0]; assert r["known"] and s["gone"]==["afterbackup"] and not (s["back"] or s["changed"] or s["server"] or r["missing"] or r["newer"]) and r["version"], r' || fail 'the difference between the backup and the server is wrong'
echo '{"interface":"awg0","name":"afterbackup"}' | "$MGR" delete >/dev/null

step 'Encrypted backup, restore from it'
AWG31_BACKUP_PASSPHRASE='smoke test passphrase 2026' awg31 backup-encryption on
sealed="$("$MGR" backup-create | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
[[ "$sealed" == *.tar.gz.gpg ]] || fail "backup is not encrypted: $sealed"
if [[ -e "/var/backups/awg31-panel/full/${sealed%.gpg}" ]]; then fail 'a plain copy of the encrypted backup was left'; fi
if grep -aq 'manifest.json' "/var/backups/awg31-panel/full/$sealed"; then fail 'archive content is readable without the passphrase'; fi
gpg --batch --quiet --pinentry-mode loopback --passphrase 'smoke test passphrase 2026' -d "/var/backups/awg31-panel/full/$sealed" | tar tz | grep -qx manifest.json \
  || fail 'stock gpg cannot open the backup'
awg31 restore-check "$sealed"
key_before="$(grep '^PrivateKey' "$CONF")"
echo '{"interface":"awg0","name":"smoke"}' | "$MGR" delete >/dev/null
echo '{"interface":"awg0","name":"after-backup"}' | "$MGR" add >/dev/null
python3 /usr/local/libexec/awg31/scripts/restore-backup.py --apply "$sealed"
for _ in $(seq 1 30); do panel 18081 2>/dev/null && break; sleep 1; done
panel 18081 || fail 'panel is down after the restore'
awg show awg0 >/dev/null || fail 'awg0 is down after the restore'
clients="$("$MGR" list <<<'{"interface":"awg0"}')"
grep -q '"smoke"' <<<"$clients" || fail 'the restore did not bring back a deleted client'
if grep -q '"after-backup"' <<<"$clients"; then fail 'the restore kept a client created after the backup'; fi
[[ "$(grep '^PrivateKey' "$CONF")" == "$key_before" ]] || fail 'server key changed by the restore'
awg show awg0 | grep -c '^peer' | grep -qx 5 || fail 'peers of the running interface do not match the restored state'
mv /etc/awg31-panel/backup-passphrase /root/passphrase.keep
echo 'a wrong passphrase 123456' >/etc/awg31-panel/backup-passphrase
if awg31 restore-check "$sealed" 2>/dev/null; then fail 'a wrong passphrase opened the backup'; fi
mv -f /root/passphrase.keep /etc/awg31-panel/backup-passphrase

step 'A forged backup brings no commands (1.22.1)'
python3 "$ROOT/tests/smoke/forged_backup.py" "$sealed" || fail 'a command from a backup reached the server'
for _ in $(seq 1 30); do panel 18081 2>/dev/null && break; sleep 1; done
panel 18081 || fail 'panel is down after the restore of a forged backup'

step 'A backup file uploaded from a computer joins the copies (0.47)'
cp "/var/backups/awg31-panel/full/$sealed" /root/awg31-upload-test.bin
python3 -c 'import base64,json; print(json.dumps({"name": "from my laptop.tar.gz.gpg", "content": base64.b64encode(open("/root/awg31-upload-test.bin","rb").read()).decode()}))' \
  | "$MGR" backup-import > /tmp/awg31-import.json || fail 'the uploaded backup was refused'
imported="$(python3 -c 'import json; print(json.load(open("/tmp/awg31-import.json"))["name"])')"
[[ "$imported" == awg31-*.tar.gz.gpg && "$imported" != "$sealed" ]] || fail "unexpected name of the uploaded backup: $imported"
[[ "${imported:6:11}" == "${sealed:6:11}" ]] || fail 'the uploaded backup is not named by its creation time'
awg31 restore-check "$imported"
if printf '{"name":"junk.tar.gz","content":"%s"}' "$(printf 'not a backup at all' | base64)" | "$MGR" backup-import >/dev/null 2>&1; then
    fail 'a file that is not a backup was accepted'
fi
rm -f -- "/var/backups/awg31-panel/full/$imported" /root/awg31-upload-test.bin /tmp/awg31-import.json

step 'New backup passphrase re-encrypts the existing archives'
AWG31_BACKUP_PASSPHRASE='smoke NEW passphrase 2027' awg31 backup-encryption change
opens(){ gpg --batch --quiet --pinentry-mode loopback --passphrase "$1" -d "/var/backups/awg31-panel/full/$sealed" 2>/dev/null | tar tz 2>/dev/null | grep -qx manifest.json; }
opens 'smoke NEW passphrase 2027' || fail 'the archive does not open with the new passphrase'
if opens 'smoke test passphrase 2026'; then fail 'the archive still opens with the old passphrase'; fi
awg31 restore-check "$sealed"
if compgen -G '/var/backups/awg31-panel/full/*.new' >/dev/null || compgen -G '/etc/awg31-panel/*.new' >/dev/null; then fail 'temporary files left after the passphrase change'; fi

step 'Lasting changes from the panel ask for the panel password'
cat >/tmp/awg31-panel-call.py <<'PY'
import json, sys
sys.path.insert(0, '/opt/awg31-panel')
import awg31client
code, out, err = awg31client.call(sys.argv[1], sys.argv[2], 120)
print(code, (out or err).strip()[:200])
PY
chmod 644 /tmp/awg31-panel-call.py
panel_call(){ runuser -u awgpanel -- /opt/awg31-panel/.venv/bin/python3 /tmp/awg31-panel-call.py "$1" "$2"; }
panel_password="$(cat /root/awg31-initial-password.txt)"
# shellcheck disable=SC2089,SC2090  # each item is "operation json", split below
for request in 'backup-encryption-set {"enabled": false}' 'backup-encryption-set {"off": true, "password": "wrong-password-0"}' \
               'backup-encryption-change {"passphrase": "smoke third passphrase 2028"}' 'telegram-disconnect {}' \
               'telegram-connect {"token": "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}'; do
    panel_call "${request%% *}" "${request#* }" | grep -q 'Incorrect panel password' || fail "the panel ran without its password: $request"
done
[[ -f /etc/awg31-panel/backup-passphrase ]] || fail 'encryption was switched off without the panel password'
# The same through sudo (the fallback path): SUDO_USER names the panel.
# The command fails on purpose: keep its output first, pipefail would count the failure.
sudo_reply="$(echo '{"off": true}' | runuser -u awgpanel -- sudo -n "$MGR" backup-encryption-set 2>&1 || :)"
grep -q 'Incorrect panel password' <<<"$sudo_reply" || fail "the sudo path ran without the panel password: $sudo_reply"
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"passphrase": "smoke NEW passphrase 2027", "password": os.environ["PW"]}))')"
panel_call backup-encryption-change "$reply" | grep -q '^0 ' || fail 'the panel cannot change the passphrase with its password'
opens 'smoke NEW passphrase 2027' || fail 'the archive does not open after the change from the panel'

# 1.25: a key instead of the passphrase, all of it as the panel asks for it.
FULL=/var/backups/awg31-panel/full
rm -rf /root/full.keep; cp -a "$FULL" /root/full.keep; cp -a /etc/awg31-panel/backup-passphrase /root/passphrase.keep
cat >/tmp/awg31-key-call.py <<'PY'
import json, sys
sys.path.insert(0, '/opt/awg31-panel')
import awg31client
data = json.load(sys.stdin)
code, out, err = awg31client.call(sys.argv[1], json.dumps(data), 120)
print(out if code == 0 else 'REFUSED ' + err)
PY
chmod 644 /tmp/awg31-key-call.py
key_call(){ # key_call OP [FIELD VALUE]...
    PW="$panel_password" python3 -c 'import json,os,sys; a=sys.argv[1:]; print(json.dumps({"password": os.environ["PW"], **dict(zip(a[::2],a[1::2]))}))' "${@:2}" \
        | runuser -u awgpanel -- /opt/awg31-panel/.venv/bin/python3 /tmp/awg31-key-call.py "$1"
}
field(){ python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
made="$(key_call backup-key-new)"
private="$(field private <<<"$made")"; key_id="$(field key <<<"$made")"
[[ -f /etc/awg31-panel/backup-passphrase ]] || fail 'a new key changed something before it was turned on'
key_call backup-key-use key 'not a key' | grep -q REFUSED || fail 'a wrong key file was accepted'
key_call backup-key-use key "$private" | grep -q '"reencrypted"' || fail 'the key was not turned on'
[[ ! -e /etc/awg31-panel/backup-passphrase ]] || fail 'the passphrase stayed on the server'
echo '{"interface":"awg0","name":"by-key"}' | "$MGR" add >/dev/null
by_key="$("$MGR" backup-create | field name)"
if awg31 restore-check "$by_key" 2>/tmp/key-error; then fail 'the server opened a backup sealed with a key'; fi
grep -q "awg31-backup-key-$key_id.asc" /tmp/key-error || fail 'the refusal does not name the key'
awg31 backup-verify "$by_key" || fail 'a fresh sealed backup does not pass the check'
if grep -rlqs -- 'PRIVATE KEY BLOCK' /etc/awg31-panel /var/backups/awg31-panel /var/lib/awg31-panel /var/log/awg31-panel /run/awg31* 2>/dev/null; then fail 'the private key stayed on the server'; fi
(umask 077; printf '%s\n' "$private" > /root/key.asc)
mkdir -m 700 /root/gpg-key; gpg --homedir /root/gpg-key --batch --quiet --import /root/key.asc
gpg --homedir /root/gpg-key --batch --quiet -d "$FULL/$by_key" | tar tz | grep -qx manifest.json || fail 'stock gpg does not open the backup with the key'
gpgconf --homedir /root/gpg-key --kill all; rm -rf /root/gpg-key
awg31 restore-check "$by_key" --key /root/key.asc || fail 'restore-check does not take the key'
echo '{"interface":"awg0","name":"by-key"}' | "$MGR" delete >/dev/null
key_call backup-restore name "$by_key" key "$private" | grep -q '"scheduled"' || fail 'the restore with a key did not start'
for _ in $(seq 1 60); do "$MGR" list <<<'{"interface":"awg0"}' 2>/dev/null | grep -q '"by-key"' && break; sleep 1; done
"$MGR" list <<<'{"interface":"awg0"}' | grep -q '"by-key"' || fail 'the restore with a key brought nothing back'
for _ in $(seq 1 30); do panel 18081 2>/dev/null && systemctl is-active --quiet awg31-panel.service && break; sleep 1; done
sleep 3
if compgen -G '/run/awg31-*key-*' >/dev/null; then fail 'the key was left in /run'; fi
echo '{"interface":"awg0","name":"by-key"}' | "$MGR" delete >/dev/null
printf '%s' 'smoke NEW passphrase 2027' > /tmp/phrase; AWG31_BACKUP_PASSPHRASE="$(cat /tmp/phrase)" awg31 backup-encryption on >/dev/null; rm -f /tmp/phrase
[[ ! -e /etc/awg31-panel/backup-recipient.asc ]] || fail 'the key stayed on after the return to a passphrase'
rm -rf -- "$FULL"; mv /root/full.keep "$FULL"; rm -f /root/key.asc /root/passphrase.keep /tmp/awg31-key-call.py /tmp/key-error
# 0.24: accounts. A viewer is created with the administrator's password, cannot pass a panel-password check
# with its own, and the audit log names who acted.
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"create": True, "name": "smoke-viewer", "role": "viewer", "new_password": "viewer-password-1", "actor": "admin", "password": os.environ["PW"], "_actor": "admin"}))')"
panel_call account-set "$reply" | grep -q '^0 ' || fail 'the panel cannot create an account'
python3 -c 'import json; a=json.load(open("/etc/awg31-panel/auth.json")); assert a["users"]["smoke-viewer"]["role"]=="viewer"' || fail 'the account was not stored'
grep '"account_created"' /var/log/awg31-panel/audit.jsonl | tail -n1 | grep -q '"actor": "admin"' || fail 'the audit log does not name the account'
panel_call backup-encryption-change '{"passphrase": "smoke viewer passphrase 2029", "password": "viewer-password-1", "_actor": "smoke-viewer"}' \
  | grep -q 'Incorrect panel password' || fail 'a viewer passed the panel-password check'
panel_call session-save '{"sessions": [{"hash": "'"$(printf 'a%.0s' {1..64})"'", "account": "admin", "addr": "198.51.100.9", "agent": "smoke", "created": 1, "seen": 2}]}' \
  | grep -q '^0 ' || fail 'the panel cannot save its session list'
[[ "$(stat -c '%U:%G %a' /etc/awg31-panel/sessions.json)" == 'root:awgpanel 640' ]] || fail 'the session list has wrong owner or mode'
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"name": "smoke-viewer", "actor": "admin", "password": os.environ["PW"]}))')"
panel_call account-delete "$reply" | grep -q '^0 ' || fail 'the panel cannot delete an account'
# 0.25: a passkey (the panel verifies the WebAuthn data; the helper stores it after the password).
passkey_id="$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode())')"
reply="$(PW="$panel_password" ID="$passkey_id" python3 -c 'import json,os; print(json.dumps({"password": os.environ["PW"], "credential": {"id": os.environ["ID"], "key": "A"*77, "alg": -7, "count": 0, "name": "smoke"}}))')"
panel_call passkey-add "$reply" | grep -q '^0 ' || fail 'the panel cannot store a passkey'
panel_call passkey-add '{"password": "wrong-password-0", "credential": {"id": "'"$passkey_id"'x", "key": "'"$(printf 'A%.0s' {1..77})"'", "alg": -7, "count": 0}}' \
  | grep -q 'Incorrect password' || fail 'a passkey was stored without the password'
panel_call passkey-used '{"id": "'"$passkey_id"'", "count": 3}' | grep -q '^0 ' || fail 'the passkey counter was not stored'
panel_call passkey-delete '{"id": "'"$passkey_id"'"}' | grep -q '^0 ' || fail 'the panel cannot delete a passkey'
# 1.22: the same passkey instead of the password for one action, checked on the root side.
PW="$panel_password" python3 "$ROOT/tests/smoke/passkey_confirm.py" || fail 'a passkey does not confirm an action'
[[ -f /opt/awg31-panel/awg31webauthn.py ]] || fail 'the passkey module is not installed'
for lang in ru en controller-errors; do
    runuser -u awgpanel -- python3 -c 'import json,sys; assert json.load(open(sys.argv[1], encoding="utf-8"))' "/opt/awg31-panel/locales/$lang.json" \
        || fail "the panel cannot read its $lang texts"
done
# 1.0.3: the pages and routes of the panel are in webparts/, run by web.py.
[[ -f /opt/awg31-panel/webparts/routing.py && -f /opt/awg31-panel/webparts/maintenance.py ]] || fail 'the parts of web.py are not installed'
# 1.27.1: so are those of the controller and of the root-only tools.
[[ "$(find /usr/local/libexec/awg31/ctl /usr/local/libexec/awg31/admin -name '*.py' -printf '%U:%m %f\n' | sort)" == "$(find "$ROOT/src/ctl" "$ROOT/src/admin" -name '*.py' -printf '0:644 %f\n' | sort)" ]] \
  || { ls -laR /usr/local/libexec/awg31/ctl /usr/local/libexec/awg31/admin; fail 'the parts of awg31ctl and awg31admin.py are not installed'; }

step '0.27: backup check, databases, metrics'
panel_call backup-create '{}' | grep -q '^0 ' || fail 'the panel cannot make a backup'
panel_call backup-verify '{}' | grep -q '"ok": true' || fail 'the newest backup does not pass its check'
[[ -f /var/backups/awg31-panel/verify.json ]] || fail 'the backup check left no record'
grep '"backup_verified"' /var/log/awg31-panel/audit.jsonl | grep -q . || fail 'the backup check is not audited'
panel_call db-status '{}' | grep -q '"name": "awg0"' || fail 'database status is missing'
panel_call db-vacuum '{}' | grep -q '^0 {"ok": true' || fail 'databases were not compacted'
python3 -c 'import sqlite3; v=sqlite3.connect("/var/lib/awg31-panel/state.sqlite3").execute("SELECT value FROM maintenance WHERE key=?", ("vacuumed_at",)).fetchone(); assert v and v[0].isdigit()' || fail 'compaction time not stored'
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"enabled": True, "per_client": True, "password": os.environ["PW"], "_actor": "admin"}))')"
metrics_token="$(panel_call metrics-set "$reply" | sed 's/^0 //' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
[[ -n "$metrics_token" ]] || fail 'no metrics token'
[[ "$(stat -c '%U:%G %a' /etc/awg31-panel/metrics.json)" == 'root:awgpanel 640' ]] || fail 'metrics settings have wrong owner or mode'
# A URL-safe token can begin with a dash. Compare as data and verify the digest as well.
python3 -c 'import hashlib, json, pathlib, sys
token = sys.stdin.buffer.readline().rstrip(b"\n")
raw = pathlib.Path("/etc/awg31-panel/metrics.json").read_bytes()
assert token and token not in raw and json.loads(raw)["token_hash"] == hashlib.sha256(token).hexdigest()
' <<<"$metrics_token" || fail 'metrics token storage check failed'
[[ "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18081/metrics)" == 401 ]] || fail 'metrics answer without a token'
curl --noproxy '*' -fsS -H "Authorization: Bearer $metrics_token" http://127.0.0.1:18081/metrics >/tmp/awg31-metrics || fail 'metrics do not answer'
grep -q '^awg31_server_up{server="awg0"} 1$' /tmp/awg31-metrics || fail 'awg0 is not up in the metrics'
grep -q '^awg31_client_enabled{server="awg0",client=' /tmp/awg31-metrics || fail 'no per-client metrics'
grep -q '^awg31_backup_verify_ok 1$' /tmp/awg31-metrics || fail 'the backup check is not in the metrics'
if grep -q 'PrivateKey' /tmp/awg31-metrics; then fail 'a key leaked into the metrics'; fi
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"enabled": False, "password": os.environ["PW"], "_actor": "admin"}))')"
panel_call metrics-set "$reply" | grep -q '^0 ' || fail 'metrics cannot be turned off'
[[ "$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $metrics_token" http://127.0.0.1:18081/metrics)" == 404 ]] || fail 'metrics still answer when off'

step '2.0: what this server tells a management panel'
openssl req -x509 -newkey rsa:2048 -nodes -days 60 -keyout /tmp/node-key.pem -out /tmp/node-ca.pem -subj '/CN=Smoke CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout /tmp/node-site.key -out /tmp/node-site.csr -subj '/CN=node.example.org' >/dev/null 2>&1
openssl x509 -req -in /tmp/node-site.csr -CA /tmp/node-ca.pem -CAkey /tmp/node-key.pem -CAcreateserial -days 60 -out /tmp/node-site.pem >/dev/null 2>&1
printf '# AWG31 managed virtual host\nserver {\n    listen 8443 ssl;\n    server_name node.example.org;\n    ssl_certificate /tmp/node-site.pem;\n    location = /login {\n    }\n}\n' > /tmp/node-site.conf
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"enabled": True, "address": "203.0.113.77", "password": os.environ["PW"]}))')"
echo '{"enabled": true, "address": "203.0.113.77", "password": "wrong-password-0"}' | { AWG31_NGINX_SITE=/tmp/node-site.conf "$MGR" node-access-set 2>&1 || :; } | grep -q 'Incorrect' || fail 'a node key was made without the password'
node_token="$(AWG31_NGINX_SITE=/tmp/node-site.conf "$MGR" node-access-set <<<"$reply" | python3 -c 'import base64,json,sys; k=json.load(sys.stdin)["key"].split(":",1)[1]; d=json.loads(base64.urlsafe_b64decode(k+"="*(-len(k)%4))); assert (d["h"],d["p"])==("node.example.org",8443); print(d["t"])')"
[[ "$(stat -c '%U:%G %a' /etc/awg31-panel/node-access.json)" == 'root:awgpanel 640' ]] || fail 'the access of the management panel has wrong owner or mode'
node_ask(){ curl --noproxy '*' -s -o /tmp/node-says -w '%{http_code}' -H "Authorization: Bearer $1" -H "X-Real-IP: $2" http://127.0.0.1:18081/node/v1/status; }
[[ "$(node_ask wrong 203.0.113.77)" == 401 && "$(node_ask "$node_token" 203.0.113.78)" == 403 ]] || fail 'the node answers a wrong key or address'
[[ "$(node_ask "$node_token" 203.0.113.77)" == 200 ]] || { cat /tmp/node-says; journalctl -u awg31-panel -n 20 --no-pager; fail 'the node does not answer the management panel'; }
PYTHONDONTWRITEBYTECODE=1 python3 -c 'import json,sys; sys.path.insert(0,"/usr/local/libexec/awg31"); import awg31nodes as n; raw=open("/tmp/node-says").read(); d=n.clean(json.loads(raw)); print({**d,"clients":len(d["clients"]),"events":len(d["events"])}); assert d["servers"][0]["running"] and any(c["name"]=="ci-client" and c["ip"] for c in d["clients"]) and d["events"] and len(d["node"])==24 and "PrivateKey" not in raw' || fail 'the answer of the node is not complete'
PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"enabled": False, "password": os.environ["PW"]}))' | "$MGR" node-access-set >/dev/null || fail 'the key cannot be revoked'
[[ "$(node_ask "$node_token" 203.0.113.77)" == 404 && ! -e /etc/awg31-panel/node-access.json ]] || fail 'the node answers after the key was revoked'
rm -f /tmp/node-*

step '0.28: access schedule'
# A window on another weekday (in UTC) is closed now: the sampler switches the client off, removing the schedule brings it back.
other_day="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc).weekday()+3)%7)')"
echo "{\"interface\":\"awg0\",\"name\":\"ci-client\",\"schedule\":{\"days\":[$other_day],\"from\":\"08:00\",\"to\":\"09:00\",\"tz\":\"Europe/Moscow\"}}" \
  | "$MGR" client-policy >/dev/null || fail 'a schedule was not accepted'
"$MGR" sample-all </dev/null >/dev/null
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}["ci-client"]; assert not c["enabled"] and c["disabled_reason"]=="schedule", c' \
  || fail 'the client was not switched off outside its schedule'
echo '{"interface":"awg0","name":"ci-client","schedule":""}' | "$MGR" client-policy >/dev/null
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}["ci-client"]; assert c["enabled"] and not c["schedule"], c' \
  || fail 'the client did not come back when the schedule was removed'
echo '{"interface":"awg0","name":"ci-client","schedule":{"days":[1],"from":"08:00","to":"09:00","tz":"Mars/Base"}}' | "$MGR" client-policy >/dev/null 2>&1 \
  && fail 'an unknown time zone was accepted'

step '0.30: own routing of a client'
# The real country list comes from RIPEstat (or ipdeny); the route count fits the limit; local networks,
# the server's own address and the client's network stay out of the tunnel; clearing restores the full tunnel.
# The exact list first (no limit), then 2000 routes with a company's networks (Yandex, AS13238) kept exact.
reply="$(echo '{"interface":"awg0","name":"ci-client","routing":{"mode":"except","lan":true,"countries":"ru","limit":0}}' | "$MGR" client-routing)" \
  || fail 'the exact routing was not accepted'
python3 -c 'import json,sys; i=json.load(sys.stdin)["info"]; print("RU exact:", i["count"], "routes"); assert i["count"] > 10000 and i["accuracy"] == 100, i' <<<"$reply" \
  || fail "the exact list is wrong: $reply"
reply="$(echo '{"interface":"awg0","name":"ci-client","routing":{"mode":"except","lan":true,"countries":"ru","asns":"AS13238","networks":"203.0.113.0/24","domains":"example.com","limit":2000}}' \
  | "$MGR" client-routing)" || fail 'the routing was not accepted'
python3 -c 'import json,sys; r=json.load(sys.stdin); i=r["info"]; print("RU in 2000:", i["count"], "routes,", i["accuracy"], "% of the country, lists", i["geo"]); assert 30 < i["count"] <= 1960 and i["geo"].get("ru") and i["geo"].get("as13238") and not i["missing"], r' <<<"$reply" \
  || fail "the routing result is wrong: $reply"
[[ "$(stat -c '%a' /var/lib/awg31-panel/geo/ru.json)" == 644 ]] || fail 'the country list has unexpected permissions'
endpoint="$("$MGR" status <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["endpoint"])')"
"$MGR" download <<<'{"interface":"awg0","name":"ci-client"}' | ENDPOINT="$endpoint" python3 -c '
import ipaddress,json,os,sys
config=json.load(sys.stdin)["config"]
line=[l for l in config.splitlines() if l.startswith("AllowedIPs = ")][0]
nets=[ipaddress.ip_network(x.strip()) for x in line[13:].split(",") if ":" not in x]
inside=lambda a: any(ipaddress.ip_address(a) in n for n in nets)
assert not inside("192.168.1.1") and not inside("203.0.113.5") and inside("8.8.8.8") and not inside("77.88.8.8"), line[:300]
print("Yandex 77.88.8.8 direct:", not inside("77.88.8.8"), "/ VK 87.240.190.67 direct:", not inside("87.240.190.67"))
try: assert not inside(os.environ["ENDPOINT"]), "the endpoint is in the tunnel"
except ValueError: pass
print("AllowedIPs entries:", len(nets))' || fail 'the AllowedIPs of the routed client are wrong'
"$MGR" routes-refresh </dev/null | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["ok"] and not r.get("skipped"), r' || fail 'the routing refresh failed'
echo '{"interface":"awg0","name":"ci-client","routing":{}}' | "$MGR" client-routing >/dev/null
"$MGR" download <<<'{"interface":"awg0","name":"ci-client"}' | grep -q 'AllowedIPs = 0.0.0.0/0' || fail 'clearing the routing did not restore the full tunnel'

step 'Backups are uploaded over SFTP'
if systemctl is-active --quiet ssh || systemctl is-active --quiet sshd; then
    id awgbackup >/dev/null 2>&1 || useradd -m -s /bin/bash awgbackup
    install -d -o awgbackup -g awgbackup -m 700 /home/awgbackup/.ssh /home/awgbackup/in
    AWG31_UNATTENDED=1 AWG31_REMOTE_HOST=127.0.0.1 AWG31_REMOTE_PORT=22 AWG31_REMOTE_USER=awgbackup AWG31_REMOTE_PATH=/home/awgbackup/in \
        awg31 backup-remote sftp </dev/null && fail 'the upload worked before the key was authorised' || :
    install -o awgbackup -g awgbackup -m 600 /etc/awg31-panel/backup-remote.key.pub /home/awgbackup/.ssh/authorized_keys
    restorecon -R /home/awgbackup 2>/dev/null || :
    awg31 backup-remote test
    [[ -f /home/awgbackup/in/awg31-connection-test.txt ]] || fail 'the SFTP test file did not arrive'
    reply="$("$MGR" backup-create)"
    sent="$(python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["uploaded"] is True, r; print(r["name"])' <<<"$reply")"
    cmp "/var/backups/awg31-panel/full/$sent" "/home/awgbackup/in/$sent" || fail 'the uploaded archive differs from the local one'
    grep -q "backup_uploaded.*$sent" /var/log/awg31-panel/audit.jsonl || fail 'the upload is not in the audit log'
    [[ "$(stat -c '%U %a' /etc/awg31-panel/backup-remote.key)" == 'root 600' ]] || fail 'the SFTP key is readable by others'
    if runuser -u awgpanel -- cat /etc/awg31-panel/backup-remote.json >/dev/null 2>&1; then fail 'the panel user can read the storage settings'; fi
    # A storage that stops accepting files must not break the backup itself.
    rm -f /home/awgbackup/.ssh/authorized_keys
    "$MGR" backup-create | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["ok"] and r["uploaded"] is False and r["upload_error"], r'
    grep -q 'backup_upload_failed' /var/log/awg31-panel/audit.jsonl || fail 'the failed upload is not in the audit log'
    awg31 backup-remote off
    userdel -r awgbackup >/dev/null 2>&1 || :
else
    [[ "${CI:-}" != true ]] || fail 'no SSH server: the SFTP upload was not checked'
    echo 'SKIPPED: no SSH server on this machine'
fi

step 'Backups are uploaded to S3-compatible storage'
# versitygw: an S3 gateway in one binary that checks SigV4 signatures and keeps
# objects as plain files (MinIO no longer publishes binaries or images).
s3_ok=0
# The GitHub API limits anonymous requests from shared addresses, so it is only the first try;
# the release page redirect (no such limit) gives the version for the usual asset names.
s3_url="$( { curl -fsSL --retry 2 ${GITHUB_TOKEN:+-H "Authorization: Bearer $GITHUB_TOKEN"} \
             https://api.github.com/repos/versity/versitygw/releases/latest 2>/dev/null || :; } \
          | grep -oiE '"browser_download_url": *"[^"]*linux[^"]*(x86_64|amd64)[^"]*\.tar\.gz"' | head -n1 | sed -E 's/.*"(https[^"]+)"$/\1/' || :)"
if [[ -z "$s3_url" ]]; then
    s3_tag="$(curl -fsSI --retry 3 https://github.com/versity/versitygw/releases/latest 2>/dev/null | tr -d '\r' \
              | sed -nE 's#^[Ll]ocation: .*/tag/(v?[0-9][0-9.]*)$#\1#p' | tail -n1 || :)"
    for name in "versitygw_${s3_tag}_Linux_x86_64.tar.gz" "versitygw_${s3_tag#v}_Linux_x86_64.tar.gz" \
                "versitygw_${s3_tag}_linux_amd64.tar.gz" "versitygw_${s3_tag#v}_linux_amd64.tar.gz"; do
        [[ -n "$s3_tag" ]] || break
        candidate="https://github.com/versity/versitygw/releases/download/$s3_tag/$name"
        if curl -fsSIL --retry 2 -o /dev/null "$candidate"; then s3_url="$candidate"; break; fi
    done
fi
echo "S3 test server: ${s3_url:-not found}"
if [[ -n "$s3_url" ]] && rm -rf /tmp/awg31-s3gw && mkdir -p /tmp/awg31-s3gw/data && curl -fsSL --retry 3 --max-time 180 "$s3_url" | tar xz -C /tmp/awg31-s3gw; then
    s3_bin="$(find /tmp/awg31-s3gw -type f -name versitygw | head -n1)"
    if [[ -n "$s3_bin" ]]; then
        chmod 755 "$s3_bin"
        "$s3_bin" --version || :
        nohup "$s3_bin" --access smokeaccess --secret smokesecret123 --port 127.0.0.1:19000 posix /tmp/awg31-s3gw/data >/tmp/awg31-s3gw.log 2>&1 &
        s3_pid=$!
        for _ in $(seq 1 30); do
            curl --noproxy '*' -s -o /dev/null http://127.0.0.1:19000/ && s3_ok=1 && break
            sleep 1
        done
        [[ $s3_ok == 1 ]] || { tail -n 20 /tmp/awg31-s3gw.log; kill "$s3_pid" 2>/dev/null || :; }
    fi
fi
if [[ $s3_ok == 1 ]]; then
    # Create the bucket through the S3 API, signed by the console's own SigV4 code.
    python3 - <<'PY' || fail 'cannot create the test bucket'
import hashlib, importlib.util, urllib.request
from datetime import datetime, timezone
from importlib.machinery import SourceFileLoader
loader = SourceFileLoader('admin', '/usr/local/sbin/awg31admin.py')
admin = importlib.util.module_from_spec(importlib.util.spec_from_loader('admin', loader)); loader.exec_module(admin)
host, date, empty = '127.0.0.1:19000', datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'), hashlib.sha256(b'').hexdigest()
headers = {'Host': host, 'x-amz-content-sha256': empty, 'x-amz-date': date}
headers['Authorization'] = admin.s3_authorization('PUT', host, '/awg31-smoke', headers, empty, 'us-east-1', 'smokeaccess', 'smokesecret123', date)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
opener.open(urllib.request.Request('http://' + host + '/awg31-smoke', data=b'', method='PUT', headers=headers), timeout=20).read()
PY
    s3_setup(){ AWG31_UNATTENDED=1 AWG31_REMOTE_ENDPOINT=http://127.0.0.1:19000 AWG31_REMOTE_REGION=us-east-1 AWG31_REMOTE_BUCKET=awg31-smoke \
        AWG31_REMOTE_PREFIX=vpn/ AWG31_REMOTE_ACCESS_KEY=smokeaccess AWG31_REMOTE_SECRET_KEY="$1" awg31 backup-remote s3 </dev/null; }
    if s3_setup 'a-wrong-secret-key'; then fail 'the S3 server accepted a wrong secret key: the signature is not really checked'; fi
    s3_setup smokesecret123 || fail 'the S3 server refused a correctly signed upload'
    awg31 backup-remote status | grep -q 's3://awg31-smoke/vpn/' || fail 'status does not show the storage'
    if awg31 backup-remote status | grep -q smokesecret123; then fail 'status prints the secret key'; fi
    sent="$("$MGR" backup-create | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["uploaded"] is True, r; print(r["name"])')"
    cmp "/var/backups/awg31-panel/full/$sent" "/tmp/awg31-s3gw/data/awg31-smoke/vpn/$sent" || fail 'the object in the bucket differs from the local backup'
    awg31 backup-remote off
    kill "$s3_pid" 2>/dev/null || :
    rm -rf /tmp/awg31-s3gw
else
    [[ "${CI:-}" != true ]] || fail 'no S3 test server could be started: the S3 upload was not checked'
    echo 'SKIPPED: no S3 test server on this machine'
fi

step 'Logs: journals, connection history, handshake debug, support report'
echo '{"source":"panel","lines":50}' | "$MGR" logs-read | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["lines"], "the panel journal is empty"'
echo '{"source":"server:awg0","lines":20}' | "$MGR" logs-read >/dev/null || fail 'the awg-quick journal cannot be read'
if echo '{"source":"ssh"}' | "$MGR" logs-read >/dev/null 2>&1; then fail 'an unknown journal was read'; fi
echo '{"history":true,"retention_days":7,"masking":"full"}' | "$MGR" logging-set >/dev/null
[[ "$(stat -c %a /etc/awg31-panel/ip-mask.key)" == 600 ]] || fail 'the masking key is readable by others'
"$MGR" sample-all >/dev/null
echo '{"interface":"awg0","name":"ci-client"}' | "$MGR" sessions | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["history"] is True and isinstance(d["sessions"], list), d'
debug="$(echo '{"enable":true}' | "$MGR" handshake-debug 2>&1 || :)"
if [[ "$debug" == *'"enabled": true'* ]]; then
    grep -q 'amneziawg.*=p' /sys/kernel/debug/dynamic_debug/control || fail 'handshake debug is on but the kernel does not print'
    if ! systemctl is-active --quiet awg31-debug-off.timer; then
        systemctl status --no-pager awg31-debug-off.timer awg31-debug-off.service 2>&1 | head -20 || :
        systemctl list-timers --all --no-pager 2>&1 | head -20 || :
        fail 'nothing switches handshake debug off again'
    fi
    echo '{"enable":false}' | "$MGR" handshake-debug >/dev/null
    if grep -q 'amneziawg.*=p' /sys/kernel/debug/dynamic_debug/control; then fail 'handshake debug stayed on'; fi
    echo "handshake debug: on and off"
else
    echo "handshake debug not available on this kernel: $debug"
fi
"$MGR" support-report | python3 -c '
import base64, io, json, re, sys, tarfile
data = base64.b64decode(json.load(sys.stdin)["data"])
text = "".join(m.name + tarfile.open(fileobj=io.BytesIO(data)).extractfile(m).read().decode("utf-8", "replace")
               for m in tarfile.open(fileobj=io.BytesIO(data)).getmembers() if m.isfile())
key = re.search(r"PrivateKey\s*=\s*(\S+)", open("/etc/amnezia/amneziawg/awg0.conf").read()).group(1)
assert key not in text, "the server private key is in the support report"
assert "awg0.conf" in text and "journal-panel.txt" in text
print("support report:", len(data), "bytes, no private key")'
echo '{"history":false,"masking":"partial"}' | "$MGR" logging-set >/dev/null

step 'A new kernel without the module is noticed before the reboot'
bash /usr/local/libexec/awg31/scripts/kernel-check.sh >/dev/null || fail 'kernel check fails on a healthy system'
mkdir -p /lib/modules/99.0.0-awg31smoke/kernel
if bash /usr/local/libexec/awg31/scripts/kernel-check.sh >/dev/null 2>&1; then fail 'a kernel without the module was not noticed'; fi
grep -qx 'missing 99.0.0-awg31smoke' /var/lib/awg31-panel/next-kernel || fail 'the finding was not recorded'
echo '{"interface":"awg0"}' | "$MGR" diagnostics | python3 -c 'import json,sys; n=json.load(sys.stdin)["next_kernel"]; assert n == {"ok": False, "output": "99.0.0-awg31smoke"}, n'
rm -rf /lib/modules/99.0.0-awg31smoke
bash /usr/local/libexec/awg31/scripts/kernel-check.sh >/dev/null || fail 'kernel check did not recover'
echo '{"interface":"awg0"}' | "$MGR" diagnostics | python3 -c 'import json,sys; assert json.load(sys.stdin)["next_kernel"]["ok"] is True'

step 'Telegram bot: narrow sudo rule, commands, notifications'
TG=http://127.0.0.1:18443
python3 "$ROOT/tests/smoke/fake_telegram.py" 18443 &
TG_PID=$!
trap 'kill "$TG_PID" 2>/dev/null || :' EXIT
sleep 1
tg_calls(){ curl --noproxy '*' -fsS --max-time 10 "$TG/_calls"; }
tg_push(){ curl --noproxy '*' -fsS --max-time 10 -X POST --data "$1" "$TG/_push" >/dev/null; }
tg_wait(){ # tg_wait SECONDS PATTERN
    local i
    for ((i = 0; i < $1; i++)); do tg_calls | grep -q -- "$2" && return 0; sleep 1; done
    tg_calls | tail -c 1500; return 1
}
tg_text(){ printf '{"message":{"message_id":1,"text":"%s","from":{"id":%s},"chat":{"id":%s,"type":"private"}}}' "$1" "$2" "$2"; }
AWG31_TELEGRAM_API="$TG" AWG31_TELEGRAM_TOKEN="123456789:$(printf 'A%.0s' {1..35})" AWG31_TELEGRAM_ADMINS=4242 \
    AWG31_TELEGRAM_LANG=en awg31 telegram
systemctl is-active --quiet awg31-bot.service || fail 'bot service is not active'
[[ "$(stat -c '%U:%G %a' /etc/awg31-bot/telegram.json)" == 'root:awgbot 640' ]] || fail 'bot configuration has wrong owner or mode'
if runuser -u awgpanel -- cat /etc/awg31-bot/telegram.json >/dev/null 2>&1; then fail 'the panel user can read the bot token'; fi
if runuser -u awgbot -- cat /etc/awg31-panel/auth.json >/dev/null 2>&1; then fail 'the bot user can read the panel secrets'; fi
runuser -u awgbot -- sudo -n "$MGR" servers </dev/null >/dev/null || fail 'bot cannot run a permitted command'
echo '{"interface":"awg0","view":"mass"}' | runuser -u awgbot -- sudo -n "$MGR" insight >/dev/null || fail 'the bot cannot look at mass outages'
if echo "{\"interface\":\"awg0\",\"token\":\"$SUB\"}" | runuser -u awgbot -- sudo -n "$MGR" sub-fetch >/dev/null 2>&1; then
    fail 'the bot user may read router subscriptions'
fi
id -nG awgbot | tr ' ' '\n' | grep -qx awg31ctl || fail 'awgbot is not in awg31ctl'
probe awgbot helper-only servers | grep -q '^0 ' || fail 'the bot user does not reach the helper'
for forbidden in server-delete backup-restore backup-export password-change settings; do
    probe awgbot helper-only "$forbidden" | grep -q 'Operation not permitted' || fail "the helper ran $forbidden for the bot"
done
for forbidden in server-delete backup-restore backup-export password-change settings session-revoke; do
    if echo '{"interface":"awg0","confirm":"awg0"}' | runuser -u awgbot -- sudo -n "$MGR" "$forbidden" >/dev/null 2>&1; then
        fail "bot user may run $forbidden"
    fi
done
[[ -f "$CONF" ]] || fail 'a forbidden command went through'
limited awg31-bot.service
tg_wait 20 'bot is connected' || fail 'no test message after setup'
tg_push "$(tg_text '/add tg-client' 4242)"
tg_wait 40 'filename=\\"tg-client.conf\\"' || fail 'bot did not send the configuration file'
tg_wait 20 'filename=\\"tg-client-qr.png\\"' || fail 'bot did not send the QR code'
"$MGR" list <<<'{"interface":"awg0"}' | grep -q '"tg-client"' || fail 'client created by the bot is missing'
grep -q 'client_added.*awg0/tg-client (telegram 4242)' /var/log/awg31-panel/audit.jsonl || fail 'bot action is not in the audit log'
tg_push "$(tg_text '/add intruder' 666)"
tg_push "$(tg_text '/status' 4242)"
tg_wait 30 'Kernel module' || fail 'bot did not answer /status'
if "$MGR" list <<<'{"interface":"awg0"}' | grep -q intruder; then fail 'a stranger created a client'; fi
if tg_calls | grep -q '"chat_id": 666'; then fail 'the bot answered a stranger'; fi
# A client owner (Telegram ID stored on the client) sees their own status, read only.
echo '{"interface":"awg0","name":"tg-client","telegram_id":"777000111"}' | "$MGR" client-policy >/dev/null
"$MGR" list <<<'{"interface":"awg0"}' | grep -q '"telegram_id": "777000111"' || fail 'owner ID was not saved'
sleep 61    # the list of owners is cached for a minute
tg_push "$(tg_text '/start' 777000111)"
tg_wait 30 'Your VPN' || fail 'client owner got no status'
tg_push "$(tg_text '/add by-owner' 777000111)"
sleep 5
if "$MGR" list <<<'{"interface":"awg0"}' | grep -q by-owner; then fail 'a client owner created a client'; fi
# The configuration goes to the owner only after the administrator allows it for this client.
tg_press(){ printf '{"callback_query":{"id":"1","data":"%s","from":{"id":%s},"message":{"message_id":2,"chat":{"id":%s,"type":"private"}}}}' "$1" "$2" "$2"; }
owner_files(){ tg_calls | grep -o 'name=\\"chat_id\\"[^-]*777000111' | wc -l; }
tg_push "$(tg_press 'mc:awg0:tg-client' 777000111)"
sleep 6
[[ "$(owner_files)" == 0 ]] || fail 'the owner got a configuration without permission'
echo '{"interface":"awg0","name":"tg-client","owner_export":true}' | "$MGR" client-policy >/dev/null
tg_push "$(tg_press 'mc:awg0:tg-client' 777000111)"
for _ in $(seq 1 30); do [[ "$(owner_files)" -ge 1 ]] && break; sleep 1; done
[[ "$(owner_files)" -ge 1 ]] || fail 'the owner did not get the configuration after it was allowed'
grep -q 'client_config_sent.*awg0/tg-client (owner 777000111)' /var/log/awg31-panel/audit.jsonl || fail 'owner download is not in the audit log'
echo '{"interface":"awg0","name":"tg-client","telegram_id":"777000222"}' | "$MGR" client-policy | grep -q '"owner_export": 0' || fail 'export permission passed to a new owner'
if echo '{"interface":"awg0","name":"tg-client","telegram_id":"@name"}' | "$MGR" client-policy >/dev/null 2>&1; then fail 'a non-numeric Telegram ID was accepted'; fi
curl --noproxy '*' -s -o /dev/null --max-time 10 -d 'password=wrong-password-456' http://127.0.0.1:18081/login || :
tg_wait 100 'Failed sign-in attempts' || fail 'no notification about a failed sign-in'
# An encrypted backup reaches the administrator as a file.
"$MGR" backup-create >/dev/null
tg_wait 100 'filename=\\"awg31-[0-9TZ-]*-[0-9a-f]*.tar.gz.gpg\\"' || fail 'the encrypted backup was not sent to Telegram'
# An invitation made in the panel turns the person who opens it into the owner.
tg_push "$(tg_text "/start $INVITE" 888000111)"
for _ in $(seq 1 30); do "$MGR" list <<<'{"interface":"awg0"}' | grep -q '"telegram_id": "888000111"' && break; sleep 1; done
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; c={x["name"]:x for x in json.load(sys.stdin)["clients"]}["team-03"]; assert c["telegram_id"]=="888000111" and c["owner_export"], c' \
  || fail 'the invitation did not make an owner'
tg_wait 30 'Invitation used' || fail 'administrators were not told about the used invitation'
grep -q 'client_invite_used.*awg0/team-03 (owner 888000111)' /var/log/awg31-panel/audit.jsonl || fail 'the used invitation is not in the audit log'
tg_push "$(tg_text "/start $INVITE" 888000222)"
tg_wait 30 'not valid' || fail 'a used invitation was accepted again'
awg31 telegram status

step 'Running the installer again updates in place'
keys_before="$(sha256sum "$CONF" | cut -d' ' -f1)"
bash "$ROOT/install.sh"
panel 18081 || fail 'panel is down after the update'
[[ "$(sha256sum "$CONF" | cut -d' ' -f1)" == "$keys_before" ]] || fail 'the update changed the VPN configuration'
systemctl is-active --quiet awg31-bot.service || fail 'bot is down after the update'
tg_push "$(tg_text '/servers' 4242)"
tg_wait 40 '"text": "<b>Servers</b>"' || fail 'bot does not answer after the update'

step 'The check after an update (1.28): nothing is wrong, a lost rule is named, and not any more when it is back'
HEALTH=/var/lib/awg31-panel/update-health/result.json
said_health(){ python3 - "$HEALTH" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print(r['level'], r['from'], r['to'], ' '.join(f"{x['key']}:{x['level']}" for x in r['items'] if x['level'] != 'ok'))
for x in r['items']:
    if x['level'] == 'bad': print('  ', x['key'], *x.get('names', []), sep='\n      ')
PY
}
said_health
[[ "$(said_health | head -1)" == "ok $(cat "$ROOT/VERSION") $(cat "$ROOT/VERSION")"* ]] || fail 'the update says that something is not as before'
[[ "$(stat -c '%U %a' "$HEALTH")" == 'root 600' ]] || fail 'the result of the check is readable by others'
python3 /usr/local/libexec/awg31/scripts/update-health.py before
rule="$(iptables -w -t nat -S POSTROUTING | grep MASQUERADE | grep -m1 -F "10.77.10.0/24")"; [[ -n "$rule" ]] || fail 'no NAT rule to lose'
read -r -a words <<<"${rule#-A }"
iptables -w -t nat -D "${words[@]}"
echo '# another hand' >> /opt/awg31-panel/panel.js
sed 's/^PATIENCE = .*/PATIENCE = 2/' /usr/local/libexec/awg31/scripts/update-health.py > /tmp/health-now.py
python3 /tmp/health-now.py after --source "$ROOT" | tee /tmp/health-said; rm -f /tmp/health-now.py
grep -q 'LOOK AT THIS' /tmp/health-said && grep -q MASQUERADE /tmp/health-said && grep -q 'opt/awg31-panel/panel.js' /tmp/health-said || fail 'a lost rule or a changed file was not noticed'
tail -5 /var/log/awg31-panel/audit.jsonl | grep -q '"update_checked_bad".*rules, files' || fail 'the bad result is not in the audit log'
iptables -w -t nat -A "${words[@]}"
install -o root -g root -m 644 "$ROOT/src/panel.js" /opt/awg31-panel/panel.js
runuser -u awgpanel -- sudo -n "$MGR" update-recheck <<<'{}' | grep -q '"level": "ok"' || { said_health; fail 'what came back is still reported'; }
awg31 update-check | grep -q 'everything is as it was' || fail 'awg31 update-check'

step 'Snapshots, rollback from the panel and from the console'
SNAP=/usr/local/libexec/awg31/scripts/awg31-snapshot.py
current="$(cat /opt/awg31-panel/VERSION)"
latest="$(python3 "$SNAP" list --json | python3 -c 'import json,sys; s=[x for x in json.load(sys.stdin) if x["usable"]]; print(s[0]["name"] if s else "")')"
[[ -n "$latest" ]] || fail 'the update did not leave a snapshot'
python3 "$SNAP" list --json | python3 -c "import json,sys; s=json.load(sys.stdin)[0]; assert s['version']=='$current' and s['reason']=='upgrade', s"
# The listing first: `tar | grep -q` fails under pipefail once grep stops early and tar gets SIGPIPE.
listing="$(tar -tf "/var/backups/$latest/code.tar")"
grep -qx 'opt/awg31-panel/web.py' <<<"$listing" || fail 'the snapshot lacks the panel'
if [[ "$current" == 1.0.[3-9]* || "$current" == 1.[1-9]* ]]; then
    grep -qx 'opt/awg31-panel/webparts/routing.py' <<<"$listing" || fail 'the snapshot lacks the parts of the panel'
fi
if [[ "$current" == 1.27.[1-9]* || "$current" == 1.2[89].* || "$current" == 1.[3-9][0-9]* || "$current" == [2-9].* ]]; then
    grep -qx 'usr/local/libexec/awg31/ctl/routing.py' <<<"$listing" || fail 'the snapshot lacks the parts of awg31ctl'
    grep -qx 'usr/local/libexec/awg31/admin/copies.py' <<<"$listing" || fail 'the snapshot lacks the parts of awg31admin.py'
fi
if grep -q '\.venv/' <<<"$listing"; then fail 'the snapshot holds the virtualenv'; fi
# Only a newer release may be installed from the panel, and only with the password.
reply="$(PW="$panel_password" V="v$current" python3 -c 'import json,os; print(json.dumps({"action":"update","target":os.environ["V"],"password":os.environ["PW"]}))')"
panel_call update-start "$reply" | grep -q 'Only a newer release' || fail 'the panel offered to reinstall the same version'
panel_call update-start '{"action":"rollback","target":"'"$latest"'","password":"wrong-password-0"}' | grep -q 'Incorrect' \
  || fail 'a rollback started without the panel password'
reply="$(PW="$panel_password" N="$latest" python3 -c 'import json,os; print(json.dumps({"action":"rollback","target":os.environ["N"],"password":os.environ["PW"]}))')"
panel_call update-start "$reply" | grep -q '^0 ' || fail 'the panel could not start a rollback'
for _ in $(seq 1 90); do
    state="$(panel_call update-status '{}' 2>/dev/null | sed -nE 's/.*"status": "([a-z]+)".*/\1/p' | head -n1)"
    [[ "$state" == ok || "$state" == failed ]] && break
    sleep 2
done
if [[ "$state" != ok ]]; then
    panel_call update-status '{}' | head -c 3000; echo
    systemctl status awg31-update.service --no-pager 2>&1 | tail -n 20 || :
    journalctl -u awg31-update.service --no-pager -n 60 2>&1 || :
    ls -la /run/awg31-update-run.* /var/log/awg31-panel/ 2>&1 || :
    cat /var/log/awg31-panel/update.log 2>&1 || :
    fail "the rollback from the panel ended as: ${state:-unknown}"
fi
grep -q 'Rolled back' /var/log/awg31-panel/update.log || fail 'the rollback log is empty'
grep -q 'panel_rolled_back' /var/log/awg31-panel/audit.jsonl || fail 'the rollback is not in the audit log'
panel 18081 || fail 'panel is down after the rollback'
[[ "$(sha256sum "$CONF" | cut -d' ' -f1)" == "$keys_before" ]] || fail 'the rollback changed the VPN configuration'
python3 "$SNAP" list | grep -q 'before rollback' || fail 'the state before the rollback was not saved'
# The console command goes back to the state before that rollback.
awg31 rollback --yes >/tmp/awg31-rollback.txt 2>&1 || { cat /tmp/awg31-rollback.txt; fail 'awg31 rollback failed'; }
grep -q 'everything is as it was' /tmp/awg31-rollback.txt || { cat /tmp/awg31-rollback.txt; fail 'the check after the rollback found something'; }
panel 18081 || fail 'panel is down after the console rollback'
[[ "$(awg31 version)" == "$current" ]] || fail 'the console rollback changed the version unexpectedly'
runuser -u awgpanel -- sudo -n "$MGR" servers </dev/null >/dev/null || fail 'panel sudo permission broken after the rollback'
systemctl is-active --quiet awg31-helper.service awg31-bot.service || fail 'helper or bot is down after the rollback'
[[ "$(python3 "$SNAP" list --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" -le 5 ]] || fail 'more than five snapshots are kept'
oldest="$(python3 "$SNAP" list --json | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["name"])')"
count="$(python3 "$SNAP" list --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
if echo "{\"name\":\"$oldest\"}" | runuser -u awgpanel -- sudo -n "$MGR" snapshot-delete >/dev/null 2>&1; then fail 'the panel deleted a snapshot without the password'; fi
PW="$panel_password" N="$oldest" python3 -c 'import json,os; print(json.dumps({"name": os.environ["N"], "password": os.environ["PW"]}))' \
  | runuser -u awgpanel -- sudo -n "$MGR" snapshot-delete >/dev/null || fail 'the panel cannot delete a snapshot'
[[ ! -e "/var/backups/$oldest" ]] || fail 'the snapshot is still there'
[[ "$(python3 "$SNAP" list --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')" == "$((count - 1))" ]] || fail 'snapshot deletion removed more than one'

step 'DNS of the clients (1.26): Unbound from the packages, real lists, a real client in the tunnel'
echo '{"interface":"awg0","name":"dnscheck"}' | "$MGR" add >/dev/null
echo '{"interface":"awg0","name":"dnscheck"}' | "$MGR" download | python3 -c 'import json,re,sys
text = json.load(sys.stdin)["config"]
open("/tmp/dnscl0.conf", "w").write(re.sub(r"(?m)^Endpoint = .*:(\d+)$", r"Endpoint = 127.0.0.1:\1\nPersistentKeepalive = 5", re.sub(r"(?m)^PersistentKeepalive.*\n?", "", text)))'
ip netns add dnscl
ip link add dnscl0 type amneziawg
awg setconf dnscl0 <(awg-quick strip /tmp/dnscl0.conf)
ip link set dnscl0 netns dnscl
ip -n dnscl addr add "$(sed -nE 's/^Address = ([0-9.]+).*/\1\/32/p' /tmp/dnscl0.conf)" dev dnscl0
ip -n dnscl link set dnscl0 mtu 1280 up
ip -n dnscl route add default dev dnscl0
# 0: an address came back, 3: "there is no such name", None: nobody answered.
dnsask(){ ip netns exec dnscl python3 -c 'import sys; sys.dont_write_bytecode = True; sys.path.insert(0, "/usr/local/sbin"); import awg31dns; print(awg31dns.ask(sys.argv[2], sys.argv[1]))' "$1" "${2:-1.1.1.1}"; }
dnsphase(){ echo '{"interface":"awg0"}' | "$MGR" dns-status | python3 -c 'import json,sys; s=json.load(sys.stdin)["state"]; print(s.get("phase"), s.get("detail"), s.get("redirect"))'; }
ads=app-measurement.com
plain="$(dnsask example.com)"; echo "before: example.com $plain, $ads $(dnsask "$ads"), unbound: $(command -v unbound || echo none)"
# Another DNS server holds port 53 of the VPN address, as on many real servers.
vpnip="$(ip -4 -o addr show awg0 | awk '{print $4}' | cut -d/ -f1)"
python3 -c 'import socket,sys
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((sys.argv[1], 53))
t = socket.socket(); t.bind((sys.argv[1], 53)); t.listen()
while True:                                                 # refuses everything: an answer nobody else gives here
    d, a = u.recvfrom(2048); u.sendto(d[:2] + b"\x80\x05" + d[4:], a)' "$vpnip" >/dev/null 2>&1 & other=$!
sleep 1; kill -0 "$other" || fail 'the other DNS server of the test did not start'
awg31 dns on awg0
for _ in $(seq 100); do now="$(dnsphase)"; [[ "$now" == run* ]] && break
    # Encrypted DNS does not leave every test machine: then the DNS of the clients' files is asked.
    if [[ "$now" == 'error upstream'* ]]; then echo '{"interface":"awg0","upstream":"clients"}' | "$MGR" dns-set >/dev/null; fi
    sleep 3; done
echo "service: $now"
[[ "$now" == run*True ]] || { journalctl -u awg31-dns -n 40 --no-pager; fail "the DNS service is not running: $now"; }
if systemctl is-active --quiet unbound.service; then fail 'the DNS server of the package runs too'; fi
[[ "$(dnsask "$ads")" == 3 ]] || { iptables-save | grep -i awg31; journalctl -u awg31-dns -n 40 --no-pager; fail 'an address of ads still opens'; }
[[ "$(dnsask "$ads" 9.9.9.9)" == 3 ]] || fail 'another DNS server of a client goes past the lists'
[[ "$(dnsask example.com)" == 0 ]] || fail 'a usual site does not open through the DNS of the server'
[[ "$(dnsask "$ads" "$vpnip")" == 5 ]] || fail 'a request to the other DNS server on the VPN address does not reach it'
kill -0 "$other" || fail 'the other DNS server was stopped'
ss -Hlntup | grep unbound | awk '{print $5}' | grep -vE "^10\.|^172\.|^192\.168\." && fail 'DNS listens outside of the VPN' || :
echo '{"interface":"awg0","name":"dnscheck","mode":"off"}' | "$MGR" client-dns >/dev/null
for _ in $(seq 20); do now="$(dnsask "$ads")"; [[ "$now" == 0 ]] && break; sleep 1; done     # asked outside: an answer may get lost
[[ "$now" == 0 ]] || fail 'a client without protection still has it'
echo '{"interface":"awg0","name":"dnscheck","mode":""}' | "$MGR" client-dns >/dev/null
echo "{\"kind\":\"block\",\"domains\":\"example.org\"}" | "$MGR" dns-rule >/dev/null
for _ in $(seq 20); do [[ "$(dnsask www.example.org)" == 3 ]] && break; sleep 1; done
[[ "$(dnsask www.example.org)" == 3 && "$(dnsask "$ads")" == 3 ]] || fail 'a rule added by hand does not work'
sleep 35
echo '{"interface":"awg0"}' | "$MGR" dns-status | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["asked"], s["blocked"], s["top"]); assert s["blocked"] >= 3 and s["top"][0]["clients"] == ["dnscheck"], s' || { journalctl -u awg31-dns -n 30 --no-pager; fail 'the numbers of the day are wrong'; }
# 1.29: how long these counts stay and whether sites are named is the administrator's choice; the sums survive it.
stored(){ echo '{}' | panel_mgr logs-storage | python3 -c 'import json,sys; d=json.load(sys.stdin)["dns"]; print(d["rows"], d["hours"], d["names"])'; }
[[ "$(stored)" =~ ^[1-9][0-9]*\ 48\ True$ ]] || fail "the storage page does not count the DNS statistics: $(stored)"
if echo '{"hours":5,"names":true}' | panel_mgr logs-dns >/dev/null 2>&1; then fail 'a wrong term for the DNS statistics was taken'; fi
echo '{"hours":168,"names":false}' | panel_mgr logs-dns >/dev/null || fail 'the term of the DNS statistics was not saved'
[[ "$(stored)" =~ ^[1-9][0-9]*\ 168\ False$ ]] || fail "the DNS statistics were not kept as asked: $(stored)"
echo '{"interface":"awg0","hours":168}' | "$MGR" dns-status | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["blocked"] >= 3 and s["top"] == [] and s["hours"] == 168, s'
if grep -rqaF "$ads" /var/lib/awg31-panel/dns/stats.sqlite3; then fail 'a site is still named in the DNS statistics'; fi
echo '{"what":"dns","keep":0}' | panel_mgr logs-clean | grep -q '"ok": true' || fail 'the DNS statistics cannot be cleaned'
echo '{"hours":48,"names":true}' | panel_mgr logs-dns >/dev/null
# Unbound that dies, a service that is killed: the client always has an answer.
pkill -9 -x unbound; sleep 1
[[ "$(dnsask example.com)" == 0 || "$(dnsask example.com)" == 0 ]] || fail 'no DNS after Unbound died'
systemctl kill -s KILL awg31-dns.service; sleep 2
[[ "$(dnsask example.com)" == 0 || "$(dnsask example.com)" == 0 ]] || fail 'no DNS after the service was killed'
for _ in $(seq 30); do [[ "$(dnsask "$ads")" == 3 ]] && break; sleep 1; done
[[ "$(dnsask "$ads")" == 3 ]] || fail 'the protection did not come back by itself'
kill "$other"                                               # nobody else on port 53: the VPN address is a DNS of ours again
for _ in $(seq 30); do [[ "$(dnsask "$ads" "$vpnip")" == 3 ]] && break; sleep 1; done
[[ "$(dnsask "$ads" "$vpnip")" == 3 ]] || fail 'the VPN address of the server as DNS goes past the lists'
awg31 dns off awg0
[[ "$(dnsask "$ads")" == 0 ]] || fail 'the protection is off, but ads do not open'
if iptables-save | grep -qi 'awg31-dns'; then fail 'rules were left behind'; fi
awg31 dns on awg0
for _ in $(seq 40); do [[ "$(dnsphase)" == run*True ]] && break; sleep 2; done
# 1.27, strict mode: nothing gets past the filter, whether it works or not.
tcpto(){ ip netns exec dnscl python3 -c 'import socket,sys
s = socket.socket(); s.settimeout(4)
try: s.connect((sys.argv[1], int(sys.argv[2]))); print("open")
except ConnectionRefusedError: print("refused")
except OSError: print("silent")' "$1" "$2"; }
awg31 dns strict-on awg0
for _ in $(seq 20); do [[ "$(tcpto 1.1.1.1 853)" == refused ]] && break; sleep 1; done
[[ "$(tcpto 1.1.1.1 853)" == refused ]] || { iptables-save | grep -i awg31-dns; fail 'DNS over TLS goes past the filter in strict mode'; }
[[ "$(dnsask "$ads")" == 3 || "$(dnsask "$ads")" == 3 ]] || { iptables-save | grep -i awg31-dns; fail 'the filter does not work in strict mode'; }
# 1.27.1: the rules are put in anew in one step, and no request slips through meanwhile.
cat > /tmp/dns-again.py <<'AGAIN'
import re, subprocess, sys, time
from importlib.machinery import SourceFileLoader
sys.dont_write_bytecode = True; sys.path.insert(0, '/usr/local/sbin')
import awg31dns
servers = awg31dns.plan(SourceFileLoader('awg31mgr_smoke', '/usr/local/sbin/awg31mgr').load_module())['servers']
rules = subprocess.run(['iptables', '-w', '-t', 'mangle', '-S', 'INPUT'], capture_output=True, text=True, check=True).stdout
port = next(int(p) for p in re.findall(r'--dport (\d+) -m comment --comment "?awg31-dns', rules) if int(p) != awg31dns.NOWHERE)
end, times = time.time() + 12, 0
while time.time() < end: awg31dns.redirect_on(servers, port); times += 1
print('the rules were put in', times, 'times')
AGAIN
python3 /tmp/dns-again.py & again=$!
codes="$(ip netns exec dnscl python3 -c 'import collections, sys, time
sys.dont_write_bytecode = True; sys.path.insert(0, "/usr/local/sbin"); import awg31dns
end, seen = time.time() + 12, collections.Counter()
while time.time() < end: seen[str(awg31dns.ask("1.1.1.1", sys.argv[1], timeout=1))] += 1
print(dict(seen))' "$ads")"
wait "$again" || fail 'the rules of the filter cannot be put in anew'
rm -f /tmp/dns-again.py; echo "answers meanwhile: $codes"
if grep -q "'0'" <<<"$codes" || ! grep -q "'3'" <<<"$codes"; then fail 'requests get past the filter while its rules change'; fi
for _ in $(seq 5); do now="$(dnsask example.com)"; [[ "$now" == 0 ]] && break; done
[[ "$now" == 0 ]] || fail 'usual sites do not open in strict mode'
systemctl stop awg31-dns.service
[[ "$(dnsask example.com)" == None && "$(dnsask "$ads" 9.9.9.9)" == None ]] || { iptables-save | grep -i awg31-dns; fail 'a client gets past a filter that does not work'; }
systemctl start awg31-dns.service; sleep 2
[[ "$(dnsask "$ads")" != 0 ]] || fail 'a client gets past a filter that starts'
for _ in $(seq 40); do [[ "$(dnsphase)" == run*True ]] && break; sleep 2; done
[[ "$(dnsask "$ads")" == 3 ]] || fail 'the filter did not come back in strict mode'
systemctl stop awg31-dns.service; awg31 dns strict-off awg0; systemctl start awg31-dns.service
for _ in $(seq 20); do now="$(dnsask example.com)"; [[ "$now" == 0 ]] && break; sleep 1; done
[[ "$now" == 0 ]] || fail 'no DNS after strict mode was turned off'
for _ in $(seq 40); do [[ "$(dnsphase)" == run*True ]] && break; sleep 2; done
if iptables-save | grep -q 'AWG31-DNS-awg0-TLS'; then fail 'rules of strict mode were left behind'; fi
awg31 dns strict-on awg0; sleep 5                           # the uninstallation takes its rules away as well
echo '{}' | "$MGR" guard-status | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s); assert s["dns"]["strict"] == ["awg0"] and s["backup"]["at"] > 0 and "kind" in s["cert"]' || fail 'the state of the protection is wrong'
ip netns del dnscl; rm -f /tmp/dnscl0.conf

step 'A backup for another server (1.27.1): two servers, a foreign network card, clients with their files'
# The network card oldcard0 exists only until the purge: on the new server it has another name, as eth0 and ens3.
ip link add oldcard0 type dummy
set_uplink(){ python3 -c 'import json,sys; print(json.dumps({"interface": "awg0", "mode": "full", "uplink": sys.argv[1]}))' "$1" | "$MGR" settings >/dev/null; }
set_uplink oldcard0
iptables -w -t nat -S POSTROUTING | grep -q -- '-o oldcard0 -j MASQUERADE' || fail 'awg0 does not use the card of the test'
echo '{"interface":"awg7","subnet":"10.97.0.0/24","port":"51997","mtu":"1280","endpoint":"203.0.113.10","dns":"1.1.1.1","mode":"split","uplink":"oldcard0"}' | "$MGR" server-create >/dev/null
MOVE=/root/awg31-smoke-move; rm -rf "$MOVE"; install -d -m 700 "$MOVE"
for iface in awg0 awg7; do
    echo "{\"interface\":\"$iface\",\"name\":\"mover\"}" | "$MGR" add >/dev/null
    echo "{\"interface\":\"$iface\",\"name\":\"mover\"}" | "$MGR" download | python3 -c 'import json,re,sys
text = json.load(sys.stdin)["config"]
print(re.sub(r"(?m)^Endpoint = .*:(\d+)$", r"Endpoint = 127.0.0.1:\1\nPersistentKeepalive = 5", re.sub(r"(?m)^PersistentKeepalive.*\n?", "", text)))' > "$MOVE/$iface.conf"
done
awg31 backup-encryption off >/dev/null
AWG31_BACKUP_PASSPHRASE='smoke passphrase of the move' awg31 backup-encryption on >/dev/null
moving="$("$MGR" backup-create | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
cp "/var/backups/awg31-panel/full/$moving" "$MOVE/"
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(sorted((c["name"],c["public_key"],c["ip"]) for c in json.load(sys.stdin)["clients"]))' > "$MOVE/clients"

step 'Uninstall with purge'
bash /usr/local/libexec/awg31/scripts/uninstall.sh --purge --yes
if iptables-save | grep -qi 'awg31-dns' || pgrep -x unbound >/dev/null || [[ -e /var/lib/unbound/awg31 ]]; then iptables-save | grep -i awg31; pgrep -ax unbound; ls -la /var/lib/unbound; systemctl status awg31-dns.service --no-pager; fail 'uninstall left the DNS of the clients behind'; fi
if ip link show awg0 >/dev/null 2>&1; then fail 'awg0 still exists'; fi
if systemctl is-active --quiet awg31-panel.service; then fail 'panel service is still running'; fi
if ss -H -ltn 'sport = :18081' | grep -q .; then fail 'something still listens on the panel port'; fi
if systemctl list-timers --all --no-legend | grep -q awg31; then fail 'timers left behind'; fi
if forward | grep -q awg0; then forward; fail 'firewall rules left behind'; fi
if systemctl is-active --quiet awg31-bot.service; then fail 'bot service is still running'; fi
if systemctl is-active --quiet awg31-helper.service; then fail 'control helper is still running'; fi
if getent group awg31ctl >/dev/null; then fail 'group awg31ctl left behind'; fi
if id awgbot >/dev/null 2>&1; then fail 'bot user left behind'; fi
for path in /opt/awg31-panel /etc/awg31-panel /var/lib/awg31-panel /usr/local/bin/awg31 /etc/sudoers.d/awg31-panel "$CONF" \
            /etc/awg31-bot /var/lib/awg31-bot /etc/sudoers.d/awg31-bot /etc/systemd/system/awg31-bot.service \
            /usr/local/sbin/awg31helper /etc/systemd/system/awg31-helper.service /run/awg31/control.sock; do
    [[ ! -e "$path" ]] || fail "left behind: $path"
done

ip link del oldcard0

step 'Fresh installation over stray files from a failed first attempt'
install -d /opt/awg31-panel
cp "$ROOT/src/web.py" /opt/awg31-panel/web.py
cp "$ROOT/src/awg31ctl" /usr/local/sbin/awg31ctl
# AWG31_SMOKE_NGINX=no skips the proxy part. 1.0.2: with SELinux Enforcing (Rocky) the site goes on port 443,
# the only one SELinux lets Nginx bind without relabelling; the unattended wizard grants httpd_can_network_connect.
WITH_NGINX="${AWG31_SMOKE_NGINX:-yes}"
NGINX_BEFORE=no; if command -v nginx >/dev/null 2>&1; then NGINX_BEFORE=yes; fi
NGX_PORT=8443
if [[ "$(getenforce 2>/dev/null || :)" == Enforcing ]]; then NGX_PORT=443; fi
if [[ "$WITH_NGINX" == yes ]]; then
    export AWG31_NGINX_CHOICE=1 AWG31_NGINX_HOST=203.0.113.10 AWG31_NGINX_HTTPS_PORT=$NGX_PORT AWG31_NGINX_ALLOW='198.51.100.7, 192.0.2.0/24'
fi
AWG31_PANEL_PORT=18082 \
  AWG31_TELEGRAM_API="$TG" AWG31_TELEGRAM_TOKEN="123456789:$(printf 'B%.0s' {1..35})" AWG31_TELEGRAM_ADMINS='4242, 4343' \
  AWG31_TELEGRAM_NOTIFY=server,backups bash "$ROOT/install.sh"
panel 18082 || fail 'panel does not answer after reinstall'
awg show awg0 >/dev/null || fail 'awg0 is not up after reinstall'

step 'The backup of the former server on this fresh one (1.27.1): the clients connect with their old files'
fresh_key="$(awg show awg0 public-key)"
install -d -m 700 /var/backups/awg31-panel/full
install -m 600 "$MOVE/$moving" /var/backups/awg31-panel/full/
if awg31 restore-check "$moving" >/dev/null 2>&1; then fail 'the sealed backup opened without its passphrase'; fi
AWG31_BACKUP_PASSPHRASE='smoke passphrase of the move' awg31 backup-encryption on >/dev/null
awg31 restore-check "$moving" | tee "$MOVE/said"
grep -q 'awg7: 1 clients' "$MOVE/said" || fail 'the check does not tell what the backup holds'
awg31 restore "$moving" <<<RESTORE | tee "$MOVE/said"
card="$(ip -4 route show default | sed -nE 's/.* dev ([^ ]+).*/\1/p' | head -1)"
tail -1 "$MOVE/said" | python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["interfaces"]==["awg0","awg7"] and r["uplinks"]=={"awg0":["oldcard0",sys.argv[1]]}, r' "$card" || fail 'the network card was not replaced'
before_move="$(tail -1 "$MOVE/said" | python3 -c 'import json,sys; print(json.load(sys.stdin)["pre_restore_backup"])')"
panel_wakes(){ for _ in $(seq 30); do if panel "$1" 2>/dev/null; then return 0; fi; sleep 1; done; journalctl -u awg31-panel.service --no-pager -n 30; return 1; }
panel_wakes 18082 || fail 'panel is down after the restore on another server'
[[ "$(awg show awg0 public-key)" != "$fresh_key" ]] || fail 'the keys of the former server did not come back'
"$MGR" list <<<'{"interface":"awg0"}' | python3 -c 'import json,sys; print(sorted((c["name"],c["public_key"],c["ip"]) for c in json.load(sys.stdin)["clients"]))' | cmp - "$MOVE/clients" || fail 'the clients differ after the move'
nat="$(iptables -w -t nat -S POSTROUTING)"
grep -q -- "-o $card -j MASQUERADE" <<<"$nat" || fail "no NAT through $card after the move"
if grep -q oldcard0 <<<"$nat" || grep -q oldcard0 "$CONF"; then fail 'the card of the former server is still in the rules'; fi
[[ "$(sysctl -n net.ipv4.ip_forward)" == 1 ]] || fail 'no forwarding after the move'
for iface in awg0 awg7; do
    systemctl is-active --quiet "awg-quick@$iface.service" || fail "$iface is not running after the move"
    systemctl is-enabled --quiet "awg-quick@$iface.service" || fail "$iface will not start after a reboot"
    ip netns add mover
    ip link add mover0 type amneziawg
    awg setconf mover0 <(awg-quick strip "$MOVE/$iface.conf")
    ip link set mover0 netns mover
    ip -n mover addr add "$(sed -nE 's/^Address = ([0-9.]+).*/\1\/32/p' "$MOVE/$iface.conf")" dev mover0
    ip -n mover link set mover0 mtu 1280 up
    ip -n mover route add default dev mover0
    ip netns exec mover ping -4 -n -c 5 -W 2 "$(ip -4 -o addr show dev "$iface" | awk 'NR==1 {split($4,a,"/");print a[1]}')" \
      || { awg show "$iface"; ip netns exec mover awg show; fail "the old client of $iface does not connect to the new server"; }
    ip netns del mover
done
# And back to what the fresh installation had, for the rest of the checks.
echo '{"interface":"awg7","confirm":"awg7"}' | "$MGR" server-delete >/dev/null
awg31 restore "$before_move" <<<RESTORE >/dev/null
[[ "$(awg show awg0 public-key)" == "$fresh_key" ]] || fail 'the state before the move did not come back'
panel_wakes 18082 || fail 'panel is down after going back'
awg31 backup-encryption off >/dev/null
awg31 dns off awg0
rm -rf "$MOVE"

step 'Telegram bot enabled by the unattended installer, then switched off'
systemctl is-active --quiet awg31-bot.service || fail 'the installer did not start the bot'
awg31 telegram status | tee /tmp/awg31-telegram-status
grep -q '4242, 4343' /tmp/awg31-telegram-status || fail 'administrators were not saved'
grep -q 'server, backups' /tmp/awg31-telegram-status || fail 'notification choice was not saved'
if grep -q BBBBB /tmp/awg31-telegram-status; then fail 'status prints the token'; fi
awg31 telegram off
if systemctl is-active --quiet awg31-bot.service; then fail 'bot still runs after telegram off'; fi
# Removing the bot's sudo rule also closes the helper to it.
probe awgbot helper-only servers | grep -q 'Operation not permitted' || fail 'the helper still serves the bot after telegram off'
[[ ! -e /etc/awg31-bot/telegram.json && ! -e /etc/sudoers.d/awg31-bot ]] || fail 'token or sudo rule left after telegram off'
if runuser -u awgbot -- sudo -n "$MGR" servers </dev/null >/dev/null 2>&1; then fail 'bot user keeps sudo after telegram off'; fi

if [[ "$WITH_NGINX" != yes ]]; then
    bash /usr/local/libexec/awg31/scripts/uninstall.sh --purge --yes
    printf '\nSMOKE TEST PASSED (without the Nginx part)\n'
    exit 0
fi

step 'Nginx HTTPS proxy: health, HSTS, allow list, sign-in limit'
https(){ curl --noproxy '*' -ksS --max-time 10 --resolve 203.0.113.10:$NGX_PORT:127.0.0.1 "$@"; }
nginx -t
if [[ "$NGINX_BEFORE" == no ]]; then
    [[ ! -e /etc/nginx/sites-enabled/default ]] || fail 'the welcome page of Nginx is still switched on'
    for _ in $(seq 10); do ss -Hltnp 'sport = :80' | grep -q nginx || break; sleep 1; done
    if ss -Hltnp 'sport = :80' | grep nginx; then nginx -T | grep -n 'listen' ; fail 'Nginx still holds port 80'; fi
fi
https -f https://203.0.113.10:$NGX_PORT/health >/dev/null || fail 'HTTPS proxy does not answer'
# Port 80 for Let's Encrypt, run the way certbot.service runs it (SELinux on Rocky included).
if command -v matchpathcon >/dev/null 2>&1; then matchpathcon /usr/bin/certbot || :; fi
ACME_HOOK=/usr/local/libexec/awg31/scripts/acme-port.sh
( source /usr/local/libexec/awg31/scripts/setup-nginx.sh; proxy_render_acme vpn.smoke.invalid "$NGX_PORT" ) >/etc/nginx/awg31-acme.conf
install -d -m 755 /var/www/awg31-acme/.well-known/acme-challenge
echo smoke-proof >/var/www/awg31-acme/.well-known/acme-challenge/smoke
if command -v restorecon >/dev/null 2>&1; then restorecon -R /var/www/awg31-acme; fi
chmod -R a+rX /var/www/awg31-acme
proof(){ curl --noproxy '*' -4fsS --max-time 5 --resolve vpn.smoke.invalid:80:127.0.0.1 http://vpn.smoke.invalid/.well-known/acme-challenge/smoke; }
systemd-run --quiet --wait --collect "$ACME_HOOK" open || { nginx -t; journalctl -n 30 --no-pager; fail 'port 80 did not open for the domain check'; }
[[ "$(proof)" == smoke-proof ]] || fail 'the domain check does not reach its file'
systemd-run --quiet --wait --collect "$ACME_HOOK" close || fail 'port 80 did not close'
[[ ! -e /etc/nginx/conf.d/awg31-acme.conf ]] || fail 'the site of the domain check stays on'
for _ in $(seq 10); do proof >/dev/null 2>&1 || break; sleep 1; done
if proof >/dev/null 2>&1; then fail 'port 80 still answers after the domain check'; fi
https -f https://203.0.113.10:$NGX_PORT/health >/dev/null || fail 'HTTPS proxy does not answer after the domain check'
rm -rf /etc/nginx/awg31-acme.conf /var/www/awg31-acme
https -D - -o /dev/null https://203.0.113.10:$NGX_PORT/login | tee /tmp/awg31-headers
grep -qi '^strict-transport-security: max-age=31536000' /tmp/awg31-headers || fail 'HSTS header missing'
grep -q 'allow 198.51.100.7;' /etc/nginx/conf.d/awg31-panel.conf || fail 'allow list missing in the site'
grep -q 'deny all;' /etc/nginx/conf.d/awg31-panel.conf || fail 'deny all missing in the site'
echo '{"interface":"awg0"}' | panel_mgr port-status | python3 -c 'import json,sys
s = json.load(sys.stdin)
assert s["https"] == sys.argv[1] and "198.51.100.7/32" in s["nets"], s' "$NGX_PORT"
# Check the panel's narrow operations without changing the runner's INPUT.
if [[ -z "${AWG31_SMOKE_FROM:-}" && -f /etc/os-release ]] && grep -q '^ID=ubuntu' /etc/os-release; then
    step 'Firewall trial, real systemd timer and exact rollback in an isolated network namespace'
    unshare --net bash -eu -o pipefail <<'FWTEST'
mgr=/usr/local/sbin/awg31mgr
[[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]]
call(){ runuser -u awgpanel -- sudo -n "$mgr" "firewall-$1"; }
iptables -w -P INPUT DROP
iptables -w -A INPUT -i lo -j ACCEPT
iptables -w -A INPUT -j DROP
before="$(iptables -w -S INPUT)"
preview="$(call preview <<<'{"interface":"awg0","choice":"panel"}')"
digest="$(python3 -c 'import json,sys; p=json.load(sys.stdin); assert len(p["changes"])==2 and all(r["protocol"]=="tcp" for r in p["changes"]); print(p["digest"])' <<<"$preview")"
trial="$(printf '{"interface":"awg0","choice":"panel","digest":"%s"}' "$digest" | call apply)"
key="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' <<<"$trial")"
systemctl is-active --quiet "awg31-firewall-$key.timer"
[[ "$(iptables -w -S INPUT | grep -c awg31-managed-v1)" == 2 ]]
printf '{"interface":"awg0","id":"%s"}' "$key" | call revert
systemctl stop "awg31-firewall-$key.timer"
[[ "$(iptables -w -S INPUT)" == "$before" && ! -e /run/awg31-firewall-pending.json ]]
[[ ! -e /etc/awg31-panel/firewall.json ]]
FWTEST
fi
codes="$(for _ in $(seq 1 14); do https -o /dev/null -w '%{http_code}\n' https://203.0.113.10:$NGX_PORT/login; done | sort | uniq -c)"
echo "$codes"
grep -q ' 429$' <<<"$codes" || fail 'sign-in requests are not rate limited'
grep -q ' 200$' <<<"$codes" || fail 'every sign-in request was rejected'
step 'Panel address list (1.2): console and panel, real Nginx, /sub/ open, a list put back when not confirmed'
# 127.0.0.2 is another source address on lo: Nginx sees it as a visitor that is not on the list.
from2(){ curl --noproxy '*' -ksS --max-time 10 --interface 127.0.0.2 --resolve 203.0.113.10:$NGX_PORT:127.0.0.1 -o /dev/null -w '%{http_code}' "$@"; }
code_after(){ local want="$1" got=''; shift; for _ in $(seq 1 10); do got="$(from2 "$@" || :)"; [[ "$got" == "$want" ]] && return 0; sleep 1; done; echo "got $got, wanted $want" >&2; return 1; }
code_after 403 "https://203.0.113.10:$NGX_PORT/health" || fail 'a visitor off the list reached the panel'
code_after 404 "https://203.0.113.10:$NGX_PORT/sub/awg0/$(printf 'Z%.0s' {1..43})" || fail '/sub/ is not open to everyone'
# Output first, then grep: grep -q stops reading early, and under pipefail the writer's broken pipe fails the step.
said="$(awg31 panel-allow 198.51.100.7,127.0.0.2)"; echo "$said"
grep -q '198.51.100.7, 127.0.0.2' <<<"$said" || fail 'the console did not change the list'
code_after 200 "https://203.0.113.10:$NGX_PORT/health" || fail 'an address added from the console cannot open the panel'
said="$(awg31 panel-allow)"; echo "$said"
grep -q 'The panel opens for: 198.51.100.7, 127.0.0.2' <<<"$said" || fail 'the console does not show the list'
# From the panel: without the visitor's own address it is refused; ticked, it applies and waits three minutes.
panel_password="$(cat /root/awg31-initial-password.txt)"     # the installation above made a new one
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"password": os.environ["PW"], "mode": "list", "entries": [{"net": "198.51.100.7", "label": "office"}], "addr": "127.0.0.2"}))')"
said="$(panel_call panel-allow-set "$reply")"; grep -q 'does not include the address' <<<"$said" || fail "the panel saved a list that shuts its administrator out: $said"
reply="$(PW="$panel_password" python3 -c 'import json,os; print(json.dumps({"password": os.environ["PW"], "mode": "list", "entries": [{"net": "198.51.100.7", "label": "office"}], "addr": "127.0.0.2", "ack": True}))')"
said="$(panel_call panel-allow-set "$reply")"; grep -q '"pending": true' <<<"$said" || fail "the panel did not apply the list: $said"
code_after 403 "https://203.0.113.10:$NGX_PORT/health" || fail 'the list from the panel is not in effect'
said="$(systemctl list-timers --all)"; grep -q awg31-panel-allow-revert <<<"$said" || fail 'no timer puts the list back'
# The timer fires only after three minutes: let the pending record expire and run what the timer runs.
python3 - <<'PY'
import json
p = '/var/lib/awg31-panel/panel-allow-pending.json'
r = json.load(open(p)); r['until'] -= 600; json.dump(r, open(p, 'w'))
PY
said="$("$MGR" panel-allow-timeout </dev/null)"; grep -q '"reverted": true' <<<"$said" || fail "the timer did not put the list back: $said"
code_after 200 "https://203.0.113.10:$NGX_PORT/health" || fail 'the previous list did not come back'
grep -q 'panel_allow_reverted' /var/log/awg31-panel/audit.jsonl || fail 'the put-back is not in the audit log'
nginx -t

awg31 port 18083
# `nginx reload` hands over to new workers asynchronously: allow it a moment.
proxied=0
for _ in $(seq 1 10); do
    if https -f https://203.0.113.10:$NGX_PORT/health >/dev/null 2>&1; then proxied=1; break; fi
    sleep 1
done
((proxied)) || fail 'HTTPS proxy lost the panel after the port change'
grep -q '127.0.0.1:18083;' /etc/nginx/conf.d/awg31-panel.conf || fail 'Nginx site still points to the old port'

if [[ "${CI:-}" == true && -z "${AWG31_SMOKE_FROM:-}" ]] && command -v ufw >/dev/null; then
    step 'Real UFW in isolated network and mount namespaces'
    unshare --net --mount --propagation private python3 "$ROOT/tests/smoke/check_native.py" ufw
fi
# Run only inside the disposable Rocky VM after the remaining connectivity tests.
if [[ "${CI:-}" == true && "$ROOT" == /root/src && -f /etc/rocky-release ]]; then
    step 'Real firewalld on an unused dummy interface in the Rocky test VM'
    if ! command -v firewall-cmd >/dev/null; then dnf -y -q install firewalld; fi
    systemctl start firewalld
    python3 "$ROOT/tests/smoke/check_native.py" firewalld
fi

bash /usr/local/libexec/awg31/scripts/uninstall.sh --purge --yes
[[ ! -e /etc/nginx/conf.d/awg31-panel.conf ]] || fail 'Nginx site left behind'
nginx -t

printf '\nSMOKE TEST PASSED\n'
