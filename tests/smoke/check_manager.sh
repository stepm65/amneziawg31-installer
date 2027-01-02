#!/usr/bin/env bash
# 2.0: end-to-end check of a management panel on a disposable machine (the GitHub Actions runner): installation without
# a VPN, a node over real HTTPS, an outage and the return, an update in place, backup and restore, removal.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
MGR=/usr/local/sbin/awg31mgr
step(){ printf '\n=== %s ===\n' "$*"; }
fail(){ printf 'SMOKE FAILED: %s\n' "$*" >&2; journalctl -u awg31-nodes -u awg31-panel -u awg31-helper -n 40 --no-pager >&2 || :; exit 1; }
trap 'printf "SMOKE FAILED: line %s\n" "$LINENO" >&2' ERR
[[ ${EUID} -eq 0 && ( "${CI:-}" == true || "${AWG31_SMOKE_ALLOW:-}" == yes ) ]] || { echo 'A disposable machine only' >&2; exit 1; }

step 'A certificate authority this machine trusts, two names'
mkdir -p /root/ca; cd /root/ca
openssl req -x509 -newkey rsa:2048 -nodes -days 60 -keyout ca.key -out ca.pem -subj '/CN=AWG31 Smoke CA' >/dev/null 2>&1
for name in manager node; do
    openssl req -newkey rsa:2048 -nodes -keyout "$name.key" -out "$name.csr" -subj "/CN=$name.awg31.test" >/dev/null 2>&1
    openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 60 -out "$name.pem" -extfile <(printf 'subjectAltName=DNS:%s.awg31.test' "$name") >/dev/null 2>&1
done
cp ca.pem /usr/local/share/ca-certificates/awg31-smoke.crt; update-ca-certificates >/dev/null
echo '127.0.0.1 manager.awg31.test node.awg31.test' >> /etc/hosts
forward_before="$(sysctl -n net.ipv4.ip_forward)"

step 'Unattended installation of a management panel'
export AWG31_UNATTENDED=1 AWG31_ROLE=manager AWG31_ENDPOINT=203.0.113.10 AWG31_PANEL_PORT=18080 AWG31_BACKUP_ENCRYPTION=yes \
       AWG31_NGINX_CHOICE=2 AWG31_NGINX_HOST=manager.awg31.test AWG31_NGINX_HTTPS_PORT=9443 AWG31_NGINX_CERT=/root/ca/manager.pem AWG31_NGINX_KEY=/root/ca/manager.key
bash "$ROOT/install.sh" | tee /tmp/manager-install.log
[[ "$(awg31 version)" == "$(cat "$ROOT/VERSION")" ]] || fail 'the version is not the one under test'
[[ "$(cat /etc/awg31-panel/role.json)" == '{"role": "manager"}' ]] || fail 'the role was not written'
if lsmod | grep -q '^amneziawg ' || command -v awg >/dev/null || ip link show awg0 >/dev/null 2>&1 || [[ -e /etc/amnezia/amneziawg/awg0.conf ]]; then fail 'a management panel got a VPN'; fi
[[ "$(sysctl -n net.ipv4.ip_forward)" == "$forward_before" && ! -e /etc/sysctl.d/96-awg31-network.conf && ! -e /etc/sysctl.d/96-awg31-ipv4.conf ]] || fail 'the routing of the machine was changed'
for unit in awg31-kernel-check.timer awg31-network.service; do ! systemctl is-enabled --quiet "$unit" 2>/dev/null || fail "$unit has nothing to do here"; done
python3 /usr/local/libexec/awg31/scripts/find-certs.py list | grep -q '/root/ca/manager.pem.*manager.awg31.test' || fail 'the certificate of this server is not found'
code(){ curl --noproxy '*' -s -o /tmp/manager-page -w '%{http_code}' "$@"; }
[[ "$(code https://manager.awg31.test:9443/health)" == 200 ]] || fail 'the panel does not open over HTTPS'
[[ "$(code https://manager.awg31.test:9443/servers)" == 404 && "$(code https://manager.awg31.test:9443/nodes)" == 401 || "$(code https://manager.awg31.test:9443/nodes)" == 303 ]] || fail 'the pages of a VPN server are open here'
"$MGR" nodes </dev/null | grep -q '"nodes": \[\]' || fail 'the list of nodes does not answer'
"$MGR" diagnostics </dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d); assert all(v["ok"] for v in d.values())' || fail 'the diagnostics are not in order'
runuser -u awgpanel -- cat /etc/awg31-panel/nodes.json >/dev/null 2>&1 && fail 'the panel reads the keys of the nodes'

step 'A node over HTTPS: the key, the preview, the service'
cat > /root/ca/node.py <<'PY'
import http.server, json, ssl, time
TOKEN = 't' * 43
class Node(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        good = self.path == '/node/v1/status' and self.headers.get('Authorization') == 'Bearer ' + TOKEN
        now = int(time.time())
        body = json.dumps({'v': 1, 'version': '2.0.0', 'node': 'a' * 24, 'at': now, 'host': {'cpu': 3, 'ram': 30, 'disk': 40, 'rx': 1000, 'tx': 2000, 'uptime': 500},
            'servers': [{'interface': 'awg0', 'subnet': '10.20.0.0/24', 'port': 51820, 'running': True, 'clients': 1, 'online': 1}],
            'clients': [{'name': 'alice', 'interface': 'awg0', 'ip': '10.20.0.5', 'enabled': True, 'handshake': now - 5, 'ping': 20}], 'events': [],
            'guard': {'cert': {'kind': 'own', 'days': 50, 'stage': 0}, 'dns': {'on': []}, 'backup': {'at': now, 'frequency': 'daily'}}}).encode()
        self.send_response(200 if good else 401); self.end_headers()
        if good: self.wfile.write(body)
server = http.server.ThreadingHTTPServer(('127.0.0.1', 9555), Node)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain('/root/ca/node.pem', '/root/ca/node.key')
server.socket = context.wrap_socket(server.socket, server_side=True); server.serve_forever()
PY
node_start(){ systemd-run --quiet --collect --unit=smoke-node python3 /root/ca/node.py; for _ in $(seq 1 20); do [[ "$(code https://node.awg31.test:9555/)" == 401 ]] && return 0; sleep 0.5; done; fail 'the node of the check did not start'; }
node_start
key(){ python3 -c 'import base64,json,sys; print("awgnode1:"+base64.urlsafe_b64encode(json.dumps({"h":"node.awg31.test","p":9555,"t":sys.argv[1]*43}).encode()).decode().rstrip("="))' "$1"; }
password="$(cat /root/awg31-initial-password.txt)"
ask(){ K="$1" N="$2" P="$3" python3 -c 'import json,os; e=os.environ; print(json.dumps({"key": e["K"], "name": e["N"], "note": "", "password": e["P"]}))'; }
ask "$(key x)" node "$password" | { "$MGR" node-preview 2>&1 || :; } | tee /tmp/said | grep -q 'does not accept this key' || { cat /tmp/said; fail 'a wrong key is not named'; }
ask "$(key t)" node "$password" | "$MGR" node-preview | grep -q '"clients": 1' || fail 'the node cannot be looked at'
# The same question the way the panel asks it: through the control helper, which drops its rights for it.
runuser -u awgpanel -- env K="$(key t)" /opt/awg31-panel/.venv/bin/python3 -c 'import json,os,sys; sys.path.insert(0,"/opt/awg31-panel"); import awg31client; r=awg31client.call("node-preview", json.dumps({"key": os.environ["K"]}), 60); print(r); assert r[0]==0 and json.loads(r[1])["clients"]==1' || fail 'the panel cannot look at a node'
ask "$(key t)" node 'wrong-password-0' | { "$MGR" node-add 2>&1 || :; } | grep -q 'Incorrect' || fail 'a node was added without the password'
ask "$(key t)" node "$password" | "$MGR" node-add | grep -q '"ok": true' || fail 'the node was not added'
[[ "$(stat -c '%U %a' /etc/awg31-panel/nodes.json)" == 'root 600' ]] || fail 'the keys of the nodes are open'
look(){ "$MGR" nodes </dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); n=d["nodes"][0]; print(n["state"], n.get("error",""), d["watching"], [c["name"] for c in (n["data"] or {}).get("clients",[])])'; }
for _ in $(seq 1 30); do [[ "$(look)" == "ok  True ['alice']" ]] && break; sleep 1; done
[[ "$(look)" == "ok  True ['alice']" ]] || { look; fail 'the service does not see the node'; }
pid="$(systemctl show -p MainPID --value awg31-nodes.service)"
[[ "$(stat -c %u "/proc/$pid")" -ge 61184 ]] || fail 'the service does not run as a user of its own'
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$pid/status" || fail 'the service has capabilities'
"$MGR" nodes </dev/null | grep -q "$(printf 't%.0s' $(seq 1 43))" && fail 'the key leaves root'
echo '{}' | "$MGR" nodes-ask | grep -q true || fail 'the nodes cannot be asked at once'

step 'An outage and the return'
systemctl stop smoke-node
for _ in $(seq 1 70); do "$MGR" sample-all </dev/null >/dev/null; grep -q '"node_down"' /var/log/awg31-panel/audit.jsonl && break; sleep 3; done
grep '"node_down"' /var/log/awg31-panel/audit.jsonl | grep -q 'node: refused' || { look; fail 'the outage was not noticed'; }
[[ "$(look)" == down* && "$(look)" == *alice* ]] || { look; fail 'the former data of a silent node are gone'; }
node_start
for _ in $(seq 1 30); do "$MGR" sample-all </dev/null >/dev/null; grep -q '"node_up"' /var/log/awg31-panel/audit.jsonl && break; sleep 3; done
grep -q '"node_up"' /var/log/awg31-panel/audit.jsonl || { look; fail 'the return was not noticed'; }
[[ "$(grep -c '"node_down"' /var/log/awg31-panel/audit.jsonl)" == 1 ]] || fail 'one outage was told more than once'

step 'Backup and restore'
made="$("$MGR" backup-create </dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')"
ID="$("$MGR" nodes </dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["nodes"][0]["id"])')" P="$password" python3 -c 'import json,os; print(json.dumps({"id": os.environ["ID"], "password": os.environ["P"]}))' | "$MGR" node-delete >/dev/null
"$MGR" nodes </dev/null | grep -q '"nodes": \[\]' || fail 'the node was not removed'
python3 /usr/local/libexec/awg31/scripts/restore-backup.py --check "$made" || fail 'the backup of a management panel is not accepted'
python3 /usr/local/libexec/awg31/scripts/restore-backup.py --apply "$made" || fail 'the backup cannot be restored'
for _ in $(seq 1 30); do [[ "$(look)" == ok* ]] && break; sleep 1; done
[[ "$(look)" == ok* ]] || { look; fail 'the restored node is not asked'; }

step 'Update in place'
bash "$ROOT/install.sh"
[[ "$(code https://manager.awg31.test:9443/health)" == 200 && "$(look)" == ok* ]] || { look; fail 'the update broke the management panel'; }
if systemctl is-enabled --quiet awg31-network.service 2>/dev/null || [[ -e /etc/sysctl.d/96-awg31-network.conf ]]; then fail 'the update gave it the parts of a VPN server'; fi
awg31 update-check; [[ "$(awg31 update-check)" == *'everything is as it was'* ]] || fail 'the check after the update found something'
doctor="$(awg31 doctor)"; echo "$doctor"
[[ "$doctor" == *'awg31-nodes: active'* && "$doctor" == *'node node'* ]] || fail 'the doctor does not know the management panel'

step 'Removal'
bash /usr/local/libexec/awg31/scripts/uninstall.sh --purge --yes
for path in /opt/awg31-panel /etc/awg31-panel/nodes.json /etc/awg31-panel/role.json /var/lib/private/awg31-nodes /etc/systemd/system/awg31-nodes.service; do [[ ! -e "$path" ]] || fail "$path was left behind"; done
printf '\nManagement panel: all checks passed\n'
