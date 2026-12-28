#!/usr/bin/env bash
# 1.26.3: TCP/80 is open only while Let's Encrypt checks the domain.
#   open   puts our small site on port 80 (certbot runs this before a request or a renewal that is due)
#   close  takes it away again (certbot runs this afterwards, also when the request failed)
#   adopt  tells certbot about both commands and closes the port that older versions kept open
# A file of its own: certbot remembers its path, so it has to work without the rest of the scripts.
set -Eeuo pipefail
ACME_SITE="${AWG31_ACME_SITE:-/etc/nginx/conf.d/awg31-acme.conf}"     # Nginx reads it: port 80 is open
ACME_KEPT="${AWG31_ACME_KEPT:-/etc/nginx/awg31-acme.conf}"            # Nginx does not read it: closed
ACME_RENEWAL="${AWG31_ACME_RENEWAL:-/etc/letsencrypt/renewal}"
ACME_WEBROOT=/var/www/awg31-acme
ACME_HOOK=/usr/local/libexec/awg31/scripts/acme-port.sh
log() { printf '[AWG31/port 80] %s\n' "$*"; }
ours() { [[ -f "$1" ]] && [[ "$(head -n1 "$1")" == '# AWG31 managed:'* ]]; }
nginx_holds_80() { [[ "$(ss -Hltnp 'sport = :80' 2>/dev/null || :)" == *nginx* ]]; }
domain_of() { sed -n 's/^ *server_name \([^ ;]*\);$/\1/p' "$1" | head -n1; }
# With other sites on port 80 the port says nothing about ours: a reload takes effect a moment later.
ours_answers() {
    local to; to="$(curl --noproxy '*' -4sS --max-time 3 -o /dev/null -w '%{redirect_url}' --resolve "$1:80:127.0.0.1" "http://$1/" 2>/dev/null || :)"
    [[ "$to" == "https://$1"* ]]
}
# Only the rules that AWG31 was allowed to keep in iptables: TCP/80 is among them while the site is there.
firewall_follow() {
    local tool; tool="$(dirname -- "$ACME_HOOK")/awg31-firewall.py"
    [[ -f /etc/awg31-panel/firewall.json && -f "$tool" ]] || return 0
    python3 "$tool" sync </dev/null >/dev/null || log 'WARNING: check TCP/80 with sudo awg31 firewall --check'
}
reload() { nginx -t >/dev/null 2>&1 && systemctl reload nginx; }
port_open() {
    local host
    ours "$ACME_KEPT" || { log "$ACME_KEPT is missing: run sudo awg31 nginx again"; return 1; }
    host="$(domain_of "$ACME_KEPT")"
    install -m 644 -- "$ACME_KEPT" "$ACME_SITE"
    if reload; then
        # Nginx answers a reload with success even when another program holds the port.
        for _ in {1..20}; do
            if nginx_holds_80 && ours_answers "$host"; then
                sleep 1                                   # the old workers of Nginx let the port go
                firewall_follow; log 'open for the domain check'; return 0
            fi
            sleep 0.5
        done
        if nginx_holds_80; then firewall_follow; log "WARNING: another site of Nginx answers for $host on port 80"; return 0; fi
    fi
    rm -f -- "$ACME_SITE"; reload || :
    log 'Nginx could not open TCP/80: another program holds it, or nginx -t reports an error'
    return 1
}
port_close() {
    ours "$ACME_SITE" || return 0
    rm -f -- "$ACME_SITE"
    reload || log 'WARNING: Nginx was not reloaded; check nginx -t'
    firewall_follow
    log 'closed'
}
# Prints what certbot does with the certificate of DOMAIN: hooked, free (it opens port 80 itself) or foreign.
renewal_hooks() {
    python3 - "$ACME_RENEWAL/$1.conf" "$ACME_WEBROOT" "$ACME_HOOK" <<'PY'
import os, re, sys
path, webroot, hook = sys.argv[1:]
try: text = open(path, encoding='utf-8').read()
except OSError: print('foreign'); sys.exit()
get = lambda name: (re.findall(rf'^{name}\s*=\s*(.*?)\s*$', text, re.M) or [''])[-1]
wanted = {'pre_hook': hook + ' open', 'post_hook': hook + ' close'}
if get('authenticator') == 'standalone': print('free'); sys.exit()
if get('authenticator') != 'webroot' or get('webroot_path').strip(', ') != webroot: print('foreign'); sys.exit()
if any(get(name) not in ('', line) for name, line in wanted.items()): print('foreign'); sys.exit()
new = re.sub(r'^(?:pre|post)_hook\s*=.*\n', '', text, flags=re.M)
new, done = re.subn(r'^\[renewalparams\][ \t]*\n', lambda m: m[0] + ''.join(f'{k} = {v}\n' for k, v in wanted.items()), new, count=1, flags=re.M)
if not done: print('foreign'); sys.exit()
if new != text:
    with open(path + '.awg31', 'w', encoding='utf-8') as out: out.write(new)
    os.chmod(path + '.awg31', os.stat(path).st_mode & 0o777); os.replace(path + '.awg31', path)
print('hooked')
PY
}
port_adopt() {
    local from="$ACME_SITE" host
    ours "$from" || from="$ACME_KEPT"
    ours "$from" || return 0
    host="$(domain_of "$from")"
    [[ -n "$host" && -x "$ACME_HOOK" ]] || return 0
    case "$(renewal_hooks "$host")" in
        hooked) ;;
        free) log "certbot opens port 80 by itself for $host" ;;
        *)  [[ "$from" != "$ACME_SITE" ]] ||
                log "TCP/80 stays open: the certificate of $host is not renewed by certbot through $ACME_WEBROOT, or it has hooks of its own"
            return 0 ;;
    esac
    if [[ "$from" == "$ACME_SITE" ]]; then install -m 644 -- "$ACME_SITE" "$ACME_KEPT"; port_close; fi
}
case "${1:-}" in
    open|close|adopt) "port_$1" ;;
    *) echo 'Usage: acme-port.sh open|close|adopt' >&2; exit 2 ;;
esac
