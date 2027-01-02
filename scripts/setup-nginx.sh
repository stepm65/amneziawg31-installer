#!/usr/bin/env bash
# Optional HTTPS reverse proxy for the local-only AWG31 web panel.
# Can also be run after initial installation: sudo bash scripts/setup-nginx.sh --interactive
# Modes: self-signed, existing (your PEM files), letsencrypt (0.45: a free trusted certificate for a
# domain, issued and renewed by certbot through an HTTP check on port 80, which is open only meanwhile).
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/os-support.sh"
proxy_log() { printf '[AWG31/Nginx] %s\n' "$*"; }
proxy_die() { printf '[AWG31/Nginx ERROR] %s\n' "$*" >&2; exit 1; }
proxy_ask() { local var="$1" prompt="$2" fallback="$3" reply; read -r -p "$prompt [$fallback]: " reply </dev/tty; printf -v "$var" '%s' "${reply:-$fallback}"; }
proxy_ask_yes() { local prompt="$1" ans; read -r -p "$prompt [y/N]: " ans </dev/tty; [[ "${ans,,}" == 'y' || "${ans,,}" == 'yes' || "$ans" == 'д' ]]; }

# Host strings are inserted as Nginx config tokens and certificate SANs.
# Reject metacharacters, IPv6, schemes, paths and wildcard hostnames.
proxy_validate_host() {
    python3 - "$1" <<'PY'
import ipaddress,re,sys
v=sys.argv[1]
try:
    ip=ipaddress.ip_address(v)
    if ip.version != 4: raise ValueError('IPv4 only')
except ValueError:
    if (not v or len(v)>253 or not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?',v) or
        any(not 1 <= len(s) <= 63 or s.startswith('-') or s.endswith('-') for s in v.split('.'))):
        sys.exit('Invalid hostname; use DNS name or IPv4 address, without scheme/port/path')
PY
}
proxy_validate_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535)) || proxy_die "Invalid TCP port: $1"
}
proxy_validate_certificate() {
    local cert="$1" key="$2" cert_public key_public
    [[ "$cert" = /* && "$key" = /* && -f "$cert" && -f "$key" ]] || proxy_die 'Certificate and key must be existing absolute file paths'
    openssl x509 -in "$cert" -noout -checkend 86400 >/dev/null || proxy_die 'Certificate invalid or expires in less than 24 hours'
    openssl pkey -in "$key" -passin pass: -noout >/dev/null 2>&1 || proxy_die 'Private key cannot be read without a password'
    cert_public="$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)"
    key_public="$(openssl pkey -in "$key" -passin pass: -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
    [[ "$cert_public" == "$key_public" ]] || proxy_die 'Certificate and private key do not match'
}
# Comma- or space-separated IPv4 addresses/CIDRs allowed to open the panel.
# 1.3: who may open the panel now (the site's allow lines without 127.0.0.1), so that running the
# wizard again for a new certificate or port does not drop the list set in the panel or the console.
proxy_current_allow() {
    local conf="${AWG31_NGINX_SITE:-/etc/nginx/conf.d/awg31-panel.conf}" list
    [[ -f "$conf" ]] || { echo all; return; }
    list="$(sed -n 's/^    allow \([0-9./]*\);$/\1/p' "$conf" | grep -vx '127\.0\.0\.1' | paste -sd, - || :)"
    echo "${list:-all}"
}
# The panel's own list keeps labels and the VPN networks of the servers there are now.
proxy_allow_follow() {
    [[ -x /usr/local/sbin/awg31mgr ]] || return 0
    /usr/local/sbin/awg31mgr panel-allow-refresh </dev/null >/dev/null 2>&1 || proxy_log 'WARNING: the VPN networks of the panel address list were not updated'
}
proxy_validate_allow() {
    python3 - "$1" <<'PY'
import ipaddress,re,sys
for item in filter(None, re.split(r'[,\s]+', sys.argv[1])):
    try:
        if ipaddress.ip_network(item, strict=False).version != 4: raise ValueError
    except ValueError:
        sys.exit(f'Invalid IPv4 address or CIDR in the allow list: {item[:40]}')
PY
}
# Routers fetch their configuration from anywhere: the 256-bit token in the
# address is the key, so the panel's address allow list does not apply here.
proxy_subscription_location() {
    cat <<EOF
    location /sub/ {
        allow all;
        limit_req zone=awg31_sub burst=10 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:${1};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 30s;
        access_log off;
    }
EOF
}
# Client lists from other panels (x-ui.db, wg-easy.db) are bigger than the 1 MiB the
# rest of the panel needs; only this one address takes up to 64 MiB, behind the same allow list.
proxy_import_location() {
    cat <<EOF
    location = /maintenance/import {
        client_max_body_size 64m;
        proxy_pass http://127.0.0.1:${1};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 120s;
    }
EOF
}
# 0.47: a backup file uploaded from a computer (up to 20 MiB) for a restore.
proxy_upload_location() {
    cat <<EOF
    location = /maintenance/backup/upload {
        client_max_body_size 24m;
        proxy_pass http://127.0.0.1:${1};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_read_timeout 120s;
    }
EOF
}
# An older site gets the upload location next to the others (with a backup, if nginx -t accepts it).
proxy_add_upload() {
    local conf="${AWG31_NGINX_SITE:-/etc/nginx/conf.d/awg31-panel.conf}" port backup
    [[ -f "$conf" ]] || return 0
    grep '^# AWG31 managed virtual host' "$conf" >/dev/null || return 0
    grep 'location = /maintenance/backup/upload' "$conf" >/dev/null && return 0
    port="$(sed -nE 's#^[[:space:]]*proxy_pass http://127\.0\.0\.1:([0-9]+);.*#\1#p' "$conf" | head -n1)"
    [[ "$port" =~ ^[0-9]+$ ]] || { proxy_log 'Cannot find the panel port in the Nginx site; upload location not added'; return 0; }
    backup="$conf.awg31-before-upload"
    cp -p -- "$conf" "$backup"
    if python3 - "$conf" "$(proxy_upload_location "$port")" <<'PY' && { [[ -n "${AWG31_NGINX_SITE:-}" ]] || nginx -t >/dev/null 2>&1; }
import sys
path, block = sys.argv[1], sys.argv[2]
text = open(path).read()
marker = '    location /sub/ {' if '    location /sub/ {' in text else '    location / {'
if marker not in text:
    sys.exit(1)
text = text.replace(marker, block + '\n\n' + marker, 1)
open(path, 'w').write(text)
PY
    then
        [[ -n "${AWG31_NGINX_SITE:-}" ]] || systemctl reload nginx 2>/dev/null || :
        rm -f -- "$backup"
        proxy_log 'Nginx: added the location for backups uploaded from a computer'
    else
        cp -p -- "$backup" "$conf"; rm -f -- "$backup"
        proxy_log 'Nginx: could not add the backup upload location; the site is unchanged'
    fi
}
# An older site gets the import location before the subscription one (with a backup, if nginx -t accepts it).
proxy_add_import() {
    local conf="${AWG31_NGINX_SITE:-/etc/nginx/conf.d/awg31-panel.conf}" port backup
    [[ -f "$conf" ]] || return 0
    grep -q '^# AWG31 managed virtual host' "$conf" || return 0
    grep -q 'location = /maintenance/import' "$conf" && return 0
    port="$(sed -nE 's#^[[:space:]]*proxy_pass http://127\.0\.0\.1:([0-9]+);.*#\1#p' "$conf" | head -n1)"
    [[ "$port" =~ ^[0-9]+$ ]] || { proxy_log 'Cannot find the panel port in the Nginx site; import location not added'; return 0; }
    backup="$conf.awg31-before-import"
    cp -p -- "$conf" "$backup"
    if python3 - "$conf" "$(proxy_import_location "$port")" <<'PY' && { [[ -n "${AWG31_NGINX_SITE:-}" ]] || nginx -t >/dev/null 2>&1; }
import sys
path, block = sys.argv[1], sys.argv[2]
text = open(path).read()
marker = '    location /sub/ {' if '    location /sub/ {' in text else '    location / {'
if marker not in text:
    sys.exit(1)
text = text.replace(marker, block + '\n\n' + marker, 1)
open(path, 'w').write(text)
PY
    then
        [[ -n "${AWG31_NGINX_SITE:-}" ]] || systemctl reload nginx 2>/dev/null || :
        rm -f -- "$backup"
        proxy_log 'Nginx: added the import location for client lists from other panels'
    else
        cp -p -- "$backup" "$conf"; rm -f -- "$backup"
        proxy_log 'Nginx: could not add the import location; the site is unchanged'
    fi
}
# An Nginx site made by an older version gets the subscription location added
# (once, with a backup, and only if nginx -t accepts the result).
# Sites written before 0.32.2 cut the panel off after 30 seconds (a 504 on long actions).
proxy_raise_timeout() {
    local conf="${AWG31_NGINX_SITE:-/etc/nginx/conf.d/awg31-panel.conf}" backup
    [[ -f "$conf" ]] || return 0
    grep -q '^# AWG31 managed virtual host' "$conf" || return 0
    backup="$conf.awg31-before-timeout"
    cp -p -- "$conf" "$backup"
    if python3 - "$conf" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path).read()
start = text.find('    location / {')
if start < 0:
    sys.exit(2)
end = text.find('\n    }', start)
block = text[start:end]
new = re.sub(r'proxy_read_timeout 30s;', 'proxy_read_timeout 240s;', block, count=1)
if new == block:
    sys.exit(2)                       # already raised, or set by hand
open(path, 'w').write(text[:start] + new + text[end:])
PY
    then
        if [[ -n "${AWG31_NGINX_SITE:-}" ]] || nginx -t >/dev/null 2>&1; then
            [[ -n "${AWG31_NGINX_SITE:-}" ]] || systemctl reload nginx 2>/dev/null || :
            rm -f -- "$backup"
            proxy_log 'Nginx: the panel may now answer for up to 240 seconds'
        else
            cp -p -- "$backup" "$conf"; rm -f -- "$backup"
            proxy_log 'Nginx: could not raise the panel timeout; the site is unchanged'
        fi
    else
        rm -f -- "$backup"
    fi
}
proxy_add_subscription() {
    local conf="${AWG31_NGINX_SITE:-/etc/nginx/conf.d/awg31-panel.conf}" port backup
    [[ -f "$conf" ]] || return 0
    grep -q '^# AWG31 managed virtual host' "$conf" || { proxy_log "$conf is not ours; add a /sub/ location by hand"; return 0; }
    grep -q 'location /sub/' "$conf" && return 0
    port="$(sed -nE 's#^[[:space:]]*proxy_pass http://127\.0\.0\.1:([0-9]+);.*#\1#p' "$conf" | head -n1)"
    [[ "$port" =~ ^[0-9]+$ ]] || { proxy_log 'Cannot find the panel port in the Nginx site; subscription location not added'; return 0; }
    backup="$conf.awg31-before-sub"
    cp -p -- "$conf" "$backup"
    if python3 - "$conf" "$(proxy_subscription_location "$port")" <<'PY' && { [[ -n "${AWG31_NGINX_SITE:-}" ]] || nginx -t >/dev/null 2>&1; }
import sys
path, block = sys.argv[1], sys.argv[2]
text = open(path).read()
zone = 'limit_req_zone $binary_remote_addr zone=awg31_login:10m rate=10r/m;\n'
marker = '    location / {'
if zone not in text or marker not in text:
    sys.exit(1)
text = text.replace(zone, zone + 'limit_req_zone $binary_remote_addr zone=awg31_sub:10m rate=30r/m;\n', 1)
text = text.replace(marker, block + '\n\n' + marker, 1)
open(path, 'w').write(text)
PY
    then
        [[ -n "${AWG31_NGINX_SITE:-}" ]] || systemctl reload nginx 2>/dev/null || :
        rm -f -- "$backup"
        proxy_log 'Nginx: added the /sub/ location for router subscriptions'
    else
        cp -p -- "$backup" "$conf"; rm -f -- "$backup"
        proxy_log 'Nginx: could not add the /sub/ location; the site is unchanged'
    fi
}
proxy_render_config() {
    local domain="$1" https_port="$2" panel_port="$3" cert="$4" key="$5" allow="${6:-}" access='' item
    for item in ${allow//,/ }; do access+="    allow ${item};"$'\n'; done
    # The installer's own health check connects from this host.
    if [[ -n "$access" ]]; then access="    allow 127.0.0.1;"$'\n'"${access}    deny all;"$'\n'; fi
    # Inputs must be validated before calling this function when writing config.
    cat <<EOF
# AWG31 managed virtual host. Do not store certificates or keys in this file.
# TLS listener is IPv4-only; the panel backend stays on 127.0.0.1.
# Sign-in attempts are limited per address before they reach the panel.
limit_req_zone \$binary_remote_addr zone=awg31_login:10m rate=10r/m;
limit_req_zone \$binary_remote_addr zone=awg31_sub:10m rate=30r/m;
server {
    listen ${https_port} ssl;
    server_name ${domain};

    ssl_certificate ${cert};
    ssl_certificate_key ${key};
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    server_tokens off;
    client_max_body_size 1m;

    add_header X-Content-Type-Options nosniff always;
    add_header X-Frame-Options DENY always;
    add_header Referrer-Policy no-referrer always;
    add_header Strict-Transport-Security "max-age=31536000" always;
${access}
    location = /login {
        limit_req zone=awg31_login burst=5 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:${panel_port};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

$(proxy_import_location "$panel_port")

$(proxy_upload_location "$panel_port")

$(proxy_subscription_location "$panel_port")

    location / {
        proxy_pass http://127.0.0.1:${panel_port};
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        # Some panel actions take minutes (a backup check, connecting the bot, country lists).
        proxy_read_timeout 240s;
        proxy_buffering off;
    }
}
EOF
}
proxy_self_signed_cert() {
    local host="$1" dir="$2" cert="$3" key="$4" san
    if [[ "$host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then san="IP:$host"; else san="DNS:$host"; fi
    [[ -d "$dir/certs" && -d "$dir/private" ]] || proxy_die "Standard TLS directories not found in $dir"
    [[ ! -e "$cert" && ! -e "$key" ]] || proxy_die "Certificate files already exist: $cert / $key (not overwritten)"
    openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
        -subj "/CN=$host" -addext "subjectAltName=$san" \
        -keyout "$key" -out "$cert" >/dev/null 2>&1 || proxy_die 'Self-signed certificate generation failed'
    chmod 600 "$key"
    chmod 644 "$cert"
    proxy_validate_certificate "$cert" "$key"
}
# Port 80 for Let's Encrypt: the HTTP check of the domain (and of every renewal); everything else goes to HTTPS.
proxy_render_acme() {
    local domain="$1" https_port="$2" target
    target="https://${domain}"; [[ "$https_port" == 443 ]] || target+=":${https_port}"
    cat <<EOF
# AWG31 managed: the Let's Encrypt HTTP check for ${domain} (issue and renewal), other requests go to HTTPS.
server {
    listen 80;
    server_name ${domain};
    server_tokens off;

    location ^~ /.well-known/acme-challenge/ {
        root ${ACME_WEBROOT};
        default_type text/plain;
    }

    location / {
        return 301 ${target}\$request_uri;
    }
}
EOF
}
ACME_WEBROOT=/var/www/awg31-acme
# 1.26.3: the page "Welcome to nginx" of the package holds port 80 and gets in the way of certbot.
# Prints its file when it is switched on and nobody has changed it; a site of the administrator is never named here.
NGINX_ETC=/etc/nginx
proxy_vendor_site() {
    local site="$NGINX_ETC/sites-enabled/default" file="$NGINX_ETC/sites-available/default" known
    if [[ "$AWG31_OS_FAMILY" == deb ]]; then
        [[ -L "$site" && "$(readlink -f "$site")" == "$(readlink -f "$file")" ]] || return 0
        known="$(dpkg-query -W -f='${Conffiles}\n' nginx-common nginx 2>/dev/null | awk '$1=="/etc/nginx/sites-available/default" {print $2; exit}')"
        # Our own change for a kernel without IPv6 leaves the original beside it.
        if [[ -f "$file.awg31-before-ipv6" ]]; then file="$file.awg31-before-ipv6"; fi
        if [[ -n "$known" && "$(md5sum <"$file" | cut -d' ' -f1)" == "$known" ]]; then echo "$site"; fi
    elif proxy_vendor_block check "$NGINX_ETC/nginx.conf"; then
        echo "$NGINX_ETC/nginx.conf"
    fi
}
# Rocky Linux and its relatives have that server inside nginx.conf: found by all of its lines, commented out as a whole.
proxy_vendor_block() {
    python3 - "$1" "$2" <<'PY'
import re, sys
action, path = sys.argv[1:]
lines = open(path, encoding='utf-8').read().split('\n')
start = next((i for i, x in enumerate(lines) if re.fullmatch(r'    server \{\s*', x)), None)
end = None if start is None else next((i for i in range(start, len(lines)) if re.fullmatch(r'    \}\s*', lines[i])), None)
if end is None: sys.exit(1)
allowed = (r'listen\s+(\[::\]:)?80( default_server)?;', r'server_name\s+_;', r'root\s+/usr/share/nginx/html;', r'include /etc/nginx/default\.d/\*\.conf;',
           r'error_page [0-9 ]+ /(404|50x)\.html;', r'location = /(404|50x)\.html \{', r'location / \{', r'\}', r'#.*', '')
body = [x.strip() for x in lines[start+1:end]]
if not any(x.startswith('root') for x in body) or not all(any(re.fullmatch(p, x) for p in allowed) for x in body): sys.exit(1)
if action == 'off':
    lines[start:end+1] = ['# AWG31: the welcome page of the package is off, port 80 is free.'] + ['#' + x for x in lines[start:end+1]]
    open(path, 'w', encoding='utf-8').write('\n'.join(lines))
PY
}
# Switches it off; what was there is kept as /root/awg31-off.nginx-default.STAMP and goes back when the setup fails.
proxy_vendor_site_off() {
    local site="$1" kept="/root/awg31-off.nginx-default.$2"
    if [[ -L "$site" ]]; then
        mv -- "$site" "$kept"
        moved+=("$site|$kept")
    else
        cp -a -- "$site" "$kept"                         # with its SELinux label: it may go back
        moved+=("$site|$kept")
        proxy_vendor_block off "$site"
    fi
    proxy_log "The welcome page of Nginx is off: port 80 stays free for your own sites and certbot"
}
# 1.0.1: another site that already answers for HOST on PORT (read from `nginx -T` on stdin), one
# file per line. Two sites with one name on one address:port make Nginx drop the later one.
proxy_find_clash() {
    python3 -c '
import re, sys
host, port, skip = sys.argv[1], sys.argv[2], set(sys.argv[3:])
found, name, text = [], None, sys.stdin.read()
parts = re.split(r"^# configuration file (.+):$", text, flags=re.M)
for i in range(1, len(parts) - 1, 2):
    name, body = parts[i].strip(), parts[i + 1]
    if name in skip: continue
    body = re.sub(r"#[^\n]*", "", body)
    for block in re.finditer(r"\bserver\s*\{", body):
        depth, j = 1, block.end()
        while depth and j < len(body):
            depth += {"{": 1, "}": -1}.get(body[j], 0); j += 1
        inner = body[block.end():j]
        listens = re.findall(r"^\s*listen\s+([^;\s]+)", inner, re.M)
        names = " ".join(re.findall(r"^\s*server_name\s+([^;]+);", inner, re.M)).split()
        on_port = any(re.fullmatch(r"(?:\*:|0\.0\.0\.0:)?" + re.escape(port), item) for item in listens)
        if on_port and host in names and name not in found: found.append(name)
print("\n".join(found))
' "$1" "$2" "${@:3}"
}
ACME_CONF=/etc/nginx/conf.d/awg31-acme.conf
# 1.26.3: kept here, where Nginx does not read it; scripts/acme-port.sh switches it on for a request.
ACME_KEPT=/etc/nginx/awg31-acme.conf
ACME_HOOK=/usr/local/libexec/awg31/scripts/acme-port.sh
# Let's Encrypt issues certificates for names, not for addresses.
proxy_is_ipv4() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
proxy_install_certbot() {
    command -v certbot >/dev/null 2>&1 && return 0
    proxy_log "Installing certbot (the Let's Encrypt client)"
    if [[ "$AWG31_OS_FAMILY" == deb ]]; then
        DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends certbot
    else
        rpm -q epel-release >/dev/null 2>&1 || dnf -y install epel-release
        dnf -y install certbot
    fi
    command -v certbot >/dev/null 2>&1 || proxy_die 'certbot is not available'
}
# Renewals: the packaged timer runs `certbot renew`; the deploy hook reloads Nginx with the new certificate.
proxy_enable_renewal() {
    local timer
    for timer in certbot.timer certbot-renew.timer snap.certbot.renew.timer; do
        if systemctl list-unit-files "$timer" --no-legend 2>/dev/null | grep "^$timer" >/dev/null; then
            systemctl enable --now "$timer" >/dev/null 2>&1 && { proxy_log "Renewal: $timer"; return 0; }
        fi
    done
    proxy_log 'WARNING: no certbot renewal timer found; add `certbot renew` to cron'
}
proxy_firewall_offer() {
    local port="$1" answer
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        if proxy_ask_yes "Open TCP/$port in firewalld for external panel access?"; then
            if firewall-cmd --permanent --add-port="$port/tcp" >/dev/null && firewall-cmd --reload >/dev/null; then
                proxy_log "firewalld: opened TCP/$port; verify active zone policy and upstream firewall"
            else
                proxy_log "WARNING: firewall-cmd failed to open TCP/$port; configure it manually"
            fi
        else
            proxy_log "TCP/$port not opened in firewalld"
        fi
    elif command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
        if proxy_ask_yes "Open TCP/$port with UFW for external panel access?"; then
            ufw allow "$port/tcp" || proxy_log "WARNING: UFW did not open TCP/$port"
        else
            proxy_log "TCP/$port not opened in UFW"
        fi
    elif [[ "${PROXY_INTERACTIVE:-0}" == 1 ]] && [[ "$(python3 "$ROOT/scripts/awg31-firewall.py" detect)" == iptables* ]]; then
        python3 "$ROOT/scripts/awg31-firewall.py" configure </dev/tty || proxy_log 'Check sudo awg31 firewall'
    fi
}
proxy_interactive() {
    local answer certs=() item n offered=0 names='' host='vpn.example.net' why
    # 2.0: certificates that are on this server already.
    mapfile -t certs < <(AWG31_SELINUX="$([[ "$(getenforce 2>/dev/null || :)" == Enforcing ]] && echo yes || echo no)" python3 "$ROOT/scripts/find-certs.py" list 2>/dev/null || :)
    if [[ ${#certs[@]} -gt 0 ]]; then
        offered=4
        proxy_log 'Certificates found on this server:'
        for n in "${!certs[@]}"; do printf '  %s = %s (%s days left)\n' "$((n + 4))" "$(cut -f4 <<<"${certs[$n]}")" "$(cut -f3 <<<"${certs[$n]}")"; done
    fi
    proxy_ask answer "Reverse proxy: 0 = no Nginx, 1 = self-signed TLS, 2 = existing certificate/key, 3 = Let's Encrypt (a domain, TCP/80 open)$( ((offered)) && echo ', or the number of a certificate above')" "$offered"
    if [[ "$answer" =~ ^[4-9]$ && -n "${certs[answer - 4]:-}" ]]; then
        item="${certs[answer - 4]}" answer=2
        AWG31_PROXY_CERT="$(cut -f1 <<<"$item")" AWG31_PROXY_KEY="$(cut -f2 <<<"$item")" names="$(cut -f4 <<<"$item")"
        for item in $names; do [[ "$item" == *'*'* ]] || { host="$item"; break; }; done
    fi
    case "$answer" in
        0) AWG31_PROXY_MODE=none ;;
        1) AWG31_PROXY_MODE=self-signed ;;
        2) AWG31_PROXY_MODE=existing ;;
        3) AWG31_PROXY_MODE=letsencrypt ;;
        *) proxy_die 'Enter 0, 1, 2 or 3' ;;
    esac
    if [[ "$AWG31_PROXY_MODE" != none ]]; then
        proxy_ask AWG31_PROXY_HOST 'Domain or IPv4 for Nginx HTTPS (without https://)' "$host"
        proxy_ask AWG31_PROXY_HTTPS_PORT 'Public HTTPS TCP port' '443'
        proxy_ask AWG31_PANEL_PORT 'Local panel TCP port' '8080'
        proxy_ask AWG31_PROXY_ALLOW 'IPv4 addresses/CIDRs allowed to open the panel, comma-separated (all = everyone)' "$(proxy_current_allow)"
        [[ "$AWG31_PROXY_ALLOW" != all ]] || AWG31_PROXY_ALLOW=''
        if [[ "$AWG31_PROXY_MODE" == existing && -z "$names" ]]; then
            proxy_ask AWG31_PROXY_CERT 'Absolute path to certificate/fullchain PEM' '/etc/letsencrypt/live/vpn.example.net/fullchain.pem'
            proxy_ask AWG31_PROXY_KEY 'Absolute path to unencrypted private key PEM' '/etc/letsencrypt/live/vpn.example.net/privkey.pem'
        fi
        if [[ "$AWG31_PROXY_MODE" == existing ]] && ! why="$(python3 "$ROOT/scripts/find-certs.py" check "$AWG31_PROXY_CERT" "$AWG31_PROXY_KEY" "$AWG31_PROXY_HOST" 2>&1)" && [[ "$why" == host ]]; then
            proxy_ask_yes "The certificate is not for $AWG31_PROXY_HOST: browsers will warn, and a management panel will not accept it. Go on anyway?" || proxy_die 'Nothing changed'
        fi
        if [[ "$(getenforce 2>/dev/null || :)" == Enforcing ]] && command -v getsebool >/dev/null 2>&1 &&
           getsebool httpd_can_network_connect 2>/dev/null | grep -- '--> off' >/dev/null; then
            proxy_log 'SELinux Enforcing: Nginx requires httpd_can_network_connect=on for localhost proxying.'
            proxy_ask_yes 'Allow this SELinux boolean change?' || proxy_die 'Nginx reverse proxy not configured without SELinux permission'
            AWG31_PROXY_SELINUX_ACK=yes
        fi
    fi
}
proxy_main() {
    local mode host https_port panel_port cert key cert_dir conf occupied site_created=0 generated=0 changed_ipv6_vendor=0
    local selinux_changed=0 acme_created=0 replace_site=0 stamp moved=() clash item fresh_nginx=0 vendor_site
    if [[ "${1:-}" == --add-subscription ]]; then proxy_add_subscription; proxy_add_import; proxy_add_upload; proxy_raise_timeout; return 0; fi
    if [[ "${1:-}" == --interactive ]]; then PROXY_INTERACTIVE=1; proxy_interactive; elif [[ $# -ne 0 ]]; then proxy_die 'Usage: sudo bash scripts/setup-nginx.sh [--interactive]'; fi
    mode="${AWG31_PROXY_MODE:-none}"
    case "$mode" in none|self-signed|existing|letsencrypt) ;; *) proxy_die 'Invalid Nginx mode';; esac
    if [[ "$mode" == none ]]; then proxy_log 'No reverse proxy selected: panel remains bound to 127.0.0.1'; return 0; fi
    [[ $EUID -eq 0 ]] || proxy_die 'Run as root'
    awg31_detect_os
    host="${AWG31_PROXY_HOST:-}"
    https_port="${AWG31_PROXY_HTTPS_PORT:-443}"
    panel_port="${AWG31_PANEL_PORT:-8080}"
    proxy_validate_host "$host"
    proxy_validate_port "$https_port"
    proxy_validate_port "$panel_port"
    [[ "$https_port" != "$panel_port" ]] || proxy_die 'HTTPS port must differ from panel localhost port'
    proxy_validate_allow "${AWG31_PROXY_ALLOW:-}"
    if [[ "$mode" == letsencrypt ]] && proxy_is_ipv4 "$host"; then
        proxy_die "Let's Encrypt issues certificates for a domain, not for an IP address: $host"
    fi
    # Use standard TLS certificate directories to retain SELinux labels on Rocky.
    if [[ "$AWG31_OS_FAMILY" == rpm ]]; then
        cert_dir=/etc/pki/tls
        cert="$cert_dir/certs/awg31-selfsigned.crt"
        key="$cert_dir/private/awg31-selfsigned.key"
    else
        cert_dir=/etc/ssl
        cert="$cert_dir/certs/awg31-selfsigned.crt"
        key="$cert_dir/private/awg31-selfsigned.key"
    fi
    if [[ "$mode" == existing ]]; then
        cert="${AWG31_PROXY_CERT:-}"
        key="${AWG31_PROXY_KEY:-}"
        [[ "$cert" =~ ^/[A-Za-z0-9._/@+:-]+$ && "$key" =~ ^/[A-Za-z0-9._/@+:-]+$ ]] || proxy_die 'Certificate path contains unsupported characters'
        [[ -f "$cert" && -f "$key" ]] || proxy_die 'Certificate/key files not found'
        if ! command -v openssl >/dev/null 2>&1; then
            if [[ "$AWG31_OS_FAMILY" == deb ]]; then
                DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true install -y openssl
            else
                dnf -y install openssl
            fi
        fi
        proxy_validate_certificate "$cert" "$key"
    fi
    conf=/etc/nginx/conf.d/awg31-panel.conf
    if [[ -e "$conf" ]]; then
        # 1.0.1: interactively, the panel's own site can be replaced (another certificate, port or mode).
        [[ "${PROXY_INTERACTIVE:-0}" == 1 ]] || proxy_die "Nginx config already exists: $conf (no overwrite). Edit it manually or back it up first."
        proxy_log "The panel already has a site: $conf"
        proxy_ask_yes 'Replace it? The current one is kept in /root and comes back if the setup fails' || proxy_die 'Nothing changed'
        replace_site=1
    fi
    # Up-front collision check: an existing nginx may share 443 with a new named vhost.
    occupied="$(ss -H -ltnp "sport = :$https_port" 2>/dev/null || :)"
    if [[ -n "$occupied" ]] && ! grep -q 'nginx' <<<"$occupied"; then
        proxy_die "TCP/$https_port is occupied by another service; Nginx config not installed"
    fi
    if [[ "$mode" == letsencrypt ]]; then
        [[ ! -e "$ACME_CONF" || "$replace_site" == 1 ]] || proxy_die "Nginx config already exists: $ACME_CONF (no overwrite)"
        occupied="$(ss -H -ltnp 'sport = :80' 2>/dev/null || :)"
        if [[ -n "$occupied" ]] && ! grep -q 'nginx' <<<"$occupied"; then
            proxy_die "TCP/80 is occupied by another service: Let's Encrypt cannot check the domain"
        fi
    fi
    if [[ "$(getenforce 2>/dev/null || :)" == Enforcing ]]; then
        # SELinux does not ordinarily allow Nginx to bind arbitrary TCP ports.
        # Require the default port rather than changing security policy implicitly.
        [[ "$https_port" == 443 ]] || proxy_die 'With SELinux Enforcing use HTTPS port 443; custom port requires manual semanage port labeling'
        if command -v getsebool >/dev/null 2>&1 && getsebool httpd_can_network_connect 2>/dev/null | grep -- '--> off' >/dev/null; then
            [[ "${AWG31_PROXY_SELINUX_ACK:-}" == yes ]] || proxy_die 'SELinux blocks proxy-to-localhost; allow httpd_can_network_connect explicitly first'
        fi
    fi
    command -v curl >/dev/null || proxy_die 'curl is required to check panel health'
    curl --noproxy '*' -4fsS --connect-timeout 2 --max-time 5 "http://127.0.0.1:$panel_port/health" >/dev/null || proxy_die "Panel not healthy on 127.0.0.1:$panel_port"
    proxy_cleanup_on_error() {
        local exit_code=$?
        if ((exit_code != 0)); then
            if ((site_created || acme_created)); then
                rm -f -- "$conf"
                if ((acme_created)); then rm -f -- "$ACME_CONF" "$ACME_KEPT"; fi
                if systemctl is-active --quiet nginx 2>/dev/null; then nginx -t && systemctl reload nginx || :; fi
            fi
            if ((acme_created)) && [[ -f /etc/awg31-panel/firewall.json ]]; then python3 "$ROOT/scripts/awg31-firewall.py" sync </dev/null >/dev/null || :; fi
            if ((generated)); then rm -f -- "$cert" "$key"; fi
            for item in "${moved[@]}"; do mv -f -- "${item#*|}" "${item%%|*}" || :; done
            if ((${#moved[@]})) && systemctl is-active --quiet nginx 2>/dev/null; then nginx -t && systemctl reload nginx || :; fi
            if ((selinux_changed)); then setsebool -P httpd_can_network_connect off || :; fi
            # Vendor files may have been adjusted only on a fresh install with
            # IPv6 unavailable; restore exact backups on a failed setup.
            if ((changed_ipv6_vendor)); then
                for vendor_conf in /etc/nginx/sites-available/default /etc/nginx/nginx.conf; do
                    if [[ -f "${vendor_conf}.awg31-before-ipv6" ]]; then
                        cp -p -- "${vendor_conf}.awg31-before-ipv6" "$vendor_conf" || :
                    fi
                done
            fi
            proxy_log 'Nginx setup failed; AWG VPN and web panel remain installed. Newly added site config rolled back.'
        fi
        return "$exit_code"
    }
    trap proxy_cleanup_on_error EXIT
    if command -v nginx >/dev/null 2>&1; then
        nginx -t || proxy_die 'Existing nginx configuration is invalid; nothing modified'
    else
        fresh_nginx=1
        proxy_log "Installing nginx and openssl with $AWG31_OS_FAMILY package manager"
        if [[ "$AWG31_OS_FAMILY" == deb ]]; then
            DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends nginx openssl
        else
            dnf -y install nginx openssl
        fi
        if [[ ! -e /proc/net/if_inet6 ]]; then
            # IPv6 kernel unavailable: newly installed vendor default may bind [::]:80.
            # Back up and comment out only exactly matching default listener lines.
            for vendor_conf in /etc/nginx/sites-available/default /etc/nginx/nginx.conf; do
                [[ -f "$vendor_conf" ]] || continue
                if grep -Eq '^[[:space:]]*listen[[:space:]]+\[::\]:80([^;]*);[[:space:]]*$' "$vendor_conf"; then
                    [[ ! -e "${vendor_conf}.awg31-before-ipv6" ]] || proxy_die "Backup path already exists: ${vendor_conf}.awg31-before-ipv6"
                    cp -p -- "$vendor_conf" "${vendor_conf}.awg31-before-ipv6"
                    changed_ipv6_vendor=1
                    sed -Ei '/^[[:space:]]*listen[[:space:]]+\[::\]:80([^;]*);[[:space:]]*$/s@^@# AWG31 IPv4-only vendor listener: @' "$vendor_conf"
                    proxy_log "Disabled vendor IPv6 :80 listener in $vendor_conf (backup retained)"
                fi
            done
        fi
    fi
    command -v openssl >/dev/null || proxy_die 'OpenSSL not installed'
    [[ -d /etc/nginx/conf.d ]] || proxy_die 'Missing /etc/nginx/conf.d'
    grep -Eq '^[[:space:]]*include[[:space:]]+/etc/nginx/conf\.d/\*\.conf[[:space:]]*;' /etc/nginx/nginx.conf ||
        proxy_die 'nginx.conf does not include conf.d/*.conf; refusing to edit existing nginx.conf'
    nginx -t || proxy_die 'Nginx configuration invalid before changes'
    stamp="$(date +%Y%m%d-%H%M%S)"
    vendor_site="$(proxy_vendor_site || :)"
    if [[ -n "$vendor_site" ]]; then
        # An Nginx that was here before us may serve files from the folder of this page: then a person decides.
        if ((fresh_nginx)); then proxy_vendor_site_off "$vendor_site" "$stamp"
        elif [[ "${PROXY_INTERACTIVE:-0}" == 1 ]] && proxy_ask_yes 'The welcome page of Nginx is still on, on port 80. Turn it off?'; then proxy_vendor_site_off "$vendor_site" "$stamp"
        else proxy_log "The welcome page of Nginx stays on, on port 80 ($vendor_site)"; fi
        nginx -t || proxy_die 'Nginx configuration invalid without its welcome page'
    fi
    if [[ "$replace_site" == 1 ]]; then
        for item in "$conf" "$ACME_CONF"; do
            [[ -e "$item" ]] || continue
            mv -- "$item" "/root/$(basename "$item").$stamp.bak"
            moved+=("$item|/root/$(basename "$item").$stamp.bak")
            proxy_log "Kept the previous site as /root/$(basename "$item").$stamp.bak"
        done
    fi
    clash="$(nginx -T 2>/dev/null | proxy_find_clash "$host" "$https_port" "$conf" "$ACME_CONF" || :)"
    if [[ -n "$clash" ]]; then
        proxy_log "Another Nginx site already answers for $host on port $https_port:"
        printf '    %s\n' $clash
        proxy_log 'With two such sites Nginx keeps only one, and the other is silently ignored.'
        [[ "${PROXY_INTERACTIVE:-0}" == 1 ]] || proxy_die "Turn that site off or choose another port or name; nothing changed"
        proxy_ask_yes 'Turn it off? It is moved to /root and comes back if the setup fails' ||
            proxy_die 'Nothing changed: turn that site off or choose another port or name'
        for item in $clash; do
            [[ -e "$item" && "$item" == /etc/nginx/* ]] || proxy_die "Cannot move $item"
            mv -- "$item" "/root/awg31-off.$(basename "$item").$stamp"
            moved+=("$item|/root/awg31-off.$(basename "$item").$stamp")
            proxy_log "Turned off: $item (kept as /root/awg31-off.$(basename "$item").$stamp)"
        done
        nginx -t || proxy_die 'Nginx configuration invalid after turning the other site off'
    fi
    if [[ "$mode" == letsencrypt ]]; then
        proxy_install_certbot
        install -d -m 755 "$ACME_WEBROOT"
        if command -v restorecon >/dev/null 2>&1; then restorecon -R "$ACME_WEBROOT" || :; fi
        # certbot remembers this path for the renewals.
        [[ "$ROOT/scripts/acme-port.sh" -ef "$ACME_HOOK" ]] || install -D -o root -g root -m 755 "$ROOT/scripts/acme-port.sh" "$ACME_HOOK"
        if [[ -e "$ACME_KEPT" ]]; then
            mv -- "$ACME_KEPT" "/root/awg31-acme.conf.$stamp.kept"
            moved+=("$ACME_KEPT|/root/awg31-acme.conf.$stamp.kept")
        fi
        acme_created=1
        proxy_render_acme "$host" "$https_port" >"$ACME_KEPT"
        chmod 644 "$ACME_KEPT"
        systemctl enable nginx >/dev/null
        if ! systemctl is-active --quiet nginx; then systemctl start nginx; fi
        "$ACME_HOOK" open || proxy_die "TCP/80 could not be opened: Let's Encrypt cannot check the domain"
        proxy_log "Requesting a Let's Encrypt certificate for $host (HTTP check on port 80)"
        certbot certonly --webroot -w "$ACME_WEBROOT" -d "$host" --non-interactive --agree-tos \
            --register-unsafely-without-email --keep-until-expiring --deploy-hook 'systemctl reload nginx' ||
            proxy_die "Let's Encrypt did not issue the certificate: $host must point to this server and TCP/80 must be open from the internet (provider and server firewalls)"
        cert="/etc/letsencrypt/live/$host/fullchain.pem"
        key="/etc/letsencrypt/live/$host/privkey.pem"
        proxy_validate_certificate "$cert" "$key"
        "$ACME_HOOK" adopt                               # closes the port; the renewals open it by themselves
        proxy_enable_renewal
    fi
    if [[ "$mode" == self-signed ]]; then
        [[ ! -e "$cert" && ! -e "$key" ]] || proxy_die 'Self-signed files already exist; not overwriting them'
        generated=1  # remove partial key/cert on OpenSSL failure
        proxy_self_signed_cert "$host" "$cert_dir" "$cert" "$key"
    fi
    # Keep config private during installation; nginx master is root.
    proxy_render_config "$host" "$https_port" "$panel_port" "$cert" "$key" "${AWG31_PROXY_ALLOW:-}" >"$conf"
    chmod 644 "$conf"
    site_created=1
    nginx -t
    if [[ "$(getenforce 2>/dev/null || :)" == Enforcing ]] && command -v getsebool >/dev/null 2>&1 &&
       getsebool httpd_can_network_connect 2>/dev/null | grep -- '--> off' >/dev/null; then
        setsebool -P httpd_can_network_connect on
        selinux_changed=1
    fi
    systemctl enable nginx >/dev/null
    if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
    # Resolve locally so the test does not depend on external DNS/firewalls.
    # A reload answers before the new port is there: a refused connection is tried again.
    if ! curl --noproxy '*' -kfsS --connect-timeout 3 --max-time 8 --retry 8 --retry-delay 1 --retry-connrefused \
          --resolve "$host:$https_port:127.0.0.1" "https://$host:$https_port/health" >/dev/null; then
        proxy_die 'HTTPS proxy health check failed; inspect nginx logs / SELinux before retrying'
    fi
    # Firewall changes require explicit confirmation when run interactively. The
    # installer also defers firewall decisions to this step after proxy works.
    if [[ "${AWG31_PROXY_SKIP_FIREWALL_PROMPT:-no}" != yes ]]; then proxy_firewall_offer "$https_port"; fi
    proxy_allow_follow
    proxy_log "Nginx configured: https://$host:$https_port -> http://127.0.0.1:$panel_port"
    if [[ "$mode" == self-signed ]]; then
        proxy_log 'Self-signed certificate: browser WILL warn until it is explicitly trusted; replace for production.'
    fi
    trap - EXIT
}
# Allow tests to import pure validation/rendering functions without side effects.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then proxy_main "$@"; fi
