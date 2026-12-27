"""Pure helpers of the panel: icons and HTML escaping, sizes and times, the TOTP check,
the DTLS probe packet, the router subscription script and the translator of controller errors.

Nothing here reads the panel's settings or calls the controller, so web.py imports these
as they are and tests can still replace web.py's own state (0.49: moved out of web.py).
"""
import base64
import hashlib
import hmac
import html
import math
import re
import subprocess
import time
from datetime import datetime


def _version_tuple(text):
    match = re.fullmatch(r'v?([0-9]+)\.([0-9]+)\.([0-9]+)', str(text or ''))
    return tuple(int(x) for x in match.groups()) if match else None


ICONS = {
    'pencil': '<path d="M15 5l4 4M4 20l5-1L21 7a2.8 2.8 0 0 0-4-4L5 15z"/>',
    'sun': '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    'moon': '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
    'contrast': '<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor" stroke="none"/>',
    'home': '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/>',
    'users': '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
    'settings': '<path d="M4 7h9m4 0h3M4 17h3m4 0h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    'server': '<rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
    'network': '<rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v6M5 17v-4h14v4"/>',
    'radio': '<circle cx="12" cy="12" r="2"/><path d="M16.2 7.8a6 6 0 0 1 0 8.4m-8.4 0a6 6 0 0 1 0-8.4m11.2-2.8a10 10 0 0 1 0 14M5 19a10 10 0 0 1 0-14"/>',
    'layers': '<path d="m12 2 9 5-9 5-9-5 9-5Zm-9 10 9 5 9-5M3 17l9 5 9-5"/>',
    'shield': '<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"/><path d="m9 12 2 2 4-4"/>',
    'globe': '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/>',
    'plus': '<path d="M12 5v14M5 12h14"/>',
    'file': '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>',
    'pause': '<path d="M9 5v14M15 5v14"/>',
    'play': '<path d="m8 5 11 7-11 7z"/>',
    'trash': '<path d="M3 6h18m-2 0-1 14H6L5 6m4 0V4h6v2M10 10v6M14 10v6"/>',
    'restart': '<path d="M20 7v5h-5"/><path d="M20 12a8 8 0 1 0-2.3 5.7"/>',
    'logout': '<path d="M10 17l5-5-5-5M15 12H3"/><path d="M12 3h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7"/>',
    'lock': '<rect x="4" y="10" width="16" height="12" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    'activity': '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
    'link': '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
    'search': '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    'clock': '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    'calendar': '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 11h18"/>',
    'info': '<circle cx="12" cy="12" r="10"/><path d="M12 11v6M12 7h.01"/>',
    'check': '<path d="m5 12 4 4L19 6"/>',
    'arrow': '<path d="M5 12h14m-6-6 6 6-6 6"/>',
    'menu': '<path d="M4 7h16M4 12h16M4 17h16"/>',
    'chevron-left': '<path d="m15 18-6-6 6-6"/>',
    'chevron-right': '<path d="m9 18 6-6-6-6"/>',
    'download': '<path d="M12 3v12m-4-4 4 4 4-4M4 17v4h16v-4"/>',
    'logs': '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>',
    'tag': '<path d="M3 12V4a1 1 0 0 1 1-1h8l9 9-9 9z"/><circle cx="7.5" cy="7.5" r="1.5"/>',
    'arrow-up': '<path d="M12 19V5M5 12l7-7 7 7"/>',
    'archive': '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v12h14V9M10 14h4"/>',
    'alert': '<path d="M12 3 2 21h20L12 3zM12 9v5M12 18h.01"/>',
    'more': '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
    'terminal': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 4 3-4 3m6 0h4"/>',
    'key': '<circle cx="8" cy="15" r="4"/><path d="m11 12 10-10m-5 5 3 3"/>',
    'list': '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    'bell': '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    'send': '<path d="M22 2 11 13M22 2l-7 20-4-9-9-4z"/>',
    'eye': '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    'cpu': '<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4"/>',
    'hard-drive': '<rect x="2" y="7" width="20" height="11" rx="2"/><path d="M6 14h.01M10 14h.01"/>',
    'route': '<circle cx="5" cy="6" r="2"/><circle cx="19" cy="18" r="2"/><path d="M5 8v7a3 3 0 0 0 3 3h9M19 16V9a3 3 0 0 0-3-3H9"/>',
    'x': '<path d="M18 6L6 18M6 6l12 12"/>',
    'upload': '<path d="M12 15V3m-4 4 4-4 4 4M4 17v4h16v-4"/>',

}


def icon(name, size=20):
    path = ICONS.get(name, ICONS['info'])
    return (f'<svg class="icon" width="{size}" height="{size}" viewBox="0 0 24 24" '
            'fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
            f'{path}</svg>')


def h(value):
    return html.escape(str(value), quote=True)


def human_size(value):
    """Bytes as B / KiB / MiB / GiB / TiB for tables (exact values stay in the API)."""
    try: n = float(value)
    except (TypeError, ValueError): return '—'
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if n < 1024 or unit == 'TiB':
            return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
        n /= 1024


def totp_step(secret, code):
    """RFC 6238 check with one step of clock drift; returns the matching time step or None."""
    code = str(code).strip().replace(' ', '')
    if not re.fullmatch(r'[0-9]{6}', code): return None
    try: key = base64.b32decode(secret, casefold=True)
    except ValueError: return None
    now = int(time.time() // 30)
    for step in (now, now - 1, now + 1):
        digest = hmac.new(key, step.to_bytes(8, 'big'), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = (int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000
        if hmac.compare_digest(f'{value:06d}', code): return step
    return None


def uptime_text(seconds, t):
    seconds = max(0, int(seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days: return t('dur_dh').format(d=days, h=hours)
    if hours: return t('dur_hm').format(h=hours, m=minutes)
    return t('dur_m').format(m=max(1, minutes))


def gib_format(value):
    return f'{int(value or 0)/1024**3:.3f}'.rstrip('0').rstrip('.') if value else '0'


def csv_cell(value):
    text = str(value if value is not None else '')
    # A cell that a spreadsheet would read as a formula is written as text.
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def certificate_pin(path):
    """sha256//… of a self-signed certificate's public key, so a router can trust exactly this one.
    Empty for a certificate from a public CA (it renews, and curl checks it the usual way)."""
    if not path:
        return ''
    try:
        names = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-subject', '-issuer', '-nameopt', 'compat'],
                               capture_output=True, text=True, timeout=10)
        lines = dict(line.split('=', 1) for line in names.stdout.splitlines() if '=' in line)
        if names.returncode or lines.get('subject', '').strip() != lines.get('issuer', '').strip():
            return ''
        pub = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-pubkey'], capture_output=True, timeout=10)
        der = subprocess.run(['openssl', 'pkey', '-pubin', '-outform', 'der'], input=pub.stdout, capture_output=True, timeout=10)
        if pub.returncode or der.returncode or not der.stdout:
            return ''
        return 'sha256//' + base64.b64encode(hashlib.sha256(der.stdout).digest()).decode()
    except (OSError, subprocess.SubprocessError, ValueError):
        return ''


def watchdog_script(url, pin, lang):
    """A small POSIX sh script for a router or container: it keeps the tunnel's .conf current."""
    note = ('Обновляет конфигурацию туннеля по ссылке-подписке AmneziaWG 3.1 Console.' if lang == 'ru'
            else 'Keeps the tunnel configuration current from an AmneziaWG 3.1 Console subscription.')
    return f'''#!/bin/sh
# {note}
#   sh awg-sub.sh          check once (for cron: */5 * * * *)
#   sh awg-sub.sh --loop   check every INTERVAL seconds
# Needs curl (BusyBox wget works only for a certificate from a public CA).
URL='{url}'
PIN='{pin}'
IFACE="${{AWG_IFACE:-awg0}}"                                   # the tunnel interface = the .conf file name
CONF="${{AWG_CONF:-/etc/amnezia/amneziawg/$IFACE.conf}}"
INTERVAL="${{AWG_INTERVAL:-300}}"
STALE="${{AWG_STALE:-180}}"                                    # seconds without a handshake = tunnel broken

log() {{ echo "awg-sub: $*"; command -v logger >/dev/null 2>&1 && logger -t awg-sub "$*"; return 0; }}

device() {{  # this router's ID for the link: the first router to fetch it becomes the only one
    raw=''
    [ -s /etc/machine-id ] && raw="$(cat /etc/machine-id)"
    [ -n "$raw" ] || raw="$(cat /sys/class/net/*/address 2>/dev/null | grep -v '^00:00:00:00:00:00$' | sort | head -n 1)"
    if [ -z "$raw" ]; then
        [ -s "$CONF.device" ] || {{ head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$CONF.device"; chmod 600 "$CONF.device"; }}
        raw="$(cat "$CONF.device")"
    fi
    if command -v sha256sum >/dev/null 2>&1; then printf '%s %s' "$raw" "$URL" | sha256sum | cut -c1-64
    elif command -v openssl >/dev/null 2>&1; then printf '%s %s' "$raw" "$URL" | openssl dgst -sha256 | sed 's/.*= *//' | cut -c1-64
    fi
}}
DEVICE="$(device)"

about() {{  # what the panel shows its administrator about this router: name, model, system
    clean() {{ tr -d '\\000' | tr '\\n' ' ' | tr -cd ' -~' | tr -d ';="' | cut -c1-64 | sed 's/^ *//; s/ *$//'; }}
    model=''
    for file in /tmp/sysinfo/model /sys/firmware/devicetree/base/model /sys/class/dmi/id/product_name; do
        [ -z "$model" ] && [ -r "$file" ] && model="$(clean < "$file" 2>/dev/null)"
    done
    system="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | head -n 1 | clean)"
    printf 'host=%s; model=%s; os=%s; kernel=%s' "$(uname -n | clean)" "$model" "$system" "$(uname -rm | clean)"
}}
ABOUT="$(about)"

fetch() {{  # $1 = file; prints the HTTP status
    etag=''; [ -f "$CONF.etag" ] && etag="$(cat "$CONF.etag")"
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$PIN" ]; then
            curl -sS --max-time 25 -k --pinnedpubkey "$PIN" -H "If-None-Match: $etag" -H "X-AWG31-Device: $DEVICE" -H "X-AWG31-About: $ABOUT" -D "$1.h" -o "$1" -w '%{{http_code}}' "$URL" 2>/dev/null || echo 000
        else
            curl -sS --max-time 25 -H "If-None-Match: $etag" -H "X-AWG31-Device: $DEVICE" -H "X-AWG31-About: $ABOUT" -D "$1.h" -o "$1" -w '%{{http_code}}' "$URL" 2>/dev/null || echo 000
        fi
    elif [ -z "$PIN" ] && wget -q -T 25 -O "$1" "$URL"; then
        echo 200
    else
        echo 000
    fi
}}

stale() {{
    last="$(awg show "$IFACE" latest-handshakes 2>/dev/null | awk '{{print $2}}' | sort -n | tail -n 1)"
    [ -z "$last" ] || [ "$last" -eq 0 ] || [ $(( $(date +%s) - last )) -gt "$STALE" ]
}}

check() {{
    tmp="$CONF.new"
    code="$(fetch "$tmp")"
    if [ "$code" = 000 ] && stale; then
        # The broken tunnel may carry the default route: ask again without it.
        awg-quick down "$IFACE" >/dev/null 2>&1
        code="$(fetch "$tmp")"
        [ "$code" = 200 ] || awg-quick up "$IFACE" >/dev/null 2>&1
    fi
    case "$code" in
        200)
            if grep -q '^\\[Interface\\]' "$tmp" && ! cmp -s "$tmp" "$CONF"; then
                [ -f "$CONF" ] && cp "$CONF" "$CONF.bak"
                mv "$tmp" "$CONF"; chmod 600 "$CONF"
                sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' "$tmp.h" 2>/dev/null | tr -d '\\r' > "$CONF.etag"
                log "new configuration, restarting $IFACE"
                awg-quick down "$IFACE" >/dev/null 2>&1
                awg-quick up "$IFACE" || {{ log 'the new configuration failed, going back'; mv "$CONF.bak" "$CONF"; awg-quick up "$IFACE"; }}
            else
                sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' "$tmp.h" 2>/dev/null | tr -d '\\r' > "$CONF.etag"
                ip link show "$IFACE" >/dev/null 2>&1 || awg-quick up "$IFACE" >/dev/null 2>&1
            fi ;;
        304) ip link show "$IFACE" >/dev/null 2>&1 || awg-quick up "$IFACE" >/dev/null 2>&1 ;;
        403) log 'the client is switched off in the panel' ;;
        404) log 'the subscription link is no longer valid: ask for a new one' ;;
        409) log 'the link is tied to another router: ask the administrator to unbind it' ;;
        *) log "the subscription is not reachable (HTTP $code)" ;;
    esac
    rm -f "$tmp" "$tmp.h"
}}

if [ "${{1:-}}" = --loop ]; then
    while :; do check; sleep "$INTERVAL"; done
else
    check
fi
'''


def dtls_client_hello():
    """A DTLS 1.2 ClientHello as a WebRTC browser sends it (use_srtp included); the random field changes on every send."""
    suites = bytes.fromhex('c02bc02fcca9cca8c009c013c00ac014009c002f0035')
    extensions = b''.join((
        bytes.fromhex('00170000'),                                 # extended_master_secret
        bytes.fromhex('ff01000100'),                               # renegotiation_info
        bytes.fromhex('000a0008') + bytes.fromhex('0006001d00170018'),   # supported_groups x25519, P-256, P-384
        bytes.fromhex('000b00020100'),                             # ec_point_formats
        bytes.fromhex('000d0014') + bytes.fromhex('0012040308040401050308050501080606010201'),  # signature_algorithms
        bytes.fromhex('000e0007') + bytes.fromhex('000400070001') + b'\x00',  # use_srtp: AEAD_AES_128_GCM, AES128_CM_SHA1_80
    ))
    tail = (b'\x00' + b'\x00' + len(suites).to_bytes(2, 'big') + suites + b'\x01\x00'
            + len(extensions).to_bytes(2, 'big') + extensions)
    body_len = 2 + 32 + len(tail)
    handshake = b'\x01' + body_len.to_bytes(3, 'big') + b'\x00\x00' + b'\x00\x00\x00' + body_len.to_bytes(3, 'big')
    record = b'\x16\xfe\xff' + b'\x00\x00' + b'\x00' * 6 + (len(handshake) + body_len).to_bytes(2, 'big')
    return '<b 0x' + (record + handshake + b'\xfe\xfd').hex() + '><r 32><b 0x' + tail.hex() + '>'


def duration_text(seconds, lang):
    seconds = max(0, int(seconds))
    hours, minutes = seconds // 3600, seconds % 3600 // 60
    if hours >= 24: return f'{hours // 24} {"д" if lang == "ru" else "d"} {hours % 24} {"ч" if lang == "ru" else "h"}'
    if hours: return f'{hours} {"ч" if lang == "ru" else "h"} {minutes} {"мин" if lang == "ru" else "min"}'
    return f'{max(1, minutes)} {"мин" if lang == "ru" else "min"}'


MONTHS = {'ru': ('янв', 'фев', 'мар', 'апр', 'мая', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек'),
          'en': ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec')}


def nice_moment(moment, lang, form='dt', now=None):
    """1.22: one look of dates everywhere: 23 дек 22:00 in Russian, Dec 23, 10:00 PM in English.
    `form` lists the parts: d a date, t a time, ts a time with seconds, dt and dts both. The year is shown
    only when it is not the current one. The spaces do not break, so a date stays on one line."""
    english, day, clock = lang == 'en', '', ''
    if form[0] == 'd':
        month, year = MONTHS['en' if english else 'ru'][moment.month - 1], moment.year != (now or datetime.now(moment.tzinfo)).year
        day = f'{month} {moment.day}' if english else f'{moment.day} {month}'
        if year: day += f', {moment.year}' if english else f' {moment.year}'
        if form != 'd' and (english or year): day += ','
    if 't' in form:
        seconds = f':{moment.second:02}' if form.endswith('s') else ''
        clock = (f'{moment.hour % 12 or 12}:{moment.minute:02}{seconds} {"PM" if moment.hour > 11 else "AM"}' if english
                 else f'{moment.hour:02}:{moment.minute:02}{seconds}')
    return ' '.join(x for x in (day, clock) if x).replace(' ', '\u00a0')


def nice_bytes_max(value):
    """A round top for the scale: 1, 2 or 5 times a power of 1024 units."""
    value = max(int(value or 0), 1)
    unit = 1
    while value > unit * 1024 and unit < 1024 ** 4:
        unit *= 1024
    for step in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000):
        if value <= step * unit:
            return step * unit
    return 1024 * unit


CT_UNITS = (('B', 1), ('KiB', 1024), ('MiB', 1024 ** 2), ('GiB', 1024 ** 3), ('TiB', 1024 ** 4))


CT_STEPS = (0.1, 0.2, 0.25, 0.5, 1, 2, 2.5, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000)


def traffic_scale(peak):
    """Round steps in one unit, as few as fit the peak in at most five: 0, 50, 100, 150 MiB."""
    peak = max(int(peak or 0), 1)
    name, size = CT_UNITS[0]
    for unit_name, unit_size in CT_UNITS:
        if peak >= unit_size: name, size = unit_name, unit_size
    for step in CT_STEPS:
        if (size > 1 or step >= 1) and math.ceil(peak / (step * size) - 1e-9) <= 5: break
    return name, size, step, max(2, math.ceil(peak / (step * size) - 1e-9))


def traffic_label(value, unit):
    return '0' if not value else f'{value:g} {unit}'


def ua_short(agent):
    agent = str(agent or '')
    browser = next((name for pattern, name in ((r'Edg/', 'Edge'), (r'OPR/|Opera', 'Opera'), (r'YaBrowser/', 'Yandex'),
                                                (r'Firefox/', 'Firefox'), (r'Chrome/|CriOS/', 'Chrome'), (r'Version/.*Safari/', 'Safari'),
                                                (r'curl/', 'curl')) if re.search(pattern, agent)), '')
    system = next((name for pattern, name in ((r'iPhone|iPad', 'iOS'), (r'Android', 'Android'), (r'Windows', 'Windows'),
                                               (r'Mac OS X|Macintosh', 'macOS'), (r'CrOS', 'ChromeOS'), (r'Linux', 'Linux'))
                   if re.search(pattern, agent)), '')
    return ' · '.join(x for x in (browser, system) if x) or (agent[:40] or '—')


def ago(stamp, lang):
    seconds = max(0, int(time.time() - int(stamp or 0)))
    if seconds < 90: return 'только что' if lang == 'ru' else 'just now'
    return duration_text(seconds, lang) + (' назад' if lang == 'ru' else ' ago')


def prom_label(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')


def age_text(seconds, t):
    seconds = max(0, int(seconds or 0))
    if seconds < 3600: return t('age_min').format(n=max(1, seconds // 60))
    if seconds < 2 * 86400: return t('age_hours').format(n=seconds // 3600)
    return t('age_days').format(n=seconds // 86400)


def error_translator(table):
    """A function: controller message -> the same message from `table` (one language of
    locales/controller-errors.json), by the exact text or by a template whose {fields} stand for the
    varying parts. A label caught by a field ("Порт" in "Порт: …") is looked up on its own; an
    unfamiliar message comes back as it is (0.50)."""
    patterns = []
    for key, value in table.items():
        if '{' not in key: continue
        parts = re.split(r'\{([a-z0-9_]+)\}', key)
        regex = ''.join(re.escape(part) if i % 2 == 0 else f'(?P<{part}>.+?)' for i, part in enumerate(parts))
        patterns.append((len(''.join(parts[::2])), re.compile(regex + r'\Z', re.S), value))
    # The most specific template first: "VPN subnet overlaps {other}" before "{key} overlaps {key2}".
    patterns = [(pattern, value) for _, pattern, value in sorted(patterns, key=lambda item: -item[0])]

    def translate(message):
        text = str(message)
        if text in table: return table[text]
        for pattern, value in patterns:
            match = pattern.match(text)
            if match: return value.format(**{name: table.get(part, part) for name, part in match.groupdict().items()})
        return text
    return translate


# ---- 1.19: link quality in words. The panel's pages and the bot's report use the same functions, so they always agree.
QUALITY_TEXT = {
    'ru': dict(title='Качество связи', up='Доступность', delay='Задержка', loss='потери', breaks='Перерывов', down='простой', ms='мс',
               pp='п. п.', attention='Требуют внимания', better='Стало лучше', of='из 100', none='Все клиенты в порядке.',
               empty='За этот период нет измерений.', worst='хуже всего {a:02}:00–{b:02}:00', more='и ещё {n}',
               b='перерывы: {n}', u='доступность {n}', l='потери {n}', d='задержка {n}',
               months='января февраля марта апреля мая июня июля августа сентября октября ноября декабря'.split()),
    'en': dict(title='Link quality', up='Availability', delay='Round-trip time', loss='loss', breaks='Interruptions', down='downtime', ms='ms',
               pp='pp', attention='Need attention', better='Got better', of='of 100', none='All clients are fine.',
               empty='There are no measurements for this period.', worst='worst at {a:02}:00–{b:02}:00', more='and {n} more',
               b='interruptions: {n}', u='availability {n}', l='loss {n}', d='round-trip time {n}',
               months='January February March April May June July August September October November December'.split()),
}


def quality_figure(value, lang, digits=1, unit=''):
    if value is None: return '—'
    text = f'{value:.{digits}f}'
    if unit == '%' and value < 100 and float(text) == 100: text = '>99.99'
    return (text.replace('.', ',') if lang == 'ru' else text) + (f' {unit}' if unit else '')


def quality_dates(first, last, lang):
    """Two day numbers since 1970 as "14–20 December"."""
    names = QUALITY_TEXT[lang]['months']
    a, b = (time.gmtime(x * 86400) for x in (first, last))
    end = f'{b.tm_mday} {names[b.tm_mon - 1]}'
    if (a.tm_year, a.tm_mon) == (b.tm_year, b.tm_mon): return f'{a.tm_mday}–{end}'
    year = f' {a.tm_year}' if a.tm_year != b.tm_year else ''
    return f'{a.tm_mday} {names[a.tm_mon - 1]}{year} – {end}' + (f' {b.tm_year}' if year else '')


def quality_total(clients, key):
    """The totals of several clients: checks and answers weigh, not clients."""
    rows = [c[key] for c in clients if c[key]['checks']]
    checks, planned = sum(r['checks'] for r in rows), sum(r['planned'] for r in rows)
    replies = sum(r['replies'] for r in rows)
    known = [r for r in rows if r['breaks'] is not None]
    def mean(field):
        have = [r for r in rows if r[field] is not None]
        weight = sum(r['replies'] for r in have)
        return sum(r[field] * r['replies'] for r in have) / weight if weight else None
    return dict(checks=checks, up=100 * replies / (checks - planned) if checks > planned else None, avg=mean('avg'), loss=mean('loss'),
                breaks=sum(r['breaks'] for r in known) if known else None, downtime=sum(r['downtime'] for r in known) if known else None)


def quality_change(now, before, lang, unit='', digits=1, more_is_good=False):
    """(text with an arrow, True for better or False for worse), or ('', None) when nothing changed or is not known."""
    if now is None or before is None: return '', None
    change = round(now - before, digits)
    if not change: return '', None
    return ('▲ ' if change > 0 else '▼ ') + quality_figure(abs(change), lang, digits, unit), (change > 0) == more_is_good


def quality_report(clients, first, last, lang, settings):
    """The Telegram message: HTML with <b> only. clients carry 'iface' when there are several servers."""
    w = QUALITY_TEXT[lang]
    if settings.get('group'): clients = [c for c in clients if c['group'] == settings['group']]
    head = f"<b>📊 {w['title']} · {quality_dates(first, last, lang)}</b>" + (f"\n{h(settings['group'])}" if settings.get('group') else '')
    rated = [c for c in clients if c['score'] is not None]
    now, before = quality_total(clients, 'now'), quality_total(clients, 'before')
    if not now['checks']: return head + '\n' + w['empty']
    several = len({c.get('iface') for c in clients}) > 1
    name = lambda c: h(c['name']) + (f" · {h(c['iface'])}" if several else '')
    blocks = [head]
    if settings.get('totals', True):
        def value(key, digits, unit, good=False):
            change = quality_change(now[key], before[key], lang, w['pp'] if unit == '%' else unit, digits, good)[0]
            return quality_figure(now[key], lang, digits, unit) + (f' ({change})' if change else '')
        blocks[0] += (f"\n{w['up']} {value('up', 2, '%', True)}\n{w['delay']} {value('avg', 0, w['ms'])} · {w['loss']} {value('loss', 1, '%')}"
                      + ('' if now['breaks'] is None else f"\n{w['breaks']} {now['breaks']}"
                         + (f", {w['down']} {duration_text(now['downtime'], lang)}" if now['downtime'] else '')))
    if settings.get('attention', True):
        bad = sorted((c for c in rated if c['score'] < 80), key=lambda c: (c['score'], c['name']))
        lines = []
        for c in bad[:10]:
            why = {'breaks': w['b'].format(n=c['now']['breaks']), 'up': w['u'].format(n=quality_figure(c['now']['up'], lang, 2, '%')),
                   'loss': w['l'].format(n=quality_figure(c['now']['loss'], lang, 1, '%')),
                   'delay': w['d'].format(n=quality_figure(c['now']['avg'], lang, 0, w['ms']))}
            words = [why[k] for k in sorted(c['off'], key=c['off'].get, reverse=True)][:3]
            if c.get('worst'): words.append(w['worst'].format(a=c['worst'][0], b=c['worst'][1]))
            lines.append(f"{'🔴' if c['score'] < 70 else '🟡'} {name(c)}: {c['score']} {w['of']}\n      {', '.join(words)}")
        if len(bad) > 10: lines.append(w['more'].format(n=len(bad) - 10))
        blocks.append(f"<b>{w['attention']}</b>\n" + '\n'.join(lines) if lines else '🟢 ' + w['none'] if rated else '')
    if settings.get('better', True):
        up = sorted((c for c in rated if c['former'] is not None and c['score'] - c['former'] >= 5), key=lambda c: c['former'] - c['score'])
        if up: blocks.append(f"<b>{w['better']}</b>\n" + '\n'.join(f"🟢 {name(c)}: {c['former']} → {c['score']}" for c in up[:5]))
    return '\n\n'.join(b for b in blocks if b)


def quality_rows(clients, lang):
    """The rating as a table: the header and one row a client, the worst first, those without a rating last."""
    head = (['Клиент', 'Сервер', 'Группа', 'Оценка', 'Прошлая оценка', 'Доступность, %', 'Задержка, мс', 'Потери, %', 'Перерывы', 'Простой, мин', 'Проверок']
            if lang == 'ru' else
            ['Client', 'Server', 'Group', 'Rating', 'Previous rating', 'Availability, %', 'Round-trip time, ms', 'Loss, %', 'Interruptions', 'Downtime, min', 'Checks'])
    def number(value, digits): return '' if value is None else f'{value:.{digits}f}'.replace('.', ',' if lang == 'ru' else '.')
    rows = []
    for c in sorted(clients, key=lambda c: (c['score'] is None, c['score'] or 0, c['name'])):
        n = c['now']
        rows.append([c['name'], c.get('iface', ''), c['group'], number(c['score'], 0), number(c['former'], 0), number(n['up'], 3), number(n['avg'], 1),
                     number(n['loss'], 2), number(n['breaks'], 0), number(None if n['downtime'] is None else n['downtime'] / 60, 0), str(n['checks'])])
    return head, rows


def quality_csv(clients, lang, group=''):
    head, rows = quality_rows([c for c in clients if not group or c['group'] == group], lang)
    quote = lambda value: '"' + str(csv_cell(value)).replace('"', '""') + '"'
    return '\r\n'.join(';'.join(quote(v) for v in row) for row in [head, *rows]) + '\r\n'


# ---- 1.19: what known lines of the logs mean. (pattern, where to look, Russian, English)
LOG_HINTS = tuple((re.compile(pattern, re.I), place, ru, en) for pattern, place, ru, en in (
    (r'RTNETLINK answers: File exists', 'issues', 'Такой маршрут или адрес на сервере уже есть: его добавил другой интерфейс или прежний запуск. Проверьте пересечения сетей.',
     'The server already has this route or address: another interface or an earlier start added it. Check for overlapping networks.'),
    (r'Address already in use', 'ports', 'Порт занят другой программой. Выберите для сервера другой UDP-порт или освободите этот.',
     'Another program holds the port. Choose another UDP port for the server or free this one.'),
    (r'Unknown device type|Protocol not supported|module amneziawg not found|Module amneziawg not found', 'checks', 'Модуль ядра AmneziaWG не загружен или не подходит к этому ядру.',
     'The AmneziaWG kernel module is not loaded or does not fit this kernel.'),
    (r'No space left on device', 'storage', 'На диске нет места. Очистите журналы или старые резервные копии.', 'The disk is full. Clean up the logs or old backups.'),
    (r'terminated by other getUpdates|\b409\b.*Conflict|Conflict: ', 'telegram', 'С этим токеном работает ещё одна копия бота. Остановите её или выпустите новый токен в @BotFather.',
     'Another copy of the bot uses this token. Stop it or issue a new token in @BotFather.'),
    (r'getUpdates.*Unauthorized|Unauthorized.*getUpdates', 'telegram', 'Telegram не принимает токен: он отозван или введён с ошибкой.', 'Telegram does not accept the token: it was revoked or typed wrong.'),
    (r'getUpdates', 'telegram', 'Бот не смог связаться с Telegram и повторит попытку сам. Если это продолжается, проверьте доступ сервера к api.telegram.org.',
     'The bot could not reach Telegram and will retry by itself. If it goes on, check that the server can reach api.telegram.org.'),
    (r'Handshake for peer .* did not complete', '', 'Клиент не ответил: он выключен, без интернета или UDP до него не доходит. Само по себе это не ошибка сервера.',
     'The client did not answer: it is off, offline or UDP does not reach it. By itself this is not a fault of the server.'),
    (r'Invalid MAC of handshake|Invalid handshake initiation|Invalid header', '', 'Пришёл пакет с другим ключом или параметрами обфускации. Если такой клиент у вас есть, выдайте ему конфигурацию заново.',
     'A packet came with another key or other obfuscation parameters. If it is your client, issue its configuration again.'),
    (r'name resolution|Name or service not known|No address associated with hostname', '', 'Сервер не смог узнать адрес по имени. Проверьте DNS на сервере.', 'The server could not resolve a name. Check DNS on the server.'),
    (r'certificate verify failed', '', 'Сертификат другой стороны не прошёл проверку: он самоподписанный, просрочен или выдан на другое имя.',
     'The certificate of the other side failed the check: it is self-signed, expired or issued for another name.'),
    (r'Out of memory|oom-kill', 'checks', 'На сервере не хватило памяти, и система остановила процесс.', 'The server ran out of memory and the system stopped a process.'),
    (r'database is locked', '', 'База была занята другой операцией дольше обычного. Если повторяется, проверьте скорость диска.',
     'Another operation held the database longer than usual. If it repeats, check the speed of the disk.'),
))


def log_hint(text, lang):
    """(what it means, where to look) of a known line, else ('', '')."""
    return next(((ru if lang == 'ru' else en, place) for pattern, place, ru, en in LOG_HINTS if pattern.search(text)), ('', ''))


def log_source_name(source, lang):
    names = {'panel': ('Панель', 'Panel'), 'bot': ('Telegram-бот', 'Telegram bot'), 'helper': ('Помощник управления', 'Control helper'), 'sampler': ('Сбор статистики', 'Statistics'),
             'backup': ('Резервные копии', 'Backups'), 'kernel-check': ('Проверка ядра', 'Kernel check'), 'kernel': ('Модуль ядра', 'Kernel module')}
    return names[source][lang != 'ru'] if source in names else 'awg-quick@' + source.split(':', 1)[-1]


def log_alert(entries, more, lang):
    """The Telegram message about errors of the services: at most five of them."""
    blocks = []
    for e in entries[:5]:
        mark = ('🔴 Ошибка', '🔴 Error') if e['level'] == 'error' else ('🟡 Предупреждение', '🟡 Warning')
        text = e['text'] if len(e['text']) <= 300 else e['text'][:299] + '…'
        times = '' if e['count'] < 2 else f" (×{e['count']})"
        hint = log_hint(e['text'], lang)[0]
        blocks.append(f"<b>{mark[lang != 'ru']} · {h(log_source_name(e['source'], lang))}</b>{times}\n{h(text)}" + (f'\n{h(hint)}' if hint else ''))
    if more > 0: blocks.append(f'и ещё {more}' if lang == 'ru' else f'and {more} more')
    return '\n\n'.join(blocks)


# ---- 1.20: what an incident of many clients at once was, for the panel and the bot
MASS_TEXT = {
    'ru': dict(server=('Сервер или провайдер', 'Скорее всего, причина на стороне сервера или его провайдера',
                       'Перестали отвечать почти все клиенты сервера сразу. Так бывает, когда пропала связь у самого сервера.'),
               group=('Общая сеть группы {group}', 'Скорее всего, пропала общая сеть группы {group}',
                      'Не отвечали все клиенты этой группы, а остальные клиенты сервера оставались на связи.'),
               restart=('Смена настроек сервера', 'Совпало со сменой настроек сервера',
                        'В эту минуту менялись настройки сервера, при этом его туннель перезапускается.'),
               some=('Причина не ясна', 'Общая причина не ясна',
                     'Несколько клиентов пропали одновременно, но остальные работали. Возможно, у пропавших один провайдер.'),
               title='Массовый сбой', count='Не отвечают {n} из {total}', back='Массовый сбой закончился', all='Снова отвечают все: {n}',
               part='Снова отвечают {n} из {total}', left='Ещё не отвечают', open='Открыть разбор', since='Начало',
               worse='Связь стала хуже обычного', delay='задержка', loss='потери', jitter='джиттер', ms='мс', more='и ещё {n}'),
    'en': dict(server=('Server or its provider', 'Most likely the server or its provider',
                       'Almost all clients of the server stopped replying at once. This happens when the server itself loses its connection.'),
               group=('Shared network of {group}', 'Most likely the shared network of {group} went down',
                      'All clients of this group stopped replying while the other clients of the server stayed online.'),
               restart=('Server settings change', 'Coincided with a change of the server settings',
                        'The server settings were being changed at that minute; its tunnel restarts then.'),
               some=('Cause unclear', 'The common cause is unclear',
                     'Several clients went away at once while the others kept working. They may share a provider.'),
               title='Mass outage', count='Not replying: {n} of {total}', back='The mass outage is over', all='All reply again: {n}',
               part='Reply again: {n} of {total}', left='Still not replying', open='Open the analysis', since='Started',
               worse='The link is worse than usual', delay='delay', loss='loss', jitter='jitter', ms='ms', more='and {n} more')}


def mass_verdict(item, lang):
    """(short name, headline, explanation) of a mass incident."""
    return tuple(x.format(group=item.get('group') or '') for x in MASS_TEXT[lang][item['verdict']])


def mass_message(item, iface, lang, started):
    """The Telegram message that replaces one message a client."""
    w, names = MASS_TEXT[lang], [c['name'] for c in item['clients']]
    _, title, text = mass_verdict(item, lang)
    return (f"<b>⚠️ {w['title']} · {h(iface)}</b>\n{w['count'].format(n=len(names), total=item['total'])}\n{w['since']} · {h(started)}\n\n<b>{h(title)}</b>\n{h(text)}\n\n"
            + ', '.join(h(n) for n in names[:30]) + (' ' + w['more'].format(n=len(names) - 30) if len(names) > 30 else ''))


def mass_back(names, left, iface, lang):
    w, total = MASS_TEXT[lang], len(names)
    if not left: return f"<b>✅ {w['back']} · {h(iface)}</b>\n{w['all'].format(n=total)}"
    return f"<b>{w['title']} · {h(iface)}</b>\n{w['part'].format(n=total - len(left), total=total)}\n{w['left']}: " + ', '.join(h(n) for n in left[:30])


def worse_message(clients, lang):
    """Clients whose link became worse than usual, once a day each. clients carry 'iface'."""
    w, rows = MASS_TEXT[lang], []
    for c in clients[:15]:
        unit = '%' if c['metric'] == 'loss' else w['ms']
        digits = 1 if c['metric'] == 'loss' or c['now'] < 20 else 0
        rows.append(f"🟡 {h(c['name'])} · {h(c['iface'])}: {w[c['metric']]} {quality_figure(c['was'], lang, digits)} → {quality_figure(c['now'], lang, digits, unit)}")
    return f"<b>{w['worse']}</b>\n" + '\n'.join(rows) + ('\n' + w['more'].format(n=len(clients) - 15) if len(clients) > 15 else '')
