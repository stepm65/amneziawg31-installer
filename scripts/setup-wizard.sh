#!/usr/bin/env bash
# Setup wizard for Ubuntu 24.04/26.04 and Rocky Linux 9/10, started by install.sh.
# 0.44: check the server -> questions (quick, or every setting) -> summary -> installation.
# Nothing on the server changes before the summary is confirmed: the AmneziaWG 3.1 kernel
# module is built (prepare-awg31.sh) as the first step of the installation itself.
set -Eeuo pipefail
umask 077
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
UI=text                      # whiptail when there is a terminal and whiptail (see below)
on_error() {
    if [[ "$UI" == whiptail ]] && declare -F ui_failed >/dev/null && [[ -n "${WIZ_GAUGE_PID:-}" ]]; then ui_failed; fi
    echo "[ERROR] installation failed at line $1; see output above" >&2
}
trap 'on_error $LINENO' ERR

say() { printf '\n[%s] %s\n' 'AWG31' "$*"; }
die() {
    if [[ "$UI" == whiptail && -n "${WIZ_GAUGE_PID:-}" ]]; then ui_failed; fi
    echo "[ERROR] $*" >&2; exit 1
}
# Texts of the screens and of the plain questions, in Russian and English.
source "$DIR/scripts/wizard-ui.sh"
# L RU EN: a message in the language of the installation.
L() { if [[ "$WIZ_LANG" == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
# step PERCENT KEY: a progress bar step with whiptail, a heading otherwise.
step() { if [[ "$UI" == whiptail ]]; then ui_progress "$1" "$2"; else say "$(ui_t "s_$2")"; fi; }
UNATTENDED="${AWG31_UNATTENDED:-0}"
# 0.46: a dry run asks and checks everything, shows the summary and the answers, and changes nothing.
DRY_RUN="${AWG31_DRY_RUN:-0}"
# Interactive: ask, Enter keeps the value shown. Unattended: AWG31_<NAME> or the default.
ask() {
    local key="$1" text="$2" default="$3" preset="AWG31_$1" answer
    if [[ "$UNATTENDED" == 1 ]]; then
        answer="${!preset:-$default}"
        printf '%s: %s\n' "$text" "$answer"
    else
        read -r -p "$text [$default]: " answer
    fi
    printf -v "$key" '%s' "${answer:-$default}"
}
# Yes/no question. Unattended runs answer yes. "yes_default" makes Enter mean yes.
confirm() {
    local reply
    if [[ "$UNATTENDED" == 1 ]]; then return 0; fi
    # With screens every question is asked on the screens.
    if [[ "$UI" == whiptail ]]; then return 0; fi
    read -r -p "$1 " reply
    if [[ -z "$reply" && "${2:-}" == yes_default ]]; then return 0; fi
    [[ "${reply,,}" == y || "${reply,,}" == yes || "$reply" == 'д' || "$reply" == 'да' ]]
}

[[ $EUID -eq 0 ]] || die "$(L 'Запустите установку от root: bash install.sh' 'Run the installation as root: bash install.sh')"
[[ -f "$DIR/src/awg31ctl" && -f "$DIR/src/web.py" ]] || die "$(L 'Мастер запускается через install.sh из полного каталога проекта' 'The wizard runs through install.sh from the full project directory')"
source "$DIR/scripts/os-support.sh"
awg31_detect_os
case "$(uname -m)" in x86_64|aarch64) ;; *) die "$(L 'Поддерживаются x86_64 и aarch64' 'Supported CPUs: x86_64 and aarch64')";; esac
AWG31_OS_PRETTY="$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-}")"

# Screens (whiptail) when someone is at a terminal; plain questions with AWG31_UI=text or without whiptail.
if [[ "$UNATTENDED" != 1 && "${AWG31_UI:-auto}" != text && -t 0 && -t 1 && "${TERM:-dumb}" != dumb ]]; then
    if ! command -v whiptail >/dev/null 2>&1 && [[ "$AWG31_OS_FAMILY" == rpm && "$DRY_RUN" != 1 ]]; then
        dnf -q -y install newt >/dev/null 2>&1 || :          # whiptail lives in newt on Rocky
    fi
    if command -v whiptail >/dev/null 2>&1; then UI=whiptail; fi
fi
# The language: install.sh asks it first (AWG31_LANG); started alone, the wizard asks itself.
case "${AWG31_LANG:-}" in
    ru|en) WIZ_LANG="$AWG31_LANG" ;;
    *)
        if [[ "$UNATTENDED" == 1 ]]; then WIZ_LANG=ru
        elif [[ "$UI" == whiptail ]]; then ui_language
        else
            read -r -p 'Язык / Language: 1) Русский  2) English [1]: ' reply
            [[ "$reply" == 2 || "${reply,,}" == en* ]] && WIZ_LANG=en || WIZ_LANG=ru
        fi ;;
esac
export AWG31_LANG="$WIZ_LANG"

# An interrupted installation (a failure, or the reboot Secure Boot needs) left its answers behind:
# continue with them, or start over while no VPN was created yet.
RESUME=0 RESUME_VPN=0 WIZ_RESUME_WHEN=''
if [[ "$DRY_RUN" != 1 ]] && wiz_resume_found; then
    WIZ_RESUME_WHEN="$(wiz_resume_load; printf '%s' "$WIZ_RESUME_WHEN")"
    if [[ "$UNATTENDED" == 1 ]]; then RESUME=1
    elif [[ "$UI" == whiptail ]]; then ui_resume && RESUME=1
    else confirm "$(ui_f q_resume "$WIZ_RESUME_WHEN")" yes_default && RESUME=1
    fi
    if [[ "$RESUME" == 0 ]]; then
        ! wiz_done vpn || die "$(ui_t res_no_restart)"
        wiz_resume_clear
    elif wiz_done vpn; then
        RESUME_VPN=1
    fi
fi
# 2.0: a VPN server, or a management panel that looks after several of them and has no VPN of its own.
if [[ "$RESUME" != 1 ]]; then
    WIZ_ROLE="${AWG31_ROLE:-server}"
    if [[ -z "${AWG31_ROLE:-}" && "$UNATTENDED" != 1 ]]; then
        if [[ "$UI" == whiptail ]]; then ui_role
        else
            echo "$(ui_t role_text)"
            read -r -p "1) $(ui_t role_server)  2) $(ui_t role_manager) [1]: " reply
            [[ "$reply" != 2 ]] || WIZ_ROLE=manager
        fi
    fi
else
    WIZ_ROLE="$(wiz_resume_load; printf '%s' "${WIZ_ROLE:-server}")"
fi
[[ "$WIZ_ROLE" == server || "$WIZ_ROLE" == manager ]] || die 'AWG31_ROLE: server / manager'
[[ ! -e /etc/awg31-panel/role.json || "$RESUME" == 1 ]] || die "$(L 'Найдены данные панели управления, перезапись запрещена' 'Data of a management panel found; not overwriting')"
if [[ "$RESUME_VPN" != 1 ]]; then
    [[ -e /etc/amnezia/amneziawg/awg0.conf || -e /var/lib/awg31-panel/state.sqlite3 ]] && die "$(L 'Найдены существующие настройки awg0, перезапись запрещена' 'Existing awg0 settings found; they are not overwritten')"
    if ip link show awg0 >/dev/null 2>&1; then die "$(L 'Интерфейс awg0 уже существует' 'Interface awg0 already exists')"; fi
fi

DEFAULT_UPLINK="$(ip -4 route show default | awk '/default/ {print $5; exit}')"
source "$DIR/scripts/public-ip.sh"
if [[ -n "${AWG31_ENDPOINT:-}" ]]; then
    DEFAULT_IP="$AWG31_ENDPOINT"                 # given: nothing to look up
else
    [[ "$UI" == whiptail ]] || say "$(L 'Проверяем сервер…' 'Checking the server…')"
    DEFAULT_IP="$(awg31_public_ipv4 "${DEFAULT_UPLINK:-}" || true)"
fi
WIZ_PUBLIC_FOUND=1
if [[ -z "$DEFAULT_IP" ]]; then
    WIZ_PUBLIC_FOUND=0
    # For a local test: the address of the interface. For the internet: enter the external IP or name.
    DEFAULT_IP="$(ip -4 -o addr show dev "${DEFAULT_UPLINK:-lo}" scope global | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
fi
firewall() { AWG31_LANG="$WIZ_LANG" python3 "$DIR/scripts/awg31-firewall.py" "$@"; }
if detected="$(firewall detect)"; then
    IFS=: read -r WIZ_FIREWALL WIZ_POLICY <<<"$detected"
else
    WIZ_FIREWALL='' WIZ_POLICY=unknown
fi
WIZ_PUBLIC_SUBS="${AWG31_PUBLIC_SUBSCRIPTIONS:-no}"
if [[ "$WIZ_FIREWALL" == iptables* && "$UNATTENDED" == 1 ]]; then
    AWG31_OPEN_FIREWALL="${AWG31_OPEN_FIREWALL:-no}"
fi

# The server check: nothing is changed by it.
DEFAULT_IP_SHOWN="$DEFAULT_IP"
[[ "$WIZ_PUBLIC_FOUND" == 1 ]] || DEFAULT_IP=''
wiz_syscheck
DEFAULT_IP="$DEFAULT_IP_SHOWN"
if [[ "$UI" == whiptail ]]; then
    ui_syscheck
else
    say "$(ui_t check_title)"
    wiz_check_lines
    [[ "$WIZ_BLOCKED" == 0 ]] || die "$(ui_t check_blocked)"
fi

# Defaults. Unattended installations keep the documented ones (UDP 51820, 10.77.10.0/24);
# a person gets a random free UDP port: the standard one is easier to spot and block.
RANDOM_SUBNET="${AWG31_RANDOM_SUBNET:-0}"
SUBNET='10.77.10.0/24'
[[ "$RANDOM_SUBNET" == 1 ]] && SUBNET="$(awg31_random_subnet)"
if [[ "$UNATTENDED" == 1 ]]; then PORT=51820 DNS=1.1.1.1; else PORT="$(wiz_random_port)" DNS='1.1.1.1, 1.0.0.1'; fi
MTU=1280 ENDPOINT="$DEFAULT_IP" ENDPOINT_DOMAIN="${AWG31_ENDPOINT_DOMAIN:-}" MODE=full UPLINK="${DEFAULT_UPLINK:-eth0}"
PANEL_PORT=8080 FIRST_CLIENT=test-client ADMIN_NAME="${AWG31_ADMIN_NAME:-admin}"
NGINX_MODE=none NGINX_HOST='' NGINX_HTTPS_PORT=443 NGINX_CERT='' NGINX_KEY='' NGINX_ALLOW="${AWG31_NGINX_ALLOW:-}"
WIZ_PASSWORD='' WIZ_TG_TOKEN='' WIZ_TG_ADMINS='' WIZ_TG_NAME='' WIZ_BACKUP_ENC='' AWG31_OPEN_FIREWALL="${AWG31_OPEN_FIREWALL:-yes}"
# Without questions nobody may see the passphrase, so there it is on only when asked for.
WIZ_BACKUP_ENC="${AWG31_BACKUP_ENCRYPTION:-$([[ "$UNATTENDED" == 1 ]] && echo no || echo yes)}"
[[ "$WIZ_BACKUP_ENC" == yes || "$WIZ_BACKUP_ENC" == no ]] || die 'AWG31_BACKUP_ENCRYPTION: yes / no'
if [[ "$WIZ_ROLE" == manager ]]; then
    MODE=split FIRST_CLIENT='' PORT=0
    [[ "$UNATTENDED" == 1 ]] || NGINX_MODE=letsencrypt
fi
if [[ "$RESUME" == 1 ]]; then
    lang_now="$WIZ_LANG"
    wiz_resume_load                  # the answers of the interrupted installation replace the defaults
    WIZ_LANG="$lang_now"
fi

# Plain ASCII digits only. Python's int() also accepts '8_080', '+8080' and
# full-width digits, which would pass validation and then break systemd/curl
# after the VPN has already been created.
need_number() {  # name value min max
    [[ "$2" =~ ^[0-9]{1,5}$ ]] && ((10#$2 >= $3 && 10#$2 <= $4)) || die "$1: $(L 'нужно целое число' 'a whole number is needed:') $3…$4 ($(L 'только цифры' 'digits only')), $(L 'получено' 'got') '$2'"
}

# ---- plain questions (no whiptail, or unattended with the AWG31_* answers)
text_password() {
    local first second
    echo "$(ui_t q_pass)"
    while :; do
        IFS= read -r -s -p "$(ui_t q_pass_input)" first; echo
        if [[ -z "$first" ]]; then WIZ_PASSWORD=''; return 0; fi
        if [[ ${#first} -lt 12 || ${#first} -gt 256 ]]; then echo "$(ui_t pass_short)"; continue; fi
        IFS= read -r -s -p "$(L 'Повторите пароль: ' 'Repeat the password: ')" second; echo
        if [[ "$first" == "$second" ]]; then WIZ_PASSWORD="$first"; return 0; fi
        echo "$(ui_t pass_mismatch)"
    done
}
text_https() {
    local current=0
    case "$NGINX_MODE" in self-signed) current=1 ;; existing) current=2 ;; letsencrypt) current=3 ;; esac
    say "$(ui_t q_https)"
    local n names='' value count=0
    if [[ "$UNATTENDED" != 1 ]]; then                    # 2.0: certificates that are here already are offered first
        wiz_certs_find; count=${#WIZ_CERTS[@]}
        for n in "${!WIZ_CERTS[@]}"; do echo "$((n + 4)) — $(wiz_cert_label "$n")"; done
        if [[ "$count" -gt 0 && -z "$NGINX_HOST" ]]; then current=4; fi
    fi
    while :; do
        ask NGINX_CHOICE "$([[ "$count" == 0 ]] && ui_t q_nginx3 || echo "0-$((count + 3))")" "$current"
        if [[ "$NGINX_CHOICE" =~ ^[4-9]$ && "$NGINX_CHOICE" -lt $((count + 4)) ]]; then
            n=$((NGINX_CHOICE - 4)) NGINX_MODE=existing
            NGINX_CERT="$(wiz_cert_field "$n" 1)" NGINX_KEY="$(wiz_cert_field "$n" 2)" names="$(wiz_cert_field "$n" 4)"
            break
        fi
        case "$NGINX_CHOICE" in
            0) NGINX_MODE=none ;;
            1) NGINX_MODE=self-signed ;;
            2) NGINX_MODE=existing ;;
            3) NGINX_MODE=letsencrypt ;;
            *) [[ "$UNATTENDED" != 1 ]] || die "$(ui_t q_bad_choice3)"; echo "$(ui_t q_bad_choice3)"; continue ;;
        esac
        break
    done
    [[ "$NGINX_MODE" != none ]] || return 0
    if [[ "$NGINX_MODE" == letsencrypt ]]; then
        while :; do
            ask NGINX_HOST "$(ui_t q_https_host)" "${NGINX_HOST:-${ENDPOINT_DOMAIN:-}}"
            ! wiz_is_ipv4 "$NGINX_HOST" && [[ -n "$NGINX_HOST" ]] && break
            [[ "$UNATTENDED" != 1 ]] || die "$(ui_t le_ip)"
            echo "$(ui_t le_ip)"; NGINX_HOST=''
        done
    elif [[ "$NGINX_MODE" == existing && "$UNATTENDED" != 1 ]]; then
        while [[ -z "$names" ]]; do
            ask NGINX_CERT "$(ui_t q_cert)" "${NGINX_CERT:-/etc/letsencrypt/live/${ENDPOINT_DOMAIN:-vpn.example.net}/fullchain.pem}"
            ask NGINX_KEY "$(ui_t q_key)" "${NGINX_KEY:-${NGINX_CERT%/*}/privkey.pem}"
            if value="$(wiz_cert_check "$NGINX_CERT" "$NGINX_KEY")"; then names="${value#*$'\t'}"; names="${names:--}"; else echo "$value"; fi
        done
        while :; do
            ask NGINX_HOST "$(ui_f cert_host "${names// /, }")" "$(wiz_cert_host "$NGINX_CERT" "$NGINX_KEY" "$names")"
            if value="$(wiz_cert_check "$NGINX_CERT" "$NGINX_KEY" "${NGINX_HOST:--}")"; then break; fi
            echo "$value"; NGINX_HOST=''
        done
    else
        ask NGINX_HOST "$(ui_t q_https_host)" "${NGINX_HOST:-${ENDPOINT_DOMAIN:-$ENDPOINT}}"
    fi
    ask NGINX_HTTPS_PORT "$(ui_t q_https_port)" "$NGINX_HTTPS_PORT"
    if [[ "$NGINX_MODE" == existing && "$UNATTENDED" == 1 ]]; then
        ask NGINX_CERT "$(ui_t q_cert)" "${NGINX_CERT:-/etc/letsencrypt/live/vpn.example.net/fullchain.pem}"
        ask NGINX_KEY "$(ui_t q_key)" "${NGINX_KEY:-/etc/letsencrypt/live/vpn.example.net/privkey.pem}"
    fi
    local allow
    while :; do
        ask NGINX_ALLOW "$(ui_t q_allow)" "${NGINX_ALLOW:-all}"
        if [[ "$NGINX_ALLOW" == all ]]; then NGINX_ALLOW=''; break; fi
        if allow="$(wiz_valid_allow "$NGINX_ALLOW")"; then NGINX_ALLOW="$allow"; break; fi
        [[ "$UNATTENDED" != 1 ]] || die "$(ui_t allow_bad)"
        echo "$(ui_t allow_bad)"
    done
}
# The Telegram bot in plain questions: the token (hidden) checked with Telegram, the IDs found by /start.
text_telegram() {
    local token name ids found
    confirm "$(ui_t q_tg)" || { WIZ_TG_TOKEN='' WIZ_TG_ADMINS='' WIZ_TG_NAME=''; return 0; }
    while :; do
        IFS= read -r -s -p "$(ui_t q_tg_token)" token; echo
        token="${token// /}"
        if ! wiz_valid_token "$token"; then echo "$(ui_t tg_bad_token)"; continue; fi
        echo "$(ui_t tg_checking)"
        if name="$(wiz_tg_check "$token")" && [[ -n "$name" ]]; then break; fi
        echo "$(ui_t tg_failed)"; return 0
    done
    while :; do
        read -r -p "$(ui_f tg_ids "$name" | cut -d. -f1). $(ui_t q_tg_ids): " ids
        ids="${ids// /}"
        if [[ -z "$ids" ]]; then
            echo "$(ui_f tg_wait "$name")"
            if ! found="$(wiz_tg_find "$token")" || [[ -z "$found" ]]; then echo "$(ui_t tg_none)"; continue; fi
            confirm "$(ui_f q_tg_found "${found#*$'\t'}" "${found%%$'\t'*}")" || continue
            ids="${found%%$'\t'*}"
        fi
        [[ "$ids" =~ ^[0-9]{3,15}(,[0-9]{3,15}){0,9}$ ]] && break
        echo "$(ui_t tg_bad_ids)"
    done
    WIZ_TG_TOKEN="$token" WIZ_TG_ADMINS="$ids" WIZ_TG_NAME="$name"
}
text_questions() {  # quick | full
    local address
    if [[ "$WIZ_ROLE" == manager ]]; then
        if [[ "$1" == full ]]; then ask PANEL_PORT "$(ui_t q_panel)" "$PANEL_PORT"; fi
    elif [[ "$1" == quick ]]; then
        ask address "$(ui_t q_addr)" "${ENDPOINT_DOMAIN:-$ENDPOINT}"
        address="${address// /}"
        if wiz_is_ipv4 "$address"; then ENDPOINT="$address" ENDPOINT_DOMAIN=''; else ENDPOINT_DOMAIN="${address,,}"; fi
    else
        ask SUBNET "$(ui_t q_subnet)" "$SUBNET"
        ask PORT "$(ui_t q_port)" "$PORT"
        ask MTU "$(ui_t q_mtu)" "$MTU"
        ask ENDPOINT "$(ui_t q_endpoint)" "$ENDPOINT"
        ask ENDPOINT_DOMAIN "$(ui_t q_domain)" "$ENDPOINT_DOMAIN"
        [[ "$ENDPOINT_DOMAIN" != - ]] || ENDPOINT_DOMAIN=''
        ask DNS "$(ui_t q_dns)" "$DNS"
        ask MODE "$(ui_t q_mode)" "$MODE"
        ask UPLINK "$(ui_t q_uplink)" "$UPLINK"
        ask PANEL_PORT "$(ui_t q_panel)" "$PANEL_PORT"
        ask FIRST_CLIENT "$(ui_t q_client)" "${FIRST_CLIENT:-skip}"
        [[ "$FIRST_CLIENT" == 'skip' ]] && FIRST_CLIENT='' || true
    fi
    ask ADMIN_NAME "$(ui_t q_login)" "$ADMIN_NAME"
    ADMIN_NAME="${ADMIN_NAME,,}"
    [[ "$UNATTENDED" == 1 ]] || text_password
    text_https
    if [[ "$UNATTENDED" != 1 ]]; then
        if confirm "$(ui_t q_backup)" yes_default; then WIZ_BACKUP_ENC=yes; else WIZ_BACKUP_ENC=no; fi
    fi
    if [[ "$UNATTENDED" != 1 && "$1" == full ]]; then text_telegram; fi
    if [[ "$UNATTENDED" != 1 && -n "$WIZ_FIREWALL" && "$WIZ_FIREWALL" != iptables* ]]; then
        if confirm "$([[ "$WIZ_ROLE" == manager ]] && ui_f q_firewall_manager "$WIZ_FIREWALL" || ui_f q_firewall "$WIZ_FIREWALL")" yes_default; then AWG31_OPEN_FIREWALL=yes; else AWG31_OPEN_FIREWALL=no; fi
    fi
}

# Pure validation; aborts before any package installation or system file change.
validate_values() {
if [[ "$WIZ_ROLE" == manager ]]; then
    [[ "$ADMIN_NAME" =~ ^[a-z][a-z0-9_.-]{1,31}$ ]] || die "$(ui_t login_bad)"
    return 0
fi
export AWG31_SUBNET="$SUBNET" AWG31_PORT="$PORT" AWG31_MTU="$MTU" AWG31_ENDPOINT="$ENDPOINT" AWG31_ENDPOINT_DOMAIN="$ENDPOINT_DOMAIN" AWG31_DNS="$DNS" AWG31_MODE="$MODE" AWG31_UPLINK="$UPLINK" AWG31_PANEL_PORT="$PANEL_PORT" AWG31_FIRST_CLIENT="$FIRST_CLIENT" AWG31_ADMIN_NAME="$ADMIN_NAME"
python3 - "$DIR/src" <<'PY'
import importlib.util,ipaddress,json,os,pathlib,subprocess,sys
from importlib.machinery import SourceFileLoader
en=os.environ.get('AWG31_LANG')=='en'
L=lambda ru,eng: eng if en else ru
loader=SourceFileLoader('awg31ctl',str(pathlib.Path(sys.argv[1])/'awg31ctl'))
m=importlib.util.module_from_spec(importlib.util.spec_from_loader('awg31ctl',loader));loader.exec_module(m)
d={k:os.environ[f'AWG31_{k.upper()}'] for k in ('subnet','port','mtu','endpoint','endpoint_domain','dns','mode','uplink')}
setting=m.validate_settings(d,initial=True)
port=int(os.environ['AWG31_PANEL_PORT'])
assert 1<=port<=65535 and port!=setting['port'], L('Порт веб-панели некорректен или совпадает с UDP VPN','The web panel port is wrong or equals the VPN UDP port')
name=os.environ['AWG31_FIRST_CLIENT']
assert not name or m.NAME_RE.fullmatch(name), L('Неверное имя первого клиента','Wrong first client name')
import re
assert re.fullmatch(r'[a-z][a-z0-9_.-]{1,31}',os.environ['AWG31_ADMIN_NAME']), L('Имя для входа в панель: 2–32 символа a–z, 0–9, точка, _ и -, начинается с буквы','Panel sign-in name: 2–32 characters a–z, 0–9, dot, _ and -, starting with a letter')
net=ipaddress.ip_network(d['subnet'])
for line in subprocess.run(['ip','-4','-o','addr','show'],capture_output=True,text=True,check=True).stdout.splitlines():
    fields=line.split()
    if 'inet' in fields:
        current=ipaddress.ip_interface(fields[fields.index('inet')+1]).network
        if current.overlaps(net): raise ValueError(L('VPN-подсеть пересекается с адресами сервера: ','The VPN subnet overlaps the server addresses: ')+str(current))
for line in subprocess.run(['ip','-4','route','show'],capture_output=True,text=True,check=True).stdout.splitlines():
    target=line.split()[0]
    try: route=ipaddress.ip_network(target,strict=False)
    except ValueError: continue
    if route.prefixlen and route.overlaps(net): raise ValueError(L('VPN-подсеть пересекается с маршрутом: ','The VPN subnet overlaps a route: ')+str(route))
if setting['mode']=='full':
    subprocess.run(['ip','link','show',setting['uplink']],check=True,capture_output=True)
print('Параметры проверены: ',json.dumps(setting,ensure_ascii=False))
PY
}
# A domain that does not lead to this server is a warning, not an error: the A record may come later.
# domain_warning [panel]: "panel" words it for the Let's Encrypt domain of the panel.
domain_warning() {
    [[ -n "${ENDPOINT_DOMAIN:-}" ]] || return 0
    AWG31_FOR="${1:-clients}" AWG31_ENDPOINT="$ENDPOINT" AWG31_ENDPOINT_DOMAIN="$ENDPOINT_DOMAIN" python3 - "$DIR/src" <<'PY' || :
import importlib.util,os,pathlib,sys
from importlib.machinery import SourceFileLoader
loader=SourceFileLoader('awg31ctl_dns',str(pathlib.Path(sys.argv[1])/'awg31ctl'))
m=importlib.util.module_from_spec(importlib.util.spec_from_loader('awg31ctl_dns',loader));loader.exec_module(m)
endpoint,domain=os.environ['AWG31_ENDPOINT'],os.environ['AWG31_ENDPOINT_DOMAIN'].lower()
en=os.environ.get('AWG31_LANG')=='en'
state=m.domain_check({'endpoint':endpoint,'endpoint_domain':domain,'use_domain':'on'})
if os.environ['AWG31_FOR']=='panel' and state in ('unresolved','mismatch'):
    print(f'The domain {domain} does not point to {endpoint} now: Let’s Encrypt will not issue a certificate until its A record does. The VPN and the panel are installed anyway; HTTPS can be retried with sudo awg31 nginx.' if en else
          f'Домен {domain} сейчас не указывает на {endpoint}: Let’s Encrypt не выдаст сертификат, пока A-запись не ведёт на сервер. VPN и панель установятся в любом случае; HTTPS можно повторить: sudo awg31 nginx.')
elif state=='unresolved':
    print(f'The domain {domain} is not in DNS now: clients cannot connect until it has an A record for {endpoint}.' if en else
          f'Домен {domain} сейчас не находится в DNS: клиенты не подключатся, пока у него нет A-записи на {endpoint}.')
elif state=='mismatch':
    print(f'The domain {domain} does not point to {endpoint}: clients connect wherever it points. Check the A record.' if en else
          f'Домен {domain} указывает не на {endpoint}: клиенты будут подключаться туда, куда он указывает. Проверьте A-запись.')
PY
}
# Checks of everything chosen, before any package or file changes.
check_nginx() {
    source "$DIR/scripts/setup-nginx.sh"
    proxy_validate_host "$NGINX_HOST"
    proxy_validate_port "$NGINX_HTTPS_PORT"
    [[ "$NGINX_HTTPS_PORT" != "$PANEL_PORT" ]] || die "$(L 'Порт Nginx совпадает с портом панели' 'The Nginx port equals the panel port')"
    if [[ "$NGINX_MODE" == existing ]]; then
        [[ -r "$NGINX_CERT" && -r "$NGINX_KEY" ]] || die "$(L 'Сертификат или ключ отсутствуют / недоступны' 'The certificate or the key is missing or unreadable')"
    fi
    if [[ "$(getenforce 2>/dev/null || :)" == Enforcing && "$AWG31_OS_FAMILY" == rpm ]]; then
        [[ "$NGINX_HTTPS_PORT" == 443 ]] || die "$(L 'Для Rocky с SELinux Enforcing пока поддерживается HTTPS-порт 443' 'On Rocky with SELinux Enforcing only HTTPS port 443 is supported for now')"
    fi
    proxy_validate_allow "$NGINX_ALLOW"
    if [[ "$NGINX_MODE" == letsencrypt ]]; then
        ! proxy_is_ipv4 "$NGINX_HOST" || die "$(ui_t le_ip)"
        local occupied
        occupied="$(ss -H -ltnp 'sport = :80' 2>/dev/null || :)"
        if [[ -n "$occupied" ]] && ! grep -q nginx <<<"$occupied"; then die "$(ui_t le_port80)"; fi
    fi
}
wizard_check() {
    [[ "$WIZ_ROLE" != manager ]] || PORT=0
    [[ "$WIZ_ROLE" == manager ]] || need_number "$(ui_t i_port)" "$PORT" 1 65535
    need_number "$(ui_t i_mtu)" "$MTU" 576 1420
    need_number "$(ui_t i_panel)" "$PANEL_PORT" 1 65535
    [[ -z "$FIRST_CLIENT" || "$FIRST_CLIENT" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$ ]] || die "$(L 'Имя первого клиента: латиница, цифры, - и _, до 32 символов' 'First client name: Latin letters, digits, - and _, up to 32 characters')"
    [[ "$NGINX_MODE" == none ]] || check_nginx
    validate_values
    if ss -H -ltn "sport = :$((10#$PANEL_PORT))" | grep . >/dev/null; then die "$(L 'TCP-порт панели уже занят' 'The panel TCP port is already in use')"; fi
    if [[ "$WIZ_ROLE" != manager ]] && ss -H -lun "sport = :$((10#$PORT))" | grep . >/dev/null; then die "$(L 'UDP-порт VPN уже занят' 'The VPN UDP port is already in use')"; fi
}
# What is wrong with the settings, in a line or three (empty: nothing).
wizard_problem() {
    local out
    if out="$(wizard_check 2>&1)"; then return 0; fi
    printf '%s\n' "$out" | grep -Ev '^Параметры проверены|installation failed at line|^Traceback|^  ' | tail -n 3
    return 1
}
# Questions that need a yes after the settings pass: a domain without the A record, SELinux, firewalld.
# Returns 1 when the person wants to change something.
extra_questions() {
    local warning
    warning="$(domain_warning)"
    if [[ -n "$warning" ]]; then
        if [[ "$UI" == whiptail ]]; then
            ui_yesno "$(ui_t domain_warn_title)" "$warning"$'\n\n'"$(ui_t q_continue_ui)" || return 1
        else
            say "$(L 'ВНИМАНИЕ' 'WARNING'): $warning"
            [[ "$UNATTENDED" == 1 ]] || confirm "$(ui_t q_continue)" || return 1
        fi
    fi
    if [[ "$NGINX_MODE" == letsencrypt && "$NGINX_HOST" != "${ENDPOINT_DOMAIN:-}" ]]; then
        warning="$(ENDPOINT_DOMAIN="$NGINX_HOST" domain_warning panel)"
        if [[ -n "$warning" ]]; then
            if [[ "$UI" == whiptail ]]; then
                ui_yesno "$(ui_t le_dns_title)" "$warning"$'\n\n'"$(ui_t q_continue_ui)" || return 1
            else
                say "$(L 'ВНИМАНИЕ' 'WARNING'): $warning"
                [[ "$UNATTENDED" == 1 ]] || confirm "$(ui_t q_continue)" || return 1
            fi
        fi
    fi
    NGINX_SELINUX_ACK=no
    if [[ "$NGINX_MODE" != none && "$(getenforce 2>/dev/null || :)" == Enforcing && "$AWG31_OS_FAMILY" == rpm ]]; then
        if [[ "$UI" == whiptail ]]; then ui_yesno 'SELinux' "$(ui_t selinux_text)" || return 1
        else
            echo "$(ui_t selinux_text)"
            confirm '[y/N]:' || return 1
        fi
        NGINX_SELINUX_ACK=yes
    fi
    if [[ "$AWG31_OS_FAMILY" == rpm && "$MODE" == full ]] && systemctl is-active --quiet firewalld 2>/dev/null; then
        if [[ "$UI" == whiptail ]]; then ui_yesno 'firewalld' "$(ui_t firewalld_text)" || return 1
        else
            say "$(ui_t firewalld_text)"
            confirm "$(L 'Продолжить установку с firewalld (после установки проверить NAT)? [y/N]:' 'Continue with firewalld (check NAT after the installation)? [y/N]:')" || return 1
        fi
    fi
    return 0
}

review_iptables() {
    if [[ "$WIZ_ROLE" == manager && "$WIZ_FIREWALL" == iptables* ]]; then AWG31_OPEN_FIREWALL=no; return 0; fi      # the note at the end names the ports
    [[ "$WIZ_FIREWALL" == iptables* && "$AWG31_OPEN_FIREWALL" == yes ]] || return 0
    local summary height width args=(--dev "$UPLINK" --udp "$PORT")
    if [[ "$NGINX_MODE" != none ]]; then
        args+=(--https "$NGINX_HTTPS_PORT" --allow "$NGINX_ALLOW")
        if [[ "$NGINX_MODE" == letsencrypt ]]; then args+=(--acme); fi
        if [[ -n "$NGINX_ALLOW" && "$UNATTENDED" != 1 ]]; then
            WIZ_PUBLIC_SUBS=no
            if [[ "$UI" == whiptail ]]; then
                whiptail --defaultno --title "$(ui_t fw_review)" --yesno "$(ui_t fw_sub)" 12 76 3>&1 1>&2 2>&3 && WIZ_PUBLIC_SUBS=yes
            elif confirm "$(ui_t fw_sub) [y/N]"; then WIZ_PUBLIC_SUBS=yes; fi
        fi
        if [[ "$WIZ_PUBLIC_SUBS" == yes ]]; then args+=(--public); fi
    fi
    if ! summary="$(firewall preview "${args[@]}")"; then
        AWG31_OPEN_FIREWALL=no
        if [[ "$UI" == whiptail ]]; then ui_msg "$(ui_t fw_review)" "$(ui_t fw_check)"; else say "$(ui_t fw_check)"; fi
        return 0
    fi
    if [[ "$UI" == whiptail ]]; then
        summary+=$'\n\n'"$(ui_t fw_apply)"
        read -r height width < <(wiz_box_size "$summary" 8)
        whiptail --scrolltext --defaultno --title "$(ui_t fw_review)" --yesno "$summary" "$height" "$width" 3>&1 1>&2 2>&3 || AWG31_OPEN_FIREWALL=no
    else
        printf '%s\n' "$summary"
        if [[ "$UNATTENDED" != 1 ]] && ! confirm "$(ui_t fw_apply) [y/N]"; then AWG31_OPEN_FIREWALL=no; fi
    fi
}

# ---- the questions, the summary, the confirmation
if [[ "$RESUME_VPN" == 1 ]]; then
    review_iptables
    # The VPN exists: its settings are what they are, the checks of a new one do not apply.
    if [[ "$UI" == whiptail ]]; then
        ui_summary || { echo "$(ui_t q_cancelled)"; exit 1; }
    else
        say "$(ui_t sum_title)"
        wiz_summary_text
        [[ "$UNATTENDED" == 1 ]] || confirm "$(ui_t q_confirm)" || die "$(ui_t q_cancelled)"
    fi
elif [[ "$UI" == whiptail ]]; then
    if [[ "$RESUME" == 1 ]]; then path=saved
    else
        path="$(ui_path)" || { echo "$(ui_t q_cancelled)"; exit 1; }
        [[ "$path" != quick ]] || ui_quick
    fi
    while :; do
        if [[ "$path" == full ]]; then
            ui_configure                                   # returns once the settings pass the checks
        elif ! problem="$(wizard_problem)"; then
            ui_msg "$(ui_t error_title)" "$problem"; path=full; continue
        fi
        PORT=$((10#$PORT)); MTU=$((10#$MTU)); PANEL_PORT=$((10#$PANEL_PORT)); NGINX_HTTPS_PORT=$((10#$NGINX_HTTPS_PORT))
        if ! extra_questions; then path=full; continue; fi
        review_iptables
        if ui_summary; then break; fi
        path=full
    done
elif [[ "$UNATTENDED" == 1 ]]; then
    [[ "$RESUME" == 1 ]] || text_questions full
    problem="$(wizard_problem)" || die "$problem"
    PORT=$((10#$PORT)); MTU=$((10#$MTU)); PANEL_PORT=$((10#$PANEL_PORT)); NGINX_HTTPS_PORT=$((10#$NGINX_HTTPS_PORT))
    extra_questions || die "$(ui_t q_cancelled)"
    review_iptables
    say "$(ui_t sum_title)"
    wiz_summary_text
else
    path=full asked=0
    if [[ "$RESUME" == 1 ]]; then asked=1
    else confirm "$(ui_t q_quick)" yes_default && path=quick
    fi
    while :; do
        if [[ "$asked" == 0 ]]; then text_questions "$path"; fi
        asked=0
        if ! problem="$(wizard_problem)"; then
            say "$(ui_t q_fix)"; printf '%s\n' "$problem"; path=full; continue
        fi
        PORT=$((10#$PORT)); MTU=$((10#$MTU)); PANEL_PORT=$((10#$PANEL_PORT)); NGINX_HTTPS_PORT=$((10#$NGINX_HTTPS_PORT))
        if extra_questions; then
            review_iptables
            say "$(ui_t sum_title)"
            wiz_summary_text
            if [[ "$DRY_RUN" == 1 ]]; then break; fi
            confirm "$(ui_t q_confirm)" && break
        fi
        confirm "$(ui_t q_edit)" yes_default || die "$(ui_t q_cancelled)"
        path=full
    done
fi
# A dry run ends here: the answers it would install with, and nothing changed.
if [[ "$DRY_RUN" == 1 ]]; then
    [[ "$UI" != whiptail ]] || clear 2>/dev/null || :
    say "$(ui_t dry_done)"
    wiz_answers_text
    exit 0
fi
# From here on an interruption can be continued: the answers are kept until the installation finishes.
wiz_resume_save
export AWG31_OPEN_FIREWALL
# The checks ran in subshells: give the chosen values to the steps below (the controller's init reads them).
[[ "$RESUME_VPN" == 1 ]] || validate_values >/dev/null

# ---- the installation: everything below changes the server
if [[ "$WIZ_ROLE" == manager ]]; then
    [[ "$UI" != whiptail ]] || ui_progress_start deps
elif [[ "$UI" == whiptail && "${WIZ_SECURE_BOOT:-}" == enabled && "${WIZ_MODULE_BUILT:-0}" != 1 ]]; then
    # mokutil asks for a password on the terminal: the module build runs in plain sight.
    clear 2>/dev/null || :
    say "$(ui_t sb_visible)"
    say "$(ui_t s_prepare)"
    bash "$DIR/scripts/prepare-awg31.sh" || die "$(ui_t prepare_failed)"
    ui_progress_start deps
else
    if [[ "$UI" == whiptail ]]; then ui_progress_start prepare; fi
    step 3 prepare
    bash "$DIR/scripts/prepare-awg31.sh" || die "$(ui_t prepare_failed)"
fi
step 25 deps
if [[ "$WIZ_ROLE" == manager ]]; then awg31_install_panel_packages; else awg31_install_packages; fi
# 0.38: Python 3.11+ for the panel (on Rocky Linux 9 python3.12 from AppStream; the system 3.9 stays as it is).
# 1.26: there are no packages for an older one, so the installation stops here, before the files of the panel and awg0 are made.
PANEL_PY="$(awg31_panel_python)" || die "$(L 'Панели нужен Python 3.11 или новее, а здесь только' 'The panel needs Python 3.11 or newer; this system has only') $("$PANEL_PY" -V 2>&1). $(L 'Установите python3.12 и запустите установку снова' 'Install python3.12 and start the installation again')"

if [[ "$WIZ_ROLE" != manager ]]; then
step 30 module
command -v dkms >/dev/null || die "$(L 'Отсутствует DKMS' 'DKMS is missing')"
command -v awg >/dev/null || die "$(L 'Отсутствует awg (требуется amneziawg-tools 3.1)' 'awg is missing (amneziawg-tools 3.1 is needed)')"
command -v awg-quick >/dev/null || die "$(L 'Отсутствует awg-quick (требуется amneziawg-tools 3.1)' 'awg-quick is missing (amneziawg-tools 3.1 is needed)')"
modprobe amneziawg || die "$(L 'Не удалось загрузить amneziawg. Проверьте DKMS, Secure Boot и зарегистрированный MOK.' 'Cannot load amneziawg. Check DKMS, Secure Boot and the enrolled MOK.')"
MODVER="$(cat /sys/module/amneziawg/version 2>/dev/null || modinfo -F version amneziawg || true)"
TOOLSVER="$(awg --version 2>/dev/null || true)"
printf 'Kernel module: %s\nTools: %s\n' "$MODVER" "$TOOLSVER"
[[ "$MODVER" =~ ^3\.1\. ]] || die "$(L 'Требуется загруженный модуль AmneziaWG 3.1; устанавливать 2.0 не будем' 'The AmneziaWG 3.1 module must be loaded; 2.0 is not installed')"
[[ "$TOOLSVER" =~ v3\.1\. ]] || die "$(L 'Требуются утилиты AmneziaWG 3.1; устанавливать 2.0 не будем' 'The AmneziaWG 3.1 tools are needed; 2.0 is not installed')"
if ! dkms status -m amneziawg | grep -F "$(uname -r)" >/dev/null; then
    die "$(L 'DKMS для текущего ядра не найден: проверьте dkms status' 'No DKMS build for the running kernel: check dkms status')"
fi
if ! systemctl list-unit-files 'awg-quick@.service' --no-legend | grep 'awg-quick@' >/dev/null; then
    die "$(L 'Отсутствует systemd unit awg-quick@.service' 'The systemd unit awg-quick@.service is missing')"
fi
fi

step 34 files
install -d -o root -g root -m 700 /etc/awg31-panel /var/lib/awg31-panel /etc/amnezia/amneziawg
install -d -o root -g root -m 755 /opt/awg31-panel
bash "$DIR/scripts/install-parts.sh" "$DIR/src"
install -o root -g root -m 755 "$DIR/src/awg31ctl" /usr/local/sbin/awg31ctl
install -o root -g root -m 755 "$DIR/src/awg31mgr" /usr/local/sbin/awg31mgr
install -o root -g root -m 644 "$DIR/src/awg31admin.py" /usr/local/sbin/awg31admin.py
install -o root -g root -m 644 "$DIR/src/awg31dns.py" /usr/local/sbin/awg31dns.py
install -d -o root -g root -m 755 /usr/local/libexec/awg31/scripts
install -o root -g root -m 755 "$DIR/src/awg31bot.py" /usr/local/libexec/awg31/telegram-probe.py
install -o root -g root -m 755 "$DIR/scripts/restore-backup.py" /usr/local/libexec/awg31/scripts/restore-backup.py
install -o root -g root -m 755 "$DIR/scripts/awg31-snapshot.py" /usr/local/libexec/awg31/scripts/awg31-snapshot.py
install -o root -g root -m 755 "$DIR/scripts/update-run.sh" /usr/local/libexec/awg31/scripts/update-run.sh
install -o root -g root -m 755 "$DIR/scripts/update-health.py" /usr/local/libexec/awg31/scripts/update-health.py
install -o root -g root -m 644 "$DIR/src/web.py" /opt/awg31-panel/web.py
# 1.0.3: the pages and routes of the panel, run by web.py.
install -d -o root -g root -m 755 /opt/awg31-panel/webparts
install -o root -g root -m 644 "$DIR"/src/webparts/*.py /opt/awg31-panel/webparts/
# 0.48: the texts of the panel, one file per language.
install -d -o root -g root -m 755 /opt/awg31-panel/locales
install -o root -g root -m 644 "$DIR"/src/locales/*.json /opt/awg31-panel/locales/
install -o root -g root -m 644 "$DIR/src/awg31client.py" /opt/awg31-panel/awg31client.py
install -o root -g root -m 644 "$DIR/src/amnezialink.py" /opt/awg31-panel/amnezialink.py
install -o root -g root -m 644 "$DIR/src/quicinitial.py" /opt/awg31-panel/quicinitial.py
install -o root -g root -m 644 "$DIR/src/panelkit.py" /opt/awg31-panel/panelkit.py
install -o root -g root -m 644 "$DIR/src/awg31import.py" /opt/awg31-panel/awg31import.py
install -o root -g root -m 644 "$DIR/src/awg31webauthn.py" /opt/awg31-panel/awg31webauthn.py
install -o root -g root -m 644 "$DIR/src/awg31bot.py" /opt/awg31-panel/awg31bot.py
install -o root -g root -m 644 "$DIR/src/panel.css" /opt/awg31-panel/panel.css
install -o root -g root -m 644 "$DIR/src/md3.css" /opt/awg31-panel/md3.css
install -o root -g root -m 644 "$DIR/src/panel.js" /opt/awg31-panel/panel.js
install -d -o root -g root -m 755 /opt/awg31-panel/fonts
install -o root -g root -m 644 "$DIR"/src/fonts/* /opt/awg31-panel/fonts/
install -o root -g root -m 644 "$DIR/src/requirements.txt" /opt/awg31-panel/requirements.txt
install -o root -g root -m 644 "$DIR/VERSION" /opt/awg31-panel/VERSION
if [[ -f "$DIR/BUILD" ]]; then install -o root -g root -m 644 "$DIR/BUILD" /opt/awg31-panel/BUILD; else rm -f /opt/awg31-panel/BUILD; fi

step 40 venv
"$PANEL_PY" -m venv /opt/awg31-panel/.venv
/opt/awg31-panel/.venv/bin/pip install --disable-pip-version-check -r /opt/awg31-panel/requirements.txt

# Enable IPv4 forwarding before bringing up the VPN, not after it.
# We deliberately do not reference net.ipv6.*: IPv6 can be compiled out.
if [[ "$MODE" == 'full' ]]; then
    say "$(L 'Включаем IPv4 forwarding для выхода VPN-клиентов в интернет' 'Turning on IPv4 forwarding for VPN clients to reach the internet')"
    printf 'net.ipv4.ip_forward = 1\n' > /etc/sysctl.d/96-awg31-ipv4.conf
    sysctl -p /etc/sysctl.d/96-awg31-ipv4.conf
    [[ "$(sysctl -n net.ipv4.ip_forward)" == '1' ]] || die "$(L 'IPv4 forwarding не включился' 'IPv4 forwarding did not turn on')"
fi

if [[ "$WIZ_ROLE" == manager ]]; then
    (umask 022; printf '{"role": "manager"}\n' > /etc/awg31-panel/role.json)
else
    step 62 net   # rp_filter, redirects, SYN cookies
    awg31_network_sysctl
    step 66 vpn
fi
if [[ "$WIZ_ROLE" == manager ]]; then :
elif wiz_done vpn; then
    # Created by the interrupted run: never again (keys, clients and the database stay).
    awg show awg0 >/dev/null 2>&1 || systemctl start awg-quick@awg0.service || :
    awg show awg0 >/dev/null || die "$(L 'awg0 не отвечает после запуска' 'awg0 does not answer after the start')"
else
    # Fresh random S/H/Jc values for the primary server, exactly like servers
    # created later from the panel. Never ship the static WireGuard-like defaults.
    python3 - <<'PY' | AWG31_GENERATE_PARAMS=1 /usr/local/sbin/awg31ctl init
import json,os
print(json.dumps({k:os.environ[f'AWG31_{k.upper()}'] for k in ('subnet','port','mtu','endpoint','endpoint_domain','dns','mode','uplink')}))
PY
    # If awg-quick cannot accept a 3.1 parameter, the controller stops here.
    awg show awg0 >/dev/null || die "$(L 'awg0 не отвечает после запуска' 'awg0 does not answer after the start')"

    if [[ -n "$FIRST_CLIENT" ]]; then
        printf '%s\n' "$FIRST_CLIENT" | python3 -c 'import json,sys; print(json.dumps({"name":sys.stdin.read().strip()}))' | /usr/local/sbin/awg31ctl add >/dev/null
        say "$(L 'Создан первый клиент' 'First client created'): $FIRST_CLIENT"
    fi
    wiz_mark vpn
fi

step 74 user
if ! id awgpanel >/dev/null 2>&1; then
    useradd --system --no-create-home --home /nonexistent --shell /usr/sbin/nologin awgpanel
fi
# Let awgpanel execute venv entry points without granting write privileges.
chgrp -R awgpanel /opt/awg31-panel/.venv
chmod -R g+rX /opt/awg31-panel/.venv
install -d -o root -g awgpanel -m 750 /etc/awg31-panel
PASSWORD_FILE=''
PANEL_PASSWORD=''
generate_password() {
    # 24 URL-safe characters from the OS random source (144 bits). It goes to a
    # root-only file, not to the terminal: scrollback and session logs keep text.
    PANEL_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
    PASSWORD_FILE=/root/awg31-initial-password.txt
    (umask 077; printf '%s\n' "$PANEL_PASSWORD" > "$PASSWORD_FILE")
    chmod 600 "$PASSWORD_FILE"
}
if wiz_done user && [[ -f /etc/awg31-panel/auth.json ]]; then
    # Set by the interrupted run: kept, and a generated password is still in its file.
    if [[ -f /root/awg31-initial-password.txt ]]; then PASSWORD_FILE=/root/awg31-initial-password.txt; fi
elif [[ "$UNATTENDED" == 1 ]]; then
    if [[ -n "${AWG31_PASSWORD_FILE:-}" ]]; then
        [[ -r "$AWG31_PASSWORD_FILE" ]] || die "$(L 'AWG31_PASSWORD_FILE не читается' 'AWG31_PASSWORD_FILE is not readable'): $AWG31_PASSWORD_FILE"
        IFS= read -r PANEL_PASSWORD < "$AWG31_PASSWORD_FILE" || :
        [[ ${#PANEL_PASSWORD} -ge 12 && ${#PANEL_PASSWORD} -le 256 ]] || die "$(L 'Пароль в AWG31_PASSWORD_FILE должен быть длиной 12–256 символов' 'The password in AWG31_PASSWORD_FILE must be 12–256 characters long')"
    else
        generate_password
    fi
else
    # Asked with the other questions: empty means a generated one.
    if [[ -n "$WIZ_PASSWORD" ]]; then PANEL_PASSWORD="$WIZ_PASSWORD"; else generate_password; fi
fi
unset WIZ_PASSWORD
if ! wiz_done user; then
# Password travels over stdin, not argv or environment.
printf '%s' "$PANEL_PASSWORD" | AWG31_ADMIN_NAME="$ADMIN_NAME" python3 -c '
import hashlib,json,os,secrets,sys
salt=secrets.token_bytes(16)
password=sys.stdin.buffer.read()
cred={"name":os.environ["AWG31_ADMIN_NAME"], "salt":salt.hex(), "password_hash":hashlib.scrypt(password,salt=salt,n=2**14,r=8,p=5,dklen=32).hex(), "password_cost":5, "session_key":secrets.token_urlsafe(48)}
with open("/etc/awg31-panel/auth.json","w") as f: json.dump(cred,f)
'
unset PANEL_PASSWORD
wiz_mark user
fi
echo "$(L 'Забытый пароль можно сбросить из консоли сервера' 'A forgotten password is reset from the server console'): sudo awg31 reset-password"
chown root:awgpanel /etc/awg31-panel/auth.json
chmod 640 /etc/awg31-panel/auth.json

say "$(L 'Настройка минимального sudo-доступа для контроллера' 'Setting up the minimal sudo access for the controller')"
# Ubuntu 26.04 sudo does not recognize the legacy requiretty setting.
# Validate candidate in an ignored (dot-prefixed) file, then install.
source "$DIR/scripts/sudoers.sh"
awg31_install_sudoers /etc/sudoers.d/awg31-panel || die "$(L 'Не удалось установить sudoers для панели' 'Cannot install sudoers for the panel')"

cat >/etc/systemd/system/awg31-panel.service <<EOF
[Unit]
Description=Local-only AmneziaWG 3.1 admin panel
After=network-online.target awg-quick@awg0.service
Wants=network-online.target

[Service]
Type=simple
User=awgpanel
Group=awgpanel
WorkingDirectory=/opt/awg31-panel
Environment=AWG31_COOKIE_SECURE=1
ExecStart=/opt/awg31-panel/.venv/bin/uvicorn web:app --host 127.0.0.1 --port $PANEL_PORT --no-access-log
Restart=on-failure
RestartSec=5
UMask=0077
PrivateTmp=true
ProtectHome=true
RestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK

[Install]
WantedBy=multi-user.target
EOF
say "$(L 'Запуск помощника контроллера (быстрый доступ панели к VPN без sudo на каждый запрос)' 'Starting the controller helper (fast panel access to the VPN without sudo per request)')"
awg31_install_helper "$DIR" || echo "[AWG31 WARNING] $(L 'Помощник контроллера не запустился: панель работает через sudo, только медленнее' 'The controller helper did not start: the panel works through sudo, only slower')" >&2
systemctl daemon-reload
systemctl enable awg31-panel.service
step 82 panel
# A restart, not a start: a panel left running by an earlier attempt must pick up this unit.
awg31_start_limited awg31-panel.service awg31_wait_panel "$PANEL_PORT" || die "$(L 'Панель не ответила на /health. VPN awg0 создан и работает; повторный запуск команды установки завершит настройку.' 'The panel did not answer /health. The awg0 VPN is created and works; running the installation command again finishes the setup.')"

step 88 timers
# Keep optional Nginx wizard installed even if user skips it initially.
install -d -o root -g root -m 755 /usr/local/libexec/awg31/scripts
install -o root -g root -m 755 "$DIR/scripts/setup-nginx.sh" /usr/local/libexec/awg31/scripts/setup-nginx.sh
install -o root -g root -m 755 "$DIR/scripts/find-certs.py" /usr/local/libexec/awg31/scripts/find-certs.py
install -o root -g root -m 755 "$DIR/scripts/acme-port.sh" /usr/local/libexec/awg31/scripts/acme-port.sh
install -o root -g root -m 644 "$DIR/scripts/awg31native.py" /usr/local/libexec/awg31/scripts/
install -o root -g root -m 755 "$DIR/scripts/awg31-firewall.py" /usr/local/libexec/awg31/scripts/
install -o root -g root -m 644 "$DIR/scripts/awg31-firewall.service" /etc/systemd/system/
install -o root -g root -m 644 "$DIR/scripts/os-support.sh" /usr/local/libexec/awg31/scripts/os-support.sh
install -o root -g root -m 755 "$DIR/scripts/awg31-menu" /usr/local/bin/awg31
install -o root -g root -m 755 "$DIR/scripts/uninstall.sh" /usr/local/libexec/awg31/scripts/uninstall.sh
install -o root -g root -m 755 "$DIR/install.sh" /usr/local/libexec/awg31/install.sh
install -o root -g root -m 755 "$DIR/scripts/verify-release.py" /usr/local/libexec/awg31/scripts/verify-release.py
install -o root -g root -m 755 "$DIR/scripts/setup-telegram.sh" /usr/local/libexec/awg31/scripts/setup-telegram.sh
install -o root -g root -m 755 "$DIR/src/awg31bot.py" /usr/local/libexec/awg31/telegram-probe.py
install -o root -g root -m 644 "$DIR/scripts/sudoers.sh" /usr/local/libexec/awg31/scripts/sudoers.sh
install -o root -g root -m 644 "$DIR/scripts/awg31-bot.service" /usr/local/libexec/awg31/scripts/awg31-bot.service

# Periodic usage enforcement, historical metrics and kernel health checks.
# Limit growth of root-owned audit log without exposing credentials.
if command -v logrotate >/dev/null 2>&1; then
    install -o root -g root -m 644 "$DIR/scripts/awg31-audit.logrotate" /etc/logrotate.d/awg31-panel
fi
install -o root -g root -m 755 "$DIR/scripts/kernel-check.sh" /usr/local/libexec/awg31/scripts/kernel-check.sh
# 1.1: sudo awg31 module-update and what it builds with (the pinned versions, the source preparation).
install -o root -g root -m 755 "$DIR/scripts/module-update.sh" "$DIR/scripts/kmod-source.sh" /usr/local/libexec/awg31/scripts/
install -o root -g root -m 644 "$DIR/scripts/module-pins.sh" /usr/local/libexec/awg31/scripts/module-pins.sh
install -o root -g root -m 755 "$DIR/scripts/kmod-compat.py" "$DIR/scripts/module-preflight.py" /usr/local/libexec/awg31/scripts/
for unit in awg31-nodes.service awg31-dns.service awg31-network.service awg31-sampler.service awg31-sampler.timer awg31-kernel-check.service awg31-kernel-check.timer awg31-backup.service; do
    install -o root -g root -m 644 "$DIR/scripts/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
if [[ "$WIZ_ROLE" == manager ]]; then
    systemctl enable --now awg31-sampler.timer
    systemctl enable awg31-nodes.service            # starts with the first node
else
    systemctl enable --now awg31-sampler.timer awg31-kernel-check.timer
    systemctl enable awg31-network.service
    systemctl restart awg31-network.service
fi

# An active host firewall silently drops the VPN port (and the HTTPS ports) unless they are opened.
# Asked with the questions; done before Nginx, because Let's Encrypt checks the domain on TCP/80.
FIREWALL_NOTE="$(L "Откройте $(wiz_fw_ports) в firewall провайдера и сервера." "Open $(wiz_fw_ports) in the provider and server firewalls.")"
open_ports() {
    [[ "$WIZ_FIREWALL" != conflict && "$WIZ_POLICY" != unknown ]] || return 0
    local tool="$1" ports done_ok=1 rule
    ports="$(wiz_fw_ports)"
    if [[ "${AWG31_OPEN_FIREWALL:-yes}" == no ]]; then
        FIREWALL_NOTE="$(L "ВНИМАНИЕ: $tool активен, $ports в нём НЕ открыты — VPN не заработает, пока вы их не откроете." "WARNING: $tool is active and $ports are NOT open in it: the VPN does not work until you open them.")"
        return 0
    fi
    for rule in $([[ "$WIZ_ROLE" == manager ]] || echo "$PORT/udp") $([[ "$NGINX_MODE" == none ]] || echo "$NGINX_HTTPS_PORT/tcp") $([[ "$NGINX_MODE" != letsencrypt ]] || echo 80/tcp); do
        if [[ "$tool" == ufw ]]; then
            ufw allow "$rule" >/dev/null || done_ok=0
        else
            firewall-cmd --permanent --add-port="$rule" >/dev/null || done_ok=0
        fi
    done
    if [[ "$tool" == firewalld ]]; then firewall-cmd --reload >/dev/null || done_ok=0; fi
    if ((done_ok)); then
        FIREWALL_NOTE="$(L "$ports открыты в $tool. Проверьте также firewall провайдера." "$ports are open in $tool. Check the provider firewall too.")"
    else
        FIREWALL_NOTE="$(L "ВНИМАНИЕ: не удалось открыть $ports в $tool — откройте их вручную." "WARNING: cannot open $ports in $tool; open them by hand.")"
    fi
}
step 90 firewall
if [[ "$WIZ_ROLE" == manager && ( "$WIZ_FIREWALL" == iptables* || "$NGINX_MODE" == none ) ]]; then :
elif [[ "$WIZ_FIREWALL" == iptables* ]]; then
    FIREWALL_NOTE="$(L 'Проверьте правила' 'Review the rules') · sudo awg31 firewall"
    if [[ "$AWG31_OPEN_FIREWALL" == yes ]]; then
        fw_args=(install --backend "$WIZ_FIREWALL")
        if [[ "$WIZ_PUBLIC_SUBS" == yes ]]; then fw_args+=(--public); fi
        if firewall "${fw_args[@]}"; then
            FIREWALL_NOTE="$WIZ_FIREWALL · UDP $PORT · sudo awg31 firewall --check"
        else
            echo "[AWG31 WARNING] $FIREWALL_NOTE" >&2
        fi
    fi
elif command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
    open_ports ufw
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
    open_ports firewalld
fi

# Nginx is optional, installed last and never changes VPN or panel bindings.
# A proxy failure leaves the functional AWG server intact and can be retried
# separately using `sudo awg31 nginx`.
NGINX_RESULT=skipped
if [[ "$NGINX_MODE" != none ]] && wiz_done nginx; then
    NGINX_RESULT=ready                                   # set up by the interrupted run
elif [[ "$NGINX_MODE" != none ]]; then
    step 92 nginx
    if AWG31_PROXY_MODE="$NGINX_MODE" \
       AWG31_PROXY_HOST="$NGINX_HOST" \
       AWG31_PROXY_HTTPS_PORT="$NGINX_HTTPS_PORT" \
       AWG31_PANEL_PORT="$PANEL_PORT" \
       AWG31_PROXY_CERT="$NGINX_CERT" \
       AWG31_PROXY_KEY="$NGINX_KEY" \
       AWG31_PROXY_SELINUX_ACK="${NGINX_SELINUX_ACK:-no}" \
       AWG31_PROXY_ALLOW="$NGINX_ALLOW" \
       AWG31_PROXY_SYNC_IPTABLES="$WIZ_FIREWALL-$AWG31_OPEN_FIREWALL" \
       AWG31_PROXY_SKIP_FIREWALL_PROMPT=yes \
       bash "$DIR/scripts/setup-nginx.sh"; then
        NGINX_RESULT=ready
        wiz_mark nginx
    else
        NGINX_RESULT=failed
        echo "[AWG31 WARNING] $(L 'VPN + панель работают, но настройка Nginx не завершена. Повтор: sudo awg31 nginx' 'VPN and panel work, but the Nginx setup did not finish. Retry: sudo awg31 nginx')" >&2
    fi
fi
if [[ "$WIZ_FIREWALL" == iptables* && "$AWG31_OPEN_FIREWALL" == yes && "$NGINX_MODE" != none ]]; then
    if [[ -f /etc/awg31-panel/firewall.json ]] && firewall sync; then
        if [[ "$NGINX_RESULT" == ready ]]; then FIREWALL_NOTE+=" · TCP $NGINX_HTTPS_PORT"; fi
    else
        FIREWALL_NOTE="$(L 'Не удалось настроить iptables' 'Could not configure iptables') · sudo awg31 firewall"
    fi
fi
# The Telegram bot is optional: chosen in the wizard, or two variables for unattended installs;
# `sudo awg31 telegram` connects it at any time. The token travels in the environment of that one script.
TELEGRAM_RESULT=skipped
if [[ -n "$WIZ_TG_TOKEN" ]]; then
    AWG31_TELEGRAM_TOKEN="$WIZ_TG_TOKEN" AWG31_TELEGRAM_ADMINS="$WIZ_TG_ADMINS"
    AWG31_TELEGRAM_LANG="${AWG31_TELEGRAM_LANG:-$WIZ_LANG}"
fi
if wiz_done telegram; then
    TELEGRAM_RESULT=ready
elif [[ -n "${AWG31_TELEGRAM_TOKEN:-}" && -n "${AWG31_TELEGRAM_ADMINS:-}" ]]; then
    step 95 telegram
    if AWG31_TELEGRAM_TOKEN="$AWG31_TELEGRAM_TOKEN" AWG31_TELEGRAM_ADMINS="$AWG31_TELEGRAM_ADMINS" \
       AWG31_TELEGRAM_LANG="${AWG31_TELEGRAM_LANG:-}" bash /usr/local/libexec/awg31/scripts/setup-telegram.sh </dev/null; then
        TELEGRAM_RESULT=ready
        wiz_mark telegram
    else
        TELEGRAM_RESULT=failed
        echo "[AWG31 WARNING] $(L 'VPN и панель работают, но Telegram-бот не подключён. Повтор: sudo awg31 telegram' 'VPN and panel work, but the Telegram bot is not connected. Retry: sudo awg31 telegram')" >&2
    fi
fi
unset WIZ_TG_TOKEN AWG31_TELEGRAM_TOKEN
# 1.23: backups hold every key, so they are encrypted from the first one. The generated passphrase goes to a
# root-only file, like the password; an own one comes in AWG31_BACKUP_PASSPHRASE.
BACKUP_FILE=/root/awg31-backup-passphrase.txt BACKUP_RESULT=off
if [[ "$WIZ_BACKUP_ENC" == yes ]]; then
    if [[ -f /etc/awg31-panel/backup-passphrase ]]; then BACKUP_RESULT=on
    elif (umask 077; python3 -c 'import json,os; print(json.dumps({"passphrase": os.environ.get("AWG31_BACKUP_PASSPHRASE","")}))' \
            | /usr/local/sbin/awg31mgr backup-encryption-set \
            | python3 -c 'import json,sys; made=json.load(sys.stdin).get("passphrase"); made and open(sys.argv[1],"w").write(made+"\n")' "$BACKUP_FILE"); then BACKUP_RESULT=on
    else
        BACKUP_RESULT=failed
        echo "[AWG31 WARNING] $(ui_t fin_backup_failed)" >&2
    fi
    [[ -f "$BACKUP_FILE" ]] || BACKUP_FILE=''
fi
unset AWG31_BACKUP_PASSPHRASE

if [[ "$UI" == whiptail ]]; then
    ui_progress 100 'done'
    ui_progress_stop
fi

# ---- the result: a final screen, a summary file without the password, the first client's QR code
SUMMARY_FILE=/root/awg31-install-summary.txt
# The answers for the same installation elsewhere (no secrets); the resume state (with them) is deleted.
ANSWERS_FILE=/root/awg31-answers.env
(umask 077; wiz_answers_text > "$ANSWERS_FILE") || :
wiz_resume_clear
final_head() { echo "AmneziaWG 3.1 Console $(cat "$DIR/VERSION" 2>/dev/null || :)"; }
final_lines() {   # $1 = no: the sign-in name is already on the screen, above (with the password)
    local address="${ENDPOINT_DOMAIN:-$ENDPOINT}"
    if [[ "$WIZ_ROLE" == manager ]]; then echo "$(ui_t fin_manager)"
    else
        echo "$(ui_f sum_vpn "$PORT" "$SUBNET")"
        echo "$(ui_f sum_addr "$address")"
    fi
    echo "$(ui_f fin_panel "$PANEL_PORT")"
    case "$NGINX_RESULT" in
        ready)   echo "$(ui_f fin_https "$NGINX_HOST" "$NGINX_HTTPS_PORT")" ;;
        failed)  echo "$(L 'HTTPS: Nginx НЕ настроен (повтор: sudo awg31 nginx); VPN и панель работают' 'HTTPS: Nginx is NOT set up (retry: sudo awg31 nginx); VPN and panel work')"
                 echo "$(ui_f fin_tunnel "$PANEL_PORT" "$PANEL_PORT" "$ENDPOINT" "$PANEL_PORT")" ;;
        skipped) echo "$(ui_f fin_tunnel "$PANEL_PORT" "$PANEL_PORT" "$ENDPOINT" "$PANEL_PORT")"
                 echo "$(L 'HTTPS через Nginx — когда понадобится: sudo awg31 nginx' 'HTTPS through Nginx, whenever needed: sudo awg31 nginx')" ;;
    esac
    [[ "${1:-yes}" == no ]] || echo "$(ui_f fin_login "$ADMIN_NAME")"
    case "$TELEGRAM_RESULT" in
        ready)   echo "$(L 'Telegram: бот подключён' 'Telegram: the bot is connected')${WIZ_TG_NAME:+ (@$WIZ_TG_NAME)}, $(L 'отправьте ему /menu' 'send it /menu')" ;;
        failed)  echo "$(L 'Telegram: бот НЕ подключён (повтор: sudo awg31 telegram)' 'Telegram: the bot is NOT connected (retry: sudo awg31 telegram)')" ;;
        skipped) echo "$(L 'Telegram: управление и уведомления через бота — sudo awg31 telegram' 'Telegram: management and notifications through a bot: sudo awg31 telegram')" ;;
    esac
    case "$BACKUP_RESULT" in
        on)     echo "$(ui_t fin_backup_on)" ;;
        off)    echo "$(ui_t fin_backup_off)" ;;
        failed) echo "$(ui_t fin_backup_failed)" ;;
    esac
    echo "$(ui_t fin_menu)"
    echo
    echo "$FIREWALL_NOTE"
    if [[ "$WIZ_ROLE" == manager ]]; then echo "$(ui_t fin_nodes)"
    elif [[ "$MODE" == 'full' ]]; then
        echo "$(L 'Режим «весь интернет через сервер»: IPv6 на клиентах не туннелируется — отключите его или заблокируйте.' 'Mode “all internet through the server”: client IPv6 is not tunnelled; turn it off or block it.')"
    else
        echo "$(L 'Режим «только сеть VPN»: через VPN идёт только связь между клиентами.' 'Mode “VPN network only”: only the traffic between clients goes through the VPN.')"
    fi
}
# The password, as a pointer to the root-only file: for the terminal and the summary file.
password_note() {
    if [[ -n "$PASSWORD_FILE" ]]; then
        echo "$(L "Пароль: в файле $PASSWORD_FILE (доступен только root)" "Password: in $PASSWORD_FILE (root only)")"
        echo "$(L "Посмотреть: sudo cat $PASSWORD_FILE — затем удалите файл" "To see it: sudo cat $PASSWORD_FILE, then delete the file")"
    else
        echo "$(ui_t fin_pass_own)"
    fi
    echo "$(L 'Сменить пароль: sudo awg31 reset-password' 'Change the password: sudo awg31 reset-password')"
    if [[ "$BACKUP_RESULT" == on && -n "$BACKUP_FILE" ]]; then echo "$(ui_f fin_backup_file "$BACKUP_FILE")"; fi
}
(umask 077; { final_head; echo; final_lines; password_note; } > "$SUMMARY_FILE") || :
chmod 600 "$SUMMARY_FILE" 2>/dev/null || :

if [[ "$UI" == whiptail ]]; then
    # The generated password is shown once, on the screen; the file it is read from is root-only
    # and the text never passes through a command line.
    FINAL_TEXT="$(mktemp /root/.awg31-final.XXXXXX)"
    {
        final_head
        echo
        # The password first: the one thing that cannot be looked up later.
        if [[ -n "$PASSWORD_FILE" ]]; then
            IFS= read -r shown < "$PASSWORD_FILE" || :
            printf '%s %s:\n    %s\n' "$(ui_t fin_pass_gen)" "$ADMIN_NAME" "$shown"     # printf is a builtin: no command line
            unset shown
            echo "$(ui_f fin_pass_file "$PASSWORD_FILE")"
        else
            echo "$(ui_f fin_login "$ADMIN_NAME") · $(ui_t fin_pass_own)"
        fi
        if [[ "$BACKUP_RESULT" == on && -n "$BACKUP_FILE" ]]; then
            IFS= read -r shown < "$BACKUP_FILE" || :
            printf '%s\n    %s\n' "$(ui_t fin_backup_shown)" "$shown"
            unset shown
            echo "$(ui_f fin_pass_file "$BACKUP_FILE")"
        fi
        echo
        final_lines no
        if [[ -n "$FIRST_CLIENT" ]]; then echo; echo "$(ui_f fin_client "$FIRST_CLIENT")"; fi
    } > "$FINAL_TEXT"
    ui_final "$FINAL_TEXT"
    rm -f -- "$FINAL_TEXT"
    say "$(L 'Установка завершена' 'Installation finished')"
    final_head
    final_lines
    password_note
else
    say "$(L 'Установка завершена' 'Installation finished')"
    LINE='────────────────────────────────────────────────────────────'
    echo "$LINE"
    final_head
    final_lines
    password_note
    echo "$LINE"
fi
echo "$(ui_f summary_file "$SUMMARY_FILE")"
[[ ! -f "$ANSWERS_FILE" ]] || echo "$(ui_f answers_saved "$ANSWERS_FILE" "$(basename "$ANSWERS_FILE")")"

# The first client's QR code (a vpn:// link for AmneziaVPN), when someone is there to scan it.
if [[ -n "$FIRST_CLIENT" && "$UNATTENDED" != 1 && -t 1 ]]; then
    columns="$(stty size 2>/dev/null </dev/tty | awk '{print $2}')"; [[ "$columns" =~ ^[0-9]+$ ]] || columns=80
    qr_status=0
    qr_text="$(printf '{"name":"%s"}' "$FIRST_CLIENT" | /usr/local/sbin/awg31ctl download 2>/dev/null |
               /opt/awg31-panel/.venv/bin/python "$DIR/scripts/terminal-qr.py" "$columns" 2>/dev/null)" || qr_status=$?
    if [[ "$qr_status" == 0 && -n "$qr_text" ]]; then
        echo
        echo "$(ui_f qr_title "$FIRST_CLIENT")"
        printf '%s\n' "$qr_text"
    elif [[ "$qr_status" == 3 ]]; then
        echo "$(ui_f qr_small "$FIRST_CLIENT" "$qr_text" "$columns")"
    else
        echo "$(ui_f qr_panel "$FIRST_CLIENT")"
    fi
fi
