#!/usr/bin/env bash
# sudo awg31 module-update — replace the loaded AmneziaWG kernel module with the pinned version (1.1).
#
#   module-update.sh --check   print the state; exit 0 when the pinned version is loaded, 10 when an update is due
#   module-update.sh [--yes]   update (asks first without --yes)
#
# Order: checks (configurations, headers, tools, space) -> the new module is built and installed into DKMS
# while the old one keeps running -> the swap: the VPN interfaces stop, the old module is unloaded, the new
# one loaded, the interfaces start again (a few seconds without VPN) -> the result is checked. Any failure
# before the swap leaves the old module in place; a failure during the swap puts the old module back
# (kept as a file beforehand) and starts the interfaces again. Keys, configurations and clients are not touched.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=module-pins.sh
. "$HERE/module-pins.sh"
CONFIG_DIR="${AWG31_CONFIG_DIR:-/etc/amnezia/amneziawg}"
STATE="${AWG31_MODULE_STATE:-/var/lib/awg31-panel/module-update.json}"
BACKUPS=/var/backups/awg31-module
LANG_RU=0; [[ "${AWG31_LANG:-${LANG:-}}" == ru* ]] && LANG_RU=1
L(){ if ((LANG_RU)); then printf '%s' "$1"; else printf '%s' "$2"; fi; }
say(){ printf '[AWG31 module] %s\n' "$*"; logger -t awg31-module-update -- "$*" 2>/dev/null || :; }
record(){ # record STATE MESSAGE: what the panel shows (Maintenance -> Update)
    [[ -d "$(dirname "$STATE")" ]] || return 0
    python3 - "$STATE" "$1" "$2" "${loaded:-}" "$EXPECTED_VERSION" <<'PY' || :
import json, os, sys, time
path, state, message, old, new = sys.argv[1:]
tmp = path + '.tmp'
with open(tmp, 'w') as f:
    json.dump({'state': state, 'message': message, 'from': old, 'to': new, 'at': int(time.time())}, f)
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PY
}
die(){ printf '[AWG31 module ERROR] %s\n' "$*" >&2; logger -t awg31-module-update -- "ERROR: $*" 2>/dev/null || :; record failed "$*"; exit 1; }

mode=update; yes=0
for arg in "$@"; do
    case "$arg" in
        --check) mode=check ;;
        --yes|-y) yes=1 ;;
        *) die "$(L "Неизвестный параметр: $arg" "Unknown option: $arg")" ;;
    esac
done

[[ ! -f /etc/awg31-panel/role.json ]] || { say "$(L 'Это панель управления: модуля AmneziaWG здесь нет' 'This is a management panel: there is no AmneziaWG module here')"; exit 0; }
loaded="$(cat /sys/module/amneziawg/version 2>/dev/null || :)"
running="$(uname -r)"
if [[ "$mode" == check ]]; then
    printf '%s\n' "loaded=${loaded:-none}" "pinned=$EXPECTED_VERSION" "installed=$(modinfo -k "$running" -F version amneziawg 2>/dev/null || echo none)"
    [[ -z "$loaded" || "$loaded" == "$EXPECTED_VERSION" ]] && exit 0
    exit 10
fi
[[ $EUID -eq 0 ]] || die "$(L 'Запустите от root: sudo awg31 module-update' 'Run as root: sudo awg31 module-update')"
[[ -n "$loaded" ]] || die "$(L 'Модуль AmneziaWG не загружен: сначала sudo awg31 doctor' 'The AmneziaWG module is not loaded: run sudo awg31 doctor first')"
if [[ "$loaded" == "$EXPECTED_VERSION" ]]; then
    say "$(L "Уже загружена закреплённая версия $EXPECTED_VERSION; обновлять нечего" "The pinned version $EXPECTED_VERSION is already loaded; nothing to update")"
    record current "$EXPECTED_VERSION"
    exit 0
fi
if ((yes == 0)); then
    [[ -t 0 ]] || die "$(L 'Без терминала нужен параметр --yes' 'Without a terminal, --yes is required')"
    printf '%s\n' "$(L "Загружен модуль AmneziaWG $loaded, закреплён $EXPECTED_VERSION." "AmneziaWG $loaded is loaded, $EXPECTED_VERSION is pinned.")" \
        "$(L 'Сначала новый модуль соберётся (VPN работает), затем VPN прервётся на несколько секунд: клиенты переподключатся сами.' 'The new module is built first (the VPN keeps working), then the VPN stops for a few seconds: clients reconnect by themselves.')"
    read -r -p "$(L 'Продолжить? [y/N]: ' 'Continue? [y/N]: ')" answer
    [[ "$answer" =~ ^[YyДд] ]] || { say "$(L 'Отменено' 'Cancelled')"; exit 0; }
fi
# A lock directory, not flock on a descriptor: dkms leaves helpers (an initramfs rebuild) running after it
# returns, and they would keep an inherited descriptor, and the lock, after this script has ended.
LOCK=/run/awg31-module-update.d
work=''
cleanup(){ [[ -z "$work" ]] || rm -rf -- "$work"; rm -rf -- "$LOCK"; }
if ! mkdir "$LOCK" 2>/dev/null; then
    other="$(cat "$LOCK/pid" 2>/dev/null || :)"
    if [[ "$other" =~ ^[0-9]+$ ]] && kill -0 "$other" 2>/dev/null; then
        # Not die: the state file belongs to the update that runs.
        printf '[AWG31 module ERROR] %s\n' "$(L 'Обновление модуля уже идёт' 'A module update is already running')" >&2; exit 1
    fi
    rm -rf -- "$LOCK"; mkdir "$LOCK" || { printf '[AWG31 module ERROR] %s\n' "$(L 'Обновление модуля уже идёт' 'A module update is already running')" >&2; exit 1; }
fi
echo "$$" > "$LOCK/pid"
trap cleanup EXIT
if systemctl is-active --quiet awg31-update 2>/dev/null; then
    die "$(L 'Идёт обновление консоли; повторите, когда оно закончится' 'A console update is running; try again when it has finished')"
fi
record running "$(L 'Проверка' 'Checking')"

# ---------------------------------------------------------------- 1. checks: nothing changes yet
say "$(L "Обновление модуля AmneziaWG: $loaded -> $EXPECTED_VERSION (ядро $running)" "AmneziaWG module update: $loaded -> $EXPECTED_VERSION (kernel $running)")"
for tool in dkms git make python3 modinfo modprobe insmod rmmod; do
    command -v "$tool" >/dev/null || die "$(L "Нет программы $tool" "$tool is missing")"
done
[[ -d "/lib/modules/$running/build" ]] || die "$(L "Нет заголовков ядра $running (linux-headers-$running или kernel-devel-$running)" "No headers for kernel $running (linux-headers-$running or kernel-devel-$running)")"
free_kb="$(df -Pk /var/backups /usr/src /tmp 2>/dev/null | awk 'NR > 1 { print $4 }' | sort -n | head -n1)"
[[ "${free_kb:-0}" -ge 204800 ]] || die "$(L 'Нужно не меньше 200 МиБ свободного места в /var/backups, /usr/src и /tmp' 'At least 200 MiB of free space is needed in /var/backups, /usr/src and /tmp')"
# 3.1.20261113 rejects a negative <r>/<rc>/<rd> size and an I1–I5 packet over 65535 bytes: a server
# configuration like that would not start with the new module. The panel never writes one; check anyway.
python3 "$HERE/module-preflight.py" "$CONFIG_DIR" || die "$(L 'Конфигурация сервера не подойдёт новому модулю (см. выше); ничего не изменено' 'A server configuration would not suit the new module (see above); nothing was changed')"

# ---------------------------------------------------------------- 2. build the new module (the old one keeps running)
record running "$(L 'Сборка нового модуля' 'Building the new module')"
work="$(mktemp -d /tmp/awg31-module-update.XXXXXXXX)"
say "$(L 'Скачиваем закреплённые исходники и собираем пробно (VPN работает)' 'Fetching the pinned source and building a trial (the VPN keeps working)')"
bash "$HERE/kmod-source.sh" "$work/m" "/lib/modules/$running/build" "$KERNEL_COMMIT" ||
    die "$(L 'Исходники модуля не подготовлены; ничего не изменено' 'The module source could not be prepared; nothing was changed')"
if ! make -C "/lib/modules/$running/build" M="$work/m/src" -j"$(nproc)" modules >"$work/trial.log" 2>&1; then
    tail -n 20 "$work/trial.log" >&2
    die "$(L "Новый модуль не собирается для ядра $running; ничего не изменено" "The new module does not build for kernel $running; nothing was changed")"
fi
make -C "/lib/modules/$running/build" M="$work/m/src" clean >/dev/null 2>&1 || :

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
keep="$BACKUPS/$stamp"
install -d -m 700 "$keep"
old_ko="$(modinfo -k "$running" -n amneziawg 2>/dev/null || :)"
[[ -f "$old_ko" ]] || die "$(L 'Не найден файл текущего модуля; ничего не изменено' 'The file of the current module was not found; nothing was changed')"
cp -p -- "$old_ko" "$keep/"
old_ko_copy="$keep/$(basename "$old_ko")"
# What the old module needs loaded first (crypto and UDP tunnel helpers): insmod does not resolve it.
old_deps="$(modinfo -F depends "$old_ko" 2>/dev/null | tr ',' ' ')"
[[ -d /usr/src/amneziawg-1.0.0 ]] && tar -C /usr/src -czf "$keep/source.tar.gz" amneziawg-1.0.0
printf '%s\n' "$loaded" > "$keep/version"
say "$(L "Прежний модуль и исходники сохранены: $keep" "The previous module and its source are kept in $keep")"

restore_dkms_source(){ # the previous source back in DKMS, built for the running kernel (best effort)
    [[ -f "$keep/source.tar.gz" ]] || return 0
    dkms remove amneziawg/1.0.0 --all >/dev/null 2>&1 || :
    rm -rf /usr/src/amneziawg-1.0.0 /var/lib/dkms/amneziawg
    tar -C /usr/src -xzf "$keep/source.tar.gz"
    dkms add -m amneziawg -v 1.0.0 >/dev/null 2>&1 || :
    dkms build -m amneziawg -v 1.0.0 -k "$running" >/dev/null 2>&1 && dkms install -m amneziawg -v 1.0.0 -k "$running" >/dev/null 2>&1 || :
}

say "$(L 'Устанавливаем новый модуль в DKMS (VPN работает на прежнем)' 'Installing the new module into DKMS (the VPN keeps running on the old one)')"
dkms remove amneziawg/1.0.0 --all >/dev/null 2>&1 || :
rm -rf /usr/src/amneziawg-1.0.0 /var/lib/dkms/amneziawg
if ! { make -C "$work/m/src" dkms-install >/dev/null && dkms add -m amneziawg -v 1.0.0 >/dev/null &&
       dkms build -m amneziawg -v 1.0.0 -k "$running" >/dev/null && dkms install -m amneziawg -v 1.0.0 -k "$running" >/dev/null; } ||
   [[ "$(modinfo -k "$running" -F version amneziawg 2>/dev/null)" != "$EXPECTED_VERSION" ]]; then
    tail -n 20 /var/lib/dkms/amneziawg/1.0.0/build/make.log >&2 2>/dev/null || :
    restore_dkms_source
    die "$(L 'Новый модуль не установился в DKMS; прежний возвращён, VPN не прерывался' 'The new module did not install into DKMS; the old one is back, the VPN was not interrupted')"
fi
newest="$(find /lib/modules -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort -V | tail -n1)"
if [[ -n "$newest" && "$newest" != "$running" && -d "/lib/modules/$newest/build" ]]; then
    dkms build -m amneziawg -v 1.0.0 -k "$newest" >/dev/null 2>&1 && dkms install -m amneziawg -v 1.0.0 -k "$newest" >/dev/null 2>&1 ||
        say "$(L "Внимание: для ядра $newest новый модуль не собрался; до перезагрузки в него выполните sudo awg31 update" "Warning: the new module did not build for kernel $newest; run sudo awg31 update before rebooting into it")"
fi

# ---------------------------------------------------------------- 3. the swap: a few seconds without VPN
record running "$(L 'Замена модуля' 'Swapping the module')"
mapfile -t units < <(systemctl list-units --type=service --state=active --plain --no-legend 'awg-quick@*' 2>/dev/null | awk '{ print $1 }')
start_units(){ local unit; for unit in "${units[@]}"; do systemctl reset-failed "$unit" 2>/dev/null || :; systemctl start "$unit" || :; done; }
units_up(){ local unit; for unit in "${units[@]}"; do systemctl is-active --quiet "$unit" || return 1; done; }
roll_back(){ # the old module file back, the interfaces up again, then the old source in DKMS
    say "$(L 'Возвращаем прежний модуль' 'Putting the old module back')"
    local unit
    for unit in "${units[@]}"; do systemctl stop "$unit" 2>/dev/null || :; done
    rmmod amneziawg 2>/dev/null || :
    # shellcheck disable=SC2086  # a list of module names
    [[ -z "$old_deps" ]] || modprobe -a $old_deps 2>/dev/null || :
    insmod "$old_ko_copy" || modprobe amneziawg 2>/dev/null || :
    start_units
    restore_dkms_source
}
say "$(L "Останавливаем интерфейсы: ${units[*]:-нет}" "Stopping the interfaces: ${units[*]:-none}")"
for unit in "${units[@]}"; do systemctl stop "$unit"; done
if ip -o link show type amneziawg 2>/dev/null | grep . >/dev/null; then
    start_units
    restore_dkms_source
    die "$(L 'Есть интерфейсы AmneziaWG не под управлением systemd (awg-quick up вручную?): прежний модуль оставлен' 'AmneziaWG interfaces outside systemd are up (awg-quick up by hand?): the old module stays')"
fi
# AWG31_MODULE_UPDATE_TEST_FAIL=load makes the load fail on purpose (the installation test checks the rollback).
if ! rmmod amneziawg || [[ "${AWG31_MODULE_UPDATE_TEST_FAIL:-}" == load ]] || ! modprobe amneziawg || [[ "$(cat /sys/module/amneziawg/version 2>/dev/null)" != "$EXPECTED_VERSION" ]]; then
    roll_back
    die "$(L "Новый модуль не загрузился (Secure Boot? см. dmesg); загружен $(cat /sys/module/amneziawg/version 2>/dev/null || echo 'никакой')" "The new module did not load (Secure Boot? see dmesg); loaded now: $(cat /sys/module/amneziawg/version 2>/dev/null || echo none)")"
fi
start_units
sleep 2
if ! units_up; then
    roll_back
    die "$(L "Интерфейсы не поднялись с новым модулем; загружен $(cat /sys/module/amneziawg/version 2>/dev/null || echo 'никакой')" "The interfaces did not come up with the new module; loaded now: $(cat /sys/module/amneziawg/version 2>/dev/null || echo none)")"
fi
say "$(L "Готово: загружен $EXPECTED_VERSION, интерфейсы работают: ${units[*]:-нет}" "Done: $EXPECTED_VERSION is loaded, the interfaces are up: ${units[*]:-none}")"
say "$(L "Клиенты переподключатся сами в течение нескольких секунд. Прежний модуль хранится в $keep" "Clients reconnect by themselves within seconds. The previous module is kept in $keep")"
record 'done' "$EXPECTED_VERSION"
