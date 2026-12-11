#!/usr/bin/env bash
# Installs pinned upstream AWG 3.1 kernel module/tools; does NOT configure a VPN.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
KERNEL_COMMIT=4569c4c67f3a57414969260cafbbd04694fbaae0
TOOLS_TAG=v3.1.20260812
EXPECTED_VERSION=3.1.20260812
PATCH_FILE="$ROOT/patches/ubuntu-26.04-udp-tunnel-pr265.patch"
say(){ printf '[AWG31/prepare] %s\n' "$*"; }
die(){ printf '[AWG31/prepare ERROR] %s\n' "$*" >&2; exit 1; }
# L RU EN: the message in the language of the installation (AWG31_LANG, set by install.sh).
L(){ if [[ "${AWG31_LANG:-en}" == ru ]]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }
[[ ${EUID} -eq 0 ]] || die "$(L 'Запустите от root' 'Run as root')"
. /etc/os-release
source "$ROOT/scripts/os-support.sh"
awg31_detect_os
[[ -f "$PATCH_FILE" ]] || die "$(L 'Нет патча совместимости с ядром' 'Kernel compatibility patch is missing')"

say "$(L "Ставим инструменты сборки и зависимости на $AWG31_DISTRO $AWG31_OS_VERSION (только IPv4)" "Installing build tools and dependencies on $AWG31_DISTRO $AWG31_OS_VERSION (IPv4 only)")"
awg31_install_packages
secure_boot="$(awg31_secure_boot)"
say "Secure Boot: $secure_boot ($(L 'установщик его не меняет' 'not changed by installer'))"

current_module="$(cat /sys/module/amneziawg/version 2>/dev/null || true)"
if [[ -n "$current_module" && "$current_module" != "$EXPECTED_VERSION" ]]; then
    die "$(L "Загружен несовместимый AmneziaWG $current_module; заменять его не будем" "Loaded AmneziaWG has incompatible version $current_module; refuse to replace it")"
fi

# 1.0.1: AWG31_KERNEL builds the module for another installed kernel (the one the next reboot
# starts); then only the module is built: it loads after that reboot.
running="$(uname -r)"
kernel="${AWG31_KERNEL:-$running}"
[[ "$kernel" =~ ^[A-Za-z0-9._+~-]+$ ]] || die "$(L 'Неверное имя ядра' 'Invalid kernel name')"
[[ -d "/lib/modules/$kernel/build" ]] || die "$(L "Нет заголовков для ядра $kernel: установите их (linux-headers-$kernel или kernel-devel-$kernel)" "No headers for kernel $kernel: install them (linux-headers-$kernel or kernel-devel-$kernel)")"
build_module=1
if dkms status -m amneziawg -v 1.0.0 2>/dev/null | grep -F "$kernel" | grep 'installed' >/dev/null; then
    say "$(L "Модуль DKMS для $kernel уже установлен; оставляем его" "DKMS module is already installed for $kernel; preserving it")"
    build_module=0
fi
dkms_clean() {
    dkms remove amneziawg/1.0.0 --all >/dev/null 2>&1 || :
    rm -rf /usr/src/amneziawg-1.0.0 /var/lib/dkms/amneziawg
}
dkms_build() {
    # Returns 1 when the module does not compile for the running kernel.
    if dkms build -m amneziawg -v 1.0.0 -k "$kernel" && dkms install -m amneziawg -v 1.0.0 -k "$kernel"; then
        return 0
    fi
    echo "[AWG31/prepare] $(L 'Последние строки журнала сборки:' 'Last lines of the build log:')" >&2
    tail -n 25 /var/lib/dkms/amneziawg/1.0.0/build/make.log >&2 2>/dev/null || :
    return 1
}
# Build from the pinned source; with_patch=1 adds the upstream compatibility
# patch for kernels whose UDP tunnel API changed (7.0 and distro backports).
build_from_source() {
    local with_patch="$1"
    rm -rf -- "$work/module"
    git clone -q https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git "$work/module"
    git -C "$work/module" checkout -q --detach "$KERNEL_COMMIT"
    [[ "$(git -C "$work/module" rev-parse HEAD)" == "$KERNEL_COMMIT" ]] || die "$(L 'Неожиданный коммит исходников модуля' 'Unexpected kernel source commit')"
    # RHEL-family kernels (Rocky 9.8+) backport timer_container_of() and drop
    # from_timer(); the module's compat header must not redefine it there.
    # The guard changes nothing on kernels that do not have the macro.
    sed -i 's/^#define timer_container_of from_timer$/#ifndef timer_container_of\n#define timer_container_of from_timer\n#endif/' \
        "$work/module/src/compat/compat.h"
    grep -q '^#ifndef timer_container_of$' "$work/module/src/compat/compat.h" || die "$(L 'Неожиданный compat.h в исходниках модуля' 'Unexpected compat.h in the pinned module source')"
    if [[ "$with_patch" == 1 ]]; then
        say "$(L 'Применяем патч совместимости UDP-туннеля (upstream PR #265)' 'Applying the UDP tunnel compatibility patch (upstream PR #265)')"
        git -C "$work/module" apply --check "$PATCH_FILE" || die "$(L 'Патч совместимости не применяется; проверьте исходники' 'Compatibility patch does not apply; inspect sources')"
        git -C "$work/module" apply "$PATCH_FILE"
    fi
    # After the patch, which expects the pinned text around its hunk.
    # Enterprise kernels (Rocky 10: 6.12 with parts of 6.15-6.18) already have some of the
    # stand-ins compat.h defines for old kernels: switch those off, judged by the kernel headers.
    python3 "$ROOT/scripts/kmod-compat.py" "/lib/modules/$kernel/build" "$work/module/src" \
        || die "$(L 'Неожиданный compat.h в исходниках модуля' 'Unexpected compat.h in the pinned module source')"
    say "$(L "Копируем исходники в DKMS и собираем для ядра $kernel" "Copying source to DKMS and building for kernel $kernel")"
    make -C "$work/module/src" dkms-install
    dkms add -m amneziawg -v 1.0.0
    dkms_build
}
if [[ "$build_module" == 1 ]]; then
    if [[ -e /usr/src/amneziawg-1.0.0 ]] && dkms status -m amneziawg -v 1.0.0 2>/dev/null | grep . >/dev/null; then
        # The source is registered but not built for this kernel: the usual
        # situation after a kernel update. Build it for the running kernel.
        say "$(L "Исходники DKMS есть; собираем модуль для нового ядра $kernel" "DKMS source is present; building the module for the new kernel $kernel")"
        if ! dkms_build; then
            say "$(L 'Зарегистрированные исходники не собираются для этого ядра; начинаем заново с закреплённых' 'The registered source does not build for this kernel; starting from the pinned source again')"
            dkms_clean
        else
            build_module=0
        fi
    elif [[ -e /usr/src/amneziawg-1.0.0 ]]; then
        say "$(L 'Удаляем незарегистрированные исходники от прерванной попытки' 'Removing an unregistered source tree left by an earlier failed attempt')"
        dkms_clean
    fi
fi
if [[ "$build_module" == 1 ]]; then
    work="$(mktemp -d /tmp/awg31-kmod.XXXXXXXX)"
    trap 'rm -rf -- "${work:-}"' EXIT
    say "$(L 'Скачиваем закреплённые официальные исходники модуля ядра' 'Cloning pinned official kernel module source')"
    # Kernels from 7.0 on need the patch; older ones are tried without it first,
    # because distributions backport the API change without changing the version.
    kernel_major="${kernel%%.*}"
    first_try=0
    if [[ "$AWG31_DISTRO:$AWG31_OS_VERSION" == 'ubuntu:26.04' ]] || { [[ "$kernel_major" =~ ^[0-9]+$ ]] && ((kernel_major >= 7)); }; then
        first_try=1
    fi
    if ! build_from_source "$first_try"; then
        dkms_clean
        other=$((1 - first_try))
        say "$(L "Сборка не удалась; пробуем $([[ $other == 1 ]] && echo с || echo без) патча совместимости" "Build failed; retrying $([[ $other == 1 ]] && echo with || echo without) the compatibility patch")"
        if ! build_from_source "$other"; then
            dkms_clean       # leave nothing behind, so the next run starts clean
            die "$(L "Модуль AmneziaWG не собирается для ядра $kernel. Смотрите строки журнала сборки выше." "The AmneziaWG module does not build for kernel $kernel. See the build log lines above.")"
        fi
    fi
    trap - EXIT
    rm -rf -- "$work"
fi
if [[ "$kernel" != "$running" ]]; then
    # The source was taken anew: the running kernel gets its module back too (best effort: it is loaded anyway).
    dkms install -m amneziawg -v 1.0.0 -k "$running" >/dev/null 2>&1 || :
    modinfo -k "$kernel" -F version amneziawg >/dev/null 2>&1 || die "$(L "Модуль для ядра $kernel не установился" "The module for kernel $kernel did not install")"
    say "$(L "Модуль AmneziaWG собран для ядра $kernel; он загрузится после перезагрузки" "The AmneziaWG module is built for kernel $kernel; it loads after the reboot")"
    exit 0
fi

if ! modprobe amneziawg; then
    if [[ "$secure_boot" == enabled ]]; then
        cert=''
        for candidate in /var/lib/dkms/mok.pub /var/lib/shim-signed/mok/MOK.der; do
            if [[ -f "$candidate" ]]; then cert="$candidate"; break; fi
        done
        if [[ -n "$cert" ]] && ! mokutil --test-key "$cert" >/dev/null 2>&1; then
            if ! mokutil --list-new 2>/dev/null | grep -E 'key|Owner|Fingerprint' >/dev/null; then
                say "$(L "Запрашиваем регистрацию ключа MOK $cert (после перезагрузки нужна консоль провайдера). mokutil попросит придумать одноразовый пароль." "Requesting MOK enrollment for $cert (requires console after reboot). mokutil asks you to make up a one-time password.")"
                mokutil --import "$cert" || :
            fi
        fi
        if [[ "${AWG31_LANG:-en}" == ru ]]; then
            cat >&2 <<'MSG'
Модуль собран, но Secure Boot его не пропустил.
1. Проверка: mokutil --list-new
2. Перезагрузите сервер через КОНСОЛЬ провайдера/гипервизора (не по SSH).
3. В MOK Manager выберите Enroll MOK, подтвердите, введите придуманный пароль, перезагрузитесь.
4. Запустите ТУ ЖЕ команду установки ещё раз: собранный модуль будет использован.
Настройки VPN на этом шаге не создавались.
MSG
        else
            cat >&2 <<'MSG'
The DKMS build is installed but Secure Boot rejected the module.
1. Check: mokutil --list-new
2. Reboot using the provider/hypervisor CONSOLE (not SSH).
3. In MOK Manager choose Enroll MOK, confirm, reboot.
4. Run the SAME Quick Start command again. Existing DKMS is reused.
No VPN configuration was created at this step.
MSG
        fi
    else
        printf '%s: %s. %s\n' 'Secure Boot' "$secure_boot" "$(L 'Регистрацию MOK установщик не запрашивает.' 'MOK enrollment is not requested by the installer.')" >&2
    fi
    die "$(L 'Модуль ядра не загружается; проверьте dmesg, DKMS и регистрацию MOK' 'Cannot load kernel module; inspect dmesg, DKMS and MOK enrollment')"
fi
[[ "$(cat /sys/module/amneziawg/version)" == "$EXPECTED_VERSION" ]] || die "$(L 'Модуль ядра не версии 3.1.20260812' 'Kernel module is not 3.1.20260812')"
say "$(L "Модуль ядра $EXPECTED_VERSION загружен" "Kernel module $EXPECTED_VERSION loaded successfully")"

if command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1 &&
   awg --version 2>/dev/null | grep -F "$TOOLS_TAG" >/dev/null; then
    say "$(L 'Совместимые awg и awg-quick уже установлены; оставляем их' 'Compatible awg and awg-quick tools already installed; preserving them')"
else
    if command -v awg >/dev/null 2>&1; then
        die "$(L 'Найдена другая версия утилит AWG; автоматически заменять не будем' 'Different AWG tools version detected; refuse to overwrite automatically')"
    fi
    work="$(mktemp -d /tmp/awg31-tools.XXXXXXXX)"
    trap 'rm -rf -- "${work:-}"' EXIT
    say "$(L 'Скачиваем закреплённые официальные утилиты AWG 3.1' 'Cloning pinned official AWG 3.1 tools')"
    git clone -q --depth 1 --branch "$TOOLS_TAG" \
      https://github.com/amnezia-vpn/amneziawg-tools.git "$work/tools"
    make -C "$work/tools/src" -j2
    make -C "$work/tools/src" install WITH_WGQUICK=yes WITH_SYSTEMDUNITS=yes
    systemctl daemon-reload
    trap - EXIT
    rm -rf -- "$work"
fi
awg --version | grep -F "$TOOLS_TAG" >/dev/null || die "$(L 'Проверка версии утилит AWG не прошла' 'AWG tool version check failed')"
command -v awg-quick >/dev/null || die "$(L 'awg-quick не установлен' 'awg-quick not installed')"
say "$(L 'Модуль ядра и утилиты AWG 3.1 готовы' 'Upstream AWG 3.1 kernel module and tools ready')"
