#!/usr/bin/env bash
# Build the pinned AmneziaWG module against one kernel's headers, the way the installer does
# (scripts/kmod-source.sh). Used by the weekly upkeep workflow.
#   build-check.sh KERNEL_BUILD_DIR
set -Euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
kdir="$1"
# shellcheck source=../../scripts/module-pins.sh
. "$ROOT/scripts/module-pins.sh"
release="$(sed -nE 's/^#define UTS_RELEASE "(.*)"$/\1/p' "$kdir/include/generated/utsrelease.h" 2>/dev/null)"
release="${release:-$(basename "$(dirname "$kdir")")}"
# The compiler the kernel was built with (Ubuntu HWE kernels use a newer gcc than the base system).
cc="$(sed -nE 's/^CONFIG_CC_VERSION_TEXT="([^ ]+) .*/\1/p' "$kdir/.config" 2>/dev/null)"
cc="${cc##*/}"; command -v "$cc" >/dev/null 2>&1 || cc=gcc
work="$(mktemp -d)"
if ! bash "$ROOT/scripts/kmod-source.sh" "$work/m" "$kdir" "$KERNEL_COMMIT"; then
    echo "FAILED kernel $release: the source could not be prepared"; exit 1
fi
if make -C "$kdir" M="$work/m/src" CC="$cc" -j"$(nproc)" modules >"$work/build.log" 2>&1; then
    echo "OK kernel $release (cc $cc, module $EXPECTED_VERSION)"
    exit 0
fi
echo "FAILED kernel $release (cc $cc, module $EXPECTED_VERSION):"
grep -E 'error:' "$work/build.log" | sort -u | head -n 20
exit 1
