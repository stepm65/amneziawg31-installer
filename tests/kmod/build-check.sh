#!/usr/bin/env bash
# Build the pinned AmneziaWG module against one kernel's headers, the way the installer does
# (scripts/kmod-source.sh, with and without the UDP tunnel patch). Used by the weekly upkeep workflow.
#   build-check.sh KERNEL_BUILD_DIR
set -Euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
kdir="$1"
commit="$(sed -nE 's/^KERNEL_COMMIT=([0-9a-f]{40})$/\1/p' "$ROOT/scripts/prepare-awg31.sh")"
release="$(sed -nE 's/^#define UTS_RELEASE "(.*)"$/\1/p' "$kdir/include/generated/utsrelease.h" 2>/dev/null)"
release="${release:-$(basename "$(dirname "$kdir")")}"
# The compiler the kernel was built with (Ubuntu HWE kernels use a newer gcc than the base system).
cc="$(sed -nE 's/^CONFIG_CC_VERSION_TEXT="([^ ]+) .*/\1/p' "$kdir/.config" 2>/dev/null)"
cc="${cc##*/}"; command -v "$cc" >/dev/null 2>&1 || cc=gcc
major="${release%%.*}"
order='0 1'; [[ "$major" =~ ^[0-9]+$ ]] && ((major >= 7)) && order='1 0'
work="$(mktemp -d)"
for patch in $order; do
    if ! bash "$ROOT/scripts/kmod-source.sh" "$work/m" "$kdir" "$patch" "$commit"; then
        echo "kernel $release: the source could not be prepared (patch $patch)"; continue
    fi
    if make -C "$kdir" M="$work/m/src" CC="$cc" -j"$(nproc)" modules >"$work/build.log" 2>&1; then
        echo "OK kernel $release (cc $cc, UDP tunnel patch: $patch)"
        exit 0
    fi
    echo "kernel $release: build failed (cc $cc, UDP tunnel patch: $patch):"
    grep -E 'error:' "$work/build.log" | sort -u | head -n 20
done
echo "FAILED kernel $release"
exit 1
