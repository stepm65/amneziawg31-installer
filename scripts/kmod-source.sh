#!/usr/bin/env bash
# The pinned AmneziaWG kernel module source, fitted to one kernel (1.0.4: shared by the installer and
# the weekly kernel check in CI, so both build exactly the same thing).
#   kmod-source.sh DIR KERNEL_BUILD_DIR WITH_PATCH COMMIT
# Clones the module at COMMIT into DIR (replaced), then:
#   - guards timer_container_of (RHEL-family kernels, Rocky 9.8+, backport it and drop from_timer);
#   - WITH_PATCH=1: applies the upstream UDP tunnel patch (PR #265) for kernels 7.0+ and backports;
#   - switches off the compat stand-ins the kernel headers already define (scripts/kmod-compat.py).
# A reason goes to stderr and the exit status is non-zero when the source is not what was pinned.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
dir="$1" kernel_build="$2" with_patch="$3" commit="$4"
patch_file="$ROOT/patches/ubuntu-26.04-udp-tunnel-pr265.patch"
fail() { printf 'kmod-source: %s\n' "$*" >&2; exit 1; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "not a commit: $commit"
rm -rf -- "$dir"
git clone -q https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git "$dir"
git -C "$dir" checkout -q --detach "$commit"
[[ "$(git -C "$dir" rev-parse HEAD)" == "$commit" ]] || fail "unexpected commit of the module source"
compat="$dir/src/compat/compat.h"
sed -i 's/^#define timer_container_of from_timer$/#ifndef timer_container_of\n#define timer_container_of from_timer\n#endif/' "$compat"
grep -q '^#ifndef timer_container_of$' "$compat" || fail "unexpected compat.h in the pinned source (timer_container_of)"
if [[ "$with_patch" == 1 ]]; then
    git -C "$dir" apply --check "$patch_file" || fail "the UDP tunnel patch does not apply"
    git -C "$dir" apply "$patch_file"
fi
# After the patch, which expects the pinned text around its hunk.
python3 "$ROOT/scripts/kmod-compat.py" "$kernel_build" "$dir/src"
