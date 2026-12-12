#!/usr/bin/env bash
# The pinned AmneziaWG kernel module source, fitted to one kernel (shared by the installer, module-update.sh
# and the weekly kernel check in CI, so all of them build exactly the same thing).
#   kmod-source.sh DIR KERNEL_BUILD_DIR COMMIT
# Clones the module at COMMIT into DIR (replaced), then:
#   - guards timer_container_of (RHEL-family kernels, Rocky 9.8+, backport it and drop from_timer);
#   - switches off the compat stand-ins the kernel headers already define (scripts/kmod-compat.py).
# A reason goes to stderr and the exit status is non-zero when the source is not what was pinned.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
dir="$1" kernel_build="$2" commit="$3"
fail() { printf 'kmod-source: %s\n' "$*" >&2; exit 1; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "not a commit: $commit"
rm -rf -- "$dir"
git clone -q https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git "$dir"
git -C "$dir" checkout -q --detach "$commit"
[[ "$(git -C "$dir" rev-parse HEAD)" == "$commit" ]] || fail "unexpected commit of the module source"
compat="$dir/src/compat/compat.h"
sed -i 's/^#define timer_container_of from_timer$/#ifndef timer_container_of\n#define timer_container_of from_timer\n#endif/' "$compat"
grep -q '^#ifndef timer_container_of$' "$compat" || fail "unexpected compat.h in the pinned source (timer_container_of)"
python3 "$ROOT/scripts/kmod-compat.py" "$kernel_build" "$dir/src"
