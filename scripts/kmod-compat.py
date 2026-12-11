#!/usr/bin/env python3
"""Fit the pinned AmneziaWG module source to distribution kernels that backport newer APIs.

The module's compat/compat.h provides old-kernel stand-ins chosen by LINUX_VERSION_CODE alone.
Enterprise kernels (RHEL/Rocky 9 and 10) carry features of much newer kernels under an old
version number, and the stand-ins then clash with the real thing. For each stand-in below, the
kernel's own headers are checked: when they already have it, the stand-in's block is switched
off (its `#if LINUX_VERSION_CODE < …` becomes `#if 0`). Nothing changes on a kernel whose
version already excludes the block, or that does not have the feature.

    kmod-compat.py KERNEL_BUILD_DIR MODULE_SRC_DIR
"""
import re
import sys
from pathlib import Path

# (a line inside the stand-in block, the kernel header where it usually is, what shows the kernel has it)
STAND_INS = (
    ('#define timer_container_of from_timer', 'include/linux/timer.h', r'#define\s+timer_container_of\b'),
    ('struct sockaddr_inet {', 'include/linux/socket.h', r'struct\s+sockaddr_inet\s*\{'),
    ('static inline void netif_threaded_enable(', 'include/linux/netdevice.h', r'\bnetif_threaded_enable\s*\('),
    ('struct rtnl_newlink_params {', 'include/net/rtnetlink.h', r'struct\s+rtnl_newlink_params\s*\{'),
    ('#define blake2s_ctx blake2s_state', 'include/crypto/blake2s.h', r'struct\s+blake2s_ctx\s*\{'),
    ('struct chacha_state {', 'include/crypto/chacha.h', r'struct\s+chacha_state\s*\{'),
    ('#define WQ_PERCPU 0', 'include/linux/workqueue.h', r'\bWQ_PERCPU\b'),
)
VERSION_IF = re.compile(r'^#if LINUX_VERSION_CODE < KERNEL_VERSION\(\d+, \d+, \d+\)$')


_ALL = {}


def all_headers(kernel):
    """Every header of the kernel tree, read once: a backport may put a definition elsewhere."""
    if kernel not in _ALL:
        parts = []
        for base in ('include', 'arch/x86/include', 'arch/arm64/include'):
            for path in sorted((Path(kernel) / base).rglob('*.h')):
                try: parts.append(path.read_text(errors='replace'))
                except OSError: pass
        _ALL[kernel] = '\n'.join(parts)
    return _ALL[kernel]


def header_has(kernel, header, pattern):
    try:
        if re.search(pattern, (Path(kernel) / header).read_text(errors='replace')):
            return True
    except OSError:
        pass
    return bool(re.search(pattern, all_headers(kernel)))


def main(kernel, src):
    compat = Path(src) / 'compat' / 'compat.h'
    lines = compat.read_text().split('\n')
    changed = []
    for marker, header, pattern in STAND_INS:
        at = next((i for i, line in enumerate(lines) if line.startswith(marker)), None)
        if at is None:
            sys.exit(f'kmod-compat: the pinned compat.h has no "{marker}"')
        if not header_has(kernel, header, pattern):
            continue
        # The block's own #if is a few lines above the marker (after an #include at most).
        start = next((i for i in range(at - 1, max(at - 5, -1), -1) if lines[i].startswith('#if')), None)
        if start is None or not VERSION_IF.match(lines[start]):
            continue    # guarded otherwise (already off, or not by version): leave it
        lines[start] = f'#if 0 /* awg31: the kernel already has this ({header}) */'
        changed.append(marker.split('(')[0].replace('#define ', '').replace('static inline void ', '').rstrip(' {'))
    if changed:
        compat.write_text('\n'.join(lines))
        print('kmod-compat: the kernel already has: ' + ', '.join(changed))


if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
