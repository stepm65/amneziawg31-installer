#!/usr/bin/env python3
"""Can every server configuration start with AmneziaWG 3.1.20261113 (sudo awg31 module-update, 1.1)?

That module rejects a negative <r>/<rc>/<rd> size and an I1–I5 packet over 65535 bytes in total. The panel
never writes one (it keeps all of I1–I5 under 8192 bytes); a configuration edited by hand might.
    module-preflight.py CONFIG_DIR     exit 0: all fit; exit 1: the offending lines go to stderr
"""
import pathlib, re, sys
bad = []
for conf in sorted(pathlib.Path(sys.argv[1]).glob('awg*.conf')):
    section = ''
    for line in conf.read_text(errors='replace').splitlines():
        line = line.strip()
        if line.startswith('['): section = line.lower(); continue
        key, _, value = line.partition('=')
        key = key.strip()
        if section != '[interface]' or not re.fullmatch(r'I[1-5]', key): continue
        size = 0
        for tag, arg in re.findall(r'<(\w+)\s*([^>]*)>', value):
            arg = arg.strip()
            if tag == 'b':
                size += len(arg[2:]) // 2 if arg.lower().startswith('0x') else 0
            elif tag in ('r', 'rc', 'rd'):
                if not re.fullmatch(r'-?\d+', arg) or int(arg) < 0:
                    bad.append(f'{conf.name}: {key}: <{tag} {arg}>'); continue
                size += int(arg)
            elif tag in ('t', 'c'):
                size += 4
        if size > 65535:
            bad.append(f'{conf.name}: {key}: {size} bytes > 65535')
for item in bad: print('  ' + item, file=sys.stderr)
sys.exit(1 if bad else 0)
