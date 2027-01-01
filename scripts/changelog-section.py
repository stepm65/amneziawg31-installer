#!/usr/bin/env python3
"""Print the section of one version from a changelog: `## [0.28.0] — date` up to the next `## [`.
A section may cover a range (`## [0.22.0–0.22.1]`). Prints nothing (exit 1) when there is none.
With AFTER also the versions between the two that were never published (1.27.2), each under `### X.Y.Z`.
Usage: changelog-section.py VERSION FILE [AFTER]"""
import re
import sys


def version_key(text):
    return tuple(int(x) for x in text.split('.'))


def section(version, text):
    lines, out, keep = text.splitlines(), [], False
    wanted = version_key(version)
    for line in lines:
        head = re.match(r'^## \[([0-9]+\.[0-9]+\.[0-9]+)(?:[–-]([0-9]+\.[0-9]+\.[0-9]+))?\]', line)
        if head:
            low, high = version_key(head.group(1)), version_key(head.group(2) or head.group(1))
            keep = low <= wanted <= high
            continue
        if keep and (line.startswith('## ') or line.startswith(('Earlier releases', 'Более ранние'))):
            break
        if keep: out.append(line)
    return '\n'.join(out).strip()


def sections(version, text, after):
    """The section of the version and, below it, those of the versions skipped since `after`, the newest first."""
    found = section(version, text)
    if not found: return ''
    for low, high in re.findall(r'(?m)^## \[([0-9]+\.[0-9]+\.[0-9]+)(?:[–-]([0-9]+\.[0-9]+\.[0-9]+))?\]', text):
        name = high or low
        if version_key(after) < version_key(low) and version_key(name) < version_key(version): found += f'\n\n### {name}\n\n{section(name, text)}'
    return found


if __name__ == '__main__':
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    try:
        body = sections(sys.argv[1].lstrip('v'), open(sys.argv[2], encoding='utf-8').read(), (sys.argv[3:] or [sys.argv[1]])[0].lstrip('v'))
    except (OSError, ValueError) as exc:
        sys.exit(f'changelog: {exc}')
    if not body:
        sys.exit(1)
    print(body)
