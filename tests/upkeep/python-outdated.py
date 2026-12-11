"""Newer versions of the panel's pinned Python packages (weekly upkeep, 1.0.4).

Prints one Markdown line per package that has a newer release: within the ranges of
src/requirements.in (then: run scripts/lock-requirements.sh, test, release) or beyond them
(a new major version: read its changes before widening the range). Prints nothing when all is current.
    python3 tests/upkeep/python-outdated.py
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def pins():
    text = (ROOT / 'src/requirements.txt').read_text()
    return {name.lower().replace('_', '-'): version
            for name, version in re.findall(r'^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?==([^\s;\\]+)', text, re.M)}


def resolved():
    """What pip would install today within the ranges of requirements.in."""
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / 'report.json'
        subprocess.run([sys.executable, '-m', 'pip', 'install', '--quiet', '--dry-run', '--ignore-installed',
                        '--report', str(report), '-r', str(ROOT / 'src/requirements.in')], check=True)
        data = json.loads(report.read_text())
    return {item['metadata']['name'].lower().replace('_', '-'): item['metadata']['version'] for item in data['install']}


def newest(name):
    reply = subprocess.run([sys.executable, '-m', 'pip', 'index', 'versions', name], capture_output=True, text=True)
    match = re.search(r'^\S+ \(([^)]+)\)', reply.stdout, re.M)
    return match.group(1) if match else ''


def key(version):
    return tuple(int(x) for x in re.findall(r'\d+', version)[:4])


def main():
    pinned, allowed = pins(), resolved()
    top = {re.split(r'[\[<>=!~ ]', line, maxsplit=1)[0].lower() for line in (ROOT / 'src/requirements.in').read_text().splitlines()
           if line.strip() and not line.startswith('#')}
    lines = []
    for name, version in sorted(pinned.items()):
        now = allowed.get(name)
        if now and key(now) > key(version):
            lines.append(f'- `{name}` {version} → {now} (в пределах src/requirements.in: `bash scripts/lock-requirements.sh`, тесты, выпуск)')
    for name in sorted(top):
        latest, version = newest(name), pinned.get(name, '')
        if latest and version and key(latest) > key(version) and key(latest) > key(allowed.get(name, version)):
            lines.append(f'- `{name}` {latest} вне диапазона src/requirements.in (закреплена {version}): прочитать изменения, прежде чем расширять диапазон')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
