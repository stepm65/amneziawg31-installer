"""The whole panel source as one text: web.py's core followed by webparts/*.py in the order of web.PARTS.

Tests that look for a piece of the panel's code read this; the lint job checks it as one module,
so pyflakes still sees every name (1.0.3: the parts alone use names defined elsewhere).
    python3 tests/websource.py | ruff check --stdin-filename src/web_full.py -
"""
import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOADER = '\n\n# 1.0.3: the pages and routes live in webparts/*.py'


def parts():
    web = (ROOT / 'src/web.py').read_text()
    return ast.literal_eval(re.search(r'^PARTS = (\(.*?\))$', web, re.M).group(1))


def web_source():
    web = (ROOT / 'src/web.py').read_text()
    text = web[:web.index(LOADER)] + '\n'
    for part in parts():
        text += '\n\n' + (ROOT / 'src/webparts' / f'{part}.py').read_text()
    return text


if __name__ == '__main__':
    print(web_source(), end='')
