"""The programs that are kept in parts, each as one text: the core followed by its parts in the order of PARTS.

Tests that look for a piece of the code read this; the lint job checks it as one module, so pyflakes still sees every
name (the parts alone use names defined elsewhere). 1.0.3: web.py; 1.27.1: awg31ctl and awg31admin.py.
    python3 tests/websource.py [web|ctl|admin] | ruff check --stdin-filename src/web_full.py -
"""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOADER = re.compile(r'\n\n# 1\.(?:0\.3: the pages and routes live in webparts|27\.1: the rest lives in (?:ctl|admin))/\*\.py.*?\ndel _part, _path\n', re.S)
PROGRAMS = {'web': ('web.py', 'webparts'), 'ctl': ('awg31ctl', 'ctl'), 'admin': ('awg31admin.py', 'admin')}


def parts(program='web'):
    text = (ROOT / 'src' / PROGRAMS[program][0]).read_text()
    return ast.literal_eval(re.search(r'^PARTS = (\(.*?\))$', text, re.M).group(1))


def whole(program):
    """What Python runs: the loader replaced by the parts it loads."""
    file, folder = PROGRAMS[program]
    text = (ROOT / 'src' / file).read_text()
    loader = LOADER.search(text)
    inside = ''.join('\n\n' + (ROOT / 'src' / folder / f'{part}.py').read_text() for part in parts(program))
    core = text[:loader.start()].replace('from importlib.machinery import SourceFileLoader\n', '') if program != 'web' else text[:loader.start()]
    return core + '\n' + inside + text[loader.end():]


def web_source(): return whole('web')


if __name__ == '__main__':
    print(whole(sys.argv[1] if len(sys.argv) > 1 else 'web'), end='')
