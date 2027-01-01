"""1.0.3: release notes in the panel's language; web.py split into webparts/ that run in its namespace."""
import importlib.util
import re
from pathlib import Path

from test_workflows import ui  # noqa: F401  (pytest fixture)
from websource import parts, web_source

ROOT = Path(__file__).resolve().parents[1]
BODY = """## What's new

- Fixed: Secure Boot.

## Что нового

- Исправлено: Secure Boot.

## Install or update

Run as root:
"""


def test_release_notes_show_the_panel_language_only(ui):
    app, client, calls = ui
    assert app.release_notes_text(BODY, 'ru') == '- Исправлено: Secure Boot.'
    assert app.release_notes_text(BODY, 'en') == '- Fixed: Secure Boot.'
    # Notes written by hand, without the two headings: shown as they are.
    assert 'Install or update' in app.release_notes_text('## Install or update\n\nRun as root', 'ru')
    assert app.release_notes_text('', 'ru') == ''


def test_the_update_page_passes_its_language():
    assert "release_notes_text(_latest.get('body'), lang)" in web_source()


def test_web_py_is_the_core_and_runs_every_part_in_order():
    web = (ROOT / 'src/web.py').read_text()
    files = sorted(p.stem for p in (ROOT / 'src/webparts').glob('*.py'))
    assert sorted(parts()) == files and len(files) >= 10
    assert len(web.splitlines()) < 800
    assert "exec(compile(_path.read_text(encoding='utf-8'), str(_path), 'exec'), globals())" in web
    for name in files:
        text = (ROOT / 'src/webparts' / f'{name}.py').read_text()
        assert text.startswith('# ') and '"""' not in text.split('\n\n\n', 1)[0]    # no docstring: web.__doc__ stays
        assert not re.search(r'^(import|from) ', text, re.M), name                     # imports live in web.py


def test_the_parts_share_web_namespace(tmp_path, monkeypatch):
    import hashlib
    import json
    salt = b'8' * 16
    auth = {'salt': salt.hex(), 'session_key': 'Z' * 48,
            'password_hash': hashlib.scrypt(b'x' * 12, salt=salt, n=2**14, r=8, p=1, dklen=32).hex()}
    (tmp_path / 'auth.json').write_text(json.dumps(auth))
    monkeypatch.setenv('AWG31_AUTH', str(tmp_path / 'auth.json'))
    spec = importlib.util.spec_from_file_location('web103', ROOT / 'src/web.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # A function of a part sees a replacement made on the module, as tests do with web.ctl.
    assert module.routing_card.__globals__ is vars(module) and module.maintenance.__globals__ is vars(module)
    assert module.__doc__.startswith('Bilingual')
    assert Path(module.routing_card.__code__.co_filename).as_posix().endswith('webparts/routing.py')
    assert Path(module.quality_row.__code__.co_filename).as_posix().endswith('webparts/diagnostics.py')
    paths = [getattr(r, 'path', '') for r in module.app.router.routes]
    generic = paths.index('/servers/{interface}/clients/{name}/{action}')
    assert paths.index('/servers/{interface}/clients/{name}/routing') < generic
    assert paths.index('/servers/{interface}/clients/{name}/once') < generic


def test_installation_and_updates_carry_the_parts():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    core = (ROOT / 'scripts/upgrade-core.sh').read_text()
    ui_script = (ROOT / 'scripts/upgrade-ui.sh').read_text()
    assert 'install -o root -g root -m 644 "$DIR"/src/webparts/*.py /opt/awg31-panel/webparts/' in wizard
    assert '"$DIR"/src/webparts/*.py "$APP/webparts/"' in core and 'rm -f -- "$APP"/webparts/*.py' in core
    assert 'py_compile "$DIR/src/web.py" "$DIR"/src/webparts/*.py' in core
    assert 'for part in "$ROOT"/src/webparts/*.py; do assets+=("webparts/${part##*/}"); done' in ui_script
    assert '/opt/awg31-panel/webparts/routing.py' in (ROOT / 'tests/smoke/check_install.sh').read_text()
    # The lint job checks web.py with its parts as one module.
    assert 'for name in web ctl admin; do python3 tests/websource.py "$name" | python3 -m ruff check' in \
        (ROOT / '.github/workflows/test.yml').read_text()
