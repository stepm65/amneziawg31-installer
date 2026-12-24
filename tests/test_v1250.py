"""1.25: backups sealed with a key; the half that opens them is kept away from the server."""
import json
import os
import re
import subprocess
from contextlib import contextmanager
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from browsers import ENGINES, launch
from test_v010_features import backups, needs_gpg  # noqa: F401
from test_v1220 import serve
from test_workflows import token, ui  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
KEY = '-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxxxx\n-----END PGP PRIVATE KEY BLOCK-----\n'


def leftovers(): return [p for p in Path('/run').glob('awg31-*key-*')] if os.access('/run', os.W_OK) else []


def turn_on(admin):
    made = admin.backup_key_new({})
    return made, admin.backup_key_use({'key': made['private']})


@needs_gpg
def test_the_server_seals_and_cannot_open(backups, tmp_path):  # noqa: F811
    admin, manager, tmp = backups
    before = leftovers()
    admin.backup_encryption_set({'passphrase': 'a long passphrase of my own'})
    old, plain_first = admin.create_backup(manager)['name'], None
    made = admin.backup_key_new({})
    assert re.fullmatch(r'awg31-backup-key-[0-9A-F]{16}\.asc', made['name']) and 'PRIVATE KEY BLOCK' in made['private'] and plain_first is None
    shown = subprocess.run(['gpg', '--with-colons', '--import-options', 'show-only', '--import'], input=made['private'].encode(), capture_output=True).stdout.decode()
    assert [line.split(':')[2:4] for line in shown.splitlines() if line[:3] in ('sec', 'ssb')] == [['4096', '1']] * 2
    assert admin.backup_encryption() == {'enabled': True} and 'key' not in admin.list_backups()['backups'][0]      # nothing changed yet
    result = admin.backup_key_use({'key': made['private']})
    assert result['reencrypted'] == 1 and not result['skipped'] and admin.backup_encryption() == {'enabled': True, 'key': made['key']}
    assert not (tmp / 'etc/backup-passphrase').exists() and leftovers() == before
    new = admin.create_backup(manager)
    assert new['encrypted'] and {b['name']: b['key'] for b in admin.list_backups()['backups']} == {old: made['key'], new['name']: made['key']}
    assert sorted(p.name for p in (tmp / 'full').iterdir()) == sorted([old, new['name']])                       # no plain copy, no halves
    for file in tmp.rglob('*'):                                                                                  # the private half is nowhere
        if file.is_file(): assert b'PRIVATE KEY' not in file.read_bytes(), file
    home = tmp_path / 'home'; home.mkdir(mode=0o700)
    def gpg(*args, data=None): return subprocess.run(['gpg', '--homedir', home, '--batch', '--quiet', *args], input=data, capture_output=True)
    assert gpg('--decrypt', tmp / 'full' / new['name']).returncode
    assert gpg('--import', data=made['private'].encode()).returncode == 0
    for name in (old, new['name']): assert gpg('--decrypt', tmp / 'full' / name).stdout[:2] == b'\x1f\x8b'          # stock gpg opens both
    assert b'aead' not in gpg('--list-packets', tmp / 'full' / new['name']).stdout.lower()                       # and older gpg too
    subprocess.run(['gpgconf', '--homedir', home, '--kill', 'all'])
    with pytest.raises(ValueError, match='no passphrase'): admin.backup_encryption_change({'passphrase': 'x' * 20})
    with pytest.raises(ValueError, match='already'): admin.backup_encryption_set({'enabled': True, 'passphrase': 'x' * 20})
    admin.export_backup({'name': new['name']}, encrypted_only=True)
    admin.backup_encryption_set({'off': True}); assert admin.backup_encryption() == {'enabled': False}


@needs_gpg
def test_a_key_is_turned_on_only_by_whoever_has_it(backups):  # noqa: F811
    admin, manager, tmp = backups
    with pytest.raises(ValueError, match='Download'): admin.backup_key_use({'key': KEY})
    first, second = admin.backup_key_new({}), admin.backup_key_new({})
    for wrong in ('', 'text', KEY, first['private']):
        with pytest.raises(ValueError, match='not a backup key|does not fit'): admin.backup_key_use({'key': wrong})
    assert admin.backup_encryption() == {'enabled': False}
    plain = admin.create_backup(manager)['name']
    admin.backup_key_use({'key': second['private']})
    assert [p.name for p in (tmp / 'full').iterdir()] == [plain + '.gpg']                                      # a plain copy is sealed too
    third, result = turn_on(admin)
    assert result['skipped'] == [plain + '.gpg'] and result['reencrypted'] == 0 and admin.backup_encryption()['key'] == third['key'] != second['key']
    admin.backup_encryption_set({'passphrase': 'back to a passphrase'})                                          # the root console
    assert admin.backup_encryption() == {'enabled': True} and 'key' not in admin.list_backups()['backups'][0] or admin.create_backup(manager)


@needs_gpg
def test_the_check_of_a_sealed_backup(backups, monkeypatch, tmp_path):  # noqa: F811
    admin, manager, tmp = backups
    tool = tmp_path / 'tool.py'; monkeypatch.setattr(admin, 'RESTORE_TOOL', tool); monkeypatch.setenv('AWG31_BACKUP_VERIFY', str(tmp_path / 'verify.json'))
    turn_on(admin)
    tool.write_text('import sys\nassert sys.argv[2].endswith(".tar.gz")\n')                                      # looked into before the sealing
    good = admin.create_backup(manager)['name']
    state = admin.verify_backup({'name': good}); assert state['ok'] and state['sealed'], state
    tool.write_text('import sys\nsys.exit("ERROR: Corrupt SQLite database")\n')
    bad = admin.create_backup(manager)['name']
    assert 'Corrupt' in admin.verify_backup({'name': bad})['error']
    with open(tmp / 'full' / good, 'ab') as file: file.write(b'x')
    assert 'changed' in admin.verify_backup({'name': good})['error']
    (tmp / 'sealed.json').unlink(); assert 'only the key' in admin.verify_backup({'name': bad})['error']


@needs_gpg
def test_restore_takes_the_key(backups, monkeypatch):  # noqa: F811
    admin, manager, tmp = backups
    made, _ = turn_on(admin); sealed = admin.create_backup(manager)['name']
    restore = SourceFileLoader('restore_v1250', str(ROOT / 'scripts/restore-backup.py')).load_module()
    monkeypatch.setattr(restore, 'BACKUP_DIR', tmp / 'full')
    with pytest.raises(ValueError, match=f'Add the key file awg31-backup-key-{made["key"]}'): restore.validate(sealed)
    with pytest.raises(ValueError, match='does not open'): restore.validate(sealed, admin.backup_key_new({})['private'].encode())
    with pytest.raises(ValueError, match='inventory|manifest|Invalid'): restore.validate(sealed, made['private'].encode())     # opened: this test archive has no servers


def test_the_key_goes_to_the_restore_through_memory():
    text = (ROOT / 'src/awg31mgr').read_text()
    space = {'contextmanager': contextmanager, 'os': os, 'Path': Path, 'tempfile': __import__('tempfile')}
    exec(text[text.index('@contextmanager\ndef key_file'):text.index('\ndef main():')], space)
    if not os.access('/run', os.W_OK): pytest.skip('needs root')
    with space['key_file']({}) as args: assert args == ()
    with space['key_file']({'key': KEY}) as args:
        path = Path(args[1]); assert args[0] == '--key' and path.parent == Path('/run') and path.stat().st_mode & 0o777 == 0o600 and path.read_text() == KEY
    assert not path.exists()
    with space['key_file']({'key': KEY}, keep=True) as args: path = Path(args[1]); assert args[2] == '--forget-key'
    assert path.exists(); path.unlink()
    with pytest.raises(RuntimeError), space['key_file']({'key': KEY}, keep=True) as args: raise RuntimeError
    assert not Path(args[1]).exists()
    with pytest.raises(ValueError), space['key_file']({'key': 'ssh-ed25519'}): pass
    for name in ('backup-key-new', 'backup-key-use'):
        panel, bot = (ROOT / 'scripts/sudoers.sh').read_text().split('AWG31_BOT_SUDO_COMMANDS=(')
        assert name in panel and name not in bot.split(')')[0]


@pytest.fixture
def keyed(ui, monkeypatch):  # noqa: F811
    app, _, _ = ui; old, seen = app.ctl, dict(on=False, calls=[])
    def fake(op, data=None):
        if op.startswith('backup'): seen['calls'].append((op, dict(data or {})))
        if op == 'backup-encryption': return {'enabled': True, **({'key': 'AB' * 8} if seen['on'] else {})}
        if op == 'backup-list': return {'backups': [{'name': f'awg31-202612{d}T030000Z-0123456789.tar.gz.gpg', 'size': 84211, 'created_at': f'202612{d}T030000Z', 'encrypted': True, **({'key': 'AB' * 8} if seen['on'] else {})} for d in (23, 22)]}
        if op == 'backup-key-new': return {'key': 'AB' * 8, 'name': 'awg31-backup-key-' + 'AB' * 8 + '.asc', 'private': KEY}
        if op == 'backup-key-use': seen['on'] = True; return {'ok': True, 'reencrypted': 2, 'skipped': []}
        if op == 'backup-remote': return {}
        if op in ('backup-check', 'backup-import'): return {'name': 'awg31-20261223T030000Z-0123456789.tar.gz.gpg'}
        if op == 'backup-restore': return {'scheduled': 'awg31-restore-0123456789'}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    http = TestClient(app.app, base_url='http://localhost'); http.post('/login', data={'password': 'correct-test-password'})
    return app, http, seen


@pytest.mark.parametrize('engine', ENGINES)
def test_the_panel_leads_through_the_two_steps(keyed, engine, tmp_path):
    sync = pytest.importorskip('playwright.sync_api')
    app, http, seen = keyed; posts, names = [], []
    file = tmp_path / 'key.asc'; file.write_text(KEY)
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport={'width': 1300, 'height': 900}); errors = []; page.on('pageerror', lambda e: errors.append(str(e)))
            answer = serve(http, posts)
            def route(r):                                      # a browser hands the bytes of a file to nobody but the network: put them back
                body = r.request.post_data_buffer or b''
                if r.request.method == 'POST' and b'filename="key.asc"' in body and KEY.encode() not in body:
                    head, tail = body.split(b'filename="key.asc"', 1); mark, rest = tail.split(b'\r\n\r\n', 1)
                    names.append('key.asc'); body = head + b'filename="key.asc"' + mark + b'\r\n\r\n' + KEY.encode() + rest
                    kept = http.request
                    http.request = lambda method, url, **more: kept(method, url, **dict(more, content=body))
                    try: answer(r)
                    finally: http.request = kept
                else: answer(r)
            page.route('http://localhost/**', route)
            page.goto('http://localhost/maintenance?tab=backup-encryption')
            def confirm():
                box = page.locator('dialog[open]'); box.locator('input[type=password]').fill('pw'); box.locator('button[type=submit], .btn-primary').last.click()
            page.locator('.backup-key-steps input[type=file]').set_input_files(str(file))
            page.locator('.backup-key-steps .btn-primary').click(); confirm()
            page.locator('.encryption-status', has_text='AB' * 8).wait_for(timeout=6000)
            used = dict(seen['calls'])['backup-key-use']; assert used == {'password': 'pw', 'key': KEY}
            page.goto('http://localhost/maintenance?tab=restore')
            page.locator('.restore-picker input[type=file]').set_input_files(str(file)); page.locator('.restore-picker .btn-secondary').click()
            page.locator('.bulk-notice').first.wait_for(timeout=6000)
            assert dict(seen['calls'])['backup-check']['key'] == KEY and not errors and len(names) in (0, 2)
        finally: browser.close()


def test_download_upload_and_restore_with_a_key(keyed):
    app, http, seen = keyed
    csrf = re.search(r'name="csrf" value="([^"]+)"', http.get('/maintenance?tab=backup-encryption').text)[1]
    reply = http.post('/maintenance/backup/key/new', data={'csrf': csrf, 'password': 'pw'})
    assert reply.text == KEY and 'attachment; filename="awg31-backup-key-' in reply.headers['content-disposition'] and reply.headers['cache-control'] == 'no-store'
    assert http.post('/maintenance/backup/key/new', data={'password': 'pw'}).status_code == 403
    seen['on'] = True; name = 'awg31-20261223T030000Z-0123456789.tar.gz.gpg'
    http.post('/maintenance/backup/upload', data={'csrf': csrf, 'password': 'pw'}, files={'file': (name, b'\x84x'), 'key': ('k.asc', KEY)}, follow_redirects=False)
    assert dict(seen['calls'])['backup-import']['key'] == KEY
    http.post('/maintenance/restore', data={'csrf': csrf, 'password': 'pw', 'name': name, 'confirmation': 'ВОССТАНОВИТЬ'}, files={'key': ('k.asc', KEY)}, follow_redirects=False)
    calls = dict(seen['calls']); assert calls['backup-restore']['key'] == KEY == calls['backup-check']['key']
    http.post('/maintenance/backup/check', data={'csrf': csrf, 'name': name}, follow_redirects=False); assert 'key' not in dict(seen['calls'])['backup-check']
    assert json.dumps(seen['calls']).count('PRIVATE KEY') and 'PRIVATE KEY' not in http.get('/maintenance?tab=restore').text
