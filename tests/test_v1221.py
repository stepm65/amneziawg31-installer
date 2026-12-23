"""1.22.1: a backup cannot bring commands, everything that takes or destroys the data is confirmed, passwords are not guessed."""
import hashlib
import importlib.util
import io
import json
import os
import re
import sqlite3
import tarfile
import time
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from authenticator import wa
from browsers import ENGINES, launch
from test_v010_features import auth  # noqa: F401
from test_v1220 import proof, root, serve  # noqa: F401
from test_workflows import token, ui  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]


def load_ctl():
    return SourceFileLoader('ctl_v1221', str(ROOT / 'src/awg31ctl')).load_module()


NAME = 'awg31-20261223T100000Z-0123456789.tar.gz'
KEY = 'A' * 43 + '='


# ------------------------------------------------------------------ a backup from elsewhere
def server(**changes):
    return {**dict(subnet='10.8.0.0/24', server_ip='10.8.0.1', port=51820, mtu=1280, private_key=KEY, header_key=KEY, mode='full', uplink='eth0', dns='1.1.1.1',
                   endpoint='203.0.113.5', Jc=4, Jmin=10, Jmax=50, S1=1, S2=2, S3=3, S4=4, H1='1', H2='2', H3='3', H4='4'), **changes}


def peer(**changes):
    return {**dict(name='phone', ip='10.8.0.2', public_key=KEY, psk=KEY, enabled=1, routed_subnets=''), **changes}


def test_the_file_of_a_server_is_built_only_from_checked_values():
    ctl = load_ctl()
    good = ctl.server_config(server(), [peer(routed_subnets='192.168.5.0/24')])
    assert '-o eth0' in good and 'AllowedIPs = 10.8.0.2/32, 192.168.5.0/24' in good
    evil = 'x\nPostUp = id'
    for changes in ({'uplink': 'eth0; id'}, {'uplink': evil}, {'mode': 'other'}, {'server_ip': '10.8.0.1 -j ACCEPT; id'}, {'server_ip': '192.0.2.1'},
                    {'private_key': evil}, {'header_key': evil}, {'port': evil}, {'mtu': evil}, {'Jc': evil}, {'S1': evil}, {'H4': evil}, {'ContentPaddingAddition': evil}, {'RekeyTimeout': evil}):
        with pytest.raises(ValueError): ctl.server_config(server(**changes), [])
    for changes in ({'name': evil}, {'name': ''}, {'ip': '10.8.0.2;id'}, {'ip': evil}, {'public_key': evil}, {'psk': evil}, {'routed_subnets': '192.168.5.0/24; id'}, {'routed_subnets': evil}):
        with pytest.raises(ValueError): ctl.server_config(server(), [peer(**changes)])
        with pytest.raises(ValueError): ctl.server_config(server(), [peer(enabled=0, **changes)])


def archive(folder, monkeypatch, **changes):
    """A backup with a real database and a foreign command in the file of the server."""
    monkeypatch.setenv('AWG31_DB', str(folder / 'made.sqlite3'))
    (folder / 'made.sqlite3').unlink(missing_ok=True)
    ctl = load_ctl()
    ctl.DB = folder / 'made.sqlite3'
    con = ctl.get_conn(create=True)
    for key, value in server(**changes).items(): con.execute('INSERT INTO config VALUES (?,?)', (key, str(value)))
    con.execute("INSERT INTO clients (name,ip,private_key,public_key,psk,enabled,created_at) VALUES ('phone','10.8.0.2',?,?,?,1,'2026-12-23')", (KEY, KEY, KEY))
    con.commit(); con.close()
    files = {'auth/auth.json': json.dumps({'salt': '', 'password_hash': '', 'session_key': ''}).encode(), 'databases/awg0.sqlite3': (folder / 'made.sqlite3').read_bytes(),
             'configs/awg0.conf': b'[Interface]\nPrivateKey = x\nPostUp = touch /root/owned\n'}
    files['manifest.json'] = json.dumps({'format': 'awg31-backup-v1', 'interfaces': ['awg0'], 'created_at': 'x',
                                         'files': {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}).encode()
    with tarfile.open(folder / NAME, 'w:gz') as out:
        for name, data in files.items():
            info = tarfile.TarInfo(name); info.size = len(data); out.addfile(info, io.BytesIO(data))


@pytest.mark.skipif(os.geteuid() != 0, reason='the controller runs as root')
def test_a_restore_never_uses_the_commands_of_the_archive(tmp_path, monkeypatch):
    monkeypatch.setenv('AWG31_BACKUP_DIR', str(tmp_path)); monkeypatch.setenv('AWG31_CTL', str(ROOT / 'src/awg31ctl'))
    spec = importlib.util.spec_from_file_location('restore_v1221', ROOT / 'scripts/restore-backup.py')
    restore = importlib.util.module_from_spec(spec); spec.loader.exec_module(restore)
    archive(tmp_path, monkeypatch)
    _, raw = restore.validate(NAME)
    made = raw['configs/awg0.conf'].decode()
    assert 'touch' not in made and f'PrivateKey = {KEY}' in made and '# Client: phone' in made and 'MASQUERADE' in made
    archive(tmp_path, monkeypatch, uplink='eth0; touch /root/owned')
    with pytest.raises(ValueError, match='cannot be used.*uplink'): restore.validate(NAME)


def test_the_step_of_the_restore_is_not_for_the_panel():
    assert 'server-file' not in (ROOT / 'src/awg31mgr').read_text() + (ROOT / 'scripts/sudoers.sh').read_text()


# ------------------------------------------------------------------ confirmations
GUARDED = ('backup-export', 'backup-delete', 'backup-import', 'backup-restore', 'server-delete', 'snapshot-delete')


def test_what_takes_or_destroys_the_data_is_confirmed_on_the_root_side(root):
    module, _, device, act = root
    manager = (ROOT / 'src/awg31mgr').read_text()
    guard = manager.index("admin.require_panel_password(data)")
    for op in GUARDED:
        assert op in manager[manager.rindex('if op in (', 0, guard):guard]
        served = [m.start() for m in re.finditer(rf"^ +if op ?(?:==|in) ?\(?[^:\n]*'{op}'", manager, re.M) if m.start() > manager.index('def main():')]
        assert len(served) > 1, op
        assert all(at >= manager.rindex('\n', 0, manager.rindex('if op in (', 0, guard)) for at in served), op
        assert op in module.CONFIRM_OPS
    asked = act('confirm-begin', {'op': 'backup-export'})
    os.environ['AWG31_OP'] = 'backup-export'
    module._PROVEN.clear()
    module.require_panel_password({'password': proof(device, asked)})
    os.environ['AWG31_OP'] = 'server-delete'
    module._PROVEN.clear()
    with pytest.raises(ValueError, match='not accepted'): module.require_panel_password({'password': proof(device, act('confirm-begin', {'op': 'backup-export'}))})


def test_the_panel_passes_the_password_on(ui):
    app, client, calls = ui
    old = app.ctl
    def controller(op, data=None):
        calls.append((op, data))
        if op == 'backup-export': return {'name': NAME, 'content': 'eHl6'}
        return old(op, data)
    app.ctl = controller
    page = client.get('/maintenance?tab=backups')
    csrf = token(page)
    assert 'href="/maintenance/backup/awg31' not in page.text and page.text.count('data-confirm-op="backup-export"') >= 1
    assert client.get(f'/maintenance/backup/{NAME}').status_code in (404, 405)
    assert client.post('/maintenance/backup/download', data={'csrf': 'bad', 'name': NAME}).status_code == 403
    assert client.post('/maintenance/backup/download', data={'csrf': csrf, 'name': '../x'}).status_code == 404
    got = client.post('/maintenance/backup/download', data={'csrf': csrf, 'name': NAME, 'password': 'pw'})
    assert got.content == b'xyz' and NAME in got.headers['content-disposition']
    client.post('/server/awg1/delete', data={'csrf': csrf, 'confirm': 'awg1', 'password': 'pw'})
    client.post('/maintenance/update/snapshot-delete', data={'csrf': csrf, 'name': 'awg31-upgrade.Legacy01', 'password': 'pw'})
    for op in ('backup-export', 'server-delete', 'snapshot-delete'):
        assert [d for o, d in calls if o == op][-1]['password'] == 'pw', op


@pytest.mark.parametrize('engine', ENGINES)
def test_a_copy_is_downloaded_through_the_dialog(ui, engine):
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = ui
    old = app.ctl
    app.ctl = lambda op, data=None: {'name': NAME, 'content': 'eHl6'} if op == 'backup-export' else old(op, data)
    client = TestClient(app.app, base_url='http://localhost')
    client.post('/login', data={'password': 'correct-test-password'})
    posts = []
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page()
            page.route('http://localhost/**', serve(client, posts))
            page.goto('http://localhost/maintenance?tab=backups')
            page.locator('form[data-confirm-op=backup-export] button').first.click()
            dialog = page.locator('.confirm-dialog')
            assert dialog.is_visible() and not posts and page.locator('input[name=password]:visible').count() == 0
            dialog.locator('input').fill('secret-1')
            dialog.locator('[data-password]').click()
            page.wait_for_timeout(500)
            assert posts and posts[-1][0] == '/maintenance/backup/download' and 'password=secret-1' in posts[-1][1]
        finally: browser.close()


# ------------------------------------------------------------------ guessing
def test_a_stolen_session_is_not_a_place_to_guess_from(root, monkeypatch, tmp_path):
    module, _, device, act = root
    monkeypatch.setenv('AWG31_TRIES_STATE', str(tmp_path / 'tries.json'))
    good = {'password': 'the-right-password', 'idle': 30}
    for _ in range(3):                                                          # a right one clears the count
        for _ in range(4):
            with pytest.raises(ValueError, match='Incorrect'): act('access-policy-set', {'password': 'no', 'idle': 30})
        act('access-policy-set', good)
    for _ in range(5):
        with pytest.raises(ValueError, match='Incorrect'): act('access-policy-set', {'password': 'no', 'idle': 30})
    with pytest.raises(ValueError, match='Too many'): act('access-policy-set', good)
    with pytest.raises(ValueError, match='Too many'): module.password_change({'old_password': 'the-right-password', 'new_password': 'a-new-password-1'})
    act('access-policy-set', {'password': proof(device, act('confirm-begin', {'op': 'access-policy-set'})), 'idle': 15})     # a passkey goes on working
    act('access-policy-set', {'password': 'boss-password-1', 'idle': 30}, 'boss')                                            # and so do the others
    audit = Path(os.environ['AWG31_AUDIT']).read_text()
    assert audit.count('confirm_blocked') == 1
    now = time.time
    monkeypatch.setattr(module.time, 'time', lambda: now() + 301)
    act('access-policy-set', good)
    monkeypatch.setattr(module.time, 'time', now)
    monkeypatch.delenv('AWG31_CALLER')
    for _ in range(7): assert module._password_ok(json.loads(module.auth_file().read_text()), 'no') is False                 # the root console


def test_one_account_guessed_from_many_addresses_is_slowed_down(ui, monkeypatch):
    app, client, _ = ui
    clock = [1000.0]
    monkeypatch.setattr(app.time, 'monotonic', lambda: clock[0])
    app.ACCOUNT_TRIES.clear(); app.FAMILIAR.clear(); app.PANEL_SESSIONS.clear(); app.login_attempts.clear()
    def enter(address, password='wrong', name='admin'):
        guest = TestClient(app.app, client=(address, 1))
        reply = guest.post('/login', data={'username': name, 'password': password}, follow_redirects=False)
        return 'in' if reply.status_code == 303 else 'wait' if app.tr('ru', 'login_limited') in reply.text else 'no'
    assert enter('192.0.2.1', 'correct-test-password') == 'in'
    app.PANEL_SESSIONS.clear()
    for n in range(20): assert enter(f'198.51.100.{n}') == 'no'
    assert enter('198.51.100.99') == 'wait' and enter('198.51.100.98', 'correct-test-password') == 'wait'
    assert enter('192.0.2.1', 'correct-test-password') == 'in'                  # the owner's usual address
    clock[0] += 11
    assert enter('198.51.100.97', 'correct-test-password') == 'in'              # and nobody is locked out
    for n in range(20): enter(f'203.0.113.{n}', name='nobody')
    assert enter('203.0.113.99', name='nobody') == 'wait'                       # an unknown name answers the same


def test_the_address_after_sign_in_stays_here(ui):
    app, client, _ = ui
    for bad in ('/\\evil.test', '/x\\..\\evil', '\\\\evil.test', '//evil.test', 'https://evil.test', '/\t/evil.test'): assert app.safe_next(bad) == '/'
    assert app.safe_next('/servers?x=1') == '/servers?x=1'
    for path in ('/lang/ru', '/theme/dark'):
        assert client.get(path, params={'next': '/\\evil.test'}, follow_redirects=False).headers['location'] == '/'


def test_the_bot_tells_about_guessing():
    bot = (ROOT / 'src/awg31bot.py').read_text()
    assert "event == 'confirm_blocked' and self.on('login_failed')" in bot and bot.count("'n_confirm_blocked':") == 2
    assert wa
