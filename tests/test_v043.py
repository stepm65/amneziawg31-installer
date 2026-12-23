"""0.43: several DNS servers for a server's clients, several backups deleted at once, remote backup storage
set up from the panel."""
import json
import re

import pytest

from test_v015 import ctl, db, profile  # noqa: F401  (pytest fixture)
from test_workflows import ui  # noqa: F401  (pytest fixture)
from test_v010_features import backups, remote, S3, needs_gpg  # noqa: F401  (pytest fixture)


def test_dns_takes_up_to_three_ipv4_servers():
    assert ctl.valid_dns('1.1.1.1') == '1.1.1.1'
    assert ctl.valid_dns(' 1.1.1.1,8.8.8.8 ') == '1.1.1.1, 8.8.8.8'
    assert ctl.valid_dns('1.1.1.1 8.8.8.8; 1.1.1.1 9.9.9.9') == '1.1.1.1, 8.8.8.8, 9.9.9.9'   # repeats dropped
    for bad, why in (('1.1.1.1, 2.2.2.2, 3.3.3.3, 4.4.4.4', 'не больше 3'), ('', 'Укажите'), ('2606:4700::1111', 'IPv4'),
                     ('1.1.1.1, dns.google', 'dns.google')):
        with pytest.raises(ValueError, match=why):
            ctl.valid_dns(bad)


def test_clients_get_every_dns_server(db):
    con, call, _ = db
    cfg = {**profile(), 'dns': '1.1.1.1, 8.8.8.8'}
    peer = {'private_key': 'a' * 43 + '=', 'ip': '10.77.10.2', 'psk': 'b' * 43 + '='}
    assert 'DNS = 1.1.1.1, 8.8.8.8' in ctl.client_config(cfg, peer)
    assert ctl.dns_list(cfg) == ['1.1.1.1', '8.8.8.8']


def test_a_private_dns_in_the_list_needs_private_access(db, monkeypatch, tmp_path):
    con, call, _ = db
    monkeypatch.setattr(ctl, 'SETTINGS_BACKUPS', tmp_path / 'settings-backups')
    monkeypatch.setattr(ctl, 'apply', lambda *a, **k: None)
    keep = {'endpoint': '10.10.20.29', 'port': 45678, 'mtu': 1380}
    with pytest.raises(ValueError, match='частной сети'):
        call(ctl.settings_update, {**keep, 'dns': '1.1.1.1, 192.168.1.1', 'private_access': 'off'})
    done = call(ctl.settings_update, {**keep, 'dns': '1.1.1.1,9.9.9.9'})
    assert ctl.get_settings(con)['dns'] == '1.1.1.1, 9.9.9.9' and done['reimport_clients'] is True


def test_several_backups_go_at_once_and_none_if_one_is_wrong(backups):
    admin, manager, tmp = backups
    folder = tmp / 'full'; folder.mkdir(parents=True, exist_ok=True)
    names = [f'awg31-2026111{n}T030000Z-012345678{n}.tar.gz' for n in range(3)]
    for name in names: (folder / name).write_bytes(b'x')
    with pytest.raises(ValueError, match='not found'):
        admin.delete_backup({'names': names[:2] + ['awg31-20261119T030000Z-0123456789.tar.gz']})
    assert all((folder / n).exists() for n in names)                                   # nothing deleted
    with pytest.raises(ValueError):
        admin.delete_backup({'names': ['../etc/passwd']})
    done = admin.delete_backup({'names': names[:2]})
    assert done['count'] == 2 and not (folder / names[0]).exists() and (folder / names[2]).exists()
    assert admin.delete_backup({'name': names[2]})['deleted'] == names[2]


@needs_gpg
def test_remote_storage_from_the_panel_needs_the_password_and_keeps_the_keys(remote, monkeypatch):
    admin, manager, tmp = remote
    admin.backup_encryption_set({'passphrase': 'remote test passphrase 1'})
    admin.backup_remote_set(dict(S3))
    monkeypatch.setenv('AWG31_CALLER', next(iter(admin.SERVICE_USERS)))
    checked = []
    monkeypatch.setattr(admin, 'require_panel_password', lambda data: checked.append(data.get('password')))
    admin.backup_remote_set({**S3, 'bucket': 'other-bucket', 'access_key': '', 'secret_key': '', 'keep_secret': True, 'password': 'pw'})
    saved = json.loads((tmp / 'etc' / 'backup-remote.json').read_text())
    assert saved['bucket'] == 'other-bucket' and saved['secret_key'] == S3['secret_key'] and saved['access_key'] == S3['access_key']
    assert checked == ['pw']
    status = admin.backup_remote_status()
    assert 'access_key' not in status and 'secret_key' not in status and status['bucket'] == 'other-bucket'


def test_the_backups_page_ticks_several_and_sets_up_the_storage(ui):
    app, client, calls = ui
    page = client.get('/maintenance?tab=backups').text
    assert page.count('data-bulk-pick="backup-bulk"') == 2 and 'id="backup-bulk"' in page and 'data-bulk-submit' in page
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    names = ['awg31-20261112T030000Z-0123456789.tar.gz', 'awg31-20261113T030000Z-0123456789.tar.gz']
    gone = client.post('/maintenance/backup/delete', data={'csrf': token, 'name': names}, follow_redirects=False)
    assert gone.headers['location'] == '/maintenance?tab=backups&deleted=2'
    assert [d for op, d in calls if op == 'backup-delete'][-1] == {'names': names, 'password': ''}
    assert 'Удалено резервных копий: 2' in client.get(gone.headers['location']).text
    assert client.post('/maintenance/backup/delete', data={'csrf': token, 'name': ['../x']}).status_code == 400
    original = app.ctl
    state = {'fail': False}
    def fake(op, data=None):
        if op == 'backup-encryption': return {'enabled': True}
        if op == 'backup-remote': return {'configured': False}
        if op == 'backup-remote-set': calls.append((op, data)); return {'ok': True}
        if op == 'backup-remote-test':
            if state['fail']: raise RuntimeError('S3 answered 403 AccessDenied')
            return {'ok': True}
        return original(op, data)
    app.ctl = fake
    form = client.get('/maintenance?tab=backup-encryption').text
    panel = form.split('id="remote-storage"')[1].split('</section>')[0]
    assert 'data-remote-kind="s3"' in panel and 'data-remote-kind="sftp"' in panel and 'name="password"' in panel
    saved = client.post('/maintenance/backup/remote/save', data={'csrf': token, 'type': 's3', 'endpoint': 'https://s3.example.com',
                        'region': 'eu-1', 'bucket': 'b1', 'prefix': '', 'access_key': 'AK1', 'secret_key': 'secret-123456', 'password': 'pw'},
                        follow_redirects=False)
    assert saved.headers['location'].endswith('remote=tested#remote-storage')
    sent = [d for op, d in calls if op == 'backup-remote-set'][-1]
    assert sent['bucket'] == 'b1' and sent['password'] == 'pw' and 'keep_secret' not in sent
    state['fail'] = True
    failed = client.post('/maintenance/backup/remote/save', data={'csrf': token, 'type': 'sftp', 'host': 'backup.example.com',
                         'port': '22', 'user': 'awg', 'path': '/srv', 'password': 'pw'})
    assert 'тестовая загрузка не прошла' in failed.text and 'AccessDenied' in failed.text
    client.post('/maintenance/backup/remote/off', data={'csrf': token, 'password': 'pw'})
    assert [d for op, d in calls if op == 'backup-remote-set'][-1] == {'off': True, 'password': 'pw'}
