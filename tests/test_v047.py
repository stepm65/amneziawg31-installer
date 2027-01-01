"""0.47: a backup file uploaded from a computer joins the copies, checked first, ready to restore."""
import base64
import gzip
import io
import re
import subprocess
from pathlib import Path

import pytest

from test_workflows import ui  # noqa: F401  (pytest fixture)
from test_v010_features import backups  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]


def gz(payload=b'archive'):
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode='wb') as handle:
        handle.write(payload)
    return buffer.getvalue()


def b64(data):
    return base64.b64encode(data).decode()


def test_an_uploaded_archive_keeps_a_good_name_or_gets_one(backups):
    admin, _, tmp = backups
    folder = tmp / 'full'
    good = 'awg31-20261113T115105Z-8aef583273.tar.gz'
    done = admin.import_backup({'name': good, 'content': b64(gz())})
    assert done == {'ok': True, 'name': good, 'encrypted': False, 'existed': False, 'renamed': False}
    assert (folder / good).read_bytes() == gz() and (folder / good).stat().st_mode & 0o777 == 0o600
    assert admin.import_backup({'name': good, 'content': b64(gz())})['existed'] is True          # the same file again
    with pytest.raises(ValueError, match='already on the server'):
        admin.import_backup({'name': good, 'content': b64(gz(b'other'))})
    renamed = admin.import_backup({'name': 'my backup (1).tar.gz', 'content': b64(gz())})
    assert re.fullmatch(r'awg31-\d{8}T\d{6}Z-[0-9a-f]{10}\.tar\.gz', renamed['name'])
    assert renamed['renamed'] is True
    sealed = admin.import_backup({'name': '../../etc/x.gpg', 'content': b64(b'\x8c\x0d\x04\x09' + b'\x00' * 40)})
    assert sealed['encrypted'] is True and sealed['name'].endswith('.tar.gz.gpg') and (folder / sealed['name']).exists()
    # A .gpg name for a plain gzip is not trusted: the content decides.
    plain = admin.import_backup({'name': 'awg31-20261113T115105Z-0000000000.tar.gz.gpg', 'content': b64(gz(b'x'))})
    assert plain['name'].endswith('.tar.gz') and not plain['name'].endswith('.gpg')
    for content, why in ((b'just text', 'Not a backup archive'), (b'', 'empty'), ('***', 'Invalid backup file')):
        with pytest.raises(ValueError, match=why):
            admin.import_backup({'name': 'x.tar.gz', 'content': content if isinstance(content, str) else b64(content)})
    assert not [p for p in folder.iterdir() if p.name.startswith('.')]                         # no half-written file left


def test_the_manager_keeps_only_what_the_restore_script_accepts():
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert "'backup-import'" in manager and "1 << 25 if op in ('backup-import', 'dns-list')" in manager
    part = manager.split("if op=='backup-import':")[1].split('\n    if op')[0]
    assert "'--check',result['name']" in part and 'unlink(missing_ok=True)' in part and "'event':'backup_imported'" in part
    assert "datetime.fromisoformat(str(check.get('created_at',''))" in part     # a renamed file is named by its creation time
    assert 'backup-import' in (ROOT / 'scripts/sudoers.sh').read_text()
    assert '32 * 1024 * 1024' in (ROOT / 'src/awg31helper').read_text()             # the helper takes the request


def test_the_restore_tab_uploads_a_file(ui):
    app, client, calls = ui
    page = client.get('/maintenance?tab=restore').text
    assert 'id="backup-upload"' in page and 'action="/maintenance/backup/upload"' in page and 'enctype="multipart/form-data"' in page
    assert 'Загрузить и проверить' in page and 'name="file"' in page and 'data-file-drop' in page
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    original = app.ctl

    def fake(op, data=None):
        if op == 'backup-import':
            calls.append((op, data))
            if data['name'] == 'broken.tar.gz':
                raise RuntimeError('Not a usable backup: ERROR: Cannot decrypt the backup: wrong passphrase or damaged file')
            return {'ok': True, 'name': 'awg31-20261113T030000Z-0123456789.tar.gz', 'existed': False}
        return original(op, data)
    app.ctl = fake
    original_bytes = gz()  # A second gzip stream can have a different timestamp.
    done = client.post('/maintenance/backup/upload', data={'csrf': token},
                       files={'file': ('old-server.tar.gz', original_bytes, 'application/gzip')}, follow_redirects=False)
    assert done.status_code == 303
    assert done.headers['location'] == '/maintenance?tab=restore&checked=awg31-20261113T030000Z-0123456789.tar.gz&uploaded=1'
    sent = [d for op, d in calls if op == 'backup-import'][-1]
    assert sent['name'] == 'old-server.tar.gz' and base64.b64decode(sent['content']) == original_bytes
    after = client.get(done.headers['location']).text
    assert 'Копия загружена и проверена' in after
    failed = client.post('/maintenance/backup/upload', data={'csrf': token}, files={'file': ('broken.tar.gz', gz(), 'application/gzip')})
    assert 'Копию не удалось загрузить' in failed.text and 'зашифрована другой парольной фразой' in failed.text
    assert 'href="/maintenance?tab=restore"' in failed.text
    assert client.post('/maintenance/backup/upload', data={'csrf': 'wrong'}, files={'file': ('a.tar.gz', gz(), 'x')}).status_code in (400, 403)
    app.ctl = original


def test_nginx_takes_the_upload_and_old_sites_get_it(tmp_path):
    proxy = ROOT / 'scripts/setup-nginx.sh'
    site = subprocess.run(['bash', '-c', f'source "{proxy}"; proxy_render_config vpn.example.org 443 8080 /c /k'],
                          capture_output=True, text=True).stdout
    block = site.split('location = /maintenance/backup/upload {')[1].split('}')[0]
    assert 'client_max_body_size 24m;' in block and 'proxy_pass http://127.0.0.1:8080;' in block
    old = tmp_path / 'site.conf'
    old.write_text(site.replace(site[site.index('    location = /maintenance/backup/upload {'):site.index('    location /sub/ {')], ''))
    assert 'backup/upload' not in old.read_text()
    out = subprocess.run(['bash', '-c', f'source "{proxy}"; proxy_add_upload; proxy_add_upload'],
                         capture_output=True, text=True, env={'PATH': '/usr/bin:/bin', 'AWG31_NGINX_SITE': str(old)})
    assert out.returncode == 0, out.stderr
    assert old.read_text().count('location = /maintenance/backup/upload {') == 1              # added once
    assert old.read_text().index('backup/upload') < old.read_text().index('location /sub/ {')
    assert 'proxy_add_upload' in proxy.read_text().split('--add-subscription ]]; then')[1].split('\n')[0]


def test_a_restore_waits_for_the_restart_and_shows_the_result(ui):
    app, client, calls = ui
    health = client.get('/health').json()
    assert health['ok'] is True and health['started'] == app.PROCESS_STARTED
    unit = 'awg31-restore-0123456789'
    waiting = client.get(f'/maintenance?tab=restore&restoring={unit}').text
    assert 'data-restore-wait' in waiting and f'data-started="{app.PROCESS_STARTED}"' in waiting
    assert f'data-done="/maintenance?tab=restore&amp;restored={unit}"' in waiting and 'Идёт восстановление' in waiting
    assert 'data-restore-wait' not in client.get('/maintenance?tab=restore&restoring=awg31-restore-x').text   # not a job name
    original = app.ctl
    answers = {}

    def fake(op, data=None):
        if op == 'backup-restore-status':
            calls.append((op, data)); return answers['now']
        return original(op, data)
    app.ctl = fake
    answers['now'] = {'ok': True, 'restored': 'awg31-20261210T071415Z-14d48db9b8.tar.gz', 'interfaces': ['awg0'],
                      'pre_restore_backup': 'awg31-20261210T083609Z-706e269b2c.tar.gz'}
    done = client.get(f'/maintenance?tab=restore&restored={unit}').text
    assert ('backup-restore-status', {'unit': unit}) in calls
    assert 'Восстановлено из копии awg31-20261210T071415Z-14d48db9b8.tar.gz (awg0)' in done and 'awg31-20261210T083609Z-706e269b2c.tar.gz' in done
    answers['now']['uplinks'] = {'awg0': ['eth0', 'ens3']}                                   # 1.27.1
    assert 'awg0: сетевой карты eth0 на этом сервере нет, интернет клиентов идёт через ens3.' in client.get(f'/maintenance?tab=restore&restored={unit}').text
    # 1.27.2: the data is back, but the firewall rules are not in place.
    answers['now']['check_ports'] = True
    remarks = client.get(f'/maintenance?tab=restore&restored={unit}').text
    assert 'Восстановление завершено с замечаниями' in remarks and 'href="/servers/awg0/ports"' in remarks and 'Проверить порты' in remarks and 'ens3' in remarks
    answers['now'] = {'ok': False, 'error': 'Backup checksum mismatch', 'left': 'net.ipv4.ip_forward, awg31-panel.service'}
    failed = client.get(f'/maintenance?tab=restore&restored={unit}').text
    assert 'Не всё удалось вернуть как было: net.ipv4.ip_forward, awg31-panel.service' in failed and 'прежнее состояние возвращено' not in failed
    answers['now'] = {'ok': False, 'error': 'Backup checksum mismatch'}
    assert 'Восстановление не удалось, прежнее состояние возвращено: Контрольные суммы копии не совпадают: файл повреждён' in client.get(f'/maintenance?tab=restore&restored={unit}').text
    app.ctl = original
    page = client.get('/maintenance?tab=restore').text
    assert 'пароль и учётные записи панели останутся текущими' in page                       # the restore keeps auth.json
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert "'backup-restore-status'" in manager and "['journalctl','-u',unit,'-o','cat'" in manager
    assert 'backup-restore-status' in (ROOT / 'scripts/sudoers.sh').read_text()
    js = (ROOT / 'src/panel.js').read_text()
    assert "querySelector('[data-restore-wait]')" in js and 'state.started !== waiting.dataset.started' in js


def test_progress_polls_give_up_a_hung_request():
    # 0.47.2: a status request held open while the panel restarted stopped the update page for good.
    js = (ROOT / 'src/panel.js').read_text()
    update = js.split("const box = document.getElementById('update-progress');")[1].split('})();')[0]
    restore = js.split("const waiting = document.querySelector('[data-restore-wait]');")[1].split('// Restore goes only')[0]
    for part in (update, restore):
        assert 'new AbortController()' in part and 'setTimeout(() => stop.abort(), 8000)' in part and 'signal: stop.signal' in part
