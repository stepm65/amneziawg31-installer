"""1.26.3: what a backup holds and what a restore would change."""
import json
from pathlib import Path
import re
import sqlite3
import types

import pytest

from test_password_guards import admin  # noqa: F401
from test_restore_backup import make_archive, mod
from test_workflows import ui  # noqa: F401

NAME = 'awg31-20261228T030000Z-0123456789.tar.gz'


def database(path, clients, **config):
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as con:
        con.execute('CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT)')
        con.executemany('INSERT INTO config VALUES (?,?)', dict(dict(private_key='SECRET-S', port='51820', subnet='10.9.0.0/24', S1='5', dns='1.1.1.1'), **config).items())
        con.execute('CREATE TABLE clients (name TEXT PRIMARY KEY, ip TEXT, public_key TEXT, private_key TEXT, psk TEXT)')
        con.executemany('INSERT INTO clients VALUES (?,?,?,?,?)', [(n, ip, 'pub-' + key, 'SECRET-' + key, 'SECRET-psk') for n, ip, key in clients])


def card(path, iface='awg0'):
    con = sqlite3.connect(path)
    try: return mod.card(iface, con)
    finally: con.close()


def test_a_card_tells_what_matters_and_no_keys(tmp_path):
    people = [('phone', '10.9.0.2', 'a')]
    database(tmp_path / 'a', people); database(tmp_path / 'b', people, dns='9.9.9.9', watch_state='ok'); database(tmp_path / 'c', people, S1='6'); database(tmp_path / 'd', [('phone', '10.9.0.3', 'a')])
    a, b, c, d = (card(tmp_path / x) for x in 'abcd')
    assert a == b and a['digest'] != c['digest'] and a['clients'] == c['clients'] != d['clients'] and a['digest'] == d['digest']
    assert 'SECRET' not in json.dumps(a) and 'pub-' not in json.dumps(a) and a['port'] == '51820'


def test_the_check_prints_the_contents(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(mod, 'BACKUP_DIR', tmp_path); monkeypatch.setattr(mod, 'server_file', lambda iface, db: b'[Interface]\n')
    name = make_archive(tmp_path)
    monkeypatch.setattr(mod.os, 'geteuid', lambda: 0); monkeypatch.setattr(mod.sys, 'argv', ['x', '--check', name]); mod.main()
    got = json.loads(capsys.readouterr().out)['contents']
    assert got['version'] == '' and got['owners'] == 0 and [(s['interface'], [c[0] for c in s['clients']]) for s in got['servers']] == [('awg0', ['alice'])]
    # What is here now, an interface without a database included.
    conf = tmp_path / 'conf'; conf.mkdir(); (conf / 'awg0.conf').write_text(''); (conf / 'awg7.conf').write_text('')
    monkeypatch.setattr(mod, 'CONF', conf); monkeypatch.setattr(mod, 'BASE', tmp_path / 'base'); database(tmp_path / 'base/state.sqlite3', [('phone', '10.9.0.2', 'a')])
    monkeypatch.setattr(mod.sys, 'argv', ['x', '--present']); mod.main()
    here = json.loads(capsys.readouterr().out)
    assert [(s['interface'], len(s['clients'])) for s in here] == [('awg0', 1), ('awg7', 0)]


@pytest.fixture
def store(admin, monkeypatch, tmp_path):  # noqa: F811
    module, tmp = admin
    (tmp / 'full').mkdir(exist_ok=True); (tmp / 'full' / NAME).write_bytes(b'x')
    version = tmp_path / 'VERSION'; version.write_text('1.26.3\n'); monkeypatch.setattr(module, 'APP_VERSION', version)
    return module, tmp


def test_the_difference(store, monkeypatch, tmp_path):
    module, tmp = store
    assert module.backup_report({'name': NAME}) == {'known': False}
    database(tmp_path / 'old', [('same', '10.9.0.2', 'a'), ('back', '10.9.0.3', 'b'), ('former', '10.9.0.4', 'c'), ('rekeyed', '10.9.0.5', 'd')])
    database(tmp_path / 'now', [('same', '10.9.0.2', 'a'), ('new', '10.9.0.3', 'x'), ('present', '10.9.0.4', 'c'), ('rekeyed', '10.9.0.5', 'y')])
    here = [card(tmp_path / 'now'), dict(card(tmp_path / 'now'), interface='awg2')]
    module.contents_note(NAME, dict(created_at='2026-12-28T03:00:00+00:00', version='1.27.0', owners=2, servers=[card(tmp_path / 'old'), card(tmp_path / 'old', 'awg1')]))
    monkeypatch.setattr(module.subprocess, 'run', lambda argv, **k: types.SimpleNamespace(returncode=0, stdout=json.dumps(here), stderr=''))
    r = module.backup_report({'name': NAME}); one, two = r['servers']
    assert (one['gone'], one['back'], one['renamed'], one['changed'], one['server']) == (['new'], ['back'], [['present', 'former']], ['rekeyed'], False)
    assert two['now'] is None and two['clients'] == 4 and two['gone'] == two['back'] == [] and r['missing'] == ['awg2'] and r['newer'] and r['owners'] == 2
    listed = module.list_backups()['backups'][0]
    assert listed['holds']['servers'] == 2 and listed['holds']['clients'] == 8
    assert (tmp / 'contents.json').stat().st_mode & 0o777 == 0o600
    # The notes of deleted archives go with the next one.
    other = NAME.replace('28T', '29T'); (tmp / 'full' / other).write_bytes(b'y'); (tmp / 'full' / NAME).unlink()
    module.contents_note(other, dict(servers=[])); assert list(json.loads((tmp / 'contents.json').read_text())) == [other]
    with pytest.raises(ValueError): module.backup_report({'name': '../x'})


def test_every_way_of_checking_keeps_the_contents(store, monkeypatch):
    module, tmp = store
    said = json.dumps(dict(ok=True, contents=dict(servers=[], owners=3)))
    monkeypatch.setattr(module.subprocess, 'run', lambda argv, **k: types.SimpleNamespace(returncode=0, stdout=said, stderr=''))
    assert module.verify_backup({'name': NAME})['ok'] and json.loads((tmp / 'contents.json').read_text())[NAME]['owners'] == 3
    text = (Path(__file__).resolve().parents[1] / 'src/awg31mgr').read_text()
    assert text.count('admin.contents_note(') == 2 and text.index("raise ValueError('Backup lacks existing interfaces") < text.index("unit='awg31-restore-'")
    panel, bot = (Path(__file__).resolve().parents[1] / 'scripts/sudoers.sh').read_text().split('AWG31_BOT_SUDO_COMMANDS=(')
    assert 'backup-report' in panel and 'backup-report' not in bot


def test_the_page(ui):  # noqa: F811
    app, client, _ = ui; old = app.ctl
    report = dict(known=True, at=1_798_400_000, created_at='', version='1.26.3', owners=1, missing=['awg3'], newer=False, servers=[
        dict(interface='awg0', port='51820', subnet='10.9.0.0/24', clients=21, now=22, gone=[f'<c{i}>' for i in range(11)], back=['b'], renamed=[['x', 'y']], changed=['z'], server=False),
        dict(interface='awg1', port='51821', subnet='10.9.1.0/24', clients=2, now=2, gone=[], back=[], renamed=[], changed=[], server=False),
        dict(interface='awg2', port='51822', subnet='10.9.2.0/24', clients=3, now=None, gone=[], back=[], renamed=[], changed=[], server=False)])
    def fake(op, data=None):
        if op == 'backup-list': return {'backups': [dict(name=NAME, size=9, created_at='20261228T030000Z', holds=dict(servers=3, clients=26, at=1)), dict(name=NAME.replace('28T', '27T'), size=9)]}
        if op == 'backup-report': assert data == {'name': NAME}; return report
        return old(op, data)
    app.ctl = fake; client.cookies.set('awg31_lang', 'ru')
    page = client.get('/maintenance?tab=restore').text
    assert '3 сервера · 26 клиентов' in page and page.count('class="backup-holds"') == 1 and 'id="backup-report"' not in page
    page = client.get(f'/maintenance?tab=restore&look={NAME}').text
    for text in ('&lt;c0&gt;', 'и ещё 3', 'нет awg3', 'x → y', 'Клиенты и ключи те же', 'он появится', '10.9.2.0/24'): assert text in page, text
    assert '<c0>' not in page and app.tr('ru', 'backup_check_good') not in page and re.search(rf'value="{re.escape(NAME)}" checked', page)
    assert app.tr('ru', 'backup_check_good') in client.get(f'/maintenance?tab=restore&checked={NAME}').text
    assert 'id="backup-report"' not in client.get('/maintenance?tab=restore&look=other').text
    assert [app.plural_n(n, 'ru', 'br_servers_n') for n in (1, 2, 5, 11, 21)] == ['1 сервер', '2 сервера', '5 серверов', '11 серверов', '21 сервер'] and app.plural_n(1, 'en', 'br_clients_n') == '1 client'
