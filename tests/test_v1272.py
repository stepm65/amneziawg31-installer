"""1.27.2: what an outside review of 1.27.1 found."""
import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest
from test_password_guards import admin  # noqa: F401
from test_v1200 import DAY, NOW, add, ctl, db  # noqa: F401
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_v1260_dns import dns, home  # noqa: F401
from test_v1271 import backup
from test_v1221 import NAME
from test_workflows import ui  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
ROOT_ONLY = pytest.mark.skipif(os.geteuid() != 0, reason='the controller runs as root')


# ------------------------------------------------------------------ versions without a release of their own
def test_the_notes_tell_about_versions_that_were_skipped(ui, tmp_path):
    def notes(tag, before, file):
        return subprocess.run(['python3', str(ROOT / 'scripts/changelog-section.py'), tag, str(ROOT / file), before], capture_output=True, text=True, check=True).stdout
    english, russian = notes('v1.27.1', 'v1.26.4', 'CHANGELOG.md'), notes('v1.27.1', 'v1.26.4', 'CHANGELOG.ru.md')
    assert '### 1.27.0' in english and 'strict mode' in english and '1.26.4' not in english and '### 1.27.0' in russian
    assert '###' not in notes('v1.27.1', 'v1.27.0', 'CHANGELOG.md') and '###' not in notes('v1.27.1', 'v1.27.1', 'CHANGELOG.md')
    app, _, _ = ui
    body = f"## What's new\n\n{english}\n\n## Что нового\n\n{russian}\n\n## Install or update\n\nRun as root\n"
    app._latest.update(tag='v1.27.1', body=body, history={(1, 27, 1): dict(tag='v1.27.1', body=body, date='2027-01-01'), (1, 26, 4): dict(tag='v1.26.4', body='')}, partial=False)
    page = app.release_range('1.26.4', 'v1.27.1', lambda k: app.tr('ru', k), 'ru')
    assert re.findall(r'<b class="mono">(v[\d.]+)</b>', page) == ['v1.27.1', 'v1.27.0'] and 'Run as root' not in page
    assert '<span>Исправлено восстановление копии на другом сервере</span>' in page
    first, second = page.split('<b class="mono">v1.27.0</b>')
    assert 'строгий режим.' in second and 'Исправлено восстановление' in first and 'Исправлено восстановление' not in second and 'strict mode' not in page
    # From 1.27.0 on only the last one is new; a version with a page of its own is listed once.
    assert '<b class="mono">v1.27.0' not in app.release_range('1.27.0', 'v1.27.1', lambda k: app.tr('ru', k), 'ru')
    app._latest['history'][(1, 27, 0)] = dict(tag='v1.27.0', body='- own page')
    assert app.release_range('1.26.4', 'v1.27.1', lambda k: app.tr('ru', k), 'ru').count('<b class="mono">v1.27.0</b>') == 1


def test_the_signature_is_checked_on_a_bare_system_too(tmp_path):
    text = (ROOT / 'install.sh').read_text()
    functions = text[text.index('signature_tools(){'):text.index('download_project(){')]
    tools = tmp_path / 'bin'; tools.mkdir()
    for name in ('bash', 'cat', 'chmod'): (tools / name).symlink_to(f'/bin/{name}')
    script = ("set -Eeuo pipefail\nsay(){ echo \"$*\"; }\ndie(){ echo \"DIE $*\"; exit 1; }\nfetch(){ :; }\nREPO=x/y WORK=" + str(tmp_path) + " SCRIPT_DIR='' DRY_RUN=${DRY:-0}\n"
              + functions.replace('/usr/local/libexec/awg31', str(tmp_path / 'none')) + "\nverify_signature a.tar.gz v1.27.2; echo GOES ON\n")
    (tmp_path / 'verify-release.py').write_text('')
    def run(**env): return subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True, env={'PATH': str(tools), **env}).stdout
    assert 'did not check' in run(DRY='1') and 'GOES ON' in run(DRY='1')
    assert 'could not be installed' in run() and 'GOES ON' not in run()
    (tools / 'apt-get').write_text(f'#!/bin/bash\nfor x in python3 openssl; do printf "#!/bin/bash\\necho Signature verified\\n" > {tools}/$x; chmod 755 {tools}/$x; done\n'); (tools / 'apt-get').chmod(0o755)
    said = run()
    assert 'Installing python3 and openssl' in said and 'Signature verified' in said and 'GOES ON' in said


# ------------------------------------------------------------------ a restore that fails
@ROOT_ONLY
@pytest.mark.parametrize('now, kept, timer', [('0', None, False), ('1', b'net.ipv4.ip_forward = 1\n', True), ('0', b'# mine\n', True)])
def test_a_failed_restore_leaves_the_network_as_it_was(tmp_path, monkeypatch, capsys, now, kept, timer):
    restore, _ = backup(tmp_path, monkeypatch, uplink='eth0')
    forward, conf = tmp_path / 'ip_forward', tmp_path / 'forward.conf'
    forward.write_text(now + '\n')
    if kept is not None: conf.write_bytes(kept)
    for name in ('conf', 'base'): (tmp_path / name).mkdir()
    (tmp_path / 'auth.json').write_text('{}')
    monkeypatch.setattr(restore, 'CONF', tmp_path / 'conf'); monkeypatch.setattr(restore, 'BASE', tmp_path / 'base'); monkeypatch.setattr(restore, 'AUTH', tmp_path / 'auth.json')
    calls, broken = [], set()
    def execute(*args, check=True):
        calls.append(args[1:])
        if args[1] == 'enable': raise subprocess.CalledProcessError(1, args)
        bad = args[1:3] == ('is-active', '--quiet') and args[3] == 'awg31-sampler.timer' and not timer or args[1] == 'start' and args[2] in broken
        return subprocess.CompletedProcess(args, int(bad), '', '')
    monkeypatch.setattr(restore, 'execute', execute)
    def forwarding_on(): forward.write_text('1\n'); conf.write_text('net.ipv4.ip_forward = 1\n')
    manager = types.SimpleNamespace(default_uplink=lambda: 'ens3', forwarding_on=forwarding_on, sync_firewall=lambda *a: None)
    monkeypatch.setattr(restore, 'installed', lambda: (types.SimpleNamespace(create_backup=lambda *a, **k: {'name': 'safe'}), manager))
    with pytest.raises(subprocess.CalledProcessError): restore.apply(NAME)
    assert forward.read_text().strip() == now and (conf.read_bytes() if conf.exists() else None) == kept
    assert (('start', 'awg31-sampler.timer') in calls) is timer and ('start', 'awg31-panel.service') in calls
    # What did not go back is named, and the steps after it are still made.
    broken.add('awg31-panel.service'); calls.clear()
    with pytest.raises(ValueError, match='NOT PUT BACK: awg31-panel.service$'): restore.apply(NAME)
    assert ('start', 'awg31-network.service') in calls and forward.read_text().strip() == now


def test_the_panel_hears_about_ports_and_steps_that_failed(monkeypatch):
    manager = SourceFileLoader('mgr_v1272', str(ROOT / 'src/awg31mgr')).load_module()
    restore = (ROOT / 'scripts/restore-backup.py').read_text()
    mark = re.search(r"NOT_BACK='([^']+)'", restore)[1]
    assert f"partition('{mark}')" in (ROOT / 'src/awg31mgr').read_text()
    text = (ROOT / 'src/awg31mgr').read_text()
    block = text[text.index("    if op=='backup-restore-status':"):text.index("    if op=='backup-import':")]
    said = {}
    space = dict(vars(manager), subprocess=types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(stdout=said['text'])))
    exec('def status(op, data):\n' + block, space)
    status = lambda line: (said.update(text='noise\n' + line + '\n'), space['status']('backup-restore-status', {'unit': 'awg31-restore-0123456789'}))[1]  # noqa: E731
    good = {'ok': True, 'restored': 'x', 'interfaces': ['awg0'], 'pre_restore_backup': 'y'}
    assert status(json.dumps(good))['check_ports'] is False
    assert status(json.dumps({**good, 'firewall_warning': 'sudo awg31 firewall'}))['check_ports'] is True
    assert status('ERROR: no space left' + mark + 'net.ipv4.ip_forward') == {'ok': False, 'error': 'no space left', 'left': 'net.ipv4.ip_forward'}
    assert status('ERROR: no space left') == {'ok': False, 'error': 'no space left'}


# ------------------------------------------------------------------ what is kept and counted
def rows(name): return sqlite3.connect(dns.lists_dir() / 'stats.sqlite3').execute(f'SELECT * FROM {name} ORDER BY 1,2').fetchall()


def test_names_of_blocked_sites_go_after_two_days_by_themselves(home, monkeypatch):
    hour = int(dns.time.time()) // 3600
    dns.expire()                                                                       # nothing was counted yet
    assert not (dns.lists_dir() / 'stats.sqlite3').exists()
    dns.flush({('awg0', 'k', 'secret-site.example'): 3}, {'awg0': 9}, now=(hour - 49) * 3600)
    dns.flush({('awg0', 'k', 'fresh.example'): 1}, {}, now=(hour - 5) * 3600)
    with sqlite3.connect(dns.lists_dir() / 'stats.sqlite3') as con: con.execute("INSERT INTO stops VALUES (?,'awg0','k','secret-site.example',1)", (hour - 100,))
    assert not any(x['on'] for x in dns.load()['servers'].values())                    # the filter is off, its service does not run
    dns.ensure()
    assert [r[3] for r in rows('stops')] == ['fresh.example'] and rows('asked') == []
    assert b'secret-site' not in (dns.lists_dir() / 'stats.sqlite3').read_bytes()


def test_former_numbers_wait_for_a_server_that_cannot_be_read(home):
    dns.lists_dir().mkdir(parents=True, exist_ok=True)
    hour = int(dns.time.time()) // 3600
    with sqlite3.connect(dns.lists_dir() / 'stats.sqlite3') as con:
        con.execute('CREATE TABLE hits (hour INTEGER, iface TEXT, ip TEXT, domain TEXT, n INTEGER, PRIMARY KEY (hour, iface, ip, domain)) WITHOUT ROWID')
        con.executemany('INSERT INTO hits VALUES (?,?,?,?,7)', [(hour, x, '10.9.0.2', 'ads.example') for x in ('awg0', 'awg1')])
    paths = {'awg0': home.path / 'state.sqlite3', 'awg1': home.path / 'missing.sqlite3'}
    manager = types.SimpleNamespace(interfaces=lambda: ['awg0', 'awg1'], db_path=paths.get)
    for _ in range(3):
        dns.adopt_former(manager)
        assert [(r[1], r[4]) for r in rows('stops')] == [('awg0', 7)] and [r[1] for r in rows('hits')] == ['awg1']
    paths['awg1'] = paths['awg0']
    for _ in range(2): dns.adopt_former(manager)
    assert [(r[1], r[4]) for r in rows('stops')] == [('awg0', 7), ('awg1', 7)]
    with pytest.raises(sqlite3.OperationalError): rows('hits')


def test_the_journal_goes_on_from_its_place_through_a_rotation(admin, monkeypatch):
    module = admin[0]
    key = next(k for k in ('ts', 'time', 'at', 'timestamp') if module._audit_stamp(json.dumps({k: '2027-01-01T10:00:00+00:00'})))
    line = lambda n, at: json.dumps({key: f'2027-01-01T10:00:{at:02}+00:00', 'event': 'x', 'target': str(n)})  # noqa: E731
    files = {'old': [line(1, 20), line(2, 21)], 'live': [line(3, 15), line(4, 20)]}
    monkeypatch.setattr(module, 'audit_files', lambda: list(files)); monkeypatch.setattr(module, '_audit_read', files.get)
    targets = lambda stamp, mark: [json.loads(x)['target'] for x in module.audit_after(stamp, mark)]  # noqa: E731
    sent = files['old'][0]
    assert targets(module._audit_stamp(sent), module.audit_mark(sent)) == ['2', '3', '4']        # earlier and equal times behind it count as well
    assert targets(module._audit_stamp(sent), module.audit_mark(files['live'][0])) == ['4']
    assert targets(module._audit_stamp(files['old'][1]), module.audit_mark('deleted by the person')) == []


def test_the_share_of_the_exchange_is_a_share_of_the_time(db, ui):
    add(db, 'office', '10.77.10.2'), add(db, 'store', '10.77.10.3')
    db.execute('INSERT INTO nx_pairs(id,body,state) VALUES(1,?,?)', (json.dumps(dict(label='A', a='office', b='store', left='l', right='r', opts=dict(interval=900))), '{}'))
    for at, status, step in ((NOW - 5000, 'both', 60), (NOW - 4000, 'one', 900)):
        db.execute('INSERT INTO nx_samples VALUES(1,?,?)', (at, json.dumps(dict(status=status, step=step, flows=[[5, 6000, 1], [5 * (status == 'both'), 0, 0]]))))
    pair = ctl.insight_sites(db, 7, NOW, 0)['pairs'][0]
    assert pair['spent'] == {'both': 60, 'one': 900}
    assert ui[0].in_share(pair) == 6.25 and ui[0].in_share(dict(spent={'empty': 900})) is None


def test_the_release_before_is_found_by_its_number():
    script = (ROOT / 'scripts/publish-release.sh').read_text()
    part = re.search(r'(?s)^before="\$\( .*?^before="\$\{before:-\$tag\}"$', script, re.M)[0]
    def before(tag, listed):
        text = f'set -Eeuo pipefail\ntag={tag}\ngh(){{ printf "{listed}"; }}\n{part}\necho "$before"'
        return subprocess.run(['bash', '-c', text], capture_output=True, text=True, check=True).stdout.strip()
    there = 'v1.28.0\\nv1.27.1\\nv1.26.4\\nv1.26.10\\ndev-build\\n'
    assert before('v1.27.2', there) == before('v1.28.0', there) == 'v1.27.1' and before('v1.27.1', there) == 'v1.26.10'
    assert before('v0.1.0', '') == 'v0.1.0'
