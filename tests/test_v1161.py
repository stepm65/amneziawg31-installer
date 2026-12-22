"""1.16.1: pairs, maintenance and the network log survive a rename; the limit of checks; a waiting database; daily totals."""
import json
import re
import time

import pytest

from test_controller import ctl
from test_monitor140 import board, diagnostic_db, enable, monitored, token, ui  # noqa: F401
from test_network150 import second

DAY = 86400


def pair_of(con):
    return ctl.monitor_set(con, dict(action='nx-pairs'))['pairs'][0]


@pytest.fixture()
def pair(diagnostic_db, monkeypatch, tmp_path):
    con = diagnostic_db
    second(con)
    monkeypatch.setattr(ctl, 'CONF', tmp_path/'awg0.conf')
    for name in ('peer_backup', 'apply'): monkeypatch.setattr(ctl, name, lambda *a, **k: None)
    ctl.monitor_set(con, dict(action='nx-save', kind='hosts', a='alpha', b='beta', aip='192.0.2.9', bip='192.0.2.17',
                              label='Offices', opts=ctl.NX_OPTIONS))
    return con


def call(con, monkeypatch, operation, **data):
    monkeypatch.setattr(ctl, 'read_json', lambda: data)
    return operation(con)


def key_of(con, name):
    return ctl.diagnostic_key(con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone())


# ------------------------------------------------------------------ rename
def test_a_rename_keeps_the_pair_the_maintenance_and_the_restore(pair, monkeypatch):
    con, now = pair, int(time.time())
    row = con.execute("SELECT * FROM clients WHERE name='alpha'").fetchone()
    before = ctl.nx_snapshot(row)
    con.execute("UPDATE clients SET routed_subnets='192.0.2.8/29,198.51.100.0/24' WHERE name='alpha'")
    after = dict(before, routed_subnets='192.0.2.8/29,198.51.100.0/24')
    ctl.nx_record(con, 'alpha', before, after, [], key_of(con, 'alpha'))
    for scope, label in (('client', 'alpha'), ('group', 'alpha')):
        con.execute("INSERT INTO monitor_work(scope,label,members,start,finish,reason) VALUES(?,?,'[]',?,?,'x')", (scope, label, now, now+60))
    con.commit()
    assert call(con, monkeypatch, ctl.client_rename, name='alpha', new_name='office', identity=key_of(con, 'alpha'))['ok']
    saved = pair_of(con)
    assert (saved['a'], saved['b'], saved['halted']) == ('office', 'beta', None)
    assert dict(con.execute('SELECT scope,label FROM monitor_work').fetchall()) == {'client': 'office', 'group': 'alpha'}
    renamed, changed = ctl.monitor_set(con, dict(action='nx-log'))['logs']
    assert (renamed['before'], renamed['after'], renamed['current']) == ({'name': 'alpha'}, {'name': 'office'}, 'office')
    assert (changed['name'], changed['current']) == ('alpha', 'office') and 'identity' not in changed
    seen = []
    monkeypatch.setattr(ctl, 'client_network_update', lambda con, preview, change: seen.append(change) or {'ok': True})
    ctl.monitor_set(con, dict(action='nx-preview', id=changed['id']))
    assert seen[0]['name'] == 'office' and seen[0]['routed_subnets'] == '192.0.2.8/29'
    with pytest.raises(ValueError):                                                  # a rename is not a network change
        ctl.monitor_set(con, dict(action='nx-preview', id=renamed['id']))


def test_a_pair_that_lost_its_client_before_the_update_is_found_again(pair, monkeypatch):
    con = pair
    con.execute("UPDATE clients SET name='office' WHERE name='alpha'"); con.commit()     # what 1.16.0 did
    monkeypatch.setattr(ctl, 'trial_index', lambda: 0)
    monkeypatch.setattr(ctl._time, 'sleep', lambda s: None)
    assert pair_of(con)['halted'] == dict(why='gone', name='alpha', to='')
    ctl.nx_cycle()
    assert pair_of(con)['a'] == 'office' and pair_of(con)['halted'] is None
    con.execute("DELETE FROM clients WHERE name='office'"); con.commit()
    ctl.nx_cycle()
    assert pair_of(con)['sought'] is True and pair_of(con)['halted']['why'] == 'gone'


# ------------------------------------------------------------------ why a pair is not watched
def test_the_reason_and_the_update_of_a_pair(pair, monkeypatch):
    con = pair
    saved = pair_of(con)
    con.execute('INSERT INTO nx_samples VALUES(?,1,?)', (saved['id'], '{}'))
    con.execute("UPDATE clients SET enabled=0 WHERE name='beta'")
    assert pair_of(con)['halted'] == dict(why='disabled', name='beta')
    con.execute("UPDATE clients SET enabled=1,ip='10.77.10.44' WHERE name='beta'"); con.commit()
    assert pair_of(con)['halted'] == dict(why='address', name='')
    with pytest.raises(ValueError): ctl.monitor_set(con, dict(action='nx-renew', id=saved['id'], rev='old'))
    ctl.monitor_set(con, dict(action='nx-renew', id=saved['id'], rev=saved['rev']))
    renewed = pair_of(con)
    assert renewed['halted'] is None and renewed['rev'] != saved['rev'] and renewed['label'] == 'Offices'
    assert con.execute('SELECT COUNT(*) FROM nx_samples').fetchone()[0] == 1
    con.execute("UPDATE clients SET routed_subnets='' WHERE name='beta'"); con.commit()
    assert pair_of(con)['halted']['why'] == 'route'
    with pytest.raises(ValueError): ctl.monitor_set(con, dict(action='nx-renew', id=saved['id'], rev=renewed['rev']))
    for moved, want in (('', dict(why='gone', name='alpha', to='')), ('awg7', dict(why='moved', name='alpha', to='awg7'))):
        spare = dict(con.execute("SELECT * FROM clients WHERE name='alpha'").fetchone())
        call(con, monkeypatch, lambda c: ctl.clients_action(c, 'delete'), name='alpha', moved=moved)
        assert pair_of(con)['halted'] == want
        con.execute(f'INSERT INTO clients({",".join(spare)}) VALUES({",".join("?"*len(spare))})', list(spare.values())); con.commit()


def test_the_pages_say_it(monitored, monkeypatch):
    app, client, con = monitored
    second(con)
    pid = ctl.monitor_set(con, dict(action='nx-save', kind='vpn', a='alpha', b='beta', label='Offices', opts=ctl.NX_OPTIONS))['id']
    con.execute("UPDATE clients SET ip='10.77.10.44' WHERE name='beta'"); con.commit()
    text = client.get('/monitor?view=pairs').text
    assert app.tr('ru', 'nx_halted') in text and app.tr('ru', 'nx_why_address') in text
    page = client.get(f'/monitor?view=pairs&server=awg0&id={pid}')
    assert app.tr('ru', 'nx_renew') in page.text and '{name}' not in page.text
    done = client.post('/network-tools', data=dict(op='renew', iface='awg0', id=pid, rev=pair_of(con)['rev'], csrf=token(page)))
    assert done.status_code == 200 and pair_of(con)['halted'] is None
    assert app.tr('ru', 'nx_renew') not in done.text
    assert client.get('/monitor?view=pairs&state=halted').status_code == 200
    # A database that waits for space.
    assert 'cp-notice' not in client.get('/monitor?view=service').text
    monkeypatch.setattr(ctl, 'compact_waiting', lambda c: dict(need=120 << 20, free=40 << 20, space=True))
    text = client.get('/monitor?view=service').text
    assert app.tr('ru', 'mb_waitspace').format(need=120, free=40) in text
    monkeypatch.setattr(ctl, 'compact_waiting', lambda c: dict(need=1, free=40 << 20, space=False))
    assert app.tr('ru', 'mb_waitturn') in client.get('/monitor?view=service').text


# ------------------------------------------------------------------ the old format waits
def test_a_waiting_database_follows_keys_moves_and_deletions(diagnostic_db, monkeypatch):
    from test_v1151 import old_history
    con = diagnostic_db
    now = int(time.time())
    peer = ctl.peer_rows(con)[0]
    old = ctl.diagnostic_key(peer)
    assert ctl.compact_waiting(con) is None
    old_history(con, old, '10.77.10.2', now-7200, 5)
    con.commit()
    disk = ctl.shutil.disk_usage('/')
    monkeypatch.setattr(ctl.shutil, 'disk_usage', lambda p: disk._replace(free=1 << 20))
    ctl.compact_samples(con)
    waiting = ctl.compact_waiting(con)
    assert waiting['space'] and waiting['free'] == 1 << 20 and waiting['need'] > 50 << 20
    monkeypatch.setattr(ctl, 'keygen', lambda: 'fresh')
    monkeypatch.setattr(ctl, 'pubkey', lambda private: 'public-'+private)
    monkeypatch.setattr(ctl, 'pskgen', lambda: 'psk')
    ctl.replace_keys(con, 'alpha'); con.commit()
    new = key_of(con, 'alpha')
    assert {r[0] for r in con.execute('SELECT peer FROM link_samples')} == {new} != {old}
    assert not ctl.link_rollup(con, now//DAY*DAY+DAY+3600)                             # totals wait too
    monkeypatch.setattr(ctl.shutil, 'disk_usage', lambda p: disk._replace(free=1 << 40))
    assert not ctl.compact_waiting(con)['space']
    ctl.compact_samples(con)
    assert ctl.compact_waiting(con) is None
    assert con.execute('SELECT COUNT(*) FROM link_view WHERE peer=?', (new,)).fetchone()[0] == 5
    old_history(con, new, '10.77.10.2', now-3600, 5)
    ctl.clear_links(con, ctl.peer_rows(con)[0])
    assert con.execute('SELECT COUNT(*) FROM link_samples').fetchone()[0] == 0


def test_doctor_names_the_waiting_database(tmp_path):
    import sqlite3
    from types import SimpleNamespace
    from test_v018 import mgr_module
    admin = mgr_module().load_source('awg31admin', ctl_root()/'src/awg31admin.py')
    for name, table in (('awg0', 'other'), ('awg1', 'link_samples')):
        db = sqlite3.connect(tmp_path/name); db.execute(f'CREATE TABLE {table}(x)'); db.commit(); db.close()
    manager = SimpleNamespace(interfaces=lambda: ['awg0', 'awg1', 'awg2'], db_path=lambda i: tmp_path/i)
    found = admin.history_waiting(manager)['history']
    assert found['ok'] is False and re.fullmatch(r'awg1: need 50 MiB, free \d+ MiB', found['output'])
    assert admin.history_waiting(SimpleNamespace(interfaces=lambda: ['awg0'], db_path=lambda i: tmp_path/i)) == {}


# ------------------------------------------------------------------ one limit for the machine
@pytest.mark.parametrize('servers,busy,small,workers,together', [
    (1, 1, False, 64, 1), (20, 20, False, 3, 20), (20, 2, False, 32, 20), (99, 99, False, 1, 64),
    (12, 12, True, 2, 12), (40, 40, True, 1, 32), (3, 0, False, 64, 3)])
def test_the_limit_holds_for_any_number_of_servers(monkeypatch, servers, busy, small, workers, together):
    import concurrent.futures
    from test_v018 import mgr_module
    mgr = mgr_module()
    seen, sizes = [], []
    real = concurrent.futures.ThreadPoolExecutor
    monkeypatch.setattr(concurrent.futures, 'ThreadPoolExecutor', lambda max_workers: sizes.append(max_workers) or real(max_workers))
    monkeypatch.setattr(mgr, 'load_source', lambda *a: None)
    monkeypatch.setattr(mgr, 'child', lambda iface, op, data: seen.append(int(mgr.os.environ['AWG31_CYCLE_WORKERS'])) or {})
    monkeypatch.setattr(mgr.os, 'sysconf', lambda name: 4096 if name == 'SC_PAGE_SIZE' else 1 << (17 if small else 20))
    monkeypatch.setattr(mgr, 'interfaces', lambda: [f'awg{i}' for i in range(servers)])
    monkeypatch.setattr(mgr, 'monitored', lambda iface: int(iface[3:]) < busy)
    mgr.monitor_all()
    assert set(seen) == {workers} and len(seen) == servers and sizes == [together]
    assert min(max(busy, 1), together)*workers <= (32 if small else 64)


# ------------------------------------------------------------------ daily totals
def test_daily_totals(diagnostic_db):
    con = diagnostic_db
    key = key_of(con, 'alpha')
    today = 20000*DAY
    for day in (3, 2, 0):
        for i in range(100):
            lost = day == 2 and i < 10
            ctl.link_save(con, key, '10.77.10.2', today-day*DAY+i*60, 60,
                          dict(avg=None if lost else i+1, jitter=None if lost else 2, loss=100 if lost else 0), 10)
    con.execute("INSERT INTO monitor_planned VALUES(1,?,'10.77.10.2',?,60)", (key, today-2*DAY))
    assert not ctl.link_rollup(con, today+300)                                       # the day has just ended
    assert [ctl.link_rollup(con, today+600) for _ in range(4)] == [True, True, True, False]
    rows = [tuple(r) for r in con.execute('SELECT day,checks,replies,avg,low,high,p95,jitter,loss,planned FROM link_days ORDER BY day')]
    assert rows == [(19997, 100, 100, 5050, 100, 10000, 9500, 200, 0, 0), (19998, 100, 90, 5550, 1100, 10000, 9600, 200, 1000, 1)]
    assert not ctl.link_rollup(con, today+DAY-1)
    assert ctl.link_rollup(con, today+DAY+600) and con.execute('SELECT MAX(day) FROM link_days').fetchone()[0] == 20000
    # The measurements expire, the totals stay for a year more, and go with the client.
    ctl.link_expire(con, today+DAY)
    assert con.execute('SELECT COUNT(*) FROM link_points').fetchone()[0] == 0
    assert con.execute('SELECT COUNT(*) FROM link_days').fetchone()[0] == 3
    ctl.link_expire(con, today+(ctl.LINK_DAYS-1)*DAY)
    assert con.execute('SELECT COUNT(*) FROM link_days').fetchone()[0] == 1
    ctl.clear_links(con, ctl.peer_rows(con)[0])
    assert con.execute('SELECT COUNT(*) FROM link_days').fetchone()[0] == 0


def test_totals_start_quietly_on_an_empty_server(diagnostic_db):
    con = diagnostic_db
    now = 20000*DAY+700
    assert not ctl.link_rollup(con, now)
    ctl.link_save(con, 'k', 'a', now, 60, dict(avg=1, jitter=1, loss=0), 10)
    assert not ctl.link_rollup(con, now+60)
    assert ctl.link_rollup(con, now+DAY)
    assert con.execute('SELECT day,checks FROM link_days').fetchone()[:] == (20000, 1)


def ctl_root():
    from pathlib import Path
    return Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ Rocky: a mirror behind the kernel
@pytest.mark.parametrize('stock,arrives,code,asked', [(True, 0, 0, 0), (True, 1, 0, 1), (True, 3, 0, 3), (True, 9, 1, 3), (False, 9, 0, 0)])
def test_the_running_kernel_gets_its_own_extra_modules(tmp_path, stock, arrives, code, asked):
    import subprocess
    script = f'''
source {ctl_root()}/scripts/os-support.sh
uname() {{ echo 6.12.0-9.el10; }}
rpm() {{ [[ "$*" == "-q kernel-core-6.12.0-9.el10" ]] && {'true' if stock else 'false'}; }}
modinfo() {{ [[ "$*" == "-k 6.12.0-9.el10 xt_conntrack" ]] && (( $(wc -l < {tmp_path}/asked) >= {arrives} )); }}
dnf() {{ if [[ "$1" == -y ]]; then echo "$*" >> {tmp_path}/asked; fi; return 1; }}
set -Eeuo pipefail
awg31_kernel_extra
'''
    (tmp_path/'asked').write_text('')
    done = subprocess.run(['bash', '-c', script], env={'PATH': '/usr/bin:/bin', 'AWG31_RETRY_PAUSE': '0'}, capture_output=True, text=True)
    assert done.returncode == code, done.stderr
    assert (tmp_path/'asked').read_text().splitlines() == ['-y install kernel-modules-extra-6.12.0-9.el10']*asked
    assert ('is not on the mirror yet' in done.stderr) == bool(code)
