"""1.15.1: compact monitoring history (one short row a sample) and monitoring that moves with the client."""
import json
import sqlite3
import time

import pytest

from test_controller import ctl
from test_diagnostics111 import diagnostic_db
from test_monitor140 import board, enable

OLD = '''CREATE TABLE link_samples (peer TEXT, target TEXT, at INTEGER, interval INTEGER, avg REAL, jitter REAL, loss INTEGER,
            PRIMARY KEY(peer,target,at)) WITHOUT ROWID;
          CREATE INDEX idx_link_samples_at ON link_samples(at);
          CREATE TABLE monitor_counts(peer TEXT,target TEXT,at INTEGER,packets INTEGER,PRIMARY KEY(peer,target,at)) WITHOUT ROWID;
          CREATE INDEX idx_monitor_counts_at ON monitor_counts(at);'''


def old_history(con, key, target, start, n=30):
    con.executescript(OLD)
    for i in range(n):
        lost = i % 10 == 9
        con.execute('INSERT INTO link_samples VALUES(?,?,?,?,?,?,?)',
                    (key, target, start+i*60, 60, None if lost else 12.34+i, None if lost else .57, 100 if lost else 0))
        if i: con.execute('INSERT INTO monitor_counts VALUES(?,?,?,?)', (key, target, start+i*60, 20))
    con.commit()


def tables(con):
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def test_the_old_history_moves_over_once_and_unchanged(diagnostic_db):
    con = diagnostic_db
    key, start = ctl.diagnostic_key(ctl.peer_rows(con)[0]), int(time.time())-3600
    old_history(con, key, '10.77.10.2', start)
    before = [tuple(r) for r in con.execute('SELECT * FROM link_samples ORDER BY at')]
    ctl.compact_samples(con)
    assert not {'link_samples', 'monitor_counts'} & tables(con)
    after = [tuple(r) for r in con.execute('SELECT peer,target,at,interval,avg,jitter,loss FROM link_view ORDER BY at')]
    assert len(after) == 30
    for a, b in zip(before, after):
        assert a[:4] == b[:4] and a[6] == b[6] and b[4:6] == (a[4] and pytest.approx(a[4]), a[5] and pytest.approx(a[5]))
    # Sent packets move too; where none were kept, the reader assumes ten as before.
    assert [r[0] for r in con.execute('SELECT packets FROM link_points ORDER BY at')] == [None]+[20]*29
    # The space is due back at the next quiet minute.
    assert time.time()-ctl.vacuumed_at(con) >= ctl.VACUUM_EVERY-5
    ctl.compact_samples(con)
    # Rolled back to 1.15.0 and updated again: its new samples join, nothing is lost or doubled.
    old_history(con, key, '10.77.10.2', start+29*60, 5)
    ctl.compact_samples(con)
    assert con.execute('SELECT COUNT(*) FROM link_points').fetchone()[0] == 34


def test_no_room_keeps_the_old_tables_and_the_controller_works(diagnostic_db, monkeypatch):
    con = diagnostic_db
    old_history(con, 'k', '10.77.10.2', 1000)
    real = ctl.shutil.disk_usage
    monkeypatch.setattr(ctl.shutil, 'disk_usage', lambda path: real(path)._replace(free=0))
    ctl.compact_samples(con)
    assert {'link_samples', 'monitor_counts'} <= tables(con) and not con.in_transaction
    monkeypatch.setattr(ctl.shutil, 'disk_usage', real)
    ctl.compact_samples(con)
    assert con.execute('SELECT COUNT(*) FROM link_view').fetchone()[0] == 30


def test_expiry_and_deletion(diagnostic_db):
    con = diagnostic_db
    peer = ctl.peer_rows(con)[0]
    key = ctl.diagnostic_key(peer)
    sample = dict(avg=1.5, jitter=None, loss=0)
    for k, target, at in ((key, 'a', 100), (key, 'a', 200), (key, 'b', 100), ('other', 'a', 300)):
        ctl.link_save(con, k, target, at, 60, sample, 10)
    ctl.link_save(con, key, 'a', 200, 60, dict(sample, avg=9), 50)                  # the first at a second stays
    assert con.execute('SELECT avg,packets FROM link_view WHERE target=? AND at=200', ('a',)).fetchone()[:] == (1.5, 10)
    ctl.link_expire(con, 150)
    assert [tuple(r) for r in con.execute('SELECT peer,target,at FROM link_view ORDER BY at')] == [(key, 'a', 200), ('other', 'a', 300)]
    assert con.execute('SELECT COUNT(*) FROM link_series').fetchone()[0] == 2        # empty series go
    ctl.clear_links(con, peer)
    assert [tuple(r) for r in con.execute('SELECT peer,at FROM link_view')] == [('other', 300)]
    assert con.execute('SELECT COUNT(*) FROM link_points').fetchone()[0] == 1


def test_monitoring_moves_with_the_client(diagnostic_db, monkeypatch, tmp_path):
    con = diagnostic_db
    enable(con)
    row = con.execute('SELECT * FROM clients').fetchone()
    name, key, now = row['name'], ctl.diagnostic_key(row), int(time.time())
    source = tmp_path/'former.sqlite3'
    ctl.link_save(con, key, row['ip'], now-120, 60, dict(avg=10, jitter=1, loss=0), 10)
    ctl.link_save(con, key, '192.0.2.9', now-60, 60, dict(avg=None, jitter=None, loss=100), 10)
    con.execute("INSERT INTO monitor_incidents(peer,target,kind,start,confirmed,snapshot) VALUES(?,?,'down',?,?,'{}')",
                (key, row['ip'], now-300, now-240))
    con.execute("INSERT INTO link_events(peer,at,hs,kind,mode,address,before) VALUES(?,?,?,'handshake','none','x','')", (key, now, now))
    con.commit()
    monkeypatch.setattr(ctl, 'read_json', lambda: {'name': name})
    exported = ctl.client_export_row(con)['row']
    assert json.loads(exported['monitor'])['interval'] == 60
    with sqlite3.connect(source) as copy: con.backup(copy)
    # The other server: its own thresholds, a new VPN address, no history of this client yet.
    con.execute('DELETE FROM clients'); ctl.clear_links(con, row)
    con.execute("UPDATE config SET value='10.88.0.0/24' WHERE key='subnet'")
    con.execute("UPDATE config SET value='10.88.0.1' WHERE key='server_ip'")
    con.execute('INSERT OR REPLACE INTO monitor_policy VALUES(1,?)', (json.dumps(dict(ctl.MON_DEFAULT, loss=7)),)); con.commit()
    monkeypatch.setattr(ctl, 'apply', lambda *a, **k: None)
    monkeypatch.setattr(ctl, 'parse_routes', lambda value, *a, **k: value)
    options = json.loads(exported['monitor'])
    monkeypatch.setattr(ctl, 'read_json', lambda: {'row': dict(exported, monitor=json.dumps(dict(options, inherit=True)))})
    ip = ctl.client_import_row(con)['ip']
    assert ip == '10.88.0.2' and board(con)['clients'][0]['cfg']['loss'] == 7
    monkeypatch.setattr(ctl, 'read_json', lambda: {'name': name, 'source': str(source)})
    assert ctl.client_history_adopt(con) == {'ok': True}
    assert {tuple(r) for r in con.execute('SELECT target,at,avg,loss FROM link_view')} == {
        (ip, now-120, 10.0, 0), ('192.0.2.9', now-60, None, 100)}                    # the LAN address stays
    event = con.execute('SELECT * FROM monitor_incidents').fetchone()
    assert event['target'] == ip and event['finish'] >= now and event['closed'] == 'settings'
    assert con.execute('SELECT COUNT(*) FROM link_events').fetchone()[0] == 1
    assert ctl.client_history_adopt.__doc__ and 'client-adopt' not in (ctl_root()/'scripts/sudoers.sh').read_text()
    for bad in ({'name': 'ghost', 'source': str(source)}, {'name': name, 'source': '/nowhere'}, {'name': name, 'source': str(ctl.DB)}):
        monkeypatch.setattr(ctl, 'read_json', lambda bad=bad: bad)
        with pytest.raises(ValueError): ctl.client_history_adopt(con)


def ctl_root():
    from pathlib import Path
    return Path(__file__).resolve().parents[1]
