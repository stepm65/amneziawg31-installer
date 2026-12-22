"""1.16: more monitored addresses a minute, monitoring in /metrics, history across key changes, the browser's time zone on the monitoring pages."""
import json
import re
import time
from datetime import datetime, timezone

import pytest

from test_controller import ctl
from test_monitor140 import board, change, diagnostic_db, enable, monitored, token, ui  # noqa: F401

NOW = int(datetime(2026, 7, 10, 21, 30, tzinfo=timezone.utc).timestamp())


# ------------------------------------------------------------------ throughput
def test_the_tunnel_is_read_once_a_cycle_and_routes_are_still_checked(diagnostic_db, monkeypatch):
    con = diagnostic_db
    enable(con)
    change(con, 'device', ip='192.0.2.9', label='Camera', notify=False)
    peer = ctl.peer_rows(con)[0]
    calls = []
    table = f"{peer['public_key']}\t{peer['ip']}/32 192.0.2.8/29\nother\t10.77.10.9/32 fd00::/64\n"

    def run(*args, **kwargs):
        calls.append(args)
        return table if args[0] == 'awg' else json.dumps([{'dev': ctl.IFACE}])
    monkeypatch.setattr(ctl, 'run', run)
    monkeypatch.setattr(ctl, 'quality_ping', lambda address, n: [5]*n)
    assert not ctl.monitor_run()
    assert sum(c[0] == 'awg' for c in calls) == 1                                   # not once for every address
    state = board(con)['clients'][0]['state']
    assert state[peer['ip']]['status'] == state['192.0.2.9']['status'] == 'ok'
    parsed = ctl.allowed_table(table)
    target = dict(ip=peer['ip'], target='192.0.2.9', route='192.0.2.8/29', public_key=peer['public_key'])
    assert ctl.mtu_route_active(target, parsed)
    assert not ctl.mtu_route_active(dict(target, public_key='other'), parsed)        # somebody else's network
    narrower = ctl.allowed_table(table+'thief\t192.0.2.9/32\n')
    assert not ctl.mtu_route_active(target, narrower)                              # a more specific route wins
    assert not ctl.mtu_route_active(target, ctl.allowed_table(''))


def test_checks_run_side_by_side(diagnostic_db, monkeypatch):
    import threading
    con = diagnostic_db
    enable(con)
    for i in range(2, 7): change(con, 'device', ip=f'192.0.2.{i+8}' if i < 6 else '192.0.2.9', label=f'n{i}', notify=False)
    total = 6
    together = threading.Barrier(total, timeout=5)                                  # passes only when all wait at once
    monkeypatch.setattr(ctl, 'run', lambda *a, **k: '')
    monkeypatch.setattr(ctl, 'mtu_route_active', lambda *a: True)
    monkeypatch.setattr(ctl, 'quality_ping', lambda address, n: together.wait() * 0 and [] or [3]*n)
    ctl.monitor_run(workers=total)
    cycle = json.loads(con.execute('SELECT data FROM monitor_cycles').fetchone()[0])
    assert (cycle['done'], cycle['pending']) == (total, 0)


def test_servers_share_the_pings(monkeypatch):
    from test_v018 import mgr_module
    mgr = mgr_module()
    seen = []
    monkeypatch.setattr(mgr, 'load_source', lambda *a: None)
    monkeypatch.setattr(mgr, 'child', lambda iface, op, data: seen.append((iface, int(mgr.os.environ['AWG31_CYCLE_WORKERS']))) or {})
    monkeypatch.setattr(mgr.os, 'sysconf', lambda name: 4096 if name == 'SC_PAGE_SIZE' else 1 << 20)       # 4 GiB
    for count, workers in ((1, 64), (2, 32), (8, 8)):
        seen.clear()
        monkeypatch.setattr(mgr, 'interfaces', lambda count=count: [f'awg{i}' for i in range(count)])
        mgr.monitor_all()
        assert sorted(seen) == [(f'awg{i}', workers) for i in range(count)]
    monkeypatch.setattr(mgr.os, 'sysconf', lambda name: 4096 if name == 'SC_PAGE_SIZE' else 1 << 17)       # 512 MiB
    seen.clear(); mgr.monitor_all()
    assert {w for _, w in seen} == {4}


# ------------------------------------------------------------------ metrics
def test_metrics_carry_fresh_measurements_only(monitored, monkeypatch):
    app, client, con = monitored
    monkeypatch.setattr(ctl, 'live_stats', lambda: {})
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *a, **k: ctl.subprocess.CompletedProcess(a, 0, '', ''))
    data = ctl.metrics_snapshot(con)
    links = {x['target']: x for x in data['clients'][0]['links']}
    assert links['vpn']['avg'] == 93 and links['192.0.2.9']['avg'] is None and links['192.0.2.9']['loss'] == 100
    assert data['monitor']['incidents'] == 1 and data['monitor']['at'] > 0 and data['monitor']['waiting'] == 0
    assert 'key' not in json.dumps(data)
    name = data['clients'][0]['name']
    text = app.render_metrics({'servers': [data], 'per_client': True})
    tag = f'{{server="awg0",client="{name}",target="vpn"}}'
    assert f'awg31_client_link_up{tag} 1\n' in text and f'awg31_client_link_rtt_seconds{tag} 0.093\n' in text
    assert f'awg31_client_link_loss_ratio{tag} 0.0\n' in text
    lan = tag.replace('vpn', '192.0.2.9')
    assert f'awg31_client_link_up{lan} 0\n' in text and f'awg31_client_link_rtt_seconds{lan}' not in text
    assert 'awg31_monitor_open_incidents{server="awg0"} 1\n' in text
    assert 'awg31_client_link' not in app.render_metrics({'servers': [data], 'per_client': False})
    # A stopped timer must not look like a working link.
    row = ctl.peer_rows(con)[0]
    assert ctl.link_metrics(row, int(time.time())+3600) == []
    assert ctl.link_metrics(dict(row, enabled=0), int(time.time())) == []


# ------------------------------------------------------------------ time zone
def test_zone_names_and_marks(ui):
    app = ui[0]
    def at(name, ts=NOW):
        mark = app._PAGE_ZONE.set(app.zone_of(name))
        try: return app.link_stamp(ts, '%d.%m %H:%M'), app.zone_mark(ts), app.mb_time(app.mb_clock(ts))
        finally: app._PAGE_ZONE.reset(mark)
    assert at('Europe/Moscow') == ('11.07 00:30', 'UTC+3', NOW)
    assert at('Asia/Kolkata') == ('11.07 03:00', 'UTC+5:30', NOW)
    assert at('America/New_York') == ('10.07 17:30', 'UTC−4', NOW)
    assert at('America/New_York', NOW-180*86400)[1] == 'UTC−5'                      # winter time
    for bad in ('', 'Nowhere/City', '../../etc/passwd', '/etc/passwd', 'A'*200, 'Europe/Moscow\n', '<script>'):
        assert at(bad) == ('10.07 21:30', 'UTC', NOW)


def test_pages_follow_the_browser_and_forms_come_back_right(monitored):
    app, client, con = monitored
    paths = ('/monitor', '/monitor?view=incidents', '/monitor?view=reports', '/monitor?view=service', '/monitor?view=sites',
             '/maintenance?tab=audit&network=1')
    for path in paths:
        assert 'UTC+' not in client.get(path).text, path
    client.cookies.set('awg31_tz', 'Asia/Novosibirsk')
    for path in paths:
        text = client.get(path).text
        assert 'UTC+7' in text and '{tz}' not in text and not re.search(r'UTC(?![+−\w"\']|-8|-\w)', text.split('<main', 1)[-1]), path
    # A maintenance window typed in local time is stored as the right moment.
    start = int(time.time())//60*60+7200
    local = [datetime.fromtimestamp(t, app.zone_of('Asia/Novosibirsk')).strftime('%Y-%m-%dT%H:%M') for t in (start, start+3600)]
    done = client.post('/monitor', data=dict(action='work', id=0, version=0, iface='awg0', scope='client', label='alpha', reason='night', duration='0',
                                             start=local[0], finish=local[1], token=board(con)['token'], csrf=token(client.get('/monitor'))))
    assert done.status_code == 200, done.text[-3000:]
    assert tuple(con.execute('SELECT start,finish FROM monitor_work').fetchone()) == (start, start+3600)
    assert local[0].replace('T', ' ')[11:] in client.get('/monitor?view=work').text
    export = client.get('/monitor?view=reports&mode=export&download=1')
    assert 'UTC+7' in export.text or 'UTC' not in export.text


# ------------------------------------------------------------------ a new key, the same client
@pytest.mark.parametrize('way', ['client', 'rotation'])
@pytest.mark.parametrize('enabled', [1, 0])
def test_history_stays_with_the_client_when_the_key_changes(diagnostic_db, monkeypatch, way, enabled):
    con = diagnostic_db
    enable(con)
    con.execute("""INSERT INTO clients(name,ip,public_key,private_key,psk,created_at,routed_subnets)
                   VALUES ('beta','10.77.10.3','xyz','test','test','2026','192.0.2.16/29')""")
    con.execute("UPDATE clients SET sub_hash='x' WHERE name='alpha'")
    con.commit()
    rows = {r['name']: r for r in ctl.peer_rows(con)}
    old, other, now = ctl.diagnostic_key(rows['alpha']), ctl.diagnostic_key(rows['beta']), int(time.time())
    for key in (old, other):
        ctl.link_save(con, key, '10.77.10.2', now-60, 60, dict(avg=10, jitter=1, loss=0), 10)
        con.execute("INSERT INTO monitor_incidents(peer,target,kind,start,confirmed,snapshot) VALUES(?,'10.77.10.2','down',?,?,'{}')",
                    (key, now-300, now-240))
        con.execute("INSERT INTO link_events(peer,at,hs,kind,mode,address,before) VALUES(?,?,?,'handshake','none','x','')", (key, now, now))
        con.execute("INSERT INTO monitor_planned VALUES(1,?,'10.77.10.2',?,60)", (key, now))
        con.execute("INSERT INTO diagnostics(client,identity,ip,at,kind,summary) VALUES('alpha',?,'10.77.10.2',?,'mtu','{}')", (key, now))
    con.execute("INSERT INTO monitor_work(scope,label,members,start,finish,reason) VALUES('server','awg0',?,?,?,'x')",
                (json.dumps([old, other]), now-60, now+600))
    ctl.nx_record(con, 'alpha', {'a': 1}, {'a': 2}, [], old)
    con.commit()
    ctl.monitor_set(con, dict(action='nx-save', kind='vpn', a='alpha', b='beta', label='Pair', opts=ctl.NX_OPTIONS))
    con.execute("UPDATE clients SET enabled=? WHERE name='alpha'", (enabled,)); con.commit()

    serial = iter(range(9))
    monkeypatch.setattr(ctl, 'keygen', lambda: f'private-{next(serial)}')
    monkeypatch.setattr(ctl, 'pubkey', lambda private: 'public-of-'+private)
    monkeypatch.setattr(ctl, 'pskgen', lambda: 'psk')
    for name in ('peer_backup', 'settings_backup', 'apply'): monkeypatch.setattr(ctl, name, lambda *a, **k: None)
    monkeypatch.setattr(ctl, 'client_config', lambda *a, **k: '')
    monkeypatch.setattr(ctl, 'read_json', lambda: {'name': 'alpha'})
    ctl.client_rekey(con) if way == 'client' else ctl.rotate(con, ['client_keys'])

    peer = next(p for p in ctl.peer_rows(con) if p['name'] == 'alpha')
    new = ctl.diagnostic_key(peer)
    assert new != old
    for table in ('link_view', 'monitor_incidents', 'link_events', 'monitor_planned'):
        assert sorted(r[0] for r in con.execute(f'SELECT peer FROM {table}')) == sorted([new, other]), table
    assert len(ctl.diagnostic_history(con, peer)) == 1
    assert ctl.monitor_work(con, now)[0]['members'] == [new, other]
    closed = dict(con.execute('SELECT peer,closed FROM monitor_incidents').fetchall())
    assert closed == {new: 'settings', other: ''}
    assert json.loads(con.execute('SELECT body FROM nx_log').fetchone()[0])['identity'] == new
    pair = json.loads(con.execute('SELECT body FROM nx_pairs').fetchone()[0])
    assert pair['identity'] == ctl.nx_identity(ctl.nx_targets(con, pair, active=False))
    assert old not in '\n'.join(con.iterdump())
