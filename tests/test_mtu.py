"""MTU probes are bounded, scoped to a live VPN peer and never run on page loads."""
import hashlib
import sqlite3
import time
from types import SimpleNamespace

import pytest

from test_controller import base_config, ctl
from test_workflows import token, ui  # noqa: F401


def test_search_rechecks_boundary(monkeypatch):
    monkeypatch.setattr(ctl, 'mtu_ping', lambda addr, size: (3, 10.1) if size <= 1320 else (0, None))
    result = ctl.mtu_search('10.77.10.2', 1380)
    assert result['status'] == 'lower' and 1313 <= result['candidate'] <= 1320
    assert len(result['samples']) <= 12
    assert result['samples'][-1] == [result['candidate'], 3]
    assert result['samples'][-2][0] > 1320 and result['samples'][-2][1] == 0
    assert ctl.mtu_search('10.77.10.2', 1280)['status'] == 'pass'


@pytest.mark.parametrize('counts,status', [([0], 'silent'), ([2], 'unstable'), ([3,0,0], 'unstable'),
                                           ([3,0,3,3], 'unstable'), ([3,0,3,0,1], 'unstable')])
def test_no_guess_on_loss(monkeypatch, counts, status):
    answers = iter(counts)
    monkeypatch.setattr(ctl, 'mtu_ping', lambda addr, size: (next(answers), None))
    result = ctl.mtu_search('10.77.10.2', 580)
    assert result['status'] == status and result['candidate'] is None


def test_probe_arguments_and_failure(monkeypatch):
    def ping(args, **kw):
        assert args == ['ping','-4','-n','-I','awg0','-M','do','-c','3','-i','0.2','-W','1','-s','1352','10.77.10.2']
        assert kw['env']['LC_ALL'] == 'C' and kw['timeout'] == 3
        return SimpleNamespace(returncode=0, stdout='3 packets transmitted, 2 received, 33% packet loss\n'
                              'rtt min/avg/max/mdev = 1.100/3.456/5.812/2.356 ms\n')
    monkeypatch.setattr(ctl, 'IFACE', 'awg0')
    monkeypatch.setattr(ctl.subprocess, 'run', ping)
    assert ctl.mtu_ping('10.77.10.2', 1380) == (2, 3.456)
    def missing(*args, **kwargs):
        raise FileNotFoundError
    monkeypatch.setattr(ctl.subprocess, 'run', missing)
    assert ctl.mtu_search('10.77.10.2', 1380)['status'] == 'missing'
    assert ctl.mss_status() == 'unknown'


def test_target_is_stored_peer_only(monkeypatch, tmp_path):
    con = sqlite3.connect(':memory:')
    con.row_factory = sqlite3.Row
    con.execute('CREATE TABLE clients(name,ip,public_key,enabled,routed_subnets)')
    con.execute("INSERT INTO clients VALUES ('alice','10.77.10.2','key',1,'10.10.10.8/29, 10.10.20.7/32')")
    monkeypatch.setattr(ctl, 'get_settings', lambda con: base_config())
    for data in ({'name':'alice','ip':'192.0.2.1'}, {'name':'bob'}, {'name':'alice','size':5000}):
        with pytest.raises(ValueError):
            ctl.mtu_target(con, data)
    target = ctl.mtu_target(con, {'name':'alice'})
    for host in ('10.10.10.8','10.10.10.15','10.10.10.16','10.10.10.9/29','10.77.10.1',
                 '127.0.0.1','169.254.169.254','-f','example.org','::1'):
        with pytest.raises(ValueError):
            ctl.mtu_target(con, {'name':'alice','mode':'extended','host':host})
    for mode in ('quick','other'):
        with pytest.raises(ValueError):
            ctl.mtu_target(con, {'name':'alice','mode':mode,'host':'10.10.10.9'})
    routed = ctl.mtu_target(con, {'name':'alice','mode':'extended','host':'10.10.10.9'})
    assert ctl.mtu_target(con, {'name':'alice','mode':'optimize','host':'10.10.20.7'})[0]['route'] == '10.10.20.7/32'
    con.execute("UPDATE clients SET ip='192.0.2.1'")
    with pytest.raises(ValueError):
        ctl.mtu_target(con, {'name':'alice'})
    con.close()
    monkeypatch.setattr(ctl, 'LOCK', tmp_path / 'lock')
    monkeypatch.setattr(ctl, 'interface_mtu', lambda: 1260)
    monkeypatch.setattr(ctl, 'live_stats', lambda: {'key':{'endpoint':'192.0.2.1:51820'}})
    for attr in ('LOCK_EX','LOCK_NB'):
        monkeypatch.setattr(ctl.fcntl, attr, 1, raising=False)
    monkeypatch.setattr(ctl.fcntl, 'flock', lambda *args: None, raising=False)
    monkeypatch.setattr(ctl, 'run', lambda *args: 'other 10.77.10.2/32')
    assert ctl.client_mtu(*target)['status'] == 'route'
    monkeypatch.setattr(ctl, 'run', lambda *args: 'key\t10.77.10.2/32, 192.168.10.0/24')
    monkeypatch.setattr(ctl, 'mtu_ping', lambda ip, size: (3, 1.25))
    assert ctl.client_mtu(*target)['samples'] == [[128,3],[1260,3]]
    assert ctl.client_mtu(*routed)['status'] == 'route'
    allowed = 'key 10.77.10.2/32 10.10.10.8/29'
    monkeypatch.setattr(ctl, 'run', lambda *args: allowed + '\nother 10.10.10.9/32')
    assert ctl.client_mtu(*routed)['status'] == 'route'
    monkeypatch.setattr(ctl, 'run', lambda *args: allowed if args[0]=='awg' else '[{"dev":"eth0"}]')
    assert ctl.client_mtu(*routed)['status'] == 'route'
    monkeypatch.setattr(ctl, 'IFACE', 'awg0')
    monkeypatch.setattr(ctl, 'run', lambda *args: allowed if args[0]=='awg' else '[{"dev":"awg0"}]')
    seen = set()
    def ping(ip, size):
        seen.add(ip)
        return 3, 1.2
    monkeypatch.setattr(ctl, 'mtu_ping', ping)
    assert ctl.client_mtu(*routed)['status'] == 'pass'
    assert seen == {'10.10.10.9'}
    target[0]['enabled'] = 0
    assert ctl.client_mtu(*target)['status'] == 'offline'


def test_mtu_in_panel_and_report(ui, monkeypatch):
    app, client, calls = ui
    original = app.ctl
    seen = []
    now = int(time.time())
    def fake(op, data=None):
        if op == 'client-check':
            state = original('list', data)
            state.update(live_mtu=1380, live_mss='on', mss_clamp='on')
            state['clients'][0].update(public_key='demo', live_peer=True, stats={'handshake':now})
            return state
        if op == 'port-status':
            return dict(original(op, data), checked_at=now)
        if op == 'client-mtu':
            seen.append(data)
            return dict(status='lower', samples=[[1380,0],[1320,3]], candidate=1320, ip='10.77.20.2',
                        peer_id=hashlib.sha256(b'demo').hexdigest()[:16], configured=1380, live=1380)
        return original(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    path = '/servers/awg1/clients/beta/diagnostics'
    page = client.get(path)
    assert 'MTU туннеля' in page.text and 'Проверить MTU' in page.text and 'TCP MSS' in page.text
    assert 'Файрвол проверен' in client.get('/servers/awg1/ports').text
    assert client.post(path+'/mtu', data={'csrf':'invalid'}).status_code == 403
    assert not seen
    response = client.post(path+'/mtu', data={'csrf':token(page),'ip':'203.0.113.1'})
    assert '1320 байт' in response.text and 'Повторить тест' in response.text
    report = client.get(path+'?report=true').text
    assert '1320 — 3/3' in report and '1380 — 0/3' in report and 'demo' not in report
    assert '1320 байт' not in client.get('/servers/awg0/clients/alpha/diagnostics').text
    monkeypatch.setattr(app, 'is_admin', lambda request: False)
    assert client.post(path+'/mtu', data={'csrf':token(page)}).status_code == 403
    assert 'MTU туннеля' not in client.get(path+'?report=true').text
    assert seen == [{'interface':'awg1','name':'beta'}]


@pytest.mark.parametrize('limit', [576, 1280, 1420])
def test_full_size_and_repeat(monkeypatch, limit):
    monkeypatch.setattr(ctl, 'mtu_ping', lambda addr, size: (3, 5.321))
    for mode in ('quick', 'extended', 'optimize'):
        result = ctl.mtu_search('10.77.10.2', limit, mode)
        sizes = [size for size, _ in result['samples']]
        assert result['status'] == 'pass' and result['candidate'] == max(sizes) == limit
        assert len(sizes) == 2 if mode == 'quick' else len(sizes) >= 5
        assert result['latency'] == [5.321] * len(sizes)
        if mode == 'optimize':
            assert sizes[-2:] == [limit,limit]


def test_selection_rechecks_both_sides_and_rejects_random_loss(monkeypatch):
    monkeypatch.setattr(ctl, 'mtu_ping', lambda addr, size: (3, 8.5) if size <= 1212 else (0, None))
    extended = ctl.mtu_search('10.77.10.2', 1280, 'extended')
    assert extended['status'] == 'loss' and extended['candidate'] is None
    selected = ctl.mtu_search('10.77.10.2', 1280, 'optimize')
    assert selected['candidate'] == 1212 and selected['samples'][-2:] == [[1213,0],[1212,3]]
    monkeypatch.setattr(ctl, 'mtu_ping', lambda addr, size: (2 if size == 960 else 3, 7.1))
    assert ctl.mtu_search('10.77.10.2', 1280, 'optimize')['status'] == 'unstable'


def test_extended_post_and_report(ui, monkeypatch):
    app, client, _ = ui
    original = app.ctl
    path = '/servers/awg1/clients/beta/diagnostics'
    routes = ['10.10.10.8/29']
    def fake(op, data=None):
        if op == 'client-check':
            state = original('list', data)
            state.update(live_mtu=1380, live_mss='off', interface_routes=routes)
            state['clients'][0].update(public_key='demo', live_peer=True, routed_subnets=','.join(routes))
            return state
        if op == 'client-mtu':
            assert data == dict(interface='awg1', name='beta', mode='extended', host='10.10.10.9')
            return dict(status='loss', samples=[[128,3],[1380,2]], latency=[4.2,22.556],
                        mode='extended', route=routes[0], target=data['host'], ip='10.77.20.2',
                        peer_id=hashlib.sha256(b'demo').hexdigest()[:16], configured=1380, live=1380)
        return original(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    page = client.get(path)
    assert 'Подобрать оптимальный MTU' in page.text and 'name="host"' in page.text
    response = client.post(path+'/mtu', data=dict(csrf=token(page), mode='extended', host='10.10.10.9'))
    assert '10.10.10.9' in response.text and '22.56' in response.text and '33%' in response.text
    report = client.get(path+'?report=true').text
    assert '10.10.10.9' in report and '1380 — 2/3 — 33% — 22.56' in report
    routes.clear()
    assert '10.10.10.9' not in client.get(path+'?report=true').text
