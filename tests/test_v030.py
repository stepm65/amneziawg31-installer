"""0.30: a client's own routing — everything except, or only, some countries, networks and sites."""
import ipaddress
import json
import time
from pathlib import Path

import pytest

from test_password_guards import admin  # noqa: F401  (pytest fixture)
from test_peer_routes_i import profile
from test_v015 import ctl, db, row  # noqa: F401  (pytest fixture)
from test_v018 import OwnersController, obot, to  # noqa: F401  (pytest fixture)
from test_workflows import ui, token  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
LAN = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
# A made-up "country": a few large blocks and many small ones scattered around them.
COUNTRY = (['5.0.0.0/12', '31.128.0.0/11', '46.0.0.0/13', '77.32.0.0/11', '95.24.0.0/13', '178.64.0.0/13']
           + [f'185.{a}.{b}.0/24' for a in range(0, 250, 7) for b in range(0, 250, 11)]
           + [f'91.{a}.0.0/16' for a in range(0, 250, 3)])


def nets(text):
    return [ipaddress.ip_network(x.strip()) for x in text.split(',') if x.strip() and ':' not in x]


def covered(networks, address):
    address = ipaddress.ip_address(address)
    return any(address in n for n in networks)


@pytest.fixture
def geo(tmp_path, monkeypatch):
    folder = tmp_path / 'geo'
    folder.mkdir()
    monkeypatch.setattr(ctl, 'GEO_DIR', folder)
    (folder / 'zz.json').write_text(json.dumps({'cc': 'zz', 'at': '2026-11-29T04:00:00Z', 'v4': COUNTRY}))
    return folder


def rule(**fields):
    return ctl.valid_routing({'mode': 'except', 'lan': True, 'limit': 2000, **fields})


# ------------------------------------------------------------------ settings
def test_routing_settings_are_validated_and_normalised():
    stored = json.loads(ctl.valid_routing({'mode': 'except', 'lan': '1', 'countries': 'RU, by ru', 'networks': '203.0.113.7\n198.51.100.0/24',
                                           'asns': 'AS13238, 47541 as13238', 'domains': 'https://Example.COM/path\nпример.рф\nexample.com', 'limit': '0'}))
    assert stored == {'mode': 'except', 'lan': True, 'countries': ['ru', 'by'], 'asns': ['as13238', 'as47541'],
                      'networks': ['203.0.113.7/32', '198.51.100.0/24'], 'domains': ['example.com', 'xn--e1afmkfd.xn--p1ai'], 'limit': 0}
    assert json.loads(ctl.valid_routing({'mode': 'only', 'asns': '13238'}))['limit'] == ctl.ROUTE_LIMIT_DEFAULT == 2000
    assert json.loads(ctl.valid_routing({'mode': 'only', 'lan': True, 'domains': 'a.example'}))['lan'] is False
    assert ctl.valid_routing('') == '' and ctl.valid_routing({'mode': ''}) == '' and ctl.valid_routing(None) == ''
    for bad, why in (({'mode': 'some'}, 'режим'), ({'mode': 'only'}, 'укажите'), ({'mode': 'except'}, 'укажите'),
                     ({'mode': 'only', 'countries': 'rus'}, 'двухбуквенный'), ({'mode': 'only', 'networks': '300.1.1.1'}, 'IPv4'),
                     ({'mode': 'only', 'networks': '0.0.0.0/0'}, 'IPv4'), ({'mode': 'only', 'networks': '2001:db8::/32'}, 'IPv4'),
                     ({'mode': 'only', 'domains': 'bad_name!'}, 'неверное'), ({'mode': 'only', 'domains': 'a.example', 'limit': 50}, 'лимит'),
                     ({'mode': 'only', 'asns': 'AS0'}, 'номер AS'), ({'mode': 'only', 'asns': 'ASX1'}, 'номер AS'),
                     ({'mode': 'only', 'countries': ','.join(f'a{c}' for c in 'abcdefghijk')}, 'не больше'), ('[1]', 'формат')):
        with pytest.raises(ValueError, match=why):
            ctl.valid_routing(bad)


def test_complement_covers_everything_else_exactly():
    holes = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '192.168.1.0/24', '255.255.255.255/32')]
    rest = ctl.ip_complement(holes)
    assert sum(n.num_addresses for n in rest) + sum(n.num_addresses for n in holes) == 2 ** 32
    assert not any(a.overlaps(b) for a in rest for b in holes)
    assert ctl.ip_complement([]) == [ipaddress.ip_network('0.0.0.0/0')]


# ------------------------------------------------------------------ computing the list
def test_everything_except_a_country_fits_the_limit_and_keeps_hard_networks(geo):
    for limit in (100, 500, 2000):
        result = ctl.compute_routes(rule(countries='zz', networks='203.0.113.0/24', limit=limit))
        tunnel = [ipaddress.ip_network(n) for n in result['nets']]
        assert len(tunnel) <= limit - ctl.ROUTE_RESERVE
        assert not any(t.overlaps(lan) for t in tunnel for lan in LAN)                 # local networks never in the tunnel
        assert not covered(tunnel, '203.0.113.9')                                       # the admin's own network is exact
        assert covered(tunnel, '8.8.8.8') and covered(tunnel, '1.1.1.1')                # the rest of the world goes through
        if limit >= 500:
            assert not covered(tunnel, '5.1.2.3') and not covered(tunnel, '77.40.0.1')  # big country blocks go direct
        assert result['geo'] == {'zz': '2026-11-29'} and result['missing'] == []
    small, large = (ctl.compute_routes(rule(countries='zz', limit=n))['accuracy'] for n in (100, 2000))
    assert 0 < small < large and large > 95                                             # more routes, closer to the real list


def test_the_exact_list_and_company_networks(geo):
    (geo / 'as64500.json').write_text(json.dumps({'cc': 'as64500', 'at': '2026-11-29T05:00:00Z', 'v4': ['185.14.0.0/24', '185.21.7.0/24']}))
    exact = ctl.compute_routes(rule(countries='zz', limit=0))
    assert exact['accuracy'] == 100.0 and len(exact['nets']) > 1000
    whole = sum(ipaddress.ip_network(n).num_addresses for n in exact['nets'])
    listed = sum(n.num_addresses for n in ipaddress.collapse_addresses([ipaddress.ip_network(n) for n in COUNTRY + [str(x) for x in LAN]
                                                                         + ['169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/3']]))
    assert whole + listed == 2 ** 32                                                     # nothing listed in the tunnel, nothing else out
    # A company's networks stay exact even when the country around them is merged.
    merged = ctl.compute_routes(rule(countries='zz', asns='AS64500, as64501', limit=100))
    tunnel = [ipaddress.ip_network(n) for n in merged['nets']]
    assert not covered(tunnel, '185.14.0.9') and not covered(tunnel, '185.21.7.200') and len(tunnel) <= 60
    assert merged['missing'] == ['as64501'] and merged['geo']['as64500'] == '2026-11-29'


def test_only_listed_networks_and_missing_countries(geo):
    result = ctl.compute_routes(ctl.valid_routing({'mode': 'only', 'countries': 'zz, qq', 'networks': '198.51.100.0/24', 'limit': 100}))
    tunnel = [ipaddress.ip_network(n) for n in result['nets']]
    assert covered(tunnel, '198.51.100.20') and covered(tunnel, '31.130.0.1') and not covered(tunnel, '8.8.8.8')
    assert result['missing'] == ['qq'] and len(tunnel) <= 60


def test_sites_resolve_on_the_server_and_keep_their_last_addresses(geo):
    settings = ctl.valid_routing({'mode': 'only', 'domains': 'video.example\nnews.example'})
    first = ctl.compute_routes(settings, {'video.example': ['203.0.113.5', '127.0.0.1', 'junk'], 'news.example': ['198.51.100.9']})
    assert first['domains'] == {'video.example': ['203.0.113.5'], 'news.example': ['198.51.100.9']} and first['unresolved'] == []
    assert first['nets'] == ['198.51.100.9/32', '203.0.113.5/32']
    later = ctl.compute_routes(settings, {'news.example': ['198.51.100.10']}, previous=first)
    assert later['domains']['video.example'] == ['203.0.113.5'] and later['unresolved'] == ['video.example']
    assert later['nets'] == ['198.51.100.10/32', '203.0.113.5/32']


def test_exact_networks_stay_exact_even_when_there_are_many(geo):
    many = '\n'.join(f'203.0.{n}.{m}/32' for n in range(1, 4) for m in range(1, 100, 2))
    result = ctl.compute_routes(rule(networks=many, limit=100))
    tunnel = [ipaddress.ip_network(n) for n in result['nets']]
    assert len(tunnel) <= 60 and not any(covered(tunnel, f'203.0.{n}.{m}') for n in range(1, 4) for m in range(1, 100, 2))
    assert covered(tunnel, '8.8.8.8') and result['accuracy'] == 100.0


# ------------------------------------------------------------------ the client's configuration
def test_allowed_ips_add_the_server_parts_and_cut_out_the_endpoint(geo):
    cfg = {**profile(), 'endpoint': '8.8.4.4', 'dns': '9.9.9.9, 1.1.1.1', 'ipv6_block': 'on'}
    client = {'name': 'phone', 'routing': rule(countries='zz'), 'routing_nets': json.dumps(ctl.compute_routes(rule(countries='zz')))}
    peers = [client, {'name': 'office', 'enabled': 1, 'routed_subnets': '192.168.50.0/24'}]
    text = ctl.client_allowed_ips(cfg, client, peers)
    tunnel = nets(text)
    assert text.endswith(', ::/0')
    assert covered(tunnel, '10.77.10.5') and covered(tunnel, '192.168.50.7')                 # VPN subnet, the office LAN
    assert covered(tunnel, '9.9.9.9') and covered(tunnel, '8.8.8.8') and not covered(tunnel, '8.8.4.4')
    assert not covered(tunnel, '192.168.1.1')
    only = {**client, 'routing': ctl.valid_routing({'mode': 'only', 'networks': '8.8.0.0/16'})}
    only['routing_nets'] = json.dumps(ctl.compute_routes(only['routing']))
    text = ctl.client_allowed_ips(cfg, only, peers)
    assert '::/0' not in text and not covered(nets(text), '8.8.4.4') and covered(nets(text), '8.8.8.8') and covered(nets(text), '1.1.1.1')
    assert ctl.client_allowed_ips({**cfg, 'mode': 'split'}, client, peers).startswith('10.77.10.0/24')
    assert ctl.client_allowed_ips(cfg, {**client, 'routing': ''}, peers) == '0.0.0.0/0, ::/0'


def test_saving_routing_for_a_client(db, geo):
    con, call, _ = db
    result = call(ctl.client_routing_update, {'name': 'alpha', 'routing': {'mode': 'except', 'lan': True, 'countries': 'zz'}})
    stored = row(con, 'alpha')
    assert result['ok'] and result['config_changed'] and json.loads(stored['routing'])['countries'] == ['zz']
    assert result['info']['count'] == len(json.loads(stored['routing_nets'])['nets']) > 10
    config = ctl.client_config(ctl.get_settings(con), stored, ctl.peer_rows(con))
    assert 'AllowedIPs = 0.0.0.0/0' not in config and '10.77.10.0/24' in config
    again = call(ctl.client_routing_update, {'name': 'alpha', 'routing': {'mode': 'except', 'lan': True, 'countries': 'zz'}})
    assert not again['config_changed']
    cleared = call(ctl.client_routing_update, {'name': 'alpha', 'routing': {}})
    assert cleared['config_changed'] and row(con, 'alpha')['routing'] == '' and row(con, 'alpha')['routing_nets'] == ''
    with pytest.raises(ValueError, match='Клиент не найден'):
        call(ctl.client_routing_update, {'name': 'nobody', 'routing': {}})
    con.execute("UPDATE config SET value='split' WHERE key='mode'"); con.commit()
    with pytest.raises(ValueError, match='режиме full'):
        call(ctl.client_routing_update, {'name': 'alpha', 'routing': {'mode': 'only', 'networks': '8.8.8.8'}})
    assert {'routing', 'routing_nets'} <= set(ctl.MOVE_KEEP)


def test_the_daily_refresh_reports_changed_clients_once_per_rule(db, geo, monkeypatch):
    con, call, _ = db
    for name in ('alpha', 'delta'):
        call(ctl.client_routing_update, {'name': name, 'routing': {'mode': 'only', 'domains': 'cdn.example'},
                                         'resolved': {'cdn.example': ['203.0.113.1']}})
    runs = []
    real = ctl.compute_routes
    monkeypatch.setattr(ctl, 'compute_routes', lambda *a: runs.append(1) or real(*a))
    same = call(ctl.routing_refresh, {'resolved': {'cdn.example': ['203.0.113.1']}})
    assert same == {'ok': True, 'changed': [], 'failed': []} and len(runs) == 1
    moved = call(ctl.routing_refresh, {'resolved': {'cdn.example': ['203.0.113.2']}})
    assert moved['changed'] == ['alpha', 'delta']
    assert '203.0.113.2/32' in ctl.client_config(ctl.get_settings(con), row(con, 'delta'), ctl.peer_rows(con))


# ------------------------------------------------------------------ manager: lists and sites
class Reply:
    def __init__(self, body): self.body = body
    def read(self, limit=-1): return self.body
    def __enter__(self): return self
    def __exit__(self, *a): return False


def test_country_lists_come_from_ripestat_or_the_fallback(admin, monkeypatch):
    module, tmp = admin
    monkeypatch.setenv('AWG31_GEO_DIR', str(tmp / 'geo'))
    ripe = json.dumps({'data': {'resources': {'ipv4': ['5.0.0.0/12', '5.16.0.0/12', '31.0.0.0-31.0.1.255', 'junk']}}}).encode()
    seen = []
    def opener(request, timeout):
        seen.append(request.full_url)
        if 'ripe' in request.full_url: return Reply(ripe)
        raise OSError('offline')
    announced = json.dumps({'data': {'prefixes': [{'prefix': '77.88.0.0/18'}, {'prefix': '2a02:6b8::/32'}, {'prefix': '5.45.192.0/18'}]}}).encode()
    company = module.geo_fetch('as13238', lambda request, timeout: seen.append(request.full_url) or Reply(announced))
    assert company['v4'] == ['5.45.192.0/18', '77.88.0.0/18'] and 'announced-prefixes' in seen[-1] and 'resource=as13238' in seen[-1]
    seen.clear()
    record = module.geo_fetch('zz', opener)
    assert record['v4'] == ['5.0.0.0/11', '31.0.0.0/23'] and record['source'] == 'stat.ripe.net'
    stored = json.loads((tmp / 'geo/zz.json').read_text())
    assert stored['v4'] == record['v4'] and 'resource=zz' in seen[0]
    def fallback(request, timeout):
        if 'ripe' in request.full_url: raise OSError('timed out')
        return Reply(b'# ipdeny\n46.0.0.0/13\n\n')
    assert module.geo_fetch('qq', fallback)['v4'] == ['46.0.0.0/13']
    with pytest.raises(RuntimeError, match='страны XX'):
        module.geo_fetch('xx', lambda request, timeout: Reply(b'{}'))
    with pytest.raises(ValueError):
        module.geo_fetch('../x', opener)
    # A fresh list is not fetched again; a missing one that cannot be fetched is an error, a stale one is kept.
    calls = []
    assert module.geo_ensure(['zz'], opener=lambda *a, **k: calls.append(1)) == [] and calls == []
    with pytest.raises(ValueError, match='страны YY'):
        module.geo_ensure(['yy'], opener=lambda request, timeout: (_ for _ in ()).throw(OSError('down')))
    old = time.time() - 8 * 86400
    import os
    os.utime(tmp / 'geo/zz.json', (old, old))
    failed = module.geo_ensure(['zz'], opener=lambda request, timeout: (_ for _ in ()).throw(OSError('down')))
    assert failed and 'ZZ' in failed[0] and (tmp / 'geo/zz.json').exists()


def test_sites_are_resolved_together_with_a_deadline(admin):
    module, _ = admin
    def lookup(name):
        if name == 'slow.example': time.sleep(1.5)
        if name == 'gone.example': raise OSError('no such host')
        return ['203.0.113.%d' % len(name)]
    started = time.monotonic()
    result = module.resolve_sites(['a.example', 'slow.example', 'gone.example'], deadline=0.5, lookup=lookup)
    assert result == {'a.example': ['203.0.113.9']} and time.monotonic() - started < 1.4
    payload = module.routing_prepare({'name': 'x', 'routing': {'mode': 'only', 'domains': 'HTTPS://A.Example/x', 'countries': '', 'asns': ''}})
    assert set(payload) == {'name', 'routing', 'resolved'}
    assert module.routing_prepare({'name': 'x', 'routing': {}}) == {'name': 'x', 'routing': {}}


def test_the_refresh_runs_once_a_day_and_tells_the_bot(admin, monkeypatch):
    module, tmp = admin
    monkeypatch.setenv('AWG31_GEO_DIR', str(tmp / 'geo'))
    monkeypatch.setattr(module, 'resolve_sites', lambda domains, **k: {d: ['203.0.113.7'] for d in domains})
    monkeypatch.setattr(module, 'geo_ensure', lambda codes, **k: [])
    sent = []
    class Manager:
        def interfaces(self): return ['awg0', 'awg1']
        def child(self, iface, op, data):
            sent.append((iface, op, data))
            if op == 'list':
                return {'clients': [{'name': 'tv', 'routing': json.dumps({'mode': 'only', 'domains': ['cdn.example']})}] if iface == 'awg0' else []}
            return {'ok': True, 'changed': ['tv'], 'failed': []}
    first = module.routing_refresh(Manager(), now=1_800_000_000)
    assert first['changed'] == {'awg0': ['tv']}
    assert ('awg0', 'routing-refresh', {'resolved': {'cdn.example': ['203.0.113.7']}}) in sent
    assert not any(op == 'routing-refresh' and iface == 'awg1' for iface, op, _ in sent)
    events = [json.loads(line) for line in (tmp / 'audit.jsonl').read_text().splitlines()]
    assert events[-1]['event'] == 'client_routes_updated' and events[-1]['target'] == 'awg0/tv (auto)'
    assert module.routing_refresh(Manager(), now=1_800_000_000 + 3600) == {'ok': True, 'skipped': True}
    assert module.routing_refresh(Manager(), now=1_800_000_000 + 3600, force=True)['changed'] == {'awg0': ['tv']}


# ------------------------------------------------------------------ bot and panel
def test_the_bot_sends_the_new_configuration_after_a_routing_change(obot):
    bot, api, controller = obot
    controller.audit.append({'timestamp': controller.stamp(), 'event': 'client_routes_updated', 'target': 'awg0/alice (auto)'})
    bot.check_audit()
    assert [f[1:3] for f in api.files] == [(700000001, 'alice.conf'), (700000001, 'alice-qr.png')]


def test_the_client_page_edits_routing(ui):
    app, client, calls = ui
    original = app.ctl
    def fake(op, data=None):
        if op == 'download':
            return {**original(op, data), 'server_mode': 'full',
                    'routing': json.dumps({'mode': 'except', 'lan': True, 'countries': ['ru'], 'asns': ['as13238'], 'networks': [], 'domains': ['a.example'], 'limit': 0}),
                    'routing_info': {'count': 342, 'accuracy': 97.5, 'geo': {'ru': '2026-11-29'}, 'missing': [], 'unresolved': ['a.example']}}
        if op == 'client-routing':
            calls.append((op, dict(data))); return {'ok': True, 'config_changed': True}
        return original(op, data)
    app.ctl = fake
    page = client.get('/servers/awg0/clients/alpha')
    assert 'Маршрутизация клиента' in page.text and 'name="routing_mode"' in page.text
    assert '342 маршрута · страны учтены на 97.5% · RU 2026-11-29, AS13238 · не нашлись адреса: a.example' in page.text
    assert 'value="AS13238"' in page.text and '<option value="0" selected>' in page.text
    assert 'name="routing_mode" value="except" checked' in page.text and 'value="ru"' in page.text and 'data-mode="except"' in page.text
    answer = client.post('/servers/awg0/clients/alpha/routing', data={
        'csrf': token(page), 'routing_mode': 'only', 'routing_countries': 'by', 'routing_asns': 'AS64500', 'routing_networks': '8.8.8.0/24',
        'routing_domains': 'b.example', 'routing_limit': '100'}, follow_redirects=False)
    assert answer.status_code == 303 and answer.headers['location'].endswith('/servers/awg0/clients/alpha?routed=1#routing')
    sent = [d for op, d in calls if op == 'client-routing'][-1]
    assert sent['routing'] == {'mode': 'only', 'lan': False, 'countries': 'by', 'asns': 'AS64500', 'networks': '8.8.8.0/24',
                               'domains': 'b.example', 'lists': '', 'limit': '100'}
    assert any(op == 'audit' and d.get('event') == 'client_routes_updated' and d.get('target') == 'awg0/alpha' for op, d in calls)
    client.post('/servers/awg0/clients/alpha/routing', data={'csrf': token(page), 'routing_mode': ''})
    assert [d for op, d in calls if op == 'client-routing'][-1]['routing'] == {}
    app.ctl = lambda op, data=None: {**original(op, data), 'server_mode': 'split'} if op == 'download' else original(op, data)
    assert 'доступна на сервере в режиме full' in client.get('/servers/awg0/clients/alpha').text
    assert '<option value="routing">Своя маршрутизация</option>' in client.get('/servers/awg0/clients').text


def test_routing_ops_are_wired():
    sudoers = (ROOT / 'scripts/sudoers.sh').read_text()
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert ' client-routing routes-refresh ' in sudoers
    assert "'client-routing'}" in manager and "'routes-refresh'}" in manager and 'admin.routing_prepare(payload)' in manager
    assert 'routes=admin.routing_refresh(me)' in manager
