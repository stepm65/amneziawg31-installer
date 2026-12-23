"""1.21.0: the map of all servers, a route between them and who reaches whom."""
import json
import types

import pytest

from test_controller import ctl, base_config
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_v1200 import add, db, NOW  # noqa: F401
from test_workflows import ui  # noqa: F401


def client(name, ip, group='', nets='', handshake=NOW, enabled=True):
    return dict(name=name, ip=ip, group_name=group, routed_subnets=nets, enabled=enabled, stats=dict(handshake=handshake, received=1, sent=1), live_peer=True, comment='')


@pytest.fixture
def fleet(ui, monkeypatch):  # noqa: F811
    app, http, _ = ui
    now = int(app.time.time())
    servers = {'awg0': [client('laptop', '10.77.10.2', 'Staff', handshake=now), client('office', '10.77.10.3', 'Office', '192.168.60.0/24', now)],
               'awg1': [client('home', '10.77.11.2', 'Home', '192.168.60.0/25,192.168.88.0/24', now), client('laptop', '10.77.11.3', 'Home', handshake=now), client('evil<b>', '10.77.11.4', '<i>', handshake=now)],
               'awg2': [client('partner', '10.77.12.2', 'Partners', handshake=now)], 'awg3': []}
    seen = dict(isolated={'awg2'}, switches={}, path={}, calls=[], admin=True)
    def ctl_(op, data=None):
        data = dict(data or {})
        iface = data.get('interface', 'awg0')
        if op == 'servers': return {'servers': [dict(interface=i, subnet=f'10.77.1{i[3]}.0/24', port=1, clients=len(c), running=i != 'awg3', uplink='eth0', mode='full') for i, c in servers.items()]}
        if op == 'list': return dict(interface=iface, subnet=f'10.77.1{iface[3]}.0/24', port=1, running=iface != 'awg3', clients=servers[iface], uplink='eth0', mode='full', endpoint='x', dns='1.1.1.1', mtu=1280,
                                     client_to_client='off' if iface in seen['isolated'] else 'on')
        if op == 'monitor-set': raise RuntimeError('no measurements')
        if op == 'host-history': return {'points': []}
        if op == 'world':
            seen['calls'].append(data)
            shut = lambda other: 'drop' if {iface, other} & seen['isolated'] else 'accept'
            if data['action'] == 'access':
                others = [o['interface'] for o in data['others']]
                switches = dict(client_to_client='on', host_access='on', private_access='on', mss_clamp='on', **{})
                return dict(running=True, switches=dict(switches, **seen['switches'].get(iface, {})), mode='full', isolated=iface in seen['isolated'], host_access='on', private_access='off' if iface == 'awg1' else 'on',
                            reach={o: shut(o) for o in others}, answers={o: shut(o) for o in others})
            return dict(dict(running=True, enabled=True, age=5, allowed=True, stale=False, isolated=iface in seen['isolated'], mode='full', owner=True, route=data['out'], forward=True, firewall=shut(data['out'])),
                        **seen['path'].get(iface, {}))
        raise RuntimeError(op)
    monkeypatch.setattr(app, 'ctl', ctl_)
    monkeypatch.setattr(app, 'is_admin', lambda request: seen['admin'])
    http.cookies.set('awg31_lang', 'en')
    return app, http, seen


def test_map_shows_every_server_and_networks_claimed_twice(fleet):
    _, http, _ = fleet
    page = http.get('/servers?view=map').text
    for text in ('awg0', 'awg1', 'awg2', 'awg3', 'Office', 'Partners', 'wm-clash', '192.168.60.0/25', 'office (awg0) and home (awg1)', '3 of 4 running'): assert text in page, text
    assert '<b>' + 'evil' not in page and 'evil<b>' not in page and '&lt;i&gt;' in page and 'style=' not in page
    assert 'laptop' not in page.split('wm-map')[1].split('</svg>')[0]                       # folded
    assert 'laptop' in http.get('/servers?view=map&open=all').text.split('wm-map')[1].split('</svg>')[0]
    found = http.get('/servers?view=map&q=192.168.88').text.split('wm-map')[1].split('</svg>')[0]
    assert 'Home' in found and 'Office' not in found and 'awg2' not in found
    assert 'Nothing found' in http.get('/servers?view=map&q=nosuch').text
    for pick in ('s:awg2', 'g:awg1/Home', 'c:awg1/home', 'c:awg9/x', 'zzz', 's:'): assert http.get('/servers', params=dict(view='map', pick=pick)).status_code == 200
    assert http.get('/servers?view=map&state=zzz').status_code == 400 and http.get('/servers?view=zzz').status_code == 404
    assert '?view=map' in http.get('/servers').text


def test_route_between_servers(fleet):
    _, http, seen = fleet
    def route(a, b): return http.get('/servers', params={'view': 'map', 'route': 1, 'from': a, 'to': b}).text
    assert 'The path is open' in route('laptop · awg0', 'home')
    one, two = seen['calls']
    assert (one['interface'], one['source'], one['target'], one['out'], one['reply']) == ('awg0', '10.77.10.2', '10.77.11.2', 'awg1', False)
    assert (two['interface'], two['source'], two['target'], two['out'], two['reply']) == ('awg1', '10.77.11.2', '10.77.10.2', 'awg0', True)
    page = route('office', 'partner')
    assert 'No way: awg2 is isolated' in page and 'wm-stop' in page and 'settings?part=access' in page
    assert 'Several clients fit' in route('laptop', 'home')
    seen['calls'].clear()
    route('laptop · awg0', '192.168.88.10')
    assert seen['calls'][0]['target'] == '192.168.88.10' and seen['calls'][1]['source'] == '192.168.88.10' and seen['calls'][1]['name'] == 'home'
    # The narrower network wins, as in the routing table.
    route('laptop · awg0', '192.168.60.5')
    assert seen['calls'][-1]['name'] == 'home'
    for change, text in (({'awg0': {'allowed': False}}, 'laptop does not send the packets'), ({'awg0': {'route': 'awg2'}}, 'leads to awg2'), ({'awg0': {'route': ''}}, 'no route'), ({'awg1': {'age': 900}}, 'home is offline'),
                         ({'awg1': {'enabled': False}}, 'home is disabled'), ({'awg0': {'firewall': 'drop'}}, 'the firewall refuses'), ({'awg0': {'firewall': 'unknown'}}, 'not everything could be checked'),
                         ({'awg0': {'forward': False}}, 'the firewall refuses')):
        seen['path'] = change
        assert text in route('laptop · awg0', 'home'), text
    assert 'Not found' in route('nosuch<b>', 'home') and 'nosuch<b>' not in route('nosuch<b>', 'home')


def test_who_reaches_whom(fleet):
    _, http, seen = fleet
    page = http.get('/servers?view=access').text
    assert page.count('awg2 is isolated') == 4 and page.count('both allow it') == 2 and 'denied in awg1' in page and 'not in the table: awg3' in page
    assert 'the rules differ' not in page
    seen['switches'] = {'awg1': {'private_access': 'differs'}}
    page = http.get('/servers?view=access').text
    assert 'denied, but the rules are not in place' in page and 'awg1: the rules differ from the settings' in page


def test_a_viewer_gets_the_map_without_the_rest(fleet):
    _, http, seen = fleet
    seen['admin'] = False
    page = http.get('/servers?view=map').text
    assert 'Partners' in page and 'view=access' not in page and 'route=1' not in page and 'wm-clash' not in page
    assert http.get('/servers?view=access').status_code == 403
    http.get('/servers?view=map&route=1&from=laptop&to=home')
    assert not seen['calls']


def rules_of(monkeypatch, mangle, filters):
    def run(args, **kw):
        if args[:1] == ['iptables']: return types.SimpleNamespace(returncode=0, stdout=mangle if 'mangle' in args else filters, stderr='')
        return types.SimpleNamespace(returncode=0, stdout=json.dumps([{'dst': '10.77.11.2', 'dev': 'awg1'}]), stderr='')
    monkeypatch.setattr(ctl.subprocess, 'run', run)
    monkeypatch.setattr(ctl.shutil, 'which', lambda name: None)


@pytest.mark.parametrize('above,new,reply', [
    ('', 'accept', 'accept'), ('-A FORWARD -i awg0 -o awg+ -j DROP', 'drop', 'drop'), ('-A FORWARD -i awg0 -o awg2 -j DROP', 'accept', 'accept'),
    ('-A FORWARD -i awg0 -o awg1 -m conntrack --ctstate NEW -j DROP', 'drop', 'accept'), ('-A FORWARD -i awg1 -o awg0 -j DROP', 'accept', 'accept'), ('-A FORWARD -i awg0 -p tcp -j DROP', 'unknown', 'unknown')])
def test_the_firewall_between_two_servers(monkeypatch, above, new, reply):
    mangle = ('-P FORWARD ACCEPT\n-A FORWARD -d 10.0.0.0/8 -i awg0 ! -o awg+ -m conntrack ! --ctstate DNAT --ctdir ORIGINAL -j DROP\n-A FORWARD -i awg0 -m conntrack --ctstate DNAT --ctdir ORIGINAL -j DROP\n'
              '-A FORWARD -i awg0 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n')
    monkeypatch.setattr(ctl, 'IFACE', 'awg0')
    rules_of(monkeypatch, mangle, '-P FORWARD ACCEPT\n' + (above + '\n' if above else ''))
    assert ctl.world_firewall([('awg1', '10.77.10.2', '10.77.11.2', s) for s in ('NEW', 'ESTABLISHED')]) == [new, reply]


def test_controller_answers_for_its_end(db, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ctl, 'IFACE', 'awg0')
    add(db, 'laptop', '10.77.10.2')
    p, = ctl.peer_rows(db)
    rules_of(monkeypatch, '-P FORWARD ACCEPT\n', '-P FORWARD ACCEPT\n')
    monkeypatch.setattr(ctl, 'live_stats', lambda: {p['public_key']: {'handshake': NOW-10}})
    monkeypatch.setattr(ctl, 'run', lambda *a, **k: f'{p["public_key"]}\t10.77.10.2/32\n')
    ask = dict(action='path', name='laptop', source='10.77.10.2', target='10.77.11.2', out='awg1')
    answer = ctl.world(db, ask)
    assert answer['running'] and answer['enabled'] and answer['age'] == 10 and answer['allowed'] and answer['owner'] and answer['route'] == 'awg1' and answer['firewall'] == 'accept'
    ctl.put_settings(db, dict(base_config(), mode='split'))
    assert ctl.world(db, ask)['allowed'] is False
    for bad in (dict(ask, source='10.77.10.9'), dict(ask, target='x'), dict(ask, out='eth0'), dict(ask, name='nosuch'), dict(ask, reply=1), {}, dict(action='access'), dict(action='access', others=[{'interface': 'x'}])):
        with pytest.raises(ValueError): ctl.world(db, bad)
    assert ctl.world(db, dict(action='access', others=[dict(interface='awg1', subnet='10.77.11.0/24')]))['reach'] == {'awg1': 'accept'}
