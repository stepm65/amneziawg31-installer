"""1.20.0: rules of the access switches, why an incident happened, what got worse, mass outages, sites."""
import base64
from contextlib import closing
import hashlib
import json
import random
import types

import pytest

from test_controller import ctl, base_config
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_password_guards import admin  # noqa: F401
from test_telegram_bot import FakeApi, bot_module
from test_workflows import ui  # noqa: F401
import panelkit

NOW = 1_800_000_000 // 3600 * 3600 + 1800
DAY = 86400


def add(con, name, ip, group='', checked=True):
    key = base64.b64encode(hashlib.sha256(name.encode()).digest()).decode()
    con.execute("INSERT INTO clients(name,ip,public_key,private_key,psk,created_at,group_name,monitor) VALUES(?,?,?,'p','s','2026',?,?)",
                (name, ip, key, group, json.dumps(dict(ctl.MON_DEFAULT, interval=300, inherit=True, host='', hosts=[])) if checked else '{}'))
    return ctl.diagnostic_key(next(p for p in ctl.peer_rows(con) if p['name'] == name))


def points(con, key, ip, value, days=20, step=300):
    """value(at) -> (delay in ms or None, loss %)"""
    con.execute('INSERT INTO link_series(peer,target) VALUES(?,?)', (key, ip))
    series = con.execute('SELECT id FROM link_series WHERE peer=? AND target=?', (key, ip)).fetchone()[0]
    rows = []
    for at in range(NOW-days*DAY, NOW, step):
        delay, loss = value(at)
        rows.append((series, at, step, None if delay is None else round(delay*100), None if delay is None else 200, 100 if delay is None else loss, 20))
    con.executemany('INSERT INTO link_points VALUES(?,?,?,?,?,?,?)', rows)


def incident(con, key, ip, start, finish, kind='down', **snapshot):
    snapshot = dict(dict(interval=60, count=3, handshake=start-60, threshold=0), **snapshot)
    return con.execute("INSERT INTO monitor_incidents(peer,target,kind,start,confirmed,finish,closed,snapshot) VALUES(?,?,?,?,?,?,?,?)",
                       (key, ip, kind, start, start+120, finish, 'restored' if finish else '', json.dumps(snapshot))).lastrowid


@pytest.fixture
def db(diagnostic_db, monkeypatch):  # noqa: F811
    con = diagnostic_db
    con.execute('DELETE FROM clients')
    monkeypatch.setattr(ctl._time, 'time', lambda: NOW)
    monkeypatch.setattr(ctl, 'logging_settings', lambda: dict(history=False))
    return con


def test_a_link_worse_than_at_the_same_hours_is_found(db):
    random.seed(1)
    evening = lambda at: at//3600%24 in (18, 19, 20, 21)
    a, b, c, d = (add(db, n, f'10.77.10.{i}') for i, n in enumerate(('phone', 'steady', 'slowevenings', 'fresh'), 2))
    points(db, a, '10.77.10.2', lambda t: (60+random.random()*5+(50 if evening(t) and t > NOW-2*DAY else 0), 0))
    points(db, b, '10.77.10.3', lambda t: (60+random.random()*5, 0))
    points(db, c, '10.77.10.4', lambda t: (60+(80 if evening(t) else 0), 0))        # as every evening: nothing new
    points(db, d, '10.77.10.5', lambda t: (60, 0), days=3)
    found = ctl.insight_worse(db, NOW)
    assert [x['name'] for x in found['clients']] == ['phone'] and (found['checked'], found['young']) == (3, 1)
    phone, = found['clients']
    assert phone['metric'] == 'delay' and set(phone['clock']) <= {18, 19, 20, 21} and NOW-2*DAY-3600 <= phone['since'] < NOW-DAY
    assert len(phone['spark']) == 28 and not phone['busy']
    case = ctl.insight_worse(db, NOW, 'phone')
    assert case['kind'] == 'rtt' and case['series'] and case['spans'] and case['facts']['others']['ok'] == 3
    # With an open incident the client is not listed twice.
    incident(db, a, '10.77.10.2', NOW-600, None, 'rtt')
    assert ctl.insight_worse(db, NOW)['clients'] == []


def test_reasons_of_an_incident(db):
    a, b = add(db, 'phone', '10.77.10.2'), add(db, 'other', '10.77.10.3')
    points(db, a, '10.77.10.2', lambda t: (None, 0) if 0 <= t-(NOW-7200) < 3000 else (60, 0))
    points(db, b, '10.77.10.3', lambda t: (30, 0))
    number = incident(db, a, '10.77.10.2', NOW-7200, NOW-4200)
    verdict = lambda n=number: ctl.insight_event(db, n, NOW)
    first = verdict()
    assert first['verdict'] == 'offline' and first['facts']['others'] == dict(total=1, ok=1, poor=0, down=0) and first['step'] == 300
    assert any(v is None for _, v, _ in first['series']) and 'address' not in first['facts']
    alive = incident(db, a, '10.77.10.2', NOW-7200, NOW-4200, handshake=NOW-6000)
    assert verdict(alive)['verdict'] == 'icmp'
    slow = incident(db, a, '10.77.10.2', NOW-3*3600, NOW-9000, 'rtt', threshold=200)
    for hour in range(NOW//3600-24*10, NOW//3600+1):
        db.execute('INSERT OR REPLACE INTO client_traffic(client,hour,rx,tx) VALUES(?,?,?,?)', ('phone', hour*3600, 0, 5*10**9 if hour == NOW//3600-3 else 10**8))
    assert verdict(slow)['verdict'] == 'busy' and verdict(slow)['limit'] == 200
    # The same hours were bad on most days: a schedule.
    db.execute('DELETE FROM link_points')
    db.execute('DELETE FROM link_series')
    points(db, a, '10.77.10.2', lambda t: (None, 0) if t//3600%24 == (NOW-7200)//3600%24 else (60, 0))
    assert verdict()['verdict'] == 'schedule' and verdict()['facts']['habit']['same'] == 7
    # Settings that restart the server explain it; the DNS of the clients' files does not.
    log = "INSERT INTO settings_log(at,actor,source,before,after,configs) VALUES(?,'x','panel',?,?,0)"
    db.execute(log, (NOW-7230, '{"dns": "1.1.1.1"}', '{"dns": "9.9.9.9"}'))
    assert verdict()['verdict'] == 'schedule'
    db.execute(log, (NOW-7220, '{"port": 1}', '{"port": 2}'))
    assert verdict()['verdict'] == 'settings'
    with pytest.raises(ValueError):
        ctl.insight_event(db, 999, NOW)


def test_a_device_behind_the_client(db):
    a = add(db, 'office', '10.77.10.2')
    db.execute('UPDATE clients SET monitor=?', (json.dumps(dict(ctl.MON_DEFAULT, interval=60, host='', hosts=[dict(ip=f'192.0.2.{i}', label='x', notify=True) for i in (9, 10)])),))
    points(db, a, '10.77.10.2', lambda t: (20, 0), days=1)
    points(db, a, '192.0.2.10', lambda t: (20, 0), days=1)
    number = incident(db, a, '192.0.2.9', NOW-3600, None)
    assert ctl.insight_event(db, number, NOW)['verdict'] == 'device'
    db.execute('UPDATE link_points SET avg=NULL WHERE series=(SELECT id FROM link_series WHERE target=?)', ('192.0.2.10',))
    incident(db, a, '10.77.10.2', NOW-3600, None)
    assert ctl.insight_event(db, number, NOW)['verdict'] == 'tunnel'


def test_mass_outages(db):
    keys = {n: add(db, n, f'10.77.10.{i}', g) for i, (n, g) in enumerate((('a', 'Office'), ('b', 'Office'), ('c', 'Home'), ('d', 'Home'), ('e', 'Staff')), 2)}
    ip = {n: f'10.77.10.{i}' for i, n in enumerate('abcde', 2)}
    def gone(names, start, finish=600, step=20):
        return [incident(db, keys[n], ip[n], start+i*step, start+finish) for i, n in enumerate(names)]
    server, group = gone('abcd', NOW-20000), gone('ab', NOW-40000)
    gone('ac', NOW-60000)                    # two of different groups: a coincidence
    gone('abc', NOW-80000, 5000, 400)        # far apart
    items = ctl.mass_incidents(db, NOW)
    assert [(m['id'], m['verdict'], len(m['clients'])) for m in items] == [(server[0], 'server', 4), (group[0], 'group', 2)]
    assert items[0]['rest'] == ['e'] and items[0]['spread'] == 60 and items[1]['group'] == 'Office'
    assert ctl.insight_event(db, server[2], NOW)['verdict'] == 'mass'


def test_exchange_of_the_sites(db):
    a, _ = add(db, 'office', '10.77.10.2'), add(db, 'store', '10.77.10.3')
    db.execute('INSERT INTO nx_pairs(id,body,state) VALUES(1,?,?)', (json.dumps(dict(label='A ↔ B', a='office', b='store', left='l', right='r', opts=dict(interval=300))), '{}'))
    db.execute('INSERT INTO nx_pairs(id,body,state) VALUES(2,?,?)', (json.dumps(dict(label='quiet', a='office', b='store', left='l', right='r', opts=dict(interval=300))), '{}'))
    incident(db, a, '10.77.10.2', NOW-9000, NOW-7200)
    for at in range(NOW-DAY, NOW, 300):
        lost, one = NOW-9000 <= at <= NOW-7200, NOW-40000 < at < NOW-38000
        quiet = NOW-60000 < at < NOW-50000
        status = 'empty' if lost or quiet else 'one' if one else 'both'
        flows = [[0, 0, 0], [0, 0, 0]] if status == 'empty' else [[5, 6000, 1], [0, 0, 0] if one else [4, 3000, 1]]
        db.execute('INSERT INTO nx_samples VALUES(1,?,?)', (at, json.dumps(dict(status=status, flows=flows))))
        db.execute('INSERT INTO nx_samples VALUES(2,?,?)', (at, json.dumps(dict(status='empty', flows=[[0, 0, 0], [0, 0, 0]]))))
    pair, quiet = ctl.insight_sites(db, 7, NOW, 0)['pairs']
    assert pair['one']['count'] == 1 and pair['lost']['count'] == 1 and pair['counts']['empty'] > 20
    assert pair['cause'][:2] in (['client', 'office'], ['silent', 'store']) and max(map(sum, pair['hours'])) > 0
    assert set(quiet['counts']) == {'empty'} and quiet['lost']['count'] == 0 and quiet['cause'] is None


def test_the_exchange_blames_only_what_belongs_to_the_pair(db):
    a, _ = add(db, 'office', '10.77.10.2'), add(db, 'store', '10.77.10.3')
    body = dict(label='nets', a='office', b='store', left='192.168.88.0/24', right='192.168.20.0/24', opts=dict(interval=900))
    db.execute('INSERT INTO nx_pairs(id,body,state) VALUES(1,?,?)', (json.dumps(body), '{}'))
    db.execute('INSERT INTO nx_pairs(id,body,state) VALUES(2,?,?)', (json.dumps(dict(body, left='192.168.89.0/24')), '{}'))
    incident(db, a, '192.168.88.10', NOW-9000, NOW-7200)
    for at in range(NOW-DAY, NOW, 300):                                              # measured every five minutes; now set to fifteen
        lost = NOW-9000 < at <= NOW-7200
        body = dict(status='empty' if lost else 'both', flows=[[0, 0, 0]]*2 if lost else [[5, 6000, 1]]*2)
        for pair in (1, 2): db.execute('INSERT INTO nx_samples VALUES(?,?,?)', (pair, at, json.dumps(body if at < NOW-20000 else dict(body, step=300))))
    mine, other = ctl.insight_sites(db, 7, NOW, 0)['pairs']
    assert mine['cause'] == ['host', 'office', '192.168.88.10'] and mine['lost']['count'] == 1
    assert 1800 <= mine['lost']['total'] <= 2400                                     # by its own interval, not by three times as much
    assert other['cause'] is None and other['lost']['count'] == 0 and other['counts']['empty'] >= 5
    steps = [s for _, _, s in ctl.nx_steps([(0, {}), (300, {}), (600, {}), (1500, {}), (2400, {}), (9000, {'step': 60})], 60)]
    assert steps == [300, 300, 300, 900, 900, 60]


def test_unreadable_rules_are_not_called_open(db, monkeypatch):
    ctl.put_settings(db, base_config())
    for code, text in ((4, ''), (0, ''), (3, '-P FORWARD ACCEPT\n')):
        monkeypatch.setattr(ctl.subprocess, 'run', lambda args, **kw: types.SimpleNamespace(returncode=code if '-S' in args else 0, stdout=text, stderr=''))
        live = ctl.access_live(db)
        assert live['policy'] == '' and live['switches']['client_to_client'] == 'unknown'


def test_operation_checks_its_input(db, monkeypatch):
    for data in ({}, {'view': 'sites', 'days': 8}, {'view': 'sites', 'days': 7, 'offset': 10**6}, {'view': 'event', 'id': '1'}, {'view': 'worse', 'name': '../x'}):
        monkeypatch.setattr(ctl, 'read_json', lambda: data)
        with pytest.raises(ValueError):
            ctl.insight(db, data)


def test_access_rules_close_published_ports_and_other_cards():
    cfg = dict(base_config(), host_access='off', private_access='off', client_to_client='on')
    rules = [(k, wanted, rule) for k, wanted, chain, table, rule in ctl.firewall_rules(cfg, ctl.parse_network(cfg['subnet']), []) if (chain, table) == ('FORWARD', 'mangle')]
    host = [r for k, w, r in rules if k == 'host_access' and w]
    private = [r for k, w, r in rules if k == 'private_access' and w]
    assert any('--ctstate DNAT' in r and r.endswith('DROP') for r in host)
    assert any('! -o awg+' in r and r.endswith('DROP') for r in private)
    text = ctl.server_config(dict(cfg, **{k: 1 for k in ('Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4')}, **{k: '5' for k in ('H1', 'H2', 'H3', 'H4')}), [])
    up, down = ([x.split(' -j ')[0].split('FORWARD')[1].lstrip(' 1') for x in text.splitlines() if x.startswith(k) and 'DNAT' in x] for k in ('PostUp = iptables -w -t mangle -I', 'PostDown'))
    assert up and set(up) <= set(down)


def test_access_live_compares_the_rules(db, monkeypatch):
    ctl.put_settings(db, dict(base_config(), host_access='off'))
    missing = set()
    def run(args, **kw):
        line = ' '.join(args)
        if args[0] == 'ip': return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if '-S' in args: return types.SimpleNamespace(returncode=0, stdout=f'-P FORWARD DROP\n-A FORWARD -i {ctl.IFACE} -o {ctl.IFACE} -j ACCEPT\n', stderr='')
        key = next(k for k, w, chain, _, rule in ctl.firewall_rules(ctl.get_settings(db), ctl.parse_network(base_config()['subnet']), []) if line.endswith(f'{chain} {rule}'))
        wanted = next(w for k, w, chain, _, rule in ctl.firewall_rules(ctl.get_settings(db), ctl.parse_network(base_config()['subnet']), []) if line.endswith(f'{chain} {rule}'))
        return types.SimpleNamespace(returncode=int(not wanted if key not in missing else wanted), stdout='', stderr='')
    monkeypatch.setattr(ctl.subprocess, 'run', run)
    live = ctl.access_live(db)
    assert live['running'] and live['policy'] == 'drop' and live['switches']['host_access'] == 'off' and 'differs' not in live['switches'].values()
    missing.add('host_access')
    assert ctl.access_live(db)['switches']['host_access'] == 'differs'


def test_settings_page_tells_and_puts_the_rules_back(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    calls, old = [], app.ctl
    live = dict(running=True, switches=dict(client_to_client='on', host_access='differs', private_access='on', mss_clamp='off'), reissue=2, policy='accept')
    def fake(op, data=None):
        if op == 'access-live': return live
        if op == 'access-apply':
            calls.append(data)
            return {'ok': True}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    client.cookies.set('awg31_lang', 'ru')
    page = client.get('/servers/awg0/settings?part=access').text
    assert '/servers/awg0/settings/rules' in page and '@@CSRF@@' not in page and page.count('conf-live') >= 3
    assert client.post('/servers/awg0/settings/rules', data={'csrf': 'bad'}).status_code == 403 and not calls
    assert client.post('/servers/awg0/settings/rules', data={'csrf': page.split('name="csrf" value="')[1].split('"')[0]}, follow_redirects=False).status_code == 303
    assert calls == [{'interface': 'awg0'}]
    live['switches']['host_access'] = 'on'
    assert 'settings/rules' not in client.get('/servers/awg0/settings?part=access').text


def test_pages(db, ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    random.seed(2)
    keys = {n: add(db, n, f'10.77.10.{i}', 'Office') for i, n in enumerate(('phone', 'router', 'laptop'), 2)}
    for i, (n, key) in enumerate(keys.items(), 2):
        points(db, key, f'10.77.10.{i}', lambda t: (60+(60 if n == 'phone' and t > NOW-DAY else 0), 0))
    mass = [incident(db, key, f'10.77.10.{i}', NOW-50000, NOW-49000) for i, key in enumerate(keys.values(), 2)]
    db.commit()
    old = app.ctl
    def fake(op, data=None):
        data = dict(data or {})
        data.pop('interface', None)
        if op == 'servers': return {'servers': [{'interface': 'awg0', 'subnet': '10.77.10.0/24', 'port': 1, 'clients': 3, 'running': True}]}
        if op == 'logs-text': return {'lines': []}
        if op == 'insight':
            try:
                with closing(ctl.get_conn()) as con: return ctl.insight(con, data)
            except ValueError as exc: raise RuntimeError(str(exc)) from exc
        if op == 'monitor-set':
            with closing(ctl.get_conn()) as con: return ctl.monitor_set(con, data)
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    for lang in ('ru', 'en'):
        client.cookies.set('awg31_lang', lang)
        worse = client.get('/monitor?view=worse')
        assert worse.status_code == 200 and 'name=phone' in worse.text and 'name=router' not in worse.text
        assert client.get('/monitor?view=worse&server=awg0&name=phone').status_code == 200
        assert client.get('/monitor?view=worse&server=awg0&name=router').status_code == 200
        page = client.get('/monitor?view=mass')
        assert page.status_code == 200 and panelkit.mass_verdict(dict(verdict='server', group=''), lang)[1] in page.text
        event = client.get(f'/monitor?view=analysis&server=awg0&name=phone&id={mass[0]}')
        assert event.status_code == 200 and 'in-verdict' in event.text and f'view=mass&amp;server=awg0&amp;id={mass[0]}' in event.text
        assert client.get('/monitor?view=exchange').status_code == 200
    assert client.get('/monitor?view=mass&server=awg0&id=999').status_code == 404
    assert client.get(f'/monitor?view=analysis&server=awg0&name=router&id={mass[0]}').status_code == 404
    assert client.get('/monitor?view=exchange&days=9').status_code == 400


class Controller:
    def __init__(self):
        self.entries, self.items, self.worse, self.asked = [], [], [], 0

    def __call__(self, op, data=None):
        if op == 'audit-list': return {'entries': self.entries}
        if op == 'insight':
            self.asked += 1
            return {'items': self.items} if data['view'] == 'mass' else {'clients': self.worse}
        raise AssertionError(op)


def test_bot_tells_a_mass_outage_once(tmp_path):
    api, controller, clock = FakeApi(), Controller(), [NOW]
    config = {'token': 'x', 'admins': {1}, 'viewers': set(), 'lang': 'ru', 'events': {}, 'monitor_options': {'link': True, 'url': 'https://vpn.example.org:8443'}}
    bot = bot_module.Bot(config, api=api, controller=controller, state_path=tmp_path / 'state.json', clock=lambda: clock[0])
    bot.state['audit_seen'] = '0'
    count = [0]
    def event(kind, *names):
        for name in names:
            count[0] += 1
            controller.entries.append(dict(timestamp=f'{count[0]:09}', event=kind, target='awg0/'+name, monitor=dict(
                name=name, ip='10.77.10.2', since=clock[0]-120, first=clock[0], at=clock[0], count=3, group='Office')))
    names = ['a', 'b', 'c', 'd']
    controller.items = [dict(id=7, start=NOW-120, finish=None, total=5, group='', verdict='server', clients=[dict(name=n, finish=None) for n in names])]
    event('mon_down', *names)
    bot.check_audit()
    text, = api.texts()
    assert 'Массовый сбой' in text and '4 из 5' in text and 'view=mass&amp;server=awg0&amp;id=7' in text
    event('mon_back', 'a', 'b', 'c')
    bot.check_audit()
    assert len(api.texts()) == 1
    event('mon_back', 'd')
    bot.check_audit()
    assert len(api.texts()) == 2 and 'Снова отвечают все: 4' in api.texts()[1]
    # Somebody stays away: named after ten minutes, and its own return comes as usual.
    controller.items = [dict(controller.items[0], id=8)]
    event('mon_down', *names)
    bot.check_audit()
    event('mon_back', 'a', 'b', 'c')
    bot.check_audit()
    clock[0] += 700
    bot.check_audit()
    assert len(api.texts()) == 4 and 'Ещё не отвечают: d' in api.texts()[3]
    event('mon_back', 'd')
    bot.check_audit()
    assert len(api.texts()) == 5
    # One client is one usual message, without asking the controller; the switch turns the whole thing off.
    asked = controller.asked
    event('mon_down', 'a')
    bot.check_audit()
    assert controller.asked == asked and len(api.texts()) == 6
    bot.config['monitor_options']['insight'] = dict(mass=False, worse=False)
    event('mon_down', 'b', 'c', 'd')
    bot.check_audit()
    assert len(api.texts()) == 9 and controller.asked == asked


def test_bot_tells_what_got_worse_once_a_day(tmp_path):
    api, controller, clock = FakeApi(), Controller(), [NOW]
    bot = bot_module.Bot({'token': 'x', 'admins': {1}, 'viewers': set(), 'lang': 'en', 'events': {}, 'monitor_options': {}}, api=api, controller=controller, state_path=tmp_path / 'state.json', clock=lambda: clock[0])
    controller.worse = [dict(name='phone', metric='delay', was=60.0, now=104.0)]
    servers = [{'interface': 'awg0'}]
    bot.check_worse(servers)
    assert not api.texts() and not controller.asked
    bot.config['monitor_options'] = {'insight': dict(mass=True, worse=True)}
    for _ in range(10):
        bot.check_worse(servers)
        clock[0] += 3000
    text, = api.texts()
    assert 'phone' in text and '60 → 104 ms' in text
    clock[0] += DAY
    bot.check_worse(servers)
    assert len(api.texts()) == 2


def test_preferences_of_the_bot(admin):  # noqa: F811
    base = dict(addr=False, lan=False, hs=True, others=True, recovery=True, link=False, url='')
    admin[0].validate_link_preferences(dict(base, insight=dict(mass=True, worse=False)))
    for bad in (dict(mass=True), dict(mass=1, worse=False), []):
        with pytest.raises(ValueError):
            admin[0].validate_link_preferences(dict(base, insight=bad))
