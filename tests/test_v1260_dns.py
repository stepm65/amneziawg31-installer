"""1.26: DNS of the clients: lists, who gets which, the redirect that never leaves anybody without DNS, the pages."""
import json
import re
import sqlite3
import subprocess
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
import awg31dns as dns  # noqa: E402
from test_workflows import token, ui  # noqa: F401,E402
from websource import whole  # noqa: E402


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv('AWG31_ROOT', str(tmp_path))
    monkeypatch.setattr(dns, 'RUN', tmp_path / 'run')
    monkeypatch.setattr(dns, 'UNBOUND_DIR', tmp_path / 'conf')
    path = tmp_path / 'state.sqlite3'
    with sqlite3.connect(path) as con:
        con.execute('CREATE TABLE config (key TEXT, value TEXT)')
        con.executemany('INSERT INTO config VALUES (?,?)', dict(subnet='10.9.0.0/24', server_ip='10.9.0.1', dns='1.1.1.1', mode='full').items())
        con.execute("CREATE TABLE clients (name TEXT, ip TEXT, enabled INT, routed_subnets TEXT, dns_mode TEXT)")
        con.executemany('INSERT INTO clients VALUES (?,?,1,?,?)', [('phone', '10.9.0.2', '', ''), ('router', '10.9.0.3', '192.168.50.0/24', 'strong'), ('guest', '10.9.0.4', '', 'off')])
    return types.SimpleNamespace(path=tmp_path, manager=types.SimpleNamespace(interfaces=lambda: ['awg0'], db_path=lambda _: path), said=[],
                                 admin=types.SimpleNamespace(audit=lambda entry: home_said.append(entry)))


home_said = []


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    home_said.clear()
    monkeypatch.setattr(dns, 'service', lambda *a: home_said.append(a) or types.SimpleNamespace(returncode=0, stderr=''))


def test_lists_of_every_usual_form_are_read():
    text = '''# comment
! AdBlock
[Adblock Plus 2.0]
ads.example
*.wild.example
0.0.0.0 hosts-one.example hosts-two.example # note
127.0.0.1\tlocalhost
::1 ip6-localhost
||block.example^
||some.example^$third-party
||path.example/banner
@@||allowed.example^
address=/dnsmasq.example/0.0.0.0
rpz.example CNAME .
реклама.рф
http://not.a.domain/x
Upper.Example.
1.2.3.4
'''
    assert dns.parse_list(text) == {'ads.example', 'wild.example', 'hosts-one.example', 'hosts-two.example', 'block.example', 'dnsmasq.example', 'rpz.example', 'upper.example', 'реклама.рф'.encode('idna').decode()}
    for empty in ('', '<html><body>404</body></html>', '# nothing'):
        with pytest.raises(ValueError, match='ни одного'): dns.parse_list(empty)
    assert dns.clean_domain('https://Ads.Example.com/x?y') == 'ads.example.com' and dns.clean_domain('*.a.example') == 'a.example'
    for wrong in ('', 'localhost', '10.0.0.1', 'a b.example"', 'x.example"\nserver:'):
        with pytest.raises(ValueError): dns.clean_domain(wrong)


def test_a_bad_download_never_replaces_the_list_in_use(home, monkeypatch):
    many = {f'a{i}.example' for i in range(3000)}
    dns.store_list('light', many)
    before = (home.path / 'dns/light.txt').read_text()
    assert dns.fetch_list('light', opener=lambda url: 'one.example\n')                      # suddenly almost empty
    assert dns.fetch_list('light', opener=lambda url: '<html>')
    def broken(url): raise OSError('timed out')
    assert dns.fetch_list('light', opener=broken) == 'timed out'
    assert (home.path / 'dns/light.txt').read_text() == before and dns.notes()['light']['count'] == 3000 and dns.notes()['light']['error'] == 'timed out'
    asked = []
    assert dns.fetch_list('light', opener=lambda url: asked.append(url) or ('' if 'githubusercontent' in url else '\n'.join(many | {'new.example'}))) == ''
    assert len(asked) == 2 and 'jsdelivr' in asked[1] and dns.notes()['light']['count'] == 3001 and 'error' not in dns.notes()['light']
    for url in ('http://a.example/x', 'https://u:p@a.example/x', 'file:///etc/passwd', 'https://a.example:8443/x', 'https://a.example/x y'):
        with pytest.raises(ValueError): dns.valid_url(url)
    monkeypatch.setattr(dns.socket, 'getaddrinfo', lambda *a, **k: [(2, 1, 6, '', ('169.254.169.254', 443))])
    with pytest.raises(ValueError, match='частной'): dns.download('https://a.example/list.txt')


def config(home, **settings):
    dns.save({'servers': {'awg0': {'on': True, 'level': 'light', 'threats': True}}, 'upstream': 'cloudflare', 'rules': {'allow': [], 'block': []}, 'lists': [], **settings})
    wanted = dns.plan(home.manager)
    return wanted, dns.zones(wanted)


def test_every_client_gets_the_lists_chosen_for_it(home):
    dns.store_list('light', {'ads.example', 'both.example'}); dns.store_list('pro', {'both.example', 'more.example', 'deep.ads.example'}); dns.store_list('threats', {'evil.example'})
    dns.store_list('own-00000001', {'mine.example'})
    own = [{'id': 'own-00000001', 'name': 'Mine', 'url': '', 'on': True}, {'id': 'own-00000002', 'name': 'Off', 'url': '', 'on': False}]
    wanted, found = config(home, lists=own, rules={'allow': ['ok.ads.example', 'evil.example'], 'block': ['banned.example']})
    assert found == {'ads.example': 1, 'both.example': 3, 'more.example': 2, 'mine.example': 8, 'banned.example': 8, 'deep.ads.example': 2}
    assert wanted['lists'] == ['light', 'pro', 'threats'] and [x['id'] for x in wanted['own']] == ['own-00000001']
    text = dns.unbound_config(wanted, found, 5335)
    tags = dict(re.findall(r'access-control-tag: (\S+) "([^"]*)"', text))
    assert tags == {'10.9.0.0/24': 'light threats own', '10.9.0.3/32': 'light pro threats own', '192.168.50.0/24': 'light pro threats own'}      # the guest: none
    assert 'access-control: 10.9.0.4/32 allow' in text and 'access-control: 192.168.50.0/24 allow' in text and 'access-control: 0.0.0.0/0 refuse' in text
    assert re.findall(r'interface: (\S+)', text) == ['10.9.0.1@5335']                          # never the address of the server on the internet
    assert 'local-zone: "ok.ads.example." always_transparent' in text and '"evil.example."' not in text
    assert 'forward-tls-upstream: yes' in text and '1.1.1.1@853#cloudflare-dns.com' in text
    wanted['upstream'] = 'clients'
    text = dns.unbound_config(wanted, found, 5335)
    assert 'forward-tls-upstream' not in text and 'forward-addr: 1.1.1.1\n' in text


def test_nobody_uses_it_and_wrong_settings(home):
    assert dns.plan(home.manager) is None
    (home.path / 'dns.json').write_text(json.dumps({'servers': {'awg0': {'on': 'yes', 'level': 'x'}, '../x': {'on': True}}, 'upstream': 'evil', 'rules': {'allow': ['a"b.example', 5], 'block': 'x'},
                                                    'lists': [{'id': '../../etc/passwd', 'url': ''}, {'id': 'own-00000001', 'url': 'http://x.example'}]}))
    data = dns.load()
    assert data == {'servers': {'awg0': {'on': False, 'level': 'light', 'threats': True, 'strict': False}}, 'upstream': '', 'rules': {'allow': [], 'block': []}, 'lists': [], 'stats': {'hours': 48, 'names': True}}


def test_operations_of_the_panel(home, monkeypatch):
    monkeypatch.setattr(dns.shutil, 'which', lambda name: None)
    run = lambda op, **data: dns.operation(op, home.manager, {'interface': 'awg0', **data}, home.admin)
    first = run('dns-status')
    assert first['on'] is False and first['state'] == {'phase': 'off'} and first['upstream'] == 'cloudflare' and first['installed'] is False
    run('dns-set', on=True)
    assert ('enable', '--now') in home_said and dns.load()['upstream'] == 'cloudflare' and run('dns-status')['state'] == {'phase': 'stopped'}
    run('dns-set', level='pro', threats=False)
    assert dns.load()['servers']['awg0'] == {'on': True, 'level': 'pro', 'threats': False, 'strict': False}
    assert run('dns-rule', kind='allow', domains='https://A.example/ b.example')['domains'] == ['a.example', 'b.example']
    run('dns-rule', kind='block', domains='a.example')
    assert dns.load()['rules'] == {'allow': ['b.example'], 'block': ['a.example']}
    run('dns-rule', kind='forget', domains='a.example b.example')
    assert dns.load()['rules'] == {'allow': [], 'block': []}
    # Several lists at once, by links and as files.
    run('dns-list', action='add', urls='https://a.example/one.txt\nhttps://b.example/two.txt')
    run('dns-list', action='add', files=[{'name': 'x.txt', 'text': 'x.example'}, {'name': 'y.txt', 'text': '0.0.0.0 y.example'}])
    own = dns.load()['lists']
    assert [x['name'] for x in own] == ['one.txt (a.example)', 'two.txt (b.example)', 'x.txt', 'y.txt'] and dns.notes()[own[3]['id']]['count'] == 1
    with pytest.raises(ValueError, match='уже есть'): run('dns-list', action='add', urls='https://a.example/one.txt')
    with pytest.raises(ValueError, match='не больше 10'): run('dns-list', action='add', urls='\n'.join(f'https://c.example/{i}' for i in range(7)))
    with pytest.raises(ValueError, match='ни одного'): run('dns-list', action='add', files=[{'name': 'z', 'text': 'nothing here'}])
    run('dns-list', action='off', id=own[0]['id']); run('dns-list', action='delete', id=own[3]['id'])
    assert [x['on'] for x in dns.load()['lists']] == [False, True, True] and not (home.path / f'dns/{own[3]["id"]}.txt').exists()
    run('dns-list', action='refresh', id=own[1]['id'])
    assert dns.notes()[own[1]['id']]['asked'] == 1
    for wrong in (dict(on='yes'), dict(level='all'), dict(upstream='8.8.8.8'), dict(strict='yes')):
        with pytest.raises(ValueError): run('dns-set', **wrong)
    run('dns-set', on=False)
    assert home_said[-2] == ('disable', '--now') and home_said[-1]['event'] == 'dns_changed'


def test_the_day_in_numbers(home):
    now = 1_800_000_000
    clients = [{'name': 'phone', 'ip': '10.9.0.2', 'nets': [], 'key': 'P'}, {'name': 'router', 'ip': '10.9.0.3', 'nets': ['192.168.50.0/24'], 'key': 'R'}]
    dns.flush({('awg0', 'P', 'ads.example'): 5, ('awg0', 'R', 'ads.example'): 2, ('awg0', 'R', 'evil.example'): 4}, {'awg0': 100}, now)
    dns.flush({('awg0', 'P', 'ads.example'): 1}, {'awg0': 10}, now + 3600)
    dns.flush({('awg0', 'P', 'old.example'): 9}, {}, now - 30 * 3600)
    found = dns.day_stats('awg0', clients, now=now + 3600)
    assert found['asked'] == 110 and found['blocked'] == 12 and found['by_client'] == {'phone': 6, 'router': 6}
    assert found['top'] == [{'domain': 'ads.example', 'n': 8, 'clients': ['phone', 'router']}, {'domain': 'evil.example', 'n': 4, 'clients': ['router']}]
    assert dns.day_stats('awg0', clients, 'router', now=now + 3600)['top'][0] == {'domain': 'evil.example', 'n': 4, 'clients': ['router']}
    # 1.26.2: the address went to another client, the phone got a new name, the router was deleted.
    moved = [{'name': 'tablet', 'ip': '10.9.0.2', 'nets': [], 'key': 'T'}, {'name': 'mobile', 'ip': '10.9.0.9', 'nets': [], 'key': 'P'}]
    found = dns.day_stats('awg0', moved, now=now + 3600)
    assert found['by_client'] == {'mobile': 6} and found['blocked'] == 12 and found['top'][0]['clients'] == ['mobile'] and found['top'][1]['clients'] == []
    assert dns.day_stats('awg0', moved, 'tablet', now=now + 3600)['top'] == []
    dns.flush({('awg0', 'P', 'x.example'): 1}, {}, now + 60 * 3600)
    with sqlite3.connect(home.path / 'dns/stats.sqlite3') as con: assert con.execute('SELECT DISTINCT domain FROM stops').fetchall() == [('x.example',)]


def test_numbers_wait_for_a_busy_database(home, monkeypatch):
    # SQLite 3.34 of Rocky Linux 9 wants the columns of a conflict named.
    assert not re.search(r'ON CONFLICT +DO', (ROOT / 'src/awg31dns.py').read_text(encoding='utf-8'))
    service, real = dns.Service(home.manager, home.admin), dns.flush
    service.hits = {('awg0', '10.9.0.2', 'ads.example'): 2, 'awg0': 7}
    def busy(*a): raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(dns, 'flush', busy)
    with pytest.raises(sqlite3.OperationalError): service.save_stats()
    monkeypatch.setattr(dns, 'flush', real); service.save_stats()
    assert service.hits == {} and dns.day_stats('awg0', [])['asked'] == 7 and dns.day_stats('awg0', [])['blocked'] == 2


def test_only_what_was_stopped_is_written_down(home):
    service = dns.Service(home.manager, home.admin)
    lines = ['[1] unbound[1:0] info: ads.example. always_nxdomain 10.9.0.2@4242 x.ads.example. A IN\n', f'[1] unbound[1:0] info: {dns.CANARY}. always_nxdomain 10.9.0.2@1 {dns.CANARY}. A IN\n',
             '[1] unbound[1:0] info: ads.example. always_nxdomain 192.168.50.9@1 ads.example. AAAA IN\n', '[1] unbound[1:0] info: ads.example. always_nxdomain 8.8.8.8@1 ads.example. A IN\n',
             '[1] unbound[1:0] info: server stats for thread 0: 42 queries, 3 answers from cache\n', '[1] unbound[1:0] error: can\'t bind socket: Address already in use\n']
    facts = dns.server_facts(home.manager, 'awg0')
    service.listen(FakeStream(lines), {'awg0': facts})
    first, behind = (dns.owner_of(facts['clients'], ip) for ip in ('10.9.0.2', '192.168.50.9'))
    assert first and behind and first != behind and service.hits == {('awg0', first, 'ads.example'): 1, ('awg0', behind, 'ads.example'): 1}
    assert service.queries == 42 and 'in use' in service.last_error


class FakeStream(list):
    def close(self): pass


@pytest.fixture
def running(home, monkeypatch):
    """The service with Unbound, the rules and the clock replaced."""
    dns.store_list('light', {'ads.example'}); dns.store_list('pro', {'ads.example'}); dns.store_list('threats', {'evil.example'})
    monkeypatch.setattr(dns, 'fetch_list', lambda *a, **k: 'no network in tests')
    dns.save({'servers': {'awg0': {'on': True, 'level': 'light', 'threats': True}}, 'upstream': 'cloudflare', 'rules': {'allow': [], 'block': []}, 'lists': []})
    world = types.SimpleNamespace(clock=1000.0, code=3, alive=True, starts=0, fail=False, rules=[], free=2000, asked={}, home=home)
    monkeypatch.setattr(dns.time, 'monotonic', lambda: world.clock)
    monkeypatch.setattr(dns.shutil, 'which', lambda name: '/usr/sbin/' + name)
    monkeypatch.setattr(dns, 'ask', lambda server, name, port, **k: 0 if name == dns.PROBE else world.code)
    monkeypatch.setattr(dns, 'redirect_on', lambda servers, port, others: world.rules.append('on'))
    monkeypatch.setattr(dns, 'forget', lambda servers, turned: 0)
    monkeypatch.setattr(dns, 'redirect_off', lambda keep=(): world.rules.append('off' + (' but ' + ','.join(sorted(keep)) if keep else '')))
    monkeypatch.setattr(dns, 'redirected', lambda servers: True)
    monkeypatch.setattr(dns, 'asked_counts', lambda: dict(world.asked))
    monkeypatch.setattr(dns, 'memory_free', lambda: world.free)
    service = dns.Service(home.manager, home.admin)
    def run(servers, count, made):
        world.starts += 1
        if world.fail: service.child = None; service.last_error = 'fatal: bad'; return False
        service.child = types.SimpleNamespace(pid=0, poll=lambda: None if world.alive else 1, returncode=1, terminate=lambda: None, wait=lambda t=0: 0)
        service.servers, service.made, service.count, service.up_failed, service.probes, service.queries = servers, made, count, 0, 0, None
        world.alive = True
        return True
    monkeypatch.setattr(service, 'run', run)
    def step(seconds=3):
        world.clock += seconds; service.step()
        return service.phase, service.detail, service.directed
    world.service, world.step = service, step
    return world


def test_requests_are_redirected_only_while_there_is_an_answer(running):
    assert running.step() == ('run', '', True) and running.rules == ['on'] and running.starts == 1
    assert running.step() == ('run', '', True) and running.starts == 1                       # nothing changed: nothing restarts
    running.alive = False                                                                    # Unbound died
    running.step()
    assert running.rules[:3] == ['on', 'off', 'on'] and running.starts == 2                  # off first, then the new one
    running.code = None                                                                      # the DNS behind it is gone
    states = [running.step(20) for _ in range(4)]
    assert states[1][2] is True and states[-1] == ('error', 'upstream', False) and running.rules[-1] == 'off'
    assert [x['event'] for x in home_said if isinstance(x, dict)] == ['dns_failed']
    running.code = 0
    assert running.step(20) == ('run', '', True)
    assert [x['event'] for x in home_said if isinstance(x, dict)] == ['dns_failed', 'dns_back']


def test_a_changed_setting_replaces_unbound_and_a_failure_keeps_the_former_one(running, monkeypatch):
    running.step()
    data = dns.load(); data['rules']['block'] = ['banned.example']; dns.save(data)
    assert running.step()[0] == 'run' and running.starts == 2 and running.service.count == 3
    running.free = 1                                                                         # no room for the longer list
    data['servers']['awg0']['level'] = 'pro'; dns.store_list('pro', {f'p{i}.example' for i in range(50000)}); dns.save(data)
    phase, detail, directed = running.step()
    assert phase == 'run' and detail.startswith('memory:') and directed and running.starts == 2
    data['servers']['awg0']['on'] = False; dns.save(data)
    assert running.step() == ('off', '', False) and running.rules[-1] == 'off'


def test_unbound_that_does_not_start_leaves_the_usual_dns(running):
    running.fail = True
    assert running.step() == ('error', 'start', False) and 'on' not in running.rules
    running.step(); assert running.starts == 1                                               # not again at once
    running.fail = False
    assert running.step(20) == ('run', '', True)


def test_a_firewall_in_between_is_noticed(running):
    running.step()
    for n in (20, 40, 60):
        running.asked = {'awg0': n}; running.service.queries = 0
        state = running.step(5)
    assert state == ('error', 'firewall', False) and running.rules[-1] == 'off'
    assert running.step(60)[1] == 'firewall' and running.step(1800) == ('run', '', True)


def strict(on):
    data = dns.load(); data['servers']['awg0']['strict'] = on; dns.save(data)


def test_strict_mode_keeps_the_requests_when_the_filter_fails(running):
    strict(True)
    running.fail = True                                                                      # it never worked here: nobody is cut off
    assert running.step() == ('error', 'start', False) and 'on' not in running.rules and [x['event'] for x in home_said if isinstance(x, dict)] == ['dns_failed_strict']
    running.fail = False; running.step(20); home_said.clear(); running.rules.clear()
    (dns.UNBOUND_DIR / 'awg31.conf').write_text('worked')
    running.code = None                                                                      # the DNS behind it is gone
    for _ in range(4): running.step(20)
    assert running.service.detail == 'upstream' and running.rules == ['off but awg0'] and running.service.ruled == {'awg0'}
    assert dns.read_json(dns.RUN / 'status.json', {})['held'] == ['awg0']
    assert [(x['event'], x['target']) for x in home_said if isinstance(x, dict)] == [('dns_failed_strict', 'awg0: upstream')]
    strict(False); running.step(20)                                                          # turned off while it is broken: free at once
    assert running.rules == ['off but awg0', 'off'] and not running.service.ruled
    strict(True); running.step(3)
    assert running.rules[-1] == 'on' and not running.service.directed and running.service.ruled == {'awg0'}
    running.code = 0
    assert running.step(20) == ('run', '', True) and running.starts == 2                     # the switch itself restarts nothing
    before = len(running.rules); strict(False); running.step(3)
    assert running.rules[before:] == ['off', 'on'] and running.starts == 2
    data = dns.load(); data['servers']['awg0'].update(on=False, strict=True); dns.save(data); running.step()
    assert running.rules[-1] == 'off' and dns.strict_servers() == set()


def test_after_a_restart_strict_mode_comes_before_unbound(running):
    strict(True); (dns.UNBOUND_DIR).mkdir(parents=True); (dns.UNBOUND_DIR / 'awg31.conf').write_text('worked')
    running.fail = True
    assert running.step() == ('error', 'start', False) and running.rules == ['on'] and dns.strict_servers() == {'awg0'}


def restored(args, more):
    """What was asked of iptables, one rule a line; iptables-restore gets a table in one step (1.27.1)."""
    if args[0] != 'iptables-restore': return [' '.join(args[3:]) if args[0] == 'iptables' else ' '.join(args)]
    first, *lines = more['input'].splitlines()
    assert args[1:] == ['-w', '5', '--noflush'] and lines.pop() == 'COMMIT' and first[0] == '*'
    return [f'-t {first[1:]} {x}' for x in lines]


def test_the_rules_of_strict_mode(monkeypatch):
    done, listed = [], {'nat': '-N AWG31-DNS-awg0\n-N AWG31-DNS-awg0-TLS\n-N AWG31-DNS-awg1\n-A PREROUTING -i awg0 -p udp -m udp --dport 53 -m comment --comment awg31-dns -j AWG31-DNS-awg0\n'
                        '-A PREROUTING -i awg1 -p udp -m udp --dport 53 -m comment --comment awg31-dns -j AWG31-DNS-awg1\n',
                        'filter': '-A INPUT -d 10.9.0.1/32 -i awg0 -p udp -m udp --dport 5335 -m comment --comment awg31-dns -j ACCEPT\n', 'mangle': ''}
    def run(args, **k):
        done.extend(restored(args, k))
        return subprocess.CompletedProcess(args, 0, listed.get(args[4], '') if '-S' in args else '', '')
    monkeypatch.setattr(dns.subprocess, 'run', run); monkeypatch.setattr(dns.shutil, 'which', lambda name: None)
    dns.redirect_off({'awg0'})
    assert [x for x in done if ' -D ' in x or ' -X ' in x] == ['-t nat -D PREROUTING -i awg1 -p udp -m udp --dport 53 -m comment --comment awg31-dns -j AWG31-DNS-awg1', '-t nat -X AWG31-DNS-awg1']
    done.clear()
    server = {'server_ip': '10.9.0.1', 'dns': ['1.1.1.1'], 'strict': True, 'clients': [{'ip': '10.9.0.4', 'nets': [], 'mode': 'off'}]}
    dns.redirect_on({'awg0': server}, 5453)
    assert '-t filter -D INPUT -d 10.9.0.1/32 -i awg0 -p udp -m udp --dport 5335 -m comment --comment awg31-dns -j ACCEPT' in done      # the port of the former Unbound
    inside = [x.split('TLS ')[1] for x in done if x.startswith('-t nat -A AWG31-DNS-awg0-TLS')]
    assert inside[0] == '-s 10.9.0.4/32 -j RETURN' and inside[-2:] == ['-p udp -j DNAT --to-destination 10.9.0.1:9', '-p tcp -j DNAT --to-destination 10.9.0.1:9']
    assert any('INPUT 1 -i awg0 -d 10.9.0.1/32 -p tcp -m tcp --dport 9' in x and x.endswith('REJECT --reject-with tcp-reset') for x in done)
    assert any('PREROUTING 1 -i awg0 -p tcp -m tcp --dport 853' in x for x in done) and done[-1].startswith('-t nat -I PREROUTING 1 -i awg0 -p udp -m udp --dport 53 ')
    monkeypatch.setattr(dns, 'tables', lambda *a, **k: types.SimpleNamespace(stdout='  7 420 ACCEPT udp -- awg0 * 0.0.0.0/0 10.9.0.1 udp dpt:5335 /* awg31-dns */\n  3 1 ACCEPT udp -- awg0 * 0.0.0.0/0 10.9.0.1 udp dpt:9 /* awg31-dns */\n'))
    assert dns.asked_counts() == {'awg0': 7}


def test_a_package_that_cannot_be_installed_says_why(monkeypatch):
    said = {'text': 'E: Unable to locate package unbound', 'there': None}
    monkeypatch.setattr(dns.shutil, 'which', lambda name: said['there'])
    def run(args, **k):
        assert '--pipe' not in args                                                          # refused by SELinux on Rocky Linux
        return subprocess.CompletedProcess(args, 100, said['text'] if args[0] == 'journalctl' else '', '')
    monkeypatch.setattr(dns.subprocess, 'run', run)
    assert dns.install_package() == 'universe'
    said['text'] = 'Could not get lock'
    assert dns.install_package() == 'Could not get lock'
    said['there'] = '/usr/sbin/unbound'
    assert dns.install_package() == ''


def test_the_rules_are_put_in_and_taken_away(monkeypatch):
    done = []
    answer = {'nat': '-N AWG31-DNS-awg0\n-A PREROUTING -i awg0 -p udp -m udp --dport 53 -m comment --comment awg31-dns -j AWG31-DNS-awg0\n-A PREROUTING -j DOCKER\n-A AWG31-DNS-awg0 -j DNAT --to-destination 10.9.0.1\n',
              'filter': '-A INPUT -d 10.9.0.1/32 -i awg0 -p udp -m udp --dport 53 -m comment --comment "awg31-dns" -j ACCEPT\n-A INPUT -i awg0 -j DROP\n', 'mangle': ''}
    def run(args, **k):
        done.extend(restored(args, k))
        table = args[4] if '-S' in args else ''
        return subprocess.CompletedProcess(args, 0, answer.get(table, ''), '')
    monkeypatch.setattr(dns.subprocess, 'run', run); monkeypatch.setattr(dns.shutil, 'which', lambda name: None)
    dns.redirect_off()
    removed = [x for x in done if ' -D ' in x or ' -X ' in x]
    assert removed == ['-t nat -D PREROUTING -i awg0 -p udp -m udp --dport 53 -m comment --comment awg31-dns -j AWG31-DNS-awg0', '-t nat -X AWG31-DNS-awg0',
                       '-t filter -D INPUT -d 10.9.0.1/32 -i awg0 -p udp -m udp --dport 53 -m comment --comment awg31-dns -j ACCEPT']
    done.clear()
    dns.redirect_on({'awg0': {'server_ip': '10.9.0.1', 'dns': ['192.168.1.1', '1.1.1.1'], 'clients': []}}, 5453)
    # The router of the clients' files is asked through us; other private DNS servers (of a site) are left alone.
    inside = [x for x in done if x.startswith('-t nat -A AWG31-DNS-awg0')]
    assert [x.split('awg0 ')[1] for x in inside if '-p udp' in x] == [f'{where}-p udp -j DNAT --to-destination 10.9.0.1:5453' for where in ('-d 10.9.0.1/32 ', '-d 192.168.1.1/32 ', '')]
    assert inside[-1].endswith('awg0 -p tcp -j DNAT --to-destination 10.9.0.1:5453') and any('INPUT 1 -i awg0 -d 10.9.0.1/32 -p udp -m udp --dport 5453' in x for x in done)
    assert sum('-j RETURN' in x for x in inside) == 4 and done[-1].startswith('-t nat -I PREROUTING 1 -i awg0 -p udp')      # the redirect is the last thing


def answer(on=True, **more):
    lists = [dict(id=k, name=k, builtin=True, on=True, url='', count=n, at=1_798_000_000) for k, n in (('light', 104016), ('pro', 241487), ('threats', 124728))]
    lists += [dict(id='own-00000001', name='<Mine>', builtin=False, on=True, url='https://a.example/list.txt', count=12, at=1_798_000_000, error='timed out'), dict(id='own-00000002', name='file.txt', builtin=False, on=False, url='')]
    return dict(on=on, level='light', threats=True, upstream='cloudflare', rules=dict(allow=['ok.example'], block=[]), lists=lists, state=dict(phase='run', detail=''), client_dns=['1.1.1.1'], server_ip='10.77.10.1',
                mode='full', dns=['1.1.1.1'], others=[], clients=[dict(name='alpha', mode='', enabled=True)], installed=True, free=900, limits=dict(own=10, rules=500), asked=1000, blocked=140,
                by_client={'alpha': 140}, top=[dict(domain='ads.example', n=140, clients=['alpha']), dict(domain='ok.example', n=1, clients=['alpha'])], **more)


@pytest.fixture
def panel(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    old, sent, state = app.ctl, [], answer()
    def fake(op, data=None):
        if op in ('dns-set', 'dns-rule', 'dns-list', 'client-dns'): sent.append((op, {k: v for k, v in data.items() if k != 'interface'})); return {'ok': True, 'domains': ['ads.example']}
        if op == 'dns-status': return dict(state, **({'client': dict(name=data['client'], mode='')} if data.get('client') else {}))
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    client.cookies.set('awg31_lang', 'en')
    return types.SimpleNamespace(app=app, http=client, sent=sent, state=state)


def test_the_pages_of_a_server(panel):
    get = lambda part='': panel.http.get('/servers/awg0/dns' + (f'?part={part}' if part else '')).text  # noqa: E731
    page = get()
    assert re.search(r'aria-current="?page"?>DNS</a>', page) and '14 %' in page and '>1,000<' in page and 'style=' not in page
    assert page.count('name="domains" value="ads.example"') == 1 and 'name="domains" value="ok.example"' not in page      # allowed already: no button
    lists = get('lists')
    assert '&lt;Mine&gt;' in lists and '<Mine>' not in lists and 'Not downloaded: timed out' in lists and '104,016 addresses' in get('level')
    assert 'ok.example' in get('rules') and '/clients/alpha?tab=dns' in get('clients') and 'cloudflare' in get('upstream') and panel.http.get('/servers/awg0/dns?part=x').status_code == 404
    panel.state['state'] = dict(phase='error', detail='memory:300:120')
    page = get()
    assert 'need about 300 MB, 120 MB are free' in page and 'The clients are online' in page and 'data-dns-wait' not in page
    panel.state['state'] = dict(phase='download', detail='')
    assert 'data-dns-wait' in get()
    panel.state.update(on=False, asked=0, blocked=0, top=[])
    page = get()
    assert 'Ads inside YouTube' in page and 'data-dns-wait' not in page
    panel.state.update(on=True, mode='split')
    assert 'Set “Client DNS” to 10.77.10.1' in get()
    assert panel.http.get('/servers/awg9/dns').status_code == 404


def test_what_the_forms_send(panel):
    http, sent = panel.http, panel.sent
    csrf = token(http.get('/servers/awg0/dns'))
    post = lambda url, **data: http.post(url, data={'csrf': csrf, **data}, follow_redirects=False)
    root = '/servers/awg0/dns/'
    assert post(root + 'set', on='1').headers['location'] == '/servers/awg0/dns' and 'The protection is on.' in http.get('/servers/awg0/dns').text
    post(root + 'set', level_present='1', level='pro'); post(root + 'set', upstream='quad9')
    assert post(root + 'rule', kind='allow', domains='ads.example', client='alpha').headers['location'].endswith('/clients/alpha?tab=dns')
    post(root + 'rule', kind='forget', domains='ok.example', part='rules')
    post(root + 'list', action='add', urls='https://a.example/1\nhttps://a.example/2'); post(root + 'list', action='delete', id='own-00000001')
    reply = http.post('/maintenance/import', data={'csrf': csrf, 'dns_lists': 'awg0'}, files=[('files', ('a.txt', b'a.example')), ('files', ('b.txt', b'b.example'))], follow_redirects=False)
    assert reply.headers['location'] == '/servers/awg0/dns?part=lists'
    assert post('/servers/awg0/clients/alpha/dns', mode='strong').headers['location'].endswith('/clients/alpha?tab=dns')
    assert sent == [('dns-set', {'on': True}), ('dns-set', {'level': 'pro', 'threats': False}), ('dns-set', {'upstream': 'quad9'}), ('dns-rule', {'kind': 'allow', 'domains': 'ads.example'}),
                    ('dns-rule', {'kind': 'forget', 'domains': 'ok.example'}), ('dns-list', {'action': 'add', 'urls': 'https://a.example/1\nhttps://a.example/2'}), ('dns-list', {'action': 'delete', 'id': 'own-00000001'}),
                    ('dns-list', {'action': 'add', 'files': [{'name': 'a.txt', 'text': 'a.example'}, {'name': 'b.txt', 'text': 'b.example'}]}), ('client-dns', {'name': 'alpha', 'mode': 'strong'})]
    assert post(root + 'set').status_code == 422 and post(root + 'list', action='x').status_code == 422
    assert http.post(root + 'set', data={'on': '0'}).status_code == 403                         # no token


def test_the_part_of_a_client(panel):
    page = panel.http.get('/servers/awg0/clients/alpha?tab=dns').text
    assert 'action="/servers/awg0/clients/alpha/dns"' in page and '140 stopped in 24 hours' in page
    panel.state['on'] = False
    page = panel.http.get('/servers/awg0/clients/alpha?tab=dns').text
    assert 'Not blocked on this server' in page and 'action="/servers/awg0/clients/alpha/dns"' not in page


def test_it_is_installed_updated_backed_up_and_removed():
    read = lambda name: (ROOT / name).read_text(encoding='utf-8')
    for name in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh', 'scripts/uninstall.sh', 'scripts/awg31-snapshot.py'): assert 'awg31dns.py' in read(name) and 'awg31-dns.service' in read(name), name
    assert "sources['dns/settings.json']=dns" in whole('admin') and "DNS='dns/settings.json'" in read('scripts/restore-backup.py')
    unit = read('scripts/awg31-dns.service')
    assert 'ExecStopPost=-/usr/bin/python3 /usr/local/sbin/awg31dns.py clear' in unit and 'OOMScoreAdjust=600' in unit
    commands = read('scripts/sudoers.sh').split('AWG31_BOT_SUDO_COMMANDS')[0]
    assert all(f' {x}' in commands.replace('\n', ' ') for x in ('dns-status', 'dns-set', 'dns-rule', 'dns-list', 'client-dns')) and 'dns-' not in read('scripts/sudoers.sh').split('AWG31_BOT_SUDO_COMMANDS=(')[1].split(')')[0]
    assert "'dns_mode'" in whole('ctl')


def test_another_dns_server_on_port_53_is_no_obstacle(running, monkeypatch):
    import socket
    held = []
    def hold(port, kind):
        sock = socket.socket(socket.AF_INET, kind); sock.bind(('127.0.0.1', port)); held.append(sock)
        if kind == socket.SOCK_STREAM: sock.listen()
        return sock.getsockname()[1]
    try:
        taken = hold(0, socket.SOCK_DGRAM), hold(0, socket.SOCK_STREAM)
        spare = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); spare.bind(('127.0.0.1', 0)); free = spare.getsockname()[1]; spare.close()
        monkeypatch.setattr(dns, 'PORTS', (*taken, free))
        assert dns.free_port(['127.0.0.1']) == free                                          # taken for UDP, taken for TCP, free
        monkeypatch.setattr(dns, 'PORTS', taken)
        assert dns.free_port(['127.0.0.1']) == 0
    finally:
        for sock in held: sock.close()
    monkeypatch.setattr(dns, 'free_port', lambda addresses: 5453)
    seen = []
    monkeypatch.setattr(dns, 'redirect_on', lambda servers, port, others: seen.append(port))
    assert running.step() == ('run', '', True) and seen == [5453]                            # the rules lead where Unbound listens
    assert 'interface: 10.9.0.1@5453' in (dns.UNBOUND_DIR / 'awg31.conf').read_text()


def test_a_taken_port_is_named_as_the_reason(running):
    running.service.listen(FakeStream(["[1] unbound[9:0] error: can't bind socket: Address already in use for 10.9.0.1 port 5335\n", '[1] unbound[9:0] fatal error: could not open ports\n']), {})
    assert "can't bind" in running.service.last_error


def test_a_dns_server_of_the_administrator_gets_what_is_meant_for_it(running, monkeypatch):
    server = {'server_ip': '10.9.0.1', 'dns': ['1.1.1.1'], 'clients': [dict(ip='10.9.0.7', nets=['192.168.50.0/24'], mode='off'), dict(ip='10.9.0.8', nets=[], mode='strong')]}
    first = lambda rules, source, to: next(r for r in rules if (f'-s {source} ' in r or '-s ' not in r) and (f'-d {to} ' in r or '-d ' not in r))  # noqa: E731
    alone, beside = dns.chain_rules(server, 5335), dns.chain_rules(server, 5335, True)
    for source in ('10.9.0.7/32', '192.168.50.0/24'):                                        # a client without protection is left alone
        assert first(alone, source, 'x').endswith('RETURN') and 'DNAT' in first(alone, source, '10.9.0.1/32')
        assert first(beside, source, '10.9.0.1/32').endswith('RETURN')
    assert 'DNAT' in first(alone, 'x', '10.9.0.1/32') and first(beside, 'x', '10.9.0.1/32') == '-d 10.9.0.1/32 -j RETURN'
    assert 'DNAT' in first(beside, 'x', 'x') and not any('10.9.0.8' in r for r in alone)
    server['dns'] = ['10.9.0.1']                                                             # the DNS of the clients: filtered, whoever listens there
    beside = dns.chain_rules(server, 5335, True)
    assert 'DNAT' in first(beside, 'x', '10.9.0.1/32') and first(beside, '10.9.0.7/32', '10.9.0.1/32').endswith('RETURN')
    there = set()
    monkeypatch.setattr(dns, 'other_dns', lambda servers: set(there))
    running.step(); before = len(running.rules)
    there.add('awg0'); running.step(20)                                                      # BIND started later: the rules follow
    assert running.service.others == {'awg0'} and len(running.rules) == before + 1
    running.step(20); assert len(running.rules) == before + 1


def test_numbers_of_the_former_version_are_taken_over_once(home):
    dns.lists_dir().mkdir(parents=True, exist_ok=True)
    hour = int(dns.time.time()) // 3600
    with sqlite3.connect(dns.lists_dir() / 'stats.sqlite3') as con:
        con.execute('CREATE TABLE hits (hour INTEGER, iface TEXT, ip TEXT, domain TEXT, n INTEGER, PRIMARY KEY (hour, iface, ip, domain)) WITHOUT ROWID')
        con.execute('INSERT INTO hits VALUES (?,?,?,?,?)', (hour, 'awg0', '10.9.0.2', 'ads.example', 7))
    clients = dns.server_facts(home.manager, 'awg0')['clients']
    for _ in range(2):
        dns.adopt_former(home.manager)
        assert list(dns.day_stats('awg0', clients)['by_client'].values()) == [7]


def test_strict_mode_in_the_panel(panel):
    page = panel.http.get('/servers/awg0/dns?part=strict').text
    assert 'Turn strict mode on' in page and 'sudo awg31 dns strict-off awg0' in page and 'data-confirm="Turn strict mode on for awg0?' in page
    form = dict(csrf=token(panel.http.get('/servers/awg0/dns')), strict='1', part='strict')
    sent = panel.http.post('/servers/awg0/dns/set', data=form)
    assert panel.sent[-1] == ('dns-set', {'strict': True}) and 'Strict mode is on.' in sent.text and 'part=strict' in str(sent.url)
    panel.state.update(strict=True, state=dict(phase='error', detail='upstream', held=['awg0']))
    page = panel.http.get('/servers/awg0/dns').text
    assert 'Sites do not open for the clients now' in page and 'They ask the DNS' not in page and 'Turn strict mode off' in panel.http.get('/servers/awg0/dns?part=strict').text
    panel.state.update(state=dict(phase='stopped'))
    assert 'Until it is ready sites do not open' in panel.http.get('/servers/awg0/dns').text
