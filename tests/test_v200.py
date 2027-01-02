"""2.0: a management panel for several servers: the key of a node, what it says, names that repeat, the role."""
import base64
import hashlib
import http.server
import json
import ssl
import subprocess
import sys
import threading
import time
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import pytest
from test_telegram_bot import ADMIN, TOKEN, FakeApi, FakeController, bot_module
from test_workflows import token as csrf_token
from test_workflows import ui  # noqa: F401

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'src'))
import awg31nodes as poller  # noqa: E402

KEY = 'k' * 43


def load(name, file):
    spec = spec_from_file_location(name, ROOT / 'src' / file)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def said(now=None, **more):
    """What a node answers: awg0 and a client alice, as on every node."""
    now = int(now or time.time())
    return {'v': 1, 'version': '2.0.0', 'node': 'a' * 24, 'at': now, 'host': {'cpu': 5, 'ram': 40, 'disk': 30, 'rx': 1e6, 'tx': 2e5, 'uptime': 9999},
            'servers': [{'interface': 'awg0', 'subnet': '10.20.0.0/24', 'port': 51820, 'running': True, 'clients': 2, 'online': 1}],
            'clients': [{'name': 'alice', 'interface': 'awg0', 'ip': '10.20.0.5', 'owner': 'Anna', 'group': '', 'enabled': True, 'handshake': now - 30, 'ping': 21.4},
                        {'name': 'bob', 'interface': 'awg0', 'ip': '10.20.0.6', 'owner': '', 'group': '', 'enabled': True, 'handshake': 0, 'ping': None}],
            'events': [{'at': now - 100, 'event': 'server_stopped', 'target': 'awg1'}],
            'guard': {'cert': {'kind': 'certbot', 'days': 60, 'stage': 0, 'timer': True}, 'dns': {'on': [], 'phase': ''}, 'backup': {'at': now - 3600, 'frequency': 'daily'}, 'module_due': False, 'update_bad': False}, **more}


# ------------------------------------------------------------------ the process that asks
def test_only_known_fields_of_an_answer_are_kept():
    dirty = said(version='2.0.0\n<script>' + 'x' * 99, private_key='SECRET', events=[{'at': 'soon', 'event': 'x' * 900, 'target': '\x1b[31m' + 'y' * 900}, 'text'] * 90)
    dirty['servers'] += [{'interface': '../etc', 'port': 1}, {'interface': 'awg1', 'port': 10 ** 9, 'running': 'yes', 'clients': -4}]
    dirty['clients'] += [{'name': 'n' * 500, 'interface': 'awg0', 'handshake': True, 'ping': float('nan'), 'config': 'SECRET'}]
    dirty['host']['cpu'] = 1e99
    found = poller.clean(dirty)
    assert 'SECRET' not in json.dumps(found) and '\n' not in found['version'] and len(found['version']) <= 16
    assert [s['interface'] for s in found['servers']] == ['awg0', 'awg1'] and found['servers'][1]['port'] == 65535 and found['servers'][1]['running'] is False and found['servers'][1]['clients'] == 0
    assert found['clients'][2]['handshake'] == 0 and found['clients'][2]['ping'] is None and len(found['clients'][2]['name']) == 64
    assert found['host']['cpu'] == 100 and len(found['events']) <= 60 and found['events'][0]['at'] == 0 and '\x1b' not in found['events'][0]['target']
    for wrong in (None, [], {'v': 2}, 'text'):
        with pytest.raises(ValueError): poller.clean(wrong)


@pytest.mark.parametrize('host', ['127.0.0.1', '10.0.0.1', '::1', 'localhost', '0x7f.1', '2130706433', 'bad host.example', 'example.org/x', 'user@example.org', '-a.example.org', ''])
def test_a_node_is_named_by_a_domain_only(host):
    assert not poller.valid({'host': host, 'port': 443, 'token': KEY}) and poller.ask({'host': host, 'port': 443, 'token': KEY}) == (None, 'address')


@pytest.fixture(scope='module')
def https(tmp_path_factory):
    """A node with a certificate for node.example.org, signed by nobody the system knows."""
    folder = tmp_path_factory.mktemp('https')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-keyout', folder / 'key', '-out', folder / 'cert', '-subj', '/CN=node.example.org',
                    '-addext', 'subjectAltName=DNS:node.example.org'], check=True, capture_output=True)
    answers = {'status': 200, 'body': b'', 'seen': []}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            answers['seen'].append((self.path, self.headers.get('Authorization')))
            self.send_response(answers['status']); self.send_header('Location', 'https://evil.example.org/'); self.end_headers(); self.wfile.write(answers['body'])

        def log_message(self, *a): pass
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(folder / 'cert', folder / 'key')
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {'port': server.server_port, 'cert': str(folder / 'cert'), **answers, 'answers': answers}
    server.shutdown()


def test_the_certificate_is_checked_and_nothing_is_followed(https, monkeypatch):
    real = poller.socket.create_connection
    monkeypatch.setattr(poller.socket, 'create_connection', lambda where, *a, **k: real(('127.0.0.1', where[1]), *a, **k))
    node, answers = {'host': 'node.example.org', 'port': https['port'], 'token': KEY}, https['answers']
    answers['body'] = json.dumps(said()).encode()
    assert poller.ask(node) == (None, 'certificate') and answers['seen'] == []                 # the key was not sent to a stranger
    plain = ssl.create_default_context
    monkeypatch.setattr(poller.ssl, 'create_default_context', lambda: plain(cafile=https['cert']))
    got, fault = poller.ask(node)
    assert fault == '' and got['servers'][0]['interface'] == 'awg0' and answers['seen'] == [('/node/v1/status', 'Bearer ' + KEY)]
    assert poller.ask({**node, 'host': 'other.example.org'}) == (None, 'certificate')
    for status, word in ((401, 'key'), (403, 'denied'), (404, 'off'), (429, 'busy'), (302, 'status'), (500, 'status')):
        answers['status'] = status; assert poller.ask(node) == (None, word)
    answers.update(status=200, body=b'<html>'); assert poller.ask(node) == (None, 'answer')
    monkeypatch.setattr(poller, 'LIMIT', 1000); answers['body'] = b' ' * 5000; assert poller.ask(node) == (None, 'answer')
    assert len(answers['seen']) == 9


def test_a_silent_node_keeps_what_it_said_last(tmp_path):
    first = poller.note(None, {'x': 1}, '', 1000, 20)
    lost = poller.note(poller.note(first, None, 'timeout', 1030), None, 'refused', 1060)
    assert lost == {'ok_at': 1000, 'tried_at': 1060, 'fails': 2, 'error': 'refused', 'since': 1030, 'data': {'x': 1}}
    (tmp_path / 's').write_text(json.dumps({'nodes': {'0' * 12: {**first, 'where': 'a.example.org:443'}, '1' * 12: first}}))
    nodes = [{'id': '0' * 12, 'host': 'a.example.org', 'port': 443}, {'id': '1' * 12, 'host': 'b.example.org', 'port': 443}]
    assert set(poller.Watch(nodes, tmp_path / 's').state) == {'0' * 12}                       # the address is another one: the former answer is not its own
    (tmp_path / 'n').write_text(json.dumps({'nodes': [{'id': '0' * 12}, {'id': '1' * 12, 'off': True}, {'id': '../x'}, 5]}))
    assert [n['id'] for n in poller.load_nodes(tmp_path / 'n')] == ['0' * 12]


# ------------------------------------------------------------------ root
SITE = '# AWG31 managed virtual host\nserver {\n    listen 443 ssl;\n    server_name nsk-1.example.org;\n    ssl_certificate /etc/letsencrypt/live/x/fullchain.pem;\n%s    location = /login {\n    }\n}\n'


@pytest.fixture
def root(tmp_path, monkeypatch):
    for name, file in (('AWG31_AUDIT', 'audit.jsonl'), ('AWG31_ROOT', 'state'), ('AWG31_ROLE_FILE', 'role.json'), ('AWG31_NODE_ACCESS', 'access.json'), ('AWG31_NODES', 'nodes.json'),
                       ('AWG31_NODES_STATE', 'said.json'), ('AWG31_NGINX_SITE', 'site.conf'), ('AWG31_PANEL_ALLOW', 'allow.json'), ('AWG31_PANEL_ALLOW_PENDING', 'pending.json'), ('AWG31_AUTH', 'auth.json')):
        monkeypatch.setenv(name, str(tmp_path / file))
    (tmp_path / 'site.conf').write_text(SITE % ''); (tmp_path / 'state').mkdir()
    admin = load('admin200', 'awg31admin.py')
    admin.tmp, admin.calls, admin.kind = tmp_path, [], 'certbot'
    monkeypatch.setattr(admin, 'require_admin', lambda data: data.get('password') == 'yes' or (_ for _ in ()).throw(ValueError('Incorrect password')))
    monkeypatch.setattr(admin, 'cert_status', lambda now=None: {'kind': admin.kind, 'host': 'nsk-1.example.org', 'days': 50, 'stage': 0})
    monkeypatch.setattr(admin.subprocess, 'run', lambda args, **k: admin.calls.append(args) or subprocess.CompletedProcess(args, 0, '', ''))
    return admin


class Manager:
    BASE = Path('/nonexistent')
    def interfaces(self): return ['awg0']
    def info(self, iface): return {'interface': iface, 'subnet': '10.20.0.0/24', 'port': 51820, 'running': True}

    def child(self, iface, op, data):
        assert op == 'metrics'
        now = int(time.time())
        return {'clients': [{'name': 'alice', 'enabled': True, 'handshake': now - 20, 'ip': '10.20.0.5/32', 'owner': 'o1', 'group': '', 'links': [{'target': 'vpn', 'avg': 20.5}, {'target': '192.0.2.5', 'avg': None}]},
                            {'name': 'off', 'enabled': False, 'handshake': now - 20, 'ip': '10.20.0.6', 'owner': '', 'group': '', 'links': []}]}


def test_the_key_of_a_node(root):
    me = Manager()
    with pytest.raises(ValueError, match='password'): root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10'})
    for wrong in ('203.0.113.0/24', 'x', '127.0.0.1', ''):
        with pytest.raises(ValueError): root.node_access_set(me, {'enabled': True, 'address': wrong, 'password': 'yes'})
    made = root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10', 'password': 'yes'})
    key = root._node_key(' ' + made['key'][:40] + '\n' + made['key'][40:])
    saved = json.loads((root.tmp / 'access.json').read_text())
    assert key['host'] == 'nsk-1.example.org' and key['port'] == 443 and saved['token_hash'] == hashlib.sha256(key['token'].encode()).hexdigest() and key['token'] not in json.dumps(saved)
    assert oct((root.tmp / 'access.json').stat().st_mode & 0o777) == '0o640' and poller.valid(key)
    again = root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10', 'password': 'yes'})
    assert again['key'] != made['key'] and json.loads((root.tmp / 'access.json').read_text())['node'] == saved['node']
    root.kind = 'self'; assert 'self-signed' in root.node_access(me)['problem']
    with pytest.raises(ValueError, match='self-signed'): root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10', 'password': 'yes'})
    root.node_access_set(me, {'enabled': False, 'password': 'yes'}); assert not (root.tmp / 'access.json').exists()
    with pytest.raises(ValueError): root.node_status(me, None)


def test_the_address_list_of_the_panel_lets_the_management_panel_in(root):
    me = Manager(); site = root.tmp / 'site.conf'
    site.write_text(SITE % '    allow 127.0.0.1;\n    allow 198.51.100.7;\n    deny all;\n')
    root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10', 'password': 'yes'})
    assert 'allow 198.51.100.7;\n    allow 203.0.113.10;\n    deny all;' in site.read_text()
    root.node_access_set(me, {'enabled': True, 'address': '203.0.113.20', 'password': 'yes'})
    assert '203.0.113.10' not in site.read_text() and 'allow 203.0.113.20;' in site.read_text()
    root.node_access_set(me, {'enabled': False, 'password': 'yes'})
    assert '203.0.113.20' not in site.read_text() and 'allow 198.51.100.7;' in site.read_text() and 'deny all;' in site.read_text()
    site.write_text(SITE % ''); root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10', 'password': 'yes'})
    assert 'allow ' not in site.read_text()                                             # open to everyone: a list would shut people out


def test_what_a_node_says_of_itself(root, monkeypatch):
    me = Manager(); root.node_access_set(me, {'enabled': True, 'address': '203.0.113.10', 'password': 'yes'})
    monkeypatch.setattr(root, 'owners_list', lambda m: {'owners': [{'id': 'o1', 'name': 'Anna'}]})
    monkeypatch.setattr(root, 'guard_status', lambda m, d: {'cert': {'kind': 'certbot', 'days': 5, 'stage': 2}, 'dns': {'on': ['awg0'], 'strict': [], 'state': {'phase': 'run'}}, 'backup': {'at': 5, 'frequency': 'daily', 'encrypted': True}, 'module_due': False, 'update_bad': 0})
    root.audit({'event': 'login_failed', 'target': '198.51.100.9'}); root.audit({'event': 'server_stopped', 'target': 'awg1'})
    answer = poller.clean(json.loads(json.dumps(root.node_status(me, None))))
    assert [(c['name'], c['ip'], c['owner'], c['ping']) for c in answer['clients']] == [('alice', '10.20.0.5', 'Anna', 20.5), ('off', '10.20.0.6', '', None)]
    assert answer['servers'][0]['online'] == 1 and answer['servers'][0]['clients'] == 2 and [e['event'] for e in answer['events']] == ['server_stopped'] and answer['guard']['cert']['days'] == 5
    assert set(root.NODE_EVENTS) <= root.VALID_AUDIT and not any(e.startswith(('login', 'account', 'password', 'passkey')) for e in root.NODE_EVENTS)


def key_for(host='nsk-1.example.org', port=443, secret=KEY):
    return 'awgnode1:' + base64.urlsafe_b64encode(json.dumps({'h': host, 'p': port, 't': secret}).encode()).decode().rstrip('=')


def test_nodes_of_a_management_panel(root, monkeypatch):
    with pytest.raises(ValueError, match='not a management panel'): root.nodes_list()
    (root.tmp / 'role.json').write_text('{"role": "manager"}')
    answers = {'nsk-1.example.org': {**said(), 'node': '1' * 24}, 'msk-1.example.org': {**said(), 'node': '2' * 24}, 'twin.example.org': {**said(), 'node': '1' * 24}}
    monkeypatch.setattr(root, '_node_probe', lambda node: poller.clean(answers[node['host']]))
    assert root.node_preview({'key': key_for()}) == {'host': 'nsk-1.example.org', 'port': 443, 'version': '2.0.0', 'servers': 1, 'clients': 2, 'known': ''}
    with pytest.raises(ValueError, match='password'): root.node_add({'key': key_for(), 'name': 'nsk-1'})
    one = root.node_add({'key': key_for(), 'name': 'nsk-1', 'note': 'Новосибирск', 'password': 'yes'})['id']
    for data, why in (({'key': key_for('msk-1.example.org'), 'name': 'NSK-1'}, 'with this name'), ({'key': key_for('twin.example.org'), 'name': 'other'}, 'already here under another address: nsk-1'),
                      ({'key': key_for('msk-1.example.org'), 'name': '<b>'}, 'up to 40'), ({'key': 'awgnode1:%%%', 'name': 'x'}, 'damaged'), ({'key': 'hello', 'name': 'x'}, 'starts with')):
        with pytest.raises(ValueError, match=why): root.node_add({**data, 'password': 'yes'})
    two = root.node_add({'key': key_for('msk-1.example.org'), 'name': 'msk-1', 'password': 'yes'})['id']
    assert root.node_add({'key': key_for(secret='z' * 43), 'name': 'nsk-1', 'password': 'yes'})['id'] == one                # a new key for the same node
    assert root.calls[-1] == ['systemctl', 'restart', 'awg31-nodes.service'] and oct((root.tmp / 'nodes.json').stat().st_mode & 0o777) == '0o600'
    now = int(time.time()); record = lambda **more: {'ok_at': now - 20, 'tried_at': now - 5, 'fails': 0, 'error': '', 'since': 0, 'ms': 30, 'data': poller.clean(said()), **more}
    gone = record(ok_at=now - 300, fails=5, error='timeout', since=now - 270)

    def say(a, b): (root.tmp / 'said.json').write_text(json.dumps({'at': now, 'nodes': {one: {**a, 'where': 'nsk-1.example.org:443'}, two: {**b, 'where': 'msk-1.example.org:443'}}}))
    say(record(), record()); listed = root.nodes_list()
    assert listed['watching'] and [(n['name'], n['state']) for n in listed['nodes']] == [('nsk-1', 'ok'), ('msk-1', 'ok')] and KEY not in json.dumps(listed) and 'z' * 43 not in json.dumps(listed)
    told = lambda: [(e['event'], e['target']) for e in map(json.loads, (root.tmp / 'audit.jsonl').read_text().splitlines()) if e['event'] in ('node_down', 'node_up')]
    say(record(fails=1, error='timeout', since=now - 5), record()); root.nodes_watch(); assert told() == []                 # one lost question is not an outage
    say(gone, record()); root.nodes_watch(); root.nodes_watch(); assert told() == [('node_down', 'nsk-1: timeout')]
    say(record(ok_at=now), record()); root.nodes_watch(); root.nodes_watch(); assert told()[1:] == [('node_up', 'nsk-1: 5 min')]
    root.node_edit({'id': one, 'name': 'nsk-1', 'note': '', 'off': True}); say(gone, record()); root.nodes_watch(); assert len(told()) == 2 and root.nodes_list()['nodes'][0]['state'] == 'off'
    with pytest.raises(ValueError): root.node_delete({'id': one})
    root.node_delete({'id': one, 'password': 'yes'}); assert [n['id'] for n in root.nodes_list()['nodes']] == [two]
    (root.tmp / 'said.json').unlink(); (root.tmp / 'said.json').symlink_to(root.tmp / 'nodes.json'); assert root.nodes_list()['nodes'][0]['data'] is None      # never through a link


# ------------------------------------------------------------------ pages
@pytest.fixture
def panel(ui, tmp_path, monkeypatch):  # noqa: F811
    app, client, calls = ui
    (tmp_path / 'role.json').write_text('{"role": "manager"}'); monkeypatch.setenv('AWG31_ROLE_FILE', str(tmp_path / 'role.json'))
    now = int(time.time()); base = app.ctl
    spb = said(); spb['clients'][0]['handshake'] = now - 9000; spb['clients'][0]['name'] = 'Alice'; spb['servers'][0]['running'] = False
    node = lambda n, name, data, **more: dict(id=f'{n:012x}', name=name, note='<u>', host=f'{name}.example.org', port=443, added=1, ok_at=now, ms=12, state='ok', data=poller.clean(data) if data else None, **more)
    app.fleet = [node(1, 'nsk-1', said()), node(2, 'spb-1', spb), {**node(3, 'ekb-1', said(now - 900)), 'state': 'down', 'since': now - 800, 'error': 'timeout'}, {**node(4, 'new-1', None), 'state': 'new'}]

    def fake(op, data=None):
        if op == 'nodes': calls.append((op, data)); return {'nodes': json.loads(json.dumps(app.fleet)), 'at': now, 'watching': True}
        if op == 'node-preview': return {'host': 'nsk-1.example.org', 'port': 8443, 'version': '2.0.0', 'servers': 1, 'clients': 2, 'known': ''}
        if op == 'node-add': calls.append((op, data)); return {'ok': True, 'id': '0' * 11 + '1'}
        if op in ('node-edit', 'node-delete', 'nodes-ask'): calls.append((op, data)); return {'ok': True}
        if op == 'servers': return {'servers': []}
        return base(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    return app, client, calls


def test_the_same_name_on_several_nodes_is_one_client(panel):
    app, client, _ = panel
    page = client.get('/').text
    assert '<dd>2 из 3</dd>' in page.split('Узлы на связи')[1][:60] or '2 из 4' in page or '2 of 4' in page
    page = client.get('/node-clients').text
    rows = page.split('<tbody>')[1].split('</tbody>')[0]
    assert rows.count('<tr>') == 2 and rows.count('class="nd-chip"') == 6 and 'nsk-1 · awg0' in rows and '<u>' not in rows
    assert rows.index('alice') < rows.index('bob')                                            # who is connected comes first
    every = client.get('/node-clients?view=all&q=ALICE').text.split('<tbody>')[1].split('</tbody>')[0]
    assert every.count('<tr>') == 3 and all(f'{n} · awg0' in every for n in ('nsk-1', 'spb-1', 'ekb-1'))
    assert 'https://spb-1.example.org/servers/awg0/clients/Alice' in every and 'rel="noopener noreferrer"' in every
    one = client.get('/node-clients?view=all&node=000000000002').text.split('<tbody>')[1].split('</tbody>')[0]
    assert one.count('<tr>') == 2 and 'nsk-1 ·' not in one
    assert client.get('/node-clients?state=on').text.split('<tbody>')[1].split('</tbody>')[0].count('<tr>') == 1
    assert client.get('/node-clients?page=99999999999999999999&q=%3Cscript%3E').status_code == 200


def test_pages_of_a_management_panel(panel):
    app, client, calls = panel
    for path in ('/', '/nodes', '/nodes/000000000001', '/nodes/000000000003', '/nodes/000000000004', '/node-events', '/node-events?bad=1', '/nodes/add', '/maintenance', '/maintenance?tab=backups', '/maintenance?tab=audit', '/api/finder'):
        answer = client.get(path); assert answer.status_code == 200, (path, answer.text[-300:])
        assert '<u>' not in answer.text or path == '/api/finder'
    menu = client.get('/').text.split('sidebar-navigation')[1].split('</aside>')[0]
    assert '/node-clients' in menu and menu.count('instance-nav-link"') == 4 and '/servers' not in menu and '/owners' not in menu
    for path in ('/servers', '/servers/awg0/clients', '/clients', '/owners', '/groups', '/monitor', '/sub/x', '/node/v1/status', '/metrics', '/maintenance?tab=import', '/maintenance?tab=node-access', '/nodes/zzz', '/nodes/0000000000ff'):
        assert client.get(path).status_code == 404, path
    events = client.get('/node-events').text
    assert 'nsk-1' in events and ('VPN-сервер остановлен' in events or 'VPN server stopped' in events)
    found = client.get('/api/finder').json()['items']
    assert sum(x['t'].casefold() == 'alice' for x in found) == 1 and any(x['u'] == '/nodes/000000000002' for x in found)


def test_adding_a_node_takes_two_steps(panel):
    app, client, calls = panel
    key = key_for(port=8443); csrf = csrf_token(client.get('/nodes/add'))
    assert client.post('/nodes/check', data={'key': key}).status_code == 403
    page = client.post('/nodes/check', data={'csrf': csrf, 'key': key}).text
    assert 'https://nsk-1.example.org:8443' in page and 'name="key" value="awgnode1:' in page and 'data-confirm-op="node-add"' in page
    done = client.post('/nodes/add', data={'csrf': csrf, 'key': key, 'name': 'nsk-9', 'note': '', 'password': 'p'}, follow_redirects=False)
    assert done.headers['location'] == '/nodes/000000000001' and calls[-1][0] == 'node-add' and calls[-1][1]['name'] == 'nsk-9'
    assert client.post('/nodes/000000000001/edit', data={'csrf': csrf, 'name': 'a', 'off': '1'}, follow_redirects=False).status_code == 303 and calls[-1] == ('node-edit', {'id': '000000000001', 'name': 'a', 'note': '', 'off': True})
    assert client.post('/nodes/000000000001/explode', data={'csrf': csrf}).status_code == 404


def test_a_node_answers_only_the_right_key_from_the_right_address(ui, tmp_path, monkeypatch):  # noqa: F811
    app, client, calls = ui
    file = tmp_path / 'access.json'; monkeypatch.setenv('AWG31_NODE_ACCESS', str(file)); base = app.ctl
    monkeypatch.setattr(app, 'ctl', lambda op, data=None: {'v': 1, 'asked': True} if op == 'node-status' else base(op, data))
    ask = lambda secret=KEY, address='203.0.113.10': client.get('/node/v1/status', headers={'authorization': 'Bearer ' + secret, 'x-real-ip': address})
    monkeypatch.setattr(app, 'client_address', lambda request: request.headers.get('x-real-ip', ''))
    assert ask().status_code == 404
    file.write_text(json.dumps({'token_hash': hashlib.sha256(KEY.encode()).hexdigest(), 'address': '203.0.113.10'}))
    assert ask().json() == {'v': 1, 'asked': True} and ask(address='198.51.100.1').status_code == 403 and ask('wrong').status_code == 401
    for _ in range(12): ask('wrong', '198.51.100.2')
    assert ask(KEY, '198.51.100.2').status_code == 429 and ask().status_code == 200
    assert client.get('/nodes').status_code == 404 and client.get('/node-clients').status_code == 404


# ------------------------------------------------------------------ the bot
def test_the_bot_of_a_management_panel(tmp_path):
    fleet = [{'id': '1', 'name': 'nsk-1', 'state': 'ok', 'data': poller.clean(said())}, {'id': '2', 'name': 'spb-1', 'state': 'down', 'error': 'refused', 'data': poller.clean(said(time.time() - 900))}]

    class Nodes(FakeController):
        def __call__(self, command, data=None): return {'nodes': fleet} if command == 'nodes' else {'servers': []} if command == 'servers' else super().__call__(command, data)
    api, controller = FakeApi(), Nodes()
    bot = bot_module.Bot({'token': TOKEN, 'admins': {ADMIN}, 'lang': 'ru', 'api_base': 'https://api.telegram.org'}, api=api, controller=controller, state_path=tmp_path / 's.json', clock=time.time)
    bot.check_audit()
    bot.on_text(ADMIN, ADMIN, '/start'); menu = api.texts()[-1]
    assert 'на связи 1 из 2' in menu and 'spb-1' in menu and 'порт закрыт' in menu and 'Клиенты онлайн: 1 из 2' in menu
    bot.on_text(ADMIN, ADMIN, 'ali'); assert 'alice' in api.texts()[-1] and 'nsk-1 · awg0' in api.texts()[-1] and 'spb-1' not in api.texts()[-1]
    bot.on_callback(ADMIN, ADMIN, 'sy:awg0:stop', 1); assert not any(c == 'server-stop' for c, _ in controller.log)
    controller.audit += [{'timestamp': '2027-01-02T00:00:01', 'event': 'node_down', 'target': 'spb-1: timeout'}, {'timestamp': '2027-01-02T00:00:02', 'event': 'node_up', 'target': 'spb-1: 12 min'}]
    bot.check_audit()
    assert 'узел не на связи' in api.texts()[-2] and 'не отвечает' in api.texts()[-2] and 'не было 12 мин' in api.texts()[-1]


# ------------------------------------------------------------------ texts, files and the installation
def test_every_event_and_fault_has_words():
    import ast
    source = (ROOT / 'src/admin/nodes.py').read_text()
    events = ast.literal_eval(source.split('NODE_EVENTS=')[1].split(')\n')[0] + ')')
    for lang in ('ru', 'en'):
        texts = json.loads((ROOT / f'src/locales/{lang}.json').read_text())
        assert all('nev_' + e in texts for e in (*events, 'node_down', 'node_up'))
        assert all('nd_fault_' + w in texts for w in ('address', 'name', 'timeout', 'refused', 'network', 'certificate', 'tls', 'key', 'denied', 'off', 'busy', 'status', 'answer'))


def test_the_service_has_no_rights_and_is_installed_everywhere():
    unit = (ROOT / 'scripts/awg31-nodes.service').read_text()
    assert 'DynamicUser=yes' in unit and 'LoadCredential=nodes:/etc/awg31-panel/nodes.json' in unit and 'CapabilityBoundingSet=\n' in unit
    for name in ('setup-wizard.sh', 'upgrade-core.sh', 'uninstall.sh'): assert 'awg31-nodes.service' in (ROOT / 'scripts' / name).read_text()
    assert 'awg31nodes.py' in (ROOT / 'scripts/install-parts.sh').read_text()


@pytest.mark.parametrize('role', ['manager', 'server'])
def test_the_wizard_installs_a_role(role):
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'WIZ_LANG': 'en', 'WIZ_ROLE': role}
    script = (f'source "{ROOT}/scripts/wizard-ui.sh"; PORT=51820 SUBNET=10.77.10.0/24 ENDPOINT=203.0.113.5 DNS=1.1.1.1 MODE=split UPLINK=eth0 MTU=1280 PANEL_PORT=8080 ADMIN_NAME=admin NGINX_MODE=letsencrypt '
              'NGINX_HOST=panel.example.org NGINX_HTTPS_PORT=443 WIZ_FIREWALL=ufw WIZ_LOG=x FIRST_CLIENT=""; wiz_summary_text; echo; echo "PORTS $(wiz_fw_ports)"')
    out = subprocess.run(['bash', '-c', script], capture_output=True, text=True, env=env, check=True).stdout
    assert ('awg0' in out) == (role == 'server') and ('dkms' in out) == (role == 'server') and out.strip().endswith('PORTS TCP 443, TCP 80' if role == 'manager' else 'PORTS UDP 51820, TCP 443, TCP 80')


# ------------------------------------------------------------------ certificates that are on the server already
@pytest.fixture(scope='module')
def machine(tmp_path_factory):
    """A server with certificates of certbot, acme.sh, another panel and a site of Nginx, and some that are no use."""
    root = tmp_path_factory.mktemp('machine'); ssl_ = lambda *a: subprocess.run(['openssl', *map(str, a)], check=True, capture_output=True, cwd=root)
    ssl_('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '900', '-keyout', 'ca.key', '-out', 'ca.pem', '-subj', '/CN=CA')

    def give(cert, key, names, days=60, signed=True):
        cert, key = root / cert, root / key; cert.parent.mkdir(parents=True, exist_ok=True); key.parent.mkdir(parents=True, exist_ok=True)
        (root / 'ext').write_text('subjectAltName=' + ','.join('DNS:' + n for n in names))
        ssl_('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', 'csr', '-subj', '/CN=' + names[0])
        ssl_('x509', '-req', '-in', 'csr', *(('-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial') if signed else ('-signkey', key)), '-days', str(days), '-out', cert, '-extfile', 'ext')
    live = 'etc/letsencrypt/live/'
    give(live + 'panel.example.org/fullchain.pem', live + 'panel.example.org/privkey.pem', ['panel.example.org', 'www.example.org'])
    give(live + 'old.example.org/fullchain.pem', live + 'old.example.org/privkey.pem', ['old.example.org'], days=0)
    give(live + 'mixed.example.org/fullchain.pem', live + 'mixed.example.org/privkey.pem', ['mixed.example.org'])
    (root / live / 'mixed.example.org/privkey.pem').write_bytes((root / live / 'panel.example.org/privkey.pem').read_bytes())
    give('root/.acme.sh/wild.example.net_ecc/fullchain.cer', 'root/.acme.sh/wild.example.net_ecc/wild.example.net.key', ['*.example.net'], days=80)
    give('root/cert/self.example.org/fullchain.pem', 'root/cert/self.example.org/privkey.pem', ['self.example.org'], signed=False)
    give('srv/tls/shop.crt', 'srv/tls/shop.key', ['shop.example.com'], days=30)
    give('srv/bad name/x.crt', 'srv/bad name/x.key', ['bad.example.com'])
    (root / 'etc/nginx/conf.d').mkdir(parents=True)
    (root / 'etc/nginx/conf.d/shop.conf').write_text('server {\n  ssl_certificate /srv/tls/shop.crt;\n  ssl_certificate_key /srv/tls/shop.key;\n  # ssl_certificate /nowhere;\n}\n'
                                                     'server {\n  ssl_certificate /etc/letsencrypt/live/panel.example.org/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/panel.example.org/privkey.pem;\n}\n')
    return root


def find(machine, *args, **env):
    return subprocess.run([sys.executable, str(ROOT / 'scripts/find-certs.py'), *args], capture_output=True, text=True, env={'PATH': '/usr/bin:/bin', 'AWG31_CERT_ROOT': str(machine), **env})


def test_certificates_on_the_server_are_found(machine):
    rows = [line.split('\t') for line in find(machine, 'list').stdout.splitlines()]
    assert [r[3] for r in rows] == ['*.example.net', 'panel.example.org www.example.org', 'shop.example.com'] and rows[1][0] == '/etc/letsencrypt/live/panel.example.org/fullchain.pem' and rows[2][2] in ('29', '30')
    assert '*.example.net' not in find(machine, 'list', AWG31_SELINUX='yes').stdout                       # Nginx could not read it there
    good = ('/etc/letsencrypt/live/panel.example.org/fullchain.pem', '/etc/letsencrypt/live/panel.example.org/privkey.pem')
    assert find(machine, 'check', *good, 'WWW.example.org').returncode == 0
    for args, word in (((*good, 'vpn.example.org'), 'host'), ((good[0], '/srv/tls/shop.key'), 'key'), (('/x', '/y'), 'missing'), ((good[1], good[1]), 'unreadable')):
        out = find(machine, 'check', *args); assert out.returncode == 1 and out.stderr.strip() == word
    acme = ('/root/.acme.sh/wild.example.net_ecc/fullchain.cer', '/root/.acme.sh/wild.example.net_ecc/wild.example.net.key')
    assert find(machine, 'check', *acme, 'vpn.example.net').returncode == 0 and find(machine, 'check', *acme, 'a.b.example.net').returncode == 1 and find(machine, 'check', *acme, 'example.net').returncode == 1
    assert find(machine, 'list', AWG31_CERT_ROOT='/nonexistent').stdout == ''


def wizard(tmp_path, machine, answers, before=''):
    from test_wizard_ui import run, show
    script = f'DIR="{ROOT}"\n{before}\nui_https_screen\n' + show(['NGINX_MODE', 'NGINX_HOST', 'NGINX_CERT', 'NGINX_KEY'])
    out, calls = run(tmp_path, script, answers, {'AWG31_CERT_ROOT': str(machine)}); assert out.returncode == 0, out.stderr
    return out.stdout, calls


def test_the_wizard_offers_a_certificate_that_is_here(machine, tmp_path):
    out, calls = wizard(tmp_path, machine, ['cert1', 'panel.example.org', '443', 'all'])
    assert 'NGINX_MODE=existing NGINX_HOST=panel.example.org NGINX_CERT=/etc/letsencrypt/live/panel.example.org/fullchain.pem NGINX_KEY=/etc/letsencrypt/live/panel.example.org/privkey.pem' in out
    assert 'Готовый сертификат: panel.example.org, www.example.org' in calls and 'найдены готовые сертификаты' in calls
    for mode in ('none', 'letsencrypt'):                                # a management panel starts from Let's Encrypt
        (tmp_path / mode).mkdir(); _, calls = wizard(tmp_path / mode, machine, ['none'], f'NGINX_MODE={mode}')
        assert calls.count(' ON') == 1 and 'cert0 Готовый сертификат: *.example.net' in calls.split(' ON')[0]


def test_a_domain_the_certificate_is_not_for_is_refused(machine, tmp_path):
    out, calls = wizard(tmp_path, machine, ['cert0', 'vpn.example.org', 'vpn.example.net', '443', 'all'], 'ENDPOINT_DOMAIN=vpn.example.org')
    assert 'NGINX_HOST=vpn.example.net' in out and 'не подходит для домена vpn.example.org' in calls


def test_paths_typed_by_hand_are_checked_at_once(machine, tmp_path):
    out, calls = wizard(tmp_path, machine, ['existing', '/srv/tls/shop.crt', '/nowhere', '/srv/tls/shop.crt', '/srv/tls/shop.key', 'shop.example.com', '443', 'all'])
    assert 'NGINX_MODE=existing NGINX_HOST=shop.example.com NGINX_CERT=/srv/tls/shop.crt' in out and 'не найден' in calls


def test_nothing_changes_where_there_is_no_certificate(tmp_path):
    out, calls = wizard(tmp_path, '/nonexistent', ['none']); assert 'NGINX_MODE=none' in out and 'Готовый сертификат' not in calls


def test_nginx_follows_a_renewed_certificate(root, monkeypatch):
    monkeypatch.setenv('AWG31_CERT_STATE', str(root.tmp / 'cert.json')); until = [1_900_000_000]; start = 1_890_000_000
    monkeypatch.setattr(root, 'cert_status', lambda now=None: {'kind': 'own', 'host': 'x.example.org', 'days': 50, 'stage': 0, 'until': until[0]})
    for hour in range(3): root.cert_watch(start + hour * 3600)
    assert root.calls == []
    until[0] += 90 * 86400
    for hour in range(3, 6): root.cert_watch(start + hour * 3600)
    assert root.calls == [['nginx', '-t'], ['nginx', '-s', 'reload']]


def functions(file, *names):
    text = (ROOT / 'scripts' / file).read_text()
    return '\n'.join(text[text.index(f'\n{n}() {{'):].split('\n}\n', 1)[0] + '\n}' for n in names)


@pytest.mark.parametrize('typed, expected', [
    ('\nvpn.example.net\n\nall\n', 'existing|vpn.example.net|/root/.acme.sh/wild.example.net_ecc/fullchain.cer'),         # Enter takes the first one found
    ('5\nwrong.example.org\nwww.example.org\n443\nall\n', 'existing|www.example.org|/etc/letsencrypt/live/panel.example.org/fullchain.pem'),
    ('2\n/srv/tls/shop.crt\n/nowhere\n/srv/tls/shop.crt\n/srv/tls/shop.key\n\n443\nall\n', 'existing|shop.example.com|/srv/tls/shop.crt'),
    ('0\n', 'none||')])
def test_the_plain_questions_offer_certificates_too(machine, typed, expected):
    script = (f'set -Eeuo pipefail\nDIR="{ROOT}" WIZ_LANG=en UNATTENDED=0 NGINX_MODE=none NGINX_HOST="" NGINX_CERT="" NGINX_KEY="" NGINX_ALLOW="" NGINX_HTTPS_PORT=443 ENDPOINT_DOMAIN="" ENDPOINT=203.0.113.5\n'
              f'source "{ROOT}/scripts/wizard-ui.sh"\nsay() {{ echo "$*"; }}\ndie() {{ echo "$*"; exit 9; }}\n' + functions('setup-wizard.sh', 'ask', 'text_https') + '\ntext_https\necho "RESULT $NGINX_MODE|$NGINX_HOST|$NGINX_CERT"')
    out = subprocess.run(['bash', '-c', script], input=typed, capture_output=True, text=True, timeout=30, env={'PATH': '/usr/bin:/bin', 'AWG31_CERT_ROOT': str(machine)})
    assert out.returncode == 0 and f'RESULT {expected}' in out.stdout, out.stdout + out.stderr


def test_awg31_nginx_offers_them(machine):
    import os
    import pty
    script = f'set -Eeuo pipefail; source "{ROOT}/scripts/setup-nginx.sh"; PROXY_INTERACTIVE=1; proxy_interactive; echo "RESULT $AWG31_PROXY_MODE|$AWG31_PROXY_HOST|$AWG31_PROXY_CERT|$AWG31_PROXY_KEY|"'
    pid, fd = pty.fork()
    if not pid: os.execve('/bin/bash', ['bash', '-c', script], {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'AWG31_CERT_ROOT': str(machine), 'AWG31_NGINX_SITE': '/nonexistent'})
    os.write(fd, b'5\n\n\n\n\n'); said = b''
    try:
        while piece := os.read(fd, 4096): said += piece
    except OSError: pass
    os.waitpid(pid, 0)
    assert b'5 = panel.example.org www.example.org' in said and b'RESULT existing|panel.example.org|/etc/letsencrypt/live/panel.example.org/fullchain.pem|/etc/letsencrypt/live/panel.example.org/privkey.pem|' in said, said.decode()
