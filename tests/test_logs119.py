"""1.19: the feed of all services, storage and clean-up, forwarding to a syslog server, errors in Telegram."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import gzip
import json
import re
import socket
import ssl
import subprocess
import threading
import time
import types

import pytest

from test_controller import ctl
from test_diagnostics111 import diagnostic_db
from test_logs import logs
from test_password_guards import PASSWORD, admin
from test_telegram_bot import ADMIN, FakeController, bot_module, env, sudo_list
from test_workflows import ui, token
import panelkit

RUN = subprocess.run


def line(ago, text, unit='awg31-bot.service', priority=6, pid=10, now=None, **more):
    at = (now or time.time()) - ago
    raw = {'__REALTIME_TIMESTAMP': str(int(at * 1e6)), '__CURSOR': f's=x;i={int(at * 1000)}', 'PRIORITY': str(priority), 'MESSAGE': text,
           '_PID': str(pid), '_TRANSPORT': 'stdout', '_SYSTEMD_UNIT': unit}
    return json.dumps({**raw, **more})


def kernel(ago, text, priority=6):
    return line(ago, text, '', priority, _TRANSPORT='kernel')


class Journal:
    """journalctl with these lines: -n, --since and the matches are not modelled, the parser must not trust them."""

    def __init__(self, monkeypatch, module):
        self.lines, self.commands = [], []
        monkeypatch.setattr(module.subprocess, 'run', self.run)

    def run(self, cmd, **kwargs):
        if cmd[0] not in ('journalctl', 'systemctl'): return RUN(cmd, **kwargs)
        self.commands.append(cmd)
        is_kernel = cmd[-1] == '_TRANSPORT=kernel'
        text = '\n'.join(x for x in self.lines if ('"_TRANSPORT": "kernel"' in x) == is_kernel) if 'json' in cmd else ''
        return types.SimpleNamespace(returncode=0, stdout=text, stderr='')


class Manager:
    @staticmethod
    def interfaces(): return ['awg0']

    @staticmethod
    def dns_part(): return types.SimpleNamespace(storage=lambda: {'rows': 0, 'bytes': 0, 'oldest': 0, 'hours': 48, 'names': True})

    @staticmethod
    def child(iface, op, data):
        import unittest.mock
        with closing(ctl.get_conn()) as con, unittest.mock.patch.object(ctl, 'read_json', lambda: data):
            return ctl.history_clean(con)


@pytest.fixture
def journal(logs, monkeypatch):
    module, tmp = logs
    monkeypatch.setenv('AWG31_JOURNAL_DIRS', str(tmp / 'journal'))
    monkeypatch.setenv('AWG31_JOURNAL_CONF', str(tmp / 'journald.conf.d/90-awg31.conf'))
    monkeypatch.setenv('AWG31_LOG_FORWARD', str(tmp / 'log-forward.json'))
    monkeypatch.setenv('AWG31_BOT_BROADCAST', str(tmp / 'var/broadcast.json'))
    return module, tmp, Journal(monkeypatch, module)


def test_feed(journal):
    module, tmp, j = journal
    j.lines = [
        line(200, 'Traceback (most recent call last):'), line(200, '  File "x.py", line 1'), line(199, 'also from another service', 'awg31-panel.service', pid=11),
        line(199, 'ValueError: broken 8.8.8.8'), line(190, 'after the traceback'),
        line(180, 'getUpdates: timed out'), line(120, 'getUpdates: timed out'), line(90000, 'cannot do it'),
        line(60, 'RTNETLINK answers: File exists', 'awg-quick@awg0.service', 3), line(50, 'Failed with result exit-code', 'init.scope', 4, 1, UNIT='awg-quick@awg0.service'),
        line(40, 'password accepted', 'ssh.service'), 'not json', line(30, [104, 105, 255], 'awg31-helper.service'), line(20, None),
        kernel(10, 'usb 1-1: new device'), kernel(9, 'amneziawg: awg0: Handshake for peer 7 did not complete', 7)]
    data = module.logs_view({'source': 'all', 'level': 'all', 'hours': 24}, Manager)
    texts = {e['text']: e for e in data['entries']}
    assert 'password accepted' not in texts and 'usb 1-1: new device' not in texts and 'cannot do it' not in texts
    trace = texts['ValueError: broken 8.8.8.x']
    assert trace['level'] == 'error' and 'File "x.py"' in trace['detail'] and '8.8.8.8' not in trace['detail'] and 'after the traceback' in texts
    assert 'also from another service' in texts and 'hi\ufffd' in texts
    assert texts['getUpdates: timed out']['count'] == 2 and texts['getUpdates: timed out']['level'] == 'warning'
    assert texts['Failed with result exit-code']['source'] == 'server:awg0' and texts['RTNETLINK answers: File exists']['level'] == 'error'
    assert texts['amneziawg: awg0: Handshake for peer 7 did not complete']['level'] == 'info'
    assert [e['at'] for e in data['entries']] == sorted((e['at'] for e in data['entries']), reverse=True)
    assert data['errors'] == 2 and data['error_sources'] == ['bot', 'server:awg0'] and data['last_error']['source'] == 'server:awg0'
    assert [e['source'] for e in module.logs_view({'source': 'kernel', 'hours': 1}, Manager)['entries']] == ['kernel']
    assert len(module.logs_view({'level': 'error', 'hours': 1}, Manager)['entries']) == 2
    assert len(module.logs_view({'query': 'FILE EXISTS'}, Manager)['entries']) == 1
    assert not module.logs_view({'since': int(time.time()) + 5}, Manager)['entries']
    lines = module.logs_text({'hours': 168, 'level': 'warning'}, Manager)['lines']
    assert 'cannot do it' in lines[0] and any('\n    ' in x for x in lines)
    for bad in ({'source': 'ssh.service'}, {'source': 'server:awg9'}, {'level': 'x'}, {'hours': 5}, {'hours': '24'}, {'query': 'a\nb'}, {'since': -1}):
        with pytest.raises(ValueError):
            module.logs_view(bad, Manager)


def test_secrets_do_not_leave_the_server(journal):
    module, tmp, j = journal
    j.lines = [line(5, 'cannot use ' + '123456789:' + 'A' * 35 + ' and ' + 'B' * 43 + '=')]
    text = '\n'.join(module.logs_text({}, Manager)['lines'])
    assert '[token]' in text and '[key]' in text and 'AAAA' not in text and 'BBBB' not in text


def test_hints_know_the_messages():
    assert panelkit.log_hint('RTNETLINK answers: File exists', 'en')[1] == 'issues'
    assert 'копия бота' in panelkit.log_hint('getUpdates: Conflict: terminated by other getUpdates request', 'ru')[0]
    assert panelkit.log_hint('all is well', 'en') == ('', '')
    text = panelkit.log_alert([dict(level='error', source='bot', text='<b>' * 200, count=2)], 3, 'en')
    assert '&lt;b&gt;' in text and '(×2)' in text and 'and 3 more' in text and len(text) < 1500


# ------------------------------------------------------------------ storage
def test_storage_and_clean_up(journal, diagnostic_db):
    module, tmp, j = journal
    con, now = diagnostic_db, int(time.time())
    con.execute('DELETE FROM traffic_samples')
    for ago, ended in ((40, 1), (3, 1), (3, 0)):
        con.execute('INSERT INTO sessions(client,started,last_seen,ended) VALUES(?,?,?,?)', ('alpha', now - ago * 86400, now - ago * 86400, ended))
    con.execute('INSERT INTO traffic_samples(measured_at,rx_delta,tx_delta) VALUES(?,1,1)', (now - 9 * 86400,))
    con.commit()
    folder = tmp / 'journal/abc'
    folder.mkdir(parents=True)
    import os
    for name, days in (('system.journal', 0), ('system@1.journal', 10), ('system@2.journal', 2)):
        (folder / name).write_bytes(b'x' * 8192)
        os.utime(folder / name, (now - days * 86400,) * 2)
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    new = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    with gzip.open(tmp / 'audit.jsonl.2.gz', 'wt') as f: f.write(json.dumps({'timestamp': old, 'event': 'login_success', 'target': 'gone'}) + '\n')
    with gzip.open(tmp / 'audit.jsonl.1.gz', 'wt') as f:
        f.write(''.join(json.dumps({'timestamp': t, 'event': 'login_failed', 'target': n}) + '\n' for t, n in ((old, 'gone too'), (new, 'stays'))))
    module.audit({'event': 'client_added', 'target': 'live'})
    data = module.logs_storage(Manager)
    assert data['journal']['free'] == {'168': 8192, '24': 16384, '1': 16384} and data['journal']['bytes'] == 24576
    assert data['audit']['rows'] == 4 and data['audit']['old'] == 2 and data['audit']['oldest'] == old
    assert data['connections']['rows'] == 3 and data['traffic'] == {'rows': 1, 'oldest': now - 9 * 86400}

    assert module.logs_clean({'what': 'connections', 'keep': 7}, Manager)['rows'] == 1
    assert module.logs_clean({'what': 'connections', 'keep': 0}, Manager)['rows'] == 1, 'an open connection stays'
    assert module.logs_clean({'what': 'traffic', 'keep': 30}, Manager)['rows'] == 0
    assert module.logs_clean({'what': 'traffic', 'keep': 7}, Manager)['rows'] == 1
    assert module.logs_clean({'what': 'audit', 'keep': 30, 'password': PASSWORD}, Manager)['rows'] == 2
    assert not (tmp / 'audit.jsonl.2.gz').exists()
    kept = module.audit_list({'size': 100})['entries']
    assert {'live', 'stays'} <= {e['target'] for e in kept} and not {'gone', 'gone too'} & {e['target'] for e in kept}
    assert kept[0]['event'] == 'logs_cleaned' and kept[0]['target'] == 'audit log older than 30 days: 2 entries'
    module.logs_clean({'what': 'journal', 'keep': 24, 'password': PASSWORD}, Manager)
    assert j.commands[-2:] == [['journalctl', '--rotate'], ['journalctl', '--vacuum-time=24h']]
    # The last month of the audit log cannot be removed, whoever asks.
    for bad in ({'what': 'audit', 'keep': 7}, {'what': 'audit', 'keep': 0}, {'what': 'etc', 'keep': 1}, {'what': 'journal', 'keep': True}):
        with pytest.raises(ValueError):
            module.logs_clean({**bad, 'password': PASSWORD}, Manager)


def test_password_guards_what_shows_sign_ins(journal, monkeypatch):
    module, tmp, j = journal
    monkeypatch.setattr(module, 'from_service', lambda: True)
    for call in (lambda: module.logs_clean({'what': 'journal', 'keep': 24}, Manager), lambda: module.logs_clean({'what': 'audit', 'keep': 30, 'password': 'x'}, Manager),
                 lambda: module.logs_limits({'mb': 200}), lambda: module.logs_forward_set({'off': True})):
        with pytest.raises(ValueError, match='assword'):
            call()
    assert not j.commands


def test_audit_entries_written_during_a_clean_up_are_kept(journal):
    module, tmp, j = journal
    old = (datetime.now(timezone.utc) - timedelta(days=45)).isoformat()
    (tmp / 'audit.jsonl').write_text(''.join(json.dumps({'timestamp': old, 'event': 'client_added', 'target': str(n)}) + '\n' for n in range(3000)))
    stop, written = threading.Event(), []

    def write():
        while not stop.is_set():
            module.audit({'event': 'client_added', 'target': f'new {len(written)}'})
            written.append(1)
    thread = threading.Thread(target=write)
    thread.start()
    try:
        for _ in range(8): module.audit_clean(30)
    finally:
        stop.set(); thread.join()
    lines = (tmp / 'audit.jsonl').read_text().splitlines()
    assert len(lines) == len(written) > 0


def test_journal_limit(journal):
    module, tmp, j = journal
    module.logs_limits({'mb': '200', 'days': '30', 'password': PASSWORD})
    text = (tmp / 'journald.conf.d/90-awg31.conf').read_text()
    assert 'SystemMaxUse=200M\nRuntimeMaxUse=200M\nMaxRetentionSec=30day\n' in text and module.journal_limits() == {'mb': 200, 'days': 30}
    assert j.commands[-1] == ['systemctl', 'restart', 'systemd-journald.service']
    module.logs_limits({'mb': 0, 'days': '', 'password': PASSWORD})
    assert not (tmp / 'journald.conf.d/90-awg31.conf').exists()
    for bad in ({'mb': 10}, {'days': 400}, {'mb': 'x'}):
        with pytest.raises(ValueError):
            module.logs_limits({**bad, 'password': PASSWORD})


# ------------------------------------------------------------------ forwarding
class Server:
    """A log server on this machine: UDP, TCP or TLS."""

    def __init__(self, proto, context=None):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port, self.got, self.proto, self.context = self.sock.getsockname()[1], [], proto, context
        if proto != 'udp': self.sock.listen()
        self.sock.settimeout(5)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            if self.proto == 'udp':
                self.got.append(self.sock.recv(9000))
                return
            peer, _ = self.sock.accept()
            peer.settimeout(5)
            if self.context: peer = self.context.wrap_socket(peer, server_side=True)
            data = b''
            while chunk := peer.recv(65536): data += chunk
            self.got.append(data)
            peer.close()
        except OSError as exc: self.got.append(exc)

    def result(self):
        self.thread.join(8)
        self.sock.close()
        return self.got[0]


@pytest.fixture
def certificate(tmp_path):
    key, cert = tmp_path / 'key.pem', tmp_path / 'cert.pem'
    RUN(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
         '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    return key, cert


def settings(port, proto, **more):
    return dict(dict(host='localhost' if proto == 'tls' else '127.0.0.1', port=str(port), proto=proto, level='all', sources=['panel', 'audit'], password=PASSWORD), **more)


def test_syslog_transports(journal, certificate):
    module, tmp, j = journal
    for proto in ('udp', 'tcp'):
        server = Server(proto)
        module.logs_forward_set(settings(server.port, proto, test=True))
        got = server.result()
        assert got.startswith(b'<134>1 ') and b' awg31-panel - - - AmneziaWG' in got and (got.endswith(b'\n') is (proto == 'tcp'))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate[1], certificate[0])
    server = Server('tls', context)
    module.logs_forward_set(settings(server.port, 'tls', test=True, ca=certificate[1].read_text()))
    size, rest = server.result().split(b' ', 1)
    assert int(size) == len(rest)
    server = Server('tls', context)
    with pytest.raises(ValueError, match='did not accept'):                  # an unknown certificate is refused
        module.logs_forward_set(settings(server.port, 'tls', test=True))
    server.result()
    with pytest.raises(ValueError, match='did not accept'):
        module.logs_forward_set(settings(1, 'tcp', test=True))
    assert not (tmp / 'log-forward.json').exists(), 'a test saves nothing'
    for bad in (dict(host='a b'), dict(host='-x'), dict(port='0'), dict(proto='http'), dict(level='x'), dict(sources=[]), dict(sources=['ssh']), dict(ca='x')):
        with pytest.raises(ValueError):
            module.logs_forward_set(dict(settings(514, 'tcp'), **bad))


def test_forwarding_goes_on_from_the_same_place(journal, monkeypatch):
    module, tmp, j = journal
    monkeypatch.setattr(module, 'journal_end', lambda: 'start')
    commands, lines = [], [line(3, 'cannot reach 8.8.8.8', 'awg31-bot.service'), line(2, 'just a word', 'awg31-panel.service'), line(1, 'not ours', 'ssh.service')]

    class Popen:
        def __init__(self, cmd, **kwargs):
            commands.append(cmd)
            self.stdout = iter(x + '\n' for x in lines)

        def __enter__(self): return self
        def __exit__(self, *a): return False
        def kill(self): pass
    monkeypatch.setattr(module.subprocess, 'Popen', Popen)
    server = Server('tcp')
    module.logs_forward_set(settings(server.port, 'tcp', level='warning'))
    assert (tmp / 'log-forward.json').stat().st_mode & 0o777 == 0o600
    module.audit({'event': 'client_added', 'target': 'awg0/new'})
    # Nobody listens: the place stays, the reason is shown.
    monkeypatch.setattr(module, 'syslog_send', lambda *a: (_ for _ in ()).throw(ConnectionRefusedError(111, 'Connection refused')))
    assert module.logs_forward(Manager)['ok'] is False
    status = module.logs_forward_status()
    assert status['state']['error'] == 'Connection refused' and 'ca' not in status and json.loads((tmp / 'log-forward.state').read_text())['cursor'] == 'start'
    sent = []
    monkeypatch.setattr(module, 'syslog_send', lambda s, x: sent.extend(x))
    assert module.logs_forward(Manager)['sent'] == 3
    text = b'\n'.join(sent).decode()
    assert '<132>1 ' in text and 'cannot reach 8.8.8.x' in text and 'just a word' not in text and 'not ours' not in text
    assert 'event=client_added target=awg0/new' in text and 'event=logging_changed' in text
    assert '--after-cursor=start' in commands[-1] and 'UNIT=awg31-bot.service' in commands[-1] and '_TRANSPORT=kernel' not in commands[-1]
    lines.clear()
    assert module.logs_forward(Manager)['sent'] == 0 and commands[-1][5].startswith('--after-cursor=s=x')
    status = module.logs_forward_status()
    assert status['state']['today'] == 3 and status['state']['error'] == '' and status['enabled'] and status['host'] == '127.0.0.1'
    module.logs_forward_set({'off': True, 'password': PASSWORD})
    assert module.logs_forward_status() == {'enabled': False} and module.logs_forward(Manager) == {'ok': True, 'sent': 0}


# ------------------------------------------------------------------ Telegram
class Errors(FakeController):
    entries = []

    def __call__(self, command, data=None):
        if command == 'logs-errors' and command in sudo_list('AWG31_BOT_SUDO_COMMANDS'):
            self.log.append((command, data))
            return {'entries': [e for e in self.entries if e['at'] > data['since']]}
        return super().__call__(command, data)


def test_bot_tells_about_an_error_once(env, tmp_path, monkeypatch):
    _, api, _, now = env
    now[0] = time.mktime((2026, 12, 21, 23, 0, 0, 0, 0, -1))
    controller = Errors()
    config = {'token': 'x', 'admins': {ADMIN}, 'viewers': {5}, 'lang': 'en', 'events': {}, 'log_alerts': {'enabled': True, 'level': 'warning', 'repeat': 3600, 'quiet': True}}
    bot = bot_module.Bot(config, api=api, controller=controller, state_path=tmp_path / 's.json', clock=lambda: now[0])
    monkeypatch.setattr(bot_module, 'LOGS_NOW', tmp_path / 'logs-now.json')
    def error(text, **more): return dict(dict(source='server:awg0', level='error', text=text, count=1, detail='', at=now[0]), **more)
    controller.entries = [error('before it was on')]
    bot.check_logs()
    now[0] += 60
    controller.entries = [error('RTNETLINK answers: File exists'), error('failed <1> of 7')]
    bot.check_logs()
    sent = [p for m, p in api.calls if m == 'sendMessage']
    assert len(sent) == 1 and sent[0]['chat_id'] == ADMIN and sent[0]['disable_notification'] is True
    assert 'File exists' in sent[0]['text'] and 'failed &lt;1&gt; of 7' in sent[0]['text'] and 'before it' not in sent[0]['text']
    now[0] += 60
    controller.entries = [error('failed <2> of 9')]
    bot.check_logs()
    assert len(api.calls) == 1, 'the same words with other numbers'
    now[0] += 11 * 3600
    controller.entries = [error('failed <3> of 9')]
    bot.check_logs()
    assert len(api.calls) == 2 and api.calls[-1][1]['disable_notification'] is False
    bot_module.LOGS_NOW.write_text(json.dumps({'text': 'line 1'}))
    bot.queued_logs()
    assert api.files[-1][3] == b'line 1' and api.files[-1][1] == ADMIN and not bot_module.LOGS_NOW.exists()
    bot_module.LOGS_NOW.write_text(json.dumps({'test': True}))
    bot.queued_logs()
    assert 'test message' in api.calls[-1][1]['text']
    bot.config['log_alerts'] = {}
    bot.check_logs()
    assert 'logs_at' not in bot.state


def test_alert_settings(journal):
    module, tmp, j = journal
    good = dict(enabled=True, level='error', repeat=21600, quiet=False)
    with pytest.raises(ValueError, match='not connected'):
        module.telegram_logs({'settings': good}, Manager)
    (tmp / 'bot' / 'telegram.json').write_text(json.dumps(dict(token='t', admins=[1], digest='off')))
    module.telegram_logs({'settings': good}, Manager)
    assert json.loads((tmp / 'bot' / 'telegram.json').read_text())['log_alerts'] == good
    for bad in (None, dict(good, repeat=1), dict(good, level='all')):
        with pytest.raises(ValueError):
            module.telegram_logs({'settings': bad}, Manager)
    j.lines = [line(5, 'cannot start')]
    module.telegram_logs({'send': True, 'hours': 24}, Manager)
    assert 'cannot start' in json.loads((tmp / 'var/logs-now.json').read_text())['text']


def test_sudo_lists():
    panel, bot = sudo_list('AWG31_SUDO_COMMANDS'), sudo_list('AWG31_BOT_SUDO_COMMANDS')
    assert {'logs-view', 'logs-text', 'logs-storage', 'logs-clean', 'logs-limits', 'logs-forward-set', 'logs-forward-status', 'telegram-logs'} <= panel
    assert 'logs-errors' in bot and not {'logs-clean', 'logs-view', 'logs-forward-set', 'history-clean'} & bot and not {'history-clean', 'logs-forward'} & panel


# ------------------------------------------------------------------ pages
@pytest.fixture
def pages(journal, ui, diagnostic_db, monkeypatch):
    module, tmp, j = journal
    app, client, _ = ui
    old, calls = app.ctl, []
    j.lines = [line(3000 + n, 'getUpdates: timed out') for n in range(3)] + [
        line(700, 'RTNETLINK answers: File exists', 'awg-quick@awg0.service', 3), line(500, 'Traceback (most recent call last):'), line(500, '  File "<x>"'), line(499, 'KeyError: 1')]
    monkeypatch.setattr(module, 'journal_oldest', lambda: int(time.time()) - 5 * 86400)
    module.audit({'event': 'client_added', 'target': 'x'})

    def fake(op, data=None):
        data = dict(data or {})
        calls.append((op, data))
        if op == 'telegram-status': return {'configured': True, 'lang': 'en', 'admins': [1], 'viewers': []}
        try:
            if op in ('logs-view', 'logs-text'): return getattr(module, op.replace('-', '_'))(data, Manager)
            if op == 'logs-storage': return module.logs_storage(Manager)
            if op == 'logs-forward-status': return module.logs_forward_status()
        except ValueError as exc: raise RuntimeError(str(exc)) from exc
        if op == 'logs-clean': return {'ok': True, 'bytes': 1024} if data['what'] == 'journal' else {'ok': True, 'rows': 4}
        if op.startswith('logs-') or op == 'telegram-logs': return {'ok': True}
        if op == 'servers': return {'servers': [{'interface': 'awg0', 'subnet': '10.77.10.0/24', 'port': 51820, 'running': True}]}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    client.cookies.set('awg31_lang', 'en')
    return app, client, calls, module, tmp


def test_pages(pages):
    app, client, calls, module, tmp = pages
    page = client.get('/maintenance?tab=logs')
    assert page.status_code == 200 and '×3' in page.text and '/servers/awg0/network?view=issues' in page.text and 'File &quot;&lt;x&gt;&quot;' in page.text
    csrf = token(page)
    page = client.get('/maintenance?tab=logs&source=server:awg0&level=error&hours=168&query=rtnet')
    assert 'File exists' in page.text and 'KeyError' not in page.text
    assert ('logs-view', dict(source='server:awg0', level='error', hours=168, query='rtnet', since=0)) in calls
    client.get('/maintenance?tab=logs&source=;rm&level=x&hours=5')
    assert calls[-1][1].get('source') in (None, 'all')
    text = client.get('/maintenance/logs/download?source=bot')
    assert 'attachment; filename="awg31-bot-' in text.headers['content-disposition'] and 'KeyError' in text.text
    client.post('/maintenance/logs/view', data=dict(csrf=csrf, do='hide', source='bot', level='all', hours='24', query=''))
    page = client.get('/maintenance?tab=logs')
    assert 'KeyError' not in page.text and app.tr('en', 'lg_showall') in page.text
    client.post('/maintenance/logs/view', data=dict(csrf=csrf, do='telegram', source='bot'))
    assert ('telegram-logs' in [c[0] for c in calls])
    client.post('/maintenance/logs/view', data=dict(csrf=csrf, do='all'))
    assert 'KeyError' in client.get('/maintenance?tab=logs').text
    page = client.get('/maintenance?tab=log-storage')
    assert page.status_code == 200 and all(f'id="lg-{k}"' in page.text for k in ('journal', 'audit', 'connections', 'traffic'))
    reply = client.post('/maintenance/logs/clean', data=dict(csrf=csrf, what='audit', keep='30', password='pw'))
    assert ('logs-clean', dict(what='audit', keep=30, password='pw')) in calls and 'Records removed: 4' in reply.text
    client.post('/maintenance/logs/limits', data=dict(csrf=csrf, mb='200', days='30', password='pw'))
    assert ('logs-limits', dict(mb='200', days='30', password='pw')) in calls
    assert client.get('/maintenance?tab=log-forward').status_code == 200
    client.post('/maintenance/logs/forward', data=dict(csrf=csrf, do='save', host='h', port='6514', proto='tls', level='warning', s_vpn='1', ca='', password='pw'))
    assert ('logs-forward-set', dict(test=False, keep_ca=True, sources=['vpn'], host='h', port='6514', proto='tls', level='warning', ca='', password='pw')) in calls
    client.post('/maintenance/logs/alerts', data=dict(csrf=csrf, do='save', enabled='1', level='error', repeat='21600'))
    assert ('telegram-logs', dict(settings=dict(enabled=True, quiet=False, level='error', repeat=21600))) in calls
    for path in ('view', 'clean', 'limits', 'forward', 'alerts'):
        assert client.post('/maintenance/logs/' + path, data=dict(csrf='no')).status_code == 403


def test_pages_in_a_browser(pages):
    from test_csp_browser import serve_from, launch
    runtime = pytest.importorskip('playwright.sync_api')
    app, client, calls, module, tmp = pages
    errors = []
    with runtime.sync_playwright() as pw:
        browser = launch(pw, 'chromium')
        for width in (1440, 390):
            page = browser.new_page(viewport=dict(width=width, height=900))
            page.route('http://panel.test/**', serve_from(client))
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
            for tab in ('logs', 'log-storage', 'log-forward', 'connections', 'debug'):
                page.goto('http://panel.test/maintenance?tab=' + tab)
                assert page.evaluate('document.documentElement.scrollWidth') <= width, tab
                assert page.locator('.page-heading h1').inner_text() == 'Logs'
                near = page.evaluate("""() => [...document.querySelectorAll('.lg .nx-actions')].flatMap(row => { const b=[...row.querySelectorAll('.btn')].map(x=>x.getBoundingClientRect()),
                    edge=row.getBoundingClientRect().right; return b.length?[Math.abs(edge-Math.max(...b.map(x=>x.right))),...b.slice(1).map((x,i)=>Math.max(x.left-b[i].right,x.top-b[i].bottom)<7?99:0)]:[] })""")
                assert all(x < 2 for x in near), (tab, near)
            page.goto('http://panel.test/maintenance?tab=logs')
            assert page.evaluate("Math.abs(document.querySelector('.lg .nx-actions').getBoundingClientRect().right-document.querySelector('.lg-list').getBoundingClientRect().right)") < 2
        page = browser.new_page(viewport=dict(width=1440, height=900))
        page.route('http://panel.test/**', serve_from(client))
        page.goto('http://panel.test/maintenance?tab=log-storage')
        page.click('[data-modal-open=lg-audit]')
        assert not page.locator('#lg-audit [name=password]').is_visible() and page.locator('#lg-audit [name=keep]').count() == 4
        page.locator('#lg-audit .modal-close').first.click()
        page.clock.install()
        page.goto('http://panel.test/maintenance?tab=logs')
        page.check('[data-logs-auto]')
        module_lines = module.subprocess.run.__self__.lines
        module_lines.append(line(1, 'fresh words', 'awg31-panel.service'))
        page.clock.run_for(11000)
        page.get_by_text('fresh words').wait_for()
        page.select_option('[name=level]', 'error')
        page.wait_for_url('**level=error**')
        browser.close()
    assert not errors


def test_a_long_outage_loses_no_entry_of_the_audit_log(journal, monkeypatch):
    module, tmp, _ = journal
    monkeypatch.setattr(module, 'log_units', lambda m: {}); monkeypatch.setattr(module, 'journal_end', lambda: '')
    monkeypatch.setattr(module, 'FORWARD_LINES', 200)
    module.logs_forward_set(settings(514, 'tcp'))
    def write(first, last):
        for i in range(first, last): module.audit({'event': 'client_added', 'target': f'awg0/c{i}'})
    monkeypatch.setattr(module, 'syslog_send', lambda *a: (_ for _ in ()).throw(OSError(113, 'No route to host')))
    write(0, 150)
    assert module.logs_forward(None)['ok'] is False
    live = module.audit_file()
    live.with_name(live.name + '.1.gz').write_bytes(gzip.compress(live.read_bytes())); live.write_text('')      # the daily rotation
    write(150, 300)
    module.logs_forward(None)
    assert module.logs_forward_status()['state']['waiting'] >= 300
    sent = []
    monkeypatch.setattr(module, 'syslog_send', lambda s, x: sent.extend(x))
    module.logs_forward(None); assert 100 <= module.logs_forward_status()['state']['waiting'] <= 102
    module.logs_forward(None); module.logs_forward(None)
    names = re.findall(r'target=awg0/(c[0-9]+)', b'\n'.join(sent).decode())
    assert names == [f'c{i}' for i in range(300)] and module.logs_forward_status()['state']['waiting'] == 0
    # An entry whose time is earlier than that of the one before it (two writers) is sent as well.
    write(300, 301)
    early = json.dumps({'timestamp': '2020-01-01T00:00:00+00:00', 'event': 'client_added', 'target': 'awg0/early'})
    module.logs_forward(None)
    with live.open('a') as out: out.write(early + '\n')
    sent.clear(); module.logs_forward(None)
    assert len(sent) == 1 and b'awg0/early' in sent[0]
    sent.clear(); module.logs_forward(None); assert not sent
