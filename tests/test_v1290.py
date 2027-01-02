"""1.29: a site whose router is gone is one message, and the DNS statistics are kept as long as wanted."""
import json
import sqlite3
import time

import pytest
from test_controller import ctl
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_telegram_bot import ADMIN, TOKEN, FakeApi, FakeController, bot_module
from test_v1260_dns import dns, home  # noqa: F401
from test_workflows import token, ui  # noqa: F401

OWN, CAMERA, NAS, TILL = '10.77.10.2', '192.0.2.9', '192.0.2.10', '192.0.2.11'


class Site:
    """The router alpha with three devices behind it, and the bot that reads what the checks report."""

    def __init__(self, con, monkeypatch, tmp_path, own=True, hosts=True, options=None):
        self.con, self.silent, self.slow, self.handshake, self.now = con, set(), set(), None, int(time.time())
        rules = dict(packets=10, interval=60, rtt=200, loss=10, jitter=0, fail=3, restore=1, repeat=0, notify=own, inherit=False, host=CAMERA,
                     hosts=[dict(ip=ip, label=label, notify=hosts) for ip, label in ((CAMERA, 'Camera'), (NAS, 'NAS'), (TILL, 'Till'))])
        con.execute("UPDATE clients SET monitor=?,monitor_state='{}'", (json.dumps(rules),)); con.commit()
        monkeypatch.setattr(ctl._time, 'time', lambda: self.now)
        monkeypatch.setattr(ctl, 'mtu_route_active', lambda *a: True)
        monkeypatch.setattr(ctl, 'quality_ping', lambda ip, n: [None if ip in self.silent else 400 if ip in self.slow else 20] * n)
        monkeypatch.setattr(ctl, 'live_stats', lambda: {'abc': {'endpoint': '', 'handshake': self.now - 30 if self.handshake is None else self.handshake}})
        self.api, self.controller, self.sent = FakeApi(), FakeController(), 0
        config = {'token': TOKEN, 'admins': {ADMIN}, 'lang': 'en', 'api_base': 'https://api.telegram.org', 'events': {'mon_poor': True}}
        config['monitor_options'] = {'lan': True, **({'insight': options} if options is not None else {})}
        self.bot = bot_module.Bot(config, api=self.api, controller=self.controller, state_path=tmp_path / 's.json', clock=lambda: float(self.now))
        self.bot.check_audit()

    def run(self, cycles=1):
        """The messages of so many minutes."""
        before = len(self.api.texts())
        for _ in range(cycles):
            self.now += 60
            details = []
            alerts = ctl.monitor_run(details)
            assert len(alerts) == len(details)
            for (event, who), info in zip(alerts, details):
                self.sent += 1
                self.controller.audit.append({'timestamp': f'2027-01-01T00:00:00.{self.sent:06}', 'event': event, 'target': f'awg0/{who}', 'monitor': json.loads(json.dumps(info))})
            self.bot.check_audit()
        return self.api.texts()[before:]

    def gone(self): self.silent, self.handshake = {OWN, CAMERA, NAS, TILL}, self.now
    def back(self, *still): self.silent, self.handshake = set(still), None
    def open(self): return {r[0] for r in self.con.execute('SELECT target FROM monitor_incidents WHERE finish IS NULL')}


@pytest.fixture
def site(diagnostic_db, monkeypatch, tmp_path):  # noqa: F811
    def make(**more):
        made = Site(diagnostic_db, monkeypatch, tmp_path, **more); assert made.run(2) == []
        return made
    return make


def test_a_router_that_is_gone_is_one_message_with_its_devices(site):
    s = site(); s.gone()
    said = s.run(10)
    assert len(said) == 1 and 'No reply' in said[0] and 'Silent behind it · 3/3\nCamera · 192.0.2.9, NAS · 192.0.2.10, Till · ' in said[0]
    assert s.open() == {OWN, CAMERA, NAS, TILL}                                       # the journal knows about each of them
    s.back()
    said = s.run(8)
    assert len(said) == 1 and 'Connection restored' in said[0] and 'behind' not in said[0] and s.open() == set()


def test_a_device_that_does_not_come_back_gets_its_own_message(site):
    s = site(); s.gone(); s.run(5); s.back(NAS)
    said = s.run(2)
    assert len(said) == 1 and 'Still silent behind it · 1/3\nNAS' in said[0]
    late = s.run(6)
    assert len(late) == 1 and 'No reply' in late[0] and 'NAS' in late[0]
    rows = s.con.execute("SELECT COUNT(*) FROM monitor_incidents WHERE target=? AND kind='down'", (NAS,)).fetchone()[0]
    assert rows == 1 and s.open() == {NAS}                                            # one incident, from the first minute on
    s.back()
    assert ['Connection restored' in x for x in s.run(3)] == [True]


def test_devices_alone_are_reported_together_and_one_by_one(site):
    s = site(); s.silent = {CAMERA, NAS, TILL}
    said = s.run(6)
    assert len(said) == 1 and 'Devices do not reply · 3' in said[0] and 'Camera · 192.0.2.9, NAS' in said[0] and 'The client itself is connected' in said[0]
    s.silent = {TILL}
    assert [x.split('\n')[0] for x in s.run(2)] == ['<b>Devices reply again · 2</b>']
    s.silent = set()
    assert len(said := s.run(2)) == 1 and 'Till' in said[0]
    # A device that failed before the router did was reported, and its return is told as well.
    s.silent = {TILL}; assert len(s.run(4)) == 1
    s.gone(); assert len(s.run(6)) == 1
    s.back(); assert sorted('Till' in x for x in s.run(3)) == [False, True]


def test_a_router_without_ping_does_not_hide_its_devices(site):
    s = site(own=False); s.silent = {OWN}                                             # it never replies to ping, but the tunnel lives
    assert s.run(20) == []
    s.silent = {OWN, NAS}
    assert len(said := s.run(5)) == 1 and 'NAS' in said[0]
    s.silent = {OWN, CAMERA, NAS, TILL}                                               # every device is off, the handshakes go on
    assert len(said := s.run(5)) == 1 and 'Devices do not reply · 2' in said[0]


def test_only_the_devices_are_to_be_reported(site):
    s = site(own=False); s.gone()
    said = s.run(8)
    assert len(said) == 1 and 'Silent behind it · 3/3' in said[0]                     # otherwise nobody would hear about the outage
    s.back()
    assert len(said := s.run(4)) == 1 and 'Connection restored' in said[0]
    s = site(own=False, hosts=False); s.gone()
    assert s.run(8) == []


def test_it_can_be_switched_off_and_a_slow_link_counts_once(site):
    s = site(options={'mass': True, 'worse': False, 'branch': False}); s.gone()
    assert len(s.run(6)) == 4
    s.back(); assert len(s.run(4)) == 4
    s = site(); s.slow = {OWN, CAMERA, NAS, TILL}
    assert len(said := s.run(6)) == 1 and 'Link degraded' in said[0]
    s.slow = {CAMERA}
    assert sum('Camera' in x for x in s.run(6)) == 1


def test_devices_are_named_only_when_that_is_allowed(site):
    s = site(); s.bot.config['monitor_options']['lan'] = False
    s.gone(); said = s.run(5)
    assert len(said) == 1 and 'Silent behind it · 3/3' in said[0] and 'Camera' not in said[0]
    s.back(); s.run(3); s.silent = {CAMERA, NAS}; said = s.run(4)
    assert len(said) == 1 and 'Devices do not reply · 2' in said[0] and 'NAS' not in said[0] and '192.0' not in said[0]


def test_a_pair_of_sites_says_nothing_on_top(site, monkeypatch):
    s = site()
    away = lambda: ctl.clients_away(s.con, {'alpha', 'nobody'})  # noqa: E731
    assert away() == set()
    s.gone(); s.run(2); assert away() == set()                                        # not reported yet
    s.run(1); assert away() == {'alpha'}
    s.handshake = None; s.now += 200; assert away() == set()
    sample = ctl.nx_sample({'opts': dict(interval=60, minimum=1, windows=1, silence=60, recover=1, notify=True, one=True, quiet=True, blocked=True, back=True, repeat=0)}, {}, [[0, 0, 0], [0, 0, 0]], s.now, muted=True)
    assert sample[1] is None and sample[0]['warning'] == 'quiet'


# ------------------------------------------------------------------ the statistics of the DNS filter
def rows(name='stops'): return sqlite3.connect(dns.lists_dir() / 'stats.sqlite3').execute(f'SELECT * FROM {name} ORDER BY 1,2,3').fetchall()


def test_how_long_the_counts_stay(home):  # noqa: F811
    hour = int(time.time()) // 3600
    assert dns.storage() == {'rows': 0, 'bytes': 0, 'oldest': 0, 'hours': 48, 'names': True} and dns.clean(0) == 0
    for wrong in ((36, True), (48, 1), ('48', True), (True, True)):
        with pytest.raises(ValueError): dns.keep(*wrong)
    dns.keep(720, True)
    for age in (700, 100, 30, 1): dns.flush({('awg0', 'k', 'ads.example'): 2}, {'awg0': 10}, now=(hour - age) * 3600)
    dns.expire()
    found = dns.storage()
    assert found['rows'] == 8 and found['oldest'] == (hour - 700) * 3600 and found['bytes'] > 0
    clients = [{'key': 'k', 'name': 'phone'}]
    assert [dns.day_stats('awg0', clients, hours=n)['blocked'] for n in (24, 48, 168, 720)] == [2, 4, 6, 8]
    dns.keep(168, True)
    assert len(rows()) == 3
    assert dns.clean(24) == 4 and len(rows()) == 1 and dns.clean(0) == 2 and rows() == rows('asked') == []


def test_the_names_of_sites_are_not_written_when_not_wanted(home):  # noqa: F811
    now = time.time()
    dns.flush({('awg0', 'k', 'secret-a.example'): 2, ('awg0', 'k', 'secret-b.example'): 3, ('awg0', 'm', 'secret-a.example'): 1}, {'awg0': 9}, now)
    dns.keep(48, False)
    hour = int(now) // 3600
    assert rows() == [(hour, 'awg0', 'k', '', 5), (hour, 'awg0', 'm', '', 1)]
    dns.flush({('awg0', 'k', 'secret-c.example'): 4, ('awg0', 'k', 'secret-d.example'): 1}, {}, now)
    assert rows()[0][4] == 10 and b'secret' not in (dns.lists_dir() / 'stats.sqlite3').read_bytes()
    found = dns.day_stats('awg0', [{'key': 'k', 'name': 'phone'}])
    assert found['top'] == [] and found['blocked'] == 11 and found['by_client'] == {'phone': 10}
    assert dns.load()['stats'] == {'hours': 48, 'names': False} and dns.kept({'hours': 5, 'names': 'x'}) == {'hours': 48, 'names': True}


def test_storage_page(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    old, sent = app.ctl, []
    def ctl_(op, data=None):
        if op == 'logs-storage': return dict(old(op, data), dns={'rows': 1200, 'bytes': 65536, 'oldest': 1797000000, 'hours': 168, 'names': False})
        if op in ('logs-dns', 'logs-clean'): sent.append((op, data)); return {'ok': True, 'rows': 7}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', ctl_); client.cookies.set('awg31_lang', 'en')
    page = client.get('/maintenance?tab=log-storage')
    assert 'id="dns-keep"' in page.text and 'data-modal-open="lg-dns"' in page.text and '<option value="168" selected' in page.text
    csrf = token(page)
    client.post('/maintenance/logs/dns', data={'csrf': csrf, 'hours': '720', 'names': 'on'}); client.post('/maintenance/logs/dns', data={'csrf': csrf, 'hours': 'x'})
    client.post('/maintenance/logs/clean', data={'csrf': csrf, 'what': 'dns', 'keep': '1'})
    assert sent == [('logs-dns', {'hours': 720, 'names': True}), ('logs-dns', {'hours': 0, 'names': False}), ('logs-clean', {'what': 'dns', 'keep': 1, 'password': ''})]
    assert client.post('/maintenance/logs/dns', data={'csrf': 'x', 'hours': '48'}).status_code == 403


def test_the_journal_marks_devices_that_were_away_with_their_client(ui):  # noqa: F811
    from types import SimpleNamespace
    app, _, _ = ui
    view = app.MonitorView(SimpleNamespace(query_params={}, cookies={}, session={}, headers={}, state=SimpleNamespace(), url=SimpleNamespace(path='/monitor')))
    peer = dict(iface='awg0', name='office', ip=OWN, group='', hosts=[])
    def event(target, start, finish=None): return dict(iface='awg0', name='office', target=target, kind='down', start=view.now - start, finish=finish and view.now - finish, id=start)
    page = view.journal([peer], ['awg0'], [event(OWN, 900, 300), event(CAMERA, 890, 200), event(NAS, 100)], [])
    mark = view.mt('withclient')
    assert page.count(mark) == 1 and page.index(CAMERA) < page.index(mark) and page.index(NAS) < page.index(CAMERA)
