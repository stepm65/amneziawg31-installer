"""0.42: the Status card of a server page: up time, live speed, the last day of traffic, clients by state,
what needs attention; the most active clients and the last events under it."""
import subprocess
import time

from test_v015 import ctl, db  # noqa: F401  (pytest fixture)
from test_workflows import ui  # noqa: F401  (pytest fixture)


def test_overview_data_bins_the_day_and_ranks_clients(db, monkeypatch):
    con, call, _ = db
    now = int(time.time())
    con.executemany('INSERT INTO traffic_samples VALUES(?,?,?)', [(now - 600, 100, 200), (now - 300, 50, 50), (now - 90000, 999, 999)])
    hour = now - now % 3600
    con.executemany('INSERT INTO client_traffic VALUES(?,?,?,?)',
                    [('alpha', hour, 10, 10), ('beta', hour, 500, 500), ('gamma', hour, 0, 0), ('delta', hour, 70, 0),
                     ('omega', hour, 1, 1), ('alpha', hour - 90000, 9999, 9999)])
    con.commit()
    monkeypatch.setattr(ctl, 'service_uptime', lambda: 1234)
    data = ctl.overview_data(con)
    assert sum(p['rx'] for p in data['points']) == 150 and data['bucket'] == 1800 and data['started'] == 1234
    assert [x['name'] for x in data['top']] == ['beta', 'delta', 'alpha']                 # the old hour and zero traffic stay out


def test_service_uptime_comes_from_systemd(monkeypatch, tmp_path):
    shown = 'ActiveState=active\nActiveEnterTimestampMonotonic=100000000\n'
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], 0, shown, ''))
    real = ctl.Path
    monkeypatch.setattr(ctl, 'Path', lambda p: (tmp_path / 'uptime') if p == '/proc/uptime' else real(p))
    (tmp_path / 'uptime').write_text('400.0 1000.0\n')
    assert abs(ctl.service_uptime() - (time.time() - 300)) < 5
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], 0, 'ActiveState=inactive\n', ''))
    assert ctl.service_uptime() is None


def test_the_status_card_shows_the_day_and_what_needs_attention(ui):
    app, client, calls = ui
    original = app.ctl
    now = int(time.time())
    def fake(op, data=None):
        if op == 'overview':
            return {'started': now - 3 * 86400 - 4 * 3600, 'bucket': 1800,
                    'points': [{'ts': now - 3600, 'rx': 1 << 20, 'tx': 3 << 20}],
                    'top': [{'name': 'main pc', 'rx': 5 << 30, 'tx': 0}]}
        if op == 'audit-search':
            return {'entries': [{'timestamp': '2026-12-09T10:00:00', 'event': 'client_added', 'target': 'awg0/new'},
                                {'timestamp': '2026-12-09T09:00:00', 'event': 'client_added', 'target': 'awg01/other'},
                                {'timestamp': '2026-12-09T08:00:00', 'event': 'server_settings_changed', 'target': 'awg0'}]}
        return original(op, data)
    app.ctl = fake
    page = client.get('/servers/awg0').text
    card = page.split('status-card')[1].split('</section>')[0]
    assert 'Работает 3 д 4 ч' in card and 'data-live-rate data-url="/servers/awg0/api/traffic"' in card
    assert '<svg class="status-spark"' in card and '4.0 MiB' in card
    assert 'href="/servers/awg0/clients?chip=online"' in card and 'href="/servers/awg0/clients?flag=quota_near"' in card
    assert 'Требует внимания' in card or 'Всё в порядке' in card
    second = page.split('server-home-second')[1]
    assert 'href="/servers/awg0/clients/main%20pc"' in second and '5.0 GiB' in second
    assert 'awg0/new' in second and 'awg01/other' not in second and 'href="/maintenance?tab=audit&query=awg0"' in second
    clients = client.get('/servers/awg0/clients?flag=quota_near').text
    assert '<option value="quota_near">' in clients and '<option value="recent">' in clients


def test_the_card_still_shows_when_the_overview_fails(ui):
    app, client, calls = ui
    original = app.ctl
    def fake(op, data=None):
        if op in ('overview', 'audit-search'): raise RuntimeError('down')
        return original(op, data)
    app.ctl = fake
    page = client.get('/servers/awg0')
    assert page.status_code == 200 and 'status-card' in page.text and 'status_no_history' not in page.text
