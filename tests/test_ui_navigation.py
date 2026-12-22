"""UX regression tests: server navigation has one clear scope and no selector."""
import re
from test_workflows import ui


def test_server_sidebar_is_a_direct_link_list(ui):
    _, client, calls = ui
    home = client.get('/').text
    assert 'id="server-picker"' not in home
    assert '<select id="server-picker"' not in home
    assert home.count('class="instance-nav-link') == 2
    assert 'href="/servers/awg0/overview"' in home
    assert 'href="/servers/awg1/overview"' in home
    assert 'ЭКЗЕМПЛЯРЫ' in home
    assert 'ТЕКУЩИЙ СЕРВЕР' not in home
    assert 'class="instance-dash-grid"' in home
    assert home.count('class="instance-dashboard"') == 2
    assert 'class="fleet-stat"' not in home
    assert 'class="health-card"' not in home
    assert '2 серверов' in home and '2 из 2' in home  # the strip says "2 из 2" (was "2/2" in the bottom line)
    assert "f'2" not in home


def test_scoped_tabs_server_identity_and_separate_settings(ui):
    _, client, calls = ui
    p0 = client.get('/servers/awg0/settings').text
    p1 = client.get('/servers/awg1/settings').text
    assert 'СЕРВЕРЫ / AWG1' in p1
    assert '10.77.20.0/24' in p1 and '51821' in p1
    assert '10.77.10.0/24' in p0
    assert p1.count('<a class="server-tab') == 7
    for segment in ('overview', 'clients', 'addresses', 'network', 'monitoring', 'settings', 'ports'):
        assert f'href="/servers/awg1/{segment}"' in p1
    assert p1.count('class="server-tab active"') == 1
    assert 'Подключение</h2>' in p1
    assert 'action="/servers/awg1/settings/review"' in p1
    assert 'id="server-picker"' not in p1
    assert 'class="scope-banner"' not in p1
    assert 'class="stats-grid"' not in client.get('/servers/awg1/overview').text
    assert 'class="server-home-grid"' in client.get('/servers/awg1/overview').text


def test_ports_scope_and_access(ui, monkeypatch):
    app, client, calls = ui
    result = client.get('/servers/awg1/ports')
    assert result.status_code == 200 and ('port-status', {'interface': 'awg1'}) in calls
    assert 'class="server-tab active" href="/servers/awg1/ports"' in result.text
    assert 'UDP 51821' in result.text and 'UDP 34567' in result.text and 'LOG → DROP' in result.text
    assert 'TCP 8443' in result.text and '127.0.0.1:8080' in result.text
    assert '198.51.100.0/24' in result.text and 'Подтверждено 1 из 2' in result.text
    assert 'sudo awg31 firewall --check' in result.text
    assert client.get('/servers/awg99/ports').status_code == 404
    monkeypatch.setattr(app, 'is_admin', lambda request: False)
    calls.clear()
    assert client.get('/servers/awg0/ports').status_code == 403
    assert '/servers/awg0/ports' not in client.get('/servers/awg0/overview').text
    assert all(op != 'port-status' for op, _ in calls)


def test_diagnostics_is_one_grouped_list_and_privileged_actions_unchanged(ui):
    _, client, calls = ui
    html = client.get('/maintenance?tab=diagnostics').text
    assert '<h1>Обслуживание</h1>' in html
    assert '<h2>Диагностика</h2>' in html
    assert 'class="diag-list"' in html
    assert 'class="diag-row ' in html
    assert 'class="health-card ' not in html
    assert 'class="health-grid"' not in html
    assert 'href="/maintenance?tab=backups"' in html
    assert 'name="csrf"' in client.get('/maintenance?tab=backups').text
    assert 'action="/maintenance/backup/delete"' in client.get('/maintenance?tab=backups').text


def test_css_mobile_layout_and_no_selector_js(ui):
    _, client, calls = ui
    css = client.get('/assets/md3.css').text
    js = client.get('/assets/panel.js').text
    assert 'grid-template-columns:248px minmax(0,1fr)' in css
    assert '.server-tabs' in css and '.instance-nav-list' in css
    assert '.diag-row' in css and '.instance-dashboard' in css
    assert '@media(max-width:650px)' in css
    assert 'server-picker' not in js
    assert 'nav-open' in js
    home = client.get('/').text
    assert re.search(r'md3\.css\?v=[0-9a-f]{12}"', home)
    assert re.search(r'panel\.js\?v=[0-9a-f]{12}"', home)
    english = client.get('/lang/en?next=%2Fservers%2Fawg1%2Fsettings')
    assert english.status_code == 200
    text = english.text
    assert 'Settings' in text and 'Clients' in text
