"""1.18: one network map with a list, groups that fold, a route on the diagram and conflicts on the cards."""
import csv
import io
import json
import re
import time
import pytest
from test_controller import ctl
from test_diagnostics111 import diagnostic_db
from test_monitor140 import monitored, ui, token
from test_network150 import second


@pytest.fixture
def net(monitored, monkeypatch):
    """Two routers with networks and as many plain devices as the test asks for."""
    app, client, con = monitored
    second(con)
    extra = []
    old = app.ctl

    def fake(op, data=None):
        state = old(op, data)
        if op == 'list':
            state['clients'].append(dict(name='beta', ip='10.77.10.3', stats={}, enabled=True, routed_subnets='192.0.2.16/29'))
            state['clients'] += [dict(name=n, ip=ip, stats=dict(handshake=int(time.time()) - 20, received=5, sent=9), enabled=on, routed_subnets='', **more) for n, ip, on, more in extra]
        return state
    monkeypatch.setattr(app, 'ctl', fake)
    client.cookies.set('awg31_lang', 'en')
    return app, client, con, extra


def groups(html):
    return re.findall(r'class="tm-group" data-group="([^"]*)"', html)


def test_routers_and_devices_then_named_groups(net):
    app, client, con, extra = net
    extra.append(('phone', '10.77.10.20', True, {}))
    extra.append(('old', '10.77.10.21', False, {}))
    html = client.get('/servers/awg0/network').text
    assert groups(html) == ['routers', 'devices']
    row = html[html.index('class="tm-row" data-name="phone"'):]
    assert 'data-state="online"' in row[:300] and 'data-rx="5"' in row[:300]
    assert 'data-state="off"' in html[html.index('class="tm-row" data-name="old"'):][:300]
    # Any named group switches to the user's own groups, the rest go last without a name.
    extra[0][3]['group_name'] = 'Staff'
    html = client.get('/servers/awg0/network').text
    assert groups(html) == ['Staff', ''] and 'data-fold="30"' in html


def test_conflicts_are_marked_and_measurements_may_be_missing(net, monkeypatch):
    app, client, con, extra = net
    old = app.ctl

    def clash(op, data=None):
        if op == 'monitor-set' and data.get('action') == 'nx-issues':
            return dict(items=[dict(kind='overlap', name='beta', net='192.0.2.16/29')], rules={}, at=1)
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', clash)
    html = client.get('/servers/awg0/network').text
    assert 'data-net="192.0.2.16/29" data-tone="down"' in html
    assert app.tr('en', 'tm_clash') in client.get('/servers/awg0/network?view=list').text

    def broken(op, data=None):
        if op == 'monitor-set': raise RuntimeError('busy')
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', broken)
    page = client.get('/servers/awg0/network')
    assert page.status_code == 200 and app.tr('en', 'tm_failed') in page.text and 'data-net="192.0.2.16/29"' in page.text


def test_list_csv_and_phone(net):
    app, client, con, extra = net
    extra.append(('phone', '10.77.10.20', True, {}))
    reply = client.get('/servers/awg0/network?view=list&csv=1')
    assert reply.headers['content-type'].startswith('text/csv')
    rows = list(csv.reader(io.StringIO(reply.text.lstrip('\ufeff')), delimiter=';'))
    assert {r[0] for r in rows[1:]} == {'alpha', 'beta', 'phone'} and all(len(r) == 8 for r in rows)
    mobile = {'user-agent': 'Mozilla/5.0 (iPhone) Mobile/15E148'}
    assert 'data-tm-table' in client.get('/servers/awg0/network', headers=mobile).text
    for path in ('?view=map', '?client=beta', '?ip=192.0.2.17'):
        assert 'tm-board' in client.get('/servers/awg0/network' + path, headers=mobile).text
    assert client.get('/servers/awg0/network?view=else').status_code == 404


def test_viewer_sees_networks_but_no_measurements(net, monkeypatch):
    app, client, con, extra = net
    monkeypatch.setattr(app, 'is_admin', lambda request: False)
    old = app.ctl
    asked = []
    monkeypatch.setattr(app, 'ctl', lambda op, data=None: (asked.append(op), old(op, data))[1])
    html = client.get('/servers/awg0/network').text
    assert '192.0.2.16/29' in html and 'monitor-set' not in asked
    assert 'data-tm-route' not in html and 'mx-dialog' not in html and '/diagnostics' not in html and 'data-nx-op' not in html
    assert client.get('/servers/awg0/network?view=route').status_code == 404
    assert client.get('/servers/awg0/network?view=issues').status_code == 404


def test_one_end_may_be_the_vpn_address(diagnostic_db):
    con = diagnostic_db
    second(con)
    data = dict(kind='hosts', a='alpha', b='beta', aip='10.77.10.2', bip='192.0.2.17')
    a, b = ctl.nx_targets(con, data)[:2]
    assert (a['scope'], b['scope']) == ('10.77.10.2/32', '192.0.2.17/32')
    with pytest.raises(ValueError):
        ctl.nx_targets(con, dict(data, aip='10.77.10.3'))


def test_map_in_a_browser(net):
    from test_csp_browser import serve_from, launch
    runtime = pytest.importorskip('playwright.sync_api')
    app, client, con, extra = net
    extra += [(f'pc{i}', f'10.77.10.{20 + i}', True, {}) for i in range(3)]
    ctl.monitor_set(con, dict(action='nx-save', kind='lan', a='alpha', b='beta', anet='192.0.2.8/29', bnet='192.0.2.16/29', label='Sites', opts=ctl.NX_OPTIONS))
    get, posts, errors = serve_from(client), [], []

    def handle(route):
        if route.request.method != 'POST': return get(route)
        posts.append(route.request.post_data)
        route.fulfill(status=200, content_type='application/json', body=json.dumps(dict(
            status='done', at=1, token='t', count=10, routes=[True, True], firewall=['accept', 'drop'], forward=True,
            echoes=[dict(received=10, avg=19.4, loss=0), None], flows=[[42, 1000, 1], [0, 0, 0]], rough=False)))
    with runtime.sync_playwright() as pw:
        browser = launch(pw, 'chromium')
        page = browser.new_page(viewport=dict(width=1440, height=900))
        page.set_default_timeout(10000)
        page.route('http://panel.test/**', handle)
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.on('dialog', lambda d: d.accept())
        page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
        page.goto('http://panel.test/servers/awg0/network')
        rows, lines = page.locator('.tm-row:visible'), page.locator('.tm-lines path.tm-l')
        assert rows.count() == 5 and lines.count() == 5 + 2 + 1 and page.locator('.tm-pair').count() == 1
        # A device behind a client is found by its address.
        page.fill('[data-tm-search]', '192.0.2.18')
        assert rows.count() == 1 and rows.first.get_attribute('data-name') == 'beta'
        page.fill('[data-tm-search]', '')
        page.click('.tm-row[data-name=beta] .tm-node')
        assert page.locator('[data-tm-panel=info] h2').inner_text() == 'beta'
        # Folded groups are remembered; a search still looks inside them.
        page.click('[data-tm-fold]')
        assert rows.count() == 0 and lines.count() == 2
        page.reload()
        assert rows.count() == 0
        page.fill('[data-tm-search]', 'pc1')
        assert rows.count() == 1
        page.fill('[data-tm-search]', '')
        page.click('[data-tm-fold]')
        # The route: from a device behind a client to another client's VPN address.
        page.click('[data-tm-route]')
        page.fill('[data-tm-end=a]', '8.8.8.8')
        page.fill('[data-tm-end=b]', 'beta')
        page.click('[data-nx-op=route] [type=submit]')
        assert '8.8.8.8' in page.locator('.tm-wrong').inner_text() and not posts
        page.fill('[data-tm-end=a]', '192.0.2.9')
        page.click('[data-nx-op=route] [type=submit]')
        page.locator('[data-tm-panel=route] .tm-line').first.wait_for()
        assert len(posts) == 1 and all(x in posts[0] for x in ('hosts', '192.0.2.9', '10.77.10.3'))
        assert page.locator('.tm-row.is-on').count() == 2 and page.locator('.tm-l-on').count() == 3
        assert page.locator('[data-tm-panel=route] .tm-c-down').first.inner_text() == 'DROP'
        page.click('[data-tm-close]')
        assert page.locator('.tm-row.is-on').count() == 0 and page.locator('.tm-l-dim').count() == 0
        # Fresh data keeps what is chosen.
        page.click('.tm-row[data-name=beta] .tm-node')
        extra.append(('late', '10.77.10.40', True, {}))
        page.clock.install()
        page.reload()
        page.click('.tm-row[data-name=beta] .tm-node')
        extra.append(('later', '10.77.10.41', True, {}))
        page.clock.run_for(31000)
        page.locator('.tm-row[data-name=later]').wait_for()
        assert page.locator('[data-tm-panel=info] h2').inner_text() == 'beta'
        # Many clients: the groups start folded.
        extra += [(f'n{i}', f'10.77.10.{60 + i}', True, {}) for i in range(30)]
        many = browser.new_context().new_page()
        many.route('http://panel.test/**', handle)
        many.goto('http://panel.test/servers/awg0/network')
        assert many.locator('.tm-row:visible').count() == 0 and many.locator('.tm-group.is-folded').count() == 2
        many.goto('http://panel.test/servers/awg0/network?client=n5')
        assert many.locator('.tm-row[data-name=n5]').is_visible()
        # The list sorts and filters on the spot.
        page.goto('http://panel.test/servers/awg0/network?view=list')
        first = page.locator('.tm-item:visible').first
        page.click('[data-tm-sort="1"]')
        assert first.get_attribute('data-ip') == '10.77.10.2'
        page.click('[data-tm-sort="1"]')
        assert first.get_attribute('data-ip') == '10.77.10.89'
        page.check('[data-tm-nets]')
        assert page.locator('.tm-item:visible').count() == 2 and '2' in page.locator('[data-tm-count]').inner_text()
        browser.close()
    assert not errors
