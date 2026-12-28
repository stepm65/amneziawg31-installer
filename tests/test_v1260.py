"""1.26: the network as a tree on the front page, the notices, the menu in the top bar."""
import html
import json
import re
import time
import types
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from browsers import ENGINES, launch
from test_v015 import ctl, db, row  # noqa: F401
from test_v1210 import client, fleet  # noqa: F401
from test_v1220 import serve
from test_workflows import token, ui  # noqa: F401


def test_the_front_page_has_the_tree_and_the_load_beside_it(fleet):  # noqa: F811
    _, http, _ = fleet
    page = http.get('/?view=network').text
    assert 'id="net-tree"' in page and 'class="host-kpi"' not in page and 'style=' not in page
    assert page.count('data-tree-start=') == 4                                    # shown by the script for a stopped server only
    first = http.get('/').text                                                    # the load comes first, as it always did
    assert first.count('class="host-kpi"') == 4 and 'id="net-tree"' not in first and '/?view=load' not in page and 'Collecting data…' in first and 'Сбор' not in first
    assert re.search(r'<a class="server-tab active" href="/" aria-current=page>Load</a><a class="server-tab" href="/\?view=network">', first)
    assert http.get('/?view=load').status_code == 200 and all('id="home-notices"' in x for x in (first, page))
    assert http.get('/?view=other').status_code == 404


def test_what_needs_attention(fleet, monkeypatch):  # noqa: F811
    app, http, seen = fleet
    monkeypatch.setattr(app, 'newer_release', lambda: '99.0.0')
    page = http.get('/').text
    assert '2 notices' in page and 'awg3 is stopped' in page and 'action="/server/awg3/start"' in page and 'Version 99.0.0 is out' in page
    old = app.ctl
    app.ctl = lambda op, data=None: {'enabled': False} if op == 'backup-encryption' else old(op, data)
    assert 'Backups are not encrypted' in http.get('/').text
    seen['admin'] = False                                                         # a viewer is told, but has nothing to press
    page = http.get('/?view=network').text
    assert '1 notice<' in page and 'awg3 is stopped' in page and 'action="/server/' not in page and 'Version 99' not in page
    app.ctl = lambda op, data=None: {'servers': []} if op == 'servers' else old(op, data)
    page = http.get('/?view=network').text
    assert 'All good' in page and 'Create a server' in page and 'net-tree' not in page


def test_the_words_for_numbers(ui):  # noqa: F811
    app = ui[0]
    said = [app.count_word(n, 'ru', 'home_notices_n') for n in (1, 3, 5, 11, 22)]
    assert said == ['1 замечание', '3 замечания', '5 замечаний', '11 замечаний', '22 замечания']


def test_names_are_sent_for_the_tree_only_and_without_keys(fleet):  # noqa: F811
    _, http, _ = fleet
    plain, tree = http.get('/api/overview/telemetry').json(), http.get('/api/overview/telemetry?tree=1').json()
    assert all('list' not in s for s in plain['instances'])
    assert tree['instances'][0]['list'] == [['laptop', 1, 1, 2], ['office', 1, 1, 2]]
    assert TestClient(fleet[0].app).get('/api/overview/telemetry?tree=1').status_code == 401


@pytest.mark.parametrize('engine', ENGINES)
def test_the_tree_shows_measured_traffic(fleet, engine):  # noqa: F811
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'en')
    reads, broken = [], []
    many = [[f'phone-{i}', 0, 0, 1] for i in range(9)]
    def answer(route):
        if broken: return route.fulfill(status=503, body='')
        reads.append(1); k = len(reads)
        clients = {'awg0': [['tv', k * 10**7, 0, 2], ['evil<b>', 5, 5, 2]], 'awg1': many, 'awg2': [], 'awg3': [['guest', 0, 0, 2]]}
        body = dict(cpu_total=1000 * k, cpu_idle=750 * k, mem_total=100, mem_available=20, disk_total=100, disk_free=5,
                    instances=[dict(interface=n, running=n != 'awg3', clients=len(c), list=c) for n, c in clients.items()])
        route.fulfill(content_type='application/json', body=json.dumps(body))
    base = serve(web, [])
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            for width, height in ((1440, 900), (390, 844)):
                reads.clear()
                page = browser.new_page(viewport=dict(width=width, height=height)); errors = []
                page.on('pageerror', lambda e: errors.append(str(e)))
                page.on('console', lambda m: errors.append(m.text) if m.type == 'error' and '503' not in m.text else None)
                page.route('http://localhost/**', lambda r: answer(r) if urlsplit(r.request.url).path == '/api/overview/telemetry' else base(r))
                page.goto('http://localhost/?view=network')
                page.wait_for_selector('.net-run:not([data-pace="0"])', state='attached')
                assert page.locator('.net-total').text_content() != '0'
                assert page.locator('.net-value').all_text_contents() == ['25%', '80%', '95%']
                assert page.locator('.net-arc[data-level=crit]').count() == 1 and page.locator('.net-arc[data-level=warn]').count() == 1
                assert page.locator('.net-client').count() == 2 + 5 + 0 + 1       # nine phones: four by name and one for the rest
                assert '5 more' in page.locator('#net-tree svg').text_content() and 'evil<b>' in page.locator('#net-tree svg').text_content()
                assert page.locator('.net-client[href="/servers/awg0/clients/tv"]').count() == 1
                size = {n: float(page.locator(f'.net-client[href="/servers/awg0/clients/{n}"] circle').get_attribute('r')) for n in ('tv', 'evil%3Cb%3E')}
                assert size['tv'] > size['evil%3Cb%3E']
                assert page.locator('[data-tree-start=awg3] button').is_visible() and not page.locator('[data-tree-start=awg0] button').is_visible()
                assert page.evaluate('document.documentElement.scrollWidth') <= width
                bar = page.locator('.main-nav').bounding_box()
                assert bar['y'] < 60 if width > 900 else abs(bar['y'] + bar['height'] - height) < 1.5
                page.locator('.net-server').nth(1).click()
                page.wait_for_url('**/servers/awg1/overview')
                assert not errors, errors
                page.close()
            broken.append(1)
            page = browser.new_page(); page.route('http://localhost/**', lambda r: answer(r) if '/api/overview' in r.request.url else base(r))
            page.goto('http://localhost/?view=network')
            page.evaluate("for (let i = 0; i < 2; i++) setTimeout(() => document.dispatchEvent(new Event('visibilitychange')), 300 + i * 300)")
            page.wait_for_selector('.net-tree.is-lost', timeout=15000)
            assert 'No connection' in page.locator('.net-lost').inner_text() and page.locator('.net-list a').count() == 4
        finally:
            browser.close()


def test_every_client_in_one_table(fleet):  # noqa: F811
    app, http, seen = fleet
    page = http.get('/clients').text
    assert page.count('<tr class="client-row tone-') == 6 and 'href="/servers/awg1/clients/evil%3Cb%3E"' in page and 'evil<b>' not in page and 'style=' not in page
    assert 'href="/owners"' in page and 'aria-current=page' in page and page.count('/clients?new_ip=') == 4 and '<option value="awg2">' in page
    # Everything the page of a server does: the columns, the menu of a client, the actions for several.
    for part in ('data-sort-column="server"', 'data-sort-column="presence"', 'data-sort-column="traffic"', 'data-rate="awg0/', 'class="access-pill', 'value="awg0/laptop"',
                 'action="/clients/many/action?from=all"', 'action="/clients/many/extra?from=all"', 'action="/clients/many/delete?from=all"', 'data-on-server="bulk-routing-modal"', 'data-on-server="mon-batch"',
                 'action="/servers/awg0/clients/laptop/disable?from=all"', 'href="/servers/awg0/clients/laptop/download"', 'href="/clients/export.csv"', 'id="bulk-group-modal"', 'id="rename-client-modal"'):
        assert part in page, part
    assert 'id="add-client-modal"' not in page
    old = app.ctl
    def broken(op, data=None):
        if op == 'list' and data['interface'] == 'awg1': raise RuntimeError('gone')
        return old(op, data)
    app.ctl = broken
    assert 'Could not get the clients: awg1' in http.get('/clients').text
    app.ctl = lambda op, data=None: {'servers': old(op, data)['servers'][:1]} if op == 'servers' else old(op, data)
    page = http.get('/clients').text                              # one server: its dialogs are here, nothing to choose
    assert 'id="add-client-modal"' in page and 'action="/servers/awg0/clients/bulk-action?from=all"' in page and 'data-sort-column="server"' not in page and 'data-modal-open="mon-batch"' in page
    app.ctl = old
    seen['admin'] = False
    assert 'new_ip' not in http.get('/clients').text
    assert TestClient(app.app).get('/clients', follow_redirects=False).status_code == 303


def test_actions_for_clients_of_several_servers(fleet):  # noqa: F811
    app, http, _ = fleet
    old, calls = app.ctl, []
    def ctl(op, data=None):
        if op in ('client-batch', 'client-extra', 'delete-batch', 'disable'):
            calls.append((op, data))
            if data['interface'] == 'awg2': raise RuntimeError('gone')
            return {'changed': data.get('names', [])[:1], 'updated': [], 'skipped': {n: 'already' for n in data.get('names', [])[1:]}}
        return old(op, data)
    app.ctl = ctl
    page = http.get('/clients'); csrf = token(page)
    def send(what, names, **more): return http.post('/clients/many/' + what, data={'csrf': csrf, 'names': names, **more}, follow_redirects=False)
    done = send('action', ['awg0/laptop', 'awg0/phone', 'awg1/laptop'], action='extend', days='7')
    assert calls == [('client-batch', {'action': 'extend', 'days': 7, 'names': ['laptop', 'phone'], 'interface': 'awg0'}), ('client-batch', {'action': 'extend', 'days': 7, 'names': ['laptop'], 'interface': 'awg1'})]
    assert done.headers['location'] == '/clients?bulk=extend&changed=2&skipped=awg0/phone%3Aalready' and 'awg0/phone' in http.get(done.headers['location']).text.split('bulk-notice')[1]
    calls.clear()
    assert send('delete', ['awg1/laptop']).headers['location'] == '/clients' and calls == [('delete-batch', {'interface': 'awg1', 'names': ['laptop']})]
    send('extra', ['awg1/laptop'], mode='append', extra_lines='Table = off'); assert calls[-1][1]['mode'] == 'append'
    partly = send('action', ['awg0/laptop', 'awg2/x'], action='enable').text
    assert 'awg2: gone' in partly and 'Done on the other servers: awg0' in partly
    calls.clear()
    for names in ([], ['laptop'], ['awg9/laptop'], ['awg0/a b'], ['awg0/laptop'] * 2): assert send('action', names, action='enable').status_code == 422
    assert send('action', ['awg0/laptop'], action='routing2').status_code == 422 and send('else', ['awg0/laptop']).status_code == 404
    assert http.post('/clients/many/delete', data={'names': ['awg0/laptop']}).status_code == 403 and not calls
    one = http.post('/servers/awg0/clients/laptop/disable?from=all', data={'csrf': csrf}, follow_redirects=False)
    assert one.headers['location'] == '/clients'
    listing = http.get('/clients/export.csv')
    assert listing.text.lstrip('\ufeff').startswith('server,name,ip') and '\r\nawg1,laptop,' in listing.text and 'clients-all-' in listing.headers['content-disposition']


@pytest.mark.parametrize('engine', ENGINES)
def test_a_ping_is_seen_in_the_overview(fleet, engine):  # noqa: F811
    """A ping is about 1 Kbit/s: it used to be written as 0 Mbit/s, and nothing moved."""
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    old, start = app.ctl, time.time()
    def ctl(op, data=None):
        got = old(op, data)
        if op == 'list' and data['interface'] == 'awg0':
            got = {**got, 'clients': [dict(c, enabled=True, stats=dict(handshake=int(time.time()), received=10**6 + int((time.time() - start) * 150) * (not i), sent=10**6 + int((time.time() - start) * 150) * (not i)))
                                      for i, c in enumerate(got['clients'])]}
        return got
    app.ctl = ctl
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'en')
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport=dict(width=1300, height=900)); page.route('http://localhost/**', serve(web, []))
            for url, total in (('/?view=network', '.net-total'), ('/servers/awg0/overview', '.path-rate')):
                page.goto('http://localhost' + url)
                page.wait_for_function("s => { const n = document.querySelector(s); return n && !['0', '—'].includes(n.textContent); }", arg=total, timeout=15000)
                assert 1 < float(page.locator(total).text_content()) < 5
                assert 'kbit/s' in page.locator('.net-client').first.text_content()
                paces = page.eval_on_selector_all('.net-run', 'all => all.map(x => x.dataset.pace)')
                assert '1' in paces and '0' in paces                       # the one that pings moves, a silent one stands still
            page.goto('http://localhost/')                                         # the load says the same speed in the same unit
            page.wait_for_function("() => /[1-9]/.test(document.getElementById('awg0-rx-rate').textContent)", timeout=15000)
            for where in ('#awg0-rx-rate', '#awg0-tx-rate', '[data-plot=awg0] [data-chart-peak]'):
                assert re.fullmatch(r'(Peak: )?[0-9.]+ kbit/s', page.locator(where).text_content()), where
            assert 'iB/s' not in page.locator('main').inner_text()
            assert page.evaluate("[awgSpeed(0, {kbit: 'K'}), awgSpeed(.0014, {kbit: 'K'}), awgSpeed(9.6, {mbit: 'M'}), awgSpeed(1500, {gbit: 'G'})]") == [['0', 'K'], ['1.4', 'K'], ['9.6', 'M'], ['1.5', 'G']]
        finally:
            browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_every_menu_opens_under_its_button(fleet, engine):  # noqa: F811
    """The menu "Actions" of a client was as wide as half the window, with its items at the right edge."""
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'ru')
    menus = 0
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            for width in (2000, 1300, 390):
                page = browser.new_page(viewport=dict(width=width, height=900)); page.route('http://localhost/**', serve(web, []))
                for url in ('/servers/awg0/clients/laptop', '/clients', '/servers/awg0/clients', '/servers', '/'):
                    page.goto('http://localhost' + url)
                    for summary in page.locator('details:is(.row-menu, .instance-action-menu) > summary:visible').all()[:3]:
                        summary.scroll_into_view_if_needed(); summary.click()
                        page.evaluate('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))')
                        seen = summary.evaluate("""s => { const list = s.nextElementSibling, box = list.getBoundingClientRect(), button = s.getBoundingClientRect();
                            return { left: box.left, right: box.right, width: box.width, gap: Math.max(box.top - button.bottom, button.top - box.bottom), beside: box.right < button.left || box.left > button.right,
                                     starts: [...list.querySelectorAll('a, button')].map(x => Math.round(x.getBoundingClientRect().left)), wide: [...list.querySelectorAll('a, button')].every(x => x.getBoundingClientRect().width > box.width * .8) }; }""")
                        where = (width, url, seen)
                        assert seen['width'] <= 360 and seen['left'] >= 0 and seen['right'] <= width and 0 <= seen['gap'] <= 14 and not seen['beside'], where
                        assert len(set(seen['starts'])) == 1 and seen['wide'], where
                        menus += 1
                        summary.click()
                page.close()
        finally:
            browser.close()
    assert menus > 20


def test_the_unfinished_hour_of_a_client_is_no_drop(ui, monkeypatch):  # noqa: F811
    app, _, _ = ui
    hour = 1_800_000_000
    words = lambda key: app.tr('en', key)
    points = [dict(t=hour + n * 3600, rx=450_000, tx=900_000) for n in range(23)] + [dict(t=hour + 23 * 3600, rx=225_000, tx=450_000)]
    monkeypatch.setattr(app.time, 'time', lambda: hour + 23.5 * 3600)
    art = app.client_traffic_svg(points, 3600, 'en', words)
    tips = re.findall(r'data-tip="([^"]*)"', art)
    assert len(tips) == 24 and all('(2 kbit/s)' in x and '(1 kbit/s)' in x for x in tips)
    edge = [float(y) for y in re.findall(r'[ ,](-?[0-9.]+)(?=C|$)', re.search(r'class="ct-tx ct-edge" d="([^"]*)"', art)[1])]
    assert max(edge) - min(edge) < .1
    points[-1].update(rx=0, tx=0); monkeypatch.setattr(app.time, 'time', lambda: hour + 23 * 3600 + 60)
    assert '(2 kbit/s)' in re.findall(r'data-tip="([^"]*)"', app.client_traffic_svg(points, 3600, 'en', words))[-1]
    # A smooth line never leaves the range of what was measured.
    assert min(float(y) for y in re.findall(r' (-?[0-9.]+)', app.smooth_edge([(0, 0), (10, 0), (20, 9), (30, 0), (40, 0)]))) >= 0
    assert app.client_traffic_svg([], 3600, 'en', words)
    assert [' '.join(app.speed_words(v, 'ru', lambda k: app.tr('ru', k))) for v in (0, .0014, 9.6, 24, 1500)] == ['0 Кбит/с', '1,4 Кбит/с', '9,6 Мбит/с', '24 Мбит/с', '1,5 Гбит/с']


def test_the_colour_of_a_ping_follows_the_threshold_of_the_client(ui):  # noqa: F811
    app = ui[0]
    def level(avg, cfg=None, kind='avg', loss=0, recent=()): return app.lat_level(kind, dict(avg=avg, loss=loss, recent=list(recent)), cfg)
    assert [level(v) for v in (20, 99.9, 100, 199, 200, None)] == ['ok', 'ok', 'poor', 'poor', 'down', '']
    assert [level(v, dict(rtt=150)) for v in (83, 93, 99.9, 102, 149, 150)] == ['ok', 'ok', 'ok', 'poor', 'poor', 'down']
    assert [app.lat_bounds('avg', dict(rtt=v)) for v in (40, 100, 134, 200, 300)] == [(30, 40), (75, 100), (100, 134), (100, 200), (150, 300)]
    far = dict(rtt=400, loss=10)
    assert [level(v, far) for v in (180, 200, 399, 400)] == ['ok', 'poor', 'poor', 'down']
    assert [level(20, None, 'loss', v) for v in (0, .5, 1, 4, 5)] == ['ok', 'ok', 'poor', 'poor', 'down'] and level(20, far, 'loss', 5) == 'poor'
    assert level(20, dict(loss=1), 'loss', 1) == 'down' and level(None, None, 'loss', 100) == ''      # no answer has its own words
    # One check over the bound does not change the colour: the mean of three does.
    assert level(104, None, recent=[[90, 0], [92, 0], [104, 0]]) == 'ok' and level(98, None, recent=[[104, 0], [106, 0], [98, 0]]) == 'poor'
    sample = dict(avg=98.6, loss=0, recent=[[104, 0], [106, 0], [98.6, 0]])
    assert app.lat_tip('avg', sample, None, 'ru') == 'Терпимо: 100–200 мс · среднее за 3 замера: 102,9 мс'
    assert app.lat_tip('avg', dict(avg=20, loss=0), dict(rtt=150), 'en') == 'Good: under 100 ms' and app.lat_tip('avg', {}, None, 'en') == ''
    mark = app.lat_mark('avg', sample, None, 'en', '<98.6 ms>')
    assert mark.startswith('<span class="lat lat-poor" title="Fair: 100–200 ms') and '&lt;98.6 ms&gt;' in mark and app.lat_mark('avg', {}, None, 'en', '—') == '—'
    assert app.lat_worst(dict(avg=20, loss=9), None) == 'down' and app.lat_worst({}, None) == ''


def test_the_ping_is_coloured_where_it_is_shown(ui, monkeypatch):  # noqa: F811
    app, _, _ = ui
    words, now = (lambda key: app.tr('en', key)), int(time.time())
    def cell(avg, loss=0, status='ok', **more):
        cfg = dict(rtt=200, loss=5, interval=60, hosts=more.pop('hosts', []))
        state = {'at': now, '10.0.0.2': dict(at=now, avg=avg, loss=loss, status=status), **more}
        return app.monitor_cell(dict(ip='10.0.0.2', enabled=True, monitor=cfg, monitor_state=state), '/x', now, words, 'en')
    assert 'class="link-signal lat-ok"' in cell(20) and 'class="link-signal lat-poor"' in cell(150) and 'lat lat-down' in cell(250, status='poor')
    assert 'lat lat-ok' in cell(20, 9, 'poor') and 'class="link-signal lat-down"' in cell(20, 9, 'poor')
    silent = cell(None, 100, 'down')
    assert 'No reply' in silent and 'link-down' in silent and 'lat-' not in silent
    device = cell(20, hosts=[dict(ip='192.168.1.5', label='NAS')], **{'192.168.1.5': dict(at=now, avg=None, loss=100, status='down')})
    assert 'link-down' in device and 'LAN · No reply' in device and 'lat lat-ok' in device
    data = dict(start=0, end=3600, bucket=60, vpn='10.0.0.2', targets={'10.0.0.2': dict(points=[(1, 230, 0, 0)])})
    plot = app.link_plot(data, words, {})
    assert 'lat-line lat-poor' in plot and 'Yellow from 100 ms' in plot and 'Red from 200 ms' in plot
    names = app.link_bounds(words, dict(rtt=150))
    assert 'lat-poor">— Yellow from 100 ms' in names and 'lat-down">— Red from 150 ms' in names
    data['targets']['10.0.0.2']['points'] = [(1, 20, 0, 0)]
    assert 'lat-line' not in app.link_plot(data, words, {})                       # out of the scale: nothing to mark


def test_former_addresses_of_a_client_open_the_right_row(ui):  # noqa: F811
    _, http, _ = ui
    base = '/servers/awg0/clients/alpha'
    def opened(query): return re.findall(r'<details class="set-row" data-row="([^"]+)"[^>]* open>', http.get(base + query).text)
    assert opened('') == opened('?tab=network') == opened('?tab=profile') == []
    assert opened('?tab=limits') == ['limits expires'] and opened('?tab=devices') == ['devices'] and opened('?tab=routing') == ['routing']
    assert opened('?tab=advanced') == ['advanced packets', 'advanced lines'] and opened('?tab=issue&delivery=once') == ['once']
    page = http.get(base).text
    for action in ('disable', 'rekey', 'delete', 'policy', 'network/preview', 'routing', 'move'): assert f'/clients/alpha/{action}"' in page, action


def test_one_client_is_measured_for_its_page(ui):  # noqa: F811
    _, http, _ = ui
    assert http.get('/servers/awg0/api/traffic?client=alpha').json()['client'] == [0, 0, 1]
    assert http.get('/servers/awg0/api/traffic?client=nobody').json()['client'] is None and 'client' not in http.get('/servers/awg0/api/traffic').json()
    assert [s['interface'] for s in http.get('/api/overview/telemetry?tree=1&only=awg1').json()['instances']] == ['awg1']


def test_the_settings_of_a_server_are_rows(ui):  # noqa: F811
    _, http, _ = ui
    page = http.get('/servers/awg0/settings').text
    assert page.count('class="set-row') == 7 and page.count('class="set-row is-open"') == 1 and 'UDP 45678 · MTU 1380' in page
    assert 'part=none#part-connect' in page and '<form method="post" action="/servers/awg0/settings/review"' not in http.get('/servers/awg0/settings?part=none').text


def with_overview(app, **answers):
    old, now = app.ctl, int(time.time())

    def ctl(op, data=None):
        if op != 'overview': return old(op, data)
        found = answers.get(data['interface'], {})
        if found == 'broken': raise RuntimeError('no answer')
        return {**dict(started=now - 9000, stopped=None, bucket=1800, points=[], top=[]), **found}
    app.ctl = ctl
    return now


def test_every_server_is_a_line_over_the_last_day(fleet):  # noqa: F811
    app, _, _ = fleet
    now = int(time.time()); half = now - now % 1800
    with_overview(app, awg0=dict(points=[dict(ts=half - 5 * 1800, rx=225_000_000, tx=0), dict(ts=half - 90 * 1800, rx=9e12, tx=0)]),
                  awg1='broken', awg3=dict(started=None, stopped=half - 9 * 1800 + 60))
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'en')
    page = web.get('/monitor?view=servers').text
    lines = [json.loads(html.unescape(v)) for v in re.findall(r'data-speeds="([^"]*)"', page)]
    assert [len(v) for v in lines] == [48] * (len(lines) - 1) + [39]                      # the stopped one breaks off where it stopped
    assert lines[0][42] == 1.0 and sum(lines[0]) == 1.0                                   # 225 MB in half an hour is 1 Mbit/s; older parts stay out
    assert page.count('class="river-end"') == 1 and 'action="/server/awg3/start"' in page and 'action="/server/awg0/start"' not in page
    assert page.count('data-river-note>') == len(lines) and 'nan' not in page.split('id="rivers"')[1].split('</ul>')[0].lower()
    assert 'href="/monitor?view=servers"' in web.get('/').text


@pytest.mark.parametrize('passed,speed', [(20, 1.0), (1200, 1.5)])
def test_a_line_has_no_peak_at_the_start_of_a_half_hour(fleet, monkeypatch, passed, speed):  # noqa: F811
    app, _, _ = fleet
    half = 1_800_000_000 - 1_800_000_000 % 1800
    late = 1820 * 125_000 - 225_000_000 if passed == 20 else 225_000_000
    with_overview(app, awg0=dict(points=[dict(ts=half - 1800, rx=225_000_000, tx=0), dict(ts=half, rx=late, tx=0)]))
    view = type('V', (), dict(req=None, lang='en', now=half + passed))
    monkeypatch.setattr(app, 'page', lambda title, body, request: body); monkeypatch.setattr(app, 'csrf', lambda request: '')
    page = app.rivers_page(view, '')
    assert json.loads(html.unescape(re.search(r'data-speeds="([^"]*)"', page)[1]))[-2:] == [1.0, speed]


def test_when_a_server_stopped_is_asked_from_systemd(monkeypatch):
    uptime = float(open('/proc/uptime').read().split()[0])
    say = {}
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *a, **k: type('R', (), dict(stdout=say['text'], returncode=0))())
    say['text'] = f'ActiveState=inactive\nInactiveEnterTimestampMonotonic={int(uptime / 2 * 1e6)}\n'
    assert abs(ctl.service_stopped() - (time.time() - uptime / 2)) < 3
    for text in ('ActiveState=active\nInactiveEnterTimestampMonotonic=5000000\n', 'ActiveState=inactive\nInactiveEnterTimestampMonotonic=0\n', '',
                 'ActiveState=failed\nInactiveEnterTimestampMonotonic=x\n'):
        say['text'] = text
        assert ctl.service_stopped() is None, text


def test_the_parts_of_maintenance_are_rows_with_their_values(ui):  # noqa: F811
    _, http, _ = ui
    page = http.get('/maintenance?tab=backup-schedule').text
    rows = re.findall(r'class="set-row maint-part( is-open)?" id="part-([a-z-]+)"', page)
    assert [k for _, k in rows] == ['backups', 'backup-schedule', 'backup-encryption', 'restore'] and [k for o, k in rows if o] == ['backup-schedule']
    assert page.index('id="part-backup-schedule"') < page.index('id="maintenance-panel"') < page.index('id="part-backup-encryption"')


def test_the_way_to_the_port_is_drawn(ui):  # noqa: F811
    _, http, _ = ui
    page = http.get('/servers/awg0/ports').text
    way = page.split('net-path')[1].split('</div>')[0]
    assert way.count('class="path-node"') == 6 and '45678' in way                          # a wide and a tall drawing
    assert ('is-down' in way) == ('is-off' in way)


@pytest.mark.parametrize('engine', ENGINES)
def test_rows_and_filters_in_a_browser(fleet, engine):  # noqa: F811
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'en')
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport=dict(width=1300, height=900)); errors = []
            page.on('pageerror', lambda e: errors.append(str(e))); page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
            page.route('http://localhost/**', serve(web, []))
            page.goto('http://localhost/clients')
            shown = page.locator('tr.client-row:visible')
            assert shown.count() == 6
            page.fill('#client-search', 'laptop'); assert shown.count() == 2
            page.select_option('[data-client-pick=server]', 'awg1'); assert shown.count() == 1
            page.fill('#client-search', 'zzz'); assert shown.count() == 0 and page.locator('#client-none').is_visible()
            page.fill('#client-search', ''); page.select_option('[data-client-pick=server]', '*')
            monitoring = page.locator('[data-on-server=mon-batch]')
            page.check('[value="awg0/laptop"]'); assert monitoring.is_enabled()
            page.check('[value="awg1/laptop"]'); assert monitoring.is_disabled() and page.locator('[form=bulk-enable-form]').is_enabled()
            page.uncheck('[value="awg0/laptop"]'); monitoring.click()
            page.wait_for_selector('#mon-batch[open]')
            assert page.url.endswith('/servers/awg1/clients') and page.locator('#mon-peers').inner_text() == 'laptop'
            page.set_viewport_size(dict(width=390, height=800)); page.goto('http://localhost/clients')
            assert page.evaluate("document.querySelector('#clients .table-scroll').scrollWidth <= innerWidth && document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size(dict(width=1300, height=900))
            page.goto('http://localhost/servers/awg0/overview')
            page.wait_for_selector('#net-tree.is-live .net-client')
            assert page.locator('.net-client').count() == 2 and page.locator('.path-rate').text_content() == '0'
            page.goto('http://localhost/servers/awg3/overview')
            page.wait_for_selector('[data-tree-start=awg3]:not([hidden])')
            button, ring = page.locator('[data-tree-start=awg3]').bounding_box(), page.locator('.path-node').bounding_box()
            assert button['y'] >= ring['y'] + ring['height'] and abs(button['x'] + button['width'] / 2 - ring['x'] - ring['width'] / 2) < 3
            assert not errors, errors
        finally:
            browser.close()


def test_the_heading_is_not_written_twice(ui):  # noqa: F811
    app, _, _ = ui
    once = app.once_named('Инциденты', '<a>x</a><h2><svg><path/></svg>Инциденты</h2><h2>Инциденты</h2>')
    assert once == '<a>x</a><h2 class="sr-only">Инциденты</h2><h2>Инциденты</h2>'
    assert app.once_named('A', '<h2><svg></svg>B</h2>') == '<h2><svg></svg>B</h2>'


def found_by(app, http): return {(x['t'], x['n']): x for x in http.get('/api/finder').json()['items']}


def test_the_search_knows_pages_settings_and_clients(fleet):  # noqa: F811
    app, http, seen = fleet
    items = found_by(app, http)
    words = lambda url: next(x['w'] for x in items.values() if x['u'] == url)  # noqa: E731
    assert 'mtu' in words('/servers/awg0/settings?part=connect#part-connect') and 'пароль' in words('/maintenance?tab=security#part-security')
    assert any(x['u'].startswith('/servers/awg0/clients/') for x in items.values())
    # Every place it leads to is there.
    for x in items.values():
        if '/clients/' not in x['u']: assert http.get(x['u'].split('#')[0]).status_code not in (403, 404, 422), x['u']                   # 400: the fixture has no such data
    seen['admin'] = False
    left = {x['u'].split('#')[0] for x in found_by(app, http).values()}
    assert '/servers/awg0/overview' in left and not any('tab=backups' in u or u.startswith('/monitor') or 'part=obf' in u or u.endswith('/ports') for u in left)
    assert TestClient(app.app).get('/api/finder', follow_redirects=False).status_code == 401 and 'id="finder"' not in TestClient(app.app).get('/login').text


@pytest.mark.parametrize('engine', ENGINES)
def test_ctrl_k_opens_the_search(fleet, engine):  # noqa: F811
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'ru')
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport=dict(width=1300, height=900)); errors = []
            page.on('pageerror', lambda e: errors.append(str(e))); page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
            page.route('http://localhost/**', serve(web, []))
            page.goto('http://localhost/servers')
            page.keyboard.press('Control+KeyK')
            rows, chosen = page.locator('#finder-list li'), page.locator('#finder-list [aria-selected=true] b')
            rows.first.wait_for()
            assert rows.count() == 8
            page.keyboard.type('пароль'); assert chosen.inner_text() == 'Мой вход'
            page.fill('.finder-input', 'gjhns'); assert chosen.inner_text() == 'Порты'               # «порты» typed in the Latin layout
            page.keyboard.press('ArrowDown'); assert page.locator('#finder-list li').nth(1).get_attribute('aria-selected') == 'true'
            page.fill('.finder-input', 'нетТакого'); assert rows.count() == 0 and page.locator('.finder-none').is_visible()
            page.keyboard.press('Escape'); assert not page.locator('#finder').is_visible()
            page.click('[data-finder]'); page.fill('.finder-input', 'mtu awg1'); page.keyboard.press('Enter')
            page.wait_for_url('**/servers/awg1/settings?part=connect*')
            assert not errors, errors
        finally:
            browser.close()


def test_the_monitoring_of_a_client_is_set_up_in_rows(ui):  # noqa: F811
    _, http, _ = ui
    page = http.get('/servers/awg0/clients/alpha?tab=settings&folder=policy').text
    box = page.split('id="link-settings"')[1]
    assert re.findall(r'class="set-row maint-part( is-open)?" href="[^"]*folder=([a-z]+)"', box) == [('', 'checks'), ('', 'hosts'), (' is-open', 'policy'), ('', 'work')]
    assert box.index('folder=policy') < box.index('name="inherit"') < box.index('folder=work')


def test_the_router_of_a_subscription_is_described(db):  # noqa: F811
    con, call, _ = db
    token = call(ctl.subscription_token, {'name': 'alpha'})['token']
    said = dict(host='home-router\n<b>', model='hAP ax' * 30, os='OpenWrt', agent='curl/8.5.0', junk='x')
    assert call(ctl.subscription_fetch, {'token': token, 'device': 'a' * 64, 'addr': '198.51.100.7', 'about': said})['config']
    kept = ctl.sub_known(row(con, 'alpha')['sub_about'])
    assert kept['host'] == 'home-router<b>' and 60 < len(kept['model']) <= 64 and set(kept) == {'host', 'model', 'os', 'agent'} and row(con, 'alpha')['sub_bound_at']
    assert call(ctl.subscription_fetch, {'token': token, 'device': 'b' * 64, 'about': {'host': 'stranger'}})['other_device']
    assert ctl.sub_known(row(con, 'alpha')['sub_other_about']) == {'host': 'stranger'} and ctl.sub_known(row(con, 'alpha')['sub_about']) == kept
    assert call(ctl.subscription_fetch, {'token': token, 'device': 'a' * 64, 'about': ['x']})['config'] and row(con, 'alpha')['sub_about'] == '{}'
    call(ctl.subscription_token, {'name': 'alpha', 'action': 'unbind'})
    assert not any(row(con, 'alpha')[k] for k in ('sub_about', 'sub_bound_at', 'sub_other_about', 'sub_device'))
    assert [ctl.sub_known(x) for x in ('', '[]', '{', '{"host": 1}')] == [{}] * 4


def test_the_script_introduces_the_router(ui, tmp_path):  # noqa: F811
    import subprocess
    app, _, _ = ui
    script = app.watchdog_script('https://vpn.example.test/sub/awg0/' + 'T' * 43, '', 'ru')
    assert script.count('-H "X-AWG31-About: $ABOUT"') == 2
    body = script.split('about() {')[1].split('\n}')[0]
    (tmp_path / 'probe.sh').write_text(f'about() {{{body}\n}}\nabout\n')
    done = subprocess.run(['sh', str(tmp_path / 'probe.sh')], capture_output=True, text=True)
    assert re.fullmatch(r'host=[^;=]+; model=[^;=]*; os=[^;=]*; kernel=[^;=]+', done.stdout) and not done.stderr


def test_the_page_shows_the_router(ui, monkeypatch):  # noqa: F811
    app, http, calls = ui
    from fastapi import Request
    request = Request(dict(type='http', headers=[(b'x-awg31-about', b'host=home; model=hAP ax3; os=; bad; kernel=5.6.3 arm64'), (b'user-agent', b'curl/8.5.0')]))
    about = {k: v for k, v in app.sub_said(request).items() if v}
    assert about == dict(host='home', model='hAP ax3', kernel='5.6.3 arm64', agent='curl/8.5.0')
    t = lambda key: app.tr('ru', key)  # noqa: E731
    page = app.sub_device(dict(bound=True, device='3f9a12c4', bound_at='2026-12-24T10:00:00+00:00', last_addr='109.0.2.x', about=dict(about, host='<i>home')), t)
    assert all(x in page for x in ('Привязанное устройство', '&lt;i&gt;home', 'hAP ax3', '3F9A-12C4', '109.0.2.x')) and 'новый скрипт' not in page
    old = app.sub_device(dict(bound=True, device='3f9a12c4', about=dict(agent='curl/8.5.0')), t)
    assert 'дата неизвестна' in old and 'новый скрипт' in old and app.sub_device({}, t) == ''


def test_every_maintenance_tab_has_its_own_heading(ui, monkeypatch):  # noqa: F811
    """The loop over the bot's event groups used to replace the heading of its tab with one letter."""
    app, http, _ = ui
    http.cookies.set('awg31_lang', 'en')
    old = app.ctl
    app.ctl = lambda op, data=None: dict(configured=True, enabled=True, active='active', username='demo_bot', admins=[1], viewers=[], lang='en') if op == 'telegram-status' else old(op, data)
    for tab, title in dict(system='Health', backups='Backups', security='Access', telegram='Telegram', logs='Logs', update='Update').items():
        page = http.get('/maintenance?tab=' + tab).text
        assert re.search(r'<h1[^>]*>([^<]*)</h1>', page).group(1) == title, tab


def test_a_long_name_stays_inside_the_picture_of_a_client(ui):  # noqa: F811
    app, client, _ = ui
    request = types.SimpleNamespace(query_params={}, path_params={'interface': 'awg0'}, state=types.SimpleNamespace(server='awg0'), cookies={}, url=types.SimpleNamespace(path='/servers/awg0/clients/x'))
    def sizes(name):
        page = app.client_path(request, dict(name=name, ip='10.0.0.2'), {}, lambda key: app.tr('en', key), '', True)
        return [(int(size), word) for size, word in re.findall(r'font-size="(\d+)" class="path-name">([^<]*)<', page)][::3]
    assert sizes('phone') == [(25, 'phone'), (22, 'phone')]
    for name in ('warehouse-router', 'a' * 24, 'w' * 32):
        (wide, first), (tall, second) = sizes(name)
        assert wide * len(first) * .6 <= 286 and tall * len(second) * .6 <= 184 and tall >= 13, (name, wide, tall)
    assert sizes('warehouse-router')[1][1] == 'warehouse-router' and sizes('w' * 32)[1][1].endswith('…')


def test_the_styles_of_the_former_side_menu_are_gone():
    css = ''.join((Path(__file__).resolve().parents[1] / 'src' / name).read_text(encoding='utf-8') for name in ('md3.css', 'panel.css'))
    assert not re.search(r'\.(sidebar|sidebar-navigation|sidebar-header|nav-collapsed|nav-open|nav-scrim|side-footer|cp-rail)(?![\w-])', css)
