"""1.26: the network as a tree on the front page, the notices, the menu in the top bar."""
import json
import re
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from browsers import ENGINES, launch
from test_v1210 import client, fleet  # noqa: F401
from test_v1220 import serve
from test_workflows import ui  # noqa: F401


def test_the_front_page_has_the_tree_and_the_load_beside_it(fleet):  # noqa: F811
    _, http, _ = fleet
    page = http.get('/').text
    assert 'id="net-tree"' in page and 'class="host-kpi"' not in page and 'style=' not in page
    assert page.count('data-tree-start=') == 4                                    # shown by the script for a stopped server only
    assert re.search(r'<a class="server-tab" href="/\?view=load"', page) and http.get('/?view=load').text.count('class="host-kpi"') == 4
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
    page = http.get('/').text
    assert '1 notice<' in page and 'awg3 is stopped' in page and 'action="/server/' not in page and 'Version 99' not in page
    app.ctl = lambda op, data=None: {'servers': []} if op == 'servers' else old(op, data)
    page = http.get('/').text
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
                page.goto('http://localhost/')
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
            page.goto('http://localhost/')
            page.evaluate("for (let i = 0; i < 2; i++) setTimeout(() => document.dispatchEvent(new Event('visibilitychange')), 300 + i * 300)")
            page.wait_for_selector('.net-tree.is-lost', timeout=15000)
            assert 'No connection' in page.locator('.net-lost').inner_text() and page.locator('.net-list a').count() == 4
        finally:
            browser.close()
