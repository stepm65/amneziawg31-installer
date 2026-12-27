"""1.24: the map of every server refreshes itself, the menu button of a phone shows a new version."""
import pytest
from fastapi.testclient import TestClient

from browsers import ENGINES, launch
from test_v1210 import client, fleet  # noqa: F401
from test_v1220 import serve
from test_workflows import token, ui  # noqa: F401


def test_the_menu_button_tells_of_a_new_version(ui, monkeypatch):  # noqa: F811
    app, http, _ = ui
    def button(): return http.get('/').text.split('id="mobile-nav-toggle"')[1].split('>')[0]
    monkeypatch.setattr(app, 'newer_release', lambda: '')
    quiet = button(); assert 'has-news' not in quiet and 'aria-label="Открыть меню"' in quiet
    monkeypatch.setattr(app, 'newer_release', lambda: '99.0.0')
    loud = button(); assert 'has-news' in loud and 'aria-label="Открыть меню: есть новая версия"' in loud


def test_a_route_is_not_refreshed(fleet):  # noqa: F811
    _, http, _ = fleet
    assert 'data-wm-refresh' in http.get('/servers?view=map').text and 'data-wm-refresh' not in http.get('/servers?view=map&route=1').text


@pytest.mark.parametrize('engine', ENGINES)
def test_the_map_takes_fresh_numbers_and_keeps_the_place(fleet, engine):  # noqa: F811
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    down, marks = [], []
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'en')
    old = app.ctl
    app.ctl = lambda op, data=None: dict(old(op, data), clients=old(op, data)['clients'] + [client('newcomer', '10.77.10.9', 'Fresh')]) if down == ['more'] and op == 'list' and data['interface'] == 'awg0' else old(op, data)
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport={'width': 1300, 'height': 800})
            errors = []; page.on('pageerror', lambda e: errors.append(str(e)))
            answer = serve(web, [])
            def route(r):
                if 'view=map' in r.request.url and r.request.resource_type == 'fetch':
                    marks.append(r.request.headers.get('x-awg31-auto'))
                    if down == ['off']: r.abort(); return
                answer(r)
            page.route('http://localhost/**', route)
            page.clock.install()
            page.goto('http://localhost/servers?view=map&pick=s:awg0')
            page.locator('#wm input[type=search]').fill('half')
            assert page.locator('.wm-map', has_text='Fresh').count() == 0
            down[:] = ['more']; page.clock.run_for(31000)
            page.locator('.wm-map', has_text='Fresh').wait_for(timeout=6000)
            assert page.locator('.tm-side h2').inner_text() == 'awg0' and page.locator('#wm input[type=search]').input_value() == 'half'
            assert marks == ['1'] and page.locator('.wm-stale').inner_text() == ''                    # not taken for somebody working
            down[:] = ['off']; page.clock.run_for(31000)
            page.locator('.wm-stale', has_text='could not be refreshed').wait_for(timeout=6000)
            assert page.locator('.wm-map', has_text='Fresh').count() == 1                              # the last numbers stay
            page.locator('[data-wm-refresh]').select_option('0')
            count = len(marks); page.clock.run_for(120000); assert len(marks) == count
            page.reload(); assert page.locator('[data-wm-refresh]').input_value() == '0' and not errors
        finally:
            app.ctl = old
            browser.close()
