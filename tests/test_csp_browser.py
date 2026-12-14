"""Every page of the panel in a real browser, under the panel's own Content-Security-Policy:
an inline style or script, a blocked resource or a JavaScript error fails the test.
Install playwright and its Chromium (python -m playwright install chromium) to run it."""
import os
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from browsers import CONTRAST_AUDIT, ENGINES, LAYOUT_AUDIT, launch
from test_workflows import ui  # noqa: F401  (pytest fixture)

playwright = pytest.importorskip('playwright.sync_api')

PAGES = ['/', '/servers', '/servers/awg0/overview', '/servers/awg0/ports', '/servers/awg0/clients', '/servers/awg0/clients/alpha',
         '/servers/awg0/monitoring', '/servers/awg0/settings', '/servers/awg1/profile/import', '/routing/services/new', '/routing/templates/new', '/maintenance?tab=lists', '/maintenance?tab=templates', '/maintenance?tab=service-sets',
         *(f'/maintenance?tab={tab}' for tab in ('diagnostics', 'backups', 'restore', 'profiles', 'security',
                                                  'telegram', 'logs', 'audit', 'system', 'update'))]
KEEP_HEADERS = ('content-type', 'content-security-policy', 'cache-control')


def serve_from(client):
    def handler(route):
        parts = urlsplit(route.request.url)
        if route.request.method != 'GET':
            route.abort()
            return
        reply = client.get(parts.path + (f'?{parts.query}' if parts.query else ''), follow_redirects=False)
        headers = {k: v for k, v in reply.headers.items() if k.lower() in KEEP_HEADERS}
        if reply.status_code in (301, 302, 303, 307):
            headers['location'] = reply.headers['location']
        route.fulfill(status=reply.status_code, headers=headers, body=reply.content)
    return handler


def crawl(client, paths, viewport, engine='chromium', audit=False, scheme='light'):
    problems = []
    with playwright.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        context = browser.new_context(locale='ru-RU', viewport=viewport, color_scheme=scheme)
        context.route('http://panel.test/**', serve_from(client))
        # Anything leaving the panel (a CDN, an analytics script) is a finding as well.
        context.route(lambda url: not url.startswith('http://panel.test/'), lambda route: (problems.append(f'external request {route.request.url}'), route.abort()))
        context.add_init_script("window.__csp=[];document.addEventListener('securitypolicyviolation',"
                                "e=>window.__csp.push(e.violatedDirective+' '+(e.blockedURI||'inline')+' '+(e.sourceFile||'')+':'+e.lineNumber));")
        page = context.new_page()
        current = {'path': ''}
        page.on('pageerror', lambda error: problems.append(f'{current["path"]}: JS error {error}'))
        page.on('console', lambda message: message.type == 'error' and problems.append(f'{current["path"]}: console {message.text}'))
        for path in paths:
            current['path'] = path
            reply = page.goto('http://panel.test' + path, wait_until='load')
            assert reply.status == 200, f'{path}: HTTP {reply.status}'
            page.wait_for_timeout(150)
            problems.extend(f'{path}: CSP {item}' for item in page.evaluate('window.__csp'))
            if audit:
                problems.extend(f'{path}: contrast {item}' for item in page.evaluate(CONTRAST_AUDIT))
            else:
                # 0.33: buttons never stick to the text above, buttons of cards side by side line up.
                problems.extend(f'{path}: {item}' for item in page.evaluate(LAYOUT_AUDIT))
            # Nothing wider than the window: a page that scrolls sideways is broken on a phone.
            wide = page.evaluate('document.documentElement.scrollWidth')
            if wide > viewport['width'] + 1:
                problems.append(f'{path}: {wide}px wide in a {viewport["width"]}px window')
        browser.close()
    return problems


@pytest.mark.parametrize('engine', ENGINES)
def test_every_page_runs_clean_under_the_csp(ui, engine):
    app, client, _ = ui
    problems = crawl(client, PAGES, {'width': 1440, 'height': 1000}, engine)
    anonymous = TestClient(app.app)
    problems += crawl(anonymous, ['/login'], {'width': 1440, 'height': 1000}, engine)
    assert problems == []


@pytest.mark.parametrize('engine', ENGINES)
def test_phone_width_pages_run_clean(ui, engine):
    app, client, _ = ui
    assert crawl(client, ['/', '/servers/awg0/clients', '/servers/awg0/clients/alpha', '/servers/awg0/settings',
                          '/servers/awg0/ports', '/maintenance?tab=update', '/maintenance?tab=telegram', '/maintenance?tab=logs'],
                 {'width': 390, 'height': 844}, engine) == []


@pytest.mark.parametrize('engine', ENGINES)
@pytest.mark.parametrize('outcome', ['done', 'failed'])
def test_module_update_reloads_the_current_page(ui, engine, outcome):
    app, client, _ = ui
    status = {'available': True, 'running': True, 'loaded': '3.1.20260812',
              'pinned': '3.1.20261113-02', 'due': True, 'state': {'state': 'running'}}
    original = app.ctl

    def ctl(op, data=None):
        return status if op == 'module-status' else original(op, data)

    app.ctl = ctl
    serve = serve_from(client)
    maintenance_url = 'http://panel.test/maintenance?tab=update#module-update'
    polls = 0

    def module_status(route):
        nonlocal polls
        polls += 1
        if polls == 1:
            status['log'] = 'Building the new module'
        elif outcome == 'failed' and polls == 2:
            route.fulfill(status=503)
            return
        else:
            status.update(running=False, state={'state': outcome, 'message': 'Test module failure'})
            if outcome == 'done':
                status.update(loaded=status['pinned'], due=False)
        serve(route)

    with playwright.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page()
            page.route('http://panel.test/**', serve)
            page.route('**/api/module-status', module_status)
            page.goto(maintenance_url)
            card = page.locator('#module-update')
            playwright.expect(card.locator('[data-module-wait]')).to_be_visible()
            if outcome == 'done':
                playwright.expect(card.locator('.update-latest-ok')).to_contain_text(status['pinned'], timeout=12000)
            else:
                playwright.expect(card.get_by_text('Test module failure', exact=False)).to_be_visible(timeout=12000)
            playwright.expect(card.locator('[data-module-wait]')).to_have_count(0)
            assert page.url == maintenance_url
            assert polls == (2 if outcome == 'done' else 3)
        finally:
            browser.close()


@pytest.mark.parametrize('theme, scheme', [('light', 'dark'), ('dark', 'light'), ('system', 'light'), ('system', 'dark')])
def test_both_themes_are_readable(ui, theme, scheme):
    """0.32: every text has enough contrast in the light and the dark theme (WCAG AA), as chosen or as the system says."""
    app, client, _ = ui
    client.cookies.set('awg31_theme', theme)
    problems = crawl(client, PAGES, {'width': 1440, 'height': 1000}, ENGINES[0], audit=True, scheme=scheme)
    anonymous = TestClient(app.app)
    anonymous.cookies.set('awg31_theme', theme)
    problems += crawl(anonymous, ['/login'], {'width': 1440, 'height': 1000}, ENGINES[0], audit=True, scheme=scheme)
    assert problems == []
