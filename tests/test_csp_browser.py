"""Every page of the panel in a real browser, under the panel's own Content-Security-Policy:
an inline style or script, a blocked resource or a JavaScript error fails the test.
Install playwright and its Chromium (python -m playwright install chromium) to run it."""
import os
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from browsers import CONTRAST_AUDIT, ENGINES, LAYOUT_AUDIT, launch
from test_workflows import ui  # noqa: F401  (pytest fixture)
from test_firewall_web import host  # noqa: F401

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


@pytest.mark.parametrize('engine', ENGINES)
def test_monitoring_navigation_and_device_save(ui,monkeypatch,engine):
    from test_monitor112 import link_ui
    app,client,_,_ = link_ui(ui,monkeypatch)
    original = app.ctl
    saved = []
    def fake(op,data=None):
        if op=='monitor-set':
            if data.get('action')=='read':
                return dict(token='revision',policy=app.MB_DEFAULT,work=[],events=[],clients=[])
            saved.append(data)
            return {'ok':True}
        result = original(op,data)
        if op=='download':
            result.update(monitor_policy=app.MB_DEFAULT,monitor_revision='revision',
                          routed_subnets='192.0.2.8/29',monitor=dict(interval=60,hosts=saved))
        return result
    app.ctl = fake
    serve = serve_from(client)
    def handle(route):
        req = route.request
        if req.method=='GET':
            return serve(route)
        reply = client.post(urlsplit(req.url).path,content=req.post_data,
                            headers={'content-type':req.headers['content-type'],'accept':'application/json'})
        route.fulfill(status=reply.status_code,content_type='application/json',body=reply.content)
    with playwright.sync_playwright() as runtime:
        browser = launch(runtime,engine)
        page = browser.new_page()
        page.route('http://panel.test/**',handle)
        errors = []
        page.on('pageerror',lambda e: errors.append(str(e)))
        for width in (1440,390):
            page.set_viewport_size(dict(width=width,height=840))
            for path in ('/monitor','/monitor?view=prefs','/monitor?view=policy','/monitor?view=incidents','/monitor?view=work'):
                page.goto('http://panel.test'+path)
                assert page.locator('#mb-root').is_visible()
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1')
        page.goto('http://panel.test/servers/awg0/clients/alpha?tab=settings&folder=hosts')
        page.locator('#link-settings a[href*="mode=add"]').click()
        page.wait_for_url('**mode=add**',wait_until='load')        # the script is there: before it the form is sent as a page
        page.locator('#cp-monitor-host').fill('192.0.2.10')
        page.locator('#link-settings [name=label]').fill('File server')
        page.locator('#link-settings [type=submit]').click()
        page.locator('.mb-table').get_by_text('File server').wait_for(timeout=6000)
        assert saved[0]['ip']=='192.0.2.10' and not errors
        browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_link_dialogs(ui,monkeypatch,engine):
    from test_monitor112 import link_ui
    _,client,calls,path = link_ui(ui,monkeypatch)
    serve = serve_from(client)
    def handle(route):
        if route.request.method=='GET':
            return serve(route)
        reply = client.post(urlsplit(route.request.url).path,content=route.request.post_data,
                            headers={'content-type':route.request.headers['content-type']})
        route.fulfill(status=reply.status_code,content_type='application/json',body=reply.content)
    with playwright.sync_playwright() as runtime:
        browser = launch(runtime,engine)
        page = browser.new_page(viewport={'width':390,'height':710})
        page.route('**/*',handle)
        for view in ('monitor','connections','udp'):
            page.goto('http://panel.test'+path+'?view='+view)
            page.locator('section#q-dialog').wait_for()
            assert not page.locator('dialog[open]').count()
            if view=='monitor':
                plot = page.locator('.mx-chart .link-plot')
                plot.press('ArrowRight')
                assert 'UTC' in page.locator('.mx-chart output').inner_text()
                page.locator('.mx-chart summary').click()
                page.locator('.mx-chart input[name=p95]').uncheck()
                assert page.locator('.mx-hide-p95').count()==1
            if view=='udp':
                assert not calls
                page.locator('[form=link-udp]').click()
                page.locator('.link-packet').first.wait_for()
                assert '192.0.2.1:34567' in page.locator('#link-result').inner_text()
            assert page.locator('#q-dialog .modal-body').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
            assert page.locator('.cp-mobile select').is_visible()
        browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_quality_dialogs(ui,monkeypatch,engine):
    from test_diagnostics111 import quality_ui
    from test_path1111 import sample_path
    app,client,calls,path = quality_ui(ui,monkeypatch)
    base = app.ctl
    def fake(op,data=None):
        if op=='client-mtu':
            calls.append(data)
            return sample_path()
        return base(op,data)
    monkeypatch.setattr(app,'ctl',fake)
    serve = serve_from(client)
    def handle(route):
        if route.request.method=='GET':
            return serve(route)
        reply=client.post(urlsplit(route.request.url).path,content=route.request.post_data,
                          headers={'content-type':route.request.headers['content-type']})
        route.fulfill(status=reply.status_code,content_type='application/json',body=reply.content)
    with playwright.sync_playwright() as runtime:
        browser = launch(runtime,engine)
        page = browser.new_page(viewport={'width':390,'height':660})
        page.route('**/*',handle)
        page.goto('http://panel.test'+path+'?view=quality')
        page.locator('#quality summary').click()
        address = page.locator('#q-ip')
        address.fill('127.0.0.1')
        assert not address.evaluate('e=>e.checkValidity()')
        address.fill('192.0.2.9')
        assert address.evaluate('e=>e.checkValidity()')
        links = page.locator('#quality .q-links a')
        assert links.count()==4
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1')
        for width in (1740,1440,1280):
            page.set_viewport_size({'width':width,'height':940})
            page.evaluate('document.fonts.ready')
            assert links.evaluate_all('els => new Set(els.map(e => Math.round(e.getBoundingClientRect().top))).size')==1
        page.set_viewport_size({'width':390,'height':660})
        page.locator('.q-links a[href*="view=history"]').click()
        page.locator('section#q-dialog').wait_for()
        page.locator('#q-3').check()
        assert page.locator('#q-1').is_disabled()
        page.locator('#q-2').check()
        page.locator('[form=q-history]').click()
        page.locator('.q-compare').wait_for()
        assert page.locator('.q-modal .modal-body').evaluate('e=>e.scrollWidth<=e.clientWidth+1')
        page.locator('.cp-mobile select').select_option(label='Диагностика')
        page.locator('.q-route').click()
        page.wait_for_load_state('domcontentloaded')
        page.locator('#q-route [name=destination]').select_option('gamma')
        assert not calls
        page.locator('.btn-primary[form=q-route]').click()
        page.locator('#q-route-results .auto-stats').wait_for(timeout=6000)
        assert 'двусторонний обмен' in page.locator('#q-route-results').inner_text()
        assert calls[0]['source']=='alpha' and calls[0]['destination']=='gamma'
        assert page.locator('.cp-totals strong').all_text_contents()==['12','10']
        page.reload()
        assert page.locator('#q-route [name=destination]').input_value()=='gamma'
        assert page.locator('#cp-last').is_visible()
        page.locator('#cp-last button').click()
        assert not page.locator('#q-route [name=destination]').input_value()
        page.locator('#q-route [name=source]').select_option('gamma')
        assert not page.locator('#q-route-results .auto-stats').count()
        browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_full_client_diagnostics(ui,monkeypatch,engine):
    import hashlib
    from test_monitor112 import link_ui
    app,client,_,path=link_ui(ui,monkeypatch)
    before=app.ctl
    calls=[]
    def fake(op,data=None):
        if op=='client-mtu' and not data.get('quality'):
            calls.append('mtu')
            assert 'trial' not in data and not data.get('host')
            return dict(status='pass',samples=[[1380,3]],candidate=1380,ip='10.77.10.2',
                        peer_id=hashlib.sha256(b'abc').hexdigest()[:16],configured=1380,live=1380)
        if op=='client-mtu':
            calls.append('quality')
        result=before(op,data)
        if op=='probe':
            calls.append('udp')
            result.update(port=45678,peer_id=hashlib.sha256(b'abc').hexdigest()[:16])
        return result
    monkeypatch.setattr(app,'ctl',fake)
    serve=serve_from(client)
    def handle(route):
        if route.request.method=='GET':
            return serve(route)
        reply=client.post(urlsplit(route.request.url).path,content=route.request.post_data,
                          headers={'content-type':route.request.headers['content-type'],
                                   'accept':route.request.headers['accept']},follow_redirects=False)
        headers={k:v for k,v in reply.headers.items() if k in ('location','content-type')}
        route.fulfill(status=reply.status_code,headers=headers,body=reply.content)
    with playwright.sync_playwright() as runtime:
        browser=launch(runtime,engine)
        page=browser.new_page(viewport={'width':390,'height':710})
        page.route('**/*',handle)
        page.goto('http://panel.test'+path)
        assert not calls
        page.locator('#cp-suite button').click()
        page.locator('#cp-suite progress[value="10"]').wait_for(timeout=15000)
        page.locator('[data-check=udp]').get_by_text('UDP-пакеты в обе стороны',exact=False).wait_for(timeout=6000)
        assert calls==['quality','mtu','udp']
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1')
        browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_matrix_manual_start_and_pair_on_map(ui,monkeypatch,engine):
    from test_monitor112 import link_ui
    app,client,_,_ = link_ui(ui,monkeypatch)
    base = app.ctl
    requests = []
    def fake(op,data=None):
        if op=='monitor-now':
            requests.append(data)
            return dict(status='ok',at=100,peers=[['alpha','10.77.10.2'],['gamma','10.77.10.3']],
                        flows=[[0,1],[1,0]],counts=[12,10],blocked=[])
        if op=='monitor-set':
            return dict(clients=[],pairs=[],items=[])
        result = base(op,data)
        if op=='list' and len(result.get('clients',[]))==1:
            result['clients'].append(dict(result['clients'][0],name='gamma',ip='10.77.10.3'))
        return result
    monkeypatch.setattr(app,'ctl',fake)
    serve = serve_from(client)
    def handle(route):
        if route.request.method=='GET':
            return serve(route)
        reply = client.post(urlsplit(route.request.url).path,content=route.request.post_data,
                            headers={'content-type':route.request.headers['content-type']})
        route.fulfill(status=reply.status_code,content_type='application/json',body=reply.content)
    with playwright.sync_playwright() as runtime:
        browser = launch(runtime,engine)
        page = browser.new_page(viewport={'width':390,'height':750})
        page.route('**/*',handle)
        page.goto('http://panel.test/servers/awg0/network')
        page.locator('[data-modal-open=mx-dialog]').click()
        assert page.locator('#q-route select').first.is_visible()
        page.locator('[data-mode=matrix]').click()
        assert page.locator('#mx-board a').first.is_visible() and not requests
        page.locator('[form=mx-form]').click()
        page.locator('#mx-board .mx-both').first.click()
        assert '12 / 10' in page.locator('#mx-picked').inner_text()
        page.locator('#mx-picked button').click()
        assert page.locator('#q-route [name=destination]').input_value()=='gamma'
        assert requests==[dict(interface='awg0',matrix=True)]
        browser.close()


@pytest.mark.parametrize('kind', ['iptables', 'ufw', 'firewalld'])
def test_firewall_forms_under_csp(ui, host, monkeypatch, kind):
    from test_firewall_web import connect
    if kind != 'iptables':
        from test_native_firewall import mock_native
        mock_native(host, monkeypatch, kind)
    client = connect(ui, host)
    serve = serve_from(client)
    issues = []

    def handle(route):
        if route.request.method == 'GET':
            return serve(route)
        reply = client.post(urlsplit(route.request.url).path, content=route.request.post_data,
                            headers={'content-type': route.request.headers['content-type']}, follow_redirects=True)
        headers = {k:v for k,v in reply.headers.items() if k.lower() in KEEP_HEADERS or k == 'location'}
        route.fulfill(status=reply.status_code, headers=headers, body=reply.content)

    with playwright.sync_playwright() as runtime:
        browser = launch(runtime, 'chromium')
        page = browser.new_page(viewport={'width': 390, 'height': 844})
        page.route('http://panel.test/**', handle)
        page.on('pageerror', lambda e: issues.append(str(e)))
        page.on('console', lambda m: issues.append(m.text) if m.type == 'error' else None)
        page.set_default_timeout(6000)
        for width, theme in ((390, 'light'), (1440, 'dark')):
            client.cookies.set('awg31_theme', theme)
            page.set_viewport_size({'width':width,'height':900})
            page.goto('http://panel.test/servers/awg0/ports')
            page.locator('.page-heading a.btn').click()
            page.locator('#fw-flow button:disabled').wait_for()
            page.locator('input[name=panel]').check()
            page.locator('input[name=vpn]').check()
            for step in (1, 2, 3):
                page.locator(f'#fw-flow .phase.now b:text-is("{step}")').wait_for()
                page.evaluate('document.fonts.ready')
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
                if step == 2:
                    assert page.locator('.changes .line:not(.head)').count() == 2
                if step == 3:
                    assert page.locator('[data-fw-clock]').is_visible()
                    page.locator('#fw-flow button.btn-secondary').click()
                else:
                    page.locator('#fw-flow button.btn-primary').click()
            page.locator('.page-heading a.btn').wait_for()
            page.wait_for_load_state()
        browser.close()
    assert not issues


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
