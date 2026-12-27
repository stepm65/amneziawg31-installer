"""Browser regressions. Install playwright and its Chromium browser to run."""
import os
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from test_workflows import ui
from browsers import ENGINES, launch

playwright = pytest.importorskip('playwright.sync_api')


@pytest.fixture(params=ENGINES)
def page(ui, request):
    app, client, _ = ui
    original = app.ctl
    def fake(op, data=None):
        result = original(op, data)
        if op == 'list':
            result['clients'].append({'name':'offline', 'ip':'10.77.10.3',
                                      'enabled':False, 'stats':{}})
        if op == 'download':
            result['expires_at'] = '2028-02-29T22:30:00+00:00'
            result.update(ip='10.77.10.2', free_ips=['10.77.10.4'], network_revision='revision')
        return result
    app.ctl = fake
    paths = ['/servers/awg0/clients', '/servers/awg0/clients/alpha', '/servers',
             '/assets/panel.js', '/assets/panel.css', '/assets/md3.css', '/assets/theme-light.css']
    responses = {path: client.get(path) for path in paths}
    anonymous = TestClient(app.app)
    responses['/login'] = anonymous.get('/login')
    assert all(response.status_code == 200 for response in responses.values())
    def serve(route):
        path = urlsplit(route.request.url).path
        if path not in responses:
            route.abort()
            return
        response = responses[path]
        route.fulfill(body=response.content, content_type=response.headers['content-type'])
    with playwright.sync_playwright() as runtime:
        browser = launch(runtime, request.param)
        context = browser.new_context(locale='en-US', viewport={'width':1440, 'height':1000})
        context.route('http://panel.test/**', serve)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        yield page
        browser.close()
        assert errors == []


@pytest.mark.parametrize(('path', 'field_id'), [
    ('/servers/awg0/clients', 'new-expires'),
    ('/servers/awg0/clients/alpha', 'policy-expires'),
])
def test_single_expiry_input_calendar_and_manual_entry(page, path, field_id):
    if field_id == 'policy-expires':
        path += '?tab=limits'
    page.goto('http://panel.test' + path)
    if field_id == 'new-expires':
        page.locator('[data-modal-open="add-client-modal"]').click()      # the new-client form is a dialog
    field = page.locator('#' + field_id)
    button = page.locator('[data-expiry-open="' + field_id + '"]')
    calendar = page.locator('#' + field_id + '-calendar')
    # One text field per expiry control (the list page also has the batch form's control).
    assert field.locator('xpath=ancestor::*[contains(@class,"expiry-input")][1]').locator('input').count() == 1
    field.fill('29.02.2028')
    button.click()
    assert 'февраль' in calendar.locator('strong').inner_text().lower()
    calendar.locator('[data-day="29"]').press('ArrowRight')
    assert calendar.is_visible()
    assert 'март' in calendar.locator('strong').inner_text().lower()
    page.keyboard.press('Enter')
    assert field.input_value() == '01.03.2028'
    assert not calendar.is_visible()
    field.fill('2028-02-29T22:30:00+00:00')
    button.click()
    page.keyboard.press('Escape')
    assert field.input_value() == '2028-02-29T22:30:00+00:00'
    button.click()
    calendar.locator('[data-clear]').click()
    assert field.input_value() == ''
    field.fill('31.02.2028')
    button.click()
    assert calendar.locator('[aria-pressed="true"]').count() == 0
    calendar.locator('[data-today]').click()
    assert len(field.input_value()) == 10
    page.set_viewport_size({'width':390, 'height':844})
    button.click()
    bounds = calendar.bounding_box()
    assert 0 <= bounds['x'] and bounds['x'] + bounds['width'] <= 390
    calendar.locator('[data-day="15"]').click()
    assert field.input_value().startswith('15.')
    assert field.evaluate("field => new FormData(field.form).getAll('expires_at')") == [field.input_value()]


def test_state_chips_combine_with_search_and_show_a_count(page):
    page.goto('http://panel.test/servers/awg0/clients')
    chip = lambda name: page.locator(f'[data-client-chip="{name}"]')
    search = page.locator('#client-search')
    rows = page.locator('tr.client-row:visible')
    count = page.locator('#client-count')
    assert chip('all').get_attribute('aria-pressed') == 'true'
    assert [chip(x).locator('b').inner_text() for x in ('all', 'online', 'offline', 'disabled')] == ['2', '0', '1', '1']
    assert rows.count() == 2
    chip('disabled').click()                       # switched off: only "offline" (its access is off)
    assert rows.count() == 1 and rows.get_attribute('data-name') == 'offline'
    assert chip('disabled').get_attribute('aria-pressed') == 'true' and chip('all').get_attribute('aria-pressed') == 'false'
    assert count.inner_text() == '1 из 2 клиентов'
    search.fill('alpha')                           # a chip and a search narrow together
    assert rows.count() == 0
    chip('offline').click()                        # enabled but no tunnel right now: alpha
    assert rows.count() == 1 and rows.get_attribute('data-name') == 'alpha'
    chip('online').click()
    assert rows.count() == 0
    chip('all').click()
    search.fill('')
    assert rows.count() == 2 and count.inner_text() == '2 клиентов'


def test_bulk_bar_appears_with_a_selection_and_clears(page):
    page.goto('http://panel.test/servers/awg0/clients')
    bar = page.locator('#bulk-toolbar')
    assert not bar.is_visible()
    page.locator('.peer-select').first.check()
    assert bar.is_visible() and 'Выбрано: 1' in page.locator('#bulk-selection-count').inner_text()
    assert page.locator('#bulk-delete-button').is_enabled()
    page.locator('#bulk-clear').click()
    assert not bar.is_visible() and not page.locator('.peer-select').first.is_checked()


def test_row_menu_opens_inside_the_viewport_and_closes_on_escape(page):
    page.goto('http://panel.test/servers/awg0/clients')
    menu = page.locator('details.row-menu').first
    menu.locator('summary').click()
    assert menu.get_attribute('open') is not None
    box = menu.locator('.row-menu-list').bounding_box()
    viewport = page.viewport_size
    assert box['x'] >= 0 and box['y'] >= 0 and box['x'] + box['width'] <= viewport['width']
    assert [x.inner_text().strip() for x in menu.locator('.row-menu-list > a, .row-menu-list button').all()][0] == 'Конфигурация'
    page.keyboard.press('Escape')
    assert menu.get_attribute('open') is None


@pytest.mark.parametrize('width', [1280, 1366])
def test_row_menu_is_reachable_on_laptop_screens_and_survives_a_scroll(page, width):
    """On 1280-1366 px the table used to push the menu column out of view, and the page scroll
    that opening a menu near the bottom edge causes used to close it again."""
    page.set_viewport_size({'width': width, 'height': 700})
    page.goto('http://panel.test/servers/awg0/clients')
    wrap = page.locator('#clients .table-scroll').bounding_box()
    summary = page.locator('details.row-menu summary').last
    box = summary.bounding_box()
    assert box['x'] + box['width'] <= wrap['x'] + wrap['width'] + 0.5
    assert page.evaluate("() => { const w = document.querySelector('#clients .table-scroll'); return w.scrollWidth <= w.clientWidth; }")
    summary.click()
    menu = page.locator('details.row-menu').last
    assert menu.get_attribute('open') is not None
    page.mouse.wheel(0, 60)
    page.wait_for_timeout(200)
    assert menu.get_attribute('open') is not None
    anchor = summary.bounding_box()
    listed = menu.locator('.row-menu-list').bounding_box()
    assert abs(listed['y'] - (anchor['y'] + anchor['height'] + 6)) < 2 or abs(listed['y'] + listed['height'] + 6 - anchor['y']) < 2


def test_api_session_expiry_opens_login_page(page):
    page.route('**/servers/awg0/api/traffic',
               lambda route: route.fulfill(status=401, json={'detail':'Требуется вход'}))
    page.goto('http://panel.test/servers/awg0/clients')
    page.evaluate("fetch('/servers/awg0/api/traffic')")
    page.wait_for_url('**/login?next=%2Fservers%2Fawg0%2Fclients')


@pytest.mark.parametrize('width', [1600, 1024, 390])
def test_client_detail_sections_and_mobile_navigation(page, width):
    page.set_viewport_size({'width':width, 'height':1000})
    path = 'http://panel.test/servers/awg0/clients/alpha'
    page.goto(path)
    assert page.locator('.cp-main a').count()==8 and page.locator('.server-tabs').count()==0
    assert page.locator('[data-cp="overview"]').is_visible()
    assert not page.locator('#edit-routed-subnets').is_visible()
    for tab,selector in [('config','#cfgx-panel-conf'),('network&open=routes','#edit-routed-subnets'),
                         ('limits','#policy-expires'),('settings','#link-settings'),('issue','[data-row=once]')]:
        page.goto(path+'?tab='+tab)
        assert page.locator(selector).is_visible()
        assert not page.locator('[data-cp="overview"]').is_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1')
    page.goto(path+'?tab=config')
    assert not page.locator('#cfgx-conf-text').is_visible()
    page.locator('#cfgx-config-details summary').click()
    assert page.locator('#cfgx-conf-text').is_visible()
    assert 'TEST_ONLY' in page.locator('#cfgx-conf-text').input_value()
    page.locator('#cfgx-config-details summary').click()
    assert not page.locator('#cfgx-conf-text').is_visible()


@pytest.mark.parametrize('width', [1440, 390])
def test_network_review_preserves_input_and_only_writes_after_confirmation(page, width):
    from urllib.parse import parse_qs
    writes = []
    def handle(route):
        body = parse_qs(route.request.post_data)
        if route.request.url.endswith('/preview'):
            if 'check_only' in body:
                busy = body['ip'] == ['10.77.10.3']
                route.fulfill(json=dict(ip='offline' if busy else 'ok', routes='ok', bad_ip=busy, bad_routes=False))
            else:
                route.fulfill(json={'html':'<button id="net-apply">Apply</button><button id="net-back">Back</button>',
                                    'review':'token', 'generated_i1':''})
        else:
            writes.append(body)
            route.fulfill(status=400, json={'error':'Review again'})
    page.route('**/clients/alpha/network**', handle)
    page.set_viewport_size({'width':width, 'height':720})
    page.goto('http://panel.test/servers/awg0/clients/alpha#client-network')
    page.locator('#edit-client-ip').fill('10.77.10.3')
    page.locator('#net-ip-note.net-invalid').wait_for()
    submit = page.locator('#net-form button[type=submit]')
    assert submit.is_disabled() and 'offline' in page.locator('#net-ip-note').inner_text()
    page.locator('.cp-free summary').click()
    page.locator('.net-pick').click()
    page.locator('#edit-routed-subnets').fill('192.168.9.0/24')
    submit.click()
    page.locator('#net-back').click()
    assert not writes and page.locator('#edit-routed-subnets').input_value() == '192.168.9.0/24'
    assert page.locator('#edit-client-ip').input_value() == '10.77.10.4'
    submit.click()
    page.locator('#net-apply').click()
    page.get_by_text('Review again', exact=True).wait_for()
    assert len(writes) == 1 and writes[0]['review'] == ['token'] and writes[0]['revision'] == ['revision']
    assert page.locator('#edit-client-ip').input_value() == '10.77.10.4'
    assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')


def test_actions_menu_and_monitor_reset(page):
    path='http://panel.test/servers/awg0/clients/alpha'
    page.goto(path)
    for width in (1740,390):
        page.set_viewport_size(dict(width=width,height=820))
        page.locator('.cp-actions > summary').click()
        items = page.locator('.cp-actions .row-menu-list').locator('button')
        assert items.count() >= 4 and all(items.nth(n).is_visible() for n in range(items.count()))
        box = page.locator('.cp-actions .row-menu-list').bounding_box()
        assert box['x'] >= 0 and box['x'] + box['width'] <= width
        page.locator('.cp-actions > summary').click()
    # The window became narrower since the last time: the menu is at its new place before it is drawn.
    page.set_viewport_size(dict(width=1740,height=820)); page.locator('.cp-actions > summary').click(); page.locator('.cp-actions > summary').click()
    page.set_viewport_size(dict(width=390,height=820))
    right = page.locator('.cp-actions > summary').evaluate('async s => { s.click(); await Promise.resolve(); return s.nextElementSibling.getBoundingClientRect().right; }')
    assert 0 < right <= 390
    page.goto(path+'?tab=settings')
    loss=page.locator('#link-settings [name=loss]')
    loss.fill('5')
    page.locator('#link-settings .cp-dirty').wait_for()
    assert '10 → 5' in page.locator('#link-settings .cp-dirty').inner_text()
    page.locator('#cp-monitor-host').fill('127.0.0.1')
    assert page.locator('#cp-host-error').is_visible()
    page.locator('#link-settings .cp-dirty button').click()
    page.locator('#link-settings .cp-dirty').wait_for(state='hidden')
    assert loss.input_value()=='10'


def test_unsaved_client_changes_and_old_network_link(page):
    page.set_viewport_size({'width':1360,'height':840})
    path = 'http://panel.test/servers/awg0/clients/alpha'
    page.goto(path+'#client-network')
    field = page.locator('#edit-routed-subnets')
    field.fill('192.168.10.0/24')
    link = page.locator('.cp-main a[href$="?tab=config"]')
    link.click()
    page.locator('.awg-confirm-dialog[open] [data-cancel]').click()
    assert field.input_value() == '192.168.10.0/24'
    link.click()
    page.locator('.awg-confirm-dialog[open] [data-accept]').click()
    page.wait_for_url(path+'?tab=config')
    assert page.locator('#cfgx-panel-conf').is_visible()
    assert not field.is_visible()


def test_template_blocks_go_in_with_their_own_comments(page):
    """A template adds only the blocks whose commands are missing, each with its comment, set apart by a blank line."""
    import web
    texts = {key: web.extra_template_text(key, lambda k: web.tr('ru', k)) for key, _ in web.EXTRA_TEMPLATES}
    page.goto('http://panel.test/servers/awg0/clients/alpha')
    block = page.locator('[data-extra-lines]').first
    area = block.locator('textarea')
    def insert(key):
        index = [k for k, _ in web.EXTRA_TEMPLATES].index(key)
        block.locator('.extra-menu-item').nth(index).evaluate('button => button.click()')
        return area.input_value()
    area.evaluate('(el, value) => { el.value = value; }', texts['nat'])
    assert insert('gateway') == texts['gateway'], 'NAT is not repeated; the other blocks come with their comments'
    assert insert('gateway') == texts['gateway'] and insert('mss') == texts['gateway'], 'nothing new: nothing added'
    area.evaluate('el => { el.value = "PostUp = echo mine"; }')
    assert insert('mss') == 'PostUp = echo mine\n\n' + texts['mss']


def test_server_menu_closes_on_a_click_elsewhere_and_on_escape(page):
    """0.39.1: the ⋯ menu of a server stayed open until its own button was pressed again."""
    page.goto('http://panel.test/servers')
    page.wait_for_load_state('load')                                 # panel.js has set its handlers up
    menus = page.locator('details.instance-action-menu')
    first, second = menus.nth(0), menus.nth(1)
    # The menus close from "toggle" events, which come after the click: wait for the state, do not race it.
    state = "([a, b]) => { const m = document.querySelectorAll('details.instance-action-menu'); return m[0].open === a && m[1].open === b; }"
    first.locator('summary').click()
    page.wait_for_function(state, arg=[True, False], timeout=3000, polling=50)
    page.locator('h1').first.click()
    page.wait_for_function(state, arg=[False, False], timeout=3000, polling=50)
    first.locator('summary').click()
    page.wait_for_function(state, arg=[True, False], timeout=3000, polling=50)
    page.wait_for_timeout(150)               # the "toggle" of that click comes as its own task: let it pass first
    second.evaluate('menu => { menu.open = true; }')                    # the open menu covers the next button
    page.wait_for_function(state, arg=[False, True], timeout=3000, polling=50)
    page.keyboard.press('Escape')
    page.wait_for_function(state, arg=[False, False], timeout=3000, polling=50)


def test_client_rename_and_mask_controls(page):
    page.goto('http://panel.test/servers/awg0/clients')
    for name in ('alpha','offline'):
        row = page.locator(f'tr[data-name="{name}"]')
        row.locator('details.row-menu > summary').click()
        row.locator('[data-modal-open="rename-client-modal"]').click()
        dialog = page.locator('#rename-client-modal')
        assert dialog.is_visible()
        assert dialog.locator('input[name=name]').input_value() == name
        assert dialog.locator('input[name=new_name]').input_value() == name
        dialog.locator('input[name=new_name]').fill('changed')
        dialog.locator('.modal-footer .modal-close').click()
        assert not dialog.is_visible()
    page.goto('http://panel.test/servers/awg0/clients/alpha?tab=network&open=address')
    mask = page.locator('#net-form select[name=address_mask]')
    assert mask.input_value() == 'inherit'
    mask.select_option('subnet')
    assert mask.input_value() == 'subnet'
    page.locator('#net-form button[type=reset]').click()
    page.goto('http://panel.test/servers/awg0/clients/alpha?tab=advanced')
    head = page.locator('[data-row="advanced lines"] > summary > span')          # the row is open already
    assert page.locator('#detail-extra-lines').is_visible()
    assert page.locator('#net-form').inner_text().count(head.inner_text()) == 1
