"""1.22: dates in words, 24 hours in Russian and 12 in English, the time of a session, a passkey instead of the password."""
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from browsers import ENGINES, launch
from panelkit import nice_moment
from test_telegram_bot import sudo_list
from test_v010_features import auth  # noqa: F401
from test_v024 import record, with_users
from authenticator import Authenticator, wa
from test_workflows import token, ui  # noqa: F401
from websource import whole  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SP = '\u00a0'


# ------------------------------------------------------------------ dates
def test_a_date_in_both_languages():
    at, now = datetime(2026, 12, 23, 22, 0, 3, tzinfo=timezone.utc), datetime(2026, 12, 24, tzinfo=timezone.utc)
    def said(lang, form, moment=at): return nice_moment(moment, lang, form, now).replace(SP, ' ')
    assert [said('ru', f) for f in ('d', 'dt', 'dts', 't', 'ts')] == ['23 дек', '23 дек 22:00', '23 дек 22:00:03', '22:00', '22:00:03']
    assert [said('en', f) for f in ('d', 'dt', 'dts', 't', 'ts')] == ['Dec 23', 'Dec 23, 10:00 PM', 'Dec 23, 10:00:03 PM', '10:00 PM', '10:00:03 PM']
    old = at.replace(year=2025, month=5, day=1, hour=0)
    assert said('ru', 'dt', old) == '1 мая 2025, 00:00' and said('en', 'dt', old) == 'May 1, 2025, 12:00 AM' and said('ru', 'd', old) == '1 мая 2025'
    assert said('en', 't', at.replace(hour=12)) == '12:00 PM' and ' ' not in nice_moment(at, 'en', 'dts', now)


def test_pages_speak_the_language_of_the_page(ui, monkeypatch):
    app, client, _ = ui
    old, stamp = app.ctl, f'{datetime.now(timezone.utc).year}-12-23T22:00:03Z'
    entries = {'entries': [{'timestamp': stamp, 'event': 'logout', 'target': 'x'}], 'total': 1, 'page': 1, 'pages': 1, 'events': []}
    monkeypatch.setattr(app, 'ctl', lambda op, data=None: entries if op == 'audit-search' else old(op, data))
    assert f'23{SP}дек{SP}22:00<' in client.get('/maintenance?tab=audit').text
    client.cookies.set('awg31_lang', 'en')
    page = client.get('/maintenance?tab=audit').text
    assert f'Dec{SP}23,{SP}10:00{SP}PM<' in page and f'10:00:03{SP}PM' in page            # the seconds are in the tip


def test_the_backup_time_is_one_field(ui):
    app, client, calls = ui
    page = client.get('/maintenance?tab=backup-schedule')
    assert 'type="time" name="time" value="03:00"' in page.text and 'name="hour"' not in page.text
    data = {'csrf': token(page), 'frequency': 'daily', 'time': '21:05', 'weekday': '0', 'retention_days': '9', 'max_copies': '8', 'verify': 'each'}
    client.post('/maintenance/backup/policy', data=data)
    sent = [d for op, d in calls if op == 'backup-policy-set'][-1]
    assert sent['hour'] == '21' and sent['minute'] == '5' and 'time' not in sent
    assert client.post('/maintenance/backup/policy', data={**data, 'time': '24:00'}).status_code == 422


# ------------------------------------------------------------------ root side
@pytest.fixture
def root(auth, monkeypatch, tmp_path):  # noqa: F811
    """The administration module as the panel's requests reach it, with a passkey for the main account."""
    module, file = auth
    device = Authenticator()
    stored = json.loads(file.read_text())
    stored['passkeys'] = [{'id': wa.b64u(device.id), 'key': wa.b64u(device.cose()), 'alg': -7, 'count': 0, 'name': 'Laptop'}]
    stored['users'] = {'olga': record('olga-password-1'), 'boss': record('boss-password-1', 'admin')}
    file.write_text(json.dumps(stored))
    monkeypatch.setenv('AWG31_CONFIRM_STATE', str(tmp_path / 'confirm.json'))
    monkeypatch.setenv('AWG31_CALLER', 'awgpanel')
    monkeypatch.setenv('AWG31_ACTOR', 'admin')
    monkeypatch.setattr(module.os, 'chown', lambda *a: None)

    def act(op, data, who='admin'):
        monkeypatch.setenv('AWG31_OP', op)
        monkeypatch.setenv('AWG31_ACTOR', who)
        module._PROVEN.clear()                                   # every request is a process of its own
        return getattr(module, {'access-policy-set': 'access_policy_set', 'confirm-begin': 'confirm_begin', 'account-delete': 'account_delete'}[op])(data)
    return module, file, device, act


def proof(device, asked, **changes):
    return 'awg31-passkey:' + json.dumps(device.get(asked['challenge'], **changes))


def test_the_access_settings_are_checked_and_need_a_confirmation(root):
    module, file, _, act = root
    assert module.access_policy() == module.ACCESS_DEFAULTS
    for given in ({'idle': 30}, {'idle': 30, 'password': 'wrong'}):
        with pytest.raises(ValueError, match='password'): act('access-policy-set', given)
    good = {'password': 'the-right-password'}
    for bad in ({}, {'idle': 1}, {'idle': True}, {'limit': 1}, {'warn': 1}, {'viewer_idle': -2}):
        with pytest.raises(ValueError, match='settings'): act('access-policy-set', {**good, **bad})
    act('access-policy-set', {**good, 'idle': 30, 'viewer_idle': 0})
    path = file.with_name('access-policy.json')
    assert module.access_policy() == {**module.ACCESS_DEFAULTS, 'idle': 30, 'viewer_idle': 0} and path.stat().st_mode & 0o777 == 0o644
    act('access-policy-set', {'password': 'boss-password-1', 'limit': 8}, 'boss')               # an administrator's own password
    with pytest.raises(ValueError, match='password'): act('access-policy-set', {'password': 'olga-password-1', 'limit': 0}, 'olga')
    path.write_text('{"idle": 7, "limit": 8, "warn": "yes"')
    assert module.access_policy() == module.ACCESS_DEFAULTS
    events = [json.loads(x) for x in Path(os.environ['AWG31_AUDIT']).read_text().splitlines()]
    assert [(e['event'], e['target']) for e in events] == [('access_policy_changed', 'idle 30, viewer_idle 0'), ('access_policy_changed', 'limit 8')]


def test_a_passkey_confirms_one_action_once(root, monkeypatch):
    module, file, device, act = root
    asked = act('confirm-begin', {'op': 'access-policy-set'})
    assert asked['keys'] == [wa.b64u(device.id)]
    answer = proof(device, asked, origin='https://panel.example.test')
    act('access-policy-set', {'password': answer, 'idle': 15})
    kept = json.loads(file.read_text())['passkeys'][0]
    assert module.access_policy()['idle'] == 15 and kept['count'] == device.count and kept['used']
    assert 'action_confirmed' in Path(os.environ['AWG31_AUDIT']).read_text()

    def refused(answer, op='access-policy-set', who='admin', **data):
        with pytest.raises(ValueError, match='not accepted'): act(op, {'password': answer, **(data or {'idle': 60})}, who)
    refused(answer)                                                                          # used already
    asked = act('confirm-begin', {'op': 'access-policy-set'})
    refused(proof(device, asked), 'account-delete', name='olga', actor='admin')              # made for another action
    refused(proof(device, asked))                                                            # and spent on the attempt
    refused(proof(device, act('confirm-begin', {'op': 'access-policy-set'})), who='boss')    # another account
    refused(proof(device, {'challenge': wa.b64u(os.urandom(32))}))                           # a question nobody asked
    refused(proof(device, act('confirm-begin', {'op': 'access-policy-set'}), origin='http://panel.example.test'))
    refused(proof(device, act('confirm-begin', {'op': 'access-policy-set'}), origin='https://evil.test'))
    refused(proof(device, act('confirm-begin', {'op': 'access-policy-set'}), flags=0x01))    # no PIN or fingerprint
    stranger = Authenticator(); stranger.id = device.id
    refused(proof(stranger, act('confirm-begin', {'op': 'access-policy-set'})))
    refused('awg31-passkey:{}'); refused('awg31-passkey:[1'); refused('awg31-passkey:[1]')
    late = proof(device, act('confirm-begin', {'op': 'access-policy-set'}))
    now = time.time
    monkeypatch.setattr(module.time, 'time', lambda: now() + 200)
    refused(late)
    monkeypatch.setattr(module.time, 'time', now)
    assert module.access_policy()['idle'] == 15 and 'olga' in json.loads(file.read_text())['users']
    act('account-delete', {'password': proof(device, act('confirm-begin', {'op': 'account-delete'})), 'name': 'olga', 'actor': 'admin'})
    stored = json.loads(file.read_text())
    assert 'olga' not in stored['users'] and stored['passkeys'][0]['count'] == device.count  # the counter survives the change


def test_where_a_passkey_is_not_enough(root):
    module, file, device, act = root
    for op in ('password-change', 'passkey-add', 'totp-disable', 'totp-enable', 'reboot'):
        with pytest.raises(ValueError, match='Unsupported'): act('confirm-begin', {'op': op})
    with pytest.raises(ValueError, match='no passkeys'): act('confirm-begin', {'op': 'update-start'}, 'boss')
    with pytest.raises(ValueError, match='password'): act('confirm-begin', {'op': 'update-start'}, 'olga')
    answer = proof(device, act('confirm-begin', {'op': 'access-policy-set'}))
    with pytest.raises(ValueError, match='password'): module.password_change({'old_password': answer, 'new_password': 'a-new-password-1'})
    act('access-policy-set', {'password': 'the-right-password', 'passkey': False})
    with pytest.raises(ValueError, match='switched off'): act('confirm-begin', {'op': 'update-start'})
    with pytest.raises(ValueError, match='switched off'): act('access-policy-set', {'password': answer, 'passkey': True})


def test_the_new_operations_are_wired():
    panel, bot = sudo_list('AWG31_SUDO_COMMANDS'), sudo_list('AWG31_BOT_SUDO_COMMANDS')
    assert {'access-policy-set', 'confirm-begin'} <= set(panel) and not {'access-policy-set', 'confirm-begin'} & set(bot)
    admin, source = whole('admin'), ''.join(p.read_text() for p in (ROOT / 'src/webparts').glob('*.py'))
    ops = set(__import__('re').findall(r'data-confirm-op=\\?"?([a-z-]+)', source))
    listed = admin.split('CONFIRM_OPS=(')[1].split(')')[0]
    assert ops == {x.strip(" '\n") for x in listed.split(',')}


# ------------------------------------------------------------------ the panel
@pytest.fixture
def panel(ui, monkeypatch, tmp_path):  # noqa: F811
    app, client, calls = ui
    clock = [time.time()]
    monkeypatch.setattr(app.time, 'time', lambda: clock[0])
    def save(**changes):
        app.ACCESS_FILE.write_text(json.dumps(dict(app.ACCESS_DEFAULTS, **changes)))
        app._ACCESS['stamp'] = None
    yield app, client, clock, save


def inside(client, **headers):
    return client.get('/servers', headers=headers, follow_redirects=False).status_code == 200


def test_a_session_ends_without_work(panel):
    app, client, clock, save = panel
    save(idle=15)
    clock[0] += 14 * 60
    assert inside(client)
    clock[0] += 14 * 60
    assert inside(client, **{'X-AWG31-Auto': '1'})                       # the page refreshed itself: nobody worked
    clock[0] += 2 * 60
    assert not inside(client) and not app.PANEL_SESSIONS


def test_a_page_that_reloads_itself_is_marked_with_a_cookie(panel):
    app, client, clock, save = panel
    clock[0] += 50 * 60
    client.cookies.set('awg31_auto', '1')
    assert inside(client)
    client.cookies.delete('awg31_auto')
    clock[0] += 11 * 60
    assert not inside(client)


def test_a_session_has_a_limit_however_busy(panel):
    app, client, clock, save = panel
    save(idle=720, limit=8)
    for _ in range(15):
        clock[0] += 30 * 60
        assert inside(client)
    state = client.get('/api/session').json()
    assert state['limit'] in range(1780, 1801) and state['every'] == 43200 and state['idle'] > 43000
    clock[0] += 31 * 60
    assert not inside(client)
    assert client.get('/api/session').status_code == 401
    assert 'срок сессии истёк' in client.get('/login?why=limit').text and 'login-why' not in client.get('/login?why=x').text


def test_an_address_ends_the_session_only_when_it_is_set(panel):
    app, client, clock, save = panel
    app.client_address = lambda request: request.headers.get('x-test-address', 'testclient')
    assert inside(client, **{'X-Test-Address': '198.51.100.7'})
    save(bind=True)
    assert not inside(client, **{'X-Test-Address': '203.0.113.7'})


def test_a_monitoring_screen_of_a_viewer_stays_open(panel):
    app, client, clock, save = panel
    with_users(app, olga=record('olga-password-1'))
    save(viewer_idle=0, limit=0, idle=5)
    viewer = TestClient(app.app)
    app.login_attempts.clear()
    viewer.post('/login', data={'username': 'olga', 'password': 'olga-password-1'})
    for _ in range(4):
        clock[0] += 11 * 3600
        assert inside(viewer, **{'X-AWG31-Auto': '1'})
    assert viewer.get('/api/session').json() == {'every': 0, 'idle': None, 'limit': None} and not inside(client)
    page = viewer.get('/maintenance?tab=sessions').text
    assert 'id="session-time"' not in page and 'data-passkey=' not in page
    assert viewer.post('/maintenance/access', data={'csrf': token(viewer.get('/maintenance?tab=security'))}).status_code == 403


def test_the_settings_are_saved_through_the_helper(ui):
    app, client, calls = ui
    page = client.get('/maintenance?tab=sessions')
    assert 'id="session-time"' in page.text and '<option value="60" selected>1 час</option>' in page.text and '<option value="24" selected>Раз в сутки</option>' in page.text
    form = {'csrf': token(page), 'part': 'session', 'idle': '30', 'limit': '0', 'viewer_idle': '0', 'warn': '1', 'password': 'pw'}
    assert client.post('/maintenance/access', data=form, follow_redirects=False).status_code == 303
    assert ('access-policy-set', {'warn': True, 'bind': False, 'idle': 30, 'limit': 0, 'viewer_idle': 0, 'password': 'pw'}) in calls
    assert client.post('/maintenance/access', data={**form, 'idle': '31'}).status_code == 422
    client.post('/maintenance/access', data={'csrf': form['csrf'], 'part': 'passkey', 'password': 'pw'})
    assert calls[-1][0] != 'access-policy-set' or calls[-1][1] == {'passkey': False, 'password': 'pw'}
    assert ('access-policy-set', {'passkey': False, 'password': 'pw'}) in calls
    assert client.post('/api/confirm', json={'csrf': 'no', 'op': 'update-start'}).status_code == 403


# ------------------------------------------------------------------ in a browser
def serve(client, posts):
    """Pages, scripts and forms of the panel at http://localhost: a site where a browser allows passkeys."""
    def handler(route):
        request, parts = route.request, urlsplit(route.request.url)
        target = parts.path + (f'?{parts.query}' if parts.query else '')
        headers = {k: v for k, v in request.headers.items() if k in ('content-type', 'x-awg31-auto')}
        if request.method == 'POST': posts.append((parts.path, request.post_data or ''))
        reply = client.request(request.method, target, headers=headers, content=request.post_data_buffer, follow_redirects=False)
        kept = {k: v for k, v in reply.headers.items() if k.lower() in ('content-type', 'content-security-policy')}
        if 'location' in reply.headers:                            # a redirect would leave the test for the network
            route.fulfill(status=200, content_type='text/html', body=f'<meta http-equiv="refresh" content="0;url={reply.headers["location"]}">')
            return
        route.fulfill(status=reply.status_code, headers=kept, body=reply.content)
    return handler


@pytest.mark.parametrize('engine', ENGINES)
@pytest.mark.parametrize('lang', ['ru', 'en'])
def test_time_fields_follow_the_page_and_not_the_browser(ui, engine, lang):
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = ui
    client = TestClient(app.app, base_url='http://localhost')
    client.post('/login', data={'password': 'correct-test-password'})
    client.cookies.set('awg31_lang', lang)
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_context(locale='en-US' if lang == 'ru' else 'ru-RU').new_page()
            errors = []
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.route('http://localhost/**', serve(client, []))
            page.goto('http://localhost/maintenance?tab=backup-schedule')
            field, lists = page.locator('input[name=time]'), page.locator('.clock-field select')
            assert not field.is_visible() and field.input_value() == '03:00' and lists.count() == (2 if lang == 'ru' else 3)
            lists.nth(0).select_option('21' if lang == 'ru' else '9'); lists.nth(1).select_option('30')
            if lang == 'en': lists.nth(2).select_option(label='PM')
            assert field.input_value() == '21:30'
            field.evaluate('(e) => { e.value = "00:05"; }')                                   # a script of the page sets it
            assert [lists.nth(i).evaluate('(e) => e.selectedOptions[0].text') for i in range(lists.count())] == (['00', '05'] if lang == 'ru' else ['12', '05', 'AM'])
            page.goto('http://localhost/maintenance?tab=audit')
            since, date = page.locator('input[name=since]'), page.locator('.clock-date input').first
            date.fill('24.12.2026' if lang == 'ru' else '2026-12-24')
            assert since.input_value() == '2026-12-24'
            date.fill('31.02.2026')
            assert since.input_value() == '' and date.evaluate('(e) => e.validationMessage')
            assert not errors
        finally: browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_confirming_with_the_password_or_a_passkey(ui, engine):
    sync = pytest.importorskip('playwright.sync_api')
    app, _, calls = ui
    old = app.ctl
    app.ctl = lambda op, data=None: {'challenge': wa.b64u(b'c' * 32), 'keys': [kept['id']], 'ttl': 180} if op == 'confirm-begin' else old(op, data)
    kept = {'id': 'x'}
    client, posts = TestClient(app.app, base_url='http://localhost'), []
    client.post('/login', data={'password': 'correct-test-password'})
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            context = browser.new_context()
            page = context.new_page()
            page.route('http://localhost/**', serve(client, posts))
            sessions = 'http://localhost/maintenance?tab=sessions'
            page.goto(sessions)
            form, dialog = page.locator('#session-time form'), page.locator('.confirm-dialog')
            assert not form.locator('input[name=password]').is_visible() and not dialog.is_visible()
            form.locator('select[name=idle]').select_option('30')
            form.locator('button[type=submit]').click()
            assert dialog.is_visible() and not dialog.locator('[data-key]').is_visible()
            dialog.locator('[data-cancel]').click()
            assert not posts
            form.locator('button[type=submit]').click()
            dialog.locator('input').fill('pass word')
            dialog.locator('[data-password]').click()
            page.wait_for_url('**access=session*')
            assert ('access-policy-set', {'warn': True, 'bind': False, 'idle': 30, 'limit': 24, 'viewer_idle': -1, 'password': 'pass word'}) in calls
            if engine != 'chromium': return
            # A real authenticator of the browser: made here, checked by the panel's own verifier.
            tools = context.new_cdp_session(page)
            tools.send('WebAuthn.enable')
            made = tools.send('WebAuthn.addVirtualAuthenticator', {'options': {'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True,
                                                                             'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}})
            assert made['authenticatorId']
            kept['id'] = page.evaluate("""async () => { const c = await navigator.credentials.create({publicKey: {challenge: new Uint8Array(32), rp: {id: 'localhost', name: 'x'},
              user: {id: new Uint8Array(16), name: 'a', displayName: 'a'}, pubKeyCredParams: [{type: 'public-key', alg: -7}],
              authenticatorSelection: {residentKey: 'required', userVerification: 'required'}}}); return c.id; }""")
            stored = json.loads(app.AUTH_FILE.read_text())
            stored['passkeys'] = [{'id': kept['id'], 'key': 'k' * 60, 'alg': -7, 'count': 0, 'name': 'Laptop'}]
            app.AUTH_FILE.write_text(json.dumps(stored))
            page.goto(sessions)
            form.locator('button[type=submit]').click()
            dialog.locator('[data-key]').click()
            page.wait_for_url('**access=session*')
            answer = [d['password'] for op, d in calls if op == 'access-policy-set'][-1]
            said = json.loads(answer.removeprefix('awg31-passkey:'))
            assert said['id'] == kept['id'] and json.loads(wa.unb64u(said['clientDataJSON']))['challenge'] == wa.b64u(b'c' * 32) and said['signature']
        finally: browser.close()


@pytest.mark.parametrize('engine', ENGINES)
def test_the_page_warns_and_signs_out(ui, engine):
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = ui
    app.ACCESS_FILE.write_text(json.dumps(dict(app.ACCESS_DEFAULTS, idle=5)))
    client = TestClient(app.app, base_url='http://localhost')
    app.PANEL_SESSIONS.clear()
    client.post('/login', data={'password': 'correct-test-password'})
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page()
            page.route('http://localhost/**', serve(client, []))
            page.goto('http://localhost/servers')
            bar = page.locator('.session-bar')
            page.wait_for_timeout(1300)
            assert not bar.is_visible()
            for item in app.PANEL_SESSIONS.values(): item['seen'] -= 270            # nobody worked for four and a half minutes
            page.reload()
            for item in app.PANEL_SESSIONS.values(): item['seen'] -= 270
            page.evaluate('() => fetch("/api/session", {automatic: true})')
            page.evaluate('() => { const real = Date.now; Date.now = () => real() + 270000; }')
            bar.wait_for(timeout=5000)
            assert 'Выход через 0:' in bar.inner_text()
            bar.locator('[data-stay]').click()
            page.wait_for_timeout(500)
            assert not bar.is_visible() and all(time.time() - item['seen'] < 5 for item in app.PANEL_SESSIONS.values())
            for item in app.PANEL_SESSIONS.values(): item['seen'] -= 400
            page.evaluate('() => { const real = Date.now; Date.now = () => real() + 400000; }')
            page.wait_for_url('**/login?*why=idle*', timeout=9000)
            assert 'Сессия завершена' in page.locator('.login-why').inner_text()
        finally: browser.close()
