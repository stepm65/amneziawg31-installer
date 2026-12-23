"""1.21.1: when the panel looks for a new release."""
import json
import time
from datetime import datetime

import pytest

from test_password_guards import admin  # noqa: F401
from test_telegram_bot import FakeApi, bot_module
from test_v1200 import Controller
from test_workflows import ui  # noqa: F401


@pytest.fixture
def panel(ui, monkeypatch, tmp_path):  # noqa: F811
    app, client, _ = ui
    monkeypatch.setenv('AWG31_UPDATE_CHECK', '1')
    monkeypatch.setattr(app, 'RELEASE_FILE', tmp_path / 'update-check.json')
    app._latest.update(checked=0.0, tried=0.0, tag='', busy=False)
    yield app, client, lambda **changes: app.RELEASE_FILE.write_text(json.dumps(dict(app.RELEASE_DEFAULTS, **changes)))
    app._latest.update(checked=0.0, tried=0.0, tag='', busy=False)


def test_the_schedule(panel, monkeypatch):
    app, _, save = panel
    clock, asked, answers = [datetime(2026, 12, 23, 12, 0).timestamp()], [], [True]      # a Wednesday, server time
    monkeypatch.setattr(app.time, 'time', lambda: clock[0])

    def check():
        asked.append(clock[0])
        app._latest['tried'] = clock[0]
        if answers[0]: app._latest['checked'] = clock[0]
    monkeypatch.setattr(app, 'release_check', check)

    def run(minutes):
        """The panel's loop for that long: how many checks it made."""
        before = len(asked)
        for _ in range(minutes):
            app.release_tick('')
            clock[0] += 60
        return len(asked) - before
    assert run(1) == 1 and run(59) == 0 and run(1) == 1                      # hourly unless set otherwise
    save(schedule='6h')
    assert run(24 * 60) == 4
    save(schedule='daily', hour=9, minute=30)
    run(24 * 60)
    assert run(7 * 24 * 60) == 7 and datetime.fromtimestamp(asked[-1]).strftime('%H:%M') == '09:30'
    save(schedule='weekly', weekday=0, hour=4, minute=0)
    run(7 * 24 * 60)
    assert run(14 * 24 * 60) == 2 and datetime.fromtimestamp(asked[-1]).strftime('%a %H:%M') == 'Mon 04:00'
    # The panel was off at that time: it asks when it starts.
    app._latest.update(tried=clock[0] - 8 * 86400, checked=clock[0] - 8 * 86400)
    assert run(1) == 1
    answers[0] = False                                                      # GitHub is silent: every ten minutes
    save(schedule='hourly')
    app._latest.update(tried=0.0, checked=0.0)
    assert run(31) == 4
    save(schedule='off')
    assert run(24 * 60) == 0


def test_signing_in_asks_when_it_is_set(panel, monkeypatch):
    app, _, save = panel
    asked = []
    monkeypatch.setattr(app, 'release_check', lambda: asked.append(1))
    app.release_signed_in()
    app._latest['tried'] = app.time.time()
    app.release_signed_in()                                                  # a check of the last minute will do
    app._latest['tried'] = 0.0
    save(login=False)
    app.release_signed_in()
    assert asked == [1]


def test_unreadable_settings_mean_the_defaults(panel):
    app, _, _ = panel
    for text in ('', '[]', '{"schedule": "x", "hour": "9", "login": 1}', '{"hour": 99}'):
        app.RELEASE_FILE.write_text(text)
        assert app.release_settings() == app.RELEASE_DEFAULTS


def test_an_open_page_learns_about_the_release(panel, monkeypatch):
    app, client, _ = panel
    def github():
        time.sleep(.3)
        app._latest.update(tag='v99.0.0', body='', url='', history={}, checked=app.time.time(), busy=False)
    monkeypatch.setattr(app, '_fetch_latest_release', github)
    app.release_signed_in()
    first = client.get('/').text
    assert 'data-release-watch' in first and 'class="sidebar-update"' not in first and client.get('/api/release').json()['busy']
    page = client.get('/maintenance?tab=update').text                        # waits for the check that is on its way
    assert page.count('v99.0.0') >= 2
    assert 'v99.0.0' in client.get('/api/release').json()['html'] and 'data-release-watch' not in client.get('/').text


def test_settings_page(panel, monkeypatch):
    app, client, save = panel
    calls, old = [], app.ctl
    def ctl(op, data=None):
        if op == 'update-check-set':
            calls.append(data)
            return {'ok': True}
        if op == 'update-status': return {'state': {}, 'running': False, 'version': '1.0.0', 'available': True, 'snapshots': []}
        if op == 'module-status': return {}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', ctl)
    save(schedule='weekly', weekday=2, hour=7, minute=5)
    page = client.get('/maintenance?tab=update').text
    assert 'value="weekly" selected' in page and '<option value="2" selected>' in page and 'value="07:05"' in page
    csrf = page.split('name="csrf" value="')[1].split('"')[0]
    form = dict(csrf=csrf, login='1', schedule='daily', time='23:59', weekday='6')
    assert client.post('/maintenance/update/schedule', data=form, follow_redirects=False).headers['location'] == '/maintenance?tab=update&saved=1'
    assert calls == [dict(login=True, schedule='daily', hour=23, minute=59, weekday=6, telegram=False)]
    for bad in (dict(schedule='x'), dict(time='24:00'), dict(weekday='7'), dict(time='')):
        assert client.post('/maintenance/update/schedule', data=dict(form, **bad)).status_code == 422
    assert client.post('/maintenance/update/schedule', data=dict(form, csrf='bad')).status_code == 403 and len(calls) == 1
    monkeypatch.setenv('AWG31_UPDATE_CHECK', '0')
    assert 'AWG31_UPDATE_CHECK=0' in client.get('/maintenance?tab=update').text


def test_the_bot_is_told_once(panel, monkeypatch):
    app, _, save = panel
    told = []
    monkeypatch.setattr(app, 'ctl', lambda op, data=None: told.append((op, data)) or {'ok': True})
    monkeypatch.setattr(app, 'release_check', lambda: None)
    app._latest['tag'] = 'v99.0.0'
    assert app.release_tick('') == '' and not told                           # off unless switched on
    save(telegram=True)
    known = app.release_tick('')
    assert known == 'v99.0.0' and app.release_tick(known) == known and told == [('update-found', {'tag': 'v99.0.0'})]


def test_helper_keeps_the_settings_and_announces_once(admin, monkeypatch, tmp_path):  # noqa: F811
    module = admin[0]
    written = []
    monkeypatch.setattr(module, 'audit', written.append)
    monkeypatch.setattr(module, 'UPDATE_CHECK', tmp_path / 'etc' / 'update-check.json')
    monkeypatch.setattr(module, 'UPDATE_STATE', tmp_path / 'update-state.json')
    monkeypatch.setattr(module, '_installed_version', lambda: '1.21.1')
    good = dict(login=True, schedule='weekly', hour=9, minute=0, weekday=1, telegram=True)
    module.update_check_set(dict(good, junk='x'))
    assert json.loads(module.UPDATE_CHECK.read_text()) == good and module.UPDATE_CHECK.stat().st_mode & 0o777 == 0o644
    for bad in (dict(login=1), dict(schedule='x'), dict(hour=24), dict(minute=-1), dict(weekday=True), dict(telegram=None)):
        with pytest.raises(ValueError): module.update_check_set(dict(good, **bad))
    assert [module.update_found({'tag': t})['new'] for t in ('v1.22.0', 'v1.22.0', 'v1.23.0')] == [True, False, True]
    for bad in ('v1.21.1', 'v1.0.0', '1.22.0', 'v9.9.9<b>', ''):
        with pytest.raises(ValueError): module.update_found({'tag': bad})
    assert [x['event'] for x in written] == ['update_check_changed', 'panel_release_found', 'panel_release_found']


def test_bot_message(tmp_path):
    api, controller = FakeApi(), Controller()
    bot = bot_module.Bot({'token': 'x', 'admins': {1}, 'viewers': set(), 'lang': 'ru', 'events': {}, 'monitor_options': {'link': True, 'url': 'https://vpn.example.org'}},
                         api=api, controller=controller, state_path=tmp_path / 'state.json', clock=lambda: 1_800_000_000.0)
    bot.state['audit_seen'] = '0'
    controller.entries.append(dict(timestamp='1', event='panel_release_found', target='v99.0.0'))
    bot.check_audit()
    text, = api.texts()
    assert 'v99.0.0' in text and 'https://vpn.example.org/maintenance?tab=update' in text
