"""0.33: one configuration on several devices, a subscription tied to one router, buttons and list arrows."""
import json
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from test_telegram_bot import sudo_list
from test_v015 import ctl, db, row  # noqa: F401  (pytest fixture)
from test_v018 import OwnersController, obot, to  # noqa: F401  (pytest fixture)
from test_workflows import ui, token  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
START = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def guard(db, tmp_path, monkeypatch):
    """The db fixture plus a live view that tells where 'alpha' connects from."""
    con, call, applied = db
    monkeypatch.setattr(ctl, 'MASK_KEY', tmp_path / 'mask.key')
    monkeypatch.setattr(ctl, 'LOGGING', tmp_path / 'logging.json')
    live = {}
    monkeypatch.setattr(ctl, 'live_stats', lambda: live)

    def at(minute, endpoint, key=None):
        """One sampler run: alpha is online from endpoint at START + minute."""
        now = START + timedelta(minutes=minute)
        live.clear()
        public = key or row(con, 'alpha')['public_key']
        live[public] = {'endpoint': endpoint, 'handshake': int(now.timestamp()) - 20, 'received': 1000, 'sent': 1000}
        return ctl.sample_usage(con, now)
    return con, call, applied, at


def test_a_config_jumping_between_two_networks_is_noticed(guard):
    con, call, applied, at = guard
    assert at(0, '198.51.100.7:40000')['shared'] == []
    assert at(1, '198.51.100.7:40001')['shared'] == []           # the same network: nothing new
    assert at(2, '203.0.113.20:5000')['shared'] == []             # Wi-Fi → mobile data
    assert at(3, '198.51.100.7:40002')['shared'] == []            # and back once: still one device
    found = at(4, '203.0.113.20:5001')['shared']                  # back and forth again: two devices
    assert found == [{'name': 'alpha', 'networks': 2, 'action': 'notify'}]
    alpha = row(con, 'alpha')
    assert alpha['enabled'] == 1 and alpha['shared_at'] == int((START + timedelta(minutes=4)).timestamp())
    note = json.loads(alpha['shared_note'])
    assert note['networks'] == 2 and note['action'] == 'notify' and set(note['shown']) == {'198.51.100.x', '203.0.113.x'}
    # The window starts again: the same pattern within six hours does not alert twice.
    for minute, endpoint in ((5, '198.51.100.7:1'), (6, '203.0.113.20:1'), (7, '198.51.100.7:1'), (8, '203.0.113.20:1')):
        assert at(minute, endpoint)['shared'] == []
    listed = {c['name']: c for c in ctl.get_status(con, True)['clients']}
    assert listed['alpha']['shared_at'] and not listed['alpha']['share_ok']


def test_one_device_moving_between_many_networks_is_not_flagged(guard):
    con, call, applied, at = guard
    for minute, address in enumerate(('198.51.100.7', '203.0.113.20', '192.0.2.44', '203.0.113.99', '198.51.100.200')):
        assert at(minute, f'{address}:51820')['shared'] == []
    assert row(con, 'alpha')['shared_at'] == 0
    # Older than 15 minutes is forgotten: A, B, A, then B half an hour later.
    for minute, address in ((20, '198.51.100.7'), (21, '203.0.113.20'), (22, '198.51.100.7'), (60, '203.0.113.20')):
        assert at(minute, f'{address}:1')['shared'] == []


def test_disable_and_rekey_modes(guard):
    con, call, applied, at = guard
    assert call(ctl.share_set, {'mode': 'disable'}) == {'ok': True, 'mode': 'disable'}
    for minute, address in enumerate(('198.51.100.7', '203.0.113.20', '198.51.100.7')):
        at(minute, f'{address}:1')
    applied.clear()
    assert at(3, '203.0.113.20:1')['shared'][0]['action'] == 'disable'
    alpha = row(con, 'alpha')
    assert (alpha['enabled'], alpha['disabled_reason']) == (0, 'shared') and applied
    # Turned on by hand: the mark goes and the check starts again.
    call(lambda c: ctl.clients_action(c, 'enable'), {'name': 'alpha'})
    alpha = row(con, 'alpha')
    assert (alpha['enabled'], alpha['shared_at'], alpha['shared_note']) == (1, 0, '')
    assert con.execute("SELECT COUNT(*) FROM endpoint_log WHERE client='alpha'").fetchone()[0] == 0

    call(ctl.share_set, {'mode': 'rekey'})
    old = row(con, 'alpha')['public_key']
    for minute, address in enumerate(('198.51.100.7', '203.0.113.20', '198.51.100.7'), 10):
        at(minute, f'{address}:1')
    assert at(13, '203.0.113.20:1')['shared'][0]['action'] == 'rekey'
    alpha = row(con, 'alpha')
    assert alpha['enabled'] == 1 and alpha['public_key'] != old and alpha['private_key'].startswith('new-private-')


def test_trusted_clients_and_the_off_mode_are_not_checked(guard):
    con, call, applied, at = guard
    call(ctl.share_set, {'name': 'alpha', 'action': 'trust'})
    for minute, address in enumerate(('198.51.100.7', '203.0.113.20', '198.51.100.7', '203.0.113.20')):
        assert at(minute, f'{address}:1')['shared'] == []
    assert row(con, 'alpha')['share_ok'] == 1
    call(ctl.share_set, {'name': 'alpha', 'action': 'check'})
    call(ctl.share_set, {'mode': 'off'})
    for minute, address in enumerate(('198.51.100.7', '203.0.113.20', '198.51.100.7', '203.0.113.20'), 10):
        assert at(minute, f'{address}:1')['shared'] == []
    assert con.execute('SELECT COUNT(*) FROM endpoint_log').fetchone()[0] == 0
    assert ctl.get_status(con)['share_guard'] == 'off'
    for bad in ({'mode': 'loud'}, {'name': 'alpha', 'action': 'forget'}, {'name': 'ghost', 'action': 'clear'}):
        with pytest.raises(ValueError):
            call(ctl.share_set, bad)


def test_the_window_is_short_and_keeps_no_plain_address_by_default(guard):
    con, call, applied, at = guard
    at(0, '198.51.100.7:1')
    stored = con.execute('SELECT address, shown FROM endpoint_log').fetchall()
    assert [r['shown'] for r in stored] == ['198.51.100.x'] and stored[0]['address'].startswith('IP-')
    assert '198.51.100.7' not in stored[0]['address']
    at(30, '203.0.113.20:1')
    assert [r['shown'] for r in con.execute('SELECT shown FROM endpoint_log')] == ['203.0.113.x']


def test_moving_a_client_keeps_its_marks():
    keep = ctl.MOVE_KEEP
    assert {'shared_at', 'shared_note', 'share_ok', 'sub_device'} <= set(keep)


# ------------------------------------------------------------------ subscription tied to one router
def test_the_first_router_owns_the_link(db, monkeypatch, tmp_path):
    con, call, applied = db
    monkeypatch.setattr(ctl, 'MASK_KEY', tmp_path / 'mask.key')
    token = call(ctl.subscription_token, {'name': 'alpha'})['token']
    first, second = 'a' * 64, 'b' * 64
    legacy = call(ctl.subscription_fetch, {'token': token, 'addr': '198.51.100.7'})
    assert legacy['config'] and not legacy['bound'] and row(con, 'alpha')['sub_device'] == ''   # an old script: not tied
    got = call(ctl.subscription_fetch, {'token': token, 'addr': '198.51.100.7', 'device': first})
    assert got['config'] and got['bound']
    stored = row(con, 'alpha')['sub_device']
    assert stored and stored != first                                    # only a digest is kept
    assert call(ctl.subscription_fetch, {'token': token, 'device': first.upper()})['config']
    other = call(ctl.subscription_fetch, {'token': token, 'addr': '203.0.113.20', 'device': second})
    assert other == {'found': True, 'other_device': True, 'name': 'alpha', 'alert': True, 'addr': '203.0.113.x', 'unknown': False}
    assert call(ctl.subscription_fetch, {'token': token, 'device': second})['alert'] is False       # one alert an hour
    missing = call(ctl.subscription_fetch, {'token': token})
    assert missing['other_device'] and missing['unknown'] and 'config' not in missing
    payload = call(lambda c: ctl.clients_action(c, 'download'), {'name': 'alpha'})['subscription']
    assert payload['bound'] and payload['other_addr'] == '' and payload['other_at']
    assert call(ctl.subscription_token, {'name': 'alpha', 'action': 'unbind'})['unbound']
    assert call(ctl.subscription_fetch, {'token': token, 'device': second})['config']               # the new router
    assert call(ctl.subscription_fetch, {'token': token, 'device': first}).get('other_device')
    # A new link starts untied.
    token = call(ctl.subscription_token, {'name': 'alpha'})['token']
    assert row(con, 'alpha')['sub_device'] == '' and call(ctl.subscription_fetch, {'token': token, 'device': first})['config']


def test_the_route_refuses_another_device_before_the_etag(ui, tmp_path):
    from test_v017 import sub_ui
    app, client, calls, state = sub_ui(ui, tmp_path)
    inner = app.ctl

    def tied(op, data=None):
        if op == 'sub-fetch' and data.get('device') != 'c' * 64:
            calls.append((op, dict(data)))
            return {'found': True, 'other_device': True, 'name': 'alpha', 'alert': True, 'addr': '', 'unknown': not data.get('device')}
        return inner(op, data)
    app.ctl = tied
    router = TestClient(app.app)
    good = router.get('/sub/awg0/' + 'T' * 43, headers={'X-AWG31-Device': 'C' * 64})
    assert good.status_code == 200 and calls[-1][1]['device'] == 'c' * 64
    etag = good.headers['etag']
    other = router.get('/sub/awg0/' + 'T' * 43, headers={'X-AWG31-Device': 'd' * 64, 'If-None-Match': etag})
    assert other.status_code == 409 and 'tied to another device' in other.text and 'etag' not in other.headers
    assert router.get('/sub/awg0/' + 'T' * 43, headers={'X-AWG31-Device': 'not-hex'}).status_code == 409
    assert calls[-1][1]['device'] == ''


def test_the_router_script_sends_its_id_and_explains_409(ui, tmp_path):
    app, client, calls = ui
    script = app.watchdog_script('https://vpn.example.test/sub/awg0/' + 'T' * 43, '', 'en')
    assert "409) log 'the link is tied to another router" in script and script.count('-H "X-AWG31-Device: $DEVICE"') == 2
    path = tmp_path / 'awg-sub.sh'
    path.write_text(script)
    assert subprocess.run(['sh', '-n', str(path)]).returncode == 0
    # The ID: a SHA-256 of the machine ID (or the first MAC, or a random value kept beside the .conf) and the link.
    body = script.split('device() {')[1].split('\n}')[0]
    probe = tmp_path / 'probe.sh'
    probe.write_text(f"URL=x; CONF={tmp_path}/awg0.conf\ndevice() {{{body}\n}}\ndevice\n")
    out = subprocess.run(['sh', str(probe)], capture_output=True, text=True).stdout.strip()
    assert re.fullmatch(r'[0-9a-f]{64}', out)


def test_the_manager_reports_both_and_the_ops_are_allowed():
    mgr = (ROOT / 'src/awg31mgr').read_text()
    assert "'config_shared'" in mgr and "'subscription_other_device'" in mgr and "'share-set'" in mgr
    assert 'share-set' in sudo_list('AWG31_SUDO_COMMANDS') and 'share-set' not in sudo_list('AWG31_BOT_SUDO_COMMANDS')
    admin = (ROOT / 'src/awg31admin.py').read_text()
    for event in ('config_shared', 'share_guard_changed', 'share_mark_changed', 'subscription_other_device', 'subscription_unbound'):
        assert f"'{event}'" in admin


# ------------------------------------------------------------------ bot
def test_the_bot_tells_the_admin_and_sends_the_new_key(obot):
    bot, api, controller = obot
    controller.audit.append({'timestamp': controller.stamp(), 'event': 'config_shared', 'target': 'awg0/alice: 2 networks, rekey'})
    bot.check_audit()
    assert any('used on several devices' in t and '<b>alice</b>' in t and 'new key' in t for t in to(api, bot_admin(bot)))
    assert [f[1:3] for f in api.files] == [(700000001, 'alice.conf'), (700000001, 'alice-qr.png')]
    controller.audit.append({'timestamp': controller.stamp(), 'event': 'config_shared', 'target': 'awg0/bob: 3 networks, disable'})
    controller.audit.append({'timestamp': controller.stamp(), 'event': 'subscription_other_device', 'target': 'awg0/router: 203.0.113.x'})
    bot.check_audit()
    assert any('several devices' in t for t in to(api, 700000002))
    assert any('Another device (203.0.113.x)' in t and '<b>router</b>' in t for t in to(api, bot_admin(bot)))


def bot_admin(bot):
    return sorted(bot.config['admins'])[0]


# ------------------------------------------------------------------ panel
def test_client_page_and_settings_show_the_check(ui, tmp_path):
    from test_v017 import sub_ui
    app, client, calls, _ = sub_ui(ui, tmp_path)
    original = app.ctl
    state = {'shared': {'at': int(START.timestamp()), 'note': {'networks': 2, 'shown': ['198.51.100.x', '203.0.113.x'], 'action': 'notify'},
                        'trusted': False}}

    def fake(op, data=None):
        data = data or {}
        if op == 'download':
            return {**original(op, data), 'shared': state['shared'], 'share_guard': 'notify',
                    'subscription': {'active': True, 'created': '2026-11-20T10:00:00+00:00', 'last_fetch': '2026-11-21T08:30:00+00:00',
                                     'last_addr': '203.0.113.x', 'fetches': 4, 'bound': True,
                                     'other_at': '2026-12-01T09:00:00+00:00', 'other_addr': '192.0.2.x'}}
        if op in ('share-set', 'sub-token'):
            calls.append((op, dict(data)))
            return {'ok': True}
        return original(op, data)
    app.ctl = fake
    page = client.get('/servers/awg0/clients/alpha')
    text = page.text
    assert 'Похоже, этим конфигом пользуются несколько устройств' in text and 'href="#device-guard"' in text
    assert 'id="device-guard"' in text and '198.51.100.x, 203.0.113.x' in text
    assert 'value="clear"' in text and 'value="trust"' in text
    assert 'Привязана к роутеру' in text and 'Другое устройство запрашивало эту ссылку' in text and 'subscription/unbind"' in text
    done = client.post('/servers/awg0/clients/alpha/share', data={'csrf': token(page), 'action': 'trust'}, follow_redirects=False)
    assert done.status_code == 303 and done.headers['location'].endswith('#device-guard')
    assert ('share-set', {'name': 'alpha', 'action': 'trust', 'interface': 'awg0'}) in calls
    assert client.post('/servers/awg0/clients/alpha/share', data={'csrf': token(page), 'action': 'nope'}).status_code == 422
    unbound = client.post('/servers/awg0/clients/alpha/subscription/unbind', data={'csrf': token(page)}, follow_redirects=False)
    assert unbound.status_code == 303 and ('sub-token', {'name': 'alpha', 'action': 'unbind', 'interface': 'awg0'}) in calls

    state['shared'] = {'at': 0, 'note': {}, 'trusted': True}
    text = client.get('/servers/awg0/clients/alpha').text
    assert 'Похоже, этим конфигом' not in text and 'value="check"' in text

    settings = client.get('/servers/awg0/settings')
    assert 'action="/servers/awg0/share-guard"' in settings.text and '<option value="notify" selected>' in settings.text
    saved = client.post('/servers/awg0/share-guard', data={'csrf': token(settings), 'mode': 'rekey'}, follow_redirects=False)
    assert saved.status_code == 303 and ('share-set', {'interface': 'awg0', 'mode': 'rekey'}) in calls
    assert client.post('/servers/awg0/share-guard', data={'csrf': token(settings), 'mode': 'x'}).status_code == 422
    listing = client.get('/servers/awg0/clients').text
    assert '<option value="shared">' in listing


def test_the_telegram_card_has_the_new_switch():
    web = (ROOT / 'src/web.py').read_text()
    ru = (ROOT / 'src/locales/ru.json').read_text()
    assert "'owner_limit', 'shared')" in web and '"tg_e_shared"' in ru


# ------------------------------------------------------------------ layout: buttons and list arrows
def test_actions_keep_their_distance_and_line_up():
    css = (ROOT / 'src/md3.css').read_text()
    head = css.split('/* ==== light theme')[0]
    # Blocks are rows (description | controls), not cards of different heights side by side.
    assert '.client-access .access-grid, .rotation-grid {display:flex;flex-direction:column' in head
    assert 'grid-template-columns:minmax(0,5fr) minmax(0,7fr)' in head and 'margin-top:auto' not in head.split('/* 0.33')[1]
    web = (ROOT / 'src/web.py').read_text()
    assert web.count('class="access-about"') == web.count('class="access-body"') >= 11
    assert ':is(.fields-grid, .info-line, .route-summary, .check-field) + :is(.btn, button, .tg-actions, .form-actions) {margin-top:16px}' in head
    assert 'select:not([multiple]):not([size])' in head and 'appearance:none' in head
    assert 'main :is(.tg-actions, .cfgx-actions, .form-actions) {justify-content:flex-end}' in head
    assert "form action not at the right edge" in (ROOT / 'tests/browsers.py').read_text()
    browsers = (ROOT / 'tests/browsers.py').read_text()
    assert 'LAYOUT_AUDIT' in browsers and 'LAYOUT_AUDIT' in (ROOT / 'tests/test_csp_browser.py').read_text()


def test_audit_events_used_by_the_panel_exist():
    web = (ROOT / 'src/web.py').read_text()
    admin = (ROOT / 'src/awg31admin.py').read_text()
    valid = set(re.findall(r"'([a-z_]+)'", re.search(r'VALID_AUDIT = \{(.*?)\}', admin, re.S).group(1)))
    used = set(re.findall(r"audit_event\('([a-z_]+)',", web))
    assert used <= valid, used - valid
