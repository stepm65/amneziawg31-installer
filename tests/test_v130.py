"""1.3: the subscription carries its traffic card: the Subscription-Userinfo headers (used, limit, end date)
and the same figures as JSON at /sub/<server>/<token>/info."""
import hashlib
from datetime import datetime, timedelta, timezone
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from test_policy_maintenance import ctl, setup_db
from test_v017 import sub_ui
from test_workflows import ui  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
GIB = 1 << 30


# ------------------------------------------------------------------ controller
def test_the_period_traffic_is_split_by_direction_and_reset_with_the_month(tmp_path, monkeypatch):
    con = setup_db(tmp_path, monkeypatch)
    con.execute("UPDATE clients SET used_bytes=500, quota_period='monthly', quota_month='2026-11' WHERE name='test'")
    con.commit()
    counter = {'received': 100, 'sent': 300, 'handshake': 0}
    monkeypatch.setattr(ctl, 'live_stats', lambda: {'PUBLIC': dict(counter)})
    monkeypatch.setattr(ctl, 'apply', lambda cfg, con: None)
    november = datetime(2026, 11, 20, tzinfo=timezone.utc)
    ctl.sample_usage(con, now=november)
    row = dict(con.execute("SELECT * FROM clients WHERE name='test'").fetchone())
    assert (row['used_bytes'], row['used_rx_bytes'], row['used_tx_bytes']) == (900, 100, 300)
    # rx is what the client sent (its upload); traffic from before 1.3 counts as download.
    assert ctl.sub_usage(row) == {'used': 900, 'upload': 100, 'download': 800, 'limit': 0, 'expires_at': '',
                                  'period': 'monthly', 'owner_id': '', 'reason': ''}
    counter.update(received=150, sent=330)
    ctl.sample_usage(con, now=datetime(2026, 12, 1, 0, 5, tzinfo=timezone.utc))      # a new month: all three start again
    row = dict(con.execute("SELECT * FROM clients WHERE name='test'").fetchone())
    assert (row['used_bytes'], row['used_rx_bytes'], row['used_tx_bytes']) == (80, 50, 30)
    assert {'used_rx_bytes', 'used_tx_bytes'} <= set(ctl.MOVE_KEEP)                  # a moved client keeps its card
    con.close()


def test_the_router_fetch_carries_the_figures_and_info_binds_nothing(tmp_path, monkeypatch):
    con = setup_db(tmp_path, monkeypatch)
    token = 'K' * 43
    con.execute("UPDATE clients SET sub_hash=?, traffic_limit_bytes=?, used_bytes=?, used_rx_bytes=?, expires_at=? WHERE name='test'",
                (ctl.sub_digest(token), 10 * GIB, 3 * GIB, GIB, '2027-01-31T23:59:59+00:00'))
    con.commit()
    monkeypatch.setattr(ctl, 'read_json', lambda: {'token': token, 'info': True})
    info = ctl.subscription_fetch(con)
    assert info == {'found': True, 'enabled': True, 'name': 'test',
                    'usage': {'used': 3 * GIB, 'upload': GIB, 'download': 2 * GIB, 'limit': 10 * GIB,
                              'expires_at': '2027-01-31T23:59:59+00:00', 'period': '', 'owner_id': '', 'reason': ''}}
    row = con.execute("SELECT sub_fetches, sub_device, sub_last_fetch FROM clients WHERE name='test'").fetchone()
    assert tuple(row) == (0, '', '')                                              # not a fetch: nothing counted or bound
    monkeypatch.setattr(ctl, 'read_json', lambda: {'token': token, 'device': 'a' * 64})
    got = ctl.subscription_fetch(con)
    assert '[Interface]' in got['config'] and got['usage']['limit'] == 10 * GIB
    con.execute("UPDATE clients SET enabled=0, disabled_reason='quota' WHERE name='test'"); con.commit()
    monkeypatch.setattr(ctl, 'read_json', lambda: {'token': token, 'info': True})
    assert ctl.subscription_fetch(con)['usage']['reason'] == 'quota'
    con.close()


# ------------------------------------------------------------------ the card's figures, with the owner's shared limits
@pytest.fixture
def admin(monkeypatch):
    module = SourceFileLoader('admin130', str(ROOT / 'src/awg31admin.py')).load_module()
    owners = {}
    monkeypatch.setattr(module, 'owner_get', lambda owner_id: owners.get(owner_id))
    module.owners = owners
    return module


NOW = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)


def usage(**kw):
    return {'used': 3 * GIB, 'upload': GIB, 'download': 2 * GIB, 'limit': 10 * GIB, 'expires_at': '', 'period': '',
            'owner_id': '', 'reason': '', **kw}


def test_the_card_of_a_client_with_its_own_limits(admin):
    card = admin.sub_usage_card(usage(expires_at='2027-01-31T23:59:59+00:00'), NOW)
    assert card == {'used': 3 * GIB, 'upload': GIB, 'download': 2 * GIB, 'total': 10 * GIB, 'remaining': 7 * GIB,
                    'expire': int(datetime(2027, 1, 31, 23, 59, 59, tzinfo=timezone.utc).timestamp()),
                    'expires_at': '2027-01-31T23:59:59+00:00', 'period': '', 'reset': '', 'state': 'active', 'source': 'client'}
    unlimited = admin.sub_usage_card(usage(limit=0), NOW)
    assert unlimited['total'] == 0 and unlimited['remaining'] is None and unlimited['expire'] == 0
    monthly = admin.sub_usage_card(usage(period='monthly'), NOW)
    assert monthly['reset'] == '2027-01-01T00:00:00+00:00'                         # December rolls over to January
    assert admin.sub_usage_card(usage(period='monthly'), datetime(2026, 5, 31, tzinfo=timezone.utc))['reset'] == '2026-06-01T00:00:00+00:00'
    assert admin.sub_usage_card(usage(reason='quota'), NOW)['state'] == 'quota'
    assert admin.sub_usage_card(usage(reason='owner_expired'), NOW)['state'] == 'expired'
    assert admin.sub_usage_card(usage(reason='manual'), NOW)['state'] == 'off'
    assert admin.sub_usage_card(usage(expires_at='2026-12-01T00:00:00+00:00'), NOW)['state'] == 'expired'   # before the sampler
    assert admin.sub_usage_card(usage(used=10 * GIB, upload=GIB, download=9 * GIB), NOW)['state'] == 'quota'


def test_the_owners_shared_limit_shows_when_it_runs_out_first(admin):
    admin.owners['o1'] = {'traffic_limit_bytes': 50 * GIB, 'used_bytes': 48 * GIB, 'quota_period': 'monthly',
                          'expires_at': '2026-12-20T00:00:00+00:00'}
    card = admin.sub_usage_card(usage(owner_id='o1', expires_at='2027-06-01T00:00:00+00:00'), NOW)
    assert (card['source'], card['total'], card['used'], card['remaining'], card['period']) == ('owner', 50 * GIB, 48 * GIB, 2 * GIB, 'monthly')
    assert card['upload'] + card['download'] == card['used'] and card['upload'] == GIB
    assert card['expires_at'] == '2026-12-20T00:00:00+00:00'                       # the earlier of the two end dates
    # The client's own limit is closer: it stays on the card.
    admin.owners['o1']['used_bytes'] = 0
    assert admin.sub_usage_card(usage(owner_id='o1'), NOW)['source'] == 'client'
    # No own limit: the owner's is the only one.
    assert admin.sub_usage_card(usage(owner_id='o1', limit=0), NOW)['total'] == 50 * GIB
    assert admin.sub_usage_card(usage(owner_id='gone'), NOW)['source'] == 'client'


def test_the_manager_adds_the_card_to_the_fetch():
    mgr = (ROOT / 'src/awg31mgr').read_text()
    part = mgr.split("        if op=='sub-fetch':\n", 1)[1].split('            return result', 1)[0]
    assert "admin.sub_usage_card(result['usage'])" in part and "result.pop('usage',None)" in part


# ------------------------------------------------------------------ web
CARD = {'used': 3 * GIB, 'upload': GIB, 'download': 2 * GIB, 'total': 10 * GIB, 'remaining': 7 * GIB, 'expire': 1801439999,
        'expires_at': '2027-01-31T23:59:59+00:00', 'period': 'monthly', 'reset': '2027-01-01T00:00:00+00:00',
        'state': 'active', 'source': 'client'}


def card_ui(ui, tmp_path):
    app, client, calls, state = sub_ui(ui, tmp_path)
    inner = app.ctl

    def fake(op, data=None):
        result = inner(op, data)
        if op == 'sub-fetch' and result.get('found'):
            result = {**result, 'usage': {**CARD, 'state': 'active' if state['enabled'] else 'quota'}}
        return result
    app.ctl = fake
    return app, calls, state


def test_the_subscription_headers(ui, tmp_path):
    app, calls, state = card_ui(ui, tmp_path)
    router = TestClient(app.app)
    reply = router.get('/sub/awg0/' + 'T' * 43)
    assert reply.status_code == 200 and reply.text == state['config']
    assert reply.headers['subscription-userinfo'] == f'upload={GIB}; download={2 * GIB}; total={10 * GIB}; expire=1801439999'
    assert reply.headers['profile-update-interval'] == '12' and reply.headers['profile-title'] == 'alpha'
    # "Not modified" for the router still refreshes the card.
    again = router.get('/sub/awg0/' + 'T' * 43, headers={'If-None-Match': reply.headers['etag']})
    assert again.status_code == 304 and 'subscription-userinfo' in again.headers
    # Switched off by its limit: no configuration, but the card says why.
    state['enabled'] = False
    off = router.get('/sub/awg0/' + 'T' * 43)
    assert off.status_code == 403 and 'PrivateKey' not in off.text and off.headers['subscription-userinfo'].startswith('upload=')
    assert router.get('/sub/awg0/' + 'X' * 43).headers.get('subscription-userinfo') is None


def test_the_info_endpoint(ui, tmp_path):
    app, calls, state = card_ui(ui, tmp_path)
    router = TestClient(app.app)
    reply = router.get('/sub/awg0/' + 'T' * 43 + '/info')
    assert reply.status_code == 200 and reply.headers['cache-control'] == 'no-store'
    body = reply.json()
    assert {k: v for k, v in body.items() if k != 'checked_at'} == {
        'name': 'alpha', 'state': 'active', 'used': 3 * GIB, 'upload': GIB, 'download': 2 * GIB, 'limit': 10 * GIB,
        'remaining': 7 * GIB, 'expires_at': '2027-01-31T23:59:59+00:00', 'expire': 1801439999, 'period': 'monthly',
        'reset_at': '2027-01-01T00:00:00+00:00', 'shared': False}
    assert ('sub-fetch', {'interface': 'awg0', 'token': 'T' * 43, 'info': True}) in calls    # no address, no device: not a fetch
    assert 'PrivateKey' not in reply.text and 'subscription-userinfo' in reply.headers
    state['enabled'] = False
    assert router.get('/sub/awg0/' + 'T' * 43 + '/info').json()['state'] == 'quota'
    assert router.get('/sub/awg0/' + 'X' * 43 + '/info').status_code == 404
    assert router.get('/sub/awg9x/' + 'T' * 43 + '/info').status_code == 404
    # Guessing is slowed down like the link itself.
    for _ in range(40): router.get('/sub/awg0/' + 'Y' * 43 + '/info')
    assert router.get('/sub/awg0/' + 'T' * 43 + '/info').status_code == 429


def test_a_moved_client_keeps_its_card(ui, tmp_path):
    app, calls, state = card_ui(ui, tmp_path)
    inner = app.ctl

    def moved(op, data=None):
        if op == 'sub-fetch' and data['interface'] == 'awg0': return {'found': False}
        if op == 'servers': return {'servers': [{'interface': 'awg0'}, {'interface': 'awg1'}]}
        return inner(op, {**(data or {}), 'interface': 'awg0'} if op == 'sub-fetch' else data)
    app.ctl = moved
    app.server_list = lambda: [{'interface': 'awg0'}, {'interface': 'awg1'}]
    assert TestClient(app.app).get('/sub/awg0/' + 'T' * 43 + '/info').json()['name'] == 'alpha'
