"""0.36: ready network lists (runetfreedom/russia-blocked-geoip) in a client's routing, built-in templates."""
import ipaddress
import json
import os
import re
import time
from pathlib import Path

import pytest

from test_password_guards import admin  # noqa: F401  (pytest fixture)
from test_v015 import ctl, db, row  # noqa: F401  (pytest fixture)
from test_v030 import Reply, geo  # noqa: F401  (pytest fixture)
from test_workflows import ui, token  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
BLOCKED = [f'45.{a}.{b}.{c}/32' for a in range(40) for b in range(0, 250, 50) for c in range(1, 4)]     # 600 single addresses


@pytest.fixture
def lists(geo):
    stamp = '2026-12-07T06:00:00Z'
    (geo / 'list-re-filter.json').write_text(json.dumps({'cc': 'list-re-filter', 'at': stamp, 'v4': BLOCKED}))
    (geo / 'list-telegram.json').write_text(json.dumps({'cc': 'list-telegram', 'at': stamp, 'v4': ['91.108.4.0/22', '149.154.160.0/20']}))
    return geo


def test_lists_are_validated_and_kept_only_when_used():
    rule = json.loads(ctl.valid_routing({'mode': 'only', 'lists': 'RE-FILTER, telegram, re-filter'}))
    assert rule['lists'] == ['re-filter', 'telegram']
    assert 'lists' not in json.loads(ctl.valid_routing({'mode': 'only', 'countries': 'ru'}))      # older rules keep their form
    with pytest.raises(ValueError, match='такого нет'):
        ctl.valid_routing({'mode': 'only', 'lists': 'everything'})
    assert json.loads(ctl.valid_routing({'mode': 'only', 'lists': ['telegram']}))['lists'] == ['telegram']


def test_block_lists_fit_the_limit_and_service_lists_stay_exact(lists):
    rule = ctl.valid_routing({'mode': 'only', 'lists': 're-filter, telegram', 'limit': 100})
    result = ctl.compute_routes(rule)
    nets = [ipaddress.ip_network(n) for n in result['nets']]
    assert len(nets) <= 100 - ctl.ROUTE_RESERVE
    assert ipaddress.ip_network('91.108.4.0/22') in nets and ipaddress.ip_network('149.154.160.0/20') in nets   # never merged
    covered = sum(any(ipaddress.ip_address(b.split('/')[0]) in n for n in nets) for b in BLOCKED)
    assert covered == len(BLOCKED) and result['accuracy'] == 100           # "only": listed addresses stay in the tunnel
    assert result['geo'] == {'re-filter': '2026-12-07', 'telegram': '2026-12-07'}
    exact = ctl.compute_routes(ctl.valid_routing({'mode': 'only', 'lists': 're-filter', 'limit': 0}))
    assert len(exact['nets']) == len(list(ipaddress.collapse_addresses(map(ipaddress.ip_network, BLOCKED)))) and exact['accuracy'] == 100
    missing = ctl.compute_routes(ctl.valid_routing({'mode': 'only', 'lists': 'ru-whitelist, telegram'}))
    assert missing['missing'] == ['ru-whitelist']


def test_the_check_names_the_list(db, lists):
    con, call, _ = db
    call(ctl.client_routing_update, {'name': 'alpha', 'routing': {'mode': 'only', 'lists': 're-filter, telegram', 'limit': 0}})
    got = {r['address']: (r['tunnel'], r['reason'], r['match'])
           for r in call(ctl.routing_check, {'name': 'alpha', 'addresses': ['45.3.50.2', '149.154.167.99', '8.8.8.8']})['results']}
    assert got['45.3.50.2'] == (True, 'list', 're-filter') and got['149.154.167.99'] == (True, 'service', 'telegram')
    assert got['8.8.8.8'][:2] == (False, 'default')


def test_the_manager_downloads_the_lists(admin, monkeypatch):
    module, tmp = admin
    monkeypatch.setenv('AWG31_GEO_DIR', str(tmp / 'geo'))
    assert set(module.GEO_LISTS) == set(ctl.ROUTE_LISTS)
    seen = []

    def opener(request, timeout):
        seen.append(request.full_url)
        if 'raw.githubusercontent.com' in request.full_url: raise OSError('blocked')
        return Reply(b'1.1.1.1/32\n1.1.1.2/32\n2001:db8::/32\n\n')
    record = module.geo_fetch('list-ru-blocked-community', opener)
    assert record['v4'] == ['1.1.1.1/32', '1.1.1.2/32'] and record['source'] == 'cdn.jsdelivr.net'
    assert seen[0].endswith('/runetfreedom/russia-blocked-geoip/release/text/ru-blocked-community.txt')
    with pytest.raises(ValueError):
        module.geo_fetch('list-everything', opener)
    with pytest.raises(RuntimeError, match='списка ru-whitelist'):
        module.geo_fetch('list-ru-whitelist', lambda request, timeout: (_ for _ in ()).throw(OSError('down')))
    # A list is fetched again after a day, a country after a week.
    path = tmp / 'geo/list-ru-blocked-community.json'
    day = time.time() - 2 * 86400
    os.utime(path, (day, day))
    seen.clear()
    module.geo_ensure(['list-ru-blocked-community'], opener=opener)
    assert seen
    prepared = []
    monkeypatch.setattr(module, 'geo_ensure', lambda codes, **k: prepared.extend(codes) or [])
    monkeypatch.setattr(module, 'resolve_sites', lambda domains, **k: {})
    module.routing_prepare({'name': 'x', 'routing': {'mode': 'only', 'lists': 'telegram, nonsense', 'countries': 'ru'}})
    assert prepared == ['ru', 'list-telegram']


def test_built_in_templates_and_the_card(ui):
    builtin = [{'id': b['id'], 'name': b['name'], 'routing': json.loads(b['routing']), 'builtin': True} for b in ctl.BUILTIN_TEMPLATES]
    assert json.loads(ctl.valid_routing(builtin[0]['routing'])) == builtin[0]['routing']               # stored in the normal form
    assert json.loads(ctl.valid_routing(builtin[1]['routing'])) == builtin[1]['routing']
    app, client, calls = ui
    original = app.ctl

    def fake(op, data=None):
        if op == 'download':
            return {**original(op, data), 'server_mode': 'full', 'routing': '', 'routing_info': {}, 'routing_templates': builtin}
        if op in ('status', 'list'):
            return {**original(op, data), 'routing_templates': builtin, 'routing_default': 't0000b001'}
        if op == 'client-routing':
            calls.append((op, dict(data))); return {'ok': True}
        return original(op, data)
    app.ctl = fake
    page = client.get('/servers/awg0/clients/alpha')
    assert 'Только заблокированное в РФ</option>' in page.text and 'Заблокированное в РФ — сообщество' in page.text
    client.post('/servers/awg0/clients/alpha/routing', data={'csrf': token(page), 'routing_mode': 'only',
                                                            'routing_lists': ['ru-blocked-community', 'telegram']})
    assert [d for op, d in calls if op == 'client-routing'][-1]['routing']['lists'] == 'ru-blocked-community,telegram'
    settings = client.get('/servers/awg0/settings?part=new').text
    card = settings.split('id="routing-templates"')[1].split('</section>')[0]
    # 0.40: the server keeps the template of its new clients; the templates are in Maintenance → Routing.
    assert 'Только заблокированное в РФ</option>' in card and 'value="delete"' not in card and 'Для новых клиентов' in card
    assert 'href="/maintenance?tab=templates"' in card and 'href="/maintenance?tab=service-sets"' in card


def test_the_server_list_is_one_row_per_server(ui):
    app, client, calls = ui
    page = client.get('/servers').text
    assert page.count('class="server-row"') + page.count('class="server-row is-current"') == 2 and 'class="server-row is-current"' in page
    row = page.split('class="server-row is-current"')[1].split('<dialog')[0]
    assert 'class="instance-action-menu opens-down"' in row and 'data-modal-open="delete-server-awg0"' in row
    assert 'name="confirm"' not in row                                  # the name is asked in the dialog, not in the row
    dialog = page.split('id="delete-server-awg0"')[1].split('</dialog>')[0]
    assert 'action="/server/awg0/delete"' in dialog and 'pattern="awg0"' in dialog and 'name="confirm"' in dialog
    assert 'data-modal-open="create-server-modal"' in page and 'id="create-server-modal"' in page
    assert page.split('id="create-server-modal"')[1].count('action="/server/create"') == 1
