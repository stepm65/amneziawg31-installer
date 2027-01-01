"""0.34: client routing — mode cards, service sets, countries by name, a calculation and an address check."""
import json
import re
from pathlib import Path

import pytest

from test_telegram_bot import sudo_list
from test_password_guards import admin  # noqa: F401  (pytest fixture)
from test_v015 import ctl, db, row  # noqa: F401  (pytest fixture)
from test_v030 import geo, COUNTRY  # noqa: F401  (pytest fixture)
from test_workflows import ui, token  # noqa: F401  (pytest fixture)
from websource import whole  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def test_preview_computes_without_saving(db, geo):
    con, call, _ = db
    before = dict(row(con, 'alpha'))
    result = call(ctl.client_routing_update, {'name': 'alpha', 'preview': True,
                                               'routing': {'mode': 'except', 'lan': True, 'countries': 'zz', 'limit': 100}})
    assert result['preview'] and result['info']['count'] > 10 and 0 < result['allowed'] <= 140
    assert result['qr'] is (result['conf_bytes'] <= ctl.QR_BYTES)
    after = row(con, 'alpha')
    assert (after['routing'], after['routing_nets']) == (before['routing'], before['routing_nets'])   # nothing saved
    server = call(ctl.client_routing_update, {'name': 'alpha', 'preview': True, 'routing': {}})
    assert server['info'] == {} and server['allowed'] == 1 and server['qr']
    with pytest.raises(ValueError):
        call(ctl.client_routing_update, {'name': 'alpha', 'preview': True, 'routing': {'mode': 'only'}})


def test_the_check_says_where_an_address_goes_and_why(db, geo):
    con, call, _ = db
    first = COUNTRY[0].split('/')[0]
    whole = call(ctl.routing_check, {'name': 'alpha', 'addresses': [first]})
    assert whole['mode'] == 'server' and whole['results'] == [{'address': first, 'tunnel': True, 'reason': 'all', 'match': ''}]
    call(ctl.client_routing_update, {'name': 'alpha', 'resolved': {'site.example': ['198.51.100.9']},
                                     'routing': {'mode': 'except', 'lan': True, 'countries': 'zz', 'networks': '203.0.113.0/24',
                                                 'domains': 'site.example', 'limit': 0}})
    cfg = ctl.get_settings(con)
    checked = call(ctl.routing_check, {'name': 'alpha', 'addresses': [first, '203.0.113.7', '198.51.100.9', '192.168.1.5',
                                                                      '9.9.9.9', cfg['endpoint'], 'bad']})
    got = {r['address']: (r['tunnel'], r['reason'], r['match']) for r in checked['results']}
    assert got[first] == (False, 'country', 'ZZ')
    assert got['203.0.113.7'] == (False, 'network', '203.0.113.0/24')
    assert got['198.51.100.9'] == (False, 'site', 'site.example')
    assert got['192.168.1.5'] == (False, 'lan', '')
    assert got['9.9.9.9'][:2] == (True, 'default') and got[cfg['endpoint']][:2] == (False, 'server')
    assert 'bad' not in got and checked['mode'] == 'except'
    with pytest.raises(ValueError):
        call(ctl.routing_check, {'name': 'alpha', 'addresses': ['not-an-address']})


def test_a_site_name_is_resolved_by_the_manager(admin, monkeypatch):
    module, _ = admin
    monkeypatch.setattr(module, 'resolve_sites', lambda names, **k: {n: ['203.0.113.5'] for n in names})
    assert module.routing_check_prepare({'name': 'a', 'query': 'HTTPS://Example.COM/path'}) == {
        'name': 'a', 'query': 'example.com', 'addresses': ['203.0.113.5']}
    assert module.routing_check_prepare({'name': 'a', 'query': '8.8.8.8'})['addresses'] == ['8.8.8.8']
    monkeypatch.setattr(module, 'resolve_sites', lambda names, **k: {})
    with pytest.raises(ValueError, match='адрес не найден'):
        module.routing_check_prepare({'name': 'a', 'query': 'nowhere.example'})
    with pytest.raises(ValueError):
        module.routing_check_prepare({'name': 'a', 'query': 'rm -rf /'})


def test_the_ops_are_wired_for_the_panel_only():
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert "'routing-check'" in manager and 'admin.routing_check_prepare(payload)' in manager
    assert 'routing-check' in sudo_list('AWG31_SUDO_COMMANDS') and 'routing-check' not in sudo_list('AWG31_BOT_SUDO_COMMANDS')
    assert "'routing-check'" in whole('ctl')


def routing_page(ui, rule):
    app, client, calls = ui
    original = app.ctl

    def fake(op, data=None):
        if op == 'download':
            return {**original(op, data), 'server_mode': 'full', 'routing': json.dumps(rule) if rule else '', 'routing_info': {}}
        if op in ('client-routing', 'routing-check'):
            calls.append((op, dict(data)))
            if op == 'routing-check':
                return {'ok': True, 'mode': 'except', 'results': [{'address': '77.88.55.242', 'tunnel': False, 'reason': 'company', 'match': 'AS13238'}]}
            return {'ok': True, 'preview': True, 'info': {'count': 12}, 'allowed': 15, 'conf_bytes': 900, 'qr': True}
        return original(op, data)
    app.ctl = fake
    return app, client, calls


def test_the_card_shows_modes_services_and_tools(ui):
    rule = {'mode': 'only', 'lan': False, 'countries': [], 'asns': [], 'lists': ['telegram', 're-filter'],
            'networks': [], 'domains': ['telegram.org', 'web.telegram.org', 't.me'], 'limit': 2000}
    app, client, calls = routing_page(ui, rule)
    page = client.get('/servers/awg0/clients/alpha')
    html = page.text
    assert 'data-mode="only"' in html and 'name="routing_mode" value="only" checked' in html
    assert html.count('class="route-mode"') == 3 and html.count('data-route-service') == len(app.ROUTE_SERVICES)
    telegram = re.search(r'<input type="checkbox" data-route-service data-domains="telegram.org[^>]*>', html).group(0)
    assert ' checked' in telegram                                   # every item of the set is in the fields
    youtube = re.search(r'<input type="checkbox" data-route-service data-domains="youtube.com[^>]*>', html).group(0)
    assert ' checked' not in youtube
    assert 'data-country-input' in html and 'data-route-preview' in html and 'data-route-check' in html
    assert 'name="routing_lists" value="re-filter" checked' in html and 'name="routing_lists" value="ru-blocked-community">' in html
    assert '<input type="hidden" name="routing_lists" value="telegram" data-service-list>' in html
    assert 'data-why-country-merged=' in html and 'style=' not in html.split('id="routing"')[1].split('</section>')[0]
    preview = client.post('/servers/awg0/clients/alpha/routing/preview', data={
        'csrf': token(page), 'routing_mode': 'except', 'routing_countries': 'ru', 'routing_limit': '100'})
    assert preview.status_code == 200 and preview.json()['allowed'] == 15
    sent = [d for op, d in calls if op == 'client-routing'][-1]
    assert sent['preview'] is True and sent['routing']['countries'] == 'ru'
    assert client.post('/servers/awg0/clients/alpha/routing/preview', data={'csrf': 'bad', 'routing_mode': ''}).status_code == 403
    checked = client.get('/servers/awg0/clients/alpha/routing/check', params={'q': 'ya.ru'})
    assert checked.status_code == 200 and checked.json()['results'][0]['reason'] == 'company'
    assert [d for op, d in calls if op == 'routing-check'][-1] == {'name': 'alpha', 'query': 'ya.ru', 'interface': 'awg0'}
    server = routing_page(ui, {})[1].get('/servers/awg0/clients/alpha').text
    assert 'data-mode=""' in server and 'name="routing_mode" value="" checked' in server


def test_service_sets_are_well_formed(ui):
    app, client, calls = ui
    for key, label, domains, lists in app.ROUTE_SERVICES:
        assert domains and all(ctl.DOMAIN_RE.fullmatch(d) for d in domains), key
        assert all(ctl.ROUTE_LISTS.get(x) == 'service' for x in lists), key
        rule = ctl.valid_routing({'mode': 'only', 'domains': '\n'.join(domains), 'lists': list(lists)})
        assert json.loads(rule)['domains'] == list(domains)
    assert set(app.ROUTE_BLOCK_LISTS) | set(app.ROUTE_SERVICE_LISTS) == set(ctl.ROUTE_LISTS)
