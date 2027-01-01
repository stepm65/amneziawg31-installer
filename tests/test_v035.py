"""0.35: routing templates on the server, copying a client's routing, routing for the selected clients."""
import json
from pathlib import Path

import pytest

from test_telegram_bot import sudo_list
from test_v015 import ctl, db, row  # noqa: F401  (pytest fixture)
from test_v030 import geo  # noqa: F401  (pytest fixture)
from test_workflows import ui, token  # noqa: F401  (pytest fixture)
from websource import whole  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXCEPT_ZZ = {'mode': 'except', 'lan': True, 'countries': 'zz', 'limit': 2000}


def test_templates_are_saved_replaced_deleted_and_one_is_the_default(db, geo):
    con, call, _ = db
    own = lambda result: [t for t in result['templates'] if not t['builtin']]
    saved = call(ctl.routing_templates_op, {'action': 'save', 'name': 'Кроме ZZ', 'routing': EXCEPT_ZZ})
    assert [t['name'] for t in own(saved)] == ['Кроме ZZ'] and saved['default'] == ''
    assert [t['name'] for t in saved['templates'] if t['builtin']] == ['Только заблокированное в РФ', 'Всё, кроме России']
    tid = own(saved)[0]['id']
    again = call(ctl.routing_templates_op, {'action': 'save', 'name': 'кроме zz', 'routing': {**EXCEPT_ZZ, 'limit': 100}})
    assert len(own(again)) == 1 and own(again)[0]['routing']['limit'] == 100      # same name: replaced
    assert call(ctl.routing_templates_op, {'action': 'default', 'id': tid})['default'] == tid
    status = ctl.get_status(con)
    assert status['routing_default'] == tid and status['routing_templates'][2]['routing']['countries'] == ['zz']
    for bad in ({'action': 'delete', 'id': 't0000b001'}, {'action': 'save', 'name': 'Всё, кроме России', 'routing': EXCEPT_ZZ}):
        with pytest.raises(ValueError):
            call(ctl.routing_templates_op, bad)
    assert call(ctl.routing_templates_op, {'action': 'default', 'id': 't0000b001'})['default'] == 't0000b001'
    for bad in ({'action': 'save', 'name': '', 'routing': EXCEPT_ZZ}, {'action': 'save', 'name': 'x', 'routing': {}},
                {'action': 'default', 'id': 'tdeadbeef'}, {'action': 'drop'}):
        with pytest.raises(ValueError):
            call(ctl.routing_templates_op, bad)
    call(ctl.routing_templates_op, {'action': 'default', 'id': tid})
    gone = call(ctl.routing_templates_op, {'action': 'delete', 'id': tid})
    assert own(gone) == [] and gone['default'] == ''


def test_new_clients_get_the_default_template(db, geo):
    con, call, _ = db
    tid = [t for t in call(ctl.routing_templates_op, {'action': 'save', 'name': 'ZZ', 'routing': EXCEPT_ZZ})['templates'] if not t['builtin']][0]['id']
    call(ctl.routing_templates_op, {'action': 'default', 'id': tid})
    made = call(ctl.clients_add, {'name': 'fresh'})
    fresh = row(con, 'fresh')
    assert json.loads(fresh['routing'])['countries'] == ['zz'] and json.loads(fresh['routing_nets'])['nets']
    assert 'AllowedIPs = 0.0.0.0/0' not in made['config']
    batch = call(ctl.clients_add_batch, {'prefix': 'dev', 'count': 2})
    assert all(row(con, c['name'])['routing'] == fresh['routing'] for c in batch['clients'])
    call(ctl.clients_add, {'name': 'plain', 'routing_skip': True})
    assert row(con, 'plain')['routing'] == ''
    con.execute("UPDATE config SET value='split' WHERE key='mode'"); con.commit()
    call(ctl.clients_add, {'name': 'split1'})
    assert row(con, 'split1')['routing'] == ''


def test_one_routing_for_several_clients(db, geo):
    con, call, _ = db
    result = call(ctl.routing_batch, {'names': ['alpha', 'delta'], 'routing': EXCEPT_ZZ})
    assert result['changed'] == ['alpha', 'delta'] or set(result['changed']) == {'alpha', 'delta'}
    assert row(con, 'alpha')['routing'] == row(con, 'delta')['routing'] != ''
    assert call(ctl.routing_batch, {'names': ['alpha'], 'routing': EXCEPT_ZZ})['changed'] == []
    cleared = call(ctl.routing_batch, {'names': ['alpha'], 'routing': {}})
    assert cleared['changed'] == ['alpha'] and row(con, 'alpha')['routing'] == ''
    with pytest.raises(ValueError):
        call(ctl.routing_batch, {'names': ['ghost'], 'routing': {}})


def test_ops_are_wired():
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert "'routing-templates', 'routing-batch'" in manager and "if op=='routing-batch':" in manager
    assert "op in ('add','add-batch') and not payload.get('routing_skip')" in manager
    for op in ('routing-templates', 'routing-batch'):
        assert op in sudo_list('AWG31_SUDO_COMMANDS') and op not in sudo_list('AWG31_BOT_SUDO_COMMANDS')
    assert "'routing_template_changed'" in whole('admin')


def fake_panel(ui, templates=(), clients=()):
    app, client, calls = ui
    original = app.ctl
    rule = {'mode': 'except', 'lan': True, 'countries': ['ru'], 'asns': [], 'networks': [], 'domains': [], 'limit': 2000}

    def fake(op, data=None):
        data = data or {}
        if op == 'download':
            return {**original(op, data), 'server_mode': 'full', 'routing': json.dumps(rule), 'routing_info': {},
                    'routing_templates': list(templates)}
        if op == 'list' and clients:
            return {**original(op, data), 'clients': list(clients)}
        if op in ('routing-templates', 'routing-batch'):
            calls.append((op, dict(data)))
            if op == 'routing-templates':
                return {'ok': True, 'templates': list(templates), 'default': ''}
            return {'ok': True, 'names': data['names'], 'changed': data['names'][:1]}
        return original(op, data)
    app.ctl = fake
    return app, client, calls, rule


def test_client_page_saves_a_template_and_copies_to_a_group(ui):
    templates = [{'id': 't0000abcd', 'name': 'Кроме России', 'routing': {'mode': 'except', 'countries': ['ru'], 'limit': 2000}}]
    clients = [{'name': 'alpha', 'group_name': 'office'}, {'name': 'beta', 'group_name': 'office'}, {'name': 'gamma', 'group_name': ''}]
    app, client, calls, rule = fake_panel(ui, templates, clients)
    page = client.get('/servers/awg0/clients/alpha')
    html = page.text
    assert 'data-route-template hidden' in html and 'Кроме России</option>' in html and 'data-templates="' in html
    assert 'formaction="/servers/awg0/clients/alpha/routing/template"' in html and 'name="template_name"' in html
    assert '<option value="group:office">office · 1</option>' in html and 'value="client:beta"' in html and 'value="client:alpha"' not in html
    saved = client.post('/servers/awg0/clients/alpha/routing/template', data={
        'csrf': token(page), 'template_name': 'Офис', 'routing_mode': 'except', 'routing_countries': 'ru'}, follow_redirects=False)
    assert saved.status_code == 303 and saved.headers['location'].endswith('?template=1#routing')
    sent = [d for op, d in calls if op == 'routing-templates'][-1]
    assert sent['action'] == 'save' and sent['name'] == 'Офис' and sent['routing']['countries'] == 'ru'
    copied = client.post('/servers/awg0/clients/alpha/routing/copy', data={'csrf': token(page), 'target': 'group:office'}, follow_redirects=False)
    assert copied.headers['location'].endswith('?copied=1#routing')
    batch = [d for op, d in calls if op == 'routing-batch'][-1]
    assert batch['names'] == ['beta'] and batch['routing'] == rule                  # the client itself is left out
    assert any(op == 'audit' and d.get('event') == 'client_routes_updated' and d.get('target') == 'awg0/beta' for op, d in calls)
    assert client.post('/servers/awg0/clients/alpha/routing/copy', data={'csrf': token(page), 'target': 'client:alpha'}).status_code == 422
    assert 'Маршрутизация скопирована, клиентов: 1.' in client.get(copied.headers['location']).text


def test_bulk_routing_and_the_settings_card(ui):
    templates = [{'id': 't0000abcd', 'name': 'Кроме России', 'routing': {'mode': 'except', 'countries': ['ru'], 'limit': 2000}}]
    app, client, calls, rule = fake_panel(ui, templates)
    page = client.get('/servers/awg0/clients/alpha')
    answer = client.post('/servers/awg0/clients/bulk-routing', data={'csrf': token(page), 'names': ['alpha', 'beta'],
                                                                     'source': 'template:t0000abcd'}, follow_redirects=False)
    assert answer.status_code == 303 and 'bulk=routing&changed=2' in answer.headers['location']
    assert [d for op, d in calls if op == 'routing-batch'][-1] == {'names': ['alpha', 'beta'], 'routing': templates[0]['routing'], 'interface': 'awg0'}
    client.post('/servers/awg0/clients/bulk-routing', data={'csrf': token(page), 'names': ['alpha'], 'source': 'server:'})
    assert [d for op, d in calls if op == 'routing-batch'][-1]['routing'] == {}
    assert client.post('/servers/awg0/clients/bulk-routing', data={'csrf': token(page), 'names': ['alpha'], 'source': 'template:tnope'}).status_code == 422
    done = client.post('/servers/awg0/routing-templates', data={'csrf': token(page), 'action': 'default', 'id': 't0000abcd'}, follow_redirects=False)
    assert done.headers['location'] == '/servers/awg0/settings?part=new&templates=1'
    assert [d for op, d in calls if op == 'routing-templates'][-1] == {'interface': 'awg0', 'action': 'default', 'id': 't0000abcd'}
    assert client.post('/servers/awg0/routing-templates', data={'csrf': token(page), 'action': 'save'}).status_code == 422
