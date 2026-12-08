"""0.36.1: template names in the panel's language, a template editor (view, change, save, delete)."""
import json

import pytest

from test_v015 import ctl, db, row  # noqa: F401  (pytest fixture)
from test_v030 import geo  # noqa: F401  (pytest fixture)
from test_v036 import lists  # noqa: F401  (pytest fixture)
from test_workflows import ui, token  # noqa: F401  (pytest fixture)

EXCEPT_ZZ = {'mode': 'except', 'lan': True, 'countries': 'zz', 'limit': 2000}


def test_a_template_is_edited_by_id(db, geo):
    con, call, _ = db
    first = call(ctl.routing_templates_op, {'action': 'save', 'name': 'A', 'routing': EXCEPT_ZZ})
    second = call(ctl.routing_templates_op, {'action': 'save', 'name': 'B', 'routing': EXCEPT_ZZ})
    assert first['id'] and second['id'] and first['id'] != second['id']
    edited = call(ctl.routing_templates_op, {'action': 'save', 'id': first['id'], 'name': 'A2', 'routing': {**EXCEPT_ZZ, 'limit': 500}})
    own = {t['id']: t for t in edited['templates'] if not t['builtin']}
    assert own[first['id']]['name'] == 'A2' and own[first['id']]['routing']['limit'] == 500 and edited['id'] == first['id']
    for bad in ({'id': first['id'], 'name': 'B'}, {'id': 't0000b001', 'name': 'X'}, {'id': 'tdeadbeef', 'name': 'Y'}):
        with pytest.raises(ValueError):
            call(ctl.routing_templates_op, {'action': 'save', 'routing': EXCEPT_ZZ, **bad})


def test_a_template_preview_needs_no_client(db, lists):
    con, call, _ = db
    result = call(ctl.client_routing_update, {'name': '', 'preview': True, 'routing': {'mode': 'only', 'lists': 'telegram'}})
    assert result['preview'] and result['qr'] is None and result['info']['count'] == 2 and result['allowed'] >= 3
    with pytest.raises(ValueError):
        call(ctl.client_routing_update, {'name': '', 'routing': {'mode': 'only', 'lists': 'telegram'}})     # no saving without a client


def fake(ui, templates):
    app, client, calls = ui
    original = app.ctl

    def handler(op, data=None):
        data = data or {}
        if op == 'download':
            return {**original(op, data), 'server_mode': 'full', 'routing': '', 'routing_info': {}, 'routing_templates': templates}
        if op in ('status', 'list'):
            return {**original(op, data), 'routing_templates': templates, 'routing_default': ''}
        if op in ('routing-templates', 'client-routing'):
            calls.append((op, dict(data)))
            if op == 'routing-templates':
                return {'ok': True, 'templates': templates, 'default': '', 'id': 't00000aaa'}
            return {'ok': True, 'preview': True, 'info': {'count': 3}, 'allowed': 5, 'qr': None}
        return original(op, data)
    app.ctl = handler
    return app, client, calls


TEMPLATES = [{'id': 't0000b001', 'name': 'Только заблокированное в РФ', 'builtin': True,
              'routing': {'mode': 'only', 'lists': ['ru-blocked-community'], 'limit': 2000}},
             {'id': 't00000aaa', 'name': 'Офис', 'builtin': False, 'routing': {'mode': 'except', 'countries': ['ru'], 'limit': 2000}}]


def test_built_in_names_follow_the_language(ui):
    app, client, calls = fake(ui, TEMPLATES)
    client.cookies.set('awg31_lang', 'en')
    page = client.get('/servers/awg0/clients/alpha').text
    assert 'Only blocked in Russia</option>' in page and 'Только заблокированное' not in page and 'Офис</option>' in page
    library = client.get('/maintenance?tab=templates').text                              # 0.40: shared by every server
    assert 'Only blocked in Russia' in library and 'href="/routing/templates/new"' in library
    assert 'href="/routing/templates/t00000aaa"' in library and 'href="/routing/templates/t0000b001"' in library


def test_the_editor_shows_changes_and_saves(ui):
    app, client, calls = fake(ui, TEMPLATES)
    old_link = client.get('/servers/awg0/routing-templates/t00000aaa', follow_redirects=False)
    assert old_link.status_code == 307 and old_link.headers['location'] == '/routing/templates/t00000aaa'
    own = client.get('/routing/templates/t00000aaa')
    html = own.text
    assert own.status_code == 200 and 'value="Офис"' in html and 'name="id" value="t00000aaa"' in html
    assert 'data-mode="except"' in html and 'name="routing_mode" value="except" checked' in html and 'value=""' not in html.split('route-modes')[1][:400]
    assert 'data-preview-url="/routing/templates/preview"' in html and 'action="/routing/templates/save"' in html
    saved = client.post('/routing/templates/save', data={'csrf': token(own), 'id': 't00000aaa', 'template_name': 'Офис 2',
                                                                       'routing_mode': 'only', 'routing_lists': ['telegram']}, follow_redirects=False)
    assert saved.status_code == 303 and saved.headers['location'] == '/maintenance?tab=templates&saved=1'
    sent = [d for op, d in calls if op == 'routing-templates'][-1]
    assert sent['action'] == 'save' and sent['id'] == 't00000aaa' and sent['name'] == 'Офис 2' and sent['routing']['lists'] == 'telegram'
    builtin = client.get('/routing/templates/t0000b001').text
    assert 'name="id" value=""' in builtin and 'value="Только заблокированное в РФ (копия)"' in builtin
    assert 'Встроенный шаблон изменить нельзя' in builtin and 'Сохранить как новый шаблон' in builtin
    new = client.get('/routing/templates/new').text
    assert 'Новый шаблон' in new and 'name="routing_mode" value="only" checked' in new
    assert client.get('/routing/templates/t99999999').status_code == 404
    assert client.get('/routing/templates/../x').status_code == 404
    preview = client.post('/routing/templates/preview', data={'csrf': token(own), 'routing_mode': 'only', 'routing_lists': 'telegram'})
    assert preview.json()['allowed'] == 5 and [d for op, d in calls if op == 'client-routing'][-1]['name'] == ''
    assert client.post('/routing/templates/save', data={'csrf': token(own), 'id': '../x', 'template_name': 'x'}).status_code == 422
    gone = client.post('/routing/templates', data={'csrf': token(own), 'action': 'delete', 'id': 't00000aaa'}, follow_redirects=False)
    assert gone.headers['location'] == '/maintenance?tab=templates&saved=1' and [d for op, d in calls if op == 'routing-templates'][-1]['action'] == 'delete'
