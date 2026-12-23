"""0.37: editable service sets, the state of the network lists with a refresh now, server profiles
(any server, a preview of the changes, groups, an undo), several rollback snapshots deleted at once."""
import json
import os
import time
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_password_guards import admin  # noqa: F401  (pytest fixture)
from test_v015 import ctl, db  # noqa: F401  (pytest fixture)
from test_v030 import Reply  # noqa: F401
from test_workflows import ui, token  # noqa: F401  (pytest fixture)
from dates import seen

ROOT = Path(__file__).resolve().parents[1]
mgr = SourceFileLoader('awg31mgr_v037', str(ROOT / 'src/awg31mgr')).load_module()


# ------------------------------------------------------------------ service sets (controller)
def test_built_in_sets_match_the_panel_fallback_and_are_valid(ui):
    app, client, calls = ui
    assert [(b['id'], b['name'], tuple(b['domains']), tuple(b['lists'])) for b in ctl.BUILTIN_SERVICES] == \
           [(k, label, tuple(d), tuple(l)) for k, label, d, l in app.ROUTE_SERVICES]
    for item in ctl.BUILTIN_SERVICES:
        assert ctl.valid_service(item)['domains'] == item['domains']


def test_sets_are_saved_changed_deleted_and_reset(db):
    con, call, _ = db
    listed = call(ctl.routing_services_op, {'action': 'list'})
    assert [x['id'] for x in listed['services']] == [b['id'] for b in ctl.BUILTIN_SERVICES] and listed['missing'] == []
    assert all(x['builtin'] and not x['changed'] for x in listed['services'])
    added = call(ctl.routing_services_op, {'action': 'save', 'service': {'name': ' Spotify ', 'domains': 'Spotify.com\nhttps://open.spotify.com/x'}})
    sid = added['id']
    assert ctl.SERVICE_ID_RE.fullmatch(sid) and added['services'][-1] == {
        'id': sid, 'name': 'Spotify', 'domains': ['spotify.com', 'open.spotify.com'], 'lists': [], 'builtin': False}
    youtube = call(ctl.routing_services_op, {'action': 'save', 'service': {'id': 'youtube', 'name': 'YouTube',
                                                                           'domains': 'youtube.com googlevideo.com', 'lists': ['google']}})
    assert youtube['services'][0]['changed'] is True and youtube['services'][0]['domains'] == ['youtube.com', 'googlevideo.com']
    for bad, message in (({'name': 'X', 'domains': '', 'lists': []}, 'хотя бы один'),
                         ({'name': 'X', 'lists': ['re-filter']}, 'только сети сервисов'),
                         ({'name': 'spotify', 'domains': 'a.com'}, 'уже есть'),
                         ({'name': '', 'domains': 'a.com'}, 'от 1 до 40'),
                         ({'name': 'Y', 'domains': ' '.join(f's{n}.com' for n in range(31))}, 'не больше 30')):
        with pytest.raises(ValueError, match=message):
            call(ctl.routing_services_op, {'action': 'save', 'service': bad})
    with pytest.raises(ValueError, match='не найден'):
        call(ctl.routing_services_op, {'action': 'save', 'service': {'id': 'nope', 'name': 'Z', 'domains': 'z.com'}})
    gone = call(ctl.routing_services_op, {'action': 'delete', 'id': 'telegram'})
    assert gone['missing'] == ['telegram'] and all(x['id'] != 'telegram' for x in gone['services'])
    back = call(ctl.routing_services_op, {'action': 'reset'})
    assert [x['id'] for x in back['services']] == [b['id'] for b in ctl.BUILTIN_SERVICES] + [sid]      # own sets stay
    assert not any(x.get('changed') for x in back['services']) and back['missing'] == []
    # The status and the client card get the sets for the routing fields.
    assert ctl.routing_services(ctl.get_settings(con))[-1]['name'] == 'Spotify'


def test_sets_and_templates_import_from_a_profile(db):
    con, call, _ = db
    call(ctl.routing_services_op, {'action': 'save', 'service': {'name': 'Mine', 'domains': 'mine.example'}})
    merged = call(ctl.routing_services_op, {'action': 'import', 'services': [
        {'id': 'youtube', 'name': 'youtube', 'domains': ['youtube.com'], 'lists': []},
        {'id': 'sabc', 'name': 'Other', 'domains': ['other.example'], 'lists': ['cloudflare']}]})
    names = [x['name'] for x in merged['services']]
    assert names.count('YouTube') == 1 and 'Mine' in names and 'Other' in names                 # same name: replaced, not doubled
    assert next(x for x in merged['services'] if x['name'] == 'YouTube')['domains'] == ['youtube.com']
    # 0.40: the sets belong to every server, so an import never empties them.
    replaced = call(ctl.routing_services_op, {'action': 'import', 'replace': True, 'services': [{'name': 'Only', 'domains': ['only.example']}]})
    assert {'Only', 'Mine', 'YouTube'} <= {x['name'] for x in replaced['services']}
    call(ctl.routing_templates_op, {'action': 'save', 'name': 'Office', 'routing': {'mode': 'only', 'networks': '10.9.0.0/16'}})
    rule = {'mode': 'except', 'lan': True, 'countries': ['ru'], 'asns': [], 'networks': [], 'domains': [], 'limit': 2000}
    done = call(ctl.routing_templates_op, {'action': 'import', 'templates': [
        {'name': 'office', 'routing': rule}, {'name': 'Всё, кроме России', 'routing': rule}, {'name': 'New one', 'routing': rule}],
        'default': {'name': 'New one'}})
    own = [x for x in done['templates'] if not x['builtin']]
    assert [x['name'] for x in own] == ['Office', 'New one'] and own[0]['routing']['countries'] == ['ru']     # a built-in name is skipped
    assert done['default'] == own[1]['id']
    builtin = call(ctl.routing_templates_op, {'action': 'import', 'templates': [], 'default': {'builtin': 't0000b002'}})
    assert builtin['default'] == 't0000b002'
    undone = call(ctl.routing_templates_op, {'action': 'import', 'replace': True, 'templates': [], 'default': {}})
    assert [x['name'] for x in undone['templates'] if not x['builtin']] == ['Office', 'New one'] and undone['default'] == ''


def test_the_card_and_the_editor_use_the_server_sets(ui):
    app, client, calls = ui
    original = app.ctl
    sets = [{'id': 'smine', 'name': 'Spotify', 'domains': ['spotify.com'], 'lists': []},
            {'id': 'youtube', 'name': 'YouTube', 'domains': ['youtube.com'], 'lists': ['google'], 'builtin': True, 'changed': True}]

    def fake(op, data=None):
        if op == 'download':
            return {**original(op, data), 'server_mode': 'full', 'routing': '', 'routing_info': {}, 'routing_services': sets}
        if op in ('status', 'list'):
            return {**original(op, data), 'routing_templates': [], 'routing_services': sets}
        if op == 'routing-services':
            calls.append((op, dict(data or {})))
            return {'ok': True, 'services': sets, 'missing': ['telegram'], 'id': ''}
        if op == 'geo-status':
            return {'items': [], 'checked': ''}
        return original(op, data)
    app.ctl = fake
    page = client.get('/servers/awg0/clients/alpha').text
    assert page.count('data-route-service ') == 2 and '<span>Spotify</span>' in page
    assert 'href="/maintenance?tab=service-sets"' in page                                   # "Manage sets" next to the boxes (0.40)
    settings = client.get('/maintenance?tab=service-sets')
    card = settings.text.split('id="routing-services"')[1].split('</section>')[0]
    assert 'встроенный, изменён' in card and 'href="/routing/services/smine"' in card and 'id="routing-services"' not in client.get('/servers/awg0/settings').text
    assert 'value="reset"' in card and 'Вернуть встроенные' in card                           # something built-in is missing
    editor = client.get('/routing/services/youtube')
    assert client.get('/servers/awg0/routing-services/youtube', follow_redirects=False).headers['location'] == '/routing/services/youtube'
    assert editor.status_code == 200 and 'name="lists" value="google" checked' in editor.text and 'youtube.com</textarea>' in editor.text
    assert client.get('/routing/services/new').status_code == 200
    assert client.get('/routing/services/NOPE').status_code == 404
    done = client.post('/routing/services/save', data={'csrf': token(settings), 'id': 'youtube', 'name': 'YouTube',
                                                                    'domains': 'youtube.com\ngooglevideo.com', 'lists': ['google', 'cloudflare']},
                       follow_redirects=False)
    assert done.status_code == 303 and done.headers['location'] == '/maintenance?tab=service-sets&saved=1'
    sent = [d for op, d in calls if op == 'routing-services' and d.get('action') == 'save'][-1]
    assert sent['service'] == {'id': 'youtube', 'name': 'YouTube', 'domains': 'youtube.com\ngooglevideo.com', 'lists': ['google', 'cloudflare']}
    client.post('/routing/services', data={'csrf': token(settings), 'action': 'reset'})
    assert [d for op, d in calls if op == 'routing-services' and d.get('action') == 'reset']
    assert client.post('/routing/services', data={'csrf': token(settings), 'action': 'wipe'}).status_code == 422
    # Other sections do not ask for the sets or the lists.
    calls.clear(); client.get('/servers/awg0/clients')
    assert not any(op in ('routing-services', 'geo-status') for op, _ in calls)


# ------------------------------------------------------------------ network lists
@pytest.fixture
def geo_admin(admin, monkeypatch):
    module, tmp = admin
    folder = tmp / 'geo'
    folder.mkdir()
    monkeypatch.setenv('AWG31_GEO_DIR', str(folder))
    stamp = '2026-12-07T06:00:00Z'
    (folder / 'list-telegram.json').write_text(json.dumps({'cc': 'list-telegram', 'source': 'raw.githubusercontent.com', 'at': stamp,
                                                           'v4': ['91.108.4.0/22']}))
    (folder / 'ru.json').write_text(json.dumps({'cc': 'ru', 'at': stamp, 'v4': ['5.0.0.0/8', '6.0.0.0/8']}))
    old = time.time() - 9 * 86400
    os.utime(folder / 'ru.json', (old, old))
    manager = types.SimpleNamespace(
        interfaces=lambda: ['awg0'],
        child=lambda iface, op, data: (
            {'clients': [{'name': 'a', 'routing': json.dumps({'mode': 'only', 'lists': ['telegram'], 'countries': ['ru']})}]} if op == 'list'
            else {'templates': [{'routing': {'mode': 'except', 'countries': ['ru']}}]} if op == 'routing-templates'
            else {'changed': ['a']} if op == 'routing-refresh' else {}))
    return module, folder, manager


def test_the_list_status_says_when_what_and_who(geo_admin):
    module, folder, manager = geo_admin
    status = module.geo_status(manager)
    items = {x['code']: x for x in status['items']}
    assert [x['code'] for x in status['items']][:len(module.GEO_LISTS)] == ['list-' + x for x in module.GEO_LISTS]
    tg = items['list-telegram']
    assert tg['count'] == 1 and tg['at'] == '2026-12-07T06:00:00Z' and tg['source'] == 'raw.githubusercontent.com'
    assert tg['clients'] == 1 and tg['templates'] == 0 and not tg['stale']
    assert items['ru']['stale'] and items['ru']['clients'] == 1 and items['ru']['templates'] == 1 and items['ru']['kind'] == 'country'
    assert items['list-re-filter']['missing'] and status['checked'] == ''
    # A failed download is remembered until one succeeds.
    with pytest.raises(RuntimeError):
        module.geo_fetch('list-telegram', lambda request, timeout: (_ for _ in ()).throw(OSError('down')))
    failed = {x['code']: x for x in module.geo_status(manager)['items']}['list-telegram']
    assert 'down' in failed['error'] and failed['error_at'] and failed['count'] == 1                   # the old copy is still there
    module.geo_fetch('list-telegram', lambda request, timeout: Reply(b'91.108.4.0/22\n149.154.160.0/20\n'))
    fixed = {x['code']: x for x in module.geo_status(manager)['items']}['list-telegram']
    assert 'error' not in fixed and fixed['count'] == 2


def test_a_refresh_downloads_again_whatever_the_age(geo_admin, monkeypatch):
    module, folder, manager = geo_admin
    asked = []
    monkeypatch.setattr(module, 'geo_fetch', lambda code, opener=None: asked.append(code) or {})
    monkeypatch.setattr(module, 'routing_refresh', lambda m, force=False: {'changed': {'awg0': ['a', 'b']}})
    one = module.geo_refresh(manager, {'codes': ['list-telegram']})
    assert asked == ['list-telegram'] and one == {'ok': True, 'done': ['list-telegram'], 'failed': [], 'left': [], 'changed': 2}
    asked.clear()
    every = module.geo_refresh(manager, {})
    assert 'list-telegram' in asked and 'ru' in asked and 'list-re-filter' in asked                   # every ready list, even not downloaded
    assert set(asked) == {'list-' + x for x in module.GEO_LISTS} | {'ru'}
    with pytest.raises(ValueError):
        module.geo_refresh(manager, {'codes': ['list-everything']})
    with pytest.raises(ValueError):
        module.geo_refresh(manager, {'codes': ['../x']})
    assert every['ok']
    events = [json.loads(x)['event'] for x in (folder.parent / 'audit.jsonl').read_text().splitlines()]
    assert events.count('routing_lists_refreshed') == 2


def test_the_lists_card_and_its_buttons(ui):
    app, client, calls = ui
    original = app.ctl
    items = [{'code': 'list-telegram', 'kind': 'list', 'name': 'telegram', 'clients': 2, 'templates': 0, 'at': '2026-12-07T06:00:00Z',
              'count': 8, 'age': 7200, 'stale': False},
             {'code': 'list-re-filter', 'kind': 'list', 'name': 're-filter', 'clients': 0, 'templates': 0, 'missing': True},
             {'code': 'ru', 'kind': 'country', 'name': 'ru', 'clients': 1, 'templates': 0, 'at': '2026-11-29T00:00:00Z', 'count': 8690,
              'age': 9 * 86400, 'stale': True, 'error': 'stat.ripe.net: timed out', 'error_at': '2026-12-07T08:00:00Z'}]

    def fake(op, data=None):
        if op in ('status', 'list'): return {**original(op, data), 'routing_templates': []}
        if op == 'geo-status': return {'items': items, 'checked': '2026-12-07T08:00:00Z'}
        if op == 'routing-services': return {'services': [], 'missing': []}
        if op == 'geo-refresh':
            calls.append((op, dict(data or {}))); return {'ok': False, 'done': ['list-telegram'], 'failed': ['x'], 'left': [], 'changed': 3}
        return original(op, data)
    app.ctl = fake
    page = client.get('/maintenance?tab=lists')                                       # 0.38: in Maintenance
    card = page.text.split('id="routing-lists"')[1].split('</section>')[0]
    assert 'id="routing-lists"' not in client.get('/servers/awg0/settings').text
    assert 'сети Telegram' in card and 'клиентов: 2' in card and '2 ч назад' in card and 'geo-chip is-ok' in card
    assert 'не скачан' in card and 'Страна: Россия' in card and 'geo-chip is-bad' in card and 'stat.ripe.net: timed out' in card
    assert '8 690' in card and 'последняя проверка: ' + seen('2026-12-07T08:00') + ' UTC' in card and card.count('data-busy-form') == 4
    done = client.post('/maintenance/lists/refresh', data={'csrf': token(page), 'code': 'list-telegram'}, follow_redirects=False)
    assert ('geo-refresh', {'codes': ['list-telegram']}) in calls
    assert done.headers['location'] == '/maintenance?tab=lists&lists=1&done=1&failed=1&changed=3'
    shown = client.get(done.headers['location']).text
    assert 'Скачано списков: 1. Новую конфигурацию получили клиентов: 3.' in shown and 'Не скачалось: 1' in shown
    client.post('/maintenance/lists/refresh', data={'csrf': token(page)})
    assert [c for c in calls if c[0] == 'geo-refresh'][-1] == ('geo-refresh', {})
    assert client.post('/maintenance/lists/refresh', data={'csrf': token(page), 'code': '../../x'}).status_code == 422


# ------------------------------------------------------------------ server profiles (manager)
@pytest.fixture
def servers(monkeypatch, tmp_path):
    state = {
        'awg0': {'port': 45678, 'settings': {'endpoint': '203.0.113.10', 'port': 45678, 'mtu': 1280, 'dns': '1.1.1.1', 'Jc': 8, 'H1': '100',
                                            'client_to_client': 'off', 'RekeyTimeout': ''},
                 'templates': [{'id': 't11111111', 'name': 'Office', 'routing': {'mode': 'only'}}], 'default': 't11111111',
                 'services': [{'id': 'youtube', 'name': 'YouTube', 'domains': ['youtube.com'], 'lists': []}]},
        'awg1': {'port': 51821, 'settings': {'endpoint': '203.0.113.11', 'port': 51821, 'mtu': 1380, 'dns': '9.9.9.9', 'Jc': 4, 'H1': '200',
                                            'client_to_client': 'on', 'RekeyTimeout': ''},
                 'templates': [], 'default': '', 'services': []}}
    applied = []

    def child(iface, op, data):
        s = state[iface]
        if op == 'status':
            keys = ('endpoint', 'port', 'mtu', 'dns', *mgr.OPTIONAL_PROFILE)
            return {**{k: s['settings'].get(k, '') for k in keys}, 'port': s['port'],
                    'obfuscation': {k: v for k, v in s['settings'].items() if k not in keys}}
        if op == 'list': return {'clients': [{'name': 'a'}, {'name': 'b'}]}
        if op == 'routing-templates':
            if data.get('action') == 'import':
                applied.append((iface, op, data))
                s['templates'] = [] if data.get('replace') else s['templates']
                s['templates'] += [{'id': 't2222222' + str(n), **x} for n, x in enumerate(data['templates'])]
            if data.get('action') == 'delete':                                           # 0.40: an undo takes back what was added
                applied.append((iface, op, data)); s['templates'] = [x for x in s['templates'] if x['id'] != data['id']]
            return {'templates': [{'id': 't0000b001', 'name': 'Только заблокированное в РФ', 'routing': {}, 'builtin': True}]
                    + [dict(x, builtin=False) for x in s['templates']], 'default': s['default']}
        if op == 'routing-services':
            if data.get('action') == 'import':
                applied.append((iface, op, data)); s['services'] = data['services']
            if data.get('action') == 'delete':
                applied.append((iface, op, data)); s['services'] = [x for x in s['services'] if x['id'] != data['id']]
            return {'services': s['services']}
        if op == 'settings':
            applied.append((iface, op, data))
            if data.get('port') == 'bad': raise RuntimeError('port: bad')
            s['settings'].update(data)
            if 'port' in data: s['port'] = data['port']
            return {'ok': True, 'configs_changed': 2, 'reimport_clients': True}
        raise AssertionError(op)
    monkeypatch.setattr(mgr, 'child', child)
    monkeypatch.setattr(mgr, 'interfaces', lambda: ['awg0', 'awg1'])
    monkeypatch.setattr(mgr, 'BASE', tmp_path)
    admin_stub = types.SimpleNamespace(_installed_version=lambda: '0.37.0')
    return state, applied, admin_stub, tmp_path


def test_a_profile_goes_to_another_server_with_a_preview(servers):
    state, applied, admin_stub, tmp = servers
    profile = mgr.profile_build('awg0', admin_stub)
    assert profile['format'] == 'awg31-profile-v2' and profile['interface'] == 'awg0' and profile['version'] == '0.37.0'
    assert profile['routing'] == {'templates': [{'name': 'Office', 'routing': {'mode': 'only'}}], 'default': {'name': 'Office'},
                                  'services': [{'id': 'youtube', 'name': 'YouTube', 'domains': ['youtube.com'], 'lists': []}]}
    incoming = mgr.profile_parse(json.dumps(profile))
    preview = mgr.profile_preview('awg1', incoming, admin_stub)
    assert preview['source'] == 'awg0' and not preview['same_server'] and preview['clients'] == 2
    assert {x['key'] for x in preview['groups']['obfuscation']['changes']} == {'Jc', 'H1'}
    assert preview['groups']['access']['changes'] == [{'key': 'client_to_client', 'now': 'on', 'new': 'off'}]
    assert preview['groups']['timers']['changes'] == [] and preview['port_taken'] == 'awg0'
    assert preview['routing']['templates'] == [{'name': 'Office', 'state': 'add'}]
    assert applied == []                                                                 # a preview changes nothing
    with pytest.raises(ValueError, match='занят сервером awg0'):
        mgr.profile_apply('awg1', incoming, ['network'], admin_stub)
    assert not (tmp / 'profiles/awg1.undo.json').exists()
    result = mgr.profile_apply('awg1', incoming, ['obfuscation', 'routing'], admin_stub, note='awg0')
    assert result['configs_changed'] == 2 and result['applied'] == ['obfuscation', 'routing']
    sent = next(d for i, op, d in applied if op == 'settings')
    assert sent == {'Jc': 8, 'H1': '100'}                                                # only the ticked group
    assert state['awg1']['settings']['client_to_client'] == 'on' and state['awg1']['templates'][0]['name'] == 'Office'
    (undo,) = list((tmp / 'profiles/awg1').glob('*.json'))                     # 0.38: a history of points
    assert oct(undo.stat().st_mode & 0o777) == '0o600' and oct(undo.parent.stat().st_mode & 0o777) == '0o700'
    info = mgr.profile_undo_info('awg1')['undo']
    assert info['groups'] == ['obfuscation', 'routing'] and info['source'] == 'awg0' and info['note'] == 'awg0'
    mgr.profile_undo('awg1', admin_stub)
    assert state['awg1']['settings']['Jc'] == 4 and state['awg1']['settings']['H1'] == '200' and state['awg1']['templates'] == []
    assert not undo.exists() and mgr.profile_undo_info('awg1') == {'undo': None, 'points': []}
    with pytest.raises(ValueError, match='Возвращать нечего'):
        mgr.profile_undo('awg1', admin_stub)


def test_old_profiles_import_and_bad_ones_do_not(servers):
    state, applied, admin_stub, tmp = servers
    v1 = {'format': 'awg31-profile-v1', 'interface': 'awg0', 'settings': {'endpoint': '203.0.113.10', 'port': 51821, 'mtu': 1300, 'dns': '1.1.1.1',
                                                                        'Jc': 5}}
    parsed = mgr.profile_parse(v1)
    assert parsed['routing'] is None and parsed['interface'] == 'awg0'
    assert mgr.profile_preview('awg1', parsed, admin_stub)['routing'] is None
    for bad, message in (('{', 'не JSON'), ({'format': 'x', 'settings': {'mtu': 1}}, 'неизвестный формат'),
                         ({'format': 'awg31-profile-v2', 'settings': {'PrivateKey': 'x'}}, 'лишние'),
                         ({'format': 'awg31-profile-v2', 'settings': {'mtu': ['x']}}, 'неверное значение'),
                         ({'format': 'awg31-profile-v2', 'settings': {'mtu': 1300}, 'routing': {'templates': 'x'}}, 'маршрутизации')):
        with pytest.raises(ValueError, match=message):
            mgr.profile_parse(bad)
    with pytest.raises(ValueError, match='Выберите'):
        mgr.profile_apply('awg1', parsed, ['keys'], admin_stub)
    # A failed import leaves no undo point of its own; the earlier ones stay.
    mgr.profile_apply('awg1', parsed, ['obfuscation'], admin_stub)
    before = sorted(p.name for p in (tmp / 'profiles/awg1').glob('*.json'))
    with pytest.raises(RuntimeError):
        mgr.profile_apply('awg1', mgr.profile_parse({**v1, 'settings': {'port': 'bad'}}), ['network'], admin_stub)
    assert sorted(p.name for p in (tmp / 'profiles/awg1').glob('*.json')) == before and len(before) == 1
    # profile-import (before 0.37) still applies the whole profile.
    assert "groups=payload.get('groups') if op=='profile-apply' else list(PROFILE_GROUPS)+['routing']" in (ROOT / 'src/awg31mgr').read_text()


def test_profile_ops_are_wired():
    sudoers = (ROOT / 'scripts/sudoers.sh').read_text()
    manager = (ROOT / 'src/awg31mgr').read_text()
    for op in ('profile-preview', 'profile-apply', 'profile-undo', 'profile-undo-info', 'geo-status', 'geo-refresh', 'routing-services'):
        assert f' {op} ' in sudoers and f"'{op}'" in manager, op
    admin_text = (ROOT / 'src/awg31admin.py').read_text()
    assert "'routing_lists_refreshed', 'routing_services_changed', 'profile_undone'" in admin_text
    assert "'routing-services'" in (ROOT / 'src/awg31ctl').read_text()


# ------------------------------------------------------------------ server profiles (panel)
def test_the_profiles_tab_import_preview_apply_and_undo(ui):
    app, client, calls = ui
    original = app.ctl
    preview = {'ok': True, 'source': 'awg0', 'same_server': False, 'format': 'awg31-profile-v2', 'exported': '2026-12-07T08:00:00Z',
               'version': '0.37.0', 'clients': 4, 'port_taken': '',
               'groups': {'obfuscation': {'present': 15, 'changes': [{'key': 'Jc', 'now': 4, 'new': 8},
                                                                     {'key': 'HeaderProtectionKey', 'now': 'secretAAAA=', 'new': 'secretBBBB='}]},
                          'access': {'present': 5, 'changes': []}, 'timers': {'present': 5, 'changes': []},
                          'network': {'present': 6, 'changes': [{'key': 'port', 'now': 51821, 'new': 45678}]}},
               'routing': {'templates': [{'name': 'Office', 'state': 'add'}, {'name': 'Всё, кроме России', 'state': 'builtin'}],
                           'services': [{'name': 'YouTube', 'state': 'same'}], 'default': {}, 'default_now': {}}}
    undo = {'awg1': {'id': '20261207T085700Z-abcdef', 'at': '2026-12-07T08:57:00Z', 'note': 'awg0', 'groups': ['obfuscation', 'routing'], 'source': 'awg0'}}

    def fake(op, data=None):
        data = data or {}
        if op == 'profile-undo-info':
            point = undo.get(data.get('interface'))
            return {'undo': point, 'points': [point] if point else []}
        if op == 'profile-export': return {'format': 'awg31-profile-v2', 'interface': data['interface'], 'settings': {'Jc': 8}}
        if op in ('profile-preview', 'profile-apply', 'profile-undo'):
            calls.append((op, dict(data)))
            return preview if op == 'profile-preview' else {'ok': True, 'configs_changed': 4, 'undone': 1}
        return original(op, data)
    app.ctl = fake
    tab = client.get('/maintenance?tab=profiles').text
    assert tab.count('class="server-row profile-row"') == 2 and 'href="/servers/awg1/profile/import"' in tab
    assert 'Точка возврата от ' + seen('2026-12-07T08:57') + ' UTC' in tab and 'импорт с awg0' in tab and 'action="/servers/awg1/profile/undo"' in tab
    assert tab.count('class="profile-undo"') == 1
    page = client.get('/servers/awg1/profile/import')
    assert 'enctype="multipart/form-data"' in page.text and '<option value="awg0">awg0</option>' in page.text
    assert 'value="server"' in page.text and 'name="profile_file"' in page.text
    # From another server of the panel: its current profile.
    shown = client.post('/servers/awg1/profile/preview', data={'csrf': token(page), 'source': 'server', 'from': 'awg0'})
    last = lambda op: [c for c in calls if c[0] == op][-1]
    assert shown.status_code == 200 and last('profile-preview') == ('profile-preview', {'interface': 'awg1', 'profile': {
        'format': 'awg31-profile-v2', 'interface': 'awg0', 'settings': {'Jc': 8}}})
    html = shown.text
    assert 'name="groups" value="obfuscation" checked' in html and 'name="groups" value="network">' in html     # network: not by default
    assert 'name="groups" value="access" disabled' in html and 'Без изменений' in html
    assert 'secret…' in html and 'secretBBBB' not in html                                         # keys are not shown whole
    assert 'всего 4' in html and 'Сервер awg0 этой панели' in html and 'Office' in html and 'Встроенные шаблоны пропускаются: 1' in html
    assert 'Не меняются: 1' in html and '<input type="hidden" name="from" value="awg0">' in html
    # A file and a pasted text.
    body = json.dumps({'format': 'awg31-profile-v2', 'interface': 'awg0', 'settings': {'Jc': 8}})
    by_file = client.post('/servers/awg1/profile/preview', data={'csrf': token(page), 'source': 'file'},
                          files={'profile_file': ('awg0-profile.json', body.encode(), 'application/json')})
    assert by_file.status_code == 200 and last('profile-preview')[1]['profile']['settings'] == {'Jc': 8}
    assert 'Профиль awg0 · ' + seen('2026-12-07T08:00') + ' · v0.37.0' in by_file.text
    by_text = client.post('/servers/awg1/profile/preview', data={'csrf': token(page), 'source': 'text', 'profile': body})
    assert by_text.status_code == 200
    assert client.post('/servers/awg1/profile/preview', data={'csrf': token(page), 'source': 'text', 'profile': '{x'}).status_code == 400
    assert client.post('/servers/awg1/profile/preview', data={'csrf': token(page), 'source': 'server', 'from': 'awg1'}).status_code == 400
    # Applying the ticked groups only.
    done = client.post('/servers/awg1/profile/apply', data={'csrf': token(page), 'profile': body, 'groups': ['obfuscation', 'keys', 'routing'],
                                                            'from': 'awg0'}, follow_redirects=False)
    assert done.headers['location'] == '/maintenance?tab=profiles&applied=awg1&changed=4'
    assert last('profile-apply') == ('profile-apply', {'interface': 'awg1', 'profile': json.loads(body), 'groups': ['obfuscation', 'routing'], 'note': 'awg0'})
    assert 'Профиль применён к awg1' in client.get(done.headers['location']).text
    assert client.post('/servers/awg1/profile/apply', data={'csrf': token(page), 'profile': body}).status_code == 400
    back = client.post('/servers/awg1/profile/undo', data={'csrf': token(page)}, follow_redirects=False)
    assert back.headers['location'] == '/maintenance?tab=profiles&undone=awg1' and last('profile-undo') == ('profile-undo', {'interface': 'awg1', 'point': ''})


def test_a_viewer_cannot_open_the_import(ui):
    from test_v024 import with_users, record, sign_in
    app, client, calls = ui
    with_users(app, olga=record('olga-password-1'))
    viewer, ok = sign_in(app, 'olga', 'olga-password-1')
    assert ok and viewer.get('/servers/awg1/profile/import').status_code == 403


# ------------------------------------------------------------------ snapshots
def test_several_snapshots_go_at_once(admin, monkeypatch):
    module, tmp = admin
    listed = [{'name': 'awg31-upgrade.20261120T100000Z-abcd'}, {'name': 'awg31-upgrade.20261121T100000Z-abcd'}]
    ran = []
    monkeypatch.setattr(module, '_snapshot_list', lambda: listed)
    monkeypatch.setattr(module, '_update_running', lambda: False)
    envs = []
    monkeypatch.setattr(module.subprocess, 'run', lambda args, **k: ran.append(args[3]) or envs.append(k.get('env') or {})
                        or types.SimpleNamespace(returncode=0, stdout='', stderr=''))
    result = module.snapshot_delete({'names': [listed[0]['name'], listed[1]['name'], 'awg31-upgrade.Gone0001']})
    assert result == {'ok': True, 'deleted': [listed[0]['name'], listed[1]['name']], 'gone': ['awg31-upgrade.Gone0001']}
    assert ran == [listed[0]['name'], listed[1]['name']]
    # 0.37.1: the tool must not ask awg31mgr for the audit entry (it would wait 30 s for the lock this call holds);
    # the manager writes it.
    assert all(e.get('AWG31_SNAPSHOT_NO_AUDIT') == '1' for e in envs)
    events = [json.loads(x) for x in (tmp / 'audit.jsonl').read_text().splitlines()]
    assert [(e['event'], e['target']) for e in events] == [('snapshot_deleted', listed[0]['name']), ('snapshot_deleted', listed[1]['name'])]
    with pytest.raises(ValueError):
        module.snapshot_delete({'names': [listed[0]['name'], '../x']})
    assert ran == [listed[0]['name'], listed[1]['name']]                                   # nothing deleted when one name is bad


def test_the_update_tab_deletes_several(ui):
    app, client, calls = ui
    original = app.ctl
    snaps = [{'name': 'awg31-upgrade.20261121T100000Z-abcd', 'usable': True, 'version': '0.15.0', 'reason': 'upgrade', 'to': '0.16.0',
              'created': '2026-11-21T10:00:00Z'},
             {'name': 'awg31-upgrade.20261120T100000Z-abcd', 'usable': True, 'version': '0.14.4', 'reason': 'upgrade', 'to': '0.15.0',
              'created': '2026-11-20T10:00:00Z'}]

    def fake(op, data=None):
        if op == 'update-status': return {'state': {}, 'running': False, 'log': '', 'version': '0.37.0', 'snapshots': snaps, 'available': True}
        return original(op, data)
    app.ctl = fake
    page = client.get('/maintenance?tab=rollback')
    dialog = page.text.split('id="snap-delete-many"')[1].split('</dialog>')[0]
    assert 'data-modal-open="snap-delete-many"' in page.text and dialog.count('data-snap-pick') == 2 and 'data-snap-all' in dialog
    assert 'action="/maintenance/update/snapshot-delete"' in dialog and 'data-confirm=' in dialog
    done = client.post('/maintenance/update/snapshot-delete', data={'csrf': token(page), 'name': [s['name'] for s in snaps]},
                       follow_redirects=False)
    assert done.headers['location'] == '/maintenance?tab=rollback&snapshot=deleted&n=2'
    assert ('snapshot-delete', {'names': [s['name'] for s in snaps], 'password': ''}) in calls
    assert 'Снимков удалено: 2.' in client.get(done.headers['location']).text
    assert client.post('/maintenance/update/snapshot-delete', data={'csrf': token(page), 'name': ['awg31-upgrade.ok000001', '../x']}).status_code == 422


def test_the_daily_check_keeps_downloaded_lists_fresh(geo_admin, monkeypatch):
    module, folder, manager = geo_admin
    (folder / 'list-netflix.json').write_text(json.dumps({'cc': 'list-netflix', 'at': '2026-12-01T00:00:00Z', 'v4': ['1.2.3.0/24']}))
    old = time.time() - 2 * 86400
    os.utime(folder / 'list-netflix.json', (old, old))
    asked = []
    monkeypatch.setattr(module, 'geo_fetch', lambda code, opener=None: asked.append(code) or {})
    monkeypatch.setattr(module, 'resolve_sites', lambda domains: {})
    module.routing_refresh(manager, force=True)
    assert 'list-netflix' in asked                    # no client uses it, it is downloaded: it stays fresh
    assert 'list-re-filter' not in asked              # not downloaded and not used: left alone by the daily check


def test_the_snapshot_tool_skips_its_own_audit_under_the_manager(monkeypatch):
    tool = SourceFileLoader('awg31snapshot_v037', str(ROOT / 'scripts/awg31-snapshot.py')).load_module()
    ran = []
    monkeypatch.setattr(tool, 'ROOT', Path('/'))
    monkeypatch.setattr(tool.subprocess, 'run', lambda *a, **k: ran.append(a))
    monkeypatch.setenv('AWG31_SNAPSHOT_NO_AUDIT', '1')
    tool.audit('snapshot_deleted', 'x')
    assert ran == []
    monkeypatch.delenv('AWG31_SNAPSHOT_NO_AUDIT')
    tool.audit('snapshot_deleted', 'x')                  # "awg31 rollback delete" at the console still writes it
    assert len(ran) == 1


def test_a_slow_operation_is_an_error_page_not_a_crash(ui, monkeypatch):
    import subprocess
    app, client, calls = ui
    page = client.get('/maintenance?tab=update')
    original = app.ctl

    def slow(command, text=None, timeout=35):
        raise subprocess.TimeoutExpired(command, timeout)
    monkeypatch.setattr(app.awg31client, 'call', slow)
    app.ctl = lambda op, data=None: app._ctl_call(op, data) if op == 'snapshot-delete' else original(op, data)
    with pytest.raises(RuntimeError, match='не ответил за 35 с'):
        app._ctl_call('snapshot-delete', {'name': 'awg31-upgrade.20261120T100000Z-abcd'})
    reply = client.post('/maintenance/update/snapshot-delete', data={'csrf': token(page), 'name': ['awg31-upgrade.20261120T100000Z-abcd',
                                                                                                    'awg31-upgrade.20261121T100000Z-abcd']})
    assert reply.status_code != 500 and 'не ответил за 35 с' in reply.text
