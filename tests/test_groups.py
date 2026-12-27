"""1.26: client groups that an administrator makes, renames, fills and deletes, over all servers."""
import json

import pytest

from test_csp_browser import ENGINES, launch, serve_from
from test_owners import farm  # noqa: F401
from test_workflows import token, ui  # noqa: F401


def office(farm, action, name='Офис', **more): return farm.call('group-set', dict(action=action, name=name, **more))  # noqa: F811


def named(iface, name): return dict(interface=iface, name=name)


@pytest.fixture
def two(farm):  # noqa: F811
    for iface, name in (('awg0', 'a'), ('awg0', 'b'), ('awg1', 'c')): farm.call('add', dict(interface=iface, name=name))
    return farm


def test_a_group_lives_without_clients_and_joins_servers(two):
    assert two.call('groups')['groups'] == []
    assert office(two, 'create', '  Офис ')['name'] == 'Офис'
    assert two.call('groups')['groups'] == ['Офис']                                  # empty, and still there
    done = office(two, 'members', add=[named('awg0', 'a'), named('awg1', 'c'), named('awg1', 'nobody')])
    assert done['added'] == 2 and two.client('awg0', 'a')['group_name'] == two.client('awg1', 'c')['group_name'] == 'Офис'
    office(two, 'members', remove=[named('awg0', 'a'), named('awg0', 'b')])
    assert [c['name'] for c in two.call('groups')['clients'] if c['group'] == 'Офис'] == ['c']
    office(two, 'rename', new_name='Дом')
    assert two.call('groups')['groups'] == ['Дом'] and two.client('awg1', 'c')['group_name'] == 'Дом'
    office(two, 'rename', 'Дом', new_name='ДОМ')                                      # the case alone may change
    office(two, 'delete', 'ДОМ')
    assert two.call('groups')['groups'] == [] and two.client('awg1', 'c')['group_name'] == ''
    events = [e['event'] for e in two.events() if e['event'].startswith('group_')]
    assert events == ['group_created', 'group_members_changed', 'group_members_changed', 'group_renamed', 'group_renamed', 'group_deleted']


def test_a_name_written_at_a_client_is_a_group_too(two):
    two.call('client-policy', dict(interface='awg0', name='b', group='Семья'))
    assert two.call('groups')['groups'] == ['Семья']
    for action, name, more in (('create', 'СЕМЬЯ', {}), ('create', '+', {}), ('create', '', {}), ('create', 'x' * 33, {}), ('create', '<b>', {}),
                               ('rename', 'Нет', dict(new_name='Да')), ('delete', 'Нет', {}), ('drop', 'Семья', {}), ('members', 'Семья', dict(add='all'))):
        with pytest.raises((ValueError, RuntimeError)): office(two, action, name, **more)
    office(two, 'create')
    with pytest.raises(ValueError, match='уже есть'): office(two, 'rename', new_name='семья')
    office(two, 'members', 'Семья', remove=[named('awg0', 'b')])
    assert 'Семья' in two.call('groups')['groups']                                    # changed here, so it stays when empty


def test_the_report_and_the_pause_of_the_bot_follow_a_rename(two, tmp_path, monkeypatch):
    file = tmp_path / 'telegram.json'
    file.write_text(json.dumps(dict(token='t', quality=dict(group='Офис'), monitor_options=dict(mute=dict(scope='group', name='Офис')))))
    monkeypatch.setenv('AWG31_BOT_CONFIG', str(file))
    office(two, 'create')
    with pytest.raises(ValueError, match='отчёт'): office(two, 'delete')
    office(two, 'rename', new_name='Дом')
    config = json.loads(file.read_text())
    assert config['quality']['group'] == config['monitor_options']['mute']['name'] == 'Дом' and config['token'] == 't'


# ------------------------------------------------------------------ the panel
@pytest.fixture
def grouped(ui, monkeypatch):  # noqa: F811
    app, client, calls = ui
    old, sent = app.ctl, []

    def ctl(op, data=None):
        if op == 'groups':
            return dict(groups=['Дом', 'Офис & Ко'], clients=[dict(interface='awg0', name='alpha', group='Дом', enabled=True, last_handshake=int(app.time.time())),
                                                              dict(interface='awg1', name='beta', group='', enabled=True, last_handshake=0)])
        if op == 'group-set': sent.append(data); return dict(ok=True, name=data.get('new_name') or data['name'])
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', ctl)
    client.cookies.set('awg31_lang', 'ru')
    return app, client, sent, calls


def test_the_page_makes_and_changes_groups(grouped):
    app, client, sent, _ = grouped
    page = client.get('/groups')
    assert '<td class="mono">1</td><td class="mono">1</td><td>awg0</td>' in page.text and 'href="/groups?open=%D0%9E' in page.text and 'data-nav-key="groups"' in page.text
    csrf = token(page)
    done = client.post('/groups', data=dict(csrf=csrf, name='Семья'), follow_redirects=False)
    assert done.status_code == 303 and done.headers['location'].startswith('/groups?done=create&open=') and sent[-1] == dict(action='create', name='Семья')
    opened = client.get('/groups?open=%D0%94%D0%BE%D0%BC').text
    assert 'value="awg0/alpha" checked' in opened and 'name="was" value="awg0/alpha"' in opened and 'value="awg1/beta">' in opened
    client.post('/groups/change', data=dict(csrf=csrf, name='Дом', action='members', was='awg0/alpha', member='awg1/beta'))
    assert sent[-1] == dict(action='members', name='Дом', add=[named('awg1', 'beta')], remove=[named('awg0', 'alpha')])
    client.post('/groups/change', data=dict(csrf=csrf, name='Дом', action='rename', new_name='Дача')); assert sent[-1]['new_name'] == 'Дача'
    client.post('/groups/change', data=dict(csrf=csrf, name='Дом', action='delete')); assert sent[-1] == dict(action='delete', name='Дом')
    before = len(sent)
    assert client.post('/groups/change', data=dict(csrf=csrf, name='Дом', action='x')).status_code == 422
    assert client.post('/groups', data=dict(csrf='x', name='Дом')).status_code == 403 and len(sent) == before


def test_a_client_takes_a_known_group_or_a_new_one(grouped):
    app, client, _, calls = grouped
    page = client.get('/servers/awg0/clients/alpha')
    assert '<option value="Офис &amp; Ко">' in page.text and 'name="group_new"' in page.text and 'href="/groups"' in page.text
    form = dict(csrf=token(page), part='profile')
    policy = lambda: [d for op, d in calls if op == 'client-policy'][-1]['group']  # noqa: E731
    client.post('/servers/awg0/clients/alpha/policy', data=dict(form, group='+', group_new='  Новая   группа ')); assert policy() == 'Новая группа'
    client.post('/servers/awg0/clients/alpha/policy', data=dict(form, group='Дом', group_new='не она')); assert policy() == 'Дом'
    count = len(calls)
    assert client.post('/servers/awg0/clients/alpha/policy', data=dict(form, group='+', group_new=' ')).status_code == 422
    assert not [1 for op, _ in calls[count:] if op == 'client-policy']


@pytest.mark.parametrize('engine', ENGINES)
def test_the_name_appears_only_for_a_new_group(grouped, engine):
    sync = pytest.importorskip('playwright.sync_api')
    _, client, _, _ = grouped
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport=dict(width=1300, height=900)); errors = []
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.route('http://panel.test/**', serve_from(client))
            page.goto('http://panel.test/servers/awg0/clients')
            page.evaluate("document.getElementById('bulk-group-modal').showModal()")
            fresh = page.locator('#bulk-group-new')
            assert not fresh.is_visible()
            page.select_option('#bulk-group', '+'); assert fresh.is_visible() and fresh.evaluate('e => e.required && e === document.activeElement')
            page.select_option('#bulk-group', 'Дом'); assert not fresh.is_visible() and fresh.is_disabled()
            assert not errors, errors
        finally:
            browser.close()
