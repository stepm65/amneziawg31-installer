"""0.39: Maintenance in seven groups, each with its parts as pills; long pages split into parts.
0.39.1: restore from a list of archives, client import with a drop zone."""
import re

from test_workflows import ui  # noqa: F401  (pytest fixture)
from dates import seen


def groups(page):
    row = page.split('<nav class="maint-tabs"')[1].split('</nav>')[0]
    return re.findall(r'class="maint-nav-link( is-active)?" href="/maintenance\?tab=([a-z-]+)"[^>]*>.*?<span>([^<]+)</span>', row)


def pills(page):
    if '<nav class="maint-subtabs"' not in page:
        return []
    row = page.split('<nav class="maint-subtabs"')[1].split('</nav>')[0]
    return re.findall(r'class="maint-subtab( is-active)?" href="/maintenance\?tab=([a-z-]+)"', row)


def test_seven_groups_each_leading_to_its_first_part(ui):
    app, client, calls = ui
    page = client.get('/maintenance').text
    found = groups(page)
    assert [label for _, _, label in found] == ['Состояние', 'Резервные копии', 'Перенос', 'Маршрутизация', 'Доступ', 'Журналы', 'Обновление']
    assert [key for _, key, _ in found] == ['diagnostics', 'backups', 'profiles', 'templates', 'security', 'audit', 'update']
    assert [bool(a) for a, _, _ in found] == [True] + [False] * 6
    assert [key for _, key in pills(page)] == ['diagnostics', 'metrics']
    assert [key for _, key in pills(client.get('/maintenance?tab=lists').text)] == ['templates', 'service-sets', 'lists']   # 0.40
    # Every part opens, marks its group and itself.
    for group in app.MAINT_GROUPS:
        for key, _ in group[3]:
            shown = client.get(f'/maintenance?tab={key}')
            assert shown.status_code == 200, key
            assert [k for a, k, _ in groups(shown.text) if a] == [group[3][0][0]], key
            listed = [k for _, k in pills(shown.text)]
            assert [k for a, k in pills(shown.text) if a] == ([key] if key in listed else []), key


def test_old_links_still_open(ui):
    app, client, calls = ui
    system = client.get('/maintenance?tab=system').text                                  # 0.38 and older: commands are in Diagnostics now
    assert [k for a, k in pills(system) if a] == ['diagnostics']
    for old in ('backups', 'security', 'telegram', 'logs', 'update', 'audit', 'restore', 'profiles', 'import', 'lists', 'accounts', 'metrics'):
        assert client.get(f'/maintenance?tab={old}').status_code == 200, old
    assert client.get('/maintenance?tab=nothing').status_code == 404


def test_long_pages_are_split_into_parts(ui):
    app, client, calls = ui
    copies = client.get('/maintenance?tab=backups').text
    schedule = client.get('/maintenance?tab=backup-schedule').text
    encryption = client.get('/maintenance?tab=backup-encryption').text
    assert 'awg31-20261112T030000Z' in copies and 'awg31-20261112T030000Z' not in schedule and 'awg31-20261112T030000Z' not in encryption
    assert 'name="retention_days"' in schedule and 'name="retention_days"' not in copies
    assert '<!--part:' not in copies + schedule + encryption
    rollback = client.get('/maintenance?tab=rollback').text
    version = client.get('/maintenance?tab=update').text
    assert 'update-versions' in version and 'update-versions' not in rollback
    signin = client.get('/maintenance?tab=security').text
    sessions = client.get('/maintenance?tab=sessions').text
    assert 'id="panel-sessions"' in sessions and 'id="panel-sessions"' not in signin


def test_pick_part(ui):
    module = ui[0]
    html = 'head<!--part:b-->B1<!--part:a-->A<!--part:b-->B2'
    assert module.pick_part(html, 'a', 'a') == 'headA'                                  # the lead belongs to the first part
    assert module.pick_part(html, 'b', 'a') == 'B1B2'
    assert module.pick_part('only', 'x', 'x') == 'only'                                  # text before the first marker is the first part


def test_telegram_parts_appear_with_the_bot(ui):
    app, client, calls = ui
    original = app.ctl
    configured = {'value': False}

    def fake(op, data=None):
        if op == 'telegram-status':
            return {'configured': configured['value'], 'active': 'inactive', 'enabled': False, 'admins': [], 'viewers': [], 'lang': 'ru',
                    'notify': {}, 'events': {}, 'thresholds': {}, 'digest': 'off', 'requests': {}}
        return original(op, data)
    app.ctl = fake
    without = [k for _, k in pills(client.get('/maintenance?tab=telegram').text)]
    assert 'telegram' in without and not any(k.startswith('telegram-') for k in without)
    configured['value'] = True
    assert {'telegram-requests', 'telegram-broadcast'} <= {k for _, k in pills(client.get('/maintenance?tab=telegram').text)}


def test_a_viewer_sees_only_its_parts(ui):
    from test_v024 import with_users, record, sign_in
    app, client, calls = ui
    with_users(app, olga=record('olga-password-1'))
    viewer, ok = sign_in(app, 'olga', 'olga-password-1')
    assert ok
    page = viewer.get('/maintenance').text
    assert [k for _, k, _ in groups(page)] == ['diagnostics', 'security', 'audit']
    assert [k for _, k in pills(viewer.get('/maintenance?tab=security').text)] == ['security', 'sessions']
    for hidden in ('metrics', 'backups', 'rollback', 'debug', 'telegram'):
        assert viewer.get(f'/maintenance?tab={hidden}').status_code == 403, hidden


def test_restore_is_a_list_with_the_check_beside_it(ui):
    app, client, calls = ui
    page = client.get('/maintenance?tab=restore').text
    form = page.split('data-restore-form')[1].split('</form>')[0]
    assert form.count('type="radio" name="name"') == 2 and form.count(' checked') == 1
    assert 'value="awg31-20261112T030000Z-0123456789.tar.gz"' in form and seen('2026-11-12T03:00') + ' UTC' in form
    assert 'formaction="/maintenance/backup/check" formnovalidate' in form and 'data-confirm-submit=' in form
    assert 'data-restore-word="ВОССТАНОВИТЬ"' in form and '<select' not in form
    done = client.post('/maintenance/backup/check', data={'csrf': re.search(r'name="csrf" value="([^"]+)"', page).group(1),
                                                         'name': 'awg31-20261112T030000Z-0123456789.tar.gz'}, follow_redirects=False)
    assert done.status_code == 303 and done.headers['location'] == '/maintenance?tab=restore&checked=awg31-20261112T030000Z-0123456789.tar.gz'
    checked = client.get(done.headers['location']).text
    assert 'Целостность архива подтверждена' in checked and 'restore-tag is-good' in checked
    assert re.search(r'value="awg31-20261112T030000Z-0123456789\.tar\.gz" checked', checked)
    # A name not in the list marks nothing.
    assert 'is-good' not in client.get('/maintenance?tab=restore&checked=awg31-x').text


def test_restore_without_archives_points_to_copies(ui):
    app, client, calls = ui
    original = app.ctl
    app.ctl = lambda op, data=None: {'backups': []} if op == 'backup-list' else original(op, data)
    page = client.get('/maintenance?tab=restore').text
    assert 'restore-empty' in page and 'href="/maintenance?tab=backups"' in page and 'data-restore-form' not in page


def test_import_has_a_drop_zone_and_sources_as_cards(ui):
    app, client, calls = ui
    page = client.get('/maintenance?tab=import').text
    zone = page.split('data-file-drop')[1].split('</label>')[0]
    assert 'type="file" name="files" multiple required data-file-input' in zone and 'Перетащите файлы сюда' in zone
    assert page.count('<li><strong>') >= 4 and '<code>/etc/<wbr>x-ui/<wbr>x-ui.db</code>' in page
    assert 'name="interface"' in page.split('class="import-target"')[1].split('</div>')[0]

