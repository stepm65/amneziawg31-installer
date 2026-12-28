"""1.17: the settings of a server in parts, a review before saving, no needless restarts, the history, three minutes to confirm."""
import json
import re
import time
from contextlib import closing

import pytest

from test_controller import base_config, ctl
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_workflows import token, ui  # noqa: F401


@pytest.fixture()
def server(diagnostic_db, monkeypatch, tmp_path):
    con = diagnostic_db
    con.execute("""INSERT INTO clients(name,ip,public_key,private_key,psk,created_at,sub_hash)
                   VALUES ('router','10.77.10.3','xyz','test','test','2026','x')""")
    ctl.put_settings(con, {**ctl.fresh_obfuscation(), 'mode': 'full', 'uplink': 'eth0', 'dns': '1.1.1.1', 'endpoint': '203.0.113.10'})
    con.commit()
    monkeypatch.setattr(ctl, 'CONF', tmp_path/'awg0.conf')
    monkeypatch.setattr(ctl, 'SETTINGS_BACKUPS', tmp_path/'backups')
    monkeypatch.setenv('AWG31_ACTOR', 'olga')
    applied = []

    def apply(cfg, con, **kw):
        ctl.CONF.write_text(ctl.server_config(cfg, ctl.peer_rows(con)))
        applied.append(kw)
    monkeypatch.setattr(ctl, 'apply', apply)
    cfg = ctl.get_settings(con)
    ctl.CONF.write_text(ctl.server_config(cfg, ctl.peer_rows(con)))

    def call(**request):
        monkeypatch.setattr(ctl, 'read_json', lambda: request)
        return ctl.settings_update(con)
    return con, call, applied


def test_a_preview_changes_nothing_and_tells_everything(server):
    con, call, applied = server
    before = '\n'.join(con.iterdump())
    plan = call(action='preview', port='40112', dns='1.1.1.1, 8.8.8.8')
    assert '\n'.join(con.iterdump()) == before and not applied and not ctl.SETTINGS_BACKUPS.exists()
    assert {c['key'] for c in plan['changes']} == {'port', 'dns'} and plan['restart'] and plan['preview']
    assert (plan['manual'], plan['auto'], plan['total']) == (['alpha'], ['router'], 2)
    assert next(c for c in plan['changes'] if c['key'] == 'port')['new'] == '40112'
    assert call(action='preview')['changes'] == [] and not call(action='preview')['restart']
    with pytest.raises(ValueError): call(action='preview', port='99999')


@pytest.mark.parametrize('change,restart', [
    (dict(dns='9.9.9.9'), False), (dict(endpoint='203.0.113.77'), False), (dict(client_subnet='on'), False),
    (dict(endpoint_domain='vpn.example.org'), False), (dict(ipv6_block='on'), False),
    (dict(port='40112'), True), (dict(mtu='1300'), True), (dict(Jc='9'), True), (dict(host_access='off'), True),
    (dict(client_to_client='off'), True), (dict(mss_clamp='on'), True), (dict(private_access='off'), True)])
def test_only_what_the_server_file_holds_restarts_the_server(server, monkeypatch, change, restart):
    con, call, applied = server
    monkeypatch.setattr(ctl, 'domain_check', lambda *a: '')
    done = call(**change)
    assert done['restarted'] is restart and bool(applied) is restart
    key, value = next(iter(change.items()))
    assert ctl.settings_values(ctl.get_settings(con))[key] == value
    # The names the panel gives without a restart are the same ones.
    source = (ctl_root()/'src/webparts/settings.py').read_text()
    listed = re.search(r"CONF_CLIENT_ONLY = \((.*?)\)", source)[1]
    assert (f"'{key}'" in listed) is not restart


def test_an_old_server_file_is_renewed(server):
    con, call, applied = server
    ctl.CONF.write_text('# written by an earlier version\n')
    plan = call(action='preview')
    assert plan['restart'] and plan['changes'] == []
    assert call()['restarted'] and applied and call(action='log')['log'] == []


def test_a_change_made_meanwhile_stops_the_review(server):
    con, call, applied = server
    seen = call(action='preview', port='40112')['token']
    call(dns='9.9.9.9')
    with pytest.raises(ValueError, match='изменились'): call(port='40112', token=seen)
    assert call(port='40112', token=call(action='preview')['token'])['restarted']


def test_history_and_restore(server):
    con, call, applied = server
    call(port='40112', source='copy')
    call(dns='9.9.9.9', HeaderProtectionKey='A'*43+'=', source='nonsense')
    second, first = call(action='log')['log']
    assert (first['source'], first['actor'], second['source'], first['configs']) == ('copy', 'olga', 'panel', 2)
    assert [c['key'] for c in first['changes']] == ['port'] and 'before' not in first
    assert {c['key'] for c in second['changes']} == {'dns', 'HeaderProtectionKey'}
    entry = call(action='log', id=first['id'])['log'][0]
    assert entry['before']['port'] == str(base_config()['port'])
    assert 'private_key' not in json.dumps(call(action='log')) and set(entry['before']) == set(ctl.SETTING_KEYS)
    call(**entry['before'], source='restore')
    assert ctl.settings_values(ctl.get_settings(con)) == entry['before']
    for bad in (99, '1', True, -1):
        with pytest.raises(ValueError): call(action='log', id=bad)
    for i in range(205): ctl.settings_record(con, 'panel', {'port': i}, {'port': i+1}, 0)
    assert con.execute('SELECT COUNT(*) FROM settings_log').fetchone()[0] == 200


def test_a_rotation_is_in_the_history_without_the_key(server, monkeypatch):
    con, call, applied = server
    monkeypatch.setattr(ctl, 'pick_port', lambda old: 41000)
    monkeypatch.setattr(ctl, 'keygen', lambda: 'NEW-PRIVATE')
    monkeypatch.setattr(ctl, 'pubkey', lambda key: 'NEWPUBLICKEY')
    ctl.rotate(con, ['port', 'key'], reason='schedule')
    entry = call(action='log')['log'][0]
    assert entry['source'] == 'schedule' and [c['key'] for c in entry['changes']] == ['port', 'server_key']
    assert 'NEW-PRIVATE' not in '\n'.join(str(tuple(r)) for r in con.execute('SELECT * FROM settings_log'))
    assert entry['configs'] == 2
    # Restoring it brings the port back, never a key.
    assert 'server_key' not in call(action='log', id=entry['id'])['log'][0]['before']


def test_a_scheduled_rotation_runs_while_clients_are_connected(server, monkeypatch):
    import signal
    con, call, applied = server
    con.execute("UPDATE clients SET enabled=1")
    ctl.put_settings(con, {'rotate_days': '1', 'rotate_parts': 'port', 'rotate_since': '2020-01-01T00:00:00+00:00'}); con.commit()
    now = int(time.time())
    monkeypatch.setattr(ctl, 'live_stats', lambda: {'abc': {'endpoint': '192.0.2.1:1', 'handshake': now, 'received': 500, 'sent': 900}})
    monkeypatch.setattr(ctl, 'pick_port', lambda old: 41000)
    monkeypatch.setattr(ctl.subprocess, 'run', lambda a, *x, **k: ctl.subprocess.CompletedProcess(a, 0, '', ''))
    monkeypatch.setattr(ctl, 'share_guard', lambda *a: [])
    signal.signal(signal.SIGALRM, lambda *a: pytest.fail('the copy of the database waits for its own transaction'))
    signal.alarm(20)
    try: result = ctl.sample_usage(con)
    finally: signal.alarm(0)
    assert result['rotated']['ok'] and ctl.get_settings(con)['port'] == 41000
    assert con.execute("SELECT used_bytes FROM clients WHERE name='alpha'").fetchone()[0] == 1400


# ------------------------------------------------------------------ three minutes
def test_unconfirmed_settings_go_back(server, monkeypatch):
    con, call, applied = server
    port = ctl.get_settings(con)['port']
    monkeypatch.setattr(ctl.subprocess, 'run', lambda a, *x, **k: ctl.subprocess.CompletedProcess(a, 0, '', ''))
    done = call(port='40112', trial=True)
    now = int(time.time())
    assert 170 <= done['trial_until']-now <= 181 and ctl.get_status(con)['settings_trial']['changes'] == ['port']
    for blocked in (lambda: call(dns='9.9.9.9'), lambda: ctl.rotate(con, ['port'])):
        with pytest.raises(ValueError, match='подтвердите'): blocked()
    assert ctl.settings_overdue(con, now+100) is None and ctl.get_settings(con)['port'] == 40112
    back = ctl.settings_overdue(con, now+200)
    assert back == {'ok': True, 'port': port, 'changes': ['port']} and ctl.get_settings(con)['port'] == port
    assert ctl.settings_trial(con) is None and ctl.settings_overdue(con, now+300) is None
    assert [x['source'] for x in call(action='log')['log']] == ['timeout', 'panel']


def test_confirm_and_revert(server):
    con, call, applied = server
    port = ctl.get_settings(con)['port']
    call(port='40112', trial=True)
    number = ctl.settings_trial(con)['id']
    assert call(action='confirm', id=number) == {'ok': True, 'confirmed': True, 'preview': True, 'configs_changed': 2}
    assert ctl.settings_overdue(con, int(time.time())+999) is None and ctl.get_settings(con)['port'] == 40112
    call(port='40113', trial=True)
    for action in ('confirm', 'revert'):                                              # a page left open since the first change
        for wrong in (number, 0, None):
            with pytest.raises(ValueError, match='другому изменению'): call(action=action, id=wrong)
    number = ctl.settings_trial(con)['id']
    assert call(action='revert', id=number)['reverted'] and ctl.get_settings(con)['port'] == 40112 != port
    for action in ('confirm', 'revert', 'other'):
        with pytest.raises(ValueError): call(action=action, id=number)
    call(port='40112', trial=True)                                                    # no change: nothing to confirm
    assert ctl.settings_trial(con) is None


def test_a_failing_way_back_is_tried_five_times(server, monkeypatch):
    con, call, applied = server
    port = ctl.get_settings(con)['port']
    call(port='40112', trial=True)
    monkeypatch.setattr(ctl, 'apply', lambda *a, **k: (_ for _ in ()).throw(RuntimeError('systemctl: no')))
    late = int(time.time())+999
    assert [ctl.settings_overdue(con, late) for _ in range(4)] == [None]*4
    assert ctl.settings_overdue(con, late) == {'ok': False, 'error': 'systemctl: no'}
    # 1.26.2: the change is not forgotten. It waits for a person, and nothing else is changed meanwhile.
    trial = ctl.get_status(con)['settings_trial']
    assert trial['failed'] == late and trial['error'] == 'systemctl: no' and ctl.get_settings(con)['port'] == 40112
    assert ctl.settings_overdue(con, late+600) is None and ctl.settings_trial(con)['tries'] == 5
    with pytest.raises(ValueError, match='не вернулись'): call(dns='9.9.9.9')
    with pytest.raises(RuntimeError): call(action='revert', id=trial['id'])                 # it fails again: still on record
    con.rollback()
    assert ctl.settings_trial(con)['failed']
    monkeypatch.setattr(ctl, 'apply', lambda *a, **k: None)
    assert call(action='revert', id=trial['id'])['reverted'] and ctl.settings_trial(con) is None and ctl.get_settings(con)['port'] == port


def test_the_answer_is_too_late(server, monkeypatch):
    con, call, applied = server
    call(port='40112', trial=True)
    number, now = ctl.settings_trial(con)['id'], time.time()
    monkeypatch.setattr(ctl._time, 'time', lambda: now+200)
    with pytest.raises(ValueError, match='вышло'): call(action='confirm', id=number)
    assert ctl.settings_trial(con) and ctl.settings_overdue(con, int(now+200))['ok']
    # After a failed way back the new settings can be kept, however late it is.
    call(port='40113', trial=True)
    trial = dict(ctl.settings_trial(con), failed=1, error='x')
    con.execute("UPDATE maintenance SET value=? WHERE key='settings_trial'", (json.dumps(trial),))
    monkeypatch.setattr(ctl._time, 'time', lambda: now+9999)
    assert call(action='confirm', id=trial['id'])['confirmed'] and ctl.settings_trial(con) is None


def test_the_sampler_reports_it(monkeypatch):
    text = (ctl_root()/'src/awg31mgr').read_text()
    assert "'server_settings_reverted' if reverted.get('ok')" in text and "item.get('reverted')" in text
    from test_v018 import mgr_module
    mgr = mgr_module()
    admin = mgr.load_source('awg31admin', ctl_root()/'src/awg31admin.py')
    assert {'server_settings_trial', 'server_settings_reverted', 'server_settings_revert_failed'} <= admin.VALID_AUDIT
    called = []
    monkeypatch.setattr(mgr, 'Path', lambda *a: called.append(a))
    mgr.sync_firewall('settings', {'preview': True})
    assert not called


# ------------------------------------------------------------------ the pages
class Panel:
    """The controller behind the pages: the real settings code on a real database, two servers."""
    def __init__(self, app, con, monkeypatch):
        self.sent, self.con, former = [], con, app.ctl

        def fake(op, data=None):
            data = dict(data or {})
            iface = data.pop('interface', 'awg0')
            if op == 'servers':
                return {'servers': [{'interface': i, 'subnet': '10.77.10.0/24', 'port': 51820, 'clients': 2, 'running': True} for i in ('awg0', 'awg1')]}
            if op == 'list':
                with closing(ctl.get_conn()) as db: return dict(ctl.get_status(db, True), interface=iface)
            if op == 'settings':
                self.sent.append((iface, data))
                monkeypatch.setattr(ctl, 'read_json', lambda: data)
                try:
                    with closing(ctl.get_conn()) as db: return ctl.settings_update(db)
                except ValueError as exc: raise RuntimeError(str(exc)) from exc
            if op == 'audit': self.sent.append(('audit', data)); return {}
            return former(op, data)
        monkeypatch.setattr(app, 'ctl', fake)

    def events(self): return [d['event'] for i, d in self.sent if i == 'audit']


@pytest.fixture()
def panel(server, ui, monkeypatch):
    app, client, _ = ui
    con = server[0]
    monkeypatch.setattr(ctl.subprocess, 'run', lambda a, *x, **k: ctl.subprocess.CompletedProcess(a, 0, '', ''))
    return app, client, con, Panel(app, con, monkeypatch)


def hidden(html):
    form = html[html.index('name="reviewed"')-4000 if html.index('name="reviewed"') > 4000 else 0:]
    form = form[form.rindex('<form', 0, form.index('name="reviewed"')):]
    import html as escape
    return {k: escape.unescape(v) for k, v in re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', form[:form.index('</form>')])}


def test_every_part_has_its_own_page(panel):
    app, client, con, back = panel
    fields = {'connect': 'name="endpoint"', 'access': 'name="client_to_client"', 'obf': 'name="Jmin"', 'rotate': 'value="rotate"',
              'guard': '/watch"', 'new': '', 'history': app.tr('ru', 'set_no_history')}
    for part, mark in fields.items():
        text = client.get('/servers/awg0/settings', params={'part': part}).text
        assert mark in text and 'aria-current=page>' in text and '{' not in re.sub(r'<[^>]*>', '', text.split('<main', 1)[1]), part
        for other, sign in fields.items():
            if part in ('connect', 'access', 'obf') and other in ('connect', 'access', 'obf') and other != part: assert sign not in text
    assert client.get('/servers/awg0/settings?part=nothing').status_code == 404
    assert client.get('/servers/awg0/settings?part=history&id=x').status_code == 400


def test_review_then_save_then_confirm(panel):
    app, client, con, back = panel
    page = client.get('/servers/awg0/settings')
    data = {'csrf': token(page), 'part': 'connect', 'endpoint': '203.0.113.10', 'endpoint_domain': '', 'use_domain': 'off',
            'port': '40112', 'dns': '9.9.9.9', 'mtu': '1280'}
    review = client.post('/servers/awg0/settings/review', data=data)
    assert '40112' in review.text and 'alpha' in review.text and app.tr('ru', 'set_apply_restart') in review.text
    assert ctl.get_settings(con)['port'] != 40112                                       # only looked at
    # Back keeps what was typed.
    again = client.post('/servers/awg0/settings/review', data={**hidden(review.text), 'back': '1'})
    assert 'name="port" value="40112"' in again.text and ctl.get_settings(con)['port'] != 40112
    done = client.post('/servers/awg0/settings', data={**hidden(review.text), 'trial': '1'})
    assert ctl.get_settings(con)['port'] == 40112 and app.tr('ru', 'settings_saved') in done.text
    assert 'conf-trial' in done.text and back.events() == ['server_settings_trial']
    for path in ('/', '/servers/awg0/clients', '/maintenance'): assert 'conf-trial' in client.get(path).text, path
    number = str(ctl.settings_trial(con)['id'])
    assert f'name="id" value="{number}"' in done.text
    late = client.post('/servers/awg0/settings/confirm', data={'csrf': token(done), 'id': '999'})
    assert 'другому изменению' in late.text and ctl.settings_trial(con)                       # an old page settles nothing
    # A way back that failed is told on every page, without a time limit.
    trial = ctl.settings_trial(con)
    con.execute("UPDATE maintenance SET value=? WHERE key='settings_trial'", (json.dumps(dict(trial, until=1, failed=5, error='x')),)); con.commit()
    client.get('/servers/awg0/clients')
    page = client.get('/maintenance').text
    assert 'не удалось' in page and 'is-error conf-trial' in page and page.count(f'name="id" value="{number}"') == 2
    con.execute("UPDATE maintenance SET value=? WHERE key='settings_trial'", (json.dumps(trial),)); con.commit()
    client.get('/servers/awg0/clients')
    kept = client.post('/servers/awg0/settings/confirm', data={'csrf': token(done), 'id': number})
    assert app.tr('ru', 'set_trial_kept') in kept.text and 'conf-trial' not in kept.text
    assert back.events() == ['server_settings_trial', 'server_settings_changed']
    assert back.sent[-1][1]['target'] == 'awg0: 2 client configurations changed'
    # The review of what is already in use.
    assert app.tr('ru', 'set_nothing') in client.post('/servers/awg0/settings/review', data=data).text
    # Without a restart the page says so.
    light = client.post('/servers/awg0/settings/review', data={**data, 'dns': '8.8.4.4'}).text
    assert app.tr('ru', 'set_apply') in light and app.tr('ru', 'set_apply_restart') not in light
    assert app.tr('ru', 'set_saved_kept') in client.post('/servers/awg0/settings', data=hidden(light)).text


def test_history_page_restores_through_the_review(panel):
    app, client, con, back = panel
    page = client.get('/servers/awg0/settings')
    port = ctl.get_settings(con)['port']
    client.post('/servers/awg0/settings', data={'csrf': token(page), 'port': '40112'})
    text = client.get('/servers/awg0/settings?part=history').text
    number = re.search(r'part=history&amp;id=(\d+)', text)[1]
    assert f'{port} → 40112' in text and 'olga' in text
    assert '40112' in client.get(f'/servers/awg0/settings?part=history&id={number}').text
    review = client.post('/servers/awg0/settings/review', data={'csrf': token(page), 'part': 'history', 'restore': number})
    client.post('/servers/awg0/settings', data=hidden(review.text))
    assert ctl.get_settings(con)['port'] == port
    assert client.get('/servers/awg0/settings?part=history&id=999').status_code == 400


def test_copy_goes_to_the_other_server_without_keys(panel):
    app, client, con, back = panel
    page = client.get('/servers/awg0/settings?part=history')
    review = client.post('/servers/awg0/settings/copy', data={'csrf': token(page), 'target': 'awg1'})
    iface, sent = [x for x in back.sent if x[1].get('action') == 'preview'][-1]
    assert iface == 'awg1' and 'mtu' in sent and not {'port', 'endpoint', 'H1', 'S1', 'HeaderProtectionKey', 'uplink'} & set(sent)
    assert review.status_code == 200
    for bad in ('awg0', '../x', ''):
        assert client.post('/servers/awg0/settings/copy', data={'csrf': token(page), 'target': bad}).status_code == 400


def test_rotation_and_masking_are_reviewed_first(panel):
    app, client, con, back = panel
    page = client.get('/servers/awg0/settings?part=rotate')
    review = client.post('/servers/awg0/settings/review', data={'csrf': token(page), 'kind': 'rotate', 'port': '1', 'key': '1'}).text
    assert 'action="/servers/awg0/rotate"' in review and app.tr('ru', 'set_new_port') in review and 'name="obfuscation"' not in review
    assert client.post('/servers/awg0/settings/review', data={'csrf': token(page), 'kind': 'rotate'}).status_code == 400
    mask = client.post('/servers/awg0/settings/review', data={'csrf': token(page), 'kind': 'mask', 'profile': 'quic', 'use_port': '1', 'clients': '1'}).text
    assert 'action="/servers/awg0/mask"' in mask and '>443<' in mask and 'alpha' in mask
    assert client.post('/servers/awg0/settings/review', data={'csrf': token(page), 'kind': 'mask', 'profile': 'bad'}).status_code == 422
    assert not [x for x in back.sent if x[0] == 'audit']


def ctl_root():
    from pathlib import Path
    return Path(__file__).resolve().parents[1]
