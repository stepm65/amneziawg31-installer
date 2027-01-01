"""1.28: is everything as it was before the update?"""
import copy
import importlib.util
import json
import re
import shutil
import sqlite3
import time
from pathlib import Path

import pytest
from test_telegram_bot import ADMIN, TOKEN, FakeApi, FakeController, bot_module
from test_workflows import token, ui  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]


def load(monkeypatch, root):
    monkeypatch.setenv('AWG31_HEALTH_ROOT', str(root))
    spec = importlib.util.spec_from_file_location('update_health', ROOT / 'scripts/update-health.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


WAS = {'version': '1.27.2', 'servers': {'awg0': dict(running=True, peers=['a', 'b'], online=2, database=True, clients={'a': 'phone', 'b': 'laptop'}, port='51820'),
                                        'awg1': dict(running=False, peers=[], online=0, database=True, clients={}, port='51821')},
       'rules': ['filter: FORWARD -i awg0 -j ACCEPT', 'nat: POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE'], 'routes': ['10.8.0.0/24 dev awg0', 'rule from all lookup main'],
       'forwarding': '1', 'uplink': 'eth0', 'dns': 'run', 'panel': {'local': True, 'https': True}, 'services': {'awg31-panel.service': True, 'awg31-bot.service': False}, 'at': 1}


def levels(module, now, files=()): return {x['key']: x['level'] for x in module.compare(WAS, now, list(files))}


def test_what_worked_has_to_work_and_what_did_not_is_not_blamed(monkeypatch, tmp_path):
    module = load(monkeypatch, tmp_path)
    good = dict(vpn='ok', clients='ok', routes='ok', rules='ok', dns='ok', panel='ok', services='ok', files='ok')
    first = levels(module, copy.deepcopy(WAS))
    assert first == {**good, 'vpn': 'same', 'services': 'same'}                       # awg1 and the bot were off before
    def after(change):
        now = copy.deepcopy(WAS); change(now); return {k for k, v in levels(module, now).items() if v == 'bad'}
    assert after(lambda s: s['servers']['awg0'].update(running=False)) == {'vpn'}
    assert after(lambda s: s['servers']['awg0'].update(clients={'a': 'phone'})) == {'clients'}
    assert after(lambda s: s['servers']['awg0'].update(database=False, clients={})) == {'clients'}
    assert after(lambda s: s['servers']['awg0'].update(peers=[])) == {'clients'} and after(lambda s: s['servers']['awg0'].update(peers=['a'])) == set()
    assert after(lambda s: s.update(forwarding='0')) == {'routes'} and after(lambda s: s.update(uplink='ens3')) == {'routes'} and after(lambda s: s['routes'].pop(0)) == {'routes'}
    assert after(lambda s: s['rules'].pop()) == {'rules'} and after(lambda s: s['rules'].append('filter: new')) == set()
    assert after(lambda s: s.update(dns='error')) == {'dns'} and after(lambda s: s['panel'].update(https=False)) == {'panel'}
    assert after(lambda s: s['services'].update({'awg31-panel.service': False})) == {'services'}
    assert levels(module, copy.deepcopy(WAS), ['opt/awg31-panel/web.py'])['files'] == 'bad'
    off = copy.deepcopy(WAS); off['dns'] = ''
    assert {x['key']: x['level'] for x in module.compare({**WAS, 'dns': ''}, off, [])}['dns'] == 'off'
    item = next(x for x in module.compare(WAS, {**copy.deepcopy(WAS), 'rules': []}, []) if x['key'] == 'rules')
    assert item['names'] == WAS['rules'] and item['count'] == 2


def test_a_whole_run_and_a_second_look(monkeypatch, tmp_path, capsys):
    root = tmp_path / 'root'
    module = load(monkeypatch, root)
    # The installed program, as the release has it.
    module.UNITS.mkdir(parents=True); (module.UNITS / 'awg31-bot.service').write_text('fitted'); (module.UNITS / 'awg31-dns.service').write_text('old')
    assert module.UNITS / 'awg31-dns.service' in (pairs := module.installed_from(ROOT)) and module.UNITS / 'awg31-bot.service' not in pairs
    for target, source in pairs.items():
        target.parent.mkdir(parents=True, exist_ok=True); shutil.copy(source, target)
    (root / 'usr/local/libexec/awg31/scripts').mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / 'scripts/doctor.sh', root / 'usr/local/libexec/awg31/scripts/doctor.sh')
    now = copy.deepcopy(WAS); del now['servers']['awg1'], now['services']['awg31-bot.service']
    monkeypatch.setattr(module, 'state', lambda: {**copy.deepcopy(now), 'at': int(time.time()), 'version': module.version()})
    monkeypatch.setattr(module.time, 'sleep', lambda s: None)
    with pytest.raises(SystemExit): module.again()
    with pytest.raises(SystemExit): module.after(ROOT)
    module.before()
    assert (module.HOME / 'before.json').stat().st_mode & 0o777 == 0o600
    result = module.after(ROOT, patience=0)
    assert result['level'] == 'ok' and {x['level'] for x in result['items']} == {'ok'} and result['to'] == (ROOT / 'VERSION').read_text().strip()
    names = module.read_json(module.HOME / 'files.json')
    assert {'opt/awg31-panel/web.py', 'opt/awg31-panel/webparts/home.py', 'usr/local/libexec/awg31/ctl/routing.py', 'usr/local/sbin/awg31mgr', 'usr/local/bin/awg31',
            'usr/local/libexec/awg31/scripts/doctor.sh'} <= set(names) and not any('.venv' in x for x in names)
    # Something is missing: named, and seen again as soon as it is back. What was in order is not asked about later.
    lost = now['rules'].pop(); (root / 'opt/awg31-panel/web.py').write_text('changed')
    result = module.after(ROOT, patience=0); module.report(result)
    assert {x['key'] for x in result['items'] if x['level'] == 'bad'} == {'rules', 'files'}
    assert 'LOOK AT THIS' in (said := capsys.readouterr().out) and 'MASQUERADE' in said and 'opt/awg31-panel/web.py' in said and 'sudo awg31 rollback' in said
    now['servers']['awg0']['clients'].pop('a'); now['rules'].append(lost)
    result = module.again()
    assert {x['key'] for x in result['items'] if x['level'] == 'bad'} == {'files'} and result['again']
    shutil.copy(ROOT / 'src/web.py', root / 'opt/awg31-panel/web.py')
    assert module.again()['level'] == 'ok'
    # A rollback is compared with the files of its snapshot.
    module.before()
    assert module.after(archive={'opt/awg31-panel/web.py': module.digest(ROOT / 'src/web.py')}, action='rollback', patience=0)['action'] == 'rollback'


def test_the_state_is_read_from_the_server(monkeypatch, tmp_path):
    module = load(monkeypatch, tmp_path)
    (tmp_path / 'etc/amnezia/amneziawg').mkdir(parents=True); (tmp_path / 'var/lib/awg31-panel').mkdir(parents=True); (tmp_path / 'etc/nginx/conf.d').mkdir(parents=True)
    (tmp_path / 'etc/amnezia/amneziawg/awg0.conf').write_text('x')
    (tmp_path / 'etc/nginx/conf.d/awg31-panel.conf').write_text('server {\n    listen 8443 ssl;\n    server_name vpn.example.org;\n}\n')
    with sqlite3.connect(tmp_path / 'var/lib/awg31-panel/state.sqlite3') as con:
        con.execute('CREATE TABLE clients (name TEXT, public_key TEXT)'); con.execute("INSERT INTO clients VALUES ('phone','KEY')")
        con.execute('CREATE TABLE config (key TEXT, value TEXT)'); con.executemany('INSERT INTO config VALUES (?,?)', [('port', '51820'), ('subnet', '10.8.0.0/24')])
    (tmp_path / 'var/lib/awg31-panel/dns.json').write_text(json.dumps({'servers': {'awg0': {'on': True}}}))
    asked = []
    def run(*args, timeout=15):
        text = ' '.join(args); asked.append(text)
        if text == 'awg show awg0 peers': return 0, 'KEY\n'
        if 'latest-handshakes' in text: return 0, f'KEY\t{int(time.time()) - 20}\nOLD\t0\n'
        if text == 'iptables-save':
            return 0, ('*nat\n:POSTROUTING ACCEPT [1:2]\n-A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE\n-A PREROUTING -i awg0 -p udp -m comment --comment awg31-dns -j AWG31-DNS-awg0\nCOMMIT\n'
                       '*filter\n-A FORWARD -i awg0 -j ACCEPT\n-A INPUT -p udp -m udp --dport 51820 -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 518201 -j ACCEPT\n-A DOCKER -j DROP\nCOMMIT\n')
        if text.startswith('ip -4 route show table all'): return 0, 'default via 1.2.3.4 dev eth0\n10.8.0.0/24 dev awg0  scope link\n'
        if text == 'ip -4 rule': return 0, '0:\tfrom all lookup local\n'
        if text == 'ip -4 route show default': return 0, 'default via 1.2.3.4 dev eth0 proto dhcp\n'
        if text.startswith('systemctl cat'): return 0, 'ExecStart=x --port 18080\n'
        if args[0] == 'curl': return 0, '200'
        return int('bot' in text), ''
    monkeypatch.setattr(module, 'run', run)
    state = module.state()
    assert state['servers']['awg0'] == dict(running=True, peers=['KEY'], online=1, database=True, clients={'KEY': 'phone'}, port='51820', subnet='10.8.0.0/24')
    assert state['rules'] == ['filter: FORWARD -i awg0 -j ACCEPT', 'filter: INPUT -p udp -m udp --dport 51820 -j ACCEPT',
                              'nat: POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE']                 # names the subnet only
    assert state['routes'] == ['10.8.0.0/24 dev awg0 scope link', 'rule from all lookup local'] and state['uplink'] == 'eth0' and state['dns'] == 'stopped'
    assert state['panel'] == {'local': True, 'https': True} and any('--resolve vpn.example.org:8443:127.0.0.1' in x for x in asked) and 'awg31-bot.service' not in state['services']


def result(bad=()):
    items = [dict(key=k, level='bad' if k in bad else 'ok', total=4) for k in ('vpn', 'clients', 'routes', 'rules', 'dns', 'panel', 'services', 'files')]
    items[1].update(online=11, online_before=12)
    for x in items:
        if x['level'] == 'bad': x.update(names=['nat: <POSTROUTING>'], count=9)
    return {'at': 1_798_000_000, 'from': '1.27.2', 'to': '1.28.0', 'action': 'update', 'level': 'bad' if bad else 'ok', 'items': items}


def test_the_panel_shows_the_result(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    old, asked, found = app.ctl, [], {}
    def ctl(op, data=None):
        if op == 'update-status': return {'state': {}, 'running': False, 'version': '1.28.0', 'available': True, 'snapshots': [], 'log': '', 'health': found.get('now') or {}}
        if op == 'update-recheck': asked.append(op); return {'ok': True}
        if op == 'guard-status': return {'update_bad': 2, 'cert': {'kind': 'none'}, 'dns': {'on': []}, 'backup': {}}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', ctl); client.cookies.set('awg31_lang', 'en')
    assert 'id="update-health"' not in client.get('/maintenance?tab=update').text
    found['now'] = result()
    page = client.get('/maintenance?tab=update').text
    assert 'Everything in place' in page and 'connected now: 11, before the update: 12' in page and '/maintenance/update/recheck' not in page
    assert page.index('update-versions') < page.index('id="update-health"')
    found['now'] = result(('rules', 'dns'))
    page = client.get('/maintenance?tab=update').text
    assert 'Remarks: 2' in page and 'nat: &lt;POSTROUTING&gt;' in page and 'and 8 more' in page and page.index('id="update-health"') < page.index('update-versions') and 'tab=rollback' in page
    sent = client.post('/maintenance/update/recheck', data={'csrf': token(client.get('/maintenance?tab=update'))}, follow_redirects=False)
    assert sent.status_code == 303 and asked == ['update-recheck'] and client.post('/maintenance/update/recheck', data={'csrf': 'x'}).status_code == 403
    app._guard['data'] = None
    home = client.get('/').text
    assert 'Not everything is as before the update' in home and 'data-level="crit"' in home and 'tab=update#update-health' in home


def test_the_bot_sends_one_message_for_a_good_update_and_a_warning_for_a_bad_one(tmp_path):
    text = (ROOT / 'src/awg31bot.py').read_text()
    assert text.count("'n_checked':") == text.count("'n_checked_bad':") == 2
    api, controller = FakeApi(), FakeController()
    bot = bot_module.Bot({'token': TOKEN, 'admins': {ADMIN}, 'lang': 'en', 'api_base': 'https://api.telegram.org'}, api=api, controller=controller, state_path=tmp_path / 's.json', clock=lambda: 1_780_000_000.0)
    bot.check_audit()
    def say(*events):
        before, n = len(api.texts()), len(controller.audit)
        controller.audit.extend({'timestamp': f'2026-11-21T10:00:{n + i:02}+00:00', 'event': e, 'target': t} for i, (e, t) in enumerate(events)); bot.check_audit()
        return api.texts()[before:]
    way = '1.27.2 → 1.28.0'
    good = say(('update_checked', way), ('panel_updated', way))
    assert len(good) == 1 and 'updated: 1.27.2 → 1.28.0. Checked: everything is as before' in good[0]
    bad = say(('update_checked_bad', way + ': rules, dns'), ('panel_updated', way))
    assert len(bad) == 2 and 'not everything is as it was: firewall and NAT, DNS filter.' in bad[0] and 'Checked' not in bad[1]
    assert 'Checked' not in say(('panel_updated', way))[0]


def test_updates_and_rollbacks_make_the_check():
    core, snapshot = (ROOT / 'scripts/upgrade-core.sh').read_text(), (ROOT / 'scripts/awg31-snapshot.py').read_text()
    assert core.index('update-health.py" before') < core.index('install-parts.sh') < core.index('systemctl restart awg31-network.service') < core.index('update-health.py after --source "$DIR"')
    assert snapshot.index('health_check() if undo') < snapshot.index('replace_program(members, staging)') and 'compare_after(health, wanted)' in snapshot
    assert 'update-health.py' in (ROOT / 'scripts/setup-wizard.sh').read_text() and 'update-check)' in (ROOT / 'scripts/awg31-menu').read_text()
    assert re.search(r"'update_checked', 'update_checked_bad'", (ROOT / 'src/awg31admin.py').read_text()) and 'update-recheck' in (ROOT / 'scripts/sudoers.sh').read_text()
