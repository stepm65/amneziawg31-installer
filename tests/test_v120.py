"""1.2: the panel's address list in the web panel (Maintenance -> Access), the current subscription and one-time
links shown again, one-time links for 1-24 hours that open once or any number of times."""
import json
import re
import subprocess
import time
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_telegram_bot import FakeController, bot_module, sudo_list, FakeApi, ADMIN, TOKEN  # noqa: F401
from test_v017 import nginx
from test_workflows import ui, token  # noqa: F401  (pytest fixture)
from websource import whole  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class Mgr:
    """The parts of awg31mgr the address list asks for: the servers and their VPN networks."""
    def interfaces(self): return ['awg0', 'awg1']
    def info(self, iface): return {'subnet': {'awg0': '10.77.10.0/24', 'awg1': '10.77.20.0/24'}[iface]}


@pytest.fixture
def allow(tmp_path, monkeypatch):
    module = SourceFileLoader('admin120', str(ROOT / 'src/awg31admin.py')).load_module()
    site = tmp_path / 'awg31-panel.conf'
    site.write_text(nginx('proxy_render_config vpn.example.test 8443 8080 /c.pem /k.pem ""'))
    fake = tmp_path / 'nginx'
    fake.write_text('#!/bin/sh\necho "$*" >> "$(dirname "$0")/nginx.log"\n[ -f "$(dirname "$0")/nginx-fail" ] && [ "$1" = -t ] && exit 1\nexit 0\n')
    fake.chmod(0o755)
    monkeypatch.setattr(module, 'PANEL_ALLOW_SITE', site)
    monkeypatch.setattr(module, 'PANEL_ALLOW_META', tmp_path / 'panel-allow.json')
    monkeypatch.setattr(module, 'PANEL_ALLOW_PENDING', tmp_path / 'pending.json')
    monkeypatch.setattr(module, 'PANEL_ALLOW_NGINX', str(fake))
    monkeypatch.setattr(module, '_password_ok', lambda auth, password: password == 'right')
    monkeypatch.setattr(module, 'auth_file', lambda: tmp_path / 'auth.json')
    (tmp_path / 'auth.json').write_text('{}')
    events, runs = [], []
    monkeypatch.setattr(module, 'audit', lambda event: events.append(event))
    real_run = subprocess.run

    def run(cmd, **kw):
        if cmd[0] in ('systemd-run', 'systemctl'):
            runs.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, '', '')
        return real_run(cmd, **kw)
    monkeypatch.setattr(module.subprocess, 'run', run)
    return types.SimpleNamespace(m=module, site=site, tmp=tmp_path, events=events, runs=runs, mgr=Mgr())


def allowed(site):
    return re.findall(r'^    allow ([0-9./]+);$', site.read_text(), re.M)


def test_a_list_from_the_panel_waits_for_its_confirmation(allow):
    a = allow
    assert a.m.panel_allow_state(a.mgr) == {'available': True, 'mode': 'all', 'entries': [], 'vpn': False, 'pending': None, 'max': 50,
                                            'vpn_nets': [{'interface': 'awg0', 'net': '10.77.10.0/24'}, {'interface': 'awg1', 'net': '10.77.20.0/24'}]}
    with pytest.raises(ValueError, match='Incorrect password'):
        a.m.panel_allow_set(a.mgr, {'password': 'wrong', 'mode': 'list', 'entries': [{'net': '203.0.113.7'}]})
    data = {'password': 'right', 'mode': 'list', 'vpn': True, 'addr': '203.0.113.7',
            'entries': [{'net': '203.0.113.7/32', 'label': 'дом'}, {'net': '198.51.100.9/24', 'label': 'офис'}, {'net': ' '}]}
    assert a.m.panel_allow_set(a.mgr, data) == {'ok': True, 'mode': 'list', 'pending': True, 'wait': 180}
    assert allowed(a.site) == ['127.0.0.1', '203.0.113.7', '198.51.100.0/24', '10.77.10.0/24', '10.77.20.0/24']
    text = a.site.read_text()
    assert '    deny all;' in text and '        allow all;' in text                      # /sub/ stays open to everyone
    assert text.index('    deny all;') < text.index('    location = /login {')
    state = a.m.panel_allow_state(a.mgr)
    assert state['mode'] == 'list' and state['vpn'] is True and 170 <= state['pending']['left'] <= 180
    assert state['entries'] == [{'net': '203.0.113.7', 'label': 'дом'}, {'net': '198.51.100.0/24', 'label': 'офис'}]
    timer = next(r for r in a.runs if r[0] == 'systemd-run')
    assert '--on-active=180' in timer and timer[-2:] == ['/usr/local/sbin/awg31mgr', 'panel-allow-timeout']
    assert a.events[-1] == {'event': 'panel_allow_changed', 'target': '203.0.113.7, 198.51.100.0/24, VPN (3 min to confirm)'}
    # Confirmed: the timer goes, the list stays.
    assert a.m.panel_allow_confirm(a.mgr) == {'ok': True, 'confirmed': True}
    assert ['systemctl', 'stop', 'awg31-panel-allow-revert.timer'] in a.runs and not (a.tmp / 'pending.json').exists()
    assert a.events[-1]['event'] == 'panel_allow_confirmed' and a.m.panel_allow_state(a.mgr)['pending'] is None
    # "Everyone" cannot shut anybody out: no confirmation.
    assert a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'all'})['pending'] is False
    assert allowed(a.site) == [] and '    deny all;' not in a.site.read_text()


def test_not_confirmed_in_time_the_previous_list_comes_back(allow):
    a = allow
    a.m.panel_allow_console(a.mgr, {'list': '192.0.2.10'})
    a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'list', 'addr': '127.0.0.1', 'entries': [{'net': '198.51.100.5'}]})
    assert allowed(a.site) == ['127.0.0.1', '198.51.100.5']
    # The timer fired early (a clock step): nothing happens yet.
    assert a.m.panel_allow_revert(a.mgr, why='timer') == {'ok': True, 'reverted': False}
    record = json.loads((a.tmp / 'pending.json').read_text())
    record['until'] = int(time.time()) - 1
    (a.tmp / 'pending.json').write_text(json.dumps(record))
    assert a.m.panel_allow_revert(a.mgr, why='timer') == {'ok': True, 'reverted': True}
    assert allowed(a.site) == ['127.0.0.1', '192.0.2.10'] and not (a.tmp / 'pending.json').exists()
    assert a.events[-1] == {'event': 'panel_allow_reverted', 'target': 'not confirmed: 192.0.2.10'}
    # After a reboot the timer is gone: whoever looks next puts an overdue change back.
    a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'list', 'addr': '', 'entries': [{'net': '198.51.100.5'}]})
    record = json.loads((a.tmp / 'pending.json').read_text()); record['until'] = int(time.time()) - 600
    (a.tmp / 'pending.json').write_text(json.dumps(record))
    assert a.m.panel_allow_state(a.mgr)['entries'] == [{'net': '192.0.2.10', 'label': ''}]
    # By hand from the panel.
    a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'list', 'addr': '', 'entries': [{'net': '198.51.100.5'}]})
    assert a.m.panel_allow_revert(a.mgr)['reverted'] and a.events[-1]['target'].startswith('by hand: ')


def test_the_panel_refuses_a_list_without_the_administrators_own_address(allow):
    a = allow
    data = {'password': 'right', 'mode': 'list', 'addr': '203.0.113.7', 'entries': [{'net': '198.51.100.0/24'}]}
    with pytest.raises(ValueError, match='does not include the address you opened the panel from'):
        a.m.panel_allow_set(a.mgr, data)
    assert allowed(a.site) == []                                                     # nothing changed
    assert a.m.panel_allow_set(a.mgr, {**data, 'ack': True})['pending'] is True        # the box was ticked
    a.m.panel_allow_revert(a.mgr)
    # The VPN networks cover a VPN client; a direct (SSH tunnel) visitor is not shut out by Nginx at all.
    assert a.m.panel_allow_set(a.mgr, {**data, 'addr': '10.77.20.5', 'vpn': True})['pending']
    a.m.panel_allow_revert(a.mgr)
    assert a.m.panel_allow_set(a.mgr, {**data, 'addr': '127.0.0.1'})['pending']


@pytest.mark.parametrize('bad, why', [
    ({'entries': [{'net': '2001:db8::1'}]}, 'Not an IPv4'),
    ({'entries': [{'net': '10.0.0.0/8; deny'}]}, 'Not an IPv4'),
    ({'entries': [{'net': '300.1.1.1'}]}, 'Not an IPv4'),
    ({'entries': [{'net': '192.0.2.1', 'label': '<b>'}]}, 'A label'),
    ({'entries': [{'net': f'192.0.2.{n}'} for n in range(51)]}, 'At most 50'),
    ({'entries': []}, 'at least one address'),
])
def test_the_list_is_checked(allow, bad, why):
    with pytest.raises(ValueError, match=why):
        allow.m.panel_allow_set(allow.mgr, {'password': 'right', 'mode': 'list', 'addr': '', **bad})
    assert allowed(allow.site) == []


def test_nginx_refusing_the_list_changes_nothing(allow):
    a = allow
    before = a.site.read_text()
    (a.tmp / 'nginx-fail').write_text('')
    with pytest.raises(RuntimeError, match='Nginx rejected'):
        a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'list', 'addr': '', 'entries': [{'net': '192.0.2.1'}]})
    assert a.site.read_text() == before and not (a.tmp / 'pending.json').exists()
    a.site.unlink()
    assert a.m.panel_allow_state(a.mgr) == {'available': False}
    with pytest.raises(ValueError, match='sudo awg31 nginx'):
        a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'all'})


def test_the_console_changes_the_same_list_and_keeps_the_labels(allow):
    a = allow
    a.m.panel_allow_set(a.mgr, {'password': 'right', 'mode': 'list', 'addr': '', 'vpn': True,
                                'entries': [{'net': '192.0.2.10', 'label': 'дом'}]})
    reply = a.m.panel_allow_console(a.mgr, {'list': '192.0.2.10, 198.51.100.0/24'})
    assert reply == {'ok': True, 'summary': '192.0.2.10, 198.51.100.0/24, VPN', 'entries': ['192.0.2.10', '198.51.100.0/24'], 'vpn': True}
    assert a.m.panel_allow_state(a.mgr)['entries'] == [{'net': '192.0.2.10', 'label': 'дом'}, {'net': '198.51.100.0/24', 'label': ''}]
    assert a.m.panel_allow_state(a.mgr)['pending'] is None                            # the console needs no confirmation
    assert a.events[-1]['target'].endswith('(console)')
    assert a.m.panel_allow_console(a.mgr, {'list': 'all'})['summary'] == 'all' and allowed(a.site) == []
    with pytest.raises(ValueError, match='Not an IPv4'):
        a.m.panel_allow_console(a.mgr, {'list': 'example.com'})
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    part = menu.split('  panel-allow)\n', 1)[1].split('\n    ;;\n', 1)[0]
    assert 'awg31mgr panel-allow-console' in part and 'awg31mgr panel-allow <' in part


def test_who_may_run_the_operations():
    mgr = (ROOT / 'src/awg31mgr').read_text()
    panel = sudo_list('AWG31_SUDO_COMMANDS')
    assert {'panel-allow', 'panel-allow-set', 'panel-allow-confirm', 'panel-allow-revert'} <= set(panel)
    # The timer and the console run as root: the panel cannot skip the password or the confirmation.
    assert 'panel-allow-timeout' not in panel and 'panel-allow-console' not in panel
    assert 'panel-allow' not in sudo_list('AWG31_BOT_SUDO_COMMANDS')
    assert "'panel-allow-timeout'" in mgr and "'panel-allow-console'" in mgr
    assert {'panel_allow_changed', 'panel_allow_reverted', 'panel_allow_confirmed', 'subscription_viewed', 'once_link_viewed'} \
        <= set(SourceFileLoader('admin120v', str(ROOT / 'src/awg31admin.py')).load_module().VALID_AUDIT)


# ------------------------------------------------------------------ web
def allow_ui(ui, tmp_path, state=None):
    app, client, calls = ui
    original = app.ctl
    box = {'state': state or {'available': True, 'mode': 'all', 'entries': [], 'vpn': False, 'pending': None, 'max': 50,
                              'vpn_nets': [{'interface': 'awg0', 'net': '10.77.10.0/24'}]}, 'fail': None}

    def fake(op, data=None):
        if op.startswith('panel-allow'):
            calls.append((op, data))
            if op == 'panel-allow': return box['state']
            if box['fail']: raise RuntimeError(box['fail'])
            return {'ok': True, 'pending': (data or {}).get('mode') == 'list'}
        return original(op, data)
    app.ctl = fake
    return app, client, calls, box


def test_the_access_tab_shows_the_list_and_saves_it(ui, tmp_path):
    app, client, calls, box = allow_ui(ui, tmp_path)
    page = client.get('/maintenance?tab=panel-allow', headers={'X-Real-IP': '203.0.113.7'})
    assert page.status_code == 200 and 'Адреса панели' in page.text and 'href="/maintenance?tab=panel-allow"' in page.text
    assert 'value="all" checked' in page.text and 'data-allow-list hidden' in page.text
    assert 'name="vpn"' in page.text and '10.77.10.0/24 (awg0)' in page.text and 'sudo awg31 panel-allow' in page.text
    assert '/sub/' in page.text and 'name="ack"' not in page.text
    form = {'csrf': token(page), 'mode': 'list', 'net': ['203.0.113.7', '198.51.100.0/24', ''], 'label': ['дом', 'офис', ''],
            'vpn': '1', 'password': 'pw'}
    saved = client.post('/maintenance/panel-allow', data=form, follow_redirects=False)
    assert saved.status_code == 303 and saved.headers['location'] == '/maintenance?tab=panel-allow'
    sent = [d for op, d in calls if op == 'panel-allow-set'][-1]
    assert sent == {'password': 'pw', 'mode': 'list', 'vpn': True, 'ack': False, 'addr': 'testclient',
                    'entries': [{'net': '203.0.113.7', 'label': 'дом'}, {'net': '198.51.100.0/24', 'label': 'офис'}]}
    # Refused: the page comes back with what was typed, the reason and the box.
    box['fail'] = 'The list does not include the address you opened the panel from; tick the box to save it anyway'
    again = client.post('/maintenance/panel-allow', data=form)
    assert again.status_code == 200 and 'В списке нет адреса, с которого вы открыли панель' in again.text
    assert 'name="ack"' in again.text and 'value="198.51.100.0/24"' in again.text and 'value="офис"' in again.text
    box['fail'] = None
    # Waiting for its confirmation: the countdown and both buttons.
    box['state'] = {**box['state'], 'mode': 'list', 'entries': [{'net': '198.51.100.0/24', 'label': 'офис'}], 'pending': {'until': 1, 'left': 150}}
    page = client.get('/maintenance?tab=panel-allow')
    assert 'data-countdown="150"' in page.text and 'action="/maintenance/panel-allow/confirm"' in page.text
    assert 'action="/maintenance/panel-allow/revert"' in page.text and 'value="list" checked' in page.text
    done = client.post('/maintenance/panel-allow/confirm', data={'csrf': token(page)}, follow_redirects=False)
    assert done.status_code == 303 and 'done=confirmed' in done.headers['location'] and ('panel-allow-confirm', {}) in calls
    back = client.post('/maintenance/panel-allow/revert', data={'csrf': token(page)}, follow_redirects=False)
    assert back.status_code == 303 and 'done=reverted' in back.headers['location']
    assert client.post('/maintenance/panel-allow', data={**form, 'csrf': 'bad'}).status_code in (400, 403)
    # Without the installer's Nginx site there is nothing to set.
    box['state'] = {'available': False}
    page = client.get('/maintenance?tab=panel-allow')
    assert 'sudo awg31 nginx' in page.text and 'data-allow-form' not in page.text


def test_viewers_cannot_open_the_address_list_or_the_links(ui):
    web = (ROOT / 'src/web.py').read_text()
    assert "'panel-allow'" not in web.split('VIEWER_TABS = ', 1)[1].split('\n', 1)[0]
    deny = re.compile(re.search(r"VIEWER_GET_DENY = re\.compile\((.*?)\)\n", web, re.S).group(1).replace("r'", '').replace("'\n", '').replace("'", '').replace(' ', ''))
    assert deny.search('/servers/awg0/clients/alpha/subscription/show') and deny.search('/client/alpha/once/show')
    part = (ROOT / 'src/webparts/panel_allow.py').read_text()
    assert part.count('require_admin(request)') == 3


def test_the_bot_tells_the_administrators(tmp_path):
    bot = (ROOT / 'src/awg31bot.py').read_text()
    assert "event in ('panel_allow_changed', 'panel_allow_reverted') and self.on('password')" in bot
    assert "'n_panel_allow_back'" in bot


def test_one_time_link_terms_are_at_most_a_day():
    ctl = whole('ctl')
    assert 'ONCE_HOURS = (1, 2, 4, 8, 12, 24)' in ctl and 'ONCE_HOURS = (1, 2, 4, 8, 12, 24)' in (ROOT / 'src/webparts/once.py').read_text()
    ru = json.loads((ROOT / 'src/locales/ru.json').read_text())
    assert [ru[f'once_h{n}'] for n in (1, 2, 4, 8, 12, 24)][1:] == ['2 часа', '4 часа', '8 часов', '12 часов', '24 часа']
    assert 'once_h72' not in ru and 'once_h168' not in ru
