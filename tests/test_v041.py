"""0.41: the mode of a server is chosen from two explained cards, can be changed later together with the uplink,
a missing uplink is refused, and diagnostics show the uplink and NAT of the full tunnel."""
import subprocess
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_v015 import ctl, db  # noqa: F401  (pytest fixture)
from test_workflows import ui  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
REAL_APPLY = ctl.apply


def test_a_new_mode_stops_with_the_old_file_first(db, monkeypatch, tmp_path):
    con, call, _ = db
    ctl.CONF.write_text('[Interface]\nPostDown = iptables -w -t nat -D POSTROUTING -s 10.77.10.0/24 -o ens33 -j MASQUERADE || true\n')
    steps = []
    monkeypatch.setattr(ctl, 'run', lambda *a, **k: steps.append((' '.join(a), ctl.CONF.read_text())) or '')
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], 0, '', ''))
    cfg = {**ctl.get_settings(con), 'mode': 'split'}
    REAL_APPLY(cfg, con, restart=True, reroute=True)
    assert [s for s, _ in steps] == ['systemctl stop awg-quick@awg0', 'systemctl start awg-quick@awg0']
    assert 'ens33 -j MASQUERADE' in steps[0][1]                                     # stopped while the old file was there
    assert 'MASQUERADE' not in steps[1][1]                                          # started with the new one


def test_settings_change_the_mode_and_say_clients_need_new_files(db, monkeypatch, tmp_path):
    con, call, applied = db
    monkeypatch.setattr(ctl, 'SETTINGS_BACKUPS', tmp_path / 'settings-backups')
    seen = {}
    monkeypatch.setattr(ctl, 'apply', lambda cfg, c, **k: seen.update(k))
    keep = {'endpoint': '10.10.20.29', 'port': 45678, 'mtu': 1380, 'dns': '1.1.1.1'}
    result = call(ctl.settings_update, {**keep, 'mode': 'split'})
    assert result['rerouted'] is True and seen['reroute'] is True and result['reimport_clients'] is True
    assert ctl.get_settings(con)['mode'] == 'split'
    seen.clear()
    again = call(ctl.settings_update, {**keep, 'mode': 'split'})
    assert again['rerouted'] is False and not seen.get('reroute')
    with pytest.raises(ValueError):
        call(ctl.settings_update, {**keep, 'mode': 'full', 'uplink': 'bad name!'})


def manager(tmp_path, monkeypatch):
    mgr = SourceFileLoader('awg31mgr_v041', str(ROOT / 'src/awg31mgr')).load_module()
    net = tmp_path / 'net'
    for name in ('lo', 'ens3', 'docker0', 'awg0'): (net / name).mkdir(parents=True)
    monkeypatch.setenv('AWG31_SYS_NET', str(net))
    return mgr


def test_an_uplink_that_is_not_there_is_refused(tmp_path, monkeypatch):
    mgr = manager(tmp_path, monkeypatch)
    mgr.uplink_check('ens3')
    with pytest.raises(ValueError, match='ens33 не найден на сервере; есть: docker0, ens3'):
        mgr.uplink_check('ens33')
    with pytest.raises(ValueError):
        mgr.uplink_check('../etc')
    monkeypatch.setattr(mgr.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], 0, 'default via 10.0.0.1 dev ens3 onlink\n', ''))
    assert mgr.default_uplink() == 'ens3'


def test_diagnostics_check_the_uplink_and_nat(tmp_path, monkeypatch):
    from test_password_guards import load_admin
    admin = load_admin('admin_v041')
    net = tmp_path / 'net'
    (net / 'ens3').mkdir(parents=True)
    monkeypatch.setenv('AWG31_SYS_NET', str(net))
    info = {'mode': 'full', 'uplink': 'ens3', 'subnet': '10.77.20.0/24'}
    fake = types.SimpleNamespace(info=lambda iface: dict(info), default_uplink=lambda: 'ens3')
    calls = []
    monkeypatch.setattr(admin.subprocess, 'run', lambda args, **k: calls.append(args) or subprocess.CompletedProcess(args, 0, '', ''))
    checks = admin.route_checks(fake, 'awg1')
    assert checks['mode']['output'] == 'full' and checks['uplink']['ok'] and checks['nat']['ok']
    assert calls[-1][-8:] == ['-C', 'POSTROUTING', '-s', '10.77.20.0/24', '-o', 'ens3', '-j', 'MASQUERADE']
    monkeypatch.setattr(admin.subprocess, 'run', lambda args, **k: subprocess.CompletedProcess(args, 1, '', 'Bad rule'))
    info['uplink'] = 'ens33'
    wrong = admin.route_checks(fake, 'awg1')
    assert wrong['uplink']['ok'] is False and 'interface not found' in wrong['uplink']['output'] and 'nat' not in wrong
    info.update(uplink='ens3')
    assert admin.route_checks(fake, 'awg1')['nat']['ok'] is False
    info['mode'] = 'split'
    assert admin.route_checks(fake, 'awg1') == {'mode': {'ok': True, 'output': 'split'}}


def test_the_create_dialog_and_the_settings_explain_the_modes(ui):
    app, client, calls = ui
    servers = client.get('/servers').text
    dialog = servers.split('id="create-server-modal"')[1].split('</dialog>')[0]
    assert dialog.count('class="mode-card"') == 2 and 'value="full" checked' in dialog and '<select name="mode">' not in dialog
    assert 'VPN: весь интернет через сервер' in dialog and 'интернет клиентов идёт напрямую' in dialog
    settings = client.get('/servers/awg0/settings?part=access').text
    box = settings.split('id="server-mode"')[1].split('</section>')[0]
    assert 'name="uplink"' in box and box.count('name="mode"') == 2 and 'выдать заново' in box
    token = __import__('re').search(r'name="csrf" value="([^"]+)"', settings).group(1)
    client.post('/settings', data={'csrf': token, 'endpoint': '203.0.113.10', 'port': '51820', 'mtu': '1280', 'dns': '1.1.1.1',
                                   'mode': 'split', 'uplink': 'ens3'})
    sent = [d for op, d in calls if op == 'settings'][-1]
    assert sent['mode'] == 'split' and sent['uplink'] == 'ens3'


def test_a_split_server_says_so(ui):
    app, client, calls = ui
    original = app.ctl
    def fake(op, data=None):
        result = original(op, data)
        if op == 'list' and isinstance(result, dict): result = {**result, 'mode': 'split'}
        return result
    app.ctl = fake
    overview = client.get('/servers/awg0').text
    assert 'mode-notice' in overview and 'href="/servers/awg0/settings?part=access"' in overview
    assert 'mode-notice' in client.get('/servers/awg0/settings?part=access').text
