"""1.1: AmneziaWG module 3.1.20261113-02 and `awg31 module-update` (checks, a build while the VPN runs,
a swap of a few seconds, a rollback), the module card in Maintenance -> Update and in Diagnostics."""
import json
import subprocess
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_workflows import ui  # noqa: F401  (pytest fixture)
from websource import web_source

ROOT = Path(__file__).resolve().parents[1]
UPDATE = (ROOT / 'scripts/module-update.sh').read_text()


def preflight(tmp_path, *interfaces):
    for n, text in enumerate(interfaces):
        (tmp_path / f'awg{n}.conf').write_text(text)
    return subprocess.run(['python3', ROOT / 'scripts/module-preflight.py', tmp_path], capture_output=True, text=True)


def test_configurations_the_panel_writes_fit_the_new_module(tmp_path):
    reply = preflight(tmp_path, '[Interface]\nPrivateKey = x\nI1 = <b 0xc2000000011122><r 1000><rc 20><t>\nI2 = <rd 40>\n'
                                '[Peer]\nI1 = <r -5>\n')                          # a peer section is not the interface
    assert reply.returncode == 0, reply.stderr


@pytest.mark.parametrize('line, why', [
    ('I1 = <r -5>', '<r -5>'),
    ('I3 = <b 0x01><rc -1>', '<rc -1>'),
    ('I2 = ' + '<r 30000>' * 3, '90000 bytes > 65535'),
])
def test_a_configuration_the_new_module_would_reject_stops_the_update(tmp_path, line, why):
    reply = preflight(tmp_path, '[Interface]\nPrivateKey = x\n', f'[Interface]\n{line}\n')
    assert reply.returncode == 1 and 'awg1.conf' in reply.stderr and why in reply.stderr


def test_the_update_builds_before_it_swaps_and_can_go_back():
    order = [UPDATE.index(step) for step in (
        'module-preflight.py',                               # 1. checks: nothing changes yet
        'make -C "/lib/modules/$running/build" M="$work/m/src"',   # 2. a trial build while the VPN runs
        'cp -p -- "$old_ko" "$keep/"',                       #    the old module is kept as a file
        'dkms add -m amneziawg -v 1.0.0',                    #    the new one goes into DKMS
        'for unit in "${units[@]}"; do systemctl stop "$unit"; done',   # 3. the swap
        '! rmmod amneziawg',            # rmmod: the helpers it uses stay loaded for a rollback
        'start_units\nsleep 2')]
    assert order == sorted(order)
    rollback = UPDATE.split('roll_back(){', 1)[1].split('\n}\n', 1)[0]
    assert 'modprobe -a $old_deps' in rollback and 'insmod "$old_ko_copy"' in rollback and 'start_units' in rollback and 'restore_dkms_source' in rollback
    assert UPDATE.count('roll_back\n') == 2                   # the module did not load; the interfaces did not come up
    # A failed DKMS install comes before the swap: the old source goes back, the VPN was never stopped.
    dkms_fail = UPDATE.split('if ! { make -C "$work/m/src" dkms-install', 1)[1].split('\nfi\n', 1)[0]
    assert 'restore_dkms_source' in dkms_fail and 'systemctl stop' not in dkms_fail
    assert 'mkdir "$LOCK"' in UPDATE and 'kill -0 "$other"' in UPDATE and 'systemctl is-active --quiet awg31-update' in UPDATE
    assert '[[ -t 0 ]] || die' in UPDATE                      # without --yes it asks, and needs a terminal for that


def test_check_mode_reports_without_root():
    reply = subprocess.run(['bash', ROOT / 'scripts/module-update.sh', '--check'], capture_output=True, text=True)
    assert 'pinned=3.1.20261113-02' in reply.stdout
    assert reply.returncode in (0, 10)


def test_the_installer_never_swaps_a_loaded_module_and_points_to_module_update():
    prepare = (ROOT / 'scripts/prepare-awg31.sh').read_text()
    assert '[[ "$kernel" == "$running" && -n "$current_module" && "$current_module" != "$EXPECTED_VERSION" ]]' in prepare
    assert 'sudo awg31 module-update' in prepare
    installer = (ROOT / 'install.sh').read_text()
    assert 'bash "$PROJECT/scripts/module-update.sh" --check' in installer and 'module_state" == 10' in installer
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert 'module-update) shift || true; exec bash /usr/local/libexec/awg31/scripts/module-update.sh "$@"' in menu
    for script in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh'):
        text = (ROOT / script).read_text()
        assert '"$DIR/scripts/module-update.sh" "$DIR/scripts/kmod-source.sh" /usr/local/libexec/awg31/scripts/' in text
        assert '"$DIR/scripts/module-pins.sh" /usr/local/libexec/awg31/scripts/module-pins.sh' in text
        assert '"$DIR/scripts/kmod-compat.py" "$DIR/scripts/module-preflight.py" /usr/local/libexec/awg31/scripts/' in text


@pytest.fixture
def admin(tmp_path, monkeypatch):
    module = SourceFileLoader('admin110', str(ROOT / 'src/awg31admin.py')).load_module()
    script = tmp_path / 'module-update.sh'
    script.write_text('#!/bin/bash\n')
    (tmp_path / 'module-pins.sh').write_text('KERNEL_COMMIT=x\nEXPECTED_VERSION=3.1.20261113-02\n')
    loaded = tmp_path / 'version'
    loaded.write_text('3.1.20260812\n')
    monkeypatch.setattr(module, 'MODULE_SCRIPT', script)
    monkeypatch.setattr(module, 'MODULE_LOADED', loaded)
    monkeypatch.setattr(module, 'MODULE_STATE', tmp_path / 'state.json')
    return module, loaded


def test_module_status_and_the_diagnostics_row(admin, monkeypatch):
    module, loaded = admin
    monkeypatch.setattr(module, '_module_running', lambda: False)
    status = module.module_status()
    assert status['loaded'] == '3.1.20260812' and status['pinned'] == '3.1.20261113-02' and status['due'] is True
    assert module.module_check({'ok': True, 'output': '3.1.20260812'}) == {'ok': True, 'output': '3.1.20260812', 'pinned': '3.1.20261113-02'}
    loaded.write_text('3.1.20261113-02\n')
    assert module.module_status()['due'] is False
    assert module.module_check({'ok': True, 'output': '3.1.20261113-02'}) == {'ok': True, 'output': '3.1.20261113-02'}


def test_module_update_start_checks_the_password_and_starts_one_unit(admin, monkeypatch):
    module, loaded = admin
    calls = []
    monkeypatch.setattr(module, '_password_ok', lambda auth, password: password == 'right')
    monkeypatch.setattr(module, 'auth_file', lambda: Path(module.MODULE_STATE).with_name('auth.json'))
    Path(module.MODULE_STATE).with_name('auth.json').write_text('{}')
    monkeypatch.setattr(module, '_module_running', lambda: False)
    monkeypatch.setattr(module, '_update_running', lambda: False)
    monkeypatch.setattr(module, 'audit', lambda event: calls.append(('audit', event)))
    monkeypatch.setattr(module.subprocess, 'run', lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, '', ''))
    with pytest.raises(ValueError, match='Incorrect password'):
        module.module_update_start({'password': 'wrong'})
    assert module.module_update_start({'password': 'right', 'lang': 'ru'}) == {'ok': True, 'from': '3.1.20260812', 'to': '3.1.20261113-02'}
    run = next(c for c in calls if isinstance(c, list))
    assert run[:5] == ['systemd-run', '--quiet', '--collect', '--unit', 'awg31-module-update']
    assert '--setenv=AWG31_LANG=ru' in run and run[-2:] == [str(module.MODULE_SCRIPT), '--yes']
    assert ('audit', {'event': 'module_update_started', 'target': '3.1.20260812 → 3.1.20261113-02'}) in calls
    loaded.write_text('3.1.20261113-02\n')
    with pytest.raises(ValueError, match='already loaded'):
        module.module_update_start({'password': 'right'})


def test_the_panel_card_route_and_diagnostics(ui):
    app, client, calls = ui
    state = {'available': True, 'loaded': '3.1.20260812', 'pinned': '3.1.20261113-02', 'due': True, 'running': False, 'state': {}, 'log': ''}
    real = app.ctl

    def ctl(op, data=None):
        if op == 'module-status': return state
        if op == 'module-update-start': calls.append((op, data)); return {'ok': True}
        return real(op, data)
    app.ctl = ctl
    page = client.get('/maintenance?tab=update').text
    assert 'id="module-update"' in page and 'Доступен модуль 3.1.20261113-02' in page and 'action="/maintenance/module-update"' in page
    token = client.cookies.get('awg31_csrf') or ''
    import re
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    reply = client.post('/maintenance/module-update', data={'csrf': token, 'password': 'pw'}, follow_redirects=False)
    assert reply.status_code == 303 and ('module-update-start', {'password': 'pw', 'lang': 'ru'}) in calls
    state.update(running=True, log='[AWG31 module] building')
    page = client.get('/maintenance?tab=update').text
    assert 'data-module-wait' in page and 'action="/maintenance/module-update"' not in page
    assert client.get('/api/module-status').json()['running'] is True
    state.update(running=False, due=False, loaded='3.1.20261113-02', state={'state': 'done'})
    assert 'Модуль обновлён: загружен 3.1.20261113-02' in client.get('/maintenance?tab=update').text
    row = app.diagnostic_card('ru', 'loaded_module', {'ok': True, 'output': '3.1.20260812', 'pinned': '3.1.20261113-02'})
    assert 'diag-warn' in row and 'доступен 3.1.20261113-02' in row and 'is-warn' in row


def test_ops_are_allowed_for_the_panel_only():
    sudoers = (ROOT / 'scripts/sudoers.sh').read_text()
    panel_ops = sudoers.split('AWG31_SUDO_COMMANDS', 1)[1].split('\n\n', 1)[0]
    assert 'module-status module-update-start' in panel_ops
    bot = sudoers.split('AWG31_BOT_SUDO_COMMANDS', 1)[1].split('\n\n', 1)[0] if 'AWG31_BOT_SUDO_COMMANDS' in sudoers else ''
    assert 'module-update-start' not in bot
    assert "require_admin(request)" in web_source().split("async def module_update_route", 1)[1].split('\n\n', 1)[0]
    assert '[data-module-wait]' in (ROOT / 'src/panel.js').read_text()
    assert json.loads((ROOT / 'src/locales/en.json').read_text())['module_button'] == 'Update the module'
