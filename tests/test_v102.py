"""1.0.2: a server without UEFI has no Secure Boot, and the diagnostics no longer count that as a problem."""
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_workflows import ui  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
admin = SourceFileLoader('admin102', str(ROOT / 'src/awg31admin.py')).load_module()


@pytest.mark.parametrize('reply, loaded, ok, state', [
    ({'ok': False, 'output': 'EFI variables are not supported on this system'}, True, True, 'none'),
    ({'ok': False, 'output': '[Errno 2] No such file or directory: mokutil'}, True, True, 'none'),
    ({'ok': True, 'output': 'SecureBoot disabled\nPlatform is in Setup Mode'}, True, True, 'disabled'),
    ({'ok': True, 'output': 'SecureBoot enabled'}, True, True, 'enabled'),
    ({'ok': True, 'output': 'SecureBoot enabled'}, False, False, 'enabled'),    # on, and the module is out
])
def test_secure_boot_is_a_problem_only_when_it_keeps_the_module_out(reply, loaded, ok, state):
    result = admin.secure_boot_state(reply, loaded)
    assert result['ok'] is ok and result['state'] == state


def test_the_diagnostics_card_says_it_plainly(ui):
    app, client, calls = ui
    none = app.diagnostic_card('ru', 'secure_boot', {'ok': True, 'output': 'EFI variables are not supported', 'state': 'none'})
    assert 'Нет (загрузка без UEFI)' in none and 'diag-ok' in none
    blocked = app.diagnostic_card('en', 'secure_boot', {'ok': False, 'output': 'SecureBoot enabled', 'state': 'enabled'})
    assert 'enrol the MOK key' in blocked and 'diag-bad' in blocked
    old = app.diagnostic_card('en', 'secure_boot', {'ok': True, 'output': 'SecureBoot disabled'})   # an older controller
    assert 'SecureBoot disabled' in old
