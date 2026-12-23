"""1.20.1: no page without signing in, rules that hold whatever is put above them, limits of the panel's service, workflows."""
import re
import subprocess
import types
from pathlib import Path

import pytest

from test_controller import ctl, base_config
from test_v1200 import db  # noqa: F401
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_workflows import ui  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
# Everything that answers without a session. A new page that belongs here is added on purpose.
PUBLIC = {'/assets/panel.css', '/assets/md3.css', '/assets/theme-light.css', '/assets/panel.js', '/assets/fonts/{name}', '/health', '/login', '/logout',
          '/lang/{language}', '/theme/{name}', '/login/passkey/options', '/login/passkey',
          '/metrics', '/sub/{interface}/{token}', '/sub/{interface}/{token}/info', '/sub/once/{interface}/{token}'}      # with their own token


def test_nothing_is_done_for_somebody_who_has_not_signed_in(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    calls = []
    def controller(op, data=None):
        calls.append(op)
        return {'ok': True, 'servers': [{'interface': 'awg0', 'running': True}], 'clients': [], 'results': []}
    monkeypatch.setattr(app, 'ctl', controller)
    seen, wrong = 0, []
    for route in app.app.routes:
        if route.path in PUBLIC: continue
        path = route.path.replace('{interface}', 'awg0').replace('{name}', 'alpha').replace('{action}', 'disable')
        path = re.sub(r'\{[^}]*\}', '1', path)
        for method in sorted(getattr(route, 'methods', None) or ()):
            client.cookies.clear()
            calls.clear()
            answer = client.request(method, path, params={'q': 'example.org'}, data={'csrf': ''} if method == 'POST' else None, follow_redirects=False)
            seen += 1
            if answer.status_code == 200 or calls: wrong.append((method, route.path, answer.status_code, list(calls)))
    assert seen > 150 and not wrong


def test_drops_stand_before_the_filter_table():
    cfg = dict(base_config(), host_access='off', private_access='off')
    rules = [r for r in ctl.firewall_rules(cfg, ctl.parse_network(cfg['subnet']), []) if r[0] in ('host_access', 'private_access') and r[1] and r[4].endswith('DROP')]
    mangle = [(chain, rule) for _, _, chain, table, rule in rules if table == 'mangle']
    assert ('INPUT', f'-i {ctl.IFACE} -j DROP') in mangle
    assert len([1 for chain, _ in mangle if chain == 'FORWARD']) == 1+len(ctl.PRIVATE_NETWORKS)
    # Replies to a flow that began elsewhere (a port forwarded to a client) pass.
    assert all('--ctdir ORIGINAL' in rule for chain, rule in mangle if chain == 'FORWARD')
    # The rules of 1.20.0 are taken away.
    lines = ctl.firewall_lines(cfg, ctl.parse_network(cfg['subnet']), [])
    old = f'FORWARD -i {ctl.IFACE} -m conntrack --ctstate DNAT -j DROP'
    assert any('-w -D '+old in x for x in lines) and not any('-I FORWARD 1'+old[7:] in x for x in lines)


@pytest.mark.parametrize('setting,above,want', [('off', '-j ACCEPT', 'differs'), ('off', '', 'off'), ('on', '-j DROP', 'differs'), ('on', '', 'on'),
                                                ('off', '-d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp --dport 80 -j ACCEPT', 'off')])
def test_a_rule_above_the_ones_of_the_clients_is_noticed(db, monkeypatch, setting, above, want):  # noqa: F811
    ctl.put_settings(db, dict(base_config(), client_to_client=setting))
    rules = ctl.firewall_rules(ctl.get_settings(db), ctl.parse_network(base_config()['subnet']), [])
    listing = '-P FORWARD ACCEPT\n' + (f'-A FORWARD {above}\n' if above else '')
    listing += ''.join(f'-A FORWARD {rule}\n' for _, wanted, chain, table, rule in reversed(rules) if wanted and chain == 'FORWARD' and not table)
    def run(args, **kw):
        if args[0] == 'ip': return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        if '-S' in args: return types.SimpleNamespace(returncode=0, stdout=listing, stderr='')
        table = 'mangle' if '-t' in args else ''
        chain, rule = args[args.index('-C')+1], ' '.join(args[args.index('-C')+2:])
        return types.SimpleNamespace(returncode=int(not next(w for _, w, c, t, r in rules if (c, t, r) == (chain, table, rule))), stdout='', stderr='')
    monkeypatch.setattr(ctl.subprocess, 'run', run)
    assert ctl.access_live(db)['switches']['client_to_client'] == want


@pytest.mark.parametrize('version,count', [(252, 1), (255, 6)])
def test_limits_of_the_panel_service(tmp_path, version, count):
    unit = tmp_path / 'panel.service'
    unit.write_text('[Service]\nUser=awgpanel\nPrivateTmp=true\nProtectHome=true\n\n[Install]\nWantedBy=multi-user.target\n')
    fake = tmp_path / 'systemctl'
    fake.write_text(f'#!/bin/sh\necho "systemd {version}"\n')
    fake.chmod(0o755)
    script = f'PATH={tmp_path}:$PATH; source {ROOT}/scripts/os-support.sh; awg31_panel_limits {unit}; awg31_panel_limits {unit}'
    subprocess.run(['bash', '-c', script], check=True, capture_output=True)
    text = unit.read_text()
    added = text.split('ProtectHome=true\n')[1].split('\n\n')[0].splitlines()
    assert len(added) == count == len(set(added)) and 'ProtectControlGroups=true' in added and text.endswith('[Install]\nWantedBy=multi-user.target\n')


def test_workflows_are_pinned_and_narrow():
    for path in (ROOT / '.github/workflows').glob('*.yml'):
        text = path.read_text()
        assert re.search(r'^permissions:\n  contents: read$', text, re.M), path.name
        for action in re.findall(r'uses: (\S+)', text): assert re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', action), (path.name, action)
    release = (ROOT / '.github/workflows/release.yml').read_text()
    assert 'pip install' not in release[release.rindex('\n  release:\n'):]       # nothing foreign beside the right to publish
