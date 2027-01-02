"""1.27.1: awg31ctl and awg31admin.py are kept in parts that run in their namespace."""
import ast
import contextlib
import importlib.util
import io
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_v1221 import NAME, archive
from test_workflows import ui  # noqa: F401
from websource import parts, whole

ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = [('ctl', 'awg31ctl', 'ctl', 500), ('admin', 'awg31admin.py', 'admin', 100)]


def load(path, name='program_v1271'):
    loader = SourceFileLoader(name, str(path)); spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec); loader.exec_module(module); return module


@pytest.mark.parametrize('program, file, folder, most', PROGRAMS)
def test_the_core_is_short_and_runs_every_part(program, file, folder, most):
    core = (ROOT / 'src' / file).read_text()
    names = sorted(p.stem for p in (ROOT / 'src' / folder).glob('*.py'))
    assert sorted(parts(program)) == names and len(names) >= 15 and len(core.splitlines()) < most
    for name in names:
        text = (ROOT / 'src' / folder / f'{name}.py').read_text()
        assert len(text.splitlines()) < 900, name                                       # a part that grows is divided again
        assert not re.search(r'^(import|from) ', text, re.M), name                      # imports live in the core
        assert ast.get_docstring(ast.parse(text)) is None, name                         # the docstring of the core stays


def test_a_part_shares_the_namespace_of_the_program():
    ctl, admin = load(ROOT / 'src/awg31ctl'), load(ROOT / 'src/awg31admin.py', 'admin_v1271')
    for module, function, part in ((ctl, 'compute_routes', 'ctl/routing.py'), (ctl, 'monitor_run', 'ctl/checks.py'), (admin, 'create_backup', 'admin/copies.py')):
        code = getattr(module, function)
        assert code.__globals__ is vars(module) and Path(code.__code__.co_filename).as_posix().endswith(part)
    assert ctl.__doc__.startswith('Privileged') and admin.__doc__.startswith('Root-only')


def test_installed_programs_find_their_parts(tmp_path):
    sbin, lib = tmp_path / 'sbin', tmp_path / 'lib'
    sbin.mkdir(); lib.mkdir(); (lib / 'ctl').mkdir(); (lib / 'ctl/former.py').write_text('x = 1')
    for _ in range(2):                                                                  # an update replaces the whole folder
        subprocess.run(['bash', str(ROOT / 'scripts/install-parts.sh'), str(ROOT / 'src')], check=True, env={'PATH': '/usr/sbin:/usr/bin:/bin', 'AWG31_PARTS_ROOT': str(lib)})
    assert sorted(x.name for x in lib.iterdir()) == ['admin', 'awg31nodes.py', 'ctl'] and not (lib / 'ctl/former.py').exists()
    assert sorted(p.stem for p in (lib / 'ctl').glob('*.py')) == sorted(parts('ctl')) and oct((lib / 'ctl/routing.py').stat().st_mode)[-3:] == '644'
    for name in ('awg31ctl', 'awg31admin.py'):
        (sbin / name).write_text((ROOT / 'src' / name).read_text().replace('/usr/local/libexec/awg31', str(lib)))
    said = subprocess.run([sys.executable, str(sbin / 'awg31ctl'), 'nosuch'], input='{}', capture_output=True, text=True, check=False)
    assert said.returncode == 1 and 'error' in json.loads(said.stderr)
    assert callable(load(sbin / 'awg31admin.py', 'admin_installed').create_backup)
    shutil.rmtree(lib)
    assert subprocess.run(['bash', str(ROOT / 'scripts/install-parts.sh'), str(tmp_path)], capture_output=True, check=False, env={'PATH': '/usr/bin:/bin', 'AWG31_PARTS_ROOT': str(lib)}).returncode != 0


def test_installation_and_updates_carry_the_parts():
    for name in ('setup-wizard.sh', 'upgrade-core.sh'):
        text = (ROOT / 'scripts' / name).read_text()
        assert text.index('bash "$DIR/scripts/install-parts.sh" "$DIR/src"') < text.index('install -o root -g root -m 755 "$DIR/src/awg31ctl"')     # before the program that needs them
    assert "DIRS = ('usr/local/libexec/awg31',)" in (ROOT / 'scripts/awg31-snapshot.py').read_text()
    assert 'for name in web ctl admin' in (ROOT / '.github/workflows/test.yml').read_text()
    assert 'def compute_routes' in whole('ctl') and 'SourceFileLoader' not in whole('admin')


# ------------------------------------------------------------------ a backup restored on another server
def backup(folder, monkeypatch, **changes):
    (folder / 'net').mkdir(exist_ok=True); (folder / 'net/ens3').mkdir(exist_ok=True)
    for key, value in (('AWG31_IP_FORWARD', folder / 'ip_forward'), ('AWG31_FORWARD_CONF', folder / 'forward.conf'), ('AWG31_BACKUP_DIR', folder), ('AWG31_CTL', ROOT / 'src/awg31ctl'), ('AWG31_SYS_NET', folder / 'net')): monkeypatch.setenv(key, str(value))
    spec = importlib.util.spec_from_file_location('restore_v1271', ROOT / 'scripts/restore-backup.py')
    restore = importlib.util.module_from_spec(spec); spec.loader.exec_module(restore)
    archive(folder, monkeypatch, **changes)
    return restore, restore.validate(NAME)[1]


class Elsewhere:
    """The manager and the systemd of a freshly installed server with the network card ens3."""

    def __init__(self, restore, monkeypatch, fails=''):
        self.calls, self.fails = [], fails
        monkeypatch.setattr(restore, 'execute', self.execute)

    def execute(self, *args, check=True):
        self.calls.append(args[1:])
        if self.fails and self.fails in args[-1] and 'enable' in args: raise subprocess.CalledProcessError(1, args)
        return subprocess.CompletedProcess(args, 0, '', '')


@pytest.mark.skipif(os.geteuid() != 0, reason='the controller runs as root')
@pytest.mark.parametrize('card, now', [('eth0', 'ens3'), ('ens3', 'ens3')])
def test_the_network_card_of_another_server(tmp_path, monkeypatch, card, now):
    restore, raw = backup(tmp_path, monkeypatch, uplink=card)
    moved, full = restore.settle(raw, ['awg0'], SimpleNamespace(default_uplink=lambda: 'ens3'))
    assert full and moved == ({} if card == now else {'awg0': ['eth0', 'ens3']})
    made = raw['configs/awg0.conf'].decode()
    assert f'-o {now} -j MASQUERADE' in made and (card == now or card not in made)
    (tmp_path / 'after.sqlite3').write_bytes(raw['databases/awg0.sqlite3'])
    with sqlite3.connect(tmp_path / 'after.sqlite3') as con:
        assert con.execute("SELECT value FROM config WHERE key='uplink'").fetchone()[0] == now
        assert con.execute('SELECT count(*) FROM clients').fetchone()[0] == 1


@pytest.mark.skipif(os.geteuid() != 0, reason='the controller runs as root')
def test_without_a_default_route_or_a_full_tunnel_nothing_is_guessed(tmp_path, monkeypatch):
    restore, raw = backup(tmp_path, monkeypatch, uplink='eth0')
    before = dict(raw)
    assert restore.settle(raw, ['awg0'], SimpleNamespace(default_uplink=lambda: '')) == ({}, True) and raw == before
    restore, raw = backup(tmp_path, monkeypatch, uplink='eth0', mode='split')
    assert restore.settle(raw, ['awg0'], SimpleNamespace(default_uplink=lambda: 'ens3')) == ({}, False)


@pytest.mark.skipif(os.geteuid() != 0, reason='the controller runs as root')
@pytest.mark.parametrize('fails', ['', 'awg0'])
def test_a_server_that_was_not_here_starts_and_stays_enabled(tmp_path, monkeypatch, fails):
    restore, raw = backup(tmp_path, monkeypatch, uplink='eth0')
    for name in ('conf', 'base'): (tmp_path / name).mkdir()
    (tmp_path / 'auth.json').write_text('{}')
    monkeypatch.setattr(restore, 'CONF', tmp_path / 'conf'); monkeypatch.setattr(restore, 'BASE', tmp_path / 'base'); monkeypatch.setattr(restore, 'AUTH', tmp_path / 'auth.json')
    host, done = Elsewhere(restore, monkeypatch, fails), []
    manager = SimpleNamespace(default_uplink=lambda: 'ens3', forwarding_on=lambda: done.append('forwarding'), sync_firewall=lambda op, result: done.append(op))
    monkeypatch.setattr(restore, 'installed', lambda: (SimpleNamespace(create_backup=lambda *a, **k: {'name': 'safe'}), manager))
    if fails:
        with pytest.raises(subprocess.CalledProcessError): restore.apply(NAME)
        assert ('disable', 'awg-quick@awg0.service') in host.calls and not list((tmp_path / 'conf').iterdir()) and done == ['forwarding']
        return
    said = io.StringIO()
    with contextlib.redirect_stdout(said): restore.apply(NAME)
    assert json.loads(said.getvalue())['uplinks'] == {'awg0': ['eth0', 'ens3']} and done == ['forwarding', 'settings']
    assert ('enable', '--now', 'awg-quick@awg0.service') in host.calls and '-o ens3' in (tmp_path / 'conf/awg0.conf').read_text()


def test_every_section_of_maintenance_has_its_heading(ui):
    app, client, _ = ui
    original, bot = app.ctl, {'configured': True, 'running': True, 'lang': 'ru', 'admins': [1], 'viewers': [], 'notify': {}}
    app.ctl = lambda op, data=None: bot if op == 'telegram-status' else original(op, data)
    titles = {app.tr('ru', group[1]) for group in app.MAINT_GROUPS}
    for tab in [key for key, _, _ in app.MAINTENANCE_TABS] + ['telegram&sub=notify']:
        head = re.search(r'<h1>(.*?)</h1>', client.get(f'/maintenance?tab={tab}').text)
        assert head and head[1] in titles, (tab, head and head[1])
    app.ctl = original


# ------------------------------------------------------------------ nothing gets past the DNS filter
dns = load(ROOT / 'src/awg31dns.py', 'dns_v1271')
SERVER = {'server_ip': '10.9.0.1', 'dns': ['1.1.1.1'], 'strict': True,
          'clients': [{'ip': '10.9.0.2', 'nets': ['192.168.5.0/24'], 'mode': ''}, {'ip': '10.9.0.4', 'nets': [], 'mode': 'off'}]}


def flow(source, target, port=53, answers=None):
    def side(a, b, p):
        nest = lambda kind, body: struct.pack('=HH', len(body) + 4, kind) + body + b'\0' * (-len(body) % 4)  # noqa: E731
        return nest(0x8001, nest(1, ipaddress.ip_address(a).packed) + nest(2, ipaddress.ip_address(b).packed)) + nest(0x8002, nest(1, b'\x11') + nest(2, b'\x9c\x40') + nest(3, p.to_bytes(2, 'big')))
    return dns.flow_ends(side(source, target, port)), dns.flow_ends(side(answers or target, source, 40000))


def test_dns_conversations_of_the_former_way_are_forgotten():
    wanted = [('10.9.0.1', [ipaddress.ip_network(x) for x in ('10.9.0.2/32', '192.168.5.0/24')])]
    old = lambda turned, *a, **k: dns.stale_flow(wanted, turned, *flow(*a, **k))  # noqa: E731
    assert flow('10.9.0.2', '1.1.1.1', 853)[0] == (17, ipaddress.ip_address('10.9.0.2'), ipaddress.ip_address('1.1.1.1'), 853)
    assert old(True, '10.9.0.2', '1.1.1.1') and old(True, '192.168.5.7', '9.9.9.9', 853)            # a device behind a client too
    assert not old(True, '10.9.0.2', '1.1.1.1', answers='10.9.0.1')                                  # comes to us already
    assert not old(True, '10.9.0.2', '1.1.1.1', 443) and not old(True, '10.9.0.9', '1.1.1.1')        # not DNS; not a protected client
    assert not old(True, '10.9.0.2', '192.168.1.5')                                                  # the DNS server of a site is left alone
    assert old(False, '10.9.0.2', '1.1.1.1', answers='10.9.0.1') and not old(False, '10.9.0.2', '1.1.1.1') and not old(False, '10.9.0.2', '10.9.0.1')
    assert dns.flow_ends(b'') is None and dns.attributes(b'\0\0\0\0') == {}


def test_strict_mode_stops_what_was_not_turned(monkeypatch):
    sent, seen = [], []
    monkeypatch.setattr(dns, 'tables', lambda *a, **k: subprocess.CompletedProcess(a, 1, '', ''))
    monkeypatch.setattr(dns.subprocess, 'run', lambda args, **k: (sent.append(k['input']), subprocess.CompletedProcess(args, 0, '', ''))[1])
    monkeypatch.setattr(dns, 'forget', lambda servers, turned: seen.append((list(servers), turned))); monkeypatch.setattr(dns.shutil, 'which', lambda name: None)
    dns.redirect_on({'awg0': SERVER}, 5335)
    assert [x.split('\n')[0] for x in sent] == ['*mangle', '*filter', '*nat'] and seen == [(['awg0'], True)]
    rules = sent[1]
    assert ':AWG31-DNS-awg0-TLS - [0:0]' in rules and '-A AWG31-DNS-awg0-TLS -j REJECT --reject-with icmp-port-unreachable' in rules and '-A AWG31-DNS-awg0-TLS -s 10.9.0.4/32 -j RETURN' in rules
    for proto in ('tcp', 'udp'):
        for port in (53, 853): assert f'-I FORWARD 1 -i awg0 -p {proto} -m {proto} --dport {port} {dns.MARK} -j AWG31-DNS-awg0-TLS' in rules
    sent.clear(); dns.redirect_on({'awg0': {**SERVER, 'strict': False}}, 5335)
    assert 'FORWARD' not in ''.join(sent)                                                            # the usual mode stops nothing
    monkeypatch.setattr(dns.subprocess, 'run', lambda args, **k: subprocess.CompletedProcess(args, 2, '', 'line 3 failed'))
    with pytest.raises(RuntimeError, match='line 3 failed'): dns.redirect_on({'awg0': SERVER}, 5335)


def test_rules_of_strict_mode_under_others_are_put_on_top_again(monkeypatch):
    ours = {w: ''.join(f'-A {w} -i awg0 -p udp --comment awg31-dns -j X\n' for _ in range(4)) for w in ('INPUT', 'PREROUTING', 'FORWARD')}
    monkeypatch.setattr(dns, 'tables', lambda *a, **k: subprocess.CompletedProcess(a, 0, ours[a[-1]], ''))
    monkeypatch.setattr(dns, 'strict_servers', lambda: {'awg0', 'awg5'})
    assert dns.redirected(['awg0'])
    ours['FORWARD'] = '-A FORWARD -i awg0 -s 10.9.0.0/24 -j ACCEPT\n' + ours['FORWARD']
    assert not dns.redirected({'awg0'})
    monkeypatch.setattr(dns, 'strict_servers', set)
    assert dns.redirected({'awg0'})


def test_strict_mode_does_not_hide_the_way_between_clients():
    ctl = load(ROOT / 'src/awg31ctl')
    text = '-P FORWARD DROP\n-N AWG31-DNS-awg0-TLS\n' + ''.join(
        f'-A FORWARD -i awg0 -p {p} -m {p} --dport {port} -m comment --comment awg31-dns -j AWG31-DNS-awg0-TLS\n' for p in ('udp', 'tcp') for port in (53, 853))
    text += ''.join(f'-A AWG31-DNS-awg0-TLS -d {net} -j RETURN\n' for net in dns.PRIVATE) + '-A AWG31-DNS-awg0-TLS -j REJECT --reject-with icmp-port-unreachable\n-A FORWARD -i awg0 -o awg0 -j ACCEPT\n'
    assert ctl.forward_decision(text, '10.9.0.2', '10.9.0.3') == 'accept'
