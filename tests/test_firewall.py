"""Use real iptables only in a new network namespace. The host INPUT chain is never modified."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

PATH = Path(__file__).resolve().parents[1] / 'scripts/awg31-firewall.py'
spec = importlib.util.spec_from_file_location('awg31_firewall', PATH)
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)

VPN = [('awg0','ens3','35476','35476')]
ACL = ['192.0.2.9/32','198.51.100.0/24']
BASE = [s.split() for s in (
    '-i ens3 -p udp -m udp --dport 34567 -j ACCEPT',
    '-i lo -j ACCEPT',
    '-s 192.0.2.9/32 -j ACCEPT',
    '-p tcp -m tcp --dport 80 -j ACCEPT',
    '-j LOG', '-j DROP')]


def test_distinguish_backends(monkeypatch):
    monkeypatch.setattr(fw, 'frontend', lambda: '')
    monkeypatch.setattr(fw.shutil, 'which', lambda k: '/bin/'+k if k != 'iptables' else '')
    monkeypatch.setattr(fw, 'read_chain', lambda k: ('ACCEPT', []))
    assert fw.detect()[0] == ''
    assert fw.detect(include_empty=True)[1:] == ('ACCEPT', [])
    for selected in ('iptables-nft','iptables-legacy'):
        monkeypatch.setattr(fw, 'read_chain', lambda k: ('DROP', []) if k == selected else ('ACCEPT', []))
        assert fw.detect()[0] == selected
    monkeypatch.setattr(fw, 'read_chain', lambda k: ('ACCEPT', BASE))
    with pytest.raises(ValueError):
        fw.detect()
    monkeypatch.setattr(fw, 'frontend', lambda: 'ufw')
    assert fw.detect()[0] == 'ufw'


def test_ports_and_scopes():
    wanted = fw.desired(VPN, '8443', ACL, True, False)
    ops = fw.plan(BASE, wanted)
    assert len(ops) == 2 and all(op[:3] == ['-I','INPUT','5'] for op in ops)
    assert fw.option(ops[0], '-s') == ACL[1] and fw.option(ops[0], '--dport') == '8443'
    assert fw.option(ops[1], '-i') == 'ens3' and fw.option(ops[1], '--dport') == '35476'
    assert fw.plan(BASE[:4]+[ops[1][3:],ops[0][3:]]+BASE[4:], wanted) == []
    assert fw.plan(BASE, fw.desired([], '', [], True, False)) == []
    assert fw.option(fw.desired([], '443', ACL, False, True)[0], '-s') == ''
    with pytest.raises(ValueError):
        fw.desired([('awg0','ens3','35476','34567')], '', [], False, False)


def test_nginx_read_only(tmp_path, monkeypatch):
    monkeypatch.setattr(fw, 'SITE', tmp_path/'panel.conf')
    monkeypatch.setattr(fw, 'ACME', tmp_path/'acme.conf')
    assert fw.site() == ('', [], False)
    fw.ACME.write_text('# AWG31 managed: HTTP check')
    assert fw.site() == ('', [], True)
    fw.SITE.write_text('# AWG31 managed virtual host\nserver {\n    listen 8443 ssl;\n'
                       '    allow 127.0.0.1;\n    allow 192.0.2.9;\n    allow 198.51.100.0/24;\n    deny all;\n'
                       '    location /sub/ {\n        allow all;\n        proxy_pass http://127.0.0.1:8080;\n    }\n}')
    assert fw.site() == ('8443', ACL, True)


def test_check_and_consent(tmp_path, monkeypatch):
    from argparse import Namespace
    monkeypatch.setattr(fw, 'STATE', tmp_path/'firewall.json')
    monkeypatch.setattr(fw, 'servers', lambda: VPN)
    monkeypatch.setattr(fw, 'site', lambda: ('8443', ACL, True))
    monkeypatch.setattr(fw, 'detect', lambda saved: ('iptables-nft','DROP',BASE))
    calls = []
    monkeypatch.setattr(fw, 'run', lambda *args, **kw: calls.append(args))
    monkeypatch.setattr(fw, 'apply', lambda tool, rules, wanted: calls.append(wanted))
    fw.main(Namespace(command='check'))
    monkeypatch.setattr(fw, 'confirm', lambda question: False)
    fw.main(Namespace(command='configure'))
    assert not calls and not fw.STATE.exists()
    answers = iter([False, True])
    monkeypatch.setattr(fw, 'confirm', lambda question: next(answers))
    fw.main(Namespace(command='configure'))
    assert calls == [('systemctl', 'enable', fw.UNIT), fw.desired(VPN, '8443', ACL, True, False)]
    fw.main(Namespace(command='sync'))
    assert calls[-1] == calls[1] and len(calls) == 3
    monkeypatch.setattr(fw, 'read_chain', lambda tool: ('DROP', BASE))
    fw.main(Namespace(command='remove'))
    assert not fw.STATE.exists() and calls[-1] == []


def test_report_distinguishes_rules_from_policy_and_restrictions():
    report = fw.input_report('iptables-nft', 'DROP', BASE, 'ens3', '35476', '8443', ACL)
    assert report['udp'] == 'restricted' and report['other'] == ['34567']
    assert report['tail'] == ['LOG', 'DROP'] and report['access'] == ['accept', 'blocked']
    assert fw.input_verdict([], 'ACCEPT', 'udp', '35476') == 'policy'
    assert fw.input_verdict([], 'DROP', 'udp', '35476') == 'missing'
    assert fw.input_verdict([['-j','custom']], 'DROP', 'udp', '35476') == 'unknown'
    allow = BASE[0]
    assert fw.input_verdict([['-j','DROP'], allow], 'ACCEPT', 'udp', '34567', 'ens3') == 'blocked'
    assert fw.input_verdict([allow], 'DROP', 'udp', '34567', 'ens4') == 'missing'
    assert fw.input_verdict([allow], 'DROP', 'udp', '34567', 'ens3') == 'accept'
    assert fw.input_report('ufw', '', [], 'ens3', '35476', '443', ACL)['udp'] == 'unknown'


def test_report_reads_only_selected_server_and_keeps_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr(fw, 'PANEL_UNIT', tmp_path/'panel.service')
    fw.PANEL_UNIT.write_text('ExecStart=/bin/uvicorn web:app --host 127.0.0.1 --port 18080')
    monkeypatch.setattr(fw, 'site', lambda: ('8443', ACL, False))
    monkeypatch.setattr(fw, 'detect', lambda **kw: ('iptables-legacy', 'DROP', BASE))
    called = []

    def fake(*args):
        called.append(args)
        return subprocess.CompletedProcess(args, 0, stdout='34567')

    monkeypatch.setattr(fw, 'run', fake)
    server = {'interface': 'awg1', 'uplink': 'ens3', 'port': 35476, 'running': True}
    report = fw.port_status(server)
    assert report['live'] == '34567' and report['port'] == '35476' and report['local'] == '18080'
    server['running'] = False
    assert fw.port_status(server)['live'] == ''
    assert called == [('awg', 'show', 'awg1', 'listen-port')]


@pytest.mark.parametrize('tool', ['iptables-nft','iptables-legacy'])
def test_real_iptables_in_private_namespace(tool):
    if not hasattr(os, 'geteuid') or os.geteuid() or not shutil.which(tool):
        pytest.skip('root and iptables needed')
    subprocess.run(['unshare','--net',sys.executable,__file__,tool,os.readlink('/proc/self/ns/net')],check=True)


def isolated(tool, original):
    if original == os.readlink('/proc/self/ns/net'):
        raise RuntimeError('Expected an isolated network namespace')
    fw.run(tool,'-P','INPUT','DROP')
    for row in BASE:
        fw.run(tool,'-A','INPUT',*row)
    policy, baseline = fw.read_chain(tool)
    assert policy == 'DROP'
    before = fw.input_report(tool, policy, baseline, 'ens3', '35476', '8443', ACL)
    assert before['udp'] == 'restricted' and before['other'] == ['34567']
    wanted = fw.desired(VPN, '8443', ACL, True, False)
    fw.apply(tool, baseline, wanted)
    current = fw.read_chain(tool)[1]
    after = fw.input_report(tool, policy, current, 'ens3', '35476', '8443', ACL)
    assert after['udp'] == 'accept' and after['access'] == ['accept', 'accept']
    assert [r for r in current if not fw.owned(r)] == baseline
    assert sum(map(fw.owned, current)) == 2 and current[-2:] == baseline[-2:]
    assert fw.plan(current, wanted) == []
    fw.apply(tool, current, fw.desired([('awg0','ens3','35477','35477')], '', [], False, False))
    updated = fw.read_chain(tool)[1]
    assert [fw.option(r, '--dport') for r in updated if fw.owned(r)] == ['35477']
    fw.apply(tool, updated, [])
    assert fw.read_chain(tool) == ('DROP',baseline)
    # Test the web delta and its exact inverse with the real restore binary.
    import tempfile
    from types import SimpleNamespace
    with tempfile.TemporaryDirectory() as td:
        fw.PENDING, fw.STATE = Path(td)/'pending', Path(td)/'state'
        report = dict(before, port='35476', device='ens3', https='8443', nets=ACL, local='8080', live='35476')
        _, new = fw.web_plan({'interface':'awg0'}, {'choice':'both'}, report, {}, baseline)
        index = fw.insertion(baseline)
        fw.transaction(tool, baseline, [['-I','INPUT',str(index+1),*r] for r in reversed(new)])
        assert fw.read_chain(tool)[1] == baseline[:index] + new + baseline[index:]
        fw.rollback({'tool':tool,'rules':new,'id':'test','interface':'awg0','until':0}, 'test',
                    SimpleNamespace(audit=lambda event: None))
        assert fw.read_chain(tool) == ('DROP', baseline)


if __name__ == '__main__':
    isolated(sys.argv[1], sys.argv[2])
