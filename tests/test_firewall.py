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
    wanted = fw.desired(VPN, '8443', ACL, True, False)
    fw.apply(tool, baseline, wanted)
    current = fw.read_chain(tool)[1]
    assert [r for r in current if not fw.owned(r)] == baseline
    assert sum(map(fw.owned, current)) == 2 and current[-2:] == baseline[-2:]
    assert fw.plan(current, wanted) == []
    fw.apply(tool, current, fw.desired([('awg0','ens3','35477','35477')], '', [], False, False))
    updated = fw.read_chain(tool)[1]
    assert [fw.option(r, '--dport') for r in updated if fw.owned(r)] == ['35477']
    fw.apply(tool, updated, [])
    assert fw.read_chain(tool) == ('DROP',baseline)


if __name__ == '__main__':
    isolated(sys.argv[1], sys.argv[2])
