"""Native firewall integration through the panel's root helper."""
from argparse import Namespace
from types import SimpleNamespace

import pytest

from test_firewall import fw, ACL
from test_firewall_web import host  # noqa: F401


def mock_native(host, monkeypatch, kind):
    monkeypatch.setattr(fw, 'detect', lambda *a, **k: (kind, '', []))
    monkeypatch.setattr(fw, 'frontend', lambda: kind)
    other = fw.run
    host.links = 'ens3'
    host.extra = ''
    host.temporary = '35476/udp'
    host.layers = [[], []]
    host.writes = []

    def result(text='', code=0):
        return SimpleNamespace(stdout=text, returncode=code)

    def run(*cmd, **kw):
        if cmd[0] == 'ufw':
            rules = host.layers[0]
            if cmd[1] == 'status':
                return result('Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n'
                              '34567/udp on ens3   ALLOW IN    Anywhere\n'
                              '8443/tcp on ens3    ALLOW IN    192.0.2.9\n'
                              '35476/udp (v6)      ALLOW IN    Anywhere (v6)\n' + host.extra + '\n'.join(rules))
            host.writes.append(cmd)
            assert cmd[cmd.index('allow'):][:4] == ('allow','in','on','ens3')
            assert cmd[-6:-3] == ('to', fw.native.ANY, 'port')
            line = f'{cmd[-3]}/{cmd[-9]} on ens3    ALLOW IN    {cmd[-7]}   # {cmd[-1]}'
            (rules.remove if cmd[1] == 'delete' else rules.append)(line)
            return result()
        if cmd[0] != 'firewall-cmd':
            return other(*cmd, **kw)
        permanent = '--permanent' in cmd
        rules = host.layers[permanent]
        action, _, rule = cmd[-1].partition('=')
        if action == '--get-active-zones':
            return result('public\n  interfaces: ens3\n')
        if action == '--get-zone-of-interface':
            return result('public\n')
        if action == '--info-service':
            return result('ssh\n  ports: 22/tcp\n  protocols:\n  destination:\n')
        assert '--zone=public' in cmd
        if action == '--list-all':
            ports = '' if permanent else host.temporary
            return result(f'public (active)\n  target: default\n  interfaces: {host.links}\n'
                          f'  services: ssh\n  ports: 34567/udp {ports}\n  rich rules:\n'
                          '    rule family="ipv4" source address="192.0.2.9" port port="8443" protocol="tcp" accept\n'
                          + host.extra + '\n'.join(rules))
        if action == '--query-rich-rule':
            return result('yes' if rule in rules else 'no', int(rule not in rules))
        assert action in ('--remove-rich-rule', '--add-rich-rule')
        host.writes.append(cmd)
        if host.fail == 'save' and permanent and action == '--add-rich-rule' and rules:
            raise RuntimeError('save failed')
        (rules.remove if action == '--remove-rich-rule' else rules.append)(rule)
        return result()

    monkeypatch.setattr(fw, 'run', run)


@pytest.mark.parametrize('kind', fw.native.TOOLS)
def test_native_preview_confirm_sync_remove(host, monkeypatch, kind):
    mock_native(host, monkeypatch, kind)
    plan = host.call('firewall-preview', choice='both')
    assert [r['source'] for r in plan['changes']] == [fw.native.ANY, ACL[1]]
    assert not host.writes
    host.nets.append('192.0.2.33/32')
    with pytest.raises(ValueError):
        host.call('firewall-apply', choice='both', digest=plan['digest'])
    host.nets.pop()
    trial = host.start()
    assert len(host.layers[0]) == (2 if kind == 'ufw' else 1)
    assert not host.layers[1] and fw.trial_path().exists()
    host.call('firewall-confirm', id=trial['id'])
    assert not fw.trial_path().exists()
    if kind == 'firewalld':
        assert len(host.layers[1]) == 2
        host.temporary = ''
        host.layers[0] = host.layers[1].copy()
    host.nets = ACL[:1]
    host.vpns = [('awg0','ens3','35477','35477')]
    fw.main(Namespace(command='sync'))
    assert len(host.layers[0]) == 1 and '35477' in host.layers[0][0]
    fw.main(Namespace(command='remove'))
    assert host.layers == [[], []]
    assert not fw.STATE.exists()


@pytest.mark.parametrize('kind', fw.native.TOOLS)
def test_native_rollback(host, monkeypatch, kind):
    mock_native(host, monkeypatch, kind)
    for reason in ('manual', 'sync', 'timeout', 'changed'):
        trial = host.start()
        if reason == 'manual':
            host.call('firewall-revert', id=trial['id'])
        elif reason == 'changed':
            host.nets = []
            with pytest.raises(ValueError):
                host.call('firewall-confirm', id=trial['id'])
        else:
            fw.main(Namespace(command=reason, trial=trial['id']))
        assert host.layers == [[], []] and not fw.trial_path().exists()
    assert all('34567' not in str(c) and '192.0.2.9' not in str(c) for c in host.writes)
    if kind == 'firewalld':
        assert all('35476' not in str(c) for c in host.writes)


def test_partial_permanent_failure(host, monkeypatch):
    mock_native(host, monkeypatch, 'firewalld')
    host.fail = 'save'
    with pytest.raises(RuntimeError):
        host.call('firewall-confirm', id=host.start()['id'])
    assert host.layers == [[], []] and not fw.STATE.exists()


@pytest.mark.parametrize('kind', fw.native.TOOLS)
def test_legacy_rotation(host, monkeypatch, kind):
    mock_native(host, monkeypatch, kind)
    host.temporary = ''
    args = Namespace(command='follow-port', interface='awg0', previous='30001', udp='35476')
    fw.main(args)
    assert not host.writes
    args.previous = '34567'
    fw.main(args)
    assert '35476' in host.layers[0][0]
    assert all('34567' not in str(c) for c in host.writes)


def test_reject_ambiguous_policy(host, monkeypatch):
    mock_native(host, monkeypatch, 'firewalld')
    host.links = 'ens3 ens4'
    assert host.call('port-status')['shared']
    with pytest.raises(ValueError):
        host.start()
    assert not host.writes
    mock_native(host, monkeypatch, 'ufw')
    for line in ('35476/udp  DENY IN  Anywhere', 'MyProfile  ALLOW IN  Anywhere'):
        host.extra = line + '\n'
        with pytest.raises(ValueError):
            host.start()
    assert not host.writes
