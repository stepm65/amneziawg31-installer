"""Panel -> manager firewall transactions, with an in-memory INPUT chain."""
from argparse import Namespace
import json
import re
from types import SimpleNamespace
import pytest

from test_firewall import fw, ACL, BASE, VPN
from test_workflows import token, ui  # noqa: F401


@pytest.fixture
def host(tmp_path, monkeypatch):
    for name in ('STATE', 'PENDING', 'LOCK', 'PANEL_UNIT'):
        monkeypatch.setattr(fw, name, tmp_path/name)
    fw.PANEL_UNIT.write_text('ExecStart=uvicorn --host 127.0.0.1 --port 8080')
    monkeypatch.setattr(fw, 'BASE', tmp_path)
    if not hasattr(fw.fcntl, 'flock'):
        monkeypatch.setattr(fw.fcntl, 'flock', lambda *args: None, raising=False)
        monkeypatch.setattr(fw.fcntl, 'LOCK_EX', 2, raising=False)
    host = SimpleNamespace(rules=BASE.copy(), events=[], calls=[], nets=ACL.copy(), live='35476',
                           fail='', server=dict(interface='awg0', running=True, port=35476, uplink='ens3'))
    admin = SimpleNamespace(audit=host.events.append)
    monkeypatch.setattr(fw, 'audit_admin', lambda: admin)
    monkeypatch.setattr(fw, 'read_chain', lambda tool: ('DROP', host.rules.copy()))
    monkeypatch.setattr(fw, 'detect', lambda *a, **k: ('iptables-nft', 'DROP', host.rules.copy()))
    monkeypatch.setattr(fw, 'site', lambda: ('8443', host.nets, True))
    host.vpns = VPN + [('awg1','ens3','45678','45678')]
    monkeypatch.setattr(fw, 'servers', lambda selected=None, *, sampling=False:
                        [s for s in host.vpns if selected is None or s[0] in selected])

    def run(*args, text=None, **kw):
        if args[0] == 'awg':
            return SimpleNamespace(stdout=host.live)
        host.calls.append(args)
        if args[0] == host.fail:
            raise RuntimeError('failed')
        if text:
            assert args == ('iptables-nft-restore','-w','5','--noflush')
            for line in text.splitlines()[1:-1]:
                op = line.split()
                if op[0] == '-I':
                    host.rules.insert(int(op[2])-1, op[3:])
                else:
                    assert op[0] == '-D'
                    host.rules.remove(op[2:])

    monkeypatch.setattr(fw, 'run', run)

    def call(op, **payload):
        return fw.web_operation(op, host.server, payload, admin)

    def start(choice='both'):
        plan = call('firewall-preview', choice=choice)
        return call('firewall-apply', choice=choice, digest=plan['digest'])

    host.start, host.call = start, call
    return host


def test_preview_is_read_only_and_rechecked(host):
    data = host.call('firewall-preview', choice='both', port='22', source='0.0.0.0/0')
    assert [r['number'] for r in data['changes']] == ['35476','8443']
    assert data['changes'][1]['source'] == ACL[1]
    host.rules.insert(0, ['-s','203.0.113.1/32','-j','ACCEPT'])
    with pytest.raises(ValueError):
        host.call('firewall-apply', choice='both', digest=data['digest'])
    host.rules.pop(0)
    host.nets.append('203.0.113.0/24')
    with pytest.raises(ValueError):
        host.call('firewall-apply', choice='both', digest=data['digest'])
    assert not host.calls and not fw.PENDING.exists() and not fw.STATE.exists()


def test_timeout_and_manual_rollback_keep_foreign_rules(host):
    first = host.start()
    assert host.calls[0][0] == 'systemd-run' and '--on-active=180s' in host.calls[0]
    assert host.calls[1][0].endswith('-restore') and not fw.STATE.exists()
    assert host.call('port-status')['pending']['id'] == first['id']
    with pytest.raises(ValueError):
        host.start()
    host.call('firewall-revert', id=first['id'])
    assert host.rules == BASE
    second = host.start('vpn')
    fw.main(Namespace(command='timeout', trial=first['id']))
    assert fw.PENDING.exists()
    host.rules.insert(0, ['-j','LOG'])
    fw.main(Namespace(command='timeout', trial=second['id']))
    assert host.rules == [['-j','LOG']] + BASE and not fw.PENDING.exists()
    assert [e['event'] for e in host.events] == ['firewall_applied','firewall_reverted'] * 2


@pytest.mark.parametrize('choice', ['vpn','panel','both'])
def test_scope_survives_boot(host, choice):
    trial = host.start(choice)
    with pytest.raises(ValueError):
        host.call('firewall-confirm', id='wrong')
    host.call('firewall-confirm', id=trial['id'])
    assert not fw.PENDING.exists() and fw.STATE.exists()
    assert host.events[-1]['event'] == 'firewall_confirmed'
    assert ('systemctl','enable',fw.UNIT) in host.calls
    expected = host.rules.copy()
    host.rules = BASE.copy()
    fw.main(Namespace(command='sync'))
    assert host.rules == expected
    assert {fw.option(r,'--dport') for r in host.rules if fw.owned(r)} == {
        'vpn': {'35476'}, 'panel': {'8443'}, 'both': {'35476','8443'}}[choice]
    host.nets = []
    fw.main(Namespace(command='sync'))
    assert not any(fw.option(r,'--dport') == '8443' for r in host.rules)


def test_existing_installer_scope(host):
    fw.save('iptables-nft', False)
    host.call('firewall-confirm', id=host.start('vpn')['id'])
    assert 'interfaces' not in json.loads(fw.STATE.read_text())
    fw.main(Namespace(command='sync'))
    assert any('45678' in rule for rule in host.rules)


def test_deleted_server_does_not_opt_in_its_replacement(host):
    host.call('firewall-confirm', id=host.start('vpn')['id'])
    host.vpns.pop(0)
    fw.main(Namespace(command='sync'))
    host.vpns.extend(VPN)
    fw.main(Namespace(command='sync'))
    assert host.rules == BASE


def test_timer_failure_stale_confirm_and_expiry(host, monkeypatch):
    host.fail = 'systemd-run'
    with pytest.raises(RuntimeError):
        host.start()
    assert host.rules == BASE and not fw.PENDING.exists()
    host.fail = ''
    trial = host.start()
    host.live = '5555'
    with pytest.raises(ValueError):
        host.call('firewall-confirm', id=trial['id'])
    assert host.rules == BASE
    trial = host.start('panel')
    monkeypatch.setattr(fw, 'time', SimpleNamespace(monotonic=lambda: 10**12))
    with pytest.raises(ValueError):
        host.call('firewall-confirm', id=trial['id'])
    assert host.rules == BASE and not fw.STATE.exists()


def test_reject_unsafe_selection(host):
    host.nets = []
    with pytest.raises(ValueError):
        host.start('panel')
    host.live = '34567'
    with pytest.raises(ValueError):
        host.start('vpn')
    host.live = '35476'
    host.rules.insert(0, ['-p','udp','--dport','35476','-j','DROP'])
    with pytest.raises(ValueError):
        host.start('vpn')
    assert not host.calls


def connect(ui, host):
    app, client, calls = ui
    orig = app.ctl

    def fake(op, data=None):
        if op == 'servers':
            result = orig(op, data)
            result['servers'][0].update(port=35476, subnet='10.10.23.0/24')
            return result
        if op == 'port-status' or op.startswith('firewall-'):
            calls.append((op, data))
            try:
                return host.call(op, **data)
            except ValueError as exc:
                raise RuntimeError(str(exc)) from exc
        return orig(op, data)

    app.ctl = fake
    return client


def test_admin_workflow_and_csrf(ui, host, monkeypatch):
    app, _, calls = ui
    client = connect(ui, host)
    path = '/servers/awg0/ports'
    page = client.get(path+'?configure=1')
    assert page.status_code == 200 and 'name="panel"' in page.text
    csrf = token(page)
    data = dict(csrf=csrf, panel='1')
    review = client.post(path+'/preview', data=data)
    assert review.status_code == 200 and '198.51.100.0/24' in review.text
    digest = re.search('name="digest" value="([a-f0-9]+)"', review.text)[1]
    data = dict(csrf=csrf, choice='panel', digest=digest)
    pending = client.post(path+'/apply', data=data)
    assert 'data-fw-clock' in pending.text and 'data-fw-clock' in client.get(path).text
    key = re.search('name="id" value="([a-f0-9]+)"', pending.text)[1]
    assert client.post(path+'/confirm', data=dict(csrf=csrf, id=key)).status_code == 200
    assert fw.STATE.exists()
    for action in ('preview','apply','confirm','revert'):
        assert client.post(path+'/'+action, data={'csrf':'wrong'}).status_code == 403
    monkeypatch.setattr(app, 'is_admin', lambda request: False)
    calls.clear()
    for action in ('preview','apply','confirm','revert'):
        assert client.post(path+'/'+action, data=data).status_code == 403
    assert not any(op.startswith('firewall-') for op, _ in calls)
