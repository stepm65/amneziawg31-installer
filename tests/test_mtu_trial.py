"""Temporary MTU trial. All network and service operations in these tests are simulated."""
import hashlib
import json
import time

import pytest

from test_controller import ctl
from test_workflows import token, ui  # noqa: F401


@pytest.fixture
def lab(tmp_path, monkeypatch):
    mtu = [1280]
    jobs = []
    peer = dict(ip='10.77.10.2', public_key='demo', enabled=True)
    data = dict(name='alice', trial='start', original=1280, confirmed=True, ip=peer['ip'],
                peer_id=hashlib.sha256(b'demo').hexdigest()[:16])
    for key in ('LOCK_EX', 'LOCK_NB'):
        monkeypatch.setattr(ctl.fcntl, key, 1, raising=False)
    monkeypatch.setattr(ctl.fcntl, 'flock', lambda *args: None, raising=False)
    monkeypatch.setattr(ctl, 'TRIAL_RUN', tmp_path)
    monkeypatch.setattr(ctl, 'LOCK', tmp_path/'control.lock')
    monkeypatch.setattr(ctl, 'atomic_write', lambda path, text: path.write_text(text))
    monkeypatch.setattr(ctl, 'live_stats', lambda: {'demo': {'endpoint':'192.0.2.1:51820'}})
    monkeypatch.setattr(ctl, 'mtu_route_active', lambda p: True)
    monkeypatch.setattr(ctl, 'trial_index', lambda: 23)
    monkeypatch.setattr(ctl, 'interface_mtu', lambda: mtu[-1])
    monkeypatch.setattr(ctl, 'trial_unit', lambda tid, timer: jobs.append(timer))
    monkeypatch.setattr(ctl, 'trial_change', mtu.append)
    monkeypatch.setattr(ctl, 'mtu_ping', lambda ip, size, count: (count, 1.5) if size <= 1392 else (0, None))
    return mtu, jobs, data, peer


def test_trial_limits_and_rollback(lab):
    mtu, jobs, data, peer = lab
    for changes in (dict(confirmed=False), dict(original=1300), dict(ip='192.0.2.1'),
                    dict(peer_id='other'), dict(host='192.0.2.4'), dict(size=1500)):
        with pytest.raises(ValueError):
            ctl.trial_start(dict(data, **changes), peer, 1280)
    assert not jobs
    state = ctl.trial_start(data, peer, 1280)
    assert jobs == [True, False] and mtu == [1280]
    assert ctl.trial_start(data, peer, 1280)['status'] == 'busy'
    ctl.trial_worker(state['id'])
    assert mtu == [1280, 1420, 1280]
    result = ctl.trial_control(dict(trial='status', name='alice', id=state['id']))
    assert result['status'] == 'complete' and result['restored']
    assert result['best'] == 1392 and result['candidate'] == 1380
    assert [1380,10] in result['samples'] and result['samples'].count([1393,0]) == 2
    assert 'demo' not in json.dumps(result)
    assert not ctl.trial_control(dict(trial='stop', name='bob', id=state['id']))


def test_no_timer_no_change(lab, monkeypatch):
    mtu, jobs, data, peer = lab
    def unavailable(tid, timer):
        assert timer
        raise OSError()
    monkeypatch.setattr(ctl, 'trial_unit', unavailable)
    state = ctl.trial_start(data, peer, 1280)
    assert state['status'] == 'error' and state['restored']
    assert mtu == [1280]


@pytest.mark.parametrize('case', ['stop','timeout','error','unstable','replace','external','retry','cap'])
def test_trial_interrupt(lab, monkeypatch, case):
    mtu, jobs, data, peer = lab
    tid = ctl.trial_start(data, peer, 1280)['id']
    def ping(ip, size, count):
        assert mtu[-1] == 1420
        if case == 'stop':
            ctl.trial_control(dict(trial='stop', name='alice', id=tid))
        if case == 'timeout':
            ctl.trial_finish(tid, 'timeout')
        if case == 'error':
            raise FileNotFoundError()
        if case == 'replace':
            monkeypatch.setattr(ctl, 'trial_index', lambda: 24)
        if case == 'external':
            mtu.append(1300)
        if case == 'retry':
            monkeypatch.setattr(ctl, 'trial_change', lambda size: None)
            raise RuntimeError()
        return (1 if case == 'unstable' else count), 1.0
    monkeypatch.setattr(ctl, 'mtu_ping', ping)
    ctl.trial_worker(tid)
    state = ctl.trial_read()
    if case in ('replace','external','retry'):
        assert state['status'] == 'restore_failed' and not state['restored']
        assert mtu[-1] == (1300 if case == 'external' else 1420)
        if case == 'retry':
            monkeypatch.setattr(ctl, 'trial_change', mtu.append)
            assert ctl.trial_finish(tid, 'timeout')['restored']
        return
    assert state['status'] == {'stop':'stopped','cap':'complete'}.get(case, case)
    assert state['candidate'] == (1410 if case == 'cap' else None)
    assert state['restored'] and mtu == [1280, 1420, 1280]


def test_stale_timer_and_late_worker(lab):
    mtu, _, data, peer = lab
    old = ctl.trial_start(data, peer, 1280)['id']
    ctl.trial_finish(old, 'stopped')
    new = ctl.trial_start(data, peer, 1280)['id']
    ctl.trial_worker(old)
    assert not ctl.trial_finish(old, 'timeout')
    assert ctl.trial_read()['id'] == new and mtu == [1280]


def test_trial_admin_confirmation_and_report(ui, monkeypatch):
    app, client, calls = ui
    base = app.ctl
    seen, trial = [], {}
    def fake(op, data=None):
        if op == 'client-check':
            state = base('list', data)
            state.update(mtu=1280, live_mtu=1280, live_mss='off', mtu_trial=trial)
            state['clients'][0].update(public_key='demo', live_peer=True, stats={'handshake':int(time.time())})
            return state
        if op == 'client-mtu':
            seen.append(data)
            return trial
        return base(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    path = '/servers/awg1/clients/beta/diagnostics'
    url = path + '/mtu-trial'
    page = client.get(path)
    assert 'Проверить MTU выше 1280' in page.text and not seen
    fields = dict(csrf=token(page), trial='start', original=1280, peer_id='test', ip='10.77.20.2')
    assert client.post(url, data=fields).status_code == 400
    fields.update(confirmed='yes')
    assert client.post(url, data=dict(fields, csrf='x')).status_code == 403
    assert not seen
    trial.update(id='b'*32, original=1280, status='running', ts=time.time())
    assert client.post(url, data=fields).json()['status'] == 'running'
    assert seen[0]['interface'] == 'awg1' and seen[0]['confirmed'] is True
    assert 'data-token="' + trial['id'] + '"' in client.get(path).text
    trial.update(status='complete', samples=[[1392,10],[1393,0]], latency=[1.0,None],
                 restored=True, best=1392, candidate=1380)
    report = client.get(path+'?report=true').text
    assert '1392 — 10/10' in report and '1380 байт' in report and 'восстановлен MTU 1280' in report
    assert trial['id'] not in report and 'demo' not in report
    trial.update(status='restore_failed', restored=False)
    assert 'Не удалось подтвердить возврат' in client.get(path).text
    monkeypatch.setattr(app, 'is_admin', lambda request: False)
    assert client.post(url, data=fields).status_code == 403
    assert 'trial-dialog' not in client.get(path).text
