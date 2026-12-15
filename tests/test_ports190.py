"""Ports 1.9: reuse the existing views and only expose firewall details to administrators."""
import json
import os
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_firewall import fw
from test_firewall_web import host  # noqa: F401
from test_native_firewall import mock_native
from test_workflows import ui  # noqa: F401


@pytest.mark.parametrize('tool', ['iptables-nft', 'ufw', 'firewalld'])
def test_read_only_snapshot(host, monkeypatch, tmp_path, tool):
    if tool != 'iptables-nft':
        mock_native(host, monkeypatch, tool)
    monkeypatch.setattr(fw, 'HEALTH', tmp_path / 'health')
    host.vpns += [('awg2', 'ens3', '50000', '')]
    fw.monitor()
    samples = json.loads(fw.HEALTH.read_text())
    assert set(samples) == {'awg0', 'awg1', 'awg2'}
    assert samples['awg2']['udp'] == 'unknown'
    assert samples['awg2']['access'] == samples['awg0']['access']
    first = samples['awg0']
    assert first['tool'] == tool and first['live'] == '35476'
    assert first['udp'] == {'ufw':'missing', 'firewalld':'accept', 'iptables-nft':'restricted'}[tool]
    assert first['access'][0] == 'accept' and first['access'][1] in ('missing','blocked')
    assert all(net not in fw.HEALTH.read_text() for net in host.nets)
    assert not host.calls and not getattr(host, 'writes', [])
    host.start('both')
    fw.monitor()
    assert json.loads(fw.HEALTH.read_text()) == samples

    mgr = SourceFileLoader('inventory190', str(Path(__file__).resolve().parents[1] / 'src/awg31mgr')).load_module()
    monkeypatch.setattr(mgr, 'PORT_HEALTH', fw.HEALTH)
    monkeypatch.setattr(mgr, 'interfaces', lambda: ['awg0'])
    monkeypatch.setattr(mgr, 'info', lambda name: dict(host.server))
    assert mgr.server_inventory()[0]['port_health'] == first
    host.server['running'] = False
    stopped = mgr.server_inventory()[0]['port_health']
    assert not stopped['live'] and stopped['udp'] == 'unknown' and stopped['access'] == first['access']
    host.server['running'] = True
    host.server['port'] += 1
    assert 'port_health' not in mgr.server_inventory()[0]
    host.server['port'] -= 1
    os.utime(fw.HEALTH, (1, 1))
    assert 'port_health' not in mgr.server_inventory()[0]


def panel_data(ui, monkeypatch):
    app, client, calls = ui
    monkeypatch.setattr(app, '_proc_telemetry', lambda: {})
    monkeypatch.setattr(app, '_interface_uptime', lambda name: 90)
    original = app.ctl
    sample = dict(tool='ufw', udp='missing', port='45678', live='45678')
    history = []

    def data(op, payload=None):
        if op == 'servers':
            result = original(op, payload)
            result['servers'][0]['port_health'] = sample
            return result
        if op == 'audit-list':
            return dict(entries=history)
        if op == 'client-check':
            return original('list', payload)
        if op == 'port-status':
            return dict(original(op, payload), **sample)
        return original(op, payload)
    monkeypatch.setattr(app, 'ctl', data)
    return sample, history


def test_overview_and_client_report(ui, monkeypatch):
    app, client, calls = ui
    sample, _ = panel_data(ui, monkeypatch)
    page = client.get('/').text
    assert 'Нет правила UFW' in page and 'В UFW нет правила для UDP 45678.' in page
    assert not any(cmd == 'port-status' for cmd, _ in calls)
    def telemetry():
        return client.get('/api/overview/telemetry').json()['instances']
    assert telemetry()[0]['port_warning']['label'] == 'Нет правила UFW'
    assert telemetry()[1]['port_warning'] is None
    path = '/servers/awg0/clients/alpha/diagnostics'
    page = client.get(path).text
    assert 'Входящий UDP-порт' in page and 'К портам' in page
    assert 'Входящий UDP-порт' in client.get(path+'?report=true').text
    sample['live'] = '45679'
    assert '45679' in telemetry()[0]['port_warning']['detail']
    sample['live'] = sample['port']
    for verdict in ('accept','policy','restricted','unknown'):
        sample['udp'] = verdict
        assert telemetry()[0]['port_warning'] is None
    sample['udp'] = 'blocked'
    monkeypatch.setattr(app, 'is_admin', lambda request: False)
    calls.clear()
    assert 'port_warning' not in telemetry()[0]
    assert 'data-port-warning' not in client.get('/').text
    assert 'Входящий UDP-порт' not in client.get(path).text
    assert not any(cmd == 'port-status' for cmd, _ in calls)


def test_scoped_history(ui, monkeypatch):
    _, client, _ = ui
    sample, history = panel_data(ui, monkeypatch)
    sample.update(tool='iptables-nft')
    for iface, reason in [('awg0','manual'), ('awg0','timeout'), ('awg01','sync'), ('awg1','failed')]:
        history.append(dict(event='firewall_reverted', timestamp='2026-12-15T12:05:16+00:00',
                            target=f'{iface} ufw TCP 8443 UDP 45678 {reason}'))
    page = client.get('/servers/awg0/ports').text
    assert 'Автооткат без подтверждения' in page and 'Отменено вручную' in page
    assert 'Откат при синхронизации' not in page and 'Откат после ошибки' not in page
    assert 'Событий: 2' in page and '12:05:16 UTC' in page
