"""Network edits are checked against the real configuration generator before any mutation."""
import json
from types import SimpleNamespace

import pytest

from test_policy_maintenance import ctl, setup_db
from test_workflows import ui, token


@pytest.fixture
def network(tmp_path, monkeypatch):
    con = setup_db(tmp_path, monkeypatch)
    con.execute("INSERT INTO clients (name,ip,private_key,public_key,psk,created_at) VALUES "
                "('laptop','10.77.10.3','other','key','psk','now')")
    con.execute("INSERT INTO config VALUES ('reserved_ips','10.77.10.4')")
    con.commit()
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *args, **kw: SimpleNamespace(returncode=0, stdout='[]'))
    calls = []
    monkeypatch.setattr(ctl, 'peer_backup', lambda *a: calls.append('backup'))
    monkeypatch.setattr(ctl, 'apply', lambda *a: calls.append('apply'))

    def run(preview=True, **data):
        monkeypatch.setattr(ctl, 'read_json', lambda: {'name': 'test', **data})
        return ctl.client_network_update(con, preview=preview)

    yield con, run, calls
    con.close()


@pytest.mark.parametrize('mode,custom,enabled,expected', [
    ('split', None, 1, ['test', 'laptop']),
    ('split', None, 0, ['test']),
    ('full', None, 1, ['test']),
    ('full', [], 1, ['test', 'laptop']),
    ('full', ['192.168.0.0/16'], 1, ['test']),
])
def test_impact_matches_generated_files(network, mode, custom, enabled, expected):
    con, run, calls = network
    con.execute("UPDATE config SET value=? WHERE key='mode'", (mode,))
    con.execute("UPDATE clients SET enabled=?,routed_subnets='192.168.10.0/24' WHERE name='test'", (enabled,))
    if custom is not None:
        con.execute("UPDATE clients SET routing=?, routing_nets=? WHERE name='laptop'",
                    (json.dumps({'mode':'only'}), json.dumps({'nets': custom})))
    con.commit()
    def files():
        peers = ctl.peer_rows(con)
        return {p['name']: ctl.client_config(ctl.get_settings(con), p, peers) for p in peers}
    old = files()
    edit = dict(ip='10.77.10.8', routed_subnets='192.168.20.0/24')
    review = run(**edit)
    assert not calls and old == files() and not con.in_transaction
    assert review['added'] == ['192.168.20.0/24'] and review['removed'] == ['192.168.10.0/24']
    assert [x['name'] for x in review['affected']] == expected
    assert 'private' not in json.dumps(review) and 'psk' not in json.dumps(review)
    run(False, review=review['review'], **edit)
    assert calls == ['backup', 'apply']
    assert sorted(k for k, v in files().items() if v != old[k]) == sorted(expected)
    assert all(not p['exported_hash'] for p in ctl.peer_rows(con))


def test_preview_validation_and_concurrent_edits(network, monkeypatch):
    con, run, calls = network
    monkeypatch.setattr(ctl, 'read_json', lambda: {'name':'test', 'edit_network':True})
    detail = ctl.clients_action(con, 'download')
    assert detail['free_ips'] == ['10.77.10.' + str(n) for n in range(5, 9)]
    check = run(check_only=True, ip='10.77.10.3', routed_subnets='10.77.10.0/24')
    assert check['owner'] == 'laptop' and check['ip_error'] and check['route_error']
    assert run(check_only=True, ip='10.77.10.4')['ip_error']
    assert run(check_only=True, ip='10.77.10.2', routed_subnets='192.168.7.7')['added'] == 1
    edit = dict(routed_subnets='192.168.7.0/24', revision=detail['network_revision'])
    result = run(**edit)
    assert result['affected'] == []
    con.execute("UPDATE config SET value='split' WHERE key='mode'")
    con.commit()
    with pytest.raises(ValueError, match='impact changed'):
        run(False, review=result['review'], **edit)
    con.execute("UPDATE clients SET ip='10.77.10.12' WHERE name='test'")
    con.commit()
    with pytest.raises(ValueError, match='settings changed'):
        run(**edit)
    assert calls == []


def test_review_packet_and_extra_lines(network):
    con, run, calls = network
    edit = dict(i_enabled='1', extra_lines='PostUp = echo test')
    result = run(**edit)
    assert result['affected'][0]['reasons'] == ['packets', 'extra']
    assert 'PostUp' not in json.dumps(result) and calls == []
    run(False, review=result['review'], i1=result['generated_i1'], **edit)
    assert calls == ['backup']
    assert con.execute("SELECT i1 FROM clients WHERE name='test'").fetchone()[0] == result['generated_i1']


def test_panel_network_review_is_scoped_and_read_only(ui):
    app, client, calls = ui
    original = app.ctl
    def fake(op, data=None):
        if op == 'client-network-preview':
            calls.append((op, data))
            if data.get('check_only'):
                return {'ip_error': 'busy', 'owner':'beta', 'added':1, 'removed':0}
            return dict(mode='split', enabled=True, affected=[dict(name='beta', ip='10.77.20.5', reasons=['address'])],
                        old_ip='10.77.20.2', ip='10.77.20.5', routes_changed=True, added=['192.168.60.0/24'],
                        removed=[], packets=False, extra=False, review='abc')
        return original(op, data)
    app.ctl = fake
    url = '/servers/awg1/clients/beta'
    page = client.get(url)
    assert f'action="{url}/network/preview"' in page.text
    data = {'ip':'10.77.20.5', 'revision':'r', 'routed_subnets':'192.168.60.0/24'}
    assert client.post(url+'/network/preview', data=data).status_code == 403
    data['csrf'] = token(page)
    calls.clear()
    check = client.post(url+'/network/preview', data={**data, 'check_only':'1'}).json()
    assert check['bad_ip'] and 'beta' in check['ip'] and not check['bad_routes']
    for language, text in [('ru','Применить изменения'), ('en','Apply changes')]:
        client.cookies.set('awg31_lang', language)
        preview = client.post(url+'/network/preview', data=data)
        assert preview.headers['cache-control'] == 'no-store'
        assert text in preview.json()['html'] and 'PrivateKey' not in preview.text
    assert all(d['interface'] == 'awg1' for op, d in calls if op == 'client-network-preview')
    assert not any(op in ('client-network', 'audit') for op, d in calls)
    assert client.post(url+'/network', data={**data, 'review':'abc'}).json()['url'] == url
    assert [d['review'] for op,d in calls if op == 'client-network'] == ['abc']
