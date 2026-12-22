"""Regression coverage for inherited address prefixes, identity-safe renames and FORWARD."""
import json
from types import SimpleNamespace

import pytest

from test_network_preview import network  # noqa: F401
from test_policy_maintenance import ctl
from test_workflows import token, ui  # noqa: F401


def test_mask_inherit_and_override(network, monkeypatch, tmp_path):
    con, run, calls = network
    def export(name='test'):
        monkeypatch.setattr(ctl, 'read_json', lambda: {'name': name, 'edit_network': True})
        return ctl.clients_action(con, 'download')
    original = export()
    assert original['address_mask'] == 'inherit' and 'Address = 10.77.10.2/32' in original['config']
    pin = run(address_mask='host')
    assert not pin['affected'] and pin['old_mask'] != pin['mask']
    run(False, address_mask='host', review=pin['review'])
    assert calls == ['backup']
    ctl.put_settings(con, {'header_key': 'C'*43+'=', 'endpoint':'203.0.113.1'})
    con.commit()
    monkeypatch.setattr(ctl, 'SETTINGS_BACKUPS', tmp_path/'backups')
    monkeypatch.setattr(ctl, 'read_json', lambda: {'client_subnet': 'on'})
    assert ctl.settings_update(con)['configs_changed'] == 1
    assert calls == ['backup']
    assert '10.77.10.2/32' in export()['config']
    assert '10.77.10.3/24' in export('laptop')['link_config']
    preview = run(address_mask='inherit')
    assert preview['affected'][0]['reasons'] == ['mask']
    run(False, address_mask='inherit', review=preview['review'])
    assert '10.77.10.2/24' in export()['config']
    cfg, peers = ctl.get_settings(con), ctl.peer_rows(con)
    assert 'AllowedIPs = 10.77.10.2/32' in ctl.server_config(cfg, peers)
    cfg.update(subnet='10.77.10.0/25', client_subnet='off')
    assert ctl.client_prefix(cfg, {'address_mask':'subnet'}) == 25
    assert ctl.client_prefix(cfg, {}) == 32
    with pytest.raises(ValueError):
        run(address_mask='24')


def test_rename_keeps_identity_and_history(network, monkeypatch):
    con, _, calls = network
    ctl.CONF.write_text('# Client: test\n[Peer]\n# Client: test2\n')
    con.execute("UPDATE clients SET telegram_id='12345',address_mask='subnet' WHERE name='test'")
    con.execute("INSERT INTO sessions(client,started,last_seen) VALUES('test',1,2)")
    con.execute("INSERT INTO client_traffic VALUES('test',1,2,3)")
    con.execute("INSERT INTO endpoint_log VALUES('test',1,'hash','addr')")
    con.execute("INSERT INTO diagnostics(client,identity,ip,at,kind,summary) VALUES('test','p','ip',1,'x','{}')")
    con.commit()
    def row(name):
        return dict(con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone())
    old = row('test')
    data = dict(name='test',identity=ctl.diagnostic_key(old))
    monkeypatch.setattr(ctl,'read_json',lambda: data)
    for value in ('Laptop','test','a/b','a'*33):
        data.update(new_name=value)
        with pytest.raises(ValueError):
            ctl.client_rename(con)
    data.update(new_name='site-02', identity='stale')
    with pytest.raises(ValueError):
        ctl.client_rename(con)
    data.update(identity=ctl.diagnostic_key(old))
    ctl.client_rename(con)
    assert row('site-02') == dict(old, name='site-02')
    for table in ('sessions','client_traffic','endpoint_log','diagnostics'):
        assert con.execute(f'SELECT client FROM {table}').fetchone()[0] == 'site-02'
    assert ctl.CONF.read_text() == '# Client: site-02\n[Peer]\n# Client: test2\n'
    assert calls == ['backup']


def test_mask_controls_have_distinct_help(ui):
    app, client, calls = ui
    for lang in ('ru','en'):
        assert 'Address' in app.tr(lang,'address_mask_hint')
        assert app.tr(lang,'address_mask_hint') != app.tr(lang,'mask_hint')
    page = client.get('/servers/awg0/clients/alpha')
    assert 'Меняет Address' in page.text
    assert 'name="address_mask"' in page.text
    settings = client.get('/servers/awg0/settings?part=access')
    assert 'name="client_subnet"' in settings.text
    assert 'Маска подсети сервера (/24)' in settings.text


def test_rename_scoped_post(ui, monkeypatch):
    app, client, calls = ui
    url = '/servers/awg1/clients'
    page = client.get(url)
    assert 'rename-client-modal' in page.text
    data = dict(name='alpha', new_name='beta', identity='abc', csrf=token(page))
    def post(**fields):
        return client.post(url+'/rename', data=dict(data, **fields), follow_redirects=False)
    assert post(csrf='x').status_code == 403
    assert post(new_name='bad/name').status_code == 400
    assert post().headers['location'] == url
    assert ('client-rename', dict(name='alpha',new_name='beta',interface='awg1',identity='abc')) in calls
    monkeypatch.setattr(app, 'is_admin', lambda req:False)
    assert post().status_code == 403


def test_ufw_nested_rules_and_return(monkeypatch):
    monkeypatch.setattr(ctl, 'IFACE','awg0')
    rules = """-P FORWARD DROP
-A FORWARD -j ufw-before-logging-forward
-A FORWARD -j ufw-before-forward
-A FORWARD -i awg0 -o awg0 -j ACCEPT
-N ufw-before-logging-forward
-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-forward -j ufw-user-forward
-A ufw-user-forward -i ens3 -j REJECT
-A ufw-user-forward -s 10.77.10.2 -j RETURN
"""
    a,b = '10.77.10.2','10.77.10.3'
    assert ctl.forward_decision(rules,a,b) == 'accept'
    assert ctl.forward_decision(rules+'-A ufw-user-forward -j DROP',b,a) == 'unknown'
    rules = rules.replace('-p icmp -m icmp --icmp-type 8 -j ACCEPT','-j LOG')
    assert ctl.forward_decision(rules+'-A ufw-user-forward -j DROP',b,a) == 'drop'
    assert ctl.forward_decision(rules+'-A ufw-user-forward -j ufw-before-forward',b,a) == 'unknown'


def test_firewalld_zones_and_iptables(monkeypatch):
    monkeypatch.setattr(ctl,'IFACE','awg0')
    monkeypatch.setattr(ctl.shutil,'which',lambda cmd:cmd)
    def rule(chain,*expr):
        return {'rule':dict(chain=chain,expr=list(expr))}
    def matches(key,value):
        return {'match':dict(left={'meta':{'key':key}},op='==',right=value)}
    table = {'nftables':[
        {'chain':dict(name='filter_FORWARD',hook='forward',policy='accept')},
        rule('filter_FORWARD',{'jump':{'target':'zones'}}),
        rule('filter_FORWARD',{'reject':None}),
        rule('zones',matches('iifname','awg0'),{'goto':{'target':'vpn'}}),
        rule('vpn',matches('oifname','awg0'),{'accept':None})]}
    def run(args,**kw):
        assert args[0] in ('iptables','nft')
        return SimpleNamespace(returncode=0,stdout=json.dumps(table) if args[0]=='nft' else '-P FORWARD ACCEPT')
    monkeypatch.setattr(ctl.subprocess,'run',run)
    peers = [dict(ip='10.77.10.2'),dict(ip='10.77.10.3')]
    assert ctl.path_firewall(peers) == ['accept','accept']
    table['nftables'][-1] = rule('vpn',matches('oifname','eth0'),{'accept':None})
    assert ctl.path_firewall(peers) == ['reject','reject']
