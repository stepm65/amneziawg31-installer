"""Network tools use real temp databases and do not require root or network access."""
import json
import pytest
from test_controller import ctl
from test_diagnostics111 import diagnostic_db
from test_monitor140 import monitored, ui, token


def second(con):
    con.execute("""INSERT INTO clients(name,ip,public_key,private_key,psk,created_at,routed_subnets)
                   VALUES ('beta','10.77.10.3','xyz','secret','secret','2026','192.0.2.16/29')""")
    con.commit()


def test_pair_lifecycle(diagnostic_db):
    con = diagnostic_db
    second(con)
    data = dict(action='nx-save',kind='hosts',a='alpha',b='beta',aip='192.0.2.9',bip='192.0.2.17',
                label='Test',opts=ctl.NX_OPTIONS)
    for ip in ['127.0.0.1','192.0.2.8','192.0.2.23','192.0.2.17','10.77.10.2','']:
        with pytest.raises(ValueError):
            ctl.monitor_set(con,dict(data,aip=ip))
    pid = ctl.monitor_set(con,data)['id']
    pair, = ctl.monitor_set(con,dict(action='nx-pairs'))['pairs']
    assert pair['left']=='192.0.2.9/32' and 'identity' not in pair
    with pytest.raises(ValueError):
        ctl.monitor_set(con,dict(action='nx-delete',id=pid,rev='old'))
    ctl.monitor_set(con,dict(action='nx-delete',id=pid,rev=pair['rev']))
    assert ctl.monitor_set(con,dict(action='nx-pairs'))['pairs']==[]


def test_direction_and_silence():
    pair = dict(opts=dict(ctl.NX_OPTIONS,notify=True,windows=2,silence=300,quiet=True))
    a,b = [10,100,10],[0,0,0]
    state,event = ctl.nx_sample(pair,{},[a,b],60)
    assert not event
    state,event = ctl.nx_sample(pair,state,[a,b],120)
    assert event=='one'
    state,event = ctl.nx_sample(pair,state,[a,a],180)
    assert not event
    state,event = ctl.nx_sample(pair,state,[a,a],240)
    assert event=='back'
    for i in range(5):
        state,event = ctl.nx_sample(pair,state,[b,b],300+i*60)
    assert event=='quiet' and state['status']=='empty'
    assert ctl.nx_sample(pair,state,None,600)[0]['status']=='unknown'
    assert ctl.nx_sample(pair,state,[a,b],600,paused=True)[0]['status']=='work'


def test_conflicts_and_redaction(diagnostic_db):
    con = diagnostic_db
    second(con)
    con.execute("UPDATE clients SET routed_subnets='192.0.2.8/29,192.0.2.8/30,10.77.10.0/25',enabled=0 WHERE name='beta'")
    rules = dict(ctl.NX_RULES,linux=False,notify=True)
    policy = dict(rules=rules,items=[])
    assert ctl.nx_scan(con,policy,1)
    assert not ctl.nx_scan(con,policy,2)
    assert {'inactive','duplicate','pool','overlap'} <= {i['kind'] for i in policy['items']}
    assert 'secret' not in json.dumps(policy)


def test_network_restore(diagnostic_db,monkeypatch,tmp_path):
    con = diagnostic_db
    monkeypatch.setattr(ctl,'read_json',lambda:dict(name='alpha',ip='10.77.10.8',routed_subnets='192.0.2.8/29'))
    monkeypatch.setenv('AWG31_PEER_BACKUPS',str(tmp_path/'backup'))
    monkeypatch.setattr(ctl,'apply',lambda *args:None)
    monkeypatch.setattr(ctl,'parse_routes',lambda value,*args,**kw:value)
    ctl.client_network_update(con)
    record, = ctl.monitor_set(con,dict(action='nx-log'))['logs']
    assert record['before']['ip']=='10.77.10.2' and 'private_key' not in json.dumps(record)
    preview = ctl.monitor_set(con,dict(action='nx-preview',id=record['id']))
    data = dict(action='nx-restore',id=record['id'],reason='test',confirm='alpha',accept=True,review=preview['review'])
    with pytest.raises(ValueError):
        ctl.monitor_set(con,dict(data,review='stale'))
    assert ctl.monitor_set(con,data)['ip']=='10.77.10.2'
    with pytest.raises(ValueError):
        ctl.monitor_set(con,data)


def test_site_pages(monitored,monkeypatch):
    app,client,con = monitored
    second(con)
    old = app.ctl
    def fake(op,data=None):
        state = old(op,data)
        if op=='list':
            state['clients'].append(dict(name='beta',ip='10.77.10.3',stats={},enabled=True,routed_subnets='192.0.2.16/29'))
        return state
    monkeypatch.setattr(app,'ctl',fake)
    for lang in ('ru','en'):
        client.cookies.set('awg31_lang',lang)
        for path in ['/servers/awg0/network?view='+k for k in ('list','map','route','issues')]+[
                '/monitor?view=pairs','/monitor?view=pairs&new=1','/monitor?view=sites','/maintenance?tab=audit&network=1']:
            page = client.get(path)
            assert page.status_code==200 and 'class="nx ' in page.text, path
            assert 'Camera <test>' not in page.text
    data = dict(op='save',iface='awg0',label='Test',kind='vpn',a='alpha',b='beta',
                **{k:v for k,v in ctl.NX_OPTIONS.items() if type(v) is int})
    assert client.post('/network-tools',data=data).status_code==403
    response = client.post('/network-tools',data=dict(data,csrf=token(client.get('/monitor?view=pairs&new=1'))))
    assert 'Test' in response.text and 'nx-chart' in response.text
    assert client.get(str(response.url)+'&csv=1').headers['content-type'].startswith('text/csv')


def test_pair_cycle_and_route(diagnostic_db,monkeypatch):
    con = diagnostic_db
    second(con)
    data = dict(kind='hosts',a='alpha',b='beta',aip='192.0.2.9',bip='192.0.2.17')
    pid = ctl.monitor_set(con,dict(data,action='nx-save',label='Test',opts=ctl.NX_OPTIONS))['id']
    monkeypatch.setattr(ctl,'trial_index',lambda:1)
    monkeypatch.setattr(ctl,'nx_transit',lambda peers,seconds:{i:[[5,100,1],[3,80,2]] for i in peers})
    monkeypatch.setattr(ctl._time,'sleep',lambda delay:None)
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda ip,n:[15]*n)
    monkeypatch.setattr(ctl.subprocess,'run',lambda *args,**kw: type('Result',(),dict(stdout='-P FORWARD ACCEPT')))
    assert not ctl.nx_cycle()
    sample, = ctl.monitor_set(con,dict(action='nx-history',id=pid))['samples']
    assert sample['status']=='both' and sample['flows'][0][0]==5
    results = ctl.nx_test(dict(data,action='nx-route',count=10,ping=True))
    assert results['flows']==sample['flows'] and results['echoes'][1]['received']==10
    assert ctl.nx_test(dict(data,action='nx-route',token='old',count=10))['status']=='changed'
    smart = ctl.nx_test(dict(data,action='nx-smart',count=20,ping=True,lan=True))
    assert len(smart['echoes'])==2 and smart['echoes'][0]['received']==20
    assert 'public_key' not in json.dumps(smart)


def test_trace_rules():
    trace = []
    rules = '-P FORWARD DROP\n-N ufw-user-forward\n-A FORWARD -j ufw-user-forward\n-A ufw-user-forward -d 10.77.10.3/32 -j ACCEPT'
    assert ctl.forward_decision(rules,'10.77.10.2','10.77.10.3',trace)=='accept'
    assert trace==[['ufw-user-forward',1,'accept']]
