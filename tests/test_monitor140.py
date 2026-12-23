"""Monitoring 1.14. Real controller and panel on temporary databases and simulated peers."""
from contextlib import closing
import json
import time
import pytest
from test_controller import ctl
from test_diagnostics111 import diagnostic_db
from test_monitor112 import settings
from test_workflows import ui, token


def change(con,action,**kw):
    p = ctl.peer_rows(con)[0]
    return ctl.monitor_set(con,dict(action=action,name=p['name'],revision=ctl.monitor_revision(p),**kw))


def board(con,view='overview',**opts):
    return ctl.monitor_set(con,dict(action='read',view=view,**opts))


def enable(con):
    change(con,'checks',interval=60,enabled=True,notify=True)


def test_legacy_and_host_validation(diagnostic_db,monkeypatch):
    con = diagnostic_db
    ctl.monitor_set(con,settings(con))
    before = board(con)
    entry = before['clients'][0]
    assert entry['hosts']==[dict(ip='192.0.2.9',label='LAN',notify=True)]
    for ip in ('192.0.2.9','192.0.2.15','192.0.2.8','127.0.0.1','10.77.10.2','192.0.2.2'):
        with pytest.raises(ValueError):
            change(con,'device',label='node',ip=ip,notify=False)
    change(con,'device',label='Camera',ip='192.0.2.10',notify=False)
    with pytest.raises(ValueError):
        ctl.monitor_set(con,dict(action='policy',token=before['token'],rules=ctl.MON_DEFAULT))
    after = board(con)
    assert len(after['clients'][0]['hosts'])==2
    ctl.monitor_set(con,dict(action='policy',token=after['token'],rules=dict(ctl.MON_DEFAULT,loss=3)))
    assert board(con)['clients'][0]['cfg']['loss']==10
    change(con,'limits',inherit=True)
    assert board(con)['clients'][0]['cfg']['loss']==3
    change(con,'checks',enabled=False,interval=60,notify=False)
    assert not board(con)['clients'][0]['active']
    enable(con)
    monkeypatch.setattr(ctl,'mtu_route_active',lambda x:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:[12]*n)
    assert not ctl.monitor_run()
    e = board(con)['clients'][0]
    assert e['state']['192.0.2.10']['avg']==12
    assert len(ctl.monitor_read(con,dict(ctl.peer_rows(con)[0],monitor=e['cfg']),dict(monitor='24h'))['targets'])==3
    change(con,'remove',old='192.0.2.9')
    assert board(con)['clients'][0]['cfg']['host']=='192.0.2.10'


def test_streaks_repeat_and_recovery(diagnostic_db,monkeypatch):
    con = diagnostic_db
    enable(con)
    change(con,'limits',inherit=False,rules=dict(ctl.MON_DEFAULT,fail=2,repeat=900))
    tick = [int(time.time())]
    monkeypatch.setattr(ctl._time,'time',lambda:tick[0])
    monkeypatch.setattr(ctl,'mtu_route_active',lambda x:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:[1,60]*5)
    assert not ctl.monitor_run()
    tick[0]+=60
    details=[]
    assert ctl.monitor_run(details)==[['mon_poor','alpha · VPN']]
    assert details[0]['cause']=='jitter'
    for i in range(1,16):
        tick[0]+=60
        assert bool(ctl.monitor_run())==(i==15)
    assert len(board(con,'incidents')['events'])==1
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:[3]*n)
    tick[0]+=60
    assert not ctl.monitor_run()
    tick[0]+=60
    assert ctl.monitor_run()==[['mon_back','alpha · VPN']]
    event, = board(con,'incidents')['events']
    assert event['finish']==tick[0]-60 and event['closed']=='restored'
    assert event['kind']=='jitter' and event['start']==tick[0]-18*60
    analysis = board(con,'analysis',id=event['id'])
    assert 'public_key' not in json.dumps(analysis)
    chart = analysis['events'][0]
    assert chart['plot']['bucket']>=60 and 0<len(chart['points'])<=241
    assert not board(con,'incidents',since=event['finish']+1)['events']


def test_work_scope_overlap_and_recheck(diagnostic_db,monkeypatch):
    con = diagnostic_db
    enable(con)
    con.execute("UPDATE clients SET group_name='office'")
    con.commit()
    tick = [int(time.time())]
    monkeypatch.setattr(ctl._time,'time',lambda:tick[0])
    monkeypatch.setattr(ctl,'mtu_route_active',lambda x:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:[None]*n)
    data = dict(action='work',scope='group',label='office',finish=tick[0]+300,reason='test',token=board(con)['token'])
    ctl.monitor_set(con,data)
    rows = ctl.peer_rows(con)
    settings = dict(history=True,masking='none',retention_days=7)
    def roam(ip):
        return ctl.record_connections(con,rows,{rows[0]['public_key']:dict(endpoint=ip+':12345',handshake=tick[0])},tick[0],settings)
    assert not roam('198.51.100.1')
    assert not roam('198.51.100.2')
    con.commit()
    with pytest.raises(ValueError):
        ctl.monitor_set(con,dict(data,scope='server'))
    for i in range(4):
        assert not ctl.monitor_run()
        tick[0]+=60
    assert not board(con,'incidents')['events']
    w, = board(con,'work')['work']
    assert w['members']==['alpha'] and w['planned']==240
    ctl.monitor_set(con,dict(action='end',token=data['token'],id=w['id'],version=w['revision']))
    assert not board(con)['clients'][0]['until']
    assert roam('198.51.100.3')==[['mon_ip','alpha']]
    con.commit()
    for i in range(3):
        assert bool(ctl.monitor_run())==(i==2)
        tick[0]+=60
    assert len(board(con,'incidents')['events'])==1


@pytest.fixture
def monitored(ui,diagnostic_db,monkeypatch):
    app,client,_ = ui
    con = diagnostic_db
    old = app.ctl
    con.execute("UPDATE clients SET group_name='Office'")
    con.commit()
    enable(con)
    change(con,'device',ip='192.0.2.9',label='Camera <test>',notify=True)
    monkeypatch.setattr(ctl,'mtu_route_active',lambda x:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:([None] if addr=='192.0.2.9' else [93])*n)
    clock = [int(time.time())-120]
    with monkeypatch.context() as mp:
        mp.setattr(ctl._time,'time',lambda:clock[0])
        for i in range(3):
            ctl.monitor_run()
            clock[0]+=60
    def fake(op,data=None):
        data = dict(data or {})
        iface = data.pop('interface','awg0')
        if op=='monitor-set':
            try:
                with closing(ctl.get_conn()) as db:
                    return ctl.monitor_set(db,data)
            except ValueError as exc:
                raise RuntimeError(str(exc)) from exc
        if op=='insight':
            with monkeypatch.context() as mp, closing(ctl.get_conn()) as db:
                mp.setattr(ctl,'read_json',lambda:data)
                return ctl.insight(db,data)
        if op=='monitor-now':
            return ctl.monitor_now(data['selection'],data.get('vpn_only',False))
        if op=='telegram-status':
            return dict(configured=True,enabled=True,active='active',username='AWG_Demo_Bot',admins=[100001],viewers=[],lang='ru')
        result = old(op,dict(data,interface=iface))
        if op=='servers':
            result['servers'] = result['servers'][:1]
        if op in ('download','list'):
            target = result if op=='download' else result['clients'][0]
            with closing(ctl.get_conn()) as db:
                p = board(db)['clients'][0]
                policy = ctl.monitor_policy(db)
            target.update(monitor=p['cfg'],monitor_state=p['state'],monitor_revision=p['revision'],monitor_policy=policy,
                          monitor_saved={},ip=p['ip'],routed_subnets='192.0.2.8/29')
        return result
    monkeypatch.setattr(app,'ctl',fake)
    return app,client,con


def test_panel_workflows(monitored,monkeypatch):
    app,client,con = monitored
    root = '/monitor'
    base = '/servers/awg0/clients/alpha'
    urls = ['','?view=prefs','?view=policy','?view=incidents','?view=analysis&name=alpha&server=awg0&id=1',
            '?view=work','?view=work&mode=add&scope=group','?view=work&mode=add&scope=server&later=1']
    for lang in ('ru','en'):
        client.cookies.set('awg31_lang',lang)
        for url in urls:
            page = client.get(root+url)
            assert page.status_code==200 and 'Camera <test>' not in page.text
            assert 'TEST_ONLY' not in page.text
        for tab in ('checks','policy','hosts','hosts&mode=edit&ip=192.0.2.9','hosts&mode=add','work'):
            page = client.get(base+'?tab=settings&folder='+tab)
            assert page.status_code==200 and 'Camera <test>' not in page.text
    assert 'VPN · ' in client.get(root+'?view=analysis&name=alpha&server=awg0&id=1').text
    assert client.get(root+'?view=incidents&since=bad').status_code==400
    assert '192.0.2.9' in client.get(root+'?view=incidents&report=1').text
    assert '192.0.2.9' not in client.get(root+'?view=incidents&report=1&type=rtt').text
    csrf = token(page)
    detail = root+'?view=analysis&name=alpha&server=awg0'
    assert client.get(detail).status_code==200
    assert client.get(detail+'&id=bad').status_code==400
    peer = board(con)['clients'][0]
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:[42]*n)
    manual = client.post(root,data=dict(csrf=csrf,action='now',iface='awg0',name='alpha',revision=peer['revision']))
    assert manual.status_code==200 and 'Manual check results' in manual.text and manual.text.count('42 ms')>=2
    assert board(con)['clients'][0]['state']==peer['state']
    form = dict(action='preview',iface='awg0',token=board(con)['token'],csrf=csrf,**dict(ctl.MON_DEFAULT,fail=4))
    assert client.post(root,data=dict(form,csrf='bad')).status_code==403
    assert client.post(root,data=form).status_code==200
    assert ctl.monitor_policy(con)['fail']==3
    assert client.post(root,data=dict(form,action='policy'),follow_redirects=False).status_code==303
    assert ctl.monitor_policy(con)['fail']==4
    update = dict(action='device',csrf=csrf,folder='hosts',revision=board(con)['clients'][0]['revision'],
                  host='192.0.2.10',label='NAS')
    r=client.post(base+'/monitor',data=update,headers={'Accept':'application/json'})
    assert 'folder=hosts' in r.json()['url']
    assert client.post(base+'/monitor',data=update,headers={'Accept':'application/json'}).status_code==409
    assert 'NAS' in client.get(base+'?tab=settings&folder=hosts').text
    work = dict(action='work',scope='client',label='alpha',iface='awg0',duration=900,reason='test',
                id=0,version=0,token=board(con)['token'],csrf=csrf)
    assert client.post(root,data=work).status_code==200
    assert 'test' in client.get(root+'?view=work').text
    monkeypatch.setattr(app,'is_admin',lambda req:False)
    assert client.get(root).status_code==403
    assert client.post(root,data=work).status_code==403
    assert client.post(base+'/monitor',data=update).status_code==403
