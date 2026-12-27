"""Client monitor, connection history and UDP observation on simulated peers."""
import json
import socket
import struct
import time

import pytest

from test_controller import ctl
from test_diagnostics111 import diagnostic_db, quality_ui  # noqa: F401
from test_workflows import token, ui  # noqa: F401


def settings(con):
    peer = ctl.peer_rows(con)[0]
    return dict(name=peer['name'],revision=ctl.network_revision(peer),host='192.0.2.9',
                interval=60,loss=10,rtt=150,enabled=True,notify=True)


def test_opt_in_and_validation(diagnostic_db,monkeypatch):
    con = diagnostic_db
    monkeypatch.setattr(ctl,'quality_ping',lambda *a:pytest.fail('not enabled'))
    assert ctl.monitor_run()==[]
    cfg = settings(con)
    for bad in (dict(host='192.0.2.8'),dict(host='127.0.0.1'),dict(host='8.8.8.8'),dict(host='192.0.2.15'),
                dict(host='-I eth0'),dict(loss=True),dict(rtt=0),dict(interval=1),dict(revision='changed')):
        with pytest.raises(ValueError):
            ctl.monitor_set(con,dict(cfg,**bad))
    ctl.monitor_set(con,cfg)
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:False)
    assert ctl.monitor_run()==[]
    assert not con.execute('SELECT * FROM link_view').fetchall()
    assert json.loads(ctl.peer_rows(con)[0]['monitor_state'])['192.0.2.9']['status']=='unknown'
    ctl.monitor_set(con,dict(cfg,enabled=False))
    assert ctl.peer_rows(con)[0]['monitor']=='{}'


def test_samples_thresholds_recovery_and_stale_results(diagnostic_db,monkeypatch):
    con = diagnostic_db
    cfg = settings(con)
    ctl.monitor_set(con,cfg)
    clock = [int(time.time())]
    monkeypatch.setattr(ctl._time,'time',lambda:clock[0])
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:([None] if addr==cfg['host'] else [15])*n)
    for i in range(4):
        assert ctl.monitor_run()==([['mon_down','alpha · LAN']] if i==2 else [])
        assert ctl.monitor_run()==[]
        clock[0]+=60
    monkeypatch.setattr(ctl,'quality_ping',lambda addr,n:[20]*n)
    assert ctl.monitor_run()==[['mon_back','alpha · LAN']]
    p = dict(ctl.peer_rows(con)[0],monitor=cfg)
    data = ctl.monitor_read(con,p,dict(monitor='1h'))['targets']
    assert data[p['ip']]['summary']==[5,5,16,0,0]
    assert data[cfg['host']]['summary']==[5,1,20,0,80]
    assert data[cfg['host']]['outages'][0][1]==clock[0]
    assert data[cfg['host']]['downtime']==data[cfg['host']]['longest']==240
    assert data[cfg['host']]['restored']==clock[0]
    assert data[p['ip']]['downtime']==0 and data[p['ip']]['restored'] is None
    assert ctl.monitor_result({'count':2,'at':clock[0]},dict(loss=10,avg=10),cfg,clock[0]+60)[1]=='mon_poor'
    con.execute("UPDATE clients SET public_key='new'")
    assert ctl.peer_rows(con)[0]['monitor_state']=='{}'
    assert ctl.monitor_read(con,dict(p,public_key='new'),dict(monitor='24h'))['targets'][p['ip']]['summary'][0]==0


def test_the_last_three_checks_are_kept_for_the_colour():
    options, state, now = dict(interval=60,loss=5,rtt=200), {}, 1_800_000_000
    def check(avg,loss=0,step=60):
        nonlocal state, now
        now += step
        state,_ = ctl.monitor_result(state,dict(avg=avg,loss=loss),options,now)
        return state['recent']
    for avg in (10,20,30,40): check(avg)
    assert state['recent']==[[20,0],[30,0],[40,0]]
    assert check(None,100)==[] and check(50,1)==[[50,1]]          # after an outage the mean starts anew
    assert check(60,step=600)==[[60,0]]                              # and after a gap in the checks


def test_connections_privacy_and_ip_changes(diagnostic_db,monkeypatch):
    con = diagnostic_db
    ctl.monitor_set(con,settings(con))
    p = ctl.peer_rows(con)[0]
    now = int(time.time())
    prefs = dict(history=False,retention_days=30,masking='none')
    monkeypatch.setattr(ctl,'logging_settings',lambda:prefs)
    def observe(endpoint,age):
        return ctl.record_connections(con,[p],{'abc':dict(handshake=now-age,endpoint=endpoint)},now-age,prefs)
    observe('192.0.2.2:1111',100)
    assert not con.execute('SELECT * FROM link_events').fetchall()
    prefs['history']=True
    observe('192.0.2.2:1111',90)
    observe('192.0.2.2:1111',90)
    assert not observe('192.0.2.2:2222',65)
    assert observe('192.0.2.3:3333',40)==[['mon_ip','alpha']]
    query = dict(monitor='events',group='address')
    assert [r['kind'] for r in ctl.monitor_read(con,p,query)['events']]==['ip','port']
    prefs['masking']='partial'
    observe('192.0.2.5:4444',10)
    data = ctl.monitor_read(con,p,dict(monitor='events'))
    assert len(data['events'])==1 and data['events'][0]['address']=='192.0.2.x'
    assert '4444' not in data['events'][0]['address']
    ctl.clear_links(con,p)
    assert not con.execute('SELECT * FROM link_events').fetchall()


def test_udp_both_directions_and_ambiguous_endpoint():
    def packet(out):
        peer,server = socket.inet_aton('192.0.2.5'),socket.inet_aton('198.51.100.1')
        ips = server+peer if out else peer+server
        ports = (45678,1111) if out else (1111,45678)
        raw = b'\x45'+bytes(8)+b'\x11'+bytes(2)+ips+struct.pack('!HHHH',*ports,88,0)
        return ctl.udp_packet(raw,('ens3',0x800,4 if out else 0),45678)
    ep='192.0.2.5:1111'
    assert packet(True)==(ep,1,80) and packet(False)==(ep,0,80)
    peers={'a':'phone','b':'router'}
    counts={ep:[14,8],'192.0.2.5:2222':[9,0]}
    stats={'a':dict(endpoint=ep,handshake=10)}
    result=ctl.udp_snapshot(peers,'phone',{},stats,counts,'partial')
    assert result['fresh'] and result['known']==[['phone','192.0.2.x',14,8]]
    assert result['unknown']==[['','192.0.2.x',9,0]]
    stats['b']=stats['a']
    result=ctl.udp_snapshot(peers,'phone',stats,stats,counts,'none')
    assert not result['fresh'] and len(result['unknown'])==2
    assert result['known'][0][2:]==[None,None]
    with pytest.raises(ValueError):
        ctl.udp_control(dict(token='../bad',phase='stop'))


def link_ui(ui,monkeypatch):
    app,client,_,path = quality_ui(ui,monkeypatch)
    base = app.ctl
    calls=[]
    def fake(op,data=None):
        if op=='probe':
            calls.append(data)
            return dict(status='done',elapsed=30,fresh=True,latest=1720000000,
                        known=[['alpha','192.0.2.1:12345',98,78]],unknown=[['','192.0.2.1:34567',12,0]])
        result=base(op,data)
        if op=='client-check':
            if data.get('monitor')=='events':
                result['link']=dict(enabled=True,mode='none',events=[
                    dict(kind='ip',at=1720000000,address='192.0.2.1:12345',before='192.0.2.2:5555')])
            else:
                result['link']=dict(start=1720000000,end=1720003600,bucket=60,targets={
                    '10.77.10.2':dict(summary=[3,2,42,2,33],points=[[1,40,0,0],[2,None,100,1],[3,44,0,0]],
                                      total=1,outages=[[1720000120,1720000180,1720000120]])})
        return result
    monkeypatch.setattr(app,'ctl',fake)
    return app,client,calls,path


def test_target_filter_and_replies_legend(ui,monkeypatch):
    app,client,_,path=link_ui(ui,monkeypatch)
    original=app.ctl
    def fake(op,data=None):
        state=original(op,data)
        if op=='client-check':
            state['link']['targets']['192.0.2.9']=dict(summary=[1440,1440,93.2,0.3,0],
                points=[[0,93.2,0,0]],total=0,outages=[])
        return state
    monkeypatch.setattr(app,'ctl',fake)
    url=path+'?view=monitor&period=24h&target=192.0.2.9'
    page=client.get(url)
    assert 'Нет ответа' not in page.text and 'Без ответа —' not in page.text
    assert '1440 из 1440' in page.text and '100,00 %' in page.text
    assert 'UTC UTC' not in page.text and page.text.count('1440 из 1440')==1
    assert 'period=7d&amp;target=192.0.2.9' in page.text
    assert 'view=outages&amp;period=24h&amp;target=192.0.2.9' in page.text
    report=client.get(url+'&report=true').text
    assert 'LAN · 192.0.2.9' in report and 'VPN · 10.77.10.2' not in report
    assert 'Без ответа — 1' in client.get(path+'?view=monitor').text


def test_monitor_web(ui,monkeypatch):
    app,client,calls,path=link_ui(ui,monkeypatch)
    detail=path.split('/diagnostics')[0]
    page=client.get(detail)
    assert 'link-settings' in page.text
    form=dict(csrf=token(page),enabled='on',interval='60',rtt='150',loss='10')
    assert client.post(detail+'/monitor',data=form,follow_redirects=False).status_code==303
    assert client.post(detail+'/monitor',data=dict(form,csrf='invalid')).status_code==403
    for view in ('monitor','connections'):
        assert 'id="q-dialog"' in client.get(path+'?view='+view).text
        report=client.get(path+'?view='+view+'&report=true')
        assert report.status_code==200 and 'no-store' in report.headers['cache-control']
        assert 'abc' not in report.text and 'UTC' in report.text
        assert client.get(path+'?view='+view+'&period=bad').status_code==400
    assert 'link-udp' in client.get(path+'?view=udp').text and not calls
    body=dict(csrf=token(page),phase='start',token='a'*32)
    assert client.post(path+'/udp',data=dict(body,token='bad')).status_code==400
    assert '192.0.2.1:34567' in client.post(path+'/udp',data=body).json()['html']
    assert calls[0]['interface']=='awg0'
    monkeypatch.setattr(app,'is_admin',lambda r:False)
    assert client.get(path+'?view=connections').status_code==403
    assert client.post(path+'/udp',data=body).status_code==403
