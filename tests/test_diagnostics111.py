"""On-demand diagnostics only use verified routes and retain per-peer results for 30 days."""
import json
import time
from types import SimpleNamespace

import pytest

from test_controller import base_config, ctl
from test_workflows import token, ui  # noqa: F401


@pytest.fixture
def diagnostic_db(tmp_path, monkeypatch):
    monkeypatch.setattr(ctl,'DB',tmp_path/'state.sqlite3')
    monkeypatch.setattr(ctl,'LOCK',tmp_path/'control.lock')
    monkeypatch.setattr(ctl,'TRIAL_RUN',tmp_path)
    monkeypatch.setattr(ctl,'IFACE','awg0')
    con = ctl.get_conn(create=True)
    ctl.put_settings(con,base_config())
    con.execute("""INSERT INTO clients(name,ip,public_key,private_key,psk,created_at,routed_subnets)
                   VALUES ('alpha','10.77.10.2','abc','test','test','2026','192.0.2.8/29')""")
    con.commit()
    for attr in ('LOCK_EX','LOCK_NB'):
        monkeypatch.setattr(ctl.fcntl,attr,1,raising=False)
    monkeypatch.setattr(ctl.fcntl,'flock',lambda *args:None,raising=False)
    monkeypatch.setattr(ctl,'interface_mtu',lambda:1280)
    monkeypatch.setattr(ctl,'live_stats',lambda:{'abc':{'endpoint':'192.0.2.1:1111'}})
    yield con
    con.close()


def test_ping_parser(monkeypatch):
    output = ['64 bytes from 10.77.10.2: icmp_seq=3 ttl=64 time=5.1 ms',
              '64 bytes from 10.77.10.2: icmp_seq=1 ttl=64 time=10 ms',
              '64 bytes from 10.77.10.2: icmp_seq=1 ttl=64 time=11 ms (DUP!)',
              '64 bytes from 10.77.10.2: icmp_seq=4 ttl=64 time=6.1 ms',
              '20 packets transmitted, 3 received, +1 duplicates, 85% packet loss']
    def ping(args, **kw):
        assert args==['ping','-4','-n','-I',ctl.IFACE,'-c','20','-i','0.2','-W','1','-w','8','10.77.10.2']
        assert kw['timeout']==10 and kw['env']['LC_ALL']=='C'
        return SimpleNamespace(returncode=1,stdout='\n'.join(output))
    monkeypatch.setattr(ctl.subprocess,'run',ping)
    result = ctl.quality_ping('10.77.10.2')
    assert result==[10,None,5.1,6.1]+[None]*16
    assert ctl.quality_summary(result)==dict(minimum=5.1,maximum=10,avg=7.07,jitter=1.0,loss=85,received=3)
    output[:]=['20 packets transmitted, 0 received, 100% packet loss']
    assert ctl.quality_summary(ctl.quality_ping('10.77.10.2'))['jitter'] is None
    output[:]=['ping failed']
    with pytest.raises(RuntimeError):
        ctl.quality_ping('10.77.10.2')


def test_quality_scope_and_history(diagnostic_db, monkeypatch):
    con = diagnostic_db
    def host(ip):
        return ctl.mtu_target(con,dict(name='alpha',mode='extended',host=ip))[0]
    for ip in ('192.0.2.8','192.0.2.15','192.0.2.16','127.0.0.1','-w 2'):
        with pytest.raises(ValueError):
            host(ip)
    peer = dict(host('192.0.2.9'),name='alpha')
    sent = []
    def probe(ip):
        sent.append(ip)
        return [5]*19 + [None if ip==peer['target'] else 5]
    monkeypatch.setattr(ctl,'quality_ping',probe)
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:False)
    assert ctl.client_quality('alpha',peer)['status']=='route' and not sent
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:True)
    assert ctl.client_quality('alpha',peer)['status']=='ok'
    assert sent==[peer['ip'],peer['target']]
    result, = ctl.diagnostic_history(con,peer)
    assert result['loss']==5 and result['reference']==20 and 'abc' not in json.dumps(result)
    assert not ctl.diagnostic_history(con,dict(peer,public_key='other'))
    assert not ctl.diagnostic_history(con,dict(peer,ip='10.77.10.3'))
    assert not ctl.diagnostic_save('alpha',dict(peer,public_key='stale'),result)
    ctl.record_mtu('alpha',peer,dict(samples=[[1280,3]],live=1280,mode='quick',status='pass',candidate=1280))
    ctl.record_mtu('alpha',peer,dict(samples=[[1392,10]],live=1280,mode='trial',status='complete',best=1392,candidate=1380))
    trial, quick, latest = ctl.diagnostic_history(con,peer)
    assert trial['candidate']==1380 and trial['best']==1392 and quick['best']==1280
    assert ctl.diagnostic_history(con,peer,latest=True)==[latest]
    assert ctl.diagnostic_history(con,peer,ids=[trial['id'],quick['id']])==[trial,quick]
    con.execute('UPDATE diagnostics SET at=?',(time.time()-31*86400,))
    assert not ctl.diagnostic_history(con,peer)


def test_reference_precedes_route_change(diagnostic_db, monkeypatch):
    peer = ctl.mtu_target(diagnostic_db,dict(name='alpha',mode='extended',host='192.0.2.9'))[0]
    active = iter([True,False])
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:next(active))
    def probe(address):
        assert address==peer['ip']
        return [5]*20
    monkeypatch.setattr(ctl,'quality_ping',probe)
    assert ctl.client_quality('alpha',peer)['status']=='route'
    monkeypatch.setattr(ctl,'trial_read',lambda:{'status':'running'})
    assert ctl.client_quality('alpha',peer)['status']=='busy'


def test_path_is_bidirectional_and_passive(monkeypatch):
    a,b = dict(ip='10.77.10.2'),dict(ip='10.77.10.3')
    seen = []
    def route(*args):
        seen.append(args)
        return '[{"dev":"awg0"}]' if len(seen)==1 else '[{"dev":"eth0"}]'
    monkeypatch.setattr(ctl,'IFACE','awg0')
    monkeypatch.setattr(ctl,'run',route)
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:True)
    monkeypatch.setattr(ctl.Path,'read_text',lambda self:'1')
    assert ctl.peer_path(a,b)==dict(forward=True,routes=False)
    assert [cmd[5:] for cmd in seen]==[(b['ip'],'from',a['ip'],'iif','awg0'),(a['ip'],'from',b['ip'],'iif','awg0')]


def quality_ui(ui,monkeypatch):
    app,client,_ = ui
    base = app.ctl
    calls = []
    target = '10.77.10.2'
    def row(i,ip=target):
        return dict(kind='quality',id=i,ts=time.time()-60*i,target=ip,reference=None,values=[i]*20,
                    **ctl.quality_summary([i]*20))
    entries = [row(3),row(2),row(1,'192.0.2.9')]
    def fake(op,data=None):
        if op=='client-check':
            state = base('list',data)
            first = state['clients'][0]
            first.update(public_key='abc',live_peer=True,routed_subnets='192.0.2.8/29',stats={'handshake':time.time()})
            state['clients'].append(dict(first,name='gamma',ip='10.77.10.3',routed_subnets=''))
            result = [m for m in entries if not data.get('ids') or m['id'] in data['ids']]
            state.update(live_mtu=1380,live_mss='off',quality=entries[0],measurements=result,interface_routes=['192.0.2.8/29'])
            if data.get('destination'):
                state['path']=dict(forward=True,routes=True)
            return state
        if op=='client-mtu':
            calls.append(data)
            return dict(status='ok')
        return base(op,data)
    monkeypatch.setattr(app,'ctl',fake)
    return app,client,calls,'/servers/awg0/clients/alpha/diagnostics'


def test_admin_only_and_comparison(ui,monkeypatch):
    app,client,calls,path = quality_ui(ui,monkeypatch)
    page = client.get(path)
    assert 'Качество связи' in page.text and 'Джиттер' in page.text and not calls
    assert client.post(path+'/quality',data={'csrf':'invalid'}).status_code==403
    assert not calls
    post = dict(csrf=token(page),host='192.0.2.9',ip='198.51.100.1')
    assert client.post(path+'/quality',data=post).status_code==200
    assert calls==[dict(name='alpha',interface='awg0',quality=True,host='192.0.2.9')]
    assert '3,0 мс' in client.get(path+'?report=true').text
    assert 'q-history' in client.get(path+'?view=history').text
    compare = path+'?view=compare&pick=3&pick='
    for bad in ('1','3','-1','a','2&pick=1'):
        assert client.get(compare+bad).status_code==400
    assert client.get(compare+'9').status_code==404
    report = client.get(compare+'2&report=true')
    assert '+1,0 мс' in report.text and 'abc' not in report.text
    assert 'no-store' in report.headers['cache-control']
    before = len(calls)
    dialog = client.get(path+'?view=path&destination=gamma').text
    assert 'Автоматическая проверка' in dialog and 'Связь между клиентами не подтверждена' not in dialog
    assert len(calls)==before
    assert client.get(path+'?view=path&destination=alpha').status_code==400
    client.cookies.set('awg31_lang','en')
    assert 'Compare measurements' in client.get(compare+'2').text
    monkeypatch.setattr(app,'is_admin',lambda r:False)
    assert 'quality' not in client.get(path+'?report=true').text
    assert 'id="quality"' not in client.get(path).text
    assert client.post(path+'/quality',data=post).status_code==403
    for view in ('history','compare','path'):
        assert client.get(path+'?view='+view).status_code==403
