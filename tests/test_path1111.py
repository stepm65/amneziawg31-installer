"""One-click peer path diagnostics. All local tests use simulated peers and counters."""
import ipaddress
import json
import socket
import struct
import time
from types import SimpleNamespace

import pytest

from test_controller import ctl
from test_diagnostics111 import diagnostic_db, quality_ui  # noqa: F401
from test_workflows import token, ui  # noqa: F401


A, B = '10.77.10.2','10.77.10.3'
TOKEN = 'a'*32


def sample_path(counts=(12,10)):
    return dict(status='done',names=['alpha','gamma'],ips=[A,B],ages=[18,24],counts=counts,
                routes=True,forward=True,firewall=['accept','accept'],
                pings=[dict(status='ok',received=10,avg=93.2),dict(status='ok',received=10,avg=87.1)])


@pytest.mark.parametrize('rule,want',[
    ('-i awg0 -o awg+ -s 10.77.10.0/24 -j DROP','drop'),
    ('-s 10.77.10.2/32 -d 10.77.10.3/32 -j REJECT --reject-with icmp-port-unreachable','reject'),
    ('-i eth0 -j DROP','accept'),
    ('-s 192.0.2.0/24 -p tcp -j DROP','accept'),
    ('-d 10.77.10.2/32 -j DROP','accept'),
    ('-i awg0 -o awg0 -j ACCEPT','accept'),
    ('-m comment --comment "custom rule" -j DROP','drop'),
    ('-m conntrack --ctstate ESTABLISHED -j ACCEPT','accept'),
    ('-i awg0 -j CUSTOM','unknown'),
    ('! -i awg0 -j DROP','unknown'),
    ('-p tcp -j ACCEPT','accept'),  # all remaining protocols also reach ACCEPT
    ('-p tcp -j DROP','unknown'),
])
def test_first_applicable_forward_rule(monkeypatch,rule,want):
    monkeypatch.setattr(ctl,'IFACE','awg0')
    rules = '-P FORWARD DROP\n-A FORWARD '+rule+'\n-A FORWARD -i awg0 -o awg0 -j ACCEPT'
    assert ctl.forward_decision(rules,A,B)==want


def test_direction_and_policy(monkeypatch):
    def rules(argv,**kw):
        assert argv==['iptables','-w','1','-t','filter','-S']
        return SimpleNamespace(stdout='-P FORWARD DROP\n-A FORWARD -s '+A+' -d '+B+' -j ACCEPT')
    monkeypatch.setattr(ctl.shutil,'which',lambda cmd: None)
    monkeypatch.setattr(ctl.subprocess,'run',rules)
    assert ctl.path_firewall([dict(ip=A),dict(ip=B)])==['accept','drop']
    assert ctl.forward_decision('',A,B)=='unknown'


def test_observation_filters_duplicates_and_ignores_server(monkeypatch):
    peers=[dict(ip=A),dict(ip=B)]
    def packet(a,b,kind=4):
        header = bytes([69])+bytes(11)+ipaddress.ip_address(a).packed+ipaddress.ip_address(b).packed
        return header,('awg0',0x0800,kind)
    packets=[packet(A,B,0),packet(A,B),packet(B,A),packet(A,B),
             packet(A,'10.77.10.1'),packet('10.77.10.1',B),packet(B,'10.77.10.5')]
    class Counter:
        dropped=0
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def bind(self,value): assert value==('awg0',3)
        def settimeout(self,value): assert value<=0.5
        def recvfrom(self,n):
            assert n==20
            return packets.pop(0)
        def getsockopt(self,*args): return struct.pack('II',7,self.dropped)
    monkeypatch.setattr(ctl,'IFACE','awg0')
    monkeypatch.setattr(socket,'AF_PACKET',17,raising=False)
    monkeypatch.setattr(socket,'PACKET_OUTGOING',4,raising=False)
    monkeypatch.setattr(socket,'socket',lambda *args:Counter())
    monkeypatch.setattr(ctl,'_time',SimpleNamespace(monotonic=lambda:0 if packets else 16))
    assert ctl.path_observe(peers,15)==[2,1]
    Counter.dropped=1
    assert ctl.path_observe(peers,15) is None


def test_pair_and_progress(diagnostic_db,monkeypatch):
    con=diagnostic_db
    con.execute("""INSERT INTO clients(name,ip,public_key,private_key,psk,created_at)
                   VALUES ('gamma','10.77.10.3','def','test','test','2026')""")
    con.commit()
    data=dict(path='check',token=TOKEN,source='alpha',destination='gamma')
    peers=ctl.path_targets(con,data)
    assert [p['target'] for p in peers]==[A,B]
    for change in (dict(host='192.0.2.9'),dict(source='gamma'),dict(destination='other'),
                   dict(seconds=50),dict(token='bad'),dict(source='10.77.10.1')):
        with pytest.raises(ValueError):
            ctl.path_targets(con,dict(data,**change))
    monkeypatch.setattr(ctl,'trial_index',lambda:2)
    monkeypatch.setattr(ctl,'live_stats',lambda:{k:dict(handshake=int(time.time()),endpoint='demo') for k in ('abc','def')})
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:True)
    monkeypatch.setattr(ctl,'peer_path',lambda a,b:dict(routes=True,forward=True))
    monkeypatch.setattr(ctl,'path_firewall',lambda p:['accept']*2)
    def ping(addr,n):
        assert addr in (A,B) and n==10
        return [None]*10 if addr==A else [2.4]*9+[None]
    monkeypatch.setattr(ctl,'quality_ping',ping)
    def write(path,text):
        path.write_text(text)
        assert ctl.path_progress(dict(path='progress',token=TOKEN))['status']=='running'
        assert ctl.path_progress(dict(path='progress',token='b'*32))['status']=='waiting'
    monkeypatch.setattr(ctl,'atomic_write',write)
    monkeypatch.setattr(ctl,'path_observe',lambda p,end:[0,0])
    result=ctl.path_check(peers,TOKEN)
    assert result['status']=='done' and result['counts']==[0,0]
    assert [p['received'] for p in result['pings']]==[0,9]
    assert not ctl.trial_path('.path').exists() and 'demo' not in json.dumps(result)
    def observe(pair,end):
        assert pair==peers and 59 < end-time.monotonic() <= 60
        return [7,0]
    monkeypatch.setattr(ctl,'path_observe',observe)
    monkeypatch.setattr(ctl,'quality_ping',lambda *args:pytest.fail('observation must not ping'))
    monkeypatch.setattr(ctl,'path_firewall',lambda *args:pytest.fail('observation must not repeat firewall checks'))
    assert ctl.path_targets(con,dict(data,path='observe'))==peers
    with pytest.raises(ValueError):
        ctl.path_targets(con,dict(data,path='observe',seconds=120))
    measured = ctl.path_check(peers,TOKEN,observe=True)
    assert measured['counts']==[7,0] and 'pings' not in measured
    monkeypatch.setattr(ctl,'trial_read',lambda:{'status':'running'})
    assert ctl.path_check(peers,TOKEN)=={'status':'busy'}


def test_path_admin_post_and_verdicts(ui,monkeypatch):
    app,client,calls,path=quality_ui(ui,monkeypatch)
    original=app.ctl
    payload=sample_path()
    def fake(op,data=None):
        if op=='client-mtu':
            calls.append(data)
            return payload
        return original(op,data)
    monkeypatch.setattr(app,'ctl',fake)
    url=path+'/path'
    page=client.get(path+'?view=path&destination=gamma')
    assert not calls and 'Автоматическая проверка' in page.text
    fields=dict(source='alpha',destination='gamma',csrf=token(page),token=TOKEN)
    def run(**changes):
        return client.post(url,data=dict(fields,**changes))
    assert run(csrf='x').status_code==403 and run(destination='alpha').status_code==400 and not calls
    assert 'Зафиксирован двусторонний обмен' in run().json()['html']
    assert calls[-1]==dict(interface='awg0',path='check',token=TOKEN,source='alpha',destination='gamma')
    payload.update(status='running')
    assert 'двусторонний обмен' not in run(phase='progress').json()['html']
    assert calls[-1]==dict(interface='awg0',path='progress',token=TOKEN)
    payload.update(status='done',counts=[0,0])
    assert 'Проверки на сервере пройдены' in run().json()['html']
    assert run().json()['extend']
    assert '60 с' in run(phase='observe').json()['html']
    assert calls[-1]['path']=='observe'
    payload.update(counts=None)
    assert 'Статистика обмена недоступна' in run().json()['html']
    payload.update(counts=[0,5])
    assert 'только в одну сторону' in run().json()['html']
    payload.update(counts=[0,0],firewall=['unknown','unknown'])
    assert 'Проверки на сервере пройдены' not in run().json()['html']
    payload.update(counts=[15,15])
    assert 'FORWARD · пакеты проходят в обе стороны' in run().json()['html']
    payload.update(firewall=['accept','drop'])
    assert not run().json()['extend']
    assert 'DROP от 10.77.10.3 к 10.77.10.2' in run().json()['html']
    payload.update(firewall=['accept','accept'])
    payload['pings'][1].update(received=0,avg=None)
    assert 'Нет ответов на ping сервера от gamma' in run().json()['html']
    monkeypatch.setattr(app,'is_admin',lambda r:False)
    assert run().status_code==403 and run(phase='progress').status_code==403
