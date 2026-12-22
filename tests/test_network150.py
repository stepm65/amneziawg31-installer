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
    for ip in ['127.0.0.1','192.0.2.8','192.0.2.23','192.0.2.17','10.77.10.3','']:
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


def bpf(program,packet,kind=4,proto=0x800):
    """Just enough of the kernel's classic BPF to run the filter without root."""
    import struct
    ops = [struct.unpack_from('HBBI',program,i) for i in range(0,len(program),8)]
    pc = acc = 0
    while True:
        code,yes,no,k = ops[pc]
        pc+=1
        if code==0x20:
            acc = {0xfffff004:kind,0xfffff000:proto}.get(k) if k>=0xfffff000 else struct.unpack_from('!I',packet,k)[0]
        elif code==0x54:
            acc&=k
        elif code==0x15:
            pc+=yes if acc==k else no
        else:
            assert code==0x06
            return k


def test_kernel_filter_keeps_only_forwarded_packets_of_saved_pairs():
    import ipaddress
    import struct
    def number(ip): return int(ipaddress.IPv4Address(ip))
    def packet(a,b): return struct.pack('!12xII',number(a),number(b))
    host,net = 0xffffffff,0xffffff00
    buckets = {(host,host):{(number('10.77.10.2'),number('10.77.10.3')):[]},
               (net,host):{(number('192.0.2.0'),number('10.77.10.9')):[],(number('198.51.100.0'),number('10.77.10.9')):[]}}
    program,size = ctl.nx_filter(buckets)
    assert len(program)==size*8
    for a,b,wanted in [('10.77.10.2','10.77.10.3',20),('10.77.10.3','10.77.10.2',0),('192.0.2.77','10.77.10.9',20),
                       ('198.51.100.1','10.77.10.9',20),('192.0.3.77','10.77.10.9',0),('192.0.2.77','10.77.10.8',0)]:
        assert bpf(program,packet(a,b))==wanted,(a,b)
    assert bpf(program,packet('10.77.10.2','10.77.10.3'),kind=0)==0          # received, not yet forwarded
    assert bpf(program,packet('10.77.10.2','10.77.10.3'),proto=0x86dd)==0
    # The largest allowed set (64 pairs, both directions) stays within the kernel's 4096 instructions.
    assert ctl.nx_filter({(host,host):{(i,i+1):[] for i in range(128)}})[1]<4096


class Sock:
    """A tunnel socket that overran: some packets were seen, the kernel dropped others."""
    packets = []
    def __init__(self,*args): self.left = list(self.packets)
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def bind(self,*args): pass
    def settimeout(self,*args): pass
    def setsockopt(self,*args): pass
    def getsockopt(self,*args):
        import struct
        return struct.pack('II',9,5)
    def recvfrom(self,size):
        import socket
        if not self.left: raise socket.timeout
        return self.left.pop(0),(ctl.IFACE,0x800,4)


def test_overrun_is_a_lower_bound_not_a_missing_link(diagnostic_db,monkeypatch):
    import socket
    import struct
    import ipaddress
    def packet(a,b): return struct.pack('!2xH8xII',100,int(ipaddress.IPv4Address(a)),int(ipaddress.IPv4Address(b)))
    pair = {7:[dict(scope='10.77.10.2/32'),dict(scope='10.77.10.3/32')]}
    monkeypatch.setattr(socket,'socket',Sock)
    Sock.packets = [packet('10.77.10.2','10.77.10.3'),packet('10.77.10.3','10.77.10.2')]
    rows = ctl.nx_transit(pair,.05)[7]
    assert [r[:2] for r in rows[:2]]==[[1,100],[1,100]] and rows[2] is True
    # One direction only: after an overrun that is not evidence of a one-way link.
    Sock.packets = Sock.packets[:1]
    assert ctl.nx_transit(pair,.05)=={}
    # The mark survives a longer interval and is gone with the next clean one.
    cfg = dict(opts=dict(ctl.NX_OPTIONS,interval=300))
    state = {}
    for i in range(5):
        state,_ = ctl.nx_sample(cfg,state,[[4,9,1],[4,9,1]]+([True] if i==1 else []),60*i+60)
    assert state['status']=='both' and state['rough'] and state['flows'][0][0]==20
    for i in range(5,10):
        state,_ = ctl.nx_sample(cfg,state,[[4,9,1],[4,9,1]],60*i+60)
    assert not state['rough']


def test_network_pages_fit_and_keep_buttons_right(monitored,monkeypatch):
    from test_csp_browser import serve_from, launch
    runtime = pytest.importorskip('playwright.sync_api')
    app,client,con = monitored
    second(con)
    pid = ctl.monitor_set(con,dict(action='nx-save',kind='hosts',a='alpha',b='beta',aip='192.0.2.9',bip='192.0.2.17',
                                   label='Main office and the remote warehouse',opts=ctl.NX_OPTIONS))['id']
    con.execute('INSERT INTO nx_samples VALUES(?,?,?)',(pid,int(ctl._time.time()),json.dumps(
        dict(status='both',flows=[[4000000,520000000,1],[38,4900,1]],rough=True))))
    con.commit()
    old = app.ctl
    def fake(op,data=None):
        state = old(op,data)
        if op=='list':
            state['clients'].append(dict(name='beta',ip='10.77.10.3',stats={},enabled=True,routed_subnets='192.0.2.16/29'))
        return state
    monkeypatch.setattr(app,'ctl',fake)
    client.cookies.set('awg31_lang','ru')
    errors = []
    with runtime.sync_playwright() as pw:
        browser = launch(pw,'chromium')
        for width in (1440,390):
            page = browser.new_page(viewport=dict(width=width,height=820))
            page.route('http://panel.test/**',serve_from(client))
            page.on('pageerror',lambda e: errors.append(str(e)))
            for path in ['/servers/awg0/network?view='+k for k in ('map','list','route','issues')]+[
                    '/monitor?view=pairs','/monitor?view=pairs&new=1',f'/monitor?view=pairs&server=awg0&id={pid}',
                    '/monitor?view=sites','/maintenance?tab=audit&network=1']:
                page.goto('http://panel.test'+path)
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),(path,width)
                # The main button of every visible form (and the swap button) ends where its form ends.
                gaps = page.evaluate("""[...document.querySelectorAll('.nx form .btn-primary[type=submit],.nx [data-nx-swap]')]
                    .filter(b=>b.offsetParent && !b.closest('details') && b.closest('form').offsetWidth>200)
                    .map(b=>Math.round(b.closest('form').getBoundingClientRect().right-b.getBoundingClientRect().right))""")
                assert all(0<=gap<=2 for gap in gaps),(path,width,gaps)
                if 'id=' in path:
                    assert '≥ 4000000' in page.locator('.mb-table').first.inner_text()
                if path.endswith('sites'):
                    table = page.locator('[data-nx-col=events] .mb-table').inner_text()
                    assert 'Нет ответа' in table and 'down' not in table
        browser.close()
    assert not errors
