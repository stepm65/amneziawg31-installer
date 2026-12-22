"""Monitoring 1.14.1 regression coverage using the real SQLite controller."""
import time
import pytest
from test_monitor140 import board, change, ctl, enable, token
from test_monitor140 import monitored, diagnostic_db, ui  # noqa: F401


def test_reports_and_service(monitored):
    app,client,db = monitored
    for lang in ('ru','en'):
        client.cookies.set('awg31_lang',lang)
        for query in ('guide','service','service&mode=alerts','service&mode=inspect','reports',
                      'reports&mode=detail&server=awg0&name=alpha','reports&mode=export'):
            page = client.get('/monitor?view='+query)
            assert page.status_code==200 and 'Camera <test>' not in page.text and 'TEST_ONLY' not in page.text
            assert 'mb_' not in page.text.split('id="mb-root"')[-1].split('</main>')[0]
    assert client.get('/monitor?view=reports&since=bad').status_code==400
    assert client.get('/monitor?view=reports&until=2020-04-04T20:00').status_code==400
    data = client.get('/monitor?view=reports&mode=export&download=1')
    assert data.content.startswith(b'\xef\xbb\xbf') and 'alpha;awg0;' in data.text
    raw = client.get('/monitor?view=reports&mode=export&download=1&columns_csv=1&includeip=1&sep=comma&encoding=utf8')
    assert raw.text.startswith('alpha,awg0,'+board(db)['clients'][0]['ip'])
    csrf = token(client.get('/monitor'))
    opts = dict(action='health',iface='awg0',csrf=csrf,queue=3,cycles=5,stale=180,show=1,telegram=1)
    assert client.post('/monitor',data=opts).status_code==200
    assert ctl.monitor_thresholds(db)==dict(queue=3,cycles=5,stale=180,show=True,telegram=True,recovery=False,queueon=False,staleon=False)
    assert client.post('/monitor',data=dict(opts,csrf='bad')).status_code==403
    assert client.post('/monitor',data=dict(opts,cycles='x')).status_code==400
    assert board(db)['health']['cycles'][0]['done']==2


def test_probe_and_policy(monitored,monkeypatch):
    app,client,db = monitored
    change(db,'limits',inherit=False,rules=dict(ctl.MON_DEFAULT,packets=50))
    checks = []
    def ping(addr,n):
        checks.append((addr,n))
        return [14]*n
    monkeypatch.setattr(ctl,'quality_ping',ping)
    p = board(db)['clients'][0]
    data = dict(csrf=token(client.get('/monitor')),action='probe',scope='vpn',iface='awg0',name=p['name'],revision=p['revision'])
    assert client.post('/monitor',data=dict(data,csrf='bad')).status_code==403
    assert client.post('/monitor',data=data).json()['ok']
    assert checks==[(p['ip'],50)]
    current = board(db)['clients'][0]
    assert current['state']==p['state'] and current['manual'][p['ip']]['avg']==14
    assert client.post('/monitor',data=dict(data,scope='all')).json()['ok']
    assert len(checks)==3
    with pytest.raises(ValueError):
        ctl.monitor_rules(dict(ctl.MON_DEFAULT,packets=21))


def test_percentile_exclusion_and_gaps(diagnostic_db):
    db = diagnostic_db
    enable(db)
    p = ctl.peer_rows(db)[0]
    key = ctl.diagnostic_key(p)
    start = int(time.time())-1800
    values = list(range(1,21))+[None,22,None,24]
    for i,avg in enumerate(values):
        db.execute('INSERT INTO link_samples VALUES(?,?,?,?,?,?,?)',
                   (key,p['ip'],start+i*60,60,avg,0,100 if avg is None else 0))
    db.execute('INSERT INTO link_samples VALUES(?,?,?,?,?,?,?)',(key,p['ip'],start+1800,60,100,0,0))
    window = dict(start=start+20*60,finish=start+21*60,reason='test',members=[key])
    m = ctl.monitor_metrics(db,key,p['ip'],start,start+1800,[window])
    assert m['p95']==24 and m['minimum']==1 and m['maximum']==100
    assert m['summary'][:2]==[25,23] and m['outside']==[24,23]
    assert m['gaps']==6 and m['total']==1 and m['downtime']==60 and m['planned'][0]['seconds']==60
    edge = dict(window,start=start+20*60+30)
    m = ctl.monitor_metrics(db,key,p['ip'],start,start+21*60,[edge])
    assert m['downtime']==30 and m['restored'] is None and m['cutshort']==[edge['start']]


def test_telegram_grouping_and_pause(monkeypatch):
    from awg31bot import Bot
    bot = Bot.__new__(Bot)
    now = [1000]
    bot.clock = lambda:now[0]
    bot.state = {}
    sent = []
    bot.notify = sent.append
    opts = dict(grouping=dict(enabled=True,count=2,window=60,down=True,full=True,partial=False),
                mute=dict(scope='group',iface='awg0',name='Office',until=1200))
    bot.config = dict(lang='en',monitor_options=opts)
    def event(name,kind='mon_down',**kw):
        bot.monitor_event(kind,'awg0/'+name,dict(name=name,at=now[0],since=950,first=990,group='Office',count=3,**kw))
    event('alpha')
    event('beta')
    assert not sent
    now[0]+=60
    bot.flush_link_alerts(now[0])
    assert len(sent)==1 and 'alpha, beta' in sent[0]
    event('alpha',reminder=True)
    event('alpha','mon_back')
    assert len(sent)==1
    event('beta','mon_back')
    assert 'restored' in sent[-1]
    now[0]+=150
    event('alpha',reminder=True)
    assert len(sent)==3
    bot.service_alerts({'awg0':dict(condition='queue',recovery=True)})
    bot.service_alerts({'awg0':dict(condition='queue',recovery=True)})
    bot.service_alerts({'awg0':dict(condition='ok',recovery=True)})
    assert len(sent)==5 and 'resumed' in sent[-1]


def test_live_monitor_controls(monitored):
    from test_csp_browser import serve_from, launch
    runtime = pytest.importorskip('playwright.sync_api')
    _,client,_ = monitored
    serve = serve_from(client)
    def handle(route):
        req = route.request
        if req.method=='GET':
            return serve(route)
        reply = client.post('/monitor',content=req.post_data,headers={'content-type':req.headers['content-type']})
        route.fulfill(status=reply.status_code,content_type='application/json',body=reply.content)
    errors = []
    with runtime.sync_playwright() as pw:
        browser = launch(pw,'chromium')
        page = browser.new_page()
        page.set_default_timeout(6000)
        page.route('http://panel.test/**',handle)
        page.on('pageerror',lambda e: errors.append(str(e)))
        for width in (1440,390):
            page.set_viewport_size(dict(width=width,height=820))
            for path in ('reports','reports&mode=export','service','service&mode=alerts','policy','guide','overview'):
                page.goto('http://panel.test/monitor?view='+path)
                assert page.locator('#mb-root').is_visible()
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth+1'),(path,width)
                if path=='policy':
                    page.locator('[name=packets][value="50"]').check()
                    assert '2 %' in page.locator('[data-mx-step]').inner_text()
            page.locator('.mx-state summary').first.click()
            assert page.locator('.mx-state .mb-box').first.is_visible()
            page.locator('.mx-state summary').first.click()
            page.locator('[data-mx-pick]').first.check()
            page.locator('[name=scope][value=vpn]').check()
            page.locator('[data-mx-start]').click()
            page.locator('[data-mx-results] div').wait_for()
            # Not wait_for_function: it evaluates its string on the page, which the CSP forbids.
            runtime.expect(page.locator('[data-mx-start]')).to_be_enabled()
            assert '93' in page.locator('[data-mx-results]').inner_text()
            assert 'LAN' not in page.locator('[data-mx-results]').inner_text()
            assert page.locator('[data-mx-pick]').first.is_checked()
            page.locator('[data-mx-clear]').click()
            assert not page.locator('[data-mx-batch]').is_visible()
        assert not errors
        browser.close()
