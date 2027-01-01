"""1.12.1: on-demand samples, atomic selection changes, observed traffic and release history."""
import io
import json
import time

import pytest

from test_controller import ctl
from test_diagnostics111 import diagnostic_db  # noqa: F401
from test_monitor112 import link_ui, settings
from test_workflows import token, ui  # noqa: F401


def selection(con):
    return {p['name']:ctl.monitor_revision(p) for p in ctl.peer_rows(con)}


def test_group_atomicity_preserves_each_lan(diagnostic_db):
    con = diagnostic_db
    ctl.monitor_set(con,settings(con))
    con.execute("""INSERT INTO clients(name,ip,public_key,private_key,psk,created_at)
                   VALUES ('beta','10.77.10.3','def','test','test','2026')""")
    con.commit()
    before = selection(con)
    for changes in (dict(host='192.0.2.1'),dict(rtt=True),dict(interval=12),dict(notify=1),{},dict(loss=101)):
        with pytest.raises(ValueError):
            ctl.monitor_set(con,dict(selection=before,changes=changes))
    with pytest.raises(ValueError):
        ctl.monitor_set(con,dict(selection=dict(before,beta='changed'),changes=dict(enabled=False)))
    assert selection(con)==before
    for enable in (False,True):
        ctl.monitor_set(con,dict(selection=selection(con),changes=dict(enabled=enable,rtt=222)))
        a,b = [json.loads(p['monitor']) for p in ctl.peer_rows(con)]
        if enable:
            assert a['host']=='192.0.2.9' and a['notify'] and a['rtt']==222
            assert not b['host'] and not b['notify'] and b['rtt']==222
        else:
            assert a==b=={}


def test_manual_samples_do_not_advance_alerts(diagnostic_db,monkeypatch):
    con = diagnostic_db
    ctl.monitor_set(con,settings(con))
    monkeypatch.setattr(ctl,'mtu_route_active',lambda p:True)
    monkeypatch.setattr(ctl,'quality_ping',lambda ip,n:([None] if ip=='192.0.2.9' else [40])*n)
    peers = selection(con)
    result = ctl.monitor_now(peers)['results']['alpha']
    assert result['VPN']['avg']==40 and result['LAN']['loss']==100
    assert con.execute('SELECT count(*) FROM link_view').fetchone()[0]==2
    assert ctl.peer_rows(con)[0]['monitor_state']=='{}' and selection(con)==peers
    con.execute("UPDATE clients SET public_key='replaced'")
    con.commit()
    with pytest.raises(ValueError):
        ctl.monitor_now(peers)


def test_matrix_observation_privacy_and_stale_results(diagnostic_db,monkeypatch):
    monkeypatch.setattr(ctl,'trial_index',lambda:1)
    monkeypatch.setattr(ctl,'observe_flows',lambda peers,end:{(0,1):10})
    monkeypatch.setattr(ctl,'matrix_blocks',lambda peers,flows:[])
    assert ctl.monitor_matrix()['status']=='few'
    peers = [dict(name='alpha',ip='10.1.1.2',public_key='secret'),dict(name='beta',ip='10.1.1.3',public_key='other')]
    monkeypatch.setattr(ctl,'matrix_peers',lambda:peers)
    result = ctl.monitor_matrix()
    assert result['flows']==[(0,1)] and 'secret' not in json.dumps(result)
    assert result['counts']==[10]
    monkeypatch.setattr(ctl,'observe_flows',lambda peers,end:None)
    assert ctl.monitor_matrix()['status']=='error'
    rows = iter([peers,peers[:1]])
    monkeypatch.setattr(ctl,'matrix_peers',lambda:next(rows))
    monkeypatch.setattr(ctl,'observe_flows',lambda peers,end:{})
    assert ctl.monitor_matrix()['status']=='changed'


def test_release_pages_and_partial_history(ui,monkeypatch):
    app,_,_ = ui
    monkeypatch.setattr(app,'panel_version',lambda:'1.11.0')
    page1 = [dict(tag_name='v1.12.1',body='## Что нового\n- <script>\n## Install or update\nNo'),
             dict(tag_name='v1.12.0'),dict(tag_name='v9.0.0',draft=True),dict(tag_name='v8.0.0',prerelease=True)]
    page1 += [dict(tag_name='v0.9.9')]*26
    page2 = [dict(tag_name=v) for v in ['v1.11.1','v1.11.2','v1.11.0','v1.12.0']]
    files = lambda rows: [dict(x,assets=[dict(name=f"awg31-console-{x['tag_name']}.tar.gz{end}") for end in ('','.sha256')]) for x in rows]  # noqa: E731
    def urlopen(req,timeout):
        if '&page=' in req.full_url:
            assert req.full_url.endswith('&page=2')
            if not page2:
                raise TimeoutError()
            return io.BytesIO(json.dumps(files(page2)).encode())
        return io.BytesIO(json.dumps(files(page1)).encode())
    monkeypatch.setattr('urllib.request.urlopen',urlopen)
    t = lambda k:app.tr('ru',k)
    assert app._fetch_latest_release() and not app._latest['partial']
    html = app.release_range('1.11.0','v1.12.1',t,'ru')
    assert html.count('<details')==4 and html.count('<details open')==1
    assert html.index('v1.12.1')<html.index('v1.12.0')<html.index('v1.11.2')<html.index('v1.11.1')
    assert '&lt;script&gt;' in html and 'Install or update' not in html and 'v0.9.9' not in html
    page2.clear()
    assert app._fetch_latest_release() and app._latest['partial']
    assert t('rel_partial') in app.release_range('1.11.0','v1.12.1',t,'ru')


def test_actions_and_filters(ui,monkeypatch):
    app,client,_,path = link_ui(ui,monkeypatch)
    base = app.ctl
    calls = []
    def fake(op,data=None):
        if op=='monitor-now':
            calls.append(data)
            if data.get('matrix'):
                return dict(status='ok',at=100,peers=[],flows=[],blocked=[])
            return dict(status='ok',results={'alpha':{'VPN':dict(avg=42,loss=0)}})
        if op=='monitor-set':
            return dict(clients=[],pairs=[],items=[])
        state = base(op,data)
        if op in ('list','client-check'):
            p = state['clients'][0]
            p.update(monitor_revision='a'*32,monitor=dict(host='192.0.2.9',interval=60),
                     monitor_state={'at':int(time.time()),p['ip']:dict(status='ok',avg=10,loss=0),
                                    '192.0.2.9':dict(status='down',avg=None,loss=100)})
        return state
    monkeypatch.setattr(app,'ctl',fake)
    prefix = '/servers/awg0'
    page = client.get(prefix+'/clients')
    assert 'mon_all mon_down' in page.text and 'id="mon-batch"' in page.text
    assert '?flag=mon_down' in client.get(prefix+'/monitoring').text
    assert 'mon-single' in client.get(path+'?view=monitor').text
    assert 'mx-dialog' in client.get(prefix+'/network').text and not calls
    form = dict(csrf=token(page),selection=json.dumps(dict(alpha='a'*32)))
    for suffix in ('/network/matrix','/monitor/now','/monitor/group','/monitor/batch'):
        route = prefix+suffix
        post = dict(form,enabled='1')
        assert client.post(route,data=dict(post,csrf='bad')).status_code==403
        assert client.post(route,data=post).status_code==200
        monkeypatch.setattr(app,'is_admin',lambda r:False)
        assert client.post(route,data=post).status_code==403
        monkeypatch.setattr(app,'is_admin',lambda r:True)
    assert len(calls)==3 and calls[0]==dict(interface='awg0',matrix=True)
