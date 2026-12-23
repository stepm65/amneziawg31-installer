"""Web-only UI regression tests. No AWG kernel, VPN config, sudo or filesystem writes."""
import re
import hashlib
import json
from pathlib import Path
from importlib.util import spec_from_file_location, module_from_spec
from fastapi.testclient import TestClient
import pytest
from websource import web_source

ROOT=Path(__file__).resolve().parents[1]

@pytest.fixture
def ui(tmp_path, monkeypatch):
    salt=b'5'*16
    auth={'salt':salt.hex(),'password_hash':hashlib.scrypt(b'testpassword1234',salt=salt,n=2**14,r=8,p=1,dklen=32).hex(),
          'session_key':'F'*48}
    f=tmp_path/'auth.json';f.write_text(json.dumps(auth))
    monkeypatch.setenv('AWG31_AUTH',str(f));monkeypatch.setenv('AWG31_COOKIE_SECURE','0')
    spec=spec_from_file_location('web_ui_07',ROOT/'src'/'web.py')
    module=module_from_spec(spec);spec.loader.exec_module(module)
    calls=[]
    def ctl(op,data=None):
        calls.append((op,data))
        if op=='diagnostics':
            return {'kernel':{'ok':True,'output':'7.0.0-43-generic'},
                    'device':{'ok':True,'output':'3: awg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1380 state UNKNOWN'},
                    'forwarding':{'ok':True,'output':'1'},
                    'dkms':{'ok':False,'output':'missing headers'},
                    'panel':{'ok':True,'output':'active'}}
        if op=='backup-list':return {'backups':[{'name':'awg31-20261113T012228Z-b68af64ecb.tar.gz','size':2660}]}
        if op=='audit-list':return {'entries':[{'timestamp':'2026-11-13T01:00Z','event':'backup_created','target':'awg0'}]}
        if op=='audit-search':return {'entries':[{'timestamp':'2026-11-13T01:00Z','event':'backup_created','target':'awg0'}],
                                      'total':1,'page':1,'pages':1,'size':50,'events':['backup_created','login_failed']}
        if op=='logs-view':
            entry={'at':1797985000,'first':1797984000,'source':'server:awg0','level':'error','text':'RTNETLINK answers: File exists','detail':'','count':2}
            return {'entries':[entry,dict(entry,level='warning',count=1),dict(entry,level='info',count=1,source='panel')],'more':0,'cut':False,'usage':4096,
                    'errors':2,'warnings':1,'error_sources':['server:awg0'],'last_error':{'at':1797985000,'source':'server:awg0'}}
        if op=='logs-storage':
            return {'journal':{'bytes':4096,'oldest':1797000000,'free':{'168':0,'24':0,'1':0},'mb':0,'days':0},'audit':{'bytes':10,'rows':1,'oldest':'','old':0},
                    'connections':{'rows':0,'oldest':0},'traffic':{'rows':0,'oldest':0},
                    'settings':{'history':False,'retention_days':30,'masking':'partial','traffic_days':32,'client_traffic_days':62}}
        if op=='logs-forward-status':return {'enabled':False}
        if op=='logging-status':return {'settings':{'history':False,'retention_days':30,'masking':'partial'},
                                        'debug':{'enabled':False,'until':0,'available':True}}
        if op=='sessions':return {'name':data.get('name'),'sessions':[],'history':False,'retention_days':30,'masking':'partial'}
        if op=='servers':return {'servers':[{'interface':'awg0','subnet':'10.77.10.0/24','port':45678,'clients':0,'running':True}]}
        if op=='list':return {'interface':'awg0','subnet':'10.77.10.0/24','server_ip':'10.77.10.1',
                             'port':45678,'mtu':1380,'endpoint':'vpn.example.test','dns':'1.1.1.1','mode':'full','uplink':'ens3',
                             'public_key':'P'*44,'running':True,'clients':[]}
        if op=='history':return {'points':[],'window':'24h'}
        return {'ok':True}
    module.ctl=ctl
    client=TestClient(module.app)
    client.post('/login',data={'password':'testpassword1234'})
    return module,client,calls


def test_app_sidebar_sections_are_grouped_no_top_kernel(ui):
    _,client,_=ui
    html=client.get('/').text
    assert '<span class="top-kernel">' not in html
    assert 'ИНФРАСТРУКТУРА' in html and 'ЭКЗЕМПЛЯРЫ' in html and 'СИСТЕМА' in html
    assert 'Серверы и интерфейсы</span></a>' not in html
    assert 'Обслуживание и безопасность</span></a>' not in html
    assert 'data-nav-key="overview"' in html
    assert 'class="instance-nav-list"' in html
    assert 'href="/servers/awg0/overview"' in html
    assert 'id="server-picker"' not in html
    assert 'data-nav-key="maintenance"' in html
    assert 'aria-controls="app-sidebar"' in html
    assert 'class="server-tabs"' not in html
    # Asset URLs carry a content hash, so they can never be stale again.
    assert re.search(r'/assets/panel\.js\?v=[0-9a-f]{12}"', html)
    assert re.search(r'/assets/md3\.css\?v=[0-9a-f]{12}"', html)
    js=client.get('/assets/panel.js').text
    assert 'mobile-nav-toggle' in js and 'server-picker' not in js
    assert 'nav-open' in js and 'nav-collapsed' in js
    css=client.get('/assets/md3.css').text
    assert '.maint-workspace' in css and '.health-grid' in css and '.nav-scrim' in css
    assert 'grid-template-columns:248px minmax(0,1fr)' in css


def test_diagnostics_cards_health_and_no_duplicate_title(ui):
    _,client,calls=ui
    html=client.get('/maintenance').text
    assert html.count('<h1>Состояние</h1>')==1 and 'AWG CONSOLE / ОБСЛУЖИВАНИЕ' in html
    assert '<h2>Обслуживание и безопасность</h2>' not in html
    assert html.count('class="diag-row ') == 5
    assert '<strong>4 / 5</strong>' in html
    assert '7.0.0-43-generic' in html
    assert 'awg0 · UP' in html
    assert 'Требует внимания' in html
    assert 'missing headers' in html
    assert '&lt;POINTOPOINT' in html
    assert '<POINTOPOINT' not in html
    assert ('diagnostics', {'interface':'awg0'}) in calls
    assert not any(op in ('backup-list','audit-list') for op,_ in calls)


def test_maintenance_independent_subpages_and_404(ui):
    _,client,calls=ui
    assert client.get('/maintenance?tab=unknown').status_code==404
    for tab in ('diagnostics','backups','restore','profiles','security','logs','audit','system','backup-schedule','sessions','rollback'):
        r=client.get('/maintenance?tab='+tab)
        assert r.status_code==200,tab
        assert 'class="maint-tabs"' in r.text
        assert r.text.count('class="maint-nav-link is-active"')==1
        # 0.39: a group row and the parts of the open group; "system" is now part of the diagnostics.
        part='diagnostics' if tab=='system' else tab
        assert 'href="/maintenance?tab='+part+'"' in r.text
        assert r.text.count('class="maint-subtab is-active"')==(0 if tab in ('profiles',) and False else 1)
    b=client.get('/maintenance?tab=backups')
    assert 'Создать полную резервную копию' in b.text
    assert 'action="/maintenance/backup"' in b.text
    assert 'action="/maintenance/restore"' not in b.text
    r=client.get('/maintenance?tab=restore')
    assert 'action="/maintenance/restore"' in r.text
    assert 'ВОССТАНОВИТЬ' in r.text
    s=client.get('/maintenance?tab=security')
    assert 'action="/maintenance/password"' in s.text
    assert 'action="/maintenance/backup"' not in s.text
    a=client.get('/maintenance?tab=audit')
    assert 'backup_created' in a.text
    assert 'action="/maintenance/password"' not in a.text
    p=client.get('/maintenance?tab=profiles')
    assert 'href="/servers/awg0/settings/profile"' in p.text and 'href="/servers/awg0/profile/import"' in p.text
    i=client.get('/servers/awg0/profile/import')
    assert 'action="/servers/awg0/profile/preview"' in i.text and 'name="profile"' in i.text and 'name="profile_file"' in i.text
    sys=client.get('/maintenance?tab=system')
    assert 'sudo awg31 doctor' in sys.text
    assert 'sudo awg31 restart-panel' in sys.text
    assert 'sudo awg31 restore ' not in sys.text


def test_maintenance_backup_csrf_and_post_redirect(ui):
    _,client,calls=ui
    html=client.get('/maintenance?tab=backups').text
    token=html.split('name="csrf" value="')[1].split('"')[0]
    assert client.post('/maintenance/backup',data={'csrf':'wrong'}).status_code==403
    result=client.post('/maintenance/backup',data={'csrf':token},follow_redirects=False)
    assert result.status_code==303
    assert result.headers['location']=='/maintenance?tab=backups'
    assert ('backup-create',{}) in calls


def test_locale_and_auth_boundaries(ui):
    _,client,_=ui
    r=client.get('/lang/en?next=%2Fmaintenance');assert r.status_code==200 or r.status_code==303
    html=client.get('/maintenance?tab=security').text
    assert 'Access' in html and 'My sign-in' in html and 'Maintenance sections' in html
    assert 'Change administrator password' in html
    client.get('/logout')
    assert client.get('/maintenance?tab=diagnostics',follow_redirects=False).status_code==303
    assert client.get('/maintenance?tab=backups',follow_redirects=False).status_code==303


def test_no_backdrop_blur_and_resource_cards_fill_to_their_share():
    """backdrop-filter is recomputed on every frame: under the client dialogs it dropped scrolling to ~18 fps."""
    import re
    css = (ROOT / 'src' / 'panel.css').read_text() + (ROOT / 'src' / 'md3.css').read_text()
    assert not re.search(r'backdrop-filter\s*:\s*(?!none)', css)
    md3 = (ROOT / 'src' / 'md3.css').read_text()
    assert '.host-kpi-chart {position:absolute;inset:0;width:100%;height:100%' in md3, 'the chart covers the whole card'
    web = web_source()
    assert 'viewBox="0 0 280 100" preserveAspectRatio="none" class="host-kpi-chart"' in web, '0-100 % over the full height'
    js = (ROOT / 'src' / 'panel.js').read_text()
    assert "base=key==='socket'?111:100,height=key==='socket'?104:100" in js and 'values=[values[0],values[0]]' in js


def test_no_class_or_id_that_ad_blockers_hide_everywhere():
    # Ad and annoyance blockers (uBlock Origin, AdGuard: "Fanboy's Social" and similar lists)
    # hide elements by bare class names on every site, e.g. `##.share-text`. The .conf text
    # of a client was a `.share-text` and vanished for such users, whatever the checkbox said.
    # Names starting with these words are kept out of the panel altogether.
    SRC = ROOT / 'src'
    sources = web_source() + ''.join((SRC / name).read_text() for name in ('panel.js', 'md3.css', 'panel.css'))
    css = (SRC / 'md3.css').read_text() + (SRC / 'panel.css').read_text()
    names = set(re.findall(r'id="([A-Za-z][\w-]*)"', sources))
    names.update(re.findall(r'\.([A-Za-z][\w-]*)', re.sub(r'url\([^)]*\)', '', css)))
    for value in re.findall(r'class="([^"{}]+)"', sources):
        names.update(value.split())
    risky = re.compile(r'(share|sharing|social|sponsor|advert|ads?[-_]|banner|promo|popup|cookie|newsletter|subscribe)', re.I)
    assert not sorted(name for name in names if risky.match(name))
    assert 'cfgx-text' in names and 'cfgx-config-details' in names


def test_version_at_the_foot_of_the_sidebar_and_a_newer_release(ui, monkeypatch):
    module, client, _ = ui
    version = (ROOT / 'VERSION').read_text().strip()
    assert module.panel_version() == version
    html = client.get('/').text
    link = f'href="https://github.com/stepm65/amneziawg31-installer/releases/tag/v{version}"'
    assert 'class="sidebar-version"' in html and link in html and f'<span>v{version}</span>' in html
    assert 'sidebar-update' not in html, 'no hint while nothing newer is known'
    # The login page does not tell strangers which version runs here.
    from fastapi.testclient import TestClient
    assert 'sidebar-version' not in TestClient(module.app).get('/login').text
    # A newer release found by the background check is shown; an older or equal one is not.
    monkeypatch.setenv('AWG31_UPDATE_CHECK', '1')
    major, minor, patch = (int(x) for x in version.split('.'))
    module._latest.update(checked=module.time.time(), tag=f'v{major}.{minor}.{patch + 1}')
    html = client.get('/').text
    assert 'class="sidebar-update" href="/maintenance?tab=update"' in html and f'Доступна v{major}.{minor}.{patch + 1}' in html
    module._latest.update(tag=f'v{version}')
    assert 'sidebar-update' not in client.get('/').text
    module._latest.update(tag='v0.0.1')
    assert 'sidebar-update' not in client.get('/').text
    # Switched off in the unit: no hint and no request to GitHub.
    monkeypatch.setenv('AWG31_UPDATE_CHECK', '0')
    module._latest.update(checked=0.0, tag=f'v{major + 1}.0.0')
    started = []
    monkeypatch.setattr(module, '_fetch_latest_release', lambda: started.append(1))
    assert 'sidebar-update' not in client.get('/').text and not started


def test_release_check_asks_github_at_most_twice_a_day(ui, monkeypatch):
    module, client, _ = ui
    monkeypatch.setenv('AWG31_UPDATE_CHECK', '1')
    started = []

    class Thread:
        def __init__(self, target, **_):
            self.target = target

        def start(self):
            started.append(1)
            module._latest['busy'] = False
    import threading
    monkeypatch.setattr(threading, 'Thread', Thread)
    module._latest.update(checked=0.0, tag='', busy=False)
    for _ in range(3):
        module.newer_release()
    assert len(started) == 1
    module._latest['checked'] -= 13 * 3600
    module.newer_release()
    assert len(started) == 2


def test_client_table_sorts_by_every_column_and_has_one_main_action_with_a_menu(ui):
    module, client, _ = ui
    listing = module.ctl
    module.ctl = lambda op, data=None: ({**listing(op, data), 'clients': [
        {'name': 'phone', 'ip': '10.77.10.2', 'enabled': True, 'stats': {'handshake': 1795000000, 'received': 10, 'sent': 5}}]}
        if op == 'list' else listing(op, data))
    html = client.get('/servers/awg0/clients').text
    module.ctl = listing
    for key in ('name', 'ip', 'presence', 'status', 'traffic'):
        assert f'<th aria-sort="none" data-sort-column="{key}"><button type="button" class="sort-button" data-sort-key="{key}">' in html
    assert 'data-handshake="1795000000" data-traffic="15"' in html
    assert 'data-sortable-clients' in html
    # Presence (is the tunnel up?) and access (is the client allowed?) are two columns, not one pill.
    assert 'class="presence-state is-offline"' in html and 'class="access-pill is-on"' in html
    assert 'data-since="1795000000"' in html and 'data-presence="offline"' in html
    # One main action (the .conf file); details, on/off and delete sit behind a menu with accessible names.
    assert 'class="action-group"' in html
    assert re.search(r'href="/servers/awg0/clients/[^"/]+/download" download aria-label="Скачать \.conf: ', html)
    assert 'class="row-menu"' in html and re.search(r'<summary class="action-icon" aria-label="Другие действия: phone">', html)
    assert re.search(r'<a href="/servers/awg0/clients/phone">.*?Конфигурация</a>', html, re.S)
    assert 'action="/servers/awg0/clients/phone/disable"' in html and 'action="/servers/awg0/clients/phone/delete"' in html
    assert 'class="is-danger" type="submit"' in html
    # The bulk bar waits for a selection; the chips carry counts.
    assert 'id="bulk-toolbar" role="region"' in html and ' hidden>' in html.split('id="bulk-toolbar"')[1].split('>')[0] + '>'
    assert html.count('data-client-chip=') == 4 and 'id="client-count"' in html
    js = (ROOT / 'src/panel.js').read_text()
    assert "localStorage.setItem('awg31.clientSort'" in js and 'Intl.Collator' in js
    assert "details.row-menu" in js and "chipMatch" in js and "presence: (row)" in js
