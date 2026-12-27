"""1.26: ping colours, the search over the panel, the router of a subscription."""
import html
import json
import re
import time

import pytest
from fastapi.testclient import TestClient

from browsers import ENGINES, launch
from test_v015 import ctl, db, row  # noqa: F401
from test_v1210 import client, fleet  # noqa: F401
from test_v1220 import serve
from test_workflows import token, ui  # noqa: F401


def test_the_colour_of_a_ping_follows_the_threshold_of_the_client(ui):  # noqa: F811
    app = ui[0]
    def level(avg, cfg=None, kind='avg', loss=0, recent=()): return app.lat_level(kind, dict(avg=avg, loss=loss, recent=list(recent)), cfg)
    assert [level(v) for v in (20, 99.9, 100, 199, 200, None)] == ['ok', 'ok', 'poor', 'poor', 'down', '']
    far = dict(rtt=400, loss=10)
    assert [level(v, far) for v in (180, 200, 399, 400)] == ['ok', 'poor', 'poor', 'down']
    assert [level(20, None, 'loss', v) for v in (0, .5, 1, 4, 5)] == ['ok', 'ok', 'poor', 'poor', 'down'] and level(20, far, 'loss', 5) == 'poor'
    assert level(20, dict(loss=1), 'loss', 1) == 'down' and level(None, None, 'loss', 100) == ''      # no answer has its own words
    # One check over the bound does not change the colour: the mean of three does.
    assert level(104, None, recent=[[90, 0], [92, 0], [104, 0]]) == 'ok' and level(98, None, recent=[[104, 0], [106, 0], [98, 0]]) == 'poor'
    sample = dict(avg=98.6, loss=0, recent=[[104, 0], [106, 0], [98.6, 0]])
    assert app.lat_tip('avg', sample, None, 'ru') == 'Терпимо: 100–200 мс · среднее за 3 замера: 102,9 мс'
    assert app.lat_tip('avg', dict(avg=20, loss=0), dict(rtt=150), 'en') == 'Good: under 75 ms' and app.lat_tip('avg', {}, None, 'en') == ''
    mark = app.lat_mark('avg', sample, None, 'en', '<98.6 ms>')
    assert mark.startswith('<span class="lat lat-poor" title="Fair: 100–200 ms') and '&lt;98.6 ms&gt;' in mark and app.lat_mark('avg', {}, None, 'en', '—') == '—'
    assert app.lat_worst(dict(avg=20, loss=9), None) == 'down' and app.lat_worst({}, None) == ''


def test_the_ping_is_coloured_where_it_is_shown(ui, monkeypatch):  # noqa: F811
    app, _, _ = ui
    words, now = (lambda key: app.tr('en', key)), int(time.time())
    def cell(avg, loss=0, status='ok', **more):
        cfg = dict(rtt=200, loss=5, interval=60, hosts=more.pop('hosts', []))
        state = {'at': now, '10.0.0.2': dict(at=now, avg=avg, loss=loss, status=status), **more}
        return app.monitor_cell(dict(ip='10.0.0.2', enabled=True, monitor=cfg, monitor_state=state), '/x', now, words, 'en')
    assert 'class="link-signal lat-ok"' in cell(20) and 'class="link-signal lat-poor"' in cell(150) and 'lat lat-down' in cell(250, status='poor')
    assert 'lat lat-ok' in cell(20, 9, 'poor') and 'class="link-signal lat-down"' in cell(20, 9, 'poor')
    silent = cell(None, 100, 'down')
    assert 'No reply' in silent and 'link-down' in silent and 'lat-' not in silent
    device = cell(20, hosts=[dict(ip='192.168.1.5', label='NAS')], **{'192.168.1.5': dict(at=now, avg=None, loss=100, status='down')})
    assert 'link-down' in device and 'LAN · No reply' in device and 'lat lat-ok' in device
    data = dict(start=0, end=3600, bucket=60, vpn='10.0.0.2', targets={'10.0.0.2': dict(points=[(1, 230, 0, 0)])})
    plot = app.link_plot(data, words, {})
    assert 'lat-line lat-poor' in plot and 'Yellow from 100 ms' in plot and 'Red from 200 ms' in plot
    data['targets']['10.0.0.2']['points'] = [(1, 20, 0, 0)]
    assert 'lat-line' not in app.link_plot(data, words, {})                       # out of the scale: nothing to mark


def found_by(app, http): return {(x['t'], x['n']): x for x in http.get('/api/finder').json()['items']}


def test_the_search_knows_pages_settings_and_clients(fleet):  # noqa: F811
    app, http, seen = fleet
    items = found_by(app, http)
    words = lambda url: next(x['w'] for x in items.values() if x['u'] == url)  # noqa: E731
    assert 'mtu' in words('/servers/awg0/settings?part=connect#part-connect') and 'пароль' in words('/maintenance?tab=security#part-security')
    assert any(x['u'].startswith('/servers/awg0/clients/') for x in items.values())
    # Every place it leads to is there.
    for x in items.values():
        if '/clients/' not in x['u']: assert http.get(x['u'].split('#')[0]).status_code not in (403, 404, 422), x['u']                   # 400: the fixture has no such data
    seen['admin'] = False
    left = {x['u'].split('#')[0] for x in found_by(app, http).values()}
    assert '/servers/awg0/overview' in left and not any('tab=backups' in u or u.startswith('/monitor') or 'part=obf' in u or u.endswith('/ports') for u in left)
    assert TestClient(app.app).get('/api/finder', follow_redirects=False).status_code == 401 and 'id="finder"' not in TestClient(app.app).get('/login').text


@pytest.mark.parametrize('engine', ENGINES)
def test_ctrl_k_opens_the_search(fleet, engine):  # noqa: F811
    sync = pytest.importorskip('playwright.sync_api')
    app, _, _ = fleet
    web = TestClient(app.app, base_url='http://localhost'); web.post('/login', data={'password': 'correct-test-password'}); web.cookies.set('awg31_lang', 'ru')
    with sync.sync_playwright() as runtime:
        browser = launch(runtime, engine)
        try:
            page = browser.new_page(viewport=dict(width=1300, height=900)); errors = []
            page.on('pageerror', lambda e: errors.append(str(e))); page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
            page.route('http://localhost/**', serve(web, []))
            page.goto('http://localhost/servers')
            page.keyboard.press('Control+KeyK')
            rows, chosen = page.locator('#finder-list li'), page.locator('#finder-list [aria-selected=true] b')
            rows.first.wait_for()
            assert rows.count() == 8
            page.keyboard.type('пароль'); assert chosen.inner_text() == 'Мой вход'
            page.fill('.finder-input', 'gjhns'); assert chosen.inner_text() == 'Порты'               # «порты» typed in the Latin layout
            page.keyboard.press('ArrowDown'); assert page.locator('#finder-list li').nth(1).get_attribute('aria-selected') == 'true'
            page.fill('.finder-input', 'нетТакого'); assert rows.count() == 0 and page.locator('.finder-none').is_visible()
            page.keyboard.press('Escape'); assert not page.locator('#finder').is_visible()
            page.click('[data-finder]'); page.fill('.finder-input', 'mtu awg1'); page.keyboard.press('Enter')
            page.wait_for_url('**/servers/awg1/settings?part=connect*')
            assert not errors, errors
        finally:
            browser.close()


def test_the_router_of_a_subscription_is_described(db):  # noqa: F811
    con, call, _ = db
    token = call(ctl.subscription_token, {'name': 'alpha'})['token']
    said = dict(host='home-router\n<b>', model='hAP ax' * 30, os='OpenWrt', agent='curl/8.5.0', junk='x')
    assert call(ctl.subscription_fetch, {'token': token, 'device': 'a' * 64, 'addr': '198.51.100.7', 'about': said})['config']
    kept = ctl.sub_known(row(con, 'alpha')['sub_about'])
    assert kept['host'] == 'home-router<b>' and 60 < len(kept['model']) <= 64 and set(kept) == {'host', 'model', 'os', 'agent'} and row(con, 'alpha')['sub_bound_at']
    assert call(ctl.subscription_fetch, {'token': token, 'device': 'b' * 64, 'about': {'host': 'stranger'}})['other_device']
    assert ctl.sub_known(row(con, 'alpha')['sub_other_about']) == {'host': 'stranger'} and ctl.sub_known(row(con, 'alpha')['sub_about']) == kept
    assert call(ctl.subscription_fetch, {'token': token, 'device': 'a' * 64, 'about': ['x']})['config'] and row(con, 'alpha')['sub_about'] == '{}'
    call(ctl.subscription_token, {'name': 'alpha', 'action': 'unbind'})
    assert not any(row(con, 'alpha')[k] for k in ('sub_about', 'sub_bound_at', 'sub_other_about', 'sub_device'))
    assert [ctl.sub_known(x) for x in ('', '[]', '{', '{"host": 1}')] == [{}] * 4


def test_the_script_introduces_the_router(ui, tmp_path):  # noqa: F811
    import subprocess
    app, _, _ = ui
    script = app.watchdog_script('https://vpn.example.test/sub/awg0/' + 'T' * 43, '', 'ru')
    assert script.count('-H "X-AWG31-About: $ABOUT"') == 2
    body = script.split('about() {')[1].split('\n}')[0]
    (tmp_path / 'probe.sh').write_text(f'about() {{{body}\n}}\nabout\n')
    done = subprocess.run(['sh', str(tmp_path / 'probe.sh')], capture_output=True, text=True)
    assert re.fullmatch(r'host=[^;=]+; model=[^;=]*; os=[^;=]*; kernel=[^;=]+', done.stdout) and not done.stderr


def test_the_page_shows_the_router(ui, monkeypatch):  # noqa: F811
    app, http, calls = ui
    from fastapi import Request
    request = Request(dict(type='http', headers=[(b'x-awg31-about', b'host=home; model=hAP ax3; os=; bad; kernel=5.6.3 arm64'), (b'user-agent', b'curl/8.5.0')]))
    about = {k: v for k, v in app.sub_said(request).items() if v}
    assert about == dict(host='home', model='hAP ax3', kernel='5.6.3 arm64', agent='curl/8.5.0')
    t = lambda key: app.tr('ru', key)  # noqa: E731
    page = app.sub_device(dict(bound=True, device='3f9a12c4', bound_at='2026-12-24T10:00:00+00:00', last_addr='109.0.2.x', about=dict(about, host='<i>home')), t)
    assert all(x in page for x in ('Привязанное устройство', '&lt;i&gt;home', 'hAP ax3', '3F9A-12C4', '109.0.2.x')) and 'новый скрипт' not in page
    old = app.sub_device(dict(bound=True, device='3f9a12c4', about=dict(agent='curl/8.5.0')), t)
    assert 'дата неизвестна' in old and 'новый скрипт' in old and app.sub_device({}, t) == ''
