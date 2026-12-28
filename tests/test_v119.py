"""1.19: rating of clients, two periods side by side, heat map, the quality report in Telegram, headings."""
from contextlib import closing
import csv
import io
import json
import re
import time
import pytest
from test_controller import ctl
from test_diagnostics111 import diagnostic_db
from test_monitor140 import change, monitored, ui, token
from test_telegram_bot import ADMIN, FakeController, bot_module, env, sudo_list
import panelkit
import awg31admin as admin

NOW = 1_797_984_000 + 43_200          # noon, UTC


def fill(con, days, value=lambda t: 3000, step=300, until=NOW):
    p = ctl.peer_rows(con)[0]
    key = ctl.diagnostic_key(p)
    con.execute('INSERT OR IGNORE INTO link_series(peer,target) VALUES(?,?)', (key, p['ip']))
    number = con.execute('SELECT id FROM link_series WHERE peer=? AND target=?', (key, p['ip'])).fetchone()[0]
    rows = []
    for at in range(until - days * 86400, until, step):
        v = value(at)
        rows.append((number, at, step, v, None if v is None else 100, 100 if v is None else 0, 20))
    con.executemany('INSERT OR REPLACE INTO link_points VALUES(?,?,?,?,?,?,?)', rows)
    con.commit()
    return key, p['ip'], number


@pytest.fixture
def clock(monkeypatch):
    now = [NOW]
    monkeypatch.setattr(ctl._time, 'time', lambda: now[0])
    return now


def roll(con):
    while ctl.link_rollup(con, NOW): pass
    while ctl.breaks_rollup(con, NOW): pass


def only(con, **options):
    return ctl.analytics(con, dict(days=30, **options))['clients'][0]


def test_interruptions_by_day(diagnostic_db, clock):
    con = diagnostic_db
    midnight = NOW // 86400 * 86400
    # One across midnight between the 3rd and the 2nd day back, one within the last finished day.
    bad = [(midnight - 2 * 86400 - 1200, midnight - 2 * 86400 + 1200), (midnight - 50000, midnight - 49100)]
    key, ip, number = fill(con, 5, lambda t: None if any(a <= t < b for a, b in bad) else 3000)
    roll(con)
    rows = {d - NOW // 86400: (b, s) for d, b, s in con.execute('SELECT day,breaks,downtime FROM link_breaks')}
    assert rows[-3][0] == 1 and rows[-2] == (0, 1200) and rows[-1] == (1, 900) and rows[-4] == (0, 0)
    assert not ctl.breaks_rollup(con, NOW)
    item = only(con)
    assert item['now']['breaks'] == 2 and item['now']['breakdays'] == 6
    # Planned maintenance takes the interruption away.
    con.execute("INSERT INTO monitor_work(scope,label,members,start,finish,reason) VALUES('client','x',?,?,?,'work')",
                (json.dumps([key]), midnight - 51000, midnight - 48000))
    con.execute('DELETE FROM link_breaks')
    con.execute("DELETE FROM maintenance WHERE key='link_breaks'")
    while ctl.breaks_rollup(con, NOW): pass
    assert con.execute('SELECT breaks FROM link_breaks WHERE day=?', (NOW // 86400 - 1,)).fetchone()[0] == 0
    # The days go with their series.
    con.execute('DELETE FROM link_series WHERE id=?', (number,))
    assert not con.execute('SELECT COUNT(*) FROM link_breaks').fetchone()[0]


def test_an_older_version_still_writes_its_days(diagnostic_db):
    assert len(diagnostic_db.execute('PRAGMA table_info(link_days)').fetchall()) == 11


def test_score_names_its_reasons(diagnostic_db, clock):
    con = diagnostic_db
    fill(con, 1)
    live = only(con)['now']
    fill(con, 20)
    roll(con)
    item = only(con)
    assert item['score'] == 100 and item['off'] == {} and item['former'] is None and item['now']['up'] == 100
    # The same delay against a lower limit costs points; the totals of finished days and of today agree.
    con.execute('UPDATE clients SET monitor=?', (json.dumps(dict(ctl.MON_DEFAULT, rtt=30)),))
    item = only(con)
    assert item['off'] == {'delay': 10} and item['score'] == 90 and item['limit'] == 30
    assert live['checks'] == 288 and live['avg'] == 30 and item['now']['checks'] == 20 * 288 and item['now']['breakdays'] == 21
    total = dict(checks=8640, days=30, up=99.0, breaks=3, breakdays=30, loss=2.0, avg=100)
    for limit in (30, 100, 150, 200, 400):                                          # points begin where the panel shows yellow, 10 at the threshold
        fair = ctl.an_fair(limit)
        assert [ctl.an_score(dict(total, avg=v), limit, 300)[1].get('delay', 0) for v in (fair, limit)] == [0, 10]
    assert ctl.an_fair(150) == 100 and ctl.an_score(dict(total, avg=300), 400, 300)[1]['delay'] == 5
    assert ctl.an_score(total, 200, 300) == (100 - 8 - 6 - 8, dict(up=8, breaks=6, loss=8))
    assert ctl.an_score(dict(total, checks=100, days=2), 200, 300) == (None, {})
    assert ctl.an_score(dict(total, up=0, breaks=99, loss=100, avg=9999), 200, 300)[0] == 0
    # A lost check is lost availability, not also packet loss.
    lost = ctl.an_sum([dict(checks=100, replies=90, planned=5, avg=1000, loss=1000, breaks=1, downtime=60)])
    assert lost['loss'] == 0 and lost['up'] == pytest.approx(100 * 90 / 95) and lost['avg'] == 10


def test_worst_hours_follow_the_time_zone(diagnostic_db, clock):
    con = diagnostic_db
    fill(con, 14, lambda t: 12000 if t % 86400 // 3600 in (16, 17, 18, 19) else 4000)
    name = ctl.peer_rows(con)[0]['name']
    hours = ctl.analytics(con, dict(days=7, name=name, offset=3 * 3600))['hours']
    assert hours['worst'][:2] == [19, 23] and hours['worst'][2] == pytest.approx(120)
    assert ctl.analytics(con, dict(days=7, name=name, offset=7 * 3600))['hours']['worst'][:2] == [23, 3]
    thursday = [c for c in ctl.an_hours(con, *fill(con, 1)[:2], NOW, 0)]
    assert {c[0] for c in thursday} <= set(range(7)) and time.gmtime(NOW).tm_wday in {c[0] for c in thursday}
    fill(con, 14)
    assert ctl.analytics(con, dict(days=7, name=name))['hours']['worst'] is None
    for bad in (dict(days=8), dict(days='7'), dict(days=7, offset='x'), dict(days=7, offset=10**6)):
        with pytest.raises(ValueError):
            ctl.analytics(con, bad)


def item(name, score=100, former=None, group='', off=None, **now):
    base = dict(days=7, checks=2000, replies=2000, planned=0, up=100.0, avg=20.0, loss=0.0, breaks=0, breakdays=7, downtime=0)
    return dict(name=name, group=group, ip='10.0.0.2', active=True, limit=200, score=score, former=former, off=off or {},
                now=dict(base, **now), before=dict(base, checks=0, replies=0, up=None, avg=None, loss=None, breaks=None))


def test_report_text():
    clients = [item('<b>x', 61, 75, 'Office', dict(up=22, breaks=12), up=97.21, replies=1944, breaks=6, downtime=8040),
               item('phone', 74, None, 'Staff', dict(loss=16), loss=4.1), item('home', 90, 70)]
    clients[1]['worst'] = [19, 23, 190]
    text = panelkit.quality_report(clients, 20801, 20807, 'ru', {})
    assert '&lt;b&gt;x: 61 из 100' in text and 'доступность 97,21 %, перерывы: 6' in text and 'хуже всего 19:00–23:00' in text
    assert 'Перерывов 6, простой 2 ч 14 мин' in text and '🟢 home: 70 → 90' in text and text.index('61 из') < text.index('74 из')
    assert set(re.findall(r'<[^>]+>', text)) == {'<b>', '</b>'}
    text = panelkit.quality_report(clients, 20801, 20807, 'en', dict(group='Staff', totals=False, better=False))
    assert 'phone: 74 of 100' in text and 'home' not in text and 'Availability' not in text
    assert 'no measurements' in panelkit.quality_report([], 20801, 20807, 'en', {})
    assert panelkit.quality_dates(20801, 20807, 'en') == '14–20 December' and '2026 – ' in panelkit.quality_dates(20815, 20825, 'ru')
    table = list(csv.reader(io.StringIO(panelkit.quality_csv([item('=1+1'), item('b', None)], 'en')), delimiter=';'))
    assert table[1][0] == "'=1+1" and table[2][3] == ''


class Quality(FakeController):
    def __call__(self, command, data=None):
        if command == 'analytics' and command in sudo_list('AWG31_BOT_SUDO_COMMANDS'):
            self.log.append((command, data))
            return dict(first=20801, last=20807, days=data['days'], clients=[item('alice', 61, None, 'Office', dict(up=22), up=97.0)], hours=None)
        return super().__call__(command, data)


def test_bot_sends_on_schedule_and_on_request(tmp_path, monkeypatch, env):
    _, api, _, now = env
    config = tmp_path / 'telegram.json'
    config.write_text(json.dumps(dict(token='1' * 9 + ':' + 'A' * 35, admins=[ADMIN], viewers=[555666777], lang='en',
                                      quality=dict(enabled=True, schedule='0 9 * * 1', days=7, csv=True))))
    monkeypatch.setattr(bot_module, 'QUALITY_NOW', tmp_path / 'quality-now.json')
    monday = time.mktime((2026, 12, 21, 8, 58, 0, 0, 0, -1))
    now[0] = monday
    controller = Quality()
    bot = bot_module.Bot(bot_module.load_config(config), api=api, controller=controller, state_path=tmp_path / 's.json', clock=lambda: now[0])
    servers = [dict(interface='awg0')]
    for minute in range(5):
        now[0] = monday + minute * 60
        bot.maybe_quality(servers)
    sent = [p for m, p in api.calls if m == 'sendMessage']
    assert len(sent) == 1 and sent[0]['chat_id'] == ADMIN and 'alice: 61 of 100' in sent[0]['text']
    assert len(api.files) == 1 and b'alice' in api.files[0][3]
    assert [d for c, d in controller.log if c == 'analytics'][0] == dict(interface='awg0', days=7, finished=True, worst=True,
                                                                        offset=time.localtime(now[0]).tm_gmtoff)
    bot_module.QUALITY_NOW.write_text(json.dumps(dict(days=30, csv=False)))
    bot.maybe_quality(servers)
    bot.maybe_quality(servers)
    assert len([1 for m, _ in api.calls if m == 'sendMessage']) == 2 and len(api.files) == 1 and not bot_module.QUALITY_NOW.exists()
    bot_module.QUALITY_NOW.write_text('{')
    bot.maybe_quality(servers)
    assert not bot_module.QUALITY_NOW.exists()


def test_report_settings(tmp_path, monkeypatch):
    config = tmp_path / 'telegram.json'
    config.write_text(json.dumps(dict(token='t', admins=[1], lang='ru', digest='0 9 * * *')))
    config.chmod(0o640)
    monkeypatch.setenv('AWG31_BOT_CONFIG', str(config))
    monkeypatch.setenv('AWG31_BOT_BROADCAST', str(tmp_path / 'var/broadcast.json'))
    monkeypatch.setenv('AWG31_AUDIT', str(tmp_path / 'audit.jsonl'))
    commands = []
    monkeypatch.setattr(admin.subprocess, 'run', lambda args, **k: commands.append(args))
    good = dict(enabled=True, schedule='30 8 * * 1-5', days=30, group='Office', totals=True, attention=False, better=False, csv=True)
    admin.telegram_quality(dict(settings=good))
    saved = json.loads(config.read_text())
    assert saved['quality'] == good and saved['digest'] == '0 9 * * *' and commands == [['systemctl', 'try-restart', 'awg31-bot.service']]
    admin.telegram_quality(dict(settings=good, send=True))
    assert json.loads((tmp_path / 'var/quality-now.json').read_text()) == good and len(commands) == 1
    for wrong in (dict(good, days=8), dict(good, schedule='off'), dict(good, schedule='9'), dict(good, group='a\nb'), dict(good, totals=False, csv=False), None):
        with pytest.raises(ValueError):
            admin.telegram_quality(dict(settings=wrong))
    assert admin._quality_or_default(dict(days=99))['enabled'] is False
    monkeypatch.undo()
    assert {'analytics', 'telegram-quality'} <= sudo_list('AWG31_SUDO_COMMANDS')
    assert 'telegram-quality' not in sudo_list('AWG31_BOT_SUDO_COMMANDS')


@pytest.fixture
def pages(monitored, monkeypatch):
    app, client, con = monitored
    now = int(time.time())
    fill(con, 29, lambda t: 9000 if t % 86400 // 3600 in (18, 19) else 3000, until=now)
    while ctl.link_rollup(con, now): pass
    while ctl.breaks_rollup(con, now): pass
    con.execute("UPDATE clients SET group_name='Office'")
    con.commit()
    old, calls = app.ctl, []

    def fake(op, data=None):
        data = dict(data or {})
        if op == 'analytics':
            if data.pop('interface', '') == 'awg9': raise RuntimeError('busy')
            with closing(ctl.get_conn()) as db: return ctl.analytics(db, data)
        if op == 'telegram-status': return dict(configured=True, lang='en', quality=admin.quality_settings({}))
        if op == 'telegram-quality':
            calls.append(data)
            return dict(ok=True)
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', fake)
    client.cookies.set('awg31_lang', 'en')
    return app, client, con, calls


def test_pages(pages):
    app, client, con, calls = pages
    name = ctl.peer_rows(con)[0]['name']
    html = client.get('/monitor?view=rating').text
    assert f'>{name}<' in html and 'aria-current="page"' in html.replace('aria-current=page', 'aria-current="page"') and 'class="an-score"' in html
    rows = list(csv.reader(io.StringIO(client.get('/monitor?view=rating&csv=1').text.lstrip('\ufeff')), delimiter=';'))
    assert rows[1][0] == name and rows[0][3] == 'Rating'
    assert 'up to 30 of 30 days now, up to 0 of 30 before' in client.get('/monitor?view=compare').text
    heat = client.get(f'/monitor?view=heat&name={name}&at=awg0').text
    assert heat.count('class="an-h') > 28 and app.tr('en', 'an_week').split()[0] in heat and '18:00 to 20:00' in heat
    for metric in ('loss', 'up'): assert client.get('/monitor?view=heat&days=90&metric=' + metric).status_code == 200
    for bad in ('rating&days=8', 'heat&metric=x', 'heat&days=365'): assert client.get('/monitor?view=' + bad).status_code == 400
    for bad in ('rating&server=awg7', f'heat&name={name}&at=awg5', 'heat&name=nobody&at=awg0'): assert client.get('/monitor?view=' + bad).status_code == 404
    assert name not in client.get('/monitor?view=rating&group=none').text.split('<main')[1].split('an-bar')[1]
    assert client.get('/monitor?view=reports').status_code == 200


def test_report_page(pages):
    app, client, con, calls = pages
    html = client.get('/monitor?view=quality').text
    assert 'an-message' in html and 'Link quality' in html
    form = dict(csrf=token(client.get('/monitor?view=quality')), enabled='1', schedule='custom', cron='30 8 * * *', days='30', group='Office', totals='1')
    reply = client.post('/monitor/quality', data=form, follow_redirects=False)
    assert reply.status_code == 303 and calls[-1]['send'] is False
    assert calls[-1]['settings'] == dict(enabled=True, schedule='30 8 * * *', days=30, group='Office', totals=True, attention=False, better=False, csv=False)
    client.post('/monitor/quality', data=dict(form, send='1', schedule='0 9 1 * *'))
    assert calls[-1]['send'] is True and calls[-1]['settings']['schedule'] == '0 9 1 * *'
    assert client.post('/monitor/quality', data=dict(form, csrf='x')).status_code == 403 and len(calls) == 2


def test_every_section_has_a_heading_and_layout_holds(pages):
    from test_csp_browser import serve_from, launch
    runtime = pytest.importorskip('playwright.sync_api')
    app, client, con, calls = pages
    name = ctl.peer_rows(con)[0]['name']
    errors = []
    with runtime.sync_playwright() as pw:
        browser = launch(pw, 'chromium')
        for width in (1440, 390):
            page = browser.new_page(viewport=dict(width=width, height=900))
            page.route('http://panel.test/**', serve_from(client))
            page.on('pageerror', lambda e: errors.append(str(e)))
            page.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
            for path in ('/servers/awg0/settings', '/servers/awg0/network'):                 # 1.26: the name of the server is the heading
                page.goto('http://panel.test' + path)
                assert page.locator('.page-heading .server-switch [aria-current]').bounding_box()['height'] > 20, path
            for view, title in (('servers', 'Servers'), ('overview', 'Clients'), ('incidents', 'Incidents'), ('pairs', 'Sites'), ('sites', 'Network health'), ('rating', 'Reports')):
                page.goto('http://panel.test/monitor?view=' + view)
                assert page.locator('.page-heading h1').inner_text() == title
                assert page.locator('.page-heading h1').bounding_box()['height'] > 20, view
            page.goto(f'http://panel.test/servers/awg0/clients/{name}')
            assert page.locator('.page-heading').bounding_box()['height'] <= 1          # it has a heading of its own
            for view in ('rating', 'compare', f'heat&name={name}&at=awg0', 'quality'):
                page.goto('http://panel.test/monitor?view=' + view)
                assert page.evaluate('document.documentElement.scrollWidth') <= width, view
                assert not page.locator('.an-apply:visible').count()
            gap = page.evaluate("""() => { const [a,b]=[...document.querySelectorAll('.an form .nx-actions .btn')].map(x=>x.getBoundingClientRect());
                const f=document.querySelector('.an-two form').getBoundingClientRect(); return [Math.max(b.left-a.right,b.top-a.bottom),f.right-b.right] }""")
            assert gap[0] >= 8 and gap[1] < 2
        page.goto('http://panel.test/monitor?view=rating')
        page.select_option('[name=group]', 'Office')
        page.wait_for_url('**group=Office**')
        browser.close()
    assert not errors
