"""0.33.2: template comments in the panel's language, the client traffic chart."""
import re

from test_workflows import ui, token  # noqa: F401  (pytest fixture)


def test_template_comments_follow_the_language_and_the_stored_text_stays(ui):
    app, client, calls = ui
    ru = lambda key: app.tr('ru', key)
    en = lambda key: app.tr('en', key)
    russian = app.extra_template_text('gateway', ru)
    assert app.localize_extra(russian, en) == app.extra_template_text('gateway', en)
    assert app.localize_extra(app.localize_extra(russian, en), ru) == russian
    old = '# Clamp MSS: TCP-пакеты подгоняются под MTU туннеля\nPostUp = true\n# мой комментарий'
    assert app.localize_extra(old, en) == '# MSS clamping: TCP packets fit the tunnel MTU\nPostUp = true\n# мой комментарий'
    original = app.ctl

    def fake(op, data=None):
        if op == 'download':
            return {**original(op, data), 'extra_lines': old}
        if op == 'client-network':
            calls.append((op, dict(data)))
            return {'ok': True}
        return original(op, data)
    app.ctl = fake
    client.cookies.set('awg31_lang', 'en')
    page = client.get('/servers/awg0/clients/alpha')
    assert '# MSS clamping: TCP packets fit the tunnel MTU' in page.text and 'name="extra_lines_stored"' in page.text
    shown = app.localize_extra(old, en)
    form = {'csrf': token(page), 'ip': '', 'routed_subnets': '', 'extra_lines': shown.replace('\n', '\r\n'), 'extra_lines_stored': old}
    client.post('/servers/awg0/clients/alpha/network', data=form, follow_redirects=False)
    saved = lambda: [d for op, d in calls if op == 'client-network'][-1]['extra_lines']
    assert saved() == old                      # only our comments differ: the .conf stays as it was
    client.post('/servers/awg0/clients/alpha/network', data={**form, 'extra_lines': shown + '\nPreUp = true'}, follow_redirects=False)
    assert saved() == shown + '\nPreUp = true'  # a real edit is saved as typed


def test_traffic_scale_is_round_and_tight(ui):
    app, client, calls = ui
    M, G = 1024 ** 2, 1024 ** 3
    assert app.traffic_scale(137.5 * M)[0::2] == ('MiB', 50) and app.traffic_scale(137.5 * M)[3] == 3
    assert app.traffic_scale(385 * M)[2:] == (100, 4)
    assert app.traffic_scale(2.02 * G)[0::2] == ('GiB', 0.5) and app.traffic_scale(2.02 * G)[3] == 5
    points = [{'t': 1_779_840_000 + n * 21600, 'rx': M, 'tx': (n + 1) * 10 * M} for n in range(28)]
    html = app.client_traffic_svg(points, 21600, 'ru', lambda key: app.tr('ru', key))
    assert 'ct-cols-28' in html and 'preserveAspectRatio="none"' in html and 'style=' not in html
    assert re.search(r'class="ct-span-4">(пн|вт|ср|чт|пт|сб|вс) \d\d?\s[а-я]{3}[^<]*<', html)
    assert html.count('class="ct-bar') == 28 and 'is-current' in html
