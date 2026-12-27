# Analytics of link quality (1.19): the rating, two periods side by side, the heat map and the Telegram report.
AN_VIEWS = ('rating', 'compare', 'heat', 'quality')
AN_STEPS = {'delay': (25, 40, 60, 100, 150), 'loss': (0.5, 1, 2, 5, 10), 'up': (0.05, 0.5, 1, 3, 10)}
AN_ROWS = 60                                   # clients on one heat map


def an_t(request):
    lang = lang_of(request)
    return lambda key, **values: tr(lang, 'an_' + key).format(**values) if values else tr(lang, 'an_' + key)


def an_tabs(view):
    at = an_t(view.req)
    return nx_tabs([(k, at(k), '/monitor?view=' + k) for k in ('rating', 'compare', 'heat', 'reports', 'quality')], view.view)


def an_days(view, choices=('7', '30', '90', '365')):
    days = view.q.get('days', '30')
    if days not in choices: raise HTTPException(400)
    return int(days)


def an_load(view, servers, **options):
    """Clients of the chosen servers with their server's name, the answers by server and the servers that failed."""
    if view.ic and view.ic not in servers: raise HTTPException(404)
    clients, answers, failed = [], {}, []
    for iface in ([view.ic] if view.ic else servers):
        try: data = ctl('analytics', dict(interface=iface, **options))
        except RuntimeError:
            failed.append(iface)
            continue
        answers[iface] = data
        clients += [dict(c, iface=iface) for c in data['clients']]
    return clients, answers, failed


def an_filters(view, servers, groups, at, choices, *right, **keep):
    """Server and group apply at once (panel.js); without scripts there is a button."""
    fields = (mb_hidden(view=view.view, days=view.q.get('days', '30'), **keep)
              + f'<select name="server" aria-label="{h(view.mt("server"))}">'
              + ''.join(f'<option value="{h(v)}"{" selected" if v == view.ic else ""}>{h(s)}</option>' for v, s in [('', at('servers'))] + [(i, i) for i in servers])
              + '</select>' + ('' if groups is None else f'<select name="group" aria-label="{h(view.mt("group"))}">'
              + ''.join(f'<option value="{h(v)}"{" selected" if v == view.q.get("group", "") else ""}>{h(s)}</option>' for v, s in [('', at('groups'))] + [(g, g) for g in groups]) + '</select>')
              + f'<button class="btn btn-secondary an-apply" type="submit">{h(at("apply"))}</button>')
    days = view.q.get('days', '30')
    pills = mb_div('mb-pills', *(mb_link(view.url(days=d, name=''), at('days' + d), 'selected' if d == days else 'item') for d in choices)) if choices else ''
    return mb_div('an-bar', f'<form method="get" action="/monitor" data-auto>{fields}</form>', pills, mb_div('nx-actions', *right) if right else '')


def an_client(view, c):
    url = f'/servers/{c["iface"]}/clients/{quote(c["name"], safe="")}/diagnostics?view=monitor'
    return mb_link(url, c['name'], 'an-name') + f'<small>{h(" · ".join(x for x in (c["iface"], c["group"]) if x))}</small>'


def an_change(now, before, lang, unit='', digits=1, more_is_good=False):
    text, good = quality_change(now, before, lang, unit, digits, more_is_good)
    return f'<span class="an-{"up" if good else "down"}">{h(text)}</span>' if text else ''


def an_bar(score):
    tone = 'ok' if score >= 90 else 'poor' if score >= 70 else 'down'
    return (f'<div class="an-score"><b>{score}</b><svg width="110" height="8" aria-hidden="true"><rect width="110" height="8" rx="4" class="an-track"/>'
            f'<rect width="{max(4, score * 1.1):.0f}" height="8" rx="4" class="tm-f-{"poor" if tone == "poor" else "ok" if tone == "ok" else "down"}"/></svg></div>')


def an_rating(view, clients, at, bar):
    lang = view.lang
    rated = sorted((c for c in clients if c['score'] is not None), key=lambda c: (c['score'], c['name']))
    if view.q.get('csv'): return mb_csv(*quality_rows(clients, lang))
    number = lambda *a: h(quality_figure(*a))
    rows = []
    for c in rated:
        n = c['now']
        why = ', '.join(f'{at("w_" + k)} −{v}' for k, v in sorted(c['off'].items(), key=lambda x: -x[1])) or at('nothing')
        change = '—' if c['former'] is None else an_change(c['score'], c['former'], lang, '', 0, True) or f'<small>{h(at("same"))}</small>'
        rows.append([an_client(view, c), an_bar(c['score']), f'<small>{h(why)}</small>', number(n['up'], lang, 2, '%'), lat_mark('avg', n, {'rtt': c['limit']}, lang, quality_figure(n['avg'], lang, 0, at_ms(lang))),
                     number(n['loss'], lang, 1, '%'), h(str(n['breaks'])), change])
    rest = [c['name'] for c in clients if c['score'] is None]
    note = at('unrated', names=', '.join(rest[:12]) + (at('more', n=len(rest) - 12) if len(rest) > 12 else '')) if rest else ''
    return mb_card(bar, mb_table([at(k) for k in ('client', 'score', 'why', 'up', 'delay', 'loss', 'breaks', 'change')], rows, at('empty')),
                   f'<small>{h(at("rule"))}</small>', f'<small>{h(note)}</small>' if note else '')


def at_ms(lang): return tr(lang, 'quality_ms')


def an_compare(view, clients, answers, at, bar):
    lang, ms = view.lang, at_ms(view.lang)
    pp = 'п. п.' if lang == 'ru' else 'pp'
    days = an_days(view)
    now, before = quality_total(clients, 'now'), quality_total(clients, 'before')
    if not now['checks']: return mb_card(bar, mb_div('mb-box', h(at('empty'))))
    span = next(iter(answers.values()))
    dates = at('range', a=quality_dates(span['first'], span['last'], lang), b=quality_dates(span['first'] - days, span['first'] - 1, lang))
    tiles = ''
    for key, label, digits, unit, delta, good in (('up', 'up', 2, '%', pp, True), ('avg', 'delay', 0, ms, ms, False), ('loss', 'loss', 1, '%', pp, False), ('breaks', 'breaks', 0, '', '', False)):
        was = at('was', v=quality_figure(before[key], lang, digits, unit)) if before[key] is not None else at('nobefore')
        change = an_change(now[key], before[key], lang, delta, digits, good)
        tiles += f'<div><small>{h(at(label))}</small><strong>{h(quality_figure(now[key], lang, digits, unit))}</strong><small>{h(was)}{" · " + change if change else ""}</small></div>'
    both = [c for c in clients if c['now']['avg'] is not None and c['before']['avg'] is not None]
    if view.q.get('csv'): return mb_csv(*quality_rows(clients, lang))
    top = max([max(c['now']['avg'], c['before']['avg']) for c in both] or [1]) * 1.05
    rows = []
    def order(c): return (c['now']['up'] or 0) - (c['before']['up'] or 0), c['before']['avg'] - c['now']['avg']
    for c in sorted(both, key=order):
        a, b = c['before'], c['now']
        x, y = 8 + 204 * a['avg'] / top, 8 + 204 * b['avg'] / top
        tone = 'down' if b['avg'] - a['avg'] > max(3, a['avg'] * .1) else 'ok' if a['avg'] - b['avg'] > max(3, a['avg'] * .1) else 'unknown'
        chart = (f'<svg class="an-pair" viewBox="0 0 220 20" aria-hidden="true"><path d="M8 10H212" class="an-axis"/><path d="M{x:.1f} 10H{y:.1f}" class="tm-l tm-l-{tone}"/>'
                 f'<circle cx="{x:.1f}" cy="10" r="4.5" class="an-was"/><circle cx="{y:.1f}" cy="10" r="5.5" class="tm-f-{tone}"/></svg>')
        ends = f'{quality_figure(a["avg"], lang, 0)} → {quality_figure(b["avg"], lang, 0, ms)}'
        ups = f'{quality_figure(a["up"], lang, 2)} → {quality_figure(b["up"], lang, 2, "%")}'
        rows.append([an_client(view, c), chart, h(ends), h(ups), an_change(b['up'], a['up'], lang, pp, 2, True) or f'<small>{h(at("same"))}</small>'])
    seen = [max((c[k]['days'] for c in clients), default=0) for k in ('now', 'before')]
    notes = [at('partial', a=seen[0], b=seen[1], n=days)] if min(seen) < days else []
    if any(c[k]['breakdays'] < c[k]['days'] for c in clients for k in ('now', 'before')): notes.append(at('partbreaks'))
    legend = mb_div('tm-legend', f'<span><svg width="12" height="12" aria-hidden="true"><circle cx="6" cy="6" r="4" class="an-was"/></svg>{h(at("before"))}</span>',
                    f'<span><i class="tm-b-unknown"></i>{h(at("now"))}</span><span><i class="tm-b-down"></i>{h(at("worse"))}</span><span><i class="tm-b-ok"></i>{h(at("better"))}</span>')
    return mb_card(bar, f'<small>{h(dates)}</small>', *(mb_div('mb-box', h(n)) for n in notes), mb_div('an-tiles', tiles), f'<h3>{h(at("clients"))}</h3>', legend,
                   mb_table([at('client'), at('scale'), at('delay'), at('up'), at('change')], rows, at('nobefore')))


def an_level(metric, avg, loss, up):
    """0 (good) to 5 (bad), or None without a value."""
    value = {'delay': avg, 'loss': loss, 'up': None if up is None else 100 - up}[metric]
    return None if value is None and metric != 'delay' else 5 if value is None else sum(value > s for s in AN_STEPS[metric])


def an_cell(x, y, width, height, level, title):
    return f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="4" class="{"an-none" if level is None else f"an-h{level}"}"><title>{h(title)}</title></rect>'


def an_value(metric, avg, loss, up, lang):
    return (quality_figure(avg, lang, 0, at_ms(lang)) if metric == 'delay' else quality_figure(loss, lang, 1, '%') if metric == 'loss' else quality_figure(up, lang, 2, '%'))


def an_heat(view, clients, answers, at, bar):
    lang, metric, days = view.lang, view.q.get('metric', 'delay'), an_days(view, ('30', '90'))
    if metric not in AN_STEPS: raise HTTPException(400)
    pills = mb_div('mb-pills', *(mb_link(view.url(metric=k), at(k), 'selected' if k == metric else 'item') for k in AN_STEPS))
    measured = sorted((c for c in clients if c['now']['checks']), key=lambda c: (c['score'] is None, c['score'] or 0, c['name']))
    if not measured: return mb_card(bar, pills, mb_div('mb-box', h(at('empty'))))
    shown, first = measured[:AN_ROWS], next(iter(answers.values()))['first']
    steps = ', '.join(quality_figure(100 - s if metric == 'up' else s, lang, 0 if metric == 'delay' else 2 if metric == 'up' else 1) for s in AN_STEPS[metric])
    unit = at_ms(lang) if metric == 'delay' else '%'
    legend = mb_div('tm-legend an-legend', f'<span>{h(at("good"))}</span><svg width="166" height="16" aria-hidden="true">'
                    + ''.join(f'<rect x="{i * 28}" width="26" height="16" rx="3" class="an-h{i}"/>' for i in range(6))
                    + f'</svg><span>{h(at("bad"))}</span><span>{h(at("steps", v=steps + " " + unit))}</span><span>{h(at("nodata"))}</span>')
    step = 900 / days
    svg = ''.join(f'<text x="{170 + i * step:.1f}" y="14">{utc_when((first + i) * 86400, "d")}</text>' for i in range(0, days, days // 6))
    for row, c in enumerate(shown):
        y, by_day = 24 + row * 32, {d[0]: d for d in c['days']}
        link = view.url(name=c['name'], at=c['iface'])
        short = c['name'] if len(c['name']) < 21 else c['name'][:19] + '…'
        svg += f'<a href="{h(link)}#an-hours" class="an-row{" is-on" if c["name"] == view.q.get("name") else ""}"><title>{h(c["name"] + " · " + c["iface"])}</title><text x="0" y="{y + 19}">{h(short)}</text></a>'
        for i in range(days):
            d = by_day.get(first + i)
            when = utc_when((first + i) * 86400, 'd')
            title = at('cell', n=c['name'], d=when, v=an_value(metric, *d[1:4], lang), r=d[5], c=d[4]) if d else f'{c["name"]} · {when}: —'
            svg += an_cell(f'{170 + i * step:.1f}', y, f'{step - 2:.1f}', 28, an_level(metric, *d[1:4]) if d else None, title)
    parts = [mb_div('an-scroll', f'<svg class="an-map" viewBox="0 0 1070 {26 + 32 * len(shown)}" role="img" aria-label="{h(at("heat"))}">{svg}</svg>')]
    if len(measured) > len(shown): parts.append(f'<small>{h(at("first", n=len(shown), total=len(measured)))}</small>')
    hours = next((a['hours'] for a in answers.values() if a['hours']), None)
    if not hours: parts.append(f'<small>{h(at("pick"))}</small>')
    else:
        grid = ''.join(f'<text x="{60 + i * 42}" y="14">{i:02}:00</text>' for i in range(0, 24, 3))
        cells = {(int(d), int(hour)): rest for d, hour, *rest in hours['cells']}
        for row, day in enumerate(at('week').split()):
            grid += f'<text x="0" y="{24 + row * 28 + 17}" class="an-day">{h(day)}</text>'
            for hour in range(24):
                c = cells.get((row, hour))
                up = 100 * c[3] / c[2] if c else None
                loss = max(0, (c[1] * c[2] - 100 * (c[2] - c[3])) / c[3]) if c and c[3] else None
                title = at('cell', n=f'{day} {hour:02}:00', d=hours['name'], v=an_value(metric, c[0], loss, up, lang), r=c[3], c=c[2]) if c else f'{day} {hour:02}:00: —'
                grid += an_cell(60 + hour * 42, 24 + row * 28, 40, 25, an_level(metric, c[0], loss, up) if c else None, title)
        worst = hours['worst']
        text = at('worst', a=worst[0], b=worst[1], v=quality_figure(worst[2], lang, 0, at_ms(lang)), z=zone_mark()) if worst else at('even', z=zone_mark())
        parts.append(f'<h3 id="an-hours">{h(at("hours", n=hours["name"]))}</h3><small>{h(text)}</small>'
                     + mb_div('an-scroll', f'<svg class="an-map" viewBox="0 0 1070 222" role="img" aria-label="{h(at("hours", n=hours["name"]))}">{grid}</svg>'))
    return mb_card(bar, pills, legend, *parts)


AN_SCHEDULES = (('0 9 * * 1', 's_week'), ('0 9 * * *', 's_day'), ('0 9 1 * *', 's_month'))


def an_quality(view, servers, at):
    bot = ctl('telegram-status', {})
    if not bot.get('configured'):
        return mb_card(mb_title(at('report'), 'send'), mb_div('mb-box', h(at('nobot'))), mb_div('nx-actions', mb_link('/maintenance?tab=telegram', at('connect'), 'btn btn-primary', 'send')))
    now = bot.get('quality') or dict(enabled=False, schedule='0 9 * * 1', days=7, group='', totals=True, attention=True, better=True, csv=False)
    data = {}
    for iface in servers:
        try: data[iface] = ctl('analytics', dict(interface=iface, days=now['days'], finished=True, worst=True, offset=time.localtime().tm_gmtoff))
        except RuntimeError: continue
    clients = [dict(c, iface=i) for i, d in data.items() for c in d['clients']]
    groups = sorted({c['group'] for c in clients if c['group']} | ({now['group']} if now['group'] else set()))
    known = now['schedule'] in dict(AN_SCHEDULES)
    span = next(iter(data.values()), dict(first=0, last=0))
    text = quality_report(clients, span['first'], span['last'], bot.get('lang', 'ru'), now)
    form = (f'<form method="post" action="/monitor/quality" class="mb-stack">{csrf(view.req)}'
            + mb_check('enabled', at('enabled'), now['enabled'])
            + mb_div('mb-cols', mb_field('schedule', at('schedule'), now['schedule'] if known else 'custom', [(k, at(v)) for k, v in AN_SCHEDULES] + [('custom', at('custom'))]),
                     mb_field('cron', at('cron'), '' if known else now['schedule'], attrs='maxlength="60" placeholder="30 8 * * 1-5" spellcheck="false" autocomplete="off"'))
            + f'<small>{h(at("zone"))}</small>'
            + mb_div('mb-cols', mb_field('days', at('span'), now['days'], [(7, at('span7')), (30, at('span30'))]),
                     mb_field('group', at('group'), now['group'], [('', at('groups'))] + [(g, g) for g in groups]))
            + f'<b>{h(at("include"))}</b>' + mb_check('totals', at('totals'), now['totals']) + mb_check('attention', at('attention'), now['attention'])
            + mb_check('better', at('gotbetter'), now['better']) + mb_check('csv', at('csv'), now['csv'])
            + mb_div('nx-actions', f'<button class="btn btn-secondary" type="submit" name="send" value="1">{icon("send", 16)}{h(at("send"))}</button>', mb_submit(at('save'))) + '</form>')
    return mb_card(mb_title(at('report'), 'send'), mb_div('an-two', form, mb_div('mb-stack', f'<small>{h(at("preview"))}</small>', f'<div class="an-message">{text}</div>')))


def an_page(view, servers, nav):
    at, q = an_t(view.req), view.q
    if view.view == 'quality':
        try: body = an_quality(view, servers, at)
        except RuntimeError as exc: return error_page(view.req, tr(view.lang, 'error'), exc, back='/monitor')
    else:
        choices = ('30', '90') if view.view == 'heat' else ('7', '30', '90', '365')
        days = an_days(view, choices)
        options = {}
        if view.view == 'heat':
            options = dict(heat=True, offset=int(page_time(view.now).utcoffset().total_seconds()))
        clients, answers, failed = an_load(view, servers, days=days, **options)
        groups = sorted({c['group'] for c in clients if c['group']})
        if q.get('group'): clients = [c for c in clients if c['group'] == q['group']]
        if view.view == 'heat' and q.get('name'):
            iface = q.get('at', '')
            if iface not in answers or not any(c['name'] == q['name'] and c['iface'] == iface for c in clients): raise HTTPException(404)
            answers[iface]['hours'] = ctl('analytics', dict(interface=iface, days=7, name=q['name'], offset=options['offset']))['hours']
        right = [] if view.view == 'heat' else [mb_link(view.url(csv=1), 'CSV', 'btn btn-secondary', 'download')]
        bar = an_filters(view, servers, groups, at, choices, *right, **({'metric': q.get('metric', 'delay')} if view.view == 'heat' else {}))
        body = (an_rating(view, clients, at, bar) if view.view == 'rating' else an_compare(view, clients, answers, at, bar) if view.view == 'compare'
                else an_heat(view, clients, answers, at, bar))
        if failed: nav += mb_div('cp-notice cp-error', h(at('failed', names=', '.join(failed))))
    if isinstance(body, Response): return body
    message = view.req.session.pop('mb_message', '')
    if message: nav += mb_div('cp-notice', h(message))
    return page(view.title(), f'<div id="mb-root" class="mon-flat"><div class="cp an">{nav}{once_named(view.title(), body)}</div></div>', view.req)


@app.post('/monitor/quality')
async def quality_save(request: Request):
    require_admin(request)
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    schedule = str(form.get('schedule', ''))
    settings = dict(enabled=form.get('enabled') == '1', schedule=str(form.get('cron', '')).strip() if schedule == 'custom' else schedule,
                    days=30 if form.get('days') == '30' else 7, group=str(form.get('group', '')), **{k: form.get(k) == '1' for k in ('totals', 'attention', 'better', 'csv')})
    try: ctl('telegram-quality', dict(settings=settings, send=form.get('send') == '1'))
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc, back='/monitor?view=quality')
    request.session['mb_message'] = an_t(request)('sent' if form.get('send') == '1' else 'saved')
    return RedirectResponse('/monitor?view=quality', status_code=303)
