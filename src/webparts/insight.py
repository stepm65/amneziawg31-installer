# 1.20: what got worse, why an incident happened, incidents of many clients at once, exchange between the sites.
IN_TONES = {'cause': 'poor', 'clear': 'ok', 'none': 'off'}


def in_t(request):
    lang = lang_of(request)
    return lambda key, **values: tr(lang, 'in_' + key).format(**values) if values else tr(lang, 'in_' + key)


def in_tabs(view):
    it = in_t(view.req)
    return nx_tabs([(k, it('tab_' + k), '/monitor?view=' + k) for k in ('incidents', 'worse', 'mass')], 'incidents' if view.view == 'analysis' else view.view)


def in_stamp(at): return link_stamp(at, '%d.%m %H:%M')


def in_span(start, finish, now, lang):
    end = finish or now
    last = link_stamp(end, '%H:%M') if link_stamp(start, '%d.%m') == link_stamp(end, '%d.%m') else in_stamp(end)
    return f'{in_stamp(start)}–{last if finish else "…"} · {duration_text(end - start, lang)}'


def in_head(title, tag):
    return mb_div('in-head', f'<h2>{h(title)}</h2>', f'<span class="in-tag">{h(tag)}</span>')


def in_verdict(title, text, tone='poor'):
    return f'<div class="in-verdict in-{tone}"><strong>{h(title)}</strong><span>{h(text)}</span></div>'


def in_facts(rows):
    """(tone, label, text, optional link) for each known fact. cause: speaks for the verdict, clear: ruled out, none: not known."""
    return '<div class="in-facts">' + ''.join(
        f'<div><span class="mb-dot mb-{IN_TONES[tone]}"></span><b>{h(label)}</b><span>{h(text)}{link[0] if link else ""}</span></div>' for tone, label, text, *link in rows) + '</div>'


def in_clock(hour):
    """An hour of the UTC day in the time zone of the panel."""
    day = int(time.time()) // 86400 * 86400
    return link_stamp(day + hour % 24 * 3600, '%H:%M')


def in_value(kind, value, lang):
    return quality_figure(value, lang, 1, '%') if kind == 'loss' else quality_figure(value, lang, 0 if value is None or value >= 20 else 1, at_ms(lang))


def in_chart(case, lang, label):
    """One measure over time: the bad stretch is shaded, the threshold and the usual value are dashed."""
    series, spans = case['series'], case['spans']
    known = [v for _, v, _ in series if v is not None]
    if len(series) < 2: return ''
    kind = 'loss' if case['kind'] == 'loss' else 'rtt'
    left, right = series[0][0], max(series[-1][0] + case['step'], spans[-1][1] if spans else 0)
    limit = case['limit'] if case['kind'] != 'down' else 0
    top = max(known + [u for _, _, u in series if u is not None] + [1]) * 1.15
    if limit and limit < top * 2.5: top = max(top, limit * 1.1)
    else: limit = 0
    size = next(s for s in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 1e4, 1e5, 1e6) if top / s <= 4)
    top = size * math.ceil(top / size)
    x, y = (lambda at: 50 + 1002 * (at - left) / (right - left)), (lambda v: 170 - 154 * min(v, top) / top)
    svg = ''.join(f'<rect class="in-span" x="{x(max(a, left)):.1f}" y="16" width="{max(2, x(min(b, right)) - x(max(a, left))):.1f}" height="154"/>' for a, b in spans if b > left)
    svg += ''.join(f'<path class="an-axis" d="M50 {y(i * size):.1f}H1052"/><text x="42" y="{y(i * size) + 4:.1f}" text-anchor="end">{i * size}</text>' for i in range(int(top / size) + 1))
    form = '%H:%M' if right - left <= 86400 else '%d.%m'
    svg += ''.join(f'<text x="{x(at):.1f}" y="190" text-anchor="{"start" if i == 0 else "end" if i == 6 else "middle"}">{link_stamp(at, form)}</text>'
                   for i, at in enumerate(left + (right - left) * n // 6 for n in range(7)))
    if limit: svg += f'<path class="in-limit" d="M50 {y(limit):.1f}H1052"/><text class="in-limit-text" x="54" y="{y(limit) - 5:.1f}">{h(label("limit"))} {h(in_value(kind, limit, lang))}</text>'

    def line(column, css):
        parts, before = [], None
        for row in series:
            if row[column] is None:
                before = None
                continue
            parts.append(f'{"L" if before is not None and row[0] - before <= case["step"] * 2.5 else "M"}{x(row[0] + case["step"] / 2):.1f} {y(row[column]):.1f}')
            before = row[0]
        return f'<path class="{css}" d="{"".join(parts)}"/>' if parts else ''
    svg += line(2, 'in-usual') + line(1, 'in-line')
    svg += ''.join(f'<rect class="in-hit" x="{x(at):.1f}" y="16" width="{1002 * case["step"] / (right - left):.1f}" height="154"><title>{in_stamp(at)} {zone_mark()} · '
                   f'{h(in_value(kind, value, lang) if value is not None else label("noreply"))}</title></rect>' for at, value, _ in series)
    return mb_div('an-scroll', f'<svg class="in-chart" viewBox="0 0 1062 196" role="img" aria-label="{h(label("chart"))}">{svg}</svg>')


def in_case_facts(case, view, it):
    lang, facts, rows = view.lang, case['facts'], []
    def stamp(at): return f'{in_stamp(at)} {zone_mark()}'
    if 'mass' in facts:
        rows.append(('cause', it('f_mass'), it('mass_with', n=facts['mass']['count'] - 1) + ' ',
                     mb_link(f'/monitor?view=mass&server={view.ic}&id={facts["mass"]["id"]}', it('mass_open'))))
    if 'tunnel' in facts: rows.append(('cause' if facts['tunnel']['down'] else 'clear', it('f_tunnel'), it('tunnel_down' if facts['tunnel']['down'] else 'tunnel_ok')))
    if 'neighbours' in facts:
        n = facts['neighbours']
        rows.append(('cause' if n['down'] == n['total'] else 'clear', it('f_neighbours'), it('neighbours', **n)))
    if 'handshake' in facts:
        n = facts['handshake']
        rows.append(('cause' if n['at'] else 'none', it('f_handshake'), it('shake_alive') if n['alive'] else it('shake_old', at=stamp(n['at'])) if n['at'] else it('shake_none')))
    if 'habit' in facts:
        n = facts['habit']
        rows.append(('cause' if case['habit'] else 'none' if n['same'] else 'clear', it('f_habit'),
                     it('habit', same=n['same'], days=n['days'], a=in_clock(n['clock'][0]), b=in_clock(n['clock'][1])) if n['same'] else it('habit_no', days=n['days'])))
    else: rows.append(('none', it('f_habit'), it('habit_few')))
    if 'traffic' in facts:
        n = facts['traffic']
        rows.append(('cause' if case['busy'] else 'clear', it('f_traffic'), it('traffic', now=human_size(n['now']), usual=human_size(n['usual']))))
    else: rows.append(('none', it('f_traffic'), it('traffic_none')))
    if 'others' in facts:
        n = facts['others']
        bad = n['poor'] + n['down']
        rows.append(('cause' if bad * 2 >= n['total'] else 'clear', it('f_others'), it('others_bad' if bad * 2 >= n['total'] else 'others_ok', ok=n['ok'], bad=bad, total=n['total'])))
    else: rows.append(('none', it('f_others'), it('others_none')))
    if 'loss' in facts and case['kind'] != 'down':
        n = facts['loss']
        worse = n['now'] >= n['usual'] * 2 and n['now'] - n['usual'] >= 1.5
        rows.append(('cause' if worse else 'clear', it('f_loss'), it('loss_up' if worse else 'loss_same', now=in_value('loss', n['now'], lang), usual=in_value('loss', n['usual'], lang))))
    if 'address' in facts: rows.append(('cause' if facts['address']['at'] else 'clear', it('f_address'), it('address_moved', at=stamp(facts['address']['at'])) if facts['address']['at'] else it('address_same')))
    else: rows.append(('none', it('f_address'), it('address_off')))
    rows.append(('cause', it('f_settings'), it('settings_at', at=stamp(facts['settings']['at']))) if 'settings' in facts else ('clear', it('f_settings'), it('settings_no')))
    rows.append(('cause', it('f_work'), it('work_yes')) if facts['work']['count'] else ('none', it('f_work'), it('work_no')))
    return sorted(rows, key=lambda r: ('cause', 'clear', 'none').index(r[0]))


def in_case(view, case, title, tag, extra=''):
    it, verdict = in_t(view.req), case['verdict']
    path = f'/servers/{view.ic}/clients/{quote(case["name"], safe="")}'
    buttons = [mb_link(f'/monitor?view=incidents&period=30d&server={view.ic}&name={quote(case["name"])}', it('all'), 'btn btn-secondary', 'logs'),
               mb_link(path + '/diagnostics', it('diagnostics'), 'btn btn-secondary' if verdict in ('busy', 'mass') else 'btn btn-primary', 'activity')]
    if verdict == 'busy': buttons.append(mb_link(path + '?tab=settings&folder=limits', it('limit_speed'), 'btn btn-primary', 'settings'))
    if verdict == 'mass': buttons.append(mb_link(f'/monitor?view=mass&server={view.ic}&id={case["facts"]["mass"]["id"]}', it('mass_open'), 'btn btn-primary', 'users'))
    text = it('t_' + verdict) + (' ' + it('t_habit') if verdict == 'busy' and case['habit'] else '')
    return mb_card(mb_div('an in', in_head(title, tag), in_verdict(it('v_' + verdict), text), in_chart(case, view.lang, it),
                          f'<h3>{h(it("facts"))}</h3>', in_facts(in_case_facts(case, view, it)), f'<h3>{h(it("advice"))}</h3><p class="in-advice">{h(it("a_" + verdict))}</p>',
                          extra, mb_div('nx-actions', *buttons)))


def in_event(view, number):
    """The page of one incident: the likely reason, the graph and the facts it stands on."""
    case = ctl('insight', dict(interface=view.ic, view='event', id=number))
    if case['name'] != view.q.get('name', case['name']): raise HTTPException(404)
    mt = view.mt
    names = {'restored': 'restored', 'paused': 'pausedstate'}
    details = mb_stats((mt('start'), link_stamp(case['start'])), (mt('trigger'), link_stamp(case['confirmed'])), (mt('end'), link_stamp(case['finish'])),
                       (mt('status'), mt('active') if not case['finish'] else mt(names.get(case['closed'], 'ended'))),
                       (mt('limit'), view.rule_value(case['kind'], case['snapshot']['threshold']) if case['snapshot'].get('threshold') else '—'), (mt('times'), case['snapshot'].get('count', '—')))
    target = '' if case['target'] == case['ip'] else ' · ' + case['target']
    return in_case(view, case, f'{case["name"]}{target} · {mt(case["kind"])}', in_span(case['start'], case['finish'], view.now, view.lang),
                   f'<details class="mb-expand"><summary>{h(in_t(view.req)("more"))}</summary>{details}</details>')


def in_when(c, it):
    """When it shows: all day long or in these hours."""
    return in_hours(c, it) + ('. ' + it('when_busy') if c['busy'] else '')


def in_hours(c, it):
    if c['share'] >= .7 or len(c['clock']) > 12: return it('when_all')
    parts = []
    for hour in c['clock']:
        if parts and parts[-1][1] == hour: parts[-1][1] = hour + 1
        else: parts.append([hour, hour + 1])
    if len(parts) > 1 and parts[0][0] == 0 and parts[-1][1] == 24: parts[0][0] = parts.pop()[0]
    return it('when_hours', hours=', '.join(f'{in_clock(a)}–{in_clock(b)}' for a, b in parts[:3]) + ('…' if len(parts) > 3 else ''))


def in_difference(c, view):
    lang = view.lang
    if c['metric'] == 'loss': return '+' + quality_figure(c['now'] - c['was'], lang, 1, 'п. п.' if lang == 'ru' else 'pp')
    return f'+{(c["now"] / max(c["was"], .1) - 1) * 100:.0f} %'


def in_spark(c):
    known = [v for v in c['spark'] if v is not None]
    if not known: return ''
    top = max(known + [c['was'], .1]) * 1.1
    def y(v): return 31 - 27 * v / top
    path, before = '', None
    for i, v in enumerate(c['spark']):
        if v is not None: path += f'{"M" if before is None else "L"}{4 + i * 172 / max(1, len(c["spark"]) - 1):.1f} {y(v):.1f}'
        before = v
    return f'<svg class="in-spark" viewBox="0 0 180 34" aria-hidden="true"><path class="in-usual" d="M4 {y(c["was"]):.1f}H176"/><path class="in-line" d="{path}"/></svg>'


def in_worse(view, servers):
    it, q, lang = in_t(view.req), view.q, view.lang
    if q.get('name'):
        if view.ic not in servers: raise HTTPException(404)
        case = ctl('insight', dict(interface=view.ic, view='worse', name=q['name']))
        if 'clients' in case: return mb_card(mb_div('mb-box', h(it('better', name=q['name']))), mb_div('nx-actions', mb_link('/monitor?view=worse', it('back'), 'btn btn-secondary')))
        metric = {'rtt': 'delay'}.get(case['kind'], case['kind'])
        return in_case(view, case, f'{case["name"]} · {it("m_" + metric)}: {in_value(case["kind"], case["was"], lang)} → {in_value(case["kind"], case["now"], lang)}',
                       it('since', at=ago(case['since'], lang)))
    clients, checked, young, failed = [], 0, 0, []
    for iface in ([view.ic] if view.ic else servers):
        try: data = ctl('insight', dict(interface=iface, view='worse'))
        except RuntimeError:
            failed.append(iface)
            continue
        clients += [dict(c, iface=iface) for c in data['clients']]
        checked, young = checked + data['checked'], young + data['young']
    groups = sorted({c['group'] for c in clients if c['group']} | ({q['group']} if q.get('group') else set()))
    total = len(clients)
    if q.get('group'): clients = [c for c in clients if c['group'] == q['group']]
    rows = []
    for c in sorted(clients, key=lambda c: -c['size']):
        kind = 'loss' if c['metric'] == 'loss' else 'rtt'
        rows.append([an_client(view, c), in_spark(c), f'{h(in_value(kind, c["was"], lang))} → <b>{h(in_value(kind, c["now"], lang))}</b><small>{h(it("m_" + c["metric"]))}</small>',
                     f'<span class="an-down">{h(in_difference(c, view))}</span>', h(ago(c['since'], lang)), f'<small>{h(in_when(c, it))}</small>',
                     mb_link(f'/monitor?view=worse&server={c["iface"]}&name={quote(c["name"])}', it('open'), 'btn btn-secondary', 'search')])
    bar = an_filters(view, servers, groups, an_t(view.req), (), mb_link('/maintenance?tab=telegram', it('setup'), 'btn btn-secondary', 'settings'))
    return mb_card(mb_div('an in in-worse', bar, f'<small>{h(it("worse_hint"))}</small>', mb_div('cp-notice cp-error', h(view.mt('failed') + ' · ' + ', '.join(failed))) if failed else '',
                          mb_table([it('c_' + k) for k in ('client', 'week', 'was', 'change', 'since', 'when')] + [''], rows, it('worse_none') if checked else it('worse_young')),
                          f'<small>{h(it("checked", n=checked, same=max(0, checked - total)) + (" " + it("young", n=young) if young else ""))}</small>'))


def in_logs(view, m):
    """What the journal has about the minutes around a mass incident: a fact for the page, or that nothing is kept."""
    it = in_t(view.req)
    age = view.now - m['start'] + 600
    hours = next((v for v in (1, 24, 168, 720) if v * 3600 >= age), 720)
    try:
        found = 0
        for source in ('server:' + m['iface'], 'kernel'):
            lines = ctl('logs-text', dict(source=source, level='error', hours=hours, query='', since=0)).get('lines', [])
            for line in lines:
                try: at = datetime.fromisoformat(line.split(' ', 1)[0].replace('Z', '+00:00')).timestamp()
                except ValueError: continue
                found += m['start'] - 300 <= at <= (m['finish'] or view.now) + 60
    except RuntimeError: return 'none', it('f_logs'), it('logs_unknown')
    return ('cause', it('f_logs'), it('logs_found', n=found) + ' ', mb_link('/maintenance?tab=logs&level=error&hours=720', it('logs_open'))) if found else ('clear', it('f_logs'), it('logs_clean'))


def in_timeline(m, now, it):
    start, end = m['start'] - 120, (m['finish'] or now) + 120
    span, rows = end - start, [(c['name'], c['start'], c['finish'] or now) for c in m['clients']][:40] + [(n, None, None) for n in m['early'][:5]]
    def x(at): return 170 + 880 * (at - start) / span
    svg = ''.join(f'<text x="{x(start + span * i / 6):.1f}" y="12" text-anchor="{"start" if i == 0 else "end" if i == 6 else "middle"}">{link_stamp(start + span * i // 6, "%H:%M")}</text>' for i in range(7))
    for i, (name, a, b) in enumerate(rows):
        y = 24 + i * 30
        short = name if len(name) < 21 else name[:19] + '…'
        svg += f'<text class="an-day" x="0" y="{y + 15}">{h(short)}</text><rect class="{"in-on" if a else "in-away"}" x="170" y="{y}" width="880" height="20" rx="5"/>'
        if a: svg += f'<rect class="in-off" x="{x(a):.1f}" y="{y}" width="{max(3, x(b) - x(a)):.1f}" height="20" rx="5"><title>{h(name)} · {link_stamp(a, "%H:%M:%S")}–{link_stamp(b, "%H:%M:%S")}</title></rect>'
    return mb_div('an-scroll', f'<svg class="an-map" viewBox="0 0 1062 {24 + 30 * len(rows)}" role="img" aria-label="{h(it("timeline"))}">{svg}</svg>')


def in_mass(view, servers):
    it, lang, items, failed = in_t(view.req), view.lang, [], []
    for iface in servers:
        try: items += [dict(m, iface=iface) for m in ctl('insight', dict(interface=iface, view='mass'))['items']]
        except RuntimeError: failed.append(iface)
    items.sort(key=lambda m: -m['start'])
    failed = mb_div('cp-notice cp-error', h(view.mt('failed') + ' · ' + ', '.join(failed))) if failed else ''
    number = view.q.get('id', '')
    if number: chosen = next((m for m in items if str(m['id']) == number and m['iface'] == view.ic), None)
    else: chosen = items[0] if items else None
    if number and not chosen: raise HTTPException(404)
    if not chosen: return mb_card(failed, mb_div('an in', mb_div('mb-box', h(it('mass_none'))), f'<small>{h(it("mass_rule"))}</small>'))
    m = chosen
    short, title, text = mass_verdict(m, lang)
    spread = m['spread']
    named = {c['group'] for c in m['clients'] if c['group']}
    facts = [('cause', it('f_common'), it('common_group', name=m['group']) if m['group'] else it('common_server' if len(named) > 1 else 'common_nogroup', name=m['iface'])),
             ('cause', it('f_start'), it('start_same') if spread < 60 else it('start_spread', v=duration_text(spread, lang))),
             ('cause', it('f_settings'), it('settings_at', at=f'{in_stamp(m["change"]["at"])} {zone_mark()}')) if m['change'] else ('clear', it('f_settings'), it('settings_no')),
             in_logs(view, m)]
    if m['rest']: facts.append(('clear' if m['verdict'] in ('group', 'some') else 'none', it('f_rest'), ', '.join(m['rest'][:12]) + ('…' if len(m['rest']) > 12 else '')))
    if m['early']: facts.append(('none', ', '.join(m['early'][:5]), it('early')))
    rows = []
    for x in items[:100]:
        name = mass_verdict(x, lang)[0]
        rows.append([mb_link(f'/monitor?view=mass&server={x["iface"]}&id={x["id"]}', in_stamp(x['start']), 'an-name'), h(x['iface']),
                     h(it('of', n=len(x['clients']), total=x['total']) + (' · ' + x['group'] if x['group'] else '')), h(duration_text((x['finish'] or view.now) - x['start'], lang) + ('' if x['finish'] else ' · ' + it('still'))), f'<b>{h(name)}</b>'])
    return mb_card(failed, mb_div('an in', in_head(it('mass_title', n=len(m['clients']), total=m['total'], iface=m['iface']), in_span(m['start'], m['finish'], view.now, lang)),
                                  in_verdict(title, text, 'down' if m['verdict'] == 'server' else 'poor'), in_timeline(m, view.now, it), in_facts(facts),
                                  f'<h3>{h(it("mass_list"))}</h3>', mb_table([it('c_' + k) for k in ('start', 'server', 'clients', 'length', 'verdict')], rows, ''), f'<small>{h(it("mass_rule"))}</small>'))


def in_ends(pair):
    """Names of the two ends of a pair: its own label when it has two parts, or the clients."""
    parts = [x.strip() for x in re.split(r'↔|<->|—', pair['label'])]
    return parts if len(parts) == 2 and all(parts) else [pair['a'], pair['b']]


def in_rate(value, lang):
    """Bits a second, short."""
    for size, unit in ((1e9, 'Гбит/с' if lang == 'ru' else 'Gbit/s'), (1e6, 'Мбит/с' if lang == 'ru' else 'Mbit/s'), (1e3, 'кбит/с' if lang == 'ru' else 'kbit/s')):
        if value >= size: return quality_figure(value / size, lang, 1 if value < size * 100 else 0, unit)
    return quality_figure(value, lang, 0, 'бит/с' if lang == 'ru' else 'bit/s')


def in_share(p):
    known = sum(p['counts'].get(k, 0) for k in ('both', 'one', 'lost'))
    return 100 * p['counts'].get('both', 0) / known if known else None


def in_cause(p, it):
    cause = p['cause']
    if not cause: return it('cause_none' if in_share(p) is not None else 'cause_quiet')
    return it('cause_' + cause[0], name=cause[1], target=cause[2])


def in_sites(view, servers):
    it, lang, q = in_t(view.req), view.lang, view.q
    q.setdefault('days', '7')
    days = an_days(view, ('7', '30'))
    if view.ic and view.ic not in servers: raise HTTPException(404)
    pairs, span, failed = [], (view.now - days * 86400, view.now), []
    offset = int(page_time(view.now).utcoffset().total_seconds())
    for iface in ([view.ic] if view.ic else servers):
        try: data = ctl('insight', dict(interface=iface, view='sites', days=days, offset=offset))
        except RuntimeError:
            failed.append(iface)
            continue
        pairs += [dict(p, iface=iface) for p in data['pairs']]
    def stretch(s): return f'{s["count"]} · {duration_text(s["total"], lang)}' if s['count'] else '0'
    if q.get('csv'):
        return mb_csv([it('c_' + k) for k in ('server', 'pair', 'both', 'one', 'one_time', 'lost', 'lost_time', 'cause')],
                      [[p['iface'], p['label'], quality_figure(in_share(p), lang, 2), p['one']['count'], p['one']['total'], p['lost']['count'], p['lost']['total'], in_cause(p, it)] for p in pairs])
    bar = an_filters(view, servers, None, an_t(view.req), ('7', '30'), mb_link(view.url(csv=1), 'CSV', 'btn btn-secondary', 'download'))
    failed = mb_div('cp-notice cp-error', h(view.mt('failed') + ' · ' + ', '.join(failed))) if failed else ''
    if not pairs: return mb_card(failed, mb_div('an in', bar, mb_div('mb-box', h(it('sites_none')))))
    counts = {k: sum(p['counts'].get(k, 0) for p in pairs) for k in ('both', 'one', 'lost')}
    known = sum(counts.values())
    one, lost = ([p[k] for p in pairs] for k in ('one', 'lost'))
    ways = [(p['sent'][i], ' → '.join(in_ends(p) if i == 0 else in_ends(p)[::-1])) for p in pairs for i in (0, 1)]
    most, everything = max(ways), sum(w[0] for w in ways)
    tiles = ''.join(f'<div><small>{h(a)}</small><strong class="{css}">{h(b)}</strong><small>{h(c)}</small></div>' for a, b, c, css in (
        (it('s_both'), quality_figure(100 * counts['both'] / known if known else None, lang, 1, '%'), it('s_both_hint'), ''),
        (it('s_one'), it('times', n=sum(s['count'] for s in one)), it('s_longest', v=duration_text(max(s['longest'] for s in one), lang)) if any(s['count'] for s in one) else it('s_never'), 'in-warn' if any(s['count'] for s in one) else ''),
        (it('s_lost'), it('times', n=sum(s['count'] for s in lost)), it('s_total', v=duration_text(sum(s['total'] for s in lost), lang)) if any(s['count'] for s in lost) else it('s_never'), 'in-bad' if any(s['count'] for s in lost) else ''),
        (it('s_most'), most[1] if everything else '—', it('s_part', v=f'{100 * most[0] / everything:.0f}') if everything else it('cause_quiet'), 'in-small')))
    def legend(*names): return mb_div('tm-legend', *(f'<span><i class="in-b-{k}"></i>{h(text)}</span>' for k, text in names))
    left, right = span
    def x(at): return 170 + 885 * (min(max(at, left), right) - left) / (right - left)
    first = left + (86400 - (left + offset) % 86400) % 86400
    ticks = range(first, right, 86400 * (1 if days == 7 else 5))
    strips = ''.join(f'<text x="{x(at):.1f}" y="12">{link_stamp(at, "%d.%m")}</text>' for at in ticks if x(at) < 1030)
    shown = pairs[:40]
    for i, p in enumerate(shown):
        y, name = 24 + i * 32, p['label'] if len(p['label']) < 23 else p['label'][:21] + '…'
        strips += f'<a href="{h(view.url(server=p["iface"], pair=p["id"]))}#in-hours"><title>{h(p["label"])}</title><text x="0" y="{y + 16}">{h(name)}</text></a><rect class="an-none" x="170" y="{y}" width="885" height="22" rx="5"/>'
        strips += ''.join(f'<rect class="in-s-{s}" x="{x(a):.1f}" y="{y}" width="{max(1 if s == "both" else 2, x(b) - x(a)):.1f}" height="22"><title>{in_stamp(a)}–{in_stamp(b)} · {h(it("st_" + s))}</title></rect>'
                          for a, b, s in p['parts'] if s in ('both', 'one', 'lost', 'work') and b > left)
    chosen = next((p for p in pairs if str(p['id']) == q.get('pair') and p['iface'] == view.ic), None) or max(pairs, key=lambda p: sum(p['sent']))
    peak, bars = max([max(v) for v in chosen['hours']] + [1]), ''
    for hour, values in enumerate(chosen['hours']):
        for way, value in enumerate(values):
            tall = 118 * value / peak
            title = f'{hour:02}:00 · {" → ".join(in_ends(chosen)[::-1 if way else 1])} · {in_rate(value, lang)}'
            bars += f'<rect class="in-w{way}" x="{60 + hour * 41.5 + way * 18:.1f}" y="{140 - max(tall, 1):.1f}" width="16" height="{max(tall, 1):.1f}" rx="2"><title>{h(title)}</title></rect>'
        if hour % 3 == 0: bars += f'<text x="{60 + hour * 41.5:.1f}" y="158">{hour:02}:00</text>'
    bars += f'<text x="60" y="12">{h(it("peak", v=in_rate(peak, lang)))}</text>'
    ends = in_ends(chosen)
    rows = []
    for p in pairs:
        share = in_share(p)
        rows.append([mb_link(nx_pairs_url(p['iface'], p['id']), p['label'], 'an-name') + f'<small>{h(p["iface"])}</small>'] + (['—'] * 3 if share is None else [h(quality_figure(share, lang, 1, '%')), h(stretch(p['one'])), h(stretch(p['lost']))]) + [h(in_cause(p, it))])
    return mb_card(failed, mb_div('an in', bar, mb_div('an-tiles', tiles), f'<h3>{h(it("by_day"))}</h3>',
                                  legend(('both', it('st_both')), ('one', it('st_one')), ('lost', it('st_lost')), ('work', it('st_work')), ('none', it('st_none'))),
                                  mb_div('an-scroll', f'<svg class="an-map" viewBox="0 0 1062 {24 + 32 * len(shown)}" role="img" aria-label="{h(it("by_day"))}">{strips}</svg>'),
                                  f'<h3 id="in-hours">{h(it("by_hour", name=chosen["label"]))}</h3>', legend(('w0', ' → '.join(ends)), ('w1', ' → '.join(ends[::-1]))) + f'<small>{h(it("by_hour_hint"))}</small>',
                                  mb_div('an-scroll', f'<svg class="an-map" viewBox="0 0 1062 164" role="img" aria-label="{h(it("by_hour", name=chosen["label"]))}">{bars}</svg>') if sum(chosen['sent']) else mb_div('mb-box', h(it('cause_quiet'))),
                                  mb_table([it('c_' + k) for k in ('pair', 'both', 'one', 'lost', 'cause')], rows, '')))


def in_page(view, servers, nav):
    try: body = in_sites(view, servers) if view.view == 'exchange' else in_worse(view, servers) if view.view == 'worse' else in_mass(view, servers)
    except RuntimeError as exc: return error_page(view.req, tr(view.lang, 'error'), exc, back='/monitor?view=incidents')
    return body if isinstance(body, Response) else page(view.title(), f'<div id="mb-root"><div class="cp">{nav}{body}</div></div>', view.req)
