# 1.21: every server of this machine on one map, a route between their clients, and who reaches whom.
# The map is one SVG drawn here: the pages carry no inline styles, and it works without scripts.
WM_ROWS = 40                                   # clients shown in one unfolded group


def wm_t(request):
    lang = lang_of(request)
    return lambda key, **values: tr(lang, 'wm_' + key).format(**values) if values else tr(lang, 'wm_' + key)


def wm_tabs(request, view):
    wt = wm_t(request)
    return nx_tabs([(k, wt('tab_' + k), '/servers' + ('' if k == 'list' else '?view=' + k)) for k in ('list', 'map', *(['access'] if is_admin(request) else []))], view)


def wm_url(request, **changes):
    args = {k: v for k, v in dict(request.query_params, **changes).items() if v}
    return '/servers?' + urlencode(args)


def wm_load(request):
    """Every server with its clients; a server that does not answer stays on the map without them."""
    found = []
    for row in server_list():
        iface = row['interface']
        if not SERVER_RE.fullmatch(iface): continue
        one = dict(iface=iface, subnet=row['subnet'], port=row['port'], running=bool(row.get('running')), items=[], groups=[], grouped=False, failed=False, isolated=False)
        try:
            state = ctl('list', {'interface': iface})
            model = tm_model(request, dict(state, interface=iface), full=False)
            one.update(items=model['items'], groups=model['groups'], grouped=model['grouped'], isolated=state.get('client_to_client') == 'off',
                       uplink=state.get('uplink', ''), failed=model['failed'])
        except RuntimeError: one['failed'] = True
        for x in one['items']: x['iface'] = iface
        found.append(one)
    return found


def wm_clashes(servers):
    """Networks that two servers claim: the machine has one routing table, so only one of them gets the packets."""
    nets = [(ipaddress.ip_network(s['subnet'], strict=False), s['iface'], None) for s in servers]
    nets += [(ipaddress.ip_network(n['net']), s['iface'], x) for s in servers for x in s['items'] if x['enabled'] for n in x['nets']]
    return [(a, b) for i, a in enumerate(nets) for b in nets[i + 1:] if a[1] != b[1] and a[0].overlaps(b[0])][:50]


def wm_filter(request, servers):
    q, state, bad = request.query_params.get('q', '').strip().lower()[:48], request.query_params.get('state', ''), request.query_params.get('bad')
    if state and state not in TM_ORDER: raise HTTPException(400)
    if not (q or state or bad): return servers, False
    def fits(x):
        text = ' '.join([x['name'], x['ip'], x['group'], *(n['net'] for n in x['nets']), *(f'{v["ip"]} {v["label"]}' for n in x['nets'] for v in n['hosts'])]).lower()
        return (not q or q in text) and (not state or x['status'] == state) and (not bad or x['status'] in TM_TROUBLE)
    shown = []
    for s in servers:
        groups = [(g, [x for x in found if fits(x)]) for g, found in s['groups']]
        groups = [(g, found) for g, found in groups if found]
        if groups or q and (q in s['iface'] or q in s['subnet']): shown.append(dict(s, groups=groups or s['groups']))
    return shown, True


def wm_hue(iface): return tone(iface)           # the colour of a server; in wm_board "tone" is the state of a group


def wm_tone(found):
    return 'down' if any(x['status'] == 'down' for x in found) else 'poor' if any(x['status'] in TM_TROUBLE for x in found) else 'ok' if any(x['status'] in ('ok', 'online') for x in found) else 'unknown'


def wm_cut(text, size): return text if len(text) <= size else text[:size - 1] + '…'


def wm_host():
    """Processor and traffic of the machine over the last minutes, when there are samples."""
    try: point = next((p for p in reversed(ctl('host-history', {'window': '5m'}).get('points', [])) if p.get('rx') is not None or p.get('cpu') is not None), {})
    except RuntimeError: point = {}
    return point


def wm_board(request, servers, clashes, hot, stop, wt, tt):
    """hot: the parts a found route goes through, {(iface, group)}; empty without a route. stop: the part where it ends."""
    lang, lines, cards, places, y = lang_of(request), '', '', {}, 14
    opened, pick = request.query_params.get('open') == 'all', request.query_params.get('pick', '')
    marked = {(end[1], x['group']) for pair in clashes for end in pair for x in [end[2]] if x}
    on = {iface for iface, _ in hot}
    def text(x, line, value, css='', end=False): return f'<text x="{x}" y="{line}"{f" class={chr(34)}{css}{chr(34)}" if css else ""}{" text-anchor=" + chr(34) + "end" + chr(34) if end else ""}>{h(value)}</text>'
    for s in servers:
        top = y
        for name, found in s['groups']:
            rows = found[:WM_ROWS] if opened else []
            tall = 78 + (len(rows) * 24 + (24 if len(found) > len(rows) else 0) + 6 if opened else 0)
            nets = [n['net'] for x in found for n in x['nets']]
            clash, lit = (s['iface'], name) in marked, (s['iface'], name) in hot
            title, tone = tm_group_name(name, s, tt), wm_tone(found)
            times = [x['avg'] for x in found if x['avg'] is not None]
            good = sum(x['status'] in ('ok', 'online') for x in found)
            code = f'g:{s["iface"]}/{name}'
            css = 'is-on' if lit or pick == code else 'is-clash' if clash else ''
            foot = ', '.join(nets) if nets else wt('good', n=good, total=len(found))
            bar, left = '', 432.0
            for count, colour in ((good, 'ok'), (sum(x['status'] in TM_TROUBLE for x in found), 'poor'), (0, '')):
                if count:
                    width = 228 * count / len(found)
                    bar += f'<rect class="tm-f-{colour}" x="{left:.1f}" y="{y + 34}" width="{max(3, width - 2):.1f}" height="6" rx="2"/>'
                    left += width
            if left < 659: bar += f'<rect class="tm-f-unknown" x="{left:.1f}" y="{y + 34}" width="{660 - left:.1f}" height="6" rx="2"/>'
            cards += (f'<g class="{"is-dim" if hot and not lit else ""}"><a href="{h(wm_url(request, pick=code))}#wm" class="wm-card {css}"><rect x="418" y="{y}" width="256" height="{tall}" rx="13"/><title>{h(title)}{h(" · " + ", ".join(nets) if nets else "")}</title>'
                      + text(432, y + 23, wm_cut(title, 20), 'wm-name') + text(660, y + 23, f'{len(found)}' + (f' · {tm_ms(sum(times) / len(times))}' if times else ''), '', True) + bar
                      + text(432, y + 62, wm_cut(foot, 36), 'wm-bad' if clash else '') + '</a>')
            for i, x in enumerate(rows):
                line = y + 90 + i * 24
                cards += (f'<a href="{h(wm_url(request, pick="c:" + s["iface"] + "/" + x["name"]))}#wm" class="wm-row"><circle cx="437" cy="{line - 4}" r="4" class="wm-{TM_TONES.get(x["status"], "unknown")}"/>'
                          + text(449, line, wm_cut(x['name'], 19)) + text(660, line, tm_value(x, tt), tm_tint(x) if tm_tint(x).startswith('lat-') else '', True) + '</a>')
            if opened and len(found) > len(rows): cards += text(449, y + 90 + len(rows) * 24, wt('more', n=len(found) - len(rows)))
            cards += '</g>'
            places[s['iface'], name] = (y + 39, tone, lit)
            y += tall + 14
        height = 112 if s['running'] else 86
        y = max(y, top + height + 14)
        middle = top + (y - 14 - top - height) // 2 if s['groups'] and not opened else top
        code, lit = 's:' + s['iface'], s['iface'] in on
        status = 'stopped' if not s['running'] else 'nodata' if s['failed'] and not s['items'] else 'runs'
        cards += (f'<a href="{h(wm_url(request, pick=code))}#wm" class="wm-card wm-server {wm_hue(s["iface"])} {"is-on" if lit or pick == code else "is-off" if not s["running"] else ""} {"is-dim" if hot and not lit else ""}"><rect x="176" y="{middle}" width="190" height="{height}" rx="13"/>'
                  + text(190, middle + 25, s['iface'], 'wm-name') + f'<circle cx="{190 + len(s["iface"]) * 10 + 8}" cy="{middle + 20}" r="4" class="wm-{"ok" if status == "runs" else "unknown"}"/>' + text(352, middle + 25, wt(status), '', True)
                  + text(190, middle + 49, s['subnet']) + text(190, middle + 70, wt('clients', n=len(s['items'])))
                  + (text(190, middle + 93, wt('apart' if s['isolated'] else 'open'), 'wm-warn' if s['isolated'] else 'wm-info') if s['running'] else '') + '</a>')
        places[s['iface']] = (middle + height // 2, s['running'], lit)
        y += 12
    total = max(y, 160)
    def curve(x1, y1, x2, y2, css): return f'<path class="tm-l {css}" d="M{x1} {y1}C{(x1 + x2) // 2} {y1} {(x1 + x2) // 2} {y2} {x2} {y2}"/>'
    host = total // 2
    for s in servers:
        middle, running, lit = places[s['iface']]
        lines += curve(122, host, 176, middle, 'tm-l-on' if lit else ('tm-l-ok' if running else 'tm-l-unknown') + (' tm-l-dim' if hot else ''))
        for name, _ in s['groups']:
            at, tone, lit = places[s['iface'], name]
            lines += curve(366, middle, 418, at, 'tm-l-on' if lit else f'tm-l-{tone}' + (' tm-l-dim' if hot else ''))
            if (s['iface'], name) == stop:
                x, line = 392, (middle + at) // 2
                cards += f'<g class="wm-stop"><title>{h(wt("stop"))}</title><circle cx="{x}" cy="{line}" r="13"/><path d="M{x - 5} {line - 5}l10 10m0-10l-10 10"/></g>'
    drawn = set()
    for a, b in clashes:
        ends = [places.get((e[1], e[2]['group'])) if e[2] else None for e in (a, b)]
        if hot or not all(ends) or (ends[0][0], ends[1][0]) in drawn: continue
        drawn.add((ends[0][0], ends[1][0]))
        lines += f'<path class="tm-l wm-clash" d="M674 {ends[0][0]}C704 {ends[0][0]} 704 {ends[1][0]} 674 {ends[1][0]}"/>'
    now = wm_host()
    rows = [servers[0].get('uplink', '') if servers else '']
    if now.get('cpu') is not None: rows[0] = ' · '.join(filter(None, [rows[0], wt('cpu', n=f'{now["cpu"]:.0f}')]))
    if now.get('rx') is not None: rows += ['↓ ' + in_rate(now['rx'] * 8, lang), '↑ ' + in_rate(now['tx'] * 8, lang)]
    card = (f'<a href="/" class="wm-card {"is-on" if hot else ""}"><rect x="0" y="{host - 56}" width="122" height="112" rx="13"/>' + text(14, host - 31, wt('host'), 'wm-name')
            + ''.join(text(14, host - 7 + i * 22, v) for i, v in enumerate(rows)) + '</a>')
    return mb_div('wm-pan', f'<svg class="wm-map" viewBox="-4 -2 712 {total + 4}" role="img" aria-label="{h(wt("title"))}">{lines}{card}{cards}</svg>')


def wm_clash_text(a, b, wt):
    def who(end): return f'{end[2]["name"]} ({end[1]})' if end[2] else wt('own', name=end[1])
    small = a[0] if a[0].prefixlen >= b[0].prefixlen else b[0]
    return f'<div class="wm-note"><b class="tm-c-down">{h(str(small))}</b><span>{h(wt("clash", a=who(a), b=who(b)))}</span></div>'


def wm_buttons(*links): return mb_div('nx-actions', *(mb_link(url, title, f'btn btn-{"primary" if i == len(links) - 1 else "secondary"} btn-small', glyph) for i, (url, title, glyph) in enumerate(links)))


def wm_summary(request, servers, clashes, wt, tt):
    items = [x for s in servers for x in s['items']]
    lines = tm_line(wt('servers'), wt('running', n=sum(s['running'] for s in servers), total=len(servers))) + tm_line(wt('allclients'), str(len(items)))
    for status in TM_ORDER:
        count = sum(x['status'] == status for x in items)
        if count: lines += tm_line(tt('s_' + status), str(count), TM_TONES.get(status, ''))
    trouble = [x for x in items if x['status'] in TM_TROUBLE]
    names = ''.join(f'<a class="tm-line" href="{h(wm_url(request, pick="c:" + x["iface"] + "/" + x["name"]))}#wm"><span>{h(x["name"])} · {h(x["iface"])}</span>{tm_dot(x["status"], tt)}</a>' for x in trouble[:12])
    same = ''.join(wm_clash_text(a, b, wt) for a, b in clashes[:6])
    return (f'<h2>{h(wt("title"))}</h2>{lines}' + (f'<h3>{h(tt("attention"))}</h3>{names}' if names else '')
            + (f'<h3>{h(wt("same"))}</h3>{same}<small>{h(wt("samefix"))}</small>' if same else '') + f'<small>{h(wt("pick"))}</small>')


def wm_side(request, servers, clashes, wt, tt):
    """What the side panel says: about the picked server, group or client, or about everything."""
    kind, _, code = request.query_params.get('pick', '').partition(':')
    iface, _, name = code.partition('/')
    s = next((s for s in servers if s['iface'] == iface), None)
    if not s or kind not in ('s', 'g', 'c'): return wm_summary(request, servers, clashes, wt, tt)
    admin, back = is_admin(request), f'<a class="quiet-link" href="{h(wm_url(request, pick=""))}#wm">{icon("chevron-left", 14)}{h(wt("title"))}</a>'
    mine = ''.join(wm_clash_text(a, b, wt) for a, b in clashes if any(e[1] == iface and (kind == 's' or e[2] and (e[2]['name'] == name if kind == 'c' else e[2]['group'] == name)) for e in (a, b)))
    mine = f'<h3>{h(wt("same"))}</h3>{mine}' if mine else ''
    if kind == 's':
        body = (f'<h2>{h(iface)}</h2>' + tm_line(tt('state'), wt('runs' if s['running'] else 'stopped'), 'ok' if s['running'] else '') + tm_line(wt('subnet'), s['subnet']) + tm_line('UDP', str(s['port']))
                + tm_line(wt('allclients'), str(len(s['items']))) + tm_line(wt('between'), wt('no' if s['isolated'] else 'yes'), 'poor' if s['isolated'] else 'ok'))
        for g, found in s['groups']:
            body += f'<a class="tm-line" href="{h(wm_url(request, pick=f"g:{iface}/{g}"))}#wm"><span>{h(tm_group_name(g, s, tt))}</span><b class="tm-c-{wm_tone(found)}">{len(found)}</b></a>'
        links = [(f'/servers/{iface}/overview', wt('openserver'), 'server'), (f'/servers/{iface}/network?view=map', wt('openmap'), 'network')]
        if admin: links.insert(1, (f'/servers/{iface}/settings?part=access', wt('access'), 'settings'))
        return back + body + mine + wm_buttons(*links)
    if kind == 'g':
        found = next((found for g, found in s['groups'] if g == name), None)
        if found is None: return wm_summary(request, servers, clashes, wt, tt)
        rows = ''.join(f'<a class="tm-line" href="{h(wm_url(request, pick="c:" + iface + "/" + x["name"]))}#wm"><span>{h(x["name"])}</span>{tm_dot(x["status"], tt)}</a>'
                       for x in sorted(found, key=lambda x: TM_ORDER.index(x['status']))[:60])
        return back + f'<h2>{h(tm_group_name(name, s, tt))} · {h(iface)}</h2>{rows}{mine}' + wm_buttons((f'/servers/{iface}/network?view=map', wt('openmap'), 'network'))
    x = next((x for x in s['items'] if x['name'] == name), None)
    if x is None: return wm_summary(request, servers, clashes, wt, tt)
    body = f'<h2>{h(x["name"])}</h2>' + tm_dot(x['status'], tt) + tm_line(wt('server'), iface) + tm_line(tt('ip'), x['ip']) + (tm_line(tt('group'), x['group']) if s['grouped'] and x['group'] else '')
    if admin: body += tm_line(tt('ping'), '', ready=tm_lat(x, lang_of(request))) + tm_line(tt('loss'), '', ready=tm_lat(x, lang_of(request), 'loss'))
    body += tm_line(tt('hs'), ago_text(lang_of(request), x['age']) if x['age'] is not None else '—')
    if x['nets']: body += f'<h3>{h(tt("nets"))}</h3>' + ''.join(tm_line(n['net'], '') for n in x['nets'])
    links = [(x['path'], tt('open'), 'users')]
    if admin: links.insert(0, (f'/servers?view=map&route=1&from={quote(x["name"] + " · " + iface)}#wm', tt('routefrom'), 'route'))
    return back + body + mine + wm_buttons(*links)


def wm_ends(servers, text):
    """The client and the address that this text means: [(server, client, address)], the closest networks first."""
    text = text.strip()
    name, _, iface = (x.strip() for x in text.partition('·'))
    here = [(s, x) for s in servers for x in s['items'] if not iface or s['iface'] == iface]
    found = [(s, x, x['ip']) for s, x in here if x['name'].lower() == name.lower()]
    if found: return found
    try: net = ipaddress.IPv4Network(name, strict=False)
    except ValueError: return []
    found = [(s, x, x['ip']) for s, x in here if net.prefixlen == 32 and x['ip'] == str(net[0])]
    if found: return found
    inside = [(ipaddress.IPv4Network(n['net']), s, x) for s, x in here for n in x['nets']]
    inside = sorted(((n.prefixlen, s['iface'], s, x) for n, s, x in inside if net.subnet_of(n)), key=lambda v: (-v[0], v[1]))
    address = str(net[0] if net.num_addresses == 1 else net[1])
    return [(s, x, address) for size, _, s, x in inside if size == inside[0][0]]


def wm_check(a, b, wt):
    """Both ends asked in turn. [(tone, step, answer)], the text of the first obstacle and the end it is at, or None when nothing is in the way."""
    def ask(end, other, reply): return ctl('world', dict(interface=end[0]['iface'], action='path', name=end[1]['name'], source=end[2], target=other[2], out=other[0]['iface'], reply=reply))
    first, second = a[0]['iface'], b[0]['iface']
    if not a[0]['running'] or not b[0]['running']:
        off = first if not a[0]['running'] else second
        return [('down', wt('p_server', name=off), wt('stopped'))], (wt('x_server', name=off), wt('y_server')), a if off == first else b
    go, back = ask(a, b, False), ask(b, a, True)
    steps, trouble = [], []
    def step(end, good, label, yes='yes', no='no', why='', **values):
        steps.append(('ok' if good else 'unknown' if good is None else 'down', label, wt(yes if good else 'unclear' if good is None else no)))
        if good is False: trouble.append(((wt('x_' + why, **values), wt('y_' + why, **values)), end))
    def online(end, answer):
        good = answer['enabled'] and answer['age'] is not None and answer['age'] <= 180
        step(end, bool(good), f'{end[1]["name"]} · {end[0]["iface"]}', 'online', 'offline' if answer['enabled'] else 'off', 'offline' if answer['enabled'] else 'off', name=end[1]['name'])
    def passes(answer, out, into):
        verdict = answer['firewall']
        isolated = first if go['isolated'] and first != second else second if back['isolated'] else ''
        step(a if isolated == first and first != second else b, None if verdict == 'unknown' else verdict == 'accept' and answer['forward'] is not False, wt('p_firewall', a=out, b=into), 'allowed', 'denied', 'isolated' if isolated else 'firewall', name=isolated)
    online(a, go)
    step(a, go['allowed'], wt('p_config', name=a[1]['name'], ip=b[2]), 'yes', 'no', 'config', name=a[1]['name'], ip=b[2])
    step(b, go['route'] == second, wt('p_route', ip=b[2], name=second), 'yes', 'no', 'route' if go['route'] else 'noroute', ip=b[2], name=second, other=go['route'])
    passes(go, first, second)
    online(b, back)
    if b[2] != b[1]['ip']: step(b, back['owner'], wt('p_owner', ip=b[2], name=b[1]['name']), 'yes', 'no', 'owner', ip=b[2], name=b[1]['name'])
    step(b, back['allowed'], wt('p_config', name=b[1]['name'], ip=a[2]), 'yes', 'no', 'config', name=b[1]['name'], ip=a[2])
    passes(back, second, first)
    return steps, *(trouble[0] if trouble else (None, None))


def wm_route(request, servers, wt, tt):
    """The form and what was found: (html, parts of the map to light up, the part where the way ends)."""
    q, hot, result, stop = request.query_params, set(), '', None
    texts = [q.get('from', '')[:80], q.get('to', '')[:80]]
    options = ''
    for s in servers:
        for x in s['items']:
            if not x['enabled']: continue
            options += f'<option value="{h(x["name"] + " · " + s["iface"])}">{h(x["ip"])}</option>'
            options += ''.join(f'<option value="{h(n["net"] + " · " + s["iface"])}">{h(x["name"])}</option>' for n in x['nets'])
    form = (f'<form method="get" action="/servers" class="mb-stack">{mb_hidden(view="map", route=1)}'
            + ''.join(f'<label class="field"><span>{h(tt(k))}</span><input name="{k}" list="wm-names" value="{h(v)}" maxlength="80" autocomplete="off" placeholder="{h(tt("endhint"))}" required></label>' for k, v in zip(('from', 'to'), texts))
            + f'<datalist id="wm-names">{options}</datalist>' + mb_div('nx-actions', mb_submit(wt('check'), 'play')) + '</form>')
    if all(texts):
        ends = [wm_ends(servers, text) for text in texts]
        lost = next((text for text, found in zip(texts, ends) if not found), None)
        many = next((found for found in ends if len({(s['iface'], x['name']) for s, x, _ in found}) > 1), None)
        if lost is not None: result = in_verdict(wt('lost', q=lost), wt('losthint'), 'down')
        elif many:
            side = 'from' if many is ends[0] else 'to'
            result = in_verdict(wt('many'), '', 'poor') + ''.join(
                f'<a class="tm-line" href="{h(wm_url(request, **{side: x["name"] + " · " + s["iface"] if address == x["ip"] else address + " · " + s["iface"]}))}#wm"><span>{h(x["name"])}</span><b>{h(s["iface"])}</b></a>' for s, x, address in many)
        elif (ends[0][0][0]['iface'], ends[0][0][1]['name']) == (ends[1][0][0]['iface'], ends[1][0][1]['name']): result = in_verdict(tt('same'), '', 'poor')
        else:
            a, b = ends[0][0], ends[1][0]
            hot = {(s['iface'], x['group']) for s, x, _ in (a, b)}
            try:
                steps, trouble, end = wm_check(a, b, wt)
                stop = (end[0]['iface'], end[1]['group']) if end else None
                unsure = any(tone == 'unknown' for tone, _, _ in steps)
                if trouble: result = in_verdict(trouble[0], trouble[1], 'down')
                elif unsure: result = in_verdict(wt('unsure'), wt('unsurehint'), 'poor')
                else: result = in_verdict(wt('works'), wt('workshint'), 'ok')
                result += f'<h3>{h(wt("steps"))}</h3>' + ''.join(tm_line(f'{i}. {label}', answer, tone) for i, (tone, label, answer) in enumerate(steps, 1))
                if trouble: result += wm_buttons(*((f'/servers/{s["iface"]}/settings?part=access', wt('settings', name=s['iface']), 'settings') for s in {e[0]['iface']: e[0] for e in (a, b)}.values()))
            except RuntimeError as exc: result = in_verdict(wt('failed'), controller_message(lang_of(request), exc), 'down')
    head = f'<div class="cp-line"><h2>{h(tt("route"))}</h2><a class="icon-btn" href="/servers?view=map#wm" aria-label="{h(tt("close"))}">{icon("x", 17)}</a></div>'
    return head + form + result, hot, stop


def wm_map(request, servers, wt, tt):
    q, admin = request.query_params, is_admin(request)
    clashes = wm_clashes(servers) if admin else []
    routing = admin and bool(q.get('route'))
    side, hot, stop = wm_route(request, servers, wt, tt) if routing else (wm_side(request, servers, clashes, wt, tt), set(), None)
    shown, filtered = wm_filter(request, servers)
    statuses = [s for s in TM_ORDER if any(x['status'] == s for v in servers for x in v['items'])]
    unfolded = q.get('open') == 'all'
    form = (f'<form method="get" action="/servers" data-auto>{mb_hidden(view="map", open=q.get("open", ""))}<input type="search" name="q" value="{h(q.get("q", "")[:48])}" maxlength="48" placeholder="{h(tt("search"))}" aria-label="{h(tt("search"))}">'
            f'<select name="state" aria-label="{h(tt("state"))}"><option value="">{h(tt("anystate"))}</option>' + ''.join(f'<option value="{s}"{" selected" if s == q.get("state") else ""}>{h(tt("s_" + s))}</option>' for s in statuses)
            + f'</select><label class="check-field"><input type="checkbox" name="bad" value="1"{" checked" if q.get("bad") else ""}><span>{h(tt("onlybad"))}</span></label><button class="btn btn-secondary an-apply" type="submit">{h(wt("apply"))}</button></form>')
    right = mb_link(wm_url(request, open='' if unfolded else 'all'), tt('fold' if unfolded else 'unfold'), 'btn btn-secondary btn-small', 'layers')
    if admin: right += mb_link('/servers?view=map&route=1#wm', tt('find'), 'btn btn-secondary btn-small', 'route')
    tones = ['ok', 'poor', 'down', 'unknown']
    legend = mb_div('tm-legend', *(f'<span><i class="tm-b-{k}"></i>{h(tt("l_" + k))}</span>' for k in tones), f'<span class="tm-c-down">┅ {h(wt("same"))}</span>' if clashes else '')
    failed = [s['iface'] for s in servers if s['failed']]
    note = mb_div('cp-notice cp-error', h(wt('nodatafrom', names=', '.join(failed)))) if failed else ''
    board = wm_board(request, shown, clashes, hot, stop, wt, tt) if shown else mb_div('wm-pan mb-box', h(wt('nothing') if filtered else tt('none')))
    return f'<div data-wm-note>{note}</div>' + (f'<section class="card mb-card tm an" id="wm"><div class="an-bar">{form}{mb_div("nx-actions", right)}</div>'
                   f'<div class="tm-wrap">{board}<aside class="tm-side"><div class="mb-stack">{side}</div></aside></div>'
                   f'<div class="tm-foot">{legend}<div class="tm-right"><span class="wm-stale" role="status" data-wm-stale="{h(wt("stale"))}"></span>{"" if routing else tm_refresh(tt, "data-wm-refresh")}</div></div></section>')


def wm_access(request, servers, wt):
    """Who reaches whom: the settings against the rules that are on the machine now."""
    live, answers, failed = [s for s in servers if s['running']], {}, []
    for s in live:
        try: answers[s['iface']] = ctl('world', dict(interface=s['iface'], action='access', others=[dict(interface=o['iface'], subnet=o['subnet']) for o in live if o is not s]))
        except RuntimeError: failed.append(s['iface'])
    live, broken = [s for s in live if s['iface'] in answers], []
    def cell(tone, word, why=''): return f'<b class="tm-c-{tone}"><i class="tm-b-{tone}"></i>{h(wt(word)[:1].upper() + wt(word)[1:])}</b>' + (f'<small>{h(why)}</small>' if why else '')
    def own(iface, key, allowed, yes, no):
        state = answers[iface]['switches'].get(key, 'unknown')
        if state == 'unknown': return cell('unknown', 'unclear', wt('m_unread'))
        if state == 'differs':
            broken.append(iface)
            return cell('poor', 'yes' if not allowed else 'unclear', wt('m_differs' if not allowed else 'm_foreign'))
        return cell('ok', 'yes', yes) if allowed else cell('down', 'no', no)
    rows = []
    for s in live:
        me, now, line = s['iface'], answers[s['iface']], []
        for o in live:
            you, there = o['iface'], answers[o['iface']]
            if o is s:
                line.append(own(me, 'client_to_client', not now['isolated'], wt('m_among'), wt('m_apart')))
                continue
            verdict = {now['reach'].get(you, 'unknown'), there['answers'].get(me, 'unknown')}
            closed = [x for x, a in ((me, now), (you, there)) if a['isolated']]
            if now['mode'] != 'full' or there['mode'] != 'full': line.append(cell('down', 'no', wt('m_split', name=me if now['mode'] != 'full' else you)))
            elif 'drop' in verdict: line.append(cell('down', 'no', wt('m_isolated', name=closed[0]) if closed else wt('m_firewall')))
            elif 'unknown' in verdict: line.append(cell('unknown', 'unclear', wt('m_unread')))
            elif closed:
                broken.extend(closed)
                line.append(cell('poor', 'yes', wt('m_differs')))
            else: line.append(cell('ok', 'yes', wt('m_both')))
        full = now['mode'] == 'full'
        line.append(cell('ok', 'yes', wt('m_through')) if full else cell('unknown', 'past', wt('m_past')))
        line.append(own(me, 'host_access', now['host_access'] == 'on', wt('m_services'), wt('m_denied', name=me)))
        line.append(own(me, 'private_access', now['private_access'] == 'on', '', wt('m_denied', name=me)) if full else cell('unknown', 'past', wt('m_past')))
        rows.append([mb_link(f'/servers/{me}/overview', me, 'an-name') + f'<small>{h(wt("clients", n=len(s["items"])))}</small>', *line])
    head = [wt('fromto'), *(s['iface'] for s in live), wt('internet'), wt('services'), wt('private')]
    notes = ''.join(mb_div('in-verdict in-poor', f'<strong>{h(wt("rules", name=iface))}</strong><span>{h(wt("ruleshint"))}</span>', wm_buttons((f'/servers/{iface}/settings?part=access', wt('settings', name=iface), 'settings')))
                    for iface in sorted(set(broken)))
    stopped = [s['iface'] for s in servers if not s['running']]
    rest = ' '.join(filter(None, [wt('m_stopped', names=', '.join(stopped)) if stopped else '', wt('nodatafrom', names=', '.join(failed)) if failed else '']))
    return mb_card(mb_div('an in wm-access', f'<small>{h(wt("accesshint"))}</small>', mb_table(head, rows, wt('allstopped')), notes, f'<small>{h(rest)}</small>' if rest else ''))


def world_page(request):
    view, wt, tt = request.query_params.get('view'), wm_t(request), tm_t(request)
    if view not in ('map', 'access'): raise HTTPException(404)
    if view == 'access': require_admin(request)
    servers = wm_load(request)
    body = wm_access(request, servers, wt) if view == 'access' else wm_map(request, servers, wt, tt)
    return page(tr(lang_of(request), 'all_servers'), nx_view(wm_tabs(request, view), body), request)
