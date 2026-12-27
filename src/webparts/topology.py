# 1.18: one network map (a diagram and a real list) instead of two diagrams. The diagram is plain HTML in
# groups; panel.js draws the lines between the cards, so the page also reads well without it.
TM_FOLD = 30                       # from this many clients the groups start folded
TM_TONES = {'ok': 'ok', 'online': 'ok', 'poor': 'poor', 'lan': 'lan', 'down': 'down', 'work': 'work'}
TM_ORDER = ('down', 'lan', 'poor', 'unknown', 'work', 'ok', 'online', 'offline', 'off')
TM_TROUBLE = ('down', 'lan', 'poor')


def tm_refresh(tt, mark):
    """How often a map asks for fresh numbers; panel.js keeps the choice for both maps."""
    options = ''.join(f'<option value="{n}"{" selected" if n == 30 else ""}>{h(tt("off") if not n else tt("sec").format(n=n))}</option>' for n in (0, 15, 30, 60, 300))
    return f'<label>{h(tt("refresh"))}<select {mark}>{options}</select></label>'


def tm_t(request):
    return lambda key: tr(lang_of(request), 'tm_' + key).replace('{tz}', zone_mark())


def tm_ms(value):
    return '—' if value is None else f'{value:.0f} ms' if value >= 10 else f'{value:.1f} ms'


def tm_model(request, state, full=True):
    """Every client as the map needs it. A viewer gets what the client list shows; measurements are for administrators."""
    iface, now = state['interface'], time.time()
    watched, pairs, clashes, failed = {}, [], {}, False
    if is_admin(request):
        issues = []
        try:
            watched = {p['name']: p for p in nx_peers(request, iface)['clients']}
            if full:                                       # the map of all servers does without the pairs and the remarks
                pairs = [p for p in nx_read(iface, 'pairs')['pairs'] if not p.get('removed')]
                issues = nx_read(iface, 'issues')['items']
        except RuntimeError: failed = True               # the networks themselves are known without the measurements
        for issue in issues:
            if issue.get('net') and issue['kind'] in ('overlap', 'duplicate', 'pool'):
                clashes.setdefault((issue['name'], issue['net']), issue['kind'])
    grouped = any(c.get('group_name') for c in state['clients'])
    items = []
    for client in state['clients']:
        p = watched.get(client['name'], {})
        states = p.get('statuses') or {}
        status = {'paused': '', 'workstate': 'work'}.get(p.get('vpn', ''), p.get('vpn', ''))
        if not client.get('enabled', True): status = 'off'
        if status == 'ok' and p.get('worst') in ('down', 'poor'): status = 'lan'
        if not status: status = 'online' if map_presence(state, client) == 'online_now' else 'offline'
        sample, nets = p.get('sample') or {}, []
        for lan in map_lans(client):
            hosts = [dict(ip=host['ip'], label=host['label'], status={'paused': 'unknown', 'workstate': 'work'}.get(states.get(host['ip']), states.get(host['ip'], 'unknown')),
                          avg=(p['state'].get(host['ip']) or {}).get('avg'), sample=p['state'].get(host['ip']) or {}, cfg=p.get('cfg')) for host in p.get('hosts', []) if ipaddress.IPv4Address(host['ip']) in lan]
            bad = [x for x in hosts if x['status'] in ('down', 'poor')]
            nets.append(dict(net=str(lan), hosts=hosts, clash=clashes.get((client['name'], str(lan)), ''),
                             status='' if not hosts else 'down' if any(x['status'] == 'down' for x in bad) else 'poor' if bad else hosts[0]['status']))
        stats = client.get('stats') or {}
        handshake = int(p.get('handshake') or stats.get('handshake') or 0)
        items.append(dict(name=client['name'], ip=client['ip'], enabled=bool(client.get('enabled', True)), status=status, nets=nets,
                          group=(client.get('group_name') or '') if grouped else ('routers' if nets else 'devices'), avg=sample.get('avg'), loss=sample.get('loss'), sample=sample, cfg=p.get('cfg') or {},
                          handshake=handshake, age=int(now - handshake) if handshake else None, comment=client.get('comment', ''),
                          rx=int(stats.get('received') or 0), tx=int(stats.get('sent') or 0), path=f'/servers/{iface}/clients/{quote(client["name"], safe="")}'))
    items.sort(key=lambda x: ipaddress.IPv4Address(x['ip']))
    names = sorted({x['group'] for x in items if x['group']}, key=str.lower) if grouped else ['routers', 'devices']
    groups = [(g, [x for x in items if x['group'] == g]) for g in [*names, *([''] if grouped else [])]]
    return dict(items=items, groups=[(g, found) for g, found in groups if found], grouped=grouped, pairs=pairs, failed=failed)


def tm_group_name(name, model, tt):
    return name if model['grouped'] and name else tt('nogroup') if model['grouped'] else tt(name)


def tm_value(x, tt):
    if x['status'] in ('ok', 'poor') and x['avg'] is not None: return tm_ms(x['avg'])
    return tt('v_' + x['status'])


def tm_lat(x, lang, kind='avg'):
    """The ping or the losses of a client or a device in the colour of its bounds."""
    value = x.get(kind)
    return lat_mark(kind, x.get('sample') or {}, x.get('cfg'), lang, tm_ms(value) if kind == 'avg' else '—' if value is None else f'{value} %')


def tm_tint(x):
    """The class of what stands beside a name: the colour of the ping when the client answers, else of its state."""
    level = lat_level('avg', x['sample'], x['cfg']) if x['status'] in ('ok', 'poor') else ''
    return 'lat-' + level if level else 'tm-c-' + TM_TONES.get(x['status'], 'unknown')


def tm_dot(status, tt):
    return f'<span class="mb-dot mb-{TM_TONES.get(status, "unknown")}">{h(tt("s_" + status))}</span>'


def tm_line(label, value, tone='', ready=''):
    """ready: the value as HTML made elsewhere."""
    return f'<div class="tm-line"><span>{h(label)}</span><b{f" class={chr(34)}tm-c-{tone}{chr(34)}" if tone else ""}>{ready or h(value)}</b></div>'


def tm_pair_tone(pair):
    status = nx_pair_status(pair)
    return 'pair' if status == 'both' else 'poor' if status in ('one', 'quiet') else 'down' if status in ('blocked', 'halted') else 'unknown'


def tm_card(request, x, model, tt):
    """What the side panel says about a client."""
    lang, admin = lang_of(request), is_admin(request)
    body = (f'<h2>{h(x["name"])}</h2>' + tm_dot(x['status'], tt) + tm_line(tt('ip'), x['ip'])
            + (tm_line(tt('group'), x['group']) if model['grouped'] and x['group'] else ''))
    if admin: body += tm_line(tt('ping'), '', ready=tm_lat(x, lang)) + tm_line(tt('loss'), '', ready=tm_lat(x, lang, 'loss'))
    body += tm_line(tt('hs'), ago_text(lang, x['age']) if x['age'] is not None else '—')
    body += f'<div class="tm-line"><span>{h(tt("speed"))}</span><b data-tm-rate="{h(x["name"])}">—</b></div>'
    if x['nets']:
        body += f'<h3>{h(tt("nets"))}</h3>'
        for net in x['nets']:
            body += tm_line(net['net'], tt('clash') if net['clash'] else tt('nodevices') if admin and not net['hosts'] else '', 'down' if net['clash'] else '')
            for host in net['hosts']:
                good = host['status'] == 'ok'
                body += tm_line(f'{host["label"]} · {host["ip"]}', tt('s_' + host['status']), '' if good else TM_TONES.get(host['status'], ''), tm_lat(host, lang) if good else '')
    linked = [p for p in model['pairs'] if x['name'] in (p['a'], p['b'])]
    if linked:
        body += f'<h3>{h(tt("pairs"))}</h3>'
        for p in linked:
            other = p['b'] if p['a'] == x['name'] else p['a']
            text = tr(lang, 'nx_' + nx_pair_status(p)) if nx_pair_status(p) != 'both' else nx_flows(p['state']).replace(' / ', ' ⇄ ')
            body += (f'<a class="tm-line" href="{h(nx_pairs_url(request.path_params["interface"], p["id"]))}"><span>{h(other)}</span>'
                     f'<b class="tm-c-{tm_pair_tone(p)}">{h(text)}</b></a>')
    buttons = ''
    if admin:
        buttons = (f'<button type="button" class="btn btn-secondary btn-small" data-tm-from="{h(x["name"])}">{icon("route",15)}{h(tt("routefrom"))}</button>' if x['enabled'] else '')
        buttons += f'<a class="btn btn-secondary btn-small" href="{h(x["path"])}/diagnostics">{icon("activity",15)}{h(tt("diag"))}</a>'
    buttons += f'<a class="btn btn-primary btn-small" href="{h(x["path"])}">{icon("users",15)}{h(tt("open"))}</a>'
    return f'<div class="mb-stack">{body}<div class="nx-actions">{buttons}</div></div>'


def tm_bar(found):
    """The share of clients in order, with trouble and without data: an SVG, because the pages carry no inline styles."""
    good = sum(x['status'] in ('ok', 'online') for x in found)
    bad = sum(x['status'] in TM_TROUBLE for x in found)
    left, html = 0.0, ''
    for count, tone in ((good, 'ok'), (bad, 'poor'), (len(found) - good - bad, 'unknown')):
        if count:
            width = count * 100 / len(found)
            html += f'<rect class="tm-f-{tone}" x="{left:.1f}" y="0" width="{max(width - .8, .5):.1f}" height="4"/>'
            left += width
    return f'<svg class="tm-share" viewBox="0 0 100 4" preserveAspectRatio="none" aria-hidden="true">{html}</svg>', good, bad


def tm_board(request, state, model, tt):
    groups = ''
    for name, found in model['groups']:
        bar, good, bad = tm_bar(found)
        times = [x['avg'] for x in found if x['avg'] is not None]
        text = ' · '.join(filter(None, [str(len(found)), tm_ms(sum(times) / len(times)) if times else '']))
        tone = 'down' if any(x['status'] == 'down' for x in found) else 'poor' if bad else 'ok' if good else 'unknown'
        rows = ''
        for x in found:
            tone_x = TM_TONES.get(x['status'], 'unknown')
            nets = ''.join(
                f'<div class="tm-net" data-net="{h(n["net"])}" data-tone="{"down" if n["clash"] else TM_TONES.get(n["status"], "unknown")}"><span>{h(n["net"])}</span>'
                + (f'<small>{h(tt("clash"))}</small>' if n['clash'] else f'<small>{h(tt("notall"))}</small>' if n['status'] in ('down', 'poor') else '') + '</div>' for n in x['nets'])
            rows += (f'<div class="tm-row" data-name="{h(x["name"])}" data-ip="{h(x["ip"])}" data-net="{h(",".join(n["net"] for n in x["nets"]))}" data-state="{x["status"]}" '
                     f'data-tone="{tone_x}" data-rx="{x["rx"]}" data-tx="{x["tx"]}"><button type="button" class="tm-node" aria-pressed="false"><span class="tm-name"><i class="tm-b-{tone_x}"></i>{h(x["name"])}</span>'
                     f'<b class="{tm_tint(x)}">{h(tm_value(x, tt))}</b><small>{h(x["ip"])}</small></button><div class="tm-nets">{nets}</div></div>')
        groups += (f'<section class="tm-group" data-group="{h(name)}" data-tone="{tone}"><button type="button" class="tm-ghead" aria-expanded="true"><span><strong>{h(tm_group_name(name, model, tt))}</strong>'
                   f'<small>{h(text)}</small></span><span class="tm-gsum">{bar}<small>{h(tt("gsum").format(ok=good, bad=bad))}</small></span>{icon("chevron-right",16)}</button><div class="tm-rows">{rows}</div></section>')
    return (f'<div class="tm-board"><svg class="tm-lines" aria-hidden="true"></svg><a class="tm-server" href="/servers/{h(state["interface"])}/overview"><strong>{h(state["interface"])}</strong>'
            f'<small>{h(state.get("server_ip") or str(ipaddress.ip_network(state["subnet"])[1]))}</small><small>{h(tt("clients").format(n=len(model["items"])))}</small></a>'
            f'<div class="tm-groups">{groups or mb_div("mb-box", h(tt("none")))}</div></div>')


def tm_summary(state, model, tt):
    counts = {s: sum(x['status'] == s for x in model['items']) for s in TM_ORDER}
    lines = ''.join(tm_line(tt('s_' + s), str(n), TM_TONES.get(s, '')) for s, n in counts.items() if n)
    trouble = [x for x in model['items'] if x['status'] in TM_TROUBLE]
    names = ''.join(f'<button type="button" class="tm-line" data-tm-pick="{h(x["name"])}"><span>{h(x["name"])}</span>{tm_dot(x["status"], tt)}</button>' for x in trouble[:12])
    return (f'<div class="mb-stack"><h2>{h(state["interface"])}</h2>{lines}' + (f'<h3>{h(tt("attention"))}</h3>{names}' if names else '')
            + f'<small>{h(tt("pick"))}</small></div>')


def tm_find_names(model):
    """What the two route fields suggest: clients, their addresses, networks and devices."""
    found = []
    for x in model['items']:
        if not x['enabled']: continue
        found.append((x['name'], x['ip']))
        for n in x['nets']:
            found.append((n['net'], x['name']))
            found += [(host['ip'], f'{host["label"]} · {x["name"]}') for host in n['hosts']]
    return ''.join(f'<option value="{h(a)}">{h(b)}</option>' for a, b in found)


def tm_route(request, state, model, tt):
    nt, iface, q = nx_t(request), state['interface'], dict(request.query_params)
    if sum(x['enabled'] for x in model['items']) < 2: return nx_box(nt('two'))
    def shown(side): return q.get(side + 'ip') or q.get(side + 'net') or q.get(side) or ''
    ends = (f'<label class="field"><span>{h(tt("from"))}</span><input data-tm-end="a" list="tm-names" value="{h(shown("a"))}" autocomplete="off" maxlength="40" placeholder="{h(tt("endhint"))}"></label>'
            f'<label class="field"><span>{h(tt("to"))}</span><input data-tm-end="b" list="tm-names" value="{h(shown("b"))}" autocomplete="off" maxlength="40" placeholder="{h(tt("endhint"))}"></label>'
            f'<datalist id="tm-names">{tm_find_names(model)}</datalist><p class="tm-wrong" role="alert" data-text="{h(tt("notfound"))}" data-same="{h(tt("same"))}" data-both="{h(tt("bothends"))}" hidden></p>')
    options = nx_detail(nt('options'), nx_endpoints(nt, [c for c in state['clients']], q),
                        mb_field('direction', nt('direction'), 'both', [(k, nt(k)) for k in ('both', 'out', 'in')]),
                        mb_div('mb-cols', nx_num('seconds', nt('seconds'), 15, [15, 30, 60, 120]), nx_num('count', nt('count'), 10, [10, 20, 50])),
                        *(mb_check(k, nt(k), True) for k in ('routes', 'firewall', 'ping')), nx_box(nt('note')))
    buttons = nx_actions(f'<button type="button" class="btn btn-secondary btn-small" data-nx-savepair>{icon("activity",15)}{h(tt("watch"))}</button>',
                         f'<button type="submit" class="btn btn-primary btn-small">{icon("play",15)}{h(nt("check"))}</button>')
    return (f'<div class="cp-line"><h2>{h(tt("route"))}</h2><button type="button" class="icon-btn" data-tm-close aria-label="{h(tt("close"))}">{icon("x",17)}</button></div>'
            + nx_form(request, iface, 'route', ends + options + buttons) + nx_result(nt))


def tm_pairs(request, model):
    """The pairs that panel.js draws between two cards."""
    out = []
    for p in model['pairs']:
        status = nx_pair_status(p)
        text = nx_flows(p['state']).replace(' / ', ' ⇄ ') if status in ('both', 'one') else tr(lang_of(request), 'nx_' + status)
        out.append(dict(a=p['a'], b=p['b'], an=p.get('anet', ''), bn=p.get('bnet', ''), text=text, tone=tm_pair_tone(p), title=p['label'],
                        url=nx_pairs_url(request.path_params['interface'], p['id'])))
    return out


def tm_tools(request, state, model, tt, view):
    """The same filter above the diagram and the list."""
    groups = ''.join(f'<option value="{h("=" + g)}">{h(tm_group_name(g, model, tt))}</option>' for g, _ in model['groups'])
    find = request.query_params.get('ip') or ''
    more = ''
    if view == 'list':
        found = [s for s in TM_ORDER if any(x['status'] == s for x in model['items'])]
        more = (f'<select data-tm-state aria-label="{h(tt("state"))}"><option value="">{h(tt("anystate"))}</option>' + ''.join(f'<option value="{s}">{h(tt("s_" + s))}</option>' for s in found) + '</select>'
                + f'<label class="check-field"><input type="checkbox" data-tm-nets><span>{h(tt("onlynets"))}</span></label>')
        right = f'<a class="btn btn-secondary btn-small" href="?view=list&amp;csv=1">{icon("download",15)}CSV</a>'
    else:
        more = f'<label class="check-field"><input type="checkbox" data-tm-bad><span>{h(tt("onlybad"))}</span></label>'
        right = (f'<button type="button" class="btn btn-secondary btn-small" data-tm-fold data-open="{h(tt("unfold"))}" data-close="{h(tt("fold"))}">{h(tt("fold"))}</button>'
                 + (f'<button type="button" class="btn btn-secondary btn-small" data-tm-route>{icon("route",15)}{h(tt("find"))}</button>' if is_admin(request) else ''))
    if is_admin(request) and model['items']:
        right = f'<button type="button" class="btn btn-secondary btn-small" data-modal-open="mx-dialog">{icon("network",15)}{h(tr(lang_of(request), "mx_title"))}</button>' + right
    return (f'<div class="tm-tools"><input type="search" data-tm-search value="{h(find[:48])}" maxlength="48" placeholder="{h(tt("search"))}" aria-label="{h(tt("search"))}">'
            f'<select data-tm-group aria-label="{h(tt("group"))}"><option value="">{h(tt("allgroups"))}</option>{groups}</select>{more}<div class="tm-right">{right}</div></div>')


def tm_map(request, state, model, tt, route):
    keep = model['items']
    cards = ''.join(f'<template data-tm-card="{h(x["name"])}">{tm_card(request, x, model, tt)}</template>' for x in keep)
    picked = request.query_params.get('client', '')[:32]
    legend = ''.join(f'<span><i class="tm-b-{tone}"></i>{h(tt("l_" + tone))}</span>' for tone in ('ok', 'poor', 'down', 'unknown', *(['pair'] if model['pairs'] else [])))
    def tool(key, label): return f'<button type="button" class="icon-btn" data-tm-zoom="{key}" aria-label="{h(tt("z_" + key))}" title="{h(tt("z_" + key))}">{label}</button>'
    foot = (f'<div class="tm-foot"><div class="tm-legend">{legend}</div><div class="tm-right">{tm_refresh(tt, "data-tm-refresh")}'
            f'{tool("minus", "−")}<output data-tm-scale>100 %</output>{tool("plus", "+")}{tool("fit", icon("network",16))}'
            f'<button type="button" class="btn btn-secondary btn-small" data-tm-full>{h(tr(lang_of(request), "map_fullscreen"))}</button></div></div>')
    side = (f'<div data-tm-panel="info">{tm_summary(state, model, tt)}</div>' + (f'<div data-tm-panel="route" hidden>{tm_route(request, state, model, tt)}</div>' if is_admin(request) else ''))
    return (f'<section class="card mb-card tm {tone(state["interface"])}" id="tm" data-tm data-fold="{TM_FOLD}" data-picked="{h(picked)}" data-route="{int(route)}" data-pairs="{h(json.dumps(tm_pairs(request, model), ensure_ascii=False))}" '
            f'data-shown="{h(tt("shown"))}">{tm_tools(request, state, model, tt, "map")}<div class="tm-wrap"><div class="tm-pan">{tm_board(request, state, model, tt)}</div>'
            f'<aside class="tm-side" aria-live="polite">{side}</aside></div>{foot}<div data-tm-cards hidden>{cards}</div><template data-tm-summary>{tm_summary(state, model, tt)}</template></section>')


def tm_list(request, state, model, tt):
    lang, admin = lang_of(request), is_admin(request)
    items = sorted(model['items'], key=lambda x: (TM_ORDER.index(x['status']), ipaddress.IPv4Address(x['ip'])))
    if request.query_params.get('csv'):
        return mb_csv([tt(k) for k in ('client', 'ip', 'group', 'nets', 'state')] + [tt('ping') + ', ms', tt('loss') + ', %', tt('hs') + ' ' + zone_mark()],
                      ([x['name'], x['ip'], tm_group_name(x['group'], model, tt), ', '.join(n['net'] for n in x['nets']), tt('s_' + x['status']), '' if x['avg'] is None else x['avg'],
                        '' if x['loss'] is None else x['loss'], conf_time(x['handshake'], '%Y-%m-%d %H:%M:%S') if x['handshake'] else ''] for x in items))
    columns = [('client', 'text'), ('ip', 'num'), ('group', 'text'), ('nets', 'text'), ('state', 'num'), *([('ping', 'num'), ('loss', 'num')] if admin else []), ('hs', 'num')]
    head = ''.join(f'<th aria-sort="{"ascending" if k == "state" else "none"}"><button type="button" data-tm-sort="{i}" data-kind="{kind}">{h(tt(k))}</button></th>' for i, (k, kind) in enumerate(columns))
    rows = ''
    for x in items:
        cells = [(f'<a class="quiet-link" href="{h(x["path"])}">{h(x["name"])}</a>', x['name'].lower()), (f'<span class="mono">{h(x["ip"])}</span>', int(ipaddress.IPv4Address(x['ip']))),
                 (h(tm_group_name(x['group'], model, tt)), tm_group_name(x['group'], model, tt).lower()),
                 ('<br>'.join(h(n['net']) + (f' <small class="tm-c-down">{h(tt("clash"))}</small>' if n['clash'] else '') for n in x['nets']) or '—', ','.join(n['net'] for n in x['nets'])),
                 (tm_dot(x['status'], tt), TM_ORDER.index(x['status']))]
        if admin: cells += [(tm_lat(x, lang), -1 if x['avg'] is None else x['avg']), (tm_lat(x, lang, 'loss'), -1 if x['loss'] is None else x['loss'])]
        cells.append((h(ago_text(lang, x['age'])) if x['age'] is not None else '—', x['age'] if x['age'] is not None else 10**10))
        labels = [tt(k) for k, _ in columns]
        rows += (f'<tr class="tm-item" data-name="{h(x["name"])}" data-ip="{h(x["ip"])}" data-group="{h(x["group"])}" data-net="{h(",".join(n["net"] for n in x["nets"]))}" data-state="{x["status"]}">'
                 + ''.join(f'<td data-label="{h(label)}" data-key="{h(str(key))}">{html}</td>' for (html, key), label in zip(cells, labels))
                 + f'<td><a class="quiet-link" href="?view=map&amp;client={quote(x["name"], safe="")}">{h(tt("onmap"))}{icon("chevron-right",14)}</a></td></tr>')
    table = mb_div('mb-table', f'<table><thead><tr>{head}<th></th></tr></thead><tbody>{rows}</tbody></table>') if rows else mb_div('mb-box', h(tt('none')))
    return (f'<section class="card mb-card tm" id="tm" data-tm-table data-shown="{h(tt("shown"))}">{tm_tools(request, state, model, tt, "list")}{table}<small data-tm-count role="status"></small></section>')


def network_page(request, state, t):
    view = request.query_params.get('view', '')
    admin = is_admin(request)
    if view not in ('', 'map', 'list', *(('route', 'issues') if admin else ())): raise HTTPException(404)
    tt, iface = tm_t(request), state['interface']
    parts = ('map', 'list', *(['issues'] if admin else []))
    # On a phone the list opens first: a diagram that wide is hard to read there. The tabs still lead to it.
    if not request.query_params and 'Mobi' in request.headers.get('user-agent', ''): view = 'list'
    nav = nx_tabs([(k, tr(lang_of(request), 'nx_' + k), f'{nx_path(iface)}?view={k}') for k in parts], 'map' if view in ('', 'route') else view)
    if view == 'issues': return page(t('map_network'), nx_view(nav, nx_issues(request, iface, nx_t(request))), request)
    model = tm_model(request, state)
    body = tm_list(request, state, model, tt) if view == 'list' else tm_map(request, state, model, tt, view == 'route')
    if isinstance(body, Response): return body
    if admin and model['items']:
        name = request.query_params.get('client', '')
        first = name if any(x['name'] == name for x in model['items']) else model['items'][0]['name']
        body += path_dialog(request, f'/servers/{iface}/clients/{quote(first, safe="")}/diagnostics', state, first, '', t, on_map=True)
    return page(t('map_network'), nx_view(nav, nx_box(tt('failed')) if model['failed'] else '', body), request)
