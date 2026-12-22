# Server address allocation, configured peer routes and read-only peer diagnostics.
# Loaded in web.py's namespace alongside the other webparts.


def map_link(url, text, glyph='arrow', primary=False):
    kind = 'primary' if primary else 'secondary'
    return f'<a class="btn btn-{kind}" href="{h(url)}">{icon(glyph,16)}{h(text)}</a>'


def network_review(result, t, interface):
    """Render only validated deltas. Keep commands, packet contents and keys out of the review."""
    changes = []
    def delta(label, content):
        changes.append(f'<div class="net-delta"><span>{h(t(label))}</span><div class="nm-row">{content}</div></div>')
    changed_ip = result['old_ip'] != result['ip']
    if changed_ip:
        delta('net_ip', f'<code>{h(result["old_ip"])}</code>{icon("arrow",16)}<code class="net-good">{h(result["ip"])}</code>')
    if result.get('mask') != result.get('old_mask'):
        def mask_text(mode, prefix):
            label = t('mask_' + mode)
            return h(label if mode == 'host' else f'{label} (/{prefix})')
        delta('mask_label', mask_text(result['old_mask'], result['old_prefix']) + icon('arrow',16)
              + mask_text(result['mask'], result['prefix']))
    if result['routes_changed']:
        tags = ''.join(f'<code class="{kind}">{sign} {h(net)}</code>'
                       for key, sign, kind in [('removed','−','net-bad'), ('added','+','net-good')]
                       for net in result[key])
        delta('peer_routes_short', tags or h(t('net_order')))
    for key in ('packets', 'extra'):
        if result[key]:
            delta('cps_label' if key == 'packets' else 'extra_title', h(t('net_changed')))
    rows = []
    for peer in result['affected']:
        reason = ' · '.join(t('net_why_' + key) for key in peer['reasons'])
        rows.append(f'''<div class="nm-test">{icon("network",18)}<div><h3>{h(peer["name"])}</h3>
            <small>{h(reason)}</small></div><span class="mono">{h(peer["ip"])}</span></div>''')
    note = ''
    if result['routes_changed']:
        key = 'net_disabled' if not result['enabled'] else 'net_split' if result['mode'] == 'split' else 'net_full'
        note = f'<p class="net-info">{icon("info",16)}{h(t(key))}</p>'
    warning = 'net_disconnect' if changed_ip else 'net_reimport' if any(
        'allowed' not in peer['reasons'] for peer in result['affected']) else 'net_keep'
    apply = (f'<button type="button" class="btn btn-primary" id="net-apply">{icon("check",16)}{h(t("net_apply"))}</button>'
             if changes else '')
    return f'''<div class="net-layout"><section class="card nm-card nm-stack">
        <div class="nm-bar"><h2>{icon('eye')}{h(t('net_review'))}</h2>
        <span class="net-good">{icon("check",16)}{h(t("net_clear"))}</span></div>
        {''.join(changes) or h(t('net_unchanged'))}
        <div class="net-affected"><h2>{icon("file")}{h(t("net_affected"))}<span>{len(rows)}</span></h2>
        {''.join(rows) or f'<p class="nm-sub">{h(t("net_none"))}</p>'}</div>{note}</section>
        <aside class="card nm-card nm-stack"><h2>{icon("server")}{h(t("net_on").format(server=interface))}</h2>
        <p class="nm-sub">{h(t("net_pending"))}</p>
        <p class="net-info {'net-warn' if changed_ip else ''}">{icon('alert' if changed_ip else 'info',18)}{h(t(warning))}</p>
        {apply}<button type="button" id="net-back" class="btn btn-secondary">{h(t('net_back'))}</button></aside></div>'''


def map_presence(state, peer):
    if not peer.get('enabled'):
        return 'disabled'
    stamp = int(peer.get('stats', {}).get('handshake') or 0)
    if state['running'] and peer.get('live_peer', True) and stamp and 0 <= time.time() - stamp <= 180:
        return 'online_now'
    return 'offline_now'


def map_lans(peer):
    return [ipaddress.IPv4Network(raw.strip()) for raw in (peer.get('routed_subnets') or '').split(',') if raw.strip()]


def address_page(request, state, t):
    net = ipaddress.IPv4Network(state['subnet'])
    prefix = scoped_prefix(request)
    admin = is_admin(request)
    peers = {p['ip']: p for p in state['clients']}
    reserved = set(state.get('reserved_ips', []))
    server = state.get('server_ip') or str(net[1])
    service = {str(net[0]), server, str(net[-1])}
    types = {str(ip): 'service' if str(ip) in service else 'used' if str(ip) in peers
             else 'reserved' if str(ip) in reserved else 'free' for ip in net}
    free = next((ip for ip, kind in types.items() if kind == 'free'), '')
    selected = request.query_params.get('ip')
    if selected not in types:
        selected = next(iter(peers), free or server)
    listing = request.query_params.get('view') == 'list'
    def url(ip, as_list=listing):
        return f'{prefix}/addresses?ip={ip}&view={"list" if as_list else "grid"}#nm-selection'
    cells = []
    for ip, kind in types.items():
        name = peers.get(ip, {}).get('name', '')
        desc = name or (t('selected_server') if ip == server else t('map_' + kind))
        label = f'{ip} · {desc}'
        current = ' aria-current="true"' if ip == selected else ''
        content = (f'<span>{ip}</span><span>{h(desc)}</span>' if listing else ip.split('.')[-1])
        cells.append(f'<a href="{h(url(ip))}" class="nm-cell nm-{kind}" title="{h(label)}" aria-label="{h(label)}"{current}>{content}</a>')
    legend = ''.join(f'<span><i class="nm-{kind}"></i>{h(t("map_" + kind))} <b>{list(types.values()).count(kind)}</b></span>'
                     for kind in ('used', 'free', 'reserved', 'service'))
    view = ''.join(f'<a class="{"active" if listing == v else ""}" href="{h(url(selected,v))}">{h(t(label))}</a>'
                   for v, label in ((False,'map_grid'), (True,'map_list')))
    kind = types[selected]
    peer = peers.get(selected)
    note = ''
    tools = ''
    panel = ''
    if admin:
        tools = f'''<button class="btn btn-secondary" type="button" data-modal-open="nm-reserve">{icon('lock',16)}{h(t('map_reserve'))}</button>
          {map_link(prefix+'/clients?new_ip=',t('add_client'),'plus',True)}
          <dialog class="awg-modal" id="nm-reserve">
          <div class="modal-header"><h2>{h(t('map_reserve'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x')}</button></div>
          <div class="modal-body"><form method="post" class="add-client-form" action="{prefix}/addresses/reserve">{csrf(request)}
          <p>{h(t('map_rule'))}</p>
          <div class="fields-grid"><label class="field"><span>{h(t('map_start'))}</span>
          <input required name="start" maxlength="15" inputmode="decimal" value="{selected if kind in ('free','reserved') else free}"></label>
          <label class="field"><span>{h(t('map_end'))}</span><input name="end" inputmode="decimal" maxlength="15" placeholder="{h(t('map_single'))}"></label></div>
          <div class="nm-row"><button class="btn btn-primary" name="action" value="reserve">{h(t('map_hold'))}</button>
          <button class="btn btn-secondary" name="action" value="release">{h(t('map_release'))}</button></div></form></div></dialog>'''
        if kind == 'free':
            panel = map_link(prefix+'/clients?new_ip='+selected, t('add_client'), 'plus', True)
        if kind == 'reserved':
            panel = f'''<form method="post" action="{prefix}/addresses/reserve">{csrf(request)}
              <input type="hidden" name="start" value="{selected}">
              <button class="btn btn-secondary" name="action" value="release">{h(t('map_release'))}</button></form>'''
    if peer:
        link = scoped_client(request, peer['name'])
        lans = ''.join(f'<div class="nm-row mono">{icon("network",16)}{lan}</div>' for lan in map_lans(peer))
        status = map_presence(state, peer)
        panel = f'''<div><h3>{h(peer['name'])}</h3><span class="nm-sub">{h(peer.get('comment',''))}</span></div>
          <div class="nm-bar">{h(t('status'))}<b class="nm-{status}">{h(t(status))}</b></div>
          <h3>{h(t('peer_routes_short'))}</h3>{lans or '—'}
          {map_link(link,t('map_open'),'server',True)}
          {map_link(link+'#edit-client-ip',t('map_change'),'settings') if admin else ''}
          {map_link(link+'/diagnostics',t('map_diag'),'activity')}'''
    elif kind == 'service':
        note = t('selected_server') if selected == server else t('map_system')
    else:
        note = t('map_' + kind + '_note')
    nearby = map_link(url(free), t('map_next') + ' · ' + free) if free else h(t('map_full'))
    content = f'''<div class="nm-tools">{tools}</div><div class="nm-layout">
      <section class="card nm-card"><div class="nm-bar"><h2>{icon('network',20)} {net}</h2><div class="nm-view">{view}</div></div>
      <div class="nm-legend">{legend}</div><div class="nm-{'list' if listing else 'grid'}">{''.join(cells)}</div>
      <p class="nm-sub">{'' if listing else h(t('map_octet'))}</p></section>
      <aside class="nm-stack" id="nm-selection"><section class="card nm-card nm-stack">
      <div class="nm-bar"><h2 class="mono">{selected}</h2><span class="nm-badge nm-{kind}">{h(t('map_'+kind))}</span></div>
      {f'<p class="nm-sub">{h(note)}</p>' if note else ''}{panel}</section>{nearby}</aside></div>'''
    return page(t('map_addresses'), content, request)


@app.post('/servers/{interface}/addresses/reserve')
async def reserve_addresses(request: Request, interface: str):
    require_admin(request)
    data = await request.form()
    require_csrf(request, data.get('csrf', ''))
    try:
        result = control(request, 'reserve-ips', {key: str(data.get(key, '')).strip() for key in ('action','start','end')})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc, back=scoped_prefix(request) + '/addresses')
    audit_event('server_settings_changed', f'{interface} {result["action"]} {result["start"]}–{result["end"]}')
    return RedirectResponse(f'{scoped_prefix(request)}/addresses?ip={result["start"]}', status_code=303)


def network_page(request, state, t):
    prefix = scoped_prefix(request)
    target = request.query_params.get('ip', '').strip()[:48]
    if request.query_params.get('filter'):
        target = ''
    only = request.query_params.get('client', '')[:32]
    scope = 'all' if target else request.query_params.get('show', 'all')
    scopes = {'all': 'chip_all', 'online_now': 'chip_online', 'offline_now': 'chip_offline',
              'disabled': 'disabled', 'lan': 'peer_routes_short'}
    options = ''.join(f'<option value="{key}"{" selected" if key == scope else ""}>{h(t(label))}</option>'
                      for key, label in scopes.items())
    peers = sorted(state['clients'], key=lambda p: ipaddress.IPv4Address(p['ip']))
    host = state.get('server_ip') or str(ipaddress.IPv4Network(state['subnet'])[1])
    try:
        addr = ipaddress.IPv4Address(target) if target else None
    except ValueError:
        addr = None
    rows = []
    matches = []
    for peer in peers:
        status = map_presence(state, peer)
        lans = map_lans(peer)
        found = addr and (str(addr) == peer['ip'] or any(addr in lan for lan in lans))
        if found:
            matches.append(peer)
        if only and not target and only != peer['name']:
            continue
        if scope in scopes and scope != 'all' and not (scope == status or scope == 'lan' and lans):
            continue
        link = scoped_client(request, peer['name'])
        branches = ''.join(
            f'<a class="nm-lan mono{" nm-highlight" if addr and addr in lan else ""}" href="{prefix}/network?ip={lan.network_address}">'
            f'{icon("network",16)}{lan}</a>' for lan in lans)
        rows.append((not found, f'''<div class="nm-branch{" nm-match" if found else ""}">
          <div class="nm-node"><a href="{link}" class="nm-peer">{icon('network' if lans else 'users',21)}
          <span><strong>{h(peer['name'])}</strong><small class="mono">{h(peer['ip'])}</small></span></a>
          <div class="nm-bar"><small class="nm-{status}">● {h(t(status))}</small>
          <a class="quiet-link" href="{link}/diagnostics">{h(t('map_diag'))}</a></div></div>
          <div class="nm-lans">{branches}</div></div>'''))
    rows.sort(key=lambda pair: pair[0])
    result = ''
    if target:
        if not addr:
            result = h(t('map_invalid'))
        elif str(addr) == host:
            result = h(t('selected_server')) + ' · ' + h(state['interface'])
        elif not matches:
            result = h(t('map_none'))
        elif len(matches) > 1:
            result = h(t('map_overlap'))
        else:
            peer = matches[0]
            text = 'map_found' if state['running'] and peer['enabled'] else 'map_inactive'
            result = (f'<span><strong>{h(t(text))}</strong><small>{h(t("map_scope"))}</small></span>'
                      f'<span class="mono">{h(state["interface"])} → {h(peer["name"])} → {addr}</span>'
                      + map_link(scoped_client(request, peer['name']), t('map_open'), 'server'))
    elif only:
        result = h(only)
    if result:
        result = f'<div role="status" class="nm-bar nm-result">{result}<a class="quiet-link" href="{prefix}/network">{h(t("map_reset"))}</a></div>'
    body = ''.join(row for _, row in rows) or f'<div class="nm-branch"><p class="nm-sub">{h(t("no_matching_clients"))}</p></div>'
    matrix_button = (f'<button type="button" class="btn btn-secondary" data-modal-open="mx-dialog">'
                     f'{icon("network",16)}{h(t("mx_title"))}</button>' if is_admin(request) else '')
    content = f'''<section class="card nm-card nm-stack" id="nm-topology">
      <form class="nm-bar" method="get" action="{prefix}/network">
        <div class="nm-row"><input type="search" name="ip" aria-label="{h(t('map_destination'))}" placeholder="{h(t('map_destination'))}" value="{h(target)}" maxlength="48">
        <button class="btn btn-primary">{icon('search',16)}{h(t('map_find'))}</button></div>
        <div class="nm-row"><select name="show" aria-label="{h(t('status'))}">{options}</select>
        <button class="btn btn-secondary" name="filter" value="1">{icon('settings',15)}{h(t('map_filter'))}</button>
        {matrix_button}<button class="btn btn-secondary" type="button" data-nm-zoom data-exit="{h(t('close_window'))}" aria-pressed="false">{h(t('map_fullscreen'))}</button></div>
      </form>{result}
      <div class="nm-board"><div class="nm-head"><b>{h(t('selected_server'))}</b><b>{h(t('clients'))} · {len(rows)} / {len(peers)}</b>
      <b>{h(t('peer_routes_short'))}</b></div>
      <div class="nm-tree"><div class="nm-root"><a class="nm-node nm-peer" href="{prefix}/overview">{icon('server',22)}
      <span><strong>{h(state['interface'])}</strong><small class="mono">{h(host)}</small></span></a></div>
      <div class="nm-branches">{body}</div></div></div></section>'''
    if matrix_button:
        first = next((p['name'] for p in peers if p['name']==only), peers[0]['name'] if peers else '')
        path = prefix+'/clients/'+quote(first,safe='')+'/diagnostics'
        content += path_dialog(request,path,state,first,'',t,on_map=True)
    return page(t('map_network'), nx_network(request,state,content), request)


def peer_checks(state, peer, t, lang):
    stats = peer.get('stats') or {}
    stamp = int(stats.get('handshake') or 0)
    status = map_presence(state, peer)
    live = bool(peer.get('live_peer'))
    network = ipaddress.IPv4Network(state['subnet'])
    current = (network.network_address < ipaddress.IPv4Address(peer['ip']) < network.broadcast_address
               and peer['ip'] not in state.get('reserved_ips', []) and peer['ip'] != state.get('server_ip')
               and sum(p['ip'] == peer['ip'] for p in state['clients']) == 1)
    peers = [p for p in state['clients'] if p['name'] != peer['name'] and p['enabled']]
    lans = map_lans(peer)
    installed = state.get('interface_routes')
    others = [net for p in peers for net in map_lans(p)]
    route_rows = [(str(net), installed is not None and str(net) in installed
                   and not any(net.overlaps(other) for other in others)) for net in lans]
    count = sum(ok for _, ok in route_rows)
    traffic = (f'↓ {human_size(stats.get("received"))} · ↑ {human_size(stats.get("sent"))}'
               if live else t('map_no_stats'))
    stale = peer.get('config_stale')
    checks = [
        ('map_interface', f'{state["interface"]} · UDP {state["port"]}', bool(state['running']), 'map_fix_server'),
        ('map_unique', peer['ip'], current, 'map_fix_ip'),
        ('map_handshake', t(status) + ' · ' + (ago_text(lang, time.time()-stamp) if stamp else t('never')),
         status == 'online_now', 'map_fix_link' if peer['enabled'] else 'access_off'),
        ('map_traffic', traffic, (bool(stats.get('received') or stats.get('sent')) if live else None), 'map_fix_traffic'),
        ('map_routes', (f'{count} / {len(lans)}' if installed is not None else t('map_unknown')) if lans else t('map_empty'),
         count == len(lans) if lans else None, 'map_fix_routes'),
        ('map_config', t('config_stale') if stale else t('map_same' if peer.get('has_export') else 'map_unsent'),
         False if stale else True if peer.get('has_export') else None, 'map_fix_config')]
    return checks, route_rows


@app.post('/client/{name}/diagnostics/mtu')
@app.post('/servers/{interface}/clients/{name}/diagnostics/mtu')
def client_mtu_test(request: Request, name: str, csrf: str = Form(...), interface: str = '',
                    mode: str = Form('quick'), host: str = Form('')):
    require_admin(request)
    require_csrf(request, csrf)
    iface = selected_server(request)
    try:
        payload = {'interface': iface, 'name': name}
        if mode != 'quick' or host.strip():
            payload.update(mode=mode, host=host.strip())
        result = ctl('client-mtu', payload)
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'map_diag'), exc)
    # One short-lived result per signed session. No keys, endpoint or packet contents.
    request.session['mtu_test'] = dict(result, iface=iface, name=name, ts=time.time())
    if request.headers.get('accept')=='application/json':
        return JSONResponse({'status':result['status']},headers={'Cache-Control':'no-store'})
    return RedirectResponse(f'/servers/{iface}/clients/{quote(name, safe="")}/diagnostics#mtu', status_code=303)


@app.post('/client/{name}/diagnostics/mtu-trial')
@app.post('/servers/{interface}/clients/{name}/diagnostics/mtu-trial')
def client_mtu_trial(request: Request, name: str, csrf: str = Form(...), interface: str = '',
                     trial: str = Form(...), token: str = Form(''), confirmed: str = Form(''),
                     original: int = Form(0), ip: str = Form(''), peer_id: str = Form('')):
    require_admin(request)
    require_csrf(request, csrf)
    payload = dict(name=name, trial=trial)
    if trial == 'start' and confirmed == 'yes':
        payload.update(confirmed=True, original=original, ip=ip, peer_id=peer_id)
    elif trial in ('status', 'stop') and re.fullmatch('[a-f0-9]{32}', token):
        payload.update(id=token)
    else:
        raise HTTPException(400)
    try:
        result = control(request, 'client-mtu', payload)
    except RuntimeError:
        raise HTTPException(409) from None
    if trial == 'start' and result.get('id'):
        request.session.pop('mtu_test', None)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


def trial_dialog(request, name, test, t):
    if not test.get('launch') and not test.get('active'):
        return ''
    iface, size = selected_server(request), test['original']
    def label(key, **params):
        return h(t('trial_' + key).format(**params))
    path = scoped_client(request, name) + '/diagnostics/mtu-trial'
    return f'''<dialog id="trial-dialog" class="awg-modal" aria-labelledby="trial-title"
        data-path="{h(path)}" data-token="{h(test.get('active', ''))}" data-unknown="{label('unknown')}"
        data-busy="{h(t('mtu_tip_busy'))}" data-offline="{h(t('mtu_tip_offline'))}"
        data-of="{h(t('trial_of'))}" data-upto="{h(t('trial_upto'))}" data-testing="{h(t('trial_testing'))}">
        <div class="modal-header"><h2 id="trial-title">{icon('activity',20)}
        <span data-before>{label('title',size=size)}</span><span data-during hidden>{label('progress')}</span></h2>
        <button class="icon-btn modal-close" type="button" aria-label="{label('close')}">{icon('x')}</button></div>
        <div class="modal-body">
        <div class="trial-info">
        <div><span>{h(t('client'))}</span><b>{h(name)} · {h(test['ip'])}</b></div>
        <div data-before><span>{label('current',iface=iface)}</span><b class="mono">{size} → {label('bytes',size=1420)}</b></div>
        <div data-before><span>{label('return',size=size)}</span><b>{label('time')}</b></div>
        <div data-during hidden><span>{label('temporary',iface=iface)}</span><b class="mono">{label('bytes',size=1420)}</b></div>
        </div>
        <div data-before class="trial-view">
        <div class="ports-notice ports-warn">{icon('alert',19)}<div><strong>{label('warning',iface=iface)}</strong>
        {label('access')}</div></div><p>{label('timer',size=size)}</p>
        <label class="trial-confirm"><input type="checkbox" autocomplete="off" id="trial-confirm">
        <span>{label('confirm',name=name)}</span></label></div>
        <div data-during class="trial-view" hidden>
        <div class="trial-section">
        <div class="nm-bar"><b id="trial-size" aria-live="polite"></b><span class="update-state is-running">{label('running')}</span></div>
        <progress value="0" max="10" aria-label="{label('sent')}"></progress>
        <div class="trial-info"><div><span>{label('sent')}</span><b class="mono" id="trial-sent"></b></div>
        <div><span>{label('passed')}</span><b class="mono" id="trial-best"></b></div></div></div>
        <div class="trial-section"><div class="trial-timer ports-warn">{icon('clock',17)}
        {label('countdown',size=size)} <span class="mono" id="trial-clock"></span></div>
        <p class="trial-help">{label('timer',size=size)}</p></div></div>
        <p role="alert" class="ports-warn" hidden></p></div>
        <div class="modal-footer">{csrf(request)}
        <button type="button" data-before class="btn btn-secondary modal-close">{label('cancel')}</button>
        <button type="button" data-before class="btn btn-primary" id="trial-start" disabled
        data-ip="{h(test['ip'])}" data-original="{size}" data-peer="{test['peer_id']}">{label('start')}</button>
        <button type="button" data-during hidden class="btn btn-secondary" id="trial-stop">{label('stop',size=size)}</button>
        </div></dialog>'''


def trial_result(test, trial, state, peer, t, facts, advice):
    iface, size, status = state['interface'], trial['original'], trial['status']
    test.update(original=size, host='', mode='quick', advice=advice, ok=None)
    if status in ('starting', 'running'):
        test.update(active=trial['id'], ready=False, detail=' · '.join(facts + [t('trial_running')]))
        advice.append(t('trial_timer').format(size=size))
        return test
    restored = trial['restored'] and state.get('live_mtu') == size
    message = t('trial_restored' if restored else 'trial_failed').format(iface=iface, size=size)
    advice.append(t('trial_reset').format(name=peer['name']) + ' ' + message)
    test.update(count=10, ok=False, restore_message=message, failed=not restored,
                stamp=(page_time(trial['ts']).strftime('%Y-%m-%d %H:%M:%S')+' '+zone_mark(trial['ts'])))
    measured = sorted(zip(trial['samples'], trial['latency']), key=lambda pair: pair[0][0])
    test.update(samples=[s for s, _ in measured], latency=[ms for _, ms in measured])
    if status == 'complete' and restored and size == state['mtu'] and test['ready']:
        candidate = trial['candidate']
        test.update(ok=not advice[:-1], best=trial['best'], candidate=candidate)
        if trial['best'] == 1420:
            advice.append(t('trial_cap'))
        advice.append(t('trial_advice').format(size=candidate, iface=iface) if candidate > size else t('trial_keep'))
    elif status != 'restore_failed':
        facts.append(t('trial_'+status) if status != 'complete' else t('mtu_sync'))
    test['detail'] = ' · '.join(facts)
    return test


def trial_summary(test, t):
    if 'restore_message' not in test:
        return ''
    rows = ''.join(f'<div class="detail-row"><span>{h(t("trial_"+k))}</span>'
                   f'<b class="mono">{h(t("trial_bytes").format(size=test[k]))}</b></div>'
                   for k in ('best', 'candidate') if k in test)
    cls, glyph = ('ports-warn', 'alert') if test['failed'] else ('ports-ok', 'check')
    return f'<div class="mtu-end">{rows}<div class="{cls}">{icon(glyph,17)} <b>{h(test["restore_message"])}</b></div></div>'


def mtu_diagnostic(request, state, peer, t):
    live, configured = state.get('live_mtu'), state.get('mtu')
    mss = state.get('live_mss', 'unknown')
    expected = state.get('mss_clamp', 'off')
    facts = [
        t('mtu_values').format(iface=state['interface'], configured=configured or '—', live=live or '—'),
        t('mtu_mss').format(expected=t('mtu_'+expected), actual=t('mtu_'+mss)),
    ]
    mismatch = live and live != configured
    mss_warning = mss != 'unknown' and mss != expected
    test = request.session.get('mtu_test', {})
    lans = [str(net) for net in map_lans(peer)]
    peer_id = hashlib.sha256(peer.get('public_key', '').encode()).hexdigest()[:16]
    if not (test.get('iface') == state['interface'] and test.get('name') == peer['name']
            and test.get('ip') == peer['ip'] and test.get('peer_id') == peer_id
            and test.get('live') == live and test.get('configured') == configured
            and (test.get('target', peer['ip']) == peer['ip'] or test.get('route') in lans)
            and 0 <= time.time()-test.get('ts', 0) < 600):
        test = {}
    ready = bool(peer['enabled'] and live and live >= 576 and peer.get('live_peer'))
    if not ready:
        test = {}
    trial = state.get('mtu_trial', {})
    options = dict(launch=ready and live == configured and live < 1420, original=configured,
                   peer_id=peer_id, ip=peer['ip'], lans=lans, ready=ready, stamp='', samples=[])
    if trial and (trial['status'] in ('starting','running','restore_failed') or trial['ts'] >= test.get('ts', 0)):
        advice = [t('mtu_rules')] if mss_warning else []
        if trial.get('history_error'):
            advice.append(t('quality_save_error'))
        return trial_result(options, trial, state, peer, t, facts, advice)
    mode = test.get('mode', 'quick')
    target = test.get('target', peer['ip'])
    if test:
        facts.append(t('mtu_'+mode)+' · '+target)
    status = test.get('status', 'idle') if ready else 'offline'
    ok = True if status == 'pass' else None
    if mismatch or mss_warning or status in ('lower', 'loss', 'route', 'unstable'):
        ok = False
    advice = []
    if test.get('history_error'):
        advice.append(t('quality_save_error'))
    if mismatch:
        advice.append(t('mtu_sync'))
    if mss_warning:
        advice.append(t('mtu_rules'))
    if status != 'pass':
        advice.append(t('mtu_tip_'+status))
    if status == 'lower':
        facts.append(t('mtu_lower').format(size=test['candidate']))
    elif status == 'pass':
        facts.append(t('mtu_pass').format(size=test['candidate']))
        if test['candidate'] == live:
            advice.append(t('mtu_ceiling').format(size=live))
        elif mode == 'optimize':
            advice.append(t('mtu_cap').format(size=test['candidate']))
        else:
            advice.append(t('mtu_room').format(size=live))
    else:
        facts.append(t('mtu_'+status))
    samples = test.get('samples', []) if ready else []
    stamp = (page_time(test['ts']).strftime('%Y-%m-%d %H:%M:%S')+' '+zone_mark(test['ts'])) if test and ready else ''
    if stamp:
        facts.append(stamp+' · '+ago_text(lang_of(request),time.time()-test['ts']))
    return dict(options, detail=' · '.join(facts), ok=ok, advice=advice, ready=ready, stamp=stamp, samples=samples,
                latency=test.get('latency', []), mode=mode, lans=lans, ip=peer['ip'],
                host=target if target != peer['ip'] else '')


def mtu_action(request, name, test, t):
    if test.get('active') or (test.get('launch') and 'restore_message' in test and not test.get('failed')):
        key = 'trial_status' if test.get('active') else 'mtu_again'
        return f'<button type="button" class="btn btn-secondary btn-small" data-trial-open>{h(t(key))}</button>'
    if test.get('failed'):
        return f'<a class="quiet-link" href="{h(scoped_client(request,name))}/diagnostics#mtu">{h(t("trial_status"))}</a>'
    path = scoped_client(request, name) + '/diagnostics/mtu'
    text = t('mtu_again' if test['stamp'] else 'mtu_run')
    return f'''<form method="post" action="{h(path)}">{csrf(request)}
        <input type="hidden" name="mode" value="{h(test['mode'])}">
        <input type="hidden" name="host" value="{h(test['host'])}">
        <button type="submit" class="btn btn-primary" data-busy-text="{h(t('mtu_busy'))}">{h(text)}</button></form>'''


def mtu_options(request, name, test, t):
    path = scoped_client(request, name) + '/diagnostics/mtu'
    host = ''
    if test['lans']:
        host = f'''<label class="field">{h(t('mtu_host'))}
            <input name="host" type="text" inputmode="decimal" maxlength="15" autocomplete="off"
            placeholder="{h(t('mtu_client').format(ip=test['ip']))}" value="{h(test['host'])}"></label>
            <small>{h(t('mtu_scope'))} {h(', '.join(test['lans']))}</small>'''
    quick = ''
    if test['mode'] != 'quick' or 'restore_message' in test:
        quick = f'''<form method="post" action="{h(path)}">{csrf(request)}
            <button type="submit" class="quiet-link" data-busy-text="{h(t('mtu_busy'))}">{h(t('mtu_quick_client'))}</button></form>'''
    trial = ''
    if test['launch']:
        trial = f'''<div class="trial-launch-area"><button type="button" class="quiet-link ports-warn" id="trial-launch"
            data-trial-open>{icon('arrow-up',16)} {h(t('trial_launch').format(size=test['original']))} {icon('chevron-right',15)}</button>
            <small>{h(t('trial_impact').format(iface=selected_server(request)))}</small></div>'''
    return f'''<details class="mtu-options"><summary>{h(t('mtu_options'))}</summary>
        <form method="post" action="{h(path)}" class="nm-stack">{csrf(request)}
        {host}<small>{h(t('mtu_help'))}</small>
        <div class="nm-row">
        <button type="submit" class="btn btn-secondary btn-small" name="mode" value="extended">{h(t('mtu_extended'))}</button>
        <button type="submit" class="btn btn-secondary btn-small" name="mode" value="optimize">{h(t('mtu_optimize'))}</button>
        </div><small role="status" hidden>{h(t('mtu_busy'))}</small></form>{quick}{trial}</details>'''


def mtu_table_rows(test):
    total = test.get('count', 3)
    for i, (size, count) in enumerate(test['samples']):
        avg = test['latency'][i] if i < len(test['latency']) else None
        yield [str(size), f'{count}/{total}', f'{(total-count)*100/total:.0f}%', f'{avg:.2f}' if avg is not None else '—']


def mtu_samples(test, t):
    if not test['stamp']:
        return ''
    stamp = h(test['stamp'])
    if not test['samples']:
        return f'<small>{stamp}</small>'
    headings = ''.join(f'<th scope="col">{h(t(key))}</th>' for key in MTU_COLUMNS)
    rows = ''.join('<tr>'+''.join(f'<td>{h(cell)}</td>' for cell in row)+'</tr>' for row in mtu_table_rows(test))
    opened = ' open' if test['mode'] != 'quick' or test.get('count') else ''
    return f'''<details class="mtu-results"{opened}><summary>{h(t('mtu_samples'))} · {stamp}</summary>
        <table aria-label="{h(t('mtu_samples'))}"><thead><tr>{headings}</tr></thead><tbody>{rows}</tbody></table></details>'''


MTU_COLUMNS = ('mtu_bytes', 'mtu_replies', 'mtu_losses', 'mtu_avg')


def suite_controls(request,path,t):
    return f'''<div data-cp="summary" class="cp-suite">
      <form method="post" id="cp-suite" action="{h(path)}" data-run="{h(t('cp_run'))}" data-go="{h(t('cp_again'))}"
        data-stop="{h(t('cp_stop'))}" data-wait="{h(t('cp_stop_wait'))}" data-queue="{h(t('cp_queue'))}"
        data-error="{h(t('mon_error'))}" data-count="{h(t('cp_done'))}" data-busy="{h(t('mon_busy'))}"
        data-done="{h(t('mon_done'))}" data-stopped="{h(t('mon_stopped'))}">
        {csrf(request)}
        <div class="cp-suite-progress" hidden role="status"><div class="cp-line"><b></b><small></small></div>
        <progress max="10" value="0"></progress></div>
        <div class="cp-line"><button class="btn btn-primary" type="submit">{icon('play',16)}{h(t('cp_full'))}</button>
          <small>{h(t('cp_all_hint'))}</small></div>
      </form></div>'''


@app.get('/client/{name}/diagnostics')
@app.get('/servers/{interface}/clients/{name}/diagnostics')
def peer_diagnostics(request: Request, name: str, interface: str = '', report: bool = False,
                     view: str = '', index: int = 0, source: str = '', destination: str = ''):
    require_auth(request)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try:
        state = control(request, 'client-check', diagnostic_request(request,name,view,index,source,destination))
    except RuntimeError as exc:
        return error_page(request, t('error'), exc)
    peer = next((p for p in state['clients'] if p['name'] == name), None)
    if not peer:
        raise HTTPException(404)
    checks, routes = peer_checks(state, peer, t, lang)
    path = f'/servers/{selected_server(request)}/clients/{quote(name,safe="")}/diagnostics'
    dialog = ''
    if view == 'path':
        dialog = path_dialog(request,path,state,source or name,destination,t)
    elif view in ('monitor','outages','connections','udp'):
        if view=='udp' and report:
            raise HTTPException(400)
        dialog = monitor_dialog(request,path,peer,state,view,t,lang,report)
        if report:
            return dialog
    elif view == 'history':
        dialog = history_dialog(path,peer,state['measurements'],index,t,lang,state.get('pinned'),request.query_params.get('kind',''))
    elif view == 'compare':
        dialog = compare_dialog(path,peer,state['measurements'],t,lang,report)
        if report:
            return dialog
    if dialog:
        return page(t('client')+' '+name, client_shell(request,name,state,peer,t,
                    'history' if view=='compare' else view,dialog),request)
    mtu = None
    if is_admin(request):
        try:
            status_report = control(request, 'port-status')
            _, detail, ok = udp_check(t, dict(status_report, interface=state['interface']))
        except RuntimeError:
            detail, ok = t('ports_unknown'), None
        checks.append(('port_check', detail, ok, 'port_fix'))
        mtu = mtu_diagnostic(request, state, peer, t)
        checks.append(('mtu_check', mtu['detail'], mtu['ok'], None))
        quality = quality_data(request,state,peer,t,lang)
        quality_text = quality[1]
        if quality[0]:
            quality_text += ' · '+t('quality_loss_last').format(loss=quality[0]['loss'])
        checks.append(('quality_title', quality_text, quality[2], 'cp_issue_hint'))
        udp_text,udp_ok = last_udp(request,state,peer,t,lang)
        checks.append(('mon_udp',udp_text,udp_ok,None))
    ts = (page_time(time.time()).strftime('%Y-%m-%d %H:%M:%S')+' '+zone_mark())
    title = f'{t("map_diag")} · {name}'
    notes = [fix for _, _, ok, fix in checks if ok is False and fix]
    warnings = sum(ok is False for _,_,ok,_ in checks)
    summary = t('cp_test_ok') if all(ok is True for _,_,ok,_ in checks) else t('map_summary').format(total=len(checks), count=warnings)
    def verdict(ok):
        return t('map_attention' if ok is False else 'map_ok' if ok else 'map_na')
    if report:
        # Only the displayed checks and LANs. No configuration, endpoints, keys or tokens.
        lines = [title, ts, summary] + [f'{t(key)} — {detail} ({verdict(ok)})' for key, detail, ok, _ in checks]
        if mtu and mtu['stamp']:
            lines.append(mtu['stamp'])
            for key in ('best', 'candidate'):
                if key in mtu:
                    lines.append(t('trial_'+key) + ' — ' + t('trial_bytes').format(size=mtu[key]))
            if mtu['samples']:
                lines.append(' — '.join(t(key) for key in MTU_COLUMNS))
                lines.extend(' — '.join(row) for row in mtu_table_rows(mtu))
        if mtu:
            lines.extend(mtu['advice'])
            if quality[0]:
                for key in (*QUALITY_KEYS, 'minimum', 'maximum'):
                    lines.append(t('quality_'+key)+' — '+quality_value(key,quality[0][key],t,lang))
                lines.extend(quality[3])
        lines.extend(f'{net} — {verdict(ok)}' for net, ok in routes)
        lines.extend(t(note) for note in notes)
        return Response('\n'.join(lines)+'\n', media_type='text/plain',
                        headers={'Content-Disposition': 'attachment; filename="awg31-diagnostics.txt"', 'Cache-Control': 'no-store'})
    def result_link(key, ok):
        if key == 'mtu_check' and (mtu['ready'] or mtu.get('active') or mtu.get('failed')):
            return mtu_action(request, name, mtu, t)
        if key == 'port_check' and not ok:
            return f'<a class="quiet-link ports-warn" href="{h(scoped_prefix(request))}/ports">{h(t("port_go"))} {icon("chevron-right",15)}</a>'
        return f'<b>{h(verdict(ok))}</b>'
    def render_check(key, detail, ok, _):
        if key == 'quality_title':
            return quality_row(request,peer,quality,path,t,lang)
        anchor = ' id="mtu"' if key == 'mtu_check' else ''
        extra = trial_summary(mtu, t) + mtu_samples(mtu, t) if key == 'mtu_check' else ''
        if key == 'map_routes' and mtu and len(state['clients']) > 1:
            extra = f'<a class="quiet-link q-route" href="{h(path)}?view=path#quality">{h(t("quality_path"))} {icon("chevron-right",14)}</a>'
        if key == 'mtu_check' and mtu['ready'] and not mtu.get('failed'):
            extra += mtu_options(request, name, mtu, t)
            extra += ''.join(f'<p class="cp-notice">{h(note)}</p>' for note in mtu['advice'])
        return (f'<div{anchor} class="nm-test {"nm-warn" if ok is False else "nm-pass" if ok else ""}">'
                   f'{icon("alert" if ok is False else "check" if ok else "info",20)}'
                   f'<div><h3>{h(t(key))}</h3><small>{h(detail)}</small>\n{extra}</div>{result_link(key, ok)}</div>')
    def section_check(check):
        key,detail,ok,_ = check
        tab = {'quality_title':'quality','mtu_check':'mtu','mon_udp':'udp'}.get(key)
        if not tab:
            return f'<div data-cp="summary" data-check="{key}">{render_check(*check)}</div>'
        full = '' if tab=='udp' else f'<div data-cp="{tab}">{render_check(*check)}</div>'
        tone = 'nm-warn' if ok is False else 'nm-pass' if ok else ''
        glyph = 'alert' if ok is False else 'check' if ok else 'info'
        return full+f'''<div data-cp="summary" data-check="{tab}"><div class="nm-test {tone}">{icon(glyph,20)}
          <div><h3>{h(t(key))}</h3><small>{h(detail)}</small></div>
          <a class="quiet-link" href="{h(path)}?view={tab}">{h(t('cp_link_report'))} {icon('chevron-right',14)}</a></div></div>'''
    order = {'quality_title':1,'mtu_check':2,'mon_udp':3}
    rows = ''.join(section_check(check) for check in sorted(checks,key=lambda row:order.get(row[0],0)))
    # The UDP row already links to Ports. Keep existing next steps when other checks fail.
    advice = ''.join(f'<p>{h(t(note))}</p>' for note in notes if len(notes) == 1 or note != 'port_fix')
    if mtu:
        advice += ''.join(f'<p>{h(note)}</p>' for note in mtu['advice'])
    advice = advice or f'<p>{h(t("map_clean"))}</p>'
    lans = ''.join(f'<div class="nm-bar mono">{net}{icon("check" if ok else "alert",17)}</div>' for net, ok in routes)
    link = scoped_client(request, name)
    root = '/servers/' + selected_server(request)
    suite = suite_controls(request,path,t) if mtu else map_link(link+'/diagnostics',t('map_repeat'),'restart',True)
    attention = ''
    if warnings:
        messages = ''.join(f'<small><b>{h(t(key))}</b> · {h(detail)}</small>'
                           for key,detail,ok,_ in checks if ok is False)
        shortcuts = ''
        if mtu and quality[2] is False:
            shortcuts = (f'<small>{h(t("cp_issue_hint"))}</small><div class="cp-line">'
                         f'<a class="quiet-link" href="{h(path)}?view=quality">{h(t("quality_title"))} ›</a>'
                         f'<a class="quiet-link" href="{h(path)}?view=monitor">{h(t("nav_monitoring"))} ›</a></div>')
        attention = f'<div class="cp-attention">{messages}{shortcuts}</div>'
    content = f'''<div class="nm-stack" id="cp-diagnostics">
      <section class="card nm-card"><div class="nm-bar" data-cp="summary"><h2>{icon('activity')} {h(t('map_diag'))}</h2><span id="cp-summary" data-warnings="{warnings}">{h(summary)}</span></div>
      <p class="nm-sub" data-cp="summary">{ts}</p>
      {nx_smart(request,state,peer) if is_admin(request) else ''}
      <div id="cp-attention" data-cp="summary">{attention}</div>
      {suite if mtu else ''}{rows}<div class="nm-row nm-actions">
      {'' if mtu else suite}
      {map_link(link+'/diagnostics?report=true',t('map_report'),'download')}</div></section>
      <section class="card nm-card nm-stack" id="cp-advice" data-cp="summary"><h2>{h(t('map_next_steps'))}</h2>{advice}
      <div class="cp-row">{map_link(link+('?tab=config' if is_admin(request) else ''),t('map_config_open' if is_admin(request) else 'map_open'),'file',True)}
      {map_link(root+'/network?client='+quote(name,safe=''),t('map_show'),'network')}
      {map_link(root+'/clients',t('map_back'),'chevron-left')}</div>
      <details><summary>{h(t('peer_routes_short'))}</summary>{lans or '—'}</details></section></div>'''
    if mtu:
        content += trial_dialog(request, name, mtu, t)
    return page(title,client_shell(request,name,state,peer,t,view or 'summary',content),request)


def matrix_dialog(request,prefix,t,peers):
    names = json.dumps([[peer['name'],peer['ip']] for peer in peers],ensure_ascii=False)
    legend = ''.join(f'<span><b class="link-{color}">{glyph}</b>{h(t("mx_"+key))}</span>'
                     for glyph,color,key in [('↔','ok','both'),('→','poor','one'),(icon('lock',15),'down','block'),('?','unknown','unknown')])
    return f'''<div class="link-stack" data-connection="matrix" hidden>
      <form id="mx-form" class="link-stack" action="{prefix}/network/matrix" method="post"
       data-peers="{h(names)}" data-empty="{h(t('cp_no_data'))}" data-previous="{h(t('cp_previous'))}" data-counts="{h(t('cp_counts'))}"
       data-wait="{h(t('path_watch'))}" data-fail="{h(t('mon_error'))}" data-prefix="{prefix}/clients/"
       data-axis="{h(t('mx_axis'))}" data-duration="{h(t('mx_time'))}">{csrf(request)}
      <div class="link-row"><b>{h(selected_server(request))} · {h(t('clients'))} <span id="mx-count"></span></b>
      <small role="status"></small></div><div id="mx-board" hidden></div>
      <div class="mx-legend">{legend}</div><div class="q-tip">{icon('info',17)}<div>{h(t('mx_note'))}</div></div></form>
      <div class="cp-line" id="mx-picked" hidden><b></b><button class="btn btn-secondary" type="button">{h(t('cp_selected'))}</button></div>
      <div class="cp-row">{diagnostic_buttons('mx-form',t('cp_refresh'),t)}</div></div>'''


@app.post('/servers/{interface}/network/matrix')
def matrix_request(request: Request,interface: str,csrf: str=Form(...)):
    require_admin(request)
    require_csrf(request,csrf)
    try:
        result = control(request,'monitor-now',dict(matrix=True))
    except RuntimeError:
        raise HTTPException(503) from None
    if result['status']!='ok':
        key = {'few':'mx_few','offline':'mx_offline','changed':'path_changed','busy':'mon_busy'}
        result = dict(error=tr(lang_of(request),key.get(result['status'],'mon_error')))
    else:
        result['stamp'] = link_stamp(result['at'],'%H:%M:%S')+(' '+zone_mark())
    return JSONResponse(result,headers={'Cache-Control':'no-store'})
