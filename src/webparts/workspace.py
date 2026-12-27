# 1.26: the pages of a client and of the settings as rows: a name, what is set now and a button that opens the form
# under it. The forms and what they send are the same as before.

def attr(name, value):
    return f' {name}="{h(value)}"' if value else ''


def set_row(t, label, value, body, key='', cp='', button='row_edit', opened=False):
    """One row. key: words by which an address opens it (?tab=limits, ?open=routes); cp: the sections it belongs to."""
    return (f'<details class="set-row"{attr("data-row", key)}{attr("data-cp", cp)}{" open" if opened else ""}>'
            f'<summary><span>{h(label)}</span><b>{h(value)}</b><i class="set-more">{h(t(button))}</i><i class="set-less">{h(t("row_close"))}</i></summary>'
            f'<div class="set-body">{body}</div></details>')


def set_link(label, value, url='', action='', extra=''):
    """A row that leads to another page or only tells something."""
    inner = f'<span>{h(label)}</span><b{extra}>{h(value)}</b>' + (f'<i>{h(action)}</i>' if url else '')
    return f'<a class="set-row" href="{h(url)}">{inner}</a>' if url else f'<div class="set-row">{inner}</div>'


# The former sections that are rows of another one now: section, the row to open.
CLIENT_ROWS = {'advanced': ('config', 'advanced'), 'routing': ('network', 'routing'), 'limits': ('profile', 'limits'), 'devices': ('profile', 'devices'),
               'actions': ('overview', '')}


def client_sections(request, name, t):
    """Each entry is a section with a default destination and optional local pages."""
    base = scoped_client(request, name)
    diag = base + '/diagnostics'
    admin = is_admin(request)
    def local(key):
        return base + '?tab=' + key
    def view(key):
        url = diag + '?view=' + key
        if key in ('monitor','outages') and request.query_params.get('view') in ('monitor','outages'):
            for param in ('period','target'):
                value = request.query_params.get(param)
                if value:
                    url += '&'+param+'='+quote(value,safe='')
        return url
    return [
        ('cp_link', [('overview', 'cp_link', base)]),
        ('client_details', [('config','share_conf_tab',local('config')), ('vpn','share_link_tab',local('vpn'))] if admin else []),
        ('cp_tab_net', [('network','cp_net',local('network'))] if admin else []),
        ('cp_tab_limits', [('profile','cp_profile',local('profile'))] if admin else []),
        ('cp_tab_give', [('issue','cp_issue',local('issue'))] if admin else []),
        ('nav_monitoring', [('monitor','mon_up',view('monitor')), ('outages','cp_outages',view('outages')),
                            ('settings','cp_settings',local('settings'))] if admin else []),
        ('map_diag', [('summary','cp_summary',diag)] + ([
            ('quality','quality_title',view('quality')), ('mtu','mtu_check',view('mtu')),
            ('udp','mon_udp',view('udp')), ('path','cp_between',view('path'))] if admin else [])),
        ('cp_history', [('traffic','traffic',local('traffic')), ('sessions','cp_sessions',local('sessions'))] +
         ([('connections','cp_events',view('connections')), ('history','cp_measures',view('history'))] if admin else []))
    ]


def client_actions(request, name, peer, t):
    """What is done with the client as a whole, in one menu."""
    if not is_admin(request): return '', ''
    name_url = quote(name, safe='')
    identity = hashlib.sha256((peer.get('client_public_key') or peer.get('public_key') or '').encode()).hexdigest()
    toggle = 'disable' if peer.get('enabled') else 'enable'
    move = move_block(request, name, t)
    menu = (f'<details class="row-menu cp-actions" data-cp-actions><summary class="btn btn-secondary">{h(t("cp_actions"))}</summary><div class="row-menu-list">'
            f'<button type="button" data-modal-open="rename-client-modal" data-name="{h(name)}" data-ip="{h(peer.get("ip",""))}" data-identity="{identity}">{icon("pencil",16)}{h(t("rename_peer"))}</button>'
            f'<form method="post" action="/client/{name_url}/{toggle}">{csrf(request)}<button type="submit">{icon("pause" if toggle == "disable" else "play",16)}{h(t(toggle))}</button></form>'
            f'<form method="post" action="/client/{name_url}/rekey" data-confirm="{h(t("rekey_hint"))} {h(t("rekey_confirm"))}">{csrf(request)}<button type="submit">{icon("key",16)}{h(t("rekey_title"))}</button></form>'
            + (f'<button type="button" data-modal-open="move-client-modal">{icon("route",16)}{h(t("move_title"))}</button>' if move else '')
            + f'<form method="post" action="/client/{name_url}/delete" data-confirm="{h(t("confirm_delete"))}">{csrf(request)}<button type="submit" class="is-danger">{icon("trash",16)}{h(t("delete"))}</button></form></div></details>')
    dialogs = rename_dialog(request, selected_server(request), t)
    if move:
        dialogs += (f'<dialog id="move-client-modal" class="awg-modal"><div class="modal-header"><h2>{icon("route",20)}{h(t("move_title"))}</h2>'
                    f'<button type="button" class="icon-btn modal-close" aria-label="{h(t("close_window"))}">{icon("x",20)}</button></div>'
                    f'<div class="modal-body">{move}</div></dialog>')
    return menu, dialogs


def client_shell(request, name, state, peer, t, active, body, notice=''):
    groups = client_sections(request, name, t)
    base = scoped_client(request, name)
    def item(key, label, url, keys=''):
        if key=='vpn' and not keys and peer.get('link_unavailable'):
            return f'<button type="button" disabled aria-disabled="true" title="{h(t("link_unavailable"))}">{h(t(label))}</button>'
        current = ' aria-current="page"' if key == active or active in keys.split() else ''
        return f'<a href="{h(url)}" data-cp-link="{key}"{attr("data-cp-keys", keys)}{current}>{h(t(label))}</a>'
    main, bars = [], []
    for label, entries in groups:
        if not entries: continue
        keys = ' '.join(k for k,_,_ in entries)
        main.append(item(entries[0][0], label, entries[0][2], keys))
        if len(entries)>1:
            bars.append(f'<nav class="cp-tabs cp-sub" aria-label="{h(t(label))}" data-cp="{keys}">{"".join(item(*entry) for entry in entries)}</nav>')
    menu, dialogs = client_actions(request, name, peer, t)
    give = f'<a class="btn btn-primary" href="{h(base)}?tab=issue">{h(t("cp_tab_give"))}</a>' if menu else ''
    presence = map_presence(state,peer)
    mask = peer.get('address_mask','inherit')
    subnet = mask == 'subnet' or (mask == 'inherit' and state.get('client_subnet')=='on')
    bits = state.get('subnet','').partition('/')[2] if subnet else '32'
    server = selected_server(request)
    return f"""<div class="cp {tone(server)}" data-active="{active}" data-badge="{h(t('cp_badge'))}" data-dirty="{h(t('cp_dirty'))}"
      data-cancel="{h(t('cp_cancel'))}" data-save-error="{h(t('cp_save_fail'))}"
      data-unsaved="{h(t('cp_changed'))}">
      <div class="cp-line cp-head"><div>
        <div class="cp-row"><h2>{h(name)}</h2><span class="presence-state {'is-online' if presence=='online_now' else 'is-offline'}"><i></i>{h(t(presence))}</span></div>
        <p class="cp-where"><a href="{h(clients_url(request))}"><i></i>{h(server)}</a><span class="mono">{h(peer.get('ip',''))}/{h(bits or '32')}</span></p></div>
        <div class="cp-row">{menu}{give}</div></div>{notice}
      <nav class="cp-tabs cp-main" aria-label="{h(t('cp_sections'))}">{''.join(main)}</nav>
      <div class="client-detail">{''.join(bars)}{body}</div>{dialogs}</div>"""


def client_path(request, peer, state, t, delay, up, level='', tip=''):
    """The way of the client's traffic. The numbers are filled in by panel.js; it is drawn once across and once down."""
    name, server = peer['name'], selected_server(request)
    full = state.get('mode', 'full') == 'full'
    rule = (routing_rule(peer.get('routing')) or {}).get('mode')
    last = (t('path_net'), t('path_net_some' if rule else 'path_net_all')) if full else (t('path_vpn'), t('path_vpn_only'))
    points = [(name, peer.get('ip', '')), (server, t('path_your')), last]
    def fit(text, tall):
        # A long name gets smaller letters, so that it stays inside the picture; only a very long one is cut.
        most, big, room = (22, 22, 184) if tall else (30, 25, 286)
        text = text if len(text) <= most else text[:most - 1] + '…'
        return text, min(big, int(room / (max(1, len(text)) * .6)))
    def draw(tall):
        at = [(80, 60), (80, 245), (80, 430)] if tall else [(150, 130), (664, 130), (1178, 130)]
        (x0, y0), (x1, y1), (x2, y2) = at
        line = lambda a, b: f'M{b[0]} {b[1]}L{a[0]} {a[1]}'
        parts = [f'<g class="net-line{"" if up else " is-off"}{f" lat-{level}" if level and pair[0] == at[0] else ""}" data-path-line><path class="net-band" d="{line(*pair)}" stroke-width="{14 if tall else 18}"/><path class="net-run" d="{line(*pair)}" data-pace="0"/></g>'
                 for pair in ((at[0], at[1]), (at[1], at[2]))]
        for i, (x, y) in enumerate(at):
            r = (62 if i == 1 else 46) if tall else (84 if i == 1 else 62)
            parts.append(f'<circle class="path-node{" is-client" if not i and up else ""}" cx="{x}" cy="{y}" r="{r}"/>')
            tx, ty, anchor = (x + 86, y - 2, 'start') if tall else (x, y + r + 34, 'middle')
            word, size = fit(points[i][0], tall)
            parts.append(f'<text x="{tx}" y="{ty}" text-anchor="{anchor}" font-size="{size}" class="path-name">{h(word)}</text>'
                         f'<text x="{tx}" y="{ty + 25}" text-anchor="{anchor}" font-size="{16 if tall else 17}" class="net-soft">{h(points[i][1])}</text>')
        parts.append(f'<text x="{x1}" y="{y1 + 4}" text-anchor="middle" class="path-rate" font-size="{27 if tall else 36}" data-path-rate>—</text>'
                     f'<text x="{x1}" y="{y1 + (24 if tall else 30)}" text-anchor="middle" class="net-soft" font-size="{14 if tall else 16}" data-path-unit>{h(t("unit_kbit"))}</text>')
        note = delay or ('' if up else t('path_lost'))
        if note:
            nx, ny, anchor = (106, 152, 'start') if tall else ((x0 + x1) / 2 - 11, y0 - 30, 'middle')
            parts.append(f'<text x="{nx}" y="{ny}" text-anchor="{anchor}" class="path-name{f" lat-{level}" if level else ""}" font-size="{20 if tall else 30}">{f"<title>{h(tip)}</title>" if tip else ""}{h(note)}</text>')
        return f'<svg class="path-{"tall" if tall else "wide"}" viewBox="0 0 {"354 500" if tall else "1328 290"}" aria-hidden="true">{"".join(parts)}</svg>'
    return (f'<div class="net-tree net-path is-live" data-client-path="{h(name)}" data-url="/servers/{h(server)}/api/traffic?client={quote(name, safe="")}" '
            f'data-kbit="{h(t("unit_kbit"))}" data-mbit="{h(t("unit_mbit"))}" data-gbit="{h(t("unit_gbit"))}">{draw(False)}{draw(True)}'
            f'<p class="sr-only">{h(" → ".join(p[0] for p in points))}{h(f". {delay}. {tip}" if delay and tip else "")}</p></div>')


def client_overview(request, peer, state, t, lang):
    name = peer['name']
    base = scoped_client(request, name)
    admin = is_admin(request)
    stamp = (peer.get('stats') or {}).get('handshake')
    now = int(time.time())
    last = ago_text(lang,max(0,now-int(stamp))) if stamp else t('never')
    cfg = (peer.get('monitor') or {}) if admin else {}
    samples = (peer.get('monitor_state') or {}) if admin else {}
    checked = samples.get('at',0)
    up = map_presence(state, peer) == 'online_now'
    delay = level = tip = ''
    rows = [set_link(t('cp_handshake'), last)]
    def measured(label, ip, main=False):
        nonlocal delay, level, tip
        sample = samples.get(ip,{})
        status = sample.get('status','unknown')
        if not cfg or not peer.get('enabled'): status = 'off'
        elif not sample: status = 'pending'
        elif now-checked>cfg.get('interval',60)*2+30: status = 'stale'
        value = t('cp_ok' if status=='ok' else 'mon_'+status)
        if status in ('ok','poor','down'):
            if sample.get('avg') is not None:
                ms = quality_value('avg',sample.get('avg'),t,lang); value += ' · ' + ms
                if main and up: delay, level, tip = ms, lat_level('avg', sample, cfg), lat_tip('avg', sample, cfg, lang)
            if 'loss' in sample: value += f' · {t("mon_losses")} {sample["loss"]} %'
        url, action = (base + '/diagnostics?view=monitor', 'row_more') if cfg else (base + '?tab=settings', 'row_setup')
        mark = lat_worst(sample, cfg) if status in ('ok', 'poor') else ''
        words = ' · '.join(x for x in (lat_tip('avg', sample, cfg, lang), lat_tip('loss', sample, cfg, lang)) if x) if mark else ''
        rows.append(set_link(label, value, url if admin else '', t(action), f' class="{"lat lat-" + mark if mark else "link-" + h(status)}" title="{h(words)}"'))
    measured(t('cp_check'), peer['ip'], True)
    for device in mb_hosts(cfg): measured(f'{device["label"]} · {device["ip"]}', device['ip'])
    networks = ', '.join(x.strip() for x in (peer.get('routed_subnets') or '').split(',') if x.strip())
    rows.append(set_link(t('peer_routes_short'), networks or t('row_none'), base + '?tab=network' if admin else '', t('row_open')))
    limits = []
    if peer.get('expires_at'): limits.append(utc_when(peer['expires_at'])+' UTC')
    if peer.get('traffic_limit_bytes'): limits.append(human_size(peer.get('used_bytes',0))+' / '+human_size(peer['traffic_limit_bytes']))
    if peer.get('schedule'): limits.append(t('sched_title'))
    rows.append(set_link(t('access_on' if peer.get('enabled') else 'access_off'), ' · '.join(limits) or t('cp_unlimited'), base + '?tab=profile' if admin else '', t('row_open')))
    return f'<div data-cp="overview">{client_path(request, peer, state, t, delay, up, level, tip)}<div class="set-rows">{"".join(rows)}</div></div>'


def client_forms(request, name, obj, t, lang, opened, warning):
    """The rows of «Network», «Limits» and «Hand over», and those under the configuration."""
    name_url = quote(name, safe='')
    choices = ''.join(f'<button type="button" class="net-pick mono" data-ip="{h(ip)}">{h(ip)}{icon("plus",16)}</button>' for ip in obj.get('free_ips', []))
    ranges = []
    for ip in map(ipaddress.IPv4Address, obj.get('reserved_ips', [])):
        if ranges and int(ip) == int(ranges[-1][1]) + 1: ranges[-1][1] = ip
        else: ranges.append([ip, ip])
    reserved = ', '.join(str(a) if a == b else f'{a} – {b}' for a, b in ranges)
    row = lambda label, value, body, key, cp='', button='row_edit': set_row(t, label, value, body, key, cp, button, bool(set(key.split()) & opened))
    masks = {'subnet': 'mask_subnet', 'host': 'mask_host'}
    address = f'''<div class="cp-metrics"><label class="field" for="edit-client-ip"><span>{h(t('peer_address'))}</span>
          <input id="edit-client-ip" name="ip" type="text" inputmode="decimal" autocomplete="off" spellcheck="false" value="{h(obj.get('ip',''))}" aria-describedby="net-ip-note" required>
          <small id="net-ip-note" aria-live="polite">{h(t('peer_address_hint'))}</small></label>
          {mask_field(obj, t)}</div>
          <details class="cp-free admin-only"><summary>{h(t('net_free'))}</summary><p class="nm-sub">{h(t('net_pick' if choices else 'map_full'))}</p>
            <div class="net-choices">{choices}</div>
            <div class="net-pair"><span>{h(t('net_current'))}</span><b class="mono">{h(obj.get('ip',''))}</b></div>
            <div class="net-pair"><span>{h(t('map_reserved'))}</span><b class="mono">{h(reserved or '—')}</b></div></details>'''
    routes = f'''<label class="field" for="edit-routed-subnets"><span>{h(t('peer_routes'))}</span>
          <textarea id="edit-routed-subnets" name="routed_subnets" rows="4" maxlength="2048" aria-describedby="net-route-note" placeholder="192.168.50.0/24">{h(obj.get('routed_subnets',''))}</textarea>
          <small id="net-route-note" aria-live="polite">{h(t('net_format'))} {h(t('cp_via').format(name=name))}</small></label>'''
    packets = cps_block('detail', obj, obj.get('i_enabled'), lang, extra=warning).replace('<details class="cps-box"', '<details open class="cps-box is-plain"', 1)
    lines = [x for x in str(obj.get('extra_lines') or '').splitlines() if x.strip()]
    mask_text = f' · {t(masks[obj["address_mask"]])}' if obj.get('address_mask') in masks else ''
    network = f'''<div class="client-options" id="client-network" data-cp="network config vpn"><div id="net-edit">
        <form method="post" action="/client/{name_url}/network/preview" id="net-form" class="set-rows" data-failure="{h(t('net_failed'))}" data-wait="{h(t('net_wait'))}">
          {csrf(request)}<input type="hidden" name="revision" value="{h(obj.get('network_revision',''))}">
          {row(t('peer_address_short'), obj.get('ip','') + mask_text, address, 'client-network address', 'network')}
          {row(t('peer_routes_short'), obj.get('routed_subnets') or t('row_none'), routes, 'client-network routes', 'network')}
          {row(t('cps_short'), t('row_on' if obj.get('i_enabled') else 'row_off'), packets, 'advanced packets', 'config vpn')}
          {row(t('extra_title'), t('row_lines').format(n=len(lines)) if lines else t('row_none'), extra_lines_block('detail', obj.get('extra_lines', ''), t), 'advanced lines', 'config vpn')}
          <div class="set-foot"><p id="net-error" role="alert"></p>
          <button type="reset" class="btn btn-secondary">{h(t('map_reset'))}</button>
          <button type="submit" class="btn btn-primary" disabled>{h(t('net_check'))}</button><noscript>{h(t('net_js'))}</noscript></div>
        </form></div><div id="net-preview" tabindex="-1" hidden></div></div>'''
    routing = f'<div class="set-rows is-next" data-cp="network">{row(t("path_routing"), routing_summary(obj, t, lang) or t("path_net_all"), routing_card(request, name, obj, t, lang), "routing")}</div>'

    owners = owners_all()
    owner = next((o['name'] for o in owners if o['id'] == obj.get('owner_id')), '')
    save = f'<div class="set-save"><button class="btn btn-primary" type="submit">{h(t("watch_save"))}</button></div>'
    person = f'''<div class="fields-grid">{owner_select(owners, obj.get('owner_id') or '', 'policy-owner', lang)}
        {group_field(obj.get('group_name',''), 'policy', lang, known_groups([obj.get('group_name','')]))}
        {form_field('comment',obj.get('comment',''),t('comment'),required=False,field_id='policy-comment')}
        <p>Telegram ID · {h(obj.get('telegram_id') or '—')}</p></div>
      <label class="check-field"><input type="checkbox" name="owner_export" value="1"{' checked' if obj.get('owner_export') else ''}><span>{h(t('owner_export'))}</span></label>{save}'''
    who = ' · '.join(x for x in (owner or t('owner_none').strip('— '), obj.get('group_name') or t('group_none').lower(), obj.get('comment')) if x)
    quota, down, up = int(obj.get('traffic_limit_bytes') or 0), int(obj.get('speed_limit_mbit') or 0), int(obj.get('speed_up_mbit') or 0)
    used = human_size(obj.get('used_bytes',0))
    mbit = lambda n: f'{n} {t("unit_mbit")}' if n else t('row_free')
    monthly = (f'<label class="check-field"><input type="checkbox" name="quota_monthly" value="1"{" checked" if obj.get("quota_period") == "monthly" else ""}>'
               f'<span>{h(t("quota_monthly"))}</span></label>')
    speeds = (form_field('speed_limit_mbit', str(down), t('speed_down'), t('speed_down_hint'), required=False, field_id='policy-speed')
              + form_field('speed_up_mbit', str(up), t('speed_up'), t('speed_up_hint'), required=False, field_id='policy-speed-up'))
    shared = obj.get('shared') or {}
    guard = ('row_off' if obj.get('share_guard') == 'off' else 'row_trusted' if shared.get('trusted') else 'row_shared' if shared.get('at') else 'row_fine')
    limits = f'''<section class="client-policy" data-cp="profile">
      <form method="post" action="/client/{name_url}/policy" class="set-rows">{csrf(request)}<input type="hidden" name="part" value="profile">
        {row(t('owner_and_group'), who, person, 'owner')}</form>
      <form method="post" action="/client/{name_url}/policy" class="set-rows is-next">{csrf(request)}<input type="hidden" name="part" value="limits">
        {row(t('row_expires'), utc_when(obj['expires_at'], 'd') if obj.get('expires_at') else t('row_endless'), '<div class="fields-grid">' + expiry_field(obj.get('expires_at') or '', 'policy-expires', lang) + '</div>' + save, 'limits expires')}
        {row(t('traffic'), f'{used} / {human_size(quota)}' if quota else f'{used}, {t("row_nolimit")}', '<div class="fields-grid">' + form_field('quota_gib',gib_format(quota),t('quota'),required=False,field_id='policy-quota') + '</div>' + monthly + f'<p class="info-line">{h(t("policy_note"))}</p>' + save, 'quota')}
        {row(t('row_speed'), f'↓ {mbit(down)}, ↑ {mbit(up)}' if down or up else t('row_nolimit').capitalize(), f'<div class="fields-grid">{speeds}</div>' + save, 'speed')}
        {row(t('sched_title'), t('row_sched_on' if obj.get('schedule') else 'row_sched_off'), '<div class="cp-schedule">' + schedule_fields(obj.get('schedule') or '', t) + '</div>' + save, 'schedule')}
      </form><div class="set-rows is-next">{row(t('row_device'), t(guard), share_block(request, name, obj, t), 'devices', button='row_more')}</div>{dns_client_row(request, name, t, lang, opened)}</section>'''

    once, sub = obj.get('once') or {}, obj.get('subscription') or {}
    give = ('<div class="set-rows" data-cp="issue">'
            + row(t('invite_title'), t('row_until').format(when=utc_when(obj['invite_expires'])) if obj.get('invite_expires') else t('row_not_made'), invite_block(request, name, obj, t), 'invite', button='row_open')
            + row(t('once_title'), t('row_until').format(when=utc_when(once.get('expires', ''))) if once else t('row_not_made'), once_block(request, name, obj, t), 'once', button='row_open')
            + row(t('sub_title'), (t('row_sub_name').format(name=sub_name(sub.get('about'))) if sub.get('bound') and (sub.get('about') or {}).get('host') else t('row_sub_bound' if sub.get('bound') else 'row_on')) if sub.get('active') else t('row_off'), subscription_block(request, name, obj, t), 'subscription', button='row_open')
            + '</div>')
    return network + routing + limits + give


@app.get('/clients')
def every_client(request: Request):
    """The clients of every server in one table, with everything the page of a server does with them."""
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    servers = [s['interface'] for s in server_list() if SERVER_RE.fullmatch(s.get('interface', ''))]
    states, lost = [], []
    for server in servers:
        try: states.append({'interface': server, **ctl('list', {'interface': server})})
        except RuntimeError: lost.append(server)
    add = ''
    if is_admin(request) and states:
        if len(servers) == 1:
            add = (f'<div class="heading-actions"><button type="button" class="btn btn-secondary" data-modal-open="batch-client-modal">{icon("users",16)}{h(t("batch_title"))}</button>'
                   f'<button type="button" class="btn btn-primary" data-modal-open="add-client-modal">{icon("plus",16)}{h(t("add_client"))}</button></div>')
        else:
            menu = lambda label, sign, query, style: (f'<details class="row-menu cp-actions"><summary class="btn {style}">{icon(sign,16)}{h(t(label))}</summary><div class="row-menu-list">'
                + ''.join(f'<a href="/servers/{h(s)}/clients?{query}">{h(t("every_on").format(name=s))}</a>' for s in servers) + '</div></details>')
            add = '<div class="heading-actions">' + menu('batch_title', 'users', 'open=batch-client-modal', 'btn-secondary') + menu('add_client', 'plus', 'new_ip=', 'btn-primary') + '</div>'
    note = f'<p class="bulk-notice is-warn">{icon("alert",16)}<span>{h(t("every_lost").format(names=", ".join(lost)))}</span></p>' if lost else ''
    table = client_table(request, states, t, lang, True) if states else '' if lost else f'<p class="every-none">{h(t("no_clients"))}</p>'
    return page(t('clients'), people_tabs('clients', t) + note + table, request, heading_action=add)


def people_tabs(view, t):
    links = ''.join(f'<a class="server-tab{" active" if key == view else ""}" href="/{key}"{" aria-current=page" if key == view else ""}>{h(t(key))}</a>' for key in ('clients', 'groups', 'owners'))
    return f'<nav class="server-tabs" aria-label="{h(t("clients"))}">{links}</nav>'
