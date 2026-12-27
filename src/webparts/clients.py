# The client page, downloads and QR codes, bulk actions, invitations, CSV, recovery codes.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


def build_client_link(obj, name):
    # The controller supplies only the one requested peer's data after auth.
    # The link carries the configuration without the admin's awg-quick lines.
    return build_vpn_uri(obj.get('link_config') or obj['config'], name=name, server_ip=obj['server_ip'],
                         subnet=obj['subnet'], client_public_key=obj['client_public_key'])


def client_sections(request, name, t):
    """Each entry is a main section with a default destination and optional local pages."""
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
        ('nav_overview', 'server', [('overview', 'nav_overview', base)]),
        ('client_details', 'file', [('config','share_conf_tab',local('config')),
                                    ('vpn','share_link_tab',local('vpn')),
                                    ('advanced','cp_extras',local('advanced'))] if admin else []),
        ('cp_network', 'network', [('network','cp_net',local('network')),
                                  ('routing','cp_routing',local('routing'))] if admin else []),
        ('cp_access','lock',[(k,'cp_'+k,local(k)) for k in ('profile','limits','dns','issue','devices','actions')] if admin else []),
        ('nav_monitoring','activity',[('monitor','mon_up',view('monitor')),
                                      ('outages','cp_outages',view('outages')),
                                      ('settings','cp_settings',local('settings'))] if admin else []),
        ('map_diag','search',[('summary','cp_summary',diag)] + ([
            ('quality','quality_title',view('quality')), ('mtu','mtu_check',view('mtu')),
            ('udp','mon_udp',view('udp')), ('path','cp_between',view('path'))] if admin else [])),
        ('cp_history','clock',([('connections','cp_events',view('connections'))] if admin else []) +
         [('sessions','cp_sessions',local('sessions')),('traffic','traffic',local('traffic'))] +
         ([('history','cp_measures',view('history'))] if admin else []))
    ]


def client_shell(request, name, state, peer, t, active, body, notice=''):
    groups = client_sections(request, name, t)
    base = scoped_client(request, name)
    def item(key, label, url, glyph=''):
        if key=='vpn' and not glyph and peer.get('link_unavailable'):
            return f'<button type="button" disabled aria-disabled="true" title="{h(t("link_unavailable"))}">{h(t(label))}</button>'
        current = ' aria-current="page"' if key == active else ''
        return (f'<a href="{h(url)}" data-cp-link="{key}"{current}>'
                f'{icon(glyph,17) if glyph else ""}{h(t(label))}</a>')
    rail, options, bars = [], [], []
    for label, glyph, entries in groups:
        if not entries:
            continue
        keys = [k for k,_,_ in entries]
        selected = active in keys
        first, _, url = entries[0]
        rail.append(item(first, label, url, glyph))
        options.append(f'<option value="{h(url)}"{" selected" if selected else ""}>{h(t(label))}</option>')
        if len(entries)>1:
            links = ''.join(item(*entry) for entry in entries)
            bars.append(f'<nav class="cp-tabs" aria-label="{h(t(label))}" data-cp="{" ".join(keys)}">{links}</nav>')
    actions = ''
    if is_admin(request):
        actions = (f'<a class="btn btn-secondary" href="{h(base)}/download" download>{icon("download",16)}{h(t("download"))}</a>'
                   f'<a class="btn btn-primary" href="{h(base)}/diagnostics?view=path">{icon("route",16)}{h(t("cp_pair"))}</a>')
    presence = map_presence(state,peer)
    mask = peer.get('address_mask','inherit')
    subnet = mask == 'subnet' or (mask == 'inherit' and state.get('client_subnet')=='on')
    bits = state.get('subnet','').partition('/')[2] if subnet else '32'
    return f"""<div class="cp" data-active="{active}" data-badge="{h(t('cp_badge'))}" data-dirty="{h(t('cp_dirty'))}"
      data-cancel="{h(t('cp_cancel'))}" data-save-error="{h(t('cp_save_fail'))}"
      data-unsaved="{h(t('cp_changed'))}">
      <div class="cp-line cp-head"><div><a class="quiet-link" href="{h(clients_url(request))}">‹ {h(t('clients'))} / {h(selected_server(request))}</a>
        <div class="cp-row"><h2>{h(name)}</h2><span class="presence-state {'is-online' if presence=='online_now' else 'is-offline'}"><i></i>{h(t(presence))}</span></div>
        <span class="mono">{h(peer.get('ip',''))}/{h(bits or '32')}</span></div>
        <div class="cp-row">{actions}</div></div>{notice}
      <label class="cp-mobile card">{h(t('cp_sections'))}<select>{''.join(options)}</select></label>
      <div class="cp-grid"><nav class="card cp-rail" aria-label="{h(t('cp_sections'))}">
        <strong>{h(t('cp_sections'))}</strong>{''.join(rail)}</nav>
        <div class="client-detail">{''.join(bars)}{body}</div></div></div>"""


def client_overview(request, peer, t, lang):
    name = peer['name']
    base = scoped_client(request, name)
    def jump(url, key, label):
        return f'<a class="quiet-link" href="{h(base+url)}" data-cp-link="{key}">{h(t(label))} ›</a>' if is_admin(request) else ''
    stamp = (peer.get('stats') or {}).get('handshake')
    now = int(time.time())
    last = ago_text(lang,max(0,now-int(stamp))) if stamp else t('never')
    cfg = (peer.get('monitor') or {}) if is_admin(request) else {}
    samples = (peer.get('monitor_state') or {}) if is_admin(request) else {}
    checked = samples.get('at',0)
    def metric(kind,ip):
        sample = samples.get(ip,{})
        status = sample.get('status','unknown')
        if not cfg or not peer.get('enabled'):
            status = 'off'
        elif not sample:
            status = 'pending'
        elif now-checked>cfg.get('interval',60)*2+30:
            status = 'stale'
        visible = status in ('ok','poor','down')
        delay = quality_value('avg',sample.get('avg'),t,lang) if visible else '—'
        loss = str(sample['loss'])+' %' if visible and 'loss' in sample else '—'
        label = 'cp_ok' if status=='ok' else 'mon_'+status
        if visible: delay, loss = lat_mark('avg',sample,cfg,lang,delay), lat_mark('loss',sample,cfg,lang,loss)
        else: delay, loss = h(delay), h(loss)
        return f"""<div class="cp-metric"><div class="cp-line"><b>{kind} · {h(ip)}</b>
          <span class="link-{h(status)}">{h(t(label))}</span></div><strong>{delay}</strong>
          <small>{h(t('mon_losses'))} {loss}</small></div>"""
    metrics = metric('VPN',peer['ip'])
    for device in mb_hosts(cfg):
        metrics += metric(h(device['label']),device['ip'])
    interval = (f'{t("cp_interval")} {cfg.get("interval",60)//60} {t("mon_min")}' if cfg else t('mon_off'))
    if checked and cfg:
        interval += ' · '+t('cp_checked')+' '+ago_text(lang,max(0,now-checked))
    networks = ''.join(f'<span class="mono">{h(x.strip())}</span>' for x in (peer.get('routed_subnets') or '').split(',') if x.strip())
    limits = []
    if peer.get('expires_at'):
        limits.append(utc_when(peer['expires_at'])+' UTC')
    if peer.get('traffic_limit_bytes'):
        limits.append(human_size(peer.get('used_bytes',0))+' / '+human_size(peer['traffic_limit_bytes']))
    if peer.get('schedule'):
        limits.append(t('sched_title'))
    return f"""<div class="nm-stack" data-cp="overview">
      <section class="card nm-card nm-stack"><div class="cp-line"><h2>{icon('activity')}{h(t('cp_state'))}</h2>
      <small>{h(t('cp_handshake'))} · {h(last)}</small></div>
      <div class="cp-metrics">{metrics}</div><div class="cp-line"><small>{h(interval)}</small>
      {jump('/diagnostics?view=monitor','monitor','nav_monitoring') if cfg else jump('?tab=settings','settings','mon_settings')}</div></section>
      <section class="card nm-card nm-stack"><div class="cp-line"><h2>{icon('network')}{h(t('peer_routes_short'))}</h2>
      {jump('?tab=network','network','cp_network')}</div><div class="cp-row cp-nets">{networks or '—'}</div>
      <div class="cp-line cp-rule"><div><b>{h(t('access_on' if peer.get('enabled') else 'access_off'))}</b>
      <small>{h(' · '.join(limits) or t('cp_unlimited'))}</small></div>{jump('?tab=profile','profile','cp_access')}</div></section></div>"""


@app.get('/client/{name}')
@app.get('/servers/{interface}/clients/{name}')
def detail(request: Request, name: str, interface: str = ''):
    require_auth(request)
    lang = lang_of(request)
    try:
        obj = control(request,'download', {'name': name, 'edit_network': is_admin(request)})
    except RuntimeError as exc:
        return error_page(request, tr(lang, 'not_available'), exc, status_code=404)
    name_url = quote(name, safe='')
    t = lambda key: tr(lang,key)
    try:
        state = control(request,'list')
    except RuntimeError:
        state = {}
    live = next((p for p in state.get('clients',[]) if p['name']==name),{})
    peer = dict(live, **obj)
    peer['name'] = name
    peer.setdefault('ip','')
    state.setdefault('running',False)
    state.setdefault('subnet',obj.get('subnet',''))
    state['client_subnet'] = obj.get('client_subnet',state.get('client_subnet','off'))
    admin = is_admin(request)
    tab = request.query_params.get('tab','overview')
    local = {key for _,_,entries in client_sections(request,name,t) for key,_,url in entries if '/diagnostics' not in url}
    if tab not in local:
        tab = 'overview'
    long_cps_warning = f'''<p class="cps-warning">{'Длинная сигнатура I1 может превышать размер QR или MTU. В таком случае используйте .conf или AmneziaVPN Link как текст и проверьте UDP-фрагментацию.' if lang=='ru' else 'Long I1 signatures may exceed QR capacity or UDP MTU. Use the .conf or a text link, and check UDP fragmentation.'}</p>'''
    try:
        share_uri = build_client_link(obj, name)
    except (ValueError, KeyError, TypeError):
        share_uri = None
    config = obj['config']
    qr_conf = f'/client/{name_url}/qr?mode=conf'
    qr_vpn = f'/client/{name_url}/qr?mode=vpn'
    qr_conf_available = len(config.encode('utf-8')) <= 2400
    qr_vpn_available = bool(share_uri and len(share_uri.encode('utf-8')) <= 2400)
    peer['link_unavailable'] = not share_uri
    if tab=='vpn' and not share_uri:
        tab = 'config'
    # The tab is deliberately disabled rather than inventing a URI for old
    # controllers that do not return a client's public key.
    link_contents = (f'''<div class="cfgx-grid"><figure class="qr-frame">
          {f'<img alt="{h(t("share_link_tab"))} QR" loading="lazy" src="{qr_vpn}">' if qr_vpn_available else f'<p class="qr-too-large">{h(t("qr_overflow"))}</p>'}
          {f'<figcaption><a class="btn btn-secondary btn-small" href="{qr_vpn}&amp;download=1">{h(t("save_qr"))}</a></figcaption>' if qr_vpn_available else ''}
          </figure><div class="cfgx-text-col"><p class="info-line">{h(t('vpn_link_note'))}</p>
          <label class="sr-only" for="cfgx-vpn-text">{h(t('share_link_tab'))}</label>
          <details class="cfgx-config-details"><summary>{h(t('cp_show_link'))}</summary>
          <textarea id="cfgx-vpn-text" class="cfgx-text" readonly spellcheck="false">{h(share_uri)}</textarea></details>
          <div class="cfgx-actions"><button type="button" class="btn btn-secondary" data-copy-target="cfgx-vpn-text">{h(t('copy'))}</button>
          <a class="btn btn-primary" href="/client/{name_url}/vpn-link?download=1">{h(t('save_vpn'))}</a></div></div></div>'''
          if share_uri else f'<p role="status" class="info-line">{h(t("link_unavailable"))}</p>')
    qr_conf_display = (f'<img alt="{h(t("share_conf_tab"))} QR" loading="lazy" src="{qr_conf}">' if qr_conf_available
                       else f'<p class="qr-too-large">{h(t("qr_overflow"))}</p>')
    qr_conf_download = (f'<figcaption><a class="btn btn-secondary btn-small" href="{qr_conf}&amp;download=1">{h(t("save_qr"))}</a></figcaption>'
                       if qr_conf_available else '')
    contents = f'''<section class="card detail-card cfgx-dialog" data-cp="config vpn" aria-label="{h(t('share_config'))}">
        <div class="section-title"><h2>{icon('file',21)}{h(t('client_details'))}</h2></div>
        <div class="cfgx-security">{icon('lock',16)}{h(t('sensitive_data'))}</div>
        <section class="cfgx-tab-panel" id="cfgx-panel-conf" data-cp="config" aria-label="{h(t('share_conf_tab'))}">
          <div class="cfgx-grid"><figure class="qr-frame">
            {qr_conf_display}{qr_conf_download}</figure>
            <div class="cfgx-text-col"><p class="info-line">{h(t('conf_qr_note')) if qr_conf_available else ''}</p></div></div>
          <div class="cfgx-config-content"><h3>{h(t('conf_contents'))}</h3>
            <details class="cfgx-config-details" id="cfgx-config-details">
              <summary>{h(t('show_conf_contents'))}</summary>
              <textarea id="cfgx-conf-text" class="cfgx-text" readonly spellcheck="false" aria-label="{h(t('conf_contents'))}">{h(config)}</textarea>
            </details>
            <div class="cfgx-actions"><button class="btn btn-secondary" type="button" data-copy-target="cfgx-conf-text">{h(t('copy'))}</button>
            <a class="btn btn-primary" href="/client/{name_url}/download">{icon('file',16)}{h(t('download'))}</a></div>
          </div></section>
        <section class="cfgx-tab-panel" id="cfgx-panel-vpn" data-cp="vpn" aria-label="{h(t('share_link_tab'))}">{link_contents}</section>
        <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
        </section>'''
    choices = ''.join(f'<button type="button" class="net-pick mono" data-ip="{h(ip)}">{h(ip)}{icon("plus",16)}</button>'
                      for ip in obj.get('free_ips', []))
    reserved = obj.get('reserved_ips', [])
    ranges = []
    for ip in map(ipaddress.IPv4Address, reserved):
        if ranges and int(ip) == int(ranges[-1][1]) + 1:
            ranges[-1][1] = ip
        else:
            ranges.append([ip, ip])
    reserved_text = ', '.join(str(a) if a == b else f'{a} – {b}' for a, b in ranges)
    network_form = f'''<div class="detail-card client-options" id="client-network" data-cp="network advanced">
      <div class="net-layout" id="net-edit">
       <section class="card nm-card">
        <h2>{icon('network',20)}<span data-cp="network">{h(t('cp_network'))}</span><span data-cp="advanced">{h(t('cp_extras'))}</span></h2>
        <form method="post" action="/client/{name_url}/network/preview" id="net-form"
              data-failure="{h(t('net_failed'))}" data-wait="{h(t('net_wait'))}">
          {csrf(request)}
          <input type="hidden" name="revision" value="{h(obj.get('network_revision',''))}">
          <div data-cp="network"><div class="cp-metrics">
          <label class="field" for="edit-client-ip"><span>{h(t('peer_address'))}</span>
          <input id="edit-client-ip" name="ip" type="text" inputmode="decimal" autocomplete="off" spellcheck="false" value="{h(obj.get('ip',''))}" aria-describedby="net-ip-note" required>
          <small id="net-ip-note" aria-live="polite">{h(t('peer_address_hint'))}</small></label>
          {mask_field(obj, t)}</div>
          <details class="cp-free admin-only">
            <summary>{h(t('net_free'))}</summary><p class="nm-sub">{h(t('net_pick' if choices else 'map_full'))}</p>
            <div class="net-choices">{choices}</div>
            <div class="net-pair"><span>{h(t('net_current'))}</span><b class="mono">{h(obj.get('ip',''))}</b></div>
            <div class="net-pair"><span>{h(t('map_reserved'))}</span><b class="mono">{h(reserved_text or '—')}</b></div>
          </details>
          <label class="field" for="edit-routed-subnets"><span>{h(t('peer_routes'))}</span>
          <textarea id="edit-routed-subnets" name="routed_subnets" rows="4" maxlength="2048" aria-describedby="net-route-note" placeholder="192.168.50.0/24">{h(obj.get('routed_subnets',''))}</textarea>
          <small id="net-route-note" aria-live="polite">{h(t('net_format'))} {h(t('cp_via').format(name=name))}</small></label></div>
          <div data-cp="advanced">
          {cps_block('detail', obj, obj.get('i_enabled'), lang, extra=long_cps_warning)}
          <details class="cps-box"><summary id="detail-extra-title">{h(t('extra_title'))}</summary>{extra_lines_block('detail', obj.get('extra_lines', ''), t)}</details></div>
          <p id="net-error" role="alert"></p>
          <button type="submit" class="btn btn-primary" disabled>{icon('eye',16)}{h(t('net_check'))}</button>
          <button type="reset" class="btn btn-secondary">{h(t('map_reset'))}</button>
          <noscript>{h(t('net_js'))}</noscript>
        </form>
       </section>
      </div>
      <div id="net-preview" tabindex="-1" hidden></div>
    </div>'''
    policy_form=f'''<section class="card detail-card client-policy" data-cp="profile limits">
      <div class="section-title"><h2>{icon('lock',20)}{h(t('cp_access'))}</h2></div>
      <form method="post" action="/client/{name_url}/policy" data-cp="profile">{csrf(request)}
      <input type="hidden" name="part" value="profile">
      <div class="fields-grid">
        {owner_select(owners_all(), obj.get('owner_id') or '', 'policy-owner', lang)}
        {group_field(obj.get('group_name',''), 'policy', lang, known_groups([obj.get('group_name','')]))}
        {form_field('comment',obj.get('comment',''),t('comment'),required=False,field_id='policy-comment')}
        <p>Telegram ID · {h(obj.get('telegram_id') or '—')}</p>
      </div>
      <label class="check-field"><input type="checkbox" name="owner_export" value="1"{' checked' if obj.get('owner_export') else ''}><span>{h(t('owner_export'))}</span></label>
      <button class="btn btn-primary" type="submit">{h(t('cp_save'))}</button>
      </form>
      <form method="post" action="/client/{name_url}/policy" data-cp="limits">{csrf(request)}
      <input type="hidden" name="part" value="limits">
      <p class="info-line">{h(t('policy_note'))}</p>
      <p>{h(t('usage'))} · <strong>{h(gib_format(obj.get('used_bytes',0)))} GiB</strong></p>
      <div class="fields-grid">
        {expiry_field(obj.get('expires_at') or '', 'policy-expires', lang)}
        {form_field('quota_gib',gib_format(obj.get('traffic_limit_bytes',0)),t('quota'),required=False,field_id='policy-quota')}
        {policy_extra_fields({**obj,'_lang':lang}, 'policy', include_group=False)}
      </div><details class="cp-schedule"{' open' if obj.get('schedule') else ''}>
        <summary>{h(t('sched_title'))}</summary>{schedule_fields(obj.get('schedule') or '', t)}</details>
      <button class="btn btn-primary" type="submit">{h(t('save_policy'))}</button>
      </form></section>'''
    rekeyed = (f'<p class="bulk-notice" role="status">{icon("key",16)}<span>{h(t("rekeyed"))}</span></p>'
               if request.query_params.get('rekeyed') == '1' else '')
    if request.query_params.get('moved') == '1':
        rekeyed += f'<p class="bulk-notice" role="status">{icon("route",16)}<span>{h(t("moved_notice"))}</span></p>'
    if (obj.get('shared') or {}).get('at') and not (obj.get('shared') or {}).get('trusted') and obj.get('share_guard') != 'off':
        rekeyed += (f'<p class="bulk-notice is-warn" role="status">{icon("users",16)}<span>{h(t("share_notice"))} '
                    f'<a href="#device-guard">{h(t("share_notice_link"))}</a></span></p>')
    if admin and request.session.pop('cp_saved', None)==[selected_server(request),name]:
        label = 'cp_mon_saved' if request.query_params.get('monitor')=='saved' else 'cp_saved'
        rekeyed += f'<div class="cp-notice link-ok" role="status">{icon("check",18)}{h(t(label))}</div>'
    body = client_overview(request,peer,t,lang)
    if admin:
        body += (contents + network_form + policy_form +
                 '<div data-cp="routing">'+routing_card(request,name,obj,t,lang)+'</div>' +
                 '<section class="card nm-card" data-cp="settings">'+monitor_form(request,name,peer,t)+'</section>' +
                 access_card(request,name,peer,t) + dns_client_card(request,name,t,lang))
    else:
        body += f'<small>{h(t("viewer_no_config"))}</small>'
    body += ('<div data-cp="traffic">'+(client_traffic_section(request,name,t,lang) or h(t("client_traffic_empty")))+'</div>'
             '<div data-cp="sessions">'+(sessions_section(request,name,t,lang) or h(t("sessions_empty")))+'</div>')
    return page(t('client')+' '+name,client_shell(request,name,state,peer,t,tab,body,rekeyed),request)


def network_payload(request, name, data):
    payload = {'name':name, 'routed_subnets':str(data.get('routed_subnets','')),
               'i_enabled':'1' if data.get('i_enabled')=='1' else '0',
               **{f'i{n}':str(data.get(f'i{n}','')) for n in range(1,6)}}
    if 'address_mask' in data:
        payload['address_mask'] = str(data['address_mask'])
    if 'extra_lines' in data:
        payload['extra_lines'] = str(data.get('extra_lines',''))
        stored = str(data.get('extra_lines_stored', ''))
        lang_t = lambda key: tr(lang_of(request), key)
        if stored and payload['extra_lines'].replace('\r\n', '\n') == localize_extra(stored, lang_t):
            payload['extra_lines'] = stored
    address = str(data.get('ip','')).strip()
    if address:
        payload['ip'] = address
    if 'revision' in data:
        payload['revision'] = str(data['revision'])
    return payload


@app.post('/client/{name}/network/preview')
@app.post('/servers/{interface}/clients/{name}/network/preview')
async def client_network_preview(request: Request, name: str, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf', ''))
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    payload = network_payload(request, name, data)
    inline = data.get('check_only') == '1'
    if inline:
        payload['check_only'] = True
    try:
        result = control(request, 'client-network-preview', payload)
    except RuntimeError as exc:
        return JSONResponse({'error': controller_message(lang, exc)}, status_code=400)
    if inline:
        ip_error, route_error = result.get('ip_error'), result.get('route_error')
        ip = controller_message(lang, ip_error) if ip_error else t('net_valid')
        if result.get('owner'):
            ip = t('net_busy').format(name=result['owner'])
        routes = controller_message(lang, route_error) if route_error else t('net_counts').format(**result)
        body = dict(ip=ip, routes=routes, bad_ip=bool(ip_error), bad_routes=bool(route_error))
    else:
        body = dict(html=network_review(result, t, selected_server(request)), review=result['review'],
                    generated_i1=result.get('generated_i1', ''))
    return JSONResponse(body, headers={'Cache-Control': 'no-store'})


@app.post('/client/{name}/network')
@app.post('/servers/{interface}/clients/{name}/network')
async def client_network(request: Request, name: str, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf', ''))
    payload = network_payload(request, name, data)
    reviewed = 'revision' in data or 'review' in data
    if reviewed:
        payload['review'] = str(data.get('review', ''))
    try:
        control(request,'client-network',payload)
        audit_event('client_modified',f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        if reviewed:
            return JSONResponse({'error': controller_message(lang_of(request), exc)}, status_code=400)
        return error_page(request,tr(lang_of(request),'error'),exc)
    request.session['cp_saved'] = [selected_server(request),name]
    if reviewed:
        return JSONResponse({'url': scoped_client(request, name)})
    return RedirectResponse(scoped_client(request,name),status_code=303)


@app.post('/client/{name}/policy')
@app.post('/servers/{interface}/clients/{name}/policy')
async def policy_update(request: Request, name: str, interface: str = ''):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    # Older clients submit both sections. New forms only write their own fields.
    part = form.get('part','')
    if part not in ('','profile','limits'):
        raise HTTPException(400)
    payload = {'name':name}
    if part != 'limits':
        payload.update(comment=str(form.get('comment','')), **owner_choice(form),
                       owner_export=form.get('owner_export')=='1',
                       group=chosen_group(form))
    if part != 'profile':
        limits = policy_extras({k:v for k,v in form.items() if k not in ('group','group_new')})
        limits.pop('group')
        payload.update(expires_at=str(form.get('expires_at','')),
                       traffic_limit_bytes=gib_bytes(form.get('quota_gib','0')), **limits)
        if form.get('schedule_present') == '1':
            payload['schedule'] = schedule_from_form(form)
    try: control(request,'client-policy',payload)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'error'),exc)
    audit_event('client_modified',f'{selected_server(request)}/{name}')
    request.session['cp_saved'] = [selected_server(request),name]
    return RedirectResponse(scoped_client(request,name) + ('?tab='+part if part else ''),status_code=303)


@app.get('/api/history')
@app.get('/servers/{interface}/api/history')
def history_api(request: Request, window: str = '24h', interface: str = ''):
    require_auth(request)
    if window not in ('24h','7d','30d'): raise HTTPException(422)
    try: result=control(request,'history',{'window':window})
    except RuntimeError: raise HTTPException(503)
    return Response(json.dumps(result),media_type='application/json',
                    headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


@app.get('/client/{name}/download')
@app.get('/servers/{interface}/clients/{name}/download')
def download(request: Request, name: str, interface: str = ''):
    require_auth(request)
    obj = client_export(request, name)
    return Response(obj['config'], media_type='application/octet-stream',
                    headers={'Content-Disposition': f'attachment; filename="{name}.conf"',
                             'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


@app.get('/client/{name}/vpn-link')
@app.get('/servers/{interface}/clients/{name}/vpn-link')
def vpn_link(request: Request, name: str, download: bool = False, interface: str = ''):
    require_auth(request)
    obj = client_export(request, name)
    try:
        uri = build_client_link(obj, name)
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, detail=tr(lang_of(request), 'link_unavailable')) from None
    headers = {'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'}
    if download:
        headers['Content-Disposition'] = f'attachment; filename="{name}.vpn"'
    return Response(uri + '\n', media_type='text/plain; charset=utf-8', headers=headers)


@app.get('/client/{name}/qr')
@app.get('/servers/{interface}/clients/{name}/qr')
def qr(request: Request, name: str, mode: str = 'conf', download: bool = False, interface: str = ''):
    require_auth(request)
    if mode not in ('conf', 'vpn'):
        raise HTTPException(404)
    # Rendering the inline QR preview must not clear a stale configuration warning.
    if download:
        obj = client_export(request, name)
    else:
        try:
            obj = control(request, 'download', {'name': name})
        except RuntimeError:
            raise HTTPException(404, detail=tr(lang_of(request), 'not_available')) from None
    if mode == 'vpn':
        try:
            payload = build_client_link(obj, name)
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, detail=tr(lang_of(request), 'link_unavailable')) from None
    else:
        payload = obj['config']
    try:
        pic = qrcode.make(payload, error_correction=qrcode.constants.ERROR_CORRECT_L)
    except (qrcode.exceptions.DataOverflowError, ValueError):
        raise HTTPException(status_code=422, detail=tr(lang_of(request), 'qr_overflow')) from None
    buffer = io.BytesIO()
    pic.save(buffer, format='PNG')
    headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options':'nosniff'}
    if download:
        headers['Content-Disposition'] = f'attachment; filename="{name}-{mode}-qr.png"'
    return Response(buffer.getvalue(), media_type='image/png', headers=headers)


@app.post('/clients/bulk-delete')
@app.post('/servers/{interface}/clients/bulk-delete')
async def clients_bulk_delete(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form.getlist('names')
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names)
            or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name) for name in names)):
        raise HTTPException(422, detail='Invalid client selection')
    try:
        control(request, 'delete-batch', {'names': names})
        for name in names:
            audit_event('client_deleted', f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_prefix(request)+'/clients' if scoped_prefix(request) else '/servers/'+selected_server(request)+'/clients', status_code=303)


@app.post('/servers/{interface}/clients/bulk-extra')
async def clients_bulk_extra(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form.getlist('names')
    mode = str(form.get('mode', 'replace'))
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names) or mode not in ('replace', 'append')
            or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name) for name in names)):
        raise HTTPException(422, detail='Invalid client selection')
    try:
        result = control(request, 'client-extra', {'names': names, 'mode': mode,
                                                   'extra_lines': str(form.get('extra_lines', ''))})
        for name in result.get('updated', []):
            audit_event('client_modified', f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_prefix(request)+'/clients' if scoped_prefix(request) else '/servers/'+selected_server(request)+'/clients', status_code=303)


# ---------------------------------------------------------------- 0.15: access
CLIENT_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$')
INVITE_DAYS = (1, 7, 30)


def form_names(form):
    names = form.getlist('names')
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names)
            or any(not CLIENT_NAME_RE.fullmatch(name) for name in names)):
        raise HTTPException(422, detail='Invalid client selection')
    return names


def clients_url(request):
    return scoped_prefix(request) + '/clients' if scoped_prefix(request) else '/servers/' + selected_server(request) + '/clients'


def access_card(request, name, obj, t):
    """Telegram invitation and key replacement for one client."""
    name_url = quote(name, safe='')
    try: bot = ctl('telegram-status', {})
    except RuntimeError: bot = {}
    if not bot.get('configured'):
        invite = (f'<p class="info-line">{icon("info",14)}<span>{h(t("invite_no_bot"))} '
                  f'<a href="/maintenance?tab=telegram">{h(t("invite_no_bot_link"))}</a></span></p>')
    else:
        active = obj.get('invite_expires') or ''
        state = (f'<p class="access-state is-on">{icon("send",15)}{h(t("invite_active").format(when=utc_when(active)))}</p>'
                 f'<form method="post" action="/client/{name_url}/invite/revoke" class="inline">{csrf(request)}'
                 f'<button class="btn btn-secondary btn-small" type="submit">{h(t("invite_revoke"))}</button></form>'
                 if active else '')
        owner = obj.get('telegram_id') or ''
        days = ''.join(f'<option value="{n}"{" selected" if n == 7 else ""}>{h(t("invite_days").format(n=n))}</option>' for n in INVITE_DAYS)
        invite = (f'<div class="access-row">{state}</div>'
                  + (f'<p class="info-line">{icon("info",14)}<span>{h(t("invite_replaces").format(id=owner))}</span></p>' if owner else '')
                  + f'''<form method="post" action="/client/{name_url}/invite" class="access-form">{csrf(request)}
                  <label class="field"><span>{h(t('invite_valid'))}</span><select name="days">{days}</select></label>
                  <label class="check-field"><input type="checkbox" name="export" value="1" checked><span>{h(t('invite_export'))}</span></label>
                  <button class="btn btn-primary" type="submit">{icon('send',16)}{h(t('invite_create'))}</button></form>''')
    identity = hashlib.sha256((obj.get('client_public_key') or obj.get('public_key') or '').encode()).hexdigest()
    toggle = 'disable' if obj.get('enabled') else 'enable'
    return f'''<section class="card detail-card client-access" data-cp="issue devices actions">
      <div class="section-title"><h2>{icon('key',20)}{h(t('cp_access'))}</h2></div>
      <div class="access-grid">
       <div data-cp="issue">
        <nav class="cp-tabs" aria-label="{h(t('cp_issue'))}">
          <button type="button" data-issue="invite">{h(t('invite_title'))}</button>
          <button type="button" data-issue="once">{h(t('once_title'))}</button>
          <button type="button" data-issue="subscription">{h(t('sub_title'))}</button>
        </nav>
        <div data-delivery="invite">
        <div class="access-block"><div class="access-about"><h3>{icon('send',17)}{h(t('invite_title'))}</h3>
          <p class="access-hint">{h(t('invite_hint'))}</p></div><div class="access-body">{invite}</div></div></div>
        <div data-delivery="once">{once_block(request, name, obj, t)}</div>
        <div data-delivery="subscription">{subscription_block(request, name, obj, t)}</div>
       </div>
       <div data-cp="devices">{share_block(request, name, obj, t)}</div>
       <div data-cp="actions">
        <div class="cp-line"><button type="button" class="btn btn-secondary" data-modal-open="rename-client-modal"
          data-name="{h(name)}" data-ip="{h(obj.get('ip',''))}" data-identity="{identity}">{icon('pencil',16)}{h(t('rename_peer'))}</button>
          <form method="post" action="/client/{name_url}/{toggle}">{csrf(request)}
          <button class="btn btn-secondary">{h(t(toggle))}</button></form></div>
        <div class="access-block"><div class="access-about"><h3>{icon('key',17)}{h(t('rekey_title'))}</h3>
          <p class="access-hint">{h(t('rekey_hint'))}</p></div><div class="access-body">
          <form method="post" action="/client/{name_url}/rekey" data-confirm="{h(t('rekey_confirm'))}">{csrf(request)}
          <button class="btn btn-danger" type="submit">{icon('restart',16)}{h(t('rekey_button'))}</button></form></div></div>
        {move_block(request, name, t)}
        <form class="cp-rule" method="post" action="/client/{name_url}/delete" data-confirm="{h(t('confirm_delete'))}">{csrf(request)}
          <button class="btn btn-danger">{icon('trash',16)}{h(t('delete'))} · {h(name)}</button></form>
       </div>
      </div></section>{rename_dialog(request,selected_server(request),t)}'''


def rename_dialog(request, iface, t):
    return f"""<dialog id="rename-client-modal" class="awg-modal awg-modal-small" aria-labelledby="rename-heading">
      <div class="modal-header"><h2 id="rename-heading">{icon('pencil',18)}{h(t('rename_heading'))}</h2>
      <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
      <div class="modal-body"><form class="add-client-form" method="post" action="/servers/{h(iface)}/clients/rename">
        {csrf(request)}<input type="hidden" name="name"><input type="hidden" name="identity">
        <p class="info-line"><strong id="rename-current"></strong> · <span id="rename-ip"></span> · {h(iface)}</p>
        <label class="field"><span>{h(t('rename_new'))}</span>
        <input name="new_name" type="text" required maxlength="32" autocomplete="off" spellcheck="false"
               pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*">
        <small>{h(t('rename_format'))}</small></label>
        <p class="info-line">{h(t('rename_hint'))}</p>
        <div class="modal-footer"><button type="button" class="btn btn-secondary modal-close">{h(t('cancel_action'))}</button>
        <button type="submit" class="btn btn-primary">{icon('check',16)}{h(t('rename_peer'))}</button></div>
      </form></div></dialog>"""


@app.post('/servers/{interface}/clients/rename')
async def rename_client(request: Request, interface: str):
    require_admin(request)
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    name, new = str(form.get('name', '')), str(form.get('new_name', '')).strip()
    if not CLIENT_NAME_RE.fullmatch(name) or not CLIENT_NAME_RE.fullmatch(new) or new == name:
        return error_page(request, tr(lang_of(request), 'rename_heading'), tr(lang_of(request), 'rename_format'),
                          back=clients_url(request))
    try:
        control(request, 'client-rename', {'name': name, 'new_name': new, 'identity': str(form.get('identity', ''))})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'rename_heading'), exc, back=clients_url(request))
    audit_event('client_renamed', f'{selected_server(request)}/{name} → {new}')
    return RedirectResponse(clients_url(request), status_code=303)


@app.post('/client/{name}/rekey')
@app.post('/servers/{interface}/clients/{name}/rekey')
async def client_rekey_route(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'client-rekey', {'name': name})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('client_rekeyed', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name) + '?rekeyed=1', status_code=303)


@app.post('/client/{name}/invite/revoke')
@app.post('/servers/{interface}/clients/{name}/invite/revoke')
async def client_invite_revoke(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'client-invite', {'name': name, 'action': 'revoke'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_client(request, name)+'?tab=issue', status_code=303)


@app.post('/client/{name}/invite')
@app.post('/servers/{interface}/clients/{name}/invite')
async def client_invite_create(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try: days = int(form.get('days', 7))
    except (TypeError, ValueError): raise HTTPException(422) from None
    if days not in INVITE_DAYS: raise HTTPException(422)
    try:
        bot = ctl('telegram-status', {})
        username = str(bot.get('username') or '')
        if not bot.get('configured') or not re.fullmatch(r'[A-Za-z0-9_]{3,32}', username):
            raise RuntimeError(t('invite_no_bot'))
        result = control(request, 'client-invite', {'name': name, 'days': days, 'export': form.get('export') == '1'})
    except RuntimeError as exc:
        return error_page(request, t('error'), exc)
    audit_event('client_invite_created', f'{selected_server(request)}/{name}')
    link = f'https://t.me/{username}?start={result["code"]}'
    picture = io.BytesIO()
    qrcode.make(link, error_correction=qrcode.constants.ERROR_CORRECT_M).save(picture, format='PNG')
    when = utc_when(result.get('expires_at', ''))
    body = f'''<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('send',20)}{h(t('invite_ready'))}: <span class="mono">{h(name)}</span></h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('invite_ready_hint').format(when=when))}</span></p>
      <div class="invite-grid"><img class="invite-qr" width="220" height="220" alt="QR" src="data:image/png;base64,{base64.b64encode(picture.getvalue()).decode()}">
      <div class="invite-text"><label class="field" for="invite-link"><span>{h(t('invite_link'))}</span>
      <input id="invite-link" class="mono" readonly value="{h(link)}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="invite-link">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="{h(scoped_client(request, name))}?tab=issue">{h(t('invite_back'))}</a></div>
      <p class="access-hint">{h(t('invite_once'))}</p></div></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>'''
    return page(t('invite_ready'), body, request)


BULK_ACTIONS = ('enable', 'disable', 'extend', 'limit', 'group', 'owner', 'routing')


@app.post('/servers/{interface}/clients/bulk-action')
async def clients_bulk_action(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form_names(form)
    action = str(form.get('action', ''))
    if action not in BULK_ACTIONS: raise HTTPException(422)
    payload = {'names': names, 'action': action}
    if action == 'extend':
        try: payload['days'] = int(form.get('days', 0))
        except (TypeError, ValueError): raise HTTPException(422) from None
    if action == 'limit':
        payload['traffic_limit_bytes'] = gib_bytes(form.get('quota_gib', '0'))
    if action == 'group':
        payload['group'] = chosen_group(form)
    if action == 'owner':
        payload.update(owner_choice({'owner_id': form.get('owner_id', '')}))
    try: result = control(request, 'client-batch', payload)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    server = selected_server(request)
    for name in result.get('enabled', []): audit_event('client_enabled', f'{server}/{name}')
    for name in result.get('disabled', []): audit_event('client_disabled', f'{server}/{name}')
    for name in set(result.get('changed', [])) - set(result.get('enabled', [])) - set(result.get('disabled', [])):
        audit_event('client_modified', f'{server}/{name}')
    # The outcome travels in the address: the list shows who changed and who was skipped and why.
    skipped = ','.join(f'{n}:{r}' for n, r in sorted((result.get('skipped') or {}).items()))[:1500]
    query = f'?bulk={action}&changed={len(result.get("changed", []))}' + (f'&skipped={quote(skipped)}' if skipped else '')
    return RedirectResponse(clients_url(request) + query, status_code=303)


def bulk_routing_modal(request, state, t):
    if state.get('mode') != 'full': return ''
    templates = ''.join(f'<option value="template:{h(x["id"])}">{h(template_name(x, t))}</option>' for x in state.get('routing_templates') or [])
    clients = ''.join(f'<option value="client:{h(c["name"])}">{h(c["name"])}</option>' for c in state.get('clients', []) if c.get('routing'))
    choice = (f'<option value="server:">{h(t("bulk_routing_server"))}</option>'
              + (f'<optgroup label="{h(t("route_tpl_title"))}">{templates}</optgroup>' if templates else '')
              + (f'<optgroup label="{h(t("bulk_routing_like"))}">{clients}</optgroup>' if clients else ''))
    return f'''<dialog id="bulk-routing-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('route',20)}{h(t('bulk_routing_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-routing" data-bulk-names>{csrf(request)}
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field"><span>{h(t('bulk_routing_source'))}</span><select name="source" required>{choice}</select></label>
          <p class="info-line">{h(t('bulk_routing_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>'''


def bulk_notice(request, t):
    action = request.query_params.get('bulk', '')
    if action not in BULK_ACTIONS: return ''
    try: changed = int(request.query_params.get('changed', '0'))
    except ValueError: changed = 0
    groups = {}
    for item in request.query_params.get('skipped', '').split(','):
        name, _, reason = item.partition(':')
        if CLIENT_NAME_RE.fullmatch(name) and reason in ('already', 'expired', 'quota', 'routes', 'no_expiry', 'owner'):
            groups.setdefault(reason, []).append(name)
    lines = ''.join(f'<li>{h(t("bulk_skip_" + reason))}: <span class="mono">{h(", ".join(names))}</span></li>'
                    for reason, names in groups.items())
    return (f'<div class="bulk-notice" role="status">{icon("check",16)}<div><strong>{h(t("bulk_done_" + action).format(n=changed))}</strong>'
            + (f'<ul>{lines}</ul>' if lines else '') + '</div></div>')


@app.get('/servers/{interface}/export/clients.csv')
def clients_csv(request: Request, interface: str = ''):
    require_auth(request)
    try: state = control(request, 'list', {})
    except RuntimeError: raise HTTPException(404) from None
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(['name', 'ip', 'enabled', 'disabled_reason', 'comment', 'created_at', 'expires_at',
                     'traffic_limit_gib', 'quota_period', 'used_gib', 'received_bytes', 'sent_bytes',
                     'last_handshake_utc', 'speed_down_mbit', 'speed_up_mbit', 'telegram_id', 'owner_export', 'routed_subnets', 'config_stale', 'group', 'owner'])
    owner_names = {o['id']: o['name'] for o in owners_all()}
    for c in state.get('clients', []):
        st = c.get('stats') or {}
        handshake = int(st.get('handshake') or c.get('last_handshake') or 0)
        writer.writerow([csv_cell(x) for x in (
            c.get('name'), c.get('ip'), int(bool(c.get('enabled'))), c.get('disabled_reason', ''), c.get('comment', ''),
            c.get('created_at', ''), c.get('expires_at', ''),
            gib_format(c.get('traffic_limit_bytes', 0)), c.get('quota_period', ''), gib_format(c.get('used_bytes', 0)),
            int(st.get('received', 0) or 0), int(st.get('sent', 0) or 0),
            datetime.fromtimestamp(handshake, timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if handshake else '',
            int(c.get('speed_limit_mbit') or 0), int(c.get('speed_up_mbit') or 0), c.get('telegram_id', ''), int(bool(c.get('owner_export'))),
            c.get('routed_subnets', ''), int(bool(c.get('config_stale'))), c.get('group_name', ''),
            owner_names.get(c.get('owner_id') or '', ''))])
    audit_event('clients_exported', f'{selected_server(request)} ({len(state.get("clients", []))})')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')
    # A BOM lets Excel open the Cyrillic comments as UTF-8.
    return Response('﻿' + out.getvalue(), media_type='text/csv; charset=utf-8', headers={
        'Content-Disposition': f'attachment; filename="clients-{selected_server(request)}-{stamp}.csv"',
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


def recovery_block(request, t):
    """How many recovery codes are left, and a form for new ones."""
    try: left = len(my_record(request).get('totp_recovery') or [])
    except (OSError, ValueError, TypeError): left = 0
    state = t('recovery_status').format(n=left) if left else t('recovery_none')
    warn = f' <strong>{h(t("recovery_low"))}</strong>' if 0 < left <= 3 else ''
    return f'''<div class="recovery-box{" is-empty" if not left else ""}"><p>{icon('key',16)}<span>{h(state)}{warn}</span></p>
      <details class="totp-regenerate"><summary class="btn btn-secondary btn-small">{h(t('recovery_new'))}</summary>
      <form method="post" action="/maintenance/totp-recovery" class="viewer-ok">{csrf(request)}
      <p class="info-line">{h(t('recovery_new_hint'))}</p>
      <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
      <input type="password" name="password" required autocomplete="current-password"></label>
      <label class="field"><span>{h(t('totp_code'))}</span>
      <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
      <button class="btn btn-primary" type="submit">{icon('key',16)}{h(t('recovery_new'))}</button></form></details></div>'''


def recovery_codes_page(request, codes, t, next_url='/login'):
    items = ''.join(f'<li class="mono">{h(code)}</li>' for code in codes)
    text = '\n'.join(codes)
    return page(t('recovery_title'), f'''<section class="card recovery-card">
      <div class="section-title"><h2>{icon('key',20)}{h(t('recovery_title'))}</h2></div>
      <p class="info-line">{icon('alert',14)}<span>{h(t('recovery_once'))}</span></p>
      <ol class="recovery-codes">{items}</ol>
      <textarea id="recovery-text" class="sr-only" readonly aria-hidden="true" tabindex="-1">{h(text)}</textarea>
      <div class="cfgx-actions"><button class="btn btn-secondary" type="button" data-copy-target="recovery-text">{h(t('copy'))}</button>
      <a class="btn btn-primary" href="{h(next_url)}">{h(t('recovery_continue'))}</a></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>''', request)


@app.post('/maintenance/totp-recovery')
async def totp_recovery_route(request: Request):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    try: result = ctl('totp-recovery-new', {'password': str(form.get('password', '')), 'code': str(form.get('code', '')), **acct_payload(request)})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    return recovery_codes_page(request, result.get('recovery_codes', []), lambda key: tr(lang, key), '/maintenance?tab=security')
