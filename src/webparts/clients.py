# The client page, downloads and QR codes, bulk actions, invitations, CSV, recovery codes.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


def build_client_link(obj, name):
    # The controller supplies only the one requested peer's data after auth.
    # The link carries the configuration without the admin's awg-quick lines.
    return build_vpn_uri(obj.get('link_config') or obj['config'], name=name, server_ip=obj['server_ip'],
                         subnet=obj['subnet'], client_public_key=obj['client_public_key'])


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
    query = request.query_params
    tab, opened = query.get('tab','overview'), set(query.get('open','').split())
    if tab in CLIENT_ROWS:
        tab, row = CLIENT_ROWS[tab]
        opened.add(row)
    if tab == 'issue': opened.add(query.get('delivery',''))
    if query.get('routed') or query.get('template') or query.get('copied'): opened.add('routing')
    local = {key for _,entries in client_sections(request,name,t) for key,_,url in entries if '/diagnostics' not in url}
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
    contents = f'''<section class="cfgx-dialog" data-cp="config vpn" aria-label="{h(t('share_config'))}">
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
    rekeyed = (f'<p class="bulk-notice" role="status">{icon("key",16)}<span>{h(t("rekeyed"))}</span></p>'
               if request.query_params.get('rekeyed') == '1' else '')
    if request.query_params.get('moved') == '1':
        rekeyed += f'<p class="bulk-notice" role="status">{icon("route",16)}<span>{h(t("moved_notice"))}</span></p>'
    if (obj.get('shared') or {}).get('at') and not (obj.get('shared') or {}).get('trusted') and obj.get('share_guard') != 'off':
        rekeyed += (f'<p class="bulk-notice is-warn" role="status">{icon("users",16)}<span>{h(t("share_notice"))} '
                    f'<a href="#device-guard">{h(t("share_notice_link"))}</a></span></p>')
    if admin and request.session.pop('cp_saved', None)==[selected_server(request),name]:
        label = 'cp_mon_saved' if request.query_params.get('monitor')=='saved' else 'cp_saved'
        opened -= {'limits','profile'}                       # saved: the rows show the new values
        rekeyed += f'<div class="cp-notice link-ok" role="status">{icon("check",18)}{h(t(label))}</div>'
    body = client_overview(request,peer,state,t,lang)
    if admin:
        body += (contents + client_forms(request, name, obj, t, lang, opened - {''}, long_cps_warning) +
                 '<section class="card nm-card" data-cp="settings">'+monitor_form(request,name,peer,t)+'</section>')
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
    return RedirectResponse(clients_url(request), status_code=303)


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
    return RedirectResponse(clients_url(request), status_code=303)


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
    if request.query_params.get('from') == 'all': return '/clients'          # asked from the list of every server
    return scoped_prefix(request) + '/clients' if scoped_prefix(request) else '/servers/' + selected_server(request) + '/clients'


def invite_block(request, name, obj, t):
    """Telegram invitation for one client."""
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
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("send",17)}{h(t("invite_title"))}</h3>'
            f'<p class="access-hint">{h(t("invite_hint"))}</p></div><div class="access-body">{invite}</div></div>')


def rename_dialog(request, iface, t, tail=''):
    return f"""<dialog id="rename-client-modal" class="awg-modal awg-modal-small" aria-labelledby="rename-heading">
      <div class="modal-header"><h2 id="rename-heading">{icon('pencil',18)}{h(t('rename_heading'))}</h2>
      <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
      <div class="modal-body"><form class="add-client-form" method="post" action="/servers/{h(iface)}/clients/rename{tail}">
        {csrf(request)}<input type="hidden" name="name"><input type="hidden" name="identity">
        <p class="info-line"><strong id="rename-current"></strong> · <span id="rename-ip"></span> · <span id="rename-server">{h(iface)}</span></p>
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


def bulk_payload(form):
    action = str(form.get('action', ''))
    if action not in BULK_ACTIONS: raise HTTPException(422)
    payload = {'action': action}
    if action == 'extend':
        try: payload['days'] = int(form.get('days', 0))
        except (TypeError, ValueError): raise HTTPException(422) from None
    if action == 'limit':
        payload['traffic_limit_bytes'] = gib_bytes(form.get('quota_gib', '0'))
    if action == 'group':
        payload['group'] = chosen_group(form)
    if action == 'owner':
        payload.update(owner_choice({'owner_id': form.get('owner_id', '')}))
    return payload


def bulk_run(server, names, payload):
    result = ctl('client-batch', {**payload, 'names': names, 'interface': server})
    for name in result.get('enabled', []): audit_event('client_enabled', f'{server}/{name}')
    for name in result.get('disabled', []): audit_event('client_disabled', f'{server}/{name}')
    for name in set(result.get('changed', [])) - set(result.get('enabled', [])) - set(result.get('disabled', [])):
        audit_event('client_modified', f'{server}/{name}')
    return result


def bulk_outcome(action, changed, skipped):
    """The outcome travels in the address: the list shows who changed and who was skipped and why."""
    text = ','.join(f'{n}:{r}' for n, r in sorted(skipped.items()))[:1500]
    return f'?bulk={action}&changed={changed}' + (f'&skipped={quote(text)}' if text else '')


@app.post('/servers/{interface}/clients/bulk-action')
async def clients_bulk_action(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names, payload = form_names(form), bulk_payload(form)
    try: result = bulk_run(selected_server(request), names, payload)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(clients_url(request) + bulk_outcome(payload['action'], len(result.get('changed', [])), result.get('skipped') or {}), status_code=303)


@app.post('/clients/many/{what}')
async def clients_many(request: Request, what: str):
    """The same actions for clients of several servers, each written as "awg1/name"."""
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if what not in ('action', 'extra', 'delete'): raise HTTPException(404)
    chosen, known = {}, {s['interface'] for s in server_list()}
    picked = form.getlist('names')
    if not 1 <= len(picked) <= 1024 or len(set(picked)) != len(picked): raise HTTPException(422, detail='Invalid client selection')
    for item in picked:
        server, _, name = str(item).partition('/')
        if server not in known or not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(422, detail='Invalid client selection')
        chosen.setdefault(server, []).append(name)
    if any(len(names) > 256 for names in chosen.values()): raise HTTPException(422, detail='Invalid client selection')
    payload = bulk_payload(form) if what == 'action' else {}
    mode = str(form.get('mode', 'replace'))
    if mode not in ('replace', 'append'): raise HTTPException(422)
    changed, skipped, failed = 0, {}, []
    for server, names in chosen.items():
        try:
            if what == 'action':
                result = bulk_run(server, names, payload)
                changed += len(result.get('changed', []))
                skipped.update({f'{server}/{n}': r for n, r in (result.get('skipped') or {}).items()})
            elif what == 'extra':
                result = ctl('client-extra', {'interface': server, 'names': names, 'mode': mode, 'extra_lines': str(form.get('extra_lines', ''))})
                for name in result.get('updated', []): audit_event('client_modified', f'{server}/{name}')
            else:
                ctl('delete-batch', {'interface': server, 'names': names})
                for name in names: audit_event('client_deleted', f'{server}/{name}')
        except RuntimeError as exc: failed.append((server, controller_message(lang_of(request), exc)))
    if failed:
        # What went through on the other servers stays; the page says where it did not.
        done = [s for s in chosen if s not in dict(failed)]
        text = '; '.join(f'{s}: {m}' for s, m in failed) + (f'. {tr(lang_of(request), "every_partly").format(names=", ".join(done))}' if done else '')
        return error_page(request, tr(lang_of(request), 'error'), text, back='/clients')
    return RedirectResponse('/clients' + (bulk_outcome(payload['action'], changed, skipped) if what == 'action' else ''), status_code=303)


def bulk_routing_modal(request, state, t, tail=''):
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
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-routing{tail}" data-bulk-names>{csrf(request)}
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
        if CLIENT_NAME_RE.fullmatch(name.rpartition('/')[2]) and SERVER_RE.fullmatch(name.rpartition('/')[0] or 'awg0') and reason in ('already', 'expired', 'quota', 'routes', 'no_expiry', 'owner'):
            groups.setdefault(reason, []).append(name)
    lines = ''.join(f'<li>{h(t("bulk_skip_" + reason))}: <span class="mono">{h(", ".join(names))}</span></li>'
                    for reason, names in groups.items())
    return (f'<div class="bulk-notice" role="status">{icon("check",16)}<div><strong>{h(t("bulk_done_" + action).format(n=changed))}</strong>'
            + (f'<ul>{lines}</ul>' if lines else '') + '</div></div>')


@app.get('/clients/export.csv')
@app.get('/servers/{interface}/export/clients.csv')
def clients_csv(request: Request, interface: str = ''):
    require_auth(request)
    everywhere = not interface
    names = [s['interface'] for s in server_list()] if everywhere else [selected_server(request)]
    try: found = [(n, c) for n in names for c in ctl('list', {'interface': n}).get('clients', [])]
    except RuntimeError: raise HTTPException(404) from None
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([*(['server'] if everywhere else []), 'name', 'ip', 'enabled', 'disabled_reason', 'comment', 'created_at', 'expires_at',
                     'traffic_limit_gib', 'quota_period', 'used_gib', 'received_bytes', 'sent_bytes',
                     'last_handshake_utc', 'speed_down_mbit', 'speed_up_mbit', 'telegram_id', 'owner_export', 'routed_subnets', 'config_stale', 'group', 'owner'])
    owner_names = {o['id']: o['name'] for o in owners_all()}
    for server, c in found:
        st = c.get('stats') or {}
        handshake = int(st.get('handshake') or c.get('last_handshake') or 0)
        writer.writerow([csv_cell(x) for x in (*([server] if everywhere else []),
            c.get('name'), c.get('ip'), int(bool(c.get('enabled'))), c.get('disabled_reason', ''), c.get('comment', ''),
            c.get('created_at', ''), c.get('expires_at', ''),
            gib_format(c.get('traffic_limit_bytes', 0)), c.get('quota_period', ''), gib_format(c.get('used_bytes', 0)),
            int(st.get('received', 0) or 0), int(st.get('sent', 0) or 0),
            datetime.fromtimestamp(handshake, timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if handshake else '',
            int(c.get('speed_limit_mbit') or 0), int(c.get('speed_up_mbit') or 0), c.get('telegram_id', ''), int(bool(c.get('owner_export'))),
            c.get('routed_subnets', ''), int(bool(c.get('config_stale'))), c.get('group_name', ''),
            owner_names.get(c.get('owner_id') or '', ''))])
    audit_event('clients_exported', f'{", ".join(names)} ({len(found)})')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')
    # A BOM lets Excel open the Cyrillic comments as UTF-8.
    return Response('﻿' + out.getvalue(), media_type='text/csv; charset=utf-8', headers={
        'Content-Disposition': f'attachment; filename="clients-{"all" if everywhere else names[0]}-{stamp}.csv"',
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
