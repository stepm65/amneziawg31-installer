# Router subscriptions, moving clients, masking and rotation, sharing guard, probes, client actions.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ---------------------------------------------------------------- 0.17: routers, rotation, masking, probe
NGINX_SITE = Path(os.environ.get('AWG31_NGINX_SITE', '/etc/nginx/conf.d/awg31-panel.conf'))
SUB_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{40,64}$')
_sub_hits = {}                # client address -> times of recent requests
_sub_failures = {}            # client address -> times of recent unknown tokens


def public_site():
    """The HTTPS address Nginx serves the panel on, read from the site Nginx was set up with."""
    try:
        text = NGINX_SITE.read_text()
    except OSError:
        return {}
    host = re.search(r'^\s*server_name\s+([A-Za-z0-9.-]+)\s*;', text, re.M)
    port = re.search(r'^\s*listen\s+(?:[0-9.]+:)?([0-9]+)\s+ssl', text, re.M)
    cert = re.search(r'^\s*ssl_certificate\s+(/[^;\s]+)\s*;', text, re.M)
    if not host or not port:
        return {}
    number = int(port.group(1))
    base = f'https://{host.group(1)}' + ('' if number == 443 else f':{number}')
    return {'base': base, 'cert': cert.group(1) if cert else '', 'sub_location': 'location /sub/' in text}


def client_address(request):
    """The router's address. The panel listens on 127.0.0.1 only, so a request from there
    came through Nginx, which puts the real address into X-Real-IP."""
    peer = request.client.host if request.client else 'unknown'
    if peer in ('127.0.0.1', '::1'):
        forwarded = request.headers.get('x-real-ip', '').strip()
        if re.fullmatch(r'[0-9A-Fa-f:.]{2,45}', forwarded):
            return forwarded
    return str(peer)[:80]


def sub_allowed(address):
    """30 requests a minute per address; after 10 unknown tokens in 15 minutes, the address waits."""
    now = time.monotonic()
    if len(_sub_hits) > 4096:
        for key in [k for k, v in _sub_hits.items() if not v or now - v[-1] > 60]: _sub_hits.pop(key, None)
    if len(_sub_failures) > 4096:
        for key in [k for k, v in _sub_failures.items() if not v or now - v[-1] > 900]: _sub_failures.pop(key, None)
    hits = [x for x in _sub_hits.get(address, []) if now - x < 60]
    failures = [x for x in _sub_failures.get(address, []) if now - x < 900]
    _sub_failures[address] = failures
    if len(hits) >= 30 or len(failures) >= 10:
        return False
    _sub_hits[address] = hits + [now]
    return True


SUB_UPDATE_HOURS = 12              # Profile-Update-Interval: how often an app fetches the link again


def sub_said(request):
    """1.26: what the router says about itself: the program it asks with and, from a script of 1.26, its name, model and system."""
    said = dict(part.strip().split('=', 1) for part in request.headers.get('x-awg31-about', '')[:400].split(';') if '=' in part)
    return {**{k: said.get(k, '')[:64] for k in ('host', 'model', 'os', 'kernel')}, 'agent': request.headers.get('user-agent', '')[:64]}


def sub_device(sub, t):
    """The router that a subscription is tied to, or whoever fetched it last with a script that sends no ID."""
    about = sub.get('about') or {}
    rows = [(t('sub_dev_' + k), about[k]) for k in ('host', 'model', 'os', 'kernel', 'agent') if about.get(k)]
    if sub.get('bound'):
        code = str(sub.get('device') or '').upper()
        if code: rows.append((t('sub_dev_id'), f'{code[:4]}-{code[4:]}'))
        rows.append((t('sub_dev_at'), utc_when(sub['bound_at']) + ' UTC' if sub.get('bound_at') else t('sub_dev_before')))
    if not rows: return ''
    if sub.get('last_addr'): rows.append((t('sub_dev_addr'), sub['last_addr']))
    lines = ''.join(f'<div><dt>{h(k)}</dt><dd>{h(v)}</dd></div>' for k, v in rows)
    hint = '' if about.get('host') else f'<p class="access-hint">{h(t("sub_dev_script"))}</p>'
    return f'<section class="sub-device"><h4>{h(t("sub_dev_title" if sub.get("bound") else "sub_dev_last"))}</h4><dl>{lines}</dl>{hint}</section>'


def sub_name(about):
    """One line for a device: «home-router, hAP ax³»."""
    return ', '.join(about[k] for k in ('host', 'model') if (about or {}).get(k)) or (about or {}).get('agent', '')


def sub_lookup(interface, token, address, device='', info=False, about=None):
    """The subscription by its token; a client moved to another server keeps its link."""
    payload = {'interface': interface, 'token': token, 'addr': address, 'device': device, 'about': about or {}}
    if info: payload = {'interface': interface, 'token': token, 'info': True}
    result = {}
    try: result = ctl('sub-fetch', payload)
    except RuntimeError: pass
    if not result.get('found'):
        try: others = [s['interface'] for s in server_list() if s['interface'] != interface]
        except RuntimeError: others = []
        for other in others:
            try: result = ctl('sub-fetch', {**payload, 'interface': other})
            except RuntimeError: continue
            if result.get('found'): break
    return result


def sub_userinfo(result):
    """1.3: the de facto subscription headers that apps turn into a traffic card: used, limit, end date."""
    usage = result.get('usage')
    if not usage: return {}
    return {'Subscription-Userinfo': f'upload={int(usage["upload"])}; download={int(usage["download"])}; '
                                     f'total={int(usage["total"])}; expire={int(usage["expire"])}',
            'Profile-Update-Interval': str(SUB_UPDATE_HOURS),
            'Profile-Title': str(result.get('name', ''))[:32]}


@app.get('/sub/{interface}/{token}')
def subscription_get(request: Request, interface: str, token: str):
    """A router's configuration by its subscription token. No session: the token is the key."""
    address = client_address(request)
    plain = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
    if not sub_allowed(address):
        return Response('Too many requests\n', status_code=429, media_type='text/plain', headers={**plain, 'Retry-After': '60'})
    if not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return Response('Not found\n', status_code=404, media_type='text/plain', headers=plain)
    device = request.headers.get('x-awg31-device', '').strip().lower()
    device = device if re.fullmatch(r'[0-9a-f]{64}', device) else ''
    result = sub_lookup(interface, token, address, device, about=sub_said(request))
    if not result.get('found'):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return Response('Not found\n', status_code=404, media_type='text/plain', headers=plain)
    if result.get('other_device'):
        # Checked before the ETag: a copy of the link on another device gets neither the file nor a "not modified".
        return Response('This link is tied to another device\n', status_code=409, media_type='text/plain', headers=plain)
    if not result.get('enabled'):
        # The card still says why: the end date passed or the traffic ran out.
        return Response('The client is switched off\n', status_code=403, media_type='text/plain', headers={**plain, **sub_userinfo(result)})
    etag = f'"{result["etag"]}"'
    headers = {**plain, 'ETag': etag, **sub_userinfo(result)}
    if etag in [x.strip() for x in request.headers.get('if-none-match', '').split(',')]:
        return Response(status_code=304, headers=headers)
    headers['Content-Disposition'] = f'inline; filename="{interface}-{result["name"]}.conf"'
    return Response(result['config'], media_type='text/plain; charset=utf-8', headers=headers)


@app.get('/sub/{interface}/{token}/info')
def subscription_info(request: Request, interface: str, token: str):
    """1.3: the traffic card's figures as JSON, for an app, a widget or a bot. Nothing is bound or counted."""
    address = client_address(request)
    plain = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
    if not sub_allowed(address):
        return JSONResponse({'error': 'too many requests'}, status_code=429, headers={**plain, 'Retry-After': '60'})
    if not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return JSONResponse({'error': 'not found'}, status_code=404, headers=plain)
    result = sub_lookup(interface, token, address, info=True)
    if not result.get('found') or not result.get('usage'):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return JSONResponse({'error': 'not found'}, status_code=404, headers=plain)
    u = result['usage']
    body = {'name': result['name'], 'state': u['state'], 'used': u['used'], 'upload': u['upload'], 'download': u['download'],
            'limit': u['total'], 'remaining': u['remaining'], 'expires_at': u['expires_at'] or None, 'expire': u['expire'],
            'period': u['period'] or 'total', 'reset_at': u['reset'] or None, 'shared': u['source'] == 'owner',
            'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds')}
    return JSONResponse(body, headers={**plain, **sub_userinfo(result)})


def subscription_block(request, name, obj, t):
    name_url = quote(name, safe='')
    site = public_site()
    sub = obj.get('subscription') or {}
    if not site:
        body = f'<p class="info-line">{icon("info",14)}<span>{h(t("sub_no_https"))}</span></p>'
    else:
        warn = '' if site.get('sub_location') else f'<p class="info-line">{icon("alert",14)}<span>{h(t("sub_no_location"))}</span></p>'
        if sub.get('active'):
            last = (t('sub_last').format(when=utc_when(sub.get('last_fetch', '')), addr=sub.get('last_addr') or '—',
                                          n=sub.get('fetches', 0)) if sub.get('last_fetch') else t('sub_never'))
            if sub.get('bound'):
                bound = f'<p class="info-line">{icon("lock",14)}<span>{h(t("sub_bound"))}</span></p>'
            elif sub.get('last_fetch'):
                bound = f'<p class="info-line">{icon("info",14)}<span>{h(t("sub_unbound_old"))}</span></p>'
            else:
                bound = f'<p class="info-line">{icon("lock",14)}<span>{h(t("sub_bind_first"))}</span></p>'
            other = ''
            if sub.get('other_at'):
                other = (f'<p class="access-state is-warn">{icon("alert",15)}<span>'
                         f'{h(t("sub_other").format(when=utc_when(sub["other_at"]), addr=sub.get("other_addr") or "—"))}{h(" " + t("sub_dev_was").format(name=sub_name(sub["other_about"])) if sub.get("other_about") else "")}</span></p>')
            unbind = (f'<form method="post" action="/client/{name_url}/subscription/unbind" class="inline" data-confirm="{h(t("sub_unbind_confirm"))}">{csrf(request)}'
                      f'<button class="btn btn-secondary btn-small" type="submit">{h(t("sub_unbind"))}</button></form>' if sub.get('bound') else '')
            # 1.2: the current link can be shown again; one made before 1.2 has its digest only.
            show = (f'<a class="btn btn-primary btn-small" href="{h(scoped_client(request, name))}/subscription/show">{icon("eye",15)}{h(t("sub_show"))}</a>'
                    if sub.get('showable') else '')
            old = '' if sub.get('showable') else f'<p class="info-line">{icon("info",14)}<span>{h(t("sub_show_old"))}</span></p>'
            body = (f'{warn}<p class="access-state is-on">{icon("check",15)}{h(t("sub_active").format(when=utc_when(sub.get("created",""), "d")))}</p>'
                    f'<p class="access-hint">{h(last)}</p>{bound}{sub_device(sub, t)}{other}{old}<div class="access-row">{show}'
                    f'<form method="post" action="/client/{name_url}/subscription" class="inline" data-confirm="{h(t("sub_renew_confirm"))}">{csrf(request)}'
                    f'<button class="btn btn-secondary btn-small" type="submit">{h(t("sub_renew"))}</button></form>{unbind}'
                    f'<form method="post" action="/client/{name_url}/subscription/revoke" class="inline" data-confirm="{h(t("sub_revoke_confirm"))}">{csrf(request)}'
                    f'<button class="btn btn-secondary btn-small" type="submit">{h(t("sub_revoke"))}</button></form></div>')
        else:
            body = (f'{warn}<form method="post" action="/client/{name_url}/subscription">{csrf(request)}'
                    f'<button class="btn btn-primary" type="submit">{icon("link",16)}{h(t("sub_create"))}</button></form>')
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("link",17)}{h(t("sub_title"))}</h3>'
            f'<p class="access-hint">{h(t("sub_hint"))}</p></div><div class="access-body">{body}</div></div>')


@app.post('/client/{name}/subscription')
@app.post('/servers/{interface}/clients/{name}/subscription')
async def subscription_create(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    site = public_site()
    if not site:
        return error_page(request, t('error'), RuntimeError(t('sub_no_https')))
    try: result = control(request, 'sub-token', {'name': name})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    server = selected_server(request)
    audit_event('subscription_created', f'{server}/{name}')
    return sub_link_page(request, name, f'{site["base"]}/sub/{server}/{result["token"]}', site, lang)


@app.get('/client/{name}/subscription/show')
@app.get('/servers/{interface}/clients/{name}/subscription/show')
def subscription_show(request: Request, name: str, interface: str = ''):
    """1.2: the current subscription link again, with its router script (administrators only)."""
    require_admin(request)
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    site = public_site()
    if not site: return error_page(request, t('error'), RuntimeError(t('sub_no_https')))
    try: result = control(request, 'sub-token', {'name': name, 'action': 'show'})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    if not result.get('token'):
        return error_page(request, t('error'), RuntimeError(t('sub_show_old' if result.get('active') else 'sub_show_none')),
                          back=scoped_client(request, name))
    server = selected_server(request)
    audit_event('subscription_viewed', f'{server}/{name}')
    return sub_link_page(request, name, f'{site["base"]}/sub/{server}/{result["token"]}', site, lang,
                         created=utc_when(result.get('created', '')))


def sub_link_page(request, name, url, site, lang, created=''):
    t = lambda key: tr(lang, key)
    pin = certificate_pin(site.get('cert', ''))
    script = watchdog_script(url, pin, lang)
    title = t('sub_shown') if created else t('sub_ready')
    hint = t('sub_shown_hint').format(when=created) if created else t('sub_ready_hint')
    body = f'''<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('link',20)}{h(title)}: <span class="mono">{h(name)}</span></h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(hint)}</span></p>
      <label class="field" for="sub-link"><span>{h(t('sub_link'))}</span><input id="sub-link" class="mono" readonly value="{h(url)}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="sub-link">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="{h(scoped_client(request, name))}?tab=issue&amp;delivery=subscription">{h(t('invite_back'))}</a></div>
      {f'<p class="info-line">{icon("lock",14)}<span>{h(t("sub_pinned"))}</span></p>' if pin else ''}
      <h3 class="sub-script-title">{h(t('sub_script'))}</h3>
      <p class="access-hint">{h(t('sub_script_hint'))}</p>
      <textarea id="sub-script" class="extra-text sub-script" rows="14" readonly spellcheck="false">{h(script)}</textarea>
      <div class="cfgx-actions"><button class="btn btn-secondary" type="button" data-copy-target="sub-script">{h(t('copy'))}</button>
      <button class="btn btn-secondary" type="button" data-download-from="sub-script" data-download-name="awg-sub.sh">{icon('download',15)}{h(t('sub_download'))}</button></div>
      <p class="access-hint">{h(t('sub_again'))}</p>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>'''
    return page(title, body, request)


@app.post('/client/{name}/subscription/revoke')
@app.post('/servers/{interface}/clients/{name}/subscription/revoke')
async def subscription_revoke(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'sub-token', {'name': name, 'action': 'revoke'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('subscription_revoked', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name)+'?tab=issue&delivery=subscription', status_code=303)


@app.post('/client/{name}/subscription/unbind')
@app.post('/servers/{interface}/clients/{name}/subscription/unbind')
async def subscription_unbind(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'sub-token', {'name': name, 'action': 'unbind'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('subscription_unbound', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name)+'?tab=issue&delivery=subscription', status_code=303)


ROTATE_PARTS = ('port', 'obfuscation', 'key', 'client_keys')

def move_block(request, name, t):
    here = selected_server(request)
    others = [s['interface'] for s in server_list() if s['interface'] != here]
    if not others:
        return ''
    options = ''.join(f'<option value="{h(x)}">{h(x)}</option>' for x in others)
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("route",17)}{h(t("move_title"))}</h3>'
            f'<p class="access-hint">{h(t("move_hint"))}</p></div><div class="access-body">'
            f'<form method="post" action="/client/{quote(name, safe="")}/move" class="access-form" data-confirm="{h(t("move_confirm"))}">{csrf(request)}'
            f'<label class="field"><span>{h(t("move_target"))}</span><select name="target">{options}</select></label>'
            f'<button class="btn btn-secondary" type="submit">{icon("route",16)}{h(t("move_button"))}</button></form></div></div>')


@app.post('/client/{name}/move')
@app.post('/servers/{interface}/clients/{name}/move')
async def client_move(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    target = str(form.get('target', ''))
    source = selected_server(request)
    if not SERVER_RE.fullmatch(target) or target == source: raise HTTPException(422)
    try: result = ctl('client-move', {'interface': source, 'name': name, 'target': target})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('client_moved', f'{source}/{name} → {target}/{name} ({result.get("ip", "")})')
    return RedirectResponse(f'/servers/{target}/clients/{quote(name, safe="")}?moved=1', status_code=303)


# Masking profiles: a port plus an I1 of the same kind for every client.
MASK_PROFILES = (('quic', 443, 'quic'), ('stun', 3478, 'stun'), ('dtls', 8801, 'dtls'), ('dns', 53, 'dns'),
                 ('steam', 27015, 'steam'))


def mask_defaults(state):
    """The new-client form starts with an I1 of the server's masking profile, when there is one."""
    if state.get('mask_profile') == 'custom' and state.get('mask_i1'):
        return {'i1': state['mask_i1']}, True
    preset = {key: preset for key, _, preset in MASK_PROFILES}.get(state.get('mask_profile', 'none'))
    return ({'i1': cps_value(preset)}, True) if preset else ({}, False)


@app.post('/servers/{interface}/mask')
async def server_mask(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    profile = str(form.get('profile', ''))
    choices = {key: (port, preset) for key, port, preset in MASK_PROFILES}
    if profile not in ('none', 'custom') and profile not in choices: raise HTTPException(422)
    lang = lang_of(request)
    payload = {'interface': interface, 'profile': profile}
    try:
        state = ctl('list', {'interface': interface})
        if profile == 'custom':
            own = re.sub(r'>\s+<', '><', re.sub(r'[\r\n]+', '', str(form.get('custom_i1', '')))).strip()
            payload['custom_i1'] = own
            values = {c['name']: own for c in state.get('clients', [])} if form.get('clients') == '1' else {}
            try: port = int(form.get('custom_port') or 0) if form.get('use_port') == '1' else 0
            except ValueError: raise RuntimeError(tr(lang, 'mask_custom_port_bad')) from None
        else:
            values = ({c['name']: cps_value(choices[profile][1]) for c in state.get('clients', [])}
                      if profile != 'none' and form.get('clients') == '1' else {})
            port = choices[profile][0] if profile != 'none' and form.get('use_port') == '1' else 0
        result = ctl('mask-apply', {**payload, 'i1': values, 'port': port})
    except RuntimeError as exc:
        return error_page(request, tr(lang, 'error'), exc)
    audit_event('mask_profile_applied', f'{interface}: {profile}, {len(result.get("updated", []))} clients, '
                                        f'port {result.get("old_port")} → {result.get("port")}')
    return RedirectResponse(f'/servers/{interface}/settings?part=rotate&masked=1', status_code=303)


@app.post('/servers/{interface}/rotate')
async def server_rotate(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    parts = [p for p in ROTATE_PARTS if form.get(p) == '1']
    if not parts: raise HTTPException(422)
    try: result = ctl('rotate', {'interface': interface, 'parts': parts})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('server_rotated', f'{interface}: {", ".join(parts)}, port {result.get("old_port")} → {result.get("port")}')
    return RedirectResponse(f'/servers/{interface}/settings?part=rotate&rotated=1', status_code=303)


@app.post('/servers/{interface}/rotate-schedule')
async def server_rotate_schedule(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    try: days = int(form.get('days', 0))
    except (TypeError, ValueError): raise HTTPException(422) from None
    parts = [p for p in ROTATE_PARTS if form.get(p) == '1'] or ['port', 'obfuscation']
    try: ctl('rotate-schedule', {'interface': interface, 'days': days, 'parts': parts})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('server_settings_changed', f'{interface}: rotation every {days} d ({", ".join(parts)})')
    return RedirectResponse(f'/servers/{interface}/settings?part=rotate&scheduled=1', status_code=303)


def rotation_card(request, state, t, part='rotate'):
    iface = state['interface']
    rotation = state.get('rotation') or {}
    clients = state.get('clients', [])
    routers = sum(1 for c in clients if c.get('subscription'))
    notice = ''
    for key, text in (('rotated', 'rot_done'), ('masked', 'mask_done'), ('scheduled', 'rot_scheduled' if part == 'rotate' else 'settings_saved')):
        if request.query_params.get(key) == '1':
            owners = ''
            if key != 'scheduled' and any(c.get('telegram_id') and c.get('owner_export') and not c.get('subscription')
                                          for c in clients):
                owners = ' ' + t('rot_owners_sent')
            notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t(text) + owners)}</span></p>'
    if part == 'guard':
        return (f'{notice}<section class="card settings-card rotation-card" id="guard"><div class="rotation-grid">'
                f'{watch_block(request, state, t)}{share_guard_block(request, state, t)}</div></section>')
    current = state.get('mask_profile', 'none')
    options = ''.join(f'<option value="{key}"{" selected" if key == current else ""}>{h(t("mask_" + key))} — {port}/udp</option>'
                      for key, port, _ in MASK_PROFILES)
    options = (f'<option value="none"{" selected" if current in ("none", "") else ""}>{h(t("mask_none"))}</option>' + options
               + f'<option value="custom"{" selected" if current == "custom" else ""}>{h(t("mask_custom"))}</option>')
    parts = set(rotation.get('parts') or ['port', 'obfuscation'])
    checks = lambda chosen: ''.join(
        f'<label class="check-field"><input type="checkbox" name="{p}" value="1"{" checked" if p in chosen else ""}><span>{h(t("rot_" + p))}</span></label>'
        for p in ROTATE_PARTS)
    days = ''.join(f'<option value="{d}"{" selected" if d == rotation.get("days", 0) else ""}>{h(t("rot_every_" + str(d)))}</option>'
                   for d in (0, 1, 3, 7, 14, 30))
    upcoming = conf_next_rotation(state)
    last = str(rotation.get('rotated_at') or '')
    try: last = last and page_when(datetime.fromisoformat(last).timestamp(), 'dt') + ' ' + zone_mark()
    except ValueError: last = ''
    return f'''{notice}<section class="card settings-card rotation-card" id="rotation">
      <div class="config-group-header"><div><h2>{h(t('rot_title'))}</h2><p>{h(t('rot_intro'))}</p></div></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('rot_routers').format(n=routers, total=len(clients)))}</span></p>
      <div class="rotation-grid">
        <form method="post" action="/servers/{h(iface)}/settings/review" class="rotation-block">{csrf(request)}{mb_hidden(kind='mask')}
          <div class="access-about"><h3>{icon('shield',17)}{h(t('mask_title'))}</h3><p class="access-hint">{h(t('mask_hint'))}</p></div><div class="access-body">
          <label class="field"><span>{h(t('mask_profile'))}</span><select name="profile" data-mask-profile>{options}</select></label>
          <div class="mask-custom" data-mask-custom{'' if current == 'custom' else ' hidden'}>
          <label class="field"><span>{h(t('mask_custom_port'))}</span><input name="custom_port" inputmode="numeric" value="{h(state.get('port', ''))}"></label>
          <label class="field"><span>{h(t('mask_custom_i1'))}</span><textarea name="custom_i1" rows="3" maxlength="16384" spellcheck="false"
          placeholder="&lt;b 0x…&gt;&lt;r 32&gt;">{h(state.get('mask_i1', ''))}</textarea></label></div>
          <label class="check-field"><input type="checkbox" name="clients" value="1" checked><span>{h(t('mask_clients'))}</span></label>
          <label class="check-field"><input type="checkbox" name="use_port" value="1"><span>{h(t('mask_port'))}</span></label>
          <button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('set_review'))}</button></div></form>
        <form method="post" action="/servers/{h(iface)}/settings/review" class="rotation-block">{csrf(request)}{mb_hidden(kind='rotate')}
          <div class="access-about"><h3>{icon('restart',17)}{h(t('rot_now_title'))}</h3><p class="access-hint">{h(t('rot_now_hint'))}</p></div><div class="access-body">
          {checks({'port', 'obfuscation'})}
          <p class="access-hint">{h(t('rot_last').format(when=last) if last else t('rot_never'))}</p>
          <button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('set_review'))}</button></div></form>
        <form method="post" action="/servers/{h(iface)}/rotate-schedule" class="rotation-block">{csrf(request)}
          <div class="access-about"><h3>{icon('calendar',17)}{h(t('rot_schedule'))}</h3><p class="access-hint">{h(t('rot_schedule_hint'))}</p></div><div class="access-body">
          <label class="field"><span>{h(t('rot_period'))}</span><select name="days">{days}</select></label>
          {checks(parts)}
          {f'<p class="access-hint">{h(t("set_next_rotation").format(when=conf_time(upcoming) + " " + zone_mark()))}</p>' if upcoming else ''}
          <button class="btn btn-secondary" type="submit">{h(t('rot_save'))}</button></div></form>
      </div></section>'''


def watch_block(request, state, t):
    watch = state.get('watch') or {}
    minutes = int(watch.get('minutes', 30) or 0)
    options = ''.join(f'<option value="{m}"{" selected" if m == minutes else ""}>{h(t("watch_off") if not m else t("watch_after").format(n=m))}</option>'
                      for m in (0, 15, 30, 60, 120))
    status = (f'<p class="access-state is-warn">{icon("alert",15)}{h(t("watch_silent_now"))}</p>' if watch.get('state') == 'silent'
              else f'<p class="access-hint">{h(t("watch_seen").format(n=watch.get("count", 0)))}</p>' if watch.get('seen') else '')
    return (f'<form method="post" action="/servers/{h(state["interface"])}/watch" class="rotation-block">{csrf(request)}'
            f'<div class="access-about"><h3>{icon("bell",17)}{h(t("watch_title"))}</h3><p class="access-hint">{h(t("watch_hint"))}</p></div><div class="access-body">'
            f'<label class="field"><span>{h(t("watch_minutes"))}</span><select name="minutes">{options}</select></label>'
            f'<label class="check-field"><input type="checkbox" name="rotate" value="1"{" checked" if watch.get("rotate") == "on" else ""}>'
            f'<span>{h(t("watch_rotate"))}</span></label>{status}'
            f'<button class="btn btn-secondary" type="submit">{h(t("watch_save"))}</button></div></form>')


SHARE_MODES = ('notify', 'disable', 'rekey', 'off')


def share_guard_block(request, state, t):
    mode = state.get('share_guard') or 'notify'
    options = ''.join(f'<option value="{m}"{" selected" if m == mode else ""}>{h(t("share_mode_" + m))}</option>' for m in SHARE_MODES)
    found = sum(1 for c in state.get('clients', []) if c.get('shared_at'))
    status = (f'<p class="access-state is-warn">{icon("users",15)}{h(t("share_found").format(n=found))}</p>' if found
              else f'<p class="access-hint">{h(t("share_none"))}</p>')
    return (f'<form method="post" action="/servers/{h(state["interface"])}/share-guard" class="rotation-block">{csrf(request)}'
            f'<div class="access-about"><h3>{icon("users",17)}{h(t("share_title"))}</h3><p class="access-hint">{h(t("share_hint"))}</p></div><div class="access-body">'
            f'<label class="field"><span>{h(t("share_mode"))}</span><select name="mode">{options}</select></label>{status}'
            f'<button class="btn btn-secondary" type="submit">{h(t("watch_save"))}</button></div></form>')


@app.post('/servers/{interface}/share-guard')
async def server_share_guard(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    mode = str(form.get('mode', ''))
    if mode not in SHARE_MODES: raise HTTPException(422)
    try: ctl('share-set', {'interface': interface, 'mode': mode})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('share_guard_changed', f'{interface}: {mode}')
    return RedirectResponse(f'/servers/{interface}/settings?part=guard&scheduled=1', status_code=303)


def share_block(request, name, obj, t):
    """One configuration, one device: what the server noticed about this client and the administrator's answer."""
    name_url = quote(name, safe='')
    shared = obj.get('shared') or {}
    mode = obj.get('share_guard') or 'notify'

    def button(action, label, style='btn-secondary'):
        return (f'<form method="post" action="/client/{name_url}/share" class="inline">{csrf(request)}'
                f'<input type="hidden" name="action" value="{action}">'
                f'<button class="btn {style} btn-small" type="submit">{h(t(label))}</button></form>')
    if mode == 'off':
        body = f'<p class="info-line">{icon("info",14)}<span>{h(t("share_off_server"))}</span></p>'
    elif shared.get('trusted'):
        body = (f'<p class="access-state">{icon("check",15)}{h(t("share_trusted"))}</p>'
                f'<div class="access-row">{button("check", "share_check")}</div>')
    elif shared.get('at'):
        note = shared.get('note') or {}
        when = utc_when(int(shared['at']))
        seen = ', '.join(str(x) for x in note.get('shown') or []) or '—'
        body = (f'<p class="access-state is-warn">{icon("users",15)}{h(t("share_seen").format(when=when, n=note.get("networks", 2)))}</p>'
                f'<p class="access-hint">{h(t("share_seen_where").format(addr=seen))} {h(t("share_done_" + str(note.get("action") or "notify")))}</p>'
                f'<div class="access-row">{button("clear", "share_clear")}{button("trust", "share_trust")}</div>')
    else:
        body = (f'<p class="access-state is-on">{icon("check",15)}{h(t("share_ok"))}</p>'
                f'<div class="access-row">{button("trust", "share_trust")}</div>')
    return (f'<div class="access-block" id="device-guard"><div class="access-about"><h3>{icon("users",17)}{h(t("share_title"))}</h3>'
            f'<p class="access-hint">{h(t("share_client_hint"))}</p></div><div class="access-body">{body}</div></div>')


@app.post('/client/{name}/share')
@app.post('/servers/{interface}/clients/{name}/share')
async def client_share(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    action = str(form.get('action', ''))
    if action not in ('clear', 'trust', 'check'): raise HTTPException(422)
    try: control(request, 'share-set', {'name': name, 'action': action})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('share_mark_changed', f'{selected_server(request)}/{name}: {action}')
    return RedirectResponse(scoped_client(request, name) + '#device-guard', status_code=303)


@app.post('/servers/{interface}/watch')
async def server_watch(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    try: minutes = int(form.get('minutes', 30))
    except (TypeError, ValueError): raise HTTPException(422) from None
    rotate_on = form.get('rotate') == '1'
    try: ctl('watch-set', {'interface': interface, 'minutes': minutes, 'rotate': rotate_on})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('server_settings_changed', f'{interface}: no-handshake signal {minutes} min' + (', rotate' if rotate_on else ''))
    return RedirectResponse(f'/servers/{interface}/settings?part=guard&scheduled=1', status_code=303)


@app.post('/servers/{interface}/probe')
async def server_probe(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try: result = ctl('probe', {'interface': interface, 'seconds': 15})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    audit_event('packet_probe', f'{interface}: in {result.get("incoming", 0)}, out {result.get("outgoing", 0)}')
    incoming, outgoing = int(result.get('incoming', 0)), int(result.get('outgoing', 0))
    verdict, tone = (('probe_none', 'is-warn') if not incoming else ('probe_no_answer', 'is-warn') if not outgoing else ('probe_ok', ''))
    sources = ''.join(f'<li><span class="mono">{h(addr)}</span> — {int(count)}</li>' for addr, count in result.get('sources', []))
    sizes = ', '.join(f'{int(size)} B × {int(count)}' for size, count in result.get('sizes', []))
    body = f'''<section class="card detail-card probe-card">
      <div class="section-title"><h2>{icon('activity',20)}{h(t('probe_title'))}: {h(interface)}, {int(result.get('port', 0))}/udp</h2></div>
      <div class="probe-numbers"><div><strong>{incoming}</strong><span>{h(t('probe_in'))}</span></div>
      <div><strong>{outgoing}</strong><span>{h(t('probe_out'))}</span></div><div><strong>{int(result.get('seconds', 15))} {'с' if lang == 'ru' else 's'}</strong><span>{h(t('probe_time'))}</span></div></div>
      <p class="bulk-notice {tone}" role="status">{icon('info',16)}<span>{h(t(verdict).format(port=result.get('port')))}</span></p>
      {f'<h3>{h(t("probe_sources"))}</h3><ul class="probe-list">{sources}</ul>' if sources else ''}
      {f'<p class="access-hint">{h(t("probe_sizes"))}: <span class="mono">{h(sizes)}</span></p>' if sizes else ''}
      <p class="access-hint">{h(t('probe_note').format(init=result.get('expected_init'), jmin=result.get('junk', ['?', '?'])[0], jmax=result.get('junk', ['?', '?'])[1]))}</p>
      <form method="post" action="/servers/{h(interface)}/probe">{csrf(request)}
      <button class="btn btn-primary" type="submit" data-busy-text="{h(t('probe_running'))}">{icon('activity',16)}{h(t('probe_again'))}</button>
      <a class="btn btn-secondary" href="/servers/{h(interface)}/overview">{h(t('back'))}</a></form>
    </section>'''
    return page(t('probe_title'), body, request)


@app.post('/client/{name}/{action}')
@app.post('/servers/{interface}/clients/{name}/{action}')
def client_operation(request: Request, name: str, action: str, csrf: str = Form(...), interface: str = ''):
    require_csrf(request, csrf)
    if action not in ('enable', 'disable', 'delete'):
        raise HTTPException(404)
    try:
        control(request,action, {'name': name})
        audit_event({'enable':'client_enabled','disable':'client_disabled','delete':'client_deleted'}[action],f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_prefix(request)+'/clients' if scoped_prefix(request) else '/', status_code=303)
