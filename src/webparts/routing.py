# A client's own routing, templates, service sets and network lists.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ------------------------------------------------------------------ 0.30: a client's own routing
ROUTE_LIMIT_CHOICES = (100, 500, 2000, 5000, 0)


def routing_rule(raw):
    try: rule = json.loads(raw) if isinstance(raw, str) and raw else raw or {}
    except ValueError: rule = {}
    return rule if isinstance(rule, dict) else {}


def routing_summary(obj, t, lang='ru'):
    """One line about what the client sends into the tunnel."""
    rule, info = routing_rule(obj.get('routing')), obj.get('routing_info') or {}
    if not rule.get('mode'): return ''
    n = int(info.get('count') or 0)
    form = ('one' if n == 1 else 'many') if lang != 'ru' else 'one' if n % 10 == 1 and n % 100 != 11 else 'few' if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else 'many'
    parts = [t('route_count_' + form).format(n=n)]
    if rule.get('countries') or rule.get('asns') or rule.get('lists'):
        accuracy = info.get('accuracy')
        if (rule.get('countries') or rule.get('lists')) and accuracy is not None and accuracy < 100:
            parts.append(t('route_accuracy' if rule.get('countries') else 'route_accuracy_lists').format(p=f'{accuracy:g}'))
        dates = info.get('geo') or {}
        codes = (rule.get('countries') or []) + (rule.get('asns') or [])
        if codes: parts.append(', '.join(f'{c.upper()} {dates[c]}' if dates.get(c) else c.upper() for c in codes))
    if rule.get('lists'):
        dates = info.get('geo') or {}
        parts.append(', '.join(f'{list_label(x, t)} {dates[x]}' if dates.get(x) else list_label(x, t) for x in rule['lists']))
    if info.get('missing'): parts.append(t('route_missing').format(c=', '.join(list_label(x, t) if '-' in x or x in ROUTE_SERVICE_LISTS else x.upper() for x in info['missing'])))
    if info.get('unresolved'): parts.append(t('route_unresolved').format(d=', '.join(info['unresolved'][:5])))
    return ' · '.join(parts)


# 0.34: ready sets of sites and company networks for popular services (ticked boxes fill the fields below).
ROUTE_SERVICES = (
    ('youtube', 'YouTube', ('youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be', 'youtubei.googleapis.com',
                            'i.ytimg.com', 'yt3.ggpht.com'), ('google',)),
    ('meta', 'Instagram · Facebook · WhatsApp', ('instagram.com', 'www.instagram.com', 'facebook.com', 'www.facebook.com',
                                                  'whatsapp.com', 'web.whatsapp.com'), ('facebook',)),
    ('telegram', 'Telegram', ('telegram.org', 'web.telegram.org', 't.me'), ('telegram',)),
    ('x', 'X (Twitter)', ('x.com', 'twitter.com', 'abs.twimg.com', 'pbs.twimg.com', 't.co'), ('twitter',)),
    ('chatgpt', 'ChatGPT', ('chatgpt.com', 'chat.openai.com', 'openai.com', 'api.openai.com', 'auth.openai.com',
                            'cdn.oaistatic.com', 'ab.chatgpt.com'), ()),
    ('claude', 'Claude', ('claude.ai', 'anthropic.com', 'api.anthropic.com', 'console.anthropic.com'), ()),
    ('discord', 'Discord', ('discord.com', 'discord.gg', 'discordapp.com', 'cdn.discordapp.com', 'gateway.discord.gg',
                            'media.discordapp.net'), ()),
    ('netflix', 'Netflix', ('netflix.com', 'www.netflix.com'), ('netflix',)),
)
# 0.36: ready lists of networks from runetfreedom/russia-blocked-geoip, shown as tick boxes (the service lists come with the sets above).
ROUTE_BLOCK_LISTS = ('ru-blocked-community', 're-filter', 'ru-blocked', 'ru-whitelist')
ROUTE_SERVICE_LISTS = ('telegram', 'google', 'facebook', 'twitter', 'netflix', 'cloudflare')
ROUTE_MODES = ('', 'except', 'only')


def list_label(key, t):
    text = t('route_list_' + key.replace('-', '_'))
    return text if not text.startswith('route_list_') else key


def template_name(x, t):
    """A built-in template is named in the panel's language; one the person saved keeps its name."""
    if x.get('builtin'):
        text = t('route_tpl_name_' + str(x.get('id', '')))
        if not text.startswith('route_tpl_name_'): return text
    return str(x.get('name', ''))


def service_sets(items=None):
    """The server's service sets (0.37: editable), or the built-in ones from an older controller."""
    if items: return [x for x in items if isinstance(x, dict) and x.get('name')]
    return [{'id': key, 'name': label, 'domains': list(domains), 'lists': list(lists)} for key, label, domains, lists in ROUTE_SERVICES]


def routing_fields(rule, t, modes_keys=ROUTE_MODES, extra='', services=None, iface=''):
    """The mode cards and the fields of a routing: the client card and the template editor share them."""
    mode = rule.get('mode') or ''
    modes = ''.join(
        f'<label class="route-mode"><input type="radio" name="routing_mode" value="{key}"{" checked" if key == mode else ""}>'
        f'<span><strong>{h(t("route_mode_" + (key or "server")))}</strong><small>{h(t("route_mode_" + (key or "server") + "_hint"))}</small></span></label>'
        for key in modes_keys)
    limit = int(rule['limit']) if str(rule.get('limit', '')).isdigit() else 2000
    limits = ''.join(f'<option value="{n}"{" selected" if n == limit else ""}>{h(t("route_limit_" + str(n)))}</option>'
                     for n in ROUTE_LIMIT_CHOICES)
    lan_checked = ' checked' if rule.get('lan') or not mode else ''
    domains_now = {d.lower() for d in rule.get('domains') or ()}
    lists_now = set(rule.get('lists') or ())
    services = ''.join(
        f'<label class="route-service"><input type="checkbox" data-route-service data-domains="{h(" ".join(x["domains"]))}" '
        f'data-lists="{h(" ".join(x["lists"]))}"{" checked" if set(x["domains"]) <= domains_now and set(x["lists"]) <= lists_now else ""}>'
        f'<span>{h(x["name"])}</span></label>'
        for x in service_sets(services))
    manage = (f'<a class="route-manage" href="/maintenance?tab=service-sets">{icon("settings",13)}{h(t("route_svc_manage"))}</a>'
              if iface else '')
    lists_state = (f'<a class="route-manage" href="/maintenance?tab=lists">{icon("restart",13)}{h(t("route_lists_state_link"))}</a>'
                   if iface else '')
    block_lists = ''.join(
        f'<label class="route-service route-list"><input type="checkbox" name="routing_lists" value="{key}"{" checked" if key in lists_now else ""}>'
        f'<span>{h(t("route_list_" + key.replace("-", "_")))}</span></label>' for key in ROUTE_BLOCK_LISTS)
    # The service lists come with the service sets: kept as hidden fields that the tick boxes add and remove.
    service_lists = ''.join(f'<input type="hidden" name="routing_lists" value="{h(key)}" data-service-list>'
                            for key in ROUTE_SERVICE_LISTS if key in lists_now)
    return f'''<fieldset class="route-modes route-modes-{len(modes_keys)}"><legend class="sr-only">{h(t("route_mode"))}</legend>{modes}</fieldset>
      <div class="route-fields">
        <div class="route-services"><span class="route-label">{h(t("route_lists"))}{lists_state}</span>
          <div class="route-service-list">{block_lists}</div><small>{h(t("route_lists_hint"))}</small></div>
        <div class="route-services" data-service-lists>{service_lists}<span class="route-label">{h(t("route_services"))}{manage}</span>
          <div class="route-service-list">{services}</div><small>{h(t("route_services_hint"))}</small></div>
        <div class="fields-grid route-grid">
          <div class="field route-countries"><label for="route-countries">{h(t("route_countries"))}</label>
            <input id="route-countries" name="routing_countries" type="text" autocomplete="off" spellcheck="false" maxlength="60" placeholder="ru, by"
             value="{h(', '.join(rule.get('countries') or []))}" data-country-input
             data-search="{h(t('route_country_search'))}" data-remove="{h(t('route_country_remove'))}" data-none="{h(t('route_country_none'))}">
            <small>{h(t("route_countries_hint"))}</small></div>
          <label class="field"><span>{h(t("route_asns"))}</span>
            <input name="routing_asns" type="text" autocomplete="off" spellcheck="false" maxlength="300" placeholder="AS13238"
             value="{h(', '.join(a.upper() for a in rule.get('asns') or []))}" data-route-asns><small>{h(t("route_asns_hint"))}</small></label>
          <label class="field"><span>{h(t("route_networks"))}</span>
            <textarea name="routing_networks" rows="3" spellcheck="false" placeholder="203.0.113.0/24">{h(chr(10).join(rule.get('networks') or []))}</textarea>
            <small>{h(t("route_networks_hint"))}</small></label>
          <label class="field"><span>{h(t("route_domains"))}</span>
            <textarea name="routing_domains" rows="3" spellcheck="false" placeholder="example.com" data-route-domains>{h(chr(10).join(rule.get('domains') or []))}</textarea>
            <small>{h(t("route_domains_hint"))}</small></label>
          <label class="field"><span>{h(t("route_limit"))}</span><select name="routing_limit">{limits}</select>
            <small>{h(t("route_limit_hint"))}</small></label>
        </div>
        <label class="check-field route-lan"><input type="checkbox" name="routing_lan" value="1"{lan_checked}><span>{h(t("route_lan"))}</span></label>
        {extra}
        <div class="route-preview" data-route-preview hidden>
          <div class="route-preview-result" data-route-preview-result aria-live="polite"
               data-routes="{h(t('route_preview_routes'))}" data-qr-yes="{h(t('route_preview_qr_yes'))}" data-qr-no="{h(t('route_preview_qr_no'))}"
               data-accuracy="{h(t('route_accuracy'))}" data-accuracy-lists="{h(t('route_accuracy_lists'))}" data-missing="{h(t('route_missing'))}" data-unresolved="{h(t('route_unresolved'))}"
               data-failed="{h(t('route_preview_failed'))}" data-same="{h(t('route_preview_server'))}"></div>
          <button class="btn btn-secondary btn-small" type="button" data-route-preview-run data-busy="{h(t('route_preview_busy'))}">{icon("activity",15)}{h(t("route_preview"))}</button>
        </div>
      </div>'''


def routing_card(request, name, obj, t, lang):
    name_url = quote(name, safe='')
    rule = routing_rule(obj.get('routing'))
    mode = rule.get('mode') or ''
    head = (f'<div class="section-title"><div><h2>{icon("route",20)}{h(t("route_title"))}</h2>'
            f'<p class="section-subtitle">{h(t("route_subtitle"))}</p></div></div>')
    if obj.get('server_mode') and obj.get('server_mode') != 'full':
        return f'<section class="card detail-card client-routing" id="routing">{head}<p class="info-line">{icon("info",14)}<span>{h(t("route_split_server"))}</span></p></section>'
    notice = ''
    if request.query_params.get('routed') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_saved"))}</span></p>'
    elif request.query_params.get('template') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_tpl_saved"))}</span></p>'
    elif request.query_params.get('copied', '').isdigit():
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>'
                  f'{h(t("route_copied").format(n=int(request.query_params["copied"])))}</span></p>')
    summary = routing_summary(obj, t, lang)
    current = (f'<p class="route-summary">{icon("info",14)}<span>{h(summary)}</span></p>' if summary else '')
    templates = obj.get('routing_templates') or []
    template_row = ''
    if templates:
        options = ''.join(f'<option value="{h(x["id"])}">{h(template_name(x, t))}</option>' for x in templates)
        data = json.dumps({x['id']: x['routing'] for x in templates}, ensure_ascii=False, separators=(',', ':'))
        template_row = (f'<div class="route-template" data-route-template hidden><label class="field"><span>{h(t("route_tpl_use"))}</span>'
                        f'<select data-route-template-select data-templates="{h(data)}"><option value="">—</option>{options}</select>'
                        f'<small>{h(t("route_tpl_use_hint"))}</small></label></div>')
    copy_form = ''
    if mode:
        try: others = [c for c in control(request, 'list').get('clients', []) if c.get('name') != name]
        except RuntimeError: others = []
        groups = sorted({c.get('group_name') for c in others if c.get('group_name')})
        if others:
            count = lambda g: sum(1 for c in others if c.get('group_name') == g)
            choice = (f'<optgroup label="{h(t("route_copy_groups"))}">'
                      + ''.join(f'<option value="group:{h(g)}">{h(g)} · {count(g)}</option>' for g in groups) + '</optgroup>' if groups else '')
            choice += (f'<optgroup label="{h(t("route_copy_clients"))}">'
                       + ''.join(f'<option value="client:{h(c["name"])}">{h(c["name"])}</option>' for c in others) + '</optgroup>')
            copy_form = (f'<form method="post" action="/client/{name_url}/routing/copy" class="route-copy" data-confirm="{h(t("route_copy_confirm"))}">'
                         f'{csrf(request)}<label class="field"><span>{h(t("route_copy"))}</span><select name="target" required>'
                         f'<option value="">—</option>{choice}</select><small>{h(t("route_copy_hint"))}</small></label>'
                         f'<button class="btn btn-secondary" type="submit">{icon("route",15)}{h(t("route_copy_run"))}</button></form>')
    save_template = (f'<details class="route-save-template"><summary>{icon("plus",14)}{h(t("route_tpl_save_open"))}</summary>'
                     f'<div class="route-save-template-row"><label class="field"><span>{h(t("route_tpl_name"))}</span>'
                     f'<input name="template_name" type="text" maxlength="40" autocomplete="off" placeholder="{h(t("route_tpl_name_ph"))}"></label>'
                     f'<button class="btn btn-secondary" type="submit" formaction="/client/{name_url}/routing/template">{h(t("route_tpl_save"))}</button></div>'
                     f'<small>{h(t("route_tpl_save_hint"))}</small></details>')
    return f'''<section class="card detail-card client-routing" id="routing">{head}{notice}{current}
      <form method="post" action="/client/{name_url}/routing" class="route-form" data-route-form data-mode="{mode}"
            data-preview-url="/client/{name_url}/routing/preview" data-lang="{h(lang)}">{csrf(request)}
      {template_row}{routing_fields(rule, t, extra=save_template, services=obj.get('routing_services'), iface=obj.get('interface') or selected_server(request))}
      <p class="info-line">{icon("info",14)}<span>{h(t("route_note"))}</span></p>
      <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("route_save"))}</button>
      </form>
      <form method="get" action="/client/{name_url}/routing/check" class="route-check" data-route-check
            data-tunnel="{h(t('route_check_tunnel'))}" data-direct="{h(t('route_check_direct'))}" data-failed="{h(t('route_preview_failed'))}"
            {" ".join(f'data-why-{k.replace("_", "-")}="{h(t("route_why_" + k))}"' for k in ROUTE_WHY)}>
        <label class="field"><span>{h(t("route_check"))}</span>
          <input name="q" type="text" autocomplete="off" spellcheck="false" maxlength="253" placeholder="youtube.com, 1.1.1.1" required>
          <small>{h(t("route_check_hint"))}</small></label>
        <button class="btn btn-secondary" type="submit">{icon("search",15)}{h(t("route_check_run"))}</button>
        <div class="route-check-result" data-route-check-result aria-live="polite"></div>
      </form>{copy_form}</section>'''


ROUTE_WHY = ('all', 'split', 'default', 'server', 'vpn_subnet', 'dns', 'site', 'network', 'lan', 'company', 'service', 'list',
             'list_merged', 'country', 'country_merged')


@app.post('/client/{name}/routing/preview')
@app.post('/servers/{interface}/clients/{name}/routing/preview')
async def client_routing_preview(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: result = control(request, 'client-routing', {'name': name, 'routing': routing_from_form(form), 'preview': True})
    except RuntimeError as exc: return JSONResponse({'error': controller_message(lang_of(request), exc)}, status_code=400)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


@app.get('/client/{name}/routing/check')
@app.get('/servers/{interface}/clients/{name}/routing/check')
def client_routing_check(request: Request, name: str, q: str = '', interface: str = ''):
    require_auth(request)
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: result = control(request, 'routing-check', {'name': name, 'query': q[:253]})
    except RuntimeError as exc: return JSONResponse({'error': controller_message(lang_of(request), exc)}, status_code=400)
    t = lambda key: tr(lang_of(request), key)
    for item in result.get('results') or []:
        if item.get('reason') in ('service', 'list', 'list_merged'): item['match'] = list_label(str(item.get('match', '')), t)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


@app.post('/client/{name}/routing/template')
@app.post('/servers/{interface}/clients/{name}/routing/template')
async def client_routing_template(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    title = str(form.get('template_name', '')).strip()[:40]
    try: control(request, 'routing-templates', {'action': 'save', 'name': title, 'routing': routing_from_form(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'{selected_server(request)}: {title} saved')
    return RedirectResponse(scoped_client(request, name) + '?template=1#routing', status_code=303)


def routing_apply(request, names, routing):
    """One routing for several clients; owners of the changed ones get the new configuration from the bot."""
    result = control(request, 'routing-batch', {'names': names, 'routing': routing})
    for changed in result.get('changed', []):
        audit_event('client_routes_updated', f'{selected_server(request)}/{changed}')
    return result


@app.post('/client/{name}/routing/copy')
@app.post('/servers/{interface}/clients/{name}/routing/copy')
async def client_routing_copy(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    kind, _, value = str(form.get('target', '')).partition(':')
    try:
        source = control(request, 'download', {'name': name})
        clients = control(request, 'list').get('clients', [])
        if kind == 'group': names = [c['name'] for c in clients if c.get('group_name') == value and c['name'] != name]
        elif kind == 'client' and any(c['name'] == value for c in clients) and value != name: names = [value]
        else: raise HTTPException(422)
        if not names: raise HTTPException(422)
        routing_apply(request, names, routing_rule(source.get('routing')))
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_client(request, name) + f'?copied={len(names)}#routing', status_code=303)


@app.post('/servers/{interface}/clients/bulk-routing')
async def clients_bulk_routing(request: Request, interface: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form.getlist('names')
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names)
            or any(not CLIENT_NAME_RE.fullmatch(n) for n in names)):
        raise HTTPException(422, detail='Invalid client selection')
    kind, _, value = str(form.get('source', '')).partition(':')
    try:
        if kind == 'server': routing = {}
        elif kind == 'template':
            listed = control(request, 'routing-templates', {'action': 'list'})
            chosen = next((x for x in listed.get('templates', []) if x['id'] == value), None)
            if not chosen: raise HTTPException(422)
            routing = chosen['routing']
        elif kind == 'client' and CLIENT_NAME_RE.fullmatch(value):
            routing = routing_rule(control(request, 'download', {'name': value}).get('routing'))
            if not routing: raise HTTPException(422)
        else: raise HTTPException(422)
        result = routing_apply(request, names, routing)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/servers/{interface}/clients?bulk=routing&changed={len(result.get("names", []))}', status_code=303)


def library_server():
    """Templates and service sets are shared by every server (0.40): any server's controller reads them."""
    names = server_names()
    if not names: raise HTTPException(404, detail='No servers yet')
    return names[0]


@app.post('/servers/{interface}/routing-templates')
async def server_routing_templates(request: Request, interface: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    action = str(form.get('action', ''))
    if action not in ('delete', 'default'): raise HTTPException(422)
    tid = str(form.get('id', ''))
    try: ctl('routing-templates', {'interface': interface, 'action': action, 'id': tid})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'{interface}: {action} {tid or "none"}')
    if action == 'delete': return RedirectResponse('/maintenance?tab=templates&saved=1', status_code=303)
    return RedirectResponse(f'/servers/{interface}/settings?part=new&templates=1', status_code=303)


@app.post('/routing/templates')
async def library_templates(request: Request):
    require_auth(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    tid = str(form.get('id', ''))
    if str(form.get('action', '')) != 'delete' or not re.fullmatch(r't[0-9a-f]{8}', tid): raise HTTPException(422)
    try: ctl('routing-templates', {'interface': library_server(), 'action': 'delete', 'id': tid})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'delete {tid}')
    return RedirectResponse('/maintenance?tab=templates&saved=1', status_code=303)


def routing_templates_card(request, state, t, lang):
    """The server keeps only the template its new clients get (0.40); the templates themselves are shared."""
    iface = state['interface']
    if state.get('mode') != 'full':
        return ''
    items = state.get('routing_templates') or []
    default = state.get('routing_default') or ''
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_tpl_updated"))}</span></p>'
              if request.query_params.get('templates') == '1' else '')
    options = ''.join(f'<option value="{h(x["id"])}"{" selected" if x["id"] == default else ""}>{h(template_name(x, t))}</option>' for x in items)
    return (f'{notice}<section class="card settings-card routing-default-card" id="routing-templates"><div class="config-group-header"><div>'
            f'<h2>{h(t("route_tpl_default_title"))}</h2><p>{h(t("route_tpl_default_hint"))}</p></div>'
            f'<div class="tpl-links"><a class="btn btn-secondary btn-small" href="/maintenance?tab=templates">{icon("route",14)}{h(t("route_tpl_title"))}</a>'
            f'<a class="btn btn-secondary btn-small" href="/maintenance?tab=service-sets">{icon("layers",14)}{h(t("route_svc_title"))}</a></div></div>'
            f'<form method="post" action="/servers/{h(iface)}/routing-templates" class="tpl-default-form">{csrf(request)}'
            f'<input type="hidden" name="action" value="default"><label class="field"><span>{h(t("route_tpl_default"))}</span>'
            f'<select name="id"><option value="">{h(t("route_tpl_default_none"))}</option>{options}</select></label>'
            f'<button class="btn btn-secondary" type="submit">{icon("check",15)}{h(t("watch_save"))}</button></form>'
            f'<p class="info-line">{icon("info",14)}<span>{h(t("route_tpl_shared_note"))}</span></p></section>')


def templates_panel(request, t, lang):
    """Maintenance → Routing → Templates (0.40): one list for every server, and which server gives which to new clients."""
    defaults, listed = {}, None
    for iface in server_names():
        try: listed = ctl('routing-templates', {'interface': iface, 'action': 'list'})   # also brings the server's own ones in
        except RuntimeError: continue
        if listed.get('default'): defaults.setdefault(listed['default'], []).append(iface)
    if listed is None:
        return f'<section class="maint-form-panel"><p class="info-line">{icon("info",14)}<span>{h(t("route_lib_no_servers"))}</span></p></section>'
    items = listed.get('templates') or []
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_tpl_updated"))}</span></p>'
              if request.query_params.get('saved') == '1' else '')
    rows = ''
    for x in items:
        mark = f'<span class="tpl-builtin">{h(t("route_tpl_builtin"))}</span>' if x.get('builtin') else ''
        if defaults.get(x['id']): mark += f'<span class="tpl-default">{h(t("route_tpl_default_on").format(servers=", ".join(defaults[x["id"]])))}</span>'
        edit = f'/routing/templates/{h(x["id"])}'
        rows += (f'<tr><td><a class="tpl-name" href="{edit}"><strong>{h(template_name(x, t))}</strong></a>{mark}</td>'
                 f'<td>{h(template_summary(x["routing"], t))}</td><td class="actions-cell"><div class="tpl-actions">'
                 f'<a class="btn btn-secondary btn-small" href="{edit}">{icon("file" if x.get("builtin") else "settings",14)}'
                 f'{h(t("route_tpl_open" if x.get("builtin") else "route_tpl_edit"))}</a>'
                 + ('' if x.get('builtin') else
                    f'<form method="post" action="/routing/templates" class="inline" '
                    f'data-confirm="{h(t("route_tpl_delete_confirm"))}">{csrf(request)}<input type="hidden" name="action" value="delete">'
                    f'<input type="hidden" name="id" value="{h(x["id"])}"><button class="btn btn-secondary btn-small" type="submit">'
                    f'{icon("trash",14)}{h(t("delete"))}</button></form>') + '</div></td></tr>')
    return (f'{notice}<section class="maint-form-panel lib-panel"><div class="lib-head"><h3>{icon("route",19)}{h(t("route_tpl_title"))}</h3>'
            f'<a class="btn btn-primary btn-small" href="/routing/templates/new">{icon("plus",15)}{h(t("route_tpl_new"))}</a></div>'
            f'<p class="info-line">{h(t("route_lib_tpl_intro"))}</p>'
            f'<div class="table-scroll"><table class="tpl-table"><thead><tr><th>{h(t("route_tpl_name"))}</th><th>{h(t("route_tpl_what"))}</th>'
            f'<th></th></tr></thead><tbody>{rows}</tbody></table></div></section>')


@app.get('/servers/{interface}/routing-templates/{tid}')
def routing_template_page_old(request: Request, interface: str, tid: str):
    """The editor moved to Maintenance → Routing (0.40): old links still open it."""
    if not SERVER_RE.fullmatch(interface) or not (tid == 'new' or re.fullmatch(r't[0-9a-f]{8}', tid)): raise HTTPException(404)
    return RedirectResponse(f'/routing/templates/{tid}', status_code=307)


@app.get('/routing/templates/{tid}')
def routing_template_page(request: Request, tid: str):
    """View or edit one routing template; a built-in one is saved as a copy under another name."""
    require_auth(request)
    if not (tid == 'new' or re.fullmatch(r't[0-9a-f]{8}', tid)): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    interface = library_server()
    try: listed = ctl('routing-templates', {'interface': interface, 'action': 'list'})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    found = next((x for x in listed.get('templates') or [] if x['id'] == tid), None)
    if tid != 'new' and not found: raise HTTPException(404)
    builtin = bool(found and found.get('builtin'))
    rule = (found or {}).get('routing') or {'mode': 'only', 'lan': False, 'limit': 2000}
    title = t('route_tpl_new') if not found else template_name(found, t)
    name_value = (template_name(found, t) + ' ' + t('route_tpl_copy_suffix')) if builtin else (found or {}).get('name', '')
    note = (f'<p class="info-line">{icon("info",14)}<span>{h(t("route_tpl_builtin_note"))}</span></p>' if builtin else '')
    back = '/maintenance?tab=templates'
    body = f'''<section class="card detail-card client-routing template-editor" id="routing">
      <div class="section-title"><div><span class="section-overline">ROUTING / TEMPLATE</span>
        <h2>{icon("route",20)}{h(title)}</h2><p class="section-subtitle">{h(t("route_tpl_editor_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="{back}">{icon("chevron-left",15)}{h(t("route_tpl_back"))}</a></div>
      {note}
      <form method="post" action="/routing/templates/save" class="route-form" data-route-form data-mode="{h(rule.get('mode') or 'only')}"
            data-preview-url="/routing/templates/preview" data-lang="{h(lang)}">{csrf(request)}
        <input type="hidden" name="id" value="{h('' if builtin or not found else found['id'])}">
        <label class="field template-name"><span>{h(t("route_tpl_name"))}</span>
          <input name="template_name" type="text" maxlength="40" required autocomplete="off" value="{h(name_value)}" placeholder="{h(t('route_tpl_name_ph'))}"></label>
        {routing_fields(rule, t, modes_keys=('except', 'only'), services=listed_services(interface), iface=interface)}
        <div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("route_tpl_cancel"))}</a>
          <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("route_tpl_save_as") if builtin else t("route_tpl_save"))}</button></div>
      </form></section>'''
    return page(title, body, request)


async def _template_save(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    title = str(form.get('template_name', '')).strip()[:40]
    tid = str(form.get('id', '') or '')
    if tid and not re.fullmatch(r't[0-9a-f]{8}', tid): raise HTTPException(422)
    try: ctl('routing-templates', {'interface': interface, 'action': 'save', 'id': tid, 'name': title, 'routing': routing_from_form(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'{title} saved')
    return RedirectResponse('/maintenance?tab=templates&saved=1', status_code=303)


@app.post('/routing/templates/save')
async def routing_template_save(request: Request):
    require_auth(request)
    return await _template_save(request, library_server())


@app.post('/servers/{interface}/routing-templates/save')
async def routing_template_save_old(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _template_save(request, interface)


async def _template_preview(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: result = ctl('client-routing', {'interface': interface, 'name': '', 'routing': routing_from_form(form), 'preview': True})
    except RuntimeError as exc: return JSONResponse({'error': controller_message(lang_of(request), exc)}, status_code=400)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


@app.post('/routing/templates/preview')
async def routing_template_preview(request: Request):
    require_auth(request)
    return await _template_preview(request, library_server())


@app.post('/servers/{interface}/routing-templates/preview')
async def routing_template_preview_old(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _template_preview(request, interface)


def template_summary(rule, t):
    mode = t('route_mode_' + rule.get('mode', 'except'))
    parts = []
    if rule.get('countries'): parts.append(', '.join(c.upper() for c in rule['countries']))
    if rule.get('lists'): parts.append(', '.join(list_label(x, t) for x in rule['lists']))
    if rule.get('asns'): parts.append(t('route_tpl_n_asns').format(n=len(rule['asns'])))
    if rule.get('domains'): parts.append(t('route_tpl_n_sites').format(n=len(rule['domains'])))
    if rule.get('networks'): parts.append(t('route_tpl_n_nets').format(n=len(rule['networks'])))
    return f'{mode} ' + ' · '.join(parts)


def listed_services(interface):
    try: return ctl('routing-services', {'interface': interface, 'action': 'list'}).get('services')
    except RuntimeError: return None


def routing_services_card(request, state, t):
    """Before 0.40 the server settings had the sets; they are in Maintenance → Routing now."""
    return ''


def service_sets_panel(request, t):
    """Maintenance → Routing → Service sets (0.40): the tick boxes of the routing fields, for every server."""
    try:
        interface = library_server()
        for iface in server_names():                                           # every server's own sets join the library first
            if iface != interface: ctl('routing-services', {'interface': iface, 'action': 'list'})
        listed = ctl('routing-services', {'interface': interface, 'action': 'list'})
    except HTTPException:
        return f'<section class="maint-form-panel"><p class="info-line">{icon("info",14)}<span>{h(t("route_lib_no_servers"))}</span></p></section>'
    except RuntimeError as exc:
        return f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(controller_message(lang_of(request), exc))}</span></p>'
    items, missing = listed.get('services') or [], listed.get('missing') or []
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_svc_updated"))}</span></p>'
              if request.query_params.get('saved') == '1' else '')
    rows = ''
    for x in items:
        mark = ''
        if x.get('builtin'): mark = f'<span class="tpl-builtin">{h(t("route_svc_changed" if x.get("changed") else "route_tpl_builtin"))}</span>'
        edit = f'/routing/services/{h(x["id"])}'
        what = [t('route_tpl_n_sites').format(n=len(x['domains']))] if x['domains'] else []
        what += [list_label(k, t) for k in x['lists']]
        rows += (f'<tr><td><a class="tpl-name" href="{edit}"><strong>{h(x["name"])}</strong></a>{mark}</td>'
                 f'<td>{h(" · ".join(what))}</td><td class="actions-cell"><div class="tpl-actions">'
                 f'<a class="btn btn-secondary btn-small" href="{edit}">{icon("settings",14)}{h(t("route_tpl_edit"))}</a>'
                 f'<form method="post" action="/routing/services" class="inline" '
                 f'data-confirm="{h(t("route_svc_delete_confirm").format(name=x["name"]))}">{csrf(request)}<input type="hidden" name="action" value="delete">'
                 f'<input type="hidden" name="id" value="{h(x["id"])}"><button class="btn btn-secondary btn-small" type="submit">'
                 f'{icon("trash",14)}{h(t("delete"))}</button></form></div></td></tr>')
    body = (f'<div class="table-scroll"><table class="tpl-table"><thead><tr><th>{h(t("route_tpl_name"))}</th><th>{h(t("route_svc_what"))}</th>'
            f'<th></th></tr></thead><tbody>{rows}</tbody></table></div>' if items else
            f'<p class="info-line">{icon("info",14)}<span>{h(t("route_svc_empty"))}</span></p>')
    changed = missing or any(x.get('changed') for x in items)
    reset = (f'<form method="post" action="/routing/services" class="tpl-foot" data-confirm="{h(t("route_svc_reset_confirm"))}">'
             f'{csrf(request)}<input type="hidden" name="action" value="reset"><p class="info-line">{icon("info",14)}<span>'
             f'{h(t("route_svc_reset_hint"))}</span></p><button class="btn btn-secondary" type="submit">{icon("restart",15)}{h(t("route_svc_reset"))}</button></form>'
             if changed else '')
    return (f'{notice}<section class="maint-form-panel lib-panel" id="routing-services"><div class="lib-head"><h3>{icon("layers",19)}{h(t("route_svc_title"))}</h3>'
            f'<a class="btn btn-primary btn-small" href="/routing/services/new">{icon("plus",15)}{h(t("route_svc_new"))}</a></div>'
            f'<p class="info-line">{h(t("route_lib_svc_intro"))}</p>{body}{reset}</section>')


async def _services_action(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    action = str(form.get('action', ''))
    if action not in ('delete', 'reset'): raise HTTPException(422)
    sid = str(form.get('id', ''))
    if action == 'delete' and not re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid): raise HTTPException(422)
    try: ctl('routing-services', {'interface': interface, 'action': action, 'id': sid})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_services_changed', f'{action} {sid}'.strip())
    return RedirectResponse('/maintenance?tab=service-sets&saved=1', status_code=303)


@app.post('/routing/services')
async def library_services(request: Request):
    require_auth(request)
    return await _services_action(request, library_server())


@app.post('/servers/{interface}/routing-services')
async def server_routing_services(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _services_action(request, interface)


@app.get('/servers/{interface}/routing-services/{sid}')
def routing_service_page_old(request: Request, interface: str, sid: str):
    if not SERVER_RE.fullmatch(interface) or not (sid == 'new' or re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid)): raise HTTPException(404)
    return RedirectResponse(f'/routing/services/{sid}', status_code=307)


@app.get('/routing/services/{sid}')
def routing_service_page(request: Request, sid: str):
    """Add or change one service set: its name, its sites and the ready networks of the service."""
    require_auth(request)
    if not (sid == 'new' or re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid)): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try: listed = ctl('routing-services', {'interface': library_server(), 'action': 'list'})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    found = next((x for x in listed.get('services') or [] if x['id'] == sid), None)
    if sid != 'new' and not found: raise HTTPException(404)
    item = found or {'id': '', 'name': '', 'domains': [], 'lists': []}
    lists = ''.join(f'<label class="route-service route-list"><input type="checkbox" name="lists" value="{key}"{" checked" if key in item["lists"] else ""}>'
                    f'<span>{h(list_label(key, t))}</span></label>' for key in ROUTE_SERVICE_LISTS)
    note = (f'<p class="info-line">{icon("info",14)}<span>{h(t("route_svc_builtin_note"))}</span></p>' if found and found.get('builtin') else '')
    back = '/maintenance?tab=service-sets'
    title = item['name'] or t('route_svc_new')
    body = f'''<section class="card detail-card client-routing template-editor service-editor">
      <div class="section-title"><div><span class="section-overline">ROUTING / SERVICE</span>
        <h2>{icon("route",20)}{h(title)}</h2><p class="section-subtitle">{h(t("route_svc_editor_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="{back}">{icon("chevron-left",15)}{h(t("route_svc_back"))}</a></div>
      {note}
      <form method="post" action="/routing/services/save" class="service-form">{csrf(request)}
        <input type="hidden" name="id" value="{h(item['id'])}">
        <div class="fields-grid">
          <label class="field"><span>{h(t("route_tpl_name"))}</span>
            <input name="name" type="text" maxlength="40" required autocomplete="off" value="{h(item['name'])}" placeholder="{h(t('route_svc_name_ph'))}"></label>
          <label class="field service-domains"><span>{h(t("route_domains"))}</span>
            <textarea name="domains" rows="7" spellcheck="false" placeholder="example.com&#10;cdn.example.com">{h(chr(10).join(item['domains']))}</textarea>
            <small>{h(t("route_svc_domains_hint"))}</small></label>
        </div>
        <div class="route-services"><span class="route-label">{h(t("route_svc_lists"))}</span>
          <div class="route-service-list">{lists}</div><small>{h(t("route_svc_lists_hint"))}</small></div>
        <div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("route_tpl_cancel"))}</a>
          <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("route_svc_save"))}</button></div>
      </form></section>'''
    return page(title, body, request)


async def _service_save(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    sid = str(form.get('id', '') or '')
    if sid and not re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid): raise HTTPException(422)
    name = str(form.get('name', '')).strip()[:40]
    service = {'id': sid, 'name': name, 'domains': str(form.get('domains', ''))[:4000],
               'lists': [str(x)[:40] for x in form.getlist('lists')][:10]}
    try: ctl('routing-services', {'interface': interface, 'action': 'save', 'service': service})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_services_changed', f'{name} saved')
    return RedirectResponse('/maintenance?tab=service-sets&saved=1', status_code=303)


@app.post('/routing/services/save')
async def routing_service_save(request: Request):
    require_auth(request)
    return await _service_save(request, library_server())


@app.post('/servers/{interface}/routing-services/save')
async def routing_service_save_old(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _service_save(request, interface)


GEO_COUNTRY_NAMES = {
    'ru': {'ru': 'Россия', 'by': 'Беларусь', 'kz': 'Казахстан', 'ua': 'Украина', 'us': 'США', 'de': 'Германия', 'cn': 'Китай',
           'nl': 'Нидерланды', 'fi': 'Финляндия', 'tr': 'Турция', 'ir': 'Иран'},
    'en': {'ru': 'Russia', 'by': 'Belarus', 'kz': 'Kazakhstan', 'ua': 'Ukraine', 'us': 'United States', 'de': 'Germany', 'cn': 'China',
           'nl': 'Netherlands', 'fi': 'Finland', 'tr': 'Türkiye', 'ir': 'Iran'}}


def geo_label(x, t, lang):
    if x['kind'] == 'list': return list_label(x['name'], t)
    if x['kind'] == 'company': return t('route_lists_company').format(asn=x['name'].upper())
    name = GEO_COUNTRY_NAMES.get(lang, GEO_COUNTRY_NAMES['en']).get(x['name'])
    return t('route_lists_country').format(name=name or x['name'].upper())


def routing_lists_panel(request, t, lang):
    """Ready lists, countries and companies (0.37; in Maintenance since 0.38, they are shared by every server):
    when each was downloaded, what failed, and a refresh now."""
    try: status = ctl('geo-status')
    except RuntimeError: return ''
    notice = ''
    q = request.query_params
    if q.get('lists') == '1':
        done, failed, changed = (int(q.get(k, '0')) if q.get(k, '0').isdigit() else 0 for k in ('done', 'failed', 'changed'))
        text = t('route_lists_refreshed').format(done=done, changed=changed)
        if failed: text += ' ' + t('route_lists_refresh_failed').format(n=failed)
        notice = (f'<p class="bulk-notice{" is-warn" if failed else ""}" role="status">{icon("alert" if failed else "check",16)}'
                  f'<span>{h(text)}</span></p>')
    rows = ''
    for x in status.get('items') or []:
        name = geo_label(x, t, lang)
        if x.get('missing'): chip, chip_text = 'is-muted', t('route_lists_missing')
        elif x.get('error'): chip, chip_text = 'is-bad', t('route_lists_error')
        elif x.get('stale'): chip, chip_text = 'is-warn', t('route_lists_stale')
        else: chip, chip_text = 'is-ok', t('route_lists_fresh')
        when = '—' if x.get('missing') else f'{nice_time(x.get("at", ""))[:16]} UTC'
        ago = '' if x.get('missing') else age_text(x.get('age'), t)
        error = (f'<small class="geo-error">{icon("alert",12)}<span>{h(t("route_lists_error_at").format(at=nice_time(x.get("error_at", ""))[:16]))}: '
                 f'{h(x["error"][:140])}</span></small>' if x.get('error') else '')
        used = []
        if x.get('clients'): used.append(t('route_lists_used_clients').format(n=x['clients']))
        if x.get('templates'): used.append(t('route_lists_used_templates').format(n=x['templates']))
        count = '—' if x.get('missing') else f'{int(x.get("count") or 0):,}'.replace(',', ' ')
        rows += (f'<tr class="{"is-missing" if x.get("missing") else ""}"><td><strong>{h(name)}</strong>{error}</td>'
                 f'<td><span class="geo-chip {chip}">{h(chip_text)}</span></td>'
                 f'<td class="num mono">{h(count)}</td>'
                 f'<td><span class="geo-when"><span class="mono">{h(when)}</span><small>{h(ago)}</small></span></td>'
                 f'<td><small>{h(", ".join(used)) or "—"}</small></td>'
                 f'<td class="actions-cell"><form method="post" action="/maintenance/lists/refresh" class="inline" data-busy-form>{csrf(request)}'
                 f'<input type="hidden" name="code" value="{h(x["code"])}"><button class="icon-btn geo-refresh" type="submit" '
                 f'title="{h(t("route_lists_download" if x.get("missing") else "route_lists_refresh_one"))}" '
                 f'aria-label="{h(t("route_lists_download" if x.get("missing") else "route_lists_refresh_one"))}: {h(name)}">'
                 f'{icon("download" if x.get("missing") else "restart",16)}</button></form></td></tr>')
    checked = status.get('checked') or ''
    foot = t('route_lists_auto').format(when=(nice_time(checked)[:16] + ' UTC') if checked else t('route_lists_never'))
    return (f'{notice}<section class="maint-form-panel lists-panel" id="routing-lists"><div class="lists-head">'
            f'<p class="info-line">{icon("info",14)}<span>{h(foot)}</span></p>'
            f'<form method="post" action="/maintenance/lists/refresh" class="inline" data-busy-form data-confirm="{h(t("route_lists_refresh_confirm"))}">{csrf(request)}'
            f'<button class="btn btn-primary" type="submit">{icon("restart",16)}{h(t("route_lists_refresh_all"))}</button></form></div>'
            f'<div class="table-scroll"><table class="tpl-table geo-table"><thead><tr><th>{h(t("route_lists_name"))}</th><th>{h(t("route_lists_state"))}</th>'
            f'<th class="num">{h(t("route_lists_count"))}</th><th>{h(t("route_lists_updated"))}</th><th>{h(t("route_lists_used"))}</th><th></th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div></section>')


@app.post('/maintenance/lists/refresh')
async def routing_lists_refresh(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    code = str(form.get('code', '') or '')
    if code and not re.fullmatch(r'[a-z]{2}|as[1-9][0-9]{0,9}|list-[a-z0-9-]{2,40}', code): raise HTTPException(422)
    try: result = ctl('geo-refresh', {'codes': [code]} if code else {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/maintenance?tab=lists&lists=1&done={len(result.get("done") or [])}'
                            f'&failed={len(result.get("failed") or []) + len(result.get("left") or [])}'
                            f'&changed={int(result.get("changed") or 0)}', status_code=303)
