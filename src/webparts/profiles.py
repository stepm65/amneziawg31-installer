# Server profiles (export, import, apply, undo) and the client routing form.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# Server profiles (0.37): export, import from a file, a text or another server, a preview of the changes
# with groups to tick, and one step back.
PROFILE_GROUP_ORDER = ('obfuscation', 'access', 'timers', 'network', 'routing')
PROFILE_SECRET_KEYS = ('HeaderProtectionKey',)


def profile_tab(request, t, lang):
    servers = [x for x in server_list() if SERVER_RE.fullmatch(x['interface'])]
    q = request.query_params
    notice = ''
    if q.get('applied') and SERVER_RE.fullmatch(q['applied']):
        n = int(q['changed']) if q.get('changed', '').isdigit() else 0
        text = t('prof_applied').format(server=q['applied']) + (' ' + t('prof_applied_reimport').format(n=n) if n else '')
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(text)}</span></p>'
    elif q.get('undone') and SERVER_RE.fullmatch(q['undone']):
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("prof_undone").format(server=q["undone"]))}</span></p>'
    rows = ''
    for x in servers:
        iface = x['interface']
        try: points = ctl('profile-undo-info', {'interface': iface}).get('points') or []
        except RuntimeError: points = []
        back = ''

        def describe(point):
            what = ', '.join(t('prof_group_' + g) for g in point.get('groups') or [] if g in PROFILE_GROUP_ORDER)
            src = t('prof_undo_from').format(server=point['source']) if point.get('source') and point['source'] != iface else t('prof_undo_file')
            return f'{src} · {what}'

        def undo_form(point, label, confirm, small=True):
            return (f'<form method="post" action="/servers/{h(iface)}/profile/undo" class="inline" data-confirm="{h(confirm)}">'
                    f'{csrf(request)}<input type="hidden" name="point" value="{h(point["id"])}">'
                    f'<button class="btn btn-secondary btn-small" type="submit">{h(label)}</button></form>')
        if points:
            newest = points[0]
            back = (f'<div class="profile-undo">{icon("restart",14)}<span>{h(t("prof_undo_point").format(at=nice_time(newest.get("at",""))[:16]))}'
                    f' · {h(describe(newest))}</span>{undo_form(newest, t("prof_undo"), t("prof_undo_confirm").format(server=iface))}</div>')
            if len(points) > 1:
                # 0.38: older points too; going back to one also takes back every import after it.
                older = ''.join(
                    f'<li><span><span class="mono">{h(nice_time(p.get("at",""))[:16])} UTC</span> · {h(describe(p))}</span>'
                    f'{undo_form(p, t("prof_undo_to"), t("prof_undo_to_confirm").format(server=iface, n=n + 2))}</li>'
                    for n, p in enumerate(points[1:]))
                back += (f'<details class="profile-history"><summary>{icon("clock",14)}{h(t("prof_history").format(n=len(points) - 1))}</summary>'
                         f'<ul>{older}</ul></details>')
        rows += (f'<div class="server-row profile-row"><div class="server-row-main"><span class="instance-nav-status '
                 f'{"is-up" if x.get("running") else "is-down"}" aria-hidden="true"></span>'
                 f'<div><strong>{h(iface)}</strong><small class="mono">{h(x["subnet"])} · UDP {h(x["port"])}</small></div></div>'
                 f'<div class="server-row-actions"><a class="btn btn-secondary btn-small" href="/servers/{h(iface)}/settings/profile" download>'
                 f'{icon("download",15)}{h(t("prof_export"))}</a>'
                 f'<a class="btn btn-primary btn-small" href="/servers/{h(iface)}/profile/import">{icon("upload",15)}{h(t("prof_import"))}</a></div>'
                 f'{back}</div>')
    return (f'{notice}<section class="maint-form-panel profiles-panel"><div class="profile-rows">{rows}</div>'
            f'<div class="profile-explain">'
            + ''.join(f'<div><strong>{icon(glyph,16)}{h(t("prof_tip_" + key))}</strong><p>{h(t("prof_tip_" + key + "_text"))}</p></div>'
                      for key, glyph in (('what', 'file'), ('where', 'server'), ('safe', 'restart')))
            + '</div></section>')


@app.get('/servers/{interface}/profile/import')
def profile_import_page(request: Request, interface: str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    servers = [x for x in server_list() if SERVER_RE.fullmatch(x['interface'])]
    if interface not in [x['interface'] for x in servers]: raise HTTPException(404)
    others = [x['interface'] for x in servers if x['interface'] != interface]
    options = ''.join(f'<option value="{h(o)}">{h(o)}</option>' for o in others)
    sources = (('file', 'upload', True), ('text', 'file', True), ('server', 'server', bool(others)))
    cards = ''.join(f'<label class="route-mode profile-source"><input type="radio" name="source" value="{key}"{" checked" if key == "file" else ""}'
                    f'{"" if ok else " disabled"}><span><strong>{icon(glyph,16)}{h(t("prof_src_" + key))}</strong>'
                    f'<small>{h(t("prof_src_" + key + "_hint") if ok else t("prof_src_server_none"))}</small></span></label>'
                    for key, glyph, ok in sources)
    back = '/maintenance?tab=profiles'
    body = f'''<section class="card detail-card profile-import">
      <div class="section-title"><div><span class="section-overline">PROFILE / IMPORT</span>
        <h2>{icon("upload",20)}{h(t("prof_import_title").format(server=interface))}</h2>
        <p class="section-subtitle">{h(t("prof_import_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="{back}">{icon("chevron-left",15)}{h(t("prof_back"))}</a></div>
      <form method="post" action="/servers/{h(interface)}/profile/preview" enctype="multipart/form-data" class="profile-form" data-profile-form>{csrf(request)}
        <fieldset class="route-modes route-modes-3"><legend class="sr-only">{h(t("prof_source"))}</legend>{cards}</fieldset>
        <div class="profile-panel" data-source-panel="file">
          <label class="profile-drop" data-profile-drop>
            <input type="file" name="profile_file" accept=".json,application/json" data-profile-file>
            {icon("upload",28)}<strong data-drop-label>{h(t("prof_drop"))}</strong><small>{h(t("prof_drop_hint"))}</small></label></div>
        <div class="profile-panel" data-source-panel="text">
          <label class="field"><span>{h(t("profile_content"))}</span>
          <textarea name="profile" rows="10" maxlength="200000" spellcheck="false" class="mono" placeholder='{{"format": "awg31-profile-v2", …}}'></textarea></label></div>
        <div class="profile-panel" data-source-panel="server">
          <label class="field"><span>{h(t("prof_src_server_pick"))}</span><select name="from">{options}</select>
          <small>{h(t("prof_src_server_note"))}</small></label></div>
        <div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("route_tpl_cancel"))}</a>
          <button class="btn btn-primary" type="submit">{icon("search",16)}{h(t("prof_show_changes"))}</button></div>
      </form></section>'''
    return page(t('prof_import_title').format(server=interface), body, request)


async def profile_from_form(request, form, interface):
    """The profile the person chose: an uploaded file, pasted text or another server's current profile."""
    source = str(form.get('source', '') or ('text' if form.get('profile') else 'file'))
    if source == 'server':
        other = str(form.get('from', ''))
        if not SERVER_RE.fullmatch(other) or other == interface: raise ValueError(tr(lang_of(request), 'prof_err_server'))
        return ctl('profile-export', {'interface': other}), other
    if source == 'file':
        upload = form.get('profile_file')
        if upload is None or not hasattr(upload, 'read'): raise ValueError(tr(lang_of(request), 'prof_err_nofile'))
        raw = await upload.read(200001)
        if len(raw) > 200000: raise ValueError(tr(lang_of(request), 'prof_err_big'))
        text = raw.decode('utf-8-sig', 'replace')
    else:
        text = str(form.get('profile', ''))
    if not text.strip(): raise ValueError(tr(lang_of(request), 'prof_err_empty'))
    try: profile = json.loads(text)
    except ValueError: raise ValueError(tr(lang_of(request), 'prof_err_json')) from None
    return profile, ''


def profile_value(key, value, t):
    if value in ('', None): return t('prof_value_none')
    if key in PROFILE_SECRET_KEYS: return str(value)[:6] + '…'
    if value in ('on', 'off'): return t('prof_on' if value == 'on' else 'prof_off')
    return str(value)


@app.post('/servers/{interface}/profile/preview')
@app.post('/servers/{interface}/settings/profile')
async def profile_preview_route(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try:
        profile, other = await profile_from_form(request, form, interface)
        result = ctl('profile-preview', {'interface': interface, 'profile': profile})
    except (RuntimeError, ValueError) as exc: return error_page(request, t('prof_err_title'), exc)
    same = result.get('same_server')
    groups = result.get('groups') or {}
    sections = ''
    total = 0
    for group in PROFILE_GROUP_ORDER:
        if group == 'routing':
            routing = result.get('routing')
            if routing is None: continue
            items = [(t('prof_tpl'), x) for x in routing.get('templates') or []] + [(t('prof_svc'), x) for x in routing.get('services') or []]
            changes = [(kind, x) for kind, x in items if x['state'] in ('add', 'replace')]
            listing = ''.join(f'<tr><td>{h(kind)}</td><td>{h(x["name"])}</td><td><span class="geo-chip is-{"ok" if x["state"] == "add" else "warn"}">'
                              f'{h(t("prof_state_" + x["state"]))}</span></td></tr>' for kind, x in changes)
            count = len(changes)
            # What stays as it is is counted, not listed.
            rest = [t('prof_rest_' + state).format(n=n) for state in ('same', 'builtin')
                    if (n := sum(1 for _, x in items if x['state'] == state))]
            table = ((f'<table class="profile-diff"><thead><tr><th>{h(t("prof_col_kind"))}</th><th>{h(t("route_tpl_name"))}</th>'
                      f'<th>{h(t("prof_col_result"))}</th></tr></thead><tbody>{listing}</tbody></table>' if changes else '')
                     + (f'<p class="profile-rest">{h(" · ".join(rest) if items else t("prof_routing_empty"))}</p>' if rest or not items else ''))
            note = t('prof_routing_note')
        else:
            info = groups.get(group) or {}
            if not info.get('present'): continue
            changes = info.get('changes') or []
            count = len(changes)
            listing = ''.join(f'<tr><td class="mono">{h(x["key"])}</td><td class="mono is-old">{h(profile_value(x["key"], x["now"], t))}</td>'
                              f'<td class="mono is-new">{h(profile_value(x["key"], x["new"], t))}</td></tr>' for x in changes)
            table = (f'<table class="profile-diff"><thead><tr><th>{h(t("prof_col_param"))}</th><th>{h(t("prof_col_now"))}</th>'
                     f'<th>{h(t("prof_col_new"))}</th></tr></thead><tbody>{listing}</tbody></table>' if changes else '')
            note = t('prof_note_' + group)
        total += count
        checked = count and (same or group != 'network')
        warn = ''
        if group == 'network' and result.get('port_taken'):
            warn = f'<p class="info-line is-warn">{icon("alert",14)}<span>{h(t("prof_port_taken").format(server=result["port_taken"]))}</span></p>'
        if group == 'network' and not same and count:
            warn += f'<p class="info-line">{icon("info",14)}<span>{h(t("prof_network_other"))}</span></p>'
        if group == 'obfuscation' and count:
            warn = f'<p class="info-line is-warn">{icon("alert",14)}<span>{h(t("prof_obf_warn").format(n=result.get("clients", 0)))}</span></p>'
        sections += (f'<section class="profile-group{"" if count else " is-same"}"><label class="profile-group-head">'
                     f'<input type="checkbox" name="groups" value="{group}"{" checked" if checked else ""}{"" if count else " disabled"}>'
                     f'<span><strong>{h(t("prof_group_" + group))}</strong><small>{h(note)}</small></span>'
                     f'<span class="profile-count{" is-zero" if not count else ""}">{h(t("prof_changes").format(n=count) if count else t("prof_no_changes"))}</span></label>'
                     f'{warn}{table}</section>')
    origin = (t('prof_origin_server').format(server=other) if other else
              t('prof_origin_file').format(server=result.get('source') or '?', at=nice_time(result.get('exported', ''))[:16] or '—',
                                           version=('v' + result['version']) if result.get('version') else t('prof_old_format')))
    head = (f'<div class="profile-route"><div><small>{h(t("prof_from"))}</small><strong>{h(origin)}</strong></div>{icon("arrow",20)}'
            f'<div><small>{h(t("prof_to"))}</small><strong class="mono">{h(interface)}</strong></div></div>')
    payload = json.dumps(profile, ensure_ascii=False, separators=(',', ':'))
    back = f'/servers/{h(interface)}/profile/import'
    if total:
        actions = (f'<p class="info-line">{icon("info",14)}<span>{h(t("prof_apply_note"))}</span></p>'
                   f'<div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("prof_back_choose"))}</a>'
                   f'<button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("prof_apply"))}</button></div>')
    else:
        actions = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("prof_nothing"))}</span></p>'
                   f'<div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("prof_back_choose"))}</a></div>')
    body = f'''<section class="card detail-card profile-preview">
      <div class="section-title"><div><span class="section-overline">PROFILE / PREVIEW</span>
        <h2>{icon("search",20)}{h(t("prof_preview_title"))}</h2><p class="section-subtitle">{h(t("prof_preview_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="/maintenance?tab=profiles">{icon("chevron-left",15)}{h(t("prof_back"))}</a></div>
      {head}
      <form method="post" action="/servers/{h(interface)}/profile/apply" class="profile-apply" data-confirm="{h(t("prof_apply_confirm").format(server=interface))}">{csrf(request)}
        <textarea name="profile" hidden>{h(payload)}</textarea><input type="hidden" name="from" value="{h(other)}">
        {sections}{actions}
      </form></section>'''
    return page(t('prof_preview_title'), body, request)


@app.post('/servers/{interface}/profile/apply')
async def profile_apply_route(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    groups = [g for g in form.getlist('groups') if g in PROFILE_GROUP_ORDER]
    lang = lang_of(request)
    if not groups: return error_page(request, tr(lang, 'prof_err_title'), ValueError(tr(lang, 'prof_err_groups')))
    other = str(form.get('from', ''))
    try:
        profile = json.loads(str(form.get('profile', '')))
        result = ctl('profile-apply', {'interface': interface, 'profile': profile, 'groups': groups,
                                       'note': other if SERVER_RE.fullmatch(other) else ''})
    except ValueError: return error_page(request, tr(lang, 'prof_err_title'), ValueError(tr(lang, 'prof_err_json')))
    except RuntimeError as exc: return error_page(request, tr(lang, 'prof_err_title'), exc)
    audit_event('profile_imported', f'{interface}: {",".join(groups)}' + (f' from {other}' if SERVER_RE.fullmatch(other) else ''))
    return RedirectResponse(f'/maintenance?tab=profiles&applied={interface}&changed={int(result.get("configs_changed") or 0)}', status_code=303)


@app.post('/servers/{interface}/profile/undo')
async def profile_undo_route(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    point = str(form.get('point', '') or '')
    if point and not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}', point): raise HTTPException(422)
    try: result = ctl('profile-undo', {'interface': interface, 'point': point})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'prof_err_title'), exc)
    audit_event('profile_undone', f'{interface}: {int(result.get("undone") or 1)} import(s)')
    return RedirectResponse(f'/maintenance?tab=profiles&undone={interface}', status_code=303)


def routing_from_form(form):
    mode = str(form.get('routing_mode', ''))
    return {} if mode not in ('except', 'only') else {
        'mode': mode, 'lan': form.get('routing_lan') == '1',
        'countries': str(form.get('routing_countries', ''))[:200],
        'asns': str(form.get('routing_asns', ''))[:300],
        'networks': str(form.get('routing_networks', ''))[:12000],
        'domains': str(form.get('routing_domains', ''))[:4000],
        'lists': ','.join(dict.fromkeys(str(x)[:40] for x in form.getlist('routing_lists')))[:600],
        'limit': str(form.get('routing_limit', '2000'))[:5]}


@app.post('/client/{name}/routing')
@app.post('/servers/{interface}/clients/{name}/routing')
async def client_routing(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    try: result = control(request, 'client-routing', {'name': name, 'routing': routing_from_form(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    if result.get('config_changed'):
        # The bot sends the new configuration to an owner allowed to get it.
        audit_event('client_routes_updated', f'{selected_server(request)}/{name}')
    request.session['cp_saved'] = [selected_server(request), name]
    return RedirectResponse(scoped_client(request, name) + '?routed=1#routing', status_code=303)


_before_catch_all('/client/{name}/routing', '/servers/{interface}/clients/{name}/routing',
                  '/client/{name}/routing/template', '/servers/{interface}/clients/{name}/routing/template',
                  '/client/{name}/routing/copy', '/servers/{interface}/clients/{name}/routing/copy',
                  '/client/{name}/routing/preview', '/servers/{interface}/clients/{name}/routing/preview',
                  '/client/{name}/routing/check', '/servers/{interface}/clients/{name}/routing/check')
