# Owners and importing clients from other panels.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


def ago_text(lang, seconds):
    'A short "12 s ago" for the presence column; the exact time stays in the tooltip.'
    seconds = max(0, int(seconds))
    for limit, size, unit in ((60, 1, 'unit_s'), (3600, 60, 'unit_m'), (86400, 3600, 'unit_h'), (None, 86400, 'unit_d')):
        if limit is None or seconds < limit:
            return tr(lang, 'ago').format(t=f'{seconds // size} {tr(lang, unit)}')


# ------------------------------------------------------------------ 0.20: owners with several devices
OWNER_ID_RE = re.compile(r'^o[0-9a-f]{10}$')
OWNER_KINDS = ('phone', 'laptop', 'tablet', 'router', 'tv')


def owners_all():
    try: result = ctl('owners', {})
    except RuntimeError: return []
    owners = result.get('owners') if isinstance(result, dict) else None
    return [o for o in owners if isinstance(o, dict) and OWNER_ID_RE.fullmatch(str(o.get('id', '')))] if isinstance(owners, list) else []


def owner_choice(form):
    """The owner picked in a client form; a bare Telegram ID (older forms, scripts) still works."""
    if 'owner_id' in form:
        owner = str(form.get('owner_id', '')).strip()
        if owner and not OWNER_ID_RE.fullmatch(owner): raise HTTPException(422, detail='Invalid owner')
        return {'owner_id': owner}
    if 'telegram_id' in form:
        return {'telegram_id': str(form.get('telegram_id', '')).strip()}
    return {}


def owner_devices_text(o, lang):
    count = int(o.get('device_count') or 0)
    return f'{count} / {o["max_devices"]}' if o.get('max_devices') else str(count)


def owner_select(owners, current, field_id, lang):
    options = [f'<option value="">{h(tr(lang, "owner_none"))}</option>']
    for o in owners:
        label = o['name'] + (f' · {o["telegram_id"]}' if o.get('telegram_id') else '') + f' ({owner_devices_text(o, lang)})'
        options.append(f'<option value="{h(o["id"])}"{" selected" if o["id"] == current else ""}>{h(label)}</option>')
    return (f'<label class="field" for="{field_id}"><span>{h(tr(lang, "owner"))}</span>'
            f'<select id="{field_id}" name="owner_id">{"".join(options)}</select>'
            f'<small>{h(tr(lang, "owner_hint"))} <a href="/owners">{h(tr(lang, "owners_manage"))}</a></small></label>')


def owner_state(o, lang):
    blocked = o.get('blocked') or ''
    key = {'quota': 'owner_state_quota', 'expired': 'owner_state_expired'}.get(blocked, 'owner_state_ok')
    return f'<span class="access-pill {"is-off" if blocked else "is-on"}">{h(tr(lang, key))}</span>'


def owner_traffic(o, lang, period=True):
    used = human_size(o.get('used_bytes') or 0)
    if not o.get('traffic_limit_bytes'):
        return used
    text = f'{used} / {human_size(o["traffic_limit_bytes"])}'
    return text + (f' {tr(lang, "owner_per_month")}' if period and o.get('quota_period') == 'monthly' else '')


def owner_form(request, o, servers, lang, action):
    t = lambda key: tr(lang, key)
    o = o or {}
    homes = ''.join(f'<option value="{h(x)}"{" selected" if o.get("home_server") == x else ""}>{h(x)}</option>' for x in servers)
    return f'''<form method="post" action="{h(action)}" class="owner-form">{csrf(request)}
      <div class="fields-grid">
        {form_field('name', o.get('name', ''), t('owner_name'), field_id=('owner-name-' + o.get('id', 'new')))}
        {form_field('telegram_id', o.get('telegram_id', ''), t('telegram_id'), t('owner_telegram_hint'), required=False, field_id=('owner-telegram-' + o.get('id', 'new')))}
        {form_field('quota_gib', gib_format(o.get('traffic_limit_bytes', 0)), t('owner_quota'), t('owner_quota_hint'), required=False, field_id=('owner-quota-' + o.get('id', 'new')))}
        {expiry_field(o.get('expires_at') or '', 'owner-expires-' + o.get('id', 'new'), lang)}
        {form_field('max_devices', str(int(o.get('max_devices') or 0)), t('owner_max'), t('owner_max_hint'), required=False, field_id=('owner-max-' + o.get('id', 'new')))}
        <label class="field" for="owner-home-{h(o.get('id', 'new'))}"><span>{h(t('owner_home'))}</span>
          <select id="owner-home-{h(o.get('id', 'new'))}" name="home_server"><option value="">{h(t('owner_home_first'))}</option>{homes}</select>
          <small>{h(t('owner_home_hint'))}</small></label>
        {form_field('comment', o.get('comment', ''), t('comment'), required=False, field_id=('owner-comment-' + o.get('id', 'new')))}
      </div>
      <label class="check-field"><input type="checkbox" name="quota_monthly" value="1"{' checked' if o.get('quota_period') == 'monthly' else ''}><span>{h(t('quota_monthly'))}</span></label>
      <label class="check-field"><input type="checkbox" name="self_add" value="1"{' checked' if o.get('self_add') else ''}><span>{h(t('owner_self_add'))}</span></label>
      {('<label class="check-field"><input type="checkbox" name="reset_used" value="1"><span>' + h(t('owner_reset')) + '</span></label>') if o.get('id') else ''}
      <button class="btn btn-primary" type="submit">{icon('check', 16)}{h(t('owner_save' if o.get('id') else 'owner_create'))}</button>
    </form>'''


def owner_payload(form):
    try: max_devices = int(str(form.get('max_devices', '0')).strip() or 0)
    except ValueError: raise HTTPException(422, detail='Invalid device maximum') from None
    return {'name': str(form.get('name', '')), 'telegram_id': str(form.get('telegram_id', '')).strip(),
            'comment': str(form.get('comment', '')), 'traffic_limit_bytes': gib_bytes(form.get('quota_gib', '0') or '0'),
            'quota_period': 'monthly' if form.get('quota_monthly') == '1' else '', 'expires_at': str(form.get('expires_at', '')),
            'max_devices': max_devices, 'self_add': form.get('self_add') == '1',
            'home_server': str(form.get('home_server', '')), 'reset_used': form.get('reset_used') == '1'}


def server_names():
    return [x['interface'] for x in server_list() if SERVER_RE.fullmatch(x.get('interface', ''))]


@app.get('/owners')
def owners_page(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    owners = owners_all()
    rows = ''.join(
        f'''<tr data-text="{h((o['name'] + ' ' + (o.get('telegram_id') or '') + ' ' + (o.get('comment') or '')).lower())}">
          <td class="client-name">{icon('users', 16)}<a href="/owners/{h(o['id'])}"><strong>{h(o['name'])}</strong></a>
            {('<small class="muted">' + h(o['comment']) + '</small>') if o.get('comment') else ''}</td>
          <td>{('<code>' + h(o['telegram_id']) + '</code>') if o.get('telegram_id') else '<span class="muted">—</span>'}</td>
          <td class="mono">{h(owner_devices_text(o, lang))}</td>
          <td class="mono">{h(owner_traffic(o, lang))}</td>
          <td class="mono">{h(utc_when(o.get('expires_at'), 'd') or '—')}</td>
          <td>{owner_state(o, lang)}</td>
          <td class="actions-cell"><a class="btn btn-secondary btn-small" href="/owners/{h(o['id'])}">{h(t('owner_open'))}</a></td></tr>'''
        for o in owners)
    if not rows:
        rows = (f'<tr><td colspan="7"><div class="empty-state">{icon("users", 26)}<strong>{h(t("owners_empty"))}</strong>'
                f'<span>{h(t("owners_empty_hint"))}</span></div></td></tr>')
    saved = request.query_params.get('deleted') == '1'
    body = (f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("owner_deleted"))}</span></p>' if saved else '') + f'''
    <section class="card owners-card" id="owners"><div class="section-title"><div>
      <span class="section-overline">OWNERS</span><h2>{icon('users', 20)}{h(t('owners'))}</h2>
      <p class="section-subtitle">{h(t('owners_hint'))}</p></div></div>
      <div class="table-scroll"><table class="owners-table"><thead><tr><th>{h(t('owner'))}</th><th>Telegram</th>
      <th>{h(t('owner_devices'))}</th><th>{h(t('traffic'))}</th><th>{h(t('expires'))}</th><th>{h(t('owner_state'))}</th><th></th></tr></thead>
      <tbody>{rows}</tbody></table></div>
      <details class="new-instance new-owner"><summary class="btn btn-primary">{icon('plus', 16)}{h(t('owner_new'))}</summary>
      <p class="info-line">{h(t('owner_new_hint'))}</p>{owner_form(request, None, server_names(), lang, '/owners')}</details>
    </section>'''
    return page(t('clients'), people_tabs('owners', t) + body, request)


@app.post('/owners')
async def owner_create(request: Request):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    try: result = ctl('owner-set', owner_payload(form))
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/owners/{result["owner"]["id"]}?saved=1', status_code=303)


def find_owner(owner_id):
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    found = next((o for o in owners_all() if o['id'] == owner_id), None)
    if not found: raise HTTPException(404)
    return found


@app.get('/owners/{owner_id}')
def owner_page(request: Request, owner_id: str):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    o = find_owner(owner_id)
    servers = server_names()
    now_ts = int(time.time())
    devices = ''.join(
        f'''<tr><td><code>{h(d['interface'])}</code></td>
          <td class="client-name">{icon('server', 16)}<a href="/servers/{h(d['interface'])}/clients/{quote(d['name'], safe='')}">{h(d['name'])}</a></td>
          <td><span class="access-pill {'is-on' if d.get('enabled') else 'is-off'}">{h(t('access_on' if d.get('enabled') else 'access_off'))}</span>
            {('<small class="access-note">' + h(t('owner_limit_note')) + '</small>') if str(d.get('disabled_reason') or '').startswith('owner_') else ''}</td>
          <td class="mono">{h(human_size(d.get('used_bytes') or 0))}</td>
          <td><small class="handshake">{h(ago_text(lang, now_ts - int(d['last_handshake'])) if d.get('last_handshake') else t('never'))}</small></td></tr>'''
        for d in o.get('devices', []))
    if not devices:
        devices = f'<tr><td colspan="5"><div class="empty-state"><span>{h(t("owner_no_devices"))}</span></div></td></tr>'
    limit = int(o.get('traffic_limit_bytes') or 0)
    share = min(100, round(100 * int(o.get('used_bytes') or 0) / limit)) if limit else 0
    full = bool(o.get('max_devices')) and int(o.get('device_count') or 0) >= int(o['max_devices'])
    kinds = ''.join(f'<option value="{k}">{h(t("kind_" + k))}</option>' for k in OWNER_KINDS)
    homes = ''.join(f'<option value="{h(x)}"{" selected" if (o.get("home_server") or servers[0] if servers else "") == x else ""}>{h(x)}</option>' for x in servers)
    add_device = (f'<p class="info-line">{icon("info", 14)}<span>{h(t("owner_full"))}</span></p>' if full else f'''
      <form method="post" action="/owners/{h(o['id'])}/device" class="owner-device-form">{csrf(request)}
      <div class="fields-grid">
        <label class="field" for="device-server"><span>{h(t('owner_server'))}</span><select id="device-server" name="interface">{homes}</select></label>
        <label class="field" for="device-kind"><span>{h(t('owner_kind'))}</span><select id="device-kind" name="kind">{kinds}</select></label>
        <label class="field" for="device-name"><span>{h(t('client_name'))}</span>
          <input id="device-name" name="name" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="32" placeholder="{h(t('owner_name_auto'))}"></label>
      </div>
      {('<label class="check-field"><input type="checkbox" name="owner_export" value="1" checked><span>' + h(t('owner_export')) + '</span></label>') if o.get('telegram_id') else ''}
      <button class="btn btn-primary" type="submit">{icon('plus', 16)}{h(t('owner_add_device'))}</button></form>''')
    notice = ''
    if request.query_params.get('saved') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("owner_saved"))}</span></p>'
    body = notice + f'''<div class="owner-detail">
    <section class="card owner-summary"><div class="section-title"><div>
      <span class="section-overline"><a href="/owners">{h(t('owners'))}</a></span>
      <h2>{icon('users', 20)}{h(o['name'])}</h2>
      <p class="section-subtitle">{h(o.get('comment') or '')}</p></div>{owner_state(o, lang)}</div>
      <div class="server-home-numbers owner-numbers">
        <div><strong>{h(owner_devices_text(o, lang))}</strong><span>{h(t('owner_devices'))}</span></div>
        <div><strong>{h(owner_traffic(o, lang, False))}</strong><span>{h(t('owner_traffic_month' if o.get('quota_period') == 'monthly' else 'owner_traffic_all'))}</span>
          {('<progress class="owner-meter" max="100" value="' + str(share) + '" aria-label="' + h(t('owner_quota')) + '">' + str(share) + '%</progress>') if limit else ''}</div>
        <div><strong>{h(utc_when(o.get('expires_at'), 'd') or t('owner_no_term'))}</strong><span>{h(t('expires'))}</span></div>
        <div><strong>{h(o.get('telegram_id') or '—')}</strong><span>Telegram{(' · ' + h(t('owner_self_add_on'))) if o.get('self_add') else ''}</span></div>
      </div></section>
    <section class="card owner-devices"><div class="section-title"><h2>{icon('server', 20)}{h(t('owner_devices'))}</h2></div>
      <div class="table-scroll"><table><thead><tr><th>{h(t('owner_server'))}</th><th>{h(t('name'))}</th><th>{h(t('access'))}</th>
      <th>{h(t('traffic'))}</th><th>{h(t('last_seen'))}</th></tr></thead><tbody>{devices}</tbody></table></div>
      <h3>{icon('plus', 17)}{h(t('owner_add_device'))}</h3>{add_device}</section>
    <section class="card owner-edit"><div class="section-title"><h2>{icon('settings', 20)}{h(t('owner_limits'))}</h2></div>
      <p class="info-line">{h(t('owner_limits_hint'))}</p>
      {owner_form(request, o, servers, lang, '/owners/' + o['id'])}
      <form method="post" action="/owners/{h(o['id'])}/delete" class="owner-delete" data-confirm="{h(t('owner_delete_confirm'))}">{csrf(request)}
      <button class="btn btn-danger" type="submit">{icon('trash', 16)}{h(t('owner_delete'))}</button></form></section></div>'''
    return page(o['name'], body, request)


@app.post('/owners/{owner_id}')
async def owner_update(request: Request, owner_id: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    try: ctl('owner-set', {'id': owner_id, **owner_payload(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/owners/{owner_id}?saved=1', status_code=303)


@app.post('/owners/{owner_id}/delete')
async def owner_remove(request: Request, owner_id: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    try: ctl('owner-delete', {'id': owner_id})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse('/owners?deleted=1', status_code=303)


@app.post('/owners/{owner_id}/device')
async def owner_device(request: Request, owner_id: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    iface = str(form.get('interface', ''))
    kind = str(form.get('kind', 'phone'))
    name = str(form.get('name', '')).strip()
    if not SERVER_RE.fullmatch(iface) or kind not in OWNER_KINDS or (name and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name)):
        raise HTTPException(422)
    try:
        made = ctl('owner-device-add', {'owner_id': owner_id, 'interface': iface, 'kind': kind, 'name': name,
                                        'owner_export': form.get('owner_export') == '1'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/servers/{made["interface"]}/clients/{quote(made["name"], safe="")}', status_code=303)


# ------------------------------------------------------------------ 0.21: clients from other panels
IMPORT_SKIP_REASONS = ('key_mismatch', 'key_exists', 'no_address', 'invalid')


def import_options(t, servers, chosen='', keep_keys=True, keep_addresses=True, create_owners=True):
    options = ''.join(f'<option value="{h(x)}"{" selected" if x == chosen else ""}>{h(x)}</option>' for x in servers)
    def box(name, on, label):
        return f'<label class="check-field"><input type="checkbox" name="{name}" value="1"{" checked" if on else ""}><span>{h(t(label))}</span></label>'
    return (f'<label class="field" for="import-server"><span>{h(t("import_target"))}</span>'
            f'<select id="import-server" name="interface">{options}</select></label>'
            + box('keep_keys', keep_keys, 'import_keep_keys') + box('keep_addresses', keep_addresses, 'import_keep_addresses')
            + box('create_owners', create_owners, 'import_create_owners'))


def import_where(text):
    """Paths and file names of a source as code, the words around them as text."""
    parts = re.split(r'(/[A-Za-z0-9_./-]+|\b[A-Za-z0-9_-]+\.(?:conf|db|json)\b|\bclientsTable\b)', text)
    return ''.join(f'<code>{h(x[:1]) + h(x[1:]).replace("/", "/<wbr>")}</code>' if n % 2 else h(x) for n, x in enumerate(parts))


def import_tab(request, t):
    servers = server_names()
    sources = ''.join(f'<li><strong>{h(t("import_src_" + key))}</strong><span>{import_where(t("import_where_" + key))}</span></li>'
                      for key in ('wg_easy', 'xui', 'amnezia', 'conf'))
    return f"""<section class="maint-form-panel import-panel">
      <h3>{icon('file', 19)}{h(t('import_title'))}</h3>
      <ul class="import-sources">{sources}</ul>
      <form method="post" action="/maintenance/import" enctype="multipart/form-data" class="import-form">{csrf(request)}
        <div class="import-setup">
          <div class="import-files">
            <span class="import-label">{h(t('import_files'))}</span>
            <label class="profile-drop file-drop" data-file-drop>
              <input id="import-files" type="file" name="files" multiple required data-file-input
                accept=".db,.json,.conf,.sqlite,.sqlite3,clientsTable,application/json,text/plain">
              {icon('upload', 26)}<strong data-file-label data-many="{h(t('import_files_many'))}">{h(t('import_drop'))}</strong>
              <small>{h(t('import_files_hint'))}</small></label>
            <ul class="file-drop-list" data-file-list hidden></ul>
          </div>
          <div class="import-target">{import_options(t, servers, servers[0] if servers else '')}</div>
        </div>
        <div class="import-footer"><p class="info-line">{icon('info', 14)}<span>{h(t('import_note'))}</span></p>
          <button class="btn btn-primary" type="submit" data-busy-text="{h(t('import_reading'))}">{icon('search', 16)}{h(t('import_preview'))}</button></div>
      </form></section>"""


def no_store(response):
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.post('/maintenance/import')
async def import_clients(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    form = await request.form(max_files=8, max_fields=1200, max_part_size=4 * 1024 * 1024)
    require_csrf(request, form.get('csrf', ''))
    if 'dns_lists' in form: return await dns_upload(request, form)
    servers = server_names()
    iface = str(form.get('interface', ''))
    if iface not in servers: raise HTTPException(422)
    keep_keys, keep_addresses, create_owners = (form.get(k) == '1' for k in ('keep_keys', 'keep_addresses', 'create_owners'))
    if 'records' in form:
        return no_store(import_apply(request, form, t, iface, keep_keys, keep_addresses, create_owners))
    files = []
    for item in form.getlist('files'):
        if not hasattr(item, 'read'): continue
        data = await item.read(awg31import.MAX_FILE + 1)
        if data: files.append((str(getattr(item, 'filename', '') or 'file')[:80], data))
    if not files: raise HTTPException(422)
    try: found = awg31import.parse(files)
    except (ValueError, sqlite3.Error) as exc:
        return error_page(request, t('import_error'), RuntimeError(str(exc)[:300]))
    if not found['clients']:
        return error_page(request, t('import_error'), RuntimeError(t('import_empty')))
    rows = ''.join(
        f"""<tr><td><input type="checkbox" class="peer-select" name="pick" value="{n}" checked aria-label="{h(c['name'])}"></td>
          <td class="client-name"><strong>{h(c['name'])}</strong>{('<small class="muted">' + h(c['source_name']) + '</small>') if c['source_name'] != c['name'] else ''}</td>
          <td class="mono">{h(c['address'] or '—')}</td>
          <td>{h(t('import_key_kept' if c['private_key'] and keep_keys else 'import_key_new'))}</td>
          <td><span class="access-pill {'is-on' if c['enabled'] else 'is-off'}">{h(t('access_on' if c['enabled'] else 'access_off'))}</span></td>
          <td class="mono">{h(utc_when(c['expires_at'], 'd') or '—')}</td>
          <td class="mono">{h(human_size(c['traffic_limit_bytes']) if c['traffic_limit_bytes'] else '—')}</td>
          <td>{h(c['owner'] or (('Telegram ' + c['telegram_id']) if c['telegram_id'] else '—'))}</td></tr>"""
        for n, c in enumerate(found['clients']))
    owners = ''.join(f'<li><strong>{h(o["name"])}</strong> · {h(t("owner_quota"))}: {h(human_size(o["traffic_limit_bytes"]) if o["traffic_limit_bytes"] else "—")}'
                     f' · {h(t("expires"))}: {h(utc_when(o["expires_at"], "d") or "—")}</li>' for o in found['owners'])
    warnings = ''.join(f'<p class="bulk-notice is-warn" role="alert">{icon("alert", 16)}<span>{h(t("import_warn_" + w))}</span></p>'
                       for w in found['warnings'])
    payload = json.dumps({'source': found['source'], 'clients': found['clients'], 'owners': found['owners']}, ensure_ascii=False)
    body = f"""<section class="card import-preview"><div class="section-title"><div>
      <span class="section-overline">{h(awg31import.SOURCES.get(found['source'], ''))}</span>
      <h2>{icon('users', 20)}{h(t('import_found').format(n=len(found['clients'])))}</h2>
      <p class="section-subtitle">{h(t('import_check'))}</p></div></div>{warnings}
      {('<div class="import-owners"><h3>' + h(t('import_owners')) + '</h3><ul>' + owners + '</ul></div>') if owners else ''}
      <form method="post" action="/maintenance/import">{csrf(request)}
      <textarea name="records" hidden>{h(payload)}</textarea>
      <div class="table-scroll"><table><thead><tr><th><input type="checkbox" id="select-all-peers" checked aria-label="{h(t('select_all'))}"></th>
        <th>{h(t('name'))}</th><th>{h(t('import_address'))}</th><th>{h(t('import_keys'))}</th><th>{h(t('access'))}</th>
        <th>{h(t('expires'))}</th><th>{h(t('quota'))}</th><th>{h(t('owner'))}</th></tr></thead><tbody>{rows}</tbody></table></div>
      <div class="import-options">{import_options(t, servers, iface, keep_keys, keep_addresses, create_owners)}</div>
      <div class="config-savebar"><span>{icon('info', 16)}{h(t('import_after'))}</span>
      <button class="btn btn-primary" type="submit" data-busy-text="{h(t('import_running'))}">{icon('check', 18)}{h(t('import_go'))}</button></div>
      </form></section>"""
    return no_store(page(t('maint_import'), body, request))


def import_apply(request, form, t, iface, keep_keys, keep_addresses, create_owners):
    try:
        found = json.loads(str(form.get('records', '')))
        picks = {int(x) for x in form.getlist('pick')}
    except (ValueError, TypeError):
        raise HTTPException(422) from None
    if not isinstance(found, dict) or not isinstance(found.get('clients'), list): raise HTTPException(422)
    chosen = [c for n, c in enumerate(found['clients']) if n in picks and isinstance(c, dict)]
    if not chosen: raise HTTPException(422)
    try:
        result = ctl('clients-import', {'interface': iface, 'source': str(found.get('source', '')), 'clients': chosen,
                                        'owners': found.get('owners') or [], 'keep_keys': keep_keys,
                                        'keep_addresses': keep_addresses, 'create_owners': create_owners})
    except RuntimeError as exc:
        return error_page(request, t('import_error'), exc)
    created = ''.join(f'<li><a href="/servers/{h(iface)}/clients/{quote(c["name"], safe="")}">{h(c["name"])}</a> '
                      f'<span class="mono">{h(c["ip"])}</span>{(" · " + h(t("import_key_kept"))) if c.get("kept_key") else ""}</li>'
                      for c in result.get('created', []))
    skipped = ''.join(f'<li><strong>{h(name)}</strong>: {h(t("import_skip_" + reason) if reason in IMPORT_SKIP_REASONS else reason)}</li>'
                      for name, reason in (result.get('skipped') or {}).items())
    body = f"""<section class="card import-result"><div class="section-title"><div>
      <h2>{icon('check', 20)}{h(t('import_done').format(n=len(result.get('created', [])), server=iface))}</h2>
      <p class="section-subtitle">{h(t('import_done_hint'))}</p></div></div>
      {('<p>' + h(t('import_owners_made').format(n=result.get('owners_created', 0))) + ' <a href="/owners">' + h(t('owners')) + '</a></p>') if result.get('owners_created') else ''}
      <ul class="import-list">{created}</ul>
      {('<h3>' + h(t('import_skipped')) + '</h3><ul class="import-list">' + skipped + '</ul>') if skipped else ''}
      <a class="btn btn-primary" href="/servers/{h(iface)}/clients">{h(t('clients'))}</a></section>"""
    return page(t('maint_import'), body, request)
