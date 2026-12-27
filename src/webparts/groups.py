# 1.26: client groups, over all servers: make one, rename it, choose its clients, delete it. A group is a name that its
# clients carry; one without clients is remembered by the root helper (awg31admin.group_set).


def groups_all():
    try: found = ctl('groups', {})
    except RuntimeError: return {}
    if not isinstance(found, dict) or not isinstance(found.get('groups'), list): return {}
    return {'groups': [g for g in found['groups'] if isinstance(g, str) and g], 'clients': [c for c in found.get('clients') or [] if isinstance(c, dict)]}


def group_body(request, name, clients, t):
    """What an open group shows: its name, its clients, and the way to delete it."""
    known = f'<input type="hidden" name="name" value="{h(name)}">{csrf(request)}'
    boxes = ''
    for iface in dict.fromkeys(c['interface'] for c in clients):
        rows = ''
        for c in sorted((c for c in clients if c['interface'] == iface), key=lambda c: (c['group'] != name, c['name'].lower())):
            key, mine = f'{iface}/{c["name"]}', c['group'] == name
            other = f'<small>{h(c["group"])}</small>' if c['group'] and not mine else ''
            rows += (f'<label class="check-field" data-text="{h((c["name"] + " " + iface + " " + c["group"]).lower())}"><input type="checkbox" name="member" value="{h(key)}"{" checked" if mine else ""}>'
                     f'<span>{h(c["name"])}{other}</span></label>{f"""<input type="hidden" name="was" value="{h(key)}">""" if mine else ""}')
        boxes += f'<fieldset><legend>{h(iface)}</legend>{rows}</fieldset>'
    search = f'<label class="table-search">{icon("search", 16)}<input type="search" data-group-search placeholder="{h(t("search_clients"))}" aria-label="{h(t("search_clients"))}"></label>' if len(clients) > 12 else ''
    members = (f'<form method="post" action="/groups/change" class="group-form">{known}<input type="hidden" name="action" value="members"><h3>{h(t("group_members"))}</h3>'
               f'<p class="info-line">{h(t("group_members_hint"))}</p>{search}<div class="group-members">{boxes}</div>'
               f'<div class="dns-save"><button class="btn btn-primary" type="submit">{h(t("save"))}</button></div></form>' if clients else '')
    return (f'<form method="post" action="/groups/change" class="group-form group-line">{known}<input type="hidden" name="action" value="rename">'
            f'<label class="field"><span>{h(t("group_name"))}</span><input name="new_name" value="{h(name)}" maxlength="32" required autocomplete="off"></label>'
            f'<button class="btn btn-secondary" type="submit">{h(t("group_rename"))}</button></form>{members}'
            f'<form method="post" action="/groups/change" class="group-form group-line" data-confirm="{h(t("group_delete_confirm").format(name=name))}">{known}<input type="hidden" name="action" value="delete">'
            f'<p class="info-line">{h(t("group_delete_hint"))}</p><button class="btn btn-danger" type="submit">{h(t("group_delete"))}</button></form>')


@app.get('/groups')
def groups_page(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    found, admin, now = groups_all(), is_admin(request), time.time()
    names, clients = found.get('groups', []), found.get('clients', [])
    opened = request.query_params.get('open', '')
    done = request.query_params.get('done', '')
    rows = ''
    for name in names:
        mine = [c for c in clients if c['group'] == name]
        online = sum(1 for c in mine if c['enabled'] and now - c['last_handshake'] <= 180)
        way = '/groups?open=' + quote(name, safe='') + '#group'
        title = f'<a href="{h(way)}"><strong>{h(name)}</strong></a>' if admin else f'<strong>{h(name)}</strong>'
        rows += (f'<tr><td class="client-name">{icon("users", 16)}{title}</td><td class="mono">{len(mine)}</td><td class="mono">{online}</td>'
                 f'<td>{h(", ".join(dict.fromkeys(c["interface"] for c in mine)) or "—")}</td>'
                 + (f'<td class="actions-cell"><a class="btn btn-secondary btn-small" href="{h(way)}">{h(t("owner_open"))}</a></td>' if admin else '<td></td>') + '</tr>')
    if not rows: rows = f'<tr><td colspan="5"><div class="empty-state">{icon("users", 26)}<strong>{h(t("groups_none"))}</strong></div></td></tr>'
    notice = f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("group_done_" + done))}</span></p>' if done in ('create', 'rename', 'members', 'delete') else ''
    make = (f'<form method="post" action="/groups" class="group-form group-line group-make">{csrf(request)}<label class="field" for="group-name"><span>{h(t("group_new_name"))}</span>'
            f'<input id="group-name" name="name" maxlength="32" required autocomplete="off" placeholder="{h(t("group_example"))}"></label>'
            f'<button class="btn btn-primary" type="submit">{icon("plus", 16)}{h(t("group_create"))}</button></form>' if admin else '')
    one = (f'<section class="card owners-card" id="group"><div class="section-title"><h2>{icon("users", 20)}{h(opened)}</h2>'
           f'<a class="btn btn-secondary btn-small" href="/groups">‹ {h(t("groups"))}</a></div>{group_body(request, opened, clients, t)}</section>') if admin and opened in names else ''
    if one: return page(t('groups'), notice + one, request)
    return page(t('groups'), f'''{notice}<section class="card owners-card" id="groups"><div class="section-title"><div>
      <h2>{icon('users', 20)}{h(t('groups'))}</h2><p class="section-subtitle">{h(t('groups_about'))}</p></div></div>
      <div class="table-scroll"><table class="owners-table"><thead><tr><th>{h(t('group'))}</th><th>{h(t('groups_all_n'))}</th><th>{h(t('groups_online_n'))}</th><th>{h(t('owner_server'))}</th><th></th></tr></thead>
      <tbody>{rows}</tbody></table></div>{make}</section>''', request)


def group_done(request, data, done):
    try: result = ctl('group-set', data)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc, back='/groups')
    stay = '' if done == 'delete' else '&open=' + quote(str(result.get('name') or data['name']), safe='') + '#group'
    return RedirectResponse(f'/groups?done={done}{stay}', status_code=303)


@app.post('/groups')
async def group_create(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    return group_done(request, dict(action='create', name=str(form.get('name', ''))[:200]), 'create')


@app.post('/groups/change')
async def group_change(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    action = str(form.get('action', ''))
    if action not in ('rename', 'members', 'delete'): raise HTTPException(422)
    data = dict(action=action, name=str(form.get('name', ''))[:200])
    if action == 'rename': data['new_name'] = str(form.get('new_name', ''))[:200]
    if action == 'members':
        # Only what was changed on the page: clients that joined the group meanwhile stay in it.
        now, was = set(form.getlist('member')), set(form.getlist('was'))
        split = lambda keys: [dict(zip(('interface', 'name'), str(k).split('/', 1))) for k in sorted(keys) if '/' in str(k)]
        data.update(add=split(now - was), remove=split(was - now))
    return group_done(request, data, action)
