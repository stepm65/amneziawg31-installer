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
        boxes += f'<fieldset class="{tone(iface)}"><legend>{h(iface)}</legend>{rows}</fieldset>'
    search = f'<label class="table-search">{icon("search", 16)}<input type="search" data-group-search placeholder="{h(t("search_clients"))}" aria-label="{h(t("search_clients"))}"></label>' if len(clients) > 12 else ''
    members = (f'<form method="post" action="/groups/change" class="group-form">{known}<input type="hidden" name="action" value="members"><h3>{h(t("group_members"))}</h3>'
               f'<p class="info-line">{h(t("group_members_hint"))}</p>{search}<div class="group-members">{boxes}</div>'
               f'<div class="set-save"><button class="btn btn-primary" type="submit">{h(t("save"))}</button></div></form>' if clients else '')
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
        text = count_word(len(mine), lang, 'group_clients_n') + (' · ' + t('group_online').format(n=online) if online else '') if mine else t('group_empty')
        on = admin and name == opened
        way = '/groups' if on else '/groups?open=' + quote(name, safe='') + '#group' if admin else '/clients?group=' + quote(name, safe='')
        rows += (f'<a class="set-row maint-part{" is-open" if on else ""}"{" id=group" if on else ""} href="{h(way)}"><span>{h(name)}</span><b>{h(text)}</b>'
                 f'<i>{h(t("row_opened" if on else "row_open"))}</i></a>')
        if on:
            link = f'<p><a href="/clients?group={h(quote(name, safe=""))}">{h(t("group_show"))}</a></p>' if mine else ''
            rows += f'<div class="maint-panel set-body">{link}{group_body(request, name, clients, t)}</div>'
    notice = f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("group_done_" + done))}</span></p>' if done in ('create', 'rename', 'members', 'delete') else ''
    make = (f'<form method="post" action="/groups" class="group-form group-line group-make">{csrf(request)}<label class="field" for="group-name"><span>{h(t("group_new_name"))}</span>'
            f'<input id="group-name" name="name" maxlength="32" required autocomplete="off" placeholder="{h(t("group_example"))}"></label>'
            f'<button class="btn btn-primary" type="submit">{h(t("group_create"))}</button></form>' if admin else '')
    listed = f'<div class="set-rows maint-rows group-list">{rows}</div>' if rows else f'<p class="every-none">{h(t("groups_none"))}</p>'
    return page(t('clients'), people_tabs('groups', t) + notice + f'<p class="info-line">{h(t("groups_about"))}</p>' + make + listed, request)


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
