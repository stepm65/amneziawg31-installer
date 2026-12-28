# 1.17: the settings of a server in parts, a review of every change, the history and the three minutes to confirm.
CONF_PARTS = (('connect', 'globe'), ('access', 'network'), ('obf', 'shield'), ('rotate', 'restart'), ('guard', 'bell'),
              ('new', 'users'), ('history', 'clock'))
CONF_FORM = {'connect': ('endpoint', 'port', 'endpoint_domain', 'use_domain', 'dns', 'mtu'),
             'access': ('mode', 'uplink', 'client_to_client', 'client_subnet', 'host_access', 'mss_clamp', 'private_access', 'ipv6_block'),
             'obf': OBF_EDIT_FIELDS}
CONF_KEYS = (*CONF_FORM['connect'], *CONF_FORM['access'], *OBF_EDIT_FIELDS)
CONF_SWITCH = {'use_domain': 'dom', 'client_to_client': 'c2c', 'host_access': 'host', 'mss_clamp': 'mss', 'private_access': 'private', 'ipv6_block': 'ipv6'}
# Only the clients' files hold these: the server keeps running. The controller decides by the file it would write.
CONF_CLIENT_ONLY = ('endpoint', 'endpoint_domain', 'use_domain', 'dns', 'client_subnet', 'ipv6_block')
# What another server may take over: its address, port, headers and keys stay its own.
CONF_COPY = ('mtu', 'dns', 'mode', 'client_to_client', 'client_subnet', 'host_access', 'mss_clamp', 'private_access', 'ipv6_block',
             'Jc', 'Jmin', 'Jmax', 'ContentPaddingAddition', 'RandomTrailers', 'DisableCookies',
             'RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts')
CONF_SOURCES = ('panel', 'profile', 'copy', 'restore', 'rotate', 'schedule', 'silence', 'mask', 'timeout', 'revert')
CONF_SECRET = ('HeaderProtectionKey',)


def conf_url(iface, part='', **query):
    query = {**({'part': part} if part else {}), **query}
    return f'/servers/{iface}/settings' + ('?' + urlencode(query) if query else '')


def conf_values(state):
    """The present settings under the names of the form fields."""
    obf = state.get('obfuscation') or {}
    return {k: str((obf if k in OBF_EDIT_FIELDS else state).get(k) or '') for k in CONF_KEYS}


def conf_label(key, t):
    names = {'endpoint': 'public_endpoint', 'port': 'server_port', 'endpoint_domain': 'domain_label', 'dns': 'client_dns', 'mtu': 'mtu_label',
             'mode': 'server_mode', 'uplink': 'server_uplink', 'client_subnet': 'mask_default', 'server_key': 'rot_key'}
    return t(names[key]) if key in names else t(CONF_SWITCH[key] + '_label') if key in CONF_SWITCH else key


def conf_text(key, value, t):
    if key in CONF_SECRET: return '••••••' if value else '—'
    if value == '': return '—'
    if key == 'mode': return t(value)
    if key == 'client_subnet': return t('mask_subnet' if value == 'on' else 'mask_host')
    if key in CONF_SWITCH: return t(f'{CONF_SWITCH[key]}_{value}')
    return value + ('…' if key == 'server_key' else '')


def conf_time(ts, form='dt'):
    return link_stamp(ts, form)


def conf_sync(request, state):
    """The reminder on every page follows what the server says, also when another administrator saved the change."""
    if not is_admin(request) or 'settings_trial' not in state: return
    trial, kept = state['settings_trial'], request.session.get('settings_trial') or {}
    if trial: request.session['settings_trial'] = {'iface': state['interface'], **{k: trial.get(k, 0) for k in ('id', 'until', 'failed')}}
    elif kept.get('iface') == state['interface']: request.session.pop('settings_trial', None)


def conf_sync_all(request, servers):
    """The same from the list of servers: a way back that failed is told first."""
    if not is_admin(request): return
    for s in servers: conf_sync(request, s)
    for s in servers:
        if (s.get('settings_trial') or {}).get('failed'): conf_sync(request, s)


def conf_trial_note(request):
    trial = request.session.get('settings_trial') if is_admin(request) else None
    if not trial: return ''
    if not SERVER_RE.fullmatch(str(trial.get('iface', ''))) or not trial.get('id') or not trial.get('failed') and time.time() > trial.get('until', 0) + 60:
        request.session.pop('settings_trial', None)
        return ''
    t = lambda key: tr(lang_of(request), key)
    def button(action, label, style):
        return (f'<form method="post" action="/servers/{h(trial["iface"])}/settings/{action}">{csrf(request)}<input type="hidden" name="id" value="{int(trial["id"])}">'
                f'<button type="submit" class="btn btn-{style} btn-small">{h(t(label))}</button></form>')
    text = t('set_trial_stuck' if trial.get('failed') else 'set_trial_note').format(server=trial['iface'], time=conf_time(trial['until'], 'ts') + ' ' + zone_mark())
    return (f'<div class="bulk-notice is-{"error" if trial.get("failed") else "warn"} conf-trial" role="alert">{icon("alert" if trial.get("failed") else "clock",17)}<span>{h(text)}</span>'
            f'<div class="conf-trial-buttons">{button("revert", "set_trial_back", "secondary")}{button("confirm", "set_trial_keep", "primary")}</div></div>')


def conf_shell(request, state, t, part, body):
    iface = state['interface']
    parts = [(k, g) for k, g in CONF_PARTS if is_admin(request) or k in ('connect', 'access')]
    rows = ''
    for k, _ in parts:
        on = k == part
        rows += (f'<a class="set-row{" is-open" if on else ""}" id="part-{k}" href="{h(conf_url(iface, "none" if on else k))}#part-{k}"{" aria-current=page" if on else ""}>'
                 f'<span>{h(t("set_part_" + k))}</span><b>{h(conf_brief(state, t, k))}</b><i>{h(t("row_close" if on else "row_open" if k == "history" else "row_edit"))}</i></a>')
        if on: rows += f'<div class="set-body client-detail">{body}</div>'
    return f'<nav class="cp conf set-rows" data-conf aria-label="{h(t("set_parts"))}">{rows}</nav>' if part == 'none' else f'<div class="cp conf set-rows" data-conf>{rows}</div>'


def conf_brief(state, t, part):
    """What is set now, in a few words, for the row of a part."""
    if part == 'connect': return f'UDP {state.get("port", "")} · MTU {state.get("mtu", "")}'
    if part == 'access': return t(state.get('mode', 'full'))
    if part == 'obf':
        values = conf_values(state)
        return 'AmneziaWG 3.1 · ' + t('set_obf_weak' if [values[f'H{n}'] for n in range(1, 5)] == ['1', '2', '3', '4'] else 'set_obf_ok')
    if part == 'rotate':
        profile, following = state.get('mask_profile') or 'none', conf_next_rotation(state)
        return t('mask_' + profile) + (' · ' + t('conf_next').format(when=conf_time(following, 'd')) if following else '')
    if part == 'guard':
        minutes = int((state.get('watch') or {}).get('minutes', 30) or 0)
        return t('conf_watch').format(n=minutes) if minutes else t('row_off')
    if part == 'new':
        known = next((x for x in state.get('routing_templates') or [] if x.get('id') == state.get('routing_default')), None)
        return template_name(known, t) if known else t('path_net_all')
    return t('conf_history')


def conf_form(request, state, t, part, body, values):
    """A part of the settings as one form. It only leads to the review: nothing is saved from here."""
    was = conf_values(state)
    known = {k: was[k] for k in CONF_FORM[part] if k not in CONF_SECRET}
    return (f'<form method="post" action="/servers/{h(state["interface"])}/settings/review" class="mb-stack conf-form" data-conf-form '
            f'data-was="{h(json.dumps(known))}" data-changed="{h(t("set_changed"))}">{csrf(request)}{mb_hidden(part=part)}{body}'
            f'<div class="mb-box" data-conf-changes hidden></div>'
            + mb_div('mb-foot', mb_link(conf_url(state['interface'], part), t('set_discard'), 'btn btn-secondary', 'restart'), mb_submit(t('set_review'))) + '</form>')


def conf_access(state, t):
    """1.20: under each access switch, whether its rules are on the server right now."""
    try: now = ctl('access-live', {'interface': state['interface']})
    except RuntimeError: return {}
    if not now.get('running'): return {'notice': mb_div('mb-box', h(t('live_stopped')))}
    def mark(tone, text): return f'<span class="mb-dot mb-{tone} conf-live">{h(text)}</span>'
    shown = {key: mark(*{'on': ('ok', t('live_ok')), 'off': ('ok', t('live_ok')), 'differs': ('down', t('live_differs'))}.get(value, ('unknown', t('live_unknown'))))
             for key, value in now['switches'].items()}
    if now.get('policy') == 'drop' and state.get('client_to_client') == 'on' and now['switches'].get('client_to_client') == 'on':
        shown['client_to_client'] += f'<small>{h(t("live_others"))}</small>'
    shown['ipv6_block'] = mark('poor', t('live_reissue').format(n=now['reissue'])) if now.get('reissue') else mark('ok', t('live_files'))
    if 'differs' in now['switches'].values():
        shown['notice'] = (f'<form method="post" action="/servers/{h(state["interface"])}/settings/rules" class="cp-notice cp-error conf-rules" data-confirm="{h(t("live_confirm"))}">'
                           f'<span>{h(t("live_notice"))}</span><span class="conf-rules-button">@@CSRF@@{mb_submit(t("live_apply"), "restart")}</span></form>')
    return shown


def conf_edit(request, state, t, lang, part, values, saved=True):
    """connect, access and obf: the fields with the values given (what is stored, or what comes back from the review)."""
    now = {**state, **{k: values[k] for k in CONF_KEYS if k not in OBF_EDIT_FIELDS and (values[k] or k not in CONF_SWITCH)}}
    obf = {k: values[k] for k in OBF_EDIT_FIELDS}
    if part == 'connect':
        body = mb_div('mb-cols', form_field('endpoint', now['endpoint'], t('public_endpoint')), form_field('port', now['port'], t('server_port')),
                      form_field('endpoint_domain', now['endpoint_domain'], t('domain_label'), t('domain_help'), required=False),
                      switch_field('use-domain', 'use_domain', 'dom', now, lang, order=('off', 'on')),
                      form_field('dns', now['dns'], t('client_dns'), t('client_dns_hint')), form_field('mtu', now['mtu'], t('mtu_label')))
        right = f'<span class="mb-dot mb-{"ok" if state.get("running") else "down"}">{h(t("vpn_running" if state.get("running") else "vpn_stopped"))}</span>'
        return mb_card(mb_title(t('set_part_connect'), 'globe', right), conf_form(request, state, t, part, body, values))
    if part == 'access':
        full = state.get('mode') == 'full'
        live = conf_access(state, t) if saved else {}
        fields = [switch_field('client-to-client', 'client_to_client', 'c2c', now, lang, live=live.get('client_to_client', '')), mask_field(now, t, server=True),
                  switch_field('host-access', 'host_access', 'host', now, lang, live=live.get('host_access', '')), switch_field('mss-clamp', 'mss_clamp', 'mss', now, lang, order=('off', 'on'), live=live.get('mss_clamp', '')),
                  *([switch_field('private-access', 'private_access', 'private', now, lang, live=live.get('private_access', '')),
                     switch_field('ipv6-block', 'ipv6_block', 'ipv6', now, lang, order=('off', 'on'), live=live.get('ipv6_block', ''))] if full else [])]
        body = (f'<div id="server-mode" class="conf-mode" data-mode-box data-mode="{h(state.get("mode", "full"))}" data-uplink="{h(state.get("uplink", ""))}">'
                f'{mode_choice(now.get("mode", "full"), t, "settings")}{mb_div("mb-cols", uplink_field(now.get("uplink", ""), t, "settings-uplink"))}'
                f'<p class="info-line">{icon("info",14)}<span>{h(t("mode_change_note"))}</span></p></div>' + mb_div('mb-cols', *fields))
        return split_notice(state, t, link=False) + live.get('notice', '').replace('@@CSRF@@', csrf(request)) + mb_card(mb_title(t('set_part_access'), 'network'), conf_form(request, state, t, part, body, values))
    static = [obf[f'H{n}'] for n in range(1, 5)] == ['1', '2', '3', '4']
    timers = [k for k in OBF_EDIT_FIELDS[-5:] if obf[k]]
    optional = OBF_EDIT_FIELDS[-5:]
    fields = ''.join(form_field(k, obf[k], k, required=k not in optional) for k in OBF_EDIT_FIELDS if k not in ('RandomTrailers', 'DisableCookies'))
    fields += ''.join(mb_field(k, k, obf[k] or 'on', [('on', 'on'), ('off', 'off')]) for k in ('RandomTrailers', 'DisableCookies'))
    stats = mb_stats((t('set_obf_headers'), t('set_obf_static' if static else 'set_obf_random')), (t('set_obf_sizes'), ' · '.join(obf[f'S{n}'] or '—' for n in range(1, 5))),
                     (t('set_obf_junk'), f'{obf["Jc"]} · {obf["Jmin"]}–{obf["Jmax"]}'), (t('set_obf_timers'), t('set_obf_own' if timers else 'set_obf_default')))
    note = (f'<p class="obf-static-warning" role="alert">{icon("info",16)}{h(t("obf_static_warning"))}</p>' if static
            else mb_div('mb-box', h(t('set_obf_fine'))))
    opened = ' open' if any(values[k] != v for k, v in conf_values(state).items() if k in OBF_EDIT_FIELDS) else ''
    body = (stats + note + f'<div class="obf-generate-controls"><button class="btn btn-secondary" id="generate-obf" type="button">{icon("restart",16)}{h(t("generate"))}</button>'
            f'<label class="obf-timing-switch"><input type="checkbox" id="generate-timings"><span>{h(t("set_obf_with_timers"))}</span></label></div>'
            f'<details class="mb-expand" id="obfuscation"{opened}><summary>{h(t("set_obf_all").format(n=len(OBF_EDIT_FIELDS)))}</summary>'
            f'<p class="info-line">{h(t("advanced_hint"))}</p><div class="mb-cols" id="obfuscation-fields">{fields}</div></details>')
    state_mark = f'<span class="mb-dot mb-{"poor" if static else "ok"}">{h(t("set_obf_weak" if static else "set_obf_ok"))}</span>'
    return mb_card(mb_title(t('set_obf_title'), 'shield', state_mark), conf_form(request, state, t, part, body, values))


def conf_next_rotation(state):
    rotation = state.get('rotation') or {}
    last = max(str(rotation.get('rotated_at') or ''), str(rotation.get('since') or ''))
    if not rotation.get('days') or not last: return 0
    try: return int(datetime.fromisoformat(last).timestamp()) + int(rotation['days']) * 86400
    except (ValueError, TypeError): return 0


def conf_history(request, state, t, number):
    iface = state['interface']
    items = ctl('settings', {'interface': iface, 'action': 'log', **({'id': number} if number else {})})['log']
    def restore(item, style='secondary'):
        return (f'<form method="post" action="/servers/{h(iface)}/settings/review">{csrf(request)}{mb_hidden(part="history", restore=item["id"])}'
                f'<button type="submit" class="btn btn-{style} btn-small">{h(t("set_restore"))}</button></form>')
    def source(item):
        return t('set_src_' + item['source']) if item['source'] in CONF_SOURCES else item['source']
    if number:
        item = items[0]
        rows = [[h(conf_label(c['key'], t)), h(conf_text(c['key'], c['now'], t)), f'<b>{h(conf_text(c["key"], c["new"], t))}</b>'] for c in item['changes']]
        return mb_card(mb_title(t('set_part_history') + ' · ' + conf_time(item['at']), 'clock'), h(source(item) + ' · ' + item['actor']),
                       mb_table([t('set_param'), t('set_before'), t('set_became')], rows, t('set_none')), mb_div('mb-box', h(t('set_restore_hint'))),
                       mb_div('mb-foot', mb_link(conf_url(iface, 'history'), t('set_back'), 'btn btn-secondary'), restore(item, 'primary')))
    rows = []
    for item in items:
        names = [conf_label(c['key'], t) + ('' if c['key'] in (*CONF_SECRET, *CONF_SWITCH, 'mode', 'client_subnet') or len(item['changes']) > 3
                 else f' {conf_text(c["key"], c["now"], t)} → {conf_text(c["key"], c["new"], t)}') for c in item['changes']]
        what = ', '.join(names[:3]) + (' ' + t('set_more').format(n=len(names) - 3) if len(names) > 3 else '')
        rows.append([h(conf_time(item['at'])), f'{h(item["actor"])}<small>{h(source(item))}</small>', h(what), str(item['configs']),
                     mb_div('conf-row', mb_link(conf_url(iface, 'history', id=item['id']), t('set_compare')), restore(item))])
    others = [x['interface'] for x in server_list() if x.get('interface') != iface]
    copy_card = ''
    if others:
        copy_card = mb_card(mb_title(t('set_copy_title'), 'layers'), h(t('set_copy_hint')),
                            f'<form method="post" action="/servers/{h(iface)}/settings/copy" class="mb-stack">{csrf(request)}'
                            + mb_div('mb-cols', mb_field('target', t('set_copy_target'), others[0], [(x, x) for x in others]))
                            + mb_div('mb-foot', mb_submit(t('set_review'))) + '</form>')
    return mb_card(mb_title(t('set_part_history'), 'clock'),
                   mb_table([t('nx_time').format(tz=zone_mark()) if '{tz}' in t('nx_time') else t('nx_time'), t('set_who'), t('set_what'), t('set_configs'), ''], rows, t('set_no_history')),
                   mb_div('mb-box', h(t('set_history_hint')))) + copy_card


def conf_notices(request, state, t):
    q = request.query_params
    html = ''
    if q.get('saved') == '1':
        hint = 'set_saved_kept' if q.get('kept') == '1' else 'settings_saved_hint'
        html += (f'<div class="settings-success" role="status">{icon("check",20)}<div><strong>{h(t("settings_saved"))}</strong><p>{h(t(hint))}</p></div>'
                 f'<a class="btn btn-secondary btn-small" href="/servers/{h(state["interface"])}/clients">{h(t("clients"))}</a></div>')
    if q.get('trial') in ('kept', 'back'):
        html += f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("set_trial_" + ("kept" if q["trial"] == "kept" else "reverted")))}</span></p>'
    warning = q.get('domain', '')
    if warning in ('unresolved', 'mismatch') and state.get('endpoint_domain'):
        seen = [a for a in q.get('seen', '').split(',') if re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', a)][:4]
        html += conf_domain_note(warning, state['endpoint_domain'], state['endpoint'], seen, t)
    return html


def conf_domain_note(warning, domain, address, seen, t):
    key = 'dom_warn_mismatch_seen' if warning == 'mismatch' and seen else 'dom_warn_' + warning
    return (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>'
            f'{h(t(key).format(d=domain, ip=address, seen=", ".join(seen)))}</span></p>')


def conf_page(request, state, t, lang, part='', values=None):
    part = part or request.query_params.get('part') or 'connect'
    allowed = [k for k, _ in CONF_PARTS if is_admin(request) or k in ('connect', 'access')]
    if part not in (*allowed, 'none'): raise HTTPException(404)
    if part == 'none': body = ''
    elif part in CONF_FORM:
        body = conf_edit(request, state, t, lang, part, values or conf_values(state), saved=not values)
    elif part in ('rotate', 'guard'):
        body = rotation_card(request, state, t, part)
    elif part == 'new':
        body = routing_templates_card(request, state, t, lang) or mb_card(mb_title(t('route_tpl_default_title'), 'users'), mb_div('mb-box', h(t('set_new_split'))))
    else:
        number = request.query_params.get('id', '')
        if number and not re.fullmatch('[1-9][0-9]{0,9}', number): raise HTTPException(400)
        try: body = conf_history(request, state, t, int(number or 0))
        except RuntimeError as exc: return error_page(request, t('error'), exc, back=conf_url(state['interface'], 'history'))
    return page(t('server_settings'), conf_notices(request, state, t) + conf_shell(request, state, t, part, body), request)


# ------------------------------------------------------------------ review
def conf_review(request, state, t, part, changes, restart, manual, auto, form, extra='', live=0, total=0):
    """What a change does, before it is made: the same page for the settings, a rotation and a masking profile."""
    def names(items): return ', '.join(items[:40]) + (' ' + t('set_more').format(n=len(items) - 40) if len(items) > 40 else '')
    rows = [[h(label), h(now), f'<b>{h(new)}</b>', h(effect)] for label, now, new, effect in changes]
    people = ''
    if manual: people += f'<b>{h(t("set_manual"))} · {len(manual)}</b>{h(names(manual))}'
    if auto: people += f'<b>{h(t("set_auto"))} · {len(auto)}</b>{h(names(auto))}'
    body = mb_card(mb_title(t('set_review_title'), 'check'),
                   mb_stats((t('set_restart'), t('set_needed' if restart else 'set_not_needed')), (t('set_drop'), t('set_of').format(n=live, total=total) if restart else '0'),
                            (t('set_configs'), len(manual) + len(auto)), (t('set_self'), len(auto))),
                   mb_table([t('set_param'), t('set_before'), t('set_after'), t('set_effect')], rows, t('set_only_restart')), extra,
                   mb_div('mb-box', people) if people else '', form)
    return page(t('server_settings'), conf_shell(request, state, t, part, body), request)


def conf_live(state):
    now = time.time()
    clients = state.get('clients', [])
    return sum(1 for c in clients if c.get('enabled') and 0 <= now - int((c.get('stats') or {}).get('handshake') or 0) <= 180), len(clients)


def conf_action_review(request, state, t, form):
    """A rotation or a masking profile: the new values are made at the last moment, so the review names them only."""
    iface, clients = state['interface'], state.get('clients', [])
    live, total = conf_live(state)
    restart, unknown = t('set_eff_restart'), t('set_new_random')
    changes, kept = [], {}
    if form.get('kind') == 'rotate':
        parts = [p for p in ROTATE_PARTS if form.get(p) == '1']
        if not parts: return error_page(request, t('error'), t('set_pick_part'), back=conf_url(iface, 'rotate'))
        rows = {'port': (t('rot_port'), str(state['port']), t('set_new_port')), 'obfuscation': (t('set_part_obf'), t('set_current'), unknown),
                'key': (t('rot_key'), str(state.get('public_key', ''))[:8] + '…', unknown), 'client_keys': (t('rot_client_keys'), t('set_current'), unknown)}
        changes = [(*rows[p], restart) for p in parts]
        action, kept, restarts, touched = 'rotate', {p: '1' for p in parts}, True, clients
    else:
        profile = str(form.get('profile', ''))
        ports = {key: port for key, port, _ in MASK_PROFILES}
        if profile not in ('none', 'custom') and profile not in ports: raise HTTPException(422)
        now = state.get('mask_profile') or 'none'
        changes = [(t('mask_profile'), t('mask_' + now) if now in ('none', 'custom') or now in ports else now, t('mask_' + profile), t('set_eff_none'))]
        port = str(form.get('custom_port') or '') if profile == 'custom' else str(ports.get(profile, ''))
        moved = form.get('use_port') == '1' and profile != 'none' and port and port != str(state['port'])
        if moved: changes.append((t('server_port'), str(state['port']), port, restart))
        touched = clients if moved or (form.get('clients') == '1' and profile != 'none') else []
        action, restarts = 'mask', bool(moved)
        kept = {k: str(form[k]) for k in ('profile', 'custom_port', 'custom_i1', 'clients', 'use_port') if k in form}
    fields = (f'<form method="post" action="/servers/{h(iface)}/{action}" class="mb-stack">{csrf(request)}{mb_hidden(**kept)}'
              + mb_div('mb-foot', mb_link(conf_url(iface, 'rotate'), t('set_back'), 'btn btn-secondary'), mb_submit(t('set_apply_restart' if restarts else 'set_apply'))) + '</form>')
    return conf_review(request, state, t, 'rotate', changes, restarts, [c['name'] for c in touched if not c.get('subscription')],
                       [c['name'] for c in touched if c.get('subscription')], fields, live=live, total=total)


@app.post('/servers/{interface}/settings/review')
async def settings_review(request: Request, interface: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    part = form.get('part') if form.get('part') in dict(CONF_PARTS) else 'connect'
    source = form.get('source') if form.get('source') in ('copy', 'restore') else 'panel'
    try:
        state = ctl('list', {'interface': interface})
        if form.get('kind') in ('rotate', 'mask'): return conf_action_review(request, state, t, form)
        sent = {k: str(form[k]).strip() for k in CONF_KEYS if k in form}
        if form.get('restore'):
            if not re.fullmatch('[1-9][0-9]{0,9}', str(form['restore'])): raise HTTPException(400)
            sent = ctl('settings', {'interface': interface, 'action': 'log', 'id': int(form['restore'])})['log'][0]['before']
            source = 'restore'
        if form.get('back'):
            return conf_page(request, state, t, lang, part, {**conf_values(state), **sent})
        return conf_change_review(request, state, t, part, sent, source)
    except RuntimeError as exc:
        return error_page(request, t('settings_error'), exc, back=conf_url(interface, part))


def conf_change_review(request, state, t, part, sent, source, extra=''):
    iface = state['interface']
    plan = ctl('settings', {'interface': iface, 'action': 'preview', **sent})
    changes = [(conf_label(c['key'], t), conf_text(c['key'], c['now'], t), conf_text(c['key'], c['new'], t) if c['key'] not in CONF_SECRET else t('set_new_random'),
                t('set_eff_none' if c['key'] in CONF_CLIENT_ONLY else 'set_eff_restart')) for c in plan['changes']]
    back = mb_link(conf_url(iface, part), t('set_back'), 'btn btn-secondary')
    if not changes and not plan['restart']:
        return page(t('server_settings'), conf_shell(request, state, t, part, mb_card(mb_title(t('set_review_title'), 'check'),
                    mb_div('mb-box', h(t('set_nothing'))), mb_div('mb-foot', back))), request)
    if plan.get('domain_warning'):
        extra += conf_domain_note(plan['domain_warning'], sent.get('endpoint_domain') or state.get('endpoint_domain', ''), sent.get('endpoint') or state['endpoint'],
                                  plan.get('domain_seen') or [], t)
    if part in CONF_FORM:                       # the edited values come back with the reader
        back = f'<button type="submit" class="btn btn-secondary" name="back" value="1" formaction="/servers/{h(iface)}/settings/review" formnovalidate>{h(t("set_back"))}</button>'
    trial = mb_check('trial', t('set_trial_check'), plan['restart']) if changes else ''
    form = (f'<form method="post" action="/servers/{h(iface)}/settings" class="mb-stack">{csrf(request)}{mb_hidden(part=part, token=plan["token"], source=source, reviewed=1, **sent)}'
            + trial + mb_div('mb-foot', back, mb_submit(t('set_apply_restart' if plan['restart'] else 'set_apply'))) + '</form>')
    return conf_review(request, state, t, part, changes, plan['restart'], plan['manual'], plan['auto'], form, extra, plan['connected'], plan['total'])


@app.post('/servers/{interface}/settings/rules')
async def settings_rules(request: Request, interface: str):
    """Put the rules of the saved settings back: a restart of the server with a fresh file."""
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    try: ctl('access-apply', {'interface': interface})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'settings_error'), exc, back=conf_url(interface, 'access'))
    audit_event('server_restarted', interface)
    return RedirectResponse(conf_url(interface, 'access'), status_code=303)


@app.post('/servers/{interface}/settings/copy')
async def settings_copy(request: Request, interface: str):
    """The settings of this server for another one: straight to the review there."""
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    t = lambda key: tr(lang_of(request), key)
    target = str(form.get('target', ''))
    if not SERVER_RE.fullmatch(interface) or not SERVER_RE.fullmatch(target) or target == interface: raise HTTPException(400)
    try:
        origin, state = ctl('list', {'interface': interface}), ctl('list', {'interface': target})
        sent = {k: v for k, v in conf_values(origin).items() if k in CONF_COPY}
        # A DNS server inside the VPN is the server itself: its counterpart answers on the other one.
        network = ipaddress.ip_network(origin['subnet'])
        names = [state['server_ip'] if a == origin.get('server_ip') else a for a in re.split(r'[\s,;]+', sent['dns']) if a]
        names = [a for a in names if a == state.get('server_ip') or ipaddress.ip_address(a) not in network]
        if names: sent['dns'] = ', '.join(names)
        else: sent.pop('dns')
        note = mb_div('mb-box', h(t('set_copy_note').format(source=interface, target=target)))
        return conf_change_review(request, state, t, 'history', sent, 'copy', note)
    except (RuntimeError, ValueError) as exc:
        return error_page(request, t('settings_error'), exc, back=conf_url(interface, 'history'))


@app.post('/settings')
@app.post('/servers/{interface}/settings')
async def settings(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    payload = {k: str(form[k]) for k in CONF_KEYS if k in form}
    for key in ('token', 'source'):
        if form.get(key): payload[key] = str(form[key])
    if form.get('trial') == '1': payload['trial'] = True
    iface = selected_server(request)
    part = form.get('part') if form.get('part') in dict(CONF_PARTS) else ''
    try:
        result = control(request, 'settings', payload) or {}
    except RuntimeError as exc:
        return error_page(request, tr(lang, 'settings_error'), exc, back=conf_url(iface, part))
    changed = int(result.get('configs_changed', 0) or 0)
    if result.get('trial_until'):
        # The owners get their files once the change is confirmed, not three minutes before it may go away.
        request.session['settings_trial'] = {'iface': iface, 'id': int(result.get('trial_id') or 0), 'until': int(result['trial_until']), 'failed': 0}
        audit_event('server_settings_trial', f'{iface}: {changed} client configurations would change')
    else:
        audit_event('server_settings_changed', iface + (f': {changed} client configurations changed' if changed else ''))
    warning = str(result.get('domain_warning') or '')
    query = {'saved': '1'}
    if part: query['part'] = part
    if result.get('restarted') is False: query['kept'] = '1'
    if warning in ('unresolved', 'mismatch'): query['domain'] = warning
    seen = [a for a in result.get('domain_seen') or [] if re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', str(a))][:4]
    if warning == 'mismatch' and seen: query['seen'] = ','.join(seen)
    return RedirectResponse(f'/servers/{iface}/settings?' + urlencode(query, safe=','), status_code=303)


@app.post('/servers/{interface}/settings/{answer}')
async def settings_answer(request: Request, interface: str, answer: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if answer not in ('confirm', 'revert') or not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    number = str(form.get('id', ''))
    try: result = ctl('settings', {'interface': interface, 'action': answer, 'id': int(number) if re.fullmatch('[0-9]{1,15}', number) else 0})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'settings_error'), exc, back=conf_url(interface))
    request.session.pop('settings_trial', None)
    changed = int(result.get('configs_changed', 0) or 0)
    if answer == 'confirm':
        audit_event('server_settings_changed', interface + (f': {changed} client configurations changed' if changed else ''))
    else:
        audit_event('server_settings_changed', interface + ': the former settings are back')
    return RedirectResponse(conf_url(interface, trial='kept' if answer == 'confirm' else 'back'), status_code=303)
