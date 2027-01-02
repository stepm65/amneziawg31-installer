# The logs (1.19): one feed of all services, storage and clean-up, forwarding to a log server and errors in Telegram.
LG_HOURS = ('1', '24', '168', '720')
LG_LEVELS = ('all', 'warning', 'error')
LG_KEEP = {'journal': (168, 24, 1), 'audit': (30, 90, 180, 365), 'connections': (30, 7, 1, 0), 'traffic': (30, 7, 0), 'dns': (7, 1, 0)}
LG_DNS = (24, 48, 168, 720)
LG_GROUPS = ('panel', 'vpn', 'backup', 'audit')


def lg_t(request):
    lang = lang_of(request)
    return lambda key, **values: tr(lang, 'lg_' + key).format(**values) if values else tr(lang, 'lg_' + key)


def lg_choice(params):
    """The filters from the query string; anything unknown falls back to the default."""
    source = str(params.get('source', 'all'))
    if source not in ('all', 'panel', 'bot', 'helper', 'sampler', 'backup', 'kernel-check', 'kernel') and not re.fullmatch(r'server:awg(?:0|[1-9][0-9]?)', source): source = 'all'
    level, hours = str(params.get('level', 'all')), str(params.get('hours', '24'))
    return {'source': source, 'level': level if level in LG_LEVELS else 'all', 'hours': int(hours) if hours in LG_HOURS else 24,
            'query': ''.join(c for c in str(params.get('query', ''))[:100] if ord(c) >= 32)}


def lg_time(stamp):
    return page_when(stamp)


def lg_link(place, source):
    """Where the hint leads; the pages of one server only when the line is about that server."""
    iface = source.split(':', 1)[1] if source.startswith('server:') else ''
    if place in ('issues', 'ports'): return (f'/servers/{iface}/network?view=issues' if place == 'issues' else f'/servers/{iface}/ports') if iface else ''
    return {'checks': '/maintenance?tab=diagnostics', 'storage': '/maintenance?tab=log-storage', 'telegram': '/maintenance?tab=telegram'}.get(place, '')


def lg_entry(entry, lt, lang):
    text = entry['text']
    hint, place = log_hint(text, lang) if entry['level'] != 'info' else ('', '')
    link = lg_link(place, entry['source'])
    extra = ''
    if hint: extra += f'<div class="lg-hint">{h(hint)}{" " + mb_link(link, lt("open")) if link else ""}</div>'
    if entry['detail'] or len(text) > 400 or entry['count'] > 1:
        first = lt('since', t=lg_time(entry['first'])) if entry['count'] > 1 else ''
        extra += f'<details><summary>{h(lt("detail"))}{" · " + h(first) if first else ""}</summary><pre>{h(entry["detail"] or text)}</pre></details>'
    return (f'<li class="lg-row"><time title="{h(page_when(entry["at"], "dts"))}">{h(lg_time(entry["at"]))}</time><b class="lg-{entry["level"]}">{h(lt(entry["level"]))}</b><span>{h(log_source_name(entry["source"], lang))}</span>'
            f'<div class="lg-text">{h(text[:400] + ("…" if len(text) > 400 else ""))}{extra}</div>'
            + (f'<span class="lg-times">{h(lt("times", n=entry["count"]))}</span>' if entry['count'] > 1 else '<span></span>') + '</li>')


def lg_view(request, lt):
    lang, choice = lang_of(request), lg_choice(request.query_params)
    since = int(request.session.get('logs_from', 0))
    data = ctl('logs-view', dict(choice, since=since))
    servers = [s['interface'] for s in server_list() if SERVER_RE.fullmatch(s.get('interface', ''))]
    def select(name, items):
        return (f'<select name="{name}" aria-label="{h(items[0][1])}">'
                + ''.join(f'<option value="{h(str(v))}"{" selected" if str(v) == str(choice[name]) else ""}>{h(s)}</option>' for v, s in items) + '</select>')
    sources = [('all', lt('all'))] + [(k, log_source_name(k, lang)) for k in ('panel', 'bot', 'helper', 'sampler', 'backup', 'kernel-check', 'kernel')] + [(f'server:{i}', f'awg-quick@{i}') for i in servers]
    query = urlencode(choice)
    last = data['last_error']
    tiles = ''.join(f'<div><small>{h(a)}</small><strong{f" class={chr(34)}lg-{c}{chr(34)}" if c else ""}>{h(b)}</strong><small>{h(d)}</small></div>' for a, b, c, d in (
        (lt('errors'), str(data['errors']), 'error' if data['errors'] else '', ', '.join(log_source_name(s, lang) for s in data['error_sources'][:3]) or lt('week')),
        (lt('warnings'), str(data['warnings']), 'warning' if data['warnings'] else '', ''),
        (lt('last'), ago(int(last['at']), lang) if last else lt('none'), '', f'{lg_time(last["at"])} · {log_source_name(last["source"], lang)}' if last else ''),
        (lt('disk'), human_size(data['usage']), '', lt('whole'))))
    form = (f'<form method="get" action="/maintenance" data-auto class="an-bar">{mb_hidden(tab="logs")}<input name="query" value="{h(choice["query"])}" maxlength="100" placeholder="{h(lt("search"))}" aria-label="{h(lt("search"))}" spellcheck="false" autocomplete="off">'
            + select('source', sources) + select('level', [(k, lt('l_' + k)) for k in LG_LEVELS]) + select('hours', [(k, lt('h' + k)) for k in LG_HOURS])
            + f'<label class="check-field"><input type="checkbox" data-logs-auto><span>{h(lt("auto"))}</span></label><button class="btn btn-secondary an-apply" type="submit">{h(tr(lang, "an_apply"))}</button></form>')
    def action(value, title, glyph):
        return f'<button class="btn btn-secondary" type="submit" name="do" value="{value}">{icon(glyph, 16)}{h(title)}</button>'
    actions = (f'<form method="post" action="/maintenance/logs/view" class="inline">{csrf(request)}{mb_hidden(**choice)}<div class="nx-actions">'
               + (action('all', lt('showall'), 'eye') if since else action('hide', lt('hide'), 'eye'))
               + mb_link('/maintenance/logs/download?' + query, lt('download'), 'btn btn-secondary', 'download') + action('telegram', lt('telegram'), 'send') + '</div></form>')
    note = lt('shown', n=len(data['entries']), z=zone_mark()) + (lt('more', n=data['more']) if data['more'] else '') + (lt('cut') if data['cut'] else '')
    rows = ''.join(lg_entry(e, lt, lang) for e in data['entries'])
    return (mb_div('mb-stack', form, actions, mb_div('mb-box', h(lt('hidden', t=lg_time(since)))) if since else '')
            + f'<div class="mb-stack" data-log-live>{mb_div("an-tiles", tiles)}' + (f'<ul class="lg-list">{rows}</ul>' if rows else mb_div('mb-box', h(lt('empty')))) + f'<small>{h(note)}</small></div>')


def lg_password(lt):
    return f'<label class="field"><span>{h(lt("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'


def lg_storage(request, lt):
    data = ctl('logs-storage', {})
    journal, audit, keep = data['journal'], data['audit'], data['settings']
    def day(stamp): return page_when(stamp, 'd') if stamp else '—'
    def rows_of(n): return lt('s_rows', n=f'{n:,}'.replace(',', ' '))
    limit = ', '.join(x for x in (lt('size', n=journal['mb']) if journal['mb'] else '', lt('days', n=journal['days']) if journal['days'] else '') if x) or lt('by_system')
    oldest = datetime.fromisoformat(audit['oldest']).timestamp() if audit['oldest'] else 0
    facts = {'journal': (human_size(journal['bytes']), day(journal['oldest']), limit), 'audit': (f'{human_size(audit["bytes"])} · {rows_of(audit["rows"])}', day(oldest), lt('files30')),
             'connections': (rows_of(data['connections']['rows']), day(data['connections']['oldest']), lt('days', n=keep['retention_days'])),
             'traffic': (rows_of(data['traffic']['rows']), day(data['traffic']['oldest']), f'{keep["traffic_days"]} / ' + lt('days', n=keep['client_traffic_days'])),
             'dns': (f'{human_size(data["dns"]["bytes"])} · {rows_of(data["dns"]["rows"])}', day(data['dns']['oldest']), lt('days', n=data['dns']['hours'] // 24))}
    rows, dialogs = [], ''
    for key, (size, start, most) in facts.items():
        rows.append([f'<b>{h(lt(key))}</b><small>{h(lt(key + "_h"))}</small>', h(size), h(start), h(most),
                     f'<button type="button" class="btn btn-secondary" data-modal-open="lg-{key}">{icon("trash", 16)}{h(lt("clean"))}</button>'])
        unit = 'h' if key == 'journal' else 'd'
        choices = ''.join(f'<label class="check-field"><input type="radio" name="keep" value="{n}"{" checked" if i == 0 else ""}><span>{h(lt(f"k_{unit}{n}"))}'
                          + (f' <small>· {h(lt("free", n=human_size(journal["free"][str(n)])))}</small>' if key == 'journal' else '') + '</span></label>' for i, n in enumerate(LG_KEEP[key]))
        note = lt('n_audit', n=audit['old']) if key == 'audit' else lt('n_' + key)
        copy = {'journal': '/maintenance/logs/download?hours=720', 'audit': '/maintenance/audit.csv'}.get(key, '')
        dialogs += (f'<dialog id="lg-{key}" class="awg-modal awg-modal-small" aria-labelledby="lg-{key}-title"><div class="modal-header"><h2 id="lg-{key}-title">{icon("trash", 18)}{h(lt(key))}</h2>'
                    f'<button type="button" class="icon-btn modal-close" aria-label="{h(lt("cancel"))}">{icon("x", 20)}</button></div><div class="modal-body">'
                    f'<form method="post" action="/maintenance/logs/clean" class="mb-stack"{" data-confirm-op=logs-clean" if key in ("journal", "audit") else ""}>{csrf(request)}{mb_hidden(what=key)}<b>{h(lt("remove"))}</b><div>{choices}</div>'
                    f'<div class="mb-box"><span>{h(note)}</span><span>{h(lt("noted"))}</span></div>'
                    + (f'<div class="cp-line"><small>{h(lt("copy_vpn") if key == "journal" else "")}</small>{mb_link(copy, lt("copy"), "btn btn-secondary", "download")}</div>' if copy else '')
                    + (lg_password(lt) if key in ('journal', 'audit') else '')
                    + f'<div class="modal-footer"><button type="button" class="btn btn-secondary modal-close">{h(lt("cancel"))}</button><button type="submit" class="btn btn-danger">{icon("trash", 16)}{h(lt("clean"))}</button></div></form></div></dialog>')
    limits = (f'<form method="post" action="/maintenance/logs/limits" class="mb-stack lg-part" data-confirm-op="logs-limits">{csrf(request)}<h3>{h(lt("limits"))}</h3><small>{h(lt("limits_h"))}</small>'
              + mb_div('mb-cols', mb_field('mb', lt('mb'), journal['mb'], kind='number', attrs='min="0" max="10000" required'), mb_field('days', lt('maxdays'), journal['days'], kind='number', attrs='min="0" max="365" required'), lg_password(lt))
              + mb_div('nx-actions', mb_submit(lt('save'))) + '</form>')
    names = data['dns']['names']
    sites = (f'<form method="post" action="/maintenance/logs/dns" class="mb-stack lg-part" id="dns-keep">{csrf(request)}<h3>{h(lt("dns_keep"))}</h3><small>{h(lt("dns_keep_h"))}</small>'
             + mb_div('mb-cols', mb_field('hours', lt('dns_term'), data['dns']['hours'], [(n, lt('days', n=n // 24)) for n in LG_DNS])) + mb_check('names', lt('dns_names'), names)
             + f'<small>{h(lt("dns_names_h"))}</small>' + mb_div('nx-actions', mb_submit(lt('save'))) + '</form>')
    return (mb_div('mb-stack', mb_table([lt('s_what'), lt('s_size'), lt('s_from'), lt('s_limit'), ''], rows, ''),
                   f'<small>{h(lt("elsewhere"))} {mb_link("/maintenance?tab=connections", tr(lang_of(request), "maint_p_connections"))}</small>', limits, sites) + dialogs)


def lg_forward(request, lt):
    lang, now, bot = lang_of(request), ctl('logs-forward-status', {}), ctl('telegram-status', {})
    state = now.get('state') or {}
    status = ''
    if now.get('enabled'):
        sent = lt('f_state', n=state['today'], t=ago(state['last'], lang)) if state['last'] else ''
        status = (mb_div('cp-notice cp-error', h(lt('f_bad', e=state['error'])), f'<small>{h((lt("f_waiting", n=state["waiting"]) + " " if state.get("waiting") else "") + lt("f_keep"))}</small>') if state['error'] else
                  mb_div('mb-box', f'<b class="an-up">{h(lt("f_on") if sent else lt("f_wait"))}</b>', f'<small>{h(sent)}</small>' if sent else '', f'<small>{h(lt("f_waiting", n=state["waiting"]))}</small>' if state.get('waiting') else ''))
    chosen = now.get('sources') or list(LG_GROUPS)
    ca_note = f'<small>{h(lt("f_has_ca"))}</small>' if now.get('has_ca') else ''
    def button(value, title, glyph, primary=False):
        return f'<button class="btn btn-{"primary" if primary else "secondary"}" type="submit" name="do" value="{value}">{icon(glyph, 16)}{h(title)}</button>'
    syslog = (f'<form method="post" action="/maintenance/logs/forward" class="mb-stack lg-part" data-confirm-op="logs-forward-set">{csrf(request)}<h3>{h(lt("f_title"))}</h3>{status}'
              + mb_div('mb-cols', mb_field('host', lt('f_host'), now.get('host', ''), attrs='maxlength="253" placeholder="logs.example.com" spellcheck="false" autocomplete="off"'),
                       mb_field('port', lt('f_port'), now.get('port', 6514), kind='number', attrs='min="1" max="65535"'),
                       mb_field('proto', lt('f_proto'), now.get('proto', 'tls'), [(k, lt('p_' + k)) for k in ('tls', 'tcp', 'udp')]),
                       mb_field('level', lt('f_level'), now.get('level', 'warning'), [('warning', lt('l_warning')), ('error', lt('l_error')), ('all', lt('f_l_all'))]))
              + f'<b>{h(lt("f_sources"))}</b>' + mb_div('mb-cols', *(mb_check('s_' + k, lt('g_' + k), k in chosen) for k in LG_GROUPS))
              + f'<label class="field"><span>{h(lt("f_ca"))}</span><textarea name="ca" rows="3" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----"></textarea>{ca_note}</label>'
              + f'<small>{h(lt("f_hint"))}</small>' + lg_password(lt)
              + mb_div('nx-actions', button('off', lt('f_off'), 'x') if now.get('enabled') else '', button('test', lt('f_test'), 'play'), button('save', lt('f_save'), 'check', True)) + '</form>')
    if not bot.get('configured'):
        telegram = mb_div('mb-stack lg-part', f'<h3>{h(lt("t_title"))}</h3>', mb_div('mb-box', h(tr(lang, 'an_nobot'))), mb_div('nx-actions', mb_link('/maintenance?tab=telegram', tr(lang, 'an_connect'), 'btn btn-secondary', 'send')))
    else:
        opts = bot.get('log_alerts') or {}
        sample = log_alert([dict(level='error', source='server:awg0', count=3, text='RTNETLINK answers: File exists')], 0, bot.get('lang', 'ru'))
        telegram = (f'<form method="post" action="/maintenance/logs/alerts" class="mb-stack lg-part">{csrf(request)}<h3>{h(lt("t_title"))}</h3>' + mb_check('enabled', lt('t_on'), opts.get('enabled'))
                    + mb_field('level', lt('f_level'), opts.get('level', 'error'), [('error', lt('l_error')), ('warning', lt('l_warning'))])
                    + mb_field('repeat', lt('t_repeat'), opts.get('repeat', 21600), [(3600, lt('r1')), (21600, lt('r6')), (86400, lt('r24'))])
                    + mb_check('quiet', lt('t_quiet'), opts.get('quiet')) + f'<small>{h(lt("t_sample"))}</small><div class="an-message">{sample}</div>'
                    + mb_div('nx-actions', button('test', lt('t_test'), 'send'), button('save', lt('save'), 'check', True)) + '</form>')
    return mb_div('lg-two', syslog, telegram)


def lg_page(request, tab):
    lt = lg_t(request)
    message = request.session.pop('lg_message', '')
    body = {'logs': lg_view, 'log-storage': lg_storage, 'log-forward': lg_forward}[tab](request, lt)
    return mb_div('cp an lg', mb_div('cp-notice link-ok', h(message)) if message else '', body)


def lg_done(request, tab, key, **values):
    request.session['lg_message'] = lg_t(request)(key, **values)
    return RedirectResponse('/maintenance?tab=' + tab, status_code=303)


async def lg_form(request):
    require_admin(request)
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    return form


def lg_failed(request, tab, exc):
    return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=' + tab)


@app.get('/maintenance/logs/download')
def logs_download(request: Request):
    require_admin(request)
    choice = lg_choice(request.query_params)
    try: lines = ctl('logs-text', dict(choice, since=0)).get('lines', [])
    except RuntimeError as exc: return lg_failed(request, 'logs', exc)
    name = f"awg31-{choice['source'].replace(':', '-')}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.txt"
    return Response('\n'.join(lines) + '\n', media_type='text/plain; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})


@app.post('/maintenance/logs/view')
async def logs_view_action(request: Request):
    form = await lg_form(request)
    choice, action = lg_choice(form), form.get('do')
    if action == 'telegram':
        try: ctl('telegram-logs', dict(choice, send=True, since=int(request.session.get('logs_from', 0))))
        except RuntimeError as exc: return lg_failed(request, 'logs', exc)
        request.session['lg_message'] = lg_t(request)('sent')
    elif action == 'hide': request.session['logs_from'] = int(time.time())
    else: request.session.pop('logs_from', None)
    return RedirectResponse('/maintenance?' + urlencode(dict(choice, tab='logs')), status_code=303)


@app.post('/maintenance/logs/clean')
async def logs_clean_route(request: Request):
    form = await lg_form(request)
    keep = str(form.get('keep', ''))
    try: result = ctl('logs-clean', {'what': str(form.get('what', '')), 'keep': int(keep) if keep.isdigit() and len(keep) < 5 else -1, 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return lg_failed(request, 'log-storage', exc)
    if 'bytes' in result: return lg_done(request, 'log-storage', 'freed', n=human_size(result['bytes']))
    return lg_done(request, 'log-storage', 'cleaned', n=result.get('rows', 0))


@app.post('/maintenance/logs/dns')
async def logs_dns_route(request: Request):
    form = await lg_form(request)
    hours = str(form.get('hours', ''))
    try: ctl('logs-dns', {'hours': int(hours) if hours.isdigit() and len(hours) < 4 else 0, 'names': 'names' in form})
    except RuntimeError as exc: return lg_failed(request, 'log-storage', exc)
    return lg_done(request, 'log-storage', 'dns_saved')


@app.post('/maintenance/logs/limits')
async def logs_limits_route(request: Request):
    form = await lg_form(request)
    try: ctl('logs-limits', {k: str(form.get(k, '')) for k in ('mb', 'days', 'password')})
    except RuntimeError as exc: return lg_failed(request, 'log-storage', exc)
    return lg_done(request, 'log-storage', 'limited')


@app.post('/maintenance/logs/forward')
async def logs_forward_route(request: Request):
    form = await lg_form(request)
    action = form.get('do')
    data = {'off': True} if action == 'off' else {'test': action == 'test', 'keep_ca': True, 'sources': [k for k in LG_GROUPS if form.get('s_' + k) == '1'],
                                                 **{k: str(form.get(k, '')) for k in ('host', 'port', 'proto', 'level', 'ca')}}
    try: ctl('logs-forward-set', dict(data, password=str(form.get('password', ''))))
    except RuntimeError as exc: return lg_failed(request, 'log-forward', exc)
    return lg_done(request, 'log-forward', {'off': 'f_stopped', 'test': 'f_tested'}.get(action, 'f_saved'))


@app.post('/maintenance/logs/alerts')
async def logs_alerts_route(request: Request):
    form = await lg_form(request)
    if form.get('do') == 'test': data = {'test': True}
    else:
        repeat = str(form.get('repeat', ''))
        data = {'settings': {'enabled': form.get('enabled') == '1', 'quiet': form.get('quiet') == '1', 'level': str(form.get('level', '')), 'repeat': int(repeat) if repeat.isdigit() and len(repeat) < 6 else 0}}
    try: ctl('telegram-logs', data)
    except RuntimeError as exc: return lg_failed(request, 'log-forward', exc)
    return lg_done(request, 'log-forward', 't_tested' if 'test' in data else 't_saved')
