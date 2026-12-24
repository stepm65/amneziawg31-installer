# Backup check and database cards, Prometheus metrics, report schedule, Telegram extras.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ------------------------------------------------------------------ 0.27: backup checks, databases, Prometheus metrics
def backup_verify_card(request, t, state, has_backups):
    if state.get('checked_at'):
        when = utc_minute(int(state['checked_at']))
        if state.get('ok'):
            remote = {'ok': t('bverify_remote_ok'), 'skipped': t('bverify_remote_skipped')}.get(state.get('remote'), '')
            line = (f'<span class="tg-state is-on">{h(t("bverify_ok").format(when=when))}</span>'
                    f'<small>{h(state.get("name", ""))} · {h(remote)}{h(" · " + t("bverify_sealed")) if state.get("sealed") else ""}</small>')
        else:
            line = (f'<span class="tg-state is-off">{h(t("bverify_failed").format(when=when))}</span>'
                    f'<small>{h(state.get("name", ""))}: {h(controller_message(lang_of(request), state.get("error", "")))}</small>')
    else:
        line = f'<span class="tg-state">{h(t("bverify_never"))}</span>'
    return (f'<section class="backup-verify-card"><div class="backup-verify-head"><h3>{icon("shield",18)}{h(t("bverify_title"))}</h3>'
            f'<div class="backup-verify-state">{line}</div></div><p class="info-line">{h(t("bverify_hint"))}</p>'
            f'<form method="post" action="/maintenance/backup/verify">{csrf(request)}'
            f'<button class="btn btn-secondary" type="submit"{"" if has_backups else " disabled"}>{icon("check",16)}{h(t("bverify_now"))}</button>'
            f'</form></section>')


@app.post('/maintenance/backup/verify')
async def backup_verify_now(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('backup-verify', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=backup-schedule', status_code=303)


def database_card(request, t, lang):
    try: items = ctl('db-status', {}).get('databases') or []
    except RuntimeError: items = []
    rows = ''.join(
        f'<tr><td class="mono">{h(item.get("name", ""))}</td><td>{h(human_size(int(item.get("size") or 0)))}</td>'
        f'<td>{h(utc_minute(int(item["vacuumed_at"])) if item.get("vacuumed_at") else "—")}</td></tr>' for item in items)
    done = request.query_params.get('compacted')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("db_compacted").format(size=human_size(int(done))))}</span></p>'
              if done and done.isdigit() else '')
    return (f'<section class="logs-card" id="databases"><h3>{icon("archive", 18)}{h(t("db_title"))}</h3>{notice}'
            f'<p class="info-line">{h(t("db_hint"))}</p>'
            f'<div class="table-scroll"><table><thead><tr><th>{h(t("db_name"))}</th><th>{h(t("db_size"))}</th><th>{h(t("db_vacuumed"))}</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
            f'<form method="post" action="/maintenance/databases/vacuum" class="tg-actions">{csrf(request)}'
            f'<button class="btn btn-secondary" type="submit">{icon("restart", 16)}{h(t("db_vacuum"))}</button></form></section>')


@app.post('/maintenance/databases/vacuum')
async def databases_vacuum(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: result = ctl('db-vacuum', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse(f'/maintenance?tab=connections&compacted={int(result.get("freed") or 0)}#databases', status_code=303)


METRICS_FILE = AUTH_FILE.with_name('metrics.json')
METRICS_CACHE = {'at': 0.0, 'body': ''}
METRICS_TTL = 10


def metrics_settings():
    try: data = json.loads(METRICS_FILE.read_text())
    except (OSError, ValueError): return {'enabled': False, 'per_client': True, 'token_hash': ''}
    if not isinstance(data, dict): return {'enabled': False, 'per_client': True, 'token_hash': ''}
    return {'enabled': bool(data.get('enabled')), 'per_client': data.get('per_client', True) is not False,
            'token_hash': str(data.get('token_hash', '')), 'created': str(data.get('created', ''))}


def render_metrics(data):
    """The Prometheus text format (version 0.0.4)."""
    out = []
    def metric(name, kind, text, samples):
        out.append(f'# HELP {name} {text}')
        out.append(f'# TYPE {name} {kind}')
        for labels, value in samples:
            tag = ','.join(f'{k}="{prom_label(v)}"' for k, v in labels.items())
            out.append(f'{name}{{{tag}}} {value}' if tag else f'{name} {value}')
    now = time.time()
    servers = data.get('servers') or []
    per_client = data.get('per_client', True)
    metric('awg31_info', 'gauge', 'Console version.', [({'version': panel_version() or 'unknown'}, 1)])
    metric('awg31_server_up', 'gauge', 'The VPN interface exists (1) or not (0).',
           [({'server': s['interface']}, int(bool(s.get('running')))) for s in servers])
    metric('awg31_server_listen_port', 'gauge', 'UDP port of the server.',
           [({'server': s['interface']}, int(s.get('port') or 0)) for s in servers if s.get('port')])
    clients_state, online, rx, tx = [], [], [], []
    for s in servers:
        rows = s.get('clients') or []
        enabled = sum(1 for c in rows if c.get('enabled'))
        clients_state += [({'server': s['interface'], 'state': 'enabled'}, enabled),
                          ({'server': s['interface'], 'state': 'disabled'}, len(rows) - enabled)]
        online.append(({'server': s['interface']}, sum(1 for c in rows if c.get('handshake') and now - int(c['handshake']) < 180)))
        rx.append(({'server': s['interface']}, sum(int(c.get('received') or 0) for c in rows)))
        tx.append(({'server': s['interface']}, sum(int(c.get('sent') or 0) for c in rows)))
    metric('awg31_server_clients', 'gauge', 'Clients by state.', clients_state)
    metric('awg31_server_clients_online', 'gauge', 'Clients with a handshake in the last 3 minutes.', online)
    metric('awg31_server_receive_bytes_total', 'counter', 'Bytes received from clients (their upload); resets when the interface restarts.', rx)
    metric('awg31_server_transmit_bytes_total', 'counter', 'Bytes sent to clients (their download); resets when the interface restarts.', tx)
    if per_client:
        def each(field, cast=int):
            return [({'server': s['interface'], 'client': c['name']}, cast(c.get(field) or 0))
                    for s in servers for c in (s.get('clients') or [])]
        metric('awg31_client_enabled', 'gauge', 'The client is switched on.', each('enabled', lambda v: int(bool(v))))
        metric('awg31_client_receive_bytes_total', 'counter', 'Bytes received from the client.', each('received'))
        metric('awg31_client_transmit_bytes_total', 'counter', 'Bytes sent to the client.', each('sent'))
        metric('awg31_client_used_bytes', 'gauge', 'Traffic counted against the client quota.', each('used'))
        metric('awg31_client_limit_bytes', 'gauge', 'Traffic quota of the client (0: none).', each('limit'))
        metric('awg31_client_last_handshake_timestamp_seconds', 'gauge', 'Unix time of the latest handshake (0: never).', each('handshake'))
    # 1.16: the availability checks. Only fresh measurements; an unanswered one has no round-trip time.
    watch = [(s['interface'], s['monitor']) for s in servers if s.get('monitor')]
    metric('awg31_monitor_last_cycle_timestamp_seconds', 'gauge', 'Unix time of the latest monitoring cycle (0: none).',
           [({'server': i}, int(m.get('at') or 0)) for i, m in watch])
    metric('awg31_monitor_waiting_targets', 'gauge', 'Addresses the latest cycle had no time for.',
           [({'server': i}, int(m.get('waiting') or 0)) for i, m in watch])
    metric('awg31_monitor_open_incidents', 'gauge', 'Open monitoring incidents.',
           [({'server': i}, int(m.get('incidents') or 0)) for i, m in watch])
    if per_client:
        links = [({'server': s['interface'], 'client': c['name'], 'target': x['target']}, x)
                 for s in servers for c in (s.get('clients') or []) for x in (c.get('links') or [])]
        metric('awg31_client_link_up', 'gauge', 'The address answered the latest check: the VPN address or a LAN device behind the client.',
               [(tag, int(x['avg'] is not None)) for tag, x in links])
        metric('awg31_client_link_rtt_seconds', 'gauge', 'Average round-trip time of the latest check.',
               [(tag, round(x['avg'] / 1000, 6)) for tag, x in links if x['avg'] is not None])
        metric('awg31_client_link_jitter_seconds', 'gauge', 'Jitter of the latest check.',
               [(tag, round(x['jitter'] / 1000, 6)) for tag, x in links if x.get('jitter') is not None])
        metric('awg31_client_link_loss_ratio', 'gauge', 'Share of lost packets in the latest check, 0 to 1.',
               [(tag, x['loss'] / 100) for tag, x in links if x.get('loss') is not None])
        metric('awg31_client_link_checked_timestamp_seconds', 'gauge', 'Unix time of the latest check.',
               [(tag, int(x['at'])) for tag, x in links])
    backups = data.get('backups') or {}
    metric('awg31_backups', 'gauge', 'Backups kept on the server.', [({}, int(backups.get('count') or 0))])
    metric('awg31_backup_last_timestamp_seconds', 'gauge', 'Unix time of the newest backup (0: none).', [({}, int(backups.get('last') or 0))])
    metric('awg31_backup_verify_timestamp_seconds', 'gauge', 'Unix time of the latest backup check (0: never).',
           [({}, int(backups.get('verified_at') or 0))])
    if backups.get('verify_ok') is not None:
        metric('awg31_backup_verify_ok', 'gauge', 'The latest backup check passed.', [({}, int(bool(backups['verify_ok'])))])
    metric('awg31_panel_sessions', 'gauge', 'Signed-in panel sessions.',
           [({}, sum(1 for e in PANEL_SESSIONS.values() if session_alive(e)))])
    return '\n'.join(out) + '\n'


@app.get('/metrics')
def metrics_endpoint(request: Request):
    settings = metrics_settings()
    if not settings['enabled'] or not settings['token_hash']: raise HTTPException(404)
    address = client_address(request)
    if not sub_allowed(address): return Response('rate limited\n', status_code=429, media_type='text/plain')
    header = request.headers.get('authorization', '')
    supplied = header[7:].strip() if header.lower().startswith('bearer ') else ''
    if not supplied or not hmac.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), settings['token_hash']):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return Response('unauthorized\n', status_code=401, media_type='text/plain', headers={'WWW-Authenticate': 'Bearer'})
    if time.monotonic() - METRICS_CACHE['at'] > METRICS_TTL:
        try: data = ctl('metrics', {})
        except RuntimeError as exc:
            return Response(f'# error: {str(exc)[:200]}\n', status_code=503, media_type='text/plain')
        METRICS_CACHE.update(at=time.monotonic(), body=render_metrics(data))
    return Response(METRICS_CACHE['body'], media_type='text/plain; version=0.0.4; charset=utf-8', headers={'Cache-Control': 'no-store'})


def metrics_tab(request, t, lang):
    settings = metrics_settings()
    site = public_site()
    url = f'{site["base"]}/metrics' if site else f'http://127.0.0.1:{request.url.port or 8080}/metrics'
    target = urlsplit(url)
    scrape = (f"scrape_configs:\n  - job_name: awg31\n    scheme: {target.scheme}\n    metrics_path: /metrics\n"
              f"    authorization:\n      credentials: <{t('metrics_token')}>\n    static_configs:\n      - targets: ['{target.netloc}']\n")
    if target.scheme == 'https' and site and site.get('cert'):
        scrape += "    tls_config:\n      insecure_skip_verify: false   # " + t('metrics_selfsigned') + "\n"
    state = (f'<span class="tg-state is-on">{h(t("metrics_on"))}</span>' if settings['enabled']
             else f'<span class="tg-state">{h(t("metrics_off"))}</span>')
    checked = lambda flag: ' checked' if flag else ''
    return (f'<section class="maint-form-panel"><div class="logs-card-head"><h3>{icon("activity",19)}{h(t("maint_metrics"))}</h3>{state}</div>'
            f'<p class="info-line">{h(t("metrics_hint"))}</p>'
            f'<form method="post" action="/maintenance/metrics" data-confirm-op="metrics-set">{csrf(request)}'
            f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("metrics_enable"))}</strong><small>{h(t("metrics_enable_hint"))}</small></div>'
            f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="enabled" value="1"{checked(settings["enabled"])} aria-label="{h(t("metrics_enable"))}"><span aria-hidden="true"></span></label></div></div>'
            f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("metrics_per_client"))}</strong><small>{h(t("metrics_per_client_hint"))}</small></div>'
            f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="per_client" value="1"{checked(settings["per_client"])} aria-label="{h(t("metrics_per_client"))}"><span aria-hidden="true"></span></label></div></div>'
            f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("metrics_regenerate"))}</strong><small>{h(t("metrics_regenerate_hint"))}</small></div>'
            f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="regenerate" value="1" aria-label="{h(t("metrics_regenerate"))}"><span aria-hidden="true"></span></label></div></div>'
            f'<div class="fields-grid"><label class="field"><span>{h(t("panel_password"))}</span><input type="password" name="password" required autocomplete="current-password"></label></div>'
            f'<div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("logs_save"))}</button></div></form></section>'
            f'<section class="maint-form-panel"><h3>{icon("file",19)}{h(t("metrics_scrape"))}</h3>'
            f'<p class="info-line">{h(t("metrics_scrape_hint").format(url=url))}</p>'
            f'<pre class="log-view metrics-sample">{h(scrape)}</pre>'
            f'<p class="info-line">{h(t("metrics_list"))}</p></section>')


@app.post('/maintenance/metrics')
async def metrics_change(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try:
        result = ctl('metrics-set', {'enabled': form.get('enabled') == '1', 'per_client': form.get('per_client') == '1',
                                     'regenerate': form.get('regenerate') == '1', 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, t('maintenance_error'), exc)
    METRICS_CACHE.update(at=0.0, body='')
    if not result.get('token'): return RedirectResponse('/maintenance?tab=metrics', status_code=303)
    body = f"""<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('activity',20)}{h(t('metrics_token'))}</h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('metrics_token_once'))}</span></p>
      <label class="field" for="metrics-token"><span>{h(t('metrics_token'))}</span><input id="metrics-token" class="mono" readonly value="{h(result['token'])}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="metrics-token">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="/maintenance?tab=metrics">{h(t('back'))}</a></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>"""
    return page(t('metrics_token'), body, request)


# ------------------------------------------------------------------ 0.28: access schedule
SCHEDULE_ZONES = ('UTC', 'Europe/Kaliningrad', 'Europe/Moscow', 'Europe/Samara', 'Asia/Yekaterinburg', 'Asia/Omsk',
                  'Asia/Novosibirsk', 'Asia/Krasnoyarsk', 'Asia/Irkutsk', 'Asia/Yakutsk', 'Asia/Vladivostok', 'Asia/Magadan',
                  'Asia/Kamchatka', 'Europe/Minsk', 'Europe/Kyiv', 'Europe/Chisinau', 'Asia/Tbilisi', 'Asia/Yerevan', 'Asia/Baku',
                  'Asia/Almaty', 'Asia/Tashkent', 'Asia/Bishkek', 'Asia/Dushanbe', 'Europe/Istanbul', 'Europe/Riga', 'Europe/Berlin',
                  'Europe/London', 'Asia/Dubai', 'America/New_York', 'America/Los_Angeles')


def server_zone():
    """The server's own time zone, as the default for new schedules."""
    try:
        text = Path('/etc/timezone').read_text().strip()
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}', text): return text
    except OSError: pass
    try:
        target = os.readlink('/etc/localtime')
        if '/zoneinfo/' in target: return target.split('/zoneinfo/', 1)[1]
    except OSError: pass
    return 'UTC'


def schedule_from_form(form):
    if form.get('schedule_on') != '1': return ''
    days = sorted({int(x) for x in form.getlist('schedule_day') if str(x) in '0123456' and len(str(x)) == 1})
    return {'days': days, 'from': str(form.get('schedule_from', '')).strip()[:5], 'to': str(form.get('schedule_to', '')).strip()[:5],
            'tz': str(form.get('schedule_tz', 'UTC')).strip()[:40]}


def schedule_text(raw, lang):
    """Mon-Fri 07:00-22:00 (Europe/Moscow)."""
    try: rule = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError: return ''
    if not rule: return ''
    names = ('Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс') if lang == 'ru' else ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
    days = sorted(rule.get('days') or [])
    runs, start = [], None
    for i, d in enumerate(days):
        if start is None: start = d
        if i + 1 == len(days) or days[i + 1] != d + 1:
            runs.append(names[start] if start == d else f'{names[start]}–{names[d]}'); start = None
    label = ('ежедневно' if lang == 'ru' else 'daily') if len(days) == 7 else ', '.join(runs)
    return f"{label} {rule.get('from')}–{rule.get('to')} ({rule.get('tz')})"


def schedule_fields(raw, t):
    try: rule = json.loads(raw) if raw else {}
    except ValueError: rule = {}
    on = bool(rule)
    days = set(rule.get('days') or [0, 1, 2, 3, 4, 5, 6])
    zone = rule.get('tz') or server_zone()
    zones = SCHEDULE_ZONES if zone in SCHEDULE_ZONES else (zone,) + SCHEDULE_ZONES
    names = [t('sched_d' + str(i)) for i in range(7)]
    day_boxes = ''.join(f'<label class="schedule-day"><input type="checkbox" name="schedule_day" value="{i}"{" checked" if i in days else ""}>'
                        f'<span>{h(name)}</span></label>' for i, name in enumerate(names))
    options = ''.join(f'<option value="{h(z)}"{" selected" if z == zone else ""}>{h(z)}</option>' for z in zones)
    return (f'<fieldset class="schedule-field"><legend>{icon("clock",16)}{h(t("sched_title"))}</legend>'
            f'<input type="hidden" name="schedule_present" value="1">'
            f'<label class="check-field"><input type="checkbox" name="schedule_on" value="1"{" checked" if on else ""}>'
            f'<span>{h(t("sched_on"))}</span></label>'
            f'<div class="schedule-days" role="group" aria-label="{h(t("sched_days"))}">{day_boxes}</div>'
            f'<div class="fields-grid schedule-times">'
            f'<label class="field"><span>{h(t("sched_from"))}</span><input type="time" name="schedule_from" value="{h(rule.get("from", "07:00"))}"></label>'
            f'<label class="field"><span>{h(t("sched_to"))}</span><input type="time" name="schedule_to" value="{h(rule.get("to", "22:00"))}"></label>'
            f'<label class="field"><span>{h(t("sched_tz"))}</span><select name="schedule_tz">{options}</select></label></div>'
            f'<small class="field-hint">{h(t("sched_hint"))}</small></fieldset>')


# ------------------------------------------------------------------ 0.28: access requests and messages to owners
def telegram_extras(request, t, bot):
    req = bot.get('requests') or {}
    servers = server_list()
    options = ''.join(f'<option value="{h(x["interface"])}"{" selected" if x["interface"] == req.get("server") else ""}>{h(x["interface"])}</option>'
                      for x in servers)
    checked = lambda flag: ' checked' if flag else ''
    try: owners = ctl('owners', {}).get('owners') or []
    except RuntimeError: owners = []
    reach = sum(1 for o in owners if o.get('telegram_id'))
    done = request.query_params.get('done', '')
    notice = (f'<p class="tg-notice" role="status">{icon("check",16)}{h(t("tg_" + done))}</p>'
              if done in ('requests_saved', 'broadcast_queued') else '')
    requests_card = (
        f'<!--part:requests--><section class="maint-form-panel" id="tg-requests"><h3>{icon("users",18)}{h(t("tg_requests"))}</h3>'
        f'<p class="info-line">{h(t("tg_requests_hint"))}</p>'
        f'<form method="post" action="/maintenance/telegram/requests">{csrf(request)}'
        f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("tg_requests_on"))}</strong><small>{h(t("tg_requests_on_hint"))}</small></div>'
        f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="enabled" value="1"{checked(req.get("enabled"))}'
        f' aria-label="{h(t("tg_requests_on"))}"><span aria-hidden="true"></span></label></div></div>'
        f'<div class="fields-grid">'
        f'<label class="field"><span>{h(t("tg_requests_server"))}</span><select name="server">{options}</select></label>'
        f'<label class="field"><span>{h(t("tg_requests_days"))}</span><input type="number" name="days" min="0" max="3650" value="{int(req.get("days") or 0)}"></label>'
        f'<label class="field"><span>{h(t("tg_requests_quota"))}</span><input type="number" name="quota_gb" min="0" max="100000" value="{int(req.get("quota_gb") or 0)}"></label>'
        f'<label class="field"><span>{h(t("tg_requests_speed"))}</span><input type="number" name="speed" min="0" max="10000" value="{int(req.get("speed") or 0)}"></label>'
        f'</div><label class="check-field"><input type="checkbox" name="export" value="1"{checked(req.get("export", True))}><span>{h(t("tg_requests_export"))}</span></label>'
        f'<div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("tg_save"))}</button></div></form></section>')
    broadcast_card = (
        f'<!--part:broadcast--><section class="maint-form-panel" id="tg-broadcast"><h3>{icon("send",18)}{h(t("tg_broadcast"))}</h3>'
        f'<p class="info-line">{h(t("tg_broadcast_hint").format(n=reach))}</p>'
        f'<form method="post" action="/maintenance/telegram/broadcast" data-confirm="{h(t("tg_broadcast_confirm").format(n=reach))}">{csrf(request)}'
        f'<label class="field"><span>{h(t("tg_broadcast_text"))}</span><textarea name="text" rows="4" maxlength="1000" required></textarea></label>'
        f'<label class="check-field"><input type="checkbox" name="button" value="1" checked><span>{h(t("tg_broadcast_button"))}</span></label>'
        f'<div class="tg-actions"><button class="btn btn-primary" type="submit"{"" if reach else " disabled"}>{icon("send",16)}{h(t("tg_broadcast_send"))}</button></div>'
        f'</form></section>')
    return notice + requests_card + broadcast_card


@app.post('/maintenance/telegram/requests')
async def telegram_requests_save(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    try:
        status = ctl('telegram-status', {})
        ctl('telegram-set', {'enabled': bool(status.get('enabled')),
                             'requests': {'enabled': form.get('enabled') == '1', 'server': str(form.get('server', '')),
                                          'days': str(form.get('days', '0') or 0), 'quota_gb': str(form.get('quota_gb', '0') or 0),
                                          'speed': str(form.get('speed', '0') or 0), 'export': form.get('export') == '1'}})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=telegram-requests&done=requests_saved#tg-requests', status_code=303)


@app.post('/maintenance/telegram/broadcast')
async def telegram_broadcast_send(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('telegram-broadcast', {'text': str(form.get('text', ''))[:1000], 'button': form.get('button') == '1'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=telegram-broadcast&done=broadcast_queued#tg-broadcast', status_code=303)
