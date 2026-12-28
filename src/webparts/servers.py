# Form helpers, the server page and settings, the overview, creating clients.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


LAST_TOTP_STEP = [0]
LAST_TOTP_STEPS = {}


def known_groups(used=()):
    """The groups to choose from: all of them, on every server, and those the page already knows."""
    return sorted({g for g in (*groups_all().get('groups', []), *used) if g}, key=lambda x: (x.casefold(), x))


def chosen_group(form):
    """1.26: an existing group, none, or ("+") the name written beside the list. An older form sends the name itself."""
    name = str(form.get('group', ''))
    if name == '+':
        name = ' '.join(str(form.get('group_new', '')).split())
        if not name: raise HTTPException(422, detail='Enter the name of the new group')
    return ' '.join(name.split())[:64]


def policy_extras(form):
    def mbit(key):
        try: value = int(str(form.get(key, '0')).strip() or 0)
        except ValueError: raise HTTPException(422, detail='Invalid speed limit') from None
        if not 0 <= value <= 10000: raise HTTPException(422, detail='Invalid speed limit')
        return value
    # Download (to the client) and upload (from the client) apart; a form with the first field only caps both.
    speed = mbit('speed_limit_mbit')
    upload = mbit('speed_up_mbit') if 'speed_up_mbit' in form else speed
    return {'speed_limit_mbit': speed, 'speed_up_mbit': upload,
            'quota_period': 'monthly' if form.get('quota_monthly') == '1' else '',
            'group': chosen_group(form)}


def group_field(value, prefix, lang, groups=()):
    t = lambda key: h(tr(lang, key))
    options = ''.join(f'<option value="{h(g)}"{" selected" if g == value else ""}>{h(g)}</option>' for g in sorted({*groups, value} - {''}, key=lambda x: (x.casefold(), x)))
    return (f'<div class="group-pick" data-group-pick><label class="field" for="{prefix}-group"><span>{t("group")}</span>'
            f'<select id="{prefix}-group" name="group"><option value="">{t("group_none")}</option>{options}<option value="+">{t("group_new")}</option></select>'
            f'<small>{t("group_hint")} <a href="/groups">{t("groups_manage")}</a></small></label>'
            f'<label class="field group-new" for="{prefix}-group-new"><span>{t("group_name")}</span>'
            f'<input id="{prefix}-group-new" name="group_new" maxlength="32" autocomplete="off"></label></div>')


def policy_extra_fields(obj, prefix, include_group=True):
    # Download and upload stand side by side; the group follows them.
    return (form_field('speed_limit_mbit', str(int(obj.get('speed_limit_mbit') or 0)), tr(obj['_lang'], 'speed_down'),
                         tr(obj['_lang'], 'speed_down_hint'), required=False, field_id=prefix + '-speed')
            + form_field('speed_up_mbit', str(int(obj.get('speed_up_mbit') or 0)), tr(obj['_lang'], 'speed_up'),
                         tr(obj['_lang'], 'speed_up_hint'), required=False, field_id=prefix + '-speed-up')
            + (group_field(obj.get('group_name', ''), prefix, obj['_lang'], obj.get('_groups', ())) if include_group else '')
            + f'<label class="check-field"><input type="checkbox" name="quota_monthly" value="1"'
              f'{" checked" if obj.get("quota_period") == "monthly" else ""}><span>{h(tr(obj["_lang"], "quota_monthly"))}</span></label>')


def mask_field(state, t, server=False):
    """Offer only host or the actual VPN prefix, with inheritance for individual clients."""
    prefix = str(state.get('subnet') or '').partition('/')[2]
    suffix = f' (/{prefix})' if prefix.isdecimal() else ''
    subnet = t('mask_subnet') + suffix
    host = t('mask_host')
    default = state.get('client_subnet', 'off')
    if server:
        name, current = 'client_subnet', default
        choices = [('off', host), ('on', subnet)]
    else:
        name, current = 'address_mask', state.get('address_mask', 'inherit')
        inherited = t('mask_inherit') + (suffix if default == 'on' else ' (/32)')
        choices = [('inherit', inherited), ('host', host), ('subnet', subnet)]
    options = ''.join(f'<option value="{value}"{" selected" if current == value else ""}>{h(label)}</option>'
                      for value, label in choices)
    title = t('mask_default' if server else 'mask_label')
    hint = t('mask_default_hint' if server else 'address_mask_hint')
    return (f'<label class="field"><span>{h(title)}</span><select name="{name}">{options}</select>'
            f'<small>{h(hint)}</small></label>')


def switch_field(field_id, name, text_prefix, state, lang, order=('on', 'off'), live=''):
    """An on/off server switch as a labelled select with a one-line explanation."""
    current = state.get(name, order[0])
    options = ''.join(f'<option value="{value}"{" selected" if current == value else ""}>'
                      f'{h(tr(lang, text_prefix + "_" + value))}</option>' for value in order)
    return (f'<label class="field" for="{field_id}"><span>{h(tr(lang, text_prefix + "_label"))}</span>'
            f'<select id="{field_id}" name="{name}">{options}</select>'
            f'{live}<small>{h(tr(lang, text_prefix + "_hint"))}</small></label>')


def split_notice(state, t, link=True):
    """A server without the full tunnel says so where it is looked at (0.41): a handshake and no internet was the symptom."""
    if state.get('mode') == 'full': return ''
    more = f' <a href="/servers/{h(state["interface"])}/settings?part=access">{h(t("mode_switch_link"))}</a>' if link else ''
    return f'<p class="bulk-notice is-warn mode-notice" role="status">{icon("alert",16)}<span>{h(t("mode_split_notice"))}{more}</span></p>'


def mode_choice(current, t, prefix):
    """The two modes of a server as cards with what each means (0.41): a list of two short names was easy to misread."""
    cards = ''
    for mode in ('full', 'split'):
        cards += (f'<label class="mode-card"><input type="radio" name="mode" value="{mode}"{" checked" if current == mode else ""}>'
                  f'<span class="mode-card-body"><strong>{icon("globe" if mode == "full" else "network",17)}<span>{h(t(mode))}</span></strong>'
                  f'<small>{h(t("mode_" + mode + "_hint"))}</small></span></label>')
    return f'<fieldset class="mode-choice" id="{prefix}-mode"><legend>{h(t("server_mode"))}</legend>{cards}</fieldset>'


def uplink_field(value, t, field_id):
    found = _default_uplink()
    hint = t('uplink_found').format(name=found) if found else t('uplink_unknown')
    return form_field('uplink', value or found, t('server_uplink'), hint, field_id=field_id)


def form_field(name, val, label, help='', required=True, field_id=None):
    extra = ' inputmode="numeric"' if name in ('port', 'mtu', 'telegram_id', 'speed_limit_mbit', 'speed_up_mbit', 'count', 'start') else ''
    field_id = field_id or name
    req = " required" if required else ""
    return (f'<label class="field" for="{field_id}"><span>{h(label)}</span>'
            f'<input id="{field_id}" name="{name}" value="{h(val)}"{extra}{req}>'
            f'{"<small>"+h(help)+"</small>" if help else ""}</label>')


def expiry_field(value, field_id, lang):
    russian = lang == 'ru'
    date_format = '%d.%m.%Y' if russian else '%Y-%m-%d'
    if value.endswith('T23:59:59+00:00'):
        value = datetime.fromisoformat(value).strftime(date_format)
    calendar = 'Календарь' if russian else 'Calendar'
    hint = ('ДД.ММ.ГГГГ или ГГГГ-ММ-ДД. Доступ действует до конца указанного дня по UTC.'
            if russian else 'DD.MM.YYYY or YYYY-MM-DD. Access lasts through the selected day in UTC.')
    return f'''<div class="field">
      <label for="{field_id}"><span>{h(tr(lang, 'expires'))}</span></label>
      <div class="expiry-input">
        <input id="{field_id}" name="expires_at" value="{h(value)}"
               placeholder="{'ДД.ММ.ГГГГ' if russian else 'YYYY-MM-DD'}" aria-describedby="{field_id}-hint">
        <button type="button" class="expiry-calendar-button" data-expiry-open="{field_id}"
                aria-label="{h(calendar)}" title="{h(calendar)}" aria-expanded="false"
                aria-controls="{field_id}-calendar" aria-haspopup="dialog" hidden>{icon('calendar',20)}</button>
        <div id="{field_id}-calendar" class="expiry-calendar" role="dialog"
             aria-label="{h(calendar)}" lang="{lang}" hidden></div>
      </div>
      <small id="{field_id}-hint">{h(hint)}</small>
    </div>'''


def stat(icon_name, label, value, *, mono=True, detail=''):
    klass = 'mono' if mono else ''
    return (f'<div class="stat"> <span class="stat-icon">{icon(icon_name,22)}</span>'
            f'<div class="stat-body"><span class="stat-label">{h(label)}</span>'
            f'<span class="stat-value {klass}">{h(value)}</span>'
            + ('<span class="stat-caption">' + h(detail) + '</span>' if detail else '')
            + '</div></div>')


def error_page(request, heading, exc, status_code=400, back='/'):
    lang = lang_of(request)
    response = page(heading, '<section class="card message-card"><p class="error-message" role="alert">'
                + h(controller_message(lang, exc)) + '</p>'
                + f'<a class="btn btn-secondary" href="{h(back)}">{icon("arrow",18)}{h(tr(lang,"back"))}</a></section>', request)
    response.status_code = status_code
    return response


def client_export(request, name):
    """Fetch one client's export data and note that it was handed out.

    An unknown or invalid name is a 404. Only real exports (file, QR, link) come
    through here; merely opening the client page does not count.
    """
    try:
        return control(request, 'download', {'name': name, 'mark': True})
    except RuntimeError:
        raise HTTPException(status_code=404, detail=tr(lang_of(request), 'not_available')) from None


def quota_near(c):
    """An enabled client that has used more than 80% of its quota."""
    limit = int(c.get('traffic_limit_bytes') or 0)
    return bool(c.get('enabled')) and limit > 0 and int(c.get('used_bytes') or 0) >= limit * 0.8


def sparkline(points, bucket, since, width=300, height=56):
    """The last day of traffic as two SVG paths (received, sent); time on x, bytes per bin on y."""
    bins = 86400 // bucket
    rx, tx = [0] * bins, [0] * bins
    for p in points:
        n = (int(p.get('ts', 0)) - since) // bucket
        if 0 <= n < bins: rx[n] += int(p.get('rx') or 0); tx[n] += int(p.get('tx') or 0)
    top = max(rx + tx) or 1
    def path(values, area=False):
        step = width / (bins - 1)
        coords = [(round(i * step, 1), round(height - 2 - (v / top) * (height - 6), 1)) for i, v in enumerate(values)]
        line = 'M' + ' L'.join(f'{x},{y}' for x, y in coords)
        return line + f' L{width},{height} L0,{height} Z' if area else line
    return (f'<svg class="status-spark" viewBox="0 0 {width} {height}" preserveAspectRatio="none" aria-hidden="true">'
            f'<path class="spark-area" d="{path(rx, True)}"/><path class="spark-rx" d="{path(rx)}"/><path class="spark-tx" d="{path(tx)}"/></svg>')


def status_card(request, state, t, lang, clients, connected, total, friendly_size, overview):
    """0.42: the Status card of a server page: up time, live speed, the last day of traffic, the clients by state
    and what needs attention."""
    iface = h(state['interface'])
    running = bool(state['running'])
    now = int(time.time())
    soon = datetime.fromtimestamp(now + 3 * 86400, timezone.utc).isoformat()
    started = (overview or {}).get('started')
    if running and started:
        stamp = page_when(int(started), 'dt') + ' ' + zone_mark(int(started))
        uptime = (f'<p class="status-uptime">{icon("clock",14)}<span>{h(t("status_up").format(d=uptime_text(now - int(started), t)))}'
                  f' · <span class="muted">{h(t("status_since").format(when=stamp))}</span></span></p>')
    else:
        uptime = f'<p class="status-uptime">{icon("clock",14)}<span>{h(t("status_down" if not running else "status_up_unknown"))}</span></p>'
    points = (overview or {}).get('points') or []
    bucket = int((overview or {}).get('bucket') or 1800)
    since = now - now % bucket - 86400 + bucket
    day_rx = sum(int(p.get('rx') or 0) for p in points); day_tx = sum(int(p.get('tx') or 0) for p in points)
    chart = (sparkline(points, bucket, since) if points else f'<p class="status-spark-empty">{h(t("status_no_history"))}</p>')
    rate = (f'<div class="status-live" data-live-rate data-url="/servers/{iface}/api/traffic" data-unit-k="{h(t("unit_kbit"))}" '
            f'data-unit-m="{h(t("unit_mbit"))}" data-unit-g="{h(t("unit_gbit"))}" data-unit-b="{h(t("unit_bit"))}">'
            f'<span class="status-live-label">{h(t("status_now"))}</span>'
            f'<span><i class="legend-rx"></i>{h(t("status_rx"))} <strong class="mono" data-rate-rx>—</strong></span>'
            f'<span><i class="legend-tx"></i>{h(t("status_tx"))} <strong class="mono" data-rate-tx>—</strong></span></div>')
    traffic = (f'<a class="status-traffic" href="/servers/{iface}/monitoring" aria-label="{h(t("server_monitor"))}">'
               f'<div class="status-traffic-head"><span>{h(t("status_day"))}</span><strong>{h(friendly_size(day_rx + day_tx))}</strong></div>'
               f'{chart}</a>')
    hs = lambda c: int((c.get('stats') or {}).get('handshake') or 0)
    counts = [
        ('online', connected, 'chip=online'),
        ('recent', sum(1 for c in clients if hs(c) and now - hs(c) <= 86400), 'flag=recent'),
        ('disabled', sum(1 for c in clients if not c.get('enabled')), 'chip=disabled'),
        ('expiring', sum(1 for c in clients if c.get('enabled') and c.get('expires_at') and c['expires_at'] <= soon), 'flag=expiring'),
        ('quota_near', sum(1 for c in clients if quota_near(c)), 'flag=quota_near'),
    ]
    chips = ''.join(f'<a class="status-count{" is-zero" if not n else ""}" href="/servers/{iface}/clients?{q}"><strong>{n}</strong>'
                    f'<span>{h(t("status_c_" + key))}</span></a>' for key, n, q in counts)
    issues = [
        ('stale', sum(1 for c in clients if c.get('config_stale')), 'flag=stale'),
        ('quota', sum(1 for c in clients if c.get('disabled_reason') == 'quota'), 'flag=quota'),
        ('expiring', counts[3][1], 'flag=expiring'),
        ('quota_near', counts[4][1], 'flag=quota_near'),
        ('expired', sum(1 for c in clients if c.get('disabled_reason') == 'expired'), 'flag=expired'),
    ]
    issues = [x for x in issues if x[1]]
    attention = ''.join(f'<li><a href="/servers/{iface}/clients?{q}">{icon("alert",14)}<span>{h(t("status_i_" + key).format(n=n))}</span>'
                        f'{icon("chevron-right",14)}</a></li>' for key, n, q in issues[:3])
    if len(issues) > 3:
        attention += f'<li class="status-more">{h(t("status_more").format(n=len(issues) - 3))}</li>'
    attention = (f'<div class="status-attention"><h3>{h(t("status_attention"))}</h3><ul>{attention}</ul></div>' if issues else
                 f'<p class="status-fine">{icon("check",15)}<span>{h(t("status_fine"))}</span></p>')
    return f"""<section class="card server-home-card status-card"><div class="server-home-top">
            <div><h2>{h(t('status_title'))}</h2>
              <span class="pill pill-{'running' if running else 'stopped'}"><span class="dot"></span>{h(t('vpn_running' if running else 'vpn_stopped'))}</span></div>
            <div class="server-state-actions"><a class="btn btn-secondary btn-small" href="/servers/{iface}/monitoring">{h(t('server_monitor'))}</a>
             <form method="post" action="/server/{iface}/{'stop' if running else 'start'}" {'data-confirm="'+h(t('confirm_restart'))+'"' if running else ''}>{csrf(request)}
             <button class="btn {'btn-danger' if running else 'btn-primary'} btn-small" type="submit">{h(t('server_stop' if running else 'server_start'))}</button></form></div></div>
            {uptime}{rate if running else ''}{traffic}
            <div class="server-home-numbers"><div><strong>{len(clients)}</strong><span>{h(t('total_clients'))}</span></div>
              <div><strong id="live-connected">{connected}</strong><span>{h(t('connected'))}</span></div>
              <div><strong>{h(friendly_size(total))}</strong><span>{h(t('total_transfer'))}</span></div></div>
            <div class="status-counts">{chips}</div>
            {attention}
          </section>
"""


def overview_second_row(request, state, t, overview, friendly_size):
    """0.42: under the two cards: the clients that used the most in the last day and the last events of this server."""
    iface = state['interface']
    top = (overview or {}).get('top') or []
    rows = ''.join(f'<li><a href="/servers/{h(iface)}/clients/{quote(x["name"], safe="")}"><span class="status-rank">{n}</span>'
                   f'<strong>{h(x["name"])}</strong><span class="mono">{h(friendly_size(x["rx"] + x["tx"]))}</span></a></li>'
                   for n, x in enumerate(top, 1))
    top_html = (f'<ol class="status-top">{rows}</ol>' if rows else f'<p class="muted micro">{h(t("status_top_empty"))}</p>')
    try: found = ctl('audit-search', {'query': iface, 'page': '1'}).get('entries') or []
    except (RuntimeError, AttributeError): found = []
    mine = [e for e in found if re.match(rf'{re.escape(iface)}(?:[:/ ]|$)', str(e.get('target', '')))][:3]
    events = ''.join(f'<li><span class="audit-time">{h(utc_when(e.get("timestamp", "")))}</span>'
                     f'<span class="audit-event">{h(e.get("event", ""))}</span><span class="audit-target">{h(e.get("target", ""))}</span></li>'
                     for e in mine)
    events_html = (f'<ul class="status-events">{events}</ul>' if events else f'<p class="muted micro">{h(t("status_events_empty"))}</p>')
    return f"""<div class="server-home-grid server-home-second">
          <section class="card status-side-card"><div class="server-home-top"><h2>{icon('users',18)}{h(t('status_top'))}</h2>
            <a class="quiet-link" href="/servers/{h(iface)}/clients">{h(t('clients'))}{icon('chevron-right',15)}</a></div>{top_html}</section>
          <section class="card status-side-card"><div class="server-home-top"><h2>{icon('logs',18)}{h(t('status_events'))}</h2>
            <a class="quiet-link" href="/maintenance?tab=audit&query={quote(iface)}">{h(t('status_events_all'))}{icon('chevron-right',15)}</a></div>{events_html}</section>
        </div>"""


def server_content(request: Request, section: str = 'overview'):
    if not logged(request):
        return RedirectResponse('/login')
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try:
        state = control(request,'list')
    except RuntimeError as exc:
        if section != 'servers' or server_list():
            return error_page(request, t('error'), exc)
        # The last server was deleted: keep the creation page usable.
        state = {'interface':'awg0','subnet':'10.77.10.0/24','port':51820,
                 'running':False,'clients':[],'mtu':1280,'dns':'1.1.1.1',
                 'endpoint':'vpn.example.com','mode':'full','uplink':'ens3',
                 'obfuscation':{}}

    conf_sync(request, state)
    if section == 'settings':
        return conf_page(request, state, t, lang)
    if section == 'addresses':
        return address_page(request, state, t)
    if section == 'network':
        return network_page(request, state, t)
    try:
        instances=server_list()
    except (RuntimeError,AttributeError):
        instances=[]
    if not isinstance(instances,list) or not instances or 'interface' not in instances[0]:
        instances=[{'interface':state['interface'],'subnet':state['subnet'],
                    'port':state['port'],'running':state['running'],'clients':len(state.get('clients',[]))}]
    running = bool(state['running'])
    state_pill = ('running' if running else 'stopped')
    clients_all = state.get('clients', [])
    now = time.time()
    now_ts = int(now)
    connected_count = sum(1 for c in clients_all if c.get('enabled') and
                          int(c.get('stats', {}).get('handshake', 0)) > now - 180)
    total_rx = sum(int(c.get('stats', {}).get('received', 0)) for c in clients_all)
    total_tx = sum(int(c.get('stats', {}).get('sent', 0)) for c in clients_all)
    def friendly_size(n):
        n = float(n)
        for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
            if n < 1024 or unit == 'TiB':
                return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
            n /= 1024
    head = f'''<div class="overview-layout" id="overview">
        <section class="card summary-card" aria-label="{h(t('overview'))}">
        <div class="section-title compact-title"><div><span class="section-overline">SYSTEM / STATUS</span>
        <h2>{h(t('quick_stats'))}</h2></div>
        <span class="pill pill-{state_pill}"><span class="dot"></span>{h(t('vpn_running' if running else 'vpn_stopped'))}</span></div>
        <div class="headline-metrics">
            <div class="headline-metric"><span>{h(t('connected'))}</span><strong id="live-connected">{connected_count}</strong><small>{h(t('last_seen'))} &lt; 3m</small></div>
            <div class="headline-metric"><span>{h(t('total_clients'))}</span><strong>{len(clients_all)}</strong><small>IPv4 / AWG</small></div>
            <div class="headline-metric"><span>{h(t('total_transfer'))}</span><strong>{h(friendly_size(total_rx+total_tx))}</strong><small>RX + TX</small></div>
        </div>
        <div class="stats-grid">
        {stat('server', t('interface'), state['interface'])}
        {stat('network', t('subnet'), state['subnet'])}
        {stat('radio', t('udp_port'), state['port'])}
        {stat('layers', 'MTU', state['mtu'])}
        {stat('shield', t('mode'), t('full' if state['mode']=='full' else 'split'), mono=False)}
        {stat('globe', t('endpoint'), state['endpoint'])}
        {stat('server', t('dns'), state['dns'])}
        {stat('shield', 'IPv4', t('ipv4_only'), mono=False)}
        </div></section>
        <section class="card graph-card" id="monitoring" aria-label="{h(t('live_traffic'))}">
        <div class="section-title compact-title"><div><span class="section-overline">AWG / MONITORING</span>
        <h2>{icon('activity',18)}{h(t('live_traffic'))}</h2></div><span class="tiny-live"><span class="live-beacon"></span>{h(t('traffic_live'))}</span></div>
        <div class="graph-live-values"><div><small><i class="legend-rx"></i>{h(t('chart_rx'))}</small><strong class="mono" id="rx-rate">—</strong></div>
        <div><small><i class="legend-tx"></i>{h(t('chart_tx'))}</small><strong class="mono" id="tx-rate">—</strong></div></div>
        <div class="chart-frame" id="live-frame" data-unit-k="{h(t('unit_kbit'))}" data-unit-m="{h(t('unit_mbit'))}" data-unit-g="{h(t('unit_gbit'))}" data-unit-b="{h(t('unit_bit'))}">
        <div class="graph-area"><div class="chart-axis-y" aria-hidden="true"><span class="tick-max" data-tick="max"></span><span class="tick-mid" data-tick="mid"></span><span class="tick-zero" data-tick="zero">0</span></div>
        <svg id="traffic-chart" viewBox="0 0 620 190" preserveAspectRatio="none" role="img" aria-label="{h(t('live_traffic'))}">
        <path id="chart-rx" fill="none" stroke="#f3a51e" stroke-width="2.7" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
        <path id="chart-tx" fill="none" stroke="#94a9c2" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg></div>
        <div class="chart-axis-x" aria-hidden="true"><span id="live-from" data-ago="{h(t('chart_ago'))}"></span><span>{h(t('chart_now'))}</span></div></div>
        <p id="traffic-chart-message" class="muted micro">{h(t('traffic_wait'))}</p>
        <div class="graph-footnote">{h(t('refresh_time'))} · <span class="mono">0.0.0.0/0</span></div>
        </section></div>'''

    history_html = f'''<section class="card history-card" id="history">
        <div class="section-title"><h2>{icon('activity',20)}{h(t('history'))}</h2>
        <select id="history-window" aria-label="{h(t('history'))}">
          <option value="24h">24h</option><option value="7d">7d</option><option value="30d">30d</option>
        </select></div><p class="info-line">{h(t('history_note'))}</p>
        <div class="chart-frame history-frame" id="history-frame" data-unit-k="{h(t('unit_kbit'))}" data-unit-m="{h(t('unit_mbit'))}" data-unit-g="{h(t('unit_gbit'))}" data-unit-b="{h(t('unit_bit'))}"
             data-avg="{h(t('chart_avg'))}" data-total="{h(t('chart_total'))}" data-lang="{h(lang)}">
        <div class="history-plot"><div class="chart-axis-y" aria-hidden="true"><span class="tick-max" data-tick="max"></span><span class="tick-mid" data-tick="mid"></span><span class="tick-zero" data-tick="zero">0</span></div>
        <svg id="history-chart" viewBox="0 0 620 190" preserveAspectRatio="none" role="img" aria-label="{h(t('history'))}">
        <path id="history-rx" fill="none" stroke="#f3a51e" stroke-width="2.7" vector-effect="non-scaling-stroke"/>
        <path id="history-tx" fill="none" stroke="#94a9c2" stroke-width="2.4" vector-effect="non-scaling-stroke"/>
        <line id="history-cursor" x1="0" x2="0" y1="8" y2="182" visibility="hidden"/></svg>
        <div class="chart-tip" id="history-tip" hidden></div></div>
        <div class="chart-axis-x" aria-hidden="true"><span id="history-from"></span><span id="history-mid"></span><span id="history-to"></span></div></div>
        <div class="graph-legend"><span><i class="legend-rx"></i>{h(t('chart_rx'))}</span><span><i class="legend-tx"></i>{h(t('chart_tx'))}</span>
        <span class="chart-note" id="history-note"></span></div>
        <p id="history-info" class="muted micro">{h(t('history_empty'))}</p>
        </section>'''
    clients = client_table(request, [state], t, lang) if section == 'clients' else ''
    current=selected_server(request)
    def server_row(x):
        """One server: what it is on the left, its state and actions on the right, on one line;
        deleting goes through the ⋯ menu and a dialog where the name is typed."""
        iface, up = x['interface'], bool(x['running'])
        toggle = (f'<form method="post" action="/server/{h(iface)}/{"stop" if up else "start"}" class="inline">{csrf(request)}'
                  f'<button class="btn btn-secondary btn-small" type="submit">{icon("pause" if up else "play",15)}'
                  f'{h(t("server_stop" if up else "server_start"))}</button></form>' if 'clients' in x else '')
        menu = (f'<details class="instance-action-menu opens-down"><summary aria-label="{h(t("more_actions"))}: {h(iface)}">{icon("more",18)}</summary>'
                f'<div class="instance-action-dropdown"><button type="button" class="danger-action" data-modal-open="delete-server-{h(iface)}">'
                f'{icon("trash",16)}{h(t("server_remove"))}…</button></div></details>')
        dialog = (f'<dialog id="delete-server-{h(iface)}" class="awg-modal awg-modal-small">'
                  f'<div class="modal-header"><h2>{icon("trash",20)}{h(t("server_remove"))} <span class="mono">{h(iface)}</span></h2>'
                  f'<button type="button" class="icon-btn modal-close" aria-label="{h(t("close_window"))}">{icon("x",20)}</button></div>'
                  f'<div class="modal-body"><form method="post" action="/server/{h(iface)}/delete" class="add-client-form" data-confirm-op="server-delete">{csrf(request)}{confirm_field(t)}'
                  f'<p class="info-line">{icon("alert",14)}<span>{h(t("server_remove_confirm"))}</span></p>'
                  f'<label class="field"><span>{h(t("server_remove_type"))}: <b class="mono">{h(iface)}</b></span>'
                  f'<input class="mono" type="text" name="confirm" required autocomplete="off" spellcheck="false" '
                  f'pattern="{h(iface)}" placeholder="{h(iface)}"></label>'
                  f'<div class="modal-footer"><button class="btn btn-danger" type="submit">{icon("trash",16)}{h(t("server_remove"))}</button></div>'
                  f'</form></div></dialog>')
        return (f'<div class="server-row{" is-current" if iface == current else ""}">'
                f'<div class="server-row-main"><span class="instance-nav-status {"is-up" if up else "is-down"}" aria-hidden="true"></span>'
                f'<div><strong>{h(iface)}</strong><small class="mono">{h(x["subnet"])} · UDP {h(x["port"])} · '
                f'{h(t("server_peers").format(n=x.get("clients", 0)))}'
                f'{(" · " + h(t("split"))) if x.get("mode") == "split" else ""}</small></div></div>'
                f'<span class="pill pill-{"running" if up else "stopped"}">{h(t("vpn_running" if up else "vpn_stopped"))}</span>'
                f'<div class="server-row-actions"><a class="btn btn-secondary btn-small" href="/server/{h(iface)}">{h(t("server_switch"))}</a>'
                f'{toggle}{menu}</div></div>{dialog}')
    options = ''.join(server_row(x) for x in instances)
    servers_html=wm_tabs(request, 'list')+f'''<section class="card instances-card" id="servers"><div class="section-title"><div>
        <span class="section-overline">SERVERS / INSTANCES</span><h2>{icon('server',20)}{h(t('server_instances'))}</h2>
        <p class="section-subtitle">{h(t('new_server_hint'))}</p></div>
        <button type="button" class="btn btn-primary" data-modal-open="create-server-modal">{icon('plus',16)}{h(t('new_server'))}</button></div>
        <div class="server-list">{options}</div></section>
        <dialog id="create-server-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('plus',20)}{h(t('new_server'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form method="post" action="/server/create" class="add-client-form new-instance-form">{csrf(request)}
          <p class="info-line">{h(t('new_server_note'))}</p>
          <div class="fields-grid">
          {form_field('interface','awg1',t('server_name'),field_id='create-interface')}
          {form_field('subnet','10.77.20.0/24',t('server_subnet'),field_id='create-subnet')}
          <label class="check-field random-subnet"><input type="checkbox" name="random_subnet" value="1" data-random-subnet="create-subnet">
          <span>{h(t('random_subnet'))}</span></label>
          {form_field('endpoint',state['endpoint'],t('public_endpoint'),field_id='create-endpoint')}
          {form_field('port','51821',t('server_port'),field_id='create-port')}
          {form_field('mtu','1280',t('mtu_label'),field_id='create-mtu')}
          {form_field('dns',state['dns'],t('client_dns'),t('client_dns_hint'),field_id='create-dns')}
          {uplink_field(_default_uplink() or state.get('uplink', ''), t, 'create-uplink')}</div>
          {mode_choice('full', t, 'create')}
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('plus',16)}{h(t('new_server'))}</button></div>
          </form></div></dialog>'''

    section_titles={'overview':t('server_home'), 'clients':t('server_clients'),
                    'monitoring':t('server_monitor'),
                    'servers':t('all_servers')}
    if section not in section_titles: raise HTTPException(404)
    # Each route renders only its own section, never an anchor in a giant dashboard.
    section_html={'overview':head.split('<section class="card graph-card"')[0]+'</div>',
                  'clients':clients, 'monitoring':head[head.index('<section class="card graph-card"'):]+history_html,
                  'servers':servers_html}[section]
    if section=='overview':
        details = [
            (t('subnet'),state['subnet']),
            (t('udp_port'),str(state['port'])),
            (t('public_endpoint'),state['endpoint']),
            *([(t('dom_in_configs'), state['client_host'])] if state.get('client_host', state['endpoint']) != state['endpoint'] else []),
            ('MTU',str(state['mtu'])),
            (t('client_dns'),state['dns']),
            (t('mode'),t('full' if state['mode']=='full' else 'split')),
            *([(t('server_uplink'), state.get('uplink', ''))] if state['mode'] == 'full' and state.get('uplink') else []),
        ]
        details_html=''.join(f'<div class="server-detail"><dt>{h(label)}</dt><dd>{h(value)}</dd></div>' for label,value in details)
        silent = (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(t("watch_silent_overview"))} '
                  f'<a href="/servers/{h(state["interface"])}/settings?part=rotate">{h(t("watch_what_now"))}</a></span></p>'
                  if (state.get('watch') or {}).get('state') == 'silent' else '')
        silent += split_notice(state, t)
        try: overview = control(request, 'overview')
        except RuntimeError: overview = {}
        section_html=silent+tree_box(request,[state],t,state['interface'])+f'''<div class="server-home-grid">
          {status_card(request, state, t, lang, clients_all, connected_count, total_rx + total_tx, friendly_size, overview)}
          <section class="card server-connection-card"><div class="server-home-top"><h2>{h('Подключение' if lang=='ru' else 'Connection')}</h2>
            <a class="quiet-link" href="/servers/{h(state['interface'])}/settings">{h(t('server_settings'))}{icon('chevron-right',15)}</a></div>
            <dl class="server-details">{details_html}</dl>
            <form method="post" action="/servers/{h(state['interface'])}/probe" class="probe-form">{csrf(request)}
            <small>{h(t('probe_hint'))}</small>
            <button class="btn btn-secondary btn-small" type="submit" data-busy-text="{h(t('probe_running'))}">{icon('activity',15)}{h(t('probe_button'))}</button></form>
          </section></div>{overview_second_row(request, state, t, overview, friendly_size)}'''
    if section=='monitoring':
        section_html = '<div class="server-monitor-stack">' + monitor_summary(request,clients_all,now_ts,t,lang) + head[head.index('<section class="card graph-card"'):head.rfind('</section></div>')+10] + history_html + '</div>'
    return page(section_titles[section], section_html, request)


def servers_text(n, ru):
    """«1 сервер», «4 сервера», «11 серверов»; "1 server", "4 servers"."""
    if not ru:
        return f'{n} server' + ('' if n == 1 else 's')
    few = n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14)
    return f'{n} ' + ('сервер' if n % 10 == 1 and n % 100 != 11 else 'сервера' if few else 'серверов')


@app.get('/servers')
def servers_page(request: Request):
    require_auth(request)
    if request.query_params.get('view', 'list') != 'list': return world_page(request)
    return server_content(request, 'servers')


@app.get('/servers/{interface}')
def server_shortcut(request: Request, interface: str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return RedirectResponse(f'/servers/{interface}/overview', status_code=303)


@app.get('/servers/{interface}/{section}')
def server_page(request: Request, interface: str, section: str):
    require_auth(request)
    if section not in ('overview','clients','addresses','network','monitoring','settings','ports','dns') or not SERVER_RE.fullmatch(interface):
        raise HTTPException(404)
    if section in ('ports', 'dns'):
        require_admin(request)
    if interface not in [x['interface'] for x in server_list()]: raise HTTPException(404)
    if section == 'ports':
        return ports_page(request)
    if section == 'dns':
        return dns_page(request, interface)
    return server_content(request, section)


def _dashboard_plot(name, title, subtitle='', height=144, ru=True, toolbar=True):
    'Accessible inline SVG with real series populated by panel.js.'
    # name is either validated awgN or the fixed prefix 'wan'.
    assert name=='wan' or SERVER_RE.fullmatch(name)
    gid='dash-fill-'+name
    heading=(f'<div class="dash-plot-toolbar"><div><strong>{h(title)}</strong><small>{h(subtitle)}</small></div></div>'
             if toolbar else '')
    return f'''<div class="dash-plot" data-plot="{name}">
      {heading}
      <div class="dash-plot-area">
        <svg viewBox="0 0 680 {height}" preserveAspectRatio="none" role="img" aria-label="{h(title)}">
          <defs><linearGradient id="{gid}-rx" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f8b444" stop-opacity=".30"/><stop offset="100%" stop-color="#f8b444" stop-opacity="0"/></linearGradient>
          <linearGradient id="{gid}-tx" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#8fb4ff" stop-opacity=".22"/><stop offset="100%" stop-color="#8fb4ff" stop-opacity="0"/></linearGradient></defs>
          <path class="dash-grid" d="M0 28H680 M0 67H680 M0 106H680"/>
          <path data-area="rx" fill="url(#{gid}-rx)"/>
          <path data-area="tx" fill="url(#{gid}-tx)"/>
          <path data-line="rx" class="dash-line dash-line-rx"/>
          <path data-line="tx" class="dash-line dash-line-tx"/>
          <line data-cursor x1="0" x2="0" y1="8" y2="{height-12}" class="dash-cursor" visibility="hidden"/>
        </svg>
        <div class="dash-chart-empty" data-chart-empty>{'Сбор данных…' if ru else 'Collecting data…'}</div>
        <div class="dash-chart-tip" data-chart-tip hidden></div>
      </div>
      <div class="dash-chart-foot"><span data-time-left>{'−15м' if ru else '−15m'}</span><span data-chart-peak>{'Пик' if ru else 'Peak'}: —</span><span data-time-right>{'Сейчас' if ru else 'Now'}</span></div>
    </div>'''


@app.get('/')
def infrastructure_overview(request: Request, view: str = ''):
    if not logged(request): return RedirectResponse('/login')
    lang=lang_of(request);t=lambda k:tr(lang,k)
    ru=lang=='ru'
    if view not in ('','load','network'): raise HTTPException(404)
    servers=[x for x in server_list() if SERVER_RE.fullmatch(x.get('interface',''))]
    conf_sync_all(request,servers)
    if view=='network': return home_tree(request,servers,t,lang)
    online=sum(bool(x.get('running')) for x in servers)
    total_clients=sum(int(x.get('clients',0)) for x in servers)
    tx_label='Отправлено' if ru else 'Sent'
    rx_label='Получено' if ru else 'Received'
    dash_metric=lambda key,title,value_title,detail: f'''<article class="host-kpi" data-kpi="{key}" data-level="">
      <div class="host-kpi-heading"><span>{h(title)}</span><span class="kpi-level" data-kpi-level></span></div>
      <div class="host-kpi-value" id="host-{key}">—</div>
      <div class="host-kpi-detail" id="host-{key}-detail">{h(detail)}</div>
      <svg viewBox="0 0 280 100" preserveAspectRatio="none" class="host-kpi-chart" aria-hidden="true">
        <path d="M0 50H280" class="host-kpi-half"/><path data-kpi-area="{key}"/><path data-kpi-line="{key}"/></svg></article>'''
    cards=''.join(dash_metric(key,title,title,detail) for key,title,detail in [
       ('cpu','Процессор' if ru else 'CPU','Логические ядра' if ru else 'Logical cores'),
       ('ram','Память' if ru else 'RAM','Оперативная память' if ru else 'System memory'),
       ('swap','Подкачка' if ru else 'SWAP','Использование подкачки' if ru else 'Swap usage'),
       ('disk','Диск' if ru else 'DISK','Корневая файловая система' if ru else 'Root filesystem')])
    traffic=_dashboard_plot('wan','Трафик внешнего интерфейса' if ru else 'Uplink traffic',
                            'WAN · RX / TX',174,ru=ru,toolbar=False)
    down=[x['interface'] for x in servers if not x.get('running')]
    warnings = {s['interface']: fleet_port_warning(s, lang) for s in servers} if is_admin(request) else {}
    first_warning = next((w for w in warnings.values() if w), None)
    if not servers:
        state,status_title,status_sub=('idle','Серверов пока нет' if ru else 'No servers yet',
            'Создайте первый сервер на странице «Серверы».' if ru else 'Create the first server on the Servers page.')
    elif down:
        state,status_title,status_sub=('warn','Нужно внимание' if ru else 'Needs attention',
            ('Остановлен: ' if ru else 'Stopped: ')+', '.join(down)+'.')
    elif first_warning:
        state,status_title,status_sub=('warn','Нужно внимание' if ru else 'Needs attention',first_warning['detail'])
    else:
        state,status_title,status_sub=('ok','Всё работает' if ru else 'All good',
            'Все серверы запущены.' if ru else 'All servers are running.')
    def period_button(key,label):
        on=key=='15m'
        cls=' class="is-active"' if on else ''
        pressed='true' if on else 'false'
        return f'<button type="button" data-period="{key}"{cls} aria-pressed="{pressed}">{label}</button>'
    periods=''.join(period_button(key,label) for key,label in
                    (('5m','5м' if ru else '5m'),('15m','15м' if ru else '15m'),('1h','1ч' if ru else '1h')))
    status=f'''<section class="fleet-status" data-state="{state}" data-servers-up="{online}" data-servers-total="{len(servers)}"
        data-clients-total="{total_clients}" aria-label="{'Сводка состояния' if ru else 'Status summary'}">
      <div class="fleet-status-main" role="status">
        <span class="fleet-status-mark" aria-hidden="true"><i></i></span>
        <div><h2 id="fleet-title">{h(status_title)}</h2><p id="fleet-sub">{h(status_sub)}</p></div></div>
      <dl class="fleet-facts">
        <div><dt>{'Серверы' if ru else 'Servers'}</dt><dd id="fleet-servers">{online} {'из' if ru else 'of'} {len(servers)}</dd></div>
        <div><dt>{'Клиенты онлайн' if ru else 'Clients online'}</dt><dd id="fleet-clients">— {'из' if ru else 'of'} {total_clients}</dd></div>
        <div><dt>{'Нагрузка' if ru else 'Load'}</dt><dd id="fleet-load">—</dd></div></dl>
      <div class="fleet-controls">
        <div class="period-switch" role="group" aria-label="{'Период графиков' if ru else 'Chart period'}" data-period-switch>{periods}</div>
        <span class="infra-pulse"><i></i>{'Автообновление 5 с' if ru else 'Live · 5 s'}</span></div>
    </section>'''
    host=f'''{status}<div class="infra-section-head"><h2>{'Система' if ru else 'System'}</h2></div>
      <div class="host-kpi-grid">{cards}</div>
      <div class="host-chart-grid"><section class="host-traffic-panel">
        <div class="host-panel-head"><div><span class="host-panel-eyebrow">{'СЕТЬ / ВНЕШНИЙ ИНТЕРФЕЙС' if ru else 'NETWORK / WAN'}</span>
          <h3>{'Скорость трафика хоста' if ru else 'Host traffic speed'}</h3></div>
          <div class="dash-live-legend"><span><i class="dash-dot rx"></i>{'Получение' if ru else 'Download'} <b id="wan-rx-rate">—</b></span>
          <span><i class="dash-dot tx"></i>{'Отправка' if ru else 'Upload'} <b id="wan-tx-rate">—</b></span></div></div>
        {traffic}
        <div class="host-network-totals"><div><small>{rx_label}</small><strong id="wan-rx-total">—</strong></div>
          <div><small>{tx_label}</small><strong id="wan-tx-total">—</strong></div>
          <div><small>{'Сетевой интерфейс' if ru else 'Uplink'}</small><strong id="wan-interface">—</strong></div></div>
      </section>
      <section class="host-connections-panel"><div class="host-panel-head"><div><span class="host-panel-eyebrow">{'СЕТЬ / СОЕДИНЕНИЯ' if ru else 'NETWORK / SOCKETS'}</span>
        <h3>{'Соединения' if ru else 'Connections'}</h3></div></div>
        <strong class="host-connections-number" id="host-sockets-total">—</strong>
        <span class="host-submetric">{'TCP + UDP сокеты' if ru else 'TCP + UDP sockets'}</span>
        <div class="host-socket-split"><div><i class="dash-dot tx"></i> TCP <b id="host-tcp">—</b></div>
        <div><i class="dash-dot rx"></i> UDP <b id="host-udp">—</b></div></div>
        <svg class="socket-trend" viewBox="0 0 280 116" preserveAspectRatio="none" role="img" aria-label="{'Количество сокетов' if ru else 'Socket count'}">
          <path d="M0 30H280 M0 67H280 M0 103H280" class="dash-grid"/>
          <path data-socket-area></path><path data-socket-line></path></svg>
        <div class="socket-panel-foot">{'TCP: установленные; UDP: сокеты' if ru else 'TCP: established; UDP: sockets'}</div>
        <div class="host-network-totals"><div><small>{'Время работы ОС' if ru else 'OS uptime'}</small><strong id="host-uptime">—</strong></div>
          <div><small>{'Панель · RAM' if ru else 'Panel · RAM'}</small><strong id="host-panel-ram">—</strong></div></div>
      </section></div>'''
    instance_cards=[]
    for info in servers:
        iface=info['interface'];running=bool(info.get('running'))
        count=int(info.get('clients') or 0)
        graph=_dashboard_plot(iface,'Скорость RX / TX' if ru else 'RX / TX speed',
                               'Данные каждого экземпляра' if ru else 'Per-instance traffic',144,ru=ru)
        confirm=('Перезапустить '+iface+'? Клиенты временно отключатся.' if ru else 'Restart '+iface+'? Clients will disconnect briefly.')
        stop_confirm=('Остановить '+iface+'? Все его клиенты потеряют VPN-соединение.' if ru else 'Stop '+iface+'? Its clients will disconnect.')
        action=('stop' if running else 'start')
        action_label=('Остановить' if running else 'Запустить') if ru else ('Stop' if running else 'Start')
        warning = warnings.get(iface)
        port_link = ''
        if iface in warnings:
            label = warning['label'] if warning else ''
            port_link = (f'<a href="/servers/{iface}/ports" class="ports-warn" data-port-warning'
                         f' title="{h(t("port_go"))}"{"" if label else " hidden"}>'
                         f'{icon("alert",12)} <b>{h(label)}</b></a>')
        card=f'''<article class="instance-dashboard" data-awg-instance="{h(iface)}">
          <header class="instance-dash-heading"><div class="instance-heading-main">
            <span class="instance-emblem">{icon('server',22)}</span>
            <div><h3>{h(iface)}</h3><p class="instance-dash-meta"><span>{h(info.get('subnet',''))}</span>
              <span>UDP {h(info.get('port',''))}</span>{port_link}</p></div></div>
            <span class="instance-state {'up' if running else 'down'}" data-instance-state><i></i>{'Запущен' if running and ru else 'Running' if running else 'Остановлен' if ru else 'Stopped'}</span></header>
          <div class="instance-speed-row">
            <div><small><i class="dash-dot rx"></i>{'Получение' if ru else 'Download'}</small><strong id="{iface}-rx-rate">—</strong></div>
            <div><small><i class="dash-dot tx"></i>{'Отправка' if ru else 'Upload'}</small><strong id="{iface}-tx-rate">—</strong></div>
            <div><small>{'Онлайн / всего' if ru else 'Online / total'}</small><div class="instance-online"><strong id="{iface}-connected">— / {count}</strong><span class="presence" id="{iface}-presence" role="img" hidden></span></div></div>
          </div>{graph}
          <div class="instance-bottom-metrics"><div><span>{rx_label}</span><strong id="{iface}-rx-total">—</strong></div>
            <div><span>{tx_label}</span><strong id="{iface}-tx-total">—</strong></div>
            <div><span>{'Время работы' if ru else 'Uptime'}</span><strong id="{iface}-uptime">—</strong></div></div>
          <footer class="instance-dash-actions">
            <a class="btn btn-primary btn-small" href="/servers/{iface}/overview">{'Управление' if ru else 'Manage'}</a>
            <a class="btn btn-secondary btn-small" href="/servers/{iface}/clients">{'Клиенты' if ru else 'Clients'}</a>
            <a class="btn btn-secondary btn-small" href="/servers/{iface}/settings">{'Настройки' if ru else 'Settings'}</a>
            <details class="instance-action-menu"><summary aria-label="{'Операции с сервером' if ru else 'Server actions'}" title="{'Операции с сервером' if ru else 'Server actions'}">{icon('more',18)}</summary>
             <div class="instance-action-dropdown">'''
        if running:
            card+=f'''<form method="post" action="/server/{iface}/restart" data-confirm="{h(confirm)}">{csrf(request)}
                <button type="submit">{icon('restart',16)}{'Перезапустить' if ru else 'Restart'}</button></form>'''
        card+=f'''<form method="post" action="/server/{iface}/{action}" data-confirm="{h(stop_confirm if running else '')}">{csrf(request)}
                <button type="submit" class="{'danger-action' if running else ''}">{h(action_label)}</button></form></div></details>
          </footer></article>'''
        instance_cards.append(card)
    if not servers:instance_cards.append('<div class="infra-empty">'+h('Серверов пока нет' if ru else 'No servers yet')+'</div>')
    content=f'''<div class="infrastructure-dashboard" data-dashboard="host" data-kbit="{h(t('unit_kbit'))}" data-mbit="{h(t('unit_mbit'))}" data-gbit="{h(t('unit_gbit'))}">
       {host}<div class="infra-section-head instances-title"><div><h2>{'Экземпляры AWG' if ru else 'AWG instances'}</h2>
         <span>{servers_text(len(servers), ru)}</span></div>
         <a class="quiet-link" href="/servers">{'Управление серверами' if ru else 'Manage servers'}{icon('chevron-right',16)}</a></div>
       <div class="instance-dash-grid">{''.join(instance_cards)}</div>
       </div>'''
    action,dialog=home_attention(request,servers,t,lang)
    return page(t('nav_overview'),home_tabs('load',t)+content+dialog,request,heading_action=action)


@app.post('/client')
@app.post('/servers/{interface}/clients')
async def create(request: Request, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf',''))
    payload = {'name':str(data.get('name','')),
               'comment':str(data.get('comment','')),
               'expires_at':str(data.get('expires_at','')),
               'traffic_limit_bytes':gib_bytes(data.get('quota_gib','0')),
               **owner_choice(data),
               'owner_export':data.get('owner_export')=='1',
               **policy_extras(data),
               'routed_subnets':str(data.get('routed_subnets','')),
               'i_enabled':'1' if data.get('i_enabled')=='1' else '0',
               **{f'i{n}':str(data.get(f'i{n}','')) for n in range(1,6)}}
    try:
        if str(data.get('ip', '')).strip():
            payload['ip'] = str(data['ip']).strip()
        if 'address_mask' in data:
            payload['address_mask'] = str(data['address_mask'])
        result = control(request, 'add', payload)
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'create_error'), exc)
    audit_event('client_added',f"{selected_server(request)}/{result['name']}")
    return RedirectResponse(scoped_client(request, result['name']), status_code=303)


@app.post('/servers/{interface}/clients/batch')
async def create_batch(request: Request, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf',''))
    payload = {'prefix':str(data.get('prefix','')).strip(), 'count':str(data.get('count','')), 'start':str(data.get('start','1')),
               'expires_at':str(data.get('expires_at','')), 'traffic_limit_bytes':gib_bytes(data.get('quota_gib','0')),
               **policy_extras(data)}
    try: result = control(request, 'add-batch', payload)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'create_error'), exc)
    created = result['clients']
    audit_event('client_added', f"{selected_server(request)}/{created[0]['name']}..{created[-1]['name']} ({len(created)})")
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for item in created:
            archive.writestr(item['name'] + '.conf', item['config'])
    return Response(buffer.getvalue(), media_type='application/zip', headers={
        'Content-Disposition': f'attachment; filename="{payload["prefix"]}-{len(created)}-clients.zip"',
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


def gib_bytes(raw):
    try:
        value=float(raw)
        if not 0<=value<=100000 or not (value < float('inf')):
            raise ValueError()
    except (ValueError,TypeError):
        raise HTTPException(422,detail='Invalid quota (GiB)') from None
    return int(value*1024**3)
