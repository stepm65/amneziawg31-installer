# Form helpers, the server page and settings, the overview, creating clients.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


LAST_TOTP_STEP = [0]
LAST_TOTP_STEPS = {}


def known_groups(request):
    try: return [c.get('group_name', '') for c in control(request, 'list').get('clients', [])]
    except RuntimeError: return []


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
            'group': ' '.join(str(form.get('group', '')).split())[:64]}


def group_field(value, prefix, lang, groups=()):
    options = ''.join(f'<option value="{h(g)}">' for g in sorted(set(groups)) if g)
    return (f'<label class="field" for="{prefix}-group"><span>{h(tr(lang, "group"))}</span>'
            f'<input id="{prefix}-group" name="group" value="{h(value)}" maxlength="32" list="{prefix}-groups" autocomplete="off">'
            f'<datalist id="{prefix}-groups">{options}</datalist><small>{h(tr(lang, "group_hint"))}</small></label>')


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


def switch_field(field_id, name, text_prefix, state, lang, order=('on', 'off')):
    """An on/off server switch as a labelled select with a one-line explanation."""
    current = state.get(name, order[0])
    options = ''.join(f'<option value="{value}"{" selected" if current == value else ""}>'
                      f'{h(tr(lang, text_prefix + "_" + value))}</option>' for value in order)
    return (f'<label class="field" for="{field_id}"><span>{h(tr(lang, text_prefix + "_label"))}</span>'
            f'<select id="{field_id}" name="{name}">{options}</select>'
            f'<small>{h(tr(lang, text_prefix + "_hint"))}</small></label>')


def split_notice(state, t, link=True):
    """A server without the full tunnel says so where it is looked at (0.41): a handshake and no internet was the symptom."""
    if state.get('mode') == 'full': return ''
    more = f' <a href="/servers/{h(state["interface"])}/settings#server-mode">{h(t("mode_switch_link"))}</a>' if link else ''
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
    started = (overview or {}).get('started')
    if running and started:
        stamp = page_time(int(started)).strftime('%d.%m %H:%M ') + zone_mark(int(started))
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
    soon = datetime.fromtimestamp(now + 3 * 86400, timezone.utc).isoformat()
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
    events = ''.join(f'<li><span class="audit-time">{h(str(e.get("timestamp", ""))[5:16].replace("T", " "))}</span>'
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
    groups_all = [c.get('group_name') or '' for c in clients_all]
    now = time.time()
    now_ts = int(now)
    soon = datetime.fromtimestamp(now + 3 * 86400, timezone.utc).isoformat()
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
    def sort_head(key, label):
        # A button in each header: click sorts, a second click reverses; panel.js remembers the choice.
        return (f'<th aria-sort="none" data-sort-column="{key}"><button type="button" class="sort-button" data-sort-key="{key}">'
                f'<span>{h(label)}</span><svg class="sort-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="sort-up" d="M3 4.5 6 1.5l3 3"/><path class="sort-down" d="M3 7.5l3 3 3-3"/></svg></button></th>')
    rows = ''
    owners_known = owners_all()
    owner_names = {o['id']: o['name'] for o in owners_known}
    for c in state['clients']:
        st = c.get('stats', {})
        name = h(c['name'])
        encoded_name = quote(c['name'], safe='')
        active = bool(c['enabled'])
        base = f'/servers/{quote(state["interface"], safe="")}/clients/{encoded_name}'
        toggle = 'disable' if active else 'enable'
        traffic_total = int(st.get('received', 0) or 0) + int(st.get('sent', 0) or 0)
        group = c.get('group_name') or ''
        hs = int(st.get('handshake') or 0)
        is_online = bool(hs) and now_ts - hs <= 180
        flag_on = dict((
            ('online', is_online),
            ('never', not hs), ('stale', bool(c.get('config_stale'))),
            ('sub', bool(c.get('subscription'))), ('owner', bool(c.get('owner_id') or c.get('telegram_id'))),
            ('owner_limit', str(c.get('disabled_reason') or '').startswith('owner_')),
            ('expired', c.get('disabled_reason') == 'expired'), ('quota', c.get('disabled_reason') == 'quota'),
            ('schedule', bool(c.get('schedule'))), ('routing', bool(c.get('routing'))), ('shared', bool(c.get('shared_at'))),
            ('expiring', bool(c.get('expires_at')) and active and c['expires_at'] <= soon),
            ('recent', bool(hs) and now_ts - hs <= 86400), ('quota_near', quota_near(c))))
        if is_admin(request):
            status = monitor_status(c,now_ts)
            if status:
                flag_on.update({'mon_all':True,'mon_'+status:True})
        flags = ' '.join(flag for flag, on in flag_on.items() if on)
        # Presence (is the tunnel up right now?) and access (is the client allowed?) are different questions.
        if hs:
            stamp = page_time(hs).strftime('%Y-%m-%d %H:%M ') + zone_mark(hs)
            last = (f'<small class="handshake" data-since="{hs}" title="{h(t("last_seen"))}: {h(stamp)}">'
                    f'{h(ago_text(lang, now_ts - hs))}</small>')
        else:
            last = f'<small class="handshake">{h(t("never"))}</small>'
        presence_cell = (f'<td><span class="presence-state {"is-online" if is_online else "is-offline"}"><i aria-hidden="true"></i>'
                         f'{h(t("online_now" if is_online else "offline_now"))}</span>{last}</td>')
        reason = ('filter_expired' if flag_on['expired'] else 'filter_quota' if flag_on['quota']
                  else 'schedule_off_note' if c.get('disabled_reason') == 'schedule'
                  else 'shared_off_note' if c.get('disabled_reason') == 'shared' else 'filter_shared' if flag_on['shared']
                  else 'owner_limit_note' if flag_on['owner_limit'] else 'filter_expiring' if flag_on['expiring'] else '')
        owner_name = owner_names.get(c.get('owner_id') or '', '')
        access_cell = (f'<td><span class="access-pill {"is-on" if active else "is-off"}">{h(t("access_on" if active else "access_off"))}</span>'
                       + (f'<small class="access-note{" is-warn" if reason in ("filter_shared", "shared_off_note") else ""}">{h(t(reason))}</small>' if reason else '')
                       + (f'<small class="config-stale" title="{h(t("config_stale_hint"))}">{icon("info",12)}{h(t("config_stale"))}</small>'
                          if c.get('config_stale') else '') + '</td>')
        identity = hashlib.sha256((c.get('public_key') or '').encode()).hexdigest()
        rename = (f'<button type="button" data-modal-open="rename-client-modal" data-name="{name}" '
                  f'data-ip="{h(c["ip"])}" data-identity="{identity}">{icon("pencil",16)}{h(t("rename_peer"))}</button>'
                  if is_admin(request) else '')
        # One main action (the .conf file) and the rest behind a menu: the row stays calm.
        actions = (f'<div class="action-group" role="group" aria-label="{h(t("actions"))}: {name}">'
                   f'<a class="btn btn-secondary btn-small" href="{base}/download" download aria-label="{h(t("download"))}: {name}">'
                   f'{icon("download",16)}{h(t("config_short"))}</a>'
                   f'<details class="row-menu"><summary class="action-icon" aria-label="{h(t("more_actions"))}: {name}">{icon("more",18)}</summary>'
                   f'<div class="row-menu-list">'
                   f'<a href="{base}">{icon("file",16)}{h(t("client_details"))}</a>'
                   f'{rename}'
                   f'<a href="{base}/diagnostics">{icon("activity",16)}{h(t("map_diag"))}</a>'
                   f'<form method="post" action="{base}/{toggle}" class="inline">{csrf(request)}'
                   f'<button type="submit">{icon("pause" if active else "play",16)}{h(t("disable" if active else "enable"))}</button></form>'
                   f'<form method="post" action="{base}/delete" class="inline" data-confirm="{h(t("confirm_delete"))}">{csrf(request)}'
                   f'<button class="is-danger" type="submit">{icon("trash",16)}{h(t("delete"))}</button></form>'
                   '</div></details></div>')
        rows += (f'<tr class="client-row" data-name="{h(c["name"].lower())}" data-ip="{h(c["ip"])}" data-enabled="{int(active)}" '
                 f'data-group="{h(group)}" data-flags="{flags}" data-text="{h(" ".join(x for x in (group, owner_name, c.get("comment") or "") if x).lower())}" '
                 f'data-handshake="{hs}" data-traffic="{traffic_total}" data-presence="{"online" if is_online else "offline"}"><td><input class="peer-select" type="checkbox" form="bulk-delete-form" data-monitor="{h(c.get("monitor_revision",""))}" name="names" value="{name}" aria-label="{name}"></td><td class="client-name">'
                 # A dot on the client icon marks extra [Interface] lines (variant B chosen by the author).
                 + (f'<span class="client-icon has-extra" title="{h(t("extra_badge_hint"))}">{icon("server",16)}'
                    f'<span class="extra-dot" aria-hidden="true"></span><span class="sr-only">{h(t("extra_badge_hint"))}</span></span>'
                    if c.get('extra_lines') is True else icon("server",16))
                 + f'<span>{h(c["name"])}</span>'
                 + (f'<span class="group-chip">{h(group)}</span>' if group else '')
                 + (f'<a class="owner-chip" href="/owners/{h(c["owner_id"])}" title="{h(t("owner"))}">{icon("users",12)}{h(owner_name)}</a>'
                    if owner_name else '') + '</td>'
                 f'<td><code class="ip-pill">{h(c["ip"])}</code>'
                 f'<small class="peer-routes-compact">{h(c.get("routed_subnets", ""))}</small></td>'
                 + presence_cell + (monitor_cell(c,base,now_ts,t,lang) if is_admin(request) else '<td>—</td>') + access_cell +
                 f'<td><span class="traffic mono">↓ {h(human_size(st.get("received",0)))} <span class="traffic-divider"></span> '
                 f'↑ {h(human_size(st.get("sent",0)))}</span></td>'
                 f'<td class="actions-cell">{actions}</td></tr>')

    if not rows:
        rows = (f'<tr><td colspan="8"><div class="empty-state">{icon("users",26)}'
                f'<strong>{h(t("no_clients"))}</strong><span>{h(t("no_clients_hint"))}</span>'
                '</div></td></tr>')
    def chip_matches(chip, c):
        on = bool(c.get('enabled'))
        online = bool(int(c.get('stats', {}).get('handshake') or 0)) and now_ts - int(c.get('stats', {}).get('handshake') or 0) <= 180
        return {'all': True, 'online': on and online, 'offline': on and not online, 'disabled': not on}[chip]
    chips = ''.join(
        f'<button type="button" class="filter-chip" data-client-chip="{chip}" aria-pressed="{"true" if chip == "all" else "false"}">'
        f'<span>{h(t("chip_" + chip))}</span><b>{sum(chip_matches(chip, c) for c in clients_all)}</b></button>'
        for chip in ('all', 'online', 'offline', 'disabled'))
    mon_button = (f'<button type="button" class="btn btn-secondary btn-small" data-modal-open="mon-batch" '
                  f'data-needs-selection disabled>{icon("activity",16)}{h(t("nav_monitoring"))}</button>' if is_admin(request) else '')
    clients = f'''<section class="card clients-card" id="clients">
        <div class="section-title"><div><span class="section-overline">PEERS / ACCESS</span>
        <h2>{icon('users',20)}{h(t('clients'))}</h2>
        <p class="section-subtitle">{h(t('client_help'))}</p></div>
        <div class="clients-actions">
        <button type="button" class="btn btn-secondary" data-modal-open="batch-client-modal">{icon('users',16)}{h(t('batch_title'))}</button>
        <button type="button" class="btn btn-primary" data-modal-open="add-client-modal">{icon('plus',16)}{h(t('add_client'))}</button>
        </div></div>
        <div class="table-tools"><label class="table-search">{icon('search',16)}<input id="client-search" type="search" placeholder="{h(t('search_clients'))}" aria-label="{h(t('search_clients'))}"></label>
        <div class="filter-chips" role="group" aria-label="{h(t('status_filters'))}">{chips}</div>
        <div class="table-tools-more"><label class="table-filter"><span class="sr-only">{h(t('group'))}</span><select id="client-group-filter" aria-label="{h(t('group'))}">
          <option value="*">{h(t('group_all'))}</option>{''.join(f'<option value="{h(g)}">{h(g)}</option>' for g in sorted(set(groups_all)) if g)}
          <option value="">{h(t('group_none'))}</option></select></label>
        <label class="table-filter"><span class="sr-only">{h(t('filter_state'))}</span><select id="client-state-filter" aria-label="{h(t('filter_state'))}">
          {''.join(f'<option value="{key}">{h(t("filter_" + (key or "all")))}</option>' for key in ('', 'expiring', 'stale', 'quota_near', 'quota', 'expired', 'recent', 'sub', 'owner', 'schedule', 'routing', 'shared'))}
          {monitor_options(request,t)}</select></label>
        <span class="table-count mono" id="client-count" data-total="{len(clients_all)}" aria-live="polite">{len(clients_all)} {h('клиентов' if lang=='ru' else 'peers')}</span>
        <a class="btn btn-secondary btn-small" href="/servers/{h(state['interface'])}/export/clients.csv" download title="{h(t('export_csv_hint'))}">{icon('download',15)}{h(t('export_csv'))}</a></div></div>
        {bulk_notice(request, t)}
        <form id="bulk-enable-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names hidden>{csrf(request)}<input type="hidden" name="action" value="enable"></form>
        <form id="bulk-disable-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names hidden>{csrf(request)}<input type="hidden" name="action" value="disable"></form>
        <form id="bulk-delete-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-delete" data-confirm="{h(t('bulk_delete_confirm'))}">{csrf(request)}
        <div class="bulk-toolbar" id="bulk-toolbar" role="region" aria-label="{h(t('bulk_region'))}" hidden><span id="bulk-selection-count" aria-live="polite">{h(t('selected_count'))}: 0</span>
        <button type="submit" form="bulk-enable-form" class="btn btn-secondary btn-small" data-needs-selection disabled>{icon('play',15)}{h(t('bulk_enable'))}</button>
        <button type="submit" form="bulk-disable-form" class="btn btn-secondary btn-small" data-needs-selection disabled>{icon('pause',15)}{h(t('bulk_disable'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-extend-modal" data-needs-selection disabled>{icon('calendar',15)}{h(t('bulk_extend'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-limit-modal" data-needs-selection disabled>{icon('activity',15)}{h(t('bulk_limit'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-group-modal" data-needs-selection disabled>{icon('tag',15)}{h(t('bulk_group'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-owner-modal" data-needs-selection disabled>{icon('users',15)}{h(t('owner'))}</button>
        <button id="bulk-extra-button" type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-extra-modal" data-needs-selection disabled>{icon('file',16)}{h(t('extra_bulk'))}</button>
        {'<button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-routing-modal" data-needs-selection disabled>' + icon('route',15) + h(t('bulk_routing')) + '</button>' if state.get('mode') == 'full' else ''}
        {mon_button}<button id="bulk-delete-button" type="submit" class="btn btn-danger btn-small" disabled>{icon('trash',16)}{h(t('bulk_delete'))}</button>
        <button type="button" class="bulk-clear" id="bulk-clear" aria-label="{h(t('selected_clear'))}" title="{h(t('selected_clear'))}">{icon('x',18)}</button></div></form>
        <div class="table-scroll"><table><thead><tr>
        <th><input type="checkbox" id="select-all-peers" aria-label="{h(t('select_all'))}"></th>{sort_head('name',t('name'))}{sort_head('ip',t('vpn_ip'))}{sort_head('presence',t('presence'))}<th>{h(t('mon_column'))}</th>{sort_head('status',t('access'))}
        {sort_head('traffic',t('traffic'))}<th class="actions-head">{h(t('actions'))}</th></tr></thead><tbody data-sortable-clients>{rows}</tbody></table></div>
        </section>

        {monitor_batch_dialog(request,state['interface'],t)}
        <!-- Add client modal -->
        <dialog id="add-client-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('plus',20)}{h(t('add_client'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/client">{csrf(request)}
          <label class="field" for="client-name"><span>{h(t('client_name'))}</span>
          <input id="client-name" name="name" placeholder="{h(t('client_placeholder'))}"
          pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="32" required autofocus></label>
          <label class="field" for="new-client-ip"><span>{h(t('peer_address'))}</span>
          <input id="new-client-ip" name="ip" type="text" inputmode="decimal" autocomplete="off" maxlength="15"
          value="{h(request.query_params.get('new_ip','')[:15])}" placeholder="{h(t('map_auto'))}">
          <small>{h(state['subnet'])} · {h(t('map_optional'))}</small></label>
          {mask_field(state, t)}
          <div class="peer-network-options">
            <label class="field" for="routed-subnets-new"><span>{h(t('peer_routes'))}</span>
            <textarea id="routed-subnets-new" name="routed_subnets" rows="2" placeholder="192.168.50.0/24"></textarea>
            <small>{h(t('peer_routes_hint'))}</small></label>
            <div class="fields-grid">
              {form_field('comment','',t('comment'),required=False,field_id='new-comment')}
              {expiry_field('', 'new-expires', lang)}
              {form_field('quota_gib','0',t('quota'),required=False,field_id='new-quota')}
              {owner_select(owners_known, '', 'new-owner', lang)}
              {policy_extra_fields({'_lang':lang, '_groups':groups_all}, 'new')}
            </div>
            <label class="check-field"><input type="checkbox" name="owner_export" value="1"><span>{h(t('owner_export'))}</span></label>
            {cps_block('new', *mask_defaults(state), lang)}
          </div>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('plus',16)}{h(t('add_client_submit'))}</button></div>
          </form>
          </div>
        </dialog>

        <!-- Extend / quota for the selected clients -->
        <dialog id="bulk-extend-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('calendar',20)}{h(t('bulk_extend_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="extend">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field" for="bulk-extend-days"><span>{h(t('bulk_extend_days'))}</span>
          <input id="bulk-extend-days" name="days" type="number" inputmode="numeric" min="1" max="3650" value="30" required list="bulk-extend-presets"></label>
          <datalist id="bulk-extend-presets"><option value="7"><option value="30"><option value="90"><option value="365"></datalist>
          <p class="info-line">{h(t('bulk_extend_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>
        <dialog id="bulk-limit-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('activity',20)}{h(t('bulk_limit_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="limit">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field" for="bulk-limit-gib"><span>{h(t('quota'))}</span>
          <input id="bulk-limit-gib" name="quota_gib" type="number" inputmode="decimal" min="0" max="100000" step="any" value="50" required></label>
          <p class="info-line">{h(t('bulk_limit_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        <dialog id="bulk-group-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('tag',20)}{h(t('bulk_group_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="group">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {group_field('', 'bulk', lang, groups_all)}
          <p class="info-line">{h(t('bulk_group_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        <dialog id="bulk-owner-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('users',20)}{h(t('bulk_owner_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="owner">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {owner_select(owners_known, '', 'bulk-owner', lang)}
          <p class="info-line">{h(t('bulk_owner_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        {bulk_routing_modal(request, state, t)}

        {rename_dialog(request, state['interface'], t) if is_admin(request) else ''}

        <!-- Extra [Interface] lines for the selected clients -->
        <dialog id="bulk-extra-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('file',20)}{h(t('extra_bulk_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form id="bulk-extra-form" class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-extra" data-bulk-names>{csrf(request)}
          <p class="info-line">{h(t('extra_bulk_hint'))}</p>
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {extra_lines_block('bulk', '', t)}
          <fieldset class="extra-mode"><legend class="sr-only">{h(t('extra_bulk'))}</legend>
          <label class="check-field"><input type="radio" name="mode" value="replace" checked><span>{h(t('extra_mode_replace'))}</span></label>
          <label class="check-field"><input type="radio" name="mode" value="append"><span>{h(t('extra_mode_append'))}</span></label>
          <small>{h(t('extra_mode_hint'))}</small></fieldset>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('extra_bulk_save'))}</button></div>
          </form>
          </div>
        </dialog>

        <!-- Batch create modal -->
        <dialog id="batch-client-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('users',20)}{h(t('batch_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" data-batch-download method="post" action="/servers/{h(state['interface'])}/clients/batch">{csrf(request)}
          <p class="info-line">{h(t('batch_hint'))}</p>
          <div class="fields-grid">
            <label class="field" for="batch-prefix"><span>{h(t('batch_prefix'))}</span>
            <input id="batch-prefix" name="prefix" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="27" required></label>
            {form_field('count','5',t('batch_count'),field_id='batch-count')}
            {form_field('start','1',t('batch_start'),field_id='batch-start')}
            {expiry_field('', 'batch-expires', lang)}
            {form_field('quota_gib','0',t('quota'),required=False,field_id='batch-quota')}
            {policy_extra_fields({'_lang':lang, '_groups':groups_all}, 'batch')}
          </div>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('download',16)}{h(t('batch_create'))}</button></div>
          </form>
          </div>
        </dialog>'''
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
                  f'<div class="modal-body"><form method="post" action="/server/{h(iface)}/delete" class="add-client-form">{csrf(request)}'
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
    servers_html=f'''<section class="card instances-card" id="servers"><div class="section-title"><div>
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

    fields = ''.join([
        form_field('endpoint', state['endpoint'], t('public_endpoint')),
        form_field('endpoint_domain', state.get('endpoint_domain', ''), t('domain_label'), t('domain_help'), required=False),
        switch_field('use-domain', 'use_domain', 'dom', state, lang, order=('off', 'on')),
        form_field('port', state['port'], t('server_port')),
        form_field('mtu', state['mtu'], t('mtu_label')),
        form_field('dns', state['dns'], t('client_dns'), t('client_dns_hint')),
        switch_field('client-to-client', 'client_to_client', 'c2c', state, lang),
        mask_field(state, t, server=True),
        switch_field('host-access', 'host_access', 'host', state, lang),
        switch_field('mss-clamp', 'mss_clamp', 'mss', state, lang, order=('off', 'on')),
        *([switch_field('private-access', 'private_access', 'private', state, lang),
           switch_field('ipv6-block', 'ipv6_block', 'ipv6', state, lang, order=('off', 'on'))]
          if state.get('mode') == 'full' else []),
    ])
    obf=state.get('obfuscation') or {}
    obf_labels={key:key for key in OBF_EDIT_FIELDS}
    obf_inputs=''.join(form_field(key, obf.get(key,''), obf_labels[key], required=(key not in ('RekeyAfterTime','RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts')))
                       for key in OBF_EDIT_FIELDS if key not in ('RandomTrailers','DisableCookies'))
    obf_inputs+=''.join('<label class="field"><span>'+h(key)+'</span><select name="'+key+'">'
             +''.join('<option value="'+val+'" '+('selected' if obf.get(key,'on')==val else '')+'>'
             +val+'</option>' for val in ('on','off'))+'</select></label>'
             for key in ('RandomTrailers','DisableCookies'))
    static_headers = [str(obf.get(f'H{n}','')) for n in range(1,5)] == ['1','2','3','4']
    static_warning = (f'<p class="obf-static-warning" role="alert">{icon("info",16)}{h(t("obf_static_warning"))}</p>'
                      if static_headers else '')
    advanced=f'''<section class="advanced-box" id="obfuscation"><h3>{icon('settings',16)}{h(t('advanced'))}</h3>
          <p class="info-line">{h(t('advanced_hint'))}</p>{static_warning}
          <div class="obf-generate-controls"><button class="btn btn-secondary" id="generate-obf" type="button">{icon('restart',16)}{h(t('generate'))}</button>
          <label class="obf-timing-switch"><input type="checkbox" id="generate-timings"><span>{'Генерировать тайминги AWG 3.1' if lang=='ru' else 'Generate AWG 3.1 timing ranges'}</span></label></div>
          <p class="obf-help">{'По умолчанию тайминги остаются пустыми; включайте только при необходимости. Изменения применятся после сохранения сервера.' if lang=='ru' else 'Timings remain unset by default. Enable only when needed; save the server to apply changes.'}</p>
          <div class="fields-grid" id="obfuscation-fields">{obf_inputs}</div></section>'''
    saved_notice = (f'<div class="settings-success" role="status">{icon("check",20)}'
                    f'<div><strong>{h(t("settings_saved"))}</strong><p>{h(t("settings_saved_hint"))}</p></div>'
                    f'<a class="btn btn-secondary btn-small" href="/servers/{h(state["interface"])}/clients">{h(t("clients"))}</a></div>'
                    if request.query_params.get('saved') == '1' else '')
    domain_warning = request.query_params.get('domain', '')
    if domain_warning in ('unresolved', 'mismatch') and state.get('endpoint_domain'):
        seen = [a for a in request.query_params.get('seen', '').split(',') if re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', a)][:4]
        key = 'dom_warn_mismatch_seen' if domain_warning == 'mismatch' and seen else 'dom_warn_' + domain_warning
        saved_notice += (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>'
                         f'{h(t(key).format(d=state["endpoint_domain"], ip=state["endpoint"], seen=", ".join(seen)))}</span></p>')
    settings = f'''{saved_notice}{split_notice(state, t, link=False)}<section class="card settings-card" id="settings">
        <form method="post" action="/settings" data-confirm="{h(t('confirm_restart'))}">{csrf(request)}
        <div class="config-group-header"><div><h2>{h('Подключение' if lang=='ru' else 'Connection')}</h2>
        <p>{h('Параметры только этого VPN-интерфейса' if lang=='ru' else 'Settings for this VPN instance only')}</p></div></div>
        <div class="fields-grid config-fields">{fields}</div>
        <section class="server-mode-box" id="server-mode" data-mode-box data-mode="{h(state.get('mode', 'full'))}" data-uplink="{h(state.get('uplink', ''))}"><h3>{icon('route',16)}{h(t('server_routing_title'))}</h3>
          {mode_choice(state.get('mode', 'full'), t, 'settings')}
          <div class="fields-grid">{uplink_field(state.get('uplink', ''), t, 'settings-uplink')}</div>
          <p class="info-line">{icon('info',14)}<span>{h(t('mode_change_note'))}</span></p></section>{advanced}
        <div class="config-savebar"><span>{icon('info',16)}{h(t('settings_hint'))}</span>
        <button class="btn btn-primary" type="submit">{icon('check',18)}{h(t('save_restart'))}</button></div>
        </form></section>''' + rotation_card(request, state, t) + routing_templates_card(request, state, t, lang) \
        + routing_services_card(request, state, t)
    section_titles={'overview':t('server_home'), 'clients':t('server_clients'),
                    'monitoring':t('server_monitor'), 'settings':t('server_settings'),
                    'servers':t('all_servers')}
    if section not in section_titles: raise HTTPException(404)
    # Each route renders only its own section, never an anchor in a giant dashboard.
    section_html={'overview':head.split('<section class="card graph-card"')[0]+'</div>',
                  'clients':clients, 'monitoring':head[head.index('<section class="card graph-card"'):]+history_html,
                  'settings':settings, 'servers':servers_html}[section]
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
                  f'<a href="/servers/{h(state["interface"])}/settings#rotation">{h(t("watch_what_now"))}</a></span></p>'
                  if (state.get('watch') or {}).get('state') == 'silent' else '')
        silent += split_notice(state, t)
        try: overview = control(request, 'overview')
        except RuntimeError: overview = {}
        section_html=silent+f'''<div class="server-home-grid">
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


@app.get('/servers')
def servers_page(request: Request):
    require_auth(request)
    return server_content(request, 'servers')


@app.get('/servers/{interface}')
def server_shortcut(request: Request, interface: str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return RedirectResponse(f'/servers/{interface}/overview', status_code=303)


@app.get('/servers/{interface}/{section}')
def server_page(request: Request, interface: str, section: str):
    require_auth(request)
    if section not in ('overview','clients','addresses','network','monitoring','settings','ports') or not SERVER_RE.fullmatch(interface):
        raise HTTPException(404)
    if section == 'ports':
        require_admin(request)
    if interface not in [x['interface'] for x in server_list()]: raise HTTPException(404)
    if section == 'ports':
        return ports_page(request)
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
        <div class="dash-chart-empty" data-chart-empty>{'Сбор данных…' if subtitle!='Traffic history' else 'Collecting data…'}</div>
        <div class="dash-chart-tip" data-chart-tip hidden></div>
      </div>
      <div class="dash-chart-foot"><span data-time-left>{'−15м' if ru else '−15m'}</span><span data-chart-peak>{'Пик' if ru else 'Peak'}: —</span><span data-time-right>{'Сейчас' if ru else 'Now'}</span></div>
    </div>'''


@app.get('/')
def infrastructure_overview(request: Request):
    if not logged(request): return RedirectResponse('/login')
    lang=lang_of(request);t=lambda k:tr(lang,k)
    ru=lang=='ru'
    servers=[x for x in server_list() if SERVER_RE.fullmatch(x.get('interface',''))]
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
    content=f'''<div class="infrastructure-dashboard" data-dashboard="host">
       {host}<div class="infra-section-head instances-title"><div><h2>{'Экземпляры AWG' if ru else 'AWG instances'}</h2>
         <span>{len(servers)} {'серверов' if ru else 'servers'}</span></div>
         <a class="quiet-link" href="/servers">{'Управление серверами' if ru else 'Manage servers'}{icon('chevron-right',16)}</a></div>
       <div class="instance-dash-grid">{''.join(instance_cards)}</div>
       </div>'''
    return page(t('global_overview'),content,request)


@app.post('/settings')
@app.post('/servers/{interface}/settings')
async def settings(request: Request, interface: str = ''):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    payload={k: str(form[k]) for k in ('endpoint','endpoint_domain','use_domain','port','mtu','dns','client_to_client','client_subnet','private_access','ipv6_block','host_access','mss_clamp','mode','uplink') if k in form}
    payload.update({k: str(form[k]) for k in OBF_EDIT_FIELDS if k in form})
    try:
        result = control(request,'settings',payload)
        changed = int((result or {}).get('configs_changed', 0) or 0)
        audit_event('server_settings_changed', selected_server(request) + (f': {changed} client configurations changed' if changed else ''))
    except RuntimeError as exc:
        return error_page(request,tr(lang,'settings_error'),exc)
    warning = str((result or {}).get('domain_warning') or '')
    suffix = f'&domain={warning}' if warning in ('unresolved', 'mismatch') else ''
    seen = [a for a in (result or {}).get('domain_seen') or [] if re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', str(a))][:4]
    if warning == 'mismatch' and seen: suffix += '&seen=' + ','.join(seen)
    return RedirectResponse(f'/servers/{selected_server(request)}/settings?saved=1{suffix}',status_code=303)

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
