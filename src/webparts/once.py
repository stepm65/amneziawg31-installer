# The client traffic chart and one-time links.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ------------------------------------------------------------------ 0.23: traffic chart of one client
CLIENT_WINDOWS = ('24h', '7d', '30d')


def speed_words(mbit, lang, t, like=None):
    """1,4 Кбит/с, 9.6 Mbit/s: as panel.js writes a speed. like: the speed whose unit is taken."""
    like = mbit if like is None else like
    scale, unit = (.001, 'unit_gbit') if like >= 1000 else (1, 'unit_mbit') if like >= 1 else (1000, 'unit_kbit')
    value = mbit * scale
    text = f'{value:.1f}' if .05 <= value < 100 else f'{value:.0f}'
    text = text[:-2] if text.endswith('.0') else text
    return (text.replace('.', ',') if lang == 'ru' else text), t(unit)


def smooth_edge(points):
    """A curve through every point that never rises above or falls below its neighbours (Fritsch and Carlson)."""
    slopes = [(b[1] - a[1]) / (b[0] - a[0]) for a, b in zip(points, points[1:])]
    lean = [slopes[0], *(0 if a * b <= 0 else 2 * a * b / (a + b) for a, b in zip(slopes, slopes[1:])), slopes[-1]]
    path = ''
    for (x0, y0), (x1, y1), m0, m1 in zip(points, points[1:], lean, lean[1:]):
        third = (x1 - x0) / 3
        path += f'C{x0 + third:.2f} {y0 + m0 * third:.2f} {x1 - third:.2f} {y1 - m1 * third:.2f} {x1:.2f} {y1:.2f}'
    return path


def client_traffic_svg(points, bucket, lang, t):
    """Two streams from one line: to the client above it, from the client below. The SVG stretches; the labels
    are HTML and keep their size at any width."""
    n = max(len(points), 1)
    now = time.time()
    # Average speeds. The last part is not over yet: only the time that has passed counts, and while that is short,
    # it is taken together with the part before. A drop at the end would not be true.
    spans = [min(bucket, max(1, now - p['t'])) for p in points]
    def speeds(way):
        values = [p[way] * 8 / span / 1e6 for p, span in zip(points, spans)]
        if n > 1 and spans[-1] < bucket / 3: values[-1] = (points[-2][way] + points[-1][way]) * 8 / (bucket + spans[-1]) / 1e6
        return values
    down, up = speeds('tx'), speeds('rx')
    peak = max([*down, *up, 1e-6])
    size = 10 ** math.floor(math.log10(peak / 2))
    step = next(size * k for k in (1, 2, 2.5, 5, 10) if peak <= 2 * size * k * 1.0001)
    # Each side takes as many steps as it needs: little upload leaves the room to the download.
    above, below = (max(1, math.ceil(max([0, *side]) / step - 1e-4)) for side in (down, up))
    tall = 100 / (above + below)
    base = above * tall
    grid = ''.join(f'<line class="ct-grid" x1="0" x2="{n * 10}" y1="{y:.2f}" y2="{y:.2f}"/>' for y in (min(99.5, max(.5, k * tall)) for k in range(above + below + 1)))
    end = n * 10 - 10 * (1 - spans[-1] / bucket) if points else 0
    def stream(values, sign, css):
        edge = [(0, values[0]), *((i * 10 + 5, v) for i, v in enumerate(values[:-1])), (max(end - 2, n * 10 - 9), values[-1])]
        if end > edge[-1][0] + .1: edge.append((end, values[-1]))
        edge = [(x, base - sign * .98 * tall * v / step) for x, v in edge]
        line = f'M0 {edge[0][1]:.2f}{smooth_edge(edge)}'
        return f'<path class="{css}" d="{line}V{base:.2f}H0Z"/><path class="{css} ct-edge" d="{line}" vector-effect="non-scaling-stroke"/>'
    art = (stream(down, 1, 'ct-tx') + stream(up, -1, 'ct-rx')
           + f'<path class="ct-run" d="M0 {base:.2f}H{end:.1f}" vector-effect="non-scaling-stroke"/>') if points else ''
    days = ('пн', 'вт', 'ср', 'чт', 'пт', 'сб', 'вс') if lang == 'ru' else ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
    # Parts of a day are shown in the zone of the browser; whole days are counted in UTC and stay in it.
    whole = bucket >= 86400
    at = (lambda ts: datetime.fromtimestamp(ts, timezone.utc)) if whole else page_time
    bars, xs, skip = '', '', 0
    for i, p in enumerate(points):
        start = at(p['t'])
        when = nice_moment(start, lang, 'd') if whole else f'{nice_moment(start, lang, "dt")}–{nice_moment(at(p["t"] + bucket), lang, "t")}'
        said = lambda way, speed: f'{human_size(p[way])} ({" ".join(speed_words(speed[i], lang, t))})'
        tip = f'{when} · ↓ {said("tx", down)} · ↑ {said("rx", up)}'
        bars += (f'<g class="ct-bar{" is-current" if i == n - 1 else ""}" data-tip="{h(tip)}"><rect class="ct-hit" x="{i * 10}" y="0" width="10" height="100"/>'
                 f'<path class="ct-cursor" d="M{i * 10 + 5} 0V100" vector-effect="non-scaling-stroke"/></g>')
        if skip:
            skip -= 1
        elif bucket < 21600:
            xs += f'<span>{h(nice_moment(start, lang, "t") if start.hour % 3 == 0 else "")}</span>'
        elif not whole and i and start.date() == at(points[i - 1]['t']).date():
            xs += '<span></span>'                                 # the rest of a day that began before the chart
        elif not whole:
            # A day's label sits under the middle of its parts.
            width = sum(1 for q in points[i:i + 4] if at(q['t']).date() == start.date())
            xs += (f'<span class="ct-span-{width}">' if width > 1 else '<span>') + (h(days[start.weekday()] + " " + nice_moment(start, lang, "d")) if width > 2 else '') + '</span>'
            skip = width - 1
        else:
            xs += f'<span>{h(nice_moment(start, lang, "d") if (n - 1 - i) % 5 == 0 else "")}</span>'
    label = lambda v: '0' if not v else ' '.join(speed_words(v, lang, t, step * 2 if above + below > 2 else step))
    ys = ''.join(f'<span>{h(label(v))}</span>' for v in (abs(above - k) * step for k in range(above + below + 1)))
    return (f'<div class="ct-chart ct-cols-{n}" data-ct>'
            f'<div class="ct-yaxis" aria-hidden="true">{ys}</div>'
            f'<div class="ct-plot"><svg class="client-traffic-chart" viewBox="0 0 {n * 10} 100" preserveAspectRatio="none" role="img" '
            f'aria-label="{h(t("client_traffic_title"))}">{grid}{art}{bars}</svg><div class="ct-tip" data-ct-tip hidden></div></div>'
            f'<div class="ct-xaxis" aria-hidden="true">{xs}</div></div>')


def client_traffic_section(request, name, t, lang):
    window = request.query_params.get('traffic', '24h')
    if window not in CLIENT_WINDOWS: window = '24h'
    try: data = control(request, 'client-history', {'name': name, 'window': window})
    except RuntimeError: return ''
    points = data.get('points') or []
    base = request.url.path
    tabs = ''.join(f'<a class="ct-tab{" is-active" if w == window else ""}" href="{h(base)}?traffic={w}#client-traffic"'
                   f'{" aria-current=page" if w == window else ""}>{h(t("client_traffic_" + w))}</a>' for w in CLIENT_WINDOWS)
    total_rx, total_tx = int(data.get('total_rx') or 0), int(data.get('total_tx') or 0)
    body = (client_traffic_svg(points, int(data.get('bucket') or 3600), lang, t) if total_rx + total_tx
            else f'<p class="info-line">{h(t("client_traffic_empty"))}</p>')
    busiest = max(points, key=lambda p: p['rx'] + p['tx'], default=None)
    peak = ''
    if busiest and busiest['rx'] + busiest['tx'] and len(points) > 1:
        bucket = int(data.get('bucket') or 3600)
        when = page_when(busiest['t'], 'dt') if bucket < 86400 else utc_when(busiest['t'], 'd')
        peak = f'<span class="ct-peak">{h(t("client_traffic_peak"))}: <strong>{h(human_size(busiest["rx"] + busiest["tx"]))}</strong> · {h(when)}</span>'
    per = t('client_traffic_per_hour' if int(data.get('bucket') or 3600) == 3600 else
            'client_traffic_per_6h' if int(data.get('bucket') or 0) == 21600 else 'client_traffic_per_day')
    return f"""<section class="card detail-card client-traffic" id="client-traffic">
      <div class="section-title"><h2>{icon('activity', 20)}{h(t('client_traffic_title'))}</h2><nav class="ct-tabs">{tabs}</nav></div>
      <p class="ct-totals"><span><i class="legend-tx"></i>↓ {h(t('client_traffic_down'))}: <strong>{h(human_size(total_tx))}</strong></span>
        <span><i class="legend-rx"></i>↑ {h(t('client_traffic_up'))}: <strong>{h(human_size(total_rx))}</strong></span>
        {peak}<small>{h(per)} · {h(zone_mark() if int(data.get('bucket') or 3600) < 86400 else 'UTC')}</small></p>
      {body}</section>"""


# ------------------------------------------------------------------ 0.23: one-time configuration links
ONCE_HOURS = (1, 2, 4, 8, 12, 24)        # 1.2: at most a day


def once_block(request, name, obj, t):
    base = scoped_client(request, name)
    site = public_site()
    active = obj.get('once') or {}
    if not site:
        body = f'<p class="info-line">{icon("info",14)}<span>{h(t("once_no_https"))}</span></p>'
    else:
        warn = '' if site.get('sub_location') else f'<p class="info-line">{icon("alert",14)}<span>{h(t("sub_no_location"))}</span></p>'
        state = ''
        if active:
            when = utc_when(active.get("expires", ""))
            text = t('once_active_multi').format(when=when) if active.get('multi') else t('once_active').format(when=when, n=active.get('uses', 0))
            show = (f'<a class="btn btn-primary btn-small" href="{h(base)}/once/show">{icon("eye",15)}{h(t("once_show_link"))}</a>'
                    if active.get('showable') else '')
            state = (f'<p class="access-state is-on">{icon("link",15)}{h(text)}</p>{show}'
                     f'<form method="post" action="{h(base)}/once/revoke" class="inline">{csrf(request)}'
                     f'<button class="btn btn-secondary btn-small" type="submit">{h(t("once_revoke"))}</button></form>')
        hours = ''.join(f'<option value="{n}"{" selected" if n == 24 else ""}>{h(t("once_h" + str(n)))}</option>' for n in ONCE_HOURS)
        body = (f'{warn}<div class="access-row">{state}</div>'
                f'<form method="post" action="{h(base)}/once" class="access-form"'
                + (f' data-confirm="{h(t("once_replace_confirm"))}"' if active else '') + f'>{csrf(request)}'
                f'<label class="field"><span>{h(t("once_valid"))}</span><select name="hours">{hours}</select></label>'
                f'<label class="field"><span>{h(t("once_uses"))}</span><select name="uses"><option value="1" selected>{h(t("once_uses_one"))}</option>'
                f'<option value="multi">{h(t("once_uses_multi"))}</option></select></label>'
                f'<button class="btn btn-primary" type="submit">{icon("link",16)}{h(t("once_create"))}</button></form>')
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("link",17)}{h(t("once_title"))}</h3>'
            f'<p class="access-hint">{h(t("once_hint"))}</p></div><div class="access-body">{body}</div></div>')


@app.post('/client/{name}/once')
@app.post('/servers/{interface}/clients/{name}/once')
async def once_create(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    site = public_site()
    if not site: return error_page(request, t('error'), RuntimeError(t('once_no_https')))
    try: hours = int(form.get('hours', 24))
    except (TypeError, ValueError): raise HTTPException(422) from None
    uses = str(form.get('uses', '1'))
    if hours not in ONCE_HOURS or uses not in ('1', 'multi'): raise HTTPException(422)
    try: result = control(request, 'once-link', {'name': name, 'hours': hours, 'uses': 'multi' if uses == 'multi' else 1})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    server = selected_server(request)
    audit_event('once_link_created', f'{server}/{name} ({hours} h, {"many" if uses == "multi" else 1})')
    return once_link_page(request, name, f'{site["base"]}/sub/once/{server}/{result["token"]}', result, lang)


@app.get('/client/{name}/once/show')
@app.get('/servers/{interface}/clients/{name}/once/show')
def once_show(request: Request, name: str, interface: str = ''):
    """1.2: the current one-time link again, while it is valid (administrators only)."""
    require_admin(request)
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    site = public_site()
    if not site: return error_page(request, t('error'), RuntimeError(t('once_no_https')))
    try: result = control(request, 'once-link', {'name': name, 'action': 'show'})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    if not result.get('token'):
        return error_page(request, t('error'), RuntimeError(t('once_show_old' if result.get('active') else 'once_show_none')),
                          back=scoped_client(request, name))
    server = selected_server(request)
    audit_event('once_link_viewed', f'{server}/{name}')
    return once_link_page(request, name, f'{site["base"]}/sub/once/{server}/{result["token"]}', result, lang, shown=True)


def once_link_page(request, name, url, result, lang, shown=False):
    t = lambda key: tr(lang, key)
    when = utc_when(result.get('expires', ''))
    hint = t('once_ready_multi').format(when=when) if result.get('multi') else t('once_ready_hint').format(when=when, n=result.get('uses') or 1)
    title = t('once_shown') if shown else t('once_ready')
    body = f"""<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('link',20)}{h(title)}: <span class="mono">{h(name)}</span></h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(hint)}</span></p>
      <label class="field" for="once-link"><span>{h(t('once_link'))}</span><input id="once-link" class="mono" readonly value="{h(url)}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="once-link">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="{h(scoped_client(request, name))}?tab=issue&amp;delivery=once">{h(t('invite_back'))}</a></div>
      <p class="access-hint">{h(t('once_again'))}</p>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>"""
    return page(title, body, request)


@app.post('/client/{name}/once/revoke')
@app.post('/servers/{interface}/clients/{name}/once/revoke')
async def once_revoke(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'once-link', {'name': name, 'action': 'revoke'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('once_link_revoked', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name)+'?tab=issue&delivery=once', status_code=303)


def _before_catch_all(*paths):
    """Routes added late must come before the generic /client/{name}/{action} handler."""
    routes = app.router.routes
    moving = [r for r in routes if getattr(r, 'path', '') in paths]
    rest = [r for r in routes if r not in moving]
    generic = ('/client/{name}/{action}', '/servers/{interface}/clients/{name}/{action}')
    at = next((i for i, r in enumerate(rest) if getattr(r, 'path', '') in generic), len(rest))
    routes[:] = rest[:at] + moving + rest[at:]


_before_catch_all('/client/{name}/once', '/servers/{interface}/clients/{name}/once')


ONCE_STYLE = """body{margin:0;background:#111418;color:#e4e8ed;font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}
main{max-width:560px;margin:0 auto;padding:28px 18px}h1{font-size:22px;margin:0 0 6px}p{color:#aeb6bf}
.box{background:#1b1f24;border:1px solid #2c3139;border-radius:16px;padding:20px;margin:16px 0}
button,.btn{display:inline-block;background:#f3a51e;color:#1a1300;border:0;border-radius:999px;padding:12px 22px;font:600 16px system-ui,sans-serif;text-decoration:none;cursor:pointer}
.btn.alt{background:#2a3038;color:#e4e8ed}img{display:block;width:100%;max-width:320px;height:auto;margin:0 auto;background:#fff;border-radius:12px;padding:10px;box-sizing:border-box}
pre,textarea{width:100%;box-sizing:border-box;background:#0d1013;color:#cfd6de;border:1px solid #2c3139;border-radius:10px;padding:12px;font:12px/1.45 ui-monospace,monospace;white-space:pre-wrap;word-break:break-all}
.row{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}small{color:#8a939d}.warn{color:#f0b46e}"""


def once_page(lang, title, content, status=200):
    nonce = secrets.token_urlsafe(16)
    body = (f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="robots" content="noindex"><title>{h(title)}</title><style nonce="{nonce}">{ONCE_STYLE}</style></head>'
            f'<body><main>{content}</main></body></html>')
    return HTMLResponse(body, status_code=status, headers={
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
        'X-Robots-Tag': 'noindex, nofollow',
        'Content-Security-Policy': f"default-src 'none'; style-src 'nonce-{nonce}'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"})


def once_lang(request):
    wanted = request.headers.get('accept-language', '').lower()
    return 'ru' if wanted.startswith('ru') or ',ru' in wanted else 'en' if wanted else 'ru'


def once_lookup(interface, token, data):
    """The link's client, also after the client moved to another server."""
    order = [interface] + [s['interface'] for s in server_list() if s['interface'] != interface]
    for server in order:
        try: result = ctl('once-fetch', {'interface': server, 'token': token, **data})
        except RuntimeError: continue
        if result.get('found'):
            return server, result
    return interface, {}


@app.get('/sub/once/{interface}/{token}')
def once_open(request: Request, interface: str, token: str):
    """The first screen only: link previews in messengers open links too, so nothing is used up here."""
    lang = once_lang(request); t = lambda key: tr(lang, key)
    address = client_address(request)
    if not sub_allowed(address) or not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    server, result = once_lookup(interface, token, {'peek': True})
    if not result:
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    if not result.get('enabled'):
        return once_page(lang, t('once_off_title'), f'<h1>{h(t("once_off_title"))}</h1><p>{h(t("once_off"))}</p>', 403)
    about = (t('once_public_multi').format(when=utc_when(result.get('expires', ''))) if result.get('multi')
             else t('once_public_hint').format(n=result.get('uses', 1)))
    content = (f'<h1>{h(t("once_public_title"))}</h1><p>{h(about)}</p>'
               f'<form method="post" class="box"><p><strong>{h(result["name"])}</strong></p>'
               f'<button type="submit">{h(t("once_show"))}</button></form>'
               f'<p><small>{h(t("once_apps"))}</small></p>')
    return once_page(lang, t('once_public_title'), content)


@app.post('/sub/once/{interface}/{token}')
def once_take(request: Request, interface: str, token: str):
    lang = once_lang(request); t = lambda key: tr(lang, key)
    address = client_address(request)
    if not sub_allowed(address) or not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    server, result = once_lookup(interface, token, {})
    if not result or not result.get('enabled') or not result.get('config'):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    name = result['name']
    audit_event('once_link_used', f'{server}/{name} from {address} ({result.get("uses_left", 0)} left)'[:120])
    config = result['config']
    try:
        pic = qrcode.make(config, error_correction=qrcode.constants.ERROR_CORRECT_L)
        buffer = io.BytesIO(); pic.save(buffer, format='PNG')
        qr_html = f'<img alt="QR" src="data:image/png;base64,{base64.b64encode(buffer.getvalue()).decode()}">'
    except (qrcode.exceptions.DataOverflowError, ValueError):
        qr_html = f'<p class="warn">{h(t("qr_overflow"))}</p>'
    try: link = build_client_link(result, name)
    except (ValueError, KeyError, TypeError): link = ''
    conf_href = 'data:text/plain;charset=utf-8;base64,' + base64.b64encode(config.encode()).decode()
    left = int(result.get('uses_left') or 0)
    taken = t('once_taken_multi') if left < 0 else t('once_taken_left').format(n=left) if left else t('once_taken_last')
    content = (f'<h1>{h(t("once_public_title"))}: {h(name)}</h1>'
               f'<p class="warn">{h(taken)}</p>'
               f'<div class="box"><p>{h(t("once_step_qr"))}</p>{qr_html}</div>'
               f'<div class="box"><p>{h(t("once_step_file"))}</p><div class="row">'
               f'<a class="btn" href="{conf_href}" download="{h(name)}.conf">{h(t("once_download"))}</a></div>'
               f'<pre>{h(config)}</pre></div>'
               + (f'<div class="box"><p>{h(t("once_step_link"))}</p><textarea rows="4" readonly>{h(link)}</textarea></div>' if link else '')
               + f'<p><small>{h(t("once_apps"))}</small></p>')
    return once_page(lang, t('once_public_title'), content)
