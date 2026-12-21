# The client traffic chart and one-time links.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ------------------------------------------------------------------ 0.23: traffic chart of one client
CLIENT_WINDOWS = ('24h', '7d', '30d')


def client_traffic_svg(points, bucket, lang, t):
    """Bars in an SVG that stretches, labels in HTML that do not: the text keeps its size at any width."""
    n = max(len(points), 1)
    unit, size, step, rows = traffic_scale(max((p['rx'] + p['tx'] for p in points), default=0))
    top = rows * step * size
    days = ('пн', 'вт', 'ср', 'чт', 'пт', 'сб', 'вс') if lang == 'ru' else ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
    grid = ''.join(f'<line class="ct-grid" x1="0" x2="{n * 10}" y1="{min(99.5, max(0.5, 100 * k / rows)):.2f}" '
                   f'y2="{min(99.5, max(0.5, 100 * k / rows)):.2f}"/>' for k in range(rows + 1))
    bars, xs, skip = '', '', 0
    for i, p in enumerate(points):
        start = datetime.fromtimestamp(p['t'], timezone.utc)
        finish = datetime.fromtimestamp(p['t'] + bucket, timezone.utc)
        when = (f'{start.strftime("%d.%m %H:%M")}–{finish.strftime("%H:%M")}' if bucket < 86400 else start.strftime('%d.%m'))
        tip = f'{when} UTC · ↓ {human_size(p["tx"])} · ↑ {human_size(p["rx"])}'
        down, up = 100 * p['tx'] / top, 100 * p['rx'] / top
        x = i * 10 + 1.5
        current = ' is-current' if i == len(points) - 1 else ''
        bars += (f'<g class="ct-bar{current}" data-tip="{h(tip)}"><rect class="ct-hit" x="{i * 10}" y="0" width="10" height="100"/>'
                 + (f'<rect class="ct-tx" x="{x}" y="{100 - down:.2f}" width="7" height="{down:.2f}"/>' if down >= 0.05 else '')
                 + (f'<rect class="ct-rx" x="{x}" y="{100 - down - up:.2f}" width="7" height="{up:.2f}"/>' if up >= 0.05 else '')
                 + '</g>')
        if skip:
            skip -= 1
        elif bucket < 21600:
            xs += f'<span>{h(start.strftime("%H:%M") if start.hour % 3 == 0 else "")}</span>'
        elif bucket < 86400 and start.hour == 0:
            # A day's label sits under the middle of its four bars.
            width = min(86400 // bucket, len(points) - i)
            xs += f'<span class="ct-span-{width}">{h(days[start.weekday()] + " " + start.strftime("%d.%m"))}</span>'
            skip = width - 1
        elif bucket < 86400:
            xs += '<span></span>'
        else:
            xs += f'<span>{h(start.strftime("%d.%m") if (n - 1 - i) % 5 == 0 else "")}</span>'
    ys = ''.join(f'<span>{h(traffic_label(round(step * k, 2), unit))}</span>' for k in range(rows, -1, -1))
    return (f'<div class="ct-chart ct-cols-{n}" data-ct>'
            f'<div class="ct-yaxis" aria-hidden="true">{ys}</div>'
            f'<div class="ct-plot"><svg class="client-traffic-chart" viewBox="0 0 {n * 10} 100" preserveAspectRatio="none" role="img" '
            f'aria-label="{h(t("client_traffic_title"))}">{grid}{bars}</svg><div class="ct-tip" data-ct-tip hidden></div></div>'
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
        moment = datetime.fromtimestamp(busiest['t'], timezone.utc)
        when = (moment.strftime('%d.%m %H:%M') if bucket < 86400 else moment.strftime('%d.%m'))
        peak = f'<span class="ct-peak">{h(t("client_traffic_peak"))}: <strong>{h(human_size(busiest["rx"] + busiest["tx"]))}</strong> · {h(when)}</span>'
    per = t('client_traffic_per_hour' if int(data.get('bucket') or 3600) == 3600 else
            'client_traffic_per_6h' if int(data.get('bucket') or 0) == 21600 else 'client_traffic_per_day')
    return f"""<section class="card detail-card client-traffic" id="client-traffic">
      <div class="section-title"><h2>{icon('activity', 20)}{h(t('client_traffic_title'))}</h2><nav class="ct-tabs">{tabs}</nav></div>
      <p class="ct-totals"><span><i class="legend-tx"></i>{h(t('client_traffic_down'))}: <strong>{h(human_size(total_tx))}</strong></span>
        <span><i class="legend-rx"></i>{h(t('client_traffic_up'))}: <strong>{h(human_size(total_rx))}</strong></span>
        {peak}<small>{h(per)} · UTC</small></p>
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
            when = str(active.get("expires", ""))[:16].replace("T", " ")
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
    when = str(result.get('expires', ''))[:16].replace('T', ' ')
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
    about = (t('once_public_multi').format(when=str(result.get('expires', ''))[:16].replace('T', ' ')) if result.get('multi')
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
