# 1.2: who may open the panel: everyone, or a list of IPv4 addresses and networks (Maintenance → Access).
#
# Part of web.py: it runs in web.py's own namespace, in the order of web.PARTS. Nginx keeps the list
# (the same lines `sudo awg31 panel-allow` changes); /sub/ links for routers and people stay open to all.

PANEL_ALLOW_ROWS_FREE = 2           # empty rows under the list when the page has no JavaScript


def panel_allow_row(t, net='', label='', template=False):
    attrs = ' data-allow-template hidden' if template else ''
    return (f'<div class="allow-row"{attrs}>'
            f'<label class="field"><span>{h(t("allow_net"))}</span><input name="net" class="mono" value="{h(net)}" '
            f'inputmode="decimal" maxlength="18" pattern="[0-9.\\/]{{7,18}}" placeholder="203.0.113.7 / 198.51.100.0/24" autocomplete="off"></label>'
            f'<label class="field"><span>{h(t("allow_label"))}</span><input name="label" value="{h(label)}" maxlength="40" '
            f'placeholder="{h(t("allow_label_hint"))}" autocomplete="off"></label>'
            f'<button class="btn btn-secondary btn-small allow-remove" type="button" data-allow-remove aria-label="{h(t("allow_remove"))}">'
            f'{icon("trash",15)}</button></div>')


def panel_allow_tab(request, t, lang):
    form = getattr(request.state, 'panel_allow_form', None) or {}
    try: state = ctl('panel-allow')
    except RuntimeError as exc:
        return f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(controller_message(lang, exc))}</span></p>'
    if not state.get('available'):
        return (f'<section class="maint-form-panel allow-card is-off"><h3>{icon("shield",19)}{h(t("allow_title"))}</h3>'
                f'<p class="info-line">{icon("info",14)}<span>{h(t("allow_no_nginx"))}</span></p>'
                f'<p class="access-hint"><code>sudo awg31 nginx</code></p></section>')
    addr = client_address(request)
    direct = addr in ('127.0.0.1', '::1')
    mode = form.get('mode') or state.get('mode', 'all')
    entries = form.get('entries') if 'entries' in form else state.get('entries', [])
    vpn = form.get('vpn') if 'vpn' in form else state.get('vpn', False)
    body = ''
    pending = state.get('pending')
    if pending:
        body += (f'<section class="maint-form-panel allow-pending" role="status"><h3>{icon("clock",19)}{h(t("allow_pending_title"))}</h3>'
                 f'<p>{h(t("allow_pending_hint"))} <strong data-countdown="{int(pending.get("left", 0))}" '
                 f'data-countdown-done="{h(t("allow_pending_gone"))}">{int(pending.get("left", 0))} {h(t("allow_seconds"))}</strong></p>'
                 f'<div class="allow-actions">'
                 f'<form method="post" action="/maintenance/panel-allow/revert" class="inline">{csrf(request)}'
                 f'<button class="btn btn-secondary" type="submit">{icon("restart",16)}{h(t("allow_revert"))}</button></form>'
                 f'<form method="post" action="/maintenance/panel-allow/confirm" class="inline">{csrf(request)}'
                 f'<button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("allow_confirm"))}</button></form>'
                 f'</div></section>')
    if form.get('error'):
        body += f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(form["error"])}</span></p>'
    elif request.query_params.get('done') == 'confirmed':
        body += f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("allow_confirmed"))}</span></p>'
    elif request.query_params.get('done') == 'reverted':
        body += f'<p class="bulk-notice" role="status">{icon("restart",16)}<span>{h(t("allow_reverted"))}</span></p>'
    elif request.query_params.get('done') == 'all':
        body += f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("allow_saved_all"))}</span></p>'
    rows = ''.join(panel_allow_row(t, e.get('net', ''), e.get('label', '')) for e in entries)
    rows += ''.join(panel_allow_row(t) for _ in range(PANEL_ALLOW_ROWS_FREE if not entries else 1))
    me = (f'<p class="allow-me">{icon("globe",15)}<span>{h(t("allow_direct"))}</span></p>' if direct else
          f'<div class="allow-me"><span>{icon("globe",15)}{h(t("allow_you"))} <strong class="mono">{h(addr)}</strong></span>'
          f'<button class="btn btn-secondary btn-small" type="button" data-allow-me="{h(addr)}" data-allow-me-label="{h(t("allow_me_label"))}">'
          f'{icon("plus",15)}{h(t("allow_add_me"))}</button></div>')
    nets = ', '.join(f'{n["net"]} ({n["interface"]})' for n in state.get('vpn_nets', [])) or '—'
    checked = lambda on: ' checked' if on else ''
    # Asked for only after the panel refused a list without this address.
    ack = ('' if not form.get('lockout') else
           f'<label class="check-line allow-ack"><input type="checkbox" name="ack" value="1">'
           f'<span>{h(t("allow_ack"))}<small>{h(t("allow_ack_hint"))}</small></span></label>')
    body += f'''<section class="maint-form-panel allow-card"><h3>{icon("shield",19)}{h(t("allow_title"))}</h3>
      <form method="post" action="/maintenance/panel-allow" class="allow-form" data-allow-form data-confirm-op="panel-allow-set">{csrf(request)}
      <fieldset class="allow-modes"><legend class="sr-only">{h(t("allow_title"))}</legend>
        <label class="allow-mode"><input type="radio" name="mode" value="all"{checked(mode != "list")} data-allow-mode>
          <span><strong>{h(t("allow_mode_all"))}</strong><small>{h(t("allow_mode_all_hint"))}</small></span></label>
        <label class="allow-mode"><input type="radio" name="mode" value="list"{checked(mode == "list")} data-allow-mode>
          <span><strong>{h(t("allow_mode_list"))}</strong><small>{h(t("allow_mode_list_hint"))}</small></span></label>
      </fieldset>
      <div class="allow-list" data-allow-list{" hidden" if mode != "list" else ""}>
        {me}
        <div class="allow-rows" data-allow-rows data-allow-max="{int(state.get("max", 50))}">{rows}</div>
        {panel_allow_row(t, template=True)}
        <div class="allow-add"><button class="btn btn-secondary btn-small" type="button" data-allow-add>{icon("plus",15)}{h(t("allow_add_row"))}</button></div>
        <label class="check-line"><input type="checkbox" name="vpn" value="1"{checked(vpn)}>
          <span>{h(t("allow_vpn"))} <span class="mono">{h(nets)}</span><small>{h(t("allow_vpn_hint"))}</small></span></label>
        {ack}
      </div>
      <p class="info-line">{icon("info",14)}<span>{h(t("allow_sub_open"))}</span></p>
      <div class="allow-save"><label class="field"><span>{h(t("password"))}</span>
        <input type="password" name="password" required autocomplete="current-password"></label>
        <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("allow_save"))}</button></div>
      <p class="access-hint">{h(t("allow_console"))} <code>sudo awg31 panel-allow</code></p>
      </form></section>'''
    return body


@app.post('/maintenance/panel-allow')
async def panel_allow_save(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    nets, labels = form.getlist('net'), form.getlist('label')
    entries = [{'net': str(n).strip(), 'label': str(labels[i] if i < len(labels) else '').strip()}
               for i, n in enumerate(nets) if str(n).strip()]
    mode = 'list' if form.get('mode') == 'list' else 'all'
    payload = {'password': str(form.get('password', '')), 'mode': mode, 'entries': entries[:60], 'vpn': form.get('vpn') == '1',
               'ack': form.get('ack') == '1', 'addr': client_address(request)}
    try: result = ctl('panel-allow-set', payload)
    except RuntimeError as exc:
        request.state.panel_allow_form = {'mode': mode, 'entries': entries[:60], 'vpn': payload['vpn'],
                                          'error': controller_message(lang, exc), 'lockout': 'address you opened' in str(exc)}
        return maintenance(request, 'panel-allow')
    return RedirectResponse('/maintenance?tab=panel-allow' + ('' if result.get('pending') else '&done=all'), status_code=303)


@app.post('/maintenance/panel-allow/confirm')
async def panel_allow_confirm_route(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('panel-allow-confirm', {})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=panel-allow')
    return RedirectResponse('/maintenance?tab=panel-allow&done=confirmed', status_code=303)


@app.post('/maintenance/panel-allow/revert')
async def panel_allow_revert_route(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('panel-allow-revert', {})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=panel-allow')
    return RedirectResponse('/maintenance?tab=panel-allow&done=reverted', status_code=303)
