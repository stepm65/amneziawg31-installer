# On-demand quality checks and read-only route, history and comparison dialogs.


@app.post('/client/{name}/diagnostics/quality')
@app.post('/servers/{interface}/clients/{name}/diagnostics/quality')
def client_quality_test(request: Request, name: str, csrf: str = Form(...), interface: str = '',
                        host: str = Form('')):
    require_admin(request)
    require_csrf(request, csrf)
    iface = selected_server(request)
    try:
        result = control(request, 'client-mtu', dict(name=name, quality=True, host=host.strip()))
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'quality_title'), exc)
    if result.get('status') == 'ok':
        request.session.pop('quality_error', None)
    else:
        request.session['quality_error'] = dict(result, name=name, iface=iface, ts=time.time())
    return RedirectResponse(f'/servers/{iface}/clients/{quote(name,safe="")}/diagnostics#quality', status_code=303)


def quality_number(value, lang):
    if value is None:
        return '—'
    num = f'{value:.1f}'
    return num.replace('.', ',') if lang == 'ru' else num


def quality_value(key, value, t, lang):
    if value is None:
        return '—'
    if key == 'received':
        return t('quality_of').format(n=value)
    if key == 'loss':
        return f'{value} %'
    if key in ('best','candidate','limit'):
        return t('trial_bytes').format(size=value)
    return quality_number(value, lang) + ' ' + t('quality_ms')


def quality_data(request, state, peer, t, lang):
    err = request.session.get('quality_error', {})
    now = time.time()
    measurement = state.get('quality') or {}
    notes = []
    if (err.get('iface') == state['interface'] and err.get('name') == peer['name']
            and 0 <= now-err['ts'] < 600 and err['ts'] >= measurement.get('ts', 0)):
        if err['status'] != 'history_error':
            return None, t('mtu_tip_'+err['status']), False, []
        if err['identity'] == hashlib.sha256(peer['public_key'].encode()).hexdigest()[:16] and err['ip'] == peer['ip']:
            measurement = dict(err['measurement'], ts=err['ts'])
            notes.append(t('quality_save_error'))
    target = measurement.get('target', peer['ip'])
    if (not measurement or not 0 <= now-measurement['ts'] < 600 or
            (target != peer['ip'] and not any(ipaddress.IPv4Address(target) in net for net in map_lans(peer)))):
        return None, t('quality_intro').format(ip=peer['ip']), None, []
    who = (peer['name']+' · '+target if target == peer['ip'] else
           t('quality_via').format(ip=target, name=peer['name']))
    stamp = datetime.fromtimestamp(measurement['ts'], timezone.utc).strftime('%H:%M:%S UTC')
    ref = measurement['reference']
    if ref is not None:
        notes.append(t('quality_reference').format(client=ref, host=measurement['received']))
    ok = not measurement['loss'] and ref in (None, 20)
    if not ok:
        notes.append(t('quality_retry' if measurement['received'] and ref != 0 else 'quality_silent'))
    return measurement, who+' · '+stamp, ok, notes


QUALITY_KEYS = ('avg', 'jitter', 'loss', 'received')


def quality_plot(m, t, lang):
    bars = []
    scale = 66 / max(m['maximum'] or 1, 1)
    for i, value in enumerate(m['values']):
        x = i*30+6
        if value is None:
            bars.append(f'<path class="q-warn" d="M{x+3} 49l12 12m0 -12l-12 12" stroke="currentColor" stroke-width="3" stroke-linecap="round"/>')
        else:
            height = max(2, value*scale)
            bars.append(f'<rect x="{x}" y="{68-height:.1f}" width="18" height="{height:.1f}" rx="3" fill="currentColor" opacity=".72"><title>{i+1} · {h(value)} {h(t("quality_ms"))}</title></rect>')
    stats = ''.join(f'<div><span>{h(t("quality_"+k))}</span><b class="{("q-warn" if m["loss"] else "q-good") if k=="loss" else ""}">'
                    f'{h(quality_value(k,m[k],t,lang))}</b></div>' for k in QUALITY_KEYS)
    ends = ' · '.join(t('quality_'+k)+' '+quality_value(k,m[k],t,lang) for k in ('minimum','maximum'))
    legend = '× '+t('quality_gap') if m['loss'] else t('quality_packets')
    return f'''<div class="q-stats">{stats}</div><div class="q-plot">
        <svg viewBox="0 0 600 70" preserveAspectRatio="none" role="img" aria-label="{h(t('quality_packets'))}">
        <path d="M0 68h600M0 34h600M0 1h600" stroke="currentColor" opacity=".13" stroke-dasharray="3 3"/>{''.join(bars)}</svg>
        <div class="q-axis"><span>{h(ends)}</span><strong class="{'q-warn' if m['loss'] else ''}">{h(legend)}</strong></div></div>'''


def quality_row(request, peer, data, path, t, lang):
    m, detail, ok, notes = data
    cls, glyph = ('nm-pass','check') if ok else ('nm-warn','alert') if ok is False else ('','info')
    action = h(path+'/quality')
    host = m['target'] if m and m['target'] != peer['ip'] else ''
    body = quality_plot(m, t, lang) if m else ''
    if notes:
        body += f'<div class="q-line">{icon("info",16)}<span>{h(" ".join(notes))}</span></div>'
    lans = [str(n) for n in map_lans(peer)]
    form = ''
    busy = h(t('mtu_busy'))
    if lans:
        form = f'''<details><summary>{h(t('quality_host'))}</summary>
        <form class="q-host" method="post" action="{action}">{csrf(request)}
        <label for="q-ip">{h(t('quality_address'))}</label><div class="field q-field">
        <input type="text" name="host" id="q-ip" class="mono" maxlength="15" inputmode="decimal" required
        value="{h(host)}" data-lans="{h(','.join(lans))}" data-inside="{h(t('quality_inside').replace('{name}',peer['name']))}"
        data-outside="{h(t('quality_outside'))}" aria-describedby="q-hint">
        <button type="submit" class="btn btn-primary btn-small" data-busy-text="{busy}">{icon('play',15)}{h(t('quality_run'))}</button></div>
        <small id="q-hint" aria-live="polite">{h(t('quality_scope'))} {h(', '.join(lans))}</small></form></details>'''
    button = t('quality_again' if m else 'quality_test')
    direct = ''
    if host:
        direct = f'''<form method="post" action="{action}">{csrf(request)}
        <button type="submit" class="quiet-link" data-busy-text="{busy}">{h(t('quality_test'))} · {h(peer['ip'])}</button></form>'''
    return f'''<div class="nm-test {cls}" id="quality">{icon(glyph,20)}<div><h3>{h(t('quality_title'))}</h3>
        <small>{h(detail)}</small></div><form class="q-action" method="post" action="{action}">{csrf(request)}
        <input type="hidden" name="host" value="{h(host)}"><button type="submit" class="btn btn-secondary btn-small"
        data-busy-text="{busy}">{h(button)}</button></form><div class="q-body">{body}
        <div class="q-meta">{form}<a class="quiet-link" href="{h(path)}?view=history#quality">{icon("clock",15)}
        {h(t('quality_history'))}</a>{direct}</div></div></div>'''


def diagnostic_dialog(title, glyph, body, buttons, t):
    close = h(t('trial_close'))
    return f'''<dialog class="awg-modal q-modal" id="q-dialog" aria-labelledby="q-title">
        <div class="modal-header"><h2 id="q-title">{icon(glyph)}{h(title)}</h2>
        <button type="button" class="icon-btn modal-close" aria-label="{close}">{icon('x')}</button></div>
        <div class="modal-body">{body}</div><div class="modal-footer">{buttons}</div></dialog>'''


def diagnostic_buttons(form, title, t):
    return f'''<button type="button" class="btn btn-secondary modal-close">{h(t('trial_close'))}</button>
        <button type="submit" form="{form}" class="btn btn-primary">{h(title)}</button>'''


def path_dialog(path, state, source_name, destination, t):
    peers = state['clients']
    source = next((p for p in peers if p['name'] == source_name), None)
    other = next((p for p in peers if p['name'] == destination), None)
    if source is None or (destination and (other is None or other is source)):
        raise HTTPException(400)
    def select(field,label,value):
        options = ''.join(f'<option value="{h(p["name"])}"{" selected" if p["name"] == value else ""}>'
                          f'{h(p["name"])} · {h(p["ip"])}</option>' for p in peers)
        return f'''<label class="field">{h(label)}<select name="{field}" required>
            <option value="">{h(t('quality_select'))}</option>{options}</select></label>'''
    body = f'''<form id="q-route" method="get" action="{h(path)}#quality"><input type="hidden" name="view" value="path">
        <div class="q-picker">{select('source',t('quality_from'),source_name)}
        {select('destination',t('quality_to'),destination)}</div></form>'''
    if other and 'path' in state:
        def tick(key, status, detail):
            glyph = 'check' if status else 'alert' if status is False else 'info'
            title = t('quality_'+key) if status else t('quality_unknown')
            return f'''<div class="q-tick"><span class="{'q-good' if status else 'q-warn'}">{icon(glyph,18)}</span>
                <div><b>{h(title)}</b><small>{h(detail)}</small></div></div>'''
        live = all(map_presence(state,p)=='online_now' for p in (source,other))
        checks = [tick('peers', live, t('quality_peers_'+('ok' if live else 'bad')).format(iface=state['interface']))]
        for key in ('routes','forward'):
            status = state['path'][key]
            detail = t('quality_'+key+'_'+('ok' if status else 'bad')) if status is not None else t('quality_'+key+'_unknown')
            checks.append(tick(key, status, detail.format(iface=state['interface'],a=source['ip'],b=other['ip'])))
        checks.append(f'''<div class="q-tick"><span class="q-warn">{icon('info',18)}</span><div>
            <b>{h(t('quality_unconfirmed'))}</b><small>{h(t('quality_local'))}</small></div></div>''')
        body += f'''<div id="q-route-results" class="q-path">{''.join(checks)}
            <div class="q-tip">{icon('info',18)}<div><strong>{h(t('quality_verify'))}</strong>
            {h(t('quality_ping').format(name=source['name'],ip=other['ip']))}</div></div></div>'''
    return diagnostic_dialog(t('quality_path'), 'route', body,
                             diagnostic_buttons('q-route',t('quality_recheck' if other else 'quality_check'),t),t)


def measurement_text(m, t, lang):
    if m['kind'] == 'quality':
        return ' · '.join([quality_value('avg',m['avg'],t,lang)] +
                          [t('quality_'+k)+' '+quality_value(k,m[k],t,lang) for k in ('jitter','loss')])
    if not m.get('best'):
        return t('mtu_'+m['status'])
    result = t('quality_best').format(size=m['best'])
    if m.get('candidate'):
        result += ' · ' + t('quality_suggest').format(size=m['candidate'])
    elif m['best'] == m['limit']:
        result += ' · ' + t('quality_limit')
    return result


def measurement_intro(peer, t):
    return f'''<div class="q-intro"><b>{h(peer['name'])} · {h(peer['ip'])}</b>
        <span class="q-label">{h(t('quality_utc'))}</span></div>'''


def history_dialog(path, peer, entries, index, t, lang, pinned=None):
    body = measurement_intro(peer,t)
    rows = []
    shown = entries[:20]
    if pinned and all(item['id'] != pinned['id'] for item in shown):
        shown.insert(0,pinned)
    for m in shown:
        stamp = datetime.fromtimestamp(m['ts'],timezone.utc).strftime('%d.%m · %H:%M:%S')
        label = t('quality_quality') if m['kind']=='quality' else 'MTU'
        if m['target'] != peer['ip']:
            label += ' · ' + m['target']
        rows.append(f'''<div><input id="q-{m['id']}" type="checkbox" name="pick" value="{m['id']}"
            data-group="{h(m['kind']+'-'+m['target'])}"{' checked' if pinned and m['id']==pinned['id'] else ''}><label for="q-{m['id']}"><span class="q-pair">
            <b>{h(label)}</b><span class="q-label">{stamp}</span></span><small>{h(measurement_text(m,t,lang))}</small></label></div>''')
    body += f'''<form id="q-history" action="{h(path)}#quality" method="get">
        <input type="hidden" name="view" value="compare"><div class="q-history">{''.join(rows)}</div>
        <small>{h(t('quality_choose' if rows else 'quality_empty'))}</small></form>'''
    pages = ''.join(f'<a class="quiet-link" href="{h(path)}?view=history&amp;index={i}#quality">{h(t(key))}</a>'
                    for i,key in ((index-1,'quality_newer'),(index+1,'quality_older'))
                    if i>=0 and (i<index or len(entries)>20))
    if pages:
        body += f'<div class="q-pages">{pages}</div>'
    return diagnostic_dialog(t('quality_history'),'clock',body,
                             diagnostic_buttons('q-history',t('quality_compare'),t),t)


def compare_dialog(path, peer, entries, t, lang, report):
    if len(entries)!=2:
        raise HTTPException(404)
    new, old = entries
    if old['kind']!=new['kind'] or old['target']!=new['target']:
        raise HTTPException(400)
    quality = new['kind']=='quality'
    title = t('quality_comparison')
    labels = dict(best=t('trial_best'),candidate=t('trial_candidate'),limit=t('quality_active'))
    keys = QUALITY_KEYS if quality else ('limit','best','candidate')
    stamps = [datetime.fromtimestamp(m['ts'],timezone.utc).strftime('%d.%m %H:%M:%S') for m in (old,new)]
    heading = [t('quality_quality') if quality else 'MTU', *stamps, t('quality_change')]
    lines = [title, peer['name']+' · '+new['target']+' · UTC', ' | '.join(heading)]
    rows = []
    for key in keys:
        left, right = old.get(key), new.get(key)
        color, delta = '', '—'
        if left is not None and right is not None:
            diff = round(right-left,2)
            if quality and diff:
                color = 'q-good' if (diff>0)==(key=='received') else 'q-warn'
            sign = '+' if diff>0 else '−' if diff<0 else ''
            if key in ('avg','jitter'):
                delta = sign+quality_value(key,abs(diff),t,lang)
            elif key in ('loss','received'):
                delta = sign+str(abs(diff))+(' '+t('quality_pp') if key=='loss' else '')
            else:
                delta = sign+quality_value(key,abs(diff),t,lang)
        cells = [labels.get(key,t('quality_'+key)), quality_value(key,left,t,lang), quality_value(key,right,t,lang)]
        lines.append(' | '.join(cells+[delta]))
        rows.append('<tr>'+''.join(f'<td>{h(v)}</td>' for v in cells)+f'<td class="{color}">{h(delta)}</td></tr>')
    if quality:
        verdict = t('quality_loss_last').format(loss=new['loss']) if new['loss'] else t('quality_clean')
        detail = t('quality_summary').format(**{k:quality_value(k,new[k],t,lang) for k in ('avg','jitter')})
    else:
        verdict = measurement_text(new,t,lang)
        detail = t('quality_mtu_note')
    lines.extend((verdict,detail))
    if report:
        return Response('\n'.join(lines)+'\n', media_type='text/plain',
                        headers={'Content-Disposition':'attachment; filename="awg31-comparison.txt"','Cache-Control':'no-store'})
    body = measurement_intro(dict(peer,ip=new['target']),t)
    body += f'''<table class="q-compare"><thead><tr>{''.join(f'<th>{h(v)}</th>' for v in heading)}</tr></thead>
        <tbody>{''.join(rows)}</tbody></table><div class="q-tip">{icon('activity',18)}
        <div><strong>{h(verdict)}</strong>{h(detail)}</div></div>'''
    report_url = f'{path}?view=compare&pick={old["id"]}&pick={new["id"]}&report=true'
    buttons = f'''<a href="{h(path)}?view=history#quality" class="btn btn-secondary">{h(t('quality_back'))}</a>
        <a href="{h(report_url)}" class="btn btn-primary">{h(t('map_report'))}</a>'''
    return diagnostic_dialog(title,'activity',body,buttons,t)


def diagnostic_request(request, name, view, index, source, destination):
    payload = {'name': name}
    if not view:
        return payload
    require_admin(request)
    if view == 'path':
        if destination:
            if (source or name) == destination:
                raise HTTPException(400)
            payload.update(source=source or name, destination=destination)
    elif view == 'history' and 0 <= index <= 100000:
        payload['history'] = index
        keep = request.query_params.get('keep','')
        if re.fullmatch('[1-9][0-9]{0,17}', keep):
            payload['keep'] = int(keep)
    elif view == 'compare':
        picks = request.query_params.getlist('pick')
        if len(set(picks)) != 2 or len(picks)!=2 or not all(re.fullmatch('[1-9][0-9]{0,17}',v) for v in picks):
            raise HTTPException(400)
        payload.update(history=0,ids=[int(v) for v in picks])
    else:
        raise HTTPException(400)
    return payload
