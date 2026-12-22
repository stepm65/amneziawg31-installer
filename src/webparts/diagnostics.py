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
    if request.headers.get('accept')=='application/json':
        return JSONResponse({'status':result['status']},headers={'Cache-Control':'no-store'})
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
    return measurement, who+' · '+stamp+' · '+ago_text(lang,max(0,now-measurement['ts'])), ok, notes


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
        body += f'<div class="q-line cp-notice">{icon("info",16)}<span>{h(" ".join(notes))}</span></div>'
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
        <input type="hidden" name="host" value="{h(host)}"><button type="submit" class="btn btn-primary"
        data-busy-text="{busy}">{h(button)}</button></form><div class="q-body">{body}
        <div class="q-meta">{form}{direct}</div>
        <nav class="q-links" aria-label="{h(t('quality_title'))}">
        <a class="quiet-link" href="{h(path)}?view=history#quality">{icon("clock",15)}{h(t('quality_history'))}</a>
        <a class="quiet-link" href="{h(path)}?view=monitor#quality">{icon('activity',15)}{h(t('mon_settings'))}</a>
        <a class="quiet-link" href="{h(path)}?view=connections#quality">{icon('clock',15)}{h(t('mon_events'))}</a>
        <a class="quiet-link" href="{h(path)}?view=udp#quality">{icon('radio',15)}{h(t('mon_udp'))}</a></nav></div></div>'''


def diagnostic_dialog(title, glyph, body, buttons, t):
    return f'''<section class="card q-modal cp-result" id="q-dialog" aria-labelledby="q-title">
        <h2 id="q-title">{icon(glyph)}{h(title)}</h2>
        <div class="modal-body">{body}</div><div class="modal-footer">{buttons}</div></section>'''


def diagnostic_buttons(form, title, t):
    return f'<button type="submit" form="{form}" class="btn btn-primary">{h(title)}</button>'


def path_line(title, detail, glyph='check', tip=False):
    color = {'check':'q-good','info':'q-muted','alert':'q-warn'}[glyph]
    cls, tag = ('q-tip','strong') if tip else ('q-tick','b')
    text = h(detail) if tip else f'<small>{h(detail)}</small>'
    return (f'<div class="{cls}"><span class="{color}">{icon(glyph,18)}</span>'
            f'<div><{tag}>{h(title)}</{tag}>{text}</div></div>')


def pair_flow(result, iface, t, seconds):
    counts = result.get('counts')
    if counts is None:
        return ''
    names, ips = result['names'], result['ips']
    firewall = result.get('firewall') or ['unknown','unknown']
    def node(label,ip,glyph):
        return f'<div class="cp-node">{icon(glyph,21)}<b>{h(label)}</b><small>{h(ip)}</small></div>'
    arrows, totals = [], []
    for i,n in enumerate(counts):
        blocked = firewall[i] in ('drop','reject')
        tone = 'blocked' if blocked else 'active' if n else 'silent'
        arrows.append(f'<i class="cp-arrow {tone}"></i>')
        totals.append(f'<div class="cp-line"><div><b>{h(names[i])} → {h(names[1-i])}</b>'
                      f'<small>{h(t("cp_packets").format(seconds=seconds))}</small></div>'
                      f'<strong class="{"" if n else "cp-zero"}">{int(n)}</strong></div>')
    road = '<div class="cp-road">'+''.join(arrows)+'</div>'
    return ('<div class="cp-route">'+node(names[0],ips[0],'network')+road+
            node(iface,t('selected_server'),'server')+road+node(names[1],ips[1],'network')+
            '</div><div class="cp-totals">'+''.join(totals)+'</div>')


def path_results(result, iface, t, lang):
    names, ips = result['names'], result['ips']
    pings, fw = result['pings'], result['firewall']
    ok = True
    missed = []
    stats = []
    for name,ping in zip(names,pings):
        n = ping.get('received')
        if n is None:
            detail = t('path_offline' if ping['status']=='offline' else 'mtu_'+ping['status'])
        elif n == 0:
            missed.append(name)
            detail = t('path_silent')
        else:
            detail = t('path_ping').format(n=n,avg=quality_number(ping['avg'],lang),loss=100-10*n)
        stats.append(path_line(t('path_server').format(name=name),detail,'check' if n==10 else 'alert'))
        ok &= n==10
    rows = ['<div class="auto-stats">'+''.join(stats)+'</div>']
    if 'ages' in result:
        ages = result['ages']
        recent = all(age is not None and age <= 180 for age in ages)
        ok &= recent
        if recent:
            rows.append(path_line(t('path_active'),t('path_ages').format(iface=iface,a=ages[0],b=ages[1])))
        else:
            rows.append(path_line(t('path_stale'),t('quality_peers_bad'),'alert'))
    issues = []
    for key in ('routes','forward'):
        if result[key] is not True:
            issues.append(t('quality_'+key+('_unknown' if result[key] is None else '_bad')))
    if issues:
        ok = False
        rows.append(path_line(t('path_route_issue'),' '.join(issues),'alert'))
    else:
        rows.append(path_line(t('path_routes'),t('path_verified')))
    blocks = [t('path_blocked').format(action=v.upper(),a=ips[i],b=ips[1-i])
              for i,v in enumerate(fw) if v in ('drop','reject')]
    if blocks:
        rows.append(path_line(t('path_block'),' '.join(blocks),'alert'))
    elif fw==['accept','accept']:
        rows.append(path_line(t('path_allow'),t('path_allowed')))
    elif result['status'] == 'done' and result.get('counts') and all(result['counts']):
        rows.append(path_line(t('path_observed'), t('path_unattributed'), 'info'))
    else:
        ok = False
        rows.append(path_line(t('path_unknown'),t('path_complex'),'info'))
    if result['status']=='done':
        counts = result.get('counts')
        title, glyph, details = '', 'info', []
        if blocks:
            title, glyph = t('path_cause'), 'alert'
            details.append(t('path_rule').format(iface=iface))
        elif missed:
            title, glyph = t('path_no_ping').format(name=', '.join(missed)), 'alert'
            details.append(t('path_icmp'))
        if counts is None:
            title = title or t('path_unavailable')
            details.append(t('path_unobserved'))
        elif any(counts):
            if not title:
                title = t('path_exchange' if all(counts) else 'path_one')
                glyph = 'check' if all(counts) else 'info'
            details.append(t('path_counts').format(a=names[0],b=names[1],n=counts[0],m=counts[1]))
        else:
            title = title or t('path_quiet' if ok else 'path_partial')
            details.append(t('path_idle'))
        if counts is not None and not blocks:
            if all(counts):
                details.insert(0,title)
                title, glyph = t('cp_confirmed'), 'check'
            elif not any(counts):
                details.insert(0,title)
                title = t('cp_no_flow')
            else:
                details.append(t('cp_reverse'))
        tone = 'blocked' if blocks else 'confirmed' if counts and all(counts) else 'partial' if counts and any(counts) else 'idle'
        description = ' '.join(s.rstrip('.')+'.' for s in details)
        verdict = f'<div class="cp-{tone}">'+path_line(title,description,glyph,True)+'</div>'
        rows = [verdict, pair_flow(result,iface,t,15), *rows]
    return ''.join(rows)


@app.post('/servers/{interface}/clients/{name}/diagnostics/path')
def run_peer_path(request: Request, interface: str, name: str, csrf: str = Form(...),
                  source: str = Form(...), destination: str = Form(...), token: str = Form(...),
                  phase: str = Form('check')):
    require_admin(request)
    require_csrf(request,csrf)
    if (source==destination or phase not in ('check','progress','observe')
            or not re.fullmatch('[a-f0-9]{32}',token)):
        raise HTTPException(400)
    payload = dict(path=phase,token=token)
    if phase in ('check','observe'):
        payload.update(source=source,destination=destination)
    try:
        result = control(request,'client-mtu',payload)
    except RuntimeError:
        raise HTTPException(409) from None
    lang = lang_of(request)
    t = lambda key:tr(lang,key)
    status = result['status']
    if status in ('running','done'):
        if result['names'] != [source,destination]:
            raise HTTPException(409)
        if phase=='observe':
            counts = result.get('counts')
            if counts is None:
                content = path_line(t('path_unavailable'),t('path_unobserved'),'info',True)
            else:
                verdict = 'path_exchange' if all(counts) else 'path_one' if any(counts) else 'cp_quiet'
                note = t('cp_watch').format(a=source,b=destination,n=counts[0],m=counts[1]) if any(counts) else t('cp_idle')
                content = path_line(t(verdict),note,'check' if all(counts) else 'info',True)
                content += pair_flow(result,interface,t,60)
        else:
            content = path_results(result,interface,t,lang)
    elif status=='waiting':
        content = ''
    else:
        key = {'offline':'path_off','busy':'mtu_tip_busy','changed':'path_changed'}.get(status,'path_error')
        content = path_line(t('quality_path'),t(key),'alert',True)
    counts = result.get('counts')
    extend = (status=='done' and counts is not None and not all(counts)
              and not any(v in ('drop','reject') for v in result.get('firewall',[])))
    return JSONResponse(dict(status=status,html=content,extend=extend),headers={'Cache-Control':'no-store'})


def path_dialog(request, path, state, source_name, destination, t, on_map=False):
    peers = state['clients']
    names = {p['name'] for p in peers}
    if (source_name and source_name not in names) or (destination and (destination not in names or destination==source_name)):
        raise HTTPException(400)
    # Keep only opaque per-session identifiers in the tab. A replaced peer must be selected again.
    def choice_id(p):
        key = (request.session.get('sid',''),selected_server(request),p['name'],p['ip'],p.get('public_key',''))
        return hashlib.sha256(json.dumps(key).encode()).hexdigest()[:24]
    def select(field,label,value):
        options = ''.join(f'<option value="{h(p["name"])}" data-choice="{choice_id(p)}" data-ip="{h(p["ip"])}"{" selected" if p["name"] == value else ""}>'
                          f'{h(p["name"])} · {h(p["ip"])}</option>' for p in peers)
        return f'''<label class="field">{h(label)}<select name="{field}" autocomplete="off" required>
            <option value="">{h(t('quality_select'))}</option>{options}</select></label>'''
    body = f'''<form id="q-route" method="post" action="{h(path)}/path"
        data-prefix="/servers/{h(selected_server(request))}/clients/"
        data-wait="{h(t('path_wait'))}" data-finish="{h(t('path_finish'))}" data-only="{h(t('path_only'))}"
        data-start="{h(t('quality_test'))}" data-busy="{h(t('mtu_busy'))}" data-again="{h(t('path_again'))}"
        data-error="{h(t('path_error'))}">{csrf(request)}
        <div class="q-picker">{select('source',t('quality_from'),source_name)}
        {select('destination',t('quality_to'),destination)}</div>
        <label class="field cp-search"><input type="search" autocomplete="off" placeholder="{h(t('cp_search'))}" aria-label="{h(t('cp_search'))}"></label>
        <div class="cp-choices" hidden></div>
        <div class="cp-line" id="cp-last" hidden><small>{h(t('cp_pair_saved'))}</small>
        <button type="button" class="quiet-link">{h(t('cp_clear_pair'))}</button></div></form>
        <div id="q-route-results" class="q-path" aria-live="polite">
        {path_line(t('path_intro'),(t('cp_pick')+' '+t('path_help')) if len(peers)>1 else t('mx_few'),'info',True)}</div>
        <template id="q-progress" data-more="{h(t('cp_watch_more'))}"><div class="q-tip auto-progress">
        <div class="q-intro"><b>{h(t('path_watch'))}</b><span class="q-label"></span></div>
        <progress value="0" max="15" aria-label="{h(t('path_watch'))}"></progress><small></small></div></template>'''
    controls = (f'<button type="submit" form="q-route" class="btn btn-secondary" id="q-more" hidden>{h(t("cp_more"))}</button>'
                + diagnostic_buttons('q-route',t('quality_test'),t))
    tabs = (f'<nav class="cp-tabs" aria-label="{h(t("mx_title"))}"><button type="button" aria-pressed="true" data-mode="pair">{h(t("cp_pair"))}</button>'
            f'<button type="button" aria-pressed="false" data-mode="matrix">{h(t("cp_matrix"))}</button></nav>')
    board = matrix_dialog(request, '/servers/'+selected_server(request), t, peers)
    content = (tabs + '<div class="link-stack" data-connection="pair">'+body+
               '<div class="cp-row">'+controls+'</div></div>'+board)
    if on_map:
        return f"""<dialog class="awg-modal q-modal" id="mx-dialog" aria-labelledby="mx-title">
          <div class="modal-header"><h2 id="mx-title">{icon('network',18)}{h(t('mx_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x')}</button></div>
          <div class="modal-body" id="q-dialog">{content}</div></dialog>"""
    return diagnostic_dialog(t('mx_title'), 'route', content, '', t)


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


def history_dialog(path, peer, entries, index, t, lang, pinned=None,kind=""):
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
    body += '<div class="link-tabs">'+''.join(
        f'<a class="link-tab{" selected" if kind==k else ""}" href="{h(path)}?view=history&amp;kind={k}">{h(label)}</a>'
        for k,label in [('',t('cp_all')),('quality',t('quality_quality')),('mtu','MTU')])+'</div>'
    body += f'''<form id="q-history" action="{h(path)}" method="get">
        <input type="hidden" name="view" value="compare"><div class="q-history">{''.join(rows)}</div>
        <small>{h(t('quality_choose' if rows else 'quality_empty'))}</small></form>'''
    pages = ''.join(f'<a class="quiet-link" href="{h(path)}?view=history&amp;index={i}&amp;kind={kind}">{h(t(key))}</a>'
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
        if destination and (source or name) == destination:
            raise HTTPException(400)
    elif view in ('monitor','outages'):
        period = request.query_params.get('period',plot_period(request))
        if period not in ('1h','24h','7d','30d'):
            raise HTTPException(400)
        payload['monitor'] = period
    elif view=='connections':
        group = request.query_params.get('period','all')
        if group not in ('all','handshake','address'):
            raise HTTPException(400)
        payload.update(monitor='events',group=group)
    elif view in ('udp','quality','mtu'):
        return payload
    elif view == 'history' and 0 <= index <= 100000:
        payload['history'] = index
        kind = request.query_params.get('kind','')
        if kind not in ('','quality','mtu'):
            raise HTTPException(400)
        if kind:
            payload['kind'] = kind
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
