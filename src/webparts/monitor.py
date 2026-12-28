# Automatic checks are opt-in. The root controller validates every address again.


def monitor_form(request, name, obj, t):
    if not is_admin(request):
        return ''
    return MonitorView(request).client(obj)


@app.post('/servers/{interface}/clients/{name}/monitor')
@app.post('/client/{name}/monitor')
async def save_monitor(request: Request, name: str, interface: str = ''):
    require_admin(request)
    form = await request.form()
    require_csrf(request,form.get('csrf',''))
    if 'action' in form:
        action = form['action']
        mt = lambda k:tr(lang_of(request),'mb_'+k)
        data = dict(name=name,revision=form.get('revision',''),action=action)
        folder = form.get('folder','checks')
        if folder not in ('hosts','checks','policy','work'):
            raise HTTPException(400)
        try:
            if action=='checks':
                data.update(enabled='enabled' in form,notify='notify' in form,interval=int(form['interval']),
                            host=form.get('host','').strip())
                if 'rtt' in form:
                    data['rules'] = mb_rules(form)
            elif action=='limits':
                data['inherit'] = 'inherit' in form
                if not data['inherit']:
                    data['rules'] = mb_rules(form)
            elif action in ('device','remove'):
                data.update(ip=form.get('host','').strip(),label=form.get('label','').strip(),
                            old=form.get('old',''),notify='notify' in form)
            elif action=='test':
                host = form.get('host','').strip()
                if not host:
                    raise HTTPException(400)
                result = control(request,'client-mtu',dict(name=name,quality=True,host=host))
                key = result['status']
                measurement = result.get('measurement',{})
                if key=='ok':
                    msg = (str(measurement['avg'])+' '+tr(lang_of(request),'quality_ms') if measurement.get('avg') is not None
                           else mt('down'))
                else:
                    msg = tr(lang_of(request),'quality_save_error' if key=='history_error' else 'mtu_tip_'+key)
                return JSONResponse(dict(message=msg))
            elif action=='work':
                state = control(request,'monitor-set',dict(action='read',view='work'))
                if not any(p['name']==name and p['revision']==data['revision'] for p in state['clients']):
                    raise HTTPException(409)
                data = dict(action='work',scope='client',label=name,token=state['token'],**mb_work_request(form))
            else:
                raise HTTPException(400)
            control(request,'monitor-set',data)
        except (ValueError,TypeError,KeyError,OverflowError):
            return JSONResponse(dict(error=mt('error')),status_code=400)
        except RuntimeError as exc:
            message = mt('workerr') if action=='work' else mt('tipaddr') if action=='device' else controller_message(lang_of(request),str(exc))
            if request.headers.get('accept')=='application/json':
                return JSONResponse(dict(error=message),status_code=409)
            return error_page(request,mt('error'),exc)
        audit_event('monitor_changed',f'{selected_server(request)}/{name}')
        request.session['cp_saved'] = [selected_server(request),name]
        url = scoped_client(request,name)+'?tab=settings&monitor=saved&folder='+folder
        if action=='work':
            url = '/monitor?view=work&server='+selected_server(request)
        if request.headers.get('accept')=='application/json':
            return JSONResponse({'url':url})
        return RedirectResponse(url,303)
    try:
        values = {k:int(form.get(k,'')) for k in ('rtt','interval','loss')}
    except (ValueError,TypeError):
        raise HTTPException(400) from None
    try:
        control(request,'monitor-set',dict(values,name=name,revision=form.get('revision',''),
                enabled='enabled' in form,notify='notify' in form,host=str(form.get('host','')).strip()))
    except RuntimeError as exc:
        return error_page(request,tr(lang_of(request),'mon_settings'),exc)
    audit_event('monitor_changed',f'{selected_server(request)}/{name}')
    request.session['cp_saved'] = [selected_server(request),name]
    url = scoped_client(request,name)+'?monitor=saved#link-settings'
    if request.headers.get('accept')=='application/json':
        return JSONResponse({'url':url})
    return RedirectResponse(url,status_code=303)


def monitor_cell(c,base,now,t,lang):
    cfg = c.get('monitor') or {}
    state = c.get('monitor_state') or {}
    vpn = state.get(c['ip'],{})
    hosts = mb_hosts(cfg)
    lan = state.get(hosts[0]['ip'],{}) if len(hosts)==1 else {}
    def label(result):
        if result.get('avg') is None:
            return h(t('mon_down' if result.get('status')=='down' else 'mon_unknown'))
        return (lat_mark('avg',result,cfg,lang,f'{round(result["avg"])} {t("quality_ms")}')+' · '
                +lat_mark('loss',result,cfg,lang,f'{result["loss"]} %'))
    tone,extra = '', ''
    if not cfg:
        title = h(t('mon_off'))
    elif not c['enabled']:
        title = h(t('disabled'))
    elif not vpn or now-state.get('at',0)>cfg['interval']*2+30:
        title = h(t('mon_pending' if not vpn else 'mon_stale'))
    else:
        title = label(vpn)
        tone = monitor_status(c,now)
        if len(hosts)>1:
            replies = sum(mb_alarm(state.get(item['ip'],{}),now,cfg['interval']) in ('ok','poor') for item in hosts)
            extra = f'LAN · {replies} / {len(hosts)}'
        elif lan:
            extra = 'LAN · '+label(lan)
        elif tone=='poor':
            extra = h(t('mon_poor'))
        elif tone=='down':
            extra = f'{vpn.get("count",0)} ×'
    # The dot says the same as the numbers beside it, unless something does not answer at all.
    dot = f'lat-{lat_worst(vpn,cfg)}' if tone in ('ok','poor') and lat_worst(vpn,cfg) else f'link-{tone}'
    url = base+('/diagnostics?view=monitor#quality' if cfg else '#link-settings')
    return (f'<td><a class="link-signal {dot}" href="{h(url)}"><i></i>{title}'
            f'<small>{extra}</small></a></td>')


def link_tabs(path,view,choices,current,target=""):
    return '<div class="link-tabs">'+''.join(
        f'<a class="link-tab{" selected" if current==k else ""}" href="{h(path)}?view={view}&amp;period={k}{target}">{h(v)}</a>'
        for k,v in choices.items())+'</div>'


def link_exact(ts):
    """In a table without seconds, which stay in the tip."""
    return f'<span title="{page_when(ts,"dts")} {zone_mark(ts)}">{page_when(ts)}</span>' if ts else '—'


def link_stamp(ts,form='dt'):
    """The date for people; a form with % is for files and stays as it is written."""
    if not ts: return '—'
    return page_time(ts).strftime(form) if '%' in form else page_when(ts,form)


def link_bounds(t,cfg):
    """The names of the two lines of the chart; also said when a line is above its scale."""
    return mb_div('lat-names',*(f'<span class="lat-{level}">— {h(t("lat_from_"+level))} {limit:g} {h(t("quality_ms"))}</span>'
                                for level,limit in zip(('poor','down'),lat_bounds('avg',cfg))))


def link_plot(data,t,cfg=None):
    start,end,bucket = (data[k] for k in ('start','end','bucket'))
    series = list(data['targets'].values())
    peak = max([20]+[p[1] or 0 for s in series for p in s['points']])
    peak = max([peak]+[s.get('p95') or 0 for s in series])
    top = max(20,int(peak/16+1)*20)
    x = lambda i: 36+640*min(1,(i+0.5)*bucket/(end-start))
    plot = []
    for i in range(5):
        y = 16+i*38
        plot.append(f'<path d="M36 {y}H676" stroke="var(--stroke)"/><text x="31" y="{y+4}" text-anchor="end">{top*(4-i)//4}</text>')
    for i in range(5):
        stamp = link_stamp(start+(end-start)*i//4,'t' if end-start<=86400 else 'd')
        plot.append(f'<text x="{36+160*i}" y="218" text-anchor="middle">{stamp}</text>')
    plot.append('<rect x="36" y="181" width="640" height="14" rx="4" fill="var(--panel-2)"/><text x="17" y="193">%</text>')
    # Where yellow and red begin, when that is within the scale.
    for level,limit in zip(('poor','down'),lat_bounds('avg',cfg)):
        if limit<=top:
            y = 168-152*limit/top
            plot.append(f'<path class="lat-line lat-{level}" d="M36 {y:.1f}H676"><title>{h(t("lat_from_"+level))} {limit:g} {h(t("quality_ms"))}</title></path>')
    for addr,s in data['targets'].items():
        color = 'var(--info-ink,var(--info))' if addr!=data.get('vpn',addr) else 'var(--warn-ink,var(--warn))'
        previous = None
        for a,b in s.get('missing_ranges',[]):
            left = 36+640*(a-start)/(end-start)
            width = max(2,640*(b-a)/(end-start))
            plot.append(f'<rect class="mx-missing" x="{left:.1f}" y="16" width="{width:.1f}" height="179" fill="var(--muted)" opacity=".15"/>')
        for window in s.get('planned',[]):
            left = 36+640*(window['start']-start)/(end-start)
            width = max(2,640*(window['finish']-window['start'])/(end-start))
            plot.append(f'<rect class="mx-work" x="{left:.1f}" y="16" width="{width:.1f}" height="179" fill="var(--info)" opacity=".22"><title>{h(window["reason"])}</title></rect>')
        if s.get('p95') is not None:
            level = 168-152*s['p95']/top
            plot.append(f'<path class="mx-p95" d="M36 {level:.1f}H676" stroke="var(--muted)" stroke-dasharray="6 4"/>')
        for idx,(i,avg,loss,miss) in enumerate(s['points']):
            pos = x(i)
            stamp = start+i*bucket
            value = f'{avg:.1f} '+t('quality_ms') if avg is not None else '—'
            if idx<len(s.get('counts',[])):
                sent,received,stamp = s['counts'][idx]
                value += f' · {t("mb_answers")} {int(received)}/{sent}'
            value = f'{link_stamp(stamp)} {zone_mark()} · {value} · {t("mb_peakloss")} {loss:g} %'
            if miss:
                value += ' · '+t('mon_missed').format(n=miss)
            if any(w['start']<=stamp<w['finish'] for w in s.get('planned',[])):
                value += ' · '+t('mb_during')
            plot.append(f'<line x1="{pos:.1f}" x2="{pos:.1f}" y1="16" y2="195" data-mx-value="{h(value)}"/>')
            if loss:
                plot.append(f'<rect class="mx-loss" x="{pos:.1f}" y="{195-max(3,loss*.14):.1f}" width="3" height="{max(3,loss*.14):.1f}" fill="{color}"><title>{loss} %</title></rect>')
            if miss and s.get('unplanned',[True]*len(s['points']))[idx]:
                plot.append(f'<rect class="mx-gaps" x="{pos-1.5:.1f}" y="16" width="3" height="179" fill="var(--crit)" opacity=".32"/>')
            if avg is None:
                previous = None
                continue
            y = 168-152*avg/top
            if previous and previous[0]+1==i and not miss:
                plot.append(f'<path class="mx-ping" d="M{x(i-1):.1f} {previous[1]:.1f}L{pos:.1f} {y:.1f}" stroke="{color}" stroke-width="2"/>')
            plot.append(f'<circle class="mx-ping" cx="{pos:.1f}" cy="{y:.1f}" r="1.5" fill="{color}"><title>{link_stamp(start+i*bucket)} {zone_mark()} · {avg:.1f} {h(t("quality_ms"))}</title></circle>')
            previous = (i,y) if not miss else None
    return f'<svg class="link-plot" tabindex="0" viewBox="0 0 710 226" role="img" aria-label="{h(t("mon_plot"))}">{"".join(plot)}</svg>'


def link_history(data,t,lines):
    if not data['enabled']:
        lines.append(t('mon_history_off'))
        return f'<a class="quiet-link" href="/maintenance?tab=connections">{h(t("mon_history_off"))}</a>'
    rows = []
    for item in data['events']:
        kind = item['kind']
        stamp = link_stamp(item['at'])
        desc = (item['before']+' → ' if item['before'] else '')+item['address']
        title = t('mon_'+kind)
        lines.append(f'{stamp} {zone_mark()} · {title} · {desc}')
        glyph = {'handshake':'check','ip':'globe','port':'route'}[kind]
        rows.append(f'<div class="link-event"><span class="link-{"ok" if kind=="handshake" else "poor"}">{icon(glyph,17)}</span>'
                    f'<small class="mono">{stamp}</small><div><b>{h(title)}</b><small class="mono">{h(desc)}</small></div></div>')
    note = t('mon_explain') if data['mode']=='none' else t('mon_mask')
    lines.append(note if rows else t('mon_empty'))
    return (f'<small>{zone_mark()} · {h(note)}</small>'+(''.join(rows) or h(t('mon_empty')))+
            (f'<small>{h(t("mon_limit"))}</small>' if data.get('more') else ''))


def plot_period(request):
    value = request.cookies.get('awg31_plot','24h')
    return value if value in MB_PERIODS else '24h'


def link_quality(data,peer,t,lang,lines,outages_only=False,period_pref='24h'):
    if not any(d['summary'][0] for d in data['targets'].values()):
        lines.append(t('mon_empty'))
        return f'<p>{h(t("mon_empty"))}</p>'
    cfg = peer.get('monitor') or peer.get('monitor_saved') or {}
    period = link_stamp(data['start'])+' – '+link_stamp(data['end'])+(' '+zone_mark())
    lines.append(period)
    legend,metrics,outages = [],[],[]
    for address,d in data['targets'].items():
        name = 'VPN' if address==peer['ip'] else 'LAN'
        label = name+' · '+address
        legend.append(f'<span class="link-{name}">━ {h(label)}</span>')
        n,ok,avg,jitter,loss = d['summary']
        if not n:
            continue
        samples = t('mon_replies').format(ok=ok,n=n)
        missing = n-ok
        legend.append(f'<span class="{"link-down" if missing else "link-ok"}">'
                      + (f'▮ {h(t("mon_missed").format(n=missing))}' if missing else f'{icon("check",15)} {h(samples)}')+'</span>')
        confirmed = [(end-start,end) for start,end,_ in d['outages'] if end]
        longest = d.get('longest',max((v for v,_ in confirmed),default=0))
        restored = d.get('restored',max((end for _,end in confirmed),default=0))
        downtime = d.get('downtime',sum(v for v,_ in confirmed))
        def duration(seconds):
            return f'{round(seconds/60,1):g} {t("mon_min")}' if seconds>=60 else f'{seconds} {t("mon_sec")}'
        availability = f'{100*ok/n:.2f}'
        if missing and availability=='100.00':
            availability = '>99.99'
        if lang=='ru':
            availability = availability.replace('.',',')
        stats = [(t('mon_up')+' '+name,availability+' %'),(t('cp_outages'),str(d['total'])),
                 (t('mon_downtime'),duration(downtime) if downtime or not missing else '—'),
                 (t('mon_longest'),duration(longest) if longest else '—')]
        plot_stats = [(t('mon_average'),quality_value('avg',avg,t,lang)),
                      (t('mon_jitter'),quality_value('jitter',jitter,t,lang)),
                      (t('mon_losses'),quality_number(loss,lang)+' %')]
        whole = dict(avg=avg,loss=loss)
        colored = {t('mon_average'):lat_mark('avg',whole,cfg,lang,quality_value('avg',avg,t,lang)),
                   t('mon_losses'):lat_mark('loss',whole,cfg,lang,quality_number(loss,lang)+' %')}
        if d.get('p95') is not None:
            plot_stats.extend((title,quality_value('avg',d[key],t,lang)) for title,key in
                              [(t('mb_low'),'minimum'),(t('mb_high'),'maximum'),('P95','p95')])
        if 'outside' in d:
            plot_stats.extend([(t('mb_outside'),mb_ratio(*d['outside'],lang)),
                               (t('mb_plannedtime'),duration(sum(w['seconds'] for w in d['planned'])))])
        lines.append(label+' · '+samples+' · '+' · '.join(a+' '+b for a,b in stats+plot_stats))
        metrics.append('<div class="link-four mx-stats">'+''.join(f'<div><small>{h(a)}</small><b>{h(b)}</b></div>' for a,b in stats)+'</div>')
        note = samples+' · ' if outages_only or missing else ''
        metrics.append(f'<small>{h(note+t("mon_observed"))}</small>')
        if restored:
            recovery = t('mon_restore')+' · '+link_stamp(restored)+(' '+zone_mark())
            metrics.append(f'<div class="cp-notice">{icon("clock",16)} {h(recovery)}</div>')
            lines.append(recovery)
        if d['total']:
            metrics.append(f'<small>{h(t("mon_closed"))}</small>')
        if not outages_only:
            metrics.append('<div class="link-row">'+''.join(f'<span class="{"mx-outside" if a==t("mb_outside") else "mx-stat"}">{h(a)} · <b>{colored.get(a) or h(b)}</b></span>' for a,b in plot_stats)+'</div>')
        elif d.get('planned'):
            metrics.append(mb_div('link-row mb-work',h(t('mb_plannedtime')),h(duration(sum(w['seconds'] for w in d['planned'])))))
        outages.append(f'<b>{h(label)} · {h(t("mon_outages"))} — {int(d["total"])}</b>')
        for work in d.get('planned',[]):
            detail = link_stamp(work['start'])+' – '+link_stamp(work['finish'])+f' {zone_mark()} · '+work['reason']
            lines.append(t('mb_work')+' · '+detail)
            outages.append(mb_div('link-row mb-work',h(t('mb_work')),h(detail),h(duration(work['seconds']))))
        if d['total']>len(d['outages']):
            outages.append(f'<small>{h(t("mon_recent"))}</small>')
        for start,end,last in d['outages']:
            detail = link_stamp(start)+' – '+link_stamp(end or last)
            status = duration(end-start)+' · '+t('tg_e_mon_back') if end else t('mon_unconfirmed')
            if end in d.get('cutshort',[]):
                status = duration(end-start)+' · '+t('mb_cutshort')
            if end and end-start==longest:
                status += ' · '+t('mon_longest')
            lines.append(label+' · '+detail+f' {zone_mark()} · '+status)
            outages.append(f'<div class="link-row"><small>{detail}</small><small>{h(status)}</small></div>')
        lines.append(f'{zone_mark()} · '+t('mon_plot')+' · '+t('mon_average')+' / '+t('mon_maxloss'))
        for i,value,loss,miss in d['points']:
            lines.append(f'{label} · {link_stamp(data["start"]+i*data["bucket"])} · {quality_number(value,lang)} / {loss} % · {miss}')
    result = f'<small>{period}</small>'+''.join(metrics)
    if outages_only:
        return result+''.join(outages)
    options = mb_div('mb-cols',mb_field('mxPeriod',t('mb_defaultspan'),period_pref,[(k,t('mon_'+k)) for k in MB_PERIODS]),
                     mb_field('mxMeasure',t('mon_up'),'both',[(k,t('mb_'+k)) for k in ('inside','outside','both')]))
    options += mb_div('cp-row',mb_check('ping',t('mon_average'),True),mb_check('missing',t('mb_gaps')),
                     mb_check('p95','P95',True),mb_check('loss',t('mon_losses'),True),
                     mb_check('gaps',t('mb_interrupt'),True),mb_check('work',t('mb_work'),True))
    return result+mb_div('mx-chart',mb_div('link-row',f'<b>{h(t("mon_plot"))}</b>',
        '<details class="mb-expand"><summary>'+h(t('mb_plotopts'))+'</summary>'+options+'</details>'),
        mb_div('link-row',*legend),link_bounds(t,cfg),link_plot(data,t,cfg),'<output>'+h(t('mb_tooltip'))+'</output>',
        '<small>P95 · '+h(t('mb_p95tip'))+'</small>')


def monitor_dialog(request,path,peer,state,view,t,lang,report):
    name = peer['name']
    head = f'{name} · {peer["ip"]}'
    data = state.get('link')
    if view=='udp':
        return udp_dialog(request,path,head,state,peer,t)
    if not data:
        raise HTTPException(503)
    events = view=='connections'
    title = t('mon_events' if events else 'cp_outages' if view=='outages' else 'mon_up')
    lines = [title,head]
    choices = ({k:t('mon_'+k) for k in ('all','handshake','address')} if events else
               {k:t('mon_'+k) for k in ('1h','24h','7d','30d')})
    selected = request.query_params.get('period','all' if events else plot_period(request))
    target = ''
    body = ''
    if not events:
        targets = data['targets']
        selected_ip = request.query_params.get('target',peer['ip'])
        if selected_ip not in targets:
            selected_ip = next(iter(targets),peer['ip'])
        target = '&amp;target='+h(selected_ip)
        if len(targets)>1:
            labels = {item['ip']:' · '+item['label'] for item in mb_hosts(peer.get('monitor') or peer.get('monitor_saved') or {})
                      if item['label']!='LAN'}
            body += '<div class="link-tabs">'+''.join(
                f'<a class="link-tab{" selected" if ip==selected_ip else ""}" href="{h(path)}?view={view}&amp;period={selected}&amp;target={h(ip)}">'
                f'{"VPN" if ip==peer["ip"] else "LAN"} · {h(ip)}{h(labels.get(ip,""))}</a>' for ip in targets)+'</div>'
        if selected_ip in targets:
            data = dict(data,vpn=peer['ip'],targets={selected_ip:targets[selected_ip]})
    body = f'<div class="link-row"><b>{h(head)}</b>{link_tabs(path,view,choices,selected,target)}</div>'+body
    if events:
        body += link_history(data,t,lines)
    else:
        url = f'/servers/{h(state["interface"])}/monitor/now'
        body += (f'<form id="mon-single" method="post" action="{url}" data-wait="{h(t("mon_running"))}" '
                 f'data-fail="{h(t("mon_error"))}">{csrf(request)}'
                 f'<input type="hidden" name="selection" value="{h(json.dumps({name:peer.get("monitor_revision","")}))}">'
                 f'<div role="status" hidden></div></form><div id="mon-chart" class="link-stack">'
                 +link_quality(data,peer,t,lang,lines,view=='outages',plot_period(request))+'</div>')
        other = 'outages' if view=='monitor' else 'monitor'
        body += (f'<div class="link-row"><a class="quiet-link" href="{h(path)}?view={other}&amp;period={selected}{target}">'
                 f'{h(t("cp_outages" if other=="outages" else "mon_up"))}</a>'
                 f'<a class="quiet-link" href="{h(scoped_client(request,name))}?tab=settings">{h(t("mon_settings"))}</a></div>')
    if report:
        return Response('\n'.join(lines)+'\n',media_type='text/plain',headers={'Cache-Control':'no-store',
                        'Content-Disposition':f'attachment; filename="awg31-{view}.txt"'})
    buttons = '' if events else (
        f'<button type="submit" class="btn btn-primary" form="mon-single">{icon("play",16)}{h(t("cp_now"))}</button>')
    style = 'btn-primary' if events else 'btn-secondary'
    buttons += f'<a class="btn {style}" href="{h(path)}?view={view}&amp;period={selected}{target}&amp;report=true">{icon("download",16)}{h(t("map_report"))}</a>'
    return diagnostic_dialog(title,'clock' if events else 'activity','<div class="link-stack">'+body+'</div>',buttons,t)


def udp_verdict(counts,t):
    rx,tx = counts
    if rx is None or tx is None:
        return t('cp_udp_unclear'),None
    detail = t('cp_udp_counts').format(rx=rx,tx=tx)
    if rx and tx:
        return detail+' · '+t('cp_udp_both'),True
    return detail+' · '+t('cp_udp_one' if rx or tx else 'cp_udp_none'),None


def last_udp(request,state,peer,t,lang):
    last = request.session.get('cp_udp',{})
    identity = hashlib.sha256(peer.get('public_key','').encode()).hexdigest()[:16]
    age = time.time()-last.get('ts',0)
    if (last.get('interface')!=state['interface'] or last.get('name')!=peer['name']
            or last.get('peer_id')!=identity or last.get('port')!=state['port'] or not 0<=age<600):
        return t('cp_empty'),None
    detail,ok = udp_verdict(last['counts'],t)
    return detail+' · '+link_stamp(last['ts'])+f' {zone_mark()} · '+ago_text(lang,age),ok


def udp_dialog(request,path,head,state,peer,t):
    detail,_ = last_udp(request,state,peer,t,lang_of(request))
    body = f'''<form id="link-udp" method="post" action="{h(path)}/udp" data-again="{h(t('probe_again'))}"
        data-stop="{h(t('mon_stop'))}" data-fail="{h(t('mon_error'))}">{csrf(request)}
        <b>{h(head)} · {h(state['interface'])} · UDP {int(state['port'])}</b>
        <div class="link-stack" id="link-result" role="status">{h(detail)}<small>{h(t('mon_wait'))}</small></div></form>'''
    buttons = f'<button class="btn btn-primary" type="submit" form="link-udp">{h(t("mon_start"))}</button>'
    return diagnostic_dialog(t('mon_udp'),'radio',body,buttons,t)


def udp_results(result,name,t):
    if result['status']=='busy':
        return h(t('mon_busy'))
    if result['status']=='waiting':
        return ''
    def table(rows):
        if not rows:
            return f'<small>{h(t("mon_empty"))}</small>'
        header = ''.join(f'<span>{h(t("mon_"+key))}</span>' for key in ('source','endpoint','in','out'))
        items = []
        for i,(who,addr,rx,tx) in enumerate(rows,1):
            title = who or t('mon_source')+' '+str(i)
            items.append(f'<div class="link-packet"><b>{h(title)}</b><span class="mono">{h(addr or "—")}</span>'
                         f'<b>{rx if rx is not None else "—"}</b><b>{tx if tx is not None else "—"}</b></div>')
        return f'<div><div class="link-packet link-head">{header}</div>{"".join(items)}</div>'
    status = h(t('mon_'+result['status']))
    elapsed = int(result['elapsed'])
    stamp = link_stamp(result['latest'])+(' '+zone_mark()) if result['latest'] else t('never')
    hint = t('mon_fresh' if result['fresh'] else 'mon_nohs')
    detail = ''
    if result['status']=='done':
        counts = next((row[2:] for row in result['known'] if row[0]==name),[None,None])
        verdict,_ = udp_verdict(counts,t)
        detail = f'<div class="cp-notice">{h(verdict)} · {link_stamp(time.time())} {zone_mark()}</div>'
    return f'''{detail}<div class="link-row"><b>{status}</b><span>{elapsed} / 30 {h(t('mon_sec'))}</span></div>
        <progress value="{elapsed}" max="30"></progress><b>{h(t('mon_known'))}</b>{table(result['known'])}
        <div class="q-tip">{icon("check" if result['fresh'] else "info",17)}<div>
        <b>{h(name)} · {h(hint)}</b><small>{h(t('mon_last'))} · {h(stamp)}</small></div></div>
        <b>{h(t('mon_unknown_sources'))}</b>{table(result['unknown'])}<small>{h(t('mon_note'))}</small>'''


@app.post('/servers/{interface}/clients/{name}/diagnostics/udp')
def udp_request(request: Request,interface: str,name: str,csrf: str=Form(...),token: str=Form(...),phase: str=Form(...)):
    require_admin(request)
    require_csrf(request,csrf)
    if phase not in ('start','progress','stop') or not re.fullmatch('[a-f0-9]{32}',token):
        raise HTTPException(400)
    try:
        result = control(request,'probe',dict(name=name,phase=phase,token=token))
    except RuntimeError:
        raise HTTPException(503) from None
    if phase=='start':
        audit_event('packet_probe',f'{interface}/{name}')
        if result['status']=='done' and result.get('peer_id'):
            # No endpoints, source addresses or other peers in the signed session.
            counts = next((row[2:] for row in result['known'] if row[0]==name),[None,None])
            request.session['cp_udp'] = dict(interface=interface,name=name,peer_id=result['peer_id'],
                                             port=result['port'],counts=counts,ts=int(time.time()))
    t = lambda key:tr(lang_of(request),key)
    return JSONResponse(dict(html=udp_results(result,name,t),status=result['status']),headers={'Cache-Control':'no-store'})


def monitor_status(c,now):
    cfg = c.get('monitor')
    if not cfg or not c['enabled']:
        return ''
    state = c.get('monitor_state') or {}
    if now-state.get('at',0)>cfg['interval']*2+30:
        return 'unknown'
    targets = [c['ip']]+[item['ip'] for item in mb_hosts(cfg)]
    statuses = {state.get(ip,{}).get('status','unknown') for ip in targets}
    return next((k for k in ('down','poor','unknown','ok') if k in statuses),'unknown')


def monitor_filters(t):
    return {'mon_all':t('nav_monitoring'), **{'mon_'+k:t('mon_'+k) for k in ('ok','poor','down','unknown')}}


def monitor_summary(request,clients,now,t,lang):
    if not is_admin(request):
        return ''
    base = clients_url(request)
    statuses = [monitor_status(c,now) for c in clients]
    monitored = sum(bool(k) for k in statuses)
    vpn = [c['monitor_state'][c['ip']] for c,status in zip(clients,statuses)
           if status and c.get('monitor_state',{}).get(c['ip'],{}).get('status') in ('ok','poor','down')
           and now-c['monitor_state'].get('at',0)<=c['monitor']['interval']*2+30]
    def average(key,unit):
        values = [p[key] for p in vpn if p.get(key) is not None]
        if not values:
            return '—'
        value = sum(values)/len(values)
        return (str(int(value)) if value.is_integer() else quality_number(value,lang))+' '+unit
    counts = [t('mon_of').format(n=monitored,total=len(clients))]+[statuses.count(k) for k in ('ok','poor','down')]
    stats = ''.join(f'<a href="{base}?flag={key}"><span>{h(label)} {icon("chevron-right",13)}</span>'
                    f'<b class="link-{key[4:]}">{h(str(n))}</b></a>'
                    for (key,label),n in zip(monitor_filters(t).items(),counts))
    return f'''<section class="card mon-summary"><div class="link-row">
        <h2>{icon("users",18)}{h(t("mon_summary"))}</h2><a class="quiet-link" href="{base}">{h(t("all_clients"))} {icon("chevron-right",15)}</a></div>
        <div class="mon-totals">{stats}
        <div><span>{h(t('mon_average'))}</span><b>{h(average('avg',t('quality_ms')))}</b></div>
        <div><span>{h(t('mon_mean_loss'))}</span><b>{h(average('loss','%'))}</b></div></div>
        <small>{h(t('mon_caption'))} {link_stamp(now,'ts')} {zone_mark()}</small></section>'''


def monitor_options(request,t):
    if not is_admin(request):
        return ''
    return ''.join(f'<option value="{k}">{h(t("mon_column"))} · {h(label)}</option>'
                   for k,label in monitor_filters(t).items())


def monitor_batch_dialog(request,iface,t):
    if not is_admin(request):
        return ''
    def choice(key,label,values):
        opts = ''.join(f'<option value="{v}">{h(text)}</option>' for v,text in values)
        return (f'<label class="field"><span>{h(t(label))}</span><select name="{key}">'
                f'<option value="">{h(t("prof_no_changes"))}</option>{opts}</select></label>')
    toggle = [('1',t('bulk_enable')),('0',t('bulk_disable'))]
    intervals = [(v,f'{v//60} {t("mon_min")}') for v in (60,300,900)]
    return f'''<dialog class="awg-modal q-modal" id="mon-batch" aria-labelledby="mon-title">
        <div class="modal-header"><h2 id="mon-title">{icon('activity',18)}{h(t('mon_batch'))}</h2>
        <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x')}</button></div>
        <div class="modal-body"><form id="mon-settings" class="link-stack" action="/servers/{h(iface)}/monitor/batch" method="post"
        data-wait="{h(t('mon_running'))}" data-fail="{h(t('mon_error'))}" data-empty="{h(t('mon_choose'))}"
        data-limit="{h(t('mon_limit_batch'))}">{csrf(request)}
        <b>{h(iface)} · {h(t('selected_count'))} <span id="mon-count"></span></b><div id="mon-peers" class="link-row"></div>
        <div class="link-fields">{choice('enabled','nav_monitoring',toggle)}{choice('interval','mon_interval',intervals)}
        <label class="field"><span>{h(t('mon_rtt'))}</span><input type="number" name="rtt" min="1" max="10000" placeholder="{h(t('prof_no_changes'))}"></label>
        <label class="field"><span>{h(t('mon_loss'))}</span><input type="number" name="loss" min="1" max="100" placeholder="{h(t('prof_no_changes'))}"></label></div>
        {choice('notify','mon_tg_label',toggle)}
        <div class="q-tip">{icon('info',17)}<div>{h(t('mon_keep'))}</div></div>
        <div id="mon-output" role="status" hidden></div></form></div>
        <div class="modal-footer"><button type="button" id="mon-test" class="btn btn-secondary">{icon('play',16)}{h(t('update_check'))}</button>
        <button type="button" class="btn btn-secondary modal-close">{h(t('cancel_action'))}</button>
        <button type="submit" form="mon-settings" class="btn btn-primary">{icon('check',16)}{h(t('mon_apply'))} (<span id="mon-apply-count"></span>)</button></div></dialog>'''


def monitor_result_html(result,t,lang,group):
    if result['status']!='ok':
        return h(t('mon_busy' if result['status']=='busy' else 'mon_error'))
    rows = []
    for name,samples in result['results'].items():
        labels = []
        good = True
        for label,sample in samples.items():
            value = t('mon_unknown')
            if sample:
                value = quality_value('avg',sample['avg'],t,lang) if sample['avg'] is not None else t('mon_down')
                value += f' · {t("mon_losses").lower()} {sample["loss"]} %'
            if not sample or sample['avg'] is None:
                good = False
            labels.append(label+' · '+value)
        title = name if group else t('mon_done')
        glyph = 'check' if good else 'info'
        rows.append(f'<div class="q-tip">{icon(glyph,17)}<div><b>{h(title)}</b><small>{h(" / ".join(labels))}</small></div></div>')
    return ''.join(rows)


@app.post('/servers/{interface}/monitor/{action}')
def monitor_action(request: Request,interface: str,action: str,csrf: str=Form(...),selection: str=Form(...),
                   enabled: str=Form(''),interval: str=Form(''),rtt: str=Form(''),loss: str=Form(''),notify: str=Form('')):
    require_admin(request)
    require_csrf(request,csrf)
    lang = lang_of(request)
    t = lambda key:tr(lang,key)
    try:
        peers = json.loads(selection)
        if (not isinstance(peers,dict) or not 1<=len(peers)<=(256 if action=='batch' else 4)
                or any(not CLIENT_NAME_RE.fullmatch(n) or not isinstance(v,str) or not re.fullmatch('[a-f0-9]{32}',v)
                       for n,v in peers.items())):
            raise HTTPException(422)
        if action=='batch':
            changes = {k:int(v) for k,v in [('interval',interval),('rtt',rtt),('loss',loss)] if v}
            for k,v in [('enabled',enabled),('notify',notify)]:
                if v not in ('','0','1'):
                    raise HTTPException(422)
                if v:
                    changes[k] = v=='1'
            if not changes:
                raise HTTPException(422)
            control(request,'monitor-set',dict(selection=peers,changes=changes))
            audit_event('monitor_changed',f'{interface} / {len(peers)}')
            return JSONResponse(dict(ok=True))
        if action not in ('now','group'):
            raise HTTPException(404)
        result = control(request,'monitor-now',dict(selection=peers))
        return JSONResponse(dict(ok=result['status']=='ok',html=monitor_result_html(result,t,lang,action=='group')),
                            headers={'Cache-Control':'no-store'})
    except ValueError:
        raise HTTPException(422) from None
    except RuntimeError as exc:
        return JSONResponse(dict(error=controller_message(lang,str(exc))),status_code=409)
