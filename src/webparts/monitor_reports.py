# Monitoring reports use the same measured windows as the client chart.

def mb_guide(view):
    mt = view.mt
    rows = [(view.tone(st,mt(k)),h(mt(msg))) for st,k,msg in [
        ('ok','ok','ok_tip'),('poor','badlink','poor_tip'),('problem','problem','lan_tip'),
        ('down','nolink','down_tip'),('workstate','workstate','jobhint'),('unknown','unknown','stale_tip'),('off','off','offhint')]]
    return mb_card(mb_title(mt('allstates'),'info'),mb_table([mt('status'),mt('reason')],rows,''),mb_link('/monitor',mt('overview')))


def mb_batch(view):
    mt = view.mt
    return f"""<div data-mx-batch data-pending="{h(mt('waiting'))}" data-wait="{h(mt('checking'))}" data-done="{h(mt('finished'))}" hidden>
    <div class="mb-box mb-stack">{csrf(view.req)}
    <div class="cp-line"><b>{h(mt('selected'))} · <span data-mx-count></span></b>
    <button type="button" class="quiet-link" data-mx-clear>{h(mt('deselect'))}</button></div>
    {mb_options('scope','all',[('vpn',mt('onlyvpn')),('all',mt('alsolan'))])}
    <small>{h(mt('checkhint'))} {h(mt('batchnote'))}</small>
    <div class="cp-row"><button type="button" class="btn btn-primary" data-mx-start>{h(mt('runchecks'))}</button>
    <span role="status"></span></div><progress hidden></progress><div data-mx-results class="mb-stack"></div></div></div>"""


def mb_ratio(total,replies,lang='en'):
    if not total:
        return '—'
    ratio = ('>99.99' if replies<total and replies*100/total>=99.995 else f'{100*replies/total:.2f}')+' %'
    return ratio.replace('.',',') if lang=='ru' else ratio


def mb_options(key,current,choices):
    return mb_div('mx-options',*(f'<label><input type="radio" name="{key}" value="{h(str(v))}" '
                  f'{"checked" if str(v)==str(current) else ""}><span>{h(txt)}</span></label>' for v,txt in choices))


def mb_report(view,peers,servers,data):
    mt,q = view.mt,view.q
    groups = sorted({p['group'] for p in peers if p['group']})
    show = q.get('measure','both')
    cols = ['inside','outside','interrupt','downtime','plannedtime','ping','gaps','p95','measured']
    fields = [k for k in cols if k in q] if 'columns' in q else cols[:6]
    if show in ('inside','outside'):
        fields = [show]+[k for k in fields if k not in ('inside','outside')]
    ip = bool(q.get('includeip'))
    kind = q.get('kind','summarycsv')
    labels = [mt('name'),mt('server')]+(['VPN'] if ip else [])
    metrics = [mt(k) if k!='p95' else 'P95' for k in fields]
    csv_head = labels+(metrics if kind=='summarycsv' else [mt('start')+(' '+zone_mark()),mt('end')+(' '+zone_mark()),mt('duration'),mt('reason')])
    rows,records = [],[]
    first = next(iter(data.values()))
    period = link_stamp(first['start'],'dt')+' – '+link_stamp(first['end'],'dt')+(' '+zone_mark())
    # A file is sorted and read by programs: there the dates stay in numbers.
    form = '%Y-%m-%d %H:%M:%S' if q.get('mode')=='export' else 'dt'
    total = down = planned = 0
    partial = False
    detail = ''
    for p in peers:
        if (not p['enabled'] and not q.get('showoff') or q.get('group') and p['group']!=q['group']
                or q.get('name') and p['name']!=q['name']):
            continue
        m = p['metrics']
        if q.get('onlybreaks') and not m['total']:
            continue
        n,ok,avg = m['summary'][:3]
        partial |= not n or bool(m['gaps']) or m['first']-first['start']>p['cfg'].get('interval',60)*2 or first['end']-m['last']>p['cfg'].get('interval',60)*2
        total += m['total']
        down += m['downtime']
        planned_s = sum(w['seconds'] for w in m['planned'])
        planned += planned_s
        covered = link_stamp(m['first'],form)+' – '+link_stamp(m['last'],form) if n else '—'
        values = dict(inside=mb_ratio(n,ok,view.lang),outside=mb_ratio(*m['outside'],view.lang),interrupt=str(m['total']),
                      downtime=view.duration(m['downtime']),plannedtime=view.duration(planned_s),ping=view.metric(avg),
                      gaps=str(m['gaps']),p95=view.metric(m['p95']),measured=covered)
        selected = [values[k] if n else '—' for k in fields]
        base = [p['name'],p['iface']]+([p['ip']] if ip else [])
        url = view.url(server=p['iface'],name=p['name'],mode='detail')
        rows.append([h(v) for v in base+selected]+[mb_link(url,mt('details'))])
        outages = [[link_stamp(a,form),link_stamp(b,form),view.duration((b or last)-a),mt('cutshort' if b in m['cutshort'] else 'restored' if b else 'unknownend')]
                   for a,b,last in m['outages']]
        works = [[link_stamp(w['start'],form),link_stamp(w['finish'],form),view.duration(w['seconds']),w['reason']] for w in m['planned']]
        records.extend([base+selected] if kind=='summarycsv' else [base+r for r in (works if kind=='work' else outages)])
        if q.get('mode')=='detail':
            head = [mt('since')+(' '+zone_mark()),mt('until')+(' '+zone_mark()),mt('downtime'),mt('reason')]
            detail = mb_card(mb_title(p['name']+' · '+p['iface'],'activity',mb_link(view.url(mode='',name=''),mt('back'))),
                h(period),mb_stats(*[(mt(k),values[k]) for k in ('inside','outside','interrupt','downtime')]),
                mb_div('mb-box',h(mt('measured')+' · '+covered),h(mt('answers')+f' · {ok} / {n}'),
                       h(mt('outside')+f" · {m['outside'][1]} / {m['outside'][0]}"),
                       h(mt('during')+f" · {ok-m['outside'][1]} / {n-m['outside'][0]}"),h(mt('formula'))),
                f'<b>{h(mt("interrupt"))}</b>',mb_table(head,outages,mt('noresults')),f'<b>{h(mt("work"))}</b>',
                mb_table(head[:2]+[mt('plannedtime'),mt('reason')],[[h(v) for v in w] for w in works],mt('noresults')),
                mb_div('mb-foot',mb_link(view.url(mode='export'),mt('export'),'btn btn-secondary','download'),
                mb_link(p['path']+'/diagnostics?view=monitor&period='+view.period,mt('history'))))
    if detail:
        return detail
    if q.get('mode')=='export':
        delim = ',' if q.get('sep')=='comma' else ';'
        header = 'columns_csv' not in q or 'header' in q
        bom = q.get('encoding')!='utf8'
        def encode(limit=None):
            buf = io.StringIO()
            writer = csv.writer(buf,delimiter=delim)
            if header:
                writer.writerow(csv_head)
            for record in records[:limit]:
                writer.writerow(["'"+s if s.lstrip().startswith(('=','+','-','@')) else s for s in record])
            return buf.getvalue()
        if 'download' in q:
            filename = 'awg31-'+(view.ic or 'all')+'-'+str(first['start'])+'-'+str(first['end'])+'.csv'
            return Response(('\ufeff' if bom else '')+encode(),media_type='text/csv',
                            headers={'Content-Disposition':'attachment; filename="'+filename+'"','Cache-Control':'no-store'})
        keep = {k:v for k,v in q.items() if k in cols+['view','period','server','group','showoff','columns','onlybreaks',
                                                         'since','until','mode','measure','name']}
        opts = mb_options('kind',kind,[(k,mt(k)) for k in ('summarycsv','interrupt','work')])
        sep = mb_field('sep',mt('sep'),q.get('sep','semi'),[('semi',mt('semi')),('comma',mt('comma'))])
        enc = mb_field('encoding',mt('encoding'),q.get('encoding','bom'),[('bom','UTF-8 BOM'),('utf8','UTF-8')])
        return mb_card(mb_title(mt('export'),'download',mb_link(view.url(mode='',name=''),mt('back'))),h(period),
            '<form class="mb-stack" method="get" action="/monitor">'+mb_hidden(**keep,columns_csv=1)+opts+
            mb_div('mb-cols',sep,enc,mb_check('header',mt('header'),header),mb_check('includeip',mt('includeip'),ip))+
            mb_div('cp-row',mb_submit(mt('preview'),'search',False),'<button class="btn btn-primary" name="download" value="1">'+
                   icon('download',16)+h(mt('csv'))+'</button>')+'</form>',
            mb_div('mb-box',h(mt('example')),f'<pre class="mx-sample">{h(encode(3))}</pre>'))
    choices = [(k,tr(view.lang,'mon_'+k)) for k in ('24h','7d','30d')]
    dates = mb_div('mb-cols',*(mb_field(k,mt(k)+(' '+zone_mark()),q.get(k,''),kind='datetime-local') for k in ('since','until')))
    selector = mb_div('mb-cols',mb_field('server',mt('server'),view.ic,[('',mt('servers'))]+[(i,i) for i in servers]),
                      mb_field('group',mt('group'),q.get('group'),[('',mt('groups'))]+[(g,g) for g in groups]))
    filters = ('<form method="get" class="mb-stack" action="/monitor">'+mb_hidden(view='reports',columns=1)+selector+
               mb_options('period',view.period,choices)+
               f'<details class="mb-expand" {"open" if q.get("since") or q.get("until") else ""}><summary>{h(mt("range"))}</summary>{dates}</details>'+
               '<details class="mb-expand"><summary>'+h(mt('reportopts'))+'</summary>'+mb_div('mb-stack',
               mb_options('measure',show,[(k,mt(k)) for k in ('inside','outside','both')]),
               mb_div('mb-cols',*(mb_check(k,mt(k) if k!='p95' else 'P95',k in fields) for k in cols)),
               mb_check('showoff',mt('showoff'),q.get('showoff')),mb_check('onlybreaks',mt('onlybreaks'),q.get('onlybreaks')))+
               '</details>'+mb_div('cp-line',f'<small>{h(period)}</small>',mb_div('cp-row',mb_submit(mt('apply'),'check',False),
                        mb_link('/monitor?view=reports',mt('reset'))))+'</form>')
    return mb_card(mb_title(mt('availability')+(' · '+view.ic if view.ic else ''),'file',
                   mb_link(view.url(mode='export'),mt('export'),'btn btn-secondary','download')),filters,
                   mb_stats((mt('clients'),len(rows)),(mt('interrupt'),total),(mt('downtime'),view.duration(down)),
                            (mt('plannedtime'),view.duration(planned))),
                   mb_div('mb-box',h(mt('missing'))) if partial else '',
                   mb_table(labels+metrics+[mt('details')],rows,mt('noresults')),f'<small>{h(mt("formula"))}</small>')


def mb_service(view,data,servers):
    mt,q = view.mt,view.q
    nav = mb_div('mb-pills',*(mb_link('/monitor?view=service&server='+i,i or mt('servers'),
                 'selected' if i==view.ic else 'item') for i in ['']+servers))
    cards = []
    for iface,srv in data.items():
        health = srv['health']
        if not health:
            continue
        prefs,cycles = health['prefs'],health['cycles']
        status = ('noruns' if health['timer'] in ('inactive','failed') else 'nocycles' if not cycles else
                  'noruns' if health['stale'] else 'overload' if health['overload'] else 'running')
        title = mb_title(mt('health')+' · '+iface,'activity',view.tone(
                         {'running':'ok','noruns':'down','overload':'poor'}.get(status,'unknown'),mt(status)))
        if health.get('waiting'):
            w = health['waiting']
            title += mb_div('cp-notice',h(mt('waitspace' if w['space'] else 'waitturn').format(
                            need=f'{w["need"]/(1<<20):.0f}',free=f'{w["free"]/(1<<20):.0f}')))
        base = '/monitor?view=service&server='+iface
        mode = q.get('mode')
        if mode=='alerts':
            fields = mb_div('mb-cols',*(mb_field(k,mt(k+'lim'),prefs[k],kind='number',attrs=f'min="1" max="{v}" required')
                           for k,v in [('cycles',30),('queue',4096)]))
            fields += mb_field('stale',mt('stalelim'),prefs['stale'],[(n,str(n//60)+' '+mt('min')) for n in (180,300,600,900)])
            fields += mb_div('mb-cols',*(mb_check(k,mt(label),prefs[k]) for k,label in
                            [('queueon','queueon'),('staleon','staleon'),('show','banner'),('telegram','sendtg'),('recovery','recovery')]))
            cards.append(mb_card(title,mb_title(mt('warnings'),'bell'),view.form('health',fields+
                       mb_div('mb-foot',mb_submit(mt('save')),mb_link('/maintenance?tab=telegram&sub=notify','Telegram'),mb_link(base,mt('cancel'))),iface=iface)))
            continue
        if mode=='inspect':
            timer = {'active':'timeractive','inactive':'inactive','failed':'failtimer'}.get(health['timer'],'unknown')
            cards.append(mb_card(title,mb_stats((mt('timer'),mt(timer)),(mt('device'),mt('ok' if health['interface'] else 'off')),
                         (mt('sample'),link_stamp(health['sample'])),(mt('lastcycle'),link_stamp(cycles[0]['at'] if cycles else None))),
                         mb_stats((mt('process'),mt(health['process'])),(mt('datafile'),mt('dbready'))),
                         h(mt('checktimer')) if status!='running' else h(mt('cyclehint')),
                         mb_link('/maintenance?tab=logs&source=sampler',mt('timerlog')),
                         mb_div('mb-foot',mb_link(view.url(),mt('inspect'),'btn btn-primary','restart'),mb_link(base,mt('back')))))
            continue
        selected = next((v for v in cycles if str(v['at'])==q.get('at')),cycles[0] if cycles else None)
        parts = [title]
        if selected:
            x = selected
            parts.extend([h(mt('lastcycle' if not q.get('at') else 'elapsed')+' · '+link_stamp(x['at'])+(' '+zone_mark())),
                mb_stats((mt('elapsed'),str(x['elapsed'])+' '+mt('sec')),(mt('completed'),f'{x["done"]} / {x["total"]}'),
                         (mt('skipped'),x['skipped']),(mt('queued'),x['pending'])),
                f'<progress class="mx-progress" value="{x["done"]}" max="{max(1,x["total"])}"></progress>',
                h(mt('cyclehint'))])
            if x['issues']:
                parts.append(mb_table([mt('name'),mt('target'),mt('reason')],[[h(name),h(ip),h(mt(reason))]
                             for name,ip,reason in x['issues']],mt('noresults')))
                if x['pending']+x['skipped']>len(x['issues']):
                    parts.append(h(mt('issuecap')))
            parts.append('<details class="mb-expand"><summary>'+h(mt('cycles'))+f' · {zone_mark()}</summary>'+
                mb_table([mt('start'),mt('elapsed'),mt('completed'),mt('queued'),mt('skipped'),mt('details')],
                    [[link_stamp(v['at']),str(v['elapsed'])+' '+mt('sec'),str(v['done'])+' / '+str(v['total']),
                      str(v['pending']),str(v['skipped']),mb_link(base+'&at='+str(v['at']),mt('details'))] for v in cycles],
                    mt('noresults'))+'</details>')
        counts = {}
        for p in srv['clients']:
            if p['enabled'] and p['active']:
                key = (p['cfg']['interval'],p['cfg'].get('packets',10))
                counts[key] = counts.get(key,0)+1+len(p['hosts'])
        parts.append('<details class="mb-expand"><summary>'+h(mt('queued'))+'</summary>'+
            mb_table([mt('intervalcheck'),mt('target'),mt('packets'),mt('load')],
                     [[str(k//60)+' '+mt('min'),str(v),str(n),str(n*v)] for (k,n),v in sorted(counts.items())],
                     mt('noresults'))+f'<small>{h(mt("schedulehint"))}</small></details>')
        parts.append(mb_div('mb-foot',mb_link(base+'&mode=inspect',mt('inspect'),'btn btn-primary','activity'),
                     mb_link(base,mt('refresh'),'btn btn-secondary','restart'),mb_link(base+'&mode=alerts',mt('warnings'))))
        cards.append(mb_card(*parts))
    return nav+''.join(cards)


def mb_spark(p,now):
    points = p.get('spark',[])
    levels = [v for _,v in points if v is not None]
    if not levels:
        return '—'
    low,high = min(levels),max(levels)
    previous = None
    plot = []
    for at,v in reversed(points):
        if v is None:
            previous = None
            continue
        x = round(3+94*(at-now+3600)/3600,1)
        y = round(20-16*(v-low)/max(1,high-low),1)
        if previous and at-previous[0]<=1.6*p['cfg']['interval']:
            plot.append(f'<path d="M{previous[1]} {previous[2]}L{x} {y}" stroke="currentColor" stroke-width="1.6"/>')
        plot.append(f'<circle cx="{x}" cy="{y}" r="1.35" fill="currentColor"><title>{link_stamp(at)} {zone_mark()} · {v:g} ms</title></circle>')
        previous = (at,x,y)
    return '<svg class="mx-spark" viewBox="0 0 100 24">'+''.join(plot)+'</svg>'
