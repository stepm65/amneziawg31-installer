# Cross-server monitoring. All measurements and writes go through the scoped controller.


MB_SECONDS = {'1h':3600,'24h':86400,'7d':604800,'30d':2592000}
MB_PERIODS = tuple(MB_SECONDS)
MB_RULES = ('rtt','jitter','loss','fail','restore','repeat','packets','interval')
MB_DEFAULT = dict(packets=20,interval=60,rtt=200,jitter=30,loss=5,fail=3,restore=2,repeat=1800)
MB_LEGACY = dict(packets=10,interval=60,rtt=150,jitter=0,loss=10,fail=3,restore=1,repeat=0)
MB_COLUMNS = ('status','spark','ping','loss','reply','due','server','vpn','lan','up','jitter','latest')


def mb_hosts(cfg):
    return cfg.get('hosts',[dict(ip=cfg['host'],label='LAN',notify=cfg.get('notify'))] if cfg.get('host') else [])


def mb_link(url,title,style='quiet-link',glyph=''):
    arrow = icon('chevron-right',14) if style=='quiet-link' else ''
    return f'<a class="{style}" href="{h(url)}">{icon(glyph,16) if glyph else ""}{h(title)}{arrow}</a>'


def mb_submit(title,glyph='check',primary=True):
    return f'<button type="submit" class="btn btn-{"primary" if primary else "secondary"}">{icon(glyph,16)}{h(title)}</button>'


def mb_hidden(**values):
    return ''.join(f'<input type="hidden" name="{key}" value="{h(str(v))}">' for key,v in values.items())


def mb_check(key,title,on=False):
    return (f'<label class="check-field"><input type="checkbox" name="{key}" value="1"{" checked" if on else ""}>'
            f'<span>{h(title)}</span></label>')


def mb_field(key,title,value='',choices=None,kind='text',attrs=''):
    if choices is not None:
        opts = ''.join(f'<option value="{h(str(v))}"{" selected" if str(v)==str(value) else ""}>{h(str(s))}</option>'
                       for v,s in choices)
        control = f'<select name="{key}" {attrs}>{opts}</select>'
    else:
        control = f'<input name="{key}" type="{kind}" value="{h(str(value))}" {attrs}>'
    return f'<label class="field"><span>{h(title)}</span>{control}</label>'


def mb_title(title,glyph='activity',right=''):
    return f'<div class="cp-line"><h2>{icon(glyph,19)}{h(title)}</h2>{right}</div>'


def mb_div(css,*items):
    if css=='mb-box' and len(items)>1:                    # plain texts one under another, not glued together
        items = [x if not x or x.startswith('<') else f'<span>{x}</span>' for x in items]
    return f'<div class="{css}">'+''.join(items)+'</div>'


def mb_card(*items):
    return '<section class="card mb-card">'+''.join(items)+'</section>'


def mb_stats(*items):
    return mb_div('mb-stats',*(f'<div><small>{h(label)}</small><strong>{h(str(val))}</strong></div>' for label,val in items))


def mb_table(labels,rows,empty):
    if not rows:
        return mb_div('mb-box',h(empty))
    head = ''.join(f'<th>{h(v)}</th>' for v in labels)
    body = ''.join('<tr>'+''.join(f'<td data-label="{h(k)}">{v}</td>' for k,v in zip(labels,row))+'</tr>' for row in rows)
    return mb_div('mb-table',f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>')


def mb_alarm(sample,now,interval):
    return sample.get('status','unknown') if now-sample.get('at',0)<=interval*2+30 else 'unknown'


def mb_clock(value):
    return page_time(value).strftime('%Y-%m-%dT%H:%M') if value else ''


def mb_time(raw):
    value = datetime.strptime(raw,'%Y-%m-%dT%H:%M').replace(tzinfo=_PAGE_ZONE.get())
    return int(value.timestamp())


def mb_rules(form):
    return {k:int(form.get(k,MB_LEGACY[k])) if k in ('packets','interval') else int(form[k]) for k in MB_RULES}


def mb_csv(header,records):
    stream = io.StringIO()
    writer = csv.writer(stream,delimiter=';')
    writer.writerow(header)
    for record in records:
        writer.writerow([("'"+v if v.lstrip().startswith(('=','+','-','@')) else v) for v in map(str,record)])
    return Response('\ufeff'+stream.getvalue(),media_type='text/csv',
                    headers={'Content-Disposition':'attachment; filename="awg31-monitor.csv"','Cache-Control':'no-store'})


def mb_telegram_extra(opts,t):
    mt = lambda k:t('mb_'+k)
    settings = opts.get('grouping',{})
    groups = mb_check('mx_enabled',mt('combine'),settings.get('enabled'))
    groups += mb_div('mb-cols',mb_field('mx_count',mt('minimum'),settings.get('count',3),kind='number',attrs='min="2" max="100"'),
                 mb_field('mx_window',mt('window'),settings.get('window',60),[(n,str(n)+' '+mt('sec')) for n in (30,60,120,300)]))
    groups += mb_div('mb-cols',*(mb_check('mx_'+k,mt(msg),settings.get(k,k in ('down','full'))) for k,msg in
                     [('down','nolink'),('poor','badlink'),('full','fullback'),('partial','partialback')]))
    extra = opts.get('insight',{})
    groups += mb_check('mx_mass',mt('tgmass'),extra.get('mass',True))+mb_check('mx_worse',mt('tgworse'),extra.get('worse',False))
    pause = opts.get('mute',{})
    active = pause.get('until',0)>time.time()
    status = ''
    if active:
        status = mb_div('mb-box',h(mt('muted')+' · '+(pause.get('iface') or mt('servers'))+' · '+pause.get('name','')),
                        h(mt('until')+' · '+link_stamp(pause['until'])+(' '+zone_mark())),
                        '<button class="btn btn-secondary" name="mx_resume" value="1">'+h(mt('resumealerts'))+'</button>')
    fields = mb_check('mx_mute',mt('mute'),active)
    fields += mb_options('mx_scope',pause.get('scope','all'),[(k,mt(label)) for k,label in
                         [('all','servers'),('server','server'),('group','group'),('client','tgclient')]])
    fields += mb_div('mb-cols',mb_field('mx_iface',mt('server'),pause.get('iface') or 'awg0',attrs='maxlength="5"'),
                     mb_field('mx_name',mt('groupname'),pause.get('name',''),attrs='maxlength="64"'))
    fields += mb_div('mb-cols',mb_field('mx_duration',mt('mutetime'),0 if active else 1800,
                     [(n,str(n//60)+' '+mt('min')) for n in (1800,3600,10800)]+[(0,mt('customend'))]),
                     mb_field('mx_until',mt('until')+(' '+zone_mark()),mb_clock(pause['until']) if active else '',kind='datetime-local'))
    return (f'<details class="mb-expand"><summary>{h(mt("grouping"))}</summary>'+
            mb_div('mb-stack',groups,f'<small>{h(mt("groupnote"))}</small>')+'</details>'+
            f'<details class="mb-expand"><summary>{h(mt("reminders"))}</summary>'+
            mb_div('mb-stack',status,fields,f'<small>{h(mt("mutehint"))}</small>')+'</details>')


def mb_telegram_parse(form):
    try:
        g = {k:'mx_'+k in form for k in ('enabled','down','poor','full','partial')}
        g.update(count=int(form['mx_count']),window=int(form['mx_window']))
        pause = {}
        if 'mx_mute' in form and 'mx_resume' not in form:
            duration = int(form['mx_duration'])
            if duration not in (0,1800,3600,10800):
                raise ValueError()
            until = int(time.time())+duration if duration else mb_time(form['mx_until'])
            scope = form['mx_scope']
            pause = dict(scope=scope,until=until,iface=form['mx_iface'].strip() if scope!='all' else '',
                         name=form['mx_name'].strip() if scope in ('client','group') else '')
        return dict(grouping=g,mute=pause,insight={k:'mx_'+k in form for k in ('mass','worse')})
    except (ValueError,TypeError,KeyError,OverflowError):
        raise HTTPException(400) from None


def monitor_telegram(bot,t):
    opts = bot.get('monitor_options') or {}
    fields = ''.join(mb_check('mb_'+k,t('mb_'+key),opts.get(k,k in ('hs','others','recovery')))
                     for k,key in [('addr','tgaddr'),('lan','tglan'),('hs','hs'),('others','tgothers'),
                                   ('recovery','tgrecovery'),('link','tglink')])
    url = mb_field('mb_url',t('mb_tgurl'),opts.get('url',''),kind='url',attrs='maxlength="200" placeholder="https://vpn.example.org:8443"')
    examples = ''.join(mb_div('mb-box',f'<b>{who} · awg0</b>',h(t('mb_tgexample'+kind)))
                       for who,kind in [('NSK-RT-02','down'),('NSK-RT-02','back'),('NSK-RT-02','lan'),('KLN-RT-01','poor')])
    examples += mb_div('mb-box',h(t('mb_groupex')),'NSK-RT-01 · NSK-RT-02 · KLN-RT-01')
    return f"""<details class="mb-tg"><summary>{icon('bell',17)} {h(t('mb_tgdetails'))}</summary>
        <div class="mb-stack">{mb_hidden(monitor_preferences=1)}<div class="mb-cols">{fields}</div>{url}
        <small>{h(t('mb_tgexplain'))}</small>
        {mb_telegram_extra(opts,t)}
        <details><summary>{h(t('mb_tgexample'))}</summary><div class="mb-cols">{examples}</div></details>
        {mb_link('/monitor?view=policy',t('mb_rules'))}</div></details>"""


MB_PARENT = {'analysis':'incidents','worse':'incidents','mass':'incidents','exchange':'pairs','prefs':'overview','guide':'overview'}


class MonitorView:
    def __init__(self,request):
        self.req = request
        self.lang = lang_of(request)
        self.mt = lambda key:tr(self.lang,'mb_'+key)
        self.q = dict(request.query_params)
        self.now = int(time.time())
        self.period = self.q.get('period','24h')
        if self.period not in MB_PERIODS:
            raise HTTPException(400)
        self.ic = self.q.get('server','')
        self.prefs = request.session.get('mb_view',{})
        self.view = self.q.get('view','overview')

    def title(self):
        """The heading names the section, as on the pages of a server (1.19)."""
        key = dict(MB_PARENT,**dict.fromkeys(AN_VIEWS,'reports')).get(self.view,self.view)
        return nx_t(self.req)(key) if key in ('pairs','sites') else self.mt(key)

    def url(self,**changes):
        args = dict(self.q,**changes)
        return '/monitor?'+urlencode({k:v for k,v in args.items() if v!='' and v is not None})

    def tone(self,status,label=None):
        tone = {'down':'down','poor':'poor','ok':'ok','restored':'ok','active':'down','workstate':'work','problem':'lan','off':'off'}.get(status,'unknown')
        return f'<span class="mb-dot mb-{tone}">{h(label or self.mt(status))}</span>'

    def duration(self,s):
        s = int(max(0,s))
        return f'{s//3600:d}:{s//60%60:02d}:{s%60:02d}'

    def metric(self,val,unit='ms'):
        suffix = tr(self.lang,'quality_ms') if unit=='ms' else unit
        return '—' if val is None else f'{round(val,2):g} {suffix}'

    def lat(self,sample,cfg,kind='avg'):
        """A ping or losses in the colour of the client's own bounds."""
        return lat_mark(kind,sample,cfg,self.lang,self.metric(sample.get(kind),'ms' if kind=='avg' else '%'))

    def form(self,action,fields,**params):
        return ('<form class="mb-stack" method="post" action="/monitor">'+csrf(self.req)
                +mb_hidden(action=action,**params)+fields+'</form>')

    def rule_value(self,key,value):
        if key=='interval':
            return str(value//60)+' '+self.mt('min')
        if key=='repeat':
            return str(value//60)+' '+self.mt('min') if value else self.mt('never')
        if key in ('rtt','jitter'):
            return self.metric(value) if value else tr(self.lang,'mon_off')
        return self.metric(value,'%') if key=='loss' else str(value)

    def rules(self,rules,interval=True):
        mt = self.mt
        fields = ''.join(mb_field(k,mt(label),rules[k],kind='number',
                         attrs=f'min="{0 if k=="jitter" else 1}" max="{limit}" required')
                         for k,label,limit in [('rtt','delaylim',10000),('jitter','jitterlim',10000),('loss','losslim',100)])
        fields += mb_field('repeat',mt('repeat'),rules['repeat'],[(0,mt('never'))]+[
            (n,str(n//60)+' '+mt('min')) for n in (900,1800,3600,10800,86400)])
        fields += ''.join(mb_field(k,mt(k),rules[k],kind='number',attrs='min="1" max="30" required') for k in ('fail','restore'))
        cadence = mb_field('interval',mt('intervalcheck'),rules.get('interval',60),
                           [(i,str(i//60)+' '+mt('min')) for i in (60,300,900)]) if interval else ''
        packets = mb_div('mb-stack',h(mt('packets')),mb_options('packets',rules.get('packets',10),[(i,str(i)) for i in (10,20,50)]))
        hint = f'<small data-mx-step="{h(mt("step"))}" data-threshold="{h(mt("precision"))}"></small>'
        return mb_div('mx-rules mb-stack',mb_div('mb-cols',cadence,packets,fields),hint,f'<small>{h(mt("sequence"))}</small>',f'<small>{h(tr(self.lang,"lat_note"))}</small>')

    def post_client(self,action,fields,peer,folder,**params):
        path = scoped_client(self.req,peer['name'])+'/monitor'
        return (f'<form class="mb-stack" method="post" action="{h(path)}">'+csrf(self.req)
                +mb_hidden(action=action,revision=peer.get('monitor_revision',''),folder=folder,**params)+fields+'</form>')

    def ip_field(self,peer,value,optional=False):
        attrs = (f'id="cp-monitor-host" data-lans="{h(peer.get("routed_subnets") or "")}" '
                 f'data-outside="{h(tr(self.lang,"quality_outside"))}" aria-describedby="cp-host-error" '
                 'inputmode="decimal" maxlength="15"'+('' if optional else ' required'))
        return (mb_field('host',tr(self.lang,'mon_host') if optional else 'IPv4',value,attrs=attrs)+
                '<small id="cp-host-error" role="alert" hidden></small>')

    def client(self,p):
        mt = self.mt
        cfg = p.get('monitor') or p.get('monitor_saved') or {}
        policy = p.get('monitor_policy',MB_DEFAULT)
        inherit = cfg.get('inherit',not cfg)
        rules = dict(policy if inherit else MB_LEGACY)
        if not inherit:
            rules.update({k:cfg[k] for k in MB_RULES if k in cfg})
        hosts = mb_hosts(cfg)
        state = p.get('monitor_state',{})
        interval = cfg.get('interval',policy.get('interval',60))
        iface = selected_server(self.req)
        path = scoped_client(self.req,p['name'])
        base = path+'?tab=settings&folder='
        tab = self.q.get('folder','checks')
        extra = ''
        save = mb_submit(mt('save'))
        cancel = mb_link(base+tab,mt('cancel'),'btn btn-secondary')
        if tab=='work':
            form = self.quick_work(iface,p)
        elif tab=='policy':
            status = mb_stats(*[(mt('intervalcheck' if k=='interval' else k),self.rule_value(k,policy.get(k,MB_DEFAULT[k]))) for k in MB_RULES])
            fields = (mb_check('inherit',mt('inherit')+' · '+iface,inherit)
                      +mb_div('mb-box mb-inherited',h(mt('effective'))+' · '+h(iface),status,
                              mb_link('/monitor?view=policy&server='+iface,mt('policy')))
                      +'<fieldset class="mb-stack mb-own">'+self.rules(rules)+'</fieldset>'
                      +f'<small>{h(mt("newrule"))}</small>'+mb_div('mb-foot',save,cancel))
            form = self.post_client('limits',fields,p,tab)
        elif tab=='hosts':
            mode = self.q.get('mode')
            address = self.q.get('ip','')
            host = next((v for v in hosts if v['ip']==address),{})
            if mode in ('edit','remove') and not host:
                raise HTTPException(404)
            top = mb_div('cp-line',f'<b>{h(mt("hosts"))} · {len(hosts)}</b>',
                         mb_link(base+tab+'&mode=add',mt('add'),'btn btn-primary','plus') if len(hosts)<8 else '')
            networks = f'<small>{h(mt("networks"))} · {h(p.get("routed_subnets") or "—")}</small>'
            if mode=='remove':
                form = self.post_client('remove',mb_title(mt('remove'),'trash')+h(host['label']+' · '+address)
                        +mb_div('mb-box',h(mt('removehint')))+mb_div('mb-foot',cancel,mb_submit(mt('confirm'),'trash',False)),p,tab,old=address)
            elif mode in ('add','edit'):
                fields = mb_title(mt('new') if not host else mt('edit'),'network',mb_link(base+tab,mt('hosts')))
                fields += mb_div('mb-cols',mb_field('label',mt('label'),host.get('label',''),attrs='maxlength="48" required'),
                                 mb_div('mb-stack',self.ip_field(p,address)))
                fields += networks+mb_check('notify',mt('notify'),host.get('notify',False))
                fields += f'<small>{h(mt("tipaddr"))}</small>'
                fields += mb_div('mb-foot',save,cancel,f'<button type="button" class="btn btn-secondary" data-mb-test data-wait="{h(tr(self.lang,"mon_running"))}" data-fail="{h(mt("error"))}">{h(mt("checkaddr"))}</button>')
                fields += '<div role="status" data-mb-reply hidden></div>'
                if host:
                    fields += mb_link(base+tab+'&mode=remove&ip='+address,mt('remove'))
                form = self.post_client('device',fields,p,tab,old=host.get('ip',''))
            else:
                rows = []
                for item in hosts:
                    addr = item['ip']
                    sample = state.get(addr,{})
                    st = ('off' if not p.get('enabled',True) else 'paused' if not p.get('monitor') else mb_alarm(sample,self.now,interval))
                    if st not in ('ok','down','poor'):
                        sample = {}
                    url = path+'/diagnostics?view=monitor&target='+addr
                    rows.append([mb_link(url,item['label'])+f'<small>{h(addr)}</small>',self.tone(st),
                                 self.lat(sample,cfg),self.lat(sample,cfg,'loss'),
                                 h(mt('yes' if item['notify'] else 'no')),mb_link(base+tab+'&mode=edit&ip='+addr,mt('edit'))])
                form = top+networks+mb_table([mt('host'),mt('status'),'Ping',mt('loss'),'Telegram',mt('settings')],rows,mt('noresults'))
                form += f'<small>{h(mt("lanhint"))}</small>'
                form += mb_div('mb-foot',h(mt('intervalcheck'))+' · '+str(interval//60)+' '+h(mt('min')),
                               mb_link(path+'/diagnostics?view=monitor',mt('history')))
            if not p.get('monitor'):
                extra = mb_div('mb-box',h(mt('hosthint')),mb_link(base+'checks',mt('checks')))
        else:
            fields = mb_check('enabled',tr(self.lang,'mon_check').format(name=p['name'],ip=p['ip']),bool(p.get('monitor')))
            fields += mb_div('mb-cols',mb_field('interval',mt('intervalcheck'),interval,[(i,str(i//60)+' '+mt('min')) for i in (60,300,900)]),
                             mb_div('mb-stack',h(mt('policy')),mb_link(base+'policy',iface if inherit else mt('own'))))
            fields += mb_check('notify',mt('notifyvpn'),cfg.get('notify',False))
            # The original quick setup stays available until the first device is configured.
            if not hosts:
                fields += self.ip_field(p,'',True)
            if not cfg and 'monitor_policy' not in p:
                fields += self.rules(MB_LEGACY,False)
            fields += mb_div('mb-box',mb_div('cp-line',mb_link(base+'hosts',mt('hosts')+' · '+str(len(hosts))),
                             mb_link(path+'/diagnostics?view=monitor',mt('history'))),f'<small>{h(p.get("routed_subnets") or "—")}</small>')
            form = self.post_client('checks',fields+mb_div('mb-foot',save,cancel),p,'checks')
        # 1.26: four rows, each with what is set now; the open one has its form under it.
        labels = [v['label'] for v in hosts]
        brief = {'checks':mt('ms_every').format(n=interval//60) if p.get('monitor') else tr(self.lang,'row_off'),
                 'hosts':', '.join(labels[:3])+(f' +{len(labels)-3}' if len(labels)>3 else '') if labels else tr(self.lang,'row_none'),
                 'policy':mt('ms_inherit').format(server=iface) if inherit else mt('ms_own').format(rtt=rules['rtt'],loss=rules['loss']),
                 'work':mt('ms_work')}
        rows = ''
        for key in ('checks','hosts','policy','work'):
            on = key==tab
            rows += (f'<a class="set-row maint-part{" is-open" if on else ""}" href="{h(base+key)}" aria-current="{"page" if on else "false"}">'
                     f'<span>{h(mt("ms_jobs" if key=="work" else key))}</span><b>{h(brief[key])}</b><i>{h(tr(self.lang,"row_opened" if on else "row_open"))}</i></a>')
            if on: rows += f'<div class="maint-panel set-body mb-stack">{extra}{form}</div>'
        return f'<div class="set-rows maint-rows" id="link-settings"><h2 class="sr-only">{h(tr(self.lang,"mon_settings"))}</h2>{rows}</div>'

    def quick_work(self,iface,p):
        mt = self.mt
        body = (h(p['name']+' · '+iface)+self.duration_fields()+mb_field('reason',mt('reason'),attrs='maxlength="140" required')
                +mb_div('mb-box',h(mt('jobhint')))+mb_div('mb-foot',mb_submit(mt('startnow'),'pause'),
                        mb_link('/monitor?view=work&server='+iface,mt('jobs'))))
        return self.post_client('work',body,p,'work')

    def duration_fields(self):
        mt = self.mt
        return (mb_field('duration',mt('duration'),'3600',[(900,'15 '+mt('min')),(3600,'1 '+mt('hour')),
                (10800,'3 '+mt('hour')),(0,mt('custom'))])+mb_div('mb-finish',mb_field('finish',mt('until')+f' · {zone_mark()}',
                mb_clock(self.now+3600),kind='datetime-local')))

    def preferences(self):
        mt = self.mt
        prefs = self.prefs
        labels = self.labels()
        boxes = mb_div('mb-cols',*(mb_check(k,labels[k],k in prefs.get('cols',MB_COLUMNS[:6])) for k in MB_COLUMNS))
        body = (mb_div('mb-cols',mb_field('auto',mt('interval'),prefs.get('auto',30),
                [(0,mt('manual')),(15,'15 '+mt('sec')),(30,'30 '+mt('sec')),(60,'1 '+mt('min')),(300,'5 '+mt('min'))]),
                self.period_field())+f'<b>{h(mt("cols"))}</b>'+boxes+mb_check('keep',mt('keep'),prefs.get('keep',True))
                +mb_check('showoff',mt('showoff'),prefs.get('showoff'))
                +mb_div('mb-foot',mb_submit(mt('apply')),mb_link('/monitor',mt('cancel')),
                        '<button class="quiet-link" name="reset" value="1">'+h(mt('resetview'))+'</button>'))
        return mb_card(mb_title(mt('view'),'settings'),self.form('prefs',body))

    def period_field(self):
        return mb_field('period',self.mt('period'),self.period,[(k,tr(self.lang,'mon_'+k)) for k in MB_PERIODS])

    def labels(self):
        return {k:k.upper() if k in ('vpn','lan') else self.mt(k) for k in MB_COLUMNS}

    def filters(self,peers,servers,log=False):
        mt,q = self.mt,self.q
        groups = sorted({p['group'] for p in peers if p['group']})
        fields = [mb_field('server',mt('server'),self.ic,[('',mt('servers'))]+[(i,i) for i in servers]),
                  mb_field('group',mt('group'),q.get('group'),[('',mt('groups'))]+[(g,g) for g in groups])]
        if log:
            names = sorted({p['name'] for p in peers})
            targets = sorted({p['ip'] for p in peers}|{v['ip'] for p in peers for v in p['hosts']})
            fields += [mb_field('name',mt('name'),q.get('name'),[('',mt('all'))]+[(g,g) for g in names]),
                       mb_field('target',mt('target'),q.get('target'),[('',mt('all')),('VPN','VPN'),('LAN','LAN')]+[(a,a) for a in targets]),
                       mb_field('type',mt('type'),q.get('type'),[(v,mt(v or 'all')) for v in ('','down','rtt','loss','jitter')]),
                       mb_field('status',mt('status'),q.get('status'),[(v,mt(v or 'all')) for v in ('','open','closed')]),
                       self.period_field()]
            for k in ('since','until'):
                fields.append(mb_field(k,mt(k)+f' · {zone_mark()}',q.get(k,''),kind='datetime-local'))
            fields.append(mb_check('planned',mt('planned'),q.get('planned')))
        else:
            fields.insert(0,mb_field('search',mt('search'),q.get('search',''),kind='search',attrs='maxlength="64"'))
            fields.append(mb_field('sort',mt('sort'),q.get('sort'),[(v,mt(v)) for v in ('first','name','ping','loss','up','jitter')]))
        controls = mb_div('mb-tools' if not log else 'mb-cols',*fields)
        buttons = mb_div('mb-foot',mb_submit(mt('apply'),'search',False),mb_link('/monitor?view='+self.view+'&reset=1',mt('reset')))
        controls += buttons if log else mb_div('cp-line',mb_div('cp-row',mb_check('bad',mt('badonly'),q.get('bad')),mb_check('showoff',mt('showoff'),q.get('showoff'))),mb_hidden(period=self.period),buttons)
        return '<form method="get" class="mb-stack" action="/monitor">'+mb_hidden(view=self.view)+controls+'</form>'

    def peer_status(self,p):
        status = {}
        p['scheduled'] = dict(p['state'])
        for ip,manual in p.get('manual',{}).items():
            if manual['at']>=p['state'].get(ip,{}).get('at',0):
                p['state'][ip] = manual
        for ip in [p['ip']]+[x['ip'] for x in p['hosts']]:
            status[ip] = ('off' if not p['enabled'] else 'paused' if not p['active'] else
                          'workstate' if p['until'] else mb_alarm(p['state'].get(ip,{}),self.now,p['cfg']['interval']))
        p['statuses'] = status
        p['worst'] = min(status.values(),key=['down','poor','unknown','ok','workstate','off','paused'].index)
        p['vpn'] = status[p['ip']]
        p['sample'] = p['state'].get(p['ip'],{}) if p['vpn'] in ('down','poor','ok') else {}
        p['up'] = p['replies']*100/p['total'] if p['total'] else None
        p['path'] = '/servers/'+p['iface']+'/clients/'+quote(p['name'],safe='')

    def overview(self,peers,servers):
        mt,q = self.mt,self.q
        all_peers = peers
        peers = [p for p in peers if (not self.ic or p['iface']==self.ic) and (not q.get('group') or p['group']==q['group'])]
        watched = [p for p in peers if p['active'] and p['enabled']]
        summary = mb_stats((mt('watched'),len(watched)),(mt('attention'),sum(p['worst'] in ('poor','down') for p in watched)),
                           (mt('unknown'),sum(p['worst']=='unknown' for p in watched)),(mt('workstate'),sum(bool(p['until']) for p in watched)))
        sort = q.get('sort','first')
        def key(p):
            if sort=='name':
                return p['name'].lower()
            if sort in ('ping','loss','up','jitter'):
                v = p['up'] if sort=='up' else p['sample'].get('avg' if sort=='ping' else sort)
                return (v is None,(v or 0)*(1 if sort=='up' else -1))
            return ['down','poor','unknown','ok','workstate','off','paused'].index(p['worst'])
        columns = self.prefs.get('cols',MB_COLUMNS[:6])
        labels = self.labels()
        labels['up'] += ' · '+tr(self.lang,'mon_'+self.period)
        data = []
        shown = watched+([p for p in peers if not p['enabled']] if q.get('showoff') else [])
        for p in sorted(shown,key=key):
            if self.ic and p['iface']!=self.ic or q.get('group') and p['group']!=q['group']:
                continue
            if q.get('bad') and p['worst'] not in ('poor','down'):
                continue
            if q.get('search','').lower() not in ' '.join([p['name'],p['ip']]+[a['ip']+' '+a['label'] for a in p['hosts']]).lower():
                continue
            sample = p['sample']
            hosts = [p['statuses'][v['ip']] for v in p['hosts']]
            lan = '—'
            if hosts and p['enabled'] and p['vpn']!='down':
                st = min(hosts,key=['down','poor','unknown','ok','workstate'].index)
                n = sum(k in ('ok','poor') for k in hosts)
                lan = self.tone(st,f'{n} {mt("per")} {len(hosts)}' if st not in ('unknown','workstate') else mt(st))
            detail = self.url(view='analysis',server=p['iface'],name=p['name'])
            state = p['worst']
            if 'down' in hosts and p['vpn'] in ('ok','poor'):
                state = 'problem'
            changed = next((p['state'].get(ip,{}) for ip,st in p['statuses'].items() if st==p['worst']),{})
            since = changed.get('first',changed.get('at'))
            if state in ('off','workstate'):
                since = None
            if state=='unknown' and changed.get('status')!='unknown':
                since = changed.get('at',0)+p['cfg'].get('interval',60)*2+30 if changed else None
            reason = mt({'problem':'lan_tip','unknown':'stale','off':'offhint','workstate':'jobhint'}.get(state,state+'_tip'))
            if state=='workstate':
                reason += ' · '+mt('until')+' '+link_stamp(p['until'])+(' '+zone_mark())
            if state=='problem':
                reason = ', '.join(v['label']+' · '+v['ip'] for v in p['hosts'] if p['statuses'][v['ip']]=='down')+' · '+reason
            name = mt({'down':'nolink','poor':'badlink'}.get(state,state))
            pop = ('<details class="mx-state"><summary>'+self.tone(state,name)+'</summary>'+mb_div('mb-box',
                   h(reason),f'<small>{h(mt("sincechange"))} · {link_stamp(since)} {zone_mark()}</small>' if since else '',
                   mb_link(detail,mt('details')))+'</details>')
            due = p['scheduled'].get(p['ip'],{}).get('at',0)+p['cfg'].get('interval',60)
            countdown = f'<span data-mx-due="{max(0,due-self.now)}">—</span>' if p['enabled'] else '—'
            values = dict(server=h(p['iface']),vpn=self.tone(p['vpn']),lan=lan,status=pop,reply=link_exact(p.get('reply')),
                          spark=mb_spark(p,self.now),due=countdown,ping=self.lat(sample,p['cfg']),loss=self.lat(sample,p['cfg'],'loss'),
                          jitter=self.metric(sample.get('jitter')),up=self.metric(p['up'],'%'),latest=link_exact(sample.get('at')))
            label = f'<b>{h(p["name"])}</b><small>{h(p["ip"])}</small>'
            actions = mb_link(detail,mt('details'))
            if p['enabled']:
                selection = h(json.dumps([p['iface'],p['name'],p['revision'],len(hosts)]))
                label = f'<label class="cp-row"><input type="checkbox" data-mx-pick value="{selection}"><span>{label}</span></label>'
                actions = mb_div('cp-row','<button class="quiet-link" type="button" data-mx-run>'+h(mt('checkone'))+'</button>',actions)
            data.append([label]+[values[k] for k in columns]+[actions])
        table = mb_table([mt('name')]+[labels[k] for k in columns]+[mt('actions')],data,mt('noresults' if watched else 'noclients'))
        refresh = self.prefs.get('auto',30)
        clock = mt('auto')+' '+link_stamp(self.now,'ts')+f' {zone_mark()} · '+(str(refresh)+' '+mt('sec') if refresh else mt('manual'))
        batch = mb_batch(self)
        content = f'<div data-mb-refresh="{refresh}" class="mb-stack">'+table+'</div>'
        return mb_card(mb_title(mt('title'),'activity',mb_link(self.url(),mt('refresh'),'btn btn-secondary','restart')),
                       mb_div('mb-totals',summary),mb_div('mx-filters','<button type="button" class="quiet-link" data-mx-filter>'+h(mt('filters'))+' · '+h(self.ic or mt('servers'))+'</button>',self.filters(all_peers,servers)),mb_div('cp-line',f'<small data-mb-clock data-fail="{h(mt("failed"))}">{h(clock)}</small>',
                       mb_div('cp-row',mb_link('/monitor?view=guide',mt('allstates')),mb_link(self.url(view='prefs'),mt('view')))),
                       batch,content,f'<small>{h(mt("livehint"))}</small>')

    def analysis(self,peers):
        mt = self.mt
        p = next((p for p in peers if p['name']==self.q.get('name') and p['iface']==self.ic),None)
        if not p:
            raise HTTPException(404)
        manual = p.get('manual',{})
        if manual:
            self.req.session['mb_message'] = mt('manual_result')+' · '+link_stamp(max(v['at'] for v in manual.values()))+f' {zone_mark()} · '+mt('manualhint')
        vpn = p['vpn']
        others = [v for v in peers if v['iface']==self.ic and v['name']!=p['name'] and v['vpn']=='down' and
                  abs(v['sample'].get('first',0)-p['sample'].get('first',0))<=60 and v['sample'].get('first')]
        badlan = any(p['statuses'][v['ip']]=='down' for v in p['hosts'])
        hs = p['handshake']
        reason = ('common' if vpn=='down' and others else 'icmp' if vpn=='down' and hs and self.now-hs<=180 else
                  'lan' if badlan and vpn in ('ok','poor') else 'stale' if p['worst']=='unknown' else p['worst'])
        human = {'stale':'stale','lan':'lan_issue'}.get(reason,reason)
        note = mb_div('mb-box',f'<strong>{h(mt(human))}</strong>',
                      h(', '.join(v['name'] for v in others)) if reason=='common' else '',
                      h(mt(reason+'_tip')) if reason in ('common','stale','icmp','lan','ok','down','poor') else '')
        rows = []
        for host in [dict(ip=p['ip'],label='VPN')]+p['hosts']:
            ip = host['ip']
            sample = p['state'].get(ip,{}) if p['statuses'][ip] in ('ok','down','poor') else {}
            url = p['path']+'/diagnostics?view=monitor&target='+ip
            rows.append([mb_link(url,host['label'])+f'<small>{h(ip)}</small>',self.tone(p['statuses'][ip]),
                         self.lat(sample,p['cfg']),self.lat(sample,p['cfg'],'loss'),link_stamp(sample.get('at'))])
        head = mb_title(p['name']+' · '+self.ic,'search',self.tone(vpn,'VPN · '+mt(vpn)))
        checks = mb_table([mt('target'),mt('current'),'Ping',mt('loss'),mt('latest')+(' '+zone_mark())],rows,'')
        actions = mb_div('nx-actions',*(mb_link(u,mt(k),'btn btn-secondary',g) for u,k,g in (
                         (p['path']+'/diagnostics','diag','activity'),(p['path']+'?tab=settings&folder=hosts','hosts','server'),
                         ('/monitor?view=incidents&server='+self.ic+'&name='+quote(p['name']),'log','logs'))),
                         '<form method="post" action="/monitor">'+csrf(self.req)+mb_hidden(action='now',iface=self.ic,
                            name=p['name'],revision=p['revision'])+mb_submit(mt('now'),'play')+'</form>')
        if manual:
            previous = p['scheduled'].get(p['ip'],{})
            note += '<details class="mb-expand"><summary>'+h(mt('autoresult'))+'</summary>'+h(
                link_stamp(previous.get('at'))+' · '+mt(previous.get('status','unknown'))+' · '+self.metric(previous.get('avg')))+'</details>'
        return mb_card(head,note,f'<small>{h(mt("hs"))} · {link_stamp(hs)+(" "+zone_mark()) if hs else "—"}</small>',checks,actions)

    def journal(self,peers,servers,events,works):
        mt,q = self.mt,self.q
        byname = {(p['iface'],p['name']):p for p in peers}
        try:
            start = mb_time(q['since']) if q.get('since') else 0
            end = mb_time(q['until'])+59 if q.get('until') else self.now
        except ValueError:
            raise HTTPException(400) from None
        if start>end:
            raise HTTPException(400)
        records,rows = [],[]
        longest = opened = 0
        if q.get('planned'):
            events += [dict(iface=w['iface'],name=name,target='VPN',kind='workstate',start=w['start'],
                       finish=w['finish'] if w['finish']<=self.now else None,closed='work') for w in works
                       if w['start']<=self.now and w['finish']>=(start or self.now-MB_SECONDS[self.period])
                       for name in w['members']]
        for e in sorted(events,key=lambda e:e['start'],reverse=True):
            p = byname.get((e['iface'],e['name']))
            if not p or e['start']>end or (e['finish'] or self.now)<start:
                continue
            kind = 'VPN' if e['target'] in (p['ip'],'VPN') else 'LAN'
            if q.get('target') and q['target'] not in (e['target'],kind):
                continue
            if any(q.get(k) and q[k]!=val for k,val in [('server',e['iface']),('group',p['group']),('name',e['name']),
                  ('type',e['kind']),('status','closed' if e['finish'] else 'open'),('id',str(e.get('id','')))]):
                continue
            age = (e['finish'] or self.now)-e['start']
            if e['kind']=='down':
                longest = max(age,longest)
            opened += int(not e['finish'])
            status = 'ended' if e['finish'] else 'active'
            detail = self.url(view='analysis',server=p['iface'],name=p['name'],id=e.get('id'))
            record = [link_stamp(e['start'],'%Y-%m-%d %H:%M:%S'),p['iface'],p['name'],e['target'],mt(e['kind']),mt(status),self.duration(age)]
            records.append(record+[link_stamp(e['finish'],'%Y-%m-%d %H:%M:%S')])
            rows.append([link_exact(e['start']),f'<b>{h(p["name"])}</b><small>{h(e["iface"]+" · "+e["target"])}</small>',
                         h(mt(e['kind'])),self.tone(status),self.duration(age),mb_link(detail,mt('detailslog'))])
        if q.get('report'):
            return mb_csv([mt('since')+(' '+zone_mark()),mt('server'),mt('name'),mt('target'),mt('type'),mt('status'),mt('duration'),mt('until')+(' '+zone_mark())],records)
        table = mb_table([mt('since')+(' '+zone_mark()),mt('name'),mt('type'),mt('status'),mt('duration'),mt('details')],rows,mt('noresults'))
        stats = mb_stats((mt('total'),len(rows)),(mt('open'),opened),(mt('closed'),len(rows)-opened),(mt('longest'),self.duration(longest)))
        filters = '<details class="mb-expand"><summary>'+h(mt('filters'))+'</summary>'+self.filters(peers,servers,True)+'</details>'
        periods = mb_div('mb-pills',*(mb_link(self.url(period=k,since='',until=''),tr(self.lang,'mon_'+k),
                            'selected' if k==self.period else 'item') for k in MB_PERIODS))
        return mb_card(mb_title(mt('incidents'),'logs',periods),stats,filters,table,
                       mb_link(self.url(report=1),mt('csv'),'btn btn-secondary','download'))

    def policy(self,server,preview=None):
        mt = self.mt
        current = server['policy']
        followers = [p for p in server['clients'] if p['cfg'].get('inherit',not p['cfg'])]
        own = [p for p in server['clients'] if p not in followers]
        affected = mb_div('mb-box',f'<b>{h(mt("affected"))} · {len(followers)}</b>',
                          h(', '.join(p['name'] for p in followers) or '—'),
                          f'<b>{h(mt("own"))} · {len(own)}</b>',h(', '.join(p['name'] for p in own) or '—'))
        if preview is None:
            fields = self.rules(current)+mb_div('mb-foot',mb_submit(mt('preview')),mb_link('/monitor?view=service&server='+self.ic,mt('queued')))
            action = 'preview'
        else:
            changed = [(mt('intervalcheck' if k=='interval' else k),self.rule_value(k,current[k])+' → '+self.rule_value(k,preview[k])) for k in MB_RULES if current[k]!=preview[k]]
            live = [p for p in followers if p['enabled'] and p['active']]
            targets = sum(1+len(p['hosts']) for p in live)
            before = sum((1+len(p['hosts']))*p['cfg'].get('packets',10) for p in live)
            changed.append((mt('load'),f'{before} → {targets*preview["packets"]}'))
            fields = mb_hidden(**preview)+mb_stats(*changed)+h(mt('affectedhint'))+mb_div('mb-foot',mb_submit(mt('apply')),
                         mb_link('/monitor?view=policy&server='+self.ic,mt('cancel')))
            action = 'policy'
        return mb_card(mb_title(mt('rules')+' · '+self.ic,'bell'),affected,
                       self.form(action,fields,iface=self.ic,token=server['token']))

    def work_form(self,server,w):
        mt,q = self.mt,self.q
        scope = w['scope'] if w else q.get('scope','client')
        if scope not in ('server','group','client'):
            raise HTTPException(400)
        base = dict(iface=self.ic,token=server['token'],id=w['id'] if w else 0,version=w['revision'] if w else 0)
        cancel = mb_link('/monitor?view=work&server='+self.ic,mt('cancel'),'btn btn-secondary')
        if w and q.get('mode')=='end':
            title = mt('endwork' if w['start']<=self.now else 'cancelwork')
            body = mb_div('mb-box',h(w['reason']),h(', '.join(w['members'])),h(mt('resume')))
            return mb_card(mb_title(title+' · '+w['label'],'clock'),self.form('end',
                           body+mb_div('mb-foot',mb_submit(mt('confirm')),cancel),**base))
        label = q.get('label','')
        clients = server['clients']
        picker = ''
        if w:
            label = w['label']
            picker = mb_div('mb-box',h(label),h(', '.join(w['members'])))
        else:
            picker = mb_div('mb-pills',*(mb_link(self.url(scope=k,label=''),mt('allserver' if k=='server' else k),
                            'selected' if k==scope else 'item') for k in ('client','group','server')))
            if scope=='server':
                label = self.ic
                names = [p['name'] for p in clients]
            else:
                key = 'group' if scope=='group' else 'name'
                choices = sorted({p[key] for p in clients if p[key]})
                if label not in choices:
                    label = next(iter(choices),'')
                names = [p['name'] for p in clients if p[key]==label]
                picker += mb_div('mb-pills',*(mb_link(self.url(label=v),v,'selected' if v==label else 'item') for v in choices))
            picker += mb_div('mb-box',h(mt('scope'))+' · '+str(len(names)),h(', '.join(names) or mt('noresults')))
            if not names:
                return mb_card(picker,cancel)
        if w:
            start = (mb_field('start',mt('since')+f' · {zone_mark()}',mb_clock(w['start']),kind='datetime-local',attrs='required')
                     if w['start']>self.now else h(link_stamp(w['start'])+(' '+zone_mark())))
            when = mb_div('mb-cols',start,mb_field('finish',mt('until')+f' · {zone_mark()}',mb_clock(w['finish']),kind='datetime-local',attrs='required'))
        else:
            when = (mb_div('mb-pills',mb_link(self.url(later=''),mt('immediate'),'item' if q.get('later') else 'selected'),
                            mb_link(self.url(later=1),mt('schedule'),'selected' if q.get('later') else 'item')))
            if q.get('later'):
                when += mb_div('mb-cols',*(mb_field(k,mt(title)+f' · {zone_mark()}',mb_clock(self.now+delay),kind='datetime-local',attrs='required')
                          for k,title,delay in [('start','since',3600),('finish','until',7200)]))
            else:
                when += self.duration_fields()
        fields = when+mb_field('reason',mt('reason'),w['reason'] if w else '',attrs='maxlength="140" required')
        fields += mb_div('mb-box',h(mt('jobhint')),h(mt('workssoon').replace('{tz}',zone_mark())))+mb_div('mb-foot',mb_submit(mt('save') if w else mt('newjob')),cancel)
        return mb_card(mb_title(mt('jobs')+' · '+self.ic,'calendar'),picker,self.form('work',fields,scope=scope,label=label,**base))

    def work(self,items,server):
        mt,q = self.mt,self.q
        if q.get('mode'):
            w = next((w for w in server['work'] if str(w['id'])==q.get('id') and w['finish']>self.now),None)
            if q.get('mode')!='add' and not w:
                raise HTTPException(404)
            return self.work_form(server,w)
        items = [w for w in items if not self.ic or self.ic==w['iface']]
        previous = [w for w in items if self.now-MB_SECONDS[self.period]<w['finish']<=self.now]
        if q.get('report'):
            return mb_csv([mt('server'),mt('scope'),mt('reason'),mt('since')+(' '+zone_mark()),mt('until')+(' '+zone_mark()),mt('plannedtime')],
                          [[w['iface'],w['label'],w['reason'],link_stamp(w['start'],'dt'),link_stamp(w['finish'],'dt'),self.duration(w['planned'])] for w in previous])
        sections = []
        for title,subset in [('currentjobs',[w for w in items if w['start']<=self.now<w['finish']]),
                             ('upcoming',[w for w in items if w['start']>self.now]),('past',previous)]:
            parts = []
            for w in sorted(subset,key=lambda v:v['start'],reverse=title=='past'):
                titletext = w['label']+' · '+w['iface'] if w['scope']!='server' else w['iface']
                urls = dict(server=w['iface'],id=w['id'])
                controls = mb_div('cp-line',mb_link(self.url(mode='edit',**urls),mt('edit')),
                            mb_link(self.url(mode='end',**urls),mt('endwork' if title=='currentjobs' else 'cancelwork')))
                parts.append(mb_div('mb-box',mb_div('cp-line',f'<b>{h(titletext)}</b>',
                             h(link_stamp(w['start'])+' – '+link_stamp(w['finish'])+(' '+zone_mark()))),h(w['reason']),
                             h(', '.join(w['members'])),h(mt('plannedtime')+' · '+self.duration(w['planned'])),
                             h(mt('remaining')+' · '+self.duration(w['finish']-self.now)) if title=='currentjobs' else '',
                             controls if title!='past' else ''))
            if title=='past':
                periods = mb_div('mb-pills',*(mb_link(self.url(period=k),tr(self.lang,'mon_'+k),
                                 'selected' if k==self.period else 'item') for k in MB_PERIODS))
                sections.append(mb_div('cp-line',f'<b>{h(mt(title))}</b>',periods))
                sections.append(mb_stats((mt('past'),len(previous)),
                                (mt('duration'),self.duration(sum(w['finish']-w['start'] for w in previous))),
                                (mt('plannedtime'),self.duration(sum(w['planned'] for w in previous)))))
                sections.extend(parts)
            else:
                sections.append(mb_div('mb-stack',f'<b>{h(mt(title))} · {len(parts)}</b>',*parts))
        return mb_card(mb_title(mt('jobs'),'calendar',mb_link(self.url(mode='add',server=self.ic or server['iface']),mt('newjob'),'btn btn-primary','plus')),
                       *sections,f'<small>{h(mt("planhint"))}</small>',mb_link(self.url(report=1),mt('csv'),'btn btn-secondary','download'))

    def render(self,preview=None):
        mt,q,view = self.mt,self.q,self.view
        servers = [s['interface'] for s in server_list() if SERVER_RE.fullmatch(s['interface'])]
        if self.ic and self.ic not in servers:
            raise HTTPException(404)
        if not self.ic and (view=='policy' or q.get('mode') and view=='work'):
            self.ic = next(iter(servers),'')
        tabs = ('servers','overview','incidents','pairs','sites','reports','work','policy','service')
        current = dict(MB_PARENT,**dict.fromkeys(AN_VIEWS,'reports')).get(view,view)
        if current not in tabs:
            raise HTTPException(404)
        nav = nx_tabs([(k,nx_t(self.req)(k) if k in ('pairs','sites') else tr(self.lang,'nav_servers') if k=='servers' else mt(k),'/monitor?view='+('rating' if k=='reports' else k)) for k in tabs],current)
        if view=='servers':
            return rivers_page(self,nav)
        if current=='pairs' and not q.get('id') and not q.get('new'):
            nav += nx_tabs([(k,in_t(self.req)('tab_'+k),'/monitor?view='+k) for k in ('pairs','exchange')],view)
        if current=='incidents':
            nav += in_tabs(self)
        if view in ('worse','mass','exchange'):
            return in_page(self,servers,nav)
        if view in ('pairs','sites'):
            return nx_monitor(self,servers,nav)
        if current=='reports':
            nav += an_tabs(self)
        if view in AN_VIEWS:
            return an_page(self,servers,nav)
        failed,peers,events,works = [],[],[],[]
        data = {}
        more = False
        try:
            since = mb_time(q['since']) if q.get('since') and view in ('analysis','incidents','reports') else None
            until = mb_time(q['until'])+59 if q.get('until') and view=='reports' else None
            if view=='reports' and (since or self.now-MB_SECONDS[self.period])>=min(until or self.now,self.now):
                raise HTTPException(400)
        except ValueError:
            raise HTTPException(400) from None
        event_id = q.get('id','')
        if view=='analysis' and event_id and not (event_id.isascii() and event_id.isdigit() and len(event_id)<15):
            raise HTTPException(400)
        for iface in servers:
            if view in ('prefs','guide') or (self.ic and iface!=self.ic and view not in ('overview','incidents')):
                continue
            try:
                board = ctl('monitor-set',dict(action='read',view=view,interface=iface,period=self.period,since=since,until=until,
                             id=int(event_id) if view=='analysis' and event_id else None))
            except RuntimeError:
                failed.append(iface)
                continue
            board['iface'] = iface
            data[iface] = board
            peers.extend(dict(p,iface=iface) for p in board['clients'])
            events.extend(dict(e,iface=iface) for e in board['events'])
            works.extend(dict(w,iface=iface) for w in board['work'])
            more |= board.get('more',False)
        for p in peers:
            self.peer_status(p)
        if view=='prefs':
            body = self.preferences()
        elif view=='guide':
            body = mb_guide(self)
        elif not data:
            body = mb_card(h(mt('noresults')))
        elif view=='analysis':
            try:
                body = (in_event(self,int(event_id)) if event_id else '')+self.analysis(peers)
            except RuntimeError as exc:
                return error_page(self.req,tr(self.lang,'error'),exc,back='/monitor?view=incidents')
        elif view=='overview':
            body = self.overview(peers,servers)
            for iface,srv in data.items():
                health = srv.get('health')
                if (health and health['prefs']['show'] and (not self.ic or iface==self.ic)
                        and (health['prefs']['queueon'] and health['overload'] or health['prefs']['staleon'] and health['stale'] and any(p['active'] for p in srv['clients']))):
                    nav += mb_div('cp-notice',mb_link('/monitor?view=service&server='+iface,
                                  iface+' · '+mt('noruns' if health['stale'] else 'overload')))
        elif view=='reports':
            body = mb_report(self,peers,servers,data)
        elif view=='service':
            body = mb_service(self,data,servers)
        elif view=='incidents':
            body = self.journal(peers,servers,events,works)
        else:
            choices = ([''] if view=='work' and not q.get('mode') else [])+servers
            nav += mb_div('mb-pills',*(mb_link('/monitor?view='+view+'&server='+i,i or mt('servers'),
                          'selected' if i==self.ic else 'item') for i in choices))
            server = data.get(self.ic) or next(iter(data.values()))
            body = self.policy(server,preview) if view=='policy' else self.work(works,server)
        if isinstance(body,Response):
            return body
        if more:
            nav += mb_div('mb-box',h(mt('partial')))
        if failed:
            nav += mb_div('cp-notice cp-error',h(mt('failed')+' · '+', '.join(failed)))
        msg = self.req.session.pop('mb_message','')
        if msg:
            nav += mb_div('cp-notice',h(msg))
        return page(self.title(),'<div id="mb-root" class="mon-flat"><div class="cp">'+nav+once_named(self.title(),body)+'</div></div>',self.req)


def mb_work_request(form):
    duration = int(form.get('duration','0'))
    if duration not in (0,900,3600,10800):
        raise ValueError
    start = mb_time(form['start']) if form.get('start') else 0
    finish = (int(time.time())+duration if duration else mb_time(form['finish']))
    return dict(start=start,finish=finish,reason=form.get('reason','').strip())


@app.get('/monitor')
def monitoring_page(request: Request):
    require_admin(request)
    view = MonitorView(request)
    if view.view=='prefs' and 'period' not in view.q:
        view.period = view.prefs.get('period','24h')
    if view.view=='overview':
        if view.prefs.get('keep',True):
            keys = ('server','search','sort','group','bad','showoff')
            if 'sort' in view.q:
                request.session['mb_filter'] = {k:view.q[k][:64] for k in keys if k in view.q}
            elif view.q.get('reset'):
                request.session.pop('mb_filter',None)
            elif not any(k in view.q for k in keys):
                view.q.update(request.session.get('mb_filter',{}))
                view.ic = view.q.get('server','')
        if 'sort' not in view.q and view.prefs.get('showoff'):
            view.q.setdefault('showoff','1')
        if 'period' not in view.q or view.period not in MB_PERIODS:
            view.period = view.prefs.get('period','24h')
    return view.render()


@app.post('/monitor')
async def monitoring_update(request: Request):
    require_admin(request)
    form = await request.form()
    require_csrf(request,form.get('csrf',''))
    view = MonitorView(request)
    mt = view.mt
    action,iface = form.get('action'),form.get('iface','')
    try:
        if action=='prefs':
            if form.get('reset'):
                request.session.pop('mb_view',None)
                request.session.pop('mb_filter',None)
                return RedirectResponse('/monitor',303)
            auto = int(form['auto'])
            if auto not in (0,15,30,60,300) or form['period'] not in MB_PERIODS:
                raise HTTPException(400)
            request.session['mb_view'] = dict(auto=auto,period=form['period'],showoff='showoff' in form,keep='keep' in form,
                                                cols=[k for k in MB_COLUMNS if k in form])
            if 'keep' not in form:
                request.session.pop('mb_filter',None)
            return RedirectResponse('/monitor',303)
        if not SERVER_RE.fullmatch(iface):
            raise HTTPException(400)
        data = dict(interface=iface,action=action,token=form.get('token',''))
        if action in ('now','probe'):
            result = ctl('monitor-now',dict(interface=iface,selection={form['name']:form['revision']},vpn_only=form.get('scope')=='vpn'))
            lang = lang_of(request)
            msg = monitor_result_html(result,lambda k:tr(lang,k),lang,False)
            if action=='probe':
                return JSONResponse(dict(message=re.sub('<[^>]*>',' ',msg).strip(),ok=result['status']=='ok'))
            if not result.get('readings',{}).get(form['name']):
                request.session['mb_message'] = re.sub('<[^>]*>',' ',msg).strip()[:420]
            url = '/monitor?'+urlencode(dict(view='analysis',server=iface,name=form['name']))
            return RedirectResponse(url,303)
        if action=='health':
            tab = 'service'
            data['prefs'] = {k:int(form[k]) for k in ('cycles','queue','stale')}
            data['prefs'].update({k:k in form for k in ('show','telegram','recovery','queueon','staleon')})
        elif action in ('preview','policy'):
            data['rules'] = mb_rules(form)
            if action=='preview':
                view.view,view.ic = 'policy',iface
                return view.render(data['rules'])
            tab = 'policy'
        elif action in ('work','end'):
            tab = 'work'
            data.update(id=int(form['id']),version=int(form['version']),scope=form.get('scope',''),label=form.get('label',''))
            if action=='work':
                data.update(mb_work_request(form))
        else:
            raise HTTPException(400)
        ctl('monitor-set',data)
    except (ValueError,TypeError,KeyError,OverflowError):
        raise HTTPException(400,detail=mt('error')) from None
    except RuntimeError as exc:
        return error_page(request,mt('workerr' if action=='work' else 'error'),exc)
    audit_event('monitor_changed',iface+'/'+action)
    request.session['mb_message'] = mt('saved')
    return RedirectResponse('/monitor?view='+tab+'&server='+iface,303)
