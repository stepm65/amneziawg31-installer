# Cross-server monitoring. All measurements and writes go through the scoped controller.


MB_SECONDS = {'1h':3600,'24h':86400,'7d':604800,'30d':2592000}
MB_PERIODS = tuple(MB_SECONDS)
MB_RULES = ('rtt','jitter','loss','fail','restore','repeat')
MB_DEFAULT = dict(rtt=200,jitter=30,loss=5,fail=3,restore=2,repeat=1800)
MB_LEGACY = dict(rtt=150,jitter=0,loss=10,fail=3,restore=1,repeat=0)
MB_COLUMNS = ('server','vpn','lan','ping','loss','up','jitter','latest')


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
    return datetime.fromtimestamp(value,timezone.utc).strftime('%Y-%m-%dT%H:%M') if value else ''


def mb_time(raw):
    value = datetime.strptime(raw,'%Y-%m-%dT%H:%M').replace(tzinfo=timezone.utc)
    return int(value.timestamp())


def mb_rules(form):
    return {k:int(form[k]) for k in MB_RULES}


def mb_csv(header,records):
    stream = io.StringIO()
    writer = csv.writer(stream,delimiter=';')
    writer.writerow(header)
    for record in records:
        writer.writerow([("'"+v if v.lstrip().startswith(('=','+','-','@')) else v) for v in map(str,record)])
    return Response('\ufeff'+stream.getvalue(),media_type='text/csv',
                    headers={'Content-Disposition':'attachment; filename="awg31-monitor.csv"','Cache-Control':'no-store'})


def monitor_telegram(bot,t):
    opts = bot.get('monitor_options') or {}
    fields = ''.join(mb_check('mb_'+k,t('mb_'+key),opts.get(k,k in ('hs','others','recovery')))
                     for k,key in [('addr','tgaddr'),('lan','tglan'),('hs','hs'),('others','tgothers'),
                                   ('recovery','tgrecovery'),('link','tglink')])
    url = mb_field('mb_url',t('mb_tgurl'),opts.get('url',''),kind='url',attrs='maxlength="200" placeholder="https://vpn.example.org:8443"')
    examples = ''.join(mb_div('mb-box',f'<b>{who} · awg0</b>',h(t('mb_tgexample'+kind)))
                       for who,kind in [('NSK-RT-02','down'),('NSK-RT-02','back'),('NSK-RT-02','lan'),('KLN-RT-01','poor')])
    return f"""<details class="mb-tg"><summary>{icon('bell',17)} {h(t('mb_tgdetails'))}</summary>
        <div class="mb-stack">{mb_hidden(monitor_preferences=1)}<div class="mb-cols">{fields}</div>{url}
        <small>{h(t('mb_tgexplain'))}</small>
        <details><summary>{h(t('mb_tgexample'))}</summary><div class="mb-cols">{examples}</div></details>
        {mb_link('/monitor?view=policy',t('mb_rules'))}</div></details>"""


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

    def url(self,**changes):
        args = dict(self.q,**changes)
        return '/monitor?'+urlencode({k:v for k,v in args.items() if v!='' and v is not None})

    def tone(self,status,label=None):
        tone = {'down':'down','poor':'poor','ok':'ok','restored':'ok','active':'down','workstate':'poor'}.get(status,'unknown')
        return f'<span class="mb-dot mb-{tone}">{h(label or self.mt(status))}</span>'

    def duration(self,s):
        s = int(max(0,s))
        return f'{s//3600:d}:{s//60%60:02d}:{s%60:02d}'

    def metric(self,val,unit='ms'):
        suffix = tr(self.lang,'quality_ms') if unit=='ms' else unit
        return '—' if val is None else f'{round(val,2):g} {suffix}'

    def form(self,action,fields,**params):
        return ('<form class="mb-stack" method="post" action="/monitor">'+csrf(self.req)
                +mb_hidden(action=action,**params)+fields+'</form>')

    def rule_value(self,key,value):
        if key=='repeat':
            return str(value//60)+' '+self.mt('min') if value else self.mt('never')
        if key in ('rtt','jitter'):
            return self.metric(value) if value else tr(self.lang,'mon_off')
        return self.metric(value,'%') if key=='loss' else str(value)

    def rules(self,rules):
        mt = self.mt
        fields = ''.join(mb_field(k,mt(label),rules[k],kind='number',
                         attrs=f'min="{0 if k=="jitter" else 1}" max="{limit}" required')
                         for k,label,limit in [('rtt','delaylim',10000),('jitter','jitterlim',10000),('loss','losslim',100)])
        fields += mb_field('repeat',mt('repeat'),rules['repeat'],[(0,mt('never'))]+[
            (n,str(n//60)+' '+mt('min')) for n in (900,1800,3600,10800,86400)])
        fields += ''.join(mb_field(k,mt(k),rules[k],kind='number',attrs='min="1" max="30" required') for k in ('fail','restore'))
        return mb_div('mb-cols',fields)+f'<small>{h(mt("sequence"))}</small>'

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
        interval = cfg.get('interval',60)
        iface = selected_server(self.req)
        path = scoped_client(self.req,p['name'])
        base = path+'?tab=settings&folder='
        tab = self.q.get('folder','checks')
        nav = mb_div('mb-pills',*(mb_link(base+key,mt(key),'selected' if key==tab else 'item')
                                   for key in ('checks','hosts','policy','work')))
        heading = mb_title(tr(self.lang,'mon_settings'))+nav
        extra = ''
        save = mb_submit(mt('save'))
        cancel = mb_link(base+tab,mt('cancel'),'btn btn-secondary')
        if tab=='work':
            form = self.quick_work(iface,p)
        elif tab=='policy':
            status = mb_stats(*[(mt(k),self.rule_value(k,policy[k])) for k in ('rtt','jitter','loss','repeat','fail','restore')])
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
                                 self.metric(sample.get('avg')),self.metric(sample.get('loss'),'%'),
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
                fields += self.rules(MB_LEGACY)
            fields += mb_div('mb-box',mb_div('cp-line',mb_link(base+'hosts',mt('hosts')+' · '+str(len(hosts))),
                             mb_link(path+'/diagnostics?view=monitor',mt('history'))),f'<small>{h(p.get("routed_subnets") or "—")}</small>')
            form = self.post_client('checks',fields+mb_div('mb-foot',save,cancel),p,'checks')
        return '<div class="mb-stack" id="link-settings">'+heading+extra+form+'</div>'

    def quick_work(self,iface,p):
        mt = self.mt
        body = (h(p['name']+' · '+iface)+self.duration_fields()+mb_field('reason',mt('reason'),attrs='maxlength="140" required')
                +mb_div('mb-box',h(mt('jobhint')))+mb_div('mb-foot',mb_submit(mt('startnow'),'pause'),
                        mb_link('/monitor?view=work&server='+iface,mt('jobs'))))
        return self.post_client('work',body,p,'work')

    def duration_fields(self):
        mt = self.mt
        return (mb_field('duration',mt('duration'),'3600',[(900,'15 '+mt('min')),(3600,'1 '+mt('hour')),
                (10800,'3 '+mt('hour')),(0,mt('custom'))])+mb_div('mb-finish',mb_field('finish',mt('until')+' · UTC',
                mb_clock(self.now+3600),kind='datetime-local')))

    def preferences(self):
        mt = self.mt
        prefs = self.prefs
        labels = self.labels()
        boxes = mb_div('mb-cols',*(mb_check(k,labels[k],k in prefs.get('cols',MB_COLUMNS[:6])) for k in MB_COLUMNS))
        body = (mb_div('mb-cols',mb_field('auto',mt('interval'),prefs.get('auto',30),
                [(0,mt('manual')),(15,'15 '+mt('sec')),(30,'30 '+mt('sec')),(60,'1 '+mt('min')),(300,'5 '+mt('min'))]),
                self.period_field())+f'<b>{h(mt("cols"))}</b>'+boxes+mb_check('keep',mt('keep'),prefs.get('keep',True))
                +mb_div('mb-foot',mb_submit(mt('apply')),mb_link('/monitor',mt('cancel'))))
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
                fields.append(mb_field(k,mt(k)+' · UTC',q.get(k,''),kind='datetime-local'))
            fields.append(mb_check('planned',mt('planned'),q.get('planned')))
        else:
            fields.insert(0,mb_field('search',mt('search'),q.get('search',''),kind='search',attrs='maxlength="64"'))
            fields.append(mb_field('sort',mt('sort'),q.get('sort'),[(v,mt(v)) for v in ('first','name','ping','loss','up','jitter')]))
        controls = mb_div('mb-tools' if not log else 'mb-cols',*fields)
        buttons = mb_div('mb-foot',mb_submit(mt('apply'),'search',False),mb_link('/monitor?view='+self.view+'&reset=1',mt('reset')))
        controls += buttons if log else mb_div('cp-line',mb_check('bad',mt('badonly'),q.get('bad')),mb_hidden(period=self.period),buttons)
        return '<form method="get" class="mb-stack" action="/monitor">'+mb_hidden(view=self.view)+controls+'</form>'

    def peer_status(self,p):
        status = {}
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
        for p in sorted(watched,key=key):
            if self.ic and p['iface']!=self.ic or q.get('group') and p['group']!=q['group']:
                continue
            if q.get('bad') and p['worst'] not in ('poor','down'):
                continue
            if q.get('search','').lower() not in ' '.join([p['name'],p['ip']]+[a['ip']+' '+a['label'] for a in p['hosts']]).lower():
                continue
            sample = p['sample']
            hosts = [p['statuses'][v['ip']] for v in p['hosts']]
            lan = '—'
            if hosts:
                st = min(hosts,key=['down','poor','unknown','ok','workstate'].index)
                n = sum(k in ('ok','poor') for k in hosts)
                lan = self.tone(st,f'{n} {mt("per")} {len(hosts)}' if st not in ('unknown','workstate') else mt(st))
            values = dict(server=h(p['iface']),vpn=self.tone(p['vpn']),lan=lan,
                          ping=self.metric(sample.get('avg')),loss=self.metric(sample.get('loss'),'%'),
                          jitter=self.metric(sample.get('jitter')),up=self.metric(p['up'],'%'),latest=link_stamp(p['state'].get('at')))
            detail = self.url(view='analysis',server=p['iface'],name=p['name'])
            data.append([f'<b>{h(p["name"])}</b><small>{h(p["ip"])}</small>']+[values[k] for k in columns]+[mb_link(detail,mt('details'))])
        table = mb_table([mt('name')]+[labels[k] for k in columns]+[mt('details')],data,mt('noresults' if watched else 'noclients'))
        refresh = self.prefs.get('auto',30)
        clock = mt('auto')+' '+link_stamp(self.now,'%H:%M:%S')+' UTC · '+(str(refresh)+' '+mt('sec') if refresh else mt('manual'))
        content = f'<div data-mb-refresh="{refresh}" class="mb-stack">'+table+'</div>'
        return mb_card(mb_title(mt('title'),'activity',mb_link(self.url(),mt('refresh'),'btn btn-secondary','restart')),
                       mb_div('mb-totals',summary),self.filters(peers,servers),mb_div('cp-line',f'<small data-mb-clock data-fail="{h(mt("failed"))}">{h(clock)}</small>',
                       mb_link(self.url(view='prefs'),mt('view'))),content,f'<small>{h(mt("summary"))}</small>')

    def analysis(self,peers,event):
        mt = self.mt
        p = next((p for p in peers if p['name']==self.q.get('name') and p['iface']==self.ic),None)
        if not p:
            raise HTTPException(404)
        manual = self.req.session.pop('mb_manual',None)
        if manual and manual[:2]==[self.ic,p['revision']] and 0<=self.now-manual[2]<=120:
            for ip,(status,avg,loss) in zip(p['statuses'],manual[3]):
                p['state'][ip] = dict(status=status,avg=avg,loss=loss,at=manual[2])
                p['statuses'][ip] = status
            p['vpn'] = p['statuses'][p['ip']]
            p['sample'] = p['state'][p['ip']]
            p['worst'] = min(p['statuses'].values(),key=['down','poor','unknown','ok'].index)
            self.req.session['mb_message'] = mt('manual_result')+' · '+link_stamp(manual[2])+' UTC'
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
                         self.metric(sample.get('avg')),self.metric(sample.get('loss'),'%'),link_stamp(sample.get('at'))])
        head = mb_title(p['name']+' · '+self.ic,'search',self.tone(vpn,'VPN · '+mt(vpn)))
        checks = mb_table([mt('target'),mt('current'),'Ping',mt('loss'),mt('latest')+' UTC'],rows,'')
        actions = mb_div('mb-foot','<form method="post" action="/monitor">'+csrf(self.req)+mb_hidden(action='now',iface=self.ic,
                            name=p['name'],revision=p['revision'])+mb_submit(mt('now'),'play')+'</form>',
                         mb_link(p['path']+'/diagnostics',mt('diag')),mb_link(p['path']+'?tab=settings&folder=hosts',mt('hosts')),
                         mb_link('/monitor?view=incidents&server='+self.ic+'&name='+quote(p['name']),mt('log')))
        return (self.event(event) if event else '')+mb_card(head,note,f'<small>{h(mt("hs"))} · {link_stamp(hs)+" UTC" if hs else "—"}</small>',checks,actions)

    def event(self,e):
        mt = self.mt
        s = e['snapshot']
        header = mb_title(e['name']+' · '+e['target'],'clock',self.tone('restored' if e['closed']=='restored' else 'ended' if e['finish'] else 'active'))
        stats = mb_stats((mt('start'),link_stamp(e['start'])),(mt('trigger'),link_stamp(e['confirmed'])),
                         (mt('end'),link_stamp(e['finish'])),(mt('duration'),self.duration((e['finish'] or self.now)-e['start'])))
        points = e.get('points',[])
        graph = ''
        if points:
            graph = link_plot(dict(e['plot'],targets={e['target']:dict(points=points)}),lambda k:tr(self.lang,k))
        facts = mb_stats((mt('type'),mt(e['kind'])),(mt('limit'),self.rule_value(e['kind'],s['threshold']) if s.get('threshold') else '—'),(mt('hs'),link_stamp(s.get('handshake'))),
                         (mt('times'),s['count']))
        closed = h(mt('pausedstate')) if e['closed'] not in ('','restored') else ''
        return mb_card(header,stats,facts,closed,f'<small>{h(mt("graph"))} · UTC</small>',graph,
                       mb_link(self.url(view='incidents',report=1),mt('report')))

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
            rows.append([link_stamp(e['start']),f'<b>{h(p["name"])}</b><small>{h(e["iface"]+" · "+e["target"])}</small>',
                         h(mt(e['kind'])),self.tone(status),self.duration(age),mb_link(detail,mt('detailslog'))])
        if q.get('report'):
            return mb_csv([mt('since')+' UTC',mt('server'),mt('name'),mt('target'),mt('type'),mt('status'),mt('duration'),mt('until')+' UTC'],records)
        table = mb_table([mt('since')+' UTC',mt('name'),mt('type'),mt('status'),mt('duration'),mt('details')],rows,mt('noresults'))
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
            fields = self.rules(current)+mb_div('mb-foot',mb_submit(mt('preview')))
            action = 'preview'
        else:
            changed = [(mt(k),self.rule_value(k,current[k])+' → '+self.rule_value(k,preview[k])) for k in MB_RULES if current[k]!=preview[k]]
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
            start = (mb_field('start',mt('since')+' · UTC',mb_clock(w['start']),kind='datetime-local',attrs='required')
                     if w['start']>self.now else h(link_stamp(w['start'])+' UTC'))
            when = mb_div('mb-cols',start,mb_field('finish',mt('until')+' · UTC',mb_clock(w['finish']),kind='datetime-local',attrs='required'))
        else:
            when = (mb_div('mb-pills',mb_link(self.url(later=''),mt('immediate'),'item' if q.get('later') else 'selected'),
                            mb_link(self.url(later=1),mt('schedule'),'selected' if q.get('later') else 'item')))
            if q.get('later'):
                when += mb_div('mb-cols',*(mb_field(k,mt(title)+' · UTC',mb_clock(self.now+delay),kind='datetime-local',attrs='required')
                          for k,title,delay in [('start','since',3600),('finish','until',7200)]))
            else:
                when += self.duration_fields()
        fields = when+mb_field('reason',mt('reason'),w['reason'] if w else '',attrs='maxlength="140" required')
        fields += mb_div('mb-box',h(mt('jobhint')),h(mt('workssoon')))+mb_div('mb-foot',mb_submit(mt('save') if w else mt('newjob')),cancel)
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
            return mb_csv([mt('server'),mt('scope'),mt('reason'),mt('since')+' UTC',mt('until')+' UTC',mt('plannedtime')],
                          [[w['iface'],w['label'],w['reason'],mb_clock(w['start']),mb_clock(w['finish']),self.duration(w['planned'])] for w in previous])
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
                             h(link_stamp(w['start'])+' – '+link_stamp(w['finish'])+' UTC')),h(w['reason']),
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
        tabs = ('overview','incidents','policy','work')
        current = {'analysis':'incidents','prefs':'overview'}.get(view,view)
        if current not in tabs:
            raise HTTPException(404)
        nav = '<nav class="cp-tabs">'+''.join(f'<a href="/monitor?view={key}" {"aria-current=page" if key==current else ""}>{h(mt(key))}</a>' for key in tabs)+'</nav>'
        failed,peers,events,works = [],[],[],[]
        data = {}
        more = False
        try:
            since = mb_time(q['since']) if q.get('since') and view in ('analysis','incidents') else None
        except ValueError:
            raise HTTPException(400) from None
        event_id = q.get('id','')
        if view=='analysis' and event_id and not (event_id.isascii() and event_id.isdigit() and len(event_id)<15):
            raise HTTPException(400)
        for iface in servers:
            if view=='prefs' or (self.ic and iface!=self.ic and view not in ('overview','incidents')):
                continue
            try:
                board = ctl('monitor-set',dict(action='read',view=view,interface=iface,period=self.period,since=since,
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
        elif not data:
            body = mb_card(h(mt('noresults')))
        elif view=='analysis':
            event = next((v for v in events if str(v['id'])==q.get('id') and v['name']==q.get('name')),None)
            body = self.analysis(peers,event)
        elif view=='overview':
            body = self.overview(peers,servers)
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
        return page(mt('board'),'<div id="mb-root"><div class="cp">'+nav+body+'</div></div>',self.req)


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
    if view.view=='overview':
        if view.prefs.get('keep',True):
            keys = ('server','search','sort','group','bad')
            if 'sort' in view.q:
                request.session['mb_filter'] = {k:view.q[k][:64] for k in keys if k in view.q}
            elif view.q.get('reset'):
                request.session.pop('mb_filter',None)
            elif not any(k in view.q for k in keys):
                view.q.update(request.session.get('mb_filter',{}))
                view.ic = view.q.get('server','')
        if 'period' not in view.q:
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
            auto = int(form['auto'])
            if auto not in (0,15,30,60,300) or form['period'] not in MB_PERIODS:
                raise HTTPException(400)
            request.session['mb_view'] = dict(auto=auto,period=form['period'],keep='keep' in form,
                                                cols=[k for k in MB_COLUMNS if k in form])
            if 'keep' not in form:
                request.session.pop('mb_filter',None)
            return RedirectResponse('/monitor',303)
        if not SERVER_RE.fullmatch(iface):
            raise HTTPException(400)
        data = dict(interface=iface,action=action,token=form.get('token',''))
        if action=='now':
            result = ctl('monitor-now',dict(interface=iface,selection={form['name']:form['revision']}))
            lang = lang_of(request)
            msg = monitor_result_html(result,lambda k:tr(lang,k),lang,False)
            readings = result.get('readings',{}).get(form['name'])
            if readings:
                request.session['mb_manual'] = [iface,form['revision'],result['at'],readings]
            else:
                request.session['mb_message'] = re.sub('<[^>]*>',' ',msg).strip()[:420]
            url = '/monitor?'+urlencode(dict(view='analysis',server=iface,name=form['name']))
            return RedirectResponse(url,303)
        if action in ('preview','policy'):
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
