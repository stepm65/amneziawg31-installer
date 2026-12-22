# Site-to-site views reuse the monitoring board controls and the existing server/client shells.
NX_FLAGS = ('maintenance','notify','one','blocked','back','quiet','mute','link','showip')
NX_NUM = ('interval','days','minimum','windows','silence','repeat','recover')
NX_RULE_KEYS = ('overlap','duplicate','pool','inactive','linux','stale','changedscan','active','notify','warnings','resolved')
NX_MAP = ('ip','status','pinglabel','loss','speed','hs','branches','hosts','showoff','remember')
NX_REPORT = ('conclusion','measure','routes','advice','events','version')


def nx_t(request):
    return lambda key:tr(lang_of(request),'nx_'+key).replace('{tz}',zone_mark())


def nx_tabs(items,active):
    return '<nav class="cp-tabs">'+''.join(
        f'<a href="{h(url)}" {"aria-current=page" if key==active else ""}>{h(label)}</a>'
        for key,label,url in items)+'</nav>'


def nx_view(*items):
    return mb_div('nx cp mb-stack',*items)


def nx_row(*items):
    return mb_div('cp-row',*items)


def nx_actions(*items):
    """Buttons sit on the right, the main one last."""
    return mb_div('nx-actions',*items)


def nx_detail(title,*items,opened=False):
    return ('<details class="nx-detail"'+(' open' if opened else '')+'><summary>'+h(title)+'</summary>'+
            mb_div('mb-stack',*items)+'</details>')


def nx_box(msg):
    return mb_div('mb-box',h(msg))


def nx_date(at):
    return mb_clock(at).replace('T',' ')+' '+zone_mark(at) if at else '—'


def nx_num(key,title,val,values,scale=1,zero='—'):
    return mb_field(key,title,val,[(n,str(n//scale) if n else zero) for n in values])


def nx_dot(nt,status):
    tone = {'both':'ok','one':'poor','blocked':'down','quiet':'poor','ok':'ok','down':'down',
            'poor':'poor','work':'work','lan':'lan','off':'off','halted':'down'}.get(status,'unknown')
    return f'<span class="mb-dot mb-{tone}">{h(nt(status))}</span>'


def nx_form(req,iface,op,body,**values):
    return ('<form action="/network-tools" method="post" class="mb-stack" data-nx-op="'+op+'">'+csrf(req)+
            mb_hidden(iface=iface,op=op,**values)+body+'</form>')


def nx_number(raw):
    if not re.fullmatch('[0-9]{1,15}',str(raw)):
        raise HTTPException(400)
    return int(raw)


def nx_read(iface,op,**params):
    return ctl('monitor-set',dict(interface=iface,action='nx-'+op,**params))


def nx_path(iface,name=''):
    base = '/servers/'+iface
    return base+'/clients/'+quote(name,safe='') if name else base+'/network'


def nx_pairs_url(iface,pid=0):
    return '/monitor?view=pairs&server='+iface+('&id='+str(pid) if pid else '')


def nx_refresh(nt,fields,scope):
    return ('<details class="nx-detail"><summary>'+h(nt('view' if scope=='map' else 'edit'))+'</summary>'
            f'<form class="mb-stack" data-nx-pref="{scope}">'+fields+
            nx_num('refresh',nt('refresh'),30,[0,15,30,60,300],zero=nt('manual'))+
            nx_actions(f'<button type="reset" class="btn btn-secondary">{h(nt("reset"))}</button>',mb_submit(nt('save')))+
            '</form></details>')


def nx_peers(req,iface,period='24h'):
    data = ctl('monitor-set',dict(interface=iface,action='read',view='analysis',period=period))
    view = MonitorView(req)
    for p in data['clients']:
        p['iface']=iface
        view.peer_status(p)
    return data


def nx_map(req,state,nt):
    iface = state['interface']
    data = nx_peers(req,iface)
    peers = {p['name']:p for p in data['clients']}
    nodes = []
    statuses = ('ok','poor','lan','down','work','unknown','off')
    for peer in state['clients']:
        name = peer['name']
        if name not in peers:
            continue
        p = peers[name]
        status = {'paused':'unknown','workstate':'work'}.get(p['vpn'],p['vpn'])
        if status=='ok' and p['worst'] in ('down','poor'):
            status='lan'
        path = p['path']
        diag = path+'/diagnostics'
        sample = p['sample']
        stats = peer.get('stats',{})
        def metric(key,value,unit=''):
            return (f'<div class="cp-line" data-nx-col="{key}"><small>{h(nt(key))}</small>'
                    f'<b>{h(str(value)+unit if value is not None else "—")}</b></div>')
        routes = []
        for net in map_lans(peer):
            rows = []
            for host in p['hosts']:
                addr = host['ip']
                if ipaddress.IPv4Address(addr) not in net:
                    continue
                m = p['state'].get(addr,{})
                rows.append(mb_div('nx-host',mb_link(diag+'?view=monitor&target='+addr,host['label']+' · '+addr),
                    nx_dot(nt,{'paused':'unknown','workstate':'work'}.get(p['statuses'][addr],p['statuses'][addr])),
                    h(str(m.get('avg') or '—')+' ms · '+str(m.get('loss','—'))+' % · '+nx_date(m.get('at'))),
                    h(str(p['cfg'].get('interval','—'))+' s · '+str(p['cfg'].get('packets',10))+' ICMP · Telegram '+nt('yes' if host.get('notify') else 'no')),
                    mb_link(diag+'?host='+addr+'#nx-smart',nt('now'))))
            routes.append('<details class="nx-net"><summary>'+str(net)+' · '+str(len(rows))+'</summary>'+
                          ''.join(rows)+mb_link(path+'?tab=settings',nt('addhost'))+'</details>')
        node = (f'<article data-name="{h(name)}" data-group="{h(p["group"])}" data-ip="{h(p["ip"])}" '
                f'data-state="{status}" data-net="{h(peer.get("routed_subnets",""))}" data-rx="{int(stats.get("received") or 0)}" '
                f'data-tx="{int(stats.get("sent") or 0)}" class="nx-node"><div class="nx-head">'+
                nx_row(icon('network',18),mb_link(path,name))+f'<small data-nx-col="ip">{h(p["ip"])}</small>'+
                f'<div data-nx-col="status">{nx_dot(nt,status)}</div>'+metric('pinglabel',sample.get('avg'),' ms')+
                metric('loss',sample.get('loss'),' %')+metric('speed','—')+metric('hs',nx_date(p['handshake']))+
                nx_detail(nt('open'),h(p['group'] or '—'),mb_link(diag+'?view=quality',nt('quality')),
                    mb_link(path+'?tab=network',nt('lans')),mb_link(path+'?tab=config',nt('config')),
                    mb_link(nx_path(iface)+'?view=route&a='+quote(name),nt('checkpath')),mb_link(diag,nt('diag')))+
                '</div>'+('' if not routes else '<details class="nx-branch" open><summary>'+h(nt('lans'))+
                '</summary>'+''.join(routes)+'</details>')+'</article>')
        nodes.append(node)
    prefs = nx_refresh(nt,mb_div('mb-cols',mb_field('layout',nt('layout'),'auto',[(k,nt(k)) for k in ('auto','tb','lr')]),
              mb_field('zoom',nt('zoom'),'fit',[('fit',nt('fit')),('100','100 %'),('last',nt('last'))]))+
              mb_div('mb-cols',*(mb_check(k,nt(k),k not in ('hs','hosts','showoff')) for k in NX_MAP)),'map')
    groups = sorted({p['group'] for p in peers.values() if p['group']})
    filters = ('<form class="mb-stack" data-nx-filter>'+mb_div('mb-cols',mb_field('group',nt('group'),'', [('',nt('all'))]+[(g,g) for g in groups]),
               mb_field('search',nt('search'),req.query_params.get('client','')))+
               nx_row(*(mb_check('state',nt(k)).replace('value="1"',f'value="{k}"') for k in statuses))+
               nx_row(mb_check('only',nt('only')),mb_check('keep',nt('keep')))+nx_actions(
               '<button type="reset" class="btn btn-secondary">'+h(nt('reset'))+'</button>',mb_submit(nt('apply')))+'</form>')
    find = ('<form class="mb-stack" data-nx-find>'+mb_field('host',nt('find'),'',
            attrs='placeholder="10.10.11.20" required')+mb_div('cp-line',mb_check('visible',nt('visible')),nx_actions(mb_submit(nt('find'),'search')))+
            '<output aria-live="polite"></output></form>')
    def btn(key,label):
        return f'<button type="button" class="btn btn-secondary" data-nx-tool="{key}">{h(label)}</button>'
    return mb_card(mb_title(nt('topology'),'network',nx_row(nx_detail(nt('filters'),filters),nx_detail(nt('find'),find))),
        nx_row(*(nx_dot(nt,k) for k in statuses),'<span data-nx-time>'+nx_date(int(time.time()))+'</span>'),
        '<div class="nx-pan"><div class="nx-tree">'+mb_div('nx-root',icon('server',24),h(iface),
            f'<small>{h(state.get("server_ip") or str(ipaddress.ip_network(state["subnet"])[1]))} · UDP {state["port"]}</small>')+mb_div('nx-branches',*nodes)+'</div></div>',
        mb_div('cp-line',nx_row(btn('minus','−'),'<output data-nx-scale>100 %</output>',btn('plus','+'),btn('fit',nt('fit'))),
               nx_row('<span data-nx-total></span>',btn('full',nt('full')))),prefs,nx_box(nt('hint')))


def nx_network(req,state,content):
    if not is_admin(req):
        return content
    nt = nx_t(req)
    iface = state['interface']
    q = req.query_params
    view = q.get('view','list')
    nav = nx_tabs([(k,nt(k),nx_path(iface)+'?view='+k) for k in ('list','map','route','issues')],view)
    if view=='list':
        return nx_view(nav)+content
    if view=='map':
        body = nx_map(req,state,nt)
    elif view=='route':
        body = nx_route(req,iface,state['clients'],nt,dict(q))
    elif view=='issues':
        body = nx_issues(req,iface,nt)
    else:
        raise HTTPException(404)
    return nx_view(nav,body)


def nx_endpoints(nt,peers,q):
    clients = [(p['name'],p['name']+' · '+p['ip']) for p in peers if p['enabled']]
    nets = {p['name']:[str(n) for n in map_lans(p)] for p in peers if p['enabled']}
    first = q.get('a') or next(iter(nets),'')
    other = next((name for name in nets if name!=first),'')
    def side(key,name,title):
        return mb_div('mb-stack',mb_field(key,nt(title),name,clients),
            mb_field(key+'net',nt('net'),q.get(key+'net'),[(s,s) for s in nets.get(name,[])]),
            mb_field(key+'ip',nt('host'),q.get(key+'ip',''),attrs='maxlength="15"'))
    return (f'<div class="mb-stack" data-nx-nets="{h(json.dumps(nets))}">'+
            mb_field('kind',nt('kind'),q.get('kind','vpn'),[('vpn',nt('vpn')),('lan',nt('nets')),('hosts',nt('devices'))])+
            mb_div('mb-cols',side('a',first,'first'),side('b',q.get('b') or other,'second'))+
            f'<button type="button" class="btn btn-secondary" data-nx-swap>{h(nt("swap"))}</button></div>')


def nx_route(req,iface,peers,nt,q):
    if sum(bool(p['enabled']) for p in peers)<2:
        return nx_box(nt('two'))
    actions = nx_actions(f'<button type="button" class="btn btn-secondary" data-nx-savepair>{h(nt("savepair"))}</button>',mb_submit(nt('checkpath'),'play'))
    opts = nx_detail(nt('options'),mb_field('direction',nt('direction'),'both',[(k,nt(k)) for k in ('both','out','in')]),
        mb_div('mb-cols',nx_num('seconds',nt('seconds'),15,[15,30,60,120]),nx_num('count',nt('count'),10,[10,20,50])),
        *(mb_check(k,nt(k),True) for k in ('routes','firewall','ping')))
    return mb_card(mb_title(nt('path'),'route',mb_link(nx_pairs_url(iface),nt('pairs'))),
            nx_form(req,iface,'route',nx_endpoints(nt,peers,q)+opts+nx_box(nt('note'))+actions)+nx_result(nt))


def nx_result(nt):
    keys = ('running','error','busy','offline','changed','both','one','empty','emptyhint','none','out','in',
            'ping','routes','packets','bytes','time','unknown','yes','no','loss','conclusion','smartok','vpnfail',
            'lanfail','blocked','advice','partial','forward','vpn','host','noroute','onehint','firewall','report','noactive')
    labels = json.dumps({k:nt(k) for k in keys},ensure_ascii=False)
    return (f'<div class="mb-stack" data-nx-result="{h(labels)}" hidden><progress max="1"></progress>'
            '<div class="mb-stack" role="status"></div>'+nx_actions(*(
            f'<button type="button" class="btn btn-secondary" data-nx-do="{k}">{h(nt(k))}</button>'
            for k in ('stop','extend','report')))+ '</div>')


def nx_watch_fields(nt,item):
    opts = item.get('opts',{})
    def check(k):
        return mb_check(k,nt(k),opts.get(k,k not in ('notify','quiet','showip')))
    return (mb_field('label',nt('label'),item.get('label',''),attrs='required maxlength="80"')+
        mb_div('mb-cols',nx_num('interval',nt('interval'),opts.get('interval',60),[60,300,900],60),
               nx_num('days',nt('days'),opts.get('days',7),[1,7,30]))+
        nx_detail(nt('options'),mb_div('mb-cols',*(mb_field(k,nt(k),opts.get(k,v),kind='number',
                  attrs='min="1" required') for k,v in [('minimum',10),('windows',3)])),
                  nx_num('silence',nt('silence'),opts.get('silence',0),[0,300,900,1800,3600],60,nt('never')),
                  check('maintenance'),nx_box(nt('emptyhint')))+
        nx_detail('Telegram',check('notify'),mb_div('mb-cols',*(check(k) for k in NX_FLAGS[2:])),
              mb_div('mb-cols',nx_num('repeat',nt('repeat'),opts.get('repeat',1800),[0,900,1800,3600],60,nt('never')),
                     nx_num('recover',nt('recover'),opts.get('recover',2),[1,2,3]))))


def nx_pair_status(pair):
    state = pair['state']
    if pair.get('removed'):
        return 'archived'
    if pair.get('halted'):
        return 'halted'
    if pair['until']>time.time():
        return 'work'
    if time.time()-state.get('at',0)>pair['opts']['interval']+90:
        return 'unknown'
    return state.get('warning') or state.get('status','unknown')


def nx_why(nt,pair):
    halted = pair['halted']
    text = nt('why_'+halted['why'])
    return text.format(name=halted.get('name',''),to=halted.get('to',''))


def nx_flows(sample):
    return ' / '.join(('≥ ' if sample.get('rough') else '')+str(f[0]) for f in sample.get('flows',[])) or '—'


def nx_pair_detail(view,nt,p):
    req,iface,pid = view.req,p['iface'],p['id']
    url = nx_pairs_url(iface,pid)
    def form(op,*body):
        return nx_form(req,iface,op,''.join(body),id=pid,rev=p['rev'])
    params = {k:p[k] for k in ('a','b','aip','bip','anet','bnet','kind')}
    title = p['a']+' · '+p['left']+' ↔ '+p['b']+' · '+p['right']
    samples = nx_read(iface,'history',id=pid,period=view.period)['samples']
    if view.q.get('csv'):
        return mb_csv([nt('time'),nt('status'),'→','←','→ B','← B',f'→ {zone_mark()}',f'← {zone_mark()}'],(
            [nx_date(s['at']),nt(s.get('warning') or s['status'])]+
            [nx_date(f[i]) if i==2 else ('≥ ' if s.get('rough') else '')+str(f[i]) for i in range(3) for f in s.get('flows',[])] for s in samples))
    page_no = nx_number(view.q.get('page','0'))
    rows = []
    for s in samples[page_no*48:(page_no+1)*48]:
        lines = [[h(p['a']+' → '+p['b'] if i==0 else p['b']+' → '+p['a']),('≥ ' if s.get('rough') else '')+str(f[0]),('≥ ' if s.get('rough') else '')+str(f[1]),nx_date(f[2])]
                 for i,f in enumerate(s.get('flows',[]))]
        rows.append([nx_detail(nx_date(s['at']),mb_table([nt('direction'),nt('packets'),nt('bytes'),nt('lastseen')],lines,nt('none'))),
                     nx_dot(nt,s.get('warning') or s['status']),nx_flows(s)])
    pages = nx_row(*(mb_link(view.url(page=n),label) for n,label in [(page_no-1,'‹'),(page_no+1,'›')] if 0<=n*48<len(samples)))
    chart = ''.join(f'<a href="{h(view.url(page=i//48))}" title="{nx_date(s["at"])} · {h(nt(s["status"]))}" '
                    f'class="mb-{dict(both="ok",one="poor",work="work").get(s["status"],"unknown")}"></a>'
                    for i,s in reversed(list(enumerate(samples[:144]))))
    notice = ''
    if p.get('halted'):
        why,who = p['halted']['why'],p['halted'].get('name','')
        fix = (form('renew',nx_actions(mb_submit(nt('renew'),'restart'))) if why=='address' else
               nx_actions(mb_link(nx_path(iface,who),who,'btn btn-secondary','users')) if why=='disabled' else
               nx_actions(mb_link(nx_path(p['halted']['to'],who),p['halted']['to']+' · '+who,'btn btn-secondary','users')) if why=='moved' else '')
        notice = mb_div('cp-notice',h(nx_why(nt,p)))+fix
    body = mb_card(mb_title(p['label'],'route',nx_dot(nt,nx_pair_status(p))),h(title),notice,nx_row(
               *(mb_link(url+'&period='+k,k,'btn btn-primary' if k==view.period else 'btn btn-secondary') for k in MB_PERIODS),
               mb_link(view.url(csv=1),'CSV'),mb_link(nx_path(iface)+'?view=route&'+urlencode(params),nt('checkpath'))),
               mb_div('nx-chart',chart),nx_row(*(nx_dot(nt,k) for k in ('both','one','empty','work'))),
               mb_table([nt('time'),nt('status'),nt('counts')],rows,nt('none')),pages,mb_link(nx_pairs_url(iface),nt('pairs')))
    if p.get('removed'):
        return body
    pause = (form('pause',mb_hidden(duration=0),mb_div('cp-line',h(nx_date(p['until'])+' · '+p['reason']),mb_submit(nt('resume'),'play')))
             if p['until']>time.time() else '')
    return body+mb_card(nx_detail(nt('edit'),form('save',mb_hidden(**params),nx_watch_fields(nt,p),mb_submit(nt('save')))),
            nx_detail(nt('pause'),pause,form('pause',mb_field('duration',nt('pause'),1800,[(1800,'30 min'),(3600,'1 h'),(-1,nt('until'))]),
                mb_field('until',nt('until'),kind='datetime-local'),mb_field('reason',nt('reason'),attrs='required maxlength="120"'),
                mb_submit(nt('pause'),'clock',False))),
            nx_detail(nt('remove'),form('delete',nx_box(nt('confirmremove')),mb_check('keep',nt('archive'),True),
                mb_submit(nt('remove'),'trash',False))))


def nx_filters(nt,view,servers,groups=()):
    return ('<form method="get" class="mb-stack" data-nx-query>'+mb_hidden(view=view.view)+
            mb_div('mb-cols',mb_field('server',nt('server'),view.ic,[('',nt('all'))]+[(i,i) for i in servers]),
            mb_field('group',nt('group'),view.q.get('group'),[('',nt('all'))]+[(g,g) for g in sorted(groups) if g])
            if view.view=='sites' else mb_field('search',nt('search'),view.q.get('search','')),
            mb_field('period',nt('period'),view.period,[(k,k) for k in MB_PERIODS]),
            mb_field('state',nt('status'),view.q.get('state'),[('',nt('all'))]+[(k,nt(k)) for k in
                ('both','one','empty','unknown','halted','blocked','quiet','work','archived')]) if view.view=='pairs' else
            mb_check('keep',nt('keep'),'keep' in view.q))+nx_actions(mb_link('/monitor?view='+view.view,nt('reset')),mb_submit(nt('apply'),'search'))+'</form>')


def nx_pairs(view,servers,nt):
    q,iface = view.q,view.ic
    if not servers:
        return nx_box(nt('none'))
    if q.get('new'):
        iface = iface or servers[0]
        peers = ctl('list',dict(interface=iface))['clients']
        return mb_card(mb_title(nt('add'),'plus'),nx_row(*(mb_link(nx_pairs_url(i)+'&new=1',i,
            'btn btn-primary' if i==iface else 'btn btn-secondary') for i in servers)),
            nx_form(view.req,iface,'save',nx_endpoints(nt,peers,q)+nx_watch_fields(nt,{})+mb_submit(nt('savepair')))
            if sum(bool(p['enabled']) for p in peers)>=2 else nx_box(nt('two')))
    pairs = [dict(p,iface=i) for i in servers if not iface or i==iface for p in nx_read(i,'pairs')['pairs']]
    if q.get('id') and iface:
        p = next((p for p in pairs if p['id']==nx_number(q['id'])),None)
        if not p:
            raise HTTPException(404)
        return nx_pair_detail(view,nt,p)
    rows,totals = [],[]
    for p in sorted(pairs,key=lambda p:(p.get('removed',0),p['label'])):
        status = nx_pair_status(p)
        if q.get('state') and q['state']!=status:
            continue
        label = ' · '.join(p[k] for k in ('iface','label','a','left','b','right'))
        if q.get('search','').lower() not in label.lower():
            continue
        if status!='archived':
            totals.append(status)
        rows.append([mb_link(nx_pairs_url(p['iface'],p['id']),label),nx_dot(nt,status)+(
                         f'<small>{h(nx_why(nt,p))}</small>' if status=='halted' else ''),
                     nx_flows(p['state']),nx_date(p['state'].get('last'))])
    return mb_card(mb_title(nt('watch'),'route',mb_link(nx_pairs_url(iface)+'&new=1',nt('add'),'btn btn-primary','plus')),
            nx_filters(nt,view,servers),mb_stats((nt('pairs'),len(totals)),*((nt(k),totals.count(k)) for k in ('both','one','empty'))),
            mb_table([nt('pair'),nt('status'),nt('counts'),nt('lastseen')],rows,nt('none')),nx_box(nt('emptyhint')))


def nx_issues(req,iface,nt):
    result = nx_read(iface,'issues')
    rules = result['rules']
    def controls(keys):
        return mb_div('mb-cols',*(mb_check(k,nt(k),rules['changed' if k=='changedscan' else k]) for k in keys))
    fields = (controls(NX_RULE_KEYS[:8])+nx_num('period',nt('schedule'),rules['period'],[0,900,3600,21600,86400],60,nt('manual'))+
              nx_detail('Telegram',controls(NX_RULE_KEYS[8:]))+mb_submit(nt('save')))
    rows = []
    for issue in result['items']:
        key = issue['kind']
        path = nx_path(iface,issue['name'])
        rows.append([nx_detail(nt(key),h(' · '.join(v for v in (issue['name'],issue['net'],issue['other'],issue['detail']) if v)),
                       nx_row(mb_link(path+'?tab=network',nt('lans')),mb_link(path+'/diagnostics',nt('diag')))),
                     mb_link(path,issue['name']),h(issue['net']),h(issue['other']+' '+issue['detail'])])
    return mb_card(mb_title(nt('analysis'),'route',nx_form(req,iface,'scan',mb_submit(nt('run'),'play'))),
           nx_row(nx_date(result['at']),mb_link('/network-tools.csv?server='+iface,'CSV')),
           mb_table([nt('issues'),nt('client'),nt('net'),'Linux / AllowedIPs'],rows,nt('noissues' if result['at'] else 'none')),
           nx_detail(nt('rules'),nx_form(req,iface,'rules',fields)))


def nx_logs(req,nt):
    q = req.query_params
    servers = [i['interface'] for i in server_list()]
    iface = q.get('server','')
    start = mb_time(q['since']) if q.get('since') else int(time.time())-MB_SECONDS.get(q.get('period','7d'),604800)
    end = mb_time(q['until'])+59 if q.get('until') else int(time.time())
    for i in servers:
        if iface and i!=iface:
            continue
        for item in nx_read(i,'log')['logs']:
            changes = [k for k,v in item['before'].items() if v!=item['after'][k]]
            if item['reason']:
                changes.append('restore')
            if (start<=item['at']<=end and (not q.get('files') or item['affected'])
                    and (not q.get('field') or q['field'] in changes)
                    and q.get('actor','').lower() in item['actor'].lower()
                    and q.get('client','').lower() in item['name'].lower()):
                yield [nx_date(item['at']),item['actor'],i,item['name'] or i,', '.join(nt(k) for k in changes),item['id']]


def nx_log_detail(req,nt,iface,pid,stage):
    if not SERVER_RE.fullmatch(iface):
        raise HTTPException(400)
    result = nx_read(iface,'log',id=pid)['logs']
    if not result:
        raise HTTPException(404)
    item = result[0]
    name = item['name']
    current = item.get('current') or name
    url = '/maintenance?tab=audit&network=1&server='+iface+'&id='+str(pid)
    before,after = item['before'],item['after']
    rows = [[h(nt(k)),h(str(v) or '—'),h(str(after[k]) or '—')] for k,v in before.items()]
    for left,right,key in [(after,before,'added'),(before,after,'removed')]:
        diff = set(left.get('routed_subnets','').split(','))-set(right.get('routed_subnets','').split(','))
        if diff-{''}:
            rows.append([h(nt(key)),'—',h(', '.join(sorted(diff-{''})))])
    clients = {p['name']:p for p in ctl('list',dict(interface=iface))['clients']}
    affected = []
    for a in item['affected']:
        p = clients.get(a['name'])
        affected.append([mb_link(nx_path(iface,a['name'])+'?tab=config',a['name']) if p else h(a['name']),
            h(', '.join(a['reasons'])),nx_date(p.get('issued_at')) if p else '—',
            h(nt('stale') if p and p.get('config_stale') else '—')])
    preview = ''
    if set(before)=={'ip','address_mask','routed_subnets'}:
        preview = mb_link(url+'&stage=preview',nt('preview'),'btn btn-secondary','restart')
        if stage in ('preview','confirm'):
            try:
                impact = nx_read(iface,'preview',id=pid)
            except RuntimeError as exc:
                return mb_card(mb_title(nt('preview')),nx_box(controller_message(lang_of(req),exc)),mb_link(url,nt('backto')))
            action = mb_link(url+'&stage=confirm&review='+quote(impact['review']),nt('restore'),'btn btn-primary')
            if stage=='confirm':
                if req.query_params.get('review')!=impact['review']:
                    return nx_box(nt('changed'))
                action = nx_form(req,iface,'restore',mb_field('reason',nt('reason'),attrs='required maxlength="120"')+
                    mb_field('confirm',nt('confirm')+' · '+current,attrs='required')+mb_check('accept',nt('accept'))+
                    mb_submit(nt('restore'),'restart',False),id=pid,review=impact['review'])
            return mb_card(mb_title(nt('preview')+' · '+current),nx_box(nt('safe')),
                mb_table([nt('what'),nt('before'),nt('after')],[[a,c,b] for a,b,c in rows[:3]],nt('none')),
                nx_box(nt('affected')+' · '+(', '.join(a['name'] for a in impact['affected']) or '—')),
                nx_actions(mb_link(url,nt('backto')),action) if stage=='preview' else action+mb_link(url,nt('backto')))
    return mb_card(mb_title(nt('compare')+' · '+(name+(' → '+current if current!=name else '') or iface),'clock'),h(' · '.join(filter(None,[nx_date(item['at']),item['actor'],item['reason']]))),
        mb_table([nt('what'),nt('before'),nt('after')],rows,nt('none')),
        nx_detail(nt('affected')+' · '+str(len(affected)),mb_table([nt('client'),nt('what'),nt('issued'),nt('status')],affected,nt('none')),
            nx_box(nt('issuehint')),opened=True),nx_row(preview,mb_link('/maintenance?tab=audit&network=1',nt('backto'))))


def nx_audit(req,translate):
    if not is_admin(req):
        return audit_tab(req,translate)
    nt = nx_t(req)
    q = req.query_params
    url = '/maintenance?tab=audit'
    nav = nx_tabs([('audit',nt('audit'),url),('log',nt('log'),url+'&network=1')],'log' if q.get('network') else 'audit')
    if not q.get('network'):
        return nx_view(nav)+audit_tab(req,translate)
    if q.get('id'):
        return nx_view(nav,nx_log_detail(req,nt,q.get('server',''),nx_number(q['id']),q.get('stage')))
    fields = ('ip','address_mask','routed_subnets','allowed','mode','client_subnet','client_to_client','uplink','subnet','private_access','mss_clamp','mtu','name','restore')
    filters = ('<form class="mb-stack" method="get" action="/maintenance">'+mb_hidden(tab='audit',network=1)+
        mb_div('mb-cols',mb_field('server',nt('server'),q.get('server'),[('',nt('all'))]+[(s['interface'],s['interface']) for s in server_list()]),
        mb_field('field',nt('what'),q.get('field'),[('',nt('all'))]+[(k,nt(k)) for k in fields]),
        mb_field('client',nt('client'),q.get('client','')),mb_field('actor',nt('actor'),q.get('actor','')),
        mb_field('period',nt('period'),q.get('period','7d'),[(k,k) for k in MB_PERIODS]),mb_check('files',nt('files'),'files' in q),
        *(mb_field(k,nt(k),q.get(k,''),kind='datetime-local') for k in ('since','until')))+mb_submit(nt('apply'))+'</form>')
    rows = []
    for stamp,actor,iface,name,what,pid in sorted(nx_logs(req,nt),reverse=True):
        rows.append([stamp,h(actor),h(iface+' · '+name),h(what),mb_link(url+'&network=1&server='+iface+'&id='+str(pid),nt('compare'))])
    return nx_view(nav,mb_card(mb_title(nt('log'),'clock',mb_link('/network-tools.csv?'+urlencode(dict(q)),'CSV')),
        nx_box(nt('restored')) if q.get('done') else '',nx_detail(nt('filters'),filters),
        mb_table([nt('time'),nt('actor'),nt('target'),nt('what'),''],rows,nt('none')),nx_box(nt('older'))))


@app.get('/network-tools.csv')
def nx_csv(request: Request):
    require_admin(request)
    nt = nx_t(request)
    q = request.query_params
    if q.get('network'):
        return mb_csv([nt(k) for k in ('time','actor','server','target','what')]+['ID'],nx_logs(request,nt))
    iface = q.get('server','')
    if not SERVER_RE.fullmatch(iface):
        raise HTTPException(400)
    return mb_csv([nt('what'),nt('client'),nt('net'),nt('target'),'Linux / AllowedIPs'],
        ([nt(i['kind']),i['name'],i['net'],i['other'],i['detail']] for i in nx_read(iface,'issues')['items']))


def nx_sites(view,servers,nt):
    peers,groups,events,issues,recent,pairs = [],set(),[],[],[],[]
    for iface in servers:
        if view.ic and iface!=view.ic:
            continue
        data = nx_peers(view.req,iface,view.period)
        summary = nx_read(iface,'summary')
        groups.update(p['group'] for p in data['clients'])
        clients = {p['name']:p for p in data['clients'] if (not view.q.get('group') or p['group']==view.q['group'])
                   and (p['enabled'] or 'showoff' in view.q)}
        peers.extend(clients.values())
        events.extend(dict(e,iface=iface) for e in data['events'] if not e['finish'] and e['name'] in clients)
        pairs.extend(dict(p,iface=iface) for p in summary['pairs'] if not p.get('removed') and
                     (p['a'] in clients or p['b'] in clients))
        recent.extend(dict(e,iface=iface) for e in summary['recent'] if e['at']>=view.now-MB_SECONDS[view.period]
                      and (not e['name'] or e['name'] in clients))
        policy = summary['policy']
        issues.extend([mb_link(nx_path(iface)+'?view=issues',iface+' · '+e['name']),h(nt(e['kind'])),h(e['net']),nx_date(policy['at'])]
                      for e in policy['items'] if e['name'] in clients and e['kind']!='stale')
        if not policy['at']:
            issues.append([mb_link(nx_path(iface)+'?view=issues',iface),h(nt('none')),'—','—'])
    cards,networks,missing,files = [],[],[],[]
    active = bad = total = 0
    for p in peers:
        live = p['enabled'] and 0<p['handshake'] and 0<=view.now-p['handshake']<=180
        active+=int(live)
        uptime = f'{p["up"]:.2f} %' if p['up'] is not None else '—'
        status = {'paused':'unknown','workstate':'work'}.get(p['vpn'],p['vpn'])
        path = p['path']
        cards.append([mb_link(path+'/diagnostics',p['iface']+' · '+p['name']),nx_dot(nt,status),nx_date(p['handshake']),
                      h(str(p['sample'].get('avg') or '—')),uptime])
        if p.get('stale'):
            files.append([mb_link(path+'?tab=config',p['name']),nx_date(p.get('issued')),h(nt('stale'))])
        for net in map_lans(p):
            total+=1
            targets = [host['ip'] for host in p['hosts'] if ipaddress.IPv4Address(host['ip']) in net]
            problem = status in ('poor','down')
            untested = not targets or all(p['statuses'][ip] not in ('ok','down','poor') for ip in targets)
            broken = [ip for ip in targets if p['statuses'][ip] in ('poor','down')]
            if problem or broken or untested:
                bad+=int(bool(problem or broken))
                dest = networks if problem or broken else missing
                dest.append([mb_link(path+'?tab=network',p['name']),str(net),nx_dot(nt,status if problem else 'lan' if broken else 'unknown'),
                             mb_link(path+'/diagnostics?view=monitor',', '.join(broken) or nt('quality'))])
    def section(key,labels,rows,extra=''):
        return f'<div data-nx-col="{key}">'+nx_detail(nt(key)+' · '+str(len(rows)),mb_table(labels,rows,nt('none')),extra,
                              opened=bool(rows) and key in ('events','problems','log'))+'</div>'
    options = ('tunnels','uptime','problems','issues','stale','log','events','showoff','workshow','critical','separate')
    prefs = nx_refresh(nt,mb_div('mb-cols',*(mb_check(k,nt(k),k!='showoff') for k in options)),'sites')
    def event_row(e):
        url = '/monitor?'+urlencode(dict(view='analysis',server=e['iface'],name=e['name'],id=e['id']))
        return [mb_link(url,e['iface']+' · '+e['name']),h(e['target']),h(view.mt(e['kind'])),nx_date(e['start'])]
    events.sort(key=lambda e:(e['kind']=='down' and 'chronological' not in view.q,e['start']),reverse=True)
    label = [nt('client'),nt('net'),nt('status'),nt('open')]
    planned = [[mb_link(p['path'],p['name']),nx_date(p['until'])] for p in peers if p['until']]
    pairrows = [[mb_link(nx_pairs_url(p['iface'],p['id']),p['label']),nx_dot(nt,nx_pair_status(p)),nx_flows(p['state'])] for p in pairs]
    return mb_card(mb_title(nt('sites'),'activity',nx_date(view.now)),nx_filters(nt,view,servers,groups),prefs,
        mb_stats((nt('tunnels'),f'{active} / {len(peers)}'),(nt('both'),f'{sum(nx_pair_status(p)=="both" for p in pairs)} / {len(pairs)}'),
                 (nt('problems'),f'{bad} / {total}'),(nt('events'),len(events))),
        section('events',[nt('client'),nt('target'),nt('status'),nt('since')],[event_row(e) for e in events],mb_link('/monitor?view=incidents',nt('open'))),
        section('problems',label,networks+(missing if 'combined' in view.q else [])),section('separate',label,missing),
        section('workshow',[nt('client'),nt('until')],planned),
        section('pairs',[nt('pair'),nt('status'),nt('counts')],pairrows),
        section('tunnels',[nt('client'),nt('status'),nt('hs'),'ms',nt('uptime')],cards,mb_link('/monitor?view=pairs',nt('pairs'))),
        section('issues',[nt('client'),nt('what'),nt('net'),nt('time')],issues),
        section('stale',[nt('client'),nt('issued'),nt('status')],files),
        section('log',[nt('time'),nt('actor'),nt('target')],[[nx_date(e['at']),h(e['actor']),
            mb_link('/maintenance?tab=audit&network=1&server='+e['iface']+'&id='+str(e['id']),e['iface']+' · '+e['name'])]
            for e in sorted(recent,key=lambda x:-x['at'])[:10]],mb_link('/maintenance?tab=audit&network=1',nt('log'))))


def nx_monitor(view,servers,nav):
    nt = nx_t(view.req)
    try:
        body = (nx_sites if view.view=='sites' else nx_pairs)(view,servers,nt)
    except RuntimeError as exc:
        return error_page(view.req,nt('error'),exc)
    if isinstance(body,Response):
        return body
    return page(view.mt('board'),nx_view(nav,body),view.req)


def nx_smart(req,state,peer):
    nt = nx_t(req)
    iface,name = state['interface'],peer['name']
    hosts = mb_hosts(peer.get('monitor') or {})
    path = nx_path(iface,name)+'/diagnostics'
    addr = req.query_params.get('host','')
    hints = ''.join(f'<option value="{h(v["ip"])}">{h(v["label"])}</option>' for v in hosts)
    options = (mb_div('mb-cols',mb_field('aip',nt('host'),addr or (hosts[0]['ip'] if hosts else ''),
               attrs='list="nx-hosts" maxlength="15"'),nx_num('count',nt('count'),10,[10,20,50]))+
               f'<datalist id="nx-hosts">{hints}</datalist>'+
               nx_row(*(mb_check(k,nt(k),True) for k in ('hs','ping','routes','firewall','hosts','config')))+
               nx_row(mb_link(path+'?view=mtu',nt('mtu')),mb_link(path+'?view=udp','UDP'),mb_link(nx_path(iface)+'?view=route&a='+quote(name),nt('checkpath')))+
               mb_field('platform',nt('platform'),'micro',[(k,v) for k,v in [('micro','MikroTik'),('linuxhelp','Linux'),('openwrt','OpenWrt')]])+
               mb_check('remember',nt('rememberclient'))+mb_submit(nt('run'),'play'))
    info = dict(hs=nx_date((peer.get('stats') or {}).get('handshake')),config=nt('stale') if peer.get('config_stale')
                else nt('ok') if peer.get('has_export') else nt('none'),version=panel_version(),vpn=peer['ip'])
    report = nx_detail(nt('report'),nx_row(*(mb_check(k,nt('recent' if k=='events' else k),k!='events') for k in NX_REPORT)),
             nx_row(mb_check('redact',nt('redact'),True),mb_field('format',nt('report'),'txt',[('txt','TXT'),('json','JSON')])),
             '<pre data-nx-preview></pre>')
    return ('<div class="nx mb-stack" id="nx-smart" data-cp="summary" data-info="'+h(json.dumps(info))+'">'+
        nx_detail(nt('smart'),nx_form(req,iface,'smart',options,a=name),
            nx_result(nt),nx_detail(nt('advice'),*(f'<p data-nx-os="{k}">{h(nt(k))} {h(nt("gateway"))}</p>'
            for k in ('micro','linuxhelp','openwrt')),opened=True),report,opened=bool(addr))+'</div>')


@app.post('/network-tools')
async def nx_update(request: Request):
    require_admin(request)
    form = await request.form()
    require_csrf(request,form.get('csrf',''))
    op,iface = form.get('op'),form.get('iface','')
    if not SERVER_RE.fullmatch(iface) or op not in ('route','smart','scan','rules','restore','pause','delete','save','renew'):
        raise HTTPException(400)
    nt = nx_t(request)
    try:
        data = dict(interface=iface,action='nx-'+op)
        if op in ('save','route','smart'):
            data.update({k:form.get(k,'') for k in ('a','b','aip','bip','anet','bnet','kind')})
        if op in ('route','smart'):
            data.update(count=int(form['count']),ping='ping' in form,lan='hosts' in form,routes='routes' in form,
                        firewall='firewall' in form,token=form.get('token',''))
            if op=='smart' and not data['lan']:
                data['aip']=''
            result = ctl('monitor-now',data)
            if op=='smart' and form.get('events'):
                result['events'] = [dict(kind=e['kind'],start=e['start'],finish=e['finish']) for e in
                    ctl('monitor-set',dict(interface=iface,action='read',view='incidents',period='1h'))['events']
                    if e['name']==data['a'] and e['start']>=time.time()-900]
            return JSONResponse(result,headers={'Cache-Control':'no-store'})
        data.update(id=nx_number(form.get('id',0)),rev=form.get('rev',''))
        if op=='rules':
            data['rules'] = dict({'changed' if k=='changedscan' else k:k in form for k in NX_RULE_KEYS},period=int(form['period']))
        elif op=='save':
            data.update(label=form['label'],opts=dict({k:k in form for k in NX_FLAGS},**{k:int(form[k]) for k in NX_NUM}))
        elif op=='delete':
            data.update(keep='keep' in form)
        elif op=='pause':
            duration = int(form['duration'])
            until = mb_time(form['until']) if duration==-1 else int(time.time())+duration if duration else 0
            data.update(until=until,reason=form.get('reason',''))
        elif op=='restore':
            data.update(review=form['review'],confirm=form['confirm'],accept='accept' in form,reason=form['reason'])
        result = ctl('monitor-set',data)
        if op=='restore':
            audit_event('client_modified',iface+'/'+result['name'])
            url = '/maintenance?tab=audit&network=1&done=1&server='+iface
        elif op in ('rules','scan'):
            url = nx_path(iface)+'?view=issues'
        else:
            url = nx_pairs_url(iface,result.get('id',0) if op!='delete' else 0)
        if op not in ('restore','scan'):
            audit_event('monitor_changed',iface+' · '+op+' #'+str(result.get('id',data['id'])))
        return RedirectResponse(url,303)
    except (ValueError,RuntimeError,KeyError,OverflowError) as exc:
        if op in ('route','smart'):
            return JSONResponse({'error':controller_message(lang_of(request),exc)},status_code=400)
        return error_page(request,nt('error'),exc)
