def monitor_configure(con,data):
    action = data['action']
    now = int(_time.time())
    if str(action).startswith('nx-'):
        return nx_configure(con,data,now)
    rows,policy = peer_rows(con),monitor_policy(con)
    token = monitor_token(rows,policy)
    if action=='read':
        return monitor_board(con,rows,policy,token,data,now)
    if action=='health':
        opts = data.get('prefs')
        if (not isinstance(opts,dict) or set(opts)!=set(MON_HEALTH)
                or any(type(opts[k]) is not type(v) for k,v in MON_HEALTH.items())
                or not 1<=opts['cycles']<=30 or not 1<=opts['queue']<=4096 or opts['stale'] not in (180,300,600,900)):
            raise ValueError('Invalid monitor settings')
        with con:
            con.execute('INSERT OR REPLACE INTO monitor_health VALUES(1,?)',(json.dumps(opts),))
        return {'ok':True}
    if action in ('work','end','policy'):
        if token!=data.get('token'):
            raise ValueError('Client settings changed. Reload the page before editing.')
        if action!='policy':
            return work_change(con,data,rows,now)
        rules = monitor_rules(data.get('rules'))
        with con:
            con.execute('INSERT OR REPLACE INTO monitor_policy VALUES(1,?)',(json.dumps(rules),))
            for p in rows:
                active = json.loads(p['monitor'])
                cfg = active or json.loads(p['monitor_saved'])
                if cfg.get('inherit'):
                    monitor_write(con,p,bool(active),dict(cfg,**rules))
        return {'ok':True}
    if not isinstance(data.get('name'),str):
        raise ValueError('Invalid client name')
    p, = monitor_selection(con,{data.get('name'):data.get('revision')},1)
    active = json.loads(p['monitor'])
    saved = active or json.loads(p['monitor_saved'])
    cfg = dict(MON_LEGACY if saved else policy,notify=False,host='',inherit=not saved)
    cfg.update(saved)
    enabled = bool(active)
    hosts = monitor_hosts(cfg)
    if action=='checks':
        values = {k:data.get(k) for k in ('interval','enabled','notify')}
        validate_monitor(values)
        enabled = values.pop('enabled')
        cfg.update(values)
        if not isinstance(data.get('host',''),str):
            raise ValueError('Invalid monitor settings')
        if 'host' in data and not hosts and data['host']:
            hosts.append(dict(ip=data['host'],label='LAN',notify=cfg['notify']))
        if 'rules' in data:
            cfg.update(monitor_rules(data['rules']))
            cfg['inherit'] = False
    elif action=='limits':
        if type(data.get('inherit')) is not bool:
            raise ValueError('Invalid monitor settings')
        cfg['inherit'] = data['inherit']
        cfg.update(policy if cfg['inherit'] else monitor_rules(data.get('rules')))
    elif action in ('device','remove'):
        old = data.get('old','')
        index = next((i for i,item in enumerate(hosts) if item['ip']==old),None)
        if (old or action=='remove') and index is None:
            raise ValueError('Invalid monitor settings')
        if action=='remove':
            hosts.pop(index)
        else:
            device = dict(ip=data.get('ip'),label=monitor_label(data.get('label'),48),notify=data.get('notify'))
            if not device['ip'] or not isinstance(device['ip'],str) or type(device['notify']) is not bool:
                raise ValueError('Invalid monitor settings')
            if index is None:
                hosts.append(device)
            else:
                hosts[index] = device
    else:
        raise ValueError('Invalid monitor settings')
    cfg.update(hosts=hosts,host=hosts[0]['ip'] if hosts else '')
    with con:
        monitor_write(con,p,enabled,cfg)
    return {'ok':True}


def monitor_metrics(con,key,target,start,end,work,chart=False,bucket=None):
    """Split by maintenance windows. Never extrapolate across missing measurements."""
    windows = sorted((max(w['start'],start),min(w['finish'],end),w['reason']) for w in work
                     if key in w['members'] and w['start']<end and w['finish']>start)
    where = ' FROM link_view WHERE peer=? AND target=? AND at BETWEEN ? AND ?'
    args = key,target,start,end
    summary = list(con.execute('SELECT COUNT(*),COUNT(avg),AVG(avg),AVG(jitter),AVG(loss)'+where,args).fetchone())
    total,answered = summary[:2]
    p95 = None
    if answered:
        p95 = con.execute('SELECT avg'+where+' AND avg IS NOT NULL ORDER BY avg LIMIT 1 OFFSET ?',
                          (*args,(95*answered+99)//100-1)).fetchone()[0]
    minimum,maximum,first,last = con.execute('SELECT MIN(avg),MAX(avg),MIN(at),MAX(at)'+where,args).fetchone()
    planned = [dict(start=a,finish=b,reason=s,seconds=0,checks=0,replies=0) for a,b,s in windows]
    gaps = pos = 0
    missing_ranges = []
    unplanned,cutshort = set(),set()
    outages = []
    prev = None
    for at,interval,avg in con.execute('SELECT at,interval,avg'+where+' ORDER BY at',args):
        while pos<len(windows) and at>=windows[pos][1]:
            pos+=1
        inside = pos<len(windows) and windows[pos][0]<=at
        if prev:
            before,step,miss,was_inside,old = prev
            if at-before>step*1.6:
                gaps += max(1,round((at-before)/step)-1)
                if chart and len(missing_ranges)<240:
                    missing_ranges.append([before+step,at])
            elif miss:
                if was_inside:
                    planned[old]['seconds'] += min(at,windows[old][1])-before
                elif old!=pos or inside:
                    outages[-1][1] = windows[old][0]
                    cutshort.add(windows[old][0])
                elif avg is not None:
                    outages[-1][1] = at
        if inside:
            planned[pos]['checks']+=1
            planned[pos]['replies']+=int(avg is not None)
            total-=1
            answered-=int(avg is not None)
        elif avg is None:
            if bucket:
                unplanned.add((at-start)//bucket)
            if not prev or not prev[2] or prev[3] or prev[4]!=pos or at-prev[0]>prev[1]*1.6:
                outages.append([at,None,at])
            outages[-1][2] = at
        prev = (at,interval,avg is None,inside,pos)
    closed = [finish for begin,finish,_ in outages if finish is not None and finish not in cutshort]
    durations = [max(0,(finish or last_bad)-begin) for begin,finish,last_bad in outages]
    return dict(summary=summary,minimum=minimum,maximum=maximum,p95=p95,first=first,last=last,
                outside=[total,answered],gaps=gaps,missing_ranges=missing_ranges,cutshort=sorted(cutshort),unplanned=sorted(unplanned),planned=planned,downtime=sum(durations),
                longest=max(durations,default=0),restored=closed[-1] if closed else None,
                outages=outages[-20:][::-1] if chart else outages[::-1],total=len(outages))


def monitor_thresholds(con):
    row = con.execute('SELECT rules FROM monitor_health WHERE id=1').fetchone()
    return dict(MON_HEALTH,**json.loads(row[0])) if row else MON_HEALTH.copy()


def monitor_health(con,now,full):
    rows = [json.loads(v[0]) for v in con.execute('SELECT data FROM monitor_cycles ORDER BY at DESC LIMIT ?',(30 if full else 1,))]
    prefs = monitor_thresholds(con)
    last = rows[0] if rows else {}
    result = dict(cycles=rows,prefs=prefs,stale=not last or now-last['at']>=prefs['stale'],
                  overload=last.get('streak',0)>=prefs['cycles'],waiting=compact_waiting(con))
    if full:
        timer = process = 'unknown'
        try:
            proc = subprocess.run(['systemctl','is-active','awg31-sampler.timer'],capture_output=True,text=True,timeout=2)
            if proc.stdout.strip() in ('active','inactive','failed'):
                timer = proc.stdout.strip()
            proc = subprocess.run(['systemctl','show','awg31-sampler.service','-p','Result','--value'],
                                  capture_output=True,text=True,timeout=2)
            if proc.returncode==0 and proc.stdout.strip():
                process = 'completed' if proc.stdout.strip()=='success' and rows else 'unknown' if not rows else 'processfail'
        except (OSError,subprocess.TimeoutExpired):
            pass
        result.update(timer=timer,process=process,interface=bool(interface_mtu()),
                      sample=con.execute(
                          'SELECT MAX((SELECT MAX(at) FROM link_points WHERE series=id)) FROM link_series').fetchone()[0])
    return result


def monitor_cycle(con,at,started,items,completed,skipped,queued,paused=False):
    prefs = monitor_thresholds(con)
    old = con.execute('SELECT data FROM monitor_cycles WHERE at<? ORDER BY at DESC LIMIT 1',(at,)).fetchone()
    streak = (json.loads(old[0])['streak'] if old else 0)+1 if len(queued)>=prefs['queue'] else 0
    data = dict(at=at,elapsed=round(_time.monotonic()-started,1),total=items,done=completed,skipped=len(skipped),
                pending=len(queued),streak=streak,paused=paused,issues=(skipped+queued)[:256])
    con.execute('INSERT OR REPLACE INTO monitor_cycles VALUES(?,?)',(at,json.dumps(data)))
    con.execute('DELETE FROM monitor_cycles WHERE at<?',(at-86400,))



def monitor_board(con,rows,policy,token,data,now):
    period = data.get('period','24h')
    if not isinstance(period,str) or period not in MON_SPANS:
        raise ValueError('Invalid monitor window')
    start = now-MON_SPANS[period]
    since = data.get('since')
    if type(since) is int and since>0:
        start = max(now-MON_SPANS['30d'],min(since,now))
    view = data.get('view')
    end = now
    if view=='reports':
        if data.get('until') is not None:
            if type(data['until']) is not int:
                raise ValueError('Invalid monitor window')
            end = min(now,data['until'])
        if start>=end:
            raise ValueError('Invalid monitor window')
    work = monitor_work(con,now,view in ('work','incidents','reports'))
    peers = {diagnostic_key(p):p for p in rows}
    cards = []
    live = live_stats() if data.get('view')=='analysis' else {}
    for key,p in peers.items():
        active = json.loads(p['monitor'])
        cfg = active or json.loads(p['monitor_saved'])
        state = json.loads(p['monitor_state'])
        extra = {}
        if view in ('overview','analysis'):
            extra['manual'] = {ip:json.loads(body) for ip,body in con.execute(
                'SELECT target,data FROM monitor_manual WHERE peer=? AND revision=?',(key,monitor_revision(p)))}
            extra['reply'] = con.execute('SELECT MAX(at) FROM link_view WHERE peer=? AND target=? AND avg IS NOT NULL',
                                         (key,p['ip'])).fetchone()[0]
        if view=='analysis':
            extra.update(routed_subnets=p['routed_subnets'],issued=p['issued_at'],
                         stale=bool(p['exported_hash']) and p['exported_hash']!=config_fingerprint(client_config(get_settings(con),p,rows)))
        if view=='overview':
            extra['spark'] = [list(v) for v in con.execute('SELECT at,avg FROM link_view WHERE peer=? AND target=? '
                'AND at BETWEEN ? AND ? ORDER BY at DESC LIMIT 120',(key,p['ip'],now-3600,now))]
        if view=='reports':
            extra['metrics'] = monitor_metrics(con,key,p['ip'],start,end,work)
        total,replies = (0,0)
        if active and data.get('view') in ('overview','analysis'):
            total,replies = con.execute('SELECT COUNT(*),COUNT(avg) FROM link_view WHERE peer=? AND target=? AND at BETWEEN ? AND ?',
                                        (key,p['ip'],start,now)).fetchone()
        current = current_work(work,key,now)
        cards.append(dict(name=p['name'],group=p['group_name'],ip=p['ip'],enabled=bool(p['enabled']),
                          cfg=cfg,active=bool(active),state=state,hosts=monitor_hosts(cfg),
                          revision=monitor_revision(p),total=total,replies=replies,
                          handshake=live.get(p['public_key'],{}).get('handshake',0),
                          until=current['finish'] if current else 0,**extra))
    events=[]
    if data.get('view') in ('incidents','analysis'):
        for row in con.execute('SELECT * FROM monitor_incidents WHERE (finish IS NULL OR finish>=?) AND start<=? '
                               'ORDER BY start DESC,id DESC LIMIT 2001',(start,now)):
            if row['peer'] not in peers:
                continue
            p = peers[row['peer']]
            event = dict(row)
            event.pop('peer')
            event.update(name=p['name'],snapshot=json.loads(row['snapshot']))
            if data.get('id')==row['id']:
                left,right = row['start']-600,min(now,(row['finish'] or now)+600)
                bucket = max(event['snapshot'].get('interval',60), (right-left)//240)
                event['plot'] = dict(start=left,end=right,bucket=bucket)
                event['points'] = [list(v) for v in con.execute(
                    'SELECT (at-?)/?,AVG(avg),MAX(loss),SUM(avg IS NULL) FROM link_view '
                    'WHERE peer=? AND target=? AND at BETWEEN ? AND ? GROUP BY 1 ORDER BY 1',
                    (left,bucket,row['peer'],row['target'],left,right))]
            events.append(event)
    for w in work:
        w['members'] = [peers[k]['name'] for k in w['members'] if k in peers]
        if data.get('view')!='work':
            continue
        w['planned'] = con.execute('SELECT COALESCE(SUM(MIN(seconds,?-at)),0) FROM monitor_planned WHERE work=? AND at<?',
                                   (min(w['finish'],now),w['id'],min(w['finish'],now))).fetchone()[0]
    return dict(clients=cards,events=events[:2000],more=len(events)>2000,work=work,policy=policy,token=token,
                start=start,end=end,health=monitor_health(con,now,view=='service') if view in ('service','overview') else None)


def validate_monitor(values):
    limits = {'interval':(60,300,900), 'rtt':range(1,10001), 'loss':range(1,101)}
    for k,v in values.items():
        if k in ('enabled','notify'):
            if type(v) is bool:
                continue
        elif k in limits and type(v) is int and v in limits[k]:
            continue
        raise ValueError('Invalid monitor settings')


def monitor_write(con, row, enabled, options):
    name = row['name']
    old = json.loads(row['monitor']) or json.loads(row['monitor_saved'])
    hosts = [v['ip'] for v in monitor_hosts(options)]
    if len(hosts)>8 or len(set(hosts))!=len(hosts):
        raise ValueError('Invalid monitor settings')
    # A removed route must not prevent removing one obsolete target at a time.
    previous = {v['ip'] for v in monitor_hosts(old)}
    for host in hosts:
        if host not in previous or (enabled and row['monitor']=='{}'):
            mtu_target(con, dict(name=name, host=host, mode='extended'))
    active, saved = (options,{}) if enabled else ({},options)
    if active != json.loads(row['monitor']) or saved != json.loads(row['monitor_saved']):
        close_monitor(con,row,'settings')
        con.execute("UPDATE clients SET monitor=?,monitor_saved=?,monitor_state='{}' WHERE name=?",
                    (json.dumps(active),json.dumps(saved),name))


def monitor_set(con, data):
    if 'action' in data:
        return monitor_configure(con,data)
    if 'selection' in data:
        changes = data.get('changes')
        if not isinstance(changes,dict) or not changes:
            raise ValueError('Invalid monitor settings')
        validate_monitor(changes)
        with con:
            for row in monitor_selection(con,data['selection'],256):
                active = json.loads(row['monitor'])
                saved = active or json.loads(row['monitor_saved'])
                options = dict(monitor_policy(con),notify=False,host='',inherit=not saved) if not saved else saved
                if 'rtt' in changes or 'loss' in changes:
                    options['inherit'] = False
                options.update(changes)
                enabled = options.pop('enabled',bool(active))
                monitor_write(con,row,enabled,options)
        return {'ok':True}
    name = data.get('name')
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise ValueError('Invalid client name')
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    if not row or data.get('revision') != network_revision(row):
        raise ValueError('Client settings changed. Reload the page before editing.')
    options = {k:data.get(k) for k in ('interval','rtt','loss','enabled','notify')}
    validate_monitor(options)
    enabled = options.pop('enabled')
    options['host'] = data.get('host','')
    if not isinstance(options['host'],str):
        raise ValueError('Invalid monitor settings')
    old = json.loads(row['monitor']) or json.loads(row['monitor_saved'])
    if 'hosts' in old or 'inherit' in old:
        raise ValueError('Client settings changed. Reload the page before editing.')
    with con:
        monitor_write(con,row,enabled,options)
    return {'ok':True}


def monitor_now(selection,vpn_only=False):
    """Manual samples enter the chart, never the timer's schedule or Telegram alarm counters."""
    from concurrent.futures import ThreadPoolExecutor
    with LOCK.with_name(IFACE + '-mtu.lock').open('a') as guard:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(status='busy')
        if trial_read().get('status') in TRIAL_ACTIVE:
            return dict(status='busy')
        with open(LOCK,'a+') as lock:
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
            con = get_conn()
            try:
                jobs = []
                for p in monitor_selection(con,selection,4):
                    cfg = json.loads(p['monitor']) or json.loads(p['monitor_saved'])
                    for host in ['']+([] if vpn_only else [v['ip'] for v in monitor_hosts(cfg)]):
                        try:
                            target,_ = mtu_target(con,dict(name=p['name'],host=host,mode='extended'))
                            target['packets'] = cfg.get('packets',10)
                        except ValueError:
                            target = None
                        label = 'VPN' if not host else ('LAN · '+host if cfg.get('hosts') else 'LAN')
                        jobs.append((p,host or p['ip'],cfg.get('interval',60),target if p['enabled'] else None,label))
            finally:
                con.close()
        with ThreadPoolExecutor(max_workers=8) as pool:
            samples = list(pool.map(lambda j: monitor_ping(j[3]) if j[3] else None,jobs))
        now = int(_time.time())
        results = {name:{} for name in selection}
        readings = {name:[] for name in selection}
        with open(LOCK,'a+') as lock:
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
            con = get_conn()
            try:
                # Reject stale results after an address, route, key or monitor change.
                list(monitor_selection(con,selection,4))
                with con:
                    for (p,address,interval,_,label),sample in zip(jobs,samples):
                        results[p['name']][label] = sample
                        cfg = json.loads(p['monitor']) or json.loads(p['monitor_saved']) or MON_DEFAULT
                        state,_ = monitor_result({},sample,dict(cfg,interval=interval),now)
                        readings[p['name']].append([state['status'],state.get('avg'),state.get('loss')])
                        con.execute('INSERT OR REPLACE INTO monitor_manual VALUES(?,?,?,?,?)',
                                    (diagnostic_key(p),address,monitor_revision(p),now,json.dumps(state)))
                        if sample is not None:
                            link_save(con,diagnostic_key(p),address,now,interval,sample,cfg.get('packets',10))
            finally:
                con.close()
        return dict(status='ok',results=results,at=now,readings=readings)


def record_connections(con, rows, stats, now, settings):
    """Only store endpoints under the existing opt-in and masking policy."""
    alerts = []
    con.execute('DELETE FROM link_events WHERE at<?', (now-min(30,settings['retention_days'])*86400,))
    if not settings['history']:
        return alerts
    mode = settings['masking']
    work = monitor_work(con,now)
    for p in rows:
        live = stats.get(p['public_key']) or {}
        hs, endpoint = live.get('handshake',0), live.get('endpoint','')
        if not hs or not endpoint or not 0 <= now-hs <= ONLINE_SECONDS:
            continue
        key = diagnostic_key(p)
        previous = con.execute('SELECT * FROM link_events WHERE peer=? ORDER BY id DESC LIMIT 1',(key,)).fetchone()
        shown = mask_endpoint(endpoint, mode)
        if not shown:
            continue
        # A masked record must never contain a raw IP or a port.
        flags = []
        if previous and previous['mode'] == mode:
            old = previous['address']
            if old != shown:
                change = 'port' if mode=='none' and old.rsplit(':',1)[0]==shown.rsplit(':',1)[0] else 'ip'
                flags.append((change,now,old))
                if change=='ip' and json.loads(p['monitor']).get('notify') and not current_work(work,key,now):
                    alerts.append(['mon_ip',p['name']])
        if not previous or hs > previous['hs']:
            flags.append(('handshake',hs,''))
        for kind, at, before in flags:
            con.execute('INSERT INTO link_events(peer,at,hs,kind,mode,address,before) VALUES(?,?,?,?,?,?,?)',
                        (key,at,hs,kind,mode,shown,before))
    return alerts


def monitor_read(con, peer, data):
    key = diagnostic_key(peer)
    now = int(_time.time())
    if data['monitor']=='events':
        settings = logging_settings()
        mode = settings['masking']
        group = data.get('group','all')
        if group not in ('all','handshake','address'):
            raise ValueError('Invalid filter')
        kinds = {'all': ('handshake','ip','port'), 'handshake': ('handshake',), 'address': ('ip','port')}[group]
        events = []
        if settings['history']:
            rows = con.execute('SELECT at,kind,address,before FROM link_events WHERE peer=? AND mode=? AND at>=? '
                               'AND kind IN ('+','.join('?' for _ in kinds)+') ORDER BY at DESC,id DESC LIMIT 101',
                               (key,mode,now-min(30,settings['retention_days'])*86400,*kinds))
            events = [dict(r) for r in rows]
        return dict(events=events[:100], more=len(events)>100, enabled=settings['history'], mode=mode)
    span = MON_SPANS[data['monitor']]
    start = now-span
    # Return bounded chart buckets even for 30 days of minute samples. Keep raw
    # counts for the summary, so an empty interval never counts as downtime.
    cfg = peer['monitor'] or peer.get('monitor_saved',{})
    bucket = max(cfg.get('interval',60),span//240)
    out = {}
    windows = monitor_work(con,now,True)
    for target in [peer['ip']]+[v['ip'] for v in monitor_hosts(cfg)]:
        if not target:
            continue
        args = (key,target,start,now)
        where = ' FROM link_view WHERE peer=? AND target=? AND at BETWEEN ? AND ?'
        metrics = monitor_metrics(con,key,target,start,now,windows,True,bucket)
        points = list(con.execute('SELECT (at-?)/?,AVG(avg),MAX(loss),SUM(avg IS NULL),'
                                  'SUM(COALESCE(packets,10)),SUM(ROUND(COALESCE(packets,10)*(100-loss)/100.0)),MAX(at)'
                                  +where+' GROUP BY 1 ORDER BY 1',(start,bucket,*args)))
        metrics['points'] = [list(r[:4]) for r in points]
        missed = set(metrics.pop('unplanned'))
        metrics['unplanned'] = [r[0] in missed for r in points]
        metrics['counts'] = [list(r[4:]) for r in points]
        out[target] = metrics
    return dict(targets=out,start=start,end=now,bucket=bucket)


def monitor_ping(target,table=None):
    try:
        if not (mtu_route_active(target) if table is None else mtu_route_active(target,table)):
            return None
        count = target.get('packets',10)
        if count not in (10,20,50):
            return None
        values = quality_ping(target['target'],count)
        result = quality_summary(values)
        return dict(avg=result['avg'],jitter=result['jitter'],loss=result['loss'],packets=count,received=result['received'])
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
        return None


def monitor_result(previous, sample, options, now):
    alarm = previous.get('alarm')
    state = dict(at=now,alarm=alarm)
    if alarm:
        for k in ('sent','since'):
            state[k] = previous.get(k,previous.get('at',now))
    if sample is None:
        return dict(state,status='unknown',first=previous.get('first',now) if previous.get('status')=='unknown' else now),None
    cause = ('down' if sample['avg'] is None else 'loss' if sample['loss']>=options['loss'] else
             'rtt' if sample['avg']>=options['rtt'] else
             'jitter' if options.get('jitter') and (sample.get('jitter') or 0)>=options['jitter'] else 'ok')
    status = cause if cause in ('ok','down') else 'poor'
    same = previous.get('status',status)==status and now-previous.get('at',0)<=options['interval']*1.6
    count = (previous.get('count',0) if same else 0)+1
    first = previous.get('first',now) if same else now
    state.update(sample,status=status,cause=cause,count=count,first=first)
    # The last three answered checks: the panel chooses the colour by their mean. An outage or a gap starts them anew.
    fresh = now-previous.get('at',0)<=options['interval']*1.6
    state['recent'] = [] if sample['avg'] is None else ((previous.get('recent') or []) if fresh else [])[-2:]+[[sample['avg'],sample['loss']]]
    event = None
    if status=='ok':
        if alarm and count>=options.get('restore',1):
            state['alarm'] = None
            event = 'mon_back'
    elif count>=options.get('fail',3):
        if alarm!=status:
            state.update(alarm=status,sent=now,since=first)
            event = 'mon_'+status
        elif options.get('repeat') and now-state['sent']>=options['repeat']:
            state['sent'] = now
            state['reminder'] = True
            event = 'mon_'+status
    return state,event


def monitor_record(con,p,address,state,event,options,now,handshake):
    key = diagnostic_key(p)
    kind = state['cause']
    if not state.get('reminder'):
        con.execute('UPDATE monitor_incidents SET finish=?,closed=? WHERE peer=? AND target=? AND finish IS NULL',
                    (state['first'],'restored' if event=='mon_back' else 'changed',key,address))
    if event!='mon_back' and not con.execute(
            'SELECT 1 FROM monitor_incidents WHERE peer=? AND target=? AND finish IS NULL',(key,address)).fetchone():
        snapshot = dict({k:v for k,v in state.items() if k!='recent'},handshake=handshake,threshold=options.get(kind),interval=options['interval'])
        con.execute('INSERT INTO monitor_incidents(peer,target,kind,start,confirmed,snapshot) VALUES(?,?,?,?,?,?)',
                    (key,address,kind,state['since'],now,json.dumps(snapshot)))


def client_away(own,hosts,handshake):
    """1.29: is the client itself gone, not only its reply to ping? A device behind it that replies, or a handshake
    made since, says it is there: some routers do not answer ping at all."""
    if own.get('status')!='down' or any(v.get('status') in ('ok','poor') and v.get('at',0)>=own.get('first',0) for v in hosts):
        return False
    return not handshake or handshake<own.get('first',0)+120


def clients_away(con,names):
    """1.29: those of the clients whose own outage is reported already: a pair of sites says nothing on top of it."""
    found = []
    for name in names:
        row = con.execute("SELECT * FROM clients WHERE name=? AND enabled=1 AND monitor!='{}'",(name,)).fetchone()
        if not row:
            continue
        options,state = json.loads(row['monitor']),json.loads(row['monitor_state'])
        own = state.get(row['ip'],{})
        if own.get('alarm')=='down' and _time.time()-own.get('at',0)<=options['interval']*2+30 and (options['notify'] or own.get('told')):
            found.append((name,own,[state.get(v['ip'],{}) for v in monitor_hosts(options)],row['public_key']))
    stats = live_stats() if found else {}
    return {name for name,own,hosts,key in found if client_away(own,hosts,(stats.get(key) or {}).get('handshake',0))}


def monitor_behind(item,prior,event,own,away,options):
    """1.29: a device behind a client that is gone is not news of its own. Its alarm is marked `held` while that lasts;
    when the client is back and the device is not, it gets its full number of checks and is then told `late`."""
    held = bool(prior.get('held')) and bool(item.get('alarm'))
    # Not held when the message about the client is out already and did not count this device.
    said = options.get('notify') or own.get('told') or own.get('alarm')!='down' or own.get('sent')==own.get('at')
    covered = lambda alarm: bool(away and said) if alarm=='down' else own.get('status')=='poor' and bool(options.get('notify'))
    if event=='mon_back':
        return event,dict(held=True) if prior.get('held') else {}
    if event and not item.get('reminder'):
        if covered(item['alarm']):
            item['held'] = True
            return event,dict(held=True)
        return event,{}
    if not held:
        return event,{}
    item.pop('reminder',None)
    if covered(item['alarm']) or item['status']=='unknown' or own.get('status')=='down':
        item['held'] = True
        return None,{}
    seen = prior.get('after',0)+1
    if seen<options.get('fail',3) or item['status']!=item['alarm']:
        item.update(held=True,after=seen)
        return None,{}
    item['sent'] = item['at']
    return 'mon_'+item['alarm'],dict(late=True)


def monitor_news(p,options,hosts,state,updated,news,handshake):
    """[(event, who, facts)] of one client in one cycle. `behind`: the devices that do not reply together with it."""
    told = []
    own = updated.get(p['ip'],{})
    for event,address,host,item,extra in news:
        notify = (host or options)['notify']
        if not host:
            silent = [[v['label'],ip] for ip,v in hosts.items() if updated.get(ip,{}).get('status')=='down']
            if event!='mon_poor' and silent:
                extra = dict(behind=silent,devices=len(hosts))
            # Only a device behind this client is to be reported: its message would be lost with the client, so the client is named.
            if not options['notify']:
                away = client_away(own,[updated.get(a,{}) for a in hosts],handshake)
                if event=='mon_down' and away and any(hosts[ip]['notify'] for _,ip in silent):
                    own['told'] = True
                if own.get('told') or event=='mon_back' and state.get(address,{}).get('told'):
                    notify,extra = True,dict(extra,only=True)
        if notify:
            info = {k:v for k,v in item.items() if k not in ('held','after','told')}
            if extra.get('late'):
                info.pop('reminder',None)
            told.append((event,p['name']+' · '+('LAN' if host else 'VPN'),
                         dict(info,name=p['name'],ip=p['ip'],address=address,group=p['group_name'],label=host['label'] if host else '',
                              handshake=handshake,threshold=options.get(item['cause']),**extra)))
    before = state.get(p['ip'],{})
    if before.get('told') and own.get('alarm') and 'told' not in own:
        own['told'] = True
    return told


def monitor_run(details=None,budget=30,workers=None):
    """Use a bounded pool without holding the controller lock during ICMP checks.

    A check mostly waits for replies, so dozens run side by side (1.16; there were eight)."""
    from concurrent.futures import ThreadPoolExecutor
    alerts = []
    started = _time.monotonic()
    now = int(_time.time())
    with open(LOCK,'a+') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        con = get_conn()
        try:
            jobs = []
            work = monitor_work(con,now)
            for p in con.execute("SELECT * FROM clients WHERE enabled=1 AND monitor!='{}'"):
                options,state = json.loads(p['monitor']),json.loads(p['monitor_state'])
                window = current_work(work,diagnostic_key(p),now)
                wid = window['id'] if window else 0
                last = state.get('at',0)
                targets = []
                for address in ['']+[v['ip'] for v in monitor_hosts(options)]:
                    prior = state.get(address or p['ip'],{}).get('at',0)
                    if wid==state.get('work',0) and prior and now-prior<options['interval']-5:
                        continue
                    try:
                        target,_ = mtu_target(con,dict(name=p['name'],mode='extended',host=address))
                        target['packets'] = options.get('packets',10)
                    except ValueError:
                        target = None
                    targets.append((address or p['ip'],target))
                if targets:
                    jobs.append((last,p,options,state,targets,wid))
            paused = bool(jobs and trial_read().get('status') in TRIAL_ACTIVE)
            if not jobs or paused:
                issues = [[p['name'],ip,'trial'] for _,p,_,_,targets,_ in jobs for ip,_ in targets]
                with con:
                    monitor_cycle(con,now,started,len(issues),0,issues,[],paused)
                return alerts
        finally:
            con.close()
    deadline = started+budget
    jobs.sort(key=lambda j:j[0])
    # One look at the tunnel's peers for the whole cycle. Every result is compared with the database afterwards.
    try:
        table = allowed_table(run('awg','show',IFACE,'allowed-ips'))
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
        table = None
    def check(task):
        index,address,target = task
        if _time.monotonic() >= deadline:
            return None
        return index,address,monitor_ping(target,table) if target else None
    tasks = [(i,addr,target) for i,job in enumerate(jobs) for addr,target in job[4]]
    # A deferred destination keeps its own due time even if a sibling ran.
    def priority(task):
        i,address,_ = task
        _,p,options,state,_,_ = jobs[i]
        due = state.get(address,{}).get('at',0)+options['interval']
        return (due if due<now-5 else now,address!=p['ip'],due)
    tasks.sort(key=priority)
    results = [[] for _ in jobs]
    with ThreadPoolExecutor(max_workers=max(1,min(workers or MON_WORKERS,len(tasks) or 1))) as pool:
        for result in pool.map(check,tasks):
            if result:
                index,address,sample = result
                results[index].append((address,sample))
    stats = live_stats()
    skipped,queued = [],[]
    done = 0
    with open(LOCK,'a+') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        con = get_conn()
        try:
            work = monitor_work(con,now)
            with con:
                for (_,p,options,state,targets,wid),samples in zip(jobs,results):
                    checked = {address for address,_ in samples}
                    queued.extend([p['name'],address,'waiting'] for address,_ in targets if address not in checked)
                    if not samples:
                        continue
                    current = con.execute('SELECT * FROM clients WHERE name=?',(p['name'],)).fetchone()
                    if not current or any(current[k]!=p[k] for k in
                            ('public_key','enabled','ip','routed_subnets','monitor','monitor_state')):
                        skipped.extend([p['name'],address,'changed'] for address,_ in samples)
                        continue
                    key = diagnostic_key(p)
                    window = current_work(work,key,now)
                    if wid!=(window['id'] if window else 0):
                        skipped.extend([p['name'],address,'changed'] for address,_ in samples)
                        continue
                    if not state:
                        close_monitor(con,p,'settings')
                    if state.get('work',0)!=wid:
                        close_monitor(con,p,'work')
                        state = {}
                    hs = stats.get(p['public_key'],{}).get('handshake',0)
                    updated = dict(state,at=now,work=wid)
                    hosts = {item['ip']:item for item in monitor_hosts(options)}
                    news = []
                    # The client itself first: what it does decides about the devices behind it.
                    for address,sample in sorted(samples,key=lambda s:s[0]!=p['ip']):
                        con.execute('DELETE FROM monitor_manual WHERE peer=? AND target=? AND at<=?',(key,address,now))
                        if sample is None:
                            skipped.append([p['name'],address,'route' if dict(targets)[address] is None else 'unavailable'])
                        else:
                            done+=1
                        item,event = monitor_result(state.get(address,{}) if not wid else {},sample,options,now)
                        updated[address] = item
                        if wid:
                            item.update(alarm=None,count=0)
                            if address==p['ip'] and sample and sample['avg'] is None:
                                con.execute('INSERT OR IGNORE INTO monitor_planned VALUES(?,?,?,?,?)',
                                            (wid,key,address,now,options['interval']))
                        else:
                            extra = {}
                            host = hosts.get(address)
                            if host:
                                own = updated.get(p['ip'],{})
                                away = client_away(own,[updated.get(a,{}) for a in hosts],hs)
                                event,extra = monitor_behind(item,state.get(address,{}),event,own,away,options)
                            if event and not extra.get('late'):
                                monitor_record(con,p,address,item,event,options,now,hs)
                            if event:
                                news.append((event,address,host,item,extra))
                        if sample is not None:
                            link_save(con,key,address,now,options['interval'],sample,options.get('packets',10))
                    told = monitor_news(p,options,hosts,state,updated,news,hs)
                    alerts.extend([event,who] for event,who,_ in told)
                    if details is not None:
                        details.extend(info for _,_,info in told)
                    con.execute('UPDATE clients SET monitor_state=? WHERE name=?',(json.dumps(updated),p['name']))
                monitor_cycle(con,now,started,len(tasks),done,skipped,queued)
                if details:
                    statuses = {}
                    for row in con.execute("SELECT name,ip,monitor,monitor_state FROM clients WHERE enabled=1 AND monitor!='{}'"):
                        item = json.loads(row['monitor_state']).get(row['ip'],{})
                        if now-item.get('at',0)<=json.loads(row['monitor'])['interval']*2+30 and item.get('status')!='unknown':
                            statuses[row['name']] = item.get('status') in ('ok','poor')
                    for info in details:
                        others = [ok for name,ok in statuses.items() if name!=info['name']]
                        info.update(others=sum(others),total=len(others))
        finally:
            con.close()
    return alerts
