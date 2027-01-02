# Site-to-site monitoring. Only the controller maps a request to an actual destination.
NX_ADDRESS = ('ip','address_mask','routed_subnets')
NX_SERVER = ('mtu','mode','client_subnet','client_to_client','uplink','subnet','private_access','mss_clamp')
NX_RULES = dict(overlap=True,duplicate=True,pool=True,inactive=True,linux=True,stale=True,
                changed=False,period=0,active=False,notify=False,warnings=False,resolved=True)
NX_OPTIONS = dict(interval=60,days=7,minimum=10,windows=3,silence=0,maintenance=True,
                  notify=False,one=True,blocked=True,back=True,quiet=False,mute=True,
                  repeat=1800,recover=2,link=True,showip=False)


def nx_record(con,name,before,after,affected,identity='',reason=''):
    if before==after:
        return
    who = os.environ.get('AWG31_ACTOR') or os.environ.get('AWG31_CALLER') or 'system'
    item = dict(name=name,before=before,after=after,affected=affected,actor=who,
                identity=identity,reason=reason)
    con.execute('INSERT INTO nx_log(at,body) VALUES(?,?)',(int(_time.time()),json.dumps(item)))
    con.execute('DELETE FROM nx_log WHERE id<=(SELECT MAX(id)-2000 FROM nx_log)')


def nx_snapshot(p):
    return {k:p[k] for k in NX_ADDRESS}


def nx_restore(con,data,preview):
    record = con.execute('SELECT body FROM nx_log WHERE id=?',(data.get('id',0),)).fetchone()
    if not record:
        raise ValueError('Client not found')
    entry = json.loads(record[0])
    # By the key, not by the name in the record: the client may have been renamed since (1.16.1).
    row = next((r for r in con.execute('SELECT * FROM clients') if diagnostic_key(r)==entry['identity']),None)
    if (not row or nx_snapshot(row)!=entry['after']
            or set(entry['before'])!=set(NX_ADDRESS)):
        raise ValueError('Client settings changed. Reload the page before editing.')
    name = row['name']
    change = dict(entry['before'],name=name,revision=network_revision(row))
    if not preview:
        if data.get('confirm')!=name or data.get('accept') is not True:
            raise ValueError('Invalid monitor settings')
        change.update(review=data.get('review'),reason=monitor_label(data.get('reason'),120))
    return client_network_update(con,preview,change)


def nx_targets(con,data,active=True):
    mode = data.get('kind')
    if mode not in ('vpn','lan','hosts'):
        raise ValueError('Invalid monitor settings')
    targets = []
    for key in ('a','b'):
        name = data.get(key)
        host = data.get(key+'ip','') if mode=='hosts' else ''
        if mode=='hosts' and not host:
            raise ValueError('Invalid MTU destination')
        own = con.execute('SELECT ip FROM clients WHERE name=?',(name,)).fetchone()
        # 1.18: one end may be the VPN address itself, the other a device behind the other client.
        p,_ = mtu_target(con,dict(name=name,host='' if own and host==own[0] else host,mode='extended'))
        if active and not p['enabled']:
            raise ValueError('Invalid monitor settings')
        p.update(name=name,scope=p['target']+'/32')
        if mode=='lan':
            net = data.get(key+'net')
            if net not in [str(n) for n in string_routes(p['routed_subnets'])]:
                raise ValueError('Invalid MTU destination')
            scope = ipaddress.ip_network(net)
            if (scope.prefixlen<8 or scope.overlaps(parse_network(get_settings(con)['subnet']))
                    or any(scope.overlaps(b) for b in ROUTE_BLOCKLIST)):
                raise ValueError('Invalid MTU destination')
            p.update(scope=net,route=net,target='')
        targets.append(p)
    a,b = targets
    if a['name']==b['name'] or ipaddress.ip_network(a['scope']).overlaps(ipaddress.ip_network(b['scope'])):
        raise ValueError('Invalid monitor settings')
    return targets


def nx_identity(targets):
    return config_fingerprint(json.dumps([[diagnostic_key(p),p['ip'],p['route'],p['scope']] for p in targets]))


def nx_pairs_of(con,name):
    pairs = [(pid,json.loads(body)) for pid,body in con.execute('SELECT id,body FROM nx_pairs').fetchall()]
    return [(pid,pair) for pid,pair in pairs if name in (pair['a'],pair['b'])]


def nx_halted(con,pair):
    """Why a saved pair cannot be watched any more: the panel says it in words. None: it can."""
    for side in ('a','b'):
        name = pair[side]
        row = con.execute('SELECT ip,enabled FROM clients WHERE name=?',(name,)).fetchone()
        if not row:
            target = (pair.get('moved') or {}).get(name)
            return dict(why='moved' if target else 'gone',name=name,to=target or '')
        if not row['enabled']:
            return dict(why='disabled',name=name)
    try:
        if nx_identity(nx_targets(con,pair))==pair['identity']:
            return None
        return dict(why='address',name='')
    except ValueError:
        return dict(why='route',name='')


def nx_relink(con,pair):
    """A pair saved before 1.16.1 lost a client that was renamed. Its key and address tell which one it is."""
    names = [r[0] for r in con.execute('SELECT name FROM clients ORDER BY name')]
    missing = [side for side in ('a','b') if pair[side] not in names]
    if len(missing)!=1 or pair.get('sought') or (pair.get('moved') or {}).get(pair[missing[0]]):
        return None
    for name in names:
        try:
            if nx_identity(nx_targets(con,dict(pair,**{missing[0]:name}),active=False))==pair['identity']:
                return dict(pair,**{missing[0]:name})
        except ValueError:
            continue
    return dict(pair,sought=True)                       # looked once, not every minute


def nx_echo(p,count):
    try:
        if p['enabled'] and p['target'] and mtu_route_active(p):
            return quality_summary(quality_ping(p['target'],count))
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
        pass
    return None


def nx_filter(buckets):
    """Classic BPF: only forwarded IPv4 of the saved pairs leaves the kernel, 20 bytes of each packet."""
    import struct
    # SKF_AD_OFF+PKTTYPE is PACKET_OUTGOING, SKF_AD_OFF+PROTOCOL is IPv4.
    code = [(0x20,0,0,0xfffff004),(0x15,1,0,4),(0x06,0,0,0),(0x20,0,0,0xfffff000),(0x15,1,0,0x800),(0x06,0,0,0)]
    for (left,right),pairs in buckets.items():
        for source,dest in pairs:
            code.extend([(0x20,0,0,12),(0x54,0,0,left),(0x15,0,4,source),
                         (0x20,0,0,16),(0x54,0,0,right),(0x15,0,1,dest),(0x06,0,0,20)])
    code.append((0x06,0,0,0))
    return b''.join(struct.pack('HBBI',*op) for op in code),len(code)


def nx_transit(targets,seconds):
    """One bounded tunnel socket for all pairs. Match original IPv4 addresses after FORWARD.

    A third element marks counts as a lower bound: the kernel dropped some of the copies."""
    import ctypes
    import socket
    import struct
    buckets = {}
    counts = {}
    for key,(a,b) in targets.items():
        src,dst = (ipaddress.ip_network(p['scope']) for p in (a,b))
        counts[key] = [[0,0,0],[0,0,0]]
        for i,(left,right) in enumerate(((src,dst),(dst,src))):
            mask = (int(left.netmask),int(right.netmask))
            pair = (int(left.network_address),int(right.network_address))
            buckets.setdefault(mask,{}).setdefault(pair,[]).append(counts[key][i])
    try:
        with socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,0) as sock:
            raw,size = nx_filter(buckets)
            program = ctypes.create_string_buffer(raw,len(raw))
            # SO_ATTACH_FILTER before bind, so nothing else is ever queued. SO_RCVBUFFORCE needs root.
            sock.setsockopt(socket.SOL_SOCKET,26,struct.pack('HP',size,ctypes.addressof(program)))
            try:
                sock.setsockopt(socket.SOL_SOCKET,33,16<<20)
            except OSError:
                pass
            sock.bind((IFACE,3))
            sock.settimeout(.25)
            end = _time.monotonic()+seconds
            while _time.monotonic()<end:
                try:
                    header,addr = sock.recvfrom(20)
                except socket.timeout:
                    continue
                if addr[0]!=IFACE or addr[1]!=0x800 or addr[2]!=socket.PACKET_OUTGOING or len(header)!=20:
                    continue
                size,source,dest = struct.unpack_from('!H8xII',header,2)
                for (ma,mb),matches in buckets.items():
                    for row in matches.get((source & ma,dest & mb),()):
                        row[0]+=1
                        row[1]+=size
                        row[2]=int(_time.time())
            if struct.unpack('II',sock.getsockopt(263,6,8))[1]:
                # What was seen did pass. A direction without packets proves nothing after an overrun.
                return {key:[*rows,True] for key,rows in counts.items() if rows[0][0] and rows[1][0]}
        return counts
    except (AttributeError,OSError,struct.error):
        return {}


def nx_test(data):
    from concurrent.futures import ThreadPoolExecutor
    smart = data.get('action')=='nx-smart'
    count = data.get('count')
    if type(count) is not int or count not in (10,20,50):
        raise ValueError('Invalid monitor settings')
    with LOCK.with_name(IFACE+'-mtu.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(status='busy')
        if trial_read().get('status') in TRIAL_ACTIVE:
            return dict(status='busy')
        def targets():
            con = sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)
            con.row_factory = sqlite3.Row
            try:
                if not smart:
                    return nx_targets(con,data)
                vpn = dict(name=data.get('a'),mode='extended')
                peers = [mtu_target(con,vpn)[0]]
                if data.get('aip'):
                    peers.append(mtu_target(con,dict(vpn,host=data['aip']))[0])
                return peers
            finally:
                con.close()
        peers = targets()
        idx = trial_index()
        if not idx:
            return dict(status='offline')
        token = config_fingerprint(json.dumps(peers,sort_keys=True))
        if data.get('token') and data['token']!=token:
            return dict(status='changed')
        result = dict(status='done',token=token,at=int(_time.time()),count=count)
        with ThreadPoolExecutor(max_workers=4) as pool:
            if not smart:
                flows = pool.submit(nx_transit,{0:peers},15)
            if not data.get('token'):
                tests = [pool.submit(nx_echo,p,count) if p['target'] and data.get('ping' if not smart or i==0 else 'lan') else None
                         for i,p in enumerate(peers)]
                fw = None
                if data.get('firewall'):
                    try:
                        result['forward'] = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip()=='1'
                    except OSError:
                        result['forward'] = None
                    if not smart and all(p['target'] for p in peers):
                        details = []
                        fw = pool.submit(path_firewall,[dict(ip=p['target']) for p in peers],details)
                if data.get('routes'):
                    routes = []
                    for i,p in enumerate(peers):
                        try:
                            dest = p['target'] or str(next(ipaddress.ip_network(p['scope']).hosts()))
                            active = mtu_route_active(dict(p,target=dest))
                            if not smart and peers[1-i]['target']:
                                rt = json.loads(run('ip','-j','-4','route','get',dest,'from',peers[1-i]['target'],'iif',IFACE))
                                active = bool(active and rt and rt[0].get('dev')==IFACE and rt[0].get('type','unicast')=='unicast')
                            routes.append(active)
                        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
                            routes.append(None)
                    result['routes'] = routes
                result['echoes'] = [t.result() if t else None for t in tests]
                if fw:
                    result.update(firewall=fw.result(),details=details)
            if not smart:
                seen = flows.result().get(0)
                result.update(flows=seen[:2] if seen else None,rough=bool(seen and len(seen)>2))
        if idx!=trial_index() or peers!=targets():
            return dict(status='changed')
        return result


def nx_policy(con):
    row = con.execute('SELECT body FROM nx_config WHERE id=1').fetchone()
    return json.loads(row[0]) if row else dict(rules=NX_RULES,items=[],at=0)


def nx_conflicts(con,rules):
    cfg = get_settings(con)
    pool = parse_network(cfg['subnet'])
    peers = peer_rows(con)
    lans,issues = [],[]
    def issue(kind,p,net='',other='',detail=''):
        if rules[kind] and len(issues)<1000:
            issues.append(dict(kind=kind,name=p['name'],net=str(net),other=other,detail=detail))
    routes,allowed = None,{}
    if rules['linux']:
        try:
            for line in run('awg','show',IFACE,'allowed-ips').splitlines():
                words = line.replace(',',' ').split()
                if words:
                    allowed[words[0]] = set(words[1:])
            routes = [(ipaddress.IPv4Network(r['dst'],strict=False),r.get('dev','?'))
                      for r in json.loads(run('ip','-j','-4','route','show','table','main'))
                      if r.get('dst','default')!='default']
        except (ValueError,RuntimeError,OSError,subprocess.SubprocessError):
            routes = None
    for p in peers:
        if rules['active'] and not p['enabled']:
            continue
        if rules['stale'] and p['exported_hash'] and p['exported_hash']!=config_fingerprint(client_config(cfg,p,peers)):
            issue('stale',p)
        for net in string_routes(p['routed_subnets']):
            if not p['enabled']:
                issue('inactive',p,net)
            if net.overlaps(pool):
                issue('pool',p,net,IFACE,str(pool))
            lans.append((net,p))
            if rules['linux'] and p['enabled']:
                if routes is None:
                    issue('linux',p,net,detail='?')
                else:
                    actual = next((dev for n,dev in routes if n==net),'—')
                    if str(net) not in allowed.get(p['public_key'],set()) or actual!=IFACE:
                        issue('linux',p,net,actual,'AllowedIPs' if str(net) not in allowed.get(p['public_key'],set()) else 'Linux')
                    for n,dev in routes:
                        if n!=net and n.subnet_of(net) and dev!=IFACE:
                            issue('linux',p,n,dev,str(net))
    stack = []
    for net,p in sorted(lans,key=lambda x:x[0]):
        stack = [(n,q) for n,q in stack if n.overlaps(net)]
        for n,q in stack:
            issue('duplicate' if net==n else 'overlap',p,net,q['name'],str(n))
        stack.append((net,p))
    return issues


def nx_scan(con,policy,now):
    rules = policy['rules']
    items = nx_conflicts(con,rules)
    alerts = []
    def selected(rows):
        return {json.dumps(x,sort_keys=True):x for x in rows if rules['warnings'] or
                (x['kind'] not in ('inactive','stale') and x['detail']!='?')}
    prev,fresh = selected(policy['items']),selected(items)
    if rules['notify']:
        for group,keys,event in ((fresh,fresh.keys()-prev.keys(),'conflict'),(prev,prev.keys()-fresh.keys(),'resolved')):
            if keys and (event=='conflict' or rules['resolved']):
                alerts.append(dict(kind=event,label=group[sorted(keys)[0]]['name']+' · '+str(len(keys)),link=True))
    policy.update(items=items,at=now,revision=nx_revision(con))
    con.execute('INSERT OR REPLACE INTO nx_config VALUES(1,?)',(json.dumps(policy),))
    return alerts


def nx_revision(con):
    return config_fingerprint(json.dumps([list(r) for r in con.execute(
        'SELECT name,ip,enabled,routed_subnets,exported_hash,address_mask,routing FROM clients ORDER BY name')]+
        [con.execute('SELECT MAX(id) FROM nx_log').fetchone()[0]]))


def nx_read(con,data,now):
    action = data['action']
    if action=='nx-log':
        logs = []
        names = {diagnostic_key(r):r['name'] for r in con.execute('SELECT name,public_key FROM clients')}
        for i,at,raw in con.execute('SELECT * FROM nx_log ORDER BY id DESC'):
            item = json.loads(raw)
            item['current'] = names.get(item.pop('identity',None),'')
            if i==data.get('id') or not data.get('id'):
                if not data.get('id'):
                    item['affected'] = bool(item['affected'])
                    for key in ('before','after'):
                        if 'allowed' in item[key]:
                            item[key]['allowed'] = config_fingerprint(item[key]['allowed'])
                logs.append(dict(item,id=i,at=at))
        return dict(logs=logs)
    if action=='nx-issues':
        return nx_policy(con)
    if action=='nx-history':
        start = now-MON_SPANS.get(data.get('period','24h'),86400)
        return dict(samples=[dict(json.loads(body),at=at) for at,body in con.execute(
            'SELECT at,body FROM nx_samples WHERE pair=? AND at>=? ORDER BY at DESC',(data.get('id'),start))])
    pairs = []
    for i,body,state in con.execute('SELECT * FROM nx_pairs'):
        item = json.loads(body)
        item['halted'] = None if item.get('removed') else nx_halted(con,item)
        item.pop('identity',None)
        pairs.append(dict(item,id=i,state=json.loads(state)))
    result = dict(pairs=pairs)
    if action=='nx-summary':
        result.update(policy=nx_policy(con),recent=[dict(id=i,at=at,name=json.loads(raw)['name'],
                      actor=json.loads(raw)['actor']) for i,at,raw in con.execute('SELECT * FROM nx_log ORDER BY id DESC LIMIT 10')])
    return result


def nx_configure(con,data,now):
    action = data['action']
    if action in ('nx-log','nx-issues','nx-history','nx-pairs','nx-summary'):
        return nx_read(con,data,now)
    if action in ('nx-preview','nx-restore'):
        return nx_restore(con,data,action=='nx-preview')
    with con:
        if action in ('nx-rules','nx-scan'):
            policy = nx_policy(con)
            if action=='nx-rules':
                rules = data.get('rules')
                if (not isinstance(rules,dict) or set(rules)!=set(NX_RULES) or rules['period'] not in (0,900,3600,21600,86400)
                        or any(type(rules[k]) is not type(v) for k,v in NX_RULES.items())):
                    raise ValueError('Invalid monitor settings')
                policy.update(rules=rules,at=0,revision='',items=[])
                con.execute('INSERT OR REPLACE INTO nx_config VALUES(1,?)',(json.dumps(policy),))
                return dict(ok=True)
            alerts = nx_scan(con,policy,now)
            if alerts:
                con.execute('INSERT OR REPLACE INTO nx_config VALUES(2,?)',(json.dumps(alerts),))
            return policy
        pid = data.get('id',0)
        if type(pid) is not int or not 0<=pid<2**63:
            raise ValueError('Invalid monitor settings')
        old = {}
        if pid:
            row = con.execute('SELECT body FROM nx_pairs WHERE id=?',(pid,)).fetchone()
            if row:
                old = json.loads(row[0])
            if not old or data.get('rev')!=old['rev'] or old.get('removed'):
                raise ValueError('Client settings changed. Reload the page before editing.')
        if action=='nx-save':
            opts = data.get('opts')
            if (not isinstance(opts,dict) or set(opts)!=set(NX_OPTIONS)
                    or any(type(opts[k]) is not type(v) for k,v in NX_OPTIONS.items())
                    or opts['days'] not in (1,7,30) or opts['interval'] not in (60,300,900)
                    or opts['silence'] not in (0,300,900,1800,3600) or not 1<=opts['minimum']<=1000000
                    or opts['repeat'] not in (0,900,1800,3600) or not 1<=opts['windows']<=60 or not 1<=opts['recover']<=3):
                raise ValueError('Invalid monitor settings')
            targets = nx_targets(con,data)
            item = dict(kind=data['kind'],a=targets[0]['name'],b=targets[1]['name'],
                        left=targets[0]['scope'],right=targets[1]['scope'],identity=nx_identity(targets),
                        label=monitor_label(data.get('label'),80),opts=opts,until=old.get('until',0),reason=old.get('reason',''))
            for side,p in zip(('a','b'),targets):
                item[side+'ip'] = p['target'] if data['kind']=='hosts' else ''
                item[side+'net'] = p['route'] if data['kind']!='vpn' else ''
            if pid and old['identity']!=item['identity']:
                raise ValueError('Client settings changed. Reload the page before editing.')
            if not pid and con.execute('SELECT count(*) FROM nx_pairs').fetchone()[0]>=64:
                raise ValueError('Invalid monitor settings')
        elif pid and action=='nx-pause':
            until = data.get('until')
            if type(until) is not int or until and not now<until<=now+31536000:
                raise ValueError('Invalid monitor settings')
            item = dict(old,until=until,reason=monitor_label(data['reason'],120) if until else '')
        elif pid and action=='nx-delete':
            if not data.get('keep'):
                con.execute('DELETE FROM nx_samples WHERE pair=?',(pid,))
                con.execute('DELETE FROM nx_pairs WHERE id=?',(pid,))
                return dict(ok=True)
            item = dict(old,removed=now)
        elif pid and action=='nx-renew':
            # The same clients under their present addresses and keys; the history stays.
            targets = nx_targets(con,old)
            item = dict(old,left=targets[0]['scope'],right=targets[1]['scope'],identity=nx_identity(targets))
            item.pop('moved',None)
        else:
            raise ValueError('Invalid monitor settings')
        item['rev'] = secrets.token_hex(12)
        if pid:
            con.execute("UPDATE nx_pairs SET body=?,state='{}' WHERE id=?",(json.dumps(item),pid))
        else:
            pid = con.execute("INSERT INTO nx_pairs(body,state) VALUES(?,'{}')",(json.dumps(item),)).lastrowid
    return dict(ok=True,id=pid)


def nx_sample(pair,state,counts,now,paused=False,denied=False,muted=False):
    """Advance exactly one minute. Never turn a capture gap or maintenance into a failed check."""
    opts = pair['opts']
    if paused or counts is None:
        return dict(status='work' if paused else 'unknown',at=now,last=state.get('last',0)),None
    if now-state.get('tick',now)>75:
        state = dict(last=state.get('last',0))
    rough = state.pop('rough',False) and 'pending' in state or len(counts)>2
    totals = state.get('pending',[[0,0,0],[0,0,0]])
    for prev,row in zip(totals,counts):
        prev[0]+=row[0]
        prev[1]+=row[1]
        prev[2]=max(prev[2],row[2])
    ticks = state.get('ticks',0)+1
    state.update(tick=now,last=max(state.get('last',0),counts[0][2],counts[1][2]))
    if ticks*60<opts['interval']:
        return dict(state,pending=totals,ticks=ticks,rough=rough),None
    state.pop('pending',None)
    a,b = totals[0][0],totals[1][0]
    status = 'both' if a and b else 'one' if a or b else 'empty'
    direction = 'a' if a else 'b'
    streak = (state.get('streak',0) if state.get('direction')==direction else 0)+1 if status=='one' and a+b>=opts['minimum'] else 0
    silence = state.get('silence',0)+opts['interval'] if not a+b else 0
    good = state.get('good',0)+1 if status=='both' else 0
    alarm = ('blocked' if denied and status!='both' else 'one' if streak>=opts['windows'] else
             'quiet' if opts['silence'] and silence>=opts['silence'] else '')
    out = dict(state,at=now,ticks=0,flows=totals,good=good,silence=silence,streak=streak,
               direction=direction,status=status,warning=alarm,denied=denied,rough=rough)
    if opts['notify'] and not muted:
        if good>=opts['recover'] and state.get('alert'):
            out.update(alert='',sent=0)
            return out,'back' if opts['back'] else None
        if alarm and opts[alarm] and (state.get('alert')!=alarm or opts['repeat'] and now-state['sent']>=opts['repeat']):
            out.update(alert=alarm,sent=now)
            return out,alarm
    return out,None


def nx_cycle():
    """Run outside both controller locks. Re-read revisions before committing any observation."""
    now = int(_time.time())
    alerts = []
    con = sqlite3.connect(str(DB),timeout=5)
    con.row_factory = sqlite3.Row
    try:
        policy = nx_policy(con)
        rules = policy['rules']
        if (rules['period'] and now-policy['at']>=rules['period'] or
                rules['changed'] and nx_revision(con)!=policy.get('revision')):
            with con:
                con.execute('BEGIN IMMEDIATE')
                alerts.extend(nx_scan(con,nx_policy(con),now))
        with con:
            pending = con.execute('SELECT body FROM nx_config WHERE id=2').fetchone()
            if pending:
                alerts.extend(json.loads(pending[0]))
                con.execute('DELETE FROM nx_config WHERE id=2')
        work = monitor_work(con,now)
        watching,items = {},{}
        for pid,raw,previous in con.execute('SELECT * FROM nx_pairs'):
            pair = json.loads(raw)
            opts = pair['opts']
            cutoff = now-opts['days']*86400
            with con:
                con.execute('DELETE FROM nx_samples WHERE pair=? AND at<?',(pid,cutoff))
                if pair.get('removed'):
                    if pair['removed']<cutoff:
                        con.execute('DELETE FROM nx_pairs WHERE id=?',(pid,))
                    continue
                found = nx_relink(con,pair)
                if found:
                    pair,fresh = found,json.dumps(found)
                    con.execute('UPDATE nx_pairs SET body=? WHERE id=? AND body=?',(fresh,pid,raw))
                    raw = fresh
            paused = pair['until']>now
            muted = False
            try:
                peers = nx_targets(con,pair)
                planned = any(w['start']<now+60 and diagnostic_key(p) in w['members'] for p in peers for w in work)
                paused |= planned and opts['maintenance']
                muted = planned and opts['mute'] or bool(clients_away(con,{pair['a'],pair['b']}))
                if not paused and pair['identity']==nx_identity(peers):
                    watching[pid]=peers
            except ValueError:
                pass
            items[pid]=(raw,pair,json.loads(previous),paused,muted)
        if not items:
            return alerts
        index = trial_index()
        start = _time.monotonic()
        counts = nx_transit(watching,60) if index and watching else {}
        if _time.monotonic()-start<59:
            _time.sleep(max(0,60-(_time.monotonic()-start)))
        if trial_index()!=index:
            counts = {}
        now = int(_time.time())
        try:
            rules = forward_rules(subprocess.run(['iptables','-w','1','-t','filter','-S'],capture_output=True,
                                  text=True,timeout=3,check=True).stdout) if counts else None
        except (OSError,ValueError,subprocess.SubprocessError):
            rules = None
        with con:
            con.execute('BEGIN IMMEDIATE')
            for pid,(raw,pair,state,paused,muted) in items.items():
                sample = counts.get(pid)
                denied = False
                if sample is not None:
                    try:
                        peers = nx_targets(con,pair)
                        if nx_identity(peers)!=pair['identity']:
                            sample = None
                        elif rules and pair['kind']!='lan' and pair['opts']['blocked']:
                            a,b = [p['target'] for p in peers]
                            denied = any(forward_decision(rules,x,y) in ('drop','reject') for x,y in ((a,b),(b,a)))
                    except ValueError:
                        sample = None
                updated,event = nx_sample(pair,state,sample,now,paused,denied,muted)
                if not con.execute('UPDATE nx_pairs SET state=? WHERE id=? AND body=?',
                                   (json.dumps(updated),pid,raw)).rowcount:
                    continue
                if updated.get('at')==now:
                    point = {k:updated[k] for k in ('status','flows','warning','denied','rough') if updated.get(k)}
                    point['step'] = pair['opts']['interval']          # 1.26.2: the interval may be another one later
                    con.execute('INSERT OR REPLACE INTO nx_samples VALUES(?,?,?)',(pid,now,json.dumps(point)))
                if event:
                    label = pair['label']
                    if pair['opts']['showip']:
                        label+=' · '+pair['left']+' ↔ '+pair['right']
                    alerts.append(dict(kind=event,label=label,link=pair['opts']['link'],pair=pid,
                                       packets=' / '.join(('≥ ' if updated.get('rough') else '')+str(v[0]) for v in updated['flows'])))
        return alerts
    finally:
        con.close()
