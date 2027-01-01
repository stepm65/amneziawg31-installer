def quality_ping(address, count=20):
    """One bounded IPv4 echo series. Missing replies leave gaps, including in the jitter calculation."""
    cp = subprocess.run(['ping', '-4', '-n', '-I', IFACE, '-c', str(count), '-i', '0.08' if count==50 else '0.2', '-W', '1', '-w', '8', address],
                        env={**os.environ, 'LC_ALL':'C'}, text=True, capture_output=True, timeout=10)
    totals = re.search(rf'^{count} packets transmitted, (\d+) received\b', cp.stdout, re.M)
    if cp.returncode not in (0, 1) or not totals:
        raise RuntimeError('MTU probe unavailable')
    values = [None] * count
    for line in cp.stdout.splitlines():
        if not line.startswith('64 bytes from ' + address + ':'):
            continue
        match = re.search(r'\bicmp_seq=(\d+)\b.*?\btime[=<]([0-9.]+) ms', line)
        if match and 1 <= int(match[1]) <= count:
            i = int(match[1])-1
            if values[i] is None:
                values[i] = float(match[2])
    if sum(v is not None for v in values) != int(totals[1]):
        raise RuntimeError('MTU probe unavailable')
    return values


def quality_summary(values):
    replies = [v for v in values if v is not None]
    diffs = [abs(b-a) for a,b in zip(values, values[1:]) if a is not None and b is not None]
    return dict(received=len(replies), loss=round(100*(len(values)-len(replies))/len(values)) if values else 100,
                avg=round(sum(replies)/len(replies), 2) if replies else None,
                jitter=round(sum(diffs)/len(diffs), 2) if diffs else None,
                minimum=min(replies, default=None), maximum=max(replies, default=None))


def client_quality(name, peer):
    if not peer['enabled'] or not interface_mtu():
        return {'status': 'offline'}
    with LOCK.with_name(IFACE + '-mtu.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'status': 'busy'}
        if trial_read().get('status') in TRIAL_ACTIVE:
            return {'status': 'busy'}
        if not live_stats().get(peer['public_key'], {}).get('endpoint'):
            return {'status': 'offline'}
        try:
            if not mtu_route_active(peer):
                return {'status': 'route'}
            reference = None
            if peer['target'] != peer['ip']:
                reference = quality_summary(quality_ping(peer['ip']))['received']
                if not mtu_route_active(peer):
                    return {'status': 'route'}
            values = quality_ping(peer['target'])
        except FileNotFoundError:
            return {'status': 'missing'}
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
            return {'status': 'error'}
    result = dict(kind='quality', status='ok', target=peer['target'], values=values,
                  reference=reference, **quality_summary(values))
    if not diagnostic_save(name, peer, result):
        return {'status':'history_error', 'measurement':result, 'identity':diagnostic_key(peer)[:16], 'ip':peer['ip']}
    return {'status':'ok','measurement':{'avg':result['avg'],'loss':result['loss']}}


def peer_path(source, destination):
    """Verify local forwarding and both kernel decisions, without sending a packet as another client."""
    result = dict(forward=None, routes=None)
    try:
        result['forward'] = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1'
        for a,b in ((source,destination), (destination,source)):
            peer = dict(b, target=b['ip'], route=b['ip']+'/32')
            if not mtu_route_active(peer):
                return dict(result, routes=False)
            route = json.loads(run('ip', '-j', '-4', 'route', 'get', b['ip'], 'from', a['ip'], 'iif', IFACE))
            if not route or route[0].get('dev') != IFACE or route[0].get('type','unicast') != 'unicast':
                return dict(result, routes=False)
        result['routes'] = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    return result


def forward_walk(chains, root, policy, parse, trace=None):
    """Propagate every possible verdict, including conditional returns to the caller."""
    budget = 8192
    def visit(chain, stack):
        nonlocal budget
        if chain in stack or len(stack) >= 24 or chain not in chains:
            return {'unknown'}
        possible = set()
        for number,rule in enumerate(chains[chain],1):
            budget -= 1
            if budget < 0:
                return {'unknown'}
            match, op, target = parse(rule)
            if match is False or op == 'continue':
                continue
            if trace is not None and match is True and op in ('accept','drop','reject'):
                trace.append([chain,number,op])
            decisions = visit(target, stack + (chain,)) if op in ('jump', 'goto') else {op}
            resume = op == 'jump' and 'return' in decisions
            if resume:
                decisions.remove('return')
            possible.update(decisions)
            if 'unknown' in possible or (match is True and not resume):
                return possible
        return possible | {'return'}

    verdicts = visit(root, ())
    if 'return' in verdicts:
        verdicts.remove('return')
        verdicts.add(policy)
    return verdicts.pop() if len(verdicts) == 1 else 'unknown'


def forward_rules(rules):
    """IPv4 filter table. A live path check evaluates new flows, never just established replies."""
    import shlex
    policy, chains = 'unknown', {'FORWARD': []}
    try:
        for line in rules.splitlines():
            if line.startswith('-P FORWARD '):
                policy = {'ACCEPT':'accept','DROP':'drop'}.get(line.split()[-1], 'unknown')
            elif line.startswith('-N '):
                chains.setdefault(line.split()[1], [])
            elif line.startswith('-A '):
                words = shlex.split(line)
                chains.setdefault(words[1], []).append(words[2:])
    except (ValueError, IndexError):
        return {},'unknown'
    return chains, policy


def forward_decision(rules, source, destination, trace=None, leave='', state='NEW'):
    """leave: the interface the packet goes out of, when it is not this one. state: NEW, or ESTABLISHED for the replies."""
    chains, policy = forward_rules(rules) if isinstance(rules,str) else rules

    def parse(words):
        match, op, target = True, 'continue', None
        if any(a == '-j' and b in ('TCPMSS','MARK','CONNMARK') for a, b in zip(words, words[1:])):
            return False, op, None                   # changes a packet, decides nothing
        plain, negated = [w for w in words if w != '!'], set()
        for i, word in enumerate(words[:-1]):
            if word == '!':
                negated.add(words[i+1])
        if len(plain) % 2 or not negated <= {'-i','-o','-s','-d','--ctstate'}:
            return None, 'unknown', None
        for opt, val in zip(plain[::2], plain[1::2]):
            if opt in ('-i','-o'):
                dev = leave if opt == '-o' and leave else IFACE
                if (dev.startswith(val[:-1]) if val.endswith('+') else dev == val) == (opt in negated):
                    return False, op, target
            elif opt in ('-s','-d'):
                ip = source if opt == '-s' else destination
                if (ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(val, strict=False)) == (opt in negated):
                    return False, op, target
            elif opt in ('-j','-g'):
                target = val
                if val in ('ACCEPT','DROP','REJECT','RETURN'):
                    op = val.lower()
                elif val in ('LOG','NFLOG'):
                    return False, 'continue', None
                else:
                    op = 'jump' if opt == '-j' else 'goto'
            elif (opt, val) == ('-m','comment') or opt == '--comment' or (opt == '--reject-with' and op == 'reject'):
                continue
            elif opt == '-m' and val in ('conntrack','state','icmp','udp','tcp','limit'):
                continue
            elif opt in ('--ctstate','--state'):
                states = set(val.split(','))
                # Between two clients nothing is translated: DNAT never applies to a flow this function is asked about.
                if not states <= {'NEW','ESTABLISHED','RELATED','INVALID','UNTRACKED','DNAT'}:
                    return None, 'unknown', None
                if (state in states) == (opt in negated):
                    return False, op, target
            elif opt == '--ctdir':
                if (val == 'ORIGINAL') != (state == 'NEW'):
                    return False, op, target
            elif opt in ('-p','--icmp-type','--sport','--dport','--limit','--limit-burst'):
                # Different protocols may take different paths. Only report a common verdict.
                match = None
            else:
                return None, 'unknown', None
        return match, op, target
    try:
        return forward_walk(chains, 'FORWARD', policy, parse, trace)
    except ValueError:
        return 'unknown'


def firewalld_decision(table, source, destination, leave='', state='NEW'):
    """Inspect firewalld's native inet table, including zone dispatch, for new IPv4 flows."""
    chains, roots = {}, []
    for item in table['nftables']:
        if 'chain' in item:
            chain = item['chain']
            chains.setdefault(chain['name'], [])
            if chain.get('hook') == 'forward':
                roots.append((chain['name'], chain.get('policy','accept')))
        elif 'rule' in item:
            rule = item['rule']
            chains.setdefault(rule['chain'], []).append(rule['expr'])

    def parse(expressions):
        match = True
        for expr in expressions:
            kind, value = next(iter(expr.items()))
            if kind in ('log','counter'):
                continue
            if kind in ('accept','drop','reject','return','continue'):
                return match, kind, None
            if kind in ('jump','goto'):
                return match, kind, value['target']
            if kind != 'match' or value['op'] not in ('==','in','!='):
                return None, 'unknown', None
            left, right = value['left'], value['right']
            options = right.get('set', [right]) if isinstance(right, dict) else [right]
            meta = left.get('meta', {}).get('key')
            payload = left.get('payload', {})
            if meta in ('iifname', 'oifname', 'nfproto') and all(isinstance(s,str) and '*' not in s and not s.startswith('@') for s in options):
                hit = ('ipv4' if meta == 'nfproto' else leave if meta == 'oifname' and leave else IFACE) in options
            elif left == {'ct': {'key':'state'}} and all(isinstance(s, str) for s in options):
                hit = state.lower() in options
            elif payload.get('protocol') == 'ip' and payload.get('field') in ('saddr','daddr'):
                addr = ipaddress.IPv4Address(source if payload['field']=='saddr' else destination)
                def network(net):
                    if isinstance(net, dict):
                        net = str(net['prefix']['addr']) + '/' + str(net['prefix']['len'])
                    return ipaddress.IPv4Network(net, strict=False)
                hit = any(addr in network(net) for net in options)
            else:
                match = None
                continue
            if hit == (value['op'] == '!='):
                return False, 'continue', None
        return match, 'continue', None

    if len(roots) != 1 or roots[0][1] not in ('drop','accept'):
        return 'unknown'
    return forward_walk(chains, *roots[0], parse)


def path_firewall(peers,details=None):
    args = ['iptables','-w','1','-t','filter','-S']
    try:
        # A single snapshot includes the chains called by FORWARD, including UFW and firewalld.
        cp = subprocess.run(args, check=True, timeout=3, capture_output=True, text=True)
        a,b = (p['ip'] for p in peers)
        pairs = [(a,b),(b,a)]
        traces = [[],[]]
        verdicts = [forward_decision(cp.stdout,x,y,t) for (x,y),t in zip(pairs,traces)]
        if details is not None:
            details.extend(t[0] if len(t)==1 and t[0][2]==v else [] for t,v in zip(traces,verdicts))
        if shutil.which('firewall-cmd') and shutil.which('nft'):
            native = subprocess.run(['nft','-j','list','table','inet','firewalld'],
                                    timeout=3, capture_output=True, text=True)
            if native.returncode == 0:
                table = json.loads(native.stdout)
                for i,(x,y) in enumerate(pairs):
                    if verdicts[i] == 'accept':
                        verdicts[i] = firewalld_decision(table,x,y)
            elif not any('-N '+name in cp.stdout for name in ('FORWARD_direct','FORWARD_IN_ZONES','FWDI_')):
                # An active native firewall with unreadable rules may still block an iptables ACCEPT.
                if subprocess.run(['firewall-cmd','--state'], timeout=2, capture_output=True).returncode == 0:
                    return ['unknown' if v=='accept' else v for v in verdicts]
        return verdicts
    except (OSError,ValueError,KeyError,IndexError,TypeError,AttributeError,StopIteration,subprocess.SubprocessError):
        return ['unknown','unknown']


def world_firewall(flows):
    """1.21: does the server pass these packets from this interface to another one? flows: (out, source, destination, state)."""
    listings = []
    for table in ('mangle', 'filter'):
        listings.append(subprocess.run(['iptables', '-w', '2', '-t', table, '-S'], check=True, timeout=5, capture_output=True, text=True).stdout)
    native = None
    if shutil.which('firewall-cmd') and shutil.which('nft'):
        found = subprocess.run(['nft', '-j', 'list', 'table', 'inet', 'firewalld'], timeout=5, capture_output=True, text=True)
        if found.returncode == 0: native = json.loads(found.stdout)
        elif (not any('-N '+name in listings[1] for name in ('FORWARD_direct', 'FORWARD_IN_ZONES', 'FWDI_'))
              and subprocess.run(['firewall-cmd', '--state'], timeout=5, capture_output=True).returncode == 0): native = False
    result = []
    for leave, source, destination, state in flows:
        verdicts = [forward_decision(rules, source, destination, leave=leave, state=state) for rules in listings]
        if native: verdicts.append(firewalld_decision(native, source, destination, leave, state))
        elif native is False: verdicts.append('unknown')
        result.append('drop' if set(verdicts) & {'drop', 'reject'} else 'unknown' if 'unknown' in verdicts else 'accept')
    return result


def world(con, data):
    """1.21: this server among the others of the machine. access: whom its clients reach. path: one end of a route."""
    cfg, peers = get_settings(con), peer_rows(con)
    net = parse_network(cfg['subnet'])
    names = re.compile(r'awg[0-9]{1,2}')
    if data.get('action') == 'access':
        others = data.get('others')
        if not isinstance(others, list) or len(others) > 32: raise ValueError('Invalid monitor window')
        flows = []
        for other in others:
            if not isinstance(other, dict) or not names.fullmatch(str(other.get('interface', ''))): raise ValueError('Invalid monitor window')
            there = parse_network(str(other.get('subnet', '')))
            here, far = [str(list(itertools.islice(n.hosts(), 3))[-1]) for n in (net, there)]
            flows += [(other['interface'], here, far, 'NEW'), (other['interface'], here, far, 'ESTABLISHED')]
        result = dict(access_live(con), mode=cfg['mode'], isolated=switch(cfg, 'client_to_client') == 'off', host_access=switch(cfg, 'host_access'),
                      private_access=switch(cfg, 'private_access'), reach={}, answers={})
        try: verdicts = world_firewall(flows)
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, StopIteration, subprocess.SubprocessError): verdicts = ['unknown']*len(flows)
        for i, other in enumerate(others):
            result['reach'][other['interface']], result['answers'][other['interface']] = verdicts[2*i], verdicts[2*i+1]
        return result
    if data.get('action') != 'path' or not names.fullmatch(str(data.get('out', ''))) or type(data.get('reply', False)) is not bool:
        raise ValueError('Invalid monitor window')
    p = next((p for p in peers if p['name'] == data.get('name')), None)
    if p is None: raise ValueError('Клиент не найден')
    try: source, target = (ipaddress.IPv4Address(str(data.get(k, ''))) for k in ('source', 'target'))
    except ValueError: raise ValueError('Invalid monitor window') from None
    own = [ipaddress.ip_network(p['ip'])]+list(string_routes(p.get('routed_subnets') or ''))
    if not any(source in n for n in own): raise ValueError('Invalid monitor window')
    running = subprocess.run(['ip', 'link', 'show', IFACE], capture_output=True).returncode == 0
    shake = int(live_stats().get(p['public_key'], {}).get('handshake') or 0) if running else 0
    allowed = [n for n in (ipaddress.ip_network(x.strip(), strict=False) for x in client_allowed_ips(cfg, p, peers).split(',') if x.strip()) if n.version == 4]
    result = dict(running=running, enabled=bool(p['enabled']), age=int(_time.time())-shake if shake else None, allowed=any(target in n for n in allowed),
                  stale=bool(p['exported_hash']) and p['exported_hash'] != config_fingerprint(client_config(cfg, p, peers)),
                  isolated=switch(cfg, 'client_to_client') == 'off', mode=cfg['mode'], owner=None, route='', firewall='unknown', forward=None)
    if not running: return result
    try:
        found = [(mask, key) for start, mask, key, _ in allowed_table(run('awg', 'show', IFACE, 'allowed-ips'))[1] if int(source) & mask == start]
        result['owner'] = bool(found) and max(found)[1] == p['public_key']
        result['forward'] = Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '1'
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError): pass
    found = subprocess.run(['ip', '-j', '-4', 'route', 'get', str(target), 'from', str(source), 'iif', IFACE], capture_output=True, text=True, timeout=5)
    try: result['route'] = next(r.get('dev', '') for r in json.loads(found.stdout) if r.get('type', 'unicast') == 'unicast') if found.returncode == 0 else ''
    except (ValueError, StopIteration): pass
    try: result['firewall'], = world_firewall([(data['out'], str(source), str(target), 'ESTABLISHED' if data.get('reply') else 'NEW')])
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, StopIteration, subprocess.SubprocessError): pass
    return result


def observe_flows(peers, deadline):
    """Count only forwarded IPv4 egress on this tunnel. Do not retain headers or read payloads."""
    import socket
    import struct
    addresses = {ipaddress.IPv4Address(p['ip']).packed:i for i,p in enumerate(peers)}
    counts = {}
    try:
        # ETH_P_ALL on bind includes PACKET_OUTGOING. Start with protocol 0 to avoid other devices.
        with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0) as sock:
            sock.bind((IFACE, 3))
            sock.settimeout(0.25)
            while _time.monotonic() < deadline:
                try:
                    header, addr = sock.recvfrom(20)
                except socket.timeout:
                    continue
                if (addr[0] != IFACE or addr[1]!=0x0800 or addr[2]!=socket.PACKET_OUTGOING
                        or len(header)!=20 or header[0] >> 4 != 4):
                    continue
                a,b = addresses.get(header[12:16]),addresses.get(header[16:20])
                if a is not None and b is not None and a != b:
                    counts[a,b] = counts.get((a,b),0)+1
            # SOL_PACKET / PACKET_STATISTICS. An overrun is not evidence that the path was idle.
            if struct.unpack('II',sock.getsockopt(263,6,8))[1]:
                return None
        return counts
    except (AttributeError, OSError, struct.error):
        return None


def path_observe(peers, deadline):
    flows = observe_flows(peers,deadline)
    return None if flows is None else [flows.get((0,1),0),flows.get((1,0),0)]


def matrix_peers():
    from contextlib import closing
    with closing(sqlite3.connect(f'file:{DB.as_posix()}?mode=ro', uri=True, timeout=2)) as con:
        con.row_factory = sqlite3.Row
        return sorted((dict(p) for p in con.execute('SELECT name,ip,public_key,enabled FROM clients')),
                      key=lambda p: ipaddress.IPv4Address(p['ip']))


def matrix_blocks(peers, flows):
    """Report only definite blocks of both directions. Unknown rules leave the pair unverified."""
    blocked = []
    try:
        if Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() == '0':
            return 'all'
        cp = subprocess.run(['iptables','-w','1','-t','filter','-S'], check=True, timeout=3,
                            capture_output=True, text=True)
        rules = forward_rules(cp.stdout)
        table = None
        if shutil.which('firewall-cmd') and shutil.which('nft'):
            native = subprocess.run(['nft','-j','list','table','inet','firewalld'],
                                    timeout=3, capture_output=True, text=True)
            if native.returncode == 0:
                table = json.loads(native.stdout)
        def denied(a,b):
            verdict = forward_decision(rules,a,b)
            if table and verdict=='accept':
                verdict = firewalld_decision(table,a,b)
            return verdict in ('drop','reject')
        deadline = _time.monotonic()+4
        for i,p in enumerate(peers):
            for j in range(i):
                if _time.monotonic() > deadline:
                    return blocked
                if (i,j) in flows or (j,i) in flows:
                    continue
                a,b = p['ip'],peers[j]['ip']
                if denied(a,b) and denied(b,a):
                    blocked.append([i,j])
    except (OSError,ValueError,KeyError,IndexError,TypeError,AttributeError,StopIteration,subprocess.SubprocessError):
        pass
    return blocked


def monitor_matrix():
    with LOCK.with_name(IFACE + '-mtu.lock').open('a') as guard:
        try:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(status='busy')
        if trial_read().get('status') in TRIAL_ACTIVE:
            return dict(status='busy')
        index = trial_index()
        if not index:
            return dict(status='offline')
        peers = matrix_peers()
        if len(peers)<2:
            return dict(status='few')
        flows = observe_flows(peers,_time.monotonic()+15)
        if flows is None:
            return dict(status='error')
        stamp = int(_time.time())
        blocks = matrix_blocks(peers,flows)
        if index != trial_index() or matrix_peers()!=peers:
            return dict(status='changed')
        return dict(status='ok',at=stamp,peers=[[p['name'],p['ip']] for p in peers],
                    flows=list(flows),counts=list(flows.values()),blocked=blocks)


def path_targets(con, data):
    if (set(data) != {'path','source','destination','token'} or data['path'] not in ('check','observe')
            or data['source'] == data['destination'] or not isinstance(data['token'],str)
            or not re.fullmatch('[a-f0-9]{32}', data['token'])):
        raise ValueError('Invalid MTU request')
    return [dict(mtu_target(con,{'name':name})[0],name=name) for name in (data['source'],data['destination'])]


def path_ping(peer, stats):
    if not peer['enabled'] or not stats.get(peer['public_key'],{}).get('endpoint'):
        return {'status':'offline'}
    try:
        if not mtu_route_active(peer):
            return {'status':'route'}
        values = [v for v in quality_ping(peer['ip'],10) if v is not None]
        return dict(status='ok', received=len(values), avg=round(sum(values)/len(values),2) if values else None)
    except FileNotFoundError:
        return {'status':'missing'}
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):
        return {'status':'error'}


def path_progress(data):
    if (set(data) != {'path','token'} or data['path']!='progress' or not isinstance(data['token'],str)
            or not re.fullmatch('[a-f0-9]{32}',data['token'])):
        raise ValueError('Invalid MTU request')
    try:
        entry = json.loads(trial_path('.path').read_text())
        if entry['token']==data['token'] and 0 <= _time.monotonic()-entry['start'] <= 18:
            return entry['result']
    except (OSError,KeyError,ValueError):
        pass
    return {'status':'waiting'}


def path_check(peers, token, observe=False):
    from concurrent.futures import ThreadPoolExecutor
    with LOCK.with_name(IFACE + '-mtu.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'status':'busy'}
        if trial_read().get('status') in TRIAL_ACTIVE:
            return {'status':'busy'}
        index = trial_index()
        if not index:
            return {'status':'offline'}
        stats = live_stats()
        start = _time.monotonic()
        result = dict(status='running', names=[p['name'] for p in peers], ips=[p['ip'] for p in peers])
        progress = trial_path('.path')
        if observe:
            result['counts'] = path_observe(peers,start+60)
        else:
            try:
                with ThreadPoolExecutor(max_workers=4) as pool:
                    observed = pool.submit(path_observe,peers,start+15)
                    echoes = [pool.submit(path_ping,p,stats) for p in peers]
                    firewall = pool.submit(path_firewall,peers)
                    result.update(peer_path(*peers))
                    result.update(pings=[job.result() for job in echoes], firewall=firewall.result())
                    try:
                        atomic_write(progress,json.dumps(dict(start=start,token=token,result=result)))
                    except OSError:
                        pass  # The final response does not depend on progress updates.
                    result['counts'] = observed.result()
            finally:
                try:
                    progress.unlink()
                except OSError:
                    pass
        if trial_index()!=index:
            return {'status':'changed'}
        # A client may have moved, changed address or been replaced while the lock was released.
        try:
            con = sqlite3.connect(f'file:{DB.as_posix()}?mode=ro', uri=True, timeout=1)
            try:
                for p in peers:
                    same = con.execute('''SELECT 1 FROM clients WHERE name=? AND ip=?
                                          AND public_key=? AND enabled=?''',
                                       (p['name'],p['ip'],p['public_key'],p['enabled'])).fetchone()
                    if not same:
                        return {'status':'changed'}
            finally:
                con.close()
        except sqlite3.Error:
            return {'status':'changed'}
        stats = live_stats()
        now = int(_time.time())
        ages = []
        for p in peers:
            stamp = stats.get(p['public_key'],{}).get('handshake')
            ages.append(now-stamp if stamp and stamp <= now else None)
        return dict(result,status='done',ages=ages)


def diagnostic_data(con, state, peer, data):
    state['quality'] = next(iter(diagnostic_history(con, peer, latest=True)), None)
    if 'monitor' in data:
        if data['monitor'] not in (*MON_SPANS,'events'):
            raise ValueError('Invalid monitor window')
        state['link'] = monitor_read(con,peer,data)
    if 'history' in data:
        page, ids = data['history'], data.get('ids', [])
        if (type(page) is not int or not 0 <= page <= 100000 or not isinstance(ids, list)
                or (ids and (len(ids) != 2 or page or any(type(i) is not int or not 0 < i < 2**63 for i in ids)))):
            raise ValueError('Invalid MTU request')
        state['measurements'] = diagnostic_history(con,peer,page,ids,kind=data.get('kind',''))
        if 'keep' in data:
            keep = data['keep']
            if type(keep) is not int or not 0 < keep < 2**63 or ids:
                raise ValueError('Invalid MTU request')
            pinned = diagnostic_history(con, peer, ids=(keep,keep))
            if pinned:
                state['pinned'] = pinned[0]
