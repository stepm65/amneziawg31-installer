def interface_mtu():
    try:
        return int((Path('/sys/class/net') / IFACE / 'mtu').read_text())
    except (OSError, ValueError):
        return None


def mss_status():
    """Check both rules installed by firewall_lines, without changing counters or rules."""
    try:
        codes = [subprocess.run(
            ['iptables', '-w', '1', '-t', 'mangle', '-C', 'FORWARD', direction, IFACE,
             '-p', 'tcp', '--tcp-flags', 'SYN,RST', 'SYN', '-j', 'TCPMSS', '--clamp-mss-to-pmtu'],
            capture_output=True, timeout=2).returncode for direction in ('-o', '-i')]
    except (OSError, subprocess.TimeoutExpired):
        return 'unknown'
    if any(code not in (0, 1) for code in codes):
        return 'unknown'
    return ('off', 'partial', 'on')[codes.count(0)]


def mtu_target(con, data):
    mode = data.get('mode', 'quick')
    host = data.get('host', '')
    if (set(data) - {'name', 'mode', 'host'} or not isinstance(data.get('name'), str)
            or not NAME_RE.fullmatch(data['name']) or mode not in ('quick', 'extended', 'optimize')
            or not isinstance(host, str) or len(host) > 15 or (host and mode == 'quick')):
        raise ValueError('Invalid MTU request')
    cfg = get_settings(con)
    peer = con.execute('SELECT ip,public_key,enabled,routed_subnets FROM clients WHERE name=?', (data['name'],)).fetchone()
    if not peer:
        raise ValueError('Клиент не найден')
    net = parse_network(cfg['subnet'])
    address = ipaddress.IPv4Address(peer['ip'])
    if (not net.network_address < address < net.broadcast_address or str(address) == cfg['server_ip']
            or str(address) in reserved_ips(cfg)):
        raise ValueError('Invalid VPN address')
    target = dict(peer, mode=mode, target=peer['ip'], route=peer['ip']+'/32')
    if host:
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            raise ValueError('Invalid MTU destination') from None
        routes = [r for r in string_routes(peer['routed_subnets']) if ip in r]
        if (len(routes) != 1 or routes[0].prefixlen < 8 or routes[0].overlaps(net)
                or any(routes[0].overlaps(b) for b in ROUTE_BLOCKLIST)
                or (routes[0].prefixlen < 31 and ip in (routes[0].network_address, routes[0].broadcast_address))):
            raise ValueError('Invalid MTU destination')
        target.update(target=str(ip), route=str(routes[0]))
    return target, valid_mtu(cfg['mtu'])


def mtu_ping(address, size, count=3):
    # size is the whole inner IPv4 packet, including the IPv4 and ICMP headers.
    cp = subprocess.run(['ping', '-4', '-n', '-I', IFACE, '-M', 'do', '-c', str(count), '-i', '0.2',
                         '-W', '1', '-s', str(size - 28), address],
                        env={**os.environ, 'LC_ALL':'C'}, text=True, capture_output=True, timeout=3)
    counts = re.search(rf'^{count} packets transmitted, ([0-{count}]) received\b', cp.stdout, re.M)
    if cp.returncode not in (0, 1) or not counts:
        raise RuntimeError('MTU probe unavailable')
    avg = re.search(r'^(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = [\d.]+/(\d+(?:\.\d+)?)/', cp.stdout, re.M)
    return int(counts[1]), float(avg[1]) if avg and counts[1] != '0' else None


def mtu_search(address, limit, mode='quick'):
    """Test inner packets only. No MTU changes or attempts to exceed the active interface."""
    samples, latency = [], []
    deadline = _time.monotonic() + 21

    def measure(size):
        if _time.monotonic() >= deadline:
            raise TimeoutError
        replies, avg = mtu_ping(address, size)
        samples.append([size, replies])
        latency.append(avg)
        return replies

    def result(status, candidate=None):
        return dict(status=status, samples=samples, latency=latency, candidate=candidate)

    try:
        baseline = measure(128)
        if baseline != 3:
            return result('unstable' if baseline else 'silent')
        high = limit
        if mode == 'quick':
            if measure(high) == 3:
                return result('pass', high)
            low = 576
            if high == low or measure(low) != 3:
                return result('unstable')
        else:
            # Include several points even for low MTUs. Only a consistent loss boundary
            # justifies refinement. Small packet loss or recovery above a loss is ambiguous.
            sizes = sorted({limit, 576, limit*3//4, limit*7//8, limit-32, limit-8})
            series = [(size, measure(size)) for size in sizes]
            if all(count == 3 for _, count in series):
                if mode == 'optimize' and measure(limit) != 3:
                    return result('unstable')
                return result('pass', limit)
            high = next(size for size, count in series if count < 3)
            if high <= 576 or any(size > high and count == 3 for size, count in series):
                return result('unstable')
            low = max(size for size, count in series if count == 3)
            if mode == 'extended':
                return result('loss')
        while high - low > (1 if mode == 'optimize' else 8):
            mid = (low + high) // 2
            if measure(mid) == 3:
                low = mid
            else:
                high = mid
        if measure(high) == 3 or measure(low) != 3:
            return result('unstable')
        return result('lower', low)
    except FileNotFoundError:
        return result('missing')
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        return result('error')


def allowed_table(text):
    """`awg show IFACE allowed-ips` once parsed: what each key owns, and every IPv4 network as numbers."""
    owned, nets = {}, []
    for line in text.splitlines():
        fields = line.replace(',', ' ').split()
        if not fields:
            continue
        owned.setdefault(fields[0], set()).update(fields[1:])
        for cidr in fields[1:]:
            if '/' in cidr and ':' not in cidr:
                net = ipaddress.IPv4Network(cidr)
                nets.append((int(net.network_address), int(net.netmask), fields[0], cidr))
    return owned, nets


def mtu_route_active(peer, table=None):
    """Check the actual tunnel peer and reject a different or more specific live route."""
    dest = int(ipaddress.IPv4Address(peer['target']))
    owners, nets = table or allowed_table(run('awg', 'show', IFACE, 'allowed-ips'))
    for start, mask, key, cidr in nets:
        if dest & mask == start and (key != peer['public_key'] or cidr != peer['route']):
            return False
    owned = owners.get(peer['public_key'], set())
    if not {peer['ip']+'/32', peer['route']} <= owned:
        return False
    if peer['target'] != peer['ip']:
        route = json.loads(run('ip', '-j', '-4', 'route', 'get', peer['target']))
        return bool(route and route[0].get('dev') == IFACE and route[0].get('type', 'unicast') == 'unicast')
    return True


# A short state lock coordinates the web request, the detached probe and a separate
# systemd timer. Neither the global controller lock nor this lock is held during ping.
TRIAL_RUN = Path('/run')
TRIAL_ACTIVE = ('starting', 'running')


def trial_path(suffix):
    return TRIAL_RUN / ('awg31-mtu-' + IFACE + suffix)


def trial_read():
    try:
        return json.loads(trial_path('.json').read_text())
    except FileNotFoundError:
        return {}


def trial_write(state):
    atomic_write(trial_path('.json'), json.dumps(state))


def trial_index():
    try:
        return int((Path('/sys/class/net') / IFACE / 'ifindex').read_text())
    except (OSError, ValueError):
        return None


def trial_matches(state, peer):
    return state.get('ip') == peer['ip'] and state.get('key') == peer['public_key']


def trial_view(state):
    if not state:
        return {}
    result = {k: state[k] for k in ('id', 'status', 'original', 'size', 'sent', 'best', 'candidate',
                                   'restored', 'samples', 'latency', 'ts', 'history_error') if k in state}
    result['remaining'] = max(0, int(state['deadline'] - _time.monotonic()))
    return result


def trial_change(size):
    subprocess.run(['ip', 'link', 'set', 'dev', IFACE, 'mtu', str(size)],
                   check=True, capture_output=True, timeout=3)


DIAG_PERIOD = 30 * 86400


def diagnostic_key(peer):
    return hashlib.sha256(peer['public_key'].encode()).hexdigest()


def diagnostic_save(name, peer, entry):
    """The probe can outlive a peer edit or deletion. Never associate it with a new owner."""
    if not DB.is_file():
        return False
    try:
        # The schema was provisioned by get_conn before launching the probe.
        con = sqlite3.connect(DB, timeout=2)
        try:
            with con:
                cur = con.execute('''INSERT INTO diagnostics(client,identity,ip,at,kind,summary)
                    SELECT name,?,ip,?,?,? FROM clients WHERE name=? AND ip=? AND public_key=?''',
                    (diagnostic_key(peer), _time.time(), entry['kind'], json.dumps(entry), name, peer['ip'], peer['public_key']))
                return cur.rowcount == 1
        finally:
            con.close()
    except (sqlite3.Error, OSError):
        # A history write must never invalidate a completed measurement or delay rollback.
        return False


def diagnostic_history(con, peer, page=0, ids=(), latest=False, kind=""):
    params = [peer['name'], diagnostic_key(peer), peer['ip'], _time.time()-DIAG_PERIOD]
    where = 'client=? AND identity=? AND ip=? AND at>=?'
    if ids:
        where += ' AND id IN (?,?)'
        params.extend(ids)
    if kind:
        if kind not in ('quality','mtu'):
            raise ValueError('Invalid measurement filter')
        where += ' AND kind=?'
        params.append(kind)
    if latest:
        where += " AND kind='quality'"
    limit = 1 if latest else 21
    rows = con.execute(f'''SELECT id,at,summary FROM diagnostics WHERE {where}
                       ORDER BY at DESC,id DESC LIMIT ? OFFSET ?''', (*params, limit, page*20))
    return [dict(json.loads(summary), id=i, ts=stamp) for i, stamp, summary in rows]


def record_mtu(name, peer, result):
    if not result.get('samples'):
        return
    best = result.get('candidate') if result['status'] in ('pass', 'lower') else None
    if result.get('mode') == 'trial':
        best = result.get('best') if result['status'] == 'complete' else None
    entry = dict(kind='mtu', target=peer['target'], mode=result['mode'], status=result['status'],
                 best=best, limit=result['live'], candidate=result.get('candidate') if result['mode']=='trial' else None)
    if not diagnostic_save(name, peer, entry):
        result['history_error'] = True


def clear_links(con, peer):
    key = diagnostic_key(peer)
    con.execute('DELETE FROM link_points WHERE series IN (SELECT id FROM link_series WHERE peer=?)',(key,))
    for table in ('link_series','link_events','monitor_incidents','monitor_planned','monitor_manual',*former_tables(con)):
        con.execute(f'DELETE FROM {table} WHERE peer=?',(key,))
