# ---- Per-client routing (0.30): everything except some networks, or only some networks.

ROUTING_MODES = ('except', 'only')
# 100 still fits a QR code; 0 means the exact list, however long (routers and computers).
ROUTE_LIMITS = (100, 500, 2000, 5000, 0)
ROUTE_LIMIT_DEFAULT = 2000
ASN_RE = re.compile(r'(?:as)?([1-9][0-9]{0,9})')
ROUTE_RESERVE = 40                       # room for the VPN subnet, LANs, DNS and the endpoint split
# Local networks: RFC 1918, link-local, shared CGNAT space and multicast/broadcast.
LOCAL_NETS = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '224.0.0.0/3')
DOMAIN_RE = re.compile(r'(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+')
COUNTRY_RE = re.compile(r'[a-z]{2}')
# Ready network lists (0.36), from runetfreedom/russia-blocked-geoip (the manager downloads them daily).
# "block" lists are merged to fit the route limit like countries; "service" lists stay exact like companies.
ROUTE_LISTS = {'ru-blocked-community': 'block', 're-filter': 'block', 'ru-blocked': 'block', 'ru-whitelist': 'block',
               'telegram': 'service', 'google': 'service', 'facebook': 'service', 'twitter': 'service', 'netflix': 'service',
               'cloudflare': 'service'}


def split_items(raw, limit, what):
    items = raw if isinstance(raw, list) else re.split(r'[\s,;]+', str(raw or ''))
    result = []
    for item in items:
        item = str(item).strip()
        if item and item not in result: result.append(item)
    if len(result) > limit: raise ValueError(f'{what}: не больше {limit}')
    return result


def valid_domains(raw, limit):
    """Site names, lower case and in ASCII (punycode); a pasted address keeps only its host."""
    domains = []
    for item in split_items(raw, limit, 'Сайты'):
        item = item.lower().rstrip('.')
        if item.startswith(('http://', 'https://')): item = item.split('//', 1)[1].split('/', 1)[0]
        try: item = item.encode('idna').decode('ascii')
        except UnicodeError: raise ValueError(f'Сайт {item}: неверное имя') from None
        if not DOMAIN_RE.fullmatch(item): raise ValueError(f'Сайт {item}: неверное имя')
        if item not in domains: domains.append(item)
    return domains


def valid_routing(raw):
    """The routing settings of a client as stored (compact JSON), or '' for "as the server"."""
    if raw in (None, '', {}): return ''
    if isinstance(raw, str):
        try: raw = json.loads(raw)
        except ValueError: raise ValueError('Маршрутизация: неверный формат') from None
    if not isinstance(raw, dict): raise ValueError('Маршрутизация: неверный формат')
    mode = str(raw.get('mode') or '')
    if not mode: return ''
    if mode not in ROUTING_MODES: raise ValueError('Маршрутизация: режим except или only')
    countries = list(dict.fromkeys(c.lower() for c in split_items(raw.get('countries'), 10, 'Страны')))
    for code in countries:
        if not COUNTRY_RE.fullmatch(code): raise ValueError(f'Страна {code}: нужен двухбуквенный код (ru, by, kz)')
    networks = []
    for item in split_items(raw.get('networks'), 300, 'Сети'):
        try: net = ipaddress.ip_network(item, strict=False)
        except ValueError: raise ValueError(f'Сеть {item}: нужен IPv4-адрес или CIDR') from None
        if net.version != 4 or net.prefixlen == 0: raise ValueError(f'Сеть {item}: нужен IPv4-адрес или CIDR')
        if str(net) not in networks: networks.append(str(net))
    domains = valid_domains(raw.get('domains'), 50)
    asns = []
    for item in split_items(raw.get('asns'), 20, 'Компании (AS)'):
        match = ASN_RE.fullmatch(item.lower())
        if not match or int(match.group(1)) > 4294967295: raise ValueError(f'{item}: нужен номер AS, например AS13238')
        if 'as' + match.group(1) not in asns: asns.append('as' + match.group(1))
    lists = []
    for item in split_items(raw.get('lists'), len(ROUTE_LISTS), 'Списки'):
        if item.lower() not in ROUTE_LISTS: raise ValueError(f'Список {item}: такого нет')
        if item.lower() not in lists: lists.append(item.lower())
    lan = mode == 'except' and raw.get('lan') in (True, 1, '1', 'on', 'true')
    if not (countries or networks or domains or asns or lists or lan):
        raise ValueError('Маршрутизация: укажите страну, список, компанию, сеть или сайт')
    limit = raw.get('limit', ROUTE_LIMIT_DEFAULT)
    try: limit = int(limit if limit not in (None, '') else ROUTE_LIMIT_DEFAULT)
    except (TypeError, ValueError): limit = -1
    if limit not in ROUTE_LIMITS: raise ValueError('Маршрутизация: лимит 100, 500, 2000, 5000 или 0 (точно)')
    rule = {'mode': mode, 'lan': lan, 'countries': countries, 'asns': asns, 'networks': networks, 'domains': domains, 'limit': limit}
    if lists: rule['lists'] = lists                    # only when used: older rules keep their stored form
    return json.dumps(rule, separators=(',', ':'))


def geo_networks(code):
    """The IPv4 networks of a country from the cache the manager keeps: (networks, date) or (None, '')."""
    try: data = json.loads((GEO_DIR / f'{code}.json').read_text())
    except (OSError, ValueError): return None, ''
    nets = []
    for item in data.get('v4') or ():
        try: net = ipaddress.ip_network(str(item), strict=False)
        except ValueError: continue
        if net.version == 4 and net.prefixlen: nets.append(net)
    return (nets or None), str(data.get('at') or '')[:10]


def ip_complement(nets):
    """Everything in 0.0.0.0/0 that is not in nets, as few CIDRs as possible."""
    result, start = [], 0
    for net in ipaddress.collapse_addresses(nets):
        first, last = int(net.network_address), int(net.broadcast_address)
        if first > start:
            result.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(start), ipaddress.IPv4Address(first - 1)))
        start = last + 1
    if start <= 0xFFFFFFFF:
        result.extend(ipaddress.summarize_address_range(ipaddress.IPv4Address(start), ipaddress.IPv4Address(0xFFFFFFFF)))
    return result


# Classes of address space for the route reduction.
TUNNEL, DIRECT, TUNNEL_HARD, DIRECT_HARD, TUNNEL_LIST = 0, 1, 2, 3, 4
HARD = 1e18                  # an address that must not change sides: local networks, the admin's own networks, sites
# A blocked-sites list in the "only" mode: mostly single addresses scattered over the space. A listed address left
# outside the tunnel is what the person wanted to avoid; unlisted ones inside it cost only some traffic.
LIST_WEIGHT = float(1 << 20)  # a /12 with one listed address goes into the tunnel rather than leave that address outside
MISS_TUNNEL, MISS_DIRECT = 2.0, 1.0   # an address that should be in the tunnel but goes direct counts double


def address_partition(mode, exact, approx, heavy=()):
    """The whole IPv4 space as CIDR blocks (start, prefixlen, class), in order."""
    marks = []                                        # (start, end, class), later ones win
    soft = DIRECT if mode == 'except' else TUNNEL
    hard = DIRECT_HARD if mode == 'except' else TUNNEL_HARD
    for net in approx: marks.append((int(net.network_address), int(net.broadcast_address) + 1, soft))
    for net in heavy: marks.append((int(net.network_address), int(net.broadcast_address) + 1, TUNNEL_LIST))
    for net in exact: marks.append((int(net.network_address), int(net.broadcast_address) + 1, hard))
    points = sorted({0, 1 << 32, *(m[0] for m in marks), *(m[1] for m in marks)})
    # Resolve each elementary segment: hard over soft over the default side.
    default = TUNNEL if mode == 'except' else DIRECT
    events = {}
    for first, last, kind in marks:
        events.setdefault(first, []).append((1, kind)); events.setdefault(last, []).append((-1, kind))
    active = {TUNNEL: 0, DIRECT: 0, TUNNEL_HARD: 0, DIRECT_HARD: 0, TUNNEL_LIST: 0}
    blocks = []
    for first, last in zip(points, points[1:]):
        for delta, kind in events.get(first, ()):
            active[kind] += delta
        kind = hard if active[hard] else TUNNEL_LIST if active[TUNNEL_LIST] else soft if active[soft] else default
        if blocks and blocks[-1][2] == kind and blocks[-1][1] == first:
            blocks[-1] = (blocks[-1][0], last, kind)
        else:
            blocks.append((first, last, kind))
    result = []
    for first, last, kind in blocks:
        for net in ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last - 1)):
            result.append((int(net.network_address), net.prefixlen, kind))
    return result


def reduce_routes(mode, exact, approx, budget, heavy=()):
    """The tunnel side as at most `budget` CIDRs with the fewest misrouted addresses.

    A prefix tree over the whole IPv4 space: every node either goes into the tunnel whole (one route),
    stays direct whole (no route) or splits into its halves. The best choice for a route "price" lambda
    is found bottom-up, and lambda is searched until the routes fit. Hard classes never change sides.
    Returns (networks, wrong soft addresses, listed addresses left outside the tunnel)."""
    blocks = address_partition(mode, exact, approx, heavy)
    # Build the tree in post-order: children always get smaller indexes than their parent.
    left, right, cost_t, cost_d, soft_t, soft_d, list_d, prefix = [], [], [], [], [], [], [], []
    def leaf(start, plen, kind):
        size = float(1 << (32 - plen))
        ct = size * (MISS_DIRECT if kind == DIRECT else HARD if kind == DIRECT_HARD else 0.0)
        cd = size * (MISS_TUNNEL if kind == TUNNEL else HARD if kind == TUNNEL_HARD else LIST_WEIGHT if kind == TUNNEL_LIST else 0.0)
        left.append(-1); right.append(-1); cost_t.append(ct); cost_d.append(cd); prefix.append((start, plen))
        soft_t.append(size if kind == DIRECT else 0.0); soft_d.append(size if kind == TUNNEL else 0.0)
        list_d.append(size if kind == TUNNEL_LIST else 0.0)
        return len(left) - 1
    def build(lo, hi, start, plen):
        if hi - lo == 1 and blocks[lo][1] == plen: return leaf(*blocks[lo])
        middle = start + (1 << (31 - plen))
        cut = lo
        while cut < hi and blocks[cut][0] < middle: cut += 1
        a = build(lo, cut, start, plen + 1); b = build(cut, hi, middle, plen + 1)
        left.append(a); right.append(b); prefix.append((start, plen))
        cost_t.append(cost_t[a] + cost_t[b]); cost_d.append(cost_d[a] + cost_d[b])
        soft_t.append(soft_t[a] + soft_t[b]); soft_d.append(soft_d[a] + soft_d[b]); list_d.append(list_d[a] + list_d[b])
        return len(left) - 1
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 200))
    root = build(0, len(blocks), 0, 0)
    size = len(left)
    def solve(price):
        best, count, choice = [0.0] * size, [0] * size, bytearray(size)    # 0 direct, 1 tunnel, 2 split
        for i in range(size):
            d = cost_d[i]; tun = cost_t[i] + price
            if d <= tun: b = d; c = 0; ch = 0
            else: b = tun; c = 1; ch = 1
            a = left[i]
            if a >= 0:
                z = right[i]; s = best[a] + best[z]
                if s < b: b = s; c = count[a] + count[z]; ch = 2
            best[i] = b; count[i] = c; choice[i] = ch
        return count[root], choice
    found = solve(0.0)
    if found[0] > budget:
        # The route count falls as the price rises: search the price on a log scale, stop close under the budget.
        low, high = 0.0, 16.0                               # log10 of the price
        top = solve(10 ** high)
        if top[0] > budget: return None, 0, 0
        found = top
        for _ in range(40):
            middle = (low + high) / 2
            attempt = solve(10 ** middle)
            if attempt[0] <= budget:
                high, found = middle, attempt
                if attempt[0] >= budget * 0.97: break
            else:
                low = middle
            if high - low < 0.002: break
    _, choice = found
    nets, wrong, missed, stack = [], 0.0, 0.0, [root]
    while stack:
        i = stack.pop()
        if choice[i] == 2:
            stack.extend((right[i], left[i])); continue
        if choice[i] == 1:
            start, plen = prefix[i]
            nets.append(ipaddress.IPv4Network((start, plen))); wrong += soft_t[i]
        else:
            wrong += soft_d[i]; missed += list_d[i]
    return sorted(nets), wrong, missed


def compute_routes(settings, resolved=None, previous=None):
    """The networks a client with its own routing sends into the tunnel, before the server's own
    additions (VPN subnet, LANs of other clients, DNS) and before the endpoint is cut out."""
    rule = json.loads(settings)
    previous = previous or {}
    resolved = resolved if isinstance(resolved, dict) else {}
    exact, missing, dates = [ipaddress.ip_network(n) for n in rule['networks']], [], {}
    if rule.get('lan'): exact += [ipaddress.ip_network(n) for n in LOCAL_NETS]
    sites, unresolved = {}, []
    for domain in rule['domains']:
        addresses = []
        for item in resolved.get(domain) or ():
            try: address = ipaddress.ip_address(str(item))
            except ValueError: continue
            if address.version == 4 and not (address.is_loopback or address.is_unspecified or address.is_multicast):
                addresses.append(str(address))
        if not addresses:
            # A name that does not resolve right now keeps the addresses it had.
            addresses = [a for a in (previous.get('domains') or {}).get(domain) or () if isinstance(a, str)]
            unresolved.append(domain)
        sites[domain] = sorted(set(addresses), key=lambda a: int(ipaddress.ip_address(a)))[:32]
        exact += [ipaddress.ip_network(a + '/32') for a in sites[domain]]
    for code in rule.get('asns') or ():
        nets, date = geo_networks(code)            # a company's announced prefixes: always exact
        if nets is None:
            missing.append(code)
            continue
        exact += nets; dates[code] = date
    approx, heavy = [], []
    for name in rule.get('lists') or ():
        nets, date = geo_networks('list-' + name)
        if nets is None:
            missing.append(name)
            continue
        dates[name] = date
        if ROUTE_LISTS.get(name) == 'service': exact += nets
        elif rule['mode'] == 'only': heavy += nets     # blocked addresses: better too many in the tunnel than one outside
        else: approx += nets
    for code in rule['countries']:
        nets, date = geo_networks(code)
        if nets is None:
            missing.append(code)
            continue
        approx += nets; dates[code] = date
    approx = list(ipaddress.collapse_addresses(approx))
    exact = list(ipaddress.collapse_addresses(exact))
    heavy = list(ipaddress.collapse_addresses(heavy))
    total = sum(n.num_addresses for n in approx)
    listed = sum(n.num_addresses for n in heavy)
    # The exact list first: when it fits (or the limit is "exact"), nothing is merged.
    whole = list(ipaddress.collapse_addresses(exact + approx + heavy))
    if rule['mode'] == 'except': whole = ip_complement(whole)
    if rule['limit'] == 0 or len(whole) <= rule['limit'] - ROUTE_RESERVE:
        nets, wrong, missed = whole, 0, 0
    else:
        nets, wrong, missed = reduce_routes(rule['mode'], exact, approx, rule['limit'] - ROUTE_RESERVE, heavy)
    if nets is None:
        raise ValueError(f'Маршрутизация: больше {rule["limit"]} маршрутов без ваших сетей и сайтов не обойтись; '
                         'уберите часть списка или выберите больший лимит')
    accuracy = 100.0 if not total else max(0.0, min(100.0, round(100 * (1 - wrong / total), 1)))
    if listed and not total:
        # Only lists: the share of their addresses that goes through the tunnel.
        accuracy = max(0.0, min(100.0, round(100 * (1 - missed / listed), 1)))
    return {'nets': [str(n) for n in nets], 'accuracy': accuracy, 'geo': dates,
            'missing': missing, 'domains': sites, 'unresolved': unresolved,
            'at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}


def routing_info(p):
    """What the panel shows about a client's own routing."""
    try: info = json.loads(p.get('routing_nets') or '{}')
    except ValueError: info = {}
    return {k: info.get(k) for k in ('accuracy', 'geo', 'missing', 'domains', 'unresolved', 'at')} | {
        'count': len(info.get('nets') or ())}


def routing_allowed(cfg, p, peers):
    """AllowedIPs of a client with its own routing, or None to use the server's."""
    if cfg['mode'] != 'full' or not p.get('routing'): return None
    extras = [cfg['subnet']]
    for other in peers:
        if other.get('enabled') and other.get('name') != p.get('name'):
            extras += [str(n) for n in string_routes(other.get('routed_subnets', ''))]
    for item in str(cfg.get('dns') or '').split(','):
        try:
            address = ipaddress.ip_address(item.strip())
            if address.version == 4: extras.append(f'{address}/32')
        except ValueError:
            pass
    return routing_text(p['routing'], p.get('routing_nets') or '', tuple(extras), str(cfg.get('endpoint') or ''),
                        switch(cfg, 'ipv6_block') == 'on')


@functools.lru_cache(maxsize=64)
def routing_text(routing, computed, extras, endpoint, ipv6_block):
    """The AllowedIPs line itself; an exact country list has ~20 000 networks, so the result is cached."""
    try:
        rule = json.loads(routing); info = json.loads(computed or '{}')
        nets = [ipaddress.IPv4Network(n) for n in info.get('nets') or ()]
        nets += [ipaddress.ip_network(n, strict=False) for n in extras]
    except (ValueError, TypeError):
        return None
    result = list(ipaddress.collapse_addresses(nets))
    try: cut = ipaddress.ip_network(f'{ipaddress.ip_address(endpoint)}/32')
    except ValueError: cut = None
    if cut is not None and cut.version == 4:
        # The server's own address never goes into the tunnel: on Linux that would loop the tunnel into itself.
        for i, net in enumerate(result):
            if cut.subnet_of(net):
                result[i:i + 1] = sorted(net.address_exclude(cut))
                break
    text = ', '.join(str(n) for n in result)
    if rule.get('mode') == 'except' and ipv6_block:
        text += ', ::/0'
    return text


def client_routing_update(con):
    data = read_json()
    name = str(data.get('name', ''))
    if data.get('preview') and not name:
        # A template has no client: the routes and the coverage only.
        cfg = get_settings(con)
        settings = valid_routing(data.get('routing'))
        if not settings: return {'ok': True, 'preview': True, 'info': {}, 'allowed': 1, 'qr': True}
        computed = compute_routes(settings, data.get('resolved'), {})
        info = routing_info({'routing_nets': json.dumps(computed)})
        trial = {'routing': settings, 'routing_nets': json.dumps(computed, separators=(',', ':')), 'name': ''}
        allowed = routing_allowed(cfg, trial, peer_rows(con)) or ''
        return {'ok': True, 'preview': True, 'info': info, 'allowed': len([x for x in allowed.split(',') if x.strip()]), 'qr': None}
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    if not row: raise ValueError('Клиент не найден')
    cfg = get_settings(con)
    settings = valid_routing(data.get('routing'))
    if settings and cfg['mode'] != 'full':
        raise ValueError('Своя маршрутизация клиента работает только на сервере в режиме full')
    peers = peer_rows(con)
    before = config_fingerprint(client_config(cfg, dict(row), peers))
    computed = ''
    if settings:
        try: previous = json.loads(row['routing_nets'] or '{}')
        except ValueError: previous = {}
        computed = json.dumps(compute_routes(settings, data.get('resolved'), previous), separators=(',', ':'))
    if data.get('preview'):
        # What saving would give, without saving: the routes, the share of the countries, the QR code.
        trial = dict(row) | {'routing': settings, 'routing_nets': computed}
        conf = client_config(cfg, trial, peers)
        allowed = next((line.split('=', 1)[1] for line in conf.splitlines() if line.startswith('AllowedIPs')), '')
        return {'ok': True, 'name': name, 'preview': True, 'info': routing_info(trial) if settings else {},
                'allowed': len([x for x in allowed.split(',') if x.strip()]), 'conf_bytes': len(conf.encode()),
                'qr': len(conf.encode()) <= QR_BYTES}
    prior = client_allowed_ips(cfg,dict(row),peers)
    current = client_allowed_ips(cfg,dict(row,routing=settings,routing_nets=computed),peers)
    nx_record(con,name,{'allowed':prior},{'allowed':current},[dict(name=name,reasons=['allowed'])])
    con.execute('UPDATE clients SET routing=?, routing_nets=? WHERE name=?', (settings, computed, name))
    con.commit()
    fresh = dict(con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone())
    return {'ok': True, 'name': name, 'routing': settings, 'info': routing_info(fresh),
            'config_changed': config_fingerprint(client_config(cfg, fresh, peer_rows(con))) != before}


TEMPLATES_MAX = 40
TEMPLATE_ID_RE = re.compile(r'^t[0-9a-f]{8}$')


# Templates every server has (0.36); they cannot be changed or deleted, a copy under another name can.
BUILTIN_TEMPLATES = (
    {'id': 't0000b001', 'name': 'Только заблокированное в РФ',
     'routing': '{"mode":"only","lan":false,"countries":[],"asns":[],"networks":[],"domains":[],"limit":2000,"lists":["ru-blocked-community"]}'},
    {'id': 't0000b002', 'name': 'Всё, кроме России',
     'routing': '{"mode":"except","lan":true,"countries":["ru"],"asns":[],"networks":[],"domains":[],"limit":2000}'},
)


def own_templates(items):
    """Templates as stored (a server before 0.40, or the library): the valid own ones."""
    return [x for x in items if isinstance(x, dict) and TEMPLATE_ID_RE.fullmatch(str(x.get('id', ''))) and x.get('routing')
            and isinstance(x.get('name'), str) and not any(x['id'] == b['id'] for b in BUILTIN_TEMPLATES)] if isinstance(items, list) else []


def library_path():
    """Routing templates and service sets shared by every server (0.40): the manager passes the path;
    otherwise the file sits in the panel's folder, next to the first server's database."""
    if os.environ.get('AWG31_ROUTING_LIBRARY'): return Path(os.environ['AWG31_ROUTING_LIBRARY'])
    return (DB.parent.parent if DB.parent.name == 'servers' else DB.parent) / 'routing-library.json'


def library_read():
    """The shared library: {templates: [...], services: [...] or None (the built-in sets)}."""
    path = library_path()
    try: data = json.loads(path.read_text())
    except FileNotFoundError: data = {}
    except (OSError, ValueError): raise RuntimeError('Библиотека маршрутизации повреждена: ' + str(path))
    if not isinstance(data, dict): data = {}
    services = data.get('services')
    return {'format': 'awg31-routing-library-v1', 'templates': own_templates(data.get('templates')),
            'services': services if isinstance(services, list) else None}


def library_write(library):
    path = library_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out: json.dump(library, out, ensure_ascii=False, separators=(',', ':'))
    os.replace(tmp, path)


def _free_name(name, taken):
    """A name not yet in the library: the server's name is added to the one that clashes."""
    suffix = f' ({IFACE})'
    candidate = name[:40 - len(suffix)].rstrip() + suffix
    n = 2
    while candidate.lower() in taken:
        tail = f' ({IFACE} {n})'; candidate = name[:40 - len(tail)].rstrip() + tail; n += 1
    return candidate


def library_migrate(con):
    """0.40: the templates and sets of this server join the shared library once; the same ones merge,
    a different one with a taken name gets the server's name added. Runs again after an older backup is restored."""
    cfg = get_settings(con)
    if cfg.get('routing_library') == '1': return
    library = library_read()
    changed = False
    try: mine = own_templates(json.loads(cfg.get('routing_templates') or '[]'))
    except ValueError: mine = []
    remap = {}
    for item in mine:
        names = {x['name'].lower(): x for x in library['templates']}
        same = names.get(item['name'].lower())
        if same and same['routing'] == item['routing']: remap[item['id']] = same['id']; continue
        if not same:
            same_content = next((x for x in library['templates'] if x['routing'] == item['routing'] and x['name'] == item['name']), None)
            if same_content: remap[item['id']] = same_content['id']; continue
        if len(library['templates']) >= TEMPLATES_MAX: continue
        name = item['name'] if not same and item['name'].lower() not in {b['name'].lower() for b in BUILTIN_TEMPLATES} \
            else _free_name(item['name'], set(names) | {b['name'].lower() for b in BUILTIN_TEMPLATES})
        tid = item['id'] if all(x['id'] != item['id'] for x in library['templates']) else 't' + secrets.token_hex(4)
        library['templates'].append({'id': tid, 'name': name, 'routing': item['routing']})
        remap[item['id']] = tid; changed = True
    default = cfg.get('routing_default', '')
    if default in remap and remap[default] != default: put_settings(con, {'routing_default': remap[default]})
    raw = cfg.get('routing_services')
    if raw:
        try: theirs = json.loads(raw)
        except ValueError: theirs = []
        sets = routing_services(cfg) if library['services'] is not None else [
            dict(x, domains=list(x['domains']), lists=list(x['lists'])) for x in BUILTIN_SERVICES]
        builtin = {x['id']: x for x in BUILTIN_SERVICES}
        for raw_item in theirs if isinstance(theirs, list) else ():
            try: item = valid_service(raw_item)
            except ValueError: continue
            if not item['id']: continue
            key = lambda x: (x['name'], list(x['domains']), list(x['lists']))
            by_id = next((x for x in sets if x['id'] == item['id']), None)
            if by_id and key(by_id) == key(item): continue
            original = builtin.get(item['id'])
            as_built = original and (original['name'], list(original['domains']), list(original['lists']))
            if original and key(item) == as_built: continue      # never changed on this server: nothing to bring
            if by_id and original and key(by_id) == as_built:
                by_id.update(item); changed = True          # a built-in set changed on this server: the change is kept
                continue
            names = {x['name'].lower(): x for x in sets}
            same = names.get(item['name'].lower())
            if same and key(same) == key(item): continue
            if len(sets) >= SERVICES_MAX: continue
            if same: item['name'] = _free_name(item['name'], set(names))
            if by_id or not SERVICE_ID_RE.fullmatch(item['id']): item['id'] = 's' + secrets.token_hex(4)
            sets.append(item); changed = True
        if changed or library['services'] is not None: library['services'] = sets
    if changed: library_write(library)
    put_settings(con, {'routing_library': '1'})
    con.commit()


def routing_templates(cfg=None, builtin=True):
    """The routing templates of every server: [{id, name, routing}] with routing as stored (compact JSON); the built-in first."""
    own = library_read()['templates']
    return ([dict(b, builtin=True) for b in BUILTIN_TEMPLATES] if builtin else []) + own


def default_routing(cfg, data):
    """A new client on a full-tunnel server gets the default template, when there is one: (routing, computed)."""
    if cfg['mode'] != 'full' or data.get('routing_skip'): return '', ''
    chosen = next((x for x in routing_templates(cfg) if x['id'] == cfg.get('routing_default')), None)
    if not chosen: return '', ''
    try:
        settings = valid_routing(chosen['routing'])
        return settings, json.dumps(compute_routes(settings, data.get('resolved'), {}), separators=(',', ':'))
    except ValueError:
        return '', ''                                # a template that no longer fits never blocks a new client


def routing_templates_op(con):
    data = read_json()
    cfg = get_settings(con)
    items = routing_templates(cfg, builtin=False)
    every = routing_templates(cfg)
    default = cfg.get('routing_default', '') if any(x['id'] == cfg.get('routing_default') for x in every) else ''
    action = str(data.get('action', 'list'))
    if action == 'save':
        name = re.sub(r'\s+', ' ', str(data.get('name', ''))).strip()
        if not 1 <= len(name) <= 40 or any(ord(c) < 32 for c in name): raise ValueError('Название шаблона: от 1 до 40 символов')
        if any(b['name'].lower() == name.lower() for b in BUILTIN_TEMPLATES):
            raise ValueError('Так называется встроенный шаблон: выберите другое название')
        settings = valid_routing(data.get('routing'))
        if not settings: raise ValueError('Шаблон «как у сервера» не нужен: выберите «Всё, кроме…» или «Только…»')
        tid = str(data.get('id', '') or '')
        if tid:
            # An edit of one template: its name may change, but not to another template's name.
            target = next((x for x in items if x['id'] == tid), None)
            if not target: raise ValueError('Шаблон не найден' if not any(b['id'] == tid for b in BUILTIN_TEMPLATES)
                                            else 'Встроенный шаблон изменить нельзя: сохраните его под другим названием')
            if any(x['id'] != tid and x['name'].lower() == name.lower() for x in items):
                raise ValueError('Шаблон с таким названием уже есть')
            target['name'], target['routing'] = name, settings
            same = target
        else:
            same = next((x for x in items if x['name'].lower() == name.lower()), None)
        if same: same['routing'] = settings
        else:
            if len(items) >= TEMPLATES_MAX: raise ValueError(f'Шаблонов не больше {TEMPLATES_MAX}')
            same = {'id': 't' + secrets.token_hex(4), 'name': name, 'routing': settings}
            items.append(same)
    elif action == 'delete':
        tid = str(data.get('id', ''))
        if any(b['id'] == tid for b in BUILTIN_TEMPLATES): raise ValueError('Встроенный шаблон удалить нельзя')
        if not any(x['id'] == tid for x in items): raise ValueError('Шаблон не найден')
        items = [x for x in items if x['id'] != tid]
        if default == tid: default = ''          # other servers forget it when they read it: the id is gone
    elif action == 'default':
        tid = str(data.get('id', '') or '')
        if tid and not any(x['id'] == tid for x in every): raise ValueError('Шаблон не найден')
        default = tid
    elif action == 'import':
        # From a server profile (0.37): templates with the same name are replaced, the others are added.
        # The library belongs to every server (0.40): an import never empties it.
        for raw in data.get('templates') or []:
            if not isinstance(raw, dict): raise ValueError('Шаблон: неверный формат')
            name = re.sub(r'\s+', ' ', str(raw.get('name', ''))).strip()
            if not 1 <= len(name) <= 40 or any(ord(c) < 32 for c in name): raise ValueError('Название шаблона: от 1 до 40 символов')
            if any(b['name'].lower() == name.lower() for b in BUILTIN_TEMPLATES): continue
            settings = valid_routing(raw.get('routing'))
            if not settings: continue
            same = next((x for x in items if x['name'].lower() == name.lower()), None)
            if same: same['routing'] = settings
            elif len(items) < TEMPLATES_MAX: items.append({'id': 't' + secrets.token_hex(4), 'name': name, 'routing': settings})
        if 'default' in data:
            wanted = data.get('default') or {}
            if not isinstance(wanted, dict): wanted = {}
            if wanted.get('builtin') and any(b['id'] == wanted['builtin'] for b in BUILTIN_TEMPLATES): default = wanted['builtin']
            elif wanted.get('name'):
                found = next((x for x in items if x['name'].lower() == str(wanted['name']).lower()), None)
                default = found['id'] if found else default
            else: default = ''
    elif action != 'list':
        raise ValueError('action: list, save, delete, default или import')
    if action in ('save', 'delete', 'import'):
        library = library_read(); library['templates'] = items; library_write(library)
    if action != 'list':
        put_settings(con, {'routing_default': default})
        con.commit()
    saved = (same['id'] if action == 'save' else '')
    return {'ok': True, 'templates': template_list(cfg if action == 'list' else get_settings(con)), 'default': default, 'id': saved}


SERVICES_MAX = 40
SERVICE_DOMAINS_MAX = 30
SERVICE_ID_RE = re.compile(r'^[a-z][a-z0-9-]{0,19}$')
# Sets of sites and service networks that a tick box in the routing fields adds (0.34; editable per server since 0.37).
BUILTIN_SERVICES = (
    {'id': 'youtube', 'name': 'YouTube', 'domains': ['youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be',
                                                     'youtubei.googleapis.com', 'i.ytimg.com', 'yt3.ggpht.com'], 'lists': ['google']},
    {'id': 'meta', 'name': 'Instagram · Facebook · WhatsApp', 'domains': ['instagram.com', 'www.instagram.com', 'facebook.com',
                                                                         'www.facebook.com', 'whatsapp.com', 'web.whatsapp.com'], 'lists': ['facebook']},
    {'id': 'telegram', 'name': 'Telegram', 'domains': ['telegram.org', 'web.telegram.org', 't.me'], 'lists': ['telegram']},
    {'id': 'x', 'name': 'X (Twitter)', 'domains': ['x.com', 'twitter.com', 'abs.twimg.com', 'pbs.twimg.com', 't.co'], 'lists': ['twitter']},
    {'id': 'chatgpt', 'name': 'ChatGPT', 'domains': ['chatgpt.com', 'chat.openai.com', 'openai.com', 'api.openai.com', 'auth.openai.com',
                                                     'cdn.oaistatic.com', 'ab.chatgpt.com'], 'lists': []},
    {'id': 'claude', 'name': 'Claude', 'domains': ['claude.ai', 'anthropic.com', 'api.anthropic.com', 'console.anthropic.com'], 'lists': []},
    {'id': 'discord', 'name': 'Discord', 'domains': ['discord.com', 'discord.gg', 'discordapp.com', 'cdn.discordapp.com',
                                                     'gateway.discord.gg', 'media.discordapp.net'], 'lists': []},
    {'id': 'netflix', 'name': 'Netflix', 'domains': ['netflix.com', 'www.netflix.com'], 'lists': ['netflix']},
)


def valid_service(raw):
    """One set of sites and service lists: {id, name, domains, lists}."""
    if not isinstance(raw, dict): raise ValueError('Набор: неверный формат')
    name = re.sub(r'\s+', ' ', str(raw.get('name', ''))).strip()
    if not 1 <= len(name) <= 40 or any(ord(c) < 32 for c in name): raise ValueError('Название набора: от 1 до 40 символов')
    domains = valid_domains(raw.get('domains'), SERVICE_DOMAINS_MAX)
    lists = list(dict.fromkeys(str(x).strip().lower() for x in split_items(raw.get('lists'), 10, 'Списки')))
    for item in lists:
        if ROUTE_LISTS.get(item) != 'service': raise ValueError(f'Список {item}: в набор можно добавить только сети сервисов')
    if not domains and not lists: raise ValueError('В наборе нужен хотя бы один сайт или список сетей')
    sid = str(raw.get('id', '') or '')
    if sid and not SERVICE_ID_RE.fullmatch(sid): raise ValueError('Набор: неверный id')
    return {'id': sid, 'name': name, 'domains': domains, 'lists': lists}


def routing_services(cfg=None):
    """The service sets of every server (0.40: from the library); the built-in ones until the first change."""
    items = library_read()['services']
    if items is None: return [dict(x, domains=list(x['domains']), lists=list(x['lists'])) for x in BUILTIN_SERVICES]
    result = []
    for item in items if isinstance(items, list) else ():
        try: clean = valid_service(item)
        except ValueError: continue
        if clean['id'] and all(x['id'] != clean['id'] for x in result): result.append(clean)
    return result


def service_list(cfg):
    """Service sets for the panel: a built-in one says whether it was changed."""
    builtin = {x['id']: x for x in BUILTIN_SERVICES}
    items = []
    for x in routing_services(cfg):
        item = dict(x, builtin=x['id'] in builtin)
        if item['builtin']:
            b = builtin[x['id']]
            item['changed'] = (x['name'], x['domains'], x['lists']) != (b['name'], list(b['domains']), list(b['lists']))
        items.append(item)
    missing = [b['id'] for b in BUILTIN_SERVICES if all(x['id'] != b['id'] for x in items)]
    return items, missing


def routing_services_op(con):
    """The service sets (0.37): list, save (a new one or a change, built-in included), delete, reset (the built-in ones back)."""
    data = read_json()
    cfg = get_settings(con)
    items = routing_services(cfg)
    action = str(data.get('action', 'list'))
    saved = ''
    if action == 'save':
        clean = valid_service(data.get('service'))
        if clean['id']:
            target = next((x for x in items if x['id'] == clean['id']), None)
            if not target: raise ValueError('Набор не найден')
        else:
            target = None
            clean['id'] = 's' + secrets.token_hex(4)
        if any(x['name'].lower() == clean['name'].lower() and x['id'] != clean['id'] for x in items):
            raise ValueError('Набор с таким названием уже есть')
        if target: target.update(clean)
        else:
            if len(items) >= SERVICES_MAX: raise ValueError(f'Наборов не больше {SERVICES_MAX}')
            items.append(clean)
        saved = clean['id']
    elif action == 'delete':
        sid = str(data.get('id', ''))
        if not any(x['id'] == sid for x in items): raise ValueError('Набор не найден')
        items = [x for x in items if x['id'] != sid]
    elif action == 'reset':
        builtin = [dict(x, domains=list(x['domains']), lists=list(x['lists'])) for x in BUILTIN_SERVICES]
        own = [x for x in items if all(b['id'] != x['id'] for b in BUILTIN_SERVICES)
               and all(b['name'].lower() != x['name'].lower() for b in BUILTIN_SERVICES)]
        items = builtin + own
    elif action == 'import':
        # From a server profile: sets with the same name are replaced, the others are added; the library is never emptied.
        for raw in data.get('services') or []:
            if not isinstance(raw, dict): raise ValueError('Набор: неверный формат')
            clean = valid_service(dict(raw, id=''))
            same = next((x for x in items if x['name'].lower() == clean['name'].lower()), None)
            if same: same.update(domains=clean['domains'], lists=clean['lists'])
            elif len(items) < SERVICES_MAX:
                known = {x['id'] for x in items}
                sid = str(raw.get('id', ''))
                clean['id'] = sid if SERVICE_ID_RE.fullmatch(sid) and sid not in known else 's' + secrets.token_hex(4)
                items.append(clean)
    elif action != 'list':
        raise ValueError('action: list, save, delete, reset или import')
    if action != 'list':
        library = library_read(); library['services'] = items; library_write(library)
    listed, missing = service_list(cfg)
    return {'ok': True, 'services': listed, 'missing': missing, 'id': saved}


# Operations that read the templates or the sets: the server's own ones join the library first.
LIBRARY_OPS = {'status', 'list', 'download', 'add', 'add-batch', 'client-routing', 'routing-templates', 'routing-services', 'routing-batch'}


def template_list(cfg):
    return [{'id': x['id'], 'name': x['name'], 'routing': json.loads(x['routing']), 'builtin': bool(x.get('builtin'))}
            for x in routing_templates(cfg)]


def routing_batch(con):
    """One routing for several clients (copied from a client or a template; {} for "as the server"):
    computed once, saved for each. Returns the clients whose configuration changed."""
    data = read_json()
    names = read_names(data)
    rows = {r['name']: dict(r) for r in con.execute(
        'SELECT * FROM clients WHERE name IN (' + ','.join('?' for _ in names) + ')', names)}
    if set(rows) != set(names): raise ValueError('Клиент не найден')
    cfg = get_settings(con)
    settings = valid_routing(data.get('routing'))
    if settings and cfg['mode'] != 'full':
        raise ValueError('Своя маршрутизация клиента работает только на сервере в режиме full')
    computed = json.dumps(compute_routes(settings, data.get('resolved'), {}), separators=(',', ':')) if settings else ''
    peers = peer_rows(con)
    before = {p['name']: config_fingerprint(client_config(cfg, p, peers)) for p in peers if p['name'] in rows}
    for name in names:
        con.execute('UPDATE clients SET routing=?, routing_nets=? WHERE name=?', (settings, computed, name))
    con.commit()
    peers = peer_rows(con)
    changed = [p['name'] for p in peers if p['name'] in rows and config_fingerprint(client_config(cfg, p, peers)) != before[p['name']]]
    return {'ok': True, 'names': names, 'changed': changed, 'routing': settings}


QR_BYTES = 2900          # what a QR code of the largest size (40-L, binary) holds, with a little room


def routing_check(con):
    """Where one address goes for this client (by its saved settings), and why."""
    data = read_json()
    name = str(data.get('name', ''))
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone() if NAME_RE.fullmatch(name) else None
    if not row: raise ValueError('Клиент не найден')
    addresses = []
    for item in data.get('addresses') or ():
        try: address = ipaddress.ip_address(str(item))
        except ValueError: continue
        if address.version == 4 and str(address) not in addresses: addresses.append(str(address))
    if not addresses: raise ValueError('Адрес не найден')
    cfg = get_settings(con)
    p = dict(row)
    allowed = client_allowed_ips(cfg, p, peer_rows(con))
    nets = []
    for item in allowed.split(','):
        try: net = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError: continue
        if net.version == 4: nets.append(net)
    rule = json.loads(p['routing']) if p.get('routing') and cfg['mode'] == 'full' else {}
    try: info = json.loads(p.get('routing_nets') or '{}')
    except ValueError: info = {}
    results = []
    for text in addresses[:8]:
        address = ipaddress.ip_address(text)
        tunnel = any(address in net for net in nets)
        reason, match = 'default', ''
        if str(address) == str(cfg.get('endpoint') or ''):
            reason, tunnel = 'server', False          # awg-quick keeps the way to the server outside the tunnel
        elif address in ipaddress.ip_network(cfg['subnet']):
            reason = 'vpn_subnet'
        elif text in dns_list(cfg):
            reason = 'dns'
        elif rule:
            for domain, sites in (info.get('domains') or {}).items():
                if text in sites: reason, match = 'site', domain; break
            else:
                for net in rule.get('networks') or ():
                    if address in ipaddress.ip_network(net): reason, match = 'network', net; break
                else:
                    if rule.get('lan') and any(address in ipaddress.ip_network(n) for n in LOCAL_NETS):
                        reason = 'lan'
                    lists = rule.get('lists') or []
                    order = ([('company', c) for c in rule.get('asns') or []] + [('service', n) for n in lists if ROUTE_LISTS.get(n) == 'service']
                             + [('list', n) for n in lists if ROUTE_LISTS.get(n) != 'service'] + [('country', c) for c in rule.get('countries') or []])
                    for kind, code in order:
                        if reason != 'default': break
                        found, _ = geo_networks(code if kind in ('company', 'country') else 'list-' + code)
                        if found and any(address in net for net in found):
                            reason, match = kind, (code.upper() if kind in ('company', 'country') else code)
            listed = reason in ('site', 'network', 'lan', 'company', 'service', 'list', 'country')
            wanted_tunnel = (rule['mode'] == 'only') == listed
            # A country or a list merged to fit the limit can send a few of its addresses the other way.
            if tunnel != wanted_tunnel and reason in ('country', 'list'): reason += '_merged'
        if not rule and reason == 'default':
            reason = 'all' if cfg['mode'] == 'full' else 'split'
        results.append({'address': text, 'tunnel': tunnel, 'reason': reason, 'match': match})
    return {'ok': True, 'name': name, 'mode': rule.get('mode') or ('server' if cfg['mode'] == 'full' else 'split'), 'results': results}


def routing_refresh(con):
    """Rebuild every client's own routing from fresh country lists and site addresses (daily)."""
    resolved = read_json().get('resolved')
    cfg = get_settings(con)
    peers = peer_rows(con)
    changed, failed, done = [], [], {}
    for p in peers:
        if not p.get('routing'): continue
        before = config_fingerprint(client_config(cfg, p, peers))
        try: previous = json.loads(p.get('routing_nets') or '{}')
        except ValueError: previous = {}
        # Clients with the same rule ("everything except RU") share one computation.
        key = (p['routing'], json.dumps(previous.get('domains') or {}, sort_keys=True))
        try:
            if key not in done:
                done[key] = json.dumps(compute_routes(p['routing'], resolved, previous), separators=(',', ':'))
            computed = done[key]
        except ValueError as exc:
            failed.append(f'{p["name"]}: {exc}'); continue
        con.execute('UPDATE clients SET routing_nets=? WHERE name=?', (computed, p['name']))
        p['routing_nets'] = computed
        if config_fingerprint(client_config(cfg, p, peers)) != before: changed.append(p['name'])
    con.commit()
    return {'ok': True, 'changed': changed, 'failed': failed}
