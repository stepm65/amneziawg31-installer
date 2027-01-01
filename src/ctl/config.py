def get_settings(con):
    data = {r['key']: r['value'] for r in con.execute('SELECT key, value FROM config')}
    if not data: raise RuntimeError('Сервер не инициализирован')
    for k in ('port', 'mtu', 'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4'):
        data[k] = int(data[k])
    # Backward-compatible defaults for profiles created before advanced settings existed.
    data.setdefault('H1', '1'); data.setdefault('H2', '2')
    data.setdefault('H3', '3'); data.setdefault('H4', '4')
    data.setdefault('ContentPaddingAddition', '0-16')
    data.setdefault('RandomTrailers', 'on'); data.setdefault('DisableCookies', 'on')
    # Servers created before this switch keep their behaviour: a full tunnel
    # forwarded between clients, a split one did not.
    for name in SWITCHES:
        data[name] = switch(data, name)
    for key in TIMING_KEYS:
        data.setdefault(key, '')
    return data


def put_settings(con, data):
    for k,v in data.items():
        con.execute('INSERT OR REPLACE INTO config (key,value) VALUES (?,?)', (k, str(v)))


def peer_rows(con):
    return [dict(r) for r in con.execute('SELECT * FROM clients ORDER BY created_at, name')]


TIMING_KEYS = ('RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime',
               'KeepaliveTimeout', 'MaxHandshakeAttempts')
S_KEYS = ('S1','S2','S3','S4')
H_KEYS = ('H1','H2','H3','H4')


def numeric_range(value, *, minimum=0, maximum=65535):
    v = str(value).strip()
    if not re.fullmatch(r'[0-9]+(?:-[0-9]+)?', v):
        raise ValueError('Expected an integer or integer range')
    low, *rest = [int(x) for x in v.split('-')]
    high = rest[0] if rest else low
    if not (minimum <= low <= high <= maximum):
        raise ValueError(f'Range must be {minimum}–{maximum}')
    return v, low, high


def validate_obfuscation(payload, old):
    current = {**old}
    for field in ('Jc','Jmin','Jmax',*S_KEYS):
        current[field] = int(payload.get(field, current.get(field, 12)))
    if not 1 <= current['Jc'] <= 128 or not 1 <= current['Jmin'] <= current['Jmax'] <= 1280:
        raise ValueError('Invalid junk packet values')
    mtu = int(payload.get('mtu', current.get('mtu', 1280)))
    for key in S_KEYS:
        if not 12 <= current[key] <= max(12, mtu-148):
            raise ValueError(f'{key} must be >=12 and fit within the MTU')
    if current['S1'] + 56 == current['S2']:
        raise ValueError('S1 + 56 must not equal S2')
    # Header ranges must not overlap; each header must fit in uint32.
    intervals = []
    for key in H_KEYS:
        value, start, end = numeric_range(payload.get(key, current.get(key, str(H_KEYS.index(key)+1))),
                                          maximum=4294967295)
        intervals.append((start,end,key))
        current[key] = value
    for i,(start,end,key) in enumerate(intervals):
        for st2,en2,key2 in intervals[i+1:]:
            if start <= en2 and st2 <= end:
                raise ValueError(f'{key} overlaps {key2}')
    val = str(payload.get('HeaderProtectionKey', current.get('header_key',''))).strip()
    try:
        if len(base64.b64decode(val, validate=True)) != 32:
            raise ValueError()
    except (ValueError, base64.binascii.Error):
        raise ValueError('HeaderProtectionKey must be 32 bytes encoded as base64')
    current['header_key'] = val
    current['ContentPaddingAddition'],_,_ = numeric_range(
        payload.get('ContentPaddingAddition', current.get('ContentPaddingAddition','0-16')))
    for k in ('RandomTrailers','DisableCookies'):
        value = str(payload.get(k, current.get(k, 'on'))).lower()
        if value not in ('on','off'):
            raise ValueError(f'{k}: expected on or off')
        current[k] = value
    for k in TIMING_KEYS:
        value = str(payload.get(k, current.get(k, ''))).strip()
        if value:
            value,_,_ = numeric_range(value)
        current[k] = value
    return {k:current[k] for k in ('Jc','Jmin','Jmax',*S_KEYS,*H_KEYS,'header_key',
                                  'ContentPaddingAddition','RandomTrailers','DisableCookies',*TIMING_KEYS)}


def fresh_obfuscation():
    # Conservative profile for the 3.1 kernel/tools; distinct headers and random HPK.
    sizes = [secrets.randbelow(45) + 12 for _ in range(4)]
    while sizes[0]+56 == sizes[1]:
        sizes[1] = secrets.randbelow(45)+12
    # Any distinct values above the four WireGuard message types (1-4).
    headers = secrets.SystemRandom().sample(range(5, 2**31), 4)
    # Junk packets of a different size range on every server, and a random padding of
    # data packets (the kernel never pads beyond the largest packet already sent).
    jmin = 40 + secrets.randbelow(40)
    padding = 16 + secrets.randbelow(25)
    result = dict(Jc=secrets.randbelow(5)+4, Jmin=jmin, Jmax=jmin + 50 + secrets.randbelow(111),
                  **dict(zip(S_KEYS, sizes)),
                  **dict(zip(H_KEYS,map(str,headers))),
                  header_key=base64.b64encode(secrets.token_bytes(32)).decode(),
                  ContentPaddingAddition=f'{padding}-{padding + 48 + secrets.randbelow(49)}',
                  RandomTrailers='on', DisableCookies='on')
    for k in TIMING_KEYS:
        result[k]=''
    return result


# Client-originated CPS packets: these belong only to client [Interface] sections.
# Keep the accepted syntax deliberately conservative across kernel and awg-go.
I_KEYS = tuple(f'i{n}' for n in range(1, 6))
I_TAG = re.compile(r'<(?:r [0-9]+|rc [0-9]+|rd [0-9]+|t|b 0x[0-9a-fA-F]+)>')
ROUTE_BLOCKLIST = tuple(ipaddress.ip_network(x) for x in
    ('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4'))


def default_cps():
    """A neutral I1: one packet of 40-119 random bytes (no protocol claim)."""
    return f'<r {secrets.randbelow(80) + 40}>'


def validate_i_fields(payload, previous=None):
    previous = previous or {}
    enabled = str(payload.get('i_enabled', previous.get('i_enabled', '0'))).lower()
    if enabled not in ('0', '1', 'true', 'false', 'on', 'off'):
        raise ValueError('I1–I5: expected on/off')
    is_on = int(enabled in ('1', 'true', 'on'))
    result = {'i_enabled': is_on}
    expanded_size = 0
    for key in I_KEYS:
        # A long hex packet pasted from a wrapped terminal or a chat often carries
        # line breaks: join the lines instead of rejecting the value.
        value = re.sub(r'[\r\n]+', '', str(payload.get(key, previous.get(key, '')))).strip()
        if len(value) > 16384:
            raise ValueError(f'{key}: longer than 16384 characters')
        if value:
            tokens = list(I_TAG.finditer(value))
            if not tokens or ''.join(m.group() for m in tokens) != re.sub(r'\s+(?=<)', '', value):
                raise ValueError(f'{key}: unsupported CPS expression')
            for m in tokens:
                token = m.group()[1:-1]
                if token == 't':
                    expanded_size += 4
                elif token.startswith('b 0x'):
                    digits = token[4:]
                    if len(digits) % 2:
                        raise ValueError(f'{key}: hex bytes must have even length')
                    expanded_size += len(digits)//2
                else:
                    count = int(token.split()[-1])
                    if not 1 <= count <= 1000:
                        raise ValueError(f'{key}: random bytes must be 1..1000')
                    expanded_size += count
        result[key] = value
    if is_on and not result['i1']:
        # Ticking the checkbox with empty fields is a normal request, not an
        # error: start with a random-length junk packet the admin can edit later.
        result['i1'] = default_cps()
        expanded_size += int(result['i1'][3:-1])
    if expanded_size > 8192:
        raise ValueError('I1–I5 total CPS payload exceeds 8192 bytes; limit needed to avoid oversized UDP payloads')
    return result


def parse_routes(raw, cfg, con, *, owner=None):
    value = str(raw or '')
    if len(value) > 2048:
        raise ValueError('Too many routed subnets')
    parts = [x.strip() for x in re.split(r'[,\n;]+', value) if x.strip()]
    if len(parts) > 16:
        raise ValueError('Maximum 16 routed IPv4 networks per client')
    tunnel = ipaddress.ip_network(cfg['subnet'])
    networks = []
    for part in parts:
        try:
            net = ipaddress.ip_network(part + '/32' if '/' not in part else part, strict=True)
        except ValueError:
            raise ValueError(f'Invalid IPv4 CIDR: {part[:64]}') from None
        if not isinstance(net, ipaddress.IPv4Network) or net.prefixlen < 8:
            raise ValueError('Only IPv4 CIDRs /8.. /32, excluding default route')
        if net.overlaps(tunnel) or any(net.overlaps(b) for b in ROUTE_BLOCKLIST):
            raise ValueError(f'Route conflicts with VPN/reserved address space: {net}')
        if any(net.overlaps(other) for other in networks):
            raise ValueError(f'Overlapping routed networks: {net}')
        networks.append(net)
    for row in peer_rows(con):
        if row['name'] == owner: continue
        if not row['enabled']: continue
        for other in string_routes(row.get('routed_subnets', '')):
            if any(net.overlaps(other) for net in networks):
                raise ValueError(f'Route overlaps client {row["name"]}: {other}')
    if networks:
        base = DB.parent.parent if DB.parent.name == 'servers' else DB.parent
        sibling_files = [base/'state.sqlite3', *(base/'servers').glob('awg[0-9]*.sqlite3')]
        for sibling in sibling_files:
            if not sibling.exists() or sibling.resolve() == DB.resolve(): continue
            with sqlite3.connect(f'file:{sibling}?mode=ro', uri=True) as peer_db:
                try:
                    record = peer_db.execute("SELECT value FROM config WHERE key='subnet'").fetchone()
                    if record:
                        other = ipaddress.ip_network(record[0])
                        if any(net.overlaps(other) for net in networks):
                            raise ValueError(f'Route conflicts with other AWG interface: {other}')
                    peer_columns = {x[1] for x in peer_db.execute('PRAGMA table_info(clients)')}
                    if 'routed_subnets' in peer_columns:
                        for (raw,) in peer_db.execute('SELECT routed_subnets FROM clients'):
                            for other in string_routes(raw):
                                if any(net.overlaps(other) for net in networks):
                                    raise ValueError(f'Route reserved by another AWG server: {other}')
                except sqlite3.OperationalError:
                    continue
        # A routed LAN must not shadow an existing LAN, connected subnet or another AWG interface.
        proc = subprocess.run(['ip', '-j', '-4', 'route', 'show', 'table', 'main'],
                              capture_output=True, text=True, check=False, timeout=10)
        if proc.returncode:
            raise RuntimeError('Unable to verify existing IPv4 routes')
        try:
            routes = json.loads(proc.stdout)
        except ValueError:
            raise RuntimeError('Unable to parse existing IPv4 routes') from None
        for record in routes:
            dst = record.get('dst')
            if not dst or dst == 'default': continue
            try: existing = ipaddress.ip_network(dst, strict=False)
            except ValueError: continue
            if record.get('dev') == IFACE:
                # Already installed on this peer: may be retained; other peers were checked above.
                if owner is not None:
                    own = next((row for row in peer_rows(con) if row['name'] == owner), None)
                    if own and any(existing == old for old in string_routes(own.get('routed_subnets',''))):
                        continue
                # Current peer /32 routes are managed by awg-quick, not editable as extra LANs.
                if existing.subnet_of(tunnel): continue
            if any(net.overlaps(existing) for net in networks):
                raise ValueError(f'Route conflicts with existing host route {existing}')
    return ', '.join(str(net) for net in networks)


def string_routes(value):
    return [ipaddress.ip_network(x.strip(), strict=True) for x in str(value or '').split(',') if x.strip()]


def routed_from_rows(rows):
    return {str(net) for row in rows if row['enabled']
            for net in string_routes(row.get('routed_subnets', ''))}


def committed_routed():
    if not DB.exists(): return set()
    with sqlite3.connect(DB) as con:
        columns = {x[1] for x in con.execute('PRAGMA table_info(clients)')}
        if 'routed_subnets' not in columns: return set()
        return {str(net) for enabled, raw in con.execute('SELECT enabled, routed_subnets FROM clients')
                if enabled for net in string_routes(raw)}


def route_present(network):
    result = subprocess.run(['ip', '-j', '-4', 'route', 'show', network],
                            capture_output=True, text=True, check=False, timeout=10)
    if result.returncode: raise RuntimeError('Cannot inspect IPv4 route')
    for r in json.loads(result.stdout):
        if r.get('dst'):
            try:
                same = ipaddress.ip_network(r['dst'], strict=False) == ipaddress.ip_network(network)
            except ValueError: same = False
            if same: return r.get('dev')
    return None


def routing_firewall(network):
    # Scoped to the selected routed prefix, not a blanket awg0 -> awg0 allow.
    return (f'-i {IFACE} -o {IFACE} -d {network} -j ACCEPT',
            f'-i {IFACE} -o {IFACE} -s {network} -j ACCEPT')


def reconcile_routed(old, new):
    for prefix in sorted(old - new):
        if route_present(prefix) == IFACE:
            run('ip', '-4', 'route', 'del', prefix, 'dev', IFACE)
        for rule in routing_firewall(prefix):
            try: run('iptables', '-w', '-D', 'FORWARD', *rule.split())
            except RuntimeError: pass  # Absent rule, e.g. after reboot.
    for prefix in sorted(new - old):
        owner = route_present(prefix)
        if owner is None:
            run('ip', '-4', 'route', 'add', prefix, 'dev', IFACE)
        elif owner != IFACE:
            raise RuntimeError(f'Cannot steal existing route: {prefix}')
        for rule in routing_firewall(prefix):
            # Delete, then insert at the top: these must sit above the isolation rules.
            subprocess.run(['iptables','-w','-D','FORWARD',*rule.split()],
                           capture_output=True, check=False, timeout=10)
            run('iptables','-w','-I','FORWARD','1',*rule.split())


# Extra [Interface] lines for clients that run awg-quick themselves (a router,
# a container, a Linux gateway). They run on the client, never on this server.
EXTRA_KEYS = {key.lower(): key for key in ('PreUp', 'PostUp', 'PreDown', 'PostDown', 'Table')}
EXTRA_MANAGED = {'privatekey', 'address', 'dns', 'mtu', 'listenport', 'fwmark', 'saveconfig',
                 'publickey', 'presharedkey', 'endpoint', 'allowedips', 'persistentkeepalive',
                 'jc', 'jmin', 'jmax', 'headerprotectionkey', 'contentpaddingaddition',
                 'randomtrailers', 'disablecookies', *I_KEYS}
EXTRA_TABLE = re.compile(r'^(?:off|auto|[0-9]{1,10}|[A-Za-z_][A-Za-z0-9_-]{0,31})$')
EXTRA_MAX_LINES = 40
EXTRA_MAX_CHARS = 4096


def validate_extra_lines(raw):
    """Normalise the text the admin typed; refuse anything awg-quick would misread."""
    text = str(raw or '').replace('\r\n', '\n').replace('\r', '\n')
    if len(text) > EXTRA_MAX_CHARS:
        raise ValueError(f'Дополнительные строки: не длиннее {EXTRA_MAX_CHARS} символов')
    lines, table, seen, dropped = [], False, set(), set()
    for number, line in enumerate(text.split('\n'), 1):
        line = line.strip()
        if not line:
            lines.append('')          # one blank line between blocks is kept (collapsed below)
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in line.replace('\t', ' ')):
            raise ValueError(f'Строка {number}: недопустимые управляющие символы')
        if line.startswith('#'):
            lines.append(line)
            continue
        if line.startswith('['):
            raise ValueError(f'Строка {number}: разделы добавлять нельзя, только строки внутри [Interface]')
        key, sep, value = line.partition('=')
        key, value = key.strip(), value.strip()
        lowered = key.lower()
        if not sep or not key:
            raise ValueError(f'Строка {number}: ожидается «Ключ = значение» или комментарий с #')
        if lowered in EXTRA_MANAGED or lowered in {k.lower() for k in S_KEYS + H_KEYS + TIMING_KEYS}:
            raise ValueError(f'Строка {number}: {key} задаёт панель — измените его в настройках сервера или клиента')
        if lowered not in EXTRA_KEYS:
            raise ValueError(f'Строка {number}: допустимы PreUp, PostUp, PreDown, PostDown и Table')
        if not value:
            raise ValueError(f'Строка {number}: пустое значение')
        if '#' in value:
            # awg-quick cuts everything after # — the command would silently change.
            raise ValueError(f'Строка {number}: символ # в значении awg-quick примет за комментарий')
        normal = f'{EXTRA_KEYS.get(lowered, key)} = {value}'
        if normal in seen:
            # The same command twice (overlapping templates) would, e.g., add
            # an iptables rule twice and leave one behind on every restart.
            dropped.add(len(lines))
            lines.append(normal)
            continue
        seen.add(normal)
        if lowered == 'table':
            if table:
                raise ValueError(f'Строка {number}: Table можно указать только один раз')
            if not EXTRA_TABLE.fullmatch(value):
                raise ValueError(f'Строка {number}: Table — off, auto, номер или имя таблицы')
            table = True
        lines.append(normal)
    # The comment above a block goes with the block when every command in it was a repeat.
    # A block is the comment lines and the commands under them, up to a blank line or the next comment.
    gone = set(dropped)
    index = 0
    while index < len(lines):
        if not lines[index].startswith('#'):
            index += 1
            continue
        start = index
        while index < len(lines) and lines[index].startswith('#'):
            index += 1
        commands = []
        for later in range(index, len(lines)):
            if not lines[later] or lines[later].startswith('#'):
                break
            commands.append(later)
        if commands and all(later in dropped for later in commands):
            gone.update(range(start, index))
    keep = []
    for index, line in enumerate(lines):
        if index in gone or (not line and (not keep or not keep[-1])):
            continue
        keep.append(line)
    while keep and not keep[-1]:
        keep.pop()
    if sum(1 for line in keep if line) > EXTRA_MAX_LINES:
        raise ValueError(f'Дополнительные строки: не больше {EXTRA_MAX_LINES}')
    return '\n'.join(keep)


def extra_lines(peer):
    text = peer.get('extra_lines') or ''
    return text.split('\n') if text else []


def i_lines(peer):
    if not peer.get('i_enabled'):
        return []
    return [f'{key.upper()} = {peer[key]}' for key in I_KEYS if peer.get(key)]


def awg_lines(cfg, for_client=False):
    lines = [f'{key} = {cfg[key]}' for key in ('Jc','Jmin','Jmax',*S_KEYS)]
    lines += [f'{key} = {cfg.get(key,str(i))}' for i,key in enumerate(H_KEYS,1)]
    lines += [f'HeaderProtectionKey = {cfg["header_key"]}']
    if cfg.get('ContentPaddingAddition','0-16'):
        lines.append(f'ContentPaddingAddition = {cfg.get("ContentPaddingAddition","0-16")}')
    for k in ('RandomTrailers','DisableCookies'):
        if cfg.get(k,'on') == 'on': lines.append(f'{k} = on')
    for k in TIMING_KEYS:
        if cfg.get(k): lines.append(f'{k} = {cfg[k]}')
    return lines
