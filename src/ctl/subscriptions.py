# ------------------------------------------------------------------ 0.17: routers, rotation, masking, probe
SUB_RE = re.compile(r'^[A-Za-z0-9_-]{40,64}$')
ROTATE_DAYS = (0, 1, 3, 7, 14, 30)
ROTATE_PARTS = ('port', 'obfuscation', 'key', 'client_keys')
MASK_PROFILES = {'none': 0, 'quic': 443, 'stun': 3478, 'dtls': 8801, 'dns': 53, 'steam': 27015, 'custom': 0}


DEVICE_RE = re.compile(r'^[0-9a-f]{64}$')    # what the router script sends: SHA-256 of its machine ID and the link
SUB_ALERT_SECONDS = 3600                      # one alert an hour about a copy of the link on another device


def device_digest(device):
    return hashlib.sha256(('awg31-device:' + device).encode()).hexdigest()


def sub_digest(token):
    return hashlib.sha256(('awg31-sub:' + token).encode()).hexdigest()


def subscription_token(con):
    """Create (or replace) or revoke a client's subscription token. 1.2: action "show" gives the current one
    back (an administrator's page only); a token made before 1.2 was kept as its digest and cannot be shown."""
    data = read_json()
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    if not con.execute('SELECT 1 FROM clients WHERE name=?', (name,)).fetchone(): raise ValueError('Клиент не найден')
    if data.get('action') == 'revoke':
        con.execute("UPDATE clients SET sub_hash='', sub_token='', sub_created='', sub_device='', sub_other_at='', sub_other_addr='', "
                    "sub_about='', sub_bound_at='', sub_other_about='' WHERE name=?", (name,))
        con.commit()
        return {'ok': True, 'name': name}
    if data.get('action') == 'show':
        row = con.execute('SELECT sub_hash, sub_token, sub_created FROM clients WHERE name=?', (name,)).fetchone()
        token = row['sub_token'] if row['sub_hash'] and row['sub_token'] and sub_digest(row['sub_token']) == row['sub_hash'] else ''
        return {'ok': True, 'name': name, 'active': bool(row['sub_hash']), 'token': token, 'created': row['sub_created']}
    if data.get('action') == 'unbind':
        # The next router to fetch the link becomes the only one.
        con.execute("UPDATE clients SET sub_device='', sub_other_at='', sub_other_addr='', sub_about='', sub_bound_at='', sub_other_about='' WHERE name=?", (name,))
        con.commit()
        return {'ok': True, 'name': name, 'unbound': True}
    token = secrets.token_urlsafe(32)                    # 43 characters, 256 bits
    con.execute("UPDATE clients SET sub_hash=?, sub_token=?, sub_created=?, sub_last_fetch='', sub_last_addr='', sub_fetches=0, "
                "sub_device='', sub_other_at='', sub_other_addr='', sub_about='', sub_bound_at='', sub_other_about='' WHERE name=?",
                (sub_digest(token), token, datetime.now(timezone.utc).isoformat(timespec='seconds'), name))
    con.commit()
    return {'ok': True, 'name': name, 'token': token}


# 1.2: at most a day; one open, or any number of opens until it expires ("multi").
ONCE_HOURS = (1, 2, 4, 8, 12, 24)
ONCE_USES = (1,)


def once_digest(token):
    return hashlib.sha256(('awg31-once:' + token).encode()).hexdigest()


def once_link(con):
    """Create (replacing the previous one), show (1.2) or revoke a client's one-time link."""
    data = read_json()
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name) or not con.execute('SELECT 1 FROM clients WHERE name=?', (name,)).fetchone():
        raise ValueError('Клиент не найден')
    if data.get('action') == 'revoke':
        con.execute("UPDATE clients SET once_hash='', once_token='', once_expires='', once_uses=0, once_multi=0 WHERE name=?", (name,))
        con.commit()
        return {'ok': True, 'name': name}
    if data.get('action') == 'show':
        row = dict(con.execute('SELECT once_hash, once_token, once_expires, once_uses, once_multi FROM clients WHERE name=?', (name,)).fetchone())
        live = bool(row['once_hash'] and row['once_expires'] and datetime.fromisoformat(row['once_expires']) > utc_now()
                    and (row['once_multi'] or row['once_uses'] > 0))
        token = row['once_token'] if live and row['once_token'] and once_digest(row['once_token']) == row['once_hash'] else ''
        return {'ok': True, 'name': name, 'active': live, 'token': token, 'expires': row['once_expires'] if live else '',
                'uses': row['once_uses'], 'multi': bool(row['once_multi'])}
    multi = data.get('uses') == 'multi'
    try: hours, uses = int(data.get('hours', 24)), (0 if multi else int(data.get('uses', 1)))
    except (TypeError, ValueError): raise ValueError('Срок и число открытий: целые числа') from None
    if hours not in ONCE_HOURS or not (multi or uses in ONCE_USES):
        raise ValueError('Срок: 1, 2, 4, 8, 12 или 24 часа; открыть один раз или сколько угодно до конца срока')
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(timespec='seconds')
    con.execute('UPDATE clients SET once_hash=?, once_token=?, once_expires=?, once_uses=?, once_multi=? WHERE name=?',
                (once_digest(token), token, expires, uses, int(multi), name))
    con.commit()
    return {'ok': True, 'name': name, 'token': token, 'expires': expires, 'uses': uses, 'multi': multi}


def once_fetch(con):
    """Somebody opened a one-time link and pressed the button: the configuration, and one use fewer."""
    data = read_json()
    token = str(data.get('token', ''))
    if not SUB_RE.fullmatch(token): return {'found': False}
    row = con.execute('SELECT * FROM clients WHERE once_hash=?', (once_digest(token),)).fetchone()
    if not row: return {'found': False}
    row = dict(row)
    if not row['once_expires'] or datetime.fromisoformat(row['once_expires']) <= utc_now() or (row['once_uses'] <= 0 and not row['once_multi']):
        con.execute("UPDATE clients SET once_hash='', once_token='', once_expires='', once_uses=0, once_multi=0 WHERE name=?", (row['name'],))
        con.commit()
        return {'found': False, 'expired': True}
    if not row['enabled']:
        return {'found': True, 'enabled': False, 'name': row['name']}           # nothing is used up
    if data.get('peek'):
        return {'found': True, 'enabled': True, 'name': row['name'], 'uses': row['once_uses'], 'expires': row['once_expires'],
                'multi': bool(row['once_multi'])}
    left = -1 if row['once_multi'] else row['once_uses'] - 1         # -1: a multi link, never used up
    cfg = get_settings(con)
    peers = peer_rows(con)
    config = client_config(cfg, row, peers)
    con.execute("UPDATE clients SET once_uses=?, once_hash=CASE WHEN ?<>0 THEN once_hash ELSE '' END, "
                "once_token=CASE WHEN ?<>0 THEN once_token ELSE '' END, "
                "once_expires=CASE WHEN ?<>0 THEN once_expires ELSE '' END, exported_hash=? WHERE name=?",
                (max(left, 0), left, left, left, config_fingerprint(config), row['name']))
    con.commit()
    return {'found': True, 'enabled': True, 'name': row['name'], 'uses_left': left, 'config': config,
            'link_config': client_config(cfg, row, peers, extra=False), 'server_ip': cfg['server_ip'], 'subnet': cfg['subnet'],
            'client_public_key': row['public_key']}


def sub_usage(row):
    """1.3: what a subscription app shows on its card: the period's traffic, the limit, the end date, the state."""
    used = max(0, int(row['used_bytes'] or 0))
    upload = min(used, max(0, int(row.get('used_rx_bytes') or 0)))
    reason = '' if row['enabled'] else (row.get('disabled_reason') or 'manual')
    return {'used': used, 'upload': upload, 'download': used - upload, 'limit': max(0, int(row['traffic_limit_bytes'] or 0)),
            'expires_at': row['expires_at'] or '', 'period': 'monthly' if row.get('quota_period') == 'monthly' else '',
            'owner_id': row.get('owner_id') or '', 'reason': reason}


SUB_ABOUT = ('host', 'model', 'os', 'kernel', 'agent')


def sub_known(text):
    try: found = json.loads(text or '{}')
    except ValueError: return {}
    return {k: found[k] for k in SUB_ABOUT if isinstance(found.get(k), str) and found[k]} if isinstance(found, dict) else {}


def sub_about(data):
    """1.26: what a router says about itself. It is only shown to the administrator: short printable text, nothing else."""
    said = data.get('about') if isinstance(data.get('about'), dict) else {}
    clean = {k: ''.join(c for c in str(said.get(k) or '') if c.isprintable())[:64].strip() for k in SUB_ABOUT}
    return json.dumps({k: v for k, v in clean.items() if v}, ensure_ascii=False)


def subscription_fetch(con):
    """A router asks for its configuration: the current .conf (with its extra lines) and its fingerprint.
    With info set (1.3) only the traffic card's figures: nothing is bound, counted or marked as fetched."""
    data = read_json()
    token = str(data.get('token', ''))
    if not SUB_RE.fullmatch(token): raise ValueError('Invalid token')
    row = con.execute('SELECT * FROM clients WHERE sub_hash=?', (sub_digest(token),)).fetchone()
    if not row:
        return {'found': False}
    row = dict(row)
    if data.get('info'):
        return {'found': True, 'enabled': bool(row['enabled']), 'name': row['name'], 'usage': sub_usage(row)}
    address = mask_endpoint(str(data.get('addr', '')), logging_settings()['masking']) if data.get('addr') else ''
    device = str(data.get('device', '') or '').lower()
    device = device_digest(device) if DEVICE_RE.fullmatch(device) else ''
    now = datetime.now(timezone.utc)
    if row['sub_device'] and device != row['sub_device']:
        # The link is tied to the first router that fetched it; a copy on another device gets nothing.
        try: last = datetime.fromisoformat(row['sub_other_at']) if row['sub_other_at'] else None
        except ValueError: last = None
        alert = last is None or (now - last).total_seconds() >= SUB_ALERT_SECONDS
        con.execute('UPDATE clients SET sub_other_at=?, sub_other_addr=?, sub_other_about=? WHERE name=?',
                    (now.isoformat(timespec='seconds'), address, sub_about(data), row['name']))
        con.commit()
        return {'found': True, 'other_device': True, 'name': row['name'], 'alert': alert, 'addr': address,
                'unknown': not device}
    if device and not row['sub_device']:
        con.execute('UPDATE clients SET sub_device=?, sub_bound_at=?, sub_about=? WHERE name=?', (device, now.isoformat(timespec='seconds'), sub_about(data), row['name']))
        con.commit()
    if not row['enabled']:
        return {'found': True, 'enabled': False, 'name': row['name'], 'usage': sub_usage(row)}
    cfg = get_settings(con)
    conf = client_config(cfg, row, peer_rows(con))
    fingerprint = config_fingerprint(conf)
    # A router that fetched the configuration has the current one: it is no longer stale.
    con.execute('UPDATE clients SET sub_last_fetch=?, sub_last_addr=?, sub_fetches=sub_fetches+1, exported_hash=?, sub_about=? WHERE name=?',
                (datetime.now(timezone.utc).isoformat(timespec='seconds'), address, fingerprint, sub_about(data), row['name']))
    con.commit()
    return {'found': True, 'enabled': True, 'name': row['name'], 'config': conf, 'etag': fingerprint[:32],
            'bound': bool(device or row['sub_device']), 'usage': sub_usage(row)}


def used_udp_ports():
    ports = set()
    for conf in CONF.parent.glob('*.conf'):
        try:
            found = re.search(r'^\s*ListenPort\s*=\s*([0-9]+)', conf.read_text(), re.M)
        except OSError:
            continue
        if found: ports.add(int(found.group(1)))
    cp = subprocess.run(['ss', '-Hlun'], capture_output=True, text=True, check=False)
    for line in cp.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            port = parts[3].rsplit(':', 1)[-1]
            if port.isdigit(): ports.add(int(port))
    return ports


def pick_port(current):
    used = used_udp_ports() | {current}
    for _ in range(200):
        port = 20000 + secrets.randbelow(40000)
        if port not in used: return port
    raise RuntimeError('Не нашлось свободного UDP-порта')


def host_firewall_port(new, old):
    """Keep legacy rotations scoped. Managed installations are synced by awg31mgr."""
    helper = Path('/usr/local/libexec/awg31/scripts/awg31-firewall.py')
    if new == old or not helper.is_file():
        return ''
    try:
        result = subprocess.run([sys.executable, str(helper), 'follow-port', '--interface', IFACE,
                                 '--previous', str(old), '--udp', str(new)],
                                capture_output=True, text=True, timeout=25)
        if not result.returncode:
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ''
