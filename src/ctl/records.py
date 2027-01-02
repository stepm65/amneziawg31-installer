def logging_settings():
    try: data = json.loads(LOGGING.read_text())
    except (OSError, ValueError): data = {}
    result = {'history': False, 'retention_days': 30, 'masking': 'partial',
              'traffic_days': TRAFFIC_DAYS, 'client_traffic_days': CLIENT_TRAFFIC_DAYS}
    if isinstance(data, dict):
        result['history'] = bool(data.get('history', False))
        try: result['retention_days'] = min(365, max(1, int(data.get('retention_days', 30))))
        except (TypeError, ValueError): pass
        for key in ('traffic_days', 'client_traffic_days'):
            try: result[key] = min(RETENTION_MAX, max(RETENTION_MIN, int(data.get(key, result[key]))))
            except (TypeError, ValueError): pass
        if data.get('masking') in ('none', 'partial', 'full'): result['masking'] = data['masking']
    return result


def mask_endpoint(endpoint, mode):
    '''A client's public address as the history keeps it. "full" never stores the address itself.'''
    host = endpoint.rsplit(':', 1)[0].strip('[]') if endpoint.count(':') == 1 or endpoint.startswith('[') else endpoint
    try: address = ipaddress.ip_address(host)
    except ValueError: return ''
    if mode == 'none': return endpoint
    if mode == 'partial':
        if address.version == 4: return '.'.join(host.split('.')[:3]) + '.x'
        return ':'.join(address.exploded.split(':')[:3]) + ':…'
    try: key = MASK_KEY.read_bytes()
    except FileNotFoundError:
        key = secrets.token_bytes(32)
        try:
            fd = os.open(MASK_KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try: os.write(fd, key)
            finally: os.close(fd)
        except FileExistsError: key = MASK_KEY.read_bytes()
    import hmac
    return 'IP-' + hmac.new(key, address.packed, hashlib.sha256).hexdigest()[:6]


def track_sessions(con, moved, instant):
    '''One row per connection: opened by a fresh handshake, closed when handshakes stop or the address changes.'''
    settings = logging_settings()
    if settings['history']:
        open_rows = {r['client']: dict(r) for r in con.execute('SELECT * FROM sessions WHERE ended=0')}
        for name, (live, delta_r, delta_t) in moved.items():
            current = open_rows.pop(name, None)
            handshake = int((live or {}).get('handshake') or 0)
            online = bool(live) and handshake and instant - handshake <= ONLINE_SECONDS
            address = mask_endpoint((live or {}).get('endpoint', ''), settings['masking']) if online else ''
            if current and (not online or (address and current['address'] and address != current['address'])):
                con.execute('UPDATE sessions SET ended=? WHERE id=?', (max(current['last_seen'], current['started']), current['id']))
                current = None
            if not online: continue
            if current:
                con.execute('UPDATE sessions SET last_seen=?, rx=rx+?, tx=tx+?, address=? WHERE id=?',
                            (max(handshake, current['last_seen']), delta_r, delta_t, address or current['address'], current['id']))
            else:
                con.execute('INSERT INTO sessions(client, started, last_seen, address, rx, tx) VALUES(?,?,?,?,?,?)',
                            (name, min(handshake, instant), handshake, address, delta_r, delta_t))
        for current in open_rows.values():        # deleted clients
            con.execute('UPDATE sessions SET ended=? WHERE id=?', (current['last_seen'], current['id']))
    else:
        con.execute('UPDATE sessions SET ended=last_seen WHERE ended=0')
    con.execute('DELETE FROM sessions WHERE ended>0 AND ended<?', (instant - settings['retention_days'] * 86400,))


CLIENT_TRAFFIC_DAYS = 62
TRAFFIC_DAYS = 32                  # the server graph, one point a minute
RETENTION_MIN, RETENTION_MAX = 7, 730
VACUUM_EVERY = 7 * 86400


def file_size(path):
    try: return Path(path).stat().st_size
    except OSError: return 0


def vacuum(con, instant=None):
    """Give the space of deleted history back to the disk. VACUUM cannot run inside a transaction."""
    instant = int(instant or _time.time())
    before = file_size(DB)
    con.commit()
    level, con.isolation_level = con.isolation_level, None
    try:
        con.execute('PRAGMA optimize')
        con.execute('VACUUM')
    finally:
        con.isolation_level = level
    con.execute('INSERT INTO maintenance(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                ('vacuumed_at', str(instant)))
    con.commit()
    return {'ok': True, 'before': before, 'after': file_size(DB), 'vacuumed_at': instant}


def vacuumed_at(con):
    row = con.execute("SELECT value FROM maintenance WHERE key='vacuumed_at'").fetchone()
    try: return int(row[0]) if row else 0
    except (TypeError, ValueError): return 0


def vacuum_due(con, instant):
    """Once a week, at a quiet minute (03:xx UTC) when one is reached, else after eight days."""
    last = vacuumed_at(con)
    if not last:
        con.execute("INSERT OR IGNORE INTO maintenance(key, value) VALUES('vacuumed_at', ?)", (str(int(instant)),))
        con.commit(); return None
    age = instant - last
    if age >= VACUUM_EVERY and (_time.gmtime(instant).tm_hour == 3 or age >= VACUUM_EVERY + 86400):
        try: return vacuum(con, instant)
        except sqlite3.Error: return None
    return None


def metrics_snapshot(con):
    """What /metrics shows (0.27): cheap numbers only, no keys and no configurations."""
    cfg = get_settings(con)
    stats = live_stats()
    clients, now = [], int(_time.time())
    for p in peer_rows(con):
        live = stats.get(p['public_key']) or {'handshake': p['last_handshake'], 'received': p['last_rx'], 'sent': p['last_tx']}
        clients.append({'name': p['name'], 'enabled': bool(p['enabled']), 'used': int(p.get('used_bytes') or 0),
                        'limit': int(p.get('traffic_limit_bytes') or 0), 'handshake': int(live.get('handshake') or 0),
                        'received': int(live.get('received') or 0), 'sent': int(live.get('sent') or 0),
                        'group': p.get('group_name') or '', 'ip': p['ip'], 'owner': p.get('owner_id') or '', 'links': link_metrics(p, now)})
    cycle = con.execute('SELECT at,data FROM monitor_cycles ORDER BY at DESC LIMIT 1').fetchone()
    incidents = con.execute('SELECT COUNT(*) FROM monitor_incidents WHERE finish IS NULL').fetchone()[0]
    running = subprocess.run(['ip', 'link', 'show', IFACE], capture_output=True).returncode == 0
    return {'interface': IFACE, 'running': running, 'port': int(cfg['port']), 'clients': clients,
            'monitor': {'at': cycle['at'] if cycle else 0, 'waiting': int(json.loads(cycle['data']).get('pending') or 0) if cycle else 0,
                        'incidents': incidents}}


def link_metrics(p, now):
    """The latest measurement of every monitored address. Old and impossible ones are left out, not repeated."""
    options, state = json.loads(p.get('monitor') or '{}'), json.loads(p.get('monitor_state') or '{}')
    if not options or not p['enabled']: return []
    out = []
    for target, label in [(p['ip'], 'vpn')]+[(v['ip'], v['ip']) for v in monitor_hosts(options)]:
        item = state.get(target) or {}
        if item.get('status', 'unknown') == 'unknown' or now-item.get('at', 0) > options['interval']*2+30: continue
        out.append({'target': label, 'at': item['at'], 'avg': item.get('avg'), 'jitter': item.get('jitter'), 'loss': item.get('loss')})
    return out


def db_maintain(con):
    request = read_json()
    if request.get('vacuum'): return vacuum(con)
    counts = {table: con.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
              for table in ('traffic_samples', 'client_traffic', 'sessions')}
    return {'ok': True, 'size': file_size(DB), 'vacuumed_at': vacuumed_at(con), 'rows': counts}
CLIENT_WINDOWS = {'24h': (24 * 3600, 3600), '7d': (7 * 86400, 6 * 3600), '30d': (30 * 86400, 86400)}


def client_history(con):
    """Traffic of one client in buckets: 24 hours by the hour, 7 days by 6 hours, 30 days by the day."""
    data = read_json()
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name) or not con.execute('SELECT 1 FROM clients WHERE name=?', (name,)).fetchone():
        raise ValueError('Клиент не найден')
    window = str(data.get('window', '24h'))
    if window not in CLIENT_WINDOWS: raise ValueError('window: 24h, 7d или 30d')
    span, size = CLIENT_WINDOWS[window]
    now = int(data.get('now') or datetime.now(timezone.utc).timestamp())
    end = now - now % size + size
    start = end - span
    buckets = {start + n * size: [0, 0] for n in range(span // size)}
    for row in con.execute('SELECT hour, rx, tx FROM client_traffic WHERE client=? AND hour>=? AND hour<?', (name, start, end)):
        key = start + (int(row['hour']) - start) // size * size
        if key in buckets:
            buckets[key][0] += int(row['rx']); buckets[key][1] += int(row['tx'])
    points = [{'t': t, 'rx': v[0], 'tx': v[1]} for t, v in sorted(buckets.items())]
    return {'name': name, 'window': window, 'bucket': size, 'points': points,
            'total_rx': sum(p['rx'] for p in points), 'total_tx': sum(p['tx'] for p in points)}


def client_sessions(con):
    data = read_json()
    name = str(data.get('name', ''))
    if not con.execute('SELECT 1 FROM clients WHERE name=?', (name,)).fetchone(): raise ValueError('Клиент не найден')
    try: limit = min(500, max(1, int(data.get('limit', 50))))
    except (TypeError, ValueError): limit = 50
    rows = [dict(r) for r in con.execute('SELECT started, last_seen, ended, address, rx, tx FROM sessions WHERE client=? '
                                         'ORDER BY started DESC, id DESC LIMIT ?', (name, limit))]
    settings = logging_settings()
    return {'name': name, 'sessions': rows, 'history': settings['history'], 'retention_days': settings['retention_days'],
            'masking': settings['masking']}


def live_stats():
    try: output = run('awg', 'show', IFACE, 'dump')
    except Exception: return {}
    stats = {}
    for line in output.splitlines()[1:]:
        parts = line.split('\t')
        if len(parts) >= 8:
            stats[parts[0]] = {'endpoint':parts[2] if parts[2] != '(none)' else '',
                               'handshake':int(parts[4]) if parts[4].isdigit() else 0,
                               'received':int(parts[5]) if parts[5].isdigit() else 0,
                               'sent':int(parts[6]) if parts[6].isdigit() else 0}
    return stats


def get_status(con, with_clients=False):
    cfg = get_settings(con)
    result = {k:cfg[k] for k in ('subnet','server_ip','port','mtu','dns','endpoint','mode','uplink','public_key')}
    result['endpoint_domain'] = cfg.get('endpoint_domain', '')
    result['client_host'] = client_host(cfg)
    for name in SWITCHES:
        result[name] = switch(cfg, name)
    # Only authenticated dashboard receives this, never the public traffic API.
    result['obfuscation'] = {k:cfg.get(k) for k in ('Jc','Jmin','Jmax',*S_KEYS,*H_KEYS,
                  'ContentPaddingAddition','RandomTrailers','DisableCookies',*TIMING_KEYS)}
    result['obfuscation']['HeaderProtectionKey'] = cfg['header_key']
    result['interface'] = IFACE
    result['running'] = subprocess.run(['ip','link','show',IFACE],capture_output=True).returncode==0
    result['upload_shaping'] = upload_shaping() if result['running'] else ''
    result['mask_profile'] = cfg.get('mask_profile', 'none')
    result['mask_i1'] = cfg.get('mask_i1', '') if result['mask_profile'] == 'custom' else ''
    try: watch_minutes = int(cfg.get('watch_minutes', 30) or 0)
    except ValueError: watch_minutes = 0
    result['share_guard'] = share_mode(cfg)
    result['routing_templates'] = template_list(cfg)
    result['routing_services'] = routing_services(cfg)
    result['routing_default'] = cfg.get('routing_default', '') if any(x['id'] == cfg.get('routing_default') for x in routing_templates(cfg)) else ''
    trial = settings_trial(con)
    result['settings_trial'] = {k: trial.get(k, 0) for k in ('id', 'until', 'changes', 'failed', 'error')} if trial else None
    result['settings_token'] = settings_token(cfg)
    result['watch'] = {'minutes': watch_minutes, 'rotate': cfg.get('watch_rotate', 'off'), 'state': cfg.get('watch_state', 'ok'),
                       'seen': int(cfg.get('watch_seen') or 0), 'count': int(cfg.get('watch_count') or 0)}
    result['rotation'] = {'days': int(cfg.get('rotate_days') or 0), 'parts': str(cfg.get('rotate_parts') or 'port,obfuscation').split(','),
                          'rotated_at': cfg.get('rotated_at', ''), 'since': cfg.get('rotate_since', '')}
    if with_clients:
        result['reserved_ips'] = sorted(reserved_ips(cfg), key=ipaddress.IPv4Address)
        stats = live_stats()
        peers = peer_rows(con)
        result['clients'] = [
            {k:p[k] for k in ('name','ip','address_mask','public_key','enabled','created_at','routed_subnets','i_enabled','comment','expires_at','traffic_limit_bytes','used_bytes','disabled_reason','last_handshake','telegram_id','owner_export','speed_limit_mbit','speed_up_mbit','quota_period','group_name','owner_id','schedule','routing','shared_at','share_ok')}
            | {'extra_lines': bool(p.get('extra_lines')), 'subscription': bool(p.get('sub_hash')),
               'monitor_revision': monitor_revision(p), 'monitor_saved': json.loads(p.get('monitor_saved','{}')),
               'monitor': json.loads(p.get('monitor','{}')), 'monitor_state': json.loads(p.get('monitor_state','{}')),
               'live_peer': p['public_key'] in stats, 'has_export': bool(p.get('exported_hash')), 'issued_at':p.get('issued_at',0),
               'sub_last_fetch': p.get('sub_last_fetch', ''),
               'stats': (stats.get(p['public_key']) or {'handshake':p['last_handshake'],'received':p['last_rx'],'sent':p['last_tx']}),
               # True when the configuration handed out earlier no longer matches the server.
               'config_stale': bool(p.get('exported_hash')) and p['exported_hash'] != config_fingerprint(client_config(cfg,p,peers))}
            for p in peers]
    return result
