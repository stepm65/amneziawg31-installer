def settings_backup(con, label):
    backup = SETTINGS_BACKUPS / (
        datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S') + '-' + IFACE + '-' + label + '-' + secrets.token_hex(3))
    backup.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(backup, 0o700)
    if CONF.exists():
        shutil.copy2(CONF, backup / 'server.conf')
        os.chmod(backup / 'server.conf', 0o600)
    database_copy(con, backup / 'state.sqlite3')
    return backup


def _config_prints(con, cfg):
    peers = peer_rows(con)
    return {p['name']: config_fingerprint(client_config(cfg, p, peers)) for p in peers}


def _config_changes(con, cfg, before):
    return sum(before.get(name) != value for name, value in _config_prints(con, cfg).items())


def rotate(con, parts, reason='manual'):
    """New port, obfuscation and/or server key in one restart. Client names, addresses, keys and limits stay."""
    parts = [p for p in ROTATE_PARTS if p in parts]
    if not parts: raise ValueError('Выберите, что сменить: порт, обфускацию или ключ сервера')
    settings_trial_free(con)
    cfg = get_settings(con)
    old_port, was = cfg['port'], settings_values(cfg)
    former_key, issued = cfg['public_key'], _config_prints(con, cfg)
    stored = {}
    if 'port' in parts:
        stored['port'] = pick_port(old_port)
    if 'obfuscation' in parts:
        fresh = fresh_obfuscation()
        # The admin's choices about trailers, cookies and padding stay as they were.
        for keep in ('RandomTrailers', 'DisableCookies', 'ContentPaddingAddition', 'Jmin', 'Jmax', *TIMING_KEYS):
            fresh[keep] = cfg.get(keep, fresh[keep])
        stored.update(fresh)
    if 'key' in parts:
        stored['private_key'] = keygen()
        stored['public_key'] = pubkey(stored['private_key'])
    stored['rotated_at'] = datetime.now(timezone.utc).isoformat(timespec='seconds')
    settings_backup(con, 'rotate')
    put_settings(con, stored)
    rekeyed = []
    if 'client_keys' in parts:
        # Only routers with a subscription: they fetch the new keys by themselves.
        for (name,) in con.execute("SELECT name FROM clients WHERE sub_hash<>'' ORDER BY name").fetchall():
            replace_keys(con, name)
            rekeyed.append(name)
    cfg = get_settings(con)
    apply(cfg, con, restart=True)
    settings_record(con, reason if reason in ('schedule', 'silence') else 'rotate', {**was, 'server_key': former_key[:8]},
                    {**settings_values(cfg), 'server_key': cfg['public_key'][:8]}, _config_changes(con, cfg, issued))
    con.commit()
    firewall = host_firewall_port(cfg['port'], old_port)
    return {'ok': True, 'parts': parts, 'reason': reason, 'port': cfg['port'], 'old_port': old_port,
            'firewall': firewall, 'reimport_clients': True, 'clients_rekeyed': rekeyed}


def rotate_op(con):
    data = read_json()
    parts = data.get('parts')
    if not isinstance(parts, list) or not all(p in ROTATE_PARTS for p in parts):
        raise ValueError('parts: port, obfuscation, key')
    return rotate(con, parts)


def rotate_schedule(con):
    data = read_json()
    try: days = int(data.get('days', 0))
    except (TypeError, ValueError): raise ValueError('Расписание: число дней') from None
    if days not in ROTATE_DAYS: raise ValueError('Расписание: 0, 1, 3, 7, 14 или 30 дней')
    parts = data.get('parts') or ['port', 'obfuscation']
    if not isinstance(parts, list) or not parts or not all(p in ROTATE_PARTS for p in parts):
        raise ValueError('parts: port, obfuscation, key')
    put_settings(con, {'rotate_days': days, 'rotate_parts': ','.join(p for p in ROTATE_PARTS if p in parts),
                       'rotate_since': datetime.now(timezone.utc).isoformat(timespec='seconds')})
    con.commit()
    return {'ok': True, 'days': days, 'parts': parts}


def rotation_due(cfg, now):
    try: days = int(cfg.get('rotate_days') or 0)
    except ValueError: return False
    if days <= 0: return False
    last = max(str(cfg.get('rotated_at') or ''), str(cfg.get('rotate_since') or ''))
    if not last: return True
    return (now - datetime.fromisoformat(last)).total_seconds() >= days * 86400


def mask_apply(con):
    """A masking profile: the same kind of I1 for every client (values built by the panel) and, if asked, its port."""
    data = read_json()
    profile = str(data.get('profile', ''))
    if profile not in MASK_PROFILES: raise ValueError('Неизвестный профиль маскировки')
    values = data.get('i1') or {}
    if not isinstance(values, dict) or len(values) > 4096: raise ValueError('i1: object name -> value')
    rows = {r['name'] for r in con.execute('SELECT name FROM clients')}
    if set(values) - rows: raise ValueError('One or more clients no longer exist')
    checked = {}
    for name, value in values.items():
        cps = validate_i_fields({'i_enabled': '1', 'i1': str(value)})
        checked[name] = cps['i1']
    settings_trial_free(con)
    cfg = get_settings(con)
    old_port, was, issued = cfg['port'], settings_values(cfg), _config_prints(con, cfg)
    port = int(data.get('port') or 0)
    if port:
        port = valid_port(port)
        if port != old_port and port in used_udp_ports():
            raise ValueError(f'UDP-порт {port} уже занят на сервере')
    settings_backup(con, 'mask')
    con.executemany('UPDATE clients SET i_enabled=1, i1=? WHERE name=?', [(v, k) for k, v in checked.items()])
    stored = {'mask_profile': profile, 'mask_i1': ''}
    if profile == 'custom':
        if not str(data.get('custom_i1', '')).strip(): raise ValueError('Свой профиль: укажите пакет I1')
        own = validate_i_fields({'i_enabled': '1', 'i1': str(data.get('custom_i1', ''))})['i1']
        if any(v != own for v in checked.values()): raise ValueError('Свой профиль: один пакет I1 для всех клиентов')
        stored['mask_i1'] = own
    if port: stored['port'] = port
    put_settings(con, stored)
    cfg = get_settings(con)
    if port and port != old_port:
        apply(cfg, con, restart=True)
        settings_record(con, 'mask', was, settings_values(cfg), _config_changes(con, cfg, issued))
    con.commit()
    firewall = host_firewall_port(cfg['port'], old_port) if port else ''
    return {'ok': True, 'profile': profile, 'updated': sorted(checked), 'port': cfg['port'], 'old_port': old_port,
            'firewall': firewall, 'reimport_clients': bool(checked) or port != old_port}


def packet_probe(con):
    return probe_port(get_settings(con), read_json())


def udp_control(data):
    token = data.get('token')
    if not isinstance(token,str) or not re.fullmatch('[a-f0-9]{32}',token):
        raise ValueError('Invalid probe token')
    if data['phase']=='start':
        return None
    if data['phase'] not in ('progress','stop'):
        raise ValueError('Invalid probe phase')
    try:
        entry = json.loads(trial_path('.udp').read_text())
        if entry['token']==token and 0 <= _time.monotonic()-entry['start'] <= 35:
            if data['phase']=='stop':
                atomic_write(trial_path('.udp-stop'),token)
            return entry['result']
    except (OSError,ValueError,KeyError):
        pass
    return {'status':'waiting'}


def udp_packet(packet, address, port):
    """Only decode UDP header counters, dropping fragments and unrelated ports."""
    import socket
    import struct
    proto, outgoing = address[1], address[2]==4
    if proto==0x0800 and len(packet)>=28 and packet[9]==17:
        header = (packet[0]&15)*4
        if header<20 or len(packet)<header+8 or int.from_bytes(packet[6:8],'big') & 0x1fff:
            return
        family,offset,size = socket.AF_INET,12,4
    elif proto==0x86DD and len(packet)>=48 and packet[6]==17:
        family,offset,size,header = socket.AF_INET6,8,16,40
    else:
        return
    sport,dport,length = struct.unpack_from('!HHH',packet,header)
    if (sport if outgoing else dport)!=port or length<8:
        return
    if outgoing:
        offset += size
    ip = socket.inet_ntop(family,packet[offset:offset+size])
    host = '['+ip+']' if size==16 else ip
    return f'{host}:{dport if outgoing else sport}', int(outgoing), length-8


def udp_snapshot(peers, selected, before, stats, counts, masking):
    # Match exact, unique endpoint tuples only, before masking. Never infer identity from IP alone.
    known, unknown, owners = [], [], {}
    for key,name in peers.items():
        endpoint = stats.get(key,{}).get('endpoint')
        if endpoint:
            owners.setdefault(endpoint,[]).append(name)
    latest = 0
    fresh = False
    for key,name in peers.items():
        live = stats.get(key,{})
        endpoint = live.get('endpoint','')
        match = owners.get(endpoint)==[name]
        if name==selected:
            latest = live.get('handshake',0)
            fresh = latest > before.get(key,{}).get('handshake',0)
        if name==selected or (match and endpoint in counts):
            pair = counts.get(endpoint,[0,0]) if match else [None,None]
            known.append([name,mask_endpoint(endpoint,masking),*pair])
    for endpoint,pair in sorted(counts.items(),key=lambda x:-sum(x[1])):
        if len(owners.get(endpoint,[]))!=1:
            unknown.append(['',mask_endpoint(endpoint,masking),*pair])
            if len(unknown)>=10:
                break
    known.sort(key=lambda row:row[0]!=selected)
    identity = next((diagnostic_key({'public_key':key})[:16] for key,name in peers.items() if name==selected),'')
    return dict(peer_id=identity,known=known[:12],unknown=unknown,latest=latest,fresh=fresh,masking=masking)


def live_probe(cfg, data, peers):
    with LOCK.with_name(IFACE+'-udp.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            return {'status':'busy'}
        try:
            return probe_port(cfg,data,peers)
        finally:
            for suffix in ('.udp','.udp-stop'):
                trial_path(suffix).unlink(missing_ok=True)


def probe_port(cfg, data, peers=None):
    """The original 15s summary and a live, client-scoped 30s observation."""
    import socket
    seconds = 30 if peers is not None else min(30,max(5,int(data.get('seconds',15) or 15)))
    port = cfg['port']
    masking = logging_settings()['masking']
    counts, sizes = {}, {}
    totals = [0,0]
    stopped = False
    before = live_stats() if peers is not None else {}
    start = _time.monotonic()
    tick = start
    def snapshot(status):
        return dict(status=status,port=port,elapsed=min(seconds,int(_time.monotonic()-start)),
                    **udp_snapshot(peers,data['name'],before,live_stats(),counts,masking))
    sock = socket.socket(socket.AF_PACKET,socket.SOCK_DGRAM,socket.ntohs(0x0003))
    try:
        sock.settimeout(0.4)
        while _time.monotonic()-start < seconds:
            if peers is not None and _time.monotonic()>=tick:
                tick = _time.monotonic()+1
                stop = trial_path('.udp-stop')
                if stop.exists() and stop.read_text()==data['token']:
                    stopped = True
                    break
                atomic_write(trial_path('.udp'),json.dumps(dict(start=start,token=data['token'],result=snapshot('running'))))
            try:
                packet,address = sock.recvfrom(68)
            except socket.timeout:
                continue
            row = udp_packet(packet,address,port)
            if not row:
                continue
            endpoint, direction, payload = row
            totals[direction]+=1
            if endpoint in counts or len(counts)<1024:
                counts.setdefault(endpoint,[0,0])[direction]+=1
            if not direction:
                sizes[payload] = sizes.get(payload,0)+1
    finally:
        sock.close()
    if peers is not None:
        return snapshot('stopped' if stopped else 'done')
    sources = {}
    for endpoint,(received,_) in counts.items():
        if received:
            who = mask_endpoint(endpoint,masking) or 'hidden'
            sources[who] = sources.get(who,0)+received
    return {'ok': True, 'interface': IFACE, 'port': port, 'seconds': seconds, 'incoming': totals[0], 'outgoing': totals[1],
            'sources': sorted(sources.items(), key=lambda x: -x[1])[:10],
            'sizes': sorted(sizes.items(), key=lambda x: -x[1])[:12],
            'expected_init': 148 + int(cfg['S1']), 'junk': [int(cfg['Jmin']), int(cfg['Jmax'])]}


MOVE_KEEP = ('name', 'address_mask', 'private_key', 'public_key', 'psk', 'enabled', 'created_at', 'routed_subnets', 'i_enabled',
             *I_KEYS, 'extra_lines', 'comment', 'expires_at', 'traffic_limit_bytes', 'used_bytes', 'disabled_reason',
             'telegram_id', 'owner_export', 'speed_limit_mbit', 'speed_up_mbit', 'quota_period', 'quota_month',
             'invite_hash', 'invite_expires', 'invite_export', 'group_name', 'sub_hash', 'sub_created', 'sub_last_fetch', 'sub_last_addr', 'sub_fetches', 'once_hash', 'once_expires', 'once_uses', 'sub_token', 'once_token', 'once_multi', 'schedule',
             'owner_id', 'routing', 'routing_nets', 'shared_at', 'shared_note', 'share_ok', 'sub_device', 'sub_other_at', 'sub_other_addr', 'sub_about', 'sub_bound_at', 'sub_other_about',
             'used_rx_bytes', 'used_tx_bytes', 'monitor', 'monitor_saved', 'dns_mode')


def client_export_row(con):
    """The whole client record, keys included. Not in any sudo list: only awg31mgr client-move asks."""
    name = str(read_json().get('name', ''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    if not row: raise ValueError('Клиент не найден')
    return {'row': {k: row[k] for k in MOVE_KEEP}}


def client_import_row(con):
    """A client moved from another server: same keys, owner, limits and subscription; a new address here."""
    row = read_json().get('row')
    if not isinstance(row, dict) or set(row) != set(MOVE_KEEP): raise ValueError('Неполная запись клиента')
    name = str(row['name'])
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    if con.execute('SELECT 1 FROM clients WHERE name=?', (name,)).fetchone():
        raise ValueError(f'На сервере {IFACE} уже есть клиент {name}')
    if con.execute('SELECT 1 FROM clients WHERE public_key=?', (row['public_key'],)).fetchone():
        raise ValueError(f'На сервере {IFACE} уже есть клиент с этим ключом')
    cfg = get_settings(con)
    routes = parse_routes(row['routed_subnets'], cfg, con, owner=name)
    cps = validate_i_fields({'i_enabled': str(int(row['i_enabled'])), **{k: row[k] for k in I_KEYS}})
    extra = validate_extra_lines(row['extra_lines'])
    address = next(free_client_ips(cfg, peer_rows(con)), None)
    if address is None: raise ValueError(f'На сервере {IFACE} нет свободных адресов')
    address_mask(row['address_mask'])
    values = {**row, 'ip': address, 'routed_subnets': routes, 'extra_lines': extra, **cps}
    for field in ('monitor', 'monitor_saved'):
        options = json.loads(row[field])
        if options.get('inherit'): options.update(monitor_policy(con))      # the thresholds of this server
        values[field] = json.dumps(options)
    columns = (*MOVE_KEEP, 'ip')
    con.execute(f'INSERT INTO clients ({",".join(columns)}) VALUES ({",".join("?" * len(columns))})',
                [values[c] for c in columns])
    apply(cfg, con)
    con.commit()
    return {'ok': True, 'name': name, 'ip': address, 'interface': IFACE}
