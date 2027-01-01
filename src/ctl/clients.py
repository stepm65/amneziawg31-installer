def client_dns(con):
    """1.26: which lists apply to the DNS requests of one client. awg31-dns.service reads it from here."""
    data = read_json()
    name, mode = str(data.get('name', '')), data.get('mode')
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    if mode not in ('', 'strong', 'off'): raise ValueError('Неверные настройки DNS')
    if not con.execute('UPDATE clients SET dns_mode=? WHERE name=?', (mode, name)).rowcount: raise ValueError('Клиент не найден')
    con.commit()
    return {'ok': True, 'name': name, 'mode': mode}


def reserved_ips(cfg):
    return set(cfg.get('reserved_ips', '').split())


def reserve_ips(con):
    # Under the same interface lock as allocation. Validate the entire range before writing.
    data = read_json()
    cfg = get_settings(con)
    net = parse_network(cfg['subnet'])
    try:
        start = ipaddress.IPv4Address(str(data.get('start', '')).strip())
        end = ipaddress.IPv4Address(str(data.get('end') or start).strip())
    except ValueError:
        raise ValueError('Адрес клиента должен быть IPv4') from None
    if not net.network_address < start <= end < net.broadcast_address:
        raise ValueError('Укажите диапазон адресов внутри VPN-подсети по возрастанию')
    block = {str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)}
    if cfg['server_ip'] in block:
        raise ValueError('Адрес зарезервирован сервером')
    reserved = reserved_ips(cfg)
    if data.get('action') == 'reserve':
        if block.intersection(row['ip'] for row in peer_rows(con)):
            raise ValueError('Адрес уже назначен другому клиенту')
        reserved.update(block)
    elif data.get('action') == 'release':
        reserved.difference_update(block)
    else:
        raise ValueError('Неподдерживаемая команда')
    put_settings(con, {'reserved_ips': ' '.join(sorted(reserved, key=ipaddress.IPv4Address))})
    con.commit()
    return {'start': str(start), 'end': str(end), 'action': data['action']}


def free_client_ips(cfg, rows):
    used = {row['ip'] for row in rows} | reserved_ips(cfg) | {cfg['server_ip']}
    net = parse_network(cfg['subnet'])
    return (str(host) for host in net.hosts() if str(host) not in used)


def insert_client(con, cfg, name, data, routes='', routing=('', '')):
    mask = address_mask(data.get('address_mask', 'inherit'))
    requested = str(data.get('ip', '')).strip()
    address = (validate_client_address(requested, cfg, con, '') if requested
               else next(free_client_ips(cfg, peer_rows(con)), None))
    if address is None: raise ValueError('Свободных адресов нет')
    private = keygen(); public = pubkey(private); psk = pskgen()
    cps = validate_i_fields(data)
    policy = validate_policy(data)
    con.execute('''INSERT INTO clients
        (name, ip, private_key, public_key, psk, enabled, created_at, address_mask,
         routed_subnets, i_enabled, i1, i2, i3, i4, i5, comment, expires_at, traffic_limit_bytes, telegram_id, owner_export,
         speed_limit_mbit, speed_up_mbit, quota_period, quota_month, group_name, owner_id)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
        (name,address,private,public,psk,1,datetime.now(timezone.utc).isoformat(),mask,
         routes,cps['i_enabled'], *(cps[k] for k in I_KEYS),
         policy['comment'],policy['expires_at'],policy['traffic_limit_bytes'],policy['telegram_id'],policy['owner_export'],
         policy['speed_limit_mbit'],policy['speed_up_mbit'],policy['quota_period'],
         datetime.now(timezone.utc).strftime('%Y-%m') if policy['quota_period'] else '', policy['group_name'], policy['owner_id']))
    if routing[0]:
        con.execute('UPDATE clients SET routing=?, routing_nets=? WHERE name=?', (routing[0], routing[1], name))
    return {'name':name,'private_key':private,'public_key':public,'ip':address,'psk':psk,**cps,
            'routing':routing[0],'routing_nets':routing[1],'address_mask':mask}


def clients_add(con):
    data = read_json()
    name = str(data.get('name', '')).strip()
    if not NAME_RE.fullmatch(name): raise ValueError('Имя: латиница, цифры, -, _; до 32 символов')
    cfg = get_settings(con)
    routes = parse_routes(data.get('routed_subnets', ''), cfg, con)
    peer = insert_client(con, cfg, name, data, routes, default_routing(cfg, data))
    apply(cfg, con)
    con.commit()
    return {'name':name,'ip':peer['ip'],'config':client_config(cfg, peer, peer_rows(con))}


def clients_add_batch(con):
    """Create PREFIX-01 ... PREFIX-NN with the same limits: one transaction, one peer sync."""
    data = read_json()
    prefix = str(data.get('prefix', '')).strip()
    try: count = int(data.get('count', 0)); start = int(data.get('start', 1))
    except (TypeError, ValueError): raise ValueError('Количество и начальный номер должны быть числами') from None
    if not 1 <= count <= 50: raise ValueError('За один раз можно создать от 1 до 50 клиентов')
    if not 0 <= start <= 9999: raise ValueError('Начальный номер: от 0 до 9999')
    width = max(2, len(str(start + count - 1)))
    names = [f'{prefix}-{number:0{width}d}' for number in range(start, start + count)]
    if any(not NAME_RE.fullmatch(name) for name in names):
        raise ValueError('Префикс: латиница, цифры, -, _; имя с номером не длиннее 32 символов')
    existing = {row[0] for row in con.execute('SELECT name FROM clients')}
    clash = sorted(set(names) & existing)
    if clash: raise ValueError('Уже существует: ' + ', '.join(clash[:5]))
    cfg = get_settings(con)
    shared = {k: v for k, v in data.items() if k in ('comment','expires_at','traffic_limit_bytes','speed_limit_mbit','speed_up_mbit',
                                                     'quota_period','i_enabled','i1','i2','i3','i4','i5')}
    routing = default_routing(cfg, data)               # the server's template, computed once for all of them
    peers = [insert_client(con, cfg, name, shared, routing=routing) for name in names]
    apply(cfg, con)
    rows = peer_rows(con)
    created = []
    for peer in peers:
        text = client_config(cfg, peer, rows)
        con.execute('UPDATE clients SET exported_hash=? WHERE name=?', (config_fingerprint(text), peer['name']))
        created.append({'name': peer['name'], 'ip': peer['ip'], 'config': text})
    con.commit()
    return {'ok': True, 'clients': created}


def config_fingerprint(text):
    return hashlib.sha256(text.encode()).hexdigest()


def clients_action(con, which):
    request = read_json()
    name = str(request.get('name',''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT * FROM clients WHERE name=?',(name,)).fetchone()
    if not row: raise ValueError('Клиент не найден')
    cfg = get_settings(con)
    if which == 'download':
        # Disabled peers remain editable/exportable to the authenticated admin.
        peers = peer_rows(con)
        exported = client_config(cfg,dict(row),peers)
        if request.get('mark') is True:
            # The admin took the file, QR or link: remember what was handed out,
            # so the panel can tell when the client needs a fresh configuration.
            con.execute('UPDATE clients SET exported_hash=? WHERE name=?',(config_fingerprint(exported),name))
            con.commit()
        return {'name':name,'ip':row['ip'],'config':exported,
                'link_config':client_config(cfg,dict(row),peers,extra=False),
                **({'free_ips': list(free_client_ips(cfg, peers))[:4],
                    'reserved_ips': sorted(reserved_ips(cfg), key=ipaddress.IPv4Address),
                    'network_revision': network_revision(row),
                    'monitor': json.loads(row['monitor']), 'monitor_saved': json.loads(row['monitor_saved']),
                    'monitor_policy': monitor_policy(con), 'monitor_revision':monitor_revision(dict(row)),
                    'address_mask': row['address_mask'], 'client_subnet': cfg['client_subnet']} if request.get('edit_network') else {}),
                'extra_lines':row['extra_lines'],
                'routed_subnets':row['routed_subnets'],
                'server_ip':cfg['server_ip'], 'subnet':cfg['subnet'],
                'client_public_key':row['public_key'],
                'i_enabled':bool(row['i_enabled']),
                'comment':row['comment'], 'expires_at':row['expires_at'],
                'traffic_limit_bytes':row['traffic_limit_bytes'], 'used_bytes':row['used_bytes'],
                'disabled_reason':row['disabled_reason'], 'telegram_id':row['telegram_id'],
                'owner_export':bool(row['owner_export']),
                'invite_expires':row['invite_expires'] if row['invite_hash'] and row['invite_expires']
                                 and datetime.fromisoformat(row['invite_expires']) > datetime.now(timezone.utc) else '',
                'invite_export':bool(row['invite_export']),
                'once':({'expires':row['once_expires'],'uses':row['once_uses'],'multi':bool(row['once_multi']),
                         'showable':bool(row['once_token'])} if row['once_hash'] and row['once_expires']
                        and datetime.fromisoformat(row['once_expires']) > datetime.now(timezone.utc) else {}),
                'subscription':{'active':bool(row['sub_hash']),'created':row['sub_created'],'last_fetch':row['sub_last_fetch'],
                                'last_addr':row['sub_last_addr'],'fetches':row['sub_fetches'],'bound':bool(row['sub_device']),
                                'other_at':row['sub_other_at'],'other_addr':row['sub_other_addr'],'device':row['sub_device'][:8],'bound_at':row['sub_bound_at'],
                                'about':sub_known(row['sub_about']),'other_about':sub_known(row['sub_other_about']),'showable':bool(row['sub_token'])},
                'shared':{'at':row['shared_at'],'note':shared_note(row['shared_note']),'trusted':bool(row['share_ok'])},
                'speed_limit_mbit':row['speed_limit_mbit'], 'speed_up_mbit':row['speed_up_mbit'], 'quota_period':row['quota_period'],
                'group_name':row['group_name'], 'owner_id':row['owner_id'], 'schedule':row['schedule'],
                'routing':row['routing'], 'routing_info':routing_info(dict(row)) if row['routing'] else {},
                'server_mode':cfg['mode'], 'share_guard':share_mode(cfg),
                'routing_templates':template_list(cfg), 'routing_services':routing_services(cfg),
                **{key:row[key] for key in I_KEYS}}
    if which == 'enable':
        if row['expires_at'] and datetime.fromisoformat(row['expires_at']) <= datetime.now(timezone.utc):
            raise ValueError('Срок действия клиента истёк')
        if row['traffic_limit_bytes'] and row['used_bytes'] >= row['traffic_limit_bytes']:
            raise ValueError('Достигнут лимит трафика; увеличьте лимит')
        blocked = (request.get('owners_blocked') or {}).get(row['owner_id'] or '')
        if blocked:
            raise ValueError('У владельца исчерпан общий лимит трафика' if blocked == 'quota' else 'У владельца истёк общий срок действия')
        # A disabled peer can reserve a route while another peer is using it;
        # re-validate before enabling to prevent AllowedIPs collisions.
        parse_routes(row['routed_subnets'], cfg, con, owner=name)
    if which == 'delete':
        clear_links(con,row)
        moved_to = str(request.get('moved') or '')
        if re.fullmatch(r'awg[0-9]{1,2}',moved_to):          # only awg31mgr client-move says it
            for pid,pair in nx_pairs_of(con,name):
                con.execute('UPDATE nx_pairs SET body=? WHERE id=?',
                            (json.dumps(dict(pair,moved=dict(pair.get('moved') or {},**{name:moved_to}))),pid))
        con.execute('DELETE FROM clients WHERE name=?',(name,))
        con.execute('DELETE FROM sessions WHERE client=?',(name,))     # a later client of the same name starts clean
        con.execute('DELETE FROM client_traffic WHERE client=?',(name,))
        con.execute('DELETE FROM diagnostics WHERE client=?',(name,))
    else: con.execute('UPDATE clients SET enabled=?, disabled_reason=? WHERE name=?',
                      (1 if which=='enable' else 0, '' if which=='enable' else 'manual', name))
    if which != 'disable':
        # Turned back on (or deleted) by hand: the check of its networks starts again.
        con.execute("UPDATE clients SET shared_at=0, shared_note='' WHERE name=? AND ?", (name, row['disabled_reason'] == 'shared'))
        con.execute('DELETE FROM endpoint_log WHERE client=?', (name,))
    apply(cfg, con); con.commit()
    return {'ok':True,'name':name}




def client_rename(con):
    data = read_json()
    name, new = data.get('name'), data.get('new_name')
    if not all(isinstance(s, str) and NAME_RE.fullmatch(s) for s in (name, new)) or name == new:
        raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT public_key FROM clients WHERE name=?', (name,)).fetchone()
    if not row or data.get('identity') != diagnostic_key(row):
        raise ValueError('Client settings changed. Reload the page before editing.')
    if con.execute('SELECT 1 FROM clients WHERE name=? COLLATE NOCASE AND name<>?', (new,name)).fetchone():
        raise ValueError('Клиент с таким именем уже существует')
    peer_backup(con, name)
    # Only a comment in the generated server file changes. Do not touch the live peers.
    former = CONF.read_text() if CONF.exists() else ''
    updated = former.replace(f'# Client: {name}\n', f'# Client: {new}\n')
    written = False
    try:
        with con:
            changed = con.execute('UPDATE clients SET name=? WHERE name=? AND public_key=?',
                                  (new, name, row['public_key']))
            if not changed.rowcount:
                raise ValueError('Client settings changed. Reload the page before editing.')
            for table in ('sessions', 'client_traffic', 'endpoint_log', 'diagnostics'):
                con.execute(f'UPDATE {table} SET client=? WHERE client=?', (new, name))
            con.execute("UPDATE monitor_work SET label=? WHERE scope='client' AND label=?", (new, name))
            for pid, pair in nx_pairs_of(con, name):
                pair.update({side: new for side in ('a', 'b') if pair[side] == name})
                con.execute('UPDATE nx_pairs SET body=? WHERE id=?', (json.dumps(pair), pid))
            nx_record(con, new, {'name': name}, {'name': new}, [], diagnostic_key(row))
            if former != updated:
                atomic_write(CONF, updated)
                written = True
    except Exception:
        if written: atomic_write(CONF, former)
        raise
    return {'ok': True, 'name': new}


def clients_delete_batch(con):
    """Delete a validated selection in one transaction and one peer sync."""
    payload = read_json()
    names = payload.get('names')
    if (not isinstance(names, list) or not 1 <= len(names) <= 256
            or any(not isinstance(name, str) or not NAME_RE.fullmatch(name) for name in names)
            or len(set(names)) != len(names)):
        raise ValueError('Invalid client selection')
    found = {row[0] for row in con.execute(
        'SELECT name FROM clients WHERE name IN (' + ','.join('?' for _ in names) + ')', names)}
    if found != set(names):
        raise ValueError('One or more clients no longer exist')
    cfg = get_settings(con)
    for old in con.execute('SELECT name,public_key FROM clients'):
        if old['name'] in names:
            clear_links(con,old)
    con.executemany('DELETE FROM clients WHERE name=?', ((name,) for name in names))
    con.executemany('DELETE FROM sessions WHERE client=?', ((name,) for name in names))
    con.executemany('DELETE FROM client_traffic WHERE client=?', ((name,) for name in names))
    con.executemany('DELETE FROM diagnostics WHERE client=?', ((name,) for name in names))
    apply(cfg, con)
    con.commit()
    return {'ok': True, 'deleted': names}


def validate_client_address(raw, cfg, con, owner):
    try:
        address = ipaddress.ip_address(str(raw).strip())
    except ValueError:
        raise ValueError('Адрес клиента должен быть IPv4') from None
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError('Адрес клиента должен быть IPv4')
    tunnel = parse_network(cfg['subnet'])
    if address not in tunnel or address in (tunnel.network_address, tunnel.broadcast_address):
        raise ValueError('Адрес должен быть свободным хостом в VPN-подсети')
    if address == ipaddress.ip_address(cfg['server_ip']):
        raise ValueError('Адрес зарезервирован сервером')
    if str(address) in reserved_ips(cfg):
        raise ValueError('Адрес в резерве. Сначала снимите резерв на вкладке IP-адреса')
    conflict = con.execute('SELECT name FROM clients WHERE ip=? AND name<>?', (str(address), owner)).fetchone()
    if conflict:
        raise ValueError('Адрес уже назначен другому клиенту')
    return str(address)


def database_copy(con, path):
    """The database as it is before a change. What this connection has written so far is committed first: SQLite waits
    for ever on a copy inside its own open transaction, which kept rotations on a schedule from ever running (1.17)."""
    con.commit()
    with sqlite3.connect(path) as target:
        con.backup(target)
    os.chmod(path, 0o600)


def peer_backup(con, label):
    """A copy of server.conf and the database before a client edit."""
    backup_dir = Path(os.environ.get('AWG31_PEER_BACKUPS', '/var/backups/awg31-panel/peers'))
    backup = backup_dir / (datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S') + '-' + IFACE + '-' + label + '-' + secrets.token_hex(3))
    backup.mkdir(parents=True, mode=0o700, exist_ok=False)
    os.chmod(backup, 0o700)
    if CONF.exists():
        shutil.copy2(CONF, backup/'server.conf')
        os.chmod(backup/'server.conf', 0o600)
    database_copy(con, backup/'state.sqlite3')


def client_extra_update(con):
    """Set (or append) the same extra [Interface] lines on a selection of clients."""
    data = read_json()
    names = read_names(data)
    mode = str(data.get('mode', 'replace'))
    if mode not in ('replace', 'append'):
        raise ValueError('mode: replace или append')
    lines = validate_extra_lines(data.get('extra_lines', ''))
    rows = {row['name']: row['extra_lines'] for row in con.execute(
        'SELECT name, extra_lines FROM clients WHERE name IN (' + ','.join('?' for _ in names) + ')', names)}
    if set(rows) != set(names):
        raise ValueError('One or more clients no longer exist')
    updates = {}
    for name in names:
        current = rows[name]
        if mode == 'append' and current and lines:
            # Lines the client already has are dropped by the validation.
            try:
                new = validate_extra_lines(current + '\n' + lines)
            except ValueError as exc:
                raise ValueError(f'{name}: {exc}') from None
        else:
            new = current if mode == 'append' and not lines else lines
        if new != current:
            updates[name] = new
    if updates:
        peer_backup(con, 'extra-' + str(len(updates)))
        con.executemany('UPDATE clients SET extra_lines=? WHERE name=?', ((v, k) for k, v in updates.items()))
        con.commit()
    return {'ok': True, 'updated': sorted(updates), 'reimport_client': bool(updates)}


def read_names(data):
    names = data.get('names')
    if (not isinstance(names, list) or not 1 <= len(names) <= 256
            or any(not isinstance(name, str) or not NAME_RE.fullmatch(name) for name in names)
            or len(set(names)) != len(names)):
        raise ValueError('Invalid client selection')
    return names


def new_keys(con, name):
    """A new key pair and PSK in the database (apply() puts them in the running interface)."""
    peer_backup(con, 'rekey-' + name)
    # The old key stops working at once: the peer is replaced in the running interface.
    replace_keys(con, name)


def replace_keys(con, name):
    """Monitoring is stored under a hash of the public key (1.16): what the client had under the old key goes
    along, in the same transaction. Measurements, incidents, connections, maintenance, site pairs, network log."""
    former = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    pairs = []
    for pid, pair in nx_pairs_of(con, name):
        try: valid = nx_identity(nx_targets(con, pair, active=False)) == pair['identity']
        except ValueError: continue
        if valid: pairs.append((pid, pair))
    private = keygen()
    con.execute('UPDATE clients SET private_key=?, public_key=?, psk=?, last_rx=0, last_tx=0 WHERE name=?',
                (private, pubkey(private), pskgen(), name))
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    old, new = diagnostic_key(former), diagnostic_key(row)
    close_monitor(con, former, 'settings')             # until the device gets the new keys it is a new outage
    con.execute('DELETE FROM monitor_manual WHERE peer=?', (old,))                # tied to the old settings anyway
    for table in ('link_series', 'link_events', 'monitor_incidents', 'monitor_planned', *former_tables(con)):
        con.execute(f'UPDATE {table} SET peer=? WHERE peer=?', (new, old))
    con.execute('UPDATE diagnostics SET identity=? WHERE identity=?', (new, old))
    con.execute('UPDATE monitor_work SET members=REPLACE(members,?,?)', (old, new))
    con.execute('UPDATE nx_log SET body=REPLACE(body,?,?) WHERE INSTR(body,?)', (old, new, old))
    for pid, pair in pairs:
        pair['identity'] = nx_identity(nx_targets(con, pair, active=False))
        con.execute('UPDATE nx_pairs SET body=? WHERE id=?', (json.dumps(pair), pid))


def client_rekey(con):
    """A new key pair and PSK for one client; address, limits, owner and history stay."""
    data = read_json()
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    if not row: raise ValueError('Клиент не найден')
    cfg = get_settings(con)
    new_keys(con, name)
    apply(cfg, con)
    con.commit()
    row = dict(con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone())
    return {'ok': True, 'name': name, 'config': client_config(cfg, row, peer_rows(con)), 'reimport_client': True}


def utc_now():
    return datetime.now(timezone.utc)


def client_batch(con):
    """The same change for a selection: enable, disable, extend the term, set the traffic limit.
    Clients the change cannot apply to are reported, not failed."""
    data = read_json()
    names = read_names(data)
    action = str(data.get('action', ''))
    if action not in ('enable', 'disable', 'extend', 'limit', 'group', 'owner'):
        raise ValueError('action: enable, disable, extend, limit, group или owner')
    blocked_owners = data.get('owners_blocked') or {}
    owner = str(data.get('owner_id', '') or '')
    owner_telegram = str(data.get('telegram_id', '') or '')
    if action == 'owner' and ((owner and not OWNER_RE.fullmatch(owner)) or (owner_telegram and not owner_telegram.isdigit())):
        raise ValueError('Неверный владелец')
    days = limit = 0
    group = valid_group(data.get('group', '')) if action == 'group' else ''
    if action == 'extend':
        try: days = int(data.get('days', 0))
        except (TypeError, ValueError): raise ValueError('Продление: целое число дней') from None
        if not 1 <= days <= 3650: raise ValueError('Продление: от 1 до 3650 дней')
    if action == 'limit':
        try: limit = int(data.get('traffic_limit_bytes', -1))
        except (TypeError, ValueError): raise ValueError('Лимит трафика должен быть числом байт') from None
        if not 0 <= limit <= 10**15: raise ValueError('Недопустимый лимит трафика')
    rows = {r['name']: dict(r) for r in con.execute(
        'SELECT * FROM clients WHERE name IN (' + ','.join('?' for _ in names) + ')', names)}
    if set(rows) != set(names):
        raise ValueError('One or more clients no longer exist')
    cfg = get_settings(con)
    now = utc_now()
    changed, enabled, disabled, skipped = [], [], [], {}

    def expired(row):
        return bool(row['expires_at']) and datetime.fromisoformat(row['expires_at']) <= now

    def over_quota(row):
        return bool(row['traffic_limit_bytes']) and int(row['used_bytes']) >= int(row['traffic_limit_bytes'])

    def try_enable(row):
        if expired(row): return 'expired'
        if over_quota(row): return 'quota'
        if blocked_owners.get(row['owner_id'] or ''): return 'owner'
        try: parse_routes(row['routed_subnets'], cfg, con, owner=row['name'])
        except ValueError: return 'routes'
        con.execute("UPDATE clients SET enabled=1, disabled_reason='' WHERE name=?", (row['name'],))
        if row['disabled_reason'] == 'shared':
            con.execute("UPDATE clients SET shared_at=0, shared_note='' WHERE name=?", (row['name'],))
            con.execute('DELETE FROM endpoint_log WHERE client=?', (row['name'],))
        row['enabled'] = 1
        return ''

    for name in names:
        row = rows[name]
        if action == 'disable':
            if not row['enabled']:
                skipped[name] = 'already'; continue
            con.execute("UPDATE clients SET enabled=0, disabled_reason='manual' WHERE name=?", (name,))
            disabled.append(name); changed.append(name)
        elif action == 'enable':
            if row['enabled']:
                skipped[name] = 'already'; continue
            reason = try_enable(row)
            if reason: skipped[name] = reason
            else: enabled.append(name); changed.append(name)
        elif action == 'extend':
            if not row['expires_at']:
                skipped[name] = 'no_expiry'; continue          # without a term the client is already unlimited
            current = datetime.fromisoformat(row['expires_at'])
            when = (max(current, now) + timedelta(days=days)).replace(hour=23, minute=59, second=59, microsecond=0)
            row['expires_at'] = when.isoformat()
            con.execute('UPDATE clients SET expires_at=? WHERE name=?', (row['expires_at'], name))
            changed.append(name)
            if not row['enabled'] and row['disabled_reason'] == 'expired' and not try_enable(row):
                enabled.append(name)
        elif action == 'owner':
            if row['owner_id'] == owner:
                skipped[name] = 'already'; continue
            # A new owner never inherits the permission to fetch the configuration from the bot.
            export = row['owner_export'] if row['telegram_id'] == owner_telegram else 0
            con.execute('UPDATE clients SET owner_id=?, telegram_id=?, owner_export=? WHERE name=?',
                        (owner, owner_telegram, int(bool(export and owner_telegram)), name))
            changed.append(name)
        elif action == 'group':
            if row['group_name'] == group:
                skipped[name] = 'already'; continue
            con.execute('UPDATE clients SET group_name=? WHERE name=?', (group, name))
            changed.append(name)
        elif action == 'limit':
            row['traffic_limit_bytes'] = limit
            con.execute('UPDATE clients SET traffic_limit_bytes=? WHERE name=?', (limit, name))
            changed.append(name)
            if not row['enabled'] and row['disabled_reason'] == 'quota' and not try_enable(row):
                enabled.append(name)
    if enabled or disabled:
        apply(cfg, con)
    con.commit()
    return {'ok': True, 'action': action, 'changed': changed, 'enabled': enabled, 'disabled': disabled, 'skipped': skipped}


INVITE_RE = re.compile(r'^[A-Za-z0-9_-]{20,64}$')


def invite_digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def client_invite(con):
    """Create or revoke a one-time Telegram invitation for a client. The code is shown once."""
    data = read_json()
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    if not con.execute('SELECT 1 FROM clients WHERE name=?', (name,)).fetchone(): raise ValueError('Клиент не найден')
    if data.get('action') == 'revoke':
        con.execute("UPDATE clients SET invite_hash='', invite_expires='', invite_export=0 WHERE name=?", (name,))
        con.commit()
        return {'ok': True, 'name': name}
    try: days = int(data.get('days', 7))
    except (TypeError, ValueError): raise ValueError('Срок приглашения: целое число дней') from None
    if not 1 <= days <= 30: raise ValueError('Срок приглашения: от 1 до 30 дней')
    export = data.get('export') in (True, 1, '1', 'true', 'on')
    code = secrets.token_urlsafe(18)                     # 24 characters, allowed in t.me/<bot>?start=
    expires = (utc_now() + timedelta(days=days)).replace(microsecond=0).isoformat()
    con.execute('UPDATE clients SET invite_hash=?, invite_expires=?, invite_export=? WHERE name=?',
                (invite_digest(code), expires, int(export), name))
    con.commit()
    return {'ok': True, 'name': name, 'code': code, 'expires_at': expires, 'export': export}


def invite_redeem(con):
    """The bot found an invitation code: the person becomes the client's owner."""
    data = read_json()
    code = str(data.get('code', ''))
    telegram = str(data.get('telegram_id', ''))
    if not INVITE_RE.fullmatch(code) or not re.fullmatch(r'[1-9][0-9]{2,14}', telegram):
        raise ValueError('Invalid invitation')
    row = con.execute('SELECT name, invite_expires, invite_export FROM clients WHERE invite_hash=?',
                      (invite_digest(code),)).fetchone()
    if not row:
        return {'found': False}
    if not row['invite_expires'] or datetime.fromisoformat(row['invite_expires']) <= utc_now():
        con.execute("UPDATE clients SET invite_hash='', invite_expires='', invite_export=0 WHERE name=?", (row['name'],))
        con.commit()
        return {'found': False, 'expired': True}
    # Single use: the code is gone before the answer leaves.
    con.execute("""UPDATE clients SET telegram_id=?, owner_export=?, invite_hash='', invite_expires='', invite_export=0
                   WHERE name=?""", (telegram, int(row['invite_export']), row['name']))
    con.commit()
    return {'found': True, 'name': row['name'], 'export': bool(row['invite_export'])}
