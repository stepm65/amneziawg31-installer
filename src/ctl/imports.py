def history_clean(con):
    """1.19: records of connections or of traffic older than some days; with "dry" only how many there are.
    The limits of the clients count from their own totals, so removed samples change only the charts."""
    data = read_json()
    tables = {'connections': (('sessions', 'last_seen'), ('link_events', 'at')), 'traffic': (('traffic_samples', 'measured_at'), ('client_traffic', 'hour'))}
    if data.get('dry'):
        return {kind: {'rows': sum(con.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0] for t, _ in found),
                       'oldest': min((v for t, c in found if (v := con.execute(f'SELECT MIN({c}) FROM {t}').fetchone()[0])), default=0)}
                for kind, found in tables.items()}
    kind, days = data.get('kind'), data.get('days')
    if kind not in tables or type(days) is not int or not 0 <= days <= 365: raise ValueError('Invalid clean-up request')
    limit, removed = int(_time.time()) - days * 86400, 0
    with con:
        for table, column in tables[kind]:
            open_only = ' AND ended<>0' if table == 'sessions' else ''          # a connection still open stays
            removed += con.execute(f'DELETE FROM {table} WHERE {column}<=?{open_only}', (limit,)).rowcount
    return {'ok': True, 'removed': removed}


def client_history_adopt(con):
    """The moved client's measurements, incidents and connection log, read from its former server's database.
    Not in any sudo list: awg31mgr client-move asks before it deletes the client there."""
    data = read_json()
    row = con.execute('SELECT * FROM clients WHERE name=?', (str(data.get('name', '')),)).fetchone()
    source = Path(str(data.get('source', ''))).resolve()
    if not row or source == DB.resolve() or not source.is_file(): raise ValueError('Клиент не найден')
    key, now = diagnostic_key(row), int(_time.time())
    old = sqlite3.connect(source.as_uri()+'?mode=ro', uri=True, timeout=15)
    try:
        former = old.execute('SELECT ip FROM clients WHERE public_key=?', (row['public_key'],)).fetchone()
        if not former: raise ValueError('Клиент не найден')
        def here(target): return row['ip'] if target == former[0] else target      # LAN addresses do not change
        with con:
            for series, target in old.execute('SELECT id,target FROM link_series WHERE peer=?', (key,)).fetchall():
                con.execute('INSERT OR IGNORE INTO link_series(peer,target) VALUES(?,?)', (key, here(target)))
                number = con.execute('SELECT id FROM link_series WHERE peer=? AND target=?', (key, here(target))).fetchone()[0]
                con.executemany(f'INSERT OR IGNORE INTO link_points VALUES({number},?,?,?,?,?,?)', old.execute(
                    'SELECT at,interval,avg,jitter,loss,packets FROM link_points WHERE series=? ORDER BY at', (series,)))
                con.executemany(f'INSERT OR IGNORE INTO link_days VALUES({number},?,?,?,?,?,?,?,?,?,?)', old.execute(
                    'SELECT day,checks,replies,avg,low,high,p95,jitter,loss,planned FROM link_days WHERE series=?', (series,)))
                if old.execute("SELECT 1 FROM sqlite_master WHERE name='link_breaks'").fetchone():      # 1.19
                    con.executemany(f'INSERT OR IGNORE INTO link_breaks VALUES({number},?,?,?)', old.execute(
                        'SELECT day,breaks,downtime FROM link_breaks WHERE series=?', (series,)))
            if 'link_samples' in former_tables(old):            # that database still waits for its new format
                for at, target, interval, avg, jitter, loss in old.execute(
                        'SELECT at,target,interval,avg,jitter,loss FROM link_samples WHERE peer=? ORDER BY at', (key,)):
                    link_save(con, key, here(target), at, interval, dict(avg=avg, jitter=jitter, loss=loss), None)
            con.executemany('INSERT INTO monitor_incidents(peer,target,kind,start,confirmed,finish,closed,snapshot) VALUES(?,?,?,?,?,?,?,?)',
                            [(key, here(t), kind, start, confirmed, finish or now, closed if finish else 'settings', snapshot)
                             for t, kind, start, confirmed, finish, closed, snapshot in old.execute(
                                 'SELECT target,kind,start,confirmed,finish,closed,snapshot FROM monitor_incidents WHERE peer=? ORDER BY id', (key,))])
            con.executemany('INSERT INTO link_events(peer,at,hs,kind,mode,address,before) VALUES(?,?,?,?,?,?,?)', old.execute(
                'SELECT peer,at,hs,kind,mode,address,before FROM link_events WHERE peer=? ORDER BY id', (key,)))
    finally:
        old.close()
    return {'ok': True}


KEY_RE = re.compile(r'^[A-Za-z0-9+/]{43}=$')
IMPORT_MAX = 500


def import_key(value):
    text = str(value or '').strip()
    if not KEY_RE.fullmatch(text): return ''
    try: raw = base64.b64decode(text, validate=True)
    except ValueError: return ''
    return text if len(raw) == 32 and any(raw) else ''


def import_batch(con):
    """Clients brought from another panel: one transaction, one peer sync. Not in any sudo list:
    awg31mgr clients-import calls it after owners are settled. Each record is checked again here."""
    data = read_json()
    items = data.get('clients')
    if not isinstance(items, list) or not 1 <= len(items) <= IMPORT_MAX:
        raise ValueError(f'Импорт: от 1 до {IMPORT_MAX} клиентов')
    keep_keys = data.get('keep_keys') is not False
    keep_addresses = data.get('keep_addresses') is not False
    cfg = get_settings(con)
    net = parse_network(cfg['subnet'])
    rows = peer_rows(con)
    names = {r['name'].lower() for r in rows}
    keys = {r['public_key'] for r in rows}
    used = {r['ip'] for r in rows} | {cfg['server_ip']}
    free = list(free_client_ips(cfg, rows))
    created, skipped = [], {}
    now = datetime.now(timezone.utc)
    for item in items:
        if not isinstance(item, dict): raise ValueError('Импорт: неверная запись')
        wanted = str(item.get('name', ''))
        if not NAME_RE.fullmatch(wanted): raise ValueError(f'Импорт: неверное имя {wanted[:40]!r}')
        name, n = wanted, 2
        while name.lower() in names:
            suffix = f'-{n}'; name = wanted[:32 - len(suffix)] + suffix; n += 1
        private = import_key(item.get('private_key')) if keep_keys else ''
        if private:
            public = pubkey(private)
            given = import_key(item.get('public_key'))
            if given and given != public:
                skipped[wanted] = 'key_mismatch'; continue
            psk = import_key(item.get('psk')) or pskgen()
        else:
            private = keygen(); public = pubkey(private); psk = pskgen()
        if public in keys:
            skipped[wanted] = 'key_exists'; continue
        address = ''
        if keep_addresses and item.get('address'):
            try:
                wanted_ip = ipaddress.ip_address(str(item['address']))
                if wanted_ip in net and str(wanted_ip) not in used and str(wanted_ip) in free: address = str(wanted_ip)
            except ValueError:
                pass
        address = address or next((h for h in free if h not in used), '')
        if not address:
            skipped[wanted] = 'no_address'; continue
        try:
            policy = validate_policy({k: item.get(k, '') for k in ('comment', 'expires_at', 'telegram_id', 'owner_id', 'quota_period', 'group')}
                                     | {'traffic_limit_bytes': item.get('traffic_limit_bytes', 0) or 0,
                                        'owner_export': False})
        except ValueError:
            skipped[wanted] = 'invalid'; continue
        enabled, reason = (1, '') if item.get('enabled', True) is not False else (0, 'manual')
        if enabled and policy['expires_at'] and datetime.fromisoformat(policy['expires_at']) <= now:
            enabled, reason = 0, 'expired'
        con.execute('''INSERT INTO clients
            (name, ip, private_key, public_key, psk, enabled, disabled_reason, created_at, routed_subnets, comment, expires_at,
             traffic_limit_bytes, telegram_id, owner_export, quota_period, quota_month, group_name, owner_id)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (name, address, private, public, psk, enabled, reason, now.isoformat(), '', policy['comment'], policy['expires_at'],
             policy['traffic_limit_bytes'], policy['telegram_id'], 0, policy['quota_period'],
             now.strftime('%Y-%m') if policy['quota_period'] else '', policy['group_name'], policy['owner_id']))
        names.add(name.lower()); keys.add(public); used.add(address)
        created.append({'name': name, 'source': wanted, 'ip': address, 'kept_key': bool(keep_keys and import_key(item.get('private_key'))),
                        'enabled': bool(enabled)})
    owner_enforce(con, data.get('owners_blocked'))
    if created: apply(cfg, con)
    con.commit()
    return {'ok': True, 'created': created, 'skipped': skipped, 'interface': IFACE}


def network_revision(peer):
    fields = ('name', 'public_key', 'ip', 'address_mask', 'routed_subnets', 'i_enabled', *I_KEYS, 'extra_lines')
    return config_fingerprint(json.dumps([peer[k] for k in fields]))


def network_impact(cfg, peers, old, new):
    """Compare the configuration fields affected by this edit, without exporting any key material."""
    before = [str(n) for n in string_routes(old['routed_subnets'])]
    after = [str(n) for n in string_routes(new['routed_subnets'])]
    reasons = []
    if old['ip'] != new['ip']: reasons.append('address')
    old_prefix, prefix = client_prefix(cfg, old), client_prefix(cfg, new)
    if old_prefix != prefix: reasons.append('mask')
    if i_lines(old) != i_lines(new): reasons.append('packets')
    if old['extra_lines'] != new['extra_lines']: reasons.append('extra')
    affected = []
    if reasons:
        affected.append({'name': new['name'], 'ip': new['ip'], 'reasons': reasons})
    if before != after and new['enabled']:
        trial = [new if p['name'] == new['name'] else p for p in peers]
        for peer in peers:
            if peer['name'] == new['name'] or (cfg['mode'] == 'full' and not peer.get('routing')):
                continue
            # Individual routing may already cover the new LAN. Compare what the generator emits.
            if client_allowed_ips(cfg, peer, peers) != client_allowed_ips(cfg, peer, trial):
                affected.append({'name': peer['name'], 'ip': peer['ip'], 'reasons': ['allowed']})
    result = {'mode': cfg['mode'], 'enabled': bool(new['enabled']), 'affected': affected,
              'old_mask': old['address_mask'], 'mask': new['address_mask'],
              'old_prefix': old_prefix, 'prefix': prefix,
              'old_ip': old['ip'], 'ip': new['ip'], 'routes_changed': before != after,
              'added': [n for n in after if n not in before], 'removed': [n for n in before if n not in after],
              'packets': any(old[k] != new[k] for k in ('i_enabled', *I_KEYS)),
              'extra': old['extra_lines'] != new['extra_lines']}
    result['review'] = config_fingerprint(json.dumps([IFACE, network_revision(old), network_revision(new), result]))
    return result


def client_network_update(con, preview=False, restore=None):
    data = read_json() if restore is None else restore
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name): raise ValueError('Invalid client name')
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    if not row: raise ValueError('Client not found')
    cfg = get_settings(con)
    if 'revision' in data and data['revision'] != network_revision(row):
        raise ValueError('Client settings changed. Reload the page before editing.')
    if preview and data.get('check_only'):
        # Inline validation uses exactly the same checks as saving, including other servers and host routes.
        check = {}
        try:
            validate_client_address(data.get('ip', ''), cfg, con, name)
        except ValueError as exc:
            check['ip_error'] = str(exc)
            owner = con.execute('SELECT name FROM clients WHERE ip=?', (str(data.get('ip', '')).strip(),)).fetchone()
            if owner: check['owner'] = owner['name']
        try:
            routes = parse_routes(data.get('routed_subnets', ''), cfg, con, owner=name)
            before, after = set(string_routes(row['routed_subnets'])), set(string_routes(routes))
            check.update(added=len(after-before), removed=len(before-after))
        except ValueError as exc:
            check['route_error'] = str(exc)
        return check
    address = validate_client_address(data.get('ip', row['ip']), cfg, con, name)
    routes = parse_routes(data.get('routed_subnets',''),cfg,con,owner=name)
    cps = validate_i_fields(data,dict(row))
    mask = address_mask(data.get('address_mask', row['address_mask']))
    address_changed = row['ip'] != address
    routes_changed = row['routed_subnets'] != routes
    cps_changed = any(row[key] != cps[key] for key in I_KEYS) or int(row['i_enabled']) != cps['i_enabled']
    extra = validate_extra_lines(data['extra_lines']) if 'extra_lines' in data else row['extra_lines']
    if preview or 'review' in data or address_changed or routes_changed or mask!=row['address_mask']:
        new = dict(row, ip=address, address_mask=mask, routed_subnets=routes, extra_lines=extra, **cps)
        impact = network_impact(cfg, peer_rows(con), dict(row), new)
        if preview:
            # An empty enabled I1 is generated once. Keep it identical on confirmation.
            if cps['i_enabled'] and not str(data.get('i1', '')).strip():
                impact['generated_i1'] = cps['i1']
            return impact
        if 'review' in data and data['review'] != impact['review']:
            raise ValueError('Network impact changed. Review the changes again.')
    if address_changed or routes_changed or cps_changed or extra != row['extra_lines'] or mask != row['address_mask']:
        peer_backup(con, name)
    if address_changed or routes_changed or mask!=row['address_mask']:
        nx_record(con,name,nx_snapshot(row),nx_snapshot(new),impact['affected'],diagnostic_key(row),
                  restore['reason'] if restore else '')
    con.execute('''UPDATE clients SET ip=?, address_mask=?, routed_subnets=?, i_enabled=?,
                   i1=?,i2=?,i3=?,i4=?,i5=?, extra_lines=? WHERE name=?''',
                (address,mask,routes,cps['i_enabled'],*(cps[key] for key in I_KEYS),extra,name))
    if address_changed or routes_changed:
        apply(cfg,con)  # sync peer AllowedIPs and reconcile routes without a forced restart
    con.commit()
    return {'ok':True,'name':name,'ip':address,'routed_subnets':routes,'reimport_client':True}
