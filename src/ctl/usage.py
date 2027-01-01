SHARE_MODES = ('off', 'notify', 'disable', 'rekey')
SHARE_WINDOW = 15 * 60        # how far back the networks of a client are compared
SHARE_RETURNS = 2             # A → B → A → B: back to a network seen before, twice
SHARE_QUIET = 6 * 3600        # one alert per client in this time


def share_mode(cfg):
    mode = str(cfg.get('share_guard', 'notify') or 'notify')
    return mode if mode in SHARE_MODES else 'notify'


def share_guard(con, stats, rows, instant):
    """One configuration on several devices: WireGuard follows the last packet, so two devices with one key make
    the client's address jump between their networks. One device that changes networks (Wi-Fi, then mobile) seldom
    returns to the same addresses again and again within minutes. Returns the clients found and what was done."""
    con.execute('DELETE FROM endpoint_log WHERE at<?', (instant - SHARE_WINDOW,))
    mode = share_mode(get_settings(con))
    if mode == 'off': return []
    masking = logging_settings()['masking']
    found = []
    for row in rows:
        if not row['enabled'] or row.get('share_ok'): continue
        live = stats.get(row['public_key']) or {}
        handshake = int(live.get('handshake') or 0)
        if not live.get('endpoint') or not handshake or instant - handshake > ONLINE_SECONDS: continue
        address = mask_endpoint(live['endpoint'], 'full')
        if not address: continue
        last = con.execute('SELECT address FROM endpoint_log WHERE client=? ORDER BY at DESC, rowid DESC LIMIT 1',
                           (row['name'],)).fetchone()
        if last and last['address'] == address: continue
        con.execute('INSERT INTO endpoint_log(client, at, address, shown) VALUES(?,?,?,?)',
                    (row['name'], instant, address, mask_endpoint(live['endpoint'], masking) if masking != 'none'
                     else live['endpoint'].rsplit(':', 1)[0].strip('[]')))
        seen = [dict(r) for r in con.execute('SELECT address, shown FROM endpoint_log WHERE client=? ORDER BY at, rowid',
                                             (row['name'],))]
        addresses = [r['address'] for r in seen]
        returns = sum(1 for i, a in enumerate(addresses) if a in addresses[:i])
        if returns < SHARE_RETURNS or len(set(addresses)) < 2: continue
        if int(row.get('shared_at') or 0) and instant - int(row['shared_at']) < SHARE_QUIET: continue
        shown = list(dict.fromkeys(r['shown'] for r in seen if r['shown']))
        networks = len(set(addresses))
        note = json.dumps({'networks': networks, 'shown': shown[:4], 'changes': len(addresses) - 1, 'action': mode},
                          ensure_ascii=False)
        con.execute('UPDATE clients SET shared_at=?, shared_note=? WHERE name=?', (instant, note, row['name']))
        if mode == 'disable':
            con.execute("UPDATE clients SET enabled=0, disabled_reason='shared' WHERE name=?", (row['name'],))
        elif mode == 'rekey':
            con.commit()                          # the copy made before the new keys sees the sample so far
            new_keys(con, row['name'])
        con.execute('DELETE FROM endpoint_log WHERE client=?', (row['name'],))
        found.append({'name': row['name'], 'networks': networks, 'action': mode})
    return found


def shared_note(text):
    try: note = json.loads(text) if text else {}
    except ValueError: note = {}
    return note if isinstance(note, dict) else {}


def share_set(con):
    """The server's choice ({mode}) or one client's mark ({name, action: clear | trust | check})."""
    data = read_json()
    if 'mode' in data:
        mode = str(data.get('mode'))
        if mode not in SHARE_MODES: raise ValueError('Режим: off, notify, disable или rekey')
        put_settings(con, {'share_guard': mode})
        con.commit()
        return {'ok': True, 'mode': mode}
    name = str(data.get('name', ''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
    if not row: raise ValueError('Клиент не найден')
    action = str(data.get('action', ''))
    if action not in ('clear', 'trust', 'check'): raise ValueError('action: clear, trust или check')
    con.execute("UPDATE clients SET shared_at=0, shared_note='', share_ok=? WHERE name=?",
                (1 if action == 'trust' else 0 if action == 'check' else int(row['share_ok']), name))
    con.execute('DELETE FROM endpoint_log WHERE client=?', (name,))
    con.commit()
    return {'ok': True, 'name': name, 'action': action}


def owner_enforce(con, blocked, now=None):
    '''Owner-wide limits: the devices of a blocked owner go off, and come back once the owner is free again.
    blocked maps owner_id to "quota" or "expired"; None means the manager did not say, and nothing changes.'''
    if blocked is None: return [], []
    now = datetime.now(timezone.utc) if now is None else now
    off, on = [], []
    cfg = None
    for row in peer_rows(con):
        owner = row.get('owner_id') or ''
        reason = OWNER_REASONS.get(blocked.get(owner, '')) if owner else None
        if reason and row['enabled']:
            con.execute('UPDATE clients SET enabled=0, disabled_reason=? WHERE name=?', (reason, row['name']))
            off.append(row['name'])
        elif reason and row['disabled_reason'] in OWNER_REASONS.values() and row['disabled_reason'] != reason:
            con.execute('UPDATE clients SET disabled_reason=? WHERE name=?', (reason, row['name']))
        elif not reason and not row['enabled'] and row['disabled_reason'] in OWNER_REASONS.values():
            # The owner is free again; the client's own limits still apply.
            if row['expires_at'] and datetime.fromisoformat(row['expires_at']) <= now: own = 'expired'
            elif row['traffic_limit_bytes'] and int(row['used_bytes']) >= int(row['traffic_limit_bytes']): own = 'quota'
            else:
                own = ''
                try: parse_routes(row['routed_subnets'], cfg or get_settings(con), con, owner=row['name'])
                except ValueError: own = 'manual'
            if own:
                con.execute('UPDATE clients SET disabled_reason=? WHERE name=?', (own, row['name']))
            else:
                con.execute("UPDATE clients SET enabled=1, disabled_reason='' WHERE name=?", (row['name'],))
                on.append(row['name'])
    return off, on


def group_move(con):
    '''1.26, awg31mgr after a group was renamed or deleted: its clients here take the new name, or none.'''
    data = read_json()
    old, new = valid_group(data.get('from')), valid_group(data.get('to'))
    if not old: raise ValueError('Группа не найдена')
    moved = con.execute('UPDATE clients SET group_name=? WHERE group_name=?', (new, old)).rowcount
    if new: con.execute("UPDATE monitor_work SET label=? WHERE scope='group' AND label=?", (new, old))
    con.commit()
    return {'ok': True, 'moved': moved}


def owner_sync(con):
    '''awg31mgr after an owner changed: links, the mirrored Telegram ID, removals and the shared limits.'''
    data = read_json()
    removed = [x for x in (data.get('removed') or []) if OWNER_RE.fullmatch(str(x))]
    for owner in removed:
        con.execute("UPDATE clients SET owner_id='', telegram_id='', owner_export=0 WHERE owner_id=?", (owner,))
    for owner, telegram in (data.get('telegram') or {}).items():
        telegram = str(telegram or '')
        if not OWNER_RE.fullmatch(str(owner)) or (telegram and not re.fullmatch(r'[1-9][0-9]{2,14}', telegram)):
            raise ValueError('Неверный владелец')
        # A permission to fetch the configuration never passes to another person silently.
        con.execute('UPDATE clients SET telegram_id=?, owner_export=0 WHERE owner_id=? AND telegram_id<>?', (telegram, owner, telegram))
    linked = 0
    for telegram, owner in (data.get('link') or {}).items():
        if not OWNER_RE.fullmatch(str(owner)) or not re.fullmatch(r'[1-9][0-9]{2,14}', str(telegram)):
            raise ValueError('Неверный владелец')
        linked += con.execute("UPDATE clients SET owner_id=? WHERE telegram_id=? AND owner_id=''", (owner, str(telegram))).rowcount
    off, on = owner_enforce(con, data.get('blocked'))
    if off or on: apply(get_settings(con), con)
    con.commit()
    return {'ok': True, 'disabled': off, 'enabled': on, 'linked': linked}


def sample_usage(con, now=None, owners_blocked=None):
    '''Persist deltas and enforce expiry/quota without needing an open browser.

    Receive/sent counters are kernel session counters, so a reset adds the new
    counter as the first observation of the restarted device.
    '''
    now = datetime.now(timezone.utc) if now is None else now
    instant = int(now.timestamp())
    stats = live_stats()
    rows = peer_rows(con)
    rx_delta = tx_delta = 0
    changed = []
    revived = []
    moved = {}
    month = now.strftime('%Y-%m')
    owner_usage = {}
    for row in rows:
        if row.get('quota_period') == 'monthly' and row.get('quota_month') != month:
            # A new calendar month (UTC): the counter starts again, and a client
            # that was stopped only by the quota comes back.
            first = not row.get('quota_month')
            con.execute('UPDATE clients SET quota_month=? WHERE name=?', (month, row['name']))
            if not first:
                con.execute('UPDATE clients SET used_bytes=0, used_rx_bytes=0, used_tx_bytes=0 WHERE name=?', (row['name'],))
                row['used_bytes'] = 0
                still_valid = not row.get('expires_at') or datetime.fromisoformat(row['expires_at']).timestamp() > instant
                if not row['enabled'] and row.get('disabled_reason') == 'quota' and still_valid:
                    try:
                        parse_routes(row['routed_subnets'], get_settings(con), con, owner=row['name'])
                        con.execute("UPDATE clients SET enabled=1, disabled_reason='' WHERE name=?", (row['name'],))
                        row['enabled'] = 1
                        revived.append(row['name'])
                    except ValueError: pass
        live = stats.get(row['public_key'])
        delta_r = delta_t = 0
        moved[row['name']] = (live if row['enabled'] else None, 0, 0)
        if live and row['enabled']:
            observed_r = max(0,int(live['received']))
            observed_t = max(0,int(live['sent']))
            delta_r = observed_r - int(row['last_rx']) if observed_r >= int(row['last_rx']) else observed_r
            delta_t = observed_t - int(row['last_tx']) if observed_t >= int(row['last_tx']) else observed_t
            con.execute('UPDATE clients SET last_rx=?, last_tx=?, used_bytes=used_bytes+?, used_rx_bytes=used_rx_bytes+?, '
                        'used_tx_bytes=used_tx_bytes+?, last_handshake=? WHERE name=?',
                        (observed_r,observed_t,delta_r+delta_t,delta_r,delta_t,max(int(row['last_handshake']),int(live.get('handshake') or 0)),row['name']))
        moved[row['name']] = (moved[row['name']][0], delta_r, delta_t)
        if row.get('owner_id') and delta_r + delta_t:
            owner_usage[row['owner_id']] = owner_usage.get(row['owner_id'], 0) + delta_r + delta_t
        used = int(row['used_bytes']) + delta_r + delta_t
        rx_delta += delta_r; tx_delta += delta_t
        expiry = row.get('expires_at','')
        expired = bool(expiry and datetime.fromisoformat(expiry).timestamp() <= instant)
        over_quota = bool(row.get('traffic_limit_bytes') and used >= int(row['traffic_limit_bytes']))
        if row['enabled'] and (expired or over_quota):
            con.execute('UPDATE clients SET enabled=0, disabled_reason=? WHERE name=?',
                        ('expired' if expired else 'quota',row['name']))
            changed.append(row['name'])
    owner_off, owner_on = owner_enforce(con, owners_blocked, now)
    sched_off, sched_on = schedule_enforce(con, now, owners_blocked)
    if changed or revived or owner_off or owner_on or sched_off or sched_on: apply(get_settings(con),con)
    rotated = None
    reverted = None
    if settings_trial(con):
        con.commit()                             # what was counted so far stays, whatever happens to the settings
        reverted = settings_overdue(con, instant)
    if not settings_trial(con) and rotation_due(get_settings(con), now):
        cfg = get_settings(con)
        try:
            rotated = rotate(con, [p for p in str(cfg.get('rotate_parts') or 'port,obfuscation').split(',') if p], reason='schedule')
        except (ValueError, RuntimeError) as exc:
            rotated = {'ok': False, 'error': str(exc)[:200]}
            put_settings(con, {'rotate_since': now.isoformat(timespec='seconds')})   # try again in a full period
    watch = silence_watch(con, stats, rows, now)
    shared = share_guard(con, stats, peer_rows(con), instant)    # as the limits above left them
    if any(item['action'] in ('disable', 'rekey') for item in shared): apply(get_settings(con), con)
    con.execute('INSERT INTO traffic_samples(measured_at,rx_delta,tx_delta) VALUES(?,?,?)',
                (instant,rx_delta,tx_delta))
    keep = logging_settings()
    con.execute('DELETE FROM traffic_samples WHERE measured_at<?',(instant-keep['traffic_days']*86400,))
    con.execute('DELETE FROM diagnostics WHERE at<?', (instant-DIAG_PERIOD,))
    cutoff = instant-min(30,keep['client_traffic_days'])*86400
    link_rollup(con,instant)
    breaks_rollup(con,instant)
    link_expire(con,cutoff)
    # Close retired peers after disable, rekey or network changes, even with no new probes.
    pending = {r[0] for r in con.execute('SELECT DISTINCT peer FROM monitor_incidents WHERE finish IS NULL')}
    if pending:
        for p in peer_rows(con):
            key = diagnostic_key(p)
            if p['enabled'] and p['monitor']!='{}' and p['monitor_state']!='{}':
                pending.discard(key)
        con.executemany("UPDATE monitor_incidents SET finish=?,closed='settings' WHERE peer=? AND finish IS NULL",
                        ((instant,key) for key in pending))
    con.execute('DELETE FROM monitor_incidents WHERE finish<?',(cutoff,))
    con.execute('DELETE FROM monitor_manual WHERE at<?',(cutoff,))
    con.execute('DELETE FROM monitor_work WHERE finish<?',(cutoff,))
    con.execute('DELETE FROM monitor_planned WHERE at<? OR work NOT IN (SELECT id FROM monitor_work)',(cutoff,))
    alerts = record_connections(con, rows, stats, instant, keep)
    track_sessions(con, moved, instant)
    hour = instant - instant % 3600
    for name, (_, delta_r, delta_t) in moved.items():
        if delta_r or delta_t:
            con.execute('''INSERT INTO client_traffic(client, hour, rx, tx) VALUES(?,?,?,?)
                           ON CONFLICT(client, hour) DO UPDATE SET rx=rx+excluded.rx, tx=tx+excluded.tx''',
                        (name, hour, delta_r, delta_t))
    if instant % 3600 < 120:                              # about once an hour is enough
        con.execute('DELETE FROM client_traffic WHERE hour<?', (hour - keep['client_traffic_days'] * 86400,))
    con.commit()
    vacuum_due(con, instant)
    return {'ok':True,'rx_delta':rx_delta,'tx_delta':tx_delta,'disabled':changed,'enabled':revived,'rotated':rotated,'reverted':reverted,'watch':watch,
            'owner_usage':owner_usage,'owner_disabled':owner_off,'owner_enabled':owner_on,
            'schedule_disabled':sched_off,'schedule_enabled':sched_on,'shared':shared,'monitor_alerts':alerts}


def schedule_enforce(con, now, owners_blocked=None):
    """Clients with an access schedule: off outside it, back on inside it unless something else stops them."""
    off, on = [], []
    instant = now.timestamp()
    for row in con.execute("SELECT * FROM clients WHERE schedule != ''").fetchall():
        row = dict(row)
        allowed = schedule_open(row['schedule'], now)
        if row['enabled'] and not allowed:
            con.execute("UPDATE clients SET enabled=0, disabled_reason='schedule' WHERE name=?", (row['name'],))
            off.append(row['name'])
        elif not row['enabled'] and row.get('disabled_reason') == 'schedule' and allowed:
            expired = bool(row.get('expires_at')) and datetime.fromisoformat(row['expires_at']).timestamp() <= instant
            over = bool(row.get('traffic_limit_bytes')) and int(row['used_bytes']) >= int(row['traffic_limit_bytes'])
            blocked = bool(row.get('owner_id')) and bool((owners_blocked or {}).get(row['owner_id']))
            if expired or over or blocked: continue
            con.execute("UPDATE clients SET enabled=1, disabled_reason='' WHERE name=?", (row['name'],))
            on.append(row['name'])
    return off, on


def traffic_history(con, request):
    window = str(request.get('window','24h'))
    duration = {'5m':300,'15m':900,'1h':3600,'24h':86400,'7d':604800,'30d':2592000}.get(window)
    if not duration: raise ValueError('Неверный диапазон истории')
    size = max(60, duration//180)  # at most ~180 data bins
    cutoff = int(datetime.now(timezone.utc).timestamp()) - duration
    rows = con.execute('''SELECT CAST(measured_at / ? AS INTEGER)*? AS time_bin,
       SUM(rx_delta),SUM(tx_delta) FROM traffic_samples
       WHERE measured_at>=? GROUP BY time_bin ORDER BY time_bin''',
       (size,size,cutoff)).fetchall()
    # bucket: seconds summed into each point, so the panel can show an average speed per point.
    return {'window':window, 'bucket':size, 'points':[{'ts':int(r[0]),'rx':int(r[1]),'tx':int(r[2])} for r in rows]}


def service_uptime():
    """When the VPN service of this server became active, as a Unix time; None when it is not running."""
    try:
        shown = subprocess.run(['systemctl', 'show', f'awg-quick@{IFACE}', '-p', 'ActiveState', '-p', 'ActiveEnterTimestampMonotonic'],
                               capture_output=True, text=True, timeout=5).stdout
        values = dict(line.split('=', 1) for line in shown.splitlines() if '=' in line)
        if values.get('ActiveState') != 'active': return None
        monotonic = int(values.get('ActiveEnterTimestampMonotonic') or 0) / 1e6
        boot = float(Path('/proc/uptime').read_text().split()[0])
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return None
    if monotonic <= 0 or monotonic > boot: return None
    return int(_time.time() - (boot - monotonic))


def service_stopped():
    """When the VPN service of this server went down, as a Unix time; None while it runs or if systemd does not say."""
    try:
        shown = subprocess.run(['systemctl', 'show', f'awg-quick@{IFACE}', '-p', 'ActiveState', '-p', 'InactiveEnterTimestampMonotonic'],
                               capture_output=True, text=True, timeout=5).stdout
        values = dict(line.split('=', 1) for line in shown.splitlines() if '=' in line)
        monotonic = int(values.get('InactiveEnterTimestampMonotonic') or 0) / 1e6
        boot = float(Path('/proc/uptime').read_text().split()[0])
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return None
    if values.get('ActiveState') not in ('inactive', 'failed') or not 0 < monotonic <= boot: return None
    return int(_time.time() - (boot - monotonic))


def overview_data(con):
    """0.42: what the Status card of the server page shows beyond the counters: the traffic of the last day,
    the clients that used most of it and how long the server has been up."""
    since = int(datetime.now(timezone.utc).timestamp()) - 86400
    bins = con.execute('''SELECT CAST(measured_at / 1800 AS INTEGER)*1800, SUM(rx_delta), SUM(tx_delta) FROM traffic_samples
                          WHERE measured_at>=? GROUP BY 1 ORDER BY 1''', (since,)).fetchall()
    top = con.execute('''SELECT client, SUM(rx), SUM(tx) FROM client_traffic WHERE hour>=? GROUP BY client
                         ORDER BY SUM(rx)+SUM(tx) DESC LIMIT 3''', (since - since % 3600,)).fetchall()
    started = service_uptime()
    return {'interface': IFACE, 'started': started, 'stopped': None if started else service_stopped(), 'bucket': 1800,
            'points': [{'ts': int(r[0]), 'rx': int(r[1] or 0), 'tx': int(r[2] or 0)} for r in bins],
            'top': [{'name': r[0], 'rx': int(r[1] or 0), 'tx': int(r[2] or 0)} for r in top if (r[1] or 0) + (r[2] or 0) > 0]}


def client_policy_update(con):
    data = read_json()
    name = str(data.get('name',''))
    if not NAME_RE.fullmatch(name): raise ValueError('Неверное имя клиента')
    row = con.execute('SELECT * FROM clients WHERE name=?',(name,)).fetchone()
    if not row: raise ValueError('Клиент не найден')
    policy = validate_policy(data,dict(row))
    con.execute('''UPDATE clients SET comment=?,expires_at=?,traffic_limit_bytes=?,telegram_id=?,owner_export=?,
                   speed_limit_mbit=?,speed_up_mbit=?,quota_period=?,quota_month=?,group_name=?,owner_id=?,schedule=? WHERE name=?''',
                (policy['comment'],policy['expires_at'],policy['traffic_limit_bytes'],policy['telegram_id'],
                 policy['owner_export'],policy['speed_limit_mbit'],policy['speed_up_mbit'],policy['quota_period'],
                 datetime.now(timezone.utc).strftime('%Y-%m') if policy['quota_period'] else '',policy['group_name'],
                 policy['owner_id'],policy['schedule'],name))
    if not policy['schedule'] and row['disabled_reason'] == 'schedule' and not row['enabled']:
        # The schedule is gone: a client it stopped comes back now.
        con.execute("UPDATE clients SET enabled=1, disabled_reason='' WHERE name=?", (name,))
        apply(get_settings(con), con)
    if (policy['speed_limit_mbit'], policy['speed_up_mbit']) != (int(row['speed_limit_mbit'] or 0), int(row['speed_up_mbit'] or 0)):
        apply(get_settings(con), con)        # rewrites the tc rules, sessions are not reset
    con.commit()
    return {'ok':True,'name':name,**policy}
