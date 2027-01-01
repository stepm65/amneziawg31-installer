SETTING_KEYS = ('endpoint', 'port', 'endpoint_domain', 'dns', 'mtu', 'mode', 'uplink', *SWITCHES, 'Jc', 'Jmin', 'Jmax', *S_KEYS, *H_KEYS,
                'HeaderProtectionKey', 'ContentPaddingAddition', 'RandomTrailers', 'DisableCookies', *TIMING_KEYS)
SETTINGS_TRIAL = 180              # seconds to confirm new settings; the sampler takes them back within the next minute
SETTINGS_SOURCES = ('panel', 'profile', 'copy', 'restore')


def settings_values(cfg):
    """Every setting a person can change, as text, under the names the settings form uses."""
    return {k: str(switch(cfg, k) if k in SWITCHES else cfg.get('header_key' if k == 'HeaderProtectionKey' else k, '') or
                   (0 if k in ('Jc', 'Jmin', 'Jmax') else '')) for k in SETTING_KEYS}


def settings_token(cfg):
    return config_fingerprint(json.dumps([settings_values(cfg), cfg.get('public_key', '')]))[:32]


def settings_plan(con, request):
    """Check a change and tell what it would do. Nothing is written here."""
    old = get_settings(con)
    new = validate_settings(request, old=old)
    obf = validate_obfuscation(request, {**old,**new})
    # A changed route mode changes all exported configs; clients must reimport.
    switches = {}
    for name in SWITCHES:
        value = str(request.get(name, switch(old, name))).lower()
        if value not in ('on', 'off'):
            raise ValueError(f'{name}: expected on or off')
        switches[name] = value
    private = [ipaddress.ip_address(x) for x in dns_list(new)]
    if (old['mode'] == 'full' and switches['private_access'] == 'off'
            and any(dns.is_private and dns not in ipaddress.ip_network(old['subnet']) for dns in private)):
        raise ValueError('DNS клиентов находится в частной сети: оставьте доступ к частным сетям включённым или укажите публичный DNS')
    if switches['use_domain'] == 'on' and not new['endpoint_domain']:
        raise ValueError('Чтобы клиенты подключались по домену, укажите домен сервера')
    stored = {**new, **obf, **switches}
    stored['header_key'] = obf['header_key']
    cfg = {**old, **stored}
    # 0.41: the mode and the uplink can change; the server is stopped with its old file first,
    # so the old mode's rules (NAT on the old uplink) go away before the new file is written.
    reroute = new['mode'] != old['mode'] or new['uplink'] != old['uplink']
    peers = peer_rows(con)
    # 1.17: what only the clients' files hold (DNS, the name of the server, their address prefix) needs no restart.
    content = server_config(cfg, peers)
    restart = reroute or content != server_config(old, peers)
    was, now = settings_values(old), settings_values(cfg)
    if was == now and CONF.exists():               # saved again as it is: a file of an earlier version is renewed
        restart = CONF.read_text() != content
    before = {p['name']: config_fingerprint(client_config(old, p, peers)) for p in peers}
    stale = [p for p in peers if config_fingerprint(client_config(cfg, p, peers)) != before[p['name']]]
    return dict(old=old, cfg=cfg, stored=stored, reroute=reroute, restart=restart, peers=peers, stale=stale, was=was, now=now,
                changes=[k for k in SETTING_KEYS if was[k] != now[k]])


def settings_preview(con, request):
    plan = settings_plan(con, request)
    stats, instant, seen = live_stats(), int(_time.time()), []
    live = sum(1 for p in plan['peers'] if p['enabled'] and 0 <= instant - int((stats.get(p['public_key']) or {}).get('handshake') or 0) <= ONLINE_SECONDS)
    return {'preview': True, 'changes': [{'key': k, 'now': plan['was'][k], 'new': plan['now'][k]} for k in plan['changes']],
            'restart': plan['restart'], 'connected': live, 'total': len(plan['peers']), 'token': settings_token(plan['old']),
            'manual': [p['name'] for p in plan['stale'] if not p.get('sub_hash')], 'auto': [p['name'] for p in plan['stale'] if p.get('sub_hash')],
            'domain_warning': domain_check(plan['cfg'], seen), 'domain_seen': seen}


def settings_record(con, source, before, after, configs):
    """One line of the settings history. The server's private key is never in it."""
    if before == after: return 0
    who = os.environ.get('AWG31_ACTOR') or os.environ.get('AWG31_CALLER') or 'system'
    number = con.execute('INSERT INTO settings_log(at,actor,source,before,after,configs) VALUES(?,?,?,?,?,?)',
                         (int(_time.time()), who, source, json.dumps(before), json.dumps(after), configs)).lastrowid
    con.execute('DELETE FROM settings_log WHERE id<=?', (number-200,))
    return number


def settings_trial(con):
    row = con.execute("SELECT value FROM maintenance WHERE key='settings_trial'").fetchone()
    return json.loads(row[0]) if row else None


def settings_trial_free(con):
    trial = settings_trial(con)
    if trial and trial.get('failed'): raise ValueError('Прежние настройки не вернулись. Сначала верните их или оставьте новые')
    if trial: raise ValueError('Сначала подтвердите или отмените новые настройки сервера')


def settings_log(con, data):
    number = data.get('id', 0)
    if type(number) is not int: raise ValueError('Invalid settings record')
    rows = con.execute('SELECT * FROM settings_log WHERE id=?' if number else 'SELECT * FROM settings_log WHERE ?=0 ORDER BY id DESC LIMIT 100', (number,)).fetchall()
    if number and not rows: raise ValueError('Invalid settings record')
    items = []
    for row in rows:
        before, after = json.loads(row['before']), json.loads(row['after'])
        item = dict(id=row['id'], at=row['at'], actor=row['actor'], source=row['source'], configs=row['configs'],
                    changes=[{'key': k, 'now': before.get(k, ''), 'new': after.get(k, '')} for k in (*SETTING_KEYS, 'server_key')
                             if before.get(k, '') != after.get(k, '')])
        if number: item['before'] = {k: before[k] for k in SETTING_KEYS if k in before}
        items.append(item)
    return {'log': items, 'preview': True}


def settings_revert(con, trial, source):
    """Back to what was there before the unconfirmed change; no new trial."""
    result = settings_apply(con, trial['before'], source)
    con.execute("DELETE FROM maintenance WHERE key='settings_trial'")
    con.commit()
    return {**result, 'reverted': True}


def settings_overdue(con, now):
    """The sampler: nobody confirmed the new settings in time (the connection of the administrator may be what broke)."""
    trial = settings_trial(con)
    if not trial or trial.get('failed') or now < trial['until']: return None
    try: return {'ok': True, 'port': settings_revert(con, trial, 'timeout')['port'], 'changes': trial['changes']}
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        con.rollback()
        trial['tries'] = trial.get('tries', 0) + 1
        # 1.26.2: after the fifth try the change stays on record, and the panel asks a person until it is settled.
        if trial['tries'] >= 5: trial.update(failed=now, error=str(exc)[:200])
        con.execute("UPDATE maintenance SET value=? WHERE key='settings_trial'", (json.dumps(trial),))
        con.commit()
        return {'ok': False, 'error': str(exc)[:200]} if trial['tries'] >= 5 else None


def settings_update(con):
    request = read_json()
    action = request.get('action', 'apply')
    if action == 'preview': return settings_preview(con, request)
    if action == 'log': return settings_log(con, request)
    if action in ('confirm', 'revert'):
        trial = settings_trial(con)
        if not trial: raise ValueError('Новые настройки уже подтверждены или отменены')
        # 1.26.2: the answer is about one change. A page left open since an earlier one must not settle this one.
        if request.get('id') != trial['id']: raise ValueError('Это подтверждение относится к другому изменению. Откройте настройки сервера ещё раз')
        if action == 'confirm' and not trial.get('failed') and _time.time() > trial['until']:
            raise ValueError('Время на подтверждение вышло: прежние настройки возвращаются')
        if action == 'revert': return settings_revert(con, trial, 'revert')
        row = con.execute('SELECT configs FROM settings_log WHERE id=?', (trial['id'],)).fetchone()
        con.execute("DELETE FROM maintenance WHERE key='settings_trial'")
        con.commit()
        return {'ok': True, 'confirmed': True, 'preview': True, 'configs_changed': row[0] if row else 0}
    if action != 'apply': raise ValueError('Invalid settings record')
    settings_trial_free(con)
    if request.get('token') and request['token'] != settings_token(get_settings(con)):
        raise ValueError('Настройки сервера изменились. Проверьте изменения ещё раз')
    source = request.get('source') or os.environ.get('AWG31_SETTINGS_SOURCE', '')
    return settings_apply(con, request, source if source in SETTINGS_SOURCES else 'panel', request.get('trial') is True)


def settings_apply(con, request, source, trial=False):
    plan = settings_plan(con, request)
    old, cfg, peers = plan['old'], plan['cfg'], plan['peers']
    if not plan['changes'] and not plan['restart']:
        return {'ok': True, 'reimport_clients': False, 'configs_changed': 0, 'restarted': False, 'rerouted': False,
                'port': cfg['port'], 'old_port': old['port'], 'domain_warning': '', 'domain_seen': []}
    # Save durable recovery copies before replacing any live config.
    backup = SETTINGS_BACKUPS / (
        datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')+'-'+IFACE+'-'+secrets.token_hex(3))
    backup.mkdir(parents=True,mode=0o700,exist_ok=False)
    os.chmod(backup,0o700)
    if CONF.exists():
        shutil.copy2(CONF,backup/'server.conf')
        os.chmod(backup/'server.conf',0o600)
    database_copy(con, backup/'state.sqlite3')
    stale = {p['name'] for p in plan['stale']}
    nx_record(con,'',{k:old.get(k) for k in NX_SERVER},{k:cfg.get(k) for k in NX_SERVER},
              [dict(name=p['name'],reasons=['server']) for p in peers
               if any(old.get(k)!=cfg.get(k) for k in NX_SERVER) and p['name'] in stale])
    put_settings(con, plan['stored'])
    if plan['restart']:
        apply(cfg, con, restart=True, reroute=plan['reroute'])
    number = settings_record(con, source, plan['was'], plan['now'], len(stale))
    until = 0
    if trial and plan['changes']:
        until = int(_time.time()) + SETTINGS_TRIAL
        con.execute("INSERT OR REPLACE INTO maintenance(key,value) VALUES('settings_trial',?)",
                    (json.dumps(dict(until=until, id=number, before=plan['was'], changes=plan['changes'])),))
    con.commit()
    seen = []
    return {'ok':True,'reimport_clients':bool(stale),'configs_changed':len(stale),'backup':str(backup), 'restarted': plan['restart'],
            'port': cfg['port'], 'old_port': old['port'], 'trial_until': until, 'trial_id': number if until else 0,
            'domain_warning':domain_check(get_settings(con), seen), 'domain_seen':seen, 'rerouted':plan['reroute']}
