def client_allowed_ips(cfg, p, peers=()):
    """What this client sends into the tunnel.

    Full tunnel: everything. Split tunnel: the VPN subnet plus the LANs that
    other enabled clients announce (site-to-site); never the client's own LANs.
    A client with its own routing (0.30) gets its own list on a full-tunnel server.
    """
    own = routing_allowed(cfg, p, peers)
    if own is not None:
        return own
    if cfg['mode'] == 'full':
        # ::/0 sends the client's IPv6 into the tunnel, where the IPv4-only
        # server drops it: no IPv6 traffic bypasses the VPN.
        return '0.0.0.0/0, ::/0' if switch(cfg, 'ipv6_block') == 'on' else '0.0.0.0/0'
    networks = [cfg['subnet']]
    for other in peers:
        if not other.get('enabled') or other.get('name') == p.get('name'):
            continue
        for net in string_routes(other.get('routed_subnets', '')):
            if str(net) not in networks:
                networks.append(str(net))
    return ', '.join(networks)


def address_mask(value):
    if value not in ('inherit', 'host', 'subnet'):
        raise ValueError('Invalid client address mask')
    return value


def client_prefix(cfg, p):
    """Only the client interface inherits the prefix. Peer ownership stays /32."""
    mode = address_mask(p.get('address_mask', 'inherit'))
    if mode == 'subnet' or (mode == 'inherit' and switch(cfg, 'client_subnet') == 'on'):
        return ipaddress.IPv4Network(cfg['subnet']).prefixlen
    return 32


def client_config(cfg, p, peers=(), extra=True):
    """The client's .conf. extra=False leaves out the admin's awg-quick lines:
    the AmneziaVPN link and apps cannot run PostUp commands."""
    allowed = client_allowed_ips(cfg, p, peers)
    return '\n'.join([
        '[Interface]', f'PrivateKey = {p["private_key"]}',
        f'Address = {p["ip"]}/{client_prefix(cfg, p)}', f'DNS = {cfg["dns"]}',
        f'MTU = {cfg["mtu"]}', *awg_lines(cfg, True), *i_lines(p),
        # A blank line sets the admin's lines apart from the panel's ones.
        *(['', *extra_lines(p)] if extra and extra_lines(p) else ()),
        '', '[Peer]', f'PublicKey = {cfg["public_key"]}',
        f'PresharedKey = {p["psk"]}',
        f'Endpoint = {client_host(cfg)}:{cfg["port"]}',
        f'AllowedIPs = {allowed}', 'PersistentKeepalive = 25', ''
    ])


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.awg31-', mode='w', delete=False) as tf:
        tf.write(content)
        os.fchmod(tf.fileno(), 0o600)
        tf.flush(); os.fsync(tf.fileno()); tmp = tf.name
    os.replace(tmp, path)


def apply(cfg, con, initial=False, restart=False, reroute=False):
    new_content = server_config(cfg, peer_rows(con))
    former = CONF.read_text() if CONF.exists() else None
    previous_routes = committed_routed() if not initial else set()
    desired_routes = routed_from_rows(peer_rows(con))
    was_running = subprocess.run(['ip','link','show',IFACE],capture_output=True).returncode == 0
    stopped = False
    try:
        if reroute and was_running and not initial:
            # The PostDown lines of the file on disk are the old mode's: stop with it before it is replaced.
            run('systemctl', 'stop', f'awg-quick@{IFACE}'); stopped = True
        atomic_write(CONF, new_content)
        if initial:
            run('systemctl', 'enable', '--now', f'awg-quick@{IFACE}')
        elif stopped:
            subprocess.run(['systemctl', 'reset-failed', f'awg-quick@{IFACE}'], capture_output=True, check=False)
            run('systemctl', 'start', f'awg-quick@{IFACE}')
        elif restart:
            # A deliberately stopped interface should stay stopped after editing.
            running = subprocess.run(['ip','link','show',IFACE],capture_output=True).returncode == 0
            if running:
                # Several saves in a row must not trip systemd's start rate limit.
                subprocess.run(['systemctl', 'reset-failed', f'awg-quick@{IFACE}'], capture_output=True, check=False)
                run('systemctl', 'restart', f'awg-quick@{IFACE}')
        elif subprocess.run(['ip','link','show',IFACE],capture_output=True).returncode != 0:
            # Store peer changes for the next start; do not force-start a stopped server.
            pass
        else:
            # syncconf applies peer changes without resetting sessions.
            stripped = run('awg-quick', 'strip', str(CONF)) + '\n'
            with tempfile.NamedTemporaryFile(dir=CONF.parent, mode='w', delete=False) as tf:
                tf.write(stripped)
                os.fchmod(tf.fileno(), 0o600); tmp = tf.name
            try: run('awg', 'syncconf', IFACE, tmp)
            finally: os.unlink(tmp)
            reconcile_routed(previous_routes, desired_routes)
            shape_now(cfg, peer_rows(con), former)
    except Exception:
        if former is None: CONF.unlink(missing_ok=True)
        else: atomic_write(CONF, former)
        if not initial:
            try:
                if was_running and not restart:
                    reconcile_routed(desired_routes, previous_routes)
                if stopped:
                    subprocess.run(['systemctl', 'stop', f'awg-quick@{IFACE}'], capture_output=True, check=False)
                    run('systemctl', 'start', f'awg-quick@{IFACE}')
                elif restart: run('systemctl', 'restart', f'awg-quick@{IFACE}')
                else:
                    prior = run('awg-quick', 'strip', str(CONF)) + '\n'
                    with tempfile.NamedTemporaryFile(dir=CONF.parent, mode='w', delete=False) as f:
                        f.write(prior); os.fchmod(f.fileno(),0o600); oldtemp=f.name
                    try: run('awg', 'syncconf', IFACE, oldtemp)
                    finally: os.unlink(oldtemp)
            except Exception: pass
        raise


def read_json():
    # Network edits may include five packet fields and JSON-escaped [Interface] lines.
    op = sys.argv[1] if len(sys.argv) > 1 else ''
    large = ('client-routing', 'routing-refresh', 'client-network', 'client-network-preview')
    raw = sys.stdin.read(1 << 20 if op == 'import-batch' else 1 << 18 if op in large else 32768)
    if not raw.strip(): raise ValueError('Пустой JSON запрос')
    data = json.loads(raw)
    if not isinstance(data, dict): raise ValueError('Нужен JSON объект')
    return data


def init():
    if DB.exists() or CONF.exists(): raise RuntimeError('Сервер уже настроен; повторная инициализация запрещена')
    request = read_json()
    data = validate_settings(request, initial=True)
    # A domain given at installation is meant for the configurations right away.
    if data['endpoint_domain']:
        data['use_domain'] = 'on'
    data.update({'private_key': keygen(), 'header_key': keygen()})
    data['public_key'] = pubkey(data['private_key'])
    data.update({'Jc': 4, 'Jmin': 10, 'Jmax': 50, 'S1': 12, 'S2': 12, 'S3': 12, 'S4': 12, 'mss_clamp': 'on'})
    # Random per-server obfuscation is the default. The static profile below
    # (H1-H4 = 1..4, S = 12) looks like plain WireGuard and is identical on every
    # host, so it must be requested explicitly with AWG31_GENERATE_PARAMS=0.
    if str(os.environ.get('AWG31_GENERATE_PARAMS','1')) != '0':
        data.update(fresh_obfuscation())
    else:
        data.update(validate_obfuscation({}, data))
    DB.parent.mkdir(parents=True,exist_ok=True)
    con = get_conn(True)
    try:
        os.chmod(DB, 0o600)
        put_settings(con, data)
        apply(data, con, initial=True)
        con.commit()
    except Exception:
        con.rollback(); con.close(); DB.unlink(missing_ok=True)
        raise
    con.close()
    return {'ok': True, 'interface': IFACE, 'subnet': data['subnet'], 'port': data['port']}


def validate_policy(data, old=None):
    '''Client quota is lifetime received+sent bytes, 0 means unlimited.'''
    old = old or {}
    comment = str(data.get('comment', old.get('comment', ''))).strip()
    if len(comment) > 200 or any(ord(c) < 32 and c not in '\n\t' for c in comment):
        raise ValueError('Комментарий: не более 200 символов, без управляющих символов')
    expiry = str(data.get('expires_at', old.get('expires_at', ''))).strip()
    if expiry:
        try:
            if re.fullmatch(r'[0-9]{2}\.[0-9]{2}\.[0-9]{4}', expiry):
                d = datetime.strptime(expiry, '%d.%m.%Y').replace(hour=23, minute=59, second=59)
            else:
                d = datetime.fromisoformat(expiry.replace('Z', '+00:00'))
                if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', expiry):
                    d = d.replace(hour=23, minute=59, second=59)
            if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
            expiry = d.astimezone(timezone.utc).isoformat()
        except (ValueError, OverflowError):
            raise ValueError('Дата отключения: введите корректную дату в формате ДД.ММ.ГГГГ или ISO 8601') from None
    try: limit = int(data.get('traffic_limit_bytes', old.get('traffic_limit_bytes',0)))
    except (TypeError,ValueError): raise ValueError('Лимит трафика должен быть числом байт') from None
    if not 0 <= limit <= 10**15: raise ValueError('Недопустимый лимит трафика')
    # Numeric Telegram user ID of the client's owner: the bot shows that person
    # the state of this client (read only). Empty or 0 means nobody.
    telegram = str(data.get('telegram_id', old.get('telegram_id', '')) or '').strip()
    if telegram == '0': telegram = ''
    if telegram and not re.fullmatch(r'[1-9][0-9]{2,14}', telegram):
        raise ValueError('Telegram ID: только цифры (числовой ID пользователя, не @имя)')
    # May the owner fetch the configuration (a private key) from the bot? Off by
    # default, and switched off again whenever the owner changes, unless the same
    # request turns it on: a permission never passes to another person silently.
    if 'owner_export' in data:
        export = data['owner_export'] in (True, 1, '1', 'true', 'on')
    else:
        export = bool(old.get('owner_export')) and telegram == str(old.get('telegram_id') or '')
    if not telegram: export = False
    def mbit(key, default):
        try: value = int(data.get(key, default) or 0)
        except (TypeError,ValueError): raise ValueError('Ограничение скорости: целое число Мбит/с') from None
        if not 0 <= value <= 10000: raise ValueError('Ограничение скорости: от 0 до 10000 Мбит/с (0 = без ограничения)')
        return value
    speed = mbit('speed_limit_mbit', old.get('speed_limit_mbit', 0))
    # One number without the second one (the bot, an older panel) caps both directions, as before.
    upload = mbit('speed_up_mbit', speed if 'speed_limit_mbit' in data else old.get('speed_up_mbit', 0))
    period = str(data.get('quota_period', old.get('quota_period', '')) or '').strip()
    if period not in ('', 'monthly'): raise ValueError('Период лимита: пусто или monthly')
    group = valid_group(data.get('group', old.get('group_name', '')))
    owner = str(data.get('owner_id', old.get('owner_id', '')) or '')
    if owner and not OWNER_RE.fullmatch(owner): raise ValueError('Неверный владелец')
    schedule = valid_schedule(data['schedule']) if 'schedule' in data else str(old.get('schedule', '') or '')
    return {'comment':comment,'expires_at':expiry,'traffic_limit_bytes':limit,'telegram_id':telegram,
            'owner_export':int(export),'speed_limit_mbit':speed,'speed_up_mbit':upload,'quota_period':period,'group_name':group,
            'owner_id':owner,'schedule':schedule}


TIME_RE = re.compile(r'^([01][0-9]|2[0-3]):([0-5][0-9])$')


def valid_schedule(raw):
    """'' (always) or {days: [0..6, Monday first], from: 'HH:MM', to: 'HH:MM', tz: 'Area/City'} as stored JSON.
    A window that ends before it starts runs over midnight; the days are the days it starts on."""
    if raw in ('', None, {}): return ''
    if isinstance(raw, str):
        try: raw = json.loads(raw)
        except ValueError: raise ValueError('Расписание: неверный формат') from None
    if not isinstance(raw, dict): raise ValueError('Расписание: неверный формат')
    days = raw.get('days')
    if not isinstance(days, list) or not days or any(not isinstance(d, int) or isinstance(d, bool) or not 0 <= d <= 6 for d in days):
        raise ValueError('Расписание: выберите хотя бы один день')
    start, end = str(raw.get('from', '')), str(raw.get('to', ''))
    if not TIME_RE.fullmatch(start) or not TIME_RE.fullmatch(end): raise ValueError('Расписание: время в формате ЧЧ:ММ')
    if start == end: raise ValueError('Расписание: начало и конец совпадают')
    zone = str(raw.get('tz') or 'UTC')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}', zone) or time_zone(zone) is None:
        raise ValueError('Расписание: неизвестный часовой пояс')
    return json.dumps({'days': sorted(set(days)), 'from': start, 'to': end, 'tz': zone}, separators=(',', ':'))


def time_zone(name):
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:            # unknown zone, or no tz database on the system
        return timezone.utc if name == 'UTC' else None


def schedule_open(schedule, now):
    """Is the client allowed to connect at `now` (aware datetime)?"""
    if not schedule: return True
    try: rule = json.loads(schedule) if isinstance(schedule, str) else schedule
    except ValueError: return True
    zone = time_zone(rule.get('tz') or 'UTC') or timezone.utc
    local = now.astimezone(zone)
    minute = local.hour * 60 + local.minute
    start = int(rule['from'][:2]) * 60 + int(rule['from'][3:])
    end = int(rule['to'][:2]) * 60 + int(rule['to'][3:])
    days = set(rule.get('days') or [])
    if start < end:
        return local.weekday() in days and start <= minute < end
    return (local.weekday() in days and minute >= start) or ((local.weekday() - 1) % 7 in days and minute < end)


def valid_group(raw):
    group = ' '.join(str(raw or '').split())
    if len(group) > 32 or any(ord(c) < 32 or c in '<>"\'`;' for c in group):
        raise ValueError('Группа: до 32 символов, без управляющих символов и < > " \' ` ;')
    return group


WATCH_MINUTES = (0, 15, 30, 60, 120)
ACTIVE_SECONDS = 180          # a handshake this recent means the client is connected


def silence_watch(con, stats, rows, now):
    """Two or more clients connected and then all of them gone at once, for longer than the chosen time:
    the usual sign of a blocked port or protocol (or of a network problem on the way to the server)."""
    cfg = get_settings(con)
    try: minutes = int(cfg.get('watch_minutes', 30) or 0)
    except ValueError: minutes = 0
    instant = int(now.timestamp())
    active = sum(1 for r in rows if r['enabled'] and (stats.get(r['public_key']) or {}).get('handshake')
                 and instant - int(stats[r['public_key']]['handshake']) <= ACTIVE_SECONDS)
    state = cfg.get('watch_state', 'ok')
    if active:
        put_settings(con, {'watch_seen': instant, 'watch_count': active, 'watch_state': 'ok'})
        return {'event': 'back', 'active': active} if state == 'silent' else None
    if not stats:
        try: down = subprocess.run(['ip', 'link', 'show', IFACE], capture_output=True).returncode != 0
        except OSError: down = True
        if down:
            put_settings(con, {'watch_count': 0})      # a stopped server is not a blocked one
            return None
    if not minutes or state == 'silent':
        return None
    seen, count = int(cfg.get('watch_seen') or 0), int(cfg.get('watch_count') or 0)
    if count < 2 or not seen or instant - seen < minutes * 60:
        return None
    put_settings(con, {'watch_state': 'silent'})
    result = {'event': 'silent', 'count': count, 'minutes': minutes, 'since': seen}
    if cfg.get('watch_rotate') == 'on':
        try: result['rotated'] = rotate(con, ['port', 'obfuscation'], reason='silence')
        except (ValueError, RuntimeError) as exc: result['rotated'] = {'ok': False, 'error': str(exc)[:200]}
    return result


def watch_set(con):
    data = read_json()
    try: minutes = int(data.get('minutes', 30))
    except (TypeError, ValueError): raise ValueError('Сигнал: число минут') from None
    if minutes not in WATCH_MINUTES: raise ValueError('Сигнал: 0, 15, 30, 60 или 120 минут')
    rotate_on = 'on' if data.get('rotate') in (True, 'on', '1', 1) else 'off'
    put_settings(con, {'watch_minutes': minutes, 'watch_rotate': rotate_on})
    con.commit()
    return {'ok': True, 'minutes': minutes, 'rotate': rotate_on}
