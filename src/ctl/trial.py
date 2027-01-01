def trial_finish(token, status, candidate=None):
    with trial_path('.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = trial_read()
        if state.get('id') != token or state['status'] not in (*TRIAL_ACTIVE, 'restore_failed'):
            return {}
        original = state['original']
        # Never change a replacement interface or overwrite an administrator's new MTU.
        if (state['status'] != 'starting' and trial_index() == state['index']
                and interface_mtu() == 1420):
            try:
                trial_change(original)
            except (OSError, subprocess.SubprocessError):
                pass
        restored = trial_index() == state['index'] and interface_mtu() == original
        state.update(restored=restored, status=status if restored else 'restore_failed',
                     candidate=candidate if restored else None, ts=_time.time())
        trial_write(state)
    if state['status'] == 'complete':
        peer = dict(public_key=state['key'], ip=state['ip'], target=state['ip'])
        result = dict(state, mode='trial', live=state['original'])
        record_mtu(state['name'], peer, result)
        if result.get('history_error'):
            with trial_path('.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if trial_read().get('id') == token:
                    state['history_error'] = True
                    trial_write(state)
    return trial_view(state)


def trial_unit(token, timer):
    job = 'mtu-timeout' if timer else 'mtu-worker'
    options = (['--on-active=120s', '--timer-property=AccuracySec=1s',
                '--property=Restart=on-failure', '--property=RestartSec=5s']
               if timer else ['--property=RuntimeMaxSec=110s'])
    subprocess.run(['systemd-run', '--quiet', '--collect', '--unit=awg31-' + job + '-' + token,
                    '--setenv=AWG31_INTERFACE=' + IFACE, '--setenv=AWG31_LOCK=' + str(LOCK),
                    '--setenv=AWG31_DB=' + str(DB),
                    *options, '/usr/bin/python3', '/usr/local/sbin/awg31ctl', job, token],
                   check=True, capture_output=True, timeout=5)


def trial_start(data, peer, configured):
    if (set(data) != {'name', 'trial', 'confirmed', 'original', 'peer_id', 'ip'}
            or data['confirmed'] is not True or data['original'] != configured or configured >= 1420
            or data['ip'] != peer['ip'] or not peer['enabled']
            or data['peer_id'] != hashlib.sha256(peer['public_key'].encode()).hexdigest()[:16]):
        raise ValueError('Invalid MTU request')
    if not live_stats().get(peer['public_key'], {}).get('endpoint') or not mtu_route_active(peer):
        return {'status': 'offline'}
    with trial_path('.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if trial_read().get('status') in TRIAL_ACTIVE:
            return {'status': 'busy'}
        index = trial_index()
        if not index or interface_mtu() != configured:
            return {'status': 'offline'}
        token = secrets.token_hex(16)
        state = dict(id=token, status='starting', name=data['name'], key=peer['public_key'],
                     ip=peer['ip'], original=configured, index=index, deadline=_time.monotonic()+120,
                     ts=_time.time(), samples=[], latency=[], sent=0)
        # No worker can raise the MTU until the independent rollback timer is armed.
        try:
            trial_unit(token, True)
            trial_write(state)
            trial_unit(token, False)
        except (OSError, subprocess.SubprocessError):
            state.update(status='error', restored=interface_mtu() == configured)
            trial_write(state)
        return trial_view(state)


def trial_control(data):
    op = data['trial']
    if (op not in ('status', 'stop') or set(data) != {'trial', 'id', 'name'}
            or not isinstance(data['id'], str) or not re.fullmatch('[a-f0-9]{32}', data['id'])):
        raise ValueError('Invalid MTU request')
    state = trial_read()
    if data['id'] != state.get('id') or data['name'] != state.get('name'):
        return {}
    if op == 'stop':
        return trial_finish(data['id'], 'stopped') or trial_view(state)
    return trial_view(state)


def trial_measure(state):
    token = state['id']
    def progress():
        with trial_path('.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            current = trial_read()
            if (current.get('id') != token or current['status'] != 'running'
                    or trial_index() != state['index'] or interface_mtu() != 1420):
                raise InterruptedError
            if _time.monotonic() >= state['deadline'] - 18:
                raise TimeoutError
            trial_write(state)

    def test(size):
        state.update(size=size, sent=0)
        progress()
        received, total = 0, 0
        complete = True
        for _ in range(5):
            n, avg = mtu_ping(state['ip'], size, 2)
            received += n
            total += (avg or 0) * n
            complete &= not n or avg is not None
            state['sent'] += 2
            progress()
        state['samples'].append([size, received])
        state['latency'].append(total / received if received and complete else None)
        if received == 10:
            state['best'] = max(size, state.get('best', 0))
        progress()
        return received == 10

    low, high = state['original'], 1420
    if not test(low):
        return 'unstable', None
    if test(high):
        low = high
    else:
        while high - low > 1:
            mid = (low + high) // 2
            if test(mid):
                low = mid
            else:
                high = mid
        if test(high):
            return 'unstable', None
    if not test(low):
        return 'unstable', None
    # Keep at least ten bytes in reserve when suggesting an increase. Verify it too.
    candidate = max(state['original'], (low - 10) // 10 * 10)
    if candidate != state['original'] and not test(candidate):
        return 'unstable', None
    return 'complete', candidate


def trial_worker(token):
    status, candidate = 'error', None
    try:
        with LOCK.with_name(IFACE + '-mtu.lock').open('a') as probe:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = trial_read()
            if state.get('id') != token or state['status'] != 'starting':
                return
            peer = dict(ip=state['ip'], target=state['ip'], route=state['ip']+'/32', public_key=state['key'])
            if not mtu_route_active(peer):
                return
            with trial_path('.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                current = trial_read()
                if (current.get('id') != token or current['status'] != 'starting'
                        or _time.monotonic() >= state['deadline'] - 30
                        or trial_index() != state['index'] or interface_mtu() != state['original']):
                    return
                state.update(status='running')
                trial_write(state)
                trial_change(1420)
            status, candidate = trial_measure(state)
    except TimeoutError:
        status = 'timeout'
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        pass
    finally:
        trial_finish(token, status, candidate)


def client_mtu(peer, configured):
    # Separate lock: neither the manager nor normal controller operations wait for ping.
    live = interface_mtu()
    mode = peer['mode']
    result = dict(status='offline', live=live, configured=configured, ip=peer['ip'],
                  mode=mode, target=peer['target'], route=peer['route'],
                  peer_id=hashlib.sha256(peer['public_key'].encode()).hexdigest()[:16])
    if not peer['enabled'] or not live or live < 576:
        return result
    with LOCK.with_name(IFACE + '-mtu.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return dict(result, status='busy')
        if trial_read().get('status') in TRIAL_ACTIVE or interface_mtu() != live:
            return dict(result, status='busy')
        if not live_stats().get(peer['public_key'], {}).get('endpoint'):
            return result
        try:
            if not mtu_route_active(peer):
                return dict(result, status='route')
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            return dict(result, status='route')
        limit = min(live, 1420 if mode == 'optimize' else configured)
        result.update(mtu_search(peer['target'], limit, mode))
        return result


def client_check(con):
    data = read_json()
    name = str(data.get('name', ''))
    state = get_status(con, with_clients=True)
    peer = next((p for p in state['clients'] if p['name'] == name), None)
    if peer is None:
        raise ValueError('Клиент не найден')
    # One local routing-table read, regardless of the number of peer subnets.
    routes = None
    if peer['routed_subnets']:
        try:
            table = json.loads(run('ip', '-j', '-4', 'route', 'show', 'dev', IFACE))
            routes = [str(ipaddress.IPv4Network(r['dst'], strict=False)) for r in table
                      if r.get('dst') and r['dst'] != 'default']
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            pass
    state['interface_routes'] = routes
    diagnostic_data(con, state, peer, data)
    state['live_mtu'] = interface_mtu() if state['running'] else None
    trial = trial_read()
    if trial.get('name') == name and trial_matches(trial, peer) and (
            trial['status'] in TRIAL_ACTIVE or 0 <= _time.time() - trial['ts'] < 600):
        state['mtu_trial'] = trial_view(trial)
        if trial['status'] == 'restore_failed' and state['live_mtu'] == trial['original']:
            state['mtu_trial'].update(status='stopped', restored=True)
    state['live_mss'] = mss_status() if state['running'] else 'unknown'
    return state
