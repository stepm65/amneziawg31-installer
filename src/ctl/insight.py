# ---- 1.20: what got worse, why an incident happened, incidents of many clients at once, exchange of the sites.
WORSE_DAYS = 14                      # the days "usual" is learned from
MASS_WINDOW = 120                    # seconds between the first and the last client of one mass incident


def hour_rows(con, key, target, since, until):
    """{hour: (avg, loss of the answered checks, jitter, checks, replies)}, hours since 1970."""
    result = {}
    for hour, avg, loss, jitter, checks, replies in con.execute(
            'SELECT at/3600,AVG(avg),AVG(loss),AVG(jitter),COUNT(*),COUNT(avg) FROM link_view WHERE peer=? AND target=? AND at>=? AND at<? GROUP BY 1',
            (key, target, since, until)):
        lost = max(0, (loss*checks-100*(checks-replies))/replies) if replies else None
        result[hour] = (avg, lost, jitter, checks, replies)
    return result


def middle(values):
    values = sorted(v for v in values if v is not None)
    return values[len(values)//2] if values else None


WORSE_RULES = {                      # is the hour worse than usual? now, usual
    'delay': (0, lambda now, was: now >= was*1.3 and now-was >= 15),
    'loss': (1, lambda now, was: now >= was*2 and now-was >= 1.5),
    'jitter': (2, lambda now, was: now >= was*2 and now-was >= 8)}


def worse_client(hours, now):
    """The metric that got worse most, compared with the same hours of the last two weeks; None if nothing did."""
    this = now//3600
    days = {h//24 for h in hours if h < this-24}
    if len(days) < 7:
        return 'young', None
    best = None
    for metric, (column, worse) in WORSE_RULES.items():
        usual = {}
        for clock in range(24):
            usual[clock] = middle([v[column] for h, v in hours.items() if h%24 == clock and h < this-24])
        def bad(h):
            value, was = hours[h][column], usual[h%24]
            return value is not None and was is not None and worse(value, was)
        recent = [h for h in hours if h > this-24 and hours[h][4]]
        found = [h for h in recent if bad(h)]
        if len(recent) < 6 or len(found) < 3:
            continue
        was = sum(usual[h%24] for h in found)/len(found)
        value = sum(hours[h][column] for h in found)/len(found)
        # Since when: the days in a row before today that look the same.
        since, day = min(found), 1
        while day < WORSE_DAYS:
            before = [h for h in hours if this-24*(day+1) < h <= this-24*day and hours[h][4] and bad(h)]
            if len(before) < 3:
                break
            since, day = min(before), day+1
        size = (value-was)/max(was, {'delay': 20, 'loss': 1, 'jitter': 4}[metric])
        if best is None or size > best['size']:
            best = dict(metric=metric, size=size, was=was, now=value, since=since*3600, clock=sorted({h%24 for h in found}),
                        share=len(found)/len(recent), found=found, column=column)
    return ('worse', best) if best else ('same', None)


def usual_traffic(con, name, hours, now):
    """(bytes an hour now, bytes an hour usually) for these hours of the day, or None without records."""
    if not hours:
        return None
    rows = {h: rx+tx for h, rx, tx in con.execute('SELECT hour,rx,tx FROM client_traffic WHERE client=? AND hour>=?', (name, min(hours)*3600-WORSE_DAYS*86400))}
    if not rows:
        return None
    chosen, clocks = {h*3600 for h in hours}, {h%24 for h in hours}
    before = [v for h, v in rows.items() if h < min(chosen) and h//3600%24 in clocks]
    if len(before) < 3:
        return None
    present = [rows.get(h, 0) for h in chosen]
    return sum(present)/len(present), middle(before)


def insight_worse(con, now, name=''):
    """Clients whose link is within the thresholds and still clearly worse than it usually is. With a name: this one, taken apart."""
    clients, checked, young = [], 0, 0
    for p in peer_rows(con):
        if not p['enabled'] or not json.loads(p['monitor']) or name and p['name'] != name:
            continue
        key = diagnostic_key(p)
        hours = hour_rows(con, key, p['ip'], now-(WORSE_DAYS+1)*86400, now)
        state, found = worse_client(hours, now)
        checked += state != 'young'
        young += state == 'young'
        # An open incident is told about on its own page.
        if state != 'worse' or con.execute('SELECT 1 FROM monitor_incidents WHERE peer=? AND target=? AND finish IS NULL', (key, p['ip'])).fetchone():
            continue
        inside, column = found.pop('found'), found.pop('column')
        busy = usual_traffic(con, p['name'], inside, now)
        if name:
            this = now//3600
            usual = {clock: middle([v[column] for h, v in hours.items() if h%24 == clock and h < this-24]) for clock in range(24)}
            worse = WORSE_RULES[found['metric']][1]
            def bad(h, v): return v[column] is not None and usual[h%24] is not None and worse(v[column], usual[h%24])
            kind = {'delay': 'rtt'}.get(found['metric'], found['metric'])
            case = insight_case(con, p, p['ip'], kind, min(inside)*3600, now, dict(handshake=0), now, inside, hours, bad)
            step = [[h*3600, hours[h][column] if h in hours else None, usual[h%24]] for h in range(this-167, this+1)]
            return dict(case, was=found['was'], now=found['now'], since=found['since'], clock=found['clock'], share=found['share'],
                        series=step, step=3600, spans=[[h*3600, h*3600+3600] for h in hours if h >= this-167 and hours[h][4] and h*3600 >= found['since'] and bad(h, hours[h])])
        spark = [middle([v[column] for h, v in hours.items() if start <= h < start+6]) for start in range(now//3600-167, now//3600+1, 6)]
        clients.append(dict(found, name=p['name'], group=p['group_name'], ip=p['ip'], spark=spark,
                            busy=bool(busy and busy[0] >= 3e8 and busy[0] >= 2*busy[1])))
    clients.sort(key=lambda c: -c['size'])
    return dict(clients=clients, checked=checked, young=young)


FILE_ONLY = {'dns', 'endpoint', 'endpoint_domain', 'use_domain', 'ipv6_block'}      # only in the clients' files: no restart


def settings_near(con, at, before=180, after=60):
    """A change of the server settings that restarted it about then."""
    for row in con.execute('SELECT at,source,before,after FROM settings_log WHERE at BETWEEN ? AND ? ORDER BY ABS(at-?)', (at-before, at+after, at)):
        was, now = json.loads(row['before']), json.loads(row['after'])
        if {k for k in {**was, **now} if was.get(k) != now.get(k)}-FILE_ONLY:
            return dict(at=row['at'], source=row['source'])
    return None


def window_state(con, key, target, start, end, limits):
    """How one client did in a stretch of time: ok, poor, down or None without checks."""
    checks, replies, avg, loss = con.execute('SELECT COUNT(*),COUNT(avg),AVG(avg),AVG(CASE WHEN avg IS NOT NULL THEN loss END) FROM link_view '
                                             'WHERE peer=? AND target=? AND at BETWEEN ? AND ?', (key, target, start, end)).fetchone()
    if not checks:
        return None
    return 'down' if replies*2 < checks else 'poor' if avg >= limits.get('rtt', 200) or (loss or 0) >= limits.get('loss', 5) else 'ok'


def mass_incidents(con, now, days=30):
    """Clients of this server that stopped answering together: three or more, or a whole group of at least two."""
    peers = {diagnostic_key(p): p for p in peer_rows(con)}
    active = {k: p for k, p in peers.items() if p['enabled'] and json.loads(p['monitor'])}
    rows = [dict(r) for r in con.execute("SELECT id,peer,target,start,finish,snapshot FROM monitor_incidents WHERE kind='down' AND start>=? ORDER BY start,id",
                                         (now-days*86400,)) if r['peer'] in active and r['target'] == active[r['peer']]['ip']]
    result, taken = [], set()
    for i, first in enumerate(rows):
        if first['id'] in taken:
            continue
        # A client checked every five minutes notices the same failure up to five minutes later.
        together = {}
        for row in rows[i:]:
            slack = max(MASS_WINDOW, json.loads(row['snapshot']).get('interval', 60), json.loads(first['snapshot']).get('interval', 60))
            if row['start']-first['start'] > max(MASS_WINDOW, 900):
                break
            if row['id'] not in taken and row['start']-first['start'] <= slack:
                together.setdefault(row['peer'], row)
        groups = {active[k]['group_name'] for k in together}
        group = next(iter(groups)) if len(groups) == 1 else ''
        whole = bool(group) and len(together) >= 2 and len(together) == sum(p['group_name'] == group for p in active.values())
        if len(together) < 3 and not whole:
            continue
        taken |= {r['id'] for r in together.values()}
        start, open_now = min(r['start'] for r in together.values()), any(r['finish'] is None for r in together.values())
        finish = None if open_now else max(r['finish'] for r in together.values())
        early = [active[k]['name'] for k in active if k not in together and con.execute(
            "SELECT 1 FROM monitor_incidents WHERE peer=? AND target=? AND kind='down' AND start<? AND (finish IS NULL OR finish>?)",
            (k, active[k]['ip'], start, start)).fetchone()]
        change = settings_near(con, start)
        able = len(active)-len(early)
        verdict = ('restart' if change else 'group' if whole and len(together) < able else
                   'server' if len(together) >= able or len(together)/max(1, able) >= .6 and len(groups) > 1 else 'some')
        result.append(dict(id=first['id'], start=start, finish=finish, total=len(active), early=early, group=group if whole else '', groups=len(groups), verdict=verdict, change=change,
                           spread=max(r['start'] for r in together.values())-start,
                           clients=[dict(name=active[k]['name'], group=active[k]['group_name'], start=r['start'], finish=r['finish'], id=r['id']) for k, r in together.items()],
                           rest=[p['name'] for k, p in active.items() if k not in together and p['name'] not in early]))
    return result[::-1]


def insight_limits(con, p):
    limits = json.loads(p['monitor']) or json.loads(p['monitor_saved']) or MON_DEFAULT
    return dict(MON_DEFAULT, **(dict(limits, **monitor_policy(con)) if limits.get('inherit') else limits))


def insight_case(con, p, target, kind, start, end, snapshot, now, inside, hours, worse=None, number=None):
    """What is known around a bad stretch of one link, and the likeliest reason. Facts first: the page shows them all."""
    peers = {diagnostic_key(q): q for q in peer_rows(con)}
    key, vpn, facts, limits = diagnostic_key(p), target == p['ip'], {}, insight_limits(con, p)
    clocks = {h%24 for h in inside}
    # The same hours of the days before: does it come back every day?
    days = {}
    for h, (avg, loss, jitter, checks, replies) in hours.items():
        if h < start//3600-12 and h%24 in clocks:
            bad = worse(h, hours[h]) if worse else {'down': checks and replies <= checks*.8, 'rtt': avg is not None and avg >= limits.get('rtt', 200), 'loss': loss is not None and loss >= limits.get('loss', 5),
                   'jitter': jitter is not None and bool(limits.get('jitter')) and jitter >= limits['jitter']}.get(kind, False)
            days[h//24] = days.get(h//24, False) or bool(bad)
    last = sorted(days)[-7:]
    if len(last) >= 3:
        facts['habit'] = dict(days=len(last), same=sum(days[d] for d in last), clock=[min(inside)%24, (max(inside)+1)%24])
    others = [window_state(con, k, q['ip'], start, max(end, start+600), limits) for k, q in peers.items()
              if k != key and q['enabled'] and json.loads(q['monitor'])]
    known = [v for v in others if v]
    if known:
        facts['others'] = dict(total=len(known), ok=known.count('ok'), poor=known.count('poor'), down=known.count('down'))
    traffic = usual_traffic(con, p['name'], inside, now)
    if traffic:
        facts['traffic'] = dict(now=traffic[0], usual=traffic[1])
    if logging_settings()['history']:
        moved = con.execute("SELECT at FROM link_events WHERE peer=? AND kind='address' AND at BETWEEN ? AND ? ORDER BY ABS(at-?) LIMIT 1", (key, start-900, end+900, start)).fetchone()
        facts['address'] = dict(at=moved[0] if moved else 0)
    during = [v for h, v in hours.items() if h in inside and v[4]]
    usual = [v[1] for h, v in hours.items() if h < start//3600-1]
    if during and len(usual) >= 24:
        facts['loss'] = dict(now=sum(v[1] for v in during)/len(during), usual=middle(usual))
    works = [w for w in monitor_work(con, now, True) if key in w['members'] and w['start'] < end and w['finish'] > start]
    facts['work'] = dict(count=len(works))
    change = settings_near(con, start)
    if change:
        facts['settings'] = change
    shake = snapshot.get('handshake') or 0
    if kind == 'down' and vpn:
        facts['handshake'] = dict(at=shake, alive=bool(shake and shake >= start+120))
    if not vpn:
        side = con.execute("SELECT 1 FROM monitor_incidents WHERE peer=? AND target=? AND kind='down' AND start<=? AND (finish IS NULL OR finish>=?)",
                           (key, p['ip'], start+300, start)).fetchone()
        near = [v['ip'] for v in monitor_hosts(limits) if v['ip'] != target]
        states = [window_state(con, key, ip, start, end, limits) for ip in near]
        facts['tunnel'] = dict(down=bool(side))
        if any(states):
            facts['neighbours'] = dict(total=sum(bool(v) for v in states), down=states.count('down'))
    mass = next((m for m in mass_incidents(con, now) if any(c['id'] == number for c in m['clients'])), None) if number else None
    if mass:
        facts['mass'] = dict(id=mass['id'], count=len(mass['clients']), verdict=mass['verdict'])
    habit = facts.get('habit') and facts['habit']['same']*2 >= facts['habit']['days'] and facts['habit']['same'] >= 3
    busy = traffic and traffic[0] >= 3e8 and traffic[0] >= 2*traffic[1]
    if works: verdict = 'work'
    elif change and (kind == 'down' or mass): verdict = 'settings'
    elif mass: verdict = 'mass'
    elif not vpn: verdict = ('tunnel' if facts['tunnel']['down'] else 'lan' if facts.get('neighbours') and facts['neighbours']['down'] == facts['neighbours']['total'] else 'device')
    elif kind == 'down': verdict = ('icmp' if facts['handshake']['alive'] else 'moved' if facts.get('address', {}).get('at') else 'schedule' if habit else 'offline')
    elif facts.get('others') and (facts['others']['poor']+facts['others']['down'])*2 >= facts['others']['total'] and facts['others']['total'] >= 2: verdict = 'common'
    elif busy: verdict = 'busy'
    elif habit: verdict = 'evening'
    elif kind in ('loss', 'jitter'): verdict = 'radio'
    else: verdict = 'path'
    limit = limits.get({'rtt': 'rtt', 'loss': 'loss', 'jitter': 'jitter'}.get(kind, ''), 0)
    return dict(id=number, name=p['name'], group=p['group_name'], ip=p['ip'], target=target, kind=kind, start=start, end=end, limit=snapshot.get('threshold') or limit,
                speed=p['speed_limit_mbit'], facts=facts, verdict=verdict, habit=bool(habit), busy=bool(busy))


def insight_event(con, number, now):
    row = con.execute('SELECT * FROM monitor_incidents WHERE id=?', (number,)).fetchone()
    peers = {diagnostic_key(p): p for p in peer_rows(con)}
    if not row or row['peer'] not in peers:
        raise ValueError('Client settings changed. Reload the page before editing.')
    p, target, kind = peers[row['peer']], row['target'], row['kind']
    start, end, snapshot = row['start'], row['finish'] or now, json.loads(row['snapshot'])
    hours = hour_rows(con, row['peer'], target, start-WORSE_DAYS*86400, end+1)
    case = insight_case(con, p, target, kind, start, end, snapshot, now, list(range(start//3600, end//3600+1))[-48:], hours, number=number)
    around = min(43200, max(3600, end-start))
    left, right = start-around, min(now, end+around)
    step = max(snapshot.get('interval', 60), (right-left)//240+1)
    column = {'loss': 'AVG(loss)', 'jitter': 'AVG(jitter)'}.get(kind, 'AVG(avg)')
    # A client may be checked less often than now: the graph joins neighbouring checks, whatever the step was then.
    marks = [r[0] for r in con.execute('SELECT at FROM link_view WHERE peer=? AND target=? AND at BETWEEN ? AND ? ORDER BY at', (row['peer'], target, left, right))]
    step = max(step, middle([b-a for a, b in zip(marks, marks[1:])]) or 0)
    series = [[left+i*step, value, None] for i, value in con.execute(
        f'SELECT (at-?)/?,{column} FROM link_view WHERE peer=? AND target=? AND at BETWEEN ? AND ? GROUP BY 1 ORDER BY 1', (left, step, row['peer'], target, left, right))]
    return dict(case, series=series, step=step, spans=[[start, end]], finish=row['finish'], confirmed=row['confirmed'], closed=row['closed'], snapshot=snapshot)




def in_network(address, network):
    try: return ipaddress.ip_address(address) in ipaddress.ip_network(str(network), strict=False)
    except ValueError: return False


def nx_steps(samples, usual):
    """[(at, sample, seconds it covers)]. Samples before 1.26.2 do not say it: the distance to a neighbour does."""
    known, out = (60, 300, 900), []
    for i, (at, sample) in enumerate(samples):
        step = sample.get('step')
        if step not in known:
            near = [abs(samples[k][0]-at) for k in (i-1, i+1) if 0 <= k < len(samples)]
            step = next((k for k in known if near and .8*k <= min(near) <= 1.3*k), out[-1][2] if out else usual)
        out.append((at, sample, step))
    return out


def insight_sites(con, days, now, offset):
    """How the watched pairs of networks exchanged packets: shares, stretches one way or lost, bytes by the hour."""
    start = now-days*86400
    peers, vpn = {}, parse_network(get_settings(con)['subnet'])
    for r in peer_rows(con): peers[r['name']] = diagnostic_key(r)
    pairs = []
    for row in con.execute('SELECT id,body FROM nx_pairs ORDER BY id').fetchall():
        body = json.loads(row['body'])
        if body.get('removed'):
            continue
        ends = [body['a'], body['b']]
        outages = []
        for name, scope in zip(ends, (body.get('left'), body.get('right'))):
            if name in peers:
                # 1.26.2: a device behind the client counts only when it is in the network this pair is about.
                outages += [(r[0], r[1] or now, 'client' if in_network(r[2], vpn) else 'host', name, r[2]) for r in con.execute(
                    "SELECT start,finish,target FROM monitor_incidents WHERE peer=? AND kind='down' AND (finish IS NULL OR finish>?)", (peers[name], start)) if in_network(r[2], vpn) or in_network(r[2], scope)]
        usual = max(60, body.get('opts', {}).get('interval', 300))
        samples = [(at, json.loads(raw)) for at, raw in con.execute('SELECT at,body FROM nx_samples WHERE pair=? AND at>=? ORDER BY at', (row['id'], start))]
        parts, counts, spent, hours, causes = [], {}, {}, [[0, 0, 0] for _ in range(24)], {}
        for at, sample, step in nx_steps(samples, usual):
            state = sample.get('status', 'unknown')
            if state in ('empty', 'one'):
                # Without packets nothing is proved, unless an end is known to have been away at the time.
                away = next(((what, name, target) for a, b, what, name, target in outages if a-step <= at <= b+step), None)
                if away:
                    state = 'lost' if state == 'empty' else state
                    causes[away] = causes.get(away, 0)+1
                elif state == 'one' and len(sample.get('flows') or []) == 2:
                    silent = body['b' if sample['flows'][0][0] else 'a']
                    causes['silent', silent, ''] = causes.get(('silent', silent, ''), 0)+1
            counts[state] = counts.get(state, 0)+1
            spent[state] = spent.get(state, 0)+step                  # 1.27.2: a share of the time, not of the samples
            if parts and parts[-1][2] == state and at-parts[-1][1] <= step*2.5: parts[-1][1] = at
            else: parts.append([at-step, at, state])
            flows = sample.get('flows') or []
            if len(flows) == 2:
                cell = hours[(at+offset)%86400//3600]
                cell[0] += flows[0][1]; cell[1] += flows[1][1]; cell[2] += step
        if not counts.get('both') and not counts.get('one') and counts.get('lost'):
            # There was never any exchange to lose.
            counts['empty'] = counts.get('empty', 0)+counts.pop('lost')
            spent['empty'] = spent.get('empty', 0)+spent.pop('lost')
            parts, causes = [[a, b, 'empty' if s == 'lost' else s] for a, b, s in parts], {}
        def stretch(state):
            found = [b-a for a, b, s in parts if s == state]
            return dict(count=len(found), total=sum(found), longest=max(found, default=0))
        cause = max(causes, key=causes.get) if causes else None
        pairs.append(dict(id=row['id'], label=body['label'], a=body['a'], b=body['b'], left=body['left'], right=body['right'], counts=counts, spent=spent, parts=parts[-2000:],
                          one=stretch('one'), lost=stretch('lost'), hours=[[a*8/t if t else 0, b*8/t if t else 0] for a, b, t in hours],
                          sent=[sum(c[0] for c in hours), sum(c[1] for c in hours)], cause=list(cause) if cause else None))
    return dict(pairs=pairs, start=start, end=now)


def insight(con, data):
    view, now = data.get('view'), int(_time.time())
    if view == 'worse':
        if data.get('name') and not (isinstance(data['name'], str) and NAME_RE.fullmatch(data['name'])):
            raise ValueError('Invalid monitor window')
        return insight_worse(con, now, data.get('name', ''))
    if view == 'mass':
        return dict(items=mass_incidents(con, now))
    if view == 'event' and type(data.get('id')) is int:
        return insight_event(con, data['id'], now)
    if view == 'sites' and data.get('days') in (7, 30) and type(data.get('offset', 0)) is int and abs(data.get('offset', 0)) <= 86400:
        return insight_sites(con, data['days'], now, data.get('offset', 0))
    raise ValueError('Invalid monitor window')
