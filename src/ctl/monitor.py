MON_WORKERS = 64                  # pings at the same time on one server
MON_SPANS = {'1h':3600, '24h':86400, '7d':604800, '30d':2592000}


def monitor_revision(p):
    return config_fingerprint(json.dumps([p.get(k) for k in (
        'name','public_key','enabled','ip','routed_subnets','monitor','monitor_saved')]))[:32]


def monitor_selection(con, selection, limit):
    if not isinstance(selection, dict) or not 1 <= len(selection) <= limit:
        raise ValueError('Invalid monitor settings')
    for name, revision in selection.items():
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise ValueError('Invalid client name')
        row = con.execute('SELECT * FROM clients WHERE name=?', (name,)).fetchone()
        if not row or revision != monitor_revision(dict(row)):
            raise ValueError('Client settings changed. Reload the page before editing.')
        yield dict(row)


# Older clients keep explicit limits, one-check recovery and the original LAN destination.
MON_DEFAULT = dict(packets=20,interval=60,rtt=200,loss=5,jitter=30,fail=3,restore=2,repeat=1800)
MON_LEGACY = dict(packets=10,interval=60,rtt=150,loss=10,jitter=0,fail=3,restore=1,repeat=0)
MON_HEALTH = dict(queue=1,cycles=3,stale=300,show=True,telegram=False,recovery=True,queueon=True,staleon=True)


def monitor_policy(con):
    saved = con.execute('SELECT rules FROM monitor_policy WHERE id=1').fetchone()
    return {**MON_DEFAULT,'packets':10,**json.loads(saved[0])} if saved else MON_DEFAULT.copy()


def monitor_hosts(cfg):
    if 'hosts' in cfg:
        return cfg['hosts']
    if cfg.get('host'):
        return [dict(ip=cfg['host'],label='LAN',notify=bool(cfg.get('notify')))]
    return []


def monitor_rules(raw):
    if isinstance(raw,dict):
        raw = {'packets':10,'interval':60,**raw}
    limits = dict(rtt=10000,loss=100,jitter=10000,fail=30,restore=30,repeat=86400,packets=50,interval=900)
    if (not isinstance(raw,dict) or set(raw)!=set(limits) or any(
            type(v) is not int or v < (0 if k in ('repeat','jitter') else 1) or v>limits[k]
            for k,v in raw.items()) or raw['repeat'] not in (0,900,1800,3600,10800,86400)
            or raw['packets'] not in (10,20,50) or raw['interval'] not in (60,300,900)):
        raise ValueError('Invalid monitor settings')
    return raw


def monitor_label(value,limit):
    if not isinstance(value,str) or not 1<=len(value.strip())<=limit or not value.isprintable():
        raise ValueError('Invalid monitor settings')
    return value.strip()


def monitor_token(rows,policy):
    return config_fingerprint(json.dumps([policy,[(monitor_revision(p),p['group_name']) for p in rows]],
                                         sort_keys=True))[:32]


def monitor_work(con,now,history=False):
    items = []
    for row in con.execute('SELECT * FROM monitor_work WHERE finish>? ORDER BY start DESC',
                           (now-(2592000 if history else 0),)):
        item = dict(row)
        item['members'] = json.loads(row['members'])
        items.append(item)
    return items


def current_work(items,key,now):
    return next((w for w in items if w['start']<=now<w['finish'] and key in w['members']),None)


def work_change(con,data,rows,now):
    wid = data.get('id',0)
    if type(wid) is not int or not 0<=wid<2**63:
        raise ValueError('Invalid monitor settings')
    existing = monitor_work(con,now)
    old = next((w for w in existing if w['id']==wid),None)
    if wid and (not old or old['revision']!=data.get('version')):
        raise ValueError('Client settings changed. Reload the page before editing.')
    if data['action']=='end':
        if not old:
            raise ValueError('Invalid monitor settings')
        with con:
            if old['start']>now:
                con.execute('DELETE FROM monitor_work WHERE id=?',(wid,))
            else:
                con.execute('UPDATE monitor_work SET finish=?, revision=revision+1 WHERE id=?',(now,wid))
                resume_monitor(con,rows,old['members'])
        return {'ok':True}
    scope,label = data.get('scope'),data.get('label','')
    start = data.get('start') or now
    finish = data.get('finish')
    if old:
        scope,label,members = old['scope'],old['label'],old['members']
        if old['start']<=now:
            start = old['start']
    else:
        if scope not in ('server','group','client') or not isinstance(label,str) or (scope!='server' and not label):
            raise ValueError('Invalid monitor settings')
        members = [diagnostic_key(p) for p in rows if scope=='server' or
                   label==p['name' if scope=='client' else 'group_name']]
        if scope=='server':
            label = IFACE
    reason = monitor_label(data.get('reason'),140)
    if (not members or type(start) is not int or type(finish) is not int or
            not max(start,now)<finish<=start+2592000 or start>now+31536000 or
            (start<now and not (old and old['start']==start)) or
            any(w['id']!=wid and w['start']<finish and start<w['finish'] and
                set(w['members']).intersection(members) for w in existing)):
        raise ValueError('Invalid monitor settings')
    with con:
        if old:
            con.execute('UPDATE monitor_work SET start=?,finish=?,reason=?,revision=revision+1 WHERE id=?',
                        (start,finish,reason,wid))
        else:
            con.execute('INSERT INTO monitor_work(scope,label,members,start,finish,reason) VALUES(?,?,?,?,?,?)',
                        (scope,label,json.dumps(members),start,finish,reason))
        if start<=now:
            resume_monitor(con,rows,members)
    return {'ok':True}


def resume_monitor(con,rows,members):
    for p in rows:
        if diagnostic_key(p) in members:
            con.execute("UPDATE clients SET monitor_state='{}' WHERE name=?",(p['name'],))
            close_monitor(con,p,'work')


def close_monitor(con,p,why):
    con.execute("UPDATE monitor_incidents SET finish=?,closed=? WHERE peer=? AND finish IS NULL",
                (int(_time.time()),why,diagnostic_key(p)))
