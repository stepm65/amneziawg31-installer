def get_conn(create=False):
    if not create and not DB.exists(): raise RuntimeError('Сервер не инициализирован')
    con = sqlite3.connect(str(DB), timeout=15)
    con.row_factory = sqlite3.Row
    if create:
        con.execute('CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        con.execute('''CREATE TABLE IF NOT EXISTS clients (
            name TEXT PRIMARY KEY, ip TEXT UNIQUE NOT NULL,
            private_key TEXT NOT NULL, public_key TEXT UNIQUE NOT NULL,
            psk TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL)''')
    # In-place migration; never re-create the existing awg0 database or keys.
    columns = {r[1] for r in con.execute('PRAGMA table_info(clients)').fetchall()}
    if columns:
        new_columns = {'address_mask': "TEXT NOT NULL DEFAULT 'inherit'",
                       'monitor': "TEXT NOT NULL DEFAULT '{}'",
                       'monitor_saved': "TEXT NOT NULL DEFAULT '{}'",
                       'monitor_state': "TEXT NOT NULL DEFAULT '{}'",
                       'routed_subnets': "TEXT NOT NULL DEFAULT ''",
                       'i_enabled': 'INTEGER NOT NULL DEFAULT 0',
                       'extra_lines': "TEXT NOT NULL DEFAULT ''",
                       **{f'i{x}': "TEXT NOT NULL DEFAULT ''" for x in range(1, 6)},
                       'comment': "TEXT NOT NULL DEFAULT ''",
                       'expires_at': "TEXT NOT NULL DEFAULT ''",
                       'traffic_limit_bytes': 'INTEGER NOT NULL DEFAULT 0',
                       'used_bytes': 'INTEGER NOT NULL DEFAULT 0',
                       'last_rx': 'INTEGER NOT NULL DEFAULT 0',
                       'last_tx': 'INTEGER NOT NULL DEFAULT 0',
                       'disabled_reason': "TEXT NOT NULL DEFAULT ''",
                       'last_handshake': 'INTEGER NOT NULL DEFAULT 0',
                       'exported_hash': "TEXT NOT NULL DEFAULT ''",
                       'issued_at': 'INTEGER NOT NULL DEFAULT 0',
                       'telegram_id': "TEXT NOT NULL DEFAULT ''",
                       'owner_export': 'INTEGER NOT NULL DEFAULT 0',
                       'speed_limit_mbit': 'INTEGER NOT NULL DEFAULT 0',
                       'quota_period': "TEXT NOT NULL DEFAULT ''",
                       'quota_month': "TEXT NOT NULL DEFAULT ''",
                       # A one-time Telegram invitation: only its SHA-256 is kept.
                       'invite_hash': "TEXT NOT NULL DEFAULT ''",
                       'invite_expires': "TEXT NOT NULL DEFAULT ''",
                       'invite_export': 'INTEGER NOT NULL DEFAULT 0',
                       # A router's subscription: only the SHA-256 of its token is kept.
                       'sub_hash': "TEXT NOT NULL DEFAULT ''",
                       'sub_created': "TEXT NOT NULL DEFAULT ''",
                       'sub_last_fetch': "TEXT NOT NULL DEFAULT ''",
                       'sub_last_addr': "TEXT NOT NULL DEFAULT ''",
                       'sub_fetches': 'INTEGER NOT NULL DEFAULT 0',
                       # A one-time link for a person without Telegram (0.23): only the SHA-256 of its token.
                       'once_hash': "TEXT NOT NULL DEFAULT ''",
                       'once_expires': "TEXT NOT NULL DEFAULT ''",
                       'once_uses': 'INTEGER NOT NULL DEFAULT 0',
                       # A free-form group ("office", "family") to filter and act on clients together.
                       'group_name': "TEXT NOT NULL DEFAULT ''",
                       # speed_limit_mbit caps the download (to the client), this one the upload.
                       'speed_up_mbit': 'INTEGER NOT NULL DEFAULT 0',
                       # The owner whose shared limits apply to this client; telegram_id mirrors the owner's.
                       'owner_id': "TEXT NOT NULL DEFAULT ''",
                       # When the client may connect (0.28): JSON {days, from, to, tz}; empty means always.
                       'schedule': "TEXT NOT NULL DEFAULT ''",
                       # Which networks this client sends into the tunnel (0.30): the settings as JSON
                       # and the computed list (with resolved sites and the data dates) as JSON.
                       'routing': "TEXT NOT NULL DEFAULT ''",
                       'routing_nets': "TEXT NOT NULL DEFAULT ''",
                       # One configuration, one device (0.33): when the client was last seen on several networks
                       # at once, what was seen, and the administrator's "this is one device, do not check".
                       'shared_at': 'INTEGER NOT NULL DEFAULT 0',
                       'shared_note': "TEXT NOT NULL DEFAULT ''",
                       'share_ok': 'INTEGER NOT NULL DEFAULT 0',
                       # The router a subscription is tied to: a digest of the ID its script sends, and the
                       # last time another device asked with the same link.
                       'sub_device': "TEXT NOT NULL DEFAULT ''",
                       'sub_other_at': "TEXT NOT NULL DEFAULT ''",
                       'sub_other_addr': "TEXT NOT NULL DEFAULT ''",
                       # 1.26: what that router says about itself (name, model, system, program), when it was tied,
                       # and what the refused device said: JSON made by sub_about.
                       'sub_about': "TEXT NOT NULL DEFAULT ''",
                       'sub_bound_at': "TEXT NOT NULL DEFAULT ''",
                       'sub_other_about': "TEXT NOT NULL DEFAULT ''",
                       # 1.2: the links themselves, so that the panel can show them again (this database keeps the
                       # clients' private keys too, root only); a link made before 1.2 has its digest only.
                       'sub_token': "TEXT NOT NULL DEFAULT ''",
                       'once_token': "TEXT NOT NULL DEFAULT ''",
                       # 1.2: a link that opens any number of times until it expires (once_uses is then 0).
                       'once_multi': 'INTEGER NOT NULL DEFAULT 0',
                       # 1.3: the period's traffic split by direction, for the subscription's traffic card
                       # (rx: what the client sent, its upload; tx: what it received). used_bytes stays the sum
                       # the limit is checked against; traffic before 1.3 counts as download.
                       'used_rx_bytes': 'INTEGER NOT NULL DEFAULT 0',
                       'used_tx_bytes': 'INTEGER NOT NULL DEFAULT 0',
                       # 1.26: DNS of this client: '' as its server, 'strong' the longer list, 'off' nothing is stopped.
                       'dns_mode': "TEXT NOT NULL DEFAULT ''"}
        for name, definition in new_columns.items():
            if name not in columns:
                con.execute(f'ALTER TABLE clients ADD COLUMN {name} {definition}')
                if name == 'speed_up_mbit':
                    # Before 0.19.6 one number capped both directions: keep each client as it was.
                    con.execute('UPDATE clients SET speed_up_mbit=speed_limit_mbit')
        con.execute('''CREATE TABLE IF NOT EXISTS traffic_samples (
           measured_at INTEGER NOT NULL, rx_delta INTEGER NOT NULL, tx_delta INTEGER NOT NULL)''')
        con.execute('CREATE INDEX IF NOT EXISTS idx_traffic_time ON traffic_samples(measured_at)')
        con.execute('''CREATE TABLE IF NOT EXISTS sessions (
           id INTEGER PRIMARY KEY, client TEXT NOT NULL, started INTEGER NOT NULL, last_seen INTEGER NOT NULL,
           ended INTEGER NOT NULL DEFAULT 0, address TEXT NOT NULL DEFAULT '',
           rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0)''')
        con.execute('CREATE INDEX IF NOT EXISTS idx_sessions_client ON sessions(client, started)')
        # Traffic of each client by the hour (0.23): small enough to keep two months for the client page.
        con.execute('''CREATE TABLE IF NOT EXISTS client_traffic (
           client TEXT NOT NULL, hour INTEGER NOT NULL, rx INTEGER NOT NULL DEFAULT 0, tx INTEGER NOT NULL DEFAULT 0,
           PRIMARY KEY (client, hour))''')
        # Housekeeping marks (0.27): when the file was last compacted.
        con.execute('CREATE TABLE IF NOT EXISTS maintenance (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        # Where each client connected from in the last minutes (0.33), to notice one configuration used on
        # several devices. address is a keyed hash of the IP; shown follows the logging settings.
        con.execute('''CREATE TABLE IF NOT EXISTS endpoint_log (
           client TEXT NOT NULL, at INTEGER NOT NULL, address TEXT NOT NULL, shown TEXT NOT NULL DEFAULT '')''')
        con.execute('CREATE INDEX IF NOT EXISTS idx_endpoint_client ON endpoint_log(client, at)')
        con.execute('''CREATE TABLE IF NOT EXISTS diagnostics (
           id INTEGER PRIMARY KEY AUTOINCREMENT, client TEXT NOT NULL, identity TEXT NOT NULL,
           ip TEXT NOT NULL, at REAL NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL)''')
        con.execute('CREATE INDEX IF NOT EXISTS idx_diag_time ON diagnostics(at)')
        con.execute('CREATE INDEX IF NOT EXISTS idx_diag_peer ON diagnostics(client,identity,ip,at)')
        # 1.15.1: a sample names its series by a number. Before, every row repeated the 64-character key
        # and the address in two tables and two indexes. avg and jitter are hundredths of a millisecond.
        con.execute('''CREATE TABLE IF NOT EXISTS link_series (
            id INTEGER PRIMARY KEY, peer TEXT NOT NULL, target TEXT NOT NULL, UNIQUE(peer,target))''')
        con.execute('''CREATE TABLE IF NOT EXISTS link_points (
            series INTEGER, at INTEGER, interval INTEGER, avg INTEGER, jitter INTEGER, loss INTEGER, packets INTEGER,
            PRIMARY KEY(series,at)) WITHOUT ROWID''')
        con.execute('''CREATE VIEW IF NOT EXISTS link_view AS
            SELECT s.peer, s.target, p.at, p.interval, p.avg/100.0 AS avg, p.jitter/100.0 AS jitter, p.loss, p.packets
            FROM link_series s JOIN link_points p ON p.series=s.id''')
        # 1.16.1: one row a day for each address, kept after the measurements themselves expire. avg, low, high,
        # p95 and jitter are hundredths of a millisecond, loss hundredths of a percent; planned: no answer
        # during maintenance. The trigger also works when an older version deletes a series.
        con.execute('''CREATE TABLE IF NOT EXISTS link_days (
            series INTEGER, day INTEGER, checks INTEGER, replies INTEGER, avg INTEGER, low INTEGER, high INTEGER,
            p95 INTEGER, jitter INTEGER, loss INTEGER, planned INTEGER, PRIMARY KEY(series,day)) WITHOUT ROWID''')
        con.execute('''CREATE TRIGGER IF NOT EXISTS link_days_gone AFTER DELETE ON link_series BEGIN
            DELETE FROM link_days WHERE series=OLD.id;
            END''')
        # 1.19: interruptions of a day beside its totals. A table of its own, so an older version still writes link_days.
        con.execute('''CREATE TABLE IF NOT EXISTS link_breaks (
            series INTEGER, day INTEGER, breaks INTEGER, downtime INTEGER, PRIMARY KEY(series,day)) WITHOUT ROWID''')
        con.execute('''CREATE TRIGGER IF NOT EXISTS link_breaks_gone AFTER DELETE ON link_series BEGIN
            DELETE FROM link_breaks WHERE series=OLD.id;
            END''')
        # 1.17: who changed the server settings, what was before and what came after (all values, without the server's key).
        con.execute('''CREATE TABLE IF NOT EXISTS settings_log(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
            actor TEXT NOT NULL, source TEXT NOT NULL, before TEXT NOT NULL, after TEXT NOT NULL, configs INTEGER NOT NULL)''')
        con.execute('CREATE TABLE IF NOT EXISTS monitor_cycles(at INTEGER PRIMARY KEY,data TEXT NOT NULL)')
        con.execute('CREATE TABLE IF NOT EXISTS nx_log(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, body TEXT)')
        con.execute('CREATE TABLE IF NOT EXISTS nx_config(id INTEGER PRIMARY KEY, body TEXT)')
        con.execute('CREATE TABLE IF NOT EXISTS nx_pairs(id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT, state TEXT)')
        con.execute('''CREATE TABLE IF NOT EXISTS nx_samples(pair INTEGER, at INTEGER, body TEXT,
                    PRIMARY KEY(pair,at)) WITHOUT ROWID''')
        con.execute("""CREATE TRIGGER IF NOT EXISTS nx_export AFTER UPDATE OF exported_hash ON clients
            WHEN NEW.exported_hash<>'' BEGIN
            UPDATE clients SET issued_at=strftime('%s','now') WHERE name=NEW.name;
            END""")
        con.execute('CREATE TABLE IF NOT EXISTS monitor_health(id INTEGER PRIMARY KEY CHECK(id=1), rules TEXT NOT NULL)')
        con.execute('''CREATE TABLE IF NOT EXISTS monitor_manual(peer TEXT,target TEXT,revision TEXT,at INTEGER,
                    data TEXT NOT NULL,PRIMARY KEY(peer,target)) WITHOUT ROWID''')
        con.execute("""CREATE TABLE IF NOT EXISTS monitor_policy (
            id INTEGER PRIMARY KEY CHECK(id=1), rules TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS monitor_work (
            id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, label TEXT NOT NULL,
            members TEXT NOT NULL, start INTEGER NOT NULL, finish INTEGER NOT NULL, reason TEXT NOT NULL,
            revision INTEGER NOT NULL DEFAULT 1)""")
        con.execute("""CREATE TABLE IF NOT EXISTS monitor_incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT, peer TEXT NOT NULL, target TEXT NOT NULL,
            kind TEXT NOT NULL, start INTEGER NOT NULL, confirmed INTEGER NOT NULL, finish INTEGER,
            closed TEXT NOT NULL DEFAULT '', snapshot TEXT NOT NULL)""")
        con.execute('CREATE INDEX IF NOT EXISTS idx_monitor_open ON monitor_incidents(peer,target,finish)')
        con.execute('CREATE INDEX IF NOT EXISTS idx_monitor_time ON monitor_incidents(confirmed)')
        con.execute("""CREATE TABLE IF NOT EXISTS monitor_planned (
            work INTEGER, peer TEXT, target TEXT, at INTEGER, seconds INTEGER,
            PRIMARY KEY(work,peer,target,at)) WITHOUT ROWID""")
        con.execute('''CREATE TABLE IF NOT EXISTS link_events (
            id INTEGER PRIMARY KEY, peer TEXT, at INTEGER, hs INTEGER, kind TEXT, mode TEXT,
            address TEXT, before TEXT)''')
        con.execute('CREATE INDEX IF NOT EXISTS idx_link_events_peer ON link_events(peer,id)')
        con.execute('CREATE INDEX IF NOT EXISTS idx_link_events_time ON link_events(at)')
        con.execute("""CREATE TRIGGER IF NOT EXISTS reset_link_state AFTER UPDATE OF public_key,ip,enabled,routed_subnets
            ON clients WHEN OLD.public_key<>NEW.public_key OR OLD.ip<>NEW.ip OR OLD.enabled<>NEW.enabled
            OR OLD.routed_subnets<>NEW.routed_subnets BEGIN
            UPDATE clients SET monitor_state='{}' WHERE name=NEW.name;
            END""")
        con.commit()
        compact_samples(con)
    return con


def former_tables(con):
    """What is left of the format before 1.15.1. Usually nothing; both tables while the move waits for disk space."""
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' "
                                      "AND name IN ('link_samples','monitor_counts')")}


def compact_need():
    return file_size(DB)//4+(50<<20)


def compact_waiting(con):
    """Why the history is still in its old format: a word for the panel and awg31 doctor, or None."""
    if not former_tables(con):
        return None
    try:
        free = shutil.disk_usage(DB.parent).free
    except OSError:
        free = 0
    need = compact_need()
    return dict(need=need,free=free,space=free<need)


def compact_samples(con):
    """Once after the update to 1.15.1 (and again after a rollback and a new update): all samples move over."""
    if not former_tables(con):
        return
    # A full disk or a busy database must not stop the controller: the old tables wait for the next call.
    try:
        if shutil.disk_usage(DB.parent).free < compact_need():
            return
        con.execute('BEGIN IMMEDIATE')
    except (OSError,sqlite3.OperationalError):
        return
    try:
        tables = former_tables(con)
        if 'link_samples' in tables:
            counts = 'monitor_counts' in tables
            con.execute('INSERT OR IGNORE INTO link_series(peer,target) SELECT DISTINCT peer,target FROM link_samples')
            con.execute('INSERT OR IGNORE INTO link_points SELECT s.id,o.at,o.interval,CAST(ROUND(o.avg*100) AS INTEGER),'
                        'CAST(ROUND(o.jitter*100) AS INTEGER),o.loss,'+('c.packets' if counts else 'NULL')+
                        ' FROM link_samples o JOIN link_series s ON s.peer=o.peer AND s.target=o.target '+
                        ('LEFT JOIN monitor_counts c ON c.peer=o.peer AND c.target=o.target AND c.at=o.at' if counts else ''))
        for name in tables:
            con.execute('DROP TABLE '+name)
        # The freed pages go back to the disk at the next quiet minute, not in a week.
        con.execute('INSERT OR REPLACE INTO maintenance(key,value) VALUES(?,?)',
                    ('vacuumed_at',str(int(_time.time())-VACUUM_EVERY)))
        con.commit()
    except sqlite3.Error as exc:
        con.rollback()
        print(f'{IFACE}: monitoring history keeps its old format: {exc}',file=sys.stderr)


def link_save(con,peer,target,at,interval,sample,packets):
    """One measurement. The first one at a given second stays."""
    con.execute('INSERT OR IGNORE INTO link_series(peer,target) VALUES(?,?)',(peer,target))
    avg,jitter = (None if sample[k] is None else round(sample[k]*100) for k in ('avg','jitter'))
    con.execute('INSERT OR IGNORE INTO link_points SELECT id,?,?,?,?,?,? FROM link_series WHERE peer=? AND target=?',
                (at,interval,avg,jitter,sample['loss'],packets,peer,target))


def link_expire(con,cutoff):
    for (series,) in con.execute('SELECT id FROM link_series').fetchall():
        con.execute('DELETE FROM link_points WHERE series=? AND at<?',(series,cutoff))
    con.execute('DELETE FROM link_days WHERE day<?',(cutoff//86400-LINK_DAYS,))
    con.execute('DELETE FROM link_breaks WHERE day<?',(cutoff//86400-LINK_DAYS,))
    con.execute('DELETE FROM link_series WHERE NOT EXISTS (SELECT 1 FROM link_points WHERE series=id)'
                ' AND NOT EXISTS (SELECT 1 FROM link_days WHERE series=id)')


LINK_DAYS = 400                   # days of totals beyond the measurements


def link_rollup(con,now):
    """Totals of one finished UTC day a call: the first calls after the update catch up with the last month."""
    if former_tables(con) or now%86400<600:          # the last checks of a day may still be on their way
        return False
    row = con.execute("SELECT value FROM maintenance WHERE key='link_days'").fetchone()
    today = now//86400
    day = int(row[0])+1 if row else None
    if day is None:
        first = con.execute('SELECT MIN((SELECT MIN(at) FROM link_points WHERE series=id)) FROM link_series').fetchone()[0]
        day = today if first is None else first//86400
    day = max(day,today-31)
    if day>=today:
        if not row:
            con.execute("INSERT OR REPLACE INTO maintenance(key,value) VALUES('link_days',?)",(str(today-1),))
        return False
    for number,peer,target in con.execute('SELECT id,peer,target FROM link_series').fetchall():
        totals = link_day(con,number,peer,target,day)
        if totals:
            con.execute('INSERT OR REPLACE INTO link_days VALUES(?,?,?,?,?,?,?,?,?,?,?)',(number,day,*totals))
    con.execute("INSERT OR REPLACE INTO maintenance(key,value) VALUES('link_days',?)",(str(day),))
    return True


def link_day(con,number,peer,target,day):
    """The totals of one UTC day in the order of link_days, or None without measurements."""
    start = day*86400
    def mean(values):
        return round(sum(values)/len(values)) if values else None
    rows = con.execute('SELECT avg,jitter,loss FROM link_points WHERE series=? AND at>=? AND at<?',
                       (number,start,start+86400)).fetchall()
    if not rows:
        return None
    times = sorted(r[0] for r in rows if r[0] is not None)
    planned = con.execute('SELECT COUNT(DISTINCT at) FROM monitor_planned WHERE peer=? AND target=? AND at>=? AND at<?',
                          (peer,target,start,start+86400)).fetchone()[0]
    return (len(rows),len(times),mean(times),*((times[0],times[-1],times[(len(times)*95+99)//100-1]) if times else (None,)*3),
            mean([r[1] for r in rows if r[1] is not None]),mean([(r[2] or 0)*100 for r in rows]),planned)


def day_breaks(con,key,target,day,work):
    """Interruptions that began on this UTC day and the downtime within it, maintenance left out; None without data."""
    start = day*86400
    m = monitor_metrics(con,key,target,start,start+86399,work)
    if m['first'] is None:
        return None
    count = m['total']
    if count and m['outages'][-1][0]==m['first']:             # did it begin the day before?
        before = con.execute('SELECT at,interval,avg FROM link_view WHERE peer=? AND target=? AND at<? ORDER BY at DESC LIMIT 1',
                             (key,target,start)).fetchone()
        if before and before[2] is None and m['first']-before[0]<=before[1]*1.6 and not any(
                key in w['members'] and w['start']<=before[0]<w['finish'] for w in work):
            count -= 1
    return count,int(m['downtime'])


def breaks_rollup(con,now):
    """Interruptions of one finished day a call, for the clients' own addresses; starts from the last month."""
    if former_tables(con) or now%86400<600:
        return False
    row = con.execute("SELECT value FROM maintenance WHERE key='link_breaks'").fetchone()
    today = now//86400
    day = max(int(row[0])+1 if row else 0,today-30)
    if day>=today:
        return False
    work = monitor_work(con,now,True)
    series = {(peer,target):number for number,peer,target in con.execute('SELECT id,peer,target FROM link_series')}
    for p in peer_rows(con):
        key = diagnostic_key(p)
        number = series.get((key,p['ip']))
        found = day_breaks(con,key,p['ip'],day,work) if number else None
        if found:
            con.execute('INSERT OR REPLACE INTO link_breaks VALUES(?,?,?,?)',(number,day,*found))
    con.execute("INSERT OR REPLACE INTO maintenance(key,value) VALUES('link_breaks',?)",(str(day),))
    return True
