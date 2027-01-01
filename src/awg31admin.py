"""Root-only administrative operations. Never accepts user-specified filesystem paths."""
import base64
import fcntl
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import pwd
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta

VALID_BACKUP = re.compile(r'^awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?$')
VALID_AUDIT = {'login_success', 'login_failed', 'password_changed', 'client_added',
               'firewall_applied', 'firewall_confirmed', 'firewall_reverted',
               'client_modified', 'client_renamed', 'client_deleted', 'client_enabled', 'client_disabled',
               'server_created', 'server_started', 'server_stopped', 'server_restarted', 'server_deleted', 'logout',
               'server_settings_changed', 'profile_imported', 'backup_created',
               'backup_downloaded', 'backup_deleted', 'backup_policy_changed', 'backup_pruned',
               'backup_failed', 'client_config_sent', 'totp_enabled', 'totp_disabled',
               'telegram_changed', 'backup_encryption_changed', 'backup_uploaded', 'backup_upload_failed', 'backup_imported',
               'backup_remote_changed', 'logging_changed', 'debug_changed', 'support_report',
               'client_rekeyed', 'client_invite_created', 'client_invite_used', 'totp_recovery_used',
               'totp_recovery_new', 'clients_exported', 'panel_update_started', 'panel_updated',
               'panel_update_failed', 'panel_rolled_back', 'panel_release_found', 'update_check_changed', 'update_channel_changed', 'module_update_started', 'subscription_viewed', 'once_link_viewed', 'panel_allow_changed', 'panel_allow_reverted', 'panel_allow_confirmed', 'server_rotated', 'server_rotate_failed',
               'server_settings_trial', 'server_settings_reverted', 'server_settings_revert_failed',
               'mask_profile_applied', 'subscription_created', 'subscription_revoked', 'once_link_created', 'once_link_revoked', 'once_link_used', 'packet_probe',
               'client_moved', 'server_silent', 'server_back',
               'monitor_changed', 'network_alert', 'mon_down', 'mon_back', 'mon_poor', 'mon_ip',
               'owner_created', 'owner_changed', 'owner_deleted', 'group_created', 'group_renamed', 'group_deleted', 'group_members_changed', 'owner_blocked', 'owner_unblocked', 'clients_imported',
               'access_policy_changed', 'action_confirmed', 'confirm_blocked',
               'snapshot_deleted', 'account_created', 'account_changed', 'account_deleted', 'session_ended',
               'passkey_added', 'passkey_deleted', 'backup_verified', 'backup_verify_failed', 'databases_compacted',
               'metrics_changed', 'access_request_granted', 'access_request_refused', 'owners_broadcast', 'quality_report', 'logs_cleaned', 'logs_sent',
               'client_routes_updated', 'country_lists_failed',
               'config_shared', 'routing_template_changed', 'share_guard_changed', 'share_mark_changed', 'subscription_other_device', 'subscription_unbound',
               'routing_lists_refreshed', 'routing_services_changed', 'profile_undone', 'snapshot_keep_changed',
               'dns_changed', 'dns_failed', 'dns_failed_strict', 'dns_back', 'cert_expiring', 'cert_renewed', 'client_dns_changed'}
ACCOUNT_RE=re.compile(r'^[a-z][a-z0-9_.-]{1,31}$')
ROLES=('admin','viewer')
MAX_ACCOUNTS=20


def _host_uplink():
    """Read lowest-metric IPv4 default route for WAN accounting."""
    try:
        candidates=[]
        for row in Path('/proc/net/route').read_text().splitlines()[1:]:
            cols=row.split()
            if len(cols)>=8 and cols[1]=='00000000' and int(cols[3],16)&1:
                iface=cols[0]
                if re.fullmatch(r'[a-zA-Z0-9_.:-]{1,32}',iface) and not iface.startswith(('awg','lo','wg','tun')):
                    candidates.append((int(cols[6]),iface))
        return min(candidates)[1] if candidates else None
    except (OSError,ValueError,IndexError):return None


def _host_snapshot():
    """Host snapshots contain counters only, no peer data or credentials."""
    state={'measured_at':int(datetime.now(timezone.utc).timestamp()),
           'cpu_total':None,'cpu_idle':None,'mem_total':None,'mem_available':None,
           'swap_total':None,'swap_free':None,'disk_total':None,'disk_free':None,
           'uplink':None,'wan_rx':None,'wan_tx':None,'tcp':None,'udp':None}
    try:
        cpu=[int(n) for n in Path('/proc/stat').read_text().splitlines()[0].split()[1:]]
        state['cpu_total']=sum(cpu);state['cpu_idle']=cpu[3]+cpu[4]
    except (OSError,ValueError,IndexError):pass
    try:
        memo={}
        for line in Path('/proc/meminfo').read_text().splitlines():
            key,_,raw=line.partition(':')
            if key in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):
                memo[key]=int(raw.strip().split()[0])*1024
        for dest,key in (('mem_total','MemTotal'),('mem_available','MemAvailable'),
                         ('swap_total','SwapTotal'),('swap_free','SwapFree')):
            state[dest]=memo.get(key)
    except (OSError,ValueError,IndexError):pass
    try:
        fs=os.statvfs('/');state['disk_total']=fs.f_blocks*fs.f_frsize;state['disk_free']=fs.f_bavail*fs.f_frsize
    except OSError:pass
    name=_host_uplink()
    if name:
        try:
            stats=Path('/sys/class/net')/name/'statistics'
            state['wan_rx']=int((stats/'rx_bytes').read_text());state['wan_tx']=int((stats/'tx_bytes').read_text())
            state['uplink']=name
        except (OSError,ValueError):pass
    for kind in ('tcp','tcp6','udp','udp6'):
        try:
            rows=(Path('/proc/net')/kind).read_text().splitlines()[1:]
            count=sum(int(row.split()[3]=='01') for row in rows if len(row.split())>=4) if kind.startswith('tcp') else len(rows)
            name='tcp' if kind.startswith('tcp') else 'udp'
            state[name]=(state[name] or 0)+count
        except OSError:pass
    return state


_HOST_COLUMNS=('measured_at','cpu_total','cpu_idle','mem_total','mem_available',
               'swap_total','swap_free','disk_total','disk_free','uplink','wan_rx','wan_tx','tcp','udp')


_HOST_SCHEMA="""CREATE TABLE IF NOT EXISTS host_samples (
           measured_at INTEGER PRIMARY KEY, cpu_total INTEGER, cpu_idle INTEGER,
           mem_total INTEGER, mem_available INTEGER, swap_total INTEGER, swap_free INTEGER,
           disk_total INTEGER, disk_free INTEGER, uplink TEXT, wan_rx INTEGER, wan_tx INTEGER,
           tcp INTEGER, udp INTEGER)"""


def host_db():
    """Host counters live in their own file: awg0 may be deleted or restored."""
    return base_dir()/'host.sqlite3'


def _open_host_db():
    path=host_db()
    fresh=not path.exists()
    path.parent.mkdir(parents=True,exist_ok=True)
    con=sqlite3.connect(path,timeout=20)
    if fresh: os.chmod(path,0o600)
    con.execute(_HOST_SCHEMA)
    if fresh:
        # One-time move of history that older installations kept inside the awg0 database.
        legacy=base_dir()/'state.sqlite3'
        try:
            if legacy.is_file():
                with sqlite3.connect(f'file:{legacy}?mode=ro',uri=True,timeout=5) as old:
                    if old.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='host_samples'").fetchone():
                        rows=old.execute('SELECT '+','.join(_HOST_COLUMNS)+' FROM host_samples').fetchall()
                        con.executemany('INSERT OR IGNORE INTO host_samples VALUES('+','.join('?' for _ in _HOST_COLUMNS)+')',rows)
        except sqlite3.Error:
            pass  # History is a convenience; never block sampling on it.
        con.commit()
    return con


def sample_host_metrics():
    """Invoked by the root sampler once a minute, with or without any AWG server."""
    snap=_host_snapshot()
    con=_open_host_db()
    try:
        con.execute('INSERT OR REPLACE INTO host_samples VALUES('+','.join('?' for _ in _HOST_COLUMNS)+')',
                    [snap[k] for k in _HOST_COLUMNS])
        con.execute('DELETE FROM host_samples WHERE measured_at < ?', (snap['measured_at']-32*86400,))
        con.commit()
    finally: con.close()
    return {'ok':True,'measured_at':snap['measured_at']}


def host_metrics_history(payload):
    duration={'5m':300,'15m':900,'1h':3600}.get(str(payload.get('window','15m')))
    if not duration:raise ValueError('Invalid host history window')
    if not host_db().exists() and not (base_dir()/'state.sqlite3').exists():return {'points':[]}
    con=_open_host_db()
    with con:
        con.row_factory=sqlite3.Row
        now=int(datetime.now(timezone.utc).timestamp())
        rows=[dict(row) for row in con.execute('SELECT * FROM host_samples WHERE measured_at >= ? ORDER BY measured_at',
                                               (now-duration-120,))]
    con.close()
    def pct(used,total):
        return round(min(100,max(0,100*used/total)),2) if total and used is not None else None
    points=[]
    previous=None
    for row in rows:
        t=row['measured_at']
        if t<now-duration:previous=row;continue
        cpu=wan_rx=wan_tx=None
        if previous:
            delta=t-previous['measured_at']
            total=(row['cpu_total']-previous['cpu_total'] if row['cpu_total'] is not None and previous['cpu_total'] is not None else 0)
            idle=(row['cpu_idle']-previous['cpu_idle'] if row['cpu_idle'] is not None and previous['cpu_idle'] is not None else 0)
            if total>0 and 0<=idle<=total:cpu=pct(total-idle,total)
            if delta>0 and row['uplink']==previous['uplink'] and row['uplink']:
                if all(v is not None for v in (row['wan_rx'],previous['wan_rx'],row['wan_tx'],previous['wan_tx'])):
                    dr=row['wan_rx']-previous['wan_rx'];dt=row['wan_tx']-previous['wan_tx']
                    if dr>=0 and dt>=0:wan_rx=round(dr/delta,2);wan_tx=round(dt/delta,2)
        points.append({'ts':t,'rx':wan_rx,'tx':wan_tx,'cpu':cpu,
                       'ram':pct(row['mem_total']-row['mem_available'],row['mem_total']) if row['mem_total'] and row['mem_available'] is not None else None,
                       'swap':pct(row['swap_total']-row['swap_free'],row['swap_total']) if row['swap_total'] and row['swap_free'] is not None else (0 if row['swap_total']==0 else None),
                       'disk':pct(row['disk_total']-row['disk_free'],row['disk_total']) if row['disk_total'] and row['disk_free'] is not None else None,
                       'sockets':(row['tcp']+row['udp']) if row['tcp'] is not None and row['udp'] is not None else None})
        previous=row
    return {'window':str(payload.get('window','15m')),'points':points}


def base_dir():
    return Path(os.environ.get('AWG31_ROOT', '/var/lib/awg31-panel'))


def backup_dir():
    return Path(os.environ.get('AWG31_BACKUP_DIR', '/var/backups/awg31-panel/full'))


def auth_file():
    return Path(os.environ.get('AWG31_AUTH', '/etc/awg31-panel/auth.json'))


BACKUP_POLICY_DEFAULT = {'frequency': 'off', 'hour': 3, 'minute': 0, 'weekday': 0, 'retention_days': 30, 'max_copies': 20,
                         'verify': 'weekly'}
BACKUP_LIMIT = 20 * 1024 * 1024


def policy_path():
    return Path(os.environ.get('AWG31_BACKUP_POLICY', '/etc/awg31-panel/backup-policy.json'))


def timer_path():
    return Path(os.environ.get('AWG31_BACKUP_TIMER', '/etc/systemd/system/awg31-backup.timer'))


def _policy_values(data):
    allowed = set(BACKUP_POLICY_DEFAULT)
    data = {'verify': BACKUP_POLICY_DEFAULT['verify'], **data}      # policies saved before 0.27 have no 'verify'
    if set(data) != allowed: raise ValueError('Invalid backup policy fields')
    frequency = str(data['frequency'])
    if frequency not in ('off', 'daily', 'weekly'): raise ValueError('Invalid backup frequency')
    verify = str(data['verify'])
    if verify not in VERIFY_MODES: raise ValueError('Invalid backup check mode')
    nums = {}
    for name, low, high in [('hour', 0, 23), ('minute', 0, 59), ('weekday', 0, 6),
                             ('retention_days', 1, 365), ('max_copies', 1, 30)]:
        value = data[name]
        if isinstance(value, bool) or not str(value).isdecimal(): raise ValueError(f'Invalid {name}')
        nums[name] = int(value)
        if not low <= nums[name] <= high: raise ValueError(f'Invalid {name}')
    return {'frequency': frequency, **nums, 'verify': verify}


def backup_policy():
    file = policy_path()
    if not file.exists(): return dict(BACKUP_POLICY_DEFAULT)
    if file.is_symlink(): raise ValueError('Invalid backup policy file')
    return _policy_values(json.loads(file.read_text()))


def _atomic_private_file(path, data, mode=0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() and path.is_symlink(): raise ValueError('Refusing symlink')
    fd, name = tempfile.mkstemp(prefix='.awg31-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as fp:
            fp.write(data);fp.flush();os.fsync(fp.fileno());os.fchmod(fp.fileno(), mode)
        os.replace(name, path)
    finally: Path(name).unlink(missing_ok=True)


def _timer_unit(policy):
    freq = policy['frequency']
    if freq == 'off': return None
    timepart = f"{policy['hour']:02}:{policy['minute']:02}:00 UTC"
    day = '' if freq == 'daily' else ('Mon','Tue','Wed','Thu','Fri','Sat','Sun')[policy['weekday']] + ' '
    return ('[Unit]\nDescription=Automatic AWG31 VPN backup (contains secrets)\n'
            '[Timer]\nOnCalendar=' + day + '*-*-* ' + timepart + '\nPersistent=true\n'
            'AccuracySec=1min\nUnit=awg31-backup.service\n'
            '[Install]\nWantedBy=timers.target\n')


def save_backup_policy(data, *, apply=True):
    policy = _policy_values(data)
    previous = backup_policy()
    policy_file = policy_path()
    timer_file = timer_path()
    old_policy = policy_file.read_text() if policy_file.exists() else None
    old_timer = timer_file.read_text() if timer_file.exists() else None
    unit = _timer_unit(policy)
    try:
        _atomic_private_file(policy_file, json.dumps(policy, sort_keys=True) + '\n')
        if unit is not None: _atomic_private_file(timer_file, unit, mode=0o644)
        else:
            # Stop/disable before removing the unit file: systemctl may reject
            # disable after daemon-reload has forgotten a deleted unit.
            if apply:
                subprocess.run(['systemctl','disable','--now','awg31-backup.timer'], check=False, timeout=30)
            if timer_file.exists(): timer_file.unlink()
        if apply:
            subprocess.run(['systemctl','daemon-reload'], check=True, timeout=30)
            if unit is not None:
                subprocess.run(['systemctl','enable','--now','awg31-backup.timer'], check=True, timeout=30)
            if unit is not None:
                subprocess.run(['systemctl','restart','awg31-backup.timer'], check=True, timeout=30)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        if old_policy is None: policy_file.unlink(missing_ok=True)
        else: _atomic_private_file(policy_file, old_policy)
        if old_timer is None: timer_file.unlink(missing_ok=True)
        else: _atomic_private_file(timer_file, old_timer, mode=0o644)
        if apply:
            subprocess.run(['systemctl','daemon-reload'],check=False,timeout=15)
            if old_timer is None: subprocess.run(['systemctl','disable','--now','awg31-backup.timer'],check=False,timeout=15)
            else: subprocess.run(['systemctl','enable','--now','awg31-backup.timer'],check=False,timeout=15)
        raise
    audit({'event':'backup_policy_changed','target':f"{policy['frequency']} / {policy['retention_days']}d / {policy['max_copies']}"})
    return {'ok': True, 'policy': policy, 'previous': previous}


def delete_backup(data):
    """One archive ({name}) or several at once ({names}, 0.43). Every name is checked before anything is deleted."""
    names = data.get('names') if isinstance(data.get('names'), list) else [data.get('name', '')]
    names = list(dict.fromkeys(str(x) for x in names))
    if not names or len(names) > 100: raise ValueError('Choose 1 to 100 backups')
    directory = backup_dir()
    for name in names:
        if not VALID_BACKUP.fullmatch(name): raise ValueError('Invalid backup name')
        archive = directory / name
        if not archive.is_file() or archive.is_symlink(): raise ValueError(f'Backup not found: {name}')
    for name in names:
        (directory / name).unlink()
        audit({'event':'backup_deleted', 'target': name})
    return {'ok': True, 'deleted': names[0] if len(names) == 1 else names, 'count': len(names)}


def import_backup(data):
    """0.47: an archive brought from a computer (downloaded from this or another server) joins the copies.
    The caller checks it with restore-backup.py --check and removes it again when it is not usable."""
    try:
        blob = base64.b64decode(str(data.get('content', '')), validate=True)
    except ValueError:
        raise ValueError('Invalid backup file') from None
    if not blob or len(blob) > BACKUP_LIMIT: raise ValueError('The file is empty or larger than 20 MiB')
    encrypted = not blob.startswith(b'\x1f\x8b')                       # gzip, or an OpenPGP packet (gpg)
    if encrypted and not blob[0] & 0x80: raise ValueError('Not a backup archive (.tar.gz or .tar.gz.gpg)')
    original = Path(str(data.get('name', ''))[:200]).name
    if VALID_BACKUP.fullmatch(original) and original.endswith('.gpg') == encrypted:
        name = original
    else:
        name = f"awg31-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(5)}.tar.gz{'.gpg' if encrypted else ''}"
    directory = backup_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = directory / name
    if target.exists() or target.is_symlink():
        if target.is_file() and not target.is_symlink() and target.read_bytes() == blob:
            return {'ok': True, 'name': name, 'encrypted': encrypted, 'existed': True, 'renamed': False}
        raise ValueError('A different backup with this name is already on the server')
    temp = directory / f'.{name}.upload'
    temp.unlink(missing_ok=True)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(blob)
    os.replace(temp, target)
    return {'ok': True, 'name': name, 'encrypted': encrypted, 'existed': False, 'renamed': name != original}


def prune_backups(*, now=None):
    policy = backup_policy()
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=policy['retention_days'])
    directory = backup_dir()
    if not directory.exists(): return {'removed': []}
    archives = [p for p in directory.iterdir() if VALID_BACKUP.fullmatch(p.name) and p.is_file() and not p.is_symlink()]
    archives.sort(key=lambda p:p.name, reverse=True)
    remove = []
    for index, file in enumerate(archives):
        try: stamp = datetime.strptime(file.name[6:22], '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
        except ValueError: continue
        if stamp < cutoff or index >= policy['max_copies']:
            file.unlink(); remove.append(file.name)
    if remove: audit({'event':'backup_pruned', 'target':f'{len(remove)} archive(s)'})
    return {'removed': remove}


def scheduled_backup(manager):
    lock_path = backup_dir().parent / '.backup-schedule.lock'
    lock_path.parent.mkdir(parents=True,mode=0o700,exist_ok=True)
    with open(lock_path,'a+') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        if backup_policy()['frequency'] == 'off': return {'ok':True, 'skipped':True}
        # Never remove an existing backup until the replacement is complete.
        result = create_backup(manager, enforce_limit=False)
        prune_backups()
        return result


def audit_file():
    return Path(os.environ.get('AWG31_AUDIT', '/var/log/awg31-panel/audit.jsonl'))


def audit(data, *, monitor=None):
    event = str(data.get('event',''))
    if event not in VALID_AUDIT: raise ValueError('Unknown audit event')
    target = str(data.get('target',''))
    if len(target)>120 or any(ord(x)<32 for x in target): raise ValueError('Invalid audit target')
    # Public addresses (sign-in attempts) are kept as the panel's masking setting says.
    target = mask_text(target)
    path = audit_file(); path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    record={'timestamp':datetime.now(timezone.utc).isoformat(),'event':event,'target':target}
    if monitor:
        record['monitor'] = {k:mask_text(v) if isinstance(v,str) else v for k,v in monitor.items()}
    who=actor()
    if who: record['actor']=who
    fd=audit_open(path)
    try:
        os.write(fd,(json.dumps(record,ensure_ascii=False)+'\n').encode())
        os.fsync(fd)
    finally: os.close(fd)
    return {'ok':True}


def audit_open(path):
    """The live file, locked: a clean-up of old entries replaces the file, so the lock must be on the one in place."""
    while True:
        fd=os.open(path,os.O_RDWR|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW,0o600)
        fcntl.flock(fd,fcntl.LOCK_EX)
        try:
            if os.fstat(fd).st_ino==os.stat(path).st_ino: return fd
        except FileNotFoundError: pass
        os.close(fd)


def audit_recent():
    """The last 100 entries, oldest first. The bot asks every minute: only the end of the file is read."""
    path=audit_file()
    if not path.is_file() or path.is_symlink(): return {'entries':[]}
    with open(path,'rb') as stream:
        stream.seek(max(0,path.stat().st_size-256*1024))
        tail=stream.read().decode('utf-8',errors='replace').splitlines()
    items=[]
    for line in tail[-101:]:
        try: item=json.loads(line)
        except ValueError: continue                  # also the line cut by the seek
        if isinstance(item,dict): items.append(item)
    return {'entries':items[-100:]}


def actor():
    """Who asked: the panel account (handed over by awg31mgr), the bot, or root at the console."""
    caller=os.environ.get('AWG31_CALLER','') or os.environ.get('SUDO_USER','')
    if caller=='awgpanel':
        name=os.environ.get('AWG31_ACTOR','')
        return name if ACCOUNT_RE.fullmatch(name) else ''
    if caller=='awgbot': return 'telegram'
    if os.environ.get('SUDO_USER'): return 'console'
    return ''


def primary_name(auth):
    name=str(auth.get('name') or 'admin')
    return name if ACCOUNT_RE.fullmatch(name) else 'admin'


def account_record(auth, name=''):
    """The credentials of one account: the main one lives at the top of auth.json, the others under 'users'."""
    name=str(name or '')
    if not name or name==primary_name(auth): return auth
    users=auth.get('users') if isinstance(auth.get('users'),dict) else {}
    record=users.get(name)
    if not ACCOUNT_RE.fullmatch(name) or not isinstance(record,dict): raise ValueError('No such account')
    return record


def account_role(auth, name=''):
    record=account_record(auth,name)
    return 'admin' if record is auth else (record.get('role') if record.get('role') in ROLES else 'viewer')


PASSWORD_COST=5          # scrypt with 16 MiB, five rounds (1.23); a record without "password_cost" has one


def password_cost(record):
    cost=record.get('password_cost',1)
    return cost if type(cost) is int and 1<=cost<=16 else 1


def _older_version_kept():
    """A version before 1.23 cannot check the stronger hash: after a rollback nobody could sign in.
    So while a snapshot of one is kept, passwords stay as that version writes them."""
    if not SNAPSHOT_TOOL.exists(): return False
    try:
        cp=subprocess.run(['python3',str(SNAPSHOT_TOOL),'list','--json'],capture_output=True,text=True,timeout=30,check=True)
        return any([int(n) for n in str(item['version']).split('.')]<[1,23,0] for item in json.loads(cp.stdout) if item.get('usable'))
    except (subprocess.SubprocessError,OSError,ValueError,KeyError,TypeError,AttributeError): return True


def _hash_password(record, new):
    salt=secrets.token_bytes(16)
    cost=1 if _older_version_kept() else PASSWORD_COST
    record['salt']=salt.hex()
    record['password_hash']=hashlib.scrypt(new.encode(),salt=salt,n=2**14,r=8,p=cost,dklen=32).hex()
    if cost>1: record['password_cost']=cost
    else: record.pop('password_cost',None)


def password_strengthen(data):
    """After a sign-in: the same password with the stronger hash. Sessions go on."""
    file=auth_file(); auth=json.loads(file.read_text()); password=str(data.get('password',''))
    record=account_record(auth,str(data.get('account','')))
    if password_cost(record)>=PASSWORD_COST or _older_version_kept() or not _password_ok(record,password): return {'ok':True,'changed':False}
    _hash_password(record,password)
    _save_auth(auth,file,rotate=False)
    return {'ok':True,'changed':True}


def _require_admin_password(auth, data):
    """Account changes: the acting account must be an administrator and type its own password."""
    who=str(data.get('actor',''))
    try: record=account_record(auth,who)
    except ValueError: raise ValueError('Incorrect password') from None
    if account_role(auth,who)!='admin': raise ValueError('Incorrect password')
    confirm_with(auth,record,data)
    return primary_name(auth) if record is auth else who


def account_set(data):
    """Create an account, or change its role or password. The main account always stays an administrator."""
    file=auth_file(); auth=json.loads(file.read_text())
    who=_require_admin_password(auth,data)
    name=str(data.get('name',''))
    if not ACCOUNT_RE.fullmatch(name): raise ValueError('Account name: 2-32 characters a-z, 0-9, . _ -, starting with a letter')
    users=auth.setdefault('users',{})
    if not isinstance(users,dict): raise ValueError('auth.json is damaged')
    role=str(data.get('role',''))
    new=str(data.get('new_password',''))
    if role and role not in ROLES: raise ValueError('Role: admin or viewer')
    if new: _check_new_password(new)
    if data.get('create'):
        if name==primary_name(auth) or name in users: raise ValueError('The account already exists')
        if len(users)>=MAX_ACCOUNTS-1: raise ValueError('At most 20 accounts')
        if not new: raise ValueError('Password must be 12-256 characters')
        record={'role':role or 'viewer','created':datetime.now(timezone.utc).isoformat(timespec='seconds')}
        _hash_password(record,new); users[name]=record
        _save_auth(auth,file,rotate=False)
        audit({'event':'account_created','target':f'{name} ({record["role"]})'})
        return {'ok':True,'name':name,'ended':False}
    record=account_record(auth,name)
    if record is auth and role and role!='admin': raise ValueError('The main account is always an administrator')
    if name==who and role and role!='admin': raise ValueError('You cannot take the administrator role from yourself')
    changes=[]
    renamed=str(data.get('new_name','') or '').strip().lower()
    if renamed and renamed!=name:
        if not ACCOUNT_RE.fullmatch(renamed): raise ValueError('Account name: 2-32 characters a-z, 0-9, . _ -, starting with a letter')
        if renamed==primary_name(auth) or renamed in users: raise ValueError('The account already exists')
        if record is auth: auth['name']=renamed
        else: users[renamed]=users.pop(name)
        changes.append('renamed to '+renamed)
    else: renamed=''
    if role and record is not auth and role!=record.get('role'): record['role']=role; changes.append('role '+role)
    if new: _hash_password(record,new); changes.append('password')
    if not changes: return {'ok':True,'name':name,'ended':False}
    _save_auth(auth,file,rotate=False)
    audit({'event':'account_changed','target':f'{name}: '+', '.join(changes)})
    # A rename alone keeps the account's sessions (the panel renames them); a new role or password ends them.
    return {'ok':True,'name':renamed or name,'renamed':renamed,'ended':any(not c.startswith('renamed') for c in changes)}


def account_delete(data):
    file=auth_file(); auth=json.loads(file.read_text())
    who=_require_admin_password(auth,data)
    name=str(data.get('name',''))
    if name==primary_name(auth): raise ValueError('The main account cannot be deleted')
    if name==who: raise ValueError('You cannot delete yourself')
    users=auth.get('users') if isinstance(auth.get('users'),dict) else {}
    if name not in users: raise ValueError('No such account')
    users.pop(name)
    _save_auth(auth,file,rotate=False)
    audit({'event':'account_deleted','target':name})
    return {'ok':True,'name':name}


PASSKEY_ID=re.compile(r'^[A-Za-z0-9_-]{22,1366}$')
PASSKEY_KEY=re.compile(r'^[A-Za-z0-9_-]{40,2048}$')
MAX_PASSKEYS=10


def passkey_add(data):
    """Store a passkey the panel has verified. Adding a way in needs the account's password."""
    file=auth_file(); root=json.loads(file.read_text())
    account=str(data.get('account','') or '')
    record=account_record(root,account)
    if not _password_ok(record,data.get('password','')): raise ValueError('Incorrect password')
    item=data.get('credential')
    if not isinstance(item,dict): raise ValueError('Invalid passkey')
    name=str(item.get('name','')).strip()[:40] or 'passkey'
    if any(ord(x)<32 for x in name): raise ValueError('Invalid passkey name')
    entry={'id':str(item.get('id','')),'key':str(item.get('key','')),'alg':item.get('alg'),'count':item.get('count',0),
           'name':name,'created':datetime.now(timezone.utc).isoformat(timespec='seconds'),'used':''}
    if not PASSKEY_ID.fullmatch(entry['id']) or not PASSKEY_KEY.fullmatch(entry['key']) or entry['alg'] not in (-7,-257) \
            or not isinstance(entry['count'],int) or not 0<=entry['count']<2**32:
        raise ValueError('Invalid passkey')
    keys=record.setdefault('passkeys',[])
    if not isinstance(keys,list): raise ValueError('auth.json is damaged')
    for other in accounts_records(root):
        if any(k.get('id')==entry['id'] for k in other.get('passkeys') or []): raise ValueError('This passkey is already registered')
    if len(keys)>=MAX_PASSKEYS: raise ValueError('At most 10 passkeys per account')
    keys.append(entry)
    _save_auth(root,file,rotate=False)
    audit({'event':'passkey_added','target':f'{account or primary_name(root)}: {name}'})
    return {'ok':True}


def accounts_records(root):
    users=root.get('users') if isinstance(root.get('users'),dict) else {}
    return [root]+[r for r in users.values() if isinstance(r,dict)]


def passkey_delete(data):
    file=auth_file(); root=json.loads(file.read_text())
    account=str(data.get('account','') or '')
    record=account_record(root,account)
    keys=record.get('passkeys') or []
    left=[k for k in keys if k.get('id')!=str(data.get('id',''))]
    if len(left)==len(keys): raise ValueError('No such passkey')
    gone=next(k for k in keys if k.get('id')==str(data.get('id','')))
    record['passkeys']=left
    _save_auth(root,file,rotate=False)
    audit({'event':'passkey_deleted','target':f'{account or primary_name(root)}: {gone.get("name","")}'})
    return {'ok':True}


def passkey_used(data):
    """After a sign-in: the new signature counter (a copied authenticator shows up as a counter going back)."""
    file=auth_file(); root=json.loads(file.read_text())
    record=account_record(root,str(data.get('account','') or ''))
    count=data.get('count')
    if not isinstance(count,int) or not 0<=count<2**32: raise ValueError('Invalid counter')
    for key in record.get('passkeys') or []:
        if key.get('id')==str(data.get('id','')):
            if count and count<=int(key.get('count') or 0): raise ValueError('The signature counter went back')
            key['count']=count; key['used']=datetime.now(timezone.utc).isoformat(timespec='seconds')
            _save_auth(root,file,rotate=False)
            return {'ok':True}
    raise ValueError('No such passkey')


SESSION_ID=re.compile(r'^[0-9a-f]{16}$')


def sessions_file():
    return auth_file().with_name('sessions.json')


def session_save(data):
    """The panel keeps its sign-ins in memory and hands them here to survive a restart: only hashes of the
    cookies' session numbers, never the numbers themselves."""
    items=data.get('sessions')
    if not isinstance(items,list) or len(items)>200: raise ValueError('Invalid sessions')
    clean=[]
    for item in items:
        if not isinstance(item,dict): raise ValueError('Invalid sessions')
        entry={'hash':str(item.get('hash','')),'account':str(item.get('account','')),'addr':str(item.get('addr',''))[:64],
               'agent':str(item.get('agent',''))[:160],'created':int(item.get('created',0) or 0),'seen':int(item.get('seen',0) or 0)}
        if not re.fullmatch(r'[0-9a-f]{64}',entry['hash']) or not ACCOUNT_RE.fullmatch(entry['account']):
            raise ValueError('Invalid sessions')
        if any(ord(x)<32 for x in entry['addr']+entry['agent']): raise ValueError('Invalid sessions')
        clean.append(entry)
    file=sessions_file()
    fd,path=tempfile.mkstemp(prefix='.awg31-sessions-',dir=file.parent)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump({'sessions':clean},fp); fp.flush(); os.fsync(fp.fileno()); os.fchmod(fp.fileno(),0o640)
        original=auth_file().stat()
        os.chown(path,original.st_uid,original.st_gid)
        os.replace(path,file)
    finally:
        Path(path).unlink(missing_ok=True)
    if data.get('ended'):
        what=str(data['ended'])[:120]
        if not any(ord(x)<32 for x in what): audit({'event':'session_ended','target':what})
    return {'ok':True,'count':len(clean)}


def session_revoke():
    """Sign out everywhere: cookies issued before this moment stop working.

    The panel is stateless (signed cookies), so logging out has to change the
    version every cookie is checked against.
    """
    file=auth_file(); auth=json.loads(file.read_text())
    _save_auth(auth,file)
    try: sessions_file().unlink(missing_ok=True)
    except OSError: pass
    audit({'event':'logout','target':'all sessions'})
    return {'ok':True}


def _store_password(auth, new, file):
    """Write a new scrypt hash atomically and expire every issued session."""
    _hash_password(auth,new)
    _save_auth(auth,file)


def _save_auth(auth, file, rotate=True):
    # Keep middleware signing key; rotate=True expires every issued session (sign out everywhere, console reset).
    if rotate or not auth.get('auth_version'): auth['auth_version']=secrets.token_hex(16)
    fd,path=tempfile.mkstemp(prefix='.awg31-auth-',dir=file.parent)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump(auth,fp);fp.flush();os.fsync(fp.fileno())
            os.fchmod(fp.fileno(),0o640)
        original=file.stat()
        os.chown(path,original.st_uid,original.st_gid)
        os.replace(path,file)
    finally:
        Path(path).unlink(missing_ok=True)


TRY_LIMIT,TRY_WINDOW=5,300


def _tries_file():
    return Path(os.environ.get('AWG31_TRIES_STATE','/run/awg31-password-tries.json'))


def _password_ok(auth, password):
    """The password of an account. A request of the panel gets five wrong ones in five minutes: a stolen session
    is not a place to guess from. A try is counted before it is checked, so many at once do not slip through."""
    if not from_service(): return _password_fits(auth,password)
    if not password: return False                  # nothing was typed: not a guess
    who=hashlib.sha256(str(auth['salt']).encode()).hexdigest()[:16]
    def tries(change):
        path=_tries_file()
        with open(path.with_suffix('.lock'),'a') as lock:
            os.fchmod(lock.fileno(),0o600)
            fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
            try: kept=json.loads(path.read_text())
            except (OSError,ValueError): kept={}
            now=time.time()
            kept={k:[t for t in v if now-TRY_WINDOW<t<=now] for k,v in kept.items() if isinstance(v,list)} if isinstance(kept,dict) else {}
            result=change(kept.setdefault(who,[]),now)
            _atomic_private_file(path,json.dumps({k:v for k,v in kept.items() if v}))
            return result
    def count(mine,now):
        if len(mine)>=TRY_LIMIT: return 0
        mine.append(now)
        return len(mine)
    number=tries(count)
    if not number: raise ValueError('Too many wrong passwords. Try again in 5 minutes or confirm with a passkey')
    if _password_fits(auth,password):
        tries(lambda mine,now: mine.clear())
        return True
    if number==TRY_LIMIT: audit({'event':'confirm_blocked','target':str(os.environ.get('AWG31_ACTOR','') or 'admin')[:40]})
    return False


def _password_fits(auth, password):
    check=hashlib.scrypt(str(password).encode(), salt=bytes.fromhex(auth['salt']), n=2**14,r=8,p=password_cost(auth),dklen=32)
    return secrets.compare_digest(check.hex(),auth['password_hash'])


def totp_counter_for(secret, code, now=None):
    """RFC 6238 (SHA-1, 30 s, 6 digits). Returns the matching time step or None; one step of clock drift is allowed."""
    import hmac, struct, time
    code=str(code).strip().replace(' ','')
    if not re.fullmatch(r'[0-9]{6}',code): return None
    key=base64.b32decode(secret,casefold=True)
    step=int((time.time() if now is None else now)//30)
    for counter in (step,step-1,step+1):
        digest=hmac.new(key,struct.pack('>Q',counter),hashlib.sha1).digest()
        offset=digest[-1]&15
        value=(struct.unpack('>I',digest[offset:offset+4])[0]&0x7fffffff)%1000000
        if secrets.compare_digest(f'{value:06d}',code): return counter
    return None


SERVICE_USERS={'awgpanel','awgbot'}


def from_service():
    """True when the request comes from the panel or the bot (through the control helper or sudo),
    False for an administrator at the root console. Neither caller can set these variables itself:
    the helper sets AWG31_CALLER from the kernel's peer credentials, sudo sets SUDO_USER."""
    return os.environ.get('AWG31_CALLER','') in SERVICE_USERS or os.environ.get('SUDO_USER','') in SERVICE_USERS


def require_panel_password(data):
    """Changes with a lasting effect ask for the panel password again when they come from the panel:
    a stolen session alone must not be enough to hand the server to somebody else's Telegram account
    or to switch off backup encryption. The root console is not asked."""
    if not from_service(): return
    try: auth=json.loads(auth_file().read_text())
    except (OSError,ValueError): raise ValueError('Cannot read the panel credentials') from None
    try: record=account_record(auth,str(os.environ.get('AWG31_ACTOR','') or ''))
    except ValueError: raise ValueError('Incorrect panel password') from None
    if record is not auth and record.get('role')!='admin': raise ValueError('Incorrect panel password')
    confirm_with(auth,record,data,'Incorrect panel password')


# ---- 1.22: how long a sign-in lives, and a passkey instead of the password for one action
ACCESS_DEFAULTS={'idle':60,'limit':24,'viewer_idle':-1,'warn':True,'bind':False,'passkey':True}
IDLE_MINUTES=(5,15,30,60,240,720)
LIMIT_HOURS=(0,8,24,168,720)                       # 0: no limit
CONFIRM_OPS=('account-set','account-delete','telegram-connect','telegram-disconnect','telegram-set','backup-encryption-set',
             'backup-encryption-change','backup-key-new','backup-key-use','backup-remote-set','metrics-set','logs-limits','logs-clean','logs-forward-set',
             'update-start','module-update-start','panel-allow-set','access-policy-set',
             'backup-export','backup-delete','backup-import','backup-restore','server-delete','snapshot-delete')
CONFIRM_TTL=180
PASSKEY_PROOF='awg31-passkey:'                     # what the panel sends in place of the password
_PROVEN=set()


def access_policy_file():
    return Path(os.environ.get('AWG31_ACCESS_POLICY') or auth_file().with_name('access-policy.json'))


def access_policy():
    """What is not written, or written wrong, is the default."""
    try: kept=json.loads(access_policy_file().read_text())
    except (OSError,ValueError): kept={}
    kept=kept if isinstance(kept,dict) else {}
    return {key:kept[key] if key in kept and _access_value(key,kept[key]) else value for key,value in ACCESS_DEFAULTS.items()}


def _access_value(key, value):
    if key in ('warn','bind','passkey'): return type(value) is bool
    if type(value) is not int: return False
    return value in {'idle':IDLE_MINUTES,'limit':LIMIT_HOURS,'viewer_idle':(-1,0)+IDLE_MINUTES}[key]    # -1: as administrators, 0: no limit


def access_policy_set(data):
    """The panel's user reads this file and cannot write it: a stolen session does not get longer by itself."""
    require_panel_password(data)
    settings=access_policy()
    given={key:data[key] for key in ACCESS_DEFAULTS if key in data}
    if not given or not all(_access_value(key,value) for key,value in given.items()): raise ValueError('Invalid access settings')
    changed=[key for key,value in given.items() if settings[key]!=value]
    settings.update(given)
    _atomic_private_file(access_policy_file(),json.dumps(settings,indent=1)+'\n',mode=0o644)
    if changed: audit({'event':'access_policy_changed','target':', '.join(f'{key} {str(settings[key]).lower()}' for key in changed)})
    return {'ok':True}


def _confirm_file():
    return Path(os.environ.get('AWG31_CONFIRM_STATE','/run/awg31-confirm.json'))


def _confirm_items(change):
    """The questions a passkey is still to answer, kept where only root reads and writes them."""
    path=_confirm_file()
    with open(path.with_suffix('.lock'),'a') as lock:
        os.fchmod(lock.fileno(),0o600)
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
        try: items=json.loads(path.read_text())
        except (OSError,ValueError): items=[]
        now=time.time()
        items=[x for x in items if isinstance(x,dict) and now<x.get('until',0)<=now+CONFIRM_TTL] if isinstance(items,list) else []
        items,result=change(items)
        _atomic_private_file(path,json.dumps(items[-50:]))
    return result


def _acting_account(auth):
    """(record, name) of the administrator who is signed in to the panel; the main one when nobody is named."""
    name=str(os.environ.get('AWG31_ACTOR','') or '')
    record=account_record(auth,name)
    return record,primary_name(auth) if record is auth else name


def confirm_begin(data):
    """A question for one action of one administrator. The passkey signs it, and confirm_with checks the answer here,
    on the root side: the panel only carries the messages and cannot say "confirmed" by itself."""
    op=str(data.get('op',''))
    if op not in CONFIRM_OPS: raise ValueError('Unsupported operation')
    if not access_policy()['passkey']: raise ValueError('Confirming with a passkey is switched off')
    auth=json.loads(auth_file().read_text())
    record,who=_acting_account(auth)
    if record is not auth and record.get('role')!='admin': raise ValueError('Incorrect password')
    keys=[k['id'] for k in record.get('passkeys') or [] if isinstance(k,dict) and k.get('id')]
    if not keys: raise ValueError('This account has no passkeys')
    challenge=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')
    item={'hash':hashlib.sha256(challenge.encode()).hexdigest(),'op':op,'who':who,'until':time.time()+CONFIRM_TTL}
    _confirm_items(lambda items:(items+[item],None))
    return {'challenge':challenge,'keys':keys,'ttl':CONFIRM_TTL}


def _webauthn():
    import importlib.util
    for path in (Path(__file__).with_name('awg31webauthn.py'),Path('/opt/awg31-panel/awg31webauthn.py')):
        if path.is_file():
            spec=importlib.util.spec_from_file_location('awg31webauthn',path)
            module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
            return module
    raise ValueError('Confirming with a passkey is switched off')


def _passkey_confirms(auth, record, who, proof):
    from urllib.parse import urlsplit
    op=os.environ.get('AWG31_OP','')
    if (op,proof) in _PROVEN: return                # one request may ask twice (telegram-set)
    if not access_policy()['passkey']: raise ValueError('Confirming with a passkey is switched off')
    wa=_webauthn()
    try:
        answer=json.loads(proof[len(PASSKEY_PROOF):])
        client=wa.unb64u(str(answer['clientDataJSON']))
        said=json.loads(client.decode())
        challenge,origin=str(said['challenge']),str(said['origin'])
        wanted=hashlib.sha256(challenge.encode()).hexdigest()
        # Whatever comes of it, a question is answered once.
        found=_confirm_items(lambda items:([x for x in items if x.get('hash')!=wanted],next((x for x in items if x.get('hash')==wanted),None)))
        site=urlsplit(origin)
        key=next((k for k in record.get('passkeys') or [] if isinstance(k,dict) and k.get('id')==str(answer['id'])),None)
        fits=bool(found) and found.get('op')==op and found.get('who')==who                   # made for this action and account
        safe=bool(site.hostname) and (site.scheme=='https' or site.scheme=='http' and site.hostname=='localhost')
        if not (fits and safe and key): raise KeyError
        key['count']=wa.verify_assertion(key,wa.unb64u(str(answer['authenticatorData'])),client,wa.unb64u(str(answer['signature'])),
                                         wa.unb64u(challenge),origin,site.hostname)
    except (ValueError,KeyError,TypeError,AttributeError,wa.WebAuthnError):
        raise ValueError('The passkey was not accepted. Try again or enter the password') from None
    key['used']=datetime.now(timezone.utc).isoformat(timespec='seconds')
    _save_auth(auth,auth_file(),rotate=False)
    _PROVEN.add((op,proof))
    audit({'event':'action_confirmed','target':f"{op}: {key.get('name','')}"[:120]})


def confirm_with(auth, record, data, wrong='Incorrect password'):
    """The password of the account, or its passkey's answer to the question made for this very action."""
    given=str(data.get('password',''))
    if given.startswith(PASSKEY_PROOF): return _passkey_confirms(auth,record,primary_name(auth) if record is auth else str(next(n for n,r in auth['users'].items() if r is record)),given)
    if not _password_ok(record,given): raise ValueError(wrong)


def require_admin(data):
    """The administrator who is signed in confirms with the own password or passkey, whoever the caller is."""
    auth=json.loads(auth_file().read_text())
    try: record,_=_acting_account(auth)
    except ValueError: raise ValueError('Incorrect password') from None
    if record is not auth and record.get('role')!='admin': raise ValueError('Incorrect password')
    confirm_with(auth,record,data)


RECOVERY_ALPHABET='abcdefghjkmnpqrstuvwxyz23456789'      # no 0/o, 1/l/i: read from paper without doubt
RECOVERY_COUNT=10


def _recovery_norm(code):
    return re.sub(r'[\s-]','',str(code)).lower()


def _recovery_hash(salt, code):
    return hashlib.sha256((salt+':'+_recovery_norm(code)).encode()).hexdigest()


def _recovery_issue(auth):
    """Ten one-time codes for a lost phone; only their salted hashes are stored."""
    codes=[]
    for _ in range(RECOVERY_COUNT):
        raw=''.join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
        codes.append(raw[:5]+'-'+raw[5:])
    salt=secrets.token_hex(16)
    auth['totp_recovery_salt']=salt
    auth['totp_recovery']=[_recovery_hash(salt,code) for code in codes]
    return codes


def totp_recovery_new(data):
    """New recovery codes (the old ones stop working): the password and a current code."""
    file=auth_file(); root=json.loads(file.read_text()); auth=account_record(root,data.get('account',''))
    if not auth.get('totp_secret'): raise ValueError('Two-factor sign-in is off')
    if not _password_ok(auth,data.get('password','')): raise ValueError('Incorrect password')
    if totp_counter_for(auth['totp_secret'],data.get('code','')) is None: raise ValueError('Incorrect code')
    codes=_recovery_issue(auth)
    _save_auth(root,file,rotate=False)
    audit({'event':'totp_recovery_new','target':str(data.get('account','') or '')})
    return {'ok':True,'recovery_codes':codes}


def totp_recovery_use(data):
    """Sign-in with a recovery code instead of the app: the password too, and every code works once."""
    file=auth_file(); root=json.loads(file.read_text()); auth=account_record(root,data.get('account',''))
    if not auth.get('totp_secret') or not auth.get('totp_recovery'): raise ValueError('No recovery codes')
    if not _password_fits(auth,data.get('password','')): raise ValueError('Incorrect password')
    code=_recovery_norm(data.get('code',''))
    if not re.fullmatch(r'[a-z0-9]{10}',code): raise ValueError('Incorrect recovery code')
    wanted=_recovery_hash(auth.get('totp_recovery_salt',''),code)
    left=[x for x in auth['totp_recovery'] if not secrets.compare_digest(x,wanted)]
    if len(left)==len(auth['totp_recovery']): raise ValueError('Incorrect recovery code')
    auth['totp_recovery']=left
    _save_auth(root,file,rotate=False)
    audit({'event':'totp_recovery_used','target':(str(data.get('account') or '')+' ' if data.get('account') else '')+f'{len(left)} left'})
    return {'ok':True,'left':len(left)}


def totp_enable(data):
    """Turn on the second factor, or replace its key: the password, a code from the new key and,
    when a key is already set, a code from the current one."""
    secret=str(data.get('secret','')).strip().upper()
    if not re.fullmatch(r'[A-Z2-7]{32}',secret): raise ValueError('Invalid TOTP secret')
    file=auth_file(); root=json.loads(file.read_text()); auth=account_record(root,data.get('account',''))
    if not _password_ok(auth,data.get('password','')): raise ValueError('Incorrect password')
    if auth.get('totp_secret'):
        if secret==auth['totp_secret']: raise ValueError('The new key must differ from the current one')
        if totp_counter_for(auth['totp_secret'],data.get('current_code','')) is None:
            raise ValueError('Incorrect code of the current key')
    if totp_counter_for(secret,data.get('code','')) is None:
        raise ValueError('The code does not match: check the clock of the server and of the phone')
    auth['totp_secret']=secret
    codes=_recovery_issue(auth)            # a new key comes with new recovery codes
    _save_auth(root,file,rotate=False)     # the panel ends this account's sessions
    audit({'event':'totp_enabled','target':str(data.get('account','') or '')})
    return {'ok':True,'recovery_codes':codes}


def totp_disable(data):
    file=auth_file(); root=json.loads(file.read_text()); auth=account_record(root,data.get('account',''))
    if not auth.get('totp_secret'): return {'ok':True}
    if not _password_ok(auth,data.get('password','')): raise ValueError('Incorrect password')
    if totp_counter_for(auth['totp_secret'],data.get('code','')) is None: raise ValueError('Incorrect code')
    for key in ('totp_secret','totp_recovery','totp_recovery_salt'): auth.pop(key,None)
    _save_auth(root,file,rotate=False)
    audit({'event':'totp_disabled','target':str(data.get('account','') or '')})
    return {'ok':True}


def totp_reset():
    """Console recovery (`sudo awg31 totp-off`): root only, not in any sudoers list."""
    file=auth_file(); auth=json.loads(file.read_text())
    for key in ('totp_secret','totp_recovery','totp_recovery_salt'): auth.pop(key,None)
    _save_auth(auth,file)
    audit({'event':'totp_disabled','target':'console reset'})
    return {'ok':True}


# ---- Telegram bot settings shown and edited in the panel (never the token) ----
def bot_config_file():
    return Path(os.environ.get('AWG31_BOT_CONFIG','/etc/awg31-bot/telegram.json'))


NOTIFY_GROUPS=('server','clients','security','backups')
TELEGRAM_PENDING_TTL=900
# The same switches as in awg31bot.py (a test keeps the two lists equal).
TELEGRAM_EVENTS={
    'server_state':'server','module':'server','kernel':'server','panel':'server',
    'client_auto':'clients','client_expiring':'clients','client_quota':'clients',
    'login':'security','login_failed':'security','password':'security','owner_export':'security',
    'totp_recovery':'security','invite':'clients','owner_limit':'clients','shared':'clients','update':'server','rotation':'server','blocking':'server','dns':'server','cert':'server',
    'backup_created':'backups','backup_failed':'backups','upload_failed':'backups','verify_failed':'backups',
    'cpu':'system','memory':'system','disk':'system',
    'allow_missing':'ports','udp_diff':'ports','fw_undo':'ports',
    'mon_down':'monitor','mon_back':'monitor','mon_poor':'monitor','mon_ip':'monitor',
}
TELEGRAM_THRESHOLDS={'cpu':90,'memory':90,'disk':90}
TELEGRAM_API='https://api.telegram.org'
TELEGRAM_PROBE=Path('/usr/local/libexec/awg31/telegram-probe.py')     # a root-owned copy of awg31bot.py
_CRON_ALIASES={'@hourly':'0 * * * *','@daily':'0 9 * * *','@weekly':'0 9 * * 1','@monthly':'0 9 1 * *',
               'daily':'0 9 * * *','weekly':'0 9 * * 1'}


def telegram_schedule(value):
    """'off' or a five-field crontab line (aliases accepted); returns the stored form."""
    text=re.sub(r'\s+',' ',str(value or 'off').strip())
    if text in ('','off'): return 'off'
    text=_CRON_ALIASES.get(text,text)
    parts=text.split(' ')
    if len(parts)!=5: raise ValueError('Report schedule: five crontab fields, e.g. 0 9 * * *')
    for part,(low,high) in zip(parts,((0,59),(0,23),(1,31),(1,12),(0,7))):
        for item in part.split(','):
            match=re.fullmatch(r'(\*|[0-9]{1,2}(?:-[0-9]{1,2})?)(?:/([0-9]{1,2}))?',item)
            if not match: raise ValueError(f'Report schedule: cannot read "{item}"')
            base,step=match.group(1),int(match.group(2) or 1)
            if base=='*': first,last=low,high
            elif '-' in base: first,last=(int(x) for x in base.split('-'))
            else: first=int(base); last=high if match.group(2) else first
            if step<1 or not low<=first<=last<=high:
                raise ValueError(f'Report schedule: "{item}" is out of range {low}-{high}')
    return text


def telegram_api_base(value):
    """Telegram or a self-hosted Bot API server. Plain http only for one on this host."""
    text=str(value or '').strip().rstrip('/')
    if not text or text==TELEGRAM_API: return TELEGRAM_API
    if len(text)>200 or not (re.fullmatch(r'https://[A-Za-z0-9.-]{1,120}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*',text)
                             or re.fullmatch(r'http://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*',text)):
        raise ValueError('API server: https://host[:port][/path], or http:// only for 127.0.0.1')
    return text


def _telegram_pending_file():
    return bot_config_file().parent/'telegram-pending.json'


def _telegram_pending_cleanup():
    """Best-effort expiry; failed cleanup cannot make the token readable."""
    path=_telegram_pending_file()
    try:
        if path.is_symlink(): path.unlink(missing_ok=True)
        elif path.is_file():
            pending=json.loads(path.read_text())
            if time.time()-float(pending['created'])>=TELEGRAM_PENDING_TTL:
                path.unlink(missing_ok=True)
    except (OSError,ValueError,KeyError,TypeError): pass


def _telegram_pending_read(setup_id):
    """Consume a single, short-lived pending setup; no secret is returned."""
    path=_telegram_pending_file()
    if path.is_symlink() or not path.is_file(): raise ValueError('Telegram setup expired; enter the token again')
    try:
        pending=json.loads(path.read_text())
        if (not hmac.compare_digest(str(pending.get('id','')),setup_id)
                or time.time()-float(pending['created'])>=TELEGRAM_PENDING_TTL):
            raise ValueError('Telegram setup expired; enter the token again')
        token=str(pending.get('token',''))
        if not re.fullmatch(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}',token):
            raise ValueError('Telegram setup expired; enter the token again')
        if not isinstance(pending.get('candidates'),dict):
            raise ValueError('Telegram setup expired; enter the token again')
        return pending
    except (OSError,ValueError,KeyError,TypeError,json.JSONDecodeError) as exc:
        raise ValueError('Telegram setup expired; enter the token again') from exc
    finally: path.unlink(missing_ok=True)


def _telegram_pending_write(pending):
    path=_telegram_pending_file()
    if path.is_symlink(): path.unlink(missing_ok=True)
    _atomic_private_file(path,json.dumps(pending)+'\n')
    os.chown(path,0,0)


def _id_list(value, limit):
    if isinstance(value,str): value=[x for x in re.split(r'[\s,;]+',value) if x]
    if not isinstance(value,list) or len(value)>limit: raise ValueError('Too many Telegram IDs')
    result=[]
    for item in value:
        if not re.fullmatch(r'[1-9][0-9]{2,14}',str(item)): raise ValueError('Telegram ID: digits only (a numeric user ID, not a @name)')
        if int(item) not in result: result.append(int(item))
    return result


def telegram_requests(raw):
    """Strangers may ask the bot for access (0.28); a granted request makes a client from this template."""
    if not isinstance(raw,dict): raise ValueError('Invalid access request settings')
    def number(key,high):
        try: value=int(raw.get(key) or 0)
        except (TypeError,ValueError): raise ValueError(f'Access requests: {key} must be a whole number') from None
        if not 0<=value<=high: raise ValueError(f'Access requests: {key} from 0 to {high}')
        return value
    server=str(raw.get('server') or '')
    if server and not re.fullmatch(r'awg(?:0|[1-9][0-9]?)',server): raise ValueError('Access requests: unknown server')
    return {'enabled':bool(raw.get('enabled')),'server':server,'days':number('days',3650),'quota_gb':number('quota_gb',100000),
            'speed':number('speed',10000),'export':raw.get('export',True) is not False}


def _requests_or_default(raw):
    try: return telegram_requests(raw if isinstance(raw,dict) else {})
    except ValueError: return telegram_requests({})


def broadcast_file():
    return Path(os.environ.get('AWG31_BOT_BROADCAST','/var/lib/awg31-bot/broadcast.json'))


def telegram_broadcast(data):
    """A message for every client owner; the bot sends it within a minute."""
    if not bot_config_file().is_file(): raise ValueError('The bot is not connected: connect it first')
    text=str(data.get('text') or '').replace('\r\n','\n').strip()
    if not text or len(text)>1000: raise ValueError('The message: 1 to 1000 characters')
    if any(ord(c)<32 and c not in '\n\t' for c in text): raise ValueError('The message has control characters')
    path=broadcast_file()
    if path.exists(): raise ValueError('The previous message has not been sent yet: wait a minute')
    path.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(path,json.dumps({'text':text,'button':bool(data.get('button'))})+'\n',mode=0o600)
    try:
        bot=pwd.getpwnam('awgbot')
        os.chown(path,bot.pw_uid,bot.pw_gid)
    except (KeyError,OSError): pass
    audit({'event':'owners_broadcast','target':f'queued, {len(text)} characters'})
    return {'ok':True,'queued':True}


def telegram_status():
    _telegram_pending_cleanup()
    file=bot_config_file()
    if not file.is_file(): return {'configured':False}
    config=json.loads(file.read_text())
    try:
        active=subprocess.run(['systemctl','is-active','awg31-bot.service'],capture_output=True,text=True,timeout=10).stdout.strip()
    except (OSError,subprocess.TimeoutExpired): active='unknown'
    try:
        enabled=subprocess.run(['systemctl','is-enabled','awg31-bot.service'],capture_output=True,text=True,timeout=10).stdout.strip()
    except (OSError,subprocess.TimeoutExpired): enabled='unknown'
    notify=config.get('notify') or {}
    groups={g:bool(notify.get(g,True)) for g in NOTIFY_GROUPS}
    chosen=config.get('events') if isinstance(config.get('events'),dict) else {}
    limits=config.get('thresholds') if isinstance(config.get('thresholds'),dict) else {}
    thresholds={}
    for key,default in TELEGRAM_THRESHOLDS.items():
        try: thresholds[key]=min(100,max(10,int(limits.get(key,default))))
        except (TypeError,ValueError): thresholds[key]=default
    try: digest=telegram_schedule(config.get('digest','off'))
    except ValueError: digest='off'
    return {'configured':True,'active':active,'enabled':enabled in ('enabled','enabled-runtime') or active=='active',
            'username':str(config.get('username','')),
            'admins':[int(x) for x in config.get('admins',[])],
            'viewers':[int(x) for x in config.get('viewers',[])],'lang':config.get('lang','ru'),
            'requests':_requests_or_default(config.get('requests')),
            'notify':groups,
            'events':{key:bool(chosen.get(key,groups.get(group,group!='ports' and key!='mon_ip'))) for key,group in TELEGRAM_EVENTS.items()},
            'thresholds':thresholds,'digest':digest,'log_alerts':config.get('log_alerts') or {},'quality':_quality_or_default(config.get('quality')),
            'monitor_options':config.get('monitor_options',{}),
            'backup_file':bool(config.get('backup_file',groups['backups'])),
            'encrypted_backups':backups_encrypted(),
            'api_base':str(config.get('api_base') or TELEGRAM_API)}


def _systemctl(*args):
    cp=subprocess.run(['systemctl',*args],capture_output=True,text=True,timeout=45,check=False)
    if cp.returncode:
        detail=(cp.stderr or cp.stdout).strip()
        # systemctl may include machine-readable command details, but never a token.
        raise ValueError('Telegram service command failed: '+detail[-200:])
    return cp.stdout


def _telegram_provision():
    """Create only the runtime account and directory; installers own units/sudoers."""
    unit=Path('/usr/local/libexec/awg31/scripts/awg31-bot.service')
    if not unit.is_file(): unit=Path('/etc/systemd/system/awg31-bot.service')
    if not unit.is_file(): raise ValueError('Telegram bot service template is not installed')
    cp=subprocess.run(['id','awgbot'],capture_output=True,timeout=10,check=False)
    if cp.returncode:
        cp=subprocess.run(['useradd','--system','--no-create-home','--home','/nonexistent','--shell',
                           '/usr/sbin/nologin','awgbot'],capture_output=True,text=True,timeout=30,check=False)
        if cp.returncode: raise ValueError('Could not create the Telegram service account')
    directory=bot_config_file().parent
    directory.mkdir(parents=True,mode=0o750,exist_ok=True)
    group=pwd.getpwnam('awgbot').pw_gid
    os.chown(directory,0,group);os.chmod(directory,0o750)
    if Path('/opt/awg31-panel/.venv').is_dir():
        # The bot imports the same pinned packages; its configuration stays root:awgbot.
        subprocess.run(['chmod','-R','o+rX','/opt/awg31-panel/.venv'],check=True,timeout=60)
    if shutil.which('getent') and subprocess.run(['getent','group','awg31ctl'],capture_output=True,check=False).returncode==0:
        subprocess.run(['usermod','-a','-G','awg31ctl','awgbot'],check=True,timeout=30)
    target=Path('/etc/systemd/system/awg31-bot.service')
    _atomic_private_file(target,unit.read_text(),mode=0o644)
    os.chown(target,0,0)
    _telegram_install_bot_sudoers()
    _systemctl('daemon-reload')
    _systemctl('enable','awg31-bot.service')
    return group


def _telegram_install_bot_sudoers():
    """Keep the helper's dynamically parsed allowlist in sync with bot access."""
    import shutil
    manager='/usr/local/sbin/awg31mgr'
    commands=('servers','server-start','server-stop','server-restart','list','add','download','enable',
              'disable','delete','client-policy','diagnostics','backup-create','backup-list',
              'backup-export-encrypted','audit','audit-list')
    target=Path('/etc/sudoers.d/awg31-bot')
    if not target.parent.is_dir() or not shutil.which('visudo'):
        raise ValueError('sudo with visudo is required to connect the Telegram bot')
    temporary=target.with_name('.awg31-bot-'+secrets.token_hex(8))
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o440)
    try:
        with os.fdopen(fd,'w') as fp:
            fp.write('awgbot ALL=(root) NOPASSWD: '+', '.join(f'{manager} {op}' for op in commands)+'\n')
            fp.flush();os.fsync(fp.fileno())
        cp=subprocess.run(['visudo','-cf',str(temporary)],capture_output=True,text=True,timeout=30,check=False)
        if cp.returncode: raise ValueError('Could not validate Telegram sudo permissions')
        os.chown(temporary,0,0);os.replace(temporary,target)
    finally:
        temporary.unlink(missing_ok=True)


def _restore_bot(pending, config, previous=None, ownership=None):
    """Best-effort rollback after discovery or service startup failed."""
    if config is not None:
        try:
            if previous is None:
                config.unlink(missing_ok=True)
            else:
                _atomic_private_file(config,previous,mode=0o640)
                if ownership is not None: os.chown(config,*ownership)
        except OSError:
            # Return the original startup error; remain conservative and do not
            # start a service whose secret could not be restored.
            return
    if pending:
        subprocess.run(['systemctl','start','awg31-bot.service'],capture_output=True,
                       timeout=30,check=False)


def _telegram_service(data):
    lang=str(data.get('lang','ru'))
    if lang not in ('ru','en'): raise ValueError('Language: ru or en')
    notify=data.get('notify',{})
    if not isinstance(notify,dict): raise ValueError('Invalid notification settings')
    return lang,{group:bool(notify.get(group,False)) for group in NOTIFY_GROUPS}


def telegram_connect(data):
    """Discovery stores a root-only pending setup; confirmation sends only its ID."""
    if data.get('cancel') is True:
        _telegram_pending_file().unlink(missing_ok=True)
        return {'ok':True,'cancelled':True}
    confirming=data.get('confirm') is True
    pending=None
    if not confirming:
        require_panel_password(data)
        try: _telegram_pending_file().unlink(missing_ok=True)
        except OSError as exc: raise ValueError('Could not reset the pending Telegram setup') from exc
    if confirming:
        setup_id=str(data.get('setup_id',''))
        if not re.fullmatch(r'[a-f0-9]{64}',setup_id): raise ValueError('Invalid Telegram setup ID')
        pending=_telegram_pending_read(setup_id)
        token=pending['token']
        username=str(pending['username'])
        lang=str(pending['lang'])
        notify=pending['notify']
        valid=pending['candidates']
    else:
        token=str(data.get('token','')).strip()
        if not re.fullmatch(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}',token):
            raise ValueError('Invalid Telegram token format')
        lang,notify=_telegram_service(data)
    # Administrator IDs typed in the form (as in 3x-ui): the bot is connected at once.
    # Without them the bot looks for the private /start message and asks to confirm the sender.
    direct=[] if confirming else _id_list(str(data.get('admins','') or ''),20)
    if not direct and data.get('admins') not in (None,'') and not confirming:
        raise ValueError('Telegram ID: digits only (a numeric user ID, not a @name)')
    config=bot_config_file()
    existing=bool(config.is_file())
    if config.is_symlink(): raise ValueError('Invalid Telegram configuration file')
    # Keep the exact previous secret only in root memory until the new service
    # is known to be active; restore it if the replacement cannot start.
    previous=config.read_text() if existing else None
    ownership=None
    if existing:
        stat=config.stat(); ownership=(stat.st_uid,stat.st_gid)
    import sys
    python=Path(sys.executable)
    bot=TELEGRAM_PROBE
    if not bot.is_file():
        raise ValueError('Telegram setup helper is not installed; run scripts/upgrade-core.sh')
    if not confirming:
        cp=subprocess.run([str(python),str(bot),'check-token'],input=token+'\n',text=True,capture_output=True,timeout=40,check=False)
        if cp.returncode:
            raise ValueError('Telegram did not accept the token or api.telegram.org is unreachable')
        username=cp.stdout.strip()
        if not re.fullmatch(r'[A-Za-z0-9_]{1,32}',username): raise ValueError('Invalid response from Telegram')
    if existing and not confirming:
        _systemctl('stop','awg31-bot.service')
    try:
        if not confirming and not direct:
            cp=subprocess.run([str(python),str(bot),'list-candidates'],input=token+'\n',text=True,capture_output=True,timeout=40,check=False)
            if cp.returncode:
                raise ValueError('Could not check the private /start message; try again')
            candidates=json.loads(cp.stdout)
            if not isinstance(candidates,list): raise ValueError('Invalid Telegram administrator response')
            valid={}
            for item in candidates:
                if not isinstance(item,dict) or not re.fullmatch(r'[1-9][0-9]{2,14}',str(item.get('id',''))): continue
                valid[str(item['id'])]=str(item.get('label',''))[:100]
            if existing: _systemctl('start','awg31-bot.service')
            setup_id=secrets.token_hex(32)
            _telegram_pending_write({'id':setup_id,'token':token,'username':username,'lang':lang,
                                    'notify':notify,'candidates':valid,'created':time.time()})
            return {'ok':True,'pending':True,'setup_id':setup_id,'expires':TELEGRAM_PENDING_TTL,
                    'username':username,'candidates':[{'id':int(key),'label':value} for key,value in valid.items()]}
        if direct:
            admins=direct
        else:
            admin=str(data.get('admin_id',''))
            if admin not in valid:
                raise ValueError('Select the administrator who sent /start in a private chat')
            admins=[int(admin)]
        group=_telegram_provision()
        viewers=[]
        digest='off'
        if existing:
            old=json.loads(previous)
            viewers=[x for x in _id_list(old.get('viewers',[]),20) if x not in admins]
            try: digest=telegram_schedule(old.get('digest','off'))
            except ValueError: digest='off'
        settings={'token':token,'admins':admins,'viewers':viewers,'lang':lang,'notify':notify,'digest':digest,
                  'username':username}
        if existing:                    # a new token keeps the notification choices made in the panel
            for key in ('events','thresholds','backup_file','api_base','monitor_options'):
                if key in old: settings[key]=old[key]
        _atomic_private_file(config,json.dumps(settings,indent=1)+'\n',mode=0o640)
        os.chown(config,0,group)
        _systemctl('restart','awg31-bot.service')
        active=_systemctl('is-active','awg31-bot.service').strip()
        if active!='active': raise ValueError('Telegram bot did not start; check journalctl -u awg31-bot.service')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,json.JSONDecodeError):
        # A failure after confirmation must erase the pending token.
        if confirming: _telegram_pending_file().unlink(missing_ok=True)
        _restore_bot(existing,config,previous,ownership)
        raise
    audit({'event':'telegram_changed','target':f'connected @{username}, '+('administrators entered' if direct else 'administrator confirmed')})
    return {'ok':True,'username':username}



def telegram_disconnect(data=None):
    require_panel_password(data or {})
    _systemctl('disable','--now','awg31-bot.service')
    config=bot_config_file()
    if config.is_symlink(): raise ValueError('Invalid Telegram configuration file')
    config.unlink(missing_ok=True)
    _telegram_pending_file().unlink(missing_ok=True)
    sudoers=Path('/etc/sudoers.d/awg31-bot')
    if sudoers.is_symlink(): raise ValueError('Invalid Telegram sudoers file')
    sudoers.unlink(missing_ok=True)
    state=Path('/var/lib/awg31-bot')
    if state.is_dir() and not state.is_symlink(): shutil.rmtree(state)
    audit({'event':'telegram_changed','target':'disconnected; token removed'})
    return {'ok':True}


def validate_link_preferences(opts):
    if not isinstance(opts,dict):
        raise ValueError('Invalid notification settings')
    base = {k:v for k,v in opts.items() if k not in ('grouping','mute','insight')}
    if (set(base)!={'addr','lan','hs','others','recovery','link','url'}
            or any(type(v) is not bool for k,v in base.items() if k!='url')
            or not isinstance(base['url'],str) or len(base['url'])>200
            or (base['url'] and not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',base['url']))
            or (base['link'] and not base['url'])):
        raise ValueError('Invalid notification settings')
    if 'grouping' in opts:
        g = opts['grouping']
        flags = {'enabled','down','poor','full','partial'}
        if (not isinstance(g,dict) or set(g)!=flags|{'count','window'} or any(type(g[k]) is not bool for k in flags)
                or type(g['count']) is not int or not 2<=g['count']<=100 or type(g['window']) is not int
                or g['window'] not in (30,60,120,300) or g['enabled'] and not (g['down'] or g['poor'])):
            raise ValueError('Invalid notification grouping')
    if 'insight' in opts:
        extra = opts['insight']
        if not isinstance(extra,dict) or set(extra)!={'mass','worse'} or any(type(v) is not bool for v in extra.values()):
            raise ValueError('Invalid notification settings')
    mute = opts.get('mute',{})
    if mute!={}:
        if (not isinstance(mute,dict) or set(mute)!={'scope','until','iface','name'}
                or mute['scope'] not in ('all','server','group','client')
                or type(mute['until']) is not int or not time.time()<mute['until']<253402300800
                or not isinstance(mute['iface'],str) or not isinstance(mute['name'],str)
                or mute['scope']!='all' and not re.fullmatch(r'awg[0-9]{1,2}',mute['iface'])
                or mute['scope'] in ('client','group') and (not mute['name'].isprintable() or not 1<=len(mute['name'])<=64)):
            raise ValueError('Invalid reminder pause')


def _bot_config_write(file,config):
    original=file.stat()
    fd,path=tempfile.mkstemp(prefix='.telegram-',dir=file.parent)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump(config,fp,indent=1);fp.flush();os.fsync(fp.fileno())
            os.fchmod(fp.fileno(),0o640)
        os.chown(path,original.st_uid,original.st_gid)
        os.replace(path,file)
    finally:
        Path(path).unlink(missing_ok=True)


# ---- 1.19: the report on link quality, for the bot's administrators
QUALITY_PARTS=('totals','attention','better','csv')


def quality_settings(raw):
    if not isinstance(raw,dict): raise ValueError('Invalid notification settings')
    group=raw.get('group','')
    if raw.get('days',7) not in (7,30) or not isinstance(group,str) or len(group)>64 or (group and not group.isprintable()):
        raise ValueError('Invalid notification settings')
    result={'enabled':raw.get('enabled') is True,'schedule':telegram_schedule(raw.get('schedule') or '0 9 * * 1'),
            'days':raw.get('days',7),'group':group,**{k:raw.get(k,k!='csv') is True for k in QUALITY_PARTS}}
    if result['schedule']=='off': raise ValueError('Report schedule: five crontab fields, e.g. 0 9 * * *')
    if not any(result[k] for k in QUALITY_PARTS): raise ValueError('Choose at least one part of the report')
    return result


def _quality_or_default(raw):
    try: return quality_settings(raw if isinstance(raw,dict) else {})
    except ValueError: return quality_settings({})


def telegram_quality(data):
    """Save the settings of the report, or ask the bot to send it now (within a minute)."""
    file=bot_config_file()
    if not file.is_file(): raise ValueError('The bot is not connected: connect it first')
    settings=quality_settings(data.get('settings'))
    if data.get('send'):
        audit({'event':'quality_report','target':'queued'})
        return bot_queue('quality-now.json',settings)
    config=json.loads(file.read_text())
    config['quality']=settings
    _bot_config_write(file,config)
    subprocess.run(['systemctl','try-restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    audit({'event':'telegram_changed','target':'quality report '+(settings['schedule'] if settings['enabled'] else 'off')})
    return {'ok':True}


def telegram_set(data):
    file=bot_config_file()
    if not file.is_file(): raise ValueError('The bot is not connected: connect it first')
    config=json.loads(file.read_text())
    admins=_id_list(data.get('admins',config.get('admins',[])),10)
    if not admins: raise ValueError('At least one administrator is required')
    viewers=[x for x in _id_list(data.get('viewers',config.get('viewers',[])),20) if x not in admins]
    # Who may control the bot is a lasting way into the server: changing it needs the panel password.
    if sorted(admins)!=sorted(int(x) for x in config.get('admins',[])) or \
       sorted(viewers)!=sorted(int(x) for x in config.get('viewers',[])):
        require_panel_password(data)
    lang=str(data.get('lang',config.get('lang','ru')))
    if lang not in ('ru','en'): raise ValueError('Language: ru or en')
    digest=telegram_schedule(data.get('digest',config.get('digest','off')))
    old_groups={g:bool((config.get('notify') or {}).get(g,True)) for g in NOTIFY_GROUPS}
    events=config.get('events') if isinstance(config.get('events'),dict) else {}
    events={key:bool(events.get(key,old_groups.get(group,group!='ports' and key!='mon_ip'))) for key,group in TELEGRAM_EVENTS.items()}
    if 'events' in data:
        if not isinstance(data['events'],dict): raise ValueError('Invalid notification settings')
        events={key:bool(data['events'].get(key,False)) for key in TELEGRAM_EVENTS}
    elif 'notify' in data:                     # the older form: one switch per group
        if not isinstance(data['notify'],dict): raise ValueError('Invalid notification settings')
        events={key:bool(data['notify'].get(group,False)) if group in NOTIFY_GROUPS else events[key]
                for key,group in TELEGRAM_EVENTS.items()}
    thresholds=dict(TELEGRAM_THRESHOLDS)
    if isinstance(config.get('thresholds'),dict): thresholds.update(config['thresholds'])
    if 'thresholds' in data:
        if not isinstance(data['thresholds'],dict): raise ValueError('Invalid thresholds')
        thresholds.update(data['thresholds'])
    for key in TELEGRAM_THRESHOLDS:
        try: thresholds[key]=int(thresholds[key])
        except (TypeError,ValueError): raise ValueError('Thresholds: whole percent from 10 to 100') from None
        if not 10<=thresholds[key]<=100: raise ValueError('Thresholds: whole percent from 10 to 100')
    thresholds={key:thresholds[key] for key in TELEGRAM_THRESHOLDS}
    stored_api=str(config.get('api_base') or TELEGRAM_API)
    api_base=stored_api
    if 'api_base' in data:                     # an unchanged address is kept as it is, even an older free-form one
        wanted=str(data.get('api_base') or '').strip().rstrip('/') or TELEGRAM_API
        if wanted!=stored_api.rstrip('/'): api_base=telegram_api_base(wanted)
    token=str(data.get('token') or '').strip()
    # Where the token is sent and the token itself are as lasting as who the administrators are.
    if api_base!=stored_api or token:
        require_panel_password(data)
    if token:
        if not re.fullmatch(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}',token): raise ValueError('Invalid Telegram token format')
        import sys
        probe=TELEGRAM_PROBE
        if not probe.is_file(): raise ValueError('Telegram setup helper is not installed; run scripts/upgrade-core.sh')
        cp=subprocess.run([sys.executable,str(probe),'check-token'],input=token+'\n',text=True,capture_output=True,
                          timeout=40,check=False,env={**os.environ,'AWG31_TELEGRAM_API':api_base})
        username=cp.stdout.strip()
        if cp.returncode or not re.fullmatch(r'[A-Za-z0-9_]{1,32}',username):
            raise ValueError('Telegram did not accept the new token, or the API server is unreachable')
        config.update(token=token,username=username)
    enabled=data.get('enabled',True) is not False
    if 'monitor_options' in data:
        opts = data['monitor_options']
        validate_link_preferences(opts)
        config['monitor_options'] = opts
    if 'requests' in data:
        config['requests']=telegram_requests(data['requests'])
    config.update({'admins':admins,'viewers':viewers,'lang':lang,'digest':digest,'events':events,
                   'thresholds':thresholds,'backup_file':bool(data.get('backup_file',config.get('backup_file',old_groups['backups']))),
                   # Group switches stay for older tools: on while any event of the group is on.
                   'notify':{g:any(on for key,on in events.items() if TELEGRAM_EVENTS[key]==g) for g in NOTIFY_GROUPS}})
    if api_base==TELEGRAM_API: config.pop('api_base',None)
    else: config['api_base']=api_base
    _bot_config_write(file,config)
    if enabled:
        subprocess.run(['systemctl','enable','awg31-bot.service'],capture_output=True,timeout=30,check=False)
        subprocess.run(['systemctl','restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    else:
        subprocess.run(['systemctl','disable','--now','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    detail=f'{len(admins)} admin(s), {len(viewers)} viewer(s)'+('' if enabled else ', bot switched off')
    if token: detail+=f', new token @{config.get("username","")}'
    audit({'event':'telegram_changed','target':detail})
    return {'ok':True}


def telegram_test(data=None):
    """Send the test message to every administrator with the saved settings."""
    if not bot_config_file().is_file(): raise ValueError('The bot is not connected: connect it first')
    import sys
    probe=TELEGRAM_PROBE
    if not probe.is_file(): raise ValueError('Telegram setup helper is not installed; run scripts/upgrade-core.sh')
    cp=subprocess.run([sys.executable,str(probe),'send-test'],capture_output=True,text=True,timeout=60,check=False,
                      env={**os.environ,'AWG31_BOT_CONFIG':str(bot_config_file())})
    if cp.returncode:
        raise ValueError('Telegram did not deliver the message: check the token, the API server and that every '
                         'administrator has sent /start to the bot')
    return {'ok':True}


# ---- Backup encryption: one passphrase, standard OpenPGP symmetric encryption ----
def backup_key_file():
    return Path(os.environ.get('AWG31_BACKUP_KEY','/etc/awg31-panel/backup-passphrase'))


def backup_recipient_file():
    """1.25: the public half of a backup key. While it exists, backups are sealed with it and the server cannot open them."""
    return backup_key_file().with_name('backup-recipient.asc')


def backups_encrypted(): return backup_recipient_file().is_file() or backup_key_file().is_file()


def backup_encryption():
    if not backup_recipient_file().is_file(): return {'enabled':backup_key_file().is_file()}
    return {'enabled':True,'key':_key_id(backup_recipient_file().read_text())}


@contextmanager
def _gpg_home():
    """gpg with a home of its own in memory: a private key that passes through never reaches the disk."""
    room='/run' if os.access('/run',os.W_OK) else None
    home=tempfile.mkdtemp(prefix='awg31-key-',dir=room)
    try:
        def call(*args,input=None):
            cp=subprocess.run(['gpg','--homedir',home,'--batch','--yes','--quiet','--no-tty','--pinentry-mode','loopback','--passphrase','',
                               '--trust-model','always',*args],input=input,capture_output=True,timeout=120,check=False)
            if cp.returncode: raise ValueError('gpg failed: '+cp.stderr.decode('utf-8','replace').strip()[-200:])
            return cp.stdout
        yield call
    finally:
        subprocess.run(['gpgconf','--homedir',home,'--kill','all'],capture_output=True,timeout=20,check=False)
        shutil.rmtree(home,ignore_errors=True)               # the agent removes its sockets meanwhile


def _key_id(text):
    """The id of the part of a key that encrypts: a sealed archive names the same one."""
    with _gpg_home() as gpg:
        rows=[line.split(':') for line in gpg('--with-colons','--import-options','show-only','--import',input=text.encode()).decode().splitlines()]
    found=[row[4] for row in rows if row[0] in ('sub','ssb') and 'e' in row[11]]
    if len(found)!=1: raise ValueError('This is not a backup key')
    return found[0]


def _sealed_for(path):
    """The id of the key an archive is sealed with, '' for a passphrase or no encryption."""
    with open(path,'rb') as file: head=file.read(16)
    at={0x84:2,0x85:3,0xc1:2}.get(head[0] if head else 0)          # an OpenPGP packet "session key for a public key"
    return head[at+1:at+9].hex().upper() if at and len(head)>at+9 and head[at]==3 else ''


def _seal(source, target):
    if backup_recipient_file().is_file():
        with _gpg_home() as gpg:
            gpg('--cipher-algo','AES256','--recipient-file',str(backup_recipient_file()),'--output',str(target),'--encrypt',str(source))
    else: _gpg(['--symmetric','--cipher-algo','AES256','--output',str(target),str(source)])
    os.chmod(target,0o600)


def _sealed_file(): return backup_dir().parent/'sealed.json'


def _sealed_state():
    try: data=json.loads(_sealed_file().read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def _sealed_note(name, fault):
    """What is known of an archive that the server cannot open: the fault found before the sealing, and its sum."""
    kept={k:v for k,v in _sealed_state().items() if (backup_dir()/k).is_file()}
    kept[name]={'sha256':hashlib.sha256((backup_dir()/name).read_bytes()).hexdigest(),'fault':fault}
    _atomic_private_file(_sealed_file(),json.dumps(kept)+'\n')


KEY_RECIPE=b"""%no-protection
Key-Type: RSA
Key-Length: 4096
Key-Usage: sign
Subkey-Type: RSA
Subkey-Length: 4096
Subkey-Usage: encrypt
Name-Real: AWG31 backup
Expire-Date: 0
%commit
"""


def backup_key_new(data):
    """A new pair of keys. The private one is given out once and not kept; nothing changes until it comes back (backup_key_use)."""
    require_panel_password(data)
    if not shutil_which('gpg'): raise ValueError('gpg is not installed: install the gnupg package first')
    with _gpg_home() as gpg:
        # RSA, not the default curve: gpg of Ubuntu 26.04 does not decrypt with an imported cv25519 key ("Bad secret key").
        # Without the newer AEAD format in the preferences: gpg 2.2 has to open the archives too.
        gpg('--default-preference-list','AES256 AES192 AES SHA512 SHA384 SHA256 ZLIB BZIP2 ZIP Uncompressed','--generate-key',input=KEY_RECIPE)
        public=gpg('--armor','--export').decode(); private=gpg('--armor','--export-secret-keys').decode()
    if 'PRIVATE KEY' not in private: raise ValueError('gpg failed: no key was made')
    file=backup_recipient_file(); file.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(file.with_suffix('.new'),public)
    number=_key_id(public)
    return {'ok':True,'key':number,'name':f'awg31-backup-key-{number}.asc','private':private}


def backup_key_use(data):
    """Turns the key on: whoever turns it on shows that the private half was kept. What a passphrase or no
    encryption protected on this server is sealed with the key, and the passphrase is removed."""
    require_panel_password(data)
    waiting=backup_recipient_file().with_suffix('.new')
    if not waiting.is_file(): raise ValueError('Download a new key first')
    text=str(data.get('key',''))
    if 'PRIVATE KEY BLOCK' not in text or len(text)>20000: raise ValueError('This is not a backup key')
    probe=secrets.token_bytes(16)
    try:
        with _gpg_home() as gpg: sealed=gpg('--recipient-file',str(waiting),'--encrypt',input=probe)
        with _gpg_home() as gpg:                                     # a home that never saw the key, as at a restore
            gpg('--import',input=text.encode())
            fits=gpg('--decrypt',input=sealed)==probe
    except ValueError: fits=False
    if not fits: raise ValueError('This file does not fit the key that was downloaded last')
    number=_key_id(waiting.read_text())
    directory=backup_dir(); ready,skipped=[],[]
    try:
        for archive in sorted(p for p in directory.glob('awg31-*.tar.gz*') if VALID_BACKUP.fullmatch(p.name) and p.is_file() and not p.is_symlink()) if directory.is_dir() else []:
            if _sealed_for(archive): skipped.append(archive.name); continue                # an earlier key: only its owner can open it
            try: plain=_gpg(['--decrypt',str(archive)]) if archive.name.endswith('.gpg') else archive.read_bytes()
            except (ValueError,OSError): skipped.append(archive.name); continue
            target=archive.with_name(archive.name.removesuffix('.gpg')+'.gpg.new')
            with _gpg_home() as gpg:
                target.write_bytes(gpg('--cipher-algo','AES256','--recipient-file',str(waiting),'--encrypt',input=plain))
            os.chmod(target,0o600); ready.append((target,archive))
        for target,archive in ready:
            os.replace(target,target.with_suffix(''))
            if not archive.name.endswith('.gpg'): archive.unlink()
            _sealed_note(target.with_suffix('').name,None)
        os.replace(waiting,backup_recipient_file())
        os.chown(backup_recipient_file(),0,0)
    except Exception:
        for target,_ in ready: target.unlink(missing_ok=True)
        raise
    backup_key_file().unlink(missing_ok=True)
    audit({'event':'backup_encryption_changed','target':f'key {number}, {len(ready)} re-encrypted'})
    return {'ok':True,'enabled':True,'key':number,'reencrypted':len(ready),'skipped':skipped}


def backup_encryption_set(data):
    """Enable/disable encryption. The passphrase stays root-readable only."""
    file=backup_key_file()
    require_panel_password(data)
    # Keep the CLI's off flag; accept the web form's boolean as its equivalent.
    off=data.get('off') is True or data.get('enabled') is False
    if off:
        if file.is_symlink(): raise ValueError('Invalid backup passphrase file')
        file.unlink(missing_ok=True)
        backup_recipient_file().unlink(missing_ok=True)
        audit({'event':'backup_encryption_changed','target':'off'})
        return {'ok':True,'enabled':False}
    # Only invocations explicitly marked as panel requests are restricted to
    # enabling encryption. Direct root-console calls keep their old behavior.
    if data.get('enabled') is True and (file.exists() or file.is_symlink() or backup_recipient_file().exists()):
        raise ValueError('Backup encryption is already enabled: use "backup-encryption change" from the root console')
    if not shutil_which('gpg'): raise ValueError('gpg is not installed: install the gnupg package first')
    passphrase,generated=_new_passphrase(data)
    file.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(file,passphrase+'\n')
    os.chown(file,0,0)
    backup_recipient_file().unlink(missing_ok=True)                 # the console goes back from a key to a passphrase
    audit({'event':'backup_encryption_changed','target':'on'})
    return {'ok':True,'enabled':True,'passphrase':passphrase if generated else None}


def shutil_which(name):
    import shutil
    return shutil.which(name)


def _gpg(args, *, input=None, key=None):
    """gpg with a throw-away home: the panel's sandbox hides /root."""
    with tempfile.TemporaryDirectory(prefix='awg31-gpg-') as home:
        cp=subprocess.run(['gpg','--homedir',home,'--batch','--yes','--quiet','--no-tty','--pinentry-mode','loopback',
                           '--passphrase-file',str(key or backup_key_file()),*args],input=input,capture_output=True,timeout=120,check=False)
    if cp.returncode: raise ValueError('gpg failed: '+cp.stderr.decode('utf-8','replace').strip()[-200:])
    return cp.stdout


def _new_passphrase(data):
    passphrase=str(data.get('passphrase','') or '')
    generated=not passphrase
    if generated:
        passphrase='-'.join(secrets.token_hex(3) for _ in range(6))
    if len(passphrase)<16 or len(passphrase)>200 or any(ord(c)<32 for c in passphrase):
        raise ValueError('Passphrase: 16-200 characters, one line')
    return passphrase,generated


def backup_encryption_change(data):
    """A new passphrase, and every archive the current one opens is re-encrypted with it.
    From the panel it needs the panel password.

    Nothing is replaced until every archive has been re-encrypted, so a failure
    half-way leaves the old passphrase and the old archives fully intact.
    """
    require_panel_password(data)
    file=backup_key_file()
    if backup_recipient_file().is_file(): raise ValueError('Backups are sealed with a key: there is no passphrase to change')
    if not file.is_file(): raise ValueError('Backup encryption is off: use "backup-encryption on"')
    passphrase,generated=_new_passphrase(data)
    directory=backup_dir()
    archives=sorted(p for p in directory.glob('awg31-*.tar.gz.gpg') if VALID_BACKUP.fullmatch(p.name)) if directory.is_dir() else []
    new_key=file.with_name(file.name+'.new')
    _atomic_private_file(new_key,passphrase+'\n')
    ready,skipped=[],[]
    try:
        for archive in archives:
            try: plain=_gpg(['--decrypt',str(archive)])
            except ValueError:
                skipped.append(archive.name)          # sealed with some earlier passphrase: left as it is
                continue
            target=archive.with_name(archive.name+'.new')
            _gpg(['--symmetric','--cipher-algo','AES256','--output',str(target),'-'],input=plain,key=new_key)
            os.chmod(target,0o600)
            ready.append((target,archive))
        for target,archive in ready: os.replace(target,archive)
        os.replace(new_key,file)
    except Exception:
        for target,_ in ready: target.unlink(missing_ok=True)
        new_key.unlink(missing_ok=True)
        raise
    audit({'event':'backup_encryption_changed','target':f'passphrase changed, {len(ready)} re-encrypted'})
    return {'ok':True,'reencrypted':len(ready),'skipped':skipped,'passphrase':passphrase if generated else None}


# ---- Copies outside the server: S3-compatible storage or SFTP. Encrypted archives only. ----
def remote_file():
    return Path(os.environ.get('AWG31_BACKUP_REMOTE','/etc/awg31-panel/backup-remote.json'))


def _remote():
    file=remote_file()
    if not file.is_file(): return None
    return json.loads(file.read_text())


def _remote_target(remote):
    if remote['type']=='s3': return f"s3://{remote['bucket']}/{remote.get('prefix','')} ({remote['endpoint']})"
    return f"sftp://{remote['user']}@{remote['host']}:{remote['port']}{remote['path']}"


def backup_remote_status():
    """What the panel shows and fills its form with (0.43); never the S3 secret key or the SSH private key."""
    remote=_remote()
    if not remote: return {'configured':False}
    shown={k:remote[k] for k in ('endpoint','region','bucket','prefix','host','port','user','path') if k in remote}
    result={'configured':True,'type':remote['type'],'target':_remote_target(remote),**shown}
    public=remote_file().with_name('backup-remote.key.pub')
    if remote['type']=='sftp' and public.is_file(): result['public_key']=public.read_text().strip()[:600]
    return result


def backup_remote_set(data):
    """From the root console, or from the panel with the panel password (0.43). S3 keys and the SFTP private key
    never leave the server: the panel can replace the S3 secret but not read it."""
    require_panel_password(data)
    file=remote_file()
    if data.get('off') is True:
        file.unlink(missing_ok=True)
        audit({'event':'backup_remote_changed','target':'off'})
        return {'ok':True,'configured':False}
    if not backups_encrypted():
        raise ValueError('Turn on backup encryption first (backup-encryption on): only encrypted archives leave the server')
    kind=str(data.get('type',''))
    def field(name,pattern,default=None):
        value=str(data.get(name,default if default is not None else '')).strip()
        if not re.fullmatch(pattern,value): raise ValueError(f'Invalid value: {name}')
        return value
    if kind=='s3' and data.get('keep_secret') is True:
        # An edit from the panel without retyping the keys: the empty ones stay as saved (the panel never sees them).
        before=_remote() or {}
        for name in ('access_key','secret_key'):
            if not str(data.get(name,'')).strip():
                if before.get('type')!='s3' or not before.get(name): raise ValueError(f'Invalid value: {name}')
                data={**data,name:before[name]}
    if kind=='s3':
        remote={'type':'s3','endpoint':field('endpoint',r'https?://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?').rstrip('/'),
                'region':field('region',r'[a-z0-9-]{1,40}','us-east-1'),'bucket':field('bucket',r'[a-z0-9][a-z0-9.-]{1,62}'),
                'prefix':field('prefix',r'(?:[A-Za-z0-9._-]+/)*',''),
                'access_key':field('access_key',r'[A-Za-z0-9+/=_-]{3,128}'),'secret_key':field('secret_key',r'[\x21-\x7e]{8,256}')}
        result={'ok':True,'configured':True}
    elif kind=='sftp':
        if not shutil_which('sftp') or not shutil_which('ssh-keygen'): raise ValueError('The OpenSSH client is not installed')
        remote={'type':'sftp','host':field('host',r'[A-Za-z0-9][A-Za-z0-9.:-]{0,252}'),'port':int(field('port',r'[0-9]{1,5}','22')),
                'user':field('user',r'[a-z_][a-z0-9_.-]{0,31}'),'path':field('path',r'/(?:[A-Za-z0-9._-]+/?)*','/')}
        if not 1<=remote['port']<=65535: raise ValueError('Invalid value: port')
        key=file.with_name('backup-remote.key')
        if not key.is_file():
            cp=subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-C','awg31-backup','-f',str(key)],capture_output=True,text=True,timeout=30)
            if cp.returncode: raise ValueError('ssh-keygen failed: '+cp.stderr.strip()[-200:])
            os.chmod(key,0o600)
        result={'ok':True,'configured':True,'public_key':key.with_name(key.name+'.pub').read_text().strip()}
    else:
        raise ValueError('Storage type: s3 or sftp')
    _atomic_private_file(file,json.dumps(remote,indent=1)+'\n')
    audit({'event':'backup_remote_changed','target':_remote_target(remote)[:110]})
    result['target']=_remote_target(remote)
    return result


def s3_authorization(method,host,path,headers,payload_hash,region,access_key,secret_key,amz_date):
    """AWS Signature Version 4 for one S3 request without a query string. Returns the Authorization header."""
    import hmac
    signed=dict(sorted((k.lower(),' '.join(str(v).split())) for k,v in headers.items()))
    canonical='\n'.join([method,path,'',''.join(f'{k}:{v}\n' for k,v in signed.items()),';'.join(signed),payload_hash])
    scope=f'{amz_date[:8]}/{region}/s3/aws4_request'
    to_sign='\n'.join(['AWS4-HMAC-SHA256',amz_date,scope,hashlib.sha256(canonical.encode()).hexdigest()])
    key=('AWS4'+secret_key).encode()
    for part in (amz_date[:8],region,'s3','aws4_request'):
        key=hmac.new(key,part.encode(),hashlib.sha256).digest()
    signature=hmac.new(key,to_sign.encode(),hashlib.sha256).hexdigest()
    return f'AWS4-HMAC-SHA256 Credential={access_key}/{scope},SignedHeaders={";".join(signed)},Signature={signature}'


def _s3_put(remote,name,body):
    import urllib.error,urllib.parse,urllib.request
    host=urllib.parse.urlsplit(remote['endpoint']).netloc
    path='/'+remote['bucket']+'/'+urllib.parse.quote(remote.get('prefix','')+name,safe='/-_.~')      # path-style: works everywhere
    amz_date=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    payload_hash=hashlib.sha256(body).hexdigest()
    headers={'Host':host,'x-amz-content-sha256':payload_hash,'x-amz-date':amz_date}
    headers['Authorization']=s3_authorization('PUT',host,path,headers,payload_hash,remote['region'],
                                              remote['access_key'],remote['secret_key'],amz_date)
    request=urllib.request.Request(remote['endpoint']+path,data=body,method='PUT',headers=headers)
    try:
        with urllib.request.urlopen(request,timeout=60) as reply: reply.read()
    except urllib.error.HTTPError as exc:
        detail=re.search(r'<Code>([^<]{1,60})</Code>',exc.read(2000).decode('utf-8','replace'))
        raise ValueError(f'S3 answered {exc.code}'+(f' {detail.group(1)}' if detail else '')) from None
    except (urllib.error.URLError,OSError) as exc:
        raise ValueError(f'S3 is unreachable: {getattr(exc,"reason",exc)}'[:150]) from None


def _sftp_put(remote,source,name):
    base=remote_file()
    batch=f'put "{source}" "{remote["path"].rstrip("/")}/{name}"\n'
    cp=subprocess.run(['sftp','-q','-b','-','-i',str(base.with_name('backup-remote.key')),'-P',str(remote['port']),
                       '-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','ConnectTimeout=15',
                       # The host key is remembered at the first connection and must not change afterwards.
                       '-o','StrictHostKeyChecking=accept-new','-o',f'UserKnownHostsFile={base.with_name("backup-remote.known_hosts")}',
                       f'{remote["user"]}@{remote["host"]}'],input=batch,capture_output=True,text=True,timeout=90,check=False)
    if cp.returncode:
        lines=[l for l in (cp.stderr or cp.stdout).strip().splitlines() if l.strip()]
        raise ValueError('SFTP failed: '+(lines[-1] if lines else 'unknown error')[:150])


def upload_backup(name):
    """Send one encrypted archive to the configured storage. Raises ValueError with a short reason."""
    remote=_remote()
    if not remote: raise ValueError('Remote storage is not configured')
    if not VALID_BACKUP.fullmatch(str(name)) or not str(name).endswith('.gpg'): raise ValueError('Only encrypted backups are uploaded')
    source=backup_dir()/name
    if not source.is_file(): raise ValueError('Backup not found')
    if remote['type']=='s3': _s3_put(remote,name,source.read_bytes())
    else: _sftp_put(remote,source,name)
    return {'ok':True,'target':_remote_target(remote)}


def backup_remote_test():
    """Prove that the storage accepts a file, without sending a backup (root console or panel)."""
    remote=_remote()
    if not remote: raise ValueError('Remote storage is not configured')
    name='awg31-connection-test.txt'
    body=f'AmneziaWG 3.1 Console backup storage test, {datetime.now(timezone.utc).isoformat()}\n'.encode()
    if remote['type']=='s3': _s3_put(remote,name,body)
    else:
        with tempfile.TemporaryDirectory(prefix='awg31-remote-') as tmp:
            probe=Path(tmp)/name; probe.write_bytes(body)
            _sftp_put(remote,probe,name)
    return {'ok':True,'target':_remote_target(remote),'file':name}


def after_backup(result):
    """Called after every new backup: upload it when a storage is set up. Never fails the backup itself."""
    if not result.get('encrypted') or not _remote(): return result
    try:
        upload_backup(result['name'])
        audit({'event':'backup_uploaded','target':result['name']})
        result['uploaded']=True
    except (ValueError,OSError,subprocess.TimeoutExpired) as exc:
        reason=''.join(c for c in str(exc) if ord(c)>=32)[:60]
        audit({'event':'backup_upload_failed','target':f"{result['name']}: {reason}"})
        result['uploaded']=False; result['upload_error']=reason
    return result


# ------------------------------------------------------------------ database housekeeping (0.27)
def db_status(manager):
    """Size of every database and when it was last compacted."""
    items=[]
    for iface in manager.interfaces():
        try: row=manager.child(iface,'db-maintain',{})
        except (RuntimeError,ValueError,OSError) as exc: row={'error':str(exc)[:120]}
        items.append({'name':iface,**{k:row.get(k) for k in ('size','vacuumed_at','rows','error') if k in row}})
    path=owners_db()
    if path.exists(): items.append({'name':'owners','size':path.stat().st_size,'vacuumed_at':_owners_vacuumed()})
    return {'databases':items}


def _owners_vacuumed():
    stamp=base_dir()/'owners.vacuumed'
    try: return int(stamp.read_text().strip() or 0)
    except (OSError,ValueError): return 0


def db_vacuum(manager):
    """Compact every database now (the sampler also does it once a week by itself)."""
    results=[]
    for iface in manager.interfaces():
        try: row=manager.child(iface,'db-maintain',{'vacuum':True})
        except (RuntimeError,ValueError,OSError) as exc: row={'error':str(exc)[:120]}
        results.append({'name':iface,**row})
    path=owners_db()
    if path.exists():
        before=path.stat().st_size
        with _OwnersLock():
            con=sqlite3.connect(path,timeout=20,isolation_level=None)
            try: con.execute('VACUUM')
            finally: con.close()
        now=int(time.time())
        (base_dir()/'owners.vacuumed').write_text(str(now))
        results.append({'name':'owners','before':before,'after':path.stat().st_size,'vacuumed_at':now})
    freed=sum(max(0,int(r.get('before') or 0)-int(r.get('after') or 0)) for r in results)
    audit({'event':'databases_compacted','target':f'{len(results)} files, {freed//1024} KiB freed'})
    return {'ok':True,'databases':results,'freed':freed}


# ------------------------------------------------------------------ backup verification (0.27)
RESTORE_TOOL=Path(os.environ.get('AWG31_RESTORE_TOOL','/usr/local/libexec/awg31/scripts/restore-backup.py'))
VERIFY_MODES=('off','weekly','each')


def verify_file():
    return Path(os.environ.get('AWG31_BACKUP_VERIFY',str(backup_dir().parent/'verify.json')))


def verify_state():
    try: data=json.loads(verify_file().read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def _s3_get(remote,name):
    import urllib.error,urllib.parse,urllib.request
    host=urllib.parse.urlsplit(remote['endpoint']).netloc
    path='/'+remote['bucket']+'/'+urllib.parse.quote(remote.get('prefix','')+name,safe='/-_.~')
    amz_date=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    payload_hash=hashlib.sha256(b'').hexdigest()
    headers={'Host':host,'x-amz-content-sha256':payload_hash,'x-amz-date':amz_date}
    headers['Authorization']=s3_authorization('GET',host,path,headers,payload_hash,remote['region'],
                                              remote['access_key'],remote['secret_key'],amz_date)
    request=urllib.request.Request(remote['endpoint']+path,method='GET',headers=headers)
    try:
        with urllib.request.urlopen(request,timeout=60) as reply:
            body=reply.read(BACKUP_LIMIT+1)
    except urllib.error.HTTPError as exc:
        if exc.code==404: return None
        raise ValueError(f'S3 answered {exc.code}') from None
    except (urllib.error.URLError,OSError) as exc:
        raise ValueError(f'S3 is unreachable: {getattr(exc,"reason",exc)}'[:150]) from None
    if len(body)>BACKUP_LIMIT: raise ValueError('The stored copy is too large')
    return body


def _sftp_get(remote,name):
    base=remote_file()
    with tempfile.TemporaryDirectory(prefix='awg31-verify-') as tmp:
        target=Path(tmp)/'copy'
        batch=f'get "{remote["path"].rstrip("/")}/{name}" "{target}"\n'
        cp=subprocess.run(['sftp','-q','-b','-','-i',str(base.with_name('backup-remote.key')),'-P',str(remote['port']),
                           '-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','ConnectTimeout=15',
                           '-o','StrictHostKeyChecking=accept-new','-o',f'UserKnownHostsFile={base.with_name("backup-remote.known_hosts")}',
                           f'{remote["user"]}@{remote["host"]}'],input=batch,capture_output=True,text=True,timeout=75,check=False)
        if cp.returncode:
            text=(cp.stderr or cp.stdout)
            if 'not found' in text.lower() or 'no such file' in text.lower(): return None
            lines=[l for l in text.strip().splitlines() if l.strip()]
            raise ValueError('SFTP failed: '+(lines[-1] if lines else 'unknown error')[:150])
        if target.stat().st_size>BACKUP_LIMIT: raise ValueError('The stored copy is too large')
        return target.read_bytes()


def _remote_compare(name, local):
    """Download the stored copy and compare it byte for byte: 'ok', 'missing', 'mismatch' or 'skipped'."""
    remote=_remote()
    if not remote or not name.endswith('.gpg'): return 'skipped'
    body=_s3_get(remote,name) if remote['type']=='s3' else _sftp_get(remote,name)
    if body is None: return 'missing'
    return 'ok' if hashlib.sha256(body).digest()==hashlib.sha256(local.read_bytes()).digest() else 'mismatch'


def _check_archive(name):
    cp=subprocess.run([sys.executable,str(RESTORE_TOOL),'--check',name],capture_output=True,text=True,timeout=60,check=False)
    if cp.returncode: raise ValueError((cp.stderr or cp.stdout).strip().replace('ERROR: ','')[-160:] or 'the check failed')
    try: contents=json.loads(cp.stdout).get('contents')
    except (ValueError,AttributeError): contents=None
    return contents if isinstance(contents,dict) else {}


# 1.26.3: what every checked archive holds. Names of clients and digests of keys: for root only, like the archives.
def _contents_file(): return backup_dir().parent/'contents.json'


def _contents_state():
    try: data=json.loads(_contents_file().read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def contents_note(name,contents):
    if not contents: return
    kept={k:v for k,v in _contents_state().items() if (backup_dir()/k).is_file()}
    kept[name]={**contents,'at':int(time.time())}
    _atomic_private_file(_contents_file(),json.dumps(kept)+'\n')


def backup_report(data):
    """What a checked archive holds and what a restore would change on this server now."""
    name=str(data.get('name') or '')
    if not VALID_BACKUP.fullmatch(name): raise ValueError('Invalid backup name')
    known=_contents_state().get(name)
    if not known or not (backup_dir()/name).is_file(): return {'known':False}
    cp=subprocess.run([sys.executable,str(RESTORE_TOOL),'--present'],capture_output=True,text=True,timeout=60,check=False)
    if cp.returncode: raise RuntimeError((cp.stderr or cp.stdout).strip()[-200:])
    here={x['interface']:x for x in json.loads(cp.stdout)}
    servers=[]
    for one in known.get('servers') or []:
        now=here.get(one['interface'])
        then,present=dict(one['clients']),dict(now['clients']) if now else {}
        gone,back={k for k in present if k not in then},{k for k in then if k not in present}
        # The same keys and address under another name: a rename, not two clients.
        known_as={present[k]:k for k in gone}
        renamed=sorted([known_as[then[k]],k] for k in back if then[k] in known_as)
        gone-={a for a,_ in renamed}; back-={b for _,b in renamed}
        servers.append({'interface':one['interface'],'port':one['port'],'subnet':one['subnet'],'clients':len(then),'now':len(present) if now else None,
                        'gone':sorted(gone),'back':sorted(back) if now else [],'renamed':renamed,
                        'changed':sorted(k for k in then if k in present and then[k]!=present[k]),'server':bool(now and now['digest']!=one['digest'])})
    number=lambda text: tuple(int(x) for x in text.split('.')) if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',text) else ()
    version,installed=str(known.get('version') or ''),_installed_version()
    return {'known':True,'at':known['at'],'created_at':known.get('created_at',''),'version':version,'owners':known.get('owners',0),'servers':servers,
            'missing':sorted(set(here)-{x['interface'] for x in servers}),'newer':bool(installed and number(version)>number(installed))}


def _opens(name):
    """What is wrong with a fresh archive (None when it is good) and what it holds. A backup with a fault is still better than none."""
    if not RESTORE_TOOL.exists(): return None,{}
    try: return None,_check_archive(name)
    except (ValueError,OSError,subprocess.TimeoutExpired) as exc: return str(exc)[:160],{}


def verify_backup(data=None):
    """Open the newest (or the named) backup like a restore would, and check the stored copy too."""
    data=data or {}
    name=str(data.get('name') or '')
    if not name:
        backups=list_backups().get('backups') or []
        if not backups: raise ValueError('There is no backup to check')
        name=backups[0]['name']
    if not VALID_BACKUP.fullmatch(name): raise ValueError('Invalid backup name')
    local=backup_dir()/name
    state={'checked_at':int(time.time()),'name':name,'local':'failed','remote':'skipped','ok':False,'error':''}
    try:
        if _sealed_for(local):                                         # 1.25: compared with what was written down at the sealing
            note=_sealed_state().get(name)
            if not note: raise ValueError('only the key opens this backup; check it on the Restore page')
            if hashlib.sha256(local.read_bytes()).hexdigest()!=note.get('sha256'): raise ValueError('the file has changed since it was made')
            if note.get('fault'): raise ValueError(str(note['fault']))
            state['sealed']=True
        else: contents_note(name,_check_archive(name))
        state['local']='ok'
        state['remote']=_remote_compare(name,local)
        if state['remote'] in ('missing','mismatch'): raise ValueError(f'the copy in the remote storage is {state["remote"]}')
        state['ok']=True
    except (ValueError,OSError,subprocess.TimeoutExpired) as exc:
        state['error']=''.join(c for c in str(exc) if ord(c)>=32)[:160]
    _atomic_private_file(verify_file(),json.dumps(state)+'\n',mode=0o644)
    if state['ok']: audit({'event':'backup_verified','target':f"{name} (remote {state['remote']})"[:120]})
    else: audit({'event':'backup_verify_failed','target':f"{name}: {state['error']}"[:120]})
    return state


def verify_after_backup(result):
    """After a scheduled backup: check it, every time or once a week as the policy says. Never raises."""
    mode=backup_policy().get('verify','weekly')
    if mode=='off' or not result.get('name'): return result
    last=int(verify_state().get('checked_at') or 0)
    if mode=='weekly' and time.time()-last<6.5*86400: return result
    try: result['verified']=verify_backup({'name':result['name']})
    except (ValueError,OSError) as exc: result['verified']={'ok':False,'error':str(exc)[:120]}
    return result


# ------------------------------------------------------------------ Prometheus metrics (0.27)
def metrics_file():
    return Path(os.environ.get('AWG31_METRICS','/etc/awg31-panel/metrics.json'))


def metrics_settings():
    try: data=json.loads(metrics_file().read_text())
    except (OSError,ValueError): data={}
    if not isinstance(data,dict): data={}
    return {'enabled':bool(data.get('enabled')),'per_client':data.get('per_client',True) is not False,
            'token_hash':str(data.get('token_hash','')),'created':str(data.get('created',''))}


def metrics_set(data):
    """Turn /metrics on or off. The bearer token is shown once; only its hash is stored, readable by the panel."""
    require_panel_password(data)
    current=metrics_settings()
    settings={'enabled':bool(data.get('enabled')),'per_client':bool(data.get('per_client',True)),
              'token_hash':current['token_hash'],'created':current['created']}
    token=''
    if settings['enabled'] and (data.get('regenerate') or not settings['token_hash']):
        token=secrets.token_urlsafe(32)
        settings['token_hash']=hashlib.sha256(token.encode()).hexdigest()
        settings['created']=datetime.now(timezone.utc).isoformat(timespec='seconds')
    path=metrics_file()
    _atomic_private_file(path,json.dumps(settings)+'\n',mode=0o640)
    try:
        owner=auth_file().stat()
        os.chown(path,0,owner.st_gid)            # the same group as auth.json: the panel reads it
    except OSError: pass
    audit({'event':'metrics_changed','target':('on' if settings['enabled'] else 'off')+(', per client' if settings['per_client'] else '')
           +(', new token' if token else '')})
    return {'ok':True,'enabled':settings['enabled'],'per_client':settings['per_client'],'token':token}


def metrics_collect(manager):
    """Numbers for /metrics in one call: servers, clients, backups."""
    settings=metrics_settings()
    servers=[]
    for iface in manager.interfaces():
        try: snap=manager.child(iface,'metrics',{})
        except (RuntimeError,ValueError,OSError):
            snap={'interface':iface,'running':False,'error':True,'clients':[]}
        if not settings['per_client']:
            snap={**snap,'per_client':False}
        servers.append(snap)
    backups=list_backups().get('backups') or []
    last=0
    if backups:
        try: last=int(datetime.strptime(backups[0]['created_at'],'%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp())
        except ValueError: last=0
    state=verify_state()
    return {'servers':servers,'per_client':settings['per_client'],
            'backups':{'count':len(backups),'last':last,'verified_at':int(state.get('checked_at') or 0),
                       'verify_ok':bool(state.get('ok')) if state else None}}


def _check_new_password(new):
    if len(new)<12 or len(new)>256: raise ValueError('Password must be 12-256 characters')


def password_change(data):
    old=str(data.get('old_password',''))
    new=str(data.get('new_password',''))
    _check_new_password(new)
    file=auth_file(); root=json.loads(file.read_text()); auth=account_record(root,data.get('account',''))
    if not _password_ok(auth,old):
        raise ValueError('Incorrect old password')
    _hash_password(auth,new)
    _save_auth(root,file,rotate=False)          # the panel ends this account's sessions
    audit({'event':'password_changed','target':str(data.get('account','') or '')})
    return {'ok':True}


def password_reset(data):
    """Console recovery (`sudo awg31 reset-password`): no old password needed.

    Reachable only by root: the operation is not in the panel's sudoers list.
    """
    new=str(data.get('new_password',''))
    _check_new_password(new)
    file=auth_file(); auth=json.loads(file.read_text())
    if not isinstance(auth,dict) or 'session_key' not in auth:
        raise ValueError('auth.json is damaged; reinstall the panel credentials')
    name=str(data.get('name','') or '').strip().lower()
    if name and name!=primary_name(auth):
        users=auth.get('users') if isinstance(auth.get('users'),dict) else {}
        if not ACCOUNT_RE.fullmatch(name): raise ValueError('Account name: 2-32 characters a-z, 0-9, . _ -, starting with a letter')
        if name in users: raise ValueError('The account already exists')
        auth['name']=name
    _store_password(auth,new,file)
    audit({'event':'password_changed','target':f'console reset ({primary_name(auth)})'})
    return {'ok':True,'name':primary_name(auth)}


def _collect(manager):
    """Map safe archive paths to source files (never follow links in archives)."""
    sources={}
    if auth_file().is_file(): sources['auth/auth.json']=auth_file()
    for iface in manager.interfaces():
        sources[f'configs/{iface}.conf']=manager.conf_path(iface)
    base=getattr(manager,'BASE',None)
    library=Path(base)/'routing-library.json' if base else None
    if library and library.is_file() and not library.is_symlink(): sources['routing/library.json']=library   # 0.40: shared by every server
    dns=Path(base)/'dns.json' if base else None
    if dns and dns.is_file() and not dns.is_symlink(): sources['dns/settings.json']=dns            # 1.26: the lists are downloaded again
    return sources


def _safe_add(tf, name, data):
    if len(data)>20*1024*1024: raise ValueError('Oversized backup content')
    info=tarfile.TarInfo(name)
    info.size=len(data);info.mode=0o600;info.uid=info.gid=0;info.mtime=0
    tf.addfile(info,io.BytesIO(data))


def create_backup(manager, *, enforce_limit=True):
    directory=backup_dir();directory.mkdir(parents=True,mode=0o700,exist_ok=True)
    previous=list_backups()['backups']
    if enforce_limit and (len(previous)>=30 or sum(item['size'] for item in previous)>250*1024*1024):
        raise ValueError('Backup limit reached; remove old archives or adjust retention')
    os.chmod(directory,0o700)
    name='awg31-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(5)+'.tar.gz'
    archive=directory/name
    fd=os.open(archive,os.O_WRONLY|os.O_EXCL|os.O_CREAT,0o600)
    os.close(fd)
    try:
        manifest={'format':'awg31-backup-v1','created_at':datetime.now(timezone.utc).isoformat(),
                  'files':{},'interfaces':manager.interfaces(),'version':_installed_version()}
        with tarfile.open(archive,'w:gz',format=tarfile.PAX_FORMAT) as tf:
            for name_in_archive,path in _collect(manager).items():
                if not path.is_file() or path.is_symlink(): raise ValueError('Invalid backup source')
                data=path.read_bytes()
                _safe_add(tf,name_in_archive,data)
                manifest['files'][name_in_archive]=hashlib.sha256(data).hexdigest()
            for iface in manager.interfaces():
                source=manager.db_path(iface)
                with tempfile.TemporaryDirectory(prefix='awg31-db-') as td:
                    temp=Path(td)/'backup.sqlite3'
                    with sqlite3.connect(source) as s, sqlite3.connect(temp) as d:
                        s.backup(d)
                    key=f'databases/{iface}.sqlite3';content=temp.read_bytes()
                    _safe_add(tf,key,content)
                    manifest['files'][key]=hashlib.sha256(content).hexdigest()
            if owners_db().is_file():
                # Owners and their shared limits belong to all servers at once.
                with tempfile.TemporaryDirectory(prefix='awg31-db-') as td:
                    temp=Path(td)/'owners.sqlite3'
                    with sqlite3.connect(owners_db()) as s, sqlite3.connect(temp) as d:
                        s.backup(d)
                    content=temp.read_bytes()
                    _safe_add(tf,'databases/owners.sqlite3',content)
                    manifest['files']['databases/owners.sqlite3']=hashlib.sha256(content).hexdigest()
            _safe_add(tf,'manifest.json',json.dumps(manifest,sort_keys=True).encode())
        if archive.stat().st_size>20*1024*1024: raise ValueError('Archive exceeds 20 MiB limit')
        if backups_encrypted():
            # The plain archive never outlives this function.
            sealed=directory/(name+'.gpg')
            fault,inside=_opens(name) if backup_recipient_file().is_file() else (None,{})      # afterwards nobody here can look inside
            try: _seal(archive,sealed)
            except Exception:
                sealed.unlink(missing_ok=True);raise
            archive.unlink()
            if backup_recipient_file().is_file(): _sealed_note(sealed.name,fault); contents_note(sealed.name,inside)
            archive,name=sealed,name+'.gpg'
    except Exception:
        archive.unlink(missing_ok=True);raise
    audit({'event':'backup_created','target':name})
    return {'ok':True,'name':name,'size':archive.stat().st_size,'encrypted':name.endswith('.gpg')}


def list_backups():
    directory=backup_dir()
    if not directory.exists(): return {'backups':[]}
    found,known=[],_contents_state()
    for p in directory.iterdir():
        if VALID_BACKUP.fullmatch(p.name) and p.is_file() and not p.is_symlink():
            found.append({'name':p.name,'size':p.stat().st_size,'created_at':p.name[6:22],'encrypted':p.name.endswith('.gpg')})
            number=_sealed_for(p) if p.name.endswith('.gpg') else ''
            if number: found[-1]['key']=number
            inside=known.get(p.name)
            if inside: found[-1]['holds']={'servers':len(inside.get('servers') or []),'clients':sum(len(x['clients']) for x in inside.get('servers') or []),'at':inside.get('at',0)}
    return {'backups':sorted(found,key=lambda x:x['name'],reverse=True)[:30]}


def export_backup(data, *, encrypted_only=False):
    name=str(data.get('name',''))
    if not VALID_BACKUP.fullmatch(name): raise ValueError('Invalid backup name')
    # The Telegram bot may fetch an archive only when it is encrypted.
    if encrypted_only and not name.endswith('.gpg'): raise ValueError('Only encrypted backups can be sent')
    path=backup_dir()/name
    if not path.is_file() or path.is_symlink(): raise ValueError('Backup not found')
    size=path.stat().st_size
    if size>20*1024*1024: raise ValueError('Backup too large for web download')
    audit({'event':'backup_downloaded','target':name})
    return {'name':name,'content':base64.b64encode(path.read_bytes()).decode()}


def module_check(reply):
    """1.1: a module older than the pinned one still works; it is marked "update available", not failed."""
    pinned=module_pinned()
    if reply.get('ok') and pinned and str(reply.get('output','')).strip() not in ('',pinned):
        return {**reply,'pinned':pinned}
    return reply


def secure_boot_state(reply,loaded):
    """1.0.2: Secure Boot is a problem only when it is on and keeps the module out. A server booted
    without UEFI (most VPS) has none: mokutil then fails with "EFI variables are not supported"."""
    text=str(reply.get('output') or '')
    if re.search(r'SecureBoot enabled',text,re.I): return {'ok':bool(loaded),'output':text,'state':'enabled'}
    if re.search(r'SecureBoot disabled',text,re.I): return {'ok':True,'output':text,'state':'disabled'}
    return {'ok':True,'output':text or 'mokutil is not installed','state':'none'}


def diagnose(manager,iface):
    def command(args):
        try:
            cp=subprocess.run(args,capture_output=True,text=True,timeout=10,check=False)
            return {'ok':cp.returncode==0,'output':(cp.stdout or cp.stderr).strip()[:800]}
        except (OSError,subprocess.TimeoutExpired) as exc:
            return {'ok':False,'output':str(exc)[:300]}
    kernel=command(['uname','-r'])
    running=kernel['output'] if kernel['ok'] else ''
    return {'interface':iface,'kernel':kernel,
            'installed_module':command(['modinfo','-k',running,'-F','version','amneziawg']) if running else {'ok':False},
            'loaded_module':module_check(command(['cat',str(MODULE_LOADED)]) if MODULE_LOADED.exists() else {'ok':False,'output':'not loaded'}),
            'dkms':command(['dkms','status','-m','amneziawg']),
            'device':command(['ip','-4','addr','show','dev',iface]),
            'forwarding':command(['sysctl','-n','net.ipv4.ip_forward']),
            'service':command(['systemctl','is-active',f'awg-quick@{iface}.service']),
            'secure_boot':secure_boot_state(command(['mokutil','--sb-state']),MODULE_LOADED.exists()),
            'panel':command(['systemctl','is-active','awg31-panel.service']),
            'upload_shaping':upload_shaping_state(iface),
            **history_waiting(manager),
            **route_checks(manager,iface),
            'next_kernel':next_kernel_state()}


def route_checks(manager,iface):
    """0.41: the mode of the server and, for the full tunnel, its uplink and NAT. A handshake without internet
    is what a wrong uplink, missing NAT or the "VPN network only" mode look like on a phone."""
    try: me=manager.info(iface)
    except (OSError,KeyError,ValueError,sqlite3.Error) as exc: return {'mode':{'ok':False,'output':str(exc)[:200]}}
    if me.get('mode')!='full':
        return {'mode':{'ok':True,'output':'split'}}
    uplink=str(me.get('uplink') or '')
    default=getattr(manager,'default_uplink',lambda:'')()
    root=Path(os.environ.get('AWG31_SYS_NET','/sys/class/net'))
    exists=bool(re.fullmatch(r'[A-Za-z0-9_.@-]{1,15}',uplink)) and (root/uplink).exists()
    result={'mode':{'ok':True,'output':'full'},
            'uplink':{'ok':exists and (not default or default==uplink),
                      'output':f'{uplink or "—"} · '+('default route: '+default if default else 'no default route')
                               +('' if exists else ' · interface not found')}}
    if exists:
        rule=['-s',str(me.get('subnet','')),'-o',uplink,'-j','MASQUERADE']
        try:
            cp=subprocess.run(['iptables','-w','-t','nat','-C','POSTROUTING',*rule],capture_output=True,text=True,timeout=10,check=False)
            result['nat']={'ok':cp.returncode==0,'output':' '.join(['-A POSTROUTING',*rule]) if cp.returncode==0 else (cp.stderr.strip() or 'no rule')[:300]}
        except (OSError,subprocess.TimeoutExpired) as exc:
            result['nat']={'ok':False,'output':str(exc)[:200]}
    return result


def history_waiting(manager):
    """1.16.1: databases whose monitoring history waits for its compact format. Nothing to say when there are none."""
    waiting=[]
    for iface in getattr(manager,'interfaces',list)():
        try:
            path=manager.db_path(iface)
            db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,timeout=5)
            try: old=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='link_samples'").fetchone()
            finally: db.close()
            if old:
                need,free=(Path(path).stat().st_size//4+(50<<20))>>20,shutil.disk_usage(Path(path).parent).free>>20
                waiting.append(f'{iface}: need {need} MiB, free {free} MiB')
        except (OSError,AttributeError,sqlite3.Error): continue
    return {'history':{'ok':False,'output':'; '.join(waiting)}} if waiting else {}


def upload_shaping_state(iface):
    """How the upload limits of this server work (0.31): queued through ifb, or policed without it."""
    ifb=(iface+'-up')[:15]
    try:
        if subprocess.run(['ip','link','show',ifb],capture_output=True,timeout=10).returncode==0:
            return {'ok':True,'output':'ifb'}
        shown=subprocess.run(['tc','filter','show','dev',iface,'parent','ffff:'],capture_output=True,text=True,timeout=10).stdout
    except (OSError,subprocess.TimeoutExpired) as exc:
        return {'ok':True,'output':str(exc)[:200]}
    return {'ok':False,'output':'police'} if 'police' in shown else {'ok':True,'output':'none'}


def next_kernel_state():
    """What kernel-check.sh found for a newer installed kernel that is not running yet."""
    file=Path(os.environ.get('AWG31_NEXT_KERNEL','/var/lib/awg31-panel/next-kernel'))
    try: state,_,version=file.read_text().strip().partition(' ')
    except OSError: return {'ok':True,'output':''}
    if state=='missing' and re.fullmatch(r'[A-Za-z0-9._+~-]{1,100}',version): return {'ok':False,'output':version}
    return {'ok':True,'output':version if state=='ok' else ''}


# ------------------------------------------------------------------ logging: settings and IP masking
# The same settings file and masking rules as in awg31ctl (a test keeps the two equal).
LOGGING_DEFAULTS={'history':False,'retention_days':30,'masking':'partial','traffic_days':32,'client_traffic_days':62}
RETENTION_RANGE=(7,730)
MASK_MODES=('none','partial','full')
_IPV4=re.compile(r'(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])')
_IPV6=re.compile(r'(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])')


def logging_file():
    return Path(os.environ.get('AWG31_LOGGING','/etc/awg31-panel/logging.json'))


def mask_key_file():
    return Path(os.environ.get('AWG31_IP_MASK_KEY','/etc/awg31-panel/ip-mask.key'))


def logging_settings():
    try: data=json.loads(logging_file().read_text())
    except (OSError,ValueError): data={}
    result=dict(LOGGING_DEFAULTS)
    if isinstance(data,dict):
        result['history']=bool(data.get('history',False))
        try: result['retention_days']=min(365,max(1,int(data.get('retention_days',30))))
        except (TypeError,ValueError): pass
        if data.get('masking') in MASK_MODES: result['masking']=data['masking']
        for key in ('traffic_days','client_traffic_days'):
            try: result[key]=min(RETENTION_RANGE[1],max(RETENTION_RANGE[0],int(data.get(key,result[key]))))
            except (TypeError,ValueError): pass
    return result


def mask_key():
    """A random per-server key: the same address always gets the same label, and the label cannot be reversed."""
    path=mask_key_file()
    try: return path.read_bytes()
    except FileNotFoundError: pass
    path.parent.mkdir(parents=True,exist_ok=True)
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    except FileExistsError:
        return path.read_bytes()
    key=secrets.token_bytes(32)
    try: os.write(fd,key)
    finally: os.close(fd)
    return key


def mask_ip(text,mode):
    """One address (IPv4 or IPv6, without a port) as the chosen mode shows it."""
    import ipaddress
    try: address=ipaddress.ip_address(text)
    except ValueError: return text
    if mode=='none': return text
    if mode=='partial':
        if address.version==4: return '.'.join(text.split('.')[:3])+'.x'
        return ':'.join(address.exploded.split(':')[:3])+':…'
    return 'IP-'+hmac.new(mask_key(),address.packed,hashlib.sha256).hexdigest()[:6]


def mask_text(text,mode=None):
    """Public addresses inside free text (log lines, audit targets). Private and local ones stay:
    client tunnel addresses and LAN routes are needed to read the logs and say nothing about people."""
    import ipaddress
    mode=mode or logging_settings()['masking']
    if mode=='none' or not text: return text
    def replace(match):
        raw=match.group(0)
        try: address=ipaddress.ip_address(raw)
        except ValueError: return raw
        return mask_ip(raw,mode) if address.is_global else raw
    return _IPV6.sub(replace,_IPV4.sub(replace,str(text)))


def logging_set(data):
    current=logging_settings()
    history=bool(data.get('history',current['history']))
    try: retention=int(data.get('retention_days',current['retention_days']))
    except (TypeError,ValueError): raise ValueError('History: keep it from 1 to 365 days') from None
    if not 1<=retention<=365: raise ValueError('History: keep it from 1 to 365 days')
    masking=str(data.get('masking',current['masking']))
    if masking not in MASK_MODES: raise ValueError('Address masking: none, partial or full')
    keep={}
    for key in ('traffic_days','client_traffic_days'):
        try: keep[key]=int(data.get(key,current[key]))
        except (TypeError,ValueError): raise ValueError('Traffic history: keep it from 7 to 730 days') from None
        if not RETENTION_RANGE[0]<=keep[key]<=RETENTION_RANGE[1]: raise ValueError('Traffic history: keep it from 7 to 730 days')
    settings={'history':history,'retention_days':retention,'masking':masking,**keep}
    path=logging_file(); path.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(path,json.dumps(settings,indent=1)+'\n',mode=0o644)
    if masking=='full': mask_key()
    if settings!=current:
        audit({'event':'logging_changed','target':f"history {'on' if history else 'off'}, {retention}d, masking {masking}, "
                                                 f"traffic {keep['traffic_days']}d/{keep['client_traffic_days']}d"})
    return {'ok':True,'settings':settings}


# ------------------------------------------------------------------ journals
LOG_SOURCES={'panel':['-u','awg31-panel.service'],'bot':['-u','awg31-bot.service'],
             'helper':['-u','awg31-helper.service'],'sampler':['-u','awg31-sampler.service'],
             'backup':['-u','awg31-backup.service'],'kernel-check':['-u','awg31-kernel-check.service'],
             'kernel':['-k']}
LOG_LEVELS={'error':'3','warning':'4','all':''}


def logs_read(data,manager=None):
    """Lines from a fixed list of journals; nothing else can be read this way."""
    source=str(data.get('source','panel'))
    if source in LOG_SOURCES: args=list(LOG_SOURCES[source])
    elif re.fullmatch(r'server:awg(?:0|[1-9][0-9]?)',source):
        iface=source.split(':',1)[1]
        if manager is not None and iface not in manager.interfaces(): raise ValueError('Server not found')
        args=['-u',f'awg-quick@{iface}.service']
    else: raise ValueError('Unknown log source')
    try: lines=int(data.get('lines',200))
    except (TypeError,ValueError): lines=200
    lines=min(2000,max(20,lines))
    level=str(data.get('level','all'))
    if level not in LOG_LEVELS: raise ValueError('Level: error, warning or all')
    query=str(data.get('query',''))[:100]
    if any(ord(c)<32 for c in query): raise ValueError('Invalid search text')
    command=['journalctl','--no-pager','--no-hostname','-o','short-iso','-q']+args
    if LOG_LEVELS[level]: command+=['-p',LOG_LEVELS[level]]
    # The kernel journal is shared by everything on the host: read more, keep the AmneziaWG lines.
    command+=['-n',str(lines*20 if source=='kernel' else lines if not query else lines*10)]
    try: cp=subprocess.run(command,capture_output=True,text=True,timeout=20,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc: raise RuntimeError(f'journalctl: {exc}') from None
    if cp.returncode not in (0,1): raise RuntimeError((cp.stderr or 'journalctl failed').strip()[:300])
    found=cp.stdout.splitlines()
    if source=='kernel': found=[x for x in found if 'amneziawg' in x.lower() or 'awg' in x.lower().split(':',3)[-1][:40]]
    if query: found=[x for x in found if query.lower() in x.lower()]
    mode=logging_settings()['masking']
    return {'source':source,'level':level,'lines':[mask_text(x[:2000],mode) for x in found[-lines:]]}


# ---- 1.19: one feed of all services, storage and clean-up, forwarding to a syslog server, errors in Telegram
LOG_HOURS=(1,24,168,720)
LOG_ROWS=20000                       # journal lines read for one page, for each of: services, kernel
LOG_GROUPS=500                       # entries shown; equal lines are one entry
_LOG_ERROR=re.compile(r'\b(?:ERROR|CRITICAL|FATAL)\b|Traceback \(most recent call last\)|^(?:\w+\.)*[A-Z]\w*(?:Error|Exception)\b|Failed with result')
_LOG_WARNING=re.compile(r"\b(?:warn(?:ing)?|fail(?:ed|ure)|cannot|could not|can't|timed out|time-?out|unreachable|refused)\b",re.I)


def log_units(manager):
    units={key:args[1] for key,args in LOG_SOURCES.items() if args[0]=='-u'}
    units.update({f'server:{i}':f'awg-quick@{i}.service' for i in manager.interfaces()})
    return units


def journal_matches(units,kernel=False):
    """Lines of the units and what systemd itself says about them, joined by "or"."""
    groups=[g for unit in units for g in ([f'_SYSTEMD_UNIT={unit}'],[f'UNIT={unit}','_PID=1'])]+([['_TRANSPORT=kernel']] if kernel else [])
    result=[]
    for group in groups: result+=(['+'] if result else [])+group
    return result


def journal_row(line,names):
    """{'at','source','level','text','pid','cursor'} of one journal line in JSON, or None for what is not ours."""
    try: raw=json.loads(line)
    except ValueError: return None
    if not isinstance(raw,dict): return None
    text=raw.get('MESSAGE')
    if isinstance(text,list):                        # not valid UTF-8: journalctl gives the bytes
        try: text=bytes(text).decode('utf-8','replace')
        except (TypeError,ValueError): text=None
    if not isinstance(text,str): return None
    text=''.join(c if ord(c)>=32 or c in '\n\t' else ' ' for c in text)
    if raw.get('_TRANSPORT')=='kernel':
        if 'amneziawg' not in text.lower() and not re.search(r'\bawg[0-9]{1,2}\b',text): return None
        source='kernel'
    else:
        unit=raw.get('UNIT') if raw.get('_PID')=='1' and raw.get('UNIT') else raw.get('_SYSTEMD_UNIT')
        source=names.get(unit)
        if not source: return None
    try: at,priority=int(raw['__REALTIME_TIMESTAMP'])/1e6,int(raw.get('PRIORITY',6))
    except (KeyError,TypeError,ValueError): return None
    level='error' if priority<=3 else 'warning' if priority==4 else 'info'
    if level=='info' and priority==6:                # the services write everything at one level: the words tell the rest
        level='error' if _LOG_ERROR.search(text) else 'warning' if _LOG_WARNING.search(text) else 'info'
    return {'at':at,'source':source,'level':level,'text':text[:4000],'pid':str(raw.get('_PID','')),'cursor':raw.get('__CURSOR','')}


def journal_rows(manager,since,sources=None):
    """Our lines since a time, oldest first, a Python traceback as one entry. Returns (rows, were lines left out)."""
    units=log_units(manager)
    chosen={k:v for k,v in units.items() if sources is None or k in sources}
    names={v:k for k,v in chosen.items()}
    rows,cut=[],False
    for matches in ([journal_matches(chosen.values())] if chosen else [])+([['_TRANSPORT=kernel']] if sources is None or 'kernel' in sources else []):
        command=['journalctl','--no-pager','-q','-o','json','--since',f'@{int(since)}','-n',str(LOG_ROWS),*matches]
        try: cp=subprocess.run(command,capture_output=True,text=True,errors='replace',timeout=40,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc: raise RuntimeError(f'journalctl: {exc}') from None
        if cp.returncode not in (0,1): raise RuntimeError((cp.stderr or 'journalctl failed').strip()[:300])
        lines=cp.stdout.splitlines()
        cut|=len(lines)>=LOG_ROWS
        rows+=[r for r in (journal_row(x,names) for x in lines) if r]
    rows.sort(key=lambda r:r['at'])
    result,traces=[],{}
    for row in rows:
        key=(row['source'],row['pid'])
        trace=traces.get(key)
        if trace is not None:
            trace['detail']=(trace['detail']+'\n'+row['text'])[:8000]
            trace['at']=row['at']
            if not row['text'].startswith((' ','\t')):
                trace['text']=row['text']            # the last line of a traceback says what happened
                del traces[key]
            continue
        if row['text'].startswith('Traceback (most recent call last)'):
            row.update(level='error',detail=row['text']); traces[key]=row
        result.append(row)
    return result,cut


def log_groups(rows,mode):
    """Equal lines as one entry with a count, the newest first; public addresses as the masking says."""
    groups={}
    for row in rows:
        text=mask_text(row['text'],mode)
        key=(row['source'],row['level'],text)
        entry=groups.setdefault(key,{'source':row['source'],'level':row['level'],'text':text,'first':row['at'],'count':0,'detail':''})
        entry['at']=row['at']; entry['count']+=1
        if row.get('detail'): entry['detail']=mask_text(row['detail'],mode)
    return sorted(groups.values(),key=lambda e:-e['at'])


def log_outgoing(text,mode):
    """What leaves the server: no tokens or keys, whatever a service printed."""
    return mask_text(_TOKEN.sub('[token]',_KEY.sub('[key]',text)),mode)


def log_choice(data,manager):
    source,level=str(data.get('source','all')),str(data.get('level','all'))
    if source not in ('all','kernel') and source not in log_units(manager): raise ValueError('Unknown log source')
    if level not in LOG_LEVELS: raise ValueError('Level: error, warning or all')
    hours=data.get('hours',24)
    if type(hours) is not int or hours not in LOG_HOURS: raise ValueError('Invalid log period')
    query=str(data.get('query',''))[:100]
    if any(ord(c)<32 for c in query): raise ValueError('Invalid search text')
    since=data.get('since',0)
    if type(since) is not int or since<0: raise ValueError('Invalid log period')
    wanted=('error',) if level=='error' else ('error','warning') if level=='warning' else ('error','warning','info')
    def fits(row): return (source=='all' or row['source']==source) and row['level'] in wanted and (not query or query.lower() in (row['text']+row.get('detail','')).lower())
    return hours,since,fits


def logs_view(data,manager):
    hours,since,fits=log_choice(data,manager)
    now=time.time()
    rows,cut=journal_rows(manager,now-3600*max(24,hours))
    day=[r for r in rows if r['at']>=now-86400]
    errors=[r for r in day if r['level']=='error']
    entries=log_groups([r for r in rows if r['at']>=max(now-3600*hours,since) and fits(r)],logging_settings()['masking'])
    last=next((r for r in reversed(rows) if r['level']=='error'),None)
    return {'entries':entries[:LOG_GROUPS],'more':max(0,len(entries)-LOG_GROUPS),'cut':cut,'usage':journal_usage(),
            'errors':len(errors),'warnings':sum(r['level']=='warning' for r in day),'error_sources':sorted({r['source'] for r in errors}),
            'last_error':{'at':last['at'],'source':last['source']} if last else None}


def logs_text(data,manager):
    """The same choice as plain lines, oldest first, for a file."""
    hours,since,fits=log_choice(data,manager)
    rows,_=journal_rows(manager,max(time.time()-3600*hours,since))
    mode=logging_settings()['masking']
    lines=[f"{datetime.fromtimestamp(r['at'],timezone.utc):%Y-%m-%dT%H:%M:%SZ} {r['level']} {r['source']} "
           +log_outgoing(r.get('detail') or r['text'],mode).replace('\n','\n    ') for r in rows if fits(r)]
    return {'lines':lines}


def logs_errors(data,manager):
    """For the bot: errors (and warnings if asked) since its last look, at most an hour back."""
    since=data.get('since')
    if type(since) not in (int,float): raise ValueError('Invalid log period')
    rows,_=journal_rows(manager,max(since,time.time()-3600))
    wanted=('error','warning') if data.get('level')=='warning' else ('error',)
    return {'entries':log_groups([r for r in rows if r['at']>since and r['level'] in wanted],logging_settings()['masking'])[:50]}


def bot_queue(name,content):
    """A file the bot picks up within a minute."""
    if not bot_config_file().is_file(): raise ValueError('The bot is not connected: connect it first')
    path=broadcast_file().with_name(name); path.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(path,json.dumps(content)+'\n',mode=0o600)
    try:
        bot=pwd.getpwnam('awgbot')
        os.chown(path,bot.pw_uid,bot.pw_gid)
    except (KeyError,OSError): pass
    return {'ok':True,'queued':True}


def telegram_logs(data,manager):
    """Errors of the services for the bot's administrators: settings, a test message, or the shown log as a file."""
    if data.get('send'):
        text='\n'.join(logs_text(data,manager)['lines']).encode()[-4*1024*1024:].decode('utf-8','ignore')
        audit({'event':'logs_sent','target':'telegram'})
        return bot_queue('logs-now.json',{'text':text or '-'})
    if data.get('test'): return bot_queue('logs-now.json',{'test':True})
    raw=data.get('settings')
    if (not isinstance(raw,dict) or raw.get('level') not in ('error','warning') or raw.get('repeat') not in (3600,21600,86400)):
        raise ValueError('Invalid notification settings')
    file=bot_config_file()
    if not file.is_file(): raise ValueError('The bot is not connected: connect it first')
    config=json.loads(file.read_text())
    config['log_alerts']={'enabled':raw.get('enabled') is True,'level':raw['level'],'repeat':raw['repeat'],'quiet':raw.get('quiet') is True}
    _bot_config_write(file,config)
    subprocess.run(['systemctl','try-restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    audit({'event':'telegram_changed','target':'service errors '+('on' if raw.get('enabled') is True else 'off')})
    return {'ok':True}


# -- storage
def journal_dirs():
    return [Path(p) for p in os.environ.get('AWG31_JOURNAL_DIRS','/var/log/journal:/run/log/journal').split(':')]


def journal_files():
    return [f for d in journal_dirs() for f in d.glob('*/*.journal*') if f.is_file() and not f.is_symlink()]


def journal_usage():
    total=0
    for f in journal_files():
        try: total+=f.stat().st_blocks*512
        except OSError: pass
    return total


def journal_oldest():
    try:
        with subprocess.Popen(['journalctl','-q','--no-pager','-o','json','--output-fields=PRIORITY'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
            line=proc.stdout.readline(); proc.kill()
        return int(json.loads(line)['__REALTIME_TIMESTAMP'])//1000000
    except (OSError,ValueError,KeyError,TypeError): return 0


def journal_conf():
    return Path(os.environ.get('AWG31_JOURNAL_CONF','/etc/systemd/journald.conf.d/90-awg31.conf'))


def journal_limits():
    try: text=journal_conf().read_text()
    except OSError: text=''
    size,days=re.search(r'^SystemMaxUse=([0-9]+)M$',text,re.M),re.search(r'^MaxRetentionSec=([0-9]+)day$',text,re.M)
    return {'mb':int(size[1]) if size else 0,'days':int(days[1]) if days else 0}


def audit_files():
    """The rotated files, the oldest first, then the live one."""
    base=audit_file()
    rotated=[(int(m[1]),p) for p in base.parent.glob(base.name+'.*') if (m:=re.fullmatch(re.escape(base.name)+r'\.([0-9]+)(?:\.gz)?',p.name)) and p.is_file() and not p.is_symlink()]
    return [p for _,p in sorted(rotated,reverse=True)]+([base] if base.is_file() and not base.is_symlink() else [])


def _audit_read(path):
    import gzip
    try:
        with (gzip.open(path,'rt',encoding='utf-8',errors='replace') if path.suffix=='.gz' else open(path,encoding='utf-8',errors='replace')) as stream:
            return stream.read().splitlines()
    except (OSError,EOFError): return []


def _audit_stamp(line):
    try: return str(json.loads(line)['timestamp'])
    except (ValueError,KeyError,TypeError): return ''


LOG_KEEP={'journal':(168,24,1),'audit':(30,90,180,365),'connections':(30,7,1,0),'traffic':(30,7,0)}      # hours for the journal, days for the rest


def logs_storage(manager):
    now=time.time()
    archived=[(f.stat().st_mtime,f.stat().st_blocks*512) for f in journal_files() if '@' in f.name]
    lines=[x for p in audit_files() for x in _audit_read(p)]
    limit=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
    history={'connections':{'rows':0,'oldest':0},'traffic':{'rows':0,'oldest':0}}
    for iface in manager.interfaces():
        try: part=manager.child(iface,'history-clean',{'dry':True})
        except (RuntimeError,ValueError): continue
        for key,total in history.items():
            total['rows']+=part[key]['rows']
            total['oldest']=min(filter(None,(total['oldest'],part[key]['oldest'])),default=0)
    return {'journal':{'bytes':journal_usage(),'oldest':journal_oldest(),'free':{str(h):sum(size for m,size in archived if m<now-h*3600) for h in LOG_KEEP['journal']},**journal_limits()},
            'audit':{'bytes':sum(p.stat().st_size for p in audit_files()),'rows':len(lines),'oldest':_audit_stamp(lines[0]) if lines else '',
                     'old':sum('' < _audit_stamp(x) < limit for x in lines)},
            **history,'settings':logging_settings()}


def logs_limits(data):
    """How much the journal of the whole server may take. 0 leaves the size or the age to systemd."""
    require_panel_password(data)
    try: size,days=int(data.get('mb') or 0),int(data.get('days') or 0)
    except (TypeError,ValueError): raise ValueError('Journal: 50 to 10000 MB and 1 to 365 days, or 0 for no limit of ours') from None
    if not (size==0 or 50<=size<=10000) or not (days==0 or 1<=days<=365):
        raise ValueError('Journal: 50 to 10000 MB and 1 to 365 days, or 0 for no limit of ours')
    path=journal_conf()
    if size or days:
        path.parent.mkdir(parents=True,exist_ok=True)
        _atomic_private_file(path,'# Written by the AmneziaWG 3.1 panel: Maintenance, Logs, Storage.\n[Journal]\n'
                             +(f'SystemMaxUse={size}M\nRuntimeMaxUse={size}M\n' if size else '')+(f'MaxRetentionSec={days}day\n' if days else ''),mode=0o644)
    else: path.unlink(missing_ok=True)
    cp=subprocess.run(['systemctl','restart','systemd-journald.service'],capture_output=True,text=True,timeout=60,check=False)
    if cp.returncode: raise RuntimeError('systemd-journald: '+(cp.stderr or '').strip()[-200:])
    audit({'event':'logging_changed','target':f'journal limit: {size or "-"} MB, {days or "-"} days'})
    return {'ok':True}


def audit_clean(days):
    """Drop entries older than that many days. The live file is replaced under the lock audit() takes."""
    import gzip
    limit=(datetime.now(timezone.utc)-timedelta(days=days)).isoformat()
    removed=0
    for path in audit_files():
        live=path==audit_file()
        fd=audit_open(path) if live else -1
        try:
            lines=_audit_read(path)
            kept=[x for x in lines if not '' < _audit_stamp(x) < limit]
            if len(kept)==len(lines): continue
            removed+=len(lines)-len(kept)
            if not kept and not live: path.unlink(); continue
            data=''.join(x+'\n' for x in kept).encode()
            stamp=path.stat().st_mtime
            handle,name=tempfile.mkstemp(prefix='.audit-',dir=path.parent)
            try:
                with os.fdopen(handle,'wb') as out:
                    out.write(gzip.compress(data) if path.suffix=='.gz' else data); out.flush(); os.fsync(out.fileno())
                os.chmod(name,0o600)
                os.utime(name,(stamp,stamp))
                os.replace(name,path)
            finally: Path(name).unlink(missing_ok=True)
        finally:
            if fd>=0: os.close(fd)
    return removed


def logs_clean(data,manager):
    """Remove old records now. What is removed and by whom stays in the audit log, whose last 30 days cannot be removed."""
    what,keep=data.get('what'),data.get('keep')
    if what not in LOG_KEEP or type(keep) is not int or keep not in LOG_KEEP[what]: raise ValueError('Invalid clean-up request')
    if what in ('journal','audit'): require_panel_password(data)      # they show who signed in to the server
    if what=='journal':
        before=journal_usage()
        for command in (['journalctl','--rotate'],['journalctl',f'--vacuum-time={keep}h']):
            cp=subprocess.run(command,capture_output=True,text=True,timeout=60,check=False)
            if cp.returncode: raise RuntimeError('journalctl: '+(cp.stderr or '').strip()[-200:])
        result={'bytes':max(0,before-journal_usage())}
        audit({'event':'logs_cleaned','target':f'system journal older than {keep} h'})
    elif what=='audit':
        result={'rows':audit_clean(keep)}
        audit({'event':'logs_cleaned','target':f'audit log older than {keep} days: {result["rows"]} entries'})
    else:
        result={'rows':sum(manager.child(i,'history-clean',{'kind':what,'days':keep})['removed'] for i in manager.interfaces())}
        audit({'event':'logs_cleaned','target':f'{what} older than {keep} days: {result["rows"]} records'})
    return {'ok':True,**result}


# -- forwarding (RFC 5424), once a minute by the sampler's unit
FORWARD_SOURCES={'panel':('panel','bot','helper'),'vpn':('kernel','kernel-check','sampler'),'backup':('backup',),'audit':()}
FORWARD_LINES=3000


def forward_file():
    return Path(os.environ.get('AWG31_LOG_FORWARD','/etc/awg31-panel/log-forward.json'))


def forward_state_file():
    return forward_file().with_name('log-forward.state')


def _forward_read(path):
    try: data=json.loads(path.read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def forward_settings(data):
    host=str(data.get('host') or '').strip().strip('[]').rstrip('.')
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?',host): raise ValueError('Invalid log server address')
    try: port=int(data.get('port') or 0)
    except (TypeError,ValueError): port=0
    if not 1<=port<=65535: raise ValueError('Invalid log server address')
    if data.get('proto') not in ('tls','tcp','udp') or data.get('level') not in LOG_LEVELS: raise ValueError('Invalid forwarding settings')
    sources=data.get('sources')
    if not isinstance(sources,list) or not sources or any(s not in FORWARD_SOURCES for s in sources): raise ValueError('Choose at least one source')
    ca=str(data.get('ca') or '').replace('\r\n','\n').strip()
    if data.get('keep_ca') is True and not ca: ca=str(_forward_read(forward_file()).get('ca') or '')
    if ca:
        import ssl
        if len(ca)>20000: raise ValueError('The certificate is not a valid PEM')
        try: ssl.create_default_context().load_verify_locations(cadata=ca)
        except (ssl.SSLError,ValueError): raise ValueError('The certificate is not a valid PEM') from None
    return {'host':host,'port':port,'proto':data['proto'],'level':data['level'],'sources':sorted(set(sources)),'ca':ca}


def syslog_line(at,level,app,text):
    import socket
    severity={'error':3,'warning':4,'info':6}[level]
    host=re.sub(r'[^!-~]','-',socket.gethostname())[:255] or '-'
    stamp=datetime.fromtimestamp(at,timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    return f"<{16*8+severity}>1 {stamp} {host} awg31-{re.sub(r'[^a-z0-9]','-',app)} - - - {' '.join(text.split())}".encode()[:8000]


def syslog_send(settings,lines):
    """TLS counts octets (RFC 5425), TCP ends lines with a line feed, UDP sends a datagram a line."""
    import socket
    address=(settings['host'],settings['port'])
    if settings['proto']=='udp':
        family,_,_,_,target=socket.getaddrinfo(*address,type=socket.SOCK_DGRAM)[0]
        with socket.socket(family,socket.SOCK_DGRAM) as sock:
            for line in lines: sock.sendto(line[:1400],target)
        return
    sock=socket.create_connection(address,timeout=6)
    try:
        if settings['proto']=='tls':
            import ssl
            context=ssl.create_default_context(cadata=settings['ca'] or None)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            sock=context.wrap_socket(sock,server_hostname=settings['host'])
            sock.sendall(b''.join(b'%d %s'%(len(x),x) for x in lines))
            sock.settimeout(3)
            try: sock.unwrap()                       # a refused session shows here at the latest
            except TimeoutError: pass
            except ssl.SSLError as exc:
                if 'ALERT' in str(exc).upper(): raise
            except OSError as exc:
                if isinstance(exc,ConnectionError): raise
        else:
            sock.sendall(b''.join(x+b'\n' for x in lines))
            sock.shutdown(socket.SHUT_WR)
    finally: sock.close()


def forward_error(exc):
    return re.sub(r'\s+',' ',f'{getattr(exc,"strerror",None) or exc}').strip()[:200] or type(exc).__name__


def logs_forward_status():
    settings,state=_forward_read(forward_file()),_forward_read(forward_state_file())
    if not settings: return {'enabled':False}
    today=datetime.now(timezone.utc).date().isoformat()
    return {'enabled':True,**{k:v for k,v in settings.items() if k!='ca'},'has_ca':bool(settings.get('ca')),
            'state':{'last':state.get('last',0),'waiting':state.get('waiting',0),'today':state.get('today',0) if state.get('day')==today else 0,'error':state.get('error',''),'error_at':state.get('error_at',0)}}


def journal_end():
    cp=subprocess.run(['journalctl','-n','0','--show-cursor','--no-pager'],capture_output=True,text=True,timeout=20,check=False)
    match=re.search(r'^-- cursor: (\S+)$',cp.stdout,re.M)
    return match[1] if match else ''


def logs_forward_set(data):
    """Where the logs go. The password: from then on another machine gets them."""
    require_panel_password(data)
    if data.get('off') is True:
        forward_file().unlink(missing_ok=True); forward_state_file().unlink(missing_ok=True)
        audit({'event':'logging_changed','target':'log forwarding off'})
        return {'ok':True}
    settings=forward_settings(data)
    if data.get('test') is True:
        try: syslog_send(settings,[syslog_line(time.time(),'info','panel','AmneziaWG 3.1 console: test message')])
        except (OSError,ValueError) as exc: raise ValueError('The log server did not accept the message: '+forward_error(exc)) from None
        return {'ok':True}
    old=_forward_read(forward_file())
    if not old:                                      # from now on, not the whole past
        _atomic_private_file(forward_state_file(),json.dumps({'cursor':journal_end(),'audit':datetime.now(timezone.utc).isoformat()})+'\n')
    _atomic_private_file(forward_file(),json.dumps(settings,indent=1)+'\n')
    audit({'event':'logging_changed','target':f"logs go to {settings['host']}:{settings['port']} ({settings['proto']})"[:110]})
    return {'ok':True}


def audit_after(stamp,mark):
    """Every entry written after the last one that was sent, the oldest first. The rotated files count too.
    mark: the digest of that entry; its place decides, because two entries may be written out of the order of their times."""
    found=[]
    for path in reversed(audit_files()):
        lines=[x for x in _audit_read(path) if x.strip()]
        place=next((i for i in range(len(lines)-1,-1,-1) if mark and audit_mark(lines[i])==mark),None)
        if place is not None: return lines[place+1:]+found
        found=[x for x in lines if _audit_stamp(x)>stamp]+found
        if lines and '' < _audit_stamp(lines[0])<=stamp: break          # the rest is older still
    return found


def audit_mark(line): return hashlib.sha256(line.encode()).hexdigest()[:24]


def logs_forward(manager):
    """Send what is new. The place is remembered only after the server took the lines, so an outage loses nothing the journal still has."""
    settings=_forward_read(forward_file())
    if not settings: return {'ok':True,'sent':0}
    state=_forward_read(forward_state_file())
    chosen={s for group in settings['sources'] for s in FORWARD_SOURCES[group]}
    units={k:v for k,v in log_units(manager).items() if k in chosen or (k.startswith('server:') and 'vpn' in settings['sources'])}
    names={v:k for k,v in units.items()}
    wanted=('error',) if settings['level']=='error' else ('error','warning') if settings['level']=='warning' else ('error','warning','info')
    mode=logging_settings()['masking']
    lines,cursor,audited,mark,waiting=[],state.get('cursor') or '',state.get('audit') or '',state.get('mark') or '',0
    if units and cursor:
        command=['journalctl','-q','--no-pager','-o','json',f'--after-cursor={cursor}',*journal_matches(units.values(),'kernel' in chosen)]
        with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,errors='replace') as proc:
            for count,line in enumerate(proc.stdout):
                try: cursor=json.loads(line).get('__CURSOR') or cursor
                except ValueError: continue
                row=journal_row(line,names)
                if row and row['level'] in wanted: lines.append(syslog_line(row['at'],row['level'],row['source'],log_outgoing(row['text'],mode)))
                if count+1>=FORWARD_LINES: break
            proc.kill()
    if 'audit' in settings['sources']:
        fresh=audit_after(audited,mark)
        waiting=max(0,len(fresh)-FORWARD_LINES)                         # they go with the next run, a minute later
        for raw in fresh[:FORWARD_LINES]:
            try: item=json.loads(raw)
            except ValueError: continue
            if not isinstance(item,dict) or not _audit_stamp(raw): continue
            audited,mark=_audit_stamp(raw),audit_mark(raw)
            words=' '.join(f'{k}={item[k]}' for k in ('event','target','actor') if item.get(k))
            lines.append(syslog_line(datetime.fromisoformat(audited).timestamp(),'info','audit',words))
    now=int(time.time()); today=datetime.now(timezone.utc).date().isoformat()
    try:
        if lines: syslog_send(settings,lines)
    except (OSError,ValueError) as exc:
        state.update(error=forward_error(exc),error_at=now,waiting=len(lines)+waiting)
        _atomic_private_file(forward_state_file(),json.dumps(state)+'\n')
        return {'ok':False,'error':state['error']}
    if state.get('day')!=today: state.update(day=today,today=0)
    if 'audit' not in settings['sources']: audited,mark=datetime.now(timezone.utc).isoformat(),''
    state.update(waiting=waiting,mark=mark,cursor=cursor or journal_end(),audit=audited or datetime.now(timezone.utc).isoformat(),today=state.get('today',0)+len(lines),error='')
    if lines: state['last']=now
    _atomic_private_file(forward_state_file(),json.dumps(state)+'\n')
    return {'ok':True,'sent':len(lines)}


# ------------------------------------------------------------------ AmneziaWG handshake debug
DEBUG_CONTROL=Path('/sys/kernel/debug/dynamic_debug/control')
MODULE_DIR=Path('/sys/module/amneziawg')


def _debug_until():
    return Path(os.environ.get('AWG31_DEBUG_UNTIL','/run/awg31/debug-until'))


def handshake_debug(data=None):
    """Kernel messages about handshakes for 15 minutes, then off by itself."""
    data=data or {}
    state=_debug_until()
    if 'enable' not in data:
        try: until=int(state.read_text().strip())
        except (OSError,ValueError): until=0
        if until and until<time.time(): until=0
        return {'enabled':bool(until),'until':until,'available':DEBUG_CONTROL.exists()}
    enable=bool(data.get('enable'))
    if not DEBUG_CONTROL.exists():
        if DEBUG_CONTROL==Path('/sys/kernel/debug/dynamic_debug/control') and not any(Path('/sys/kernel/debug').glob('*')):
            subprocess.run(['mount','-t','debugfs','none','/sys/kernel/debug'],capture_output=True,timeout=10,check=False)
        if not DEBUG_CONTROL.exists():
            raise ValueError('This kernel has no dynamic debug (CONFIG_DYNAMIC_DEBUG); handshake messages are not available')
    if not MODULE_DIR.exists(): raise ValueError('The AmneziaWG module is not loaded')
    with open(DEBUG_CONTROL,'w') as control:
        control.write('module amneziawg '+('+p' if enable else '-p')+'\n')
    subprocess.run(['systemctl','stop','awg31-debug-off.timer'],capture_output=True,timeout=10,check=False)
    if enable:
        until=int(time.time())+900
        state.parent.mkdir(parents=True,exist_ok=True); state.write_text(f'{until}\n')
        cp=subprocess.run(['systemd-run','--quiet','--collect','--on-active=15min','--unit','awg31-debug-off',
                           '--description','Switch AmneziaWG handshake debug off','/bin/sh','-c',
                           f"echo 'module amneziawg -p' > {DEBUG_CONTROL}; rm -f {state}"],
                          capture_output=True,text=True,timeout=15,check=False)
        if cp.returncode:
            with open(DEBUG_CONTROL,'w') as control: control.write('module amneziawg -p\n')
            state.unlink(missing_ok=True)
            raise RuntimeError('Could not schedule switching it off again: '+(cp.stderr or '').strip()[:200])
        audit({'event':'debug_changed','target':'handshake debug on for 15 min'})
        return {'enabled':True,'until':until,'available':True}
    state.unlink(missing_ok=True)
    audit({'event':'debug_changed','target':'handshake debug off'})
    return {'enabled':False,'until':0,'available':True}


# ------------------------------------------------------------------ audit log: paging and filters
def audit_list(data=None):
    """Newest first, filtered by event, date range and text; read as a stream, whatever the file size."""
    data=data or {}
    event=str(data.get('event',''))
    if event and event not in VALID_AUDIT: raise ValueError('Unknown event')
    text=str(data.get('query',''))[:80].lower()
    since=str(data.get('since',''))[:10]; until=str(data.get('until',''))[:10]
    for value in (since,until):
        if value and not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',value): raise ValueError('Dates: YYYY-MM-DD')
    try: page=max(1,int(data.get('page',1)))
    except (TypeError,ValueError): page=1
    try: size=min(1000,max(10,int(data.get('size',50))))
    except (TypeError,ValueError): size=50
    matched=[]
    import gzip
    base=audit_file()
    # logrotate keeps up to 30 older files (audit.jsonl.N.gz, the newest is .1): oldest first, then the live one.
    rotated=sorted((p for p in base.parent.glob(base.name+'.*') if re.fullmatch(re.escape(base.name)+r'\.[0-9]{1,3}(?:\.gz)?',p.name)),
                   key=lambda p:-int(p.name[len(base.name)+1:].split('.')[0])) if base.parent.is_dir() else []
    for path in rotated+[base]:
        if not path.is_file() or path.is_symlink(): continue
        opener=gzip.open if path.name.endswith('.gz') else open
        with opener(path,'rt',encoding='utf-8',errors='replace') as stream:
            for line in stream:
                try: item=json.loads(line)
                except ValueError: continue
                if not isinstance(item,dict): continue
                stamp=str(item.get('timestamp',''))
                if event and item.get('event')!=event: continue
                if since and stamp[:10]<since: continue
                if until and stamp[:10]>until: continue
                if text and text not in (str(item.get('event',''))+' '+str(item.get('target',''))+' '+str(item.get('actor',''))).lower(): continue
                matched.append({'timestamp':stamp,'event':str(item.get('event','')),'target':str(item.get('target','')),'actor':str(item.get('actor',''))})
    matched.reverse()
    total=len(matched)
    return {'entries':matched[(page-1)*size:page*size],'total':total,'page':page,'size':size,
            'pages':max(1,(total+size-1)//size),'events':sorted(VALID_AUDIT)}


# ------------------------------------------------------------------ support report
_KEY=re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=])')
_TOKEN=re.compile(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}')


def redact(text):
    """Keys, tokens and public addresses out; always the full mask, whatever the panel setting."""
    text=_TOKEN.sub('[token]',_KEY.sub('[key]',str(text)))
    text=re.sub(r'(?im)^(\s*(?:PrivateKey|PresharedKey|PublicKey|HeaderProtectionKey|Endpoint|Password|Secret|Token)\s*=\s*).*$',r'\1[removed]',text)
    text=re.sub(r'(?im)^(\s*endpoint:\s*).*$',r'\1[removed]',text)              # `awg show`
    return mask_text(text,'full')


def support_report(manager):
    """A tar.gz with what is needed to understand a problem, and nothing that opens the server."""
    import sys
    def command(args,timeout=20):
        try:
            cp=subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=False)
            return (cp.stdout or '')+(('\n[stderr]\n'+cp.stderr) if cp.stderr.strip() else '')
        except (OSError,subprocess.TimeoutExpired) as exc:
            return f'[{" ".join(args[:2])}: {exc}]'
    files={}
    version=''
    for candidate in (Path('/opt/awg31-panel/VERSION'),):
        try: version=candidate.read_text().strip()
        except OSError: pass
    files['system.txt']='\n'.join((
        f'AmneziaWG 3.1 Console {version or "?"}', f'Generated {datetime.now(timezone.utc).isoformat()}',
        '--- os-release', command(['cat','/etc/os-release']), '--- uname', command(['uname','-a']),
        '--- module', command(['cat','/sys/module/amneziawg/version']), command(['dkms','status','-m','amneziawg']),
        '--- python', sys.version, '--- services',
        command(['systemctl','--no-pager','--plain','list-units','awg*','--all']),
        '--- forwarding', command(['sysctl','net.ipv4.ip_forward']),
        '--- addresses', command(['ip','-brief','address']), '--- routes', command(['ip','route']),
        '--- firewall', command(['nft','list','ruleset'],30) or command(['iptables-save'])))
    for iface in manager.interfaces():
        try: files[f'diagnostics-{iface}.json']=json.dumps(diagnose(manager,iface),indent=1,ensure_ascii=False)
        except Exception as exc: files[f'diagnostics-{iface}.json']=f'[{exc}]'
        files[f'awg-show-{iface}.txt']=command(['awg','show',iface])
        try: files[f'{iface}.conf']=manager.conf_path(iface).read_text()
        except OSError as exc: files[f'{iface}.conf']=f'[{exc}]'
    for source in LOG_SOURCES:
        try: files[f'journal-{source}.txt']='\n'.join(logs_read({'source':source,'lines':300})['lines'])
        except (OSError,RuntimeError,ValueError) as exc: files[f'journal-{source}.txt']=f'[{exc}]'
    for iface in manager.interfaces():
        try: files[f'journal-awg-quick-{iface}.txt']='\n'.join(logs_read({'source':'server:'+iface,'lines':200},manager)['lines'])
        except (OSError,RuntimeError,ValueError) as exc: files[f'journal-awg-quick-{iface}.txt']=f'[{exc}]'
    files['audit.jsonl']='\n'.join(json.dumps(x,ensure_ascii=False) for x in reversed(audit_list({'size':300})['entries']))
    files['README.txt']=('Support report of AmneziaWG 3.1 Console. Keys, tokens, endpoints and public IP addresses\n'
                         'are replaced ([key], [token], [removed], IP-xxxxxx). Check it before you send it anywhere.\n')
    buffer=io.BytesIO()
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    with tarfile.open(fileobj=buffer,mode='w:gz') as archive:
        for name,content in files.items():
            raw=redact(content).encode('utf-8',errors='replace')
            info=tarfile.TarInfo(f'awg31-support-{stamp}/{name}'); info.size=len(raw); info.mtime=int(time.time()); info.mode=0o600
            archive.addfile(info,io.BytesIO(raw))
    audit({'event':'support_report','target':f'{len(files)} files'})
    return {'name':f'awg31-support-{stamp}.tar.gz','data':base64.b64encode(buffer.getvalue()).decode()}


# ------------------------------------------------------------------ update and rollback from the panel
UPDATE_STATE=Path(os.environ.get('AWG31_UPDATE_STATE','/var/lib/awg31-panel/update-state.json'))
UPDATE_LOG=Path(os.environ.get('AWG31_UPDATE_LOG','/var/log/awg31-panel/update.log'))
UPDATE_RUNNER=Path(os.environ.get('AWG31_UPDATE_RUNNER','/usr/local/libexec/awg31/scripts/update-run.sh'))
SNAPSHOT_TOOL=Path(os.environ.get('AWG31_SNAPSHOT_TOOL','/usr/local/libexec/awg31/scripts/awg31-snapshot.py'))
UPDATE_UNIT='awg31-update'
APP_VERSION=Path(os.environ.get('AWG31_APP_VERSION','/opt/awg31-panel/VERSION'))


def _installed_version():
    try: text=APP_VERSION.read_text().strip()
    except OSError: return ''
    return text if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',text) else ''


def _installed_build():
    """1.26: the number of an installed build of the dev branch, 0 for a release."""
    try: found=re.match(r'dev-([1-9][0-9]{0,6})(?:\s|$)',APP_VERSION.with_name('BUILD').read_text())
    except OSError: return 0
    return int(found.group(1)) if found else 0


def _version_key(text):
    found=re.fullmatch(r'v?([0-9]+)\.([0-9]+)\.([0-9]+)',str(text or ''))
    return tuple(int(x) for x in found.groups()) if found else None


def _update_running():
    cp=subprocess.run(['systemctl','is-active','--quiet',UPDATE_UNIT],capture_output=True,timeout=10,check=False)
    return cp.returncode==0


def _snapshot_list():
    if not SNAPSHOT_TOOL.exists(): return []
    cp=subprocess.run(['python3',str(SNAPSHOT_TOOL),'list','--json'],capture_output=True,text=True,timeout=30,check=False)
    try: items=json.loads(cp.stdout or '[]')
    except ValueError: return []
    return [x for x in items if isinstance(x,dict)][:20]


def _snapshot_keep():
    if not SNAPSHOT_TOOL.exists(): return 5
    cp=subprocess.run(['python3',str(SNAPSHOT_TOOL),'keep'],capture_output=True,text=True,timeout=30,check=False,
                      env={**os.environ,'AWG31_SNAPSHOT_NO_AUDIT':'1'})
    try: return int(json.loads(cp.stdout).get('keep',5))
    except (ValueError,TypeError,AttributeError): return 5


def snapshot_keep(data):
    """How many snapshots before an update are kept (0.38). Extra ones are removed at the next update."""
    if 'keep' not in data: return {'ok':True,'keep':_snapshot_keep()}
    keep=data.get('keep')
    if not isinstance(keep,int) or isinstance(keep,bool) or not 1<=keep<=20: raise ValueError('Keep 1 to 20 snapshots')
    before=_snapshot_keep()
    cp=subprocess.run(['python3',str(SNAPSHOT_TOOL),'keep',str(keep)],capture_output=True,text=True,timeout=30,check=False,
                      env={**os.environ,'AWG31_SNAPSHOT_NO_AUDIT':'1'})
    if cp.returncode: raise RuntimeError((cp.stderr or cp.stdout or 'keep failed').strip()[:200])
    try: audit({'event':'snapshot_keep_changed','target':f'{before} -> {keep}'})
    except (ValueError,OSError): pass
    return {'ok':True,'keep':keep}


def snapshot_delete(data):
    """Delete rollback snapshots: one ("name") or several at once ("names", 0.37).
    Not while an update or a rollback runs: it may be using them."""
    names=data.get('names') if isinstance(data.get('names'),list) else [data.get('name','')]
    names=[str(x) for x in names][:20]
    if not names or any(not re.fullmatch(r'awg31-upgrade\.[A-Za-z0-9_.-]{4,64}',x) for x in names): raise ValueError('Invalid snapshot')
    if _update_running(): raise ValueError('An update or rollback is running; try again when it has finished')
    present={x.get('name') for x in _snapshot_list()}
    deleted,gone=[],[]
    for name in dict.fromkeys(names):
        # Already gone: a form sent twice (a reload after a timeout) is not an error (0.32.2).
        if name not in present: gone.append(name); continue
        cp=subprocess.run(['python3',str(SNAPSHOT_TOOL),'delete',name,'--background'],capture_output=True,text=True,timeout=120,check=False,
                          env={**os.environ,'AWG31_SNAPSHOT_NO_AUDIT':'1'})
        if cp.returncode: raise RuntimeError((cp.stderr or cp.stdout or 'delete failed').strip()[:200])
        deleted.append(name)
        # The tool would ask awg31mgr to write this and wait for the lock this process holds (0.37.1).
        try: audit({'event':'snapshot_deleted','target':name})
        except (ValueError,OSError): pass
    if not isinstance(data.get('names'),list):              # one snapshot: the answer of 0.32
        return {'ok':True,'name':names[0],**({'gone':True} if gone else {})}
    return {'ok':True,'deleted':deleted,'gone':gone}


def update_status(data=None):
    """The last update or rollback started from the panel, its log, and the snapshots to roll back to."""
    try: state=json.loads(UPDATE_STATE.read_text())
    except (OSError,ValueError): state={}
    running=_update_running()
    if state.get('status')=='running' and not running:
        state['status']='failed'                  # the unit died without writing an outcome
    try:
        with open(UPDATE_LOG,'rb') as log:
            log.seek(0,2); size=log.tell(); log.seek(max(0,size-24000))
            tail=log.read().decode('utf-8','replace')
    except OSError:
        tail=''
    lines=tail.splitlines()[-200:]
    return {'state':state,'running':running,'log':redact('\n'.join(lines)),
            'version':_installed_version(),'build':_installed_build(),'snapshots':_snapshot_list(),'keep':_snapshot_keep(),
            'available':UPDATE_RUNNER.exists() and SNAPSHOT_TOOL.exists()}


UPDATE_CHECK=Path(os.environ.get('AWG31_UPDATE_SETTINGS','/etc/awg31-panel/update-check.json'))


def _update_channel():
    try: known=json.loads(UPDATE_CHECK.read_text()).get('channel')
    except (OSError,ValueError,AttributeError): return 'stable'
    return known if known=='dev' else 'stable'


def update_check_set(data):
    """1.21.1: when the panel looks for a new release. The panel's user reads this file and cannot write it.
    1.26: and where: the releases ("stable") or the builds of the dev branch; without "channel" it stays as it is."""
    settings={}
    for key in ('login','telegram'):
        if type(data.get(key)) is not bool: raise ValueError('Invalid update check settings')
        settings[key]=data[key]
    for key,high in (('hour',23),('minute',59),('weekday',6)):
        if type(data.get(key)) is not int or not 0<=data[key]<=high: raise ValueError('Invalid update check settings')
        settings[key]=data[key]
    if data.get('schedule') not in ('off','hourly','6h','12h','daily','weekly'): raise ValueError('Invalid update check settings')
    settings['schedule']=data['schedule']
    before=_update_channel(); channel=data.get('channel',before)
    if channel not in ('stable','dev'): raise ValueError('Invalid update check settings')
    if channel=='dev': settings['channel']='dev'
    UPDATE_CHECK.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(UPDATE_CHECK,json.dumps(settings,indent=1)+'\n',mode=0o644)
    audit({'event':'update_check_changed','target':settings['schedule']+(' login' if settings['login'] else '')+(' telegram' if settings['telegram'] else '')})
    if channel!=before: audit({'event':'update_channel_changed','target':f'{before} -> {channel}'})
    return {'ok':True}


def _newer(tag):
    """Is this release or build of dev (dev-57) newer than what is installed? A release follows the builds of its own version."""
    built=re.fullmatch(r'dev-([1-9][0-9]{0,6})',tag)
    if built: return int(built.group(1))>_installed_build()
    if not re.fullmatch(r'v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}',tag): return False
    wanted,current=_version_key(tag),_version_key(_installed_version())
    return not current or wanted>current or wanted==current and _installed_build()>0


def _returnable(tag):
    """1.26.4: from a build of dev back to a release with a lower number. Only to one that knows the channels (1.26):
    it reads the same databases."""
    if not re.fullmatch(r'v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}',tag) or not _installed_build() or _update_channel()=='dev': return False
    return (1,26,0)<=tuple(int(x) for x in tag[1:].split('.'))<tuple(int(x) for x in _installed_version().split('.'))


def update_found(data):
    """The panel has seen a newer release: written to the audit log once, from where the bot takes it."""
    tag=str(data.get('tag',''))
    if not _newer(tag): raise ValueError('Invalid version')
    told=UPDATE_STATE.with_name('update-found')
    try: known=told.read_text().strip()
    except OSError: known=''
    if known==tag: return {'ok':True,'new':False}
    _atomic_private_file(told,tag+'\n')
    audit({'event':'panel_release_found','target':tag})
    return {'ok':True,'new':True}


def update_start(data):
    """Start an update to a newer release, or a rollback to a snapshot, in a transient unit.
    Releases and builds of dev come only from this project's GitHub page; the installer checks their SHA256 and signature."""
    require_admin(data)
    action=str(data.get('action','')); target=str(data.get('target',''))
    if action=='update':
        if not re.fullmatch(r'v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}|dev-[1-9][0-9]{0,6}',target): raise ValueError('Invalid version')
        if target.startswith('dev-') and _update_channel()!='dev': raise ValueError('Choose the development channel first')
        if not _newer(target): raise ValueError('Only a newer release can be installed here; use a rollback to go back')
    elif action=='return':
        if not _returnable(target): raise ValueError('Going back is for a build of the development branch, on the main channel, to v1.26.0 or newer')
    elif action=='rollback':
        if not re.fullmatch(r'awg31-upgrade\.[A-Za-z0-9_.-]{4,64}',target): raise ValueError('Invalid snapshot')
        if not any(x.get('name')==target and x.get('usable') for x in _snapshot_list()): raise ValueError('No such snapshot')
    else:
        raise ValueError('action: update, return or rollback')
    if not UPDATE_RUNNER.exists(): raise ValueError('The update runner is not installed; run sudo awg31 update once')
    if _update_running(): raise ValueError('An update is already running')
    # A private copy: the update replaces the installed runner while it runs. It is read by
    # bash rather than executed, because /run is mounted noexec on some systems.
    fd,copy=tempfile.mkstemp(prefix='awg31-update-run.',suffix='.sh',dir='/run')
    with os.fdopen(fd,'wb') as out: out.write(UPDATE_RUNNER.read_bytes())
    os.chmod(copy,0o700)
    cp=subprocess.run(['systemd-run','--quiet','--collect','--unit',UPDATE_UNIT,'--description',
                       'AmneziaWG 3.1 Console update started from the panel',
                       '--property=TimeoutStartSec=30min','/bin/bash','-c','/bin/bash "$0" "$1" "$2"; code=$?; rm -f "$0"; exit $code',
                       copy,action,target],capture_output=True,text=True,timeout=20,check=False)
    if cp.returncode:
        os.unlink(copy)
        raise RuntimeError('Could not start the update: '+(cp.stderr or '').strip()[:200])
    audit({'event':'panel_update_started','target':f'{action} {target}'})
    return {'ok':True,'action':action,'target':target}


# ------------------------------------------------------------------ 1.1: the AmneziaWG kernel module
MODULE_SCRIPT=Path(os.environ.get('AWG31_MODULE_SCRIPT','/usr/local/libexec/awg31/scripts/module-update.sh'))
MODULE_STATE=Path(os.environ.get('AWG31_MODULE_STATE','/var/lib/awg31-panel/module-update.json'))
MODULE_LOADED=Path(os.environ.get('AWG31_MODULE_LOADED','/sys/module/amneziawg/version'))
MODULE_UNIT='awg31-module-update'


def module_pinned():
    """The module version this release pins (module-pins.sh next to module-update.sh)."""
    try: found=re.search(r'^EXPECTED_VERSION=([0-9A-Za-z.+~-]{1,40})$',MODULE_SCRIPT.with_name('module-pins.sh').read_text(),re.M)
    except OSError: return ''
    return found.group(1) if found else ''


def module_loaded():
    try: return MODULE_LOADED.read_text().strip()[:40]
    except OSError: return ''


def _module_running():
    cp=subprocess.run(['systemctl','is-active','--quiet',MODULE_UNIT],capture_output=True,timeout=10,check=False)
    return cp.returncode==0


# ---- 1.27: the certificate of the panel, and the state of what protects this server, in one answer ----
CERT_TIMERS=('certbot.timer','certbot-renew.timer','snap.certbot.renew.timer')


def nginx_site(): return Path(os.environ.get('AWG31_NGINX_SITE','/etc/nginx/conf.d/awg31-panel.conf'))
def cert_state_file(): return Path(os.environ.get('AWG31_CERT_STATE','/var/lib/awg31-panel/cert.json'))


def cert_read(path):
    """(from, until, self-signed) of a PEM file."""
    cp=subprocess.run(['openssl','x509','-in',str(path),'-noout','-startdate','-enddate','-subject','-issuer'],
                      capture_output=True,text=True,timeout=10,check=False,env={**os.environ,'LC_ALL':'C'})
    if cp.returncode: raise ValueError('The certificate cannot be read')
    said=dict(line.split('=',1) for line in cp.stdout.splitlines() if '=' in line)
    when=lambda key: datetime.strptime(' '.join(said[key].split()),'%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc).timestamp()
    return when('notBefore'),when('notAfter'),said.get('subject','').strip()==said.get('issuer','').strip()


def cert_status(now=None):
    """The certificate Nginx shows for the panel. stage: 0 in order, 1 due, 2 a week left, 3 two days left, 4 expired.

    certbot renews when a third of the life is left. One with less than a quarter was missed, whatever its length."""
    now=now or time.time()
    try: text=nginx_site().read_text()
    except OSError: return {'kind':'none'}
    path=re.search(r'^\s*ssl_certificate\s+(/[^;\s]+)\s*;',text,re.M); host=re.search(r'^\s*server_name\s+([A-Za-z0-9.-]+)\s*;',text,re.M)
    if not path: return {'kind':'none'}
    result={'kind':'certbot' if path[1].startswith('/etc/letsencrypt/live/') else 'own','host':host[1] if host else ''}
    try: since,until,own=cert_read(path[1])
    except (OSError,KeyError,ValueError,subprocess.SubprocessError): return {**result,'stage':1,'unreadable':True}
    if own: result['kind']='self'
    left=until-now
    due=(until-since)*.25 if result['kind']=='certbot' else min(14*86400,(until-since)*.25)
    stage=0 if left>due else 4 if left<=0 else 3 if left<=2*86400 else 2 if left<=7*86400 else 1
    result.update(until=int(until),days=max(0,int(left//86400)),stage=stage)
    if result['kind']=='certbot':
        result['timer']=any(subprocess.run(['systemctl','is-enabled','--quiet',x],capture_output=True,timeout=10,check=False).returncode==0 for x in CERT_TIMERS)
    return result


def cert_watch(now=None):
    """From the sampler, once an hour: one message when a renewal was missed, one more at each worse stage, one when it is done."""
    now=now or time.time(); file=cert_state_file()
    try: known=json.loads(file.read_text())
    except (OSError,ValueError): known={}
    if not isinstance(known,dict): known={}
    if 0<=now-float(known.get('at') or 0)<3600: return None
    cert=cert_status(now); stage,told=int(cert.get('stage') or 0),int(known.get('told') or 0)
    if stage>told and not cert.get('unreadable'):
        audit({'event':'cert_expiring','target':f'{cert["host"] or "HTTPS"}: {cert["days"]} days left' if stage<4 else f'{cert["host"] or "HTTPS"}: expired'})
        told=stage
    elif told and not stage and cert['kind']!='none':
        audit({'event':'cert_renewed','target':f'{cert["host"] or "HTTPS"}: {cert["days"]} days left'}); told=0
    elif cert['kind']=='none': told=0
    _atomic_private_file(file,json.dumps({'at':now,'told':told})+'\n')
    return cert


def guard_status(manager,dns):
    """What the overview shows under the state of the servers."""
    names=set(manager.interfaces())
    settings=dns.load()['servers']
    on=sorted(k for k,s in settings.items() if s['on'] and k in names)
    filter_={'on':on,'strict':sorted(k for k in on if settings[k]['strict'])}
    if on: filter_['state']=dns.state()
    policy=backup_policy(); copies=list_backups()['backups']
    made=int(datetime.strptime(copies[0]['created_at'],'%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp()) if copies else 0
    loaded,pinned=module_loaded(),module_pinned()
    return {'cert':cert_status(),'dns':filter_,'backup':{'at':made,'frequency':policy['frequency'],'encrypted':bool(copies and copies[0]['encrypted'])},
            'module_due':bool(loaded and pinned and loaded!=pinned)}


def module_status(data=None):
    """The loaded and the pinned AmneziaWG module, and the last module update (Maintenance -> Update)."""
    loaded,pinned=module_loaded(),module_pinned()
    try: state=json.loads(MODULE_STATE.read_text())
    except (OSError,ValueError): state={}
    if not isinstance(state,dict): state={}
    running=_module_running()
    log=''
    if running or state.get('state') in ('running','failed','done'):
        cp=subprocess.run(['journalctl','-t','awg31-module-update','-o','cat','-n','40','--no-pager'],
                          capture_output=True,text=True,timeout=15,check=False)
        log=(cp.stdout or '')[-6000:]
    return {'available':MODULE_SCRIPT.exists(),'loaded':loaded,'pinned':pinned,
            'due':bool(loaded and pinned and loaded!=pinned),'running':running,
            'state':{k:state.get(k) for k in ('state','message','from','to','at') if k in state},'log':log}


def module_update_start(data):
    """sudo awg31 module-update --yes, in a transient unit: the panel keeps working, the VPN pauses a few seconds."""
    require_admin(data)
    if not MODULE_SCRIPT.exists(): raise ValueError('The module updater is not installed; run sudo awg31 update once')
    status=module_status()
    if not status['due']: raise ValueError('The pinned AmneziaWG module is already loaded')
    if status['running']: raise ValueError('A module update is already running')
    if _update_running(): raise ValueError('An update or rollback is running; try again when it has finished')
    lang='ru' if data.get('lang')=='ru' else 'en'
    cp=subprocess.run(['systemd-run','--quiet','--collect','--unit',MODULE_UNIT,'--description',
                       'AmneziaWG kernel module update started from the panel',f'--setenv=AWG31_LANG={lang}',
                       '--property=TimeoutStartSec=30min','/bin/bash',str(MODULE_SCRIPT),'--yes'],
                      capture_output=True,text=True,timeout=20,check=False)
    if cp.returncode: raise RuntimeError('Could not start the module update: '+(cp.stderr or '').strip()[:200])
    audit({'event':'module_update_started','target':f'{status["loaded"]} → {status["pinned"]}'})
    return {'ok':True,'from':status['loaded'],'to':status['pinned']}


# ------------------------------------------------------------------ 1.2: who may open the panel
# Nginx keeps the list itself (allow lines of the panel's site): the console's `sudo awg31 panel-allow`
# and the panel change the same lines. Labels and the "VPN networks" switch live beside it in a JSON file.
# A list changed from the panel is put back after three minutes unless the panel confirms it opens.
PANEL_ALLOW_SITE=Path(os.environ.get('AWG31_NGINX_SITE','/etc/nginx/conf.d/awg31-panel.conf'))
PANEL_ALLOW_META=Path(os.environ.get('AWG31_PANEL_ALLOW','/etc/awg31-panel/panel-allow.json'))
PANEL_ALLOW_PENDING=Path(os.environ.get('AWG31_PANEL_ALLOW_PENDING','/var/lib/awg31-panel/panel-allow-pending.json'))
PANEL_ALLOW_NGINX=os.environ.get('AWG31_NGINX_CMD','nginx')
PANEL_ALLOW_UNIT='awg31-panel-allow-revert'
PANEL_ALLOW_WAIT=180
PANEL_ALLOW_MAX=50
_ALLOW_LINE=re.compile(r'    (?:allow [0-9./]+|deny all);')
_LABEL_RE=re.compile(r'[^\x00-\x1f\x7f<>"]{0,40}')


def _allow_net(value):
    text=str(value or '').strip()
    try: net=ipaddress.ip_network(text,strict=False)
    except ValueError: net=None
    if not text or len(text)>18 or net is None or net.version!=4:
        raise ValueError(f'Not an IPv4 address or network: {text[:40]}')
    return str(net.network_address) if net.prefixlen==32 else str(net)


def _vpn_nets(mgr):
    nets=[]
    for iface in mgr.interfaces():
        try: nets.append((iface,str(ipaddress.ip_network(mgr.info(iface)['subnet'],strict=False))))
        except (OSError,KeyError,ValueError,sqlite3.Error): continue
    return nets


def _allow_meta():
    try:
        meta=json.loads(PANEL_ALLOW_META.read_text())
        if isinstance(meta,dict): return meta
    except (OSError,ValueError): pass
    return {}


def _allow_lines():
    """The networks of the site's allow lines (without 127.0.0.1, which the installer's own checks need)."""
    text=PANEL_ALLOW_SITE.read_text()
    found=re.findall(r'^    allow ([0-9./]+);$',text,re.M)
    return [x for x in found if x!='127.0.0.1']


def panel_allow_state(mgr):
    """The list as Nginx has it, with labels, and whether a change waits for its confirmation."""
    _allow_revert_overdue(mgr)
    if not PANEL_ALLOW_SITE.is_file(): return {'available':False}
    lines=_allow_lines()
    meta=_allow_meta()
    vpn=_vpn_nets(mgr)
    vpn_on=bool(meta.get('vpn')) and bool(lines)
    vpn_set=({net for _,net in vpn}|{str(x) for x in meta.get('vpn_nets') or []}) if vpn_on else set()
    labels={str(e.get('net')):str(e.get('label',''))[:40] for e in meta.get('entries') or [] if isinstance(e,dict)}
    entries=[{'net':x,'label':labels.get(x,'')} for x in lines if x not in vpn_set]
    pending=None
    try:
        record=json.loads(PANEL_ALLOW_PENDING.read_text())
        pending={'until':int(record['until']),'left':max(0,int(record['until'])-int(time.time()))}
    except (OSError,ValueError,KeyError,TypeError): pass
    return {'available':True,'mode':'list' if lines else 'all','entries':entries,'vpn':vpn_on,
            'vpn_nets':[{'interface':i,'net':n} for i,n in vpn],'pending':pending,'max':PANEL_ALLOW_MAX}


def _allow_write(nets):
    """Put the allow lines into the site, check it with Nginx and reload; the old site comes back on failure."""
    old=PANEL_ALLOW_SITE.read_text()
    lines=[x for x in old.split('\n') if not _ALLOW_LINE.fullmatch(x)]
    try: at=lines.index('    location = /login {')
    except ValueError: raise RuntimeError('The panel site has no sign-in location; run sudo awg31 nginx again') from None
    block=['    allow 127.0.0.1;']+[f'    allow {x};' for x in nets]+['    deny all;'] if nets else []
    PANEL_ALLOW_SITE.write_text('\n'.join(lines[:at]+block+lines[at:]))
    check=subprocess.run([PANEL_ALLOW_NGINX,'-t'],capture_output=True,text=True,timeout=30,check=False)
    if check.returncode:
        PANEL_ALLOW_SITE.write_text(old)
        raise RuntimeError('Nginx rejected the list; nothing was changed')
    reload=subprocess.run([PANEL_ALLOW_NGINX,'-s','reload'],capture_output=True,text=True,timeout=30,check=False)
    if reload.returncode:
        PANEL_ALLOW_SITE.write_text(old)
        subprocess.run([PANEL_ALLOW_NGINX,'-s','reload'],capture_output=True,timeout=30,check=False)
        raise RuntimeError('Nginx could not reload the list; nothing was changed')


def _allow_apply(mgr,mode,entries,vpn):
    nets=[e['net'] for e in entries]
    vpn_nets=[n for _,n in _vpn_nets(mgr) if n not in nets] if mode=='list' and vpn else []
    _allow_write(nets+vpn_nets if mode=='list' else [])
    _allow_store_meta({'entries':entries,'vpn':bool(vpn and mode=='list'),'vpn_nets':vpn_nets,
                       'changed':datetime.now(timezone.utc).isoformat(timespec='seconds')})


def _allow_store_meta(meta):
    PANEL_ALLOW_META.parent.mkdir(parents=True,exist_ok=True)
    tmp=PANEL_ALLOW_META.with_suffix('.tmp'); tmp.write_text(json.dumps(meta,ensure_ascii=False)); os.chmod(tmp,0o600)
    os.replace(tmp,PANEL_ALLOW_META)


def _allow_parse(data):
    mode='list' if data.get('mode')=='list' else 'all'
    raw=data.get('entries') or []
    if not isinstance(raw,list) or len(raw)>PANEL_ALLOW_MAX: raise ValueError(f'At most {PANEL_ALLOW_MAX} addresses')
    entries,seen=[],set()
    for item in raw:
        if not isinstance(item,dict): raise ValueError('Expected a list of addresses')
        if not str(item.get('net','')).strip():
            continue
        net=_allow_net(item.get('net'))
        label=str(item.get('label','')).strip()
        if not _LABEL_RE.fullmatch(label): raise ValueError('A label: up to 40 characters, without < > "')
        if net in seen: continue
        seen.add(net); entries.append({'net':net,'label':label})
    vpn=bool(data.get('vpn'))
    if mode=='list' and not entries and not vpn: raise ValueError('Add at least one address or the VPN networks, or choose everyone')
    return mode,entries,vpn


def _allow_covers(mgr,addr,entries,vpn):
    try: ip=ipaddress.ip_address(addr)
    except ValueError: return False
    nets=[e['net'] for e in entries]+([n for _,n in _vpn_nets(mgr)] if vpn else [])
    return any(ip.version==4 and ip in ipaddress.ip_network(n) for n in nets)


def _allow_summary(mode,entries,vpn):
    """For the audit log and Telegram: the networks themselves (masked as the log setting says)."""
    if mode!='list': return 'all'
    nets=[e['net'] for e in entries]+(['VPN'] if vpn else [])
    text=', '.join(nets)
    while len(text)>80 and len(nets)>1:
        nets=nets[:-1]; text=', '.join(nets)+f' (+{len(entries)+bool(vpn)-len(nets)})'
    return text[:90]


def panel_allow_set(mgr,data):
    """A new list from the panel: the password, a guard against shutting oneself out, and a way back."""
    require_admin(data)
    if not PANEL_ALLOW_SITE.is_file(): raise ValueError('Nginx is not set up for the panel (sudo awg31 nginx)')
    mode,entries,vpn=_allow_parse(data)
    addr=str(data.get('addr',''))[:45]
    direct=addr in ('127.0.0.1','::1','')
    if mode=='list' and not direct and not _allow_covers(mgr,addr,entries,vpn) and not data.get('ack'):
        raise ValueError('The list does not include the address you opened the panel from; tick the box to save it anyway')
    previous=panel_allow_state(mgr)
    if previous.get('pending'): _allow_cancel_timer()
    _allow_apply(mgr,mode,entries,vpn)
    summary=_allow_summary(mode,entries,vpn)
    if mode=='list':
        # Back to the old list in three minutes, unless the panel still opens and says so.
        record={'until':int(time.time())+PANEL_ALLOW_WAIT,
                'previous':{'mode':previous.get('mode','all'),'entries':previous.get('entries',[]),'vpn':previous.get('vpn',False)}}
        if previous.get('pending'):
            try: record['previous']=json.loads(PANEL_ALLOW_PENDING.read_text())['previous']
            except (OSError,ValueError,KeyError): pass
        PANEL_ALLOW_PENDING.parent.mkdir(parents=True,exist_ok=True)
        PANEL_ALLOW_PENDING.write_text(json.dumps(record,ensure_ascii=False)); os.chmod(PANEL_ALLOW_PENDING,0o600)
        cp=subprocess.run(['systemd-run','--quiet','--collect','--unit',PANEL_ALLOW_UNIT,f'--on-active={PANEL_ALLOW_WAIT}',
                           '--description','Put back the panel address list unless it was confirmed',
                           '/usr/local/sbin/awg31mgr','panel-allow-timeout'],capture_output=True,text=True,timeout=20,check=False)
        if cp.returncode:
            _allow_put_back(mgr,record['previous'])
            PANEL_ALLOW_PENDING.unlink(missing_ok=True)
            raise RuntimeError('Could not set the three-minute way back; the old list stays')
        summary+=' (3 min to confirm)'
    else:
        PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    audit({'event':'panel_allow_changed','target':summary})
    return {'ok':True,'mode':mode,'pending':mode=='list','wait':PANEL_ALLOW_WAIT if mode=='list' else 0}


def _allow_cancel_timer():
    subprocess.run(['systemctl','stop',PANEL_ALLOW_UNIT+'.timer'],capture_output=True,timeout=20,check=False)


def _allow_put_back(mgr,previous):
    _allow_apply(mgr,'list' if previous.get('mode')=='list' else 'all',
                 [{'net':_allow_net(e['net']),'label':str(e.get('label',''))[:40]} for e in previous.get('entries') or []],
                 bool(previous.get('vpn')))


def panel_allow_confirm(mgr,data=None):
    """The panel opened with the new list: keep it."""
    if not PANEL_ALLOW_PENDING.exists(): return {'ok':True,'confirmed':False}
    _allow_cancel_timer()
    PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    audit({'event':'panel_allow_confirmed','target':_allow_summary(**_allow_now(mgr))})
    return {'ok':True,'confirmed':True}


def _allow_now(mgr):
    state=panel_allow_state(mgr)
    return {'mode':state.get('mode','all'),'entries':state.get('entries',[]),'vpn':state.get('vpn',False)}


def panel_allow_revert(mgr,data=None,why='asked'):
    """Not confirmed in time (or the administrator asked): the list from before the change."""
    try: record=json.loads(PANEL_ALLOW_PENDING.read_text())
    except (OSError,ValueError): return {'ok':True,'reverted':False}
    if why=='timer' and int(record.get('until',0))>time.time()+5: return {'ok':True,'reverted':False}
    _allow_cancel_timer()
    _allow_put_back(mgr,record.get('previous') or {})
    PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    previous=record.get('previous') or {}
    reason='not confirmed' if why!='asked' else 'by hand'
    audit({'event':'panel_allow_reverted','target':f'{reason}: {_allow_summary(previous.get("mode","all"),previous.get("entries") or [],previous.get("vpn"))}'})
    return {'ok':True,'reverted':True}


def _allow_revert_overdue(mgr):
    """The timer is lost after a reboot: whoever looks at the list next puts an overdue change back."""
    try: until=int(json.loads(PANEL_ALLOW_PENDING.read_text())['until'])
    except (OSError,ValueError,KeyError,TypeError): return
    if until<time.time()-30: panel_allow_revert(mgr,why='overdue')


def panel_allow_refresh(mgr,data=None):
    """The VPN networks follow the servers: a server made or deleted after the list was saved, or the site
    written again by `sudo awg31 nginx` (which knows only the addresses). Labels stay; nothing to confirm."""
    if not PANEL_ALLOW_SITE.is_file() or PANEL_ALLOW_PENDING.exists(): return {'ok':True,'changed':False}
    meta=_allow_meta()
    lines=_allow_lines()
    if not meta.get('vpn') or not lines: return {'ok':True,'changed':False}
    known={str(x) for x in meta.get('vpn_nets') or []}|{n for _,n in _vpn_nets(mgr)}
    if not known & set(lines):
        # The list was written again without any VPN network (sudo awg31 nginx): the switch is off now.
        _allow_store_meta({**meta,'vpn':False,'vpn_nets':[]})
        return {'ok':True,'changed':False}
    state=panel_allow_state(mgr)
    want=[e['net'] for e in state['entries']]+[n for _,n in _vpn_nets(mgr) if n not in {e['net'] for e in state['entries']}]
    if want==lines: return {'ok':True,'changed':False}
    _allow_apply(mgr,'list',state['entries'],True)
    audit({'event':'panel_allow_changed','target':_allow_summary('list',state['entries'],True)+' (VPN networks updated)'})
    return {'ok':True,'changed':True}


def panel_allow_console(mgr,data):
    """sudo awg31 panel-allow LIST|all: the same list, labels kept; no confirmation (SSH does not go through Nginx)."""
    if not PANEL_ALLOW_SITE.is_file(): raise ValueError('Nginx is not set up for the panel (sudo awg31 nginx)')
    words=[x for x in re.split(r'[,\s]+',str(data.get('list',''))) if x]
    if words==['all']: words=[]
    state=panel_allow_state(mgr)
    labels={e['net']:e['label'] for e in state.get('entries',[])}
    entries=[{'net':n,'label':labels.get(n,'')} for n in dict.fromkeys(_allow_net(w) for w in words)]
    if len(entries)>PANEL_ALLOW_MAX: raise ValueError(f'At most {PANEL_ALLOW_MAX} addresses')
    if state.get('pending'): _allow_cancel_timer(); PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    keep_vpn=bool(state.get('vpn')) and bool(entries)
    _allow_apply(mgr,'list' if entries else 'all',entries,keep_vpn)
    summary=_allow_summary('list' if entries else 'all',entries,keep_vpn)
    audit({'event':'panel_allow_changed','target':summary+' (console)'})
    return {'ok':True,'summary':summary,'entries':[e['net'] for e in entries],'vpn':keep_vpn}


# ------------------------------------------------------------------ 0.20: owners with several devices
# An owner is a person with clients ("devices") on any server. Their shared limits (traffic, term,
# number of devices) live here, in one file for all servers; each client keeps only owner_id, and its
# telegram_id mirrors the owner's so that the bot keeps finding people the way it always did.
OWNER_ID=re.compile(r'^o[0-9a-f]{10}$')
OWNER_TELEGRAM=re.compile(r'^[1-9][0-9]{2,14}$')
OWNER_KINDS=('phone','laptop','tablet','router','tv')
OWNER_MAX_DEVICES=100
_OWNERS_SCHEMA="""CREATE TABLE IF NOT EXISTS owners (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, telegram_id TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL DEFAULT '', traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
    quota_period TEXT NOT NULL DEFAULT '', quota_month TEXT NOT NULL DEFAULT '',
    used_bytes INTEGER NOT NULL DEFAULT 0, expires_at TEXT NOT NULL DEFAULT '',
    max_devices INTEGER NOT NULL DEFAULT 0, self_add INTEGER NOT NULL DEFAULT 0,
    home_server TEXT NOT NULL DEFAULT '', blocked TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)"""
OWNER_COLUMNS=('id','name','telegram_id','comment','traffic_limit_bytes','quota_period','quota_month','used_bytes',
               'expires_at','max_devices','self_add','home_server','blocked','created_at')


def owners_db():
    return base_dir()/'owners.sqlite3'


def _owners_open():
    path=owners_db()
    fresh=not path.exists()
    path.parent.mkdir(parents=True,exist_ok=True)
    con=sqlite3.connect(path,timeout=20)
    con.row_factory=sqlite3.Row
    if fresh: os.chmod(path,0o600)
    con.execute(_OWNERS_SCHEMA)
    con.execute('CREATE UNIQUE INDEX IF NOT EXISTS owners_name ON owners(name COLLATE NOCASE)')
    # 1.26: groups an administrator made; they stay while they have no clients. Here, so that every backup has them.
    con.execute("CREATE TABLE IF NOT EXISTS client_groups(name TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT '')")
    return con, fresh


class _OwnersLock:
    """Owner changes are read-check-write across several databases: one at a time."""
    def __enter__(self):
        base_dir().mkdir(parents=True,exist_ok=True)
        self.handle=open(base_dir()/'owners.lock','a+')
        fcntl.flock(self.handle.fileno(),fcntl.LOCK_EX)
        return self
    def __exit__(self,*exc):
        self.handle.close()


def _owner_name(raw):
    name=' '.join(str(raw or '').split())
    if not 1<=len(name)<=40 or any(ord(c)<32 or c in '<>"\'`;\\' for c in name):
        raise ValueError('Имя владельца: от 1 до 40 символов, без < > " \' ` ; \\')
    return name


def _owner_expiry(raw):
    text=str(raw or '').strip()
    if not text: return ''
    try:
        if re.fullmatch(r'[0-9]{2}\.[0-9]{2}\.[0-9]{4}',text):
            moment=datetime.strptime(text,'%d.%m.%Y').replace(hour=23,minute=59,second=59)
        else:
            moment=datetime.fromisoformat(text.replace('Z','+00:00'))
            if re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',text): moment=moment.replace(hour=23,minute=59,second=59)
        if moment.tzinfo is None: moment=moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).isoformat()
    except (ValueError,OverflowError):
        raise ValueError('Срок владельца: дата ДД.ММ.ГГГГ или ГГГГ-ММ-ДД') from None


def _owner_fields(data, old, manager):
    old=old or {}
    def number(key,low,high,label):
        try: value=int(data.get(key,old.get(key,0)) or 0)
        except (TypeError,ValueError): raise ValueError(f'{label}: целое число') from None
        if not low<=value<=high: raise ValueError(f'{label}: от {low} до {high}')
        return value
    telegram=str(data.get('telegram_id',old.get('telegram_id','')) or '').strip()
    if telegram=='0': telegram=''
    if telegram and not OWNER_TELEGRAM.fullmatch(telegram):
        raise ValueError('Telegram ID: только цифры (числовой ID пользователя, не @имя)')
    comment=str(data.get('comment',old.get('comment','')) or '').strip()
    if len(comment)>200 or any(ord(c)<32 for c in comment): raise ValueError('Комментарий: до 200 символов')
    period=str(data.get('quota_period',old.get('quota_period','')) or '')
    if period not in ('','monthly'): raise ValueError('Период лимита: пусто или monthly')
    home=str(data.get('home_server',old.get('home_server','')) or '')
    if home and home not in manager.interfaces(): raise ValueError('Сервер для новых устройств не найден')
    self_add=data.get('self_add',old.get('self_add',0)) in (True,1,'1','on','true')
    return {'name':_owner_name(data.get('name',old.get('name',''))),'telegram_id':telegram,'comment':comment,
            'traffic_limit_bytes':number('traffic_limit_bytes',0,10**15,'Общий лимит трафика'),'quota_period':period,
            'expires_at':_owner_expiry(data.get('expires_at',old.get('expires_at',''))),
            'max_devices':number('max_devices',0,OWNER_MAX_DEVICES,'Максимум устройств'),
            'self_add':int(self_add),'home_server':home}


def owner_devices(manager):
    """{owner_id: [device, ...]} read straight from every server's database (read only)."""
    found={}
    for iface in manager.interfaces():
        try:
            with sqlite3.connect(f'file:{manager.db_path(iface)}?mode=ro',uri=True,timeout=10) as con:
                con.row_factory=sqlite3.Row
                columns={row[1] for row in con.execute('PRAGMA table_info(clients)')}
                if 'owner_id' not in columns: continue
                for row in con.execute("SELECT name,enabled,disabled_reason,used_bytes,telegram_id,owner_id,last_handshake "
                                       "FROM clients WHERE owner_id<>'' ORDER BY created_at,name"):
                    found.setdefault(row['owner_id'],[]).append({'interface':iface,'name':row['name'],'enabled':bool(row['enabled']),
                        'disabled_reason':row['disabled_reason'],'used_bytes':int(row['used_bytes'] or 0),
                        'last_handshake':int(row['last_handshake'] or 0)})
        except sqlite3.Error:
            continue
    return found


def _owner_state(row, now=None):
    """'' when the owner's devices may work, else 'quota' or 'expired'."""
    now=now or datetime.now(timezone.utc)
    if row['expires_at'] and datetime.fromisoformat(row['expires_at'])<=now: return 'expired'
    if row['traffic_limit_bytes'] and int(row['used_bytes'])>=int(row['traffic_limit_bytes']): return 'quota'
    return ''


def owners_blocked():
    """{owner_id: reason} for owners whose devices must stay off. Read by every sample and enable."""
    if not owners_db().exists(): return {}
    con,_=_owners_open()
    try: return {row['id']:row['blocked'] for row in con.execute("SELECT id,blocked FROM owners WHERE blocked<>''")}
    finally: con.close()


def _owner_public(row, devices):
    item={k:row[k] for k in OWNER_COLUMNS}
    item['self_add']=bool(item['self_add'])
    item['devices']=devices.get(row['id'],[])
    item['device_count']=len(item['devices'])
    return item


def _sync_servers(manager, payload):
    """Tell every server what changed; returns {iface: result}."""
    results={}
    for iface in manager.interfaces():
        try: results[iface]=manager.child(iface,'owner-sync',payload)
        except (RuntimeError,ValueError) as exc: results[iface]={'ok':False,'error':str(exc)[:200]}
    return results


def owners_migrate(manager, con=None):
    """Clients that only have a Telegram ID (as before 0.20, or restored from an old backup) get an owner:
    one per Telegram ID, named after it until the administrator renames it."""
    own=con is None
    if own: con,_=_owners_open()
    try:
        ids=set()
        for iface in manager.interfaces():
            try:
                with sqlite3.connect(f'file:{manager.db_path(iface)}?mode=ro',uri=True,timeout=10) as db:
                    columns={row[1] for row in db.execute('PRAGMA table_info(clients)')}
                    query=("SELECT DISTINCT telegram_id FROM clients WHERE telegram_id<>''"
                           +(" AND owner_id=''" if 'owner_id' in columns else ''))
                    ids|={str(row[0]) for row in db.execute(query) if OWNER_TELEGRAM.fullmatch(str(row[0]))}
            except sqlite3.Error:
                continue
        if not ids: return {}
        link={}
        for telegram in sorted(ids):
            row=con.execute('SELECT id FROM owners WHERE telegram_id=?',(telegram,)).fetchone()
            link[telegram]=row['id'] if row else _owner_insert(con,{'name':f'Telegram {telegram}','telegram_id':telegram})
        con.commit()
        _sync_servers(manager,{'link':link})
        return link
    finally:
        if own: con.close()


def _owner_insert(con, fields):
    name=fields['name']
    base,n=name,2
    while con.execute('SELECT 1 FROM owners WHERE name=? COLLATE NOCASE',(name,)).fetchone():
        name=f'{base[:36]} {n}';n+=1
    owner_id='o'+secrets.token_hex(5)
    values={'traffic_limit_bytes':0,'quota_period':'','quota_month':'','used_bytes':0,'expires_at':'','max_devices':0,
            'self_add':0,'home_server':'','blocked':'','comment':'','telegram_id':'',**fields,'id':owner_id,'name':name,
            'created_at':datetime.now(timezone.utc).isoformat(timespec='seconds')}
    if values['quota_period']=='monthly' and not values['quota_month']:
        values['quota_month']=datetime.now(timezone.utc).strftime('%Y-%m')
    con.execute(f'INSERT INTO owners ({",".join(OWNER_COLUMNS)}) VALUES ({",".join("?"*len(OWNER_COLUMNS))})',
                [values[c] for c in OWNER_COLUMNS])
    return owner_id


def owners_list(manager, data=None):
    with _OwnersLock():
        con,_=_owners_open()
        try:
            owners_migrate(manager,con)
            devices=owner_devices(manager)
            rows=[_owner_public(row,devices) for row in con.execute('SELECT * FROM owners ORDER BY name COLLATE NOCASE')]
        finally: con.close()
    wanted=str((data or {}).get('telegram_id','') or '')
    if wanted: rows=[row for row in rows if row['telegram_id']==wanted]
    return {'owners':rows,'kinds':list(OWNER_KINDS)}


def owner_set(manager, data):
    """Create (no id) or change an owner. Devices follow at once: Telegram ID, and on or off by the limits."""
    owner_id=str(data.get('id','') or '')
    if owner_id and not OWNER_ID.fullmatch(owner_id): raise ValueError('Неверный владелец')
    with _OwnersLock():
        con,_=_owners_open()
        try:
            old=dict(con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone() or {}) if owner_id else {}
            if owner_id and not old: raise ValueError('Владелец не найден')
            fields=_owner_fields(data,old,manager)
            clash=con.execute('SELECT id FROM owners WHERE name=? COLLATE NOCASE AND id<>?',(fields['name'],owner_id)).fetchone()
            if clash: raise ValueError('Владелец с таким именем уже есть')
            if fields['telegram_id']:
                clash=con.execute('SELECT name FROM owners WHERE telegram_id=? AND id<>?',(fields['telegram_id'],owner_id)).fetchone()
                if clash: raise ValueError(f'Этот Telegram ID уже у владельца «{clash["name"]}»')
            devices=owner_devices(manager)
            if fields['max_devices'] and owner_id and len(devices.get(owner_id,[]))>fields['max_devices']:
                raise ValueError(f'У владельца уже {len(devices[owner_id])} устройств: удалите лишние или увеличьте максимум')
            if owner_id:
                month=datetime.now(timezone.utc).strftime('%Y-%m')
                if fields['quota_period']=='monthly' and old['quota_period']!='monthly': fields['quota_month']=month
                con.execute('UPDATE owners SET '+','.join(f'{k}=?' for k in fields)+' WHERE id=?',[*fields.values(),owner_id])
            else:
                owner_id=_owner_insert(con,fields)
            if data.get('reset_used') in (True,1,'1','on'):
                con.execute('UPDATE owners SET used_bytes=0 WHERE id=?',(owner_id,))
            row=con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone()
            state=_owner_state(row)
            con.execute('UPDATE owners SET blocked=? WHERE id=?',(state,owner_id))
            con.commit()
            blocked={r['id']:r['blocked'] for r in con.execute("SELECT id,blocked FROM owners WHERE blocked<>''")}
            payload={'blocked':blocked}
            if old and old.get('telegram_id','')!=fields['telegram_id']: payload['telegram']={owner_id:fields['telegram_id']}
            results=_sync_servers(manager,payload)
            row=con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone()
            item=_owner_public(row,owner_devices(manager))
        finally: con.close()
    audit({'event':'owner_changed' if old else 'owner_created','target':f'{item["name"]} ({owner_id})'[:120]})
    _owner_audit_changes(results)
    return {'ok':True,'owner':item}


def _owner_audit_changes(results):
    for iface,result in results.items():
        for name in result.get('disabled',[]) if isinstance(result,dict) else []:
            audit({'event':'client_disabled','target':f'{iface}/{name} (owner limit)'})
        for name in result.get('enabled',[]) if isinstance(result,dict) else []:
            audit({'event':'client_enabled','target':f'{iface}/{name} (owner limit)'})


def owner_delete(manager, data):
    """The owner goes; their devices stay, without an owner (and without the Telegram link)."""
    owner_id=str(data.get('id','') or '')
    if not OWNER_ID.fullmatch(owner_id): raise ValueError('Неверный владелец')
    with _OwnersLock():
        con,_=_owners_open()
        try:
            row=con.execute('SELECT name FROM owners WHERE id=?',(owner_id,)).fetchone()
            if not row: raise ValueError('Владелец не найден')
            con.execute('DELETE FROM owners WHERE id=?',(owner_id,))
            con.commit()
            blocked={r['id']:r['blocked'] for r in con.execute("SELECT id,blocked FROM owners WHERE blocked<>''")}
        finally: con.close()
        results=_sync_servers(manager,{'removed':[owner_id],'blocked':blocked})
    audit({'event':'owner_deleted','target':f'{row["name"]} ({owner_id})'[:120]})
    _owner_audit_changes(results)
    return {'ok':True,'id':owner_id}


# ------------------------------------------------------------------ 1.26: client groups
GROUPS_MAX=200


def _group_name(raw):
    """The same rules as in awg31ctl (valid_group); "+" is the forms' own word for "a new group"."""
    name=' '.join(str(raw or '').split())
    if not 1<=len(name)<=32 or name=='+' or any(ord(c)<32 or c in '<>"\'`;' for c in name):
        raise ValueError('Имя группы: от 1 до 32 символов, без < > " \' ` ;')
    return name


def _group_clients(manager):
    found=[]
    for iface in manager.interfaces():
        try:
            with sqlite3.connect(f'file:{manager.db_path(iface)}?mode=ro',uri=True,timeout=10) as con:
                if 'group_name' not in {row[1] for row in con.execute('PRAGMA table_info(clients)')}: continue
                found+=[{'interface':iface,'name':name,'group':group,'enabled':bool(enabled),'last_handshake':int(seen or 0)}
                        for name,group,enabled,seen in con.execute('SELECT name,group_name,enabled,last_handshake FROM clients ORDER BY created_at,name')]
        except sqlite3.Error:
            continue
    return found


def _groups_made():
    if not owners_db().exists(): return set()
    con,_=_owners_open()
    try: return {row['name'] for row in con.execute('SELECT name FROM client_groups')}
    finally: con.close()


def groups_list(manager):
    """Every group: the ones made here, with or without clients, and any name that a client carries."""
    clients=_group_clients(manager)
    names=_groups_made()|{c['group'] for c in clients if c['group']}
    return {'groups':sorted(names,key=lambda x:(x.casefold(),x)),'clients':clients}


def _group_in_bot(old, new=''):
    """The bot's report and pause name a group: they follow a rename. Returns whether the report is about this group."""
    file=bot_config_file()
    try: config=json.loads(file.read_text())
    except (OSError,ValueError): return False
    report=config.get('quality') if isinstance(config.get('quality'),dict) else {}
    pause=(config.get('monitor_options') or {}).get('mute') or {}
    used=report.get('group')==old
    paused=pause.get('scope')=='group' and pause.get('name')==old
    if new and (used or paused):
        if used: report['group']=new
        if paused: pause['name']=new
        _bot_config_write(file,config)
        subprocess.run(['systemctl','try-restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    return used


def group_set(manager, data):
    """create, rename, delete, or members (add and remove: clients as {"interface","name"})."""
    action=data.get('action'); name=_group_name(data.get('name'))
    if action not in ('create','rename','delete','members'): raise ValueError('Invalid group action')
    with _OwnersLock():
        clients=_group_clients(manager); made=_groups_made()
        known=made|{c['group'] for c in clients if c['group']}
        if action!='create' and name not in known: raise ValueError('Группа не найдена')
        new=_group_name(data.get('new_name')) if action=='rename' else name
        if action=='create' or new!=name:
            if any(new.casefold()==g.casefold() and not (action=='rename' and g==name) for g in known): raise ValueError('Группа с таким именем уже есть')
            if action=='create' and len(known)>=GROUPS_MAX: raise ValueError('Слишком много групп')
        if action=='delete' and _group_in_bot(name): raise ValueError('По этой группе приходит отчёт о качестве связи. Сначала выберите в нём другую группу')
        add,remove=[],[]
        if action=='members':
            here={(c['interface'],c['name']):c['group'] for c in clients}
            def chosen(key):
                rows=data.get(key) or []
                if not isinstance(rows,list) or len(rows)>5000: raise ValueError('Invalid client selection')
                return [(str(r.get('interface','')),str(r.get('name',''))) for r in rows if isinstance(r,dict)]
            # What somebody else changed meanwhile stays: only clients that are still there, and still in this group, are touched.
            add=[x for x in dict.fromkeys(chosen('add')) if x in here and here[x]!=name]
            remove=[x for x in dict.fromkeys(chosen('remove')) if here.get(x)==name]
        con,_=_owners_open()
        try:
            now=datetime.now(timezone.utc).isoformat(timespec='seconds')
            if action=='delete': con.execute('DELETE FROM client_groups WHERE name=?',(name,))
            else:
                if action=='rename': con.execute('DELETE FROM client_groups WHERE name=?',(name,))
                con.execute('INSERT OR IGNORE INTO client_groups VALUES (?,?)',(new,now))      # a group somebody takes care of stays when it is empty
            con.commit()
        finally: con.close()
        if action=='delete' or new!=name:
            for iface in manager.interfaces(): manager.child(iface,'group-move',{'from':name,'to':'' if action=='delete' else new})
        for picked,group in ((add,name),(remove,'')):
            for iface in dict.fromkeys(i for i,_ in picked):
                names=[n for i,n in picked if i==iface]
                for start in range(0,len(names),256): manager.child(iface,'client-batch',{'names':names[start:start+256],'action':'group','group':group})
        if new!=name: _group_in_bot(name,new)
    if action=='create': audit({'event':'group_created','target':name})
    elif action=='rename' and new!=name: audit({'event':'group_renamed','target':f'{name} -> {new}'})
    elif action=='delete': audit({'event':'group_deleted','target':name})
    elif add or remove: audit({'event':'group_members_changed','target':f'{name}: +{len(add)} -{len(remove)}'})
    return {'ok':True,'name':new,'added':len(add),'removed':len(remove)}


def owner_get(owner_id):
    if not OWNER_ID.fullmatch(str(owner_id or '')) or not owners_db().exists(): return None
    con,_=_owners_open()
    try:
        row=con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone()
        return dict(row) if row else None
    finally: con.close()


def sub_usage_card(usage, now=None):
    """1.3: the figures of a subscription's traffic card. The client's own limit and end date, or its owner's
    shared ones when they run out first; the card shows whichever ends the connection sooner."""
    now=now or datetime.now(timezone.utc)
    usage=dict(usage or {})
    owner=owner_get(usage.get('owner_id')) if usage.get('owner_id') else None

    def stamp(value):
        try:
            when=datetime.fromisoformat(str(value))
            return int((when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp())
        except ValueError: return 0
    used,upload,limit,period,source=int(usage.get('used',0)),int(usage.get('upload',0)),int(usage.get('limit',0)),usage.get('period',''),'client'
    if owner and int(owner.get('traffic_limit_bytes') or 0):
        o_used,o_limit=int(owner.get('used_bytes') or 0),int(owner['traffic_limit_bytes'])
        if not limit or o_limit-o_used<limit-used:
            used,limit,period,source=o_used,o_limit,'monthly' if owner.get('quota_period')=='monthly' else '','owner'
            upload=min(upload,used)
    ends=[x for x in (stamp(usage.get('expires_at')) if usage.get('expires_at') else 0,
                      stamp(owner.get('expires_at')) if owner and owner.get('expires_at') else 0) if x]
    expire=min(ends) if ends else 0
    reason=usage.get('reason','')
    if reason in ('expired','owner_expired') or (expire and expire<=now.timestamp()): state='expired'
    elif reason in ('quota','owner_quota') or (limit and used>=limit): state='quota'
    elif reason: state='off'
    else: state='active'
    reset=''
    if period=='monthly':
        first=now.replace(day=1,hour=0,minute=0,second=0,microsecond=0)
        reset=(first.replace(year=first.year+1,month=1) if first.month==12 else first.replace(month=first.month+1)).isoformat()
    return {'used':used,'upload':upload,'download':max(0,used-upload),'total':limit,'remaining':max(0,limit-used) if limit else None,
            'expire':expire,'expires_at':datetime.fromtimestamp(expire,timezone.utc).isoformat() if expire else '',
            'period':period,'reset':reset,'state':state,'source':source}


def owner_by_telegram(telegram, *, create_name=None):
    """The owner with this Telegram ID; with create_name a new one is made when there is none."""
    if not OWNER_TELEGRAM.fullmatch(str(telegram or '')): return None
    con,_=_owners_open()
    try:
        row=con.execute('SELECT * FROM owners WHERE telegram_id=?',(str(telegram),)).fetchone()
        if row or not create_name: return dict(row) if row else None
        owner_id=_owner_insert(con,{'name':_owner_name(create_name),'telegram_id':str(telegram)})
        con.commit()
        audit({'event':'owner_created','target':f'{create_name} ({owner_id})'[:120]})
        return dict(con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone())
    finally: con.close()


def owner_resolve(manager, op, iface, payload):
    """Before a client gets an owner (add, client-policy, client-batch owner): the owner must exist,
    the device count must fit, and the client's telegram_id becomes the owner's. A bare telegram_id (the bot,
    older forms) is turned into that person's owner, made on the spot when needed."""
    if 'owner_id' in payload:
        owner_id=str(payload.get('owner_id') or '')
        owner=owner_get(owner_id) if owner_id else None
        if owner_id and not owner: raise ValueError('Владелец не найден')
    elif 'telegram_id' in payload:
        telegram=str(payload.get('telegram_id') or '').strip()
        if telegram in ('','0'):
            owner=None
        else:
            if not OWNER_TELEGRAM.fullmatch(telegram):
                raise ValueError('Telegram ID: только цифры (числовой ID пользователя, не @имя)')
            owner=owner_by_telegram(telegram,create_name=f'Telegram {telegram}')
    else:
        return payload
    payload['owner_id']=owner['id'] if owner else ''
    payload['telegram_id']=owner['telegram_id'] if owner else ''
    if not owner: return payload
    if owner['max_devices']:
        mine=owner_devices(manager).get(owner['id'],[])
        here={d['name'] for d in mine if d['interface']==iface}
        if op=='add': new=1
        elif op=='client-batch': new=len([n for n in payload.get('names') or [] if n not in here])
        else: new=0 if str(payload.get('name','')) in here else 1
        if len(mine)+new>owner['max_devices']:
            raise ValueError(f'У владельца «{owner["name"]}» уже {len(mine)} из {owner["max_devices"]} устройств')
    return payload


def owners_sample(manager, usage, now=None):
    """After every sample: add the traffic, start a new month, and work out who is blocked now.
    Returns the new blocked map and the owners whose state changed."""
    if not owners_db().exists() and not usage: return {'blocked':{},'changed':[]}
    now=now or datetime.now(timezone.utc)
    month=now.strftime('%Y-%m')
    with _OwnersLock():
        con,_=_owners_open()
        try:
            for owner_id,amount in (usage or {}).items():
                if OWNER_ID.fullmatch(str(owner_id)) and int(amount)>0:
                    con.execute('UPDATE owners SET used_bytes=used_bytes+? WHERE id=?',(int(amount),owner_id))
            changed=[]
            for row in con.execute('SELECT * FROM owners').fetchall():
                if row['quota_period']=='monthly' and row['quota_month']!=month:
                    con.execute('UPDATE owners SET quota_month=?, used_bytes=? WHERE id=?',
                                (month,0 if row['quota_month'] else row['used_bytes'],row['id']))
                    row=con.execute('SELECT * FROM owners WHERE id=?',(row['id'],)).fetchone()
                state=_owner_state(row,now)
                if state!=row['blocked']:
                    con.execute('UPDATE owners SET blocked=? WHERE id=?',(state,row['id']))
                    changed.append({'id':row['id'],'name':row['name'],'telegram_id':row['telegram_id'],'from':row['blocked'],'to':state})
            con.commit()
            blocked={r['id']:r['blocked'] for r in con.execute("SELECT id,blocked FROM owners WHERE blocked<>''")}
        finally: con.close()
    return {'blocked':blocked,'changed':changed}


def _device_name(owner, kind, taken):
    slug=re.sub(r'[^a-z0-9]+','-',owner['name'].lower()).strip('-')[:16].strip('-')
    if not slug or slug.startswith('telegram'): slug='user'
    for n in range(1,1000):
        name=f'{slug}-{kind}' if n==1 else f'{slug}-{kind}-{n}'
        if name not in taken: return name
    raise ValueError('Не удалось подобрать имя устройства')


def owner_device_add(manager, data):
    """A new device for an owner. From the bot (telegram_id of the person asking): only when the
    administrator allowed it, within the maximum, and while the owner is not blocked."""
    kind=str(data.get('kind','phone'))
    if kind not in OWNER_KINDS: raise ValueError('Неверный тип устройства')
    by_bot='telegram_id' in data
    with _OwnersLock():
        owner=owner_by_telegram(data.get('telegram_id')) if by_bot else owner_get(data.get('owner_id'))
        if not owner: raise ValueError('Владелец не найден')
        if by_bot and not owner['self_add']: raise ValueError('Добавлять устройства самому не разрешено')
        if by_bot and not owner['max_devices']: raise ValueError('Для владельца не задан максимум устройств')
        if owner['blocked']: raise ValueError('У владельца исчерпан общий лимит или истёк срок')
        mine=owner_devices(manager).get(owner['id'],[])
        if owner['max_devices'] and len(mine)>=owner['max_devices']:
            raise ValueError(f'Уже {len(mine)} из {owner["max_devices"]} устройств')
        servers=manager.interfaces()
        iface=str(data.get('interface') or owner['home_server'] or (servers[0] if servers else ''))
        if iface not in servers: raise ValueError('Сервер не найден')
        with sqlite3.connect(f'file:{manager.db_path(iface)}?mode=ro',uri=True,timeout=10) as db:
            taken={row[0] for row in db.execute('SELECT name FROM clients')}
        name=str(data.get('name') or '') or _device_name(owner,kind,taken)
        comment='Добавлено владельцем в Telegram' if by_bot else str(data.get('comment','') or '')
        created=manager.child(iface,'add',{'name':name,'owner_id':owner['id'],'telegram_id':owner['telegram_id'],
                                           'owner_export':bool(owner['telegram_id']) and (by_bot or bool(data.get('owner_export'))),
                                           'comment':comment})
    audit({'event':'client_added','target':f'{iface}/{name} (owner {owner["id"]}{", telegram" if by_bot else ""})'[:120]})
    return {'ok':True,'interface':iface,'name':name,'owner':owner['name'],'config':created.get('config','')}


# ------------------------------------------------------------------ 0.21: clients from other panels
IMPORT_SOURCES=('wg-easy-15','wg-easy-14','3x-ui','amnezia','conf')
IMPORT_MAX=500


def clients_import(manager, iface, data):
    """Records read by the panel (awg31import.py) become clients of one server. Owners named in the
    records are found or made first, so the devices of one person stay together."""
    clients=data.get('clients'); owners=data.get('owners') or []
    if not isinstance(clients,list) or not 1<=len(clients)<=IMPORT_MAX: raise ValueError(f'Импорт: от 1 до {IMPORT_MAX} клиентов')
    if not isinstance(owners,list) or len(owners)>IMPORT_MAX: raise ValueError('Импорт: неверный список владельцев')
    source=str(data.get('source',''))
    if source not in IMPORT_SOURCES: raise ValueError('Импорт: неизвестный источник')
    make_owners=data.get('create_owners') is not False
    made=0
    with _OwnersLock():
        con,_=_owners_open()
        try:
            by_name={}
            if make_owners:
                for item in owners:
                    if not isinstance(item,dict): raise ValueError('Импорт: неверный владелец')
                    fields=_owner_fields({**item,'self_add':False,'home_server':''},None,manager)
                    row=con.execute('SELECT id FROM owners WHERE name=? COLLATE NOCASE',(fields['name'],)).fetchone()
                    if not row and fields['telegram_id']:
                        row=con.execute('SELECT id FROM owners WHERE telegram_id=?',(fields['telegram_id'],)).fetchone()
                    if row: by_name[str(item.get('name','')).lower()]=row['id']; continue
                    owner_id=_owner_insert(con,fields); made+=1
                    con.execute('UPDATE owners SET blocked=? WHERE id=?',(_owner_state(con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone()),owner_id))
                    by_name[str(item.get('name','')).lower()]=owner_id
            telegram_owner={r['telegram_id']:r['id'] for r in con.execute("SELECT id,telegram_id FROM owners WHERE telegram_id<>''")}
            telegram_of={r['id']:r['telegram_id'] for r in con.execute('SELECT id,telegram_id FROM owners')}
            prepared=[]
            for item in clients:
                if not isinstance(item,dict): raise ValueError('Импорт: неверная запись')
                record={k:item.get(k) for k in ('name','private_key','public_key','psk','address','enabled','expires_at',
                                                'traffic_limit_bytes','quota_period','comment','group')}
                owner_id=''
                if make_owners:
                    owner_id=by_name.get(str(item.get('owner') or '').lower(),'')
                    telegram=str(item.get('telegram_id') or '')
                    if not owner_id and OWNER_TELEGRAM.fullmatch(telegram):
                        owner_id=telegram_owner.get(telegram,'')
                        if not owner_id:
                            owner_id=_owner_insert(con,{'name':f'Telegram {telegram}','telegram_id':telegram}); made+=1
                            telegram_owner[telegram]=owner_id; telegram_of[owner_id]=telegram
                record['owner_id']=owner_id
                record['telegram_id']=telegram_of.get(owner_id,'') if owner_id else ''
                prepared.append(record)
            con.commit()
            blocked={r['id']:r['blocked'] for r in con.execute("SELECT id,blocked FROM owners WHERE blocked<>''")}
        finally: con.close()
    result=manager.child(iface,'import-batch',{'clients':prepared,'keep_keys':data.get('keep_keys') is not False,
                                               'keep_addresses':data.get('keep_addresses') is not False,'owners_blocked':blocked})
    audit({'event':'clients_imported','target':f'{iface}: {len(result.get("created",[]))} clients from {source}'})
    return {**result,'owners_created':made}


# ---- Per-client routing (0.30): country network lists and the addresses of sites.

GEO_SOURCES=('https://stat.ripe.net/data/country-resource-list/data.json?resource={cc}&v4_format=prefix&sourceapp=awg31-console',
             'https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone',
             # 0.38: a third source on GitHub, which is reachable where the other two are not.
             'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/ipv4-aggregated.txt')
# A company's networks by its AS number: the prefixes it announces (RIPEstat sees every RIR).
# RIPEstat answers this one slowly at times: a longer wait. Since 0.38 ipverse/as-ip-blocks on GitHub
# (the same announcements, rebuilt daily, CC0) is the second source instead of asking RIPEstat again.
ASN_SOURCES=('https://stat.ripe.net/data/announced-prefixes/data.json?resource={cc}&sourceapp=awg31-console',
             'https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{asn}/ipv4-aggregated.txt')
# Ready lists of networks (0.36): what is blocked in Russia, the mobile whitelist, the networks of some services.
# runetfreedom/russia-blocked-geoip rebuilds them every 6 hours; the same names as ROUTE_LISTS in awg31ctl.
GEO_LISTS=('ru-blocked-community','re-filter','ru-blocked','ru-whitelist','telegram','google','facebook','twitter','netflix','cloudflare')
LIST_SOURCES=('https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/text/{name}.txt',
              'https://cdn.jsdelivr.net/gh/runetfreedom/russia-blocked-geoip@release/text/{name}.txt')
GEO_CODE=re.compile(r'[a-z]{2}|as[1-9][0-9]{0,9}|list-[a-z0-9-]{2,40}')
GEO_MAX_AGE=7*86400          # a country list older than a week is fetched again
LIST_MAX_AGE=86400           # a ready list changes several times a day: fetched again after a day
GEO_LIMIT=8<<20
ROUTES_EVERY=86400           # sites are resolved again and lists checked once a day


def geo_dir():
    return Path(os.environ.get('AWG31_GEO_DIR',str(base_dir()/'geo')))


def _geo_parse(body):
    """IPv4 networks from a RIPEstat answer (JSON) or a plain list of CIDRs, one per line."""
    import ipaddress
    text=body.decode('utf-8','replace')
    items=[]
    if text.lstrip().startswith('{'):
        data=json.loads(text).get('data') or {}
        items=(data.get('resources') or {}).get('ipv4') or [x.get('prefix','') for x in data.get('prefixes') or () if isinstance(x,dict)]
    else:
        items=[line.split('#',1)[0].strip() for line in text.splitlines()]
    nets=[]
    for item in items:
        item=str(item).strip()
        if not item: continue
        try:
            if '-' in item:
                first,last=(ipaddress.IPv4Address(x.strip()) for x in item.split('-',1))
                nets.extend(ipaddress.summarize_address_range(first,last))
            else:
                net=ipaddress.ip_network(item,strict=False)
                if net.version==4 and net.prefixlen: nets.append(net)
        except ValueError:
            continue
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def geo_fetch(code,opener=None):
    """Download the IPv4 networks of one country; the first source that answers wins."""
    import urllib.request
    if not GEO_CODE.fullmatch(code) or (code.startswith('list-') and code[5:] not in GEO_LISTS):
        raise ValueError('Неверный код страны, AS или списка')
    opener=opener or urllib.request.urlopen
    errors=[]
    sources=(LIST_SOURCES if code.startswith('list-') else ASN_SOURCES if code.startswith('as') else GEO_SOURCES)
    for template in sources:
        url=template.format(cc=code,name=code[5:],asn=code[2:])
        try:
            request=urllib.request.Request(url,headers={'User-Agent':'awg31-console'})
            with opener(request,timeout=45 if code.startswith('as') else 25) as reply:
                body=reply.read(GEO_LIMIT+1)
            if len(body)>GEO_LIMIT: raise ValueError('ответ слишком большой')
            nets=_geo_parse(body)
            if not nets: raise ValueError('пустой список')
        except (OSError,ValueError) as exc:
            reason=re.sub(r'^<urlopen error (.*)>$',r'\1',str(exc).strip())       # "timed out", not "<urlopen error timed out>"
            errors.append(f'{url.split("/")[2]}: {reason[:80]}'); continue
        folder=geo_dir(); folder.mkdir(parents=True,exist_ok=True,mode=0o755)
        _geo_note(code,'')
        record={'cc':code,'source':url.split('/')[2],'at':datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'v4':nets}
        tmp=folder/f'.{code}.json.tmp'
        tmp.write_text(json.dumps(record,separators=(',',':'))); os.chmod(tmp,0o644); os.replace(tmp,folder/f'{code}.json')
        return record
    what=(f'списка {code[5:]}' if code.startswith('list-') else f'компании {code.upper()}' if code.startswith('as')
          else f'страны {code.upper()}')
    _geo_note(code,'; '.join(errors))
    raise RuntimeError(f'Не удалось получить сети {what}: '+'; '.join(errors))


GEO_NOTES='.status.json'     # the last failed attempt per list: the panel shows it until a download succeeds


def _geo_notes():
    try: data=json.loads((geo_dir()/GEO_NOTES).read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def _geo_note(code,error):
    """Remember why a list could not be downloaded; a successful download clears it."""
    notes=_geo_notes()
    if not error and code not in notes: return
    if error: notes[code]={'at':datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'error':error[:240]}
    else: notes.pop(code,None)
    try:
        folder=geo_dir(); folder.mkdir(parents=True,exist_ok=True,mode=0o755)
        tmp=folder/f'.{GEO_NOTES}.tmp'
        tmp.write_text(json.dumps(notes,separators=(',',':'))); os.chmod(tmp,0o644); os.replace(tmp,folder/GEO_NOTES)
    except OSError:
        pass


def _geo_used(manager):
    """Which cached lists the clients and the routing templates of every server use: {code: [clients, templates]}."""
    used={}
    def mark(rule,slot):
        rule=_routing_rule(rule)
        if not rule.get('mode'): return
        codes={c for c in _rule_items(rule,'countries') if re.fullmatch(r'[a-z]{2}',c)}
        codes|={'as'+re.sub(r'^as','',c) for c in _rule_items(rule,'asns')}
        codes|={'list-'+c for c in _rule_items(rule,'lists') if c in GEO_LISTS}
        for code in codes: used.setdefault(code,[0,0])[slot]+=1
    for iface in manager.interfaces():
        try:
            for c in manager.child(iface,'list',{}).get('clients') or []: mark(c.get('routing'),0)
            for x in manager.child(iface,'routing-templates',{'action':'list'}).get('templates') or []: mark(x.get('routing'),1)
        except (RuntimeError,ValueError,OSError):
            continue
    return used


def geo_status(manager):
    """The ready lists, countries and companies the server keeps: when each was downloaded, how big it is,
    what failed last time, and who uses it (0.37)."""
    folder=geo_dir(); notes=_geo_notes(); used=_geo_used(manager)
    now=time.time()
    cached=set()
    try: cached={p.stem for p in folder.glob('*.json') if GEO_CODE.fullmatch(p.stem)}
    except OSError: pass
    codes=['list-'+x for x in GEO_LISTS]+sorted(c for c in cached|set(used) if not c.startswith('list-'))
    items=[]
    for code in codes:
        if not GEO_CODE.fullmatch(code): continue
        kind='list' if code.startswith('list-') else 'company' if code.startswith('as') else 'country'
        item={'code':code,'kind':kind,'name':code[5:] if kind=='list' else code,
              'clients':used.get(code,[0,0])[0],'templates':used.get(code,[0,0])[1]}
        path=folder/f'{code}.json'
        try:
            stat=path.stat()
            data=json.loads(path.read_text())
            item.update({'at':str(data.get('at','')),'source':str(data.get('source','')),'count':len(data.get('v4') or ()),
                         'size':stat.st_size,'age':int(now-stat.st_mtime)})
            item['stale']=item['age']>=(LIST_MAX_AGE if kind=='list' else GEO_MAX_AGE)
        except (OSError,ValueError):
            item['missing']=True
        if code in notes: item.update({'error':notes[code].get('error',''),'error_at':notes[code].get('at','')})
        items.append(item)
    try: checked=datetime.fromtimestamp((folder/'refreshed').stat().st_mtime,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except OSError: checked=''
    return {'items':items,'checked':checked,'every':ROUTES_EVERY,'list_max_age':LIST_MAX_AGE,'geo_max_age':GEO_MAX_AGE}


def geo_refresh(manager,data,opener=None,deadline=150.0):
    """Download lists again now, whatever their age (0.37); then clients whose routes changed get new configurations.
    Without codes: every ready list, country and company the server keeps or uses."""
    asked=data.get('codes')
    if asked:
        if not isinstance(asked,list) or len(asked)>80: raise ValueError('Неверный список')
        codes=[str(c) for c in asked]
    else:
        # "Refresh all" (0.37.1): every ready list, downloaded or not, plus the countries and companies the server keeps or uses.
        status=geo_status(manager)
        codes=[x['code'] for x in status['items'] if x['kind']=='list' or not x.get('missing') or x['clients'] or x['templates']]
    for code in codes:
        if not GEO_CODE.fullmatch(code) or (code.startswith('list-') and code[5:] not in GEO_LISTS):
            raise ValueError('Неверный код списка')
    done,failed,left=[],[],[]
    until=time.monotonic()+deadline
    for code in dict.fromkeys(codes):
        if time.monotonic()>until: left.append(code); continue
        try: geo_fetch(code,opener); done.append(code)
        except RuntimeError as exc: failed.append(str(exc)[:200])
    routes={}
    if done:
        try: routes=routing_refresh(manager,force=True)
        except (OSError,ValueError,RuntimeError) as exc: routes={'ok':False,'failed':[str(exc)[:150]]}
    changed=sum(len(x) for x in (routes.get('changed') or {}).values())
    try: audit({'event':'routing_lists_refreshed','target':f'{len(done)} ok, {len(failed)} failed, {changed} clients'[:120]})
    except ValueError: pass
    return {'ok':not failed,'done':done,'failed':failed,'left':left,'changed':changed}


def geo_ensure(codes,force=False,opener=None,deadline=100.0):
    """Country lists for these codes, fetched when missing or older than a week.
    A list that cannot be refreshed stays as it was; a missing one is an error."""
    failed=[]
    until=time.monotonic()+deadline
    for code in codes:
        if time.monotonic()>until:
            raise ValueError('Списки стран загружаются слишком долго; повторите позже')
        path=geo_dir()/f'{code}.json'
        try: fresh=not force and time.time()-path.stat().st_mtime<(LIST_MAX_AGE if code.startswith('list-') else GEO_MAX_AGE)
        except OSError: fresh=False
        if fresh: continue
        try: geo_fetch(code,opener)
        except RuntimeError as exc:
            if not path.exists(): raise ValueError(str(exc)) from None
            failed.append(str(exc))
    return failed


def resolve_sites(domains,deadline=15.0,lookup=None):
    """IPv4 addresses of sites, all looked up at once; a name that does not answer in time is left out.
    Daemon threads: a resolver that hangs cannot keep the manager from exiting."""
    import queue,socket,threading
    lookup=lookup or (lambda name:sorted({info[4][0] for info in socket.getaddrinfo(name,None,socket.AF_INET,socket.SOCK_STREAM)}))
    answers=queue.Queue()
    def worker(names):
        for name in names:
            try: answers.put((name,list(lookup(name))[:32]))
            except (OSError,UnicodeError,ValueError): answers.put((name,None))
    names=list(dict.fromkeys(domains))
    lanes=min(8,len(names))
    for i in range(lanes):
        threading.Thread(target=worker,args=(names[i::lanes],),daemon=True).start()
    result,left,until=({},len(names),time.monotonic()+deadline)
    while left:
        try: name,found=answers.get(timeout=max(0.0,until-time.monotonic()))
        except queue.Empty: break
        left-=1
        if found: result[name]=found
    return result


def _routing_rule(raw):
    if isinstance(raw,str):
        try: raw=json.loads(raw) if raw else {}
        except ValueError: return {}
    return raw if isinstance(raw,dict) else {}


def _rule_items(raw,key):
    value=raw.get(key) or []
    items=value if isinstance(value,list) else re.split(r'[\s,;]+',str(value))
    return [str(x).strip().lower() for x in items if str(x).strip()][:60]


def routing_prepare(payload):
    """Before the controller saves a client's routing: the country lists it needs and its sites' addresses."""
    rule=_routing_rule(payload.get('routing'))
    if not rule.get('mode'): return payload
    codes=[c for c in _rule_items(rule,'countries') if re.fullmatch(r'[a-z]{2}',c)]
    codes+=['as'+re.sub(r'^as','',c) for c in _rule_items(rule,'asns')]
    codes+=['list-'+c for c in _rule_items(rule,'lists') if c in GEO_LISTS]
    geo_ensure([c for c in codes if GEO_CODE.fullmatch(c)])
    domains=[]
    for item in _rule_items(rule,'domains'):
        item=item.rstrip('.')
        if item.startswith(('http://','https://')): item=item.split('//',1)[1].split('/',1)[0]
        try: domains.append(item.encode('idna').decode('ascii'))
        except UnicodeError: pass
    payload['resolved']=resolve_sites(domains)
    return payload


def routing_check_prepare(payload):
    """An address or a site name to check: a name is resolved here, where the network is."""
    query=str(payload.get('query','')).strip().lower()[:253]
    if query.startswith(('http://','https://')): query=query.split('//',1)[1].split('/',1)[0]
    query=query.split(':',1)[0].rstrip('.')
    try:
        ipaddress.ip_address(query)
        addresses=[query]
    except ValueError:
        try: name=query.encode('idna').decode('ascii')
        except UnicodeError: raise ValueError('Неверное имя сайта') from None
        if not re.fullmatch(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',name):
            raise ValueError('Укажите адрес IPv4 или имя сайта')
        addresses=resolve_sites([name],deadline=8.0).get(name) or []
        if not addresses: raise ValueError(f'{name}: адрес не найден')
    return {'name':str(payload.get('name','')),'query':query,'addresses':addresses[:8]}


def routing_refresh(manager,now=None,force=False):
    """Once a day: country lists older than a week are fetched again, sites are resolved again,
    and clients whose list changed get a new configuration (the bot sends it where allowed)."""
    now=time.time() if now is None else now
    stamp=geo_dir()/'refreshed'
    try: last=stamp.stat().st_mtime
    except OSError: last=0
    if not force and now-last<ROUTES_EVERY: return {'ok':True,'skipped':True}
    stamp.parent.mkdir(parents=True,exist_ok=True,mode=0o755); stamp.touch(); os.utime(stamp,(now,now))
    summary={'ok':True,'changed':{},'failed':[]}
    # Downloaded ready lists stay fresh even when no client uses them yet (a template may, the panel shows them) (0.37.1).
    try: kept=sorted(p.stem for p in geo_dir().glob('list-*.json') if GEO_CODE.fullmatch(p.stem) and p.stem[5:] in GEO_LISTS)
    except OSError: kept=[]
    if kept:
        try: summary['failed']+=geo_ensure(kept)
        except ValueError as exc: summary['failed'].append(str(exc))
    for iface in manager.interfaces():
        try: clients=manager.child(iface,'list',{}).get('clients') or []
        except (RuntimeError,ValueError,OSError) as exc:
            summary['failed'].append(f'{iface}: {exc}'); continue
        rules=[_routing_rule(c.get('routing')) for c in clients if c.get('routing')]
        if not rules: continue
        countries=sorted({c for r in rules for c in _rule_items(r,'countries')+_rule_items(r,'asns')+
                          ['list-'+x for x in _rule_items(r,'lists') if x in GEO_LISTS] if GEO_CODE.fullmatch(c)})
        try: summary['failed']+=geo_ensure(countries)
        except ValueError as exc: summary['failed'].append(str(exc))
        domains=sorted({d for r in rules for d in _rule_items(r,'domains')})
        try: result=manager.child(iface,'routing-refresh',{'resolved':resolve_sites(domains)})
        except (RuntimeError,ValueError,OSError) as exc:
            summary['failed'].append(f'{iface}: {exc}'); continue
        summary['failed']+=result.get('failed') or []
        summary['changed'][iface]=result.get('changed') or []
        for name in result.get('changed') or []:
            audit({'event':'client_routes_updated','target':f'{iface}/{name} (auto)'})
    if summary['failed']:
        try: audit({'event':'country_lists_failed','target':'; '.join(summary['failed'])[:120]})
        except ValueError: pass
    return summary
