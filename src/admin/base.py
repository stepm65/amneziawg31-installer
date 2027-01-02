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
        shown = lambda v: mask_text(v) if isinstance(v,str) else [shown(x) for x in v] if isinstance(v,list) else v  # noqa: E731
        record['monitor'] = {k:shown(v) for k,v in monitor.items()}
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
