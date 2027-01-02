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
    # 2.0: the keys of the nodes, on a management panel only
    if is_manager() and nodes_file().is_file() and not nodes_file().is_symlink(): sources['nodes/nodes.json']=nodes_file()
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
        if is_manager(): manifest['role']='manager'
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


def diagnose_panel():
    """2.0: a management panel has no module and no interface to check."""
    def unit(name):
        cp=subprocess.run(['systemctl','is-active',name],capture_output=True,text=True,timeout=10,check=False)
        return {'ok':cp.returncode==0,'output':cp.stdout.strip()[:60] or 'unknown'}
    names=nodes_list()['nodes']
    return {'kernel':{'ok':True,'output':os.uname().release},'panel':unit('awg31-panel.service'),'helper':unit('awg31-helper.service'),
            **({'watch':unit('awg31-nodes.service')} if any(n['state']!='off' for n in names) else {})}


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
