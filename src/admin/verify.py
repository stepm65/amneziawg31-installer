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
