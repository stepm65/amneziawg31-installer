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
