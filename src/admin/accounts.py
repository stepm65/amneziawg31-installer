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
