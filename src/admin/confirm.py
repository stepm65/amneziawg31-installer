# ---- 1.22: how long a sign-in lives, and a passkey instead of the password for one action
ACCESS_DEFAULTS={'idle':60,'limit':24,'viewer_idle':-1,'warn':True,'bind':False,'passkey':True}
IDLE_MINUTES=(5,15,30,60,240,720)
LIMIT_HOURS=(0,8,24,168,720)                       # 0: no limit
CONFIRM_OPS=('account-set','account-delete','telegram-connect','telegram-disconnect','telegram-set','backup-encryption-set',
             'backup-encryption-change','backup-key-new','backup-key-use','backup-remote-set','metrics-set','logs-limits','logs-clean','logs-forward-set',
             'update-start','module-update-start','panel-allow-set','access-policy-set',
             'backup-export','backup-delete','backup-import','backup-restore','server-delete','snapshot-delete','node-access-set','node-add','node-delete')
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
