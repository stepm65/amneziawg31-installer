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
