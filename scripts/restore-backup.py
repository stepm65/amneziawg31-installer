#!/usr/bin/env python3
"""Offline, root-only recovery of awg31-backup-v1 archives.

Usage: restore-backup.py --check NAME | --apply NAME
The --apply operation must be run outside the panel process (systemd-run).
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

BACKUP_DIR=Path(os.environ.get('AWG31_BACKUP_DIR','/var/backups/awg31-panel/full'))
BASE=Path(os.environ.get('AWG31_ROOT','/var/lib/awg31-panel'))
CONF=Path(os.environ.get('AWG31_CONFIG_DIR','/etc/amnezia/amneziawg'))
CTL=os.environ.get('AWG31_CTL','/usr/local/sbin/awg31ctl')
AUTH=Path(os.environ.get('AWG31_AUTH','/etc/awg31-panel/auth.json'))
OWNERS='databases/owners.sqlite3'                 # owners and their shared limits (0.20), optional
LIBRARY='routing/library.json'                    # routing templates and service sets of every server (0.40), optional
DNS='dns/settings.json'                    # 1.26, optional
NODES='nodes/nodes.json'                       # 2.0: a management panel
VALID_NAME=re.compile(r'^awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?$')
VALID_IFACE=re.compile(r'^awg(?:0|[1-9][0-9]?)$')
NOT_BACK=' | NOT PUT BACK: '                   # awg31mgr cuts the message of a failed restore here
MAX_ARCHIVE=20*1024*1024
MAX_CONTENT=20*1024*1024


def execute(*args,check=True):
    return subprocess.run(args,check=check,capture_output=True,text=True,timeout=90)


def server_file(iface,db):
    """The configuration of a server, built by the controller from the checked values of its database (1.22.1).
    awg-quick runs the PostUp lines of this file as root, so the text that lies in an archive is never used."""
    home=Path(db).parent
    env={'PATH':os.environ.get('PATH','/usr/sbin:/usr/bin:/sbin:/bin'),'AWG31_INTERFACE':iface,'AWG31_DB':str(db),'AWG31_CONF':str(home/'unused.conf'),
         'AWG31_LOCK':str(home/'lock'),'AWG31_ROUTING_LIBRARY':str(home/'library.json'),'AWG31_ROOT':str(home)}
    done=subprocess.run([sys.executable,CTL,'server-file'],input='{}',env=env,capture_output=True,text=True,timeout=60)
    if done.returncode:
        try:reason=str(json.loads(done.stderr).get('error',''))
        except ValueError:reason=done.stderr.strip()[-200:]
        raise ValueError(f'The database of {iface} cannot be used: {reason}')
    return json.loads(done.stdout)['config'].encode()


def key_number(head):
    """The id of the key an archive is sealed with (1.25), '' for a passphrase."""
    at={0x84:2,0x85:3,0xc1:2}.get(head[0] if head else 0)
    return head[at+1:at+9].hex().upper() if at and len(head)>at+9 and head[at]==3 else ''


def open_with_key(path,number,key):
    if not key:raise ValueError(f'This backup is sealed with a key. Add the key file awg31-backup-key-{number}.asc')
    home=tempfile.mkdtemp(prefix='awg31-key-',dir='/run' if os.access('/run',os.W_OK) else None)      # in memory
    try:
        gpg=['gpg','--homedir',home,'--batch','--quiet','--no-tty','--pinentry-mode','loopback','--passphrase','']
        subprocess.run([*gpg,'--import'],input=key,capture_output=True,timeout=60)
        return subprocess.run([*gpg,'--decrypt',str(path)],capture_output=True,timeout=120)
    finally:
        subprocess.run(['gpgconf','--homedir',home,'--kill','all'],capture_output=True,timeout=20)
        shutil.rmtree(home,ignore_errors=True)


# What a client's file is made of: when one of these differs, the files made since then stop working.
SERVER_KEYS=re.compile(r'(private_key|header_key|port|subnet|J(c|min|max)|S[0-9]|H[0-9]|ContentPaddingAddition)')


def digest(*values):return hashlib.sha256('\0'.join(str(x) for x in values).encode()).hexdigest()[:16]


def card(iface,con):
    """1.26.3: what a server database holds, for a person to compare. Keys only as digests."""
    config=dict(con.execute('SELECT key,value FROM config').fetchall())
    columns={row[1] for row in con.execute('PRAGMA table_info(clients)')}
    picked=[c if c in columns else "''" for c in ('name','public_key','ip','psk')]
    clients=[[name,digest(*rest)] for name,*rest in con.execute(f'SELECT {",".join(picked)} FROM clients ORDER BY name')]
    return {'interface':iface,'port':str(config.get('port','')),'subnet':str(config.get('subnet','')),'clients':clients,
            'digest':digest(*(f'{k}={v}' for k,v in sorted(config.items()) if SERVER_KEYS.fullmatch(k)))}


def present():
    """The same of the servers that are here now."""
    cards=[]
    for iface in sorted({p.stem for p in CONF.glob('awg*.conf') if VALID_IFACE.fullmatch(p.stem)}):
        path=target_files([iface])[f'databases/{iface}.sqlite3']
        if not path.is_file():cards.append({'interface':iface,'port':'','subnet':'','clients':[],'digest':''});continue
        con=sqlite3.connect(f'file:{path}?mode=ro',uri=True,timeout=10)
        try:cards.append(card(iface,con))
        finally:con.close()
    return cards


def validate(name,secret=None,contents=None):
    """contents: a dict that gets what the archive holds, once all the checks are passed."""
    if not VALID_NAME.fullmatch(name):raise ValueError('Invalid backup name')
    path=BACKUP_DIR/name
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_ARCHIVE:
        raise ValueError('Backup missing or oversized')
    source={'name':str(path)}
    if name.endswith('.gpg'):
        with open(path,'rb') as file:number=key_number(file.read(16))
        if number:
            cp=open_with_key(path,number,secret)
            if cp.returncode:raise ValueError(f'The key does not open this backup. It needs the file awg31-backup-key-{number}.asc')
        else:
            # Encrypted with the passphrase from `sudo awg31 backup-encryption on`.
            key=Path(os.environ.get('AWG31_BACKUP_KEY','/etc/awg31-panel/backup-passphrase'))
            if not key.is_file():
                raise ValueError('This backup is encrypted. Enter its passphrase first: sudo awg31 backup-encryption on')
            with tempfile.TemporaryDirectory(prefix='awg31-gpg-') as home:
                cp=subprocess.run(['gpg','--homedir',home,'--batch','--quiet','--no-tty','--pinentry-mode','loopback',
                                   '--passphrase-file',str(key),'--decrypt',str(path)],capture_output=True,timeout=120)
        if cp.returncode or len(cp.stdout)>MAX_ARCHIVE:
            raise ValueError('Cannot decrypt the backup: wrong passphrase or damaged file')
        source={'fileobj':io.BytesIO(cp.stdout)}
    try:
        with tarfile.open(mode='r:gz',**source) as tf:
            members=tf.getmembers()
            if len(members)>210:raise ValueError('Too many files in backup')
            raw={}
            total_size=0
            for m in members:
                if not m.isfile() or m.name in raw or m.size<0 or m.size>MAX_CONTENT:
                    raise ValueError('Unsafe backup archive member')
                if not (m.name=='manifest.json' or m.name=='auth/auth.json' or
                        re.fullmatch(r'configs/awg(?:0|[1-9][0-9]?)\.conf',m.name) or
                        re.fullmatch(r'databases/awg(?:0|[1-9][0-9]?)\.sqlite3',m.name) or m.name in (OWNERS,LIBRARY,DNS,NODES)):
                    raise ValueError('Unexpected backup path')
                total_size+=m.size
                if total_size>48*1024*1024:raise ValueError('Backup uncompressed size limit exceeded')
                stream=tf.extractfile(m)
                if stream is None:raise ValueError('Unreadable archive member')
                raw[m.name]=stream.read(MAX_CONTENT+1)
                if len(raw[m.name])!=m.size:raise ValueError('File size mismatch')
            manifest=json.loads(raw['manifest.json'])
    except (KeyError,tarfile.TarError,UnicodeError) as e:
        raise ValueError('Invalid backup archive') from e
    if manifest.get('format')!='awg31-backup-v1':raise ValueError('Unsupported backup format')
    ifaces=manifest.get('interfaces')
    if not isinstance(ifaces,list) or not ifaces and manifest.get('role')!='manager' or len(set(ifaces))!=len(ifaces) or len(ifaces)>8 or any(not isinstance(x,str) or not VALID_IFACE.fullmatch(x) for x in ifaces):
        raise ValueError('Invalid server inventory')
    required={'auth/auth.json'}|{f'configs/{x}.conf' for x in ifaces}|{f'databases/{x}.sqlite3' for x in ifaces}
    digests=manifest.get('files')
    # Owners (0.20) are optional: older archives have none.
    if isinstance(digests,dict) and OWNERS in digests: required|={OWNERS}
    if isinstance(digests,dict) and LIBRARY in digests: required|={LIBRARY}
    if isinstance(digests,dict) and DNS in digests: required|={DNS}
    if isinstance(digests,dict) and NODES in digests: required|={NODES}
    if not isinstance(digests,dict) or set(digests)!=required or set(raw)!=(required|{'manifest.json'}):
        raise ValueError('Backup manifest does not match files')
    for key in required:
        if not isinstance(digests[key],str) or hashlib.sha256(raw[key]).hexdigest()!=digests[key]:
            raise ValueError('Backup checksum mismatch')
    if LIBRARY in raw:
        try: library=json.loads(raw[LIBRARY])
        except (ValueError,UnicodeError): raise ValueError('Invalid routing library') from None
        if not isinstance(library,dict) or not isinstance(library.get('templates',[]),list):
            raise ValueError('Invalid routing library')
    if DNS in raw:
        try: dns=json.loads(raw[DNS])
        except (ValueError,UnicodeError): dns=None
        if not isinstance(dns,dict) or not isinstance(dns.get('servers',{}),dict): raise ValueError('Invalid DNS settings')
    if NODES in raw:
        try: nodes=json.loads(raw[NODES])
        except (ValueError,UnicodeError): nodes=None
        if not isinstance(nodes,dict) or not isinstance(nodes.get('nodes'),list) or not all(isinstance(n,dict) for n in nodes['nodes']): raise ValueError('Invalid list of nodes')
    auth=json.loads(raw['auth/auth.json'])
    if not isinstance(auth,dict) or not all(k in auth for k in ('salt','password_hash','session_key')):
        raise ValueError('Invalid backup authentication file')
    cards,people=[],0
    with tempfile.TemporaryDirectory(prefix='awg31-restore-verify-') as temp:
        if OWNERS in raw:
            db=Path(temp)/'owners.sqlite3'
            db.write_bytes(raw[OWNERS])
            con=sqlite3.connect(f'file:{db}?mode=ro',uri=True)
            try:
                if con.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('Corrupt SQLite database')
                if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='owners'").fetchone():
                    raise ValueError('Unsupported SQLite schema')
                people=con.execute('SELECT count(*) FROM owners').fetchone()[0]
            finally:con.close()
        for iface in ifaces:
            cfg=raw[f'configs/{iface}.conf']
            if b'[Interface]' not in cfg or b'PrivateKey' not in cfg:
                raise ValueError('Invalid interface configuration')
            db=Path(temp)/(iface+'.sqlite3')
            db.write_bytes(raw[f'databases/{iface}.sqlite3'])
            con=sqlite3.connect(f'file:{db}?mode=ro',uri=True)
            try:
                if con.execute('PRAGMA integrity_check').fetchone()[0]!='ok':raise ValueError('Corrupt SQLite database')
                names={row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {'clients','config'}.issubset(names):raise ValueError('Unsupported SQLite schema')
                if contents is not None:cards.append(card(iface,con))
            finally:con.close()
            raw[f'configs/{iface}.conf']=server_file(iface,db)
    if contents is not None:
        contents.update(created_at=str(manifest.get('created_at',''))[:40],version=str(manifest.get('version',''))[:20],owners=people,servers=cards)
    return manifest,raw


def target_files(ifaces, owners=False, library=False, dns=False, nodes=False):
    result={'auth/auth.json':AUTH}
    if owners: result[OWNERS]=BASE/'owners.sqlite3'
    if library: result[LIBRARY]=BASE/'routing-library.json'
    if dns: result[DNS]=BASE/'dns.json'
    if nodes: result[NODES]=AUTH.with_name('nodes.json')
    for x in ifaces:
        result[f'configs/{x}.conf']=CONF/(x+'.conf')
        result[f'databases/{x}.sqlite3']=BASE/'state.sqlite3' if x=='awg0' else BASE/'servers'/(x+'.sqlite3')
    return result


def managing():
    try:return json.loads(AUTH.with_name('role.json').read_text()).get('role')=='manager'
    except (OSError,ValueError,AttributeError):return False


def settle(raw,ifaces,manager):
    """1.27.1: the network card of another machine has another name. NAT on a card that is not here gives clients a
    connection without internet, so a full tunnel takes the card of this machine's default route."""
    moved={};full=False
    cards=Path(os.environ.get('AWG31_SYS_NET','/sys/class/net'))
    with tempfile.TemporaryDirectory(prefix='awg31-restore-settle-') as temp:
        for iface in ifaces:
            key=f'databases/{iface}.sqlite3';db=Path(temp)/(iface+'.sqlite3')
            db.write_bytes(raw[key])
            con=sqlite3.connect(db)
            try:
                config=dict(con.execute("SELECT key,value FROM config WHERE key IN ('mode','uplink')").fetchall())
                if config.get('mode')!='full':continue
                full=True;former=str(config.get('uplink') or '')
                here=manager.default_uplink()
                if not here or former and (cards/former).exists():continue
                con.execute('PRAGMA journal_mode=DELETE')                       # one file, as in the archive
                con.execute("INSERT OR REPLACE INTO config (key,value) VALUES ('uplink',?)",(here,));con.commit()
            finally:con.close()
            raw[key]=db.read_bytes()
            raw[f'configs/{iface}.conf']=server_file(iface,db)
            moved[iface]=[former,here]
    return moved,full


FORWARD=Path(os.environ.get('AWG31_IP_FORWARD','/proc/sys/net/ipv4/ip_forward'))
FORWARD_KEPT=Path(os.environ.get('AWG31_FORWARD_CONF','/etc/sysctl.d/96-awg31-ipv4.conf'))


def forwarding():
    """Forwarding as it is now and after a reboot; None where that cannot be read."""
    try:now=FORWARD.read_text().strip()
    except OSError:now=None
    return now,FORWARD_KEPT.read_bytes() if FORWARD_KEPT.is_file() else None


def forwarding_back(before):
    now,kept=before
    if kept is None:FORWARD_KEPT.unlink(missing_ok=True)
    elif forwarding()[1]!=kept:atomic_write(FORWARD_KEPT,kept,0o644,(0,0))
    if now in ('0','1') and forwarding()[0]!=now:FORWARD.write_text(now+'\n')


def atomic_write(path,data,mode,owner=None):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,temp=tempfile.mkstemp(prefix='.awg31-restore-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),mode)
            if owner:os.fchown(f.fileno(),*owner)
        os.replace(temp,path)
    finally:
        Path(temp).unlink(missing_ok=True)


def installed():
    """The programs of this server: (awg31admin, awg31mgr)."""
    import importlib.util
    module_path=Path('/usr/local/sbin/awg31admin.py')
    spec=importlib.util.spec_from_file_location('awg31admin_recovery',module_path)
    if not spec or not spec.loader:raise ValueError('Installed admin module not found')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    from importlib.machinery import SourceFileLoader
    loader=SourceFileLoader('awg31mgr_recovery','/usr/local/sbin/awg31mgr')
    manager=importlib.util.module_from_spec(importlib.util.spec_from_loader('awg31mgr_recovery',loader))
    sys.modules['awg31mgr_recovery']=manager
    loader.exec_module(manager)
    return mod,manager


def apply(name,secret=None):
    manifest,raw=validate(name,secret)
    ifaces=manifest['interfaces']
    desired=target_files(ifaces,OWNERS in raw,LIBRARY in raw,DNS in raw,NODES in raw)
    # 2.0: a management panel and a VPN server keep different things.
    if managing()!=(manifest.get('role')=='manager'):
        raise ValueError('This is a backup of a VPN server; this server is a management panel' if managing() else
                         'This is a backup of a management panel; restore it on a management panel')
    # An old archive must not bring back an old administrator password or
    # session key: panel credentials are restored only when none exist.
    if AUTH.exists():
        desired.pop('auth/auth.json')
    # Refuse to remove additional interfaces in an unrecognized current inventory.
    existing={p.stem for p in CONF.glob('awg*.conf') if VALID_IFACE.fullmatch(p.stem)}
    if existing-set(ifaces):
        raise ValueError('Backup lacks existing interfaces: '+', '.join(sorted(existing-set(ifaces))))
    # Safety snapshot of all current files BEFORE modifying anything.
    mod,manager=installed()
    # The safety snapshot must never be refused because the archive limit is
    # reached: that would make restoring impossible exactly when 30 copies exist.
    safe_copy=mod.create_backup(manager, enforce_limit=False)
    moved,full=settle(raw,ifaces,manager)
    prior={}
    owners={}
    for key,path in target_files(sorted(existing),True,True,True,True).items():
        if path.exists():
            prior[key]=path.read_bytes()
            stat=path.stat();owners[key]=(stat.st_uid,stat.st_gid,stat.st_mode & 0o777)
    # Existing service state matters: don't silently enable previously stopped interfaces.
    active={iface:execute('systemctl','is-active','--quiet',f'awg-quick@{iface}.service',check=False).returncode==0 for iface in ifaces}
    # A server that was not here starts, now and after a reboot; one that was here only when it was running.
    fresh=[iface for iface in ifaces if iface not in existing]
    for iface in fresh:active[iface]=True
    panel_running=execute('systemctl','is-active','--quiet','awg31-panel.service',check=False).returncode==0
    network_running=execute('systemctl','is-active','--quiet','awg31-network.service',check=False).returncode==0
    sampler_running=execute('systemctl','is-active','--quiet','awg31-sampler.timer',check=False).returncode==0
    routed=forwarding()
    changed=[]
    def stop_services():
        if network_running:execute('systemctl','stop','awg31-network.service')
        execute('systemctl','stop','awg31-sampler.timer',check=False)
        for iface in reversed(ifaces):execute('systemctl','stop',f'awg-quick@{iface}.service',check=False)
        execute('systemctl','stop','awg31-panel.service',check=False)
    try:
        stop_services()
        if full:manager.forwarding_on()
        # An older SQLite WAL must not be replayed into the restored database.
        for key,path in desired.items():
            if key.startswith('databases/') and path.exists():
                with sqlite3.connect(path) as connection:
                    connection.execute('PRAGMA wal_checkpoint(TRUNCATE)')
                for suffix in ('-wal','-shm'):
                    (Path(str(path)+suffix)).unlink(missing_ok=True)
        for key,path in desired.items():
            old=owners.get(key)
            owner=(old[0],old[1]) if old else (0,0)
            mode=old[2] if old else (0o640 if key=='auth/auth.json' else 0o600)
            if key=='auth/auth.json' and not old:
                import pwd
                owner=(0,pwd.getpwnam('awgpanel').pw_gid)
            atomic_write(path,raw[key],mode,owner)
            changed.append(key)
        for iface in ifaces:
            if active[iface]:execute('systemctl',*(('enable','--now') if iface in fresh else ('start',)),f'awg-quick@{iface}.service')
        if panel_running:execute('systemctl','start','awg31-panel.service')
        if sampler_running:execute('systemctl','start','awg31-sampler.timer',check=False)
        if network_running:execute('systemctl','start','awg31-network.service',check=False)
    except Exception as exc:
        # 1.27.2: every step back is tried, whatever became of the one before, and those that failed are named.
        left=[]
        def back(what,step,*args,**more):
            try:
                done=step(*args,**more)
                if getattr(done,'returncode',0):left.append(what)
            except (OSError,ValueError,subprocess.SubprocessError) as problem:
                print(f'{what}: {problem}',file=sys.stderr);left.append(what)
        def start(unit):back(unit,execute,'systemctl','start',unit,check=False)
        try:stop_services()
        except (OSError,subprocess.SubprocessError) as problem:print(problem,file=sys.stderr)
        for iface in fresh:execute('systemctl','disable',f'awg-quick@{iface}.service',check=False)
        for key in changed:
            path=desired[key]
            if key in prior:
                old=owners[key];back(str(path),atomic_write,path,prior[key],old[2],old[:2])
            else:back(str(path),path.unlink,missing_ok=True)
        if full:back('net.ipv4.ip_forward',forwarding_back,routed)
        for iface in ifaces:
            if active[iface] and iface in existing:start(f'awg-quick@{iface}.service')
        if panel_running:start('awg31-panel.service')
        if sampler_running:start('awg31-sampler.timer')
        if network_running:start('awg31-network.service')
        if left:raise ValueError(f'{exc}{NOT_BACK}{", ".join(left)}') from exc
        raise
    if NODES in raw:execute('systemctl','restart','awg31-nodes.service',check=False)
    result={'ok':True,'restored':name,'pre_restore_backup':safe_copy['name'],'interfaces':ifaces}
    if moved:result['uplinks']=moved
    manager.sync_firewall('settings',result)                                    # the ports of the restored servers, if the console keeps them open
    print(json.dumps(result))


def main():
    if os.geteuid()!=0:raise PermissionError('Root required')
    parser=argparse.ArgumentParser()
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--check',metavar='NAME')
    modes.add_argument('--apply',metavar='NAME')
    modes.add_argument('--present',action='store_true',help=argparse.SUPPRESS)
    parser.add_argument('--key',metavar='FILE',help='the private key of a sealed backup')
    parser.add_argument('--forget-key',action='store_true',help=argparse.SUPPRESS)
    args=parser.parse_args()
    if args.present:return print(json.dumps(present()))
    name=args.check or args.apply
    secret=Path(args.key).read_bytes() if args.key else None
    if args.key and args.forget_key:Path(args.key).unlink(missing_ok=True)
    if args.check:
        contents={}
        man,_=validate(name,secret,contents)
        print(json.dumps({'ok':True,'name':name,'interfaces':man['interfaces'],'created_at':man['created_at'],'contents':contents}))
    else:apply(name,secret)

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('ERROR: '+str(exc),file=sys.stderr);sys.exit(1)
