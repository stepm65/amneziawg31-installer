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
            'available':UPDATE_RUNNER.exists() and SNAPSHOT_TOOL.exists(),'health':update_health()}


HEALTH_TOOL=Path(os.environ.get('AWG31_HEALTH_TOOL','/usr/local/libexec/awg31/scripts/update-health.py'))
HEALTH_RESULT=Path(os.environ.get('AWG31_HEALTH_RESULT','/var/lib/awg31-panel/update-health/result.json'))


def update_health():
    """1.28: what the comparison after the last update or rollback said."""
    try: found=json.loads(HEALTH_RESULT.read_text())
    except (OSError,ValueError): return {}
    return found if isinstance(found,dict) and isinstance(found.get('items'),list) else {}


def update_recheck(data):
    """Look once more at what was not as before the update."""
    if not HEALTH_TOOL.exists() or not update_health(): raise ValueError('No update was checked yet')
    if _update_running(): raise ValueError('An update or rollback is running; try again when it has finished')
    cp=subprocess.run(['python3',str(HEALTH_TOOL),'again','--json'],capture_output=True,text=True,timeout=90,check=False)
    if cp.returncode: raise RuntimeError('The check did not work: '+(cp.stderr or '').strip()[-200:])
    return {'ok':True,'level':update_health().get('level','')}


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
