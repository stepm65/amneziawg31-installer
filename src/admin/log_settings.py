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
