# ------------------------------------------------------------------ 1.2: who may open the panel
# Nginx keeps the list itself (allow lines of the panel's site): the console's `sudo awg31 panel-allow`
# and the panel change the same lines. Labels and the "VPN networks" switch live beside it in a JSON file.
# A list changed from the panel is put back after three minutes unless the panel confirms it opens.
PANEL_ALLOW_SITE=Path(os.environ.get('AWG31_NGINX_SITE','/etc/nginx/conf.d/awg31-panel.conf'))
PANEL_ALLOW_META=Path(os.environ.get('AWG31_PANEL_ALLOW','/etc/awg31-panel/panel-allow.json'))
PANEL_ALLOW_PENDING=Path(os.environ.get('AWG31_PANEL_ALLOW_PENDING','/var/lib/awg31-panel/panel-allow-pending.json'))
PANEL_ALLOW_NGINX=os.environ.get('AWG31_NGINX_CMD','nginx')
PANEL_ALLOW_UNIT='awg31-panel-allow-revert'
PANEL_ALLOW_WAIT=180
PANEL_ALLOW_MAX=50
_ALLOW_LINE=re.compile(r'    (?:allow [0-9./]+|deny all);')
_LABEL_RE=re.compile(r'[^\x00-\x1f\x7f<>"]{0,40}')


def _allow_net(value):
    text=str(value or '').strip()
    try: net=ipaddress.ip_network(text,strict=False)
    except ValueError: net=None
    if not text or len(text)>18 or net is None or net.version!=4:
        raise ValueError(f'Not an IPv4 address or network: {text[:40]}')
    return str(net.network_address) if net.prefixlen==32 else str(net)


def _vpn_nets(mgr):
    nets=[]
    for iface in mgr.interfaces():
        try: nets.append((iface,str(ipaddress.ip_network(mgr.info(iface)['subnet'],strict=False))))
        except (OSError,KeyError,ValueError,sqlite3.Error): continue
    return nets


def _allow_meta():
    try:
        meta=json.loads(PANEL_ALLOW_META.read_text())
        if isinstance(meta,dict): return meta
    except (OSError,ValueError): pass
    return {}


def _allow_lines():
    """The networks of the site's allow lines (without 127.0.0.1, which the installer's own checks need)."""
    text=PANEL_ALLOW_SITE.read_text()
    found=re.findall(r'^    allow ([0-9./]+);$',text,re.M)
    return [x for x in found if x!='127.0.0.1']


def panel_allow_state(mgr):
    """The list as Nginx has it, with labels, and whether a change waits for its confirmation."""
    _allow_revert_overdue(mgr)
    if not PANEL_ALLOW_SITE.is_file(): return {'available':False}
    lines=_allow_lines()
    meta=_allow_meta()
    vpn=_vpn_nets(mgr)
    vpn_on=bool(meta.get('vpn')) and bool(lines)
    vpn_set=({net for _,net in vpn}|{str(x) for x in meta.get('vpn_nets') or []}) if vpn_on else set()
    labels={str(e.get('net')):str(e.get('label',''))[:40] for e in meta.get('entries') or [] if isinstance(e,dict)}
    entries=[{'net':x,'label':labels.get(x,'')} for x in lines if x not in vpn_set]
    pending=None
    try:
        record=json.loads(PANEL_ALLOW_PENDING.read_text())
        pending={'until':int(record['until']),'left':max(0,int(record['until'])-int(time.time()))}
    except (OSError,ValueError,KeyError,TypeError): pass
    return {'available':True,'mode':'list' if lines else 'all','entries':entries,'vpn':vpn_on,
            'vpn_nets':[{'interface':i,'net':n} for i,n in vpn],'pending':pending,'max':PANEL_ALLOW_MAX}


def _allow_write(nets):
    """Put the allow lines into the site, check it with Nginx and reload; the old site comes back on failure."""
    old=PANEL_ALLOW_SITE.read_text()
    lines=[x for x in old.split('\n') if not _ALLOW_LINE.fullmatch(x)]
    try: at=lines.index('    location = /login {')
    except ValueError: raise RuntimeError('The panel site has no sign-in location; run sudo awg31 nginx again') from None
    block=['    allow 127.0.0.1;']+[f'    allow {x};' for x in nets]+['    deny all;'] if nets else []
    PANEL_ALLOW_SITE.write_text('\n'.join(lines[:at]+block+lines[at:]))
    check=subprocess.run([PANEL_ALLOW_NGINX,'-t'],capture_output=True,text=True,timeout=30,check=False)
    if check.returncode:
        PANEL_ALLOW_SITE.write_text(old)
        raise RuntimeError('Nginx rejected the list; nothing was changed')
    reload=subprocess.run([PANEL_ALLOW_NGINX,'-s','reload'],capture_output=True,text=True,timeout=30,check=False)
    if reload.returncode:
        PANEL_ALLOW_SITE.write_text(old)
        subprocess.run([PANEL_ALLOW_NGINX,'-s','reload'],capture_output=True,timeout=30,check=False)
        raise RuntimeError('Nginx could not reload the list; nothing was changed')


def _allow_apply(mgr,mode,entries,vpn):
    nets=[e['net'] for e in entries]
    vpn_nets=[n for _,n in _vpn_nets(mgr) if n not in nets] if mode=='list' and vpn else []
    _allow_write(nets+vpn_nets if mode=='list' else [])
    _allow_store_meta({'entries':entries,'vpn':bool(vpn and mode=='list'),'vpn_nets':vpn_nets,
                       'changed':datetime.now(timezone.utc).isoformat(timespec='seconds')})


def _allow_store_meta(meta):
    PANEL_ALLOW_META.parent.mkdir(parents=True,exist_ok=True)
    tmp=PANEL_ALLOW_META.with_suffix('.tmp'); tmp.write_text(json.dumps(meta,ensure_ascii=False)); os.chmod(tmp,0o600)
    os.replace(tmp,PANEL_ALLOW_META)


def _allow_parse(data):
    mode='list' if data.get('mode')=='list' else 'all'
    raw=data.get('entries') or []
    if not isinstance(raw,list) or len(raw)>PANEL_ALLOW_MAX: raise ValueError(f'At most {PANEL_ALLOW_MAX} addresses')
    entries,seen=[],set()
    for item in raw:
        if not isinstance(item,dict): raise ValueError('Expected a list of addresses')
        if not str(item.get('net','')).strip():
            continue
        net=_allow_net(item.get('net'))
        label=str(item.get('label','')).strip()
        if not _LABEL_RE.fullmatch(label): raise ValueError('A label: up to 40 characters, without < > "')
        if net in seen: continue
        seen.add(net); entries.append({'net':net,'label':label})
    vpn=bool(data.get('vpn'))
    if mode=='list' and not entries and not vpn: raise ValueError('Add at least one address or the VPN networks, or choose everyone')
    return mode,entries,vpn


def _allow_covers(mgr,addr,entries,vpn):
    try: ip=ipaddress.ip_address(addr)
    except ValueError: return False
    nets=[e['net'] for e in entries]+([n for _,n in _vpn_nets(mgr)] if vpn else [])
    return any(ip.version==4 and ip in ipaddress.ip_network(n) for n in nets)


def _allow_summary(mode,entries,vpn):
    """For the audit log and Telegram: the networks themselves (masked as the log setting says)."""
    if mode!='list': return 'all'
    nets=[e['net'] for e in entries]+(['VPN'] if vpn else [])
    text=', '.join(nets)
    while len(text)>80 and len(nets)>1:
        nets=nets[:-1]; text=', '.join(nets)+f' (+{len(entries)+bool(vpn)-len(nets)})'
    return text[:90]


def panel_allow_set(mgr,data):
    """A new list from the panel: the password, a guard against shutting oneself out, and a way back."""
    require_admin(data)
    if not PANEL_ALLOW_SITE.is_file(): raise ValueError('Nginx is not set up for the panel (sudo awg31 nginx)')
    mode,entries,vpn=_allow_parse(data)
    addr=str(data.get('addr',''))[:45]
    direct=addr in ('127.0.0.1','::1','')
    if mode=='list' and not direct and not _allow_covers(mgr,addr,entries,vpn) and not data.get('ack'):
        raise ValueError('The list does not include the address you opened the panel from; tick the box to save it anyway')
    previous=panel_allow_state(mgr)
    if previous.get('pending'): _allow_cancel_timer()
    _allow_apply(mgr,mode,entries,vpn)
    summary=_allow_summary(mode,entries,vpn)
    if mode=='list':
        # Back to the old list in three minutes, unless the panel still opens and says so.
        record={'until':int(time.time())+PANEL_ALLOW_WAIT,
                'previous':{'mode':previous.get('mode','all'),'entries':previous.get('entries',[]),'vpn':previous.get('vpn',False)}}
        if previous.get('pending'):
            try: record['previous']=json.loads(PANEL_ALLOW_PENDING.read_text())['previous']
            except (OSError,ValueError,KeyError): pass
        PANEL_ALLOW_PENDING.parent.mkdir(parents=True,exist_ok=True)
        PANEL_ALLOW_PENDING.write_text(json.dumps(record,ensure_ascii=False)); os.chmod(PANEL_ALLOW_PENDING,0o600)
        cp=subprocess.run(['systemd-run','--quiet','--collect','--unit',PANEL_ALLOW_UNIT,f'--on-active={PANEL_ALLOW_WAIT}',
                           '--description','Put back the panel address list unless it was confirmed',
                           '/usr/local/sbin/awg31mgr','panel-allow-timeout'],capture_output=True,text=True,timeout=20,check=False)
        if cp.returncode:
            _allow_put_back(mgr,record['previous'])
            PANEL_ALLOW_PENDING.unlink(missing_ok=True)
            raise RuntimeError('Could not set the three-minute way back; the old list stays')
        summary+=' (3 min to confirm)'
    else:
        PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    audit({'event':'panel_allow_changed','target':summary})
    return {'ok':True,'mode':mode,'pending':mode=='list','wait':PANEL_ALLOW_WAIT if mode=='list' else 0}


def _allow_cancel_timer():
    subprocess.run(['systemctl','stop',PANEL_ALLOW_UNIT+'.timer'],capture_output=True,timeout=20,check=False)


def _allow_put_back(mgr,previous):
    _allow_apply(mgr,'list' if previous.get('mode')=='list' else 'all',
                 [{'net':_allow_net(e['net']),'label':str(e.get('label',''))[:40]} for e in previous.get('entries') or []],
                 bool(previous.get('vpn')))


def panel_allow_confirm(mgr,data=None):
    """The panel opened with the new list: keep it."""
    if not PANEL_ALLOW_PENDING.exists(): return {'ok':True,'confirmed':False}
    _allow_cancel_timer()
    PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    audit({'event':'panel_allow_confirmed','target':_allow_summary(**_allow_now(mgr))})
    return {'ok':True,'confirmed':True}


def _allow_now(mgr):
    state=panel_allow_state(mgr)
    return {'mode':state.get('mode','all'),'entries':state.get('entries',[]),'vpn':state.get('vpn',False)}


def panel_allow_revert(mgr,data=None,why='asked'):
    """Not confirmed in time (or the administrator asked): the list from before the change."""
    try: record=json.loads(PANEL_ALLOW_PENDING.read_text())
    except (OSError,ValueError): return {'ok':True,'reverted':False}
    if why=='timer' and int(record.get('until',0))>time.time()+5: return {'ok':True,'reverted':False}
    _allow_cancel_timer()
    _allow_put_back(mgr,record.get('previous') or {})
    PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    previous=record.get('previous') or {}
    reason='not confirmed' if why!='asked' else 'by hand'
    audit({'event':'panel_allow_reverted','target':f'{reason}: {_allow_summary(previous.get("mode","all"),previous.get("entries") or [],previous.get("vpn"))}'})
    return {'ok':True,'reverted':True}


def _allow_revert_overdue(mgr):
    """The timer is lost after a reboot: whoever looks at the list next puts an overdue change back."""
    try: until=int(json.loads(PANEL_ALLOW_PENDING.read_text())['until'])
    except (OSError,ValueError,KeyError,TypeError): return
    if until<time.time()-30: panel_allow_revert(mgr,why='overdue')


def panel_allow_refresh(mgr,data=None):
    """The VPN networks follow the servers: a server made or deleted after the list was saved, or the site
    written again by `sudo awg31 nginx` (which knows only the addresses). Labels stay; nothing to confirm."""
    if not PANEL_ALLOW_SITE.is_file() or PANEL_ALLOW_PENDING.exists(): return {'ok':True,'changed':False}
    meta=_allow_meta()
    lines=_allow_lines()
    if not meta.get('vpn') or not lines: return {'ok':True,'changed':False}
    known={str(x) for x in meta.get('vpn_nets') or []}|{n for _,n in _vpn_nets(mgr)}
    if not known & set(lines):
        # The list was written again without any VPN network (sudo awg31 nginx): the switch is off now.
        _allow_store_meta({**meta,'vpn':False,'vpn_nets':[]})
        return {'ok':True,'changed':False}
    state=panel_allow_state(mgr)
    want=[e['net'] for e in state['entries']]+[n for _,n in _vpn_nets(mgr) if n not in {e['net'] for e in state['entries']}]
    if want==lines: return {'ok':True,'changed':False}
    _allow_apply(mgr,'list',state['entries'],True)
    audit({'event':'panel_allow_changed','target':_allow_summary('list',state['entries'],True)+' (VPN networks updated)'})
    return {'ok':True,'changed':True}


def panel_allow_console(mgr,data):
    """sudo awg31 panel-allow LIST|all: the same list, labels kept; no confirmation (SSH does not go through Nginx)."""
    if not PANEL_ALLOW_SITE.is_file(): raise ValueError('Nginx is not set up for the panel (sudo awg31 nginx)')
    words=[x for x in re.split(r'[,\s]+',str(data.get('list',''))) if x]
    if words==['all']: words=[]
    state=panel_allow_state(mgr)
    labels={e['net']:e['label'] for e in state.get('entries',[])}
    entries=[{'net':n,'label':labels.get(n,'')} for n in dict.fromkeys(_allow_net(w) for w in words)]
    if len(entries)>PANEL_ALLOW_MAX: raise ValueError(f'At most {PANEL_ALLOW_MAX} addresses')
    if state.get('pending'): _allow_cancel_timer(); PANEL_ALLOW_PENDING.unlink(missing_ok=True)
    keep_vpn=bool(state.get('vpn')) and bool(entries)
    _allow_apply(mgr,'list' if entries else 'all',entries,keep_vpn)
    summary=_allow_summary('list' if entries else 'all',entries,keep_vpn)
    audit({'event':'panel_allow_changed','target':summary+' (console)'})
    return {'ok':True,'summary':summary,'entries':[e['net'] for e in entries],'vpn':keep_vpn}
