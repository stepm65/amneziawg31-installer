# ---- 1.19: one feed of all services, storage and clean-up, forwarding to a syslog server, errors in Telegram
LOG_HOURS=(1,24,168,720)
LOG_ROWS=20000                       # journal lines read for one page, for each of: services, kernel
LOG_GROUPS=500                       # entries shown; equal lines are one entry
_LOG_ERROR=re.compile(r'\b(?:ERROR|CRITICAL|FATAL)\b|Traceback \(most recent call last\)|^(?:\w+\.)*[A-Z]\w*(?:Error|Exception)\b|Failed with result')
_LOG_WARNING=re.compile(r"\b(?:warn(?:ing)?|fail(?:ed|ure)|cannot|could not|can't|timed out|time-?out|unreachable|refused)\b",re.I)


def log_units(manager):
    units={key:args[1] for key,args in LOG_SOURCES.items() if args[0]=='-u'}
    units.update({f'server:{i}':f'awg-quick@{i}.service' for i in manager.interfaces()})
    return units


def journal_matches(units,kernel=False):
    """Lines of the units and what systemd itself says about them, joined by "or"."""
    groups=[g for unit in units for g in ([f'_SYSTEMD_UNIT={unit}'],[f'UNIT={unit}','_PID=1'])]+([['_TRANSPORT=kernel']] if kernel else [])
    result=[]
    for group in groups: result+=(['+'] if result else [])+group
    return result


def journal_row(line,names):
    """{'at','source','level','text','pid','cursor'} of one journal line in JSON, or None for what is not ours."""
    try: raw=json.loads(line)
    except ValueError: return None
    if not isinstance(raw,dict): return None
    text=raw.get('MESSAGE')
    if isinstance(text,list):                        # not valid UTF-8: journalctl gives the bytes
        try: text=bytes(text).decode('utf-8','replace')
        except (TypeError,ValueError): text=None
    if not isinstance(text,str): return None
    text=''.join(c if ord(c)>=32 or c in '\n\t' else ' ' for c in text)
    if raw.get('_TRANSPORT')=='kernel':
        if 'amneziawg' not in text.lower() and not re.search(r'\bawg[0-9]{1,2}\b',text): return None
        source='kernel'
    else:
        unit=raw.get('UNIT') if raw.get('_PID')=='1' and raw.get('UNIT') else raw.get('_SYSTEMD_UNIT')
        source=names.get(unit)
        if not source: return None
    try: at,priority=int(raw['__REALTIME_TIMESTAMP'])/1e6,int(raw.get('PRIORITY',6))
    except (KeyError,TypeError,ValueError): return None
    level='error' if priority<=3 else 'warning' if priority==4 else 'info'
    if level=='info' and priority==6:                # the services write everything at one level: the words tell the rest
        level='error' if _LOG_ERROR.search(text) else 'warning' if _LOG_WARNING.search(text) else 'info'
    return {'at':at,'source':source,'level':level,'text':text[:4000],'pid':str(raw.get('_PID','')),'cursor':raw.get('__CURSOR','')}


def journal_rows(manager,since,sources=None):
    """Our lines since a time, oldest first, a Python traceback as one entry. Returns (rows, were lines left out)."""
    units=log_units(manager)
    chosen={k:v for k,v in units.items() if sources is None or k in sources}
    names={v:k for k,v in chosen.items()}
    rows,cut=[],False
    for matches in ([journal_matches(chosen.values())] if chosen else [])+([['_TRANSPORT=kernel']] if sources is None or 'kernel' in sources else []):
        command=['journalctl','--no-pager','-q','-o','json','--since',f'@{int(since)}','-n',str(LOG_ROWS),*matches]
        try: cp=subprocess.run(command,capture_output=True,text=True,errors='replace',timeout=40,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc: raise RuntimeError(f'journalctl: {exc}') from None
        if cp.returncode not in (0,1): raise RuntimeError((cp.stderr or 'journalctl failed').strip()[:300])
        lines=cp.stdout.splitlines()
        cut|=len(lines)>=LOG_ROWS
        rows+=[r for r in (journal_row(x,names) for x in lines) if r]
    rows.sort(key=lambda r:r['at'])
    result,traces=[],{}
    for row in rows:
        key=(row['source'],row['pid'])
        trace=traces.get(key)
        if trace is not None:
            trace['detail']=(trace['detail']+'\n'+row['text'])[:8000]
            trace['at']=row['at']
            if not row['text'].startswith((' ','\t')):
                trace['text']=row['text']            # the last line of a traceback says what happened
                del traces[key]
            continue
        if row['text'].startswith('Traceback (most recent call last)'):
            row.update(level='error',detail=row['text']); traces[key]=row
        result.append(row)
    return result,cut


def log_groups(rows,mode):
    """Equal lines as one entry with a count, the newest first; public addresses as the masking says."""
    groups={}
    for row in rows:
        text=mask_text(row['text'],mode)
        key=(row['source'],row['level'],text)
        entry=groups.setdefault(key,{'source':row['source'],'level':row['level'],'text':text,'first':row['at'],'count':0,'detail':''})
        entry['at']=row['at']; entry['count']+=1
        if row.get('detail'): entry['detail']=mask_text(row['detail'],mode)
    return sorted(groups.values(),key=lambda e:-e['at'])


def log_outgoing(text,mode):
    """What leaves the server: no tokens or keys, whatever a service printed."""
    return mask_text(_TOKEN.sub('[token]',_KEY.sub('[key]',text)),mode)


def log_choice(data,manager):
    source,level=str(data.get('source','all')),str(data.get('level','all'))
    if source not in ('all','kernel') and source not in log_units(manager): raise ValueError('Unknown log source')
    if level not in LOG_LEVELS: raise ValueError('Level: error, warning or all')
    hours=data.get('hours',24)
    if type(hours) is not int or hours not in LOG_HOURS: raise ValueError('Invalid log period')
    query=str(data.get('query',''))[:100]
    if any(ord(c)<32 for c in query): raise ValueError('Invalid search text')
    since=data.get('since',0)
    if type(since) is not int or since<0: raise ValueError('Invalid log period')
    wanted=('error',) if level=='error' else ('error','warning') if level=='warning' else ('error','warning','info')
    def fits(row): return (source=='all' or row['source']==source) and row['level'] in wanted and (not query or query.lower() in (row['text']+row.get('detail','')).lower())
    return hours,since,fits


def logs_view(data,manager):
    hours,since,fits=log_choice(data,manager)
    now=time.time()
    rows,cut=journal_rows(manager,now-3600*max(24,hours))
    day=[r for r in rows if r['at']>=now-86400]
    errors=[r for r in day if r['level']=='error']
    entries=log_groups([r for r in rows if r['at']>=max(now-3600*hours,since) and fits(r)],logging_settings()['masking'])
    last=next((r for r in reversed(rows) if r['level']=='error'),None)
    return {'entries':entries[:LOG_GROUPS],'more':max(0,len(entries)-LOG_GROUPS),'cut':cut,'usage':journal_usage(),
            'errors':len(errors),'warnings':sum(r['level']=='warning' for r in day),'error_sources':sorted({r['source'] for r in errors}),
            'last_error':{'at':last['at'],'source':last['source']} if last else None}


def logs_text(data,manager):
    """The same choice as plain lines, oldest first, for a file."""
    hours,since,fits=log_choice(data,manager)
    rows,_=journal_rows(manager,max(time.time()-3600*hours,since))
    mode=logging_settings()['masking']
    lines=[f"{datetime.fromtimestamp(r['at'],timezone.utc):%Y-%m-%dT%H:%M:%SZ} {r['level']} {r['source']} "
           +log_outgoing(r.get('detail') or r['text'],mode).replace('\n','\n    ') for r in rows if fits(r)]
    return {'lines':lines}


def logs_errors(data,manager):
    """For the bot: errors (and warnings if asked) since its last look, at most an hour back."""
    since=data.get('since')
    if type(since) not in (int,float): raise ValueError('Invalid log period')
    rows,_=journal_rows(manager,max(since,time.time()-3600))
    wanted=('error','warning') if data.get('level')=='warning' else ('error',)
    return {'entries':log_groups([r for r in rows if r['at']>since and r['level'] in wanted],logging_settings()['masking'])[:50]}


def bot_queue(name,content):
    """A file the bot picks up within a minute."""
    if not bot_config_file().is_file(): raise ValueError('The bot is not connected: connect it first')
    path=broadcast_file().with_name(name); path.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(path,json.dumps(content)+'\n',mode=0o600)
    try:
        bot=pwd.getpwnam('awgbot')
        os.chown(path,bot.pw_uid,bot.pw_gid)
    except (KeyError,OSError): pass
    return {'ok':True,'queued':True}


def telegram_logs(data,manager):
    """Errors of the services for the bot's administrators: settings, a test message, or the shown log as a file."""
    if data.get('send'):
        text='\n'.join(logs_text(data,manager)['lines']).encode()[-4*1024*1024:].decode('utf-8','ignore')
        audit({'event':'logs_sent','target':'telegram'})
        return bot_queue('logs-now.json',{'text':text or '-'})
    if data.get('test'): return bot_queue('logs-now.json',{'test':True})
    raw=data.get('settings')
    if (not isinstance(raw,dict) or raw.get('level') not in ('error','warning') or raw.get('repeat') not in (3600,21600,86400)):
        raise ValueError('Invalid notification settings')
    file=bot_config_file()
    if not file.is_file(): raise ValueError('The bot is not connected: connect it first')
    config=json.loads(file.read_text())
    config['log_alerts']={'enabled':raw.get('enabled') is True,'level':raw['level'],'repeat':raw['repeat'],'quiet':raw.get('quiet') is True}
    _bot_config_write(file,config)
    subprocess.run(['systemctl','try-restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    audit({'event':'telegram_changed','target':'service errors '+('on' if raw.get('enabled') is True else 'off')})
    return {'ok':True}


# -- storage
def journal_dirs():
    return [Path(p) for p in os.environ.get('AWG31_JOURNAL_DIRS','/var/log/journal:/run/log/journal').split(':')]


def journal_files():
    return [f for d in journal_dirs() for f in d.glob('*/*.journal*') if f.is_file() and not f.is_symlink()]


def journal_usage():
    total=0
    for f in journal_files():
        try: total+=f.stat().st_blocks*512
        except OSError: pass
    return total


def journal_oldest():
    try:
        with subprocess.Popen(['journalctl','-q','--no-pager','-o','json','--output-fields=PRIORITY'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as proc:
            line=proc.stdout.readline(); proc.kill()
        return int(json.loads(line)['__REALTIME_TIMESTAMP'])//1000000
    except (OSError,ValueError,KeyError,TypeError): return 0


def journal_conf():
    return Path(os.environ.get('AWG31_JOURNAL_CONF','/etc/systemd/journald.conf.d/90-awg31.conf'))


def journal_limits():
    try: text=journal_conf().read_text()
    except OSError: text=''
    size,days=re.search(r'^SystemMaxUse=([0-9]+)M$',text,re.M),re.search(r'^MaxRetentionSec=([0-9]+)day$',text,re.M)
    return {'mb':int(size[1]) if size else 0,'days':int(days[1]) if days else 0}


def audit_files():
    """The rotated files, the oldest first, then the live one."""
    base=audit_file()
    rotated=[(int(m[1]),p) for p in base.parent.glob(base.name+'.*') if (m:=re.fullmatch(re.escape(base.name)+r'\.([0-9]+)(?:\.gz)?',p.name)) and p.is_file() and not p.is_symlink()]
    return [p for _,p in sorted(rotated,reverse=True)]+([base] if base.is_file() and not base.is_symlink() else [])


def _audit_read(path):
    import gzip
    try:
        with (gzip.open(path,'rt',encoding='utf-8',errors='replace') if path.suffix=='.gz' else open(path,encoding='utf-8',errors='replace')) as stream:
            return stream.read().splitlines()
    except (OSError,EOFError): return []


def _audit_stamp(line):
    try: return str(json.loads(line)['timestamp'])
    except (ValueError,KeyError,TypeError): return ''


LOG_KEEP={'journal':(168,24,1),'audit':(30,90,180,365),'connections':(30,7,1,0),'traffic':(30,7,0),'dns':(7,1,0)}      # hours for the journal, days for the rest


def logs_storage(manager):
    now=time.time()
    archived=[(f.stat().st_mtime,f.stat().st_blocks*512) for f in journal_files() if '@' in f.name]
    lines=[x for p in audit_files() for x in _audit_read(p)]
    limit=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
    history={'connections':{'rows':0,'oldest':0},'traffic':{'rows':0,'oldest':0}}
    for iface in manager.interfaces():
        try: part=manager.child(iface,'history-clean',{'dry':True})
        except (RuntimeError,ValueError): continue
        for key,total in history.items():
            total['rows']+=part[key]['rows']
            total['oldest']=min(filter(None,(total['oldest'],part[key]['oldest'])),default=0)
    return {'journal':{'bytes':journal_usage(),'oldest':journal_oldest(),'free':{str(h):sum(size for m,size in archived if m<now-h*3600) for h in LOG_KEEP['journal']},**journal_limits()},
            'audit':{'bytes':sum(p.stat().st_size for p in audit_files()),'rows':len(lines),'oldest':_audit_stamp(lines[0]) if lines else '',
                     'old':sum('' < _audit_stamp(x) < limit for x in lines)},
            **history,'dns':manager.dns_part().storage(),'settings':logging_settings()}


def logs_limits(data):
    """How much the journal of the whole server may take. 0 leaves the size or the age to systemd."""
    require_panel_password(data)
    try: size,days=int(data.get('mb') or 0),int(data.get('days') or 0)
    except (TypeError,ValueError): raise ValueError('Journal: 50 to 10000 MB and 1 to 365 days, or 0 for no limit of ours') from None
    if not (size==0 or 50<=size<=10000) or not (days==0 or 1<=days<=365):
        raise ValueError('Journal: 50 to 10000 MB and 1 to 365 days, or 0 for no limit of ours')
    path=journal_conf()
    if size or days:
        path.parent.mkdir(parents=True,exist_ok=True)
        _atomic_private_file(path,'# Written by the AmneziaWG 3.1 panel: Maintenance, Logs, Storage.\n[Journal]\n'
                             +(f'SystemMaxUse={size}M\nRuntimeMaxUse={size}M\n' if size else '')+(f'MaxRetentionSec={days}day\n' if days else ''),mode=0o644)
    else: path.unlink(missing_ok=True)
    cp=subprocess.run(['systemctl','restart','systemd-journald.service'],capture_output=True,text=True,timeout=60,check=False)
    if cp.returncode: raise RuntimeError('systemd-journald: '+(cp.stderr or '').strip()[-200:])
    audit({'event':'logging_changed','target':f'journal limit: {size or "-"} MB, {days or "-"} days'})
    return {'ok':True}


def audit_clean(days):
    """Drop entries older than that many days. The live file is replaced under the lock audit() takes."""
    import gzip
    limit=(datetime.now(timezone.utc)-timedelta(days=days)).isoformat()
    removed=0
    for path in audit_files():
        live=path==audit_file()
        fd=audit_open(path) if live else -1
        try:
            lines=_audit_read(path)
            kept=[x for x in lines if not '' < _audit_stamp(x) < limit]
            if len(kept)==len(lines): continue
            removed+=len(lines)-len(kept)
            if not kept and not live: path.unlink(); continue
            data=''.join(x+'\n' for x in kept).encode()
            stamp=path.stat().st_mtime
            handle,name=tempfile.mkstemp(prefix='.audit-',dir=path.parent)
            try:
                with os.fdopen(handle,'wb') as out:
                    out.write(gzip.compress(data) if path.suffix=='.gz' else data); out.flush(); os.fsync(out.fileno())
                os.chmod(name,0o600)
                os.utime(name,(stamp,stamp))
                os.replace(name,path)
            finally: Path(name).unlink(missing_ok=True)
        finally:
            if fd>=0: os.close(fd)
    return removed


def logs_clean(data,manager):
    """Remove old records now. What is removed and by whom stays in the audit log, whose last 30 days cannot be removed."""
    what,keep=data.get('what'),data.get('keep')
    if what not in LOG_KEEP or type(keep) is not int or keep not in LOG_KEEP[what]: raise ValueError('Invalid clean-up request')
    if what in ('journal','audit'): require_panel_password(data)      # they show who signed in to the server
    if what=='journal':
        before=journal_usage()
        for command in (['journalctl','--rotate'],['journalctl',f'--vacuum-time={keep}h']):
            cp=subprocess.run(command,capture_output=True,text=True,timeout=60,check=False)
            if cp.returncode: raise RuntimeError('journalctl: '+(cp.stderr or '').strip()[-200:])
        result={'bytes':max(0,before-journal_usage())}
        audit({'event':'logs_cleaned','target':f'system journal older than {keep} h'})
    elif what=='audit':
        result={'rows':audit_clean(keep)}
        audit({'event':'logs_cleaned','target':f'audit log older than {keep} days: {result["rows"]} entries'})
    elif what=='dns':                                                 # 1.29
        result={'rows':manager.dns_part().clean(keep*24)}
        audit({'event':'logs_cleaned','target':f'DNS filter statistics older than {keep} days: {result["rows"]} records'})
    else:
        result={'rows':sum(manager.child(i,'history-clean',{'kind':what,'days':keep})['removed'] for i in manager.interfaces())}
        audit({'event':'logs_cleaned','target':f'{what} older than {keep} days: {result["rows"]} records'})
    return {'ok':True,**result}


def logs_dns(data,manager):
    """1.29: how long the statistics of the DNS filter stay and whether stopped sites are named."""
    manager.dns_part().keep(data.get('hours'),data.get('names'))
    audit({'event':'logging_changed','target':f'DNS filter statistics: {data["hours"]} h, {"with" if data["names"] else "without"} names of sites'})
    return {'ok':True}


# -- forwarding (RFC 5424), once a minute by the sampler's unit
FORWARD_SOURCES={'panel':('panel','bot','helper'),'vpn':('kernel','kernel-check','sampler'),'backup':('backup',),'audit':()}
FORWARD_LINES=3000


def forward_file():
    return Path(os.environ.get('AWG31_LOG_FORWARD','/etc/awg31-panel/log-forward.json'))


def forward_state_file():
    return forward_file().with_name('log-forward.state')


def _forward_read(path):
    try: data=json.loads(path.read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def forward_settings(data):
    host=str(data.get('host') or '').strip().strip('[]').rstrip('.')
    if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?',host): raise ValueError('Invalid log server address')
    try: port=int(data.get('port') or 0)
    except (TypeError,ValueError): port=0
    if not 1<=port<=65535: raise ValueError('Invalid log server address')
    if data.get('proto') not in ('tls','tcp','udp') or data.get('level') not in LOG_LEVELS: raise ValueError('Invalid forwarding settings')
    sources=data.get('sources')
    if not isinstance(sources,list) or not sources or any(s not in FORWARD_SOURCES for s in sources): raise ValueError('Choose at least one source')
    ca=str(data.get('ca') or '').replace('\r\n','\n').strip()
    if data.get('keep_ca') is True and not ca: ca=str(_forward_read(forward_file()).get('ca') or '')
    if ca:
        import ssl
        if len(ca)>20000: raise ValueError('The certificate is not a valid PEM')
        try: ssl.create_default_context().load_verify_locations(cadata=ca)
        except (ssl.SSLError,ValueError): raise ValueError('The certificate is not a valid PEM') from None
    return {'host':host,'port':port,'proto':data['proto'],'level':data['level'],'sources':sorted(set(sources)),'ca':ca}


def syslog_line(at,level,app,text):
    import socket
    severity={'error':3,'warning':4,'info':6}[level]
    host=re.sub(r'[^!-~]','-',socket.gethostname())[:255] or '-'
    stamp=datetime.fromtimestamp(at,timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    return f"<{16*8+severity}>1 {stamp} {host} awg31-{re.sub(r'[^a-z0-9]','-',app)} - - - {' '.join(text.split())}".encode()[:8000]


def syslog_send(settings,lines):
    """TLS counts octets (RFC 5425), TCP ends lines with a line feed, UDP sends a datagram a line."""
    import socket
    address=(settings['host'],settings['port'])
    if settings['proto']=='udp':
        family,_,_,_,target=socket.getaddrinfo(*address,type=socket.SOCK_DGRAM)[0]
        with socket.socket(family,socket.SOCK_DGRAM) as sock:
            for line in lines: sock.sendto(line[:1400],target)
        return
    sock=socket.create_connection(address,timeout=6)
    try:
        if settings['proto']=='tls':
            import ssl
            context=ssl.create_default_context(cadata=settings['ca'] or None)
            context.minimum_version=ssl.TLSVersion.TLSv1_2
            sock=context.wrap_socket(sock,server_hostname=settings['host'])
            sock.sendall(b''.join(b'%d %s'%(len(x),x) for x in lines))
            sock.settimeout(3)
            try: sock.unwrap()                       # a refused session shows here at the latest
            except TimeoutError: pass
            except ssl.SSLError as exc:
                if 'ALERT' in str(exc).upper(): raise
            except OSError as exc:
                if isinstance(exc,ConnectionError): raise
        else:
            sock.sendall(b''.join(x+b'\n' for x in lines))
            sock.shutdown(socket.SHUT_WR)
    finally: sock.close()


def forward_error(exc):
    return re.sub(r'\s+',' ',f'{getattr(exc,"strerror",None) or exc}').strip()[:200] or type(exc).__name__


def logs_forward_status():
    settings,state=_forward_read(forward_file()),_forward_read(forward_state_file())
    if not settings: return {'enabled':False}
    today=datetime.now(timezone.utc).date().isoformat()
    return {'enabled':True,**{k:v for k,v in settings.items() if k!='ca'},'has_ca':bool(settings.get('ca')),
            'state':{'last':state.get('last',0),'waiting':state.get('waiting',0),'today':state.get('today',0) if state.get('day')==today else 0,'error':state.get('error',''),'error_at':state.get('error_at',0)}}


def journal_end():
    cp=subprocess.run(['journalctl','-n','0','--show-cursor','--no-pager'],capture_output=True,text=True,timeout=20,check=False)
    match=re.search(r'^-- cursor: (\S+)$',cp.stdout,re.M)
    return match[1] if match else ''


def logs_forward_set(data):
    """Where the logs go. The password: from then on another machine gets them."""
    require_panel_password(data)
    if data.get('off') is True:
        forward_file().unlink(missing_ok=True); forward_state_file().unlink(missing_ok=True)
        audit({'event':'logging_changed','target':'log forwarding off'})
        return {'ok':True}
    settings=forward_settings(data)
    if data.get('test') is True:
        try: syslog_send(settings,[syslog_line(time.time(),'info','panel','AmneziaWG 3.1 console: test message')])
        except (OSError,ValueError) as exc: raise ValueError('The log server did not accept the message: '+forward_error(exc)) from None
        return {'ok':True}
    old=_forward_read(forward_file())
    if not old:                                      # from now on, not the whole past
        _atomic_private_file(forward_state_file(),json.dumps({'cursor':journal_end(),'audit':datetime.now(timezone.utc).isoformat()})+'\n')
    _atomic_private_file(forward_file(),json.dumps(settings,indent=1)+'\n')
    audit({'event':'logging_changed','target':f"logs go to {settings['host']}:{settings['port']} ({settings['proto']})"[:110]})
    return {'ok':True}


def audit_after(stamp,mark):
    """Every entry written after the last one that was sent, the oldest first. The rotated files count too.
    mark: the digest of that entry; its place decides, because two entries may be written out of the order of their times."""
    found,later=[],[]                                  # by their times; everything in the newer files
    for path in reversed(audit_files()):
        lines=[x for x in _audit_read(path) if x.strip()]
        place=next((i for i in range(len(lines)-1,-1,-1) if mark and audit_mark(lines[i])==mark),None)
        if place is not None: return lines[place+1:]+later
        later=lines+later
        found=[x for x in lines if _audit_stamp(x)>stamp]+found
        # 1.27.2: with a mark the search goes on: the times in a file may be out of order, its place may not.
        if not mark and lines and '' < _audit_stamp(lines[0])<=stamp: break          # the rest is older still
    return found


def audit_mark(line): return hashlib.sha256(line.encode()).hexdigest()[:24]


def logs_forward(manager):
    """Send what is new. The place is remembered only after the server took the lines, so an outage loses nothing the journal still has."""
    settings=_forward_read(forward_file())
    if not settings: return {'ok':True,'sent':0}
    state=_forward_read(forward_state_file())
    chosen={s for group in settings['sources'] for s in FORWARD_SOURCES[group]}
    units={k:v for k,v in log_units(manager).items() if k in chosen or (k.startswith('server:') and 'vpn' in settings['sources'])}
    names={v:k for k,v in units.items()}
    wanted=('error',) if settings['level']=='error' else ('error','warning') if settings['level']=='warning' else ('error','warning','info')
    mode=logging_settings()['masking']
    lines,cursor,audited,mark,waiting=[],state.get('cursor') or '',state.get('audit') or '',state.get('mark') or '',0
    if units and cursor:
        command=['journalctl','-q','--no-pager','-o','json',f'--after-cursor={cursor}',*journal_matches(units.values(),'kernel' in chosen)]
        with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,errors='replace') as proc:
            for count,line in enumerate(proc.stdout):
                try: cursor=json.loads(line).get('__CURSOR') or cursor
                except ValueError: continue
                row=journal_row(line,names)
                if row and row['level'] in wanted: lines.append(syslog_line(row['at'],row['level'],row['source'],log_outgoing(row['text'],mode)))
                if count+1>=FORWARD_LINES: break
            proc.kill()
    if 'audit' in settings['sources']:
        fresh=audit_after(audited,mark)
        waiting=max(0,len(fresh)-FORWARD_LINES)                         # they go with the next run, a minute later
        for raw in fresh[:FORWARD_LINES]:
            try: item=json.loads(raw)
            except ValueError: continue
            if not isinstance(item,dict) or not _audit_stamp(raw): continue
            audited,mark=_audit_stamp(raw),audit_mark(raw)
            words=' '.join(f'{k}={item[k]}' for k in ('event','target','actor') if item.get(k))
            lines.append(syslog_line(datetime.fromisoformat(audited).timestamp(),'info','audit',words))
    now=int(time.time()); today=datetime.now(timezone.utc).date().isoformat()
    try:
        if lines: syslog_send(settings,lines)
    except (OSError,ValueError) as exc:
        state.update(error=forward_error(exc),error_at=now,waiting=len(lines)+waiting)
        _atomic_private_file(forward_state_file(),json.dumps(state)+'\n')
        return {'ok':False,'error':state['error']}
    if state.get('day')!=today: state.update(day=today,today=0)
    if 'audit' not in settings['sources']: audited,mark=datetime.now(timezone.utc).isoformat(),''
    state.update(waiting=waiting,mark=mark,cursor=cursor or journal_end(),audit=audited or datetime.now(timezone.utc).isoformat(),today=state.get('today',0)+len(lines),error='')
    if lines: state['last']=now
    _atomic_private_file(forward_state_file(),json.dumps(state)+'\n')
    return {'ok':True,'sent':len(lines)}


# ------------------------------------------------------------------ AmneziaWG handshake debug
DEBUG_CONTROL=Path('/sys/kernel/debug/dynamic_debug/control')
MODULE_DIR=Path('/sys/module/amneziawg')


def _debug_until():
    return Path(os.environ.get('AWG31_DEBUG_UNTIL','/run/awg31/debug-until'))


def handshake_debug(data=None):
    """Kernel messages about handshakes for 15 minutes, then off by itself."""
    data=data or {}
    state=_debug_until()
    if 'enable' not in data:
        try: until=int(state.read_text().strip())
        except (OSError,ValueError): until=0
        if until and until<time.time(): until=0
        return {'enabled':bool(until),'until':until,'available':DEBUG_CONTROL.exists()}
    enable=bool(data.get('enable'))
    if not DEBUG_CONTROL.exists():
        if DEBUG_CONTROL==Path('/sys/kernel/debug/dynamic_debug/control') and not any(Path('/sys/kernel/debug').glob('*')):
            subprocess.run(['mount','-t','debugfs','none','/sys/kernel/debug'],capture_output=True,timeout=10,check=False)
        if not DEBUG_CONTROL.exists():
            raise ValueError('This kernel has no dynamic debug (CONFIG_DYNAMIC_DEBUG); handshake messages are not available')
    if not MODULE_DIR.exists(): raise ValueError('The AmneziaWG module is not loaded')
    with open(DEBUG_CONTROL,'w') as control:
        control.write('module amneziawg '+('+p' if enable else '-p')+'\n')
    subprocess.run(['systemctl','stop','awg31-debug-off.timer'],capture_output=True,timeout=10,check=False)
    if enable:
        until=int(time.time())+900
        state.parent.mkdir(parents=True,exist_ok=True); state.write_text(f'{until}\n')
        cp=subprocess.run(['systemd-run','--quiet','--collect','--on-active=15min','--unit','awg31-debug-off',
                           '--description','Switch AmneziaWG handshake debug off','/bin/sh','-c',
                           f"echo 'module amneziawg -p' > {DEBUG_CONTROL}; rm -f {state}"],
                          capture_output=True,text=True,timeout=15,check=False)
        if cp.returncode:
            with open(DEBUG_CONTROL,'w') as control: control.write('module amneziawg -p\n')
            state.unlink(missing_ok=True)
            raise RuntimeError('Could not schedule switching it off again: '+(cp.stderr or '').strip()[:200])
        audit({'event':'debug_changed','target':'handshake debug on for 15 min'})
        return {'enabled':True,'until':until,'available':True}
    state.unlink(missing_ok=True)
    audit({'event':'debug_changed','target':'handshake debug off'})
    return {'enabled':False,'until':0,'available':True}


# ------------------------------------------------------------------ audit log: paging and filters
def audit_list(data=None):
    """Newest first, filtered by event, date range and text; read as a stream, whatever the file size."""
    data=data or {}
    event=str(data.get('event',''))
    if event and event not in VALID_AUDIT: raise ValueError('Unknown event')
    text=str(data.get('query',''))[:80].lower()
    since=str(data.get('since',''))[:10]; until=str(data.get('until',''))[:10]
    for value in (since,until):
        if value and not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',value): raise ValueError('Dates: YYYY-MM-DD')
    try: page=max(1,int(data.get('page',1)))
    except (TypeError,ValueError): page=1
    try: size=min(1000,max(10,int(data.get('size',50))))
    except (TypeError,ValueError): size=50
    matched=[]
    import gzip
    base=audit_file()
    # logrotate keeps up to 30 older files (audit.jsonl.N.gz, the newest is .1): oldest first, then the live one.
    rotated=sorted((p for p in base.parent.glob(base.name+'.*') if re.fullmatch(re.escape(base.name)+r'\.[0-9]{1,3}(?:\.gz)?',p.name)),
                   key=lambda p:-int(p.name[len(base.name)+1:].split('.')[0])) if base.parent.is_dir() else []
    for path in rotated+[base]:
        if not path.is_file() or path.is_symlink(): continue
        opener=gzip.open if path.name.endswith('.gz') else open
        with opener(path,'rt',encoding='utf-8',errors='replace') as stream:
            for line in stream:
                try: item=json.loads(line)
                except ValueError: continue
                if not isinstance(item,dict): continue
                stamp=str(item.get('timestamp',''))
                if event and item.get('event')!=event: continue
                if since and stamp[:10]<since: continue
                if until and stamp[:10]>until: continue
                if text and text not in (str(item.get('event',''))+' '+str(item.get('target',''))+' '+str(item.get('actor',''))).lower(): continue
                matched.append({'timestamp':stamp,'event':str(item.get('event','')),'target':str(item.get('target','')),'actor':str(item.get('actor',''))})
    matched.reverse()
    total=len(matched)
    return {'entries':matched[(page-1)*size:page*size],'total':total,'page':page,'size':size,
            'pages':max(1,(total+size-1)//size),'events':sorted(VALID_AUDIT)}


# ------------------------------------------------------------------ support report
_KEY=re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=])')
_TOKEN=re.compile(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}')


def redact(text):
    """Keys, tokens and public addresses out; always the full mask, whatever the panel setting."""
    text=_TOKEN.sub('[token]',_KEY.sub('[key]',str(text)))
    text=re.sub(r'(?im)^(\s*(?:PrivateKey|PresharedKey|PublicKey|HeaderProtectionKey|Endpoint|Password|Secret|Token)\s*=\s*).*$',r'\1[removed]',text)
    text=re.sub(r'(?im)^(\s*endpoint:\s*).*$',r'\1[removed]',text)              # `awg show`
    return mask_text(text,'full')


def support_report(manager):
    """A tar.gz with what is needed to understand a problem, and nothing that opens the server."""
    import sys
    def command(args,timeout=20):
        try:
            cp=subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=False)
            return (cp.stdout or '')+(('\n[stderr]\n'+cp.stderr) if cp.stderr.strip() else '')
        except (OSError,subprocess.TimeoutExpired) as exc:
            return f'[{" ".join(args[:2])}: {exc}]'
    files={}
    version=''
    for candidate in (Path('/opt/awg31-panel/VERSION'),):
        try: version=candidate.read_text().strip()
        except OSError: pass
    files['system.txt']='\n'.join((
        f'AmneziaWG 3.1 Console {version or "?"}', f'Generated {datetime.now(timezone.utc).isoformat()}',
        '--- os-release', command(['cat','/etc/os-release']), '--- uname', command(['uname','-a']),
        '--- module', command(['cat','/sys/module/amneziawg/version']), command(['dkms','status','-m','amneziawg']),
        '--- python', sys.version, '--- services',
        command(['systemctl','--no-pager','--plain','list-units','awg*','--all']),
        '--- forwarding', command(['sysctl','net.ipv4.ip_forward']),
        '--- addresses', command(['ip','-brief','address']), '--- routes', command(['ip','route']),
        '--- firewall', command(['nft','list','ruleset'],30) or command(['iptables-save'])))
    for iface in manager.interfaces():
        try: files[f'diagnostics-{iface}.json']=json.dumps(diagnose(manager,iface),indent=1,ensure_ascii=False)
        except Exception as exc: files[f'diagnostics-{iface}.json']=f'[{exc}]'
        files[f'awg-show-{iface}.txt']=command(['awg','show',iface])
        try: files[f'{iface}.conf']=manager.conf_path(iface).read_text()
        except OSError as exc: files[f'{iface}.conf']=f'[{exc}]'
    for source in LOG_SOURCES:
        try: files[f'journal-{source}.txt']='\n'.join(logs_read({'source':source,'lines':300})['lines'])
        except (OSError,RuntimeError,ValueError) as exc: files[f'journal-{source}.txt']=f'[{exc}]'
    for iface in manager.interfaces():
        try: files[f'journal-awg-quick-{iface}.txt']='\n'.join(logs_read({'source':'server:'+iface,'lines':200},manager)['lines'])
        except (OSError,RuntimeError,ValueError) as exc: files[f'journal-awg-quick-{iface}.txt']=f'[{exc}]'
    files['audit.jsonl']='\n'.join(json.dumps(x,ensure_ascii=False) for x in reversed(audit_list({'size':300})['entries']))
    files['README.txt']=('Support report of AmneziaWG 3.1 Console. Keys, tokens, endpoints and public IP addresses\n'
                         'are replaced ([key], [token], [removed], IP-xxxxxx). Check it before you send it anywhere.\n')
    buffer=io.BytesIO()
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    with tarfile.open(fileobj=buffer,mode='w:gz') as archive:
        for name,content in files.items():
            raw=redact(content).encode('utf-8',errors='replace')
            info=tarfile.TarInfo(f'awg31-support-{stamp}/{name}'); info.size=len(raw); info.mtime=int(time.time()); info.mode=0o600
            archive.addfile(info,io.BytesIO(raw))
    audit({'event':'support_report','target':f'{len(files)} files'})
    return {'name':f'awg31-support-{stamp}.tar.gz','data':base64.b64encode(buffer.getvalue()).decode()}
