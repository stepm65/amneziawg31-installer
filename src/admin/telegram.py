# ---- Telegram bot settings shown and edited in the panel (never the token) ----
def bot_config_file():
    return Path(os.environ.get('AWG31_BOT_CONFIG','/etc/awg31-bot/telegram.json'))


NOTIFY_GROUPS=('server','clients','security','backups')
TELEGRAM_PENDING_TTL=900
# The same switches as in awg31bot.py (a test keeps the two lists equal).
TELEGRAM_EVENTS={
    'server_state':'server','module':'server','kernel':'server','panel':'server',
    'client_auto':'clients','client_expiring':'clients','client_quota':'clients',
    'login':'security','login_failed':'security','password':'security','owner_export':'security',
    'totp_recovery':'security','invite':'clients','owner_limit':'clients','shared':'clients','update':'server','rotation':'server','blocking':'server','dns':'server','cert':'server','node':'server',
    'backup_created':'backups','backup_failed':'backups','upload_failed':'backups','verify_failed':'backups',
    'cpu':'system','memory':'system','disk':'system',
    'allow_missing':'ports','udp_diff':'ports','fw_undo':'ports',
    'mon_down':'monitor','mon_back':'monitor','mon_poor':'monitor','mon_ip':'monitor',
}
TELEGRAM_THRESHOLDS={'cpu':90,'memory':90,'disk':90}
TELEGRAM_API='https://api.telegram.org'
TELEGRAM_PROBE=Path('/usr/local/libexec/awg31/telegram-probe.py')     # a root-owned copy of awg31bot.py
_CRON_ALIASES={'@hourly':'0 * * * *','@daily':'0 9 * * *','@weekly':'0 9 * * 1','@monthly':'0 9 1 * *',
               'daily':'0 9 * * *','weekly':'0 9 * * 1'}


def telegram_schedule(value):
    """'off' or a five-field crontab line (aliases accepted); returns the stored form."""
    text=re.sub(r'\s+',' ',str(value or 'off').strip())
    if text in ('','off'): return 'off'
    text=_CRON_ALIASES.get(text,text)
    parts=text.split(' ')
    if len(parts)!=5: raise ValueError('Report schedule: five crontab fields, e.g. 0 9 * * *')
    for part,(low,high) in zip(parts,((0,59),(0,23),(1,31),(1,12),(0,7))):
        for item in part.split(','):
            match=re.fullmatch(r'(\*|[0-9]{1,2}(?:-[0-9]{1,2})?)(?:/([0-9]{1,2}))?',item)
            if not match: raise ValueError(f'Report schedule: cannot read "{item}"')
            base,step=match.group(1),int(match.group(2) or 1)
            if base=='*': first,last=low,high
            elif '-' in base: first,last=(int(x) for x in base.split('-'))
            else: first=int(base); last=high if match.group(2) else first
            if step<1 or not low<=first<=last<=high:
                raise ValueError(f'Report schedule: "{item}" is out of range {low}-{high}')
    return text


def telegram_api_base(value):
    """Telegram or a self-hosted Bot API server. Plain http only for one on this host."""
    text=str(value or '').strip().rstrip('/')
    if not text or text==TELEGRAM_API: return TELEGRAM_API
    if len(text)>200 or not (re.fullmatch(r'https://[A-Za-z0-9.-]{1,120}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*',text)
                             or re.fullmatch(r'http://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*',text)):
        raise ValueError('API server: https://host[:port][/path], or http:// only for 127.0.0.1')
    return text


def _telegram_pending_file():
    return bot_config_file().parent/'telegram-pending.json'


def _telegram_pending_cleanup():
    """Best-effort expiry; failed cleanup cannot make the token readable."""
    path=_telegram_pending_file()
    try:
        if path.is_symlink(): path.unlink(missing_ok=True)
        elif path.is_file():
            pending=json.loads(path.read_text())
            if time.time()-float(pending['created'])>=TELEGRAM_PENDING_TTL:
                path.unlink(missing_ok=True)
    except (OSError,ValueError,KeyError,TypeError): pass


def _telegram_pending_read(setup_id):
    """Consume a single, short-lived pending setup; no secret is returned."""
    path=_telegram_pending_file()
    if path.is_symlink() or not path.is_file(): raise ValueError('Telegram setup expired; enter the token again')
    try:
        pending=json.loads(path.read_text())
        if (not hmac.compare_digest(str(pending.get('id','')),setup_id)
                or time.time()-float(pending['created'])>=TELEGRAM_PENDING_TTL):
            raise ValueError('Telegram setup expired; enter the token again')
        token=str(pending.get('token',''))
        if not re.fullmatch(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}',token):
            raise ValueError('Telegram setup expired; enter the token again')
        if not isinstance(pending.get('candidates'),dict):
            raise ValueError('Telegram setup expired; enter the token again')
        return pending
    except (OSError,ValueError,KeyError,TypeError,json.JSONDecodeError) as exc:
        raise ValueError('Telegram setup expired; enter the token again') from exc
    finally: path.unlink(missing_ok=True)


def _telegram_pending_write(pending):
    path=_telegram_pending_file()
    if path.is_symlink(): path.unlink(missing_ok=True)
    _atomic_private_file(path,json.dumps(pending)+'\n')
    os.chown(path,0,0)


def _id_list(value, limit):
    if isinstance(value,str): value=[x for x in re.split(r'[\s,;]+',value) if x]
    if not isinstance(value,list) or len(value)>limit: raise ValueError('Too many Telegram IDs')
    result=[]
    for item in value:
        if not re.fullmatch(r'[1-9][0-9]{2,14}',str(item)): raise ValueError('Telegram ID: digits only (a numeric user ID, not a @name)')
        if int(item) not in result: result.append(int(item))
    return result


def telegram_requests(raw):
    """Strangers may ask the bot for access (0.28); a granted request makes a client from this template."""
    if not isinstance(raw,dict): raise ValueError('Invalid access request settings')
    def number(key,high):
        try: value=int(raw.get(key) or 0)
        except (TypeError,ValueError): raise ValueError(f'Access requests: {key} must be a whole number') from None
        if not 0<=value<=high: raise ValueError(f'Access requests: {key} from 0 to {high}')
        return value
    server=str(raw.get('server') or '')
    if server and not re.fullmatch(r'awg(?:0|[1-9][0-9]?)',server): raise ValueError('Access requests: unknown server')
    return {'enabled':bool(raw.get('enabled')),'server':server,'days':number('days',3650),'quota_gb':number('quota_gb',100000),
            'speed':number('speed',10000),'export':raw.get('export',True) is not False}


def _requests_or_default(raw):
    try: return telegram_requests(raw if isinstance(raw,dict) else {})
    except ValueError: return telegram_requests({})


def broadcast_file():
    return Path(os.environ.get('AWG31_BOT_BROADCAST','/var/lib/awg31-bot/broadcast.json'))


def telegram_broadcast(data):
    """A message for every client owner; the bot sends it within a minute."""
    if not bot_config_file().is_file(): raise ValueError('The bot is not connected: connect it first')
    text=str(data.get('text') or '').replace('\r\n','\n').strip()
    if not text or len(text)>1000: raise ValueError('The message: 1 to 1000 characters')
    if any(ord(c)<32 and c not in '\n\t' for c in text): raise ValueError('The message has control characters')
    path=broadcast_file()
    if path.exists(): raise ValueError('The previous message has not been sent yet: wait a minute')
    path.parent.mkdir(parents=True,exist_ok=True)
    _atomic_private_file(path,json.dumps({'text':text,'button':bool(data.get('button'))})+'\n',mode=0o600)
    try:
        bot=pwd.getpwnam('awgbot')
        os.chown(path,bot.pw_uid,bot.pw_gid)
    except (KeyError,OSError): pass
    audit({'event':'owners_broadcast','target':f'queued, {len(text)} characters'})
    return {'ok':True,'queued':True}


def telegram_status():
    _telegram_pending_cleanup()
    file=bot_config_file()
    if not file.is_file(): return {'configured':False}
    config=json.loads(file.read_text())
    try:
        active=subprocess.run(['systemctl','is-active','awg31-bot.service'],capture_output=True,text=True,timeout=10).stdout.strip()
    except (OSError,subprocess.TimeoutExpired): active='unknown'
    try:
        enabled=subprocess.run(['systemctl','is-enabled','awg31-bot.service'],capture_output=True,text=True,timeout=10).stdout.strip()
    except (OSError,subprocess.TimeoutExpired): enabled='unknown'
    notify=config.get('notify') or {}
    groups={g:bool(notify.get(g,True)) for g in NOTIFY_GROUPS}
    chosen=config.get('events') if isinstance(config.get('events'),dict) else {}
    limits=config.get('thresholds') if isinstance(config.get('thresholds'),dict) else {}
    thresholds={}
    for key,default in TELEGRAM_THRESHOLDS.items():
        try: thresholds[key]=min(100,max(10,int(limits.get(key,default))))
        except (TypeError,ValueError): thresholds[key]=default
    try: digest=telegram_schedule(config.get('digest','off'))
    except ValueError: digest='off'
    return {'configured':True,'active':active,'enabled':enabled in ('enabled','enabled-runtime') or active=='active',
            'username':str(config.get('username','')),
            'admins':[int(x) for x in config.get('admins',[])],
            'viewers':[int(x) for x in config.get('viewers',[])],'lang':config.get('lang','ru'),
            'requests':_requests_or_default(config.get('requests')),
            'notify':groups,
            'events':{key:bool(chosen.get(key,groups.get(group,group!='ports' and key!='mon_ip'))) for key,group in TELEGRAM_EVENTS.items()},
            'thresholds':thresholds,'digest':digest,'log_alerts':config.get('log_alerts') or {},'quality':_quality_or_default(config.get('quality')),
            'monitor_options':config.get('monitor_options',{}),
            'backup_file':bool(config.get('backup_file',groups['backups'])),
            'encrypted_backups':backups_encrypted(),
            'api_base':str(config.get('api_base') or TELEGRAM_API)}


def _systemctl(*args):
    cp=subprocess.run(['systemctl',*args],capture_output=True,text=True,timeout=45,check=False)
    if cp.returncode:
        detail=(cp.stderr or cp.stdout).strip()
        # systemctl may include machine-readable command details, but never a token.
        raise ValueError('Telegram service command failed: '+detail[-200:])
    return cp.stdout


def _telegram_provision():
    """Create only the runtime account and directory; installers own units/sudoers."""
    unit=Path('/usr/local/libexec/awg31/scripts/awg31-bot.service')
    if not unit.is_file(): unit=Path('/etc/systemd/system/awg31-bot.service')
    if not unit.is_file(): raise ValueError('Telegram bot service template is not installed')
    cp=subprocess.run(['id','awgbot'],capture_output=True,timeout=10,check=False)
    if cp.returncode:
        cp=subprocess.run(['useradd','--system','--no-create-home','--home','/nonexistent','--shell',
                           '/usr/sbin/nologin','awgbot'],capture_output=True,text=True,timeout=30,check=False)
        if cp.returncode: raise ValueError('Could not create the Telegram service account')
    directory=bot_config_file().parent
    directory.mkdir(parents=True,mode=0o750,exist_ok=True)
    group=pwd.getpwnam('awgbot').pw_gid
    os.chown(directory,0,group);os.chmod(directory,0o750)
    if Path('/opt/awg31-panel/.venv').is_dir():
        # The bot imports the same pinned packages; its configuration stays root:awgbot.
        subprocess.run(['chmod','-R','o+rX','/opt/awg31-panel/.venv'],check=True,timeout=60)
    if shutil.which('getent') and subprocess.run(['getent','group','awg31ctl'],capture_output=True,check=False).returncode==0:
        subprocess.run(['usermod','-a','-G','awg31ctl','awgbot'],check=True,timeout=30)
    target=Path('/etc/systemd/system/awg31-bot.service')
    _atomic_private_file(target,unit.read_text(),mode=0o644)
    os.chown(target,0,0)
    _telegram_install_bot_sudoers()
    _systemctl('daemon-reload')
    _systemctl('enable','awg31-bot.service')
    return group


def _telegram_install_bot_sudoers():
    """Keep the helper's dynamically parsed allowlist in sync with bot access."""
    import shutil
    manager='/usr/local/sbin/awg31mgr'
    commands=('servers','server-start','server-stop','server-restart','list','add','download','enable',
              'disable','delete','client-policy','diagnostics','backup-create','backup-list',
              'backup-export-encrypted','audit','audit-list')
    target=Path('/etc/sudoers.d/awg31-bot')
    if not target.parent.is_dir() or not shutil.which('visudo'):
        raise ValueError('sudo with visudo is required to connect the Telegram bot')
    temporary=target.with_name('.awg31-bot-'+secrets.token_hex(8))
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o440)
    try:
        with os.fdopen(fd,'w') as fp:
            fp.write('awgbot ALL=(root) NOPASSWD: '+', '.join(f'{manager} {op}' for op in commands)+'\n')
            fp.flush();os.fsync(fp.fileno())
        cp=subprocess.run(['visudo','-cf',str(temporary)],capture_output=True,text=True,timeout=30,check=False)
        if cp.returncode: raise ValueError('Could not validate Telegram sudo permissions')
        os.chown(temporary,0,0);os.replace(temporary,target)
    finally:
        temporary.unlink(missing_ok=True)


def _restore_bot(pending, config, previous=None, ownership=None):
    """Best-effort rollback after discovery or service startup failed."""
    if config is not None:
        try:
            if previous is None:
                config.unlink(missing_ok=True)
            else:
                _atomic_private_file(config,previous,mode=0o640)
                if ownership is not None: os.chown(config,*ownership)
        except OSError:
            # Return the original startup error; remain conservative and do not
            # start a service whose secret could not be restored.
            return
    if pending:
        subprocess.run(['systemctl','start','awg31-bot.service'],capture_output=True,
                       timeout=30,check=False)


def _telegram_service(data):
    lang=str(data.get('lang','ru'))
    if lang not in ('ru','en'): raise ValueError('Language: ru or en')
    notify=data.get('notify',{})
    if not isinstance(notify,dict): raise ValueError('Invalid notification settings')
    return lang,{group:bool(notify.get(group,False)) for group in NOTIFY_GROUPS}


def telegram_connect(data):
    """Discovery stores a root-only pending setup; confirmation sends only its ID."""
    if data.get('cancel') is True:
        _telegram_pending_file().unlink(missing_ok=True)
        return {'ok':True,'cancelled':True}
    confirming=data.get('confirm') is True
    pending=None
    if not confirming:
        require_panel_password(data)
        try: _telegram_pending_file().unlink(missing_ok=True)
        except OSError as exc: raise ValueError('Could not reset the pending Telegram setup') from exc
    if confirming:
        setup_id=str(data.get('setup_id',''))
        if not re.fullmatch(r'[a-f0-9]{64}',setup_id): raise ValueError('Invalid Telegram setup ID')
        pending=_telegram_pending_read(setup_id)
        token=pending['token']
        username=str(pending['username'])
        lang=str(pending['lang'])
        notify=pending['notify']
        valid=pending['candidates']
    else:
        token=str(data.get('token','')).strip()
        if not re.fullmatch(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}',token):
            raise ValueError('Invalid Telegram token format')
        lang,notify=_telegram_service(data)
    # Administrator IDs typed in the form (as in 3x-ui): the bot is connected at once.
    # Without them the bot looks for the private /start message and asks to confirm the sender.
    direct=[] if confirming else _id_list(str(data.get('admins','') or ''),20)
    if not direct and data.get('admins') not in (None,'') and not confirming:
        raise ValueError('Telegram ID: digits only (a numeric user ID, not a @name)')
    config=bot_config_file()
    existing=bool(config.is_file())
    if config.is_symlink(): raise ValueError('Invalid Telegram configuration file')
    # Keep the exact previous secret only in root memory until the new service
    # is known to be active; restore it if the replacement cannot start.
    previous=config.read_text() if existing else None
    ownership=None
    if existing:
        stat=config.stat(); ownership=(stat.st_uid,stat.st_gid)
    import sys
    python=Path(sys.executable)
    bot=TELEGRAM_PROBE
    if not bot.is_file():
        raise ValueError('Telegram setup helper is not installed; run scripts/upgrade-core.sh')
    if not confirming:
        cp=subprocess.run([str(python),str(bot),'check-token'],input=token+'\n',text=True,capture_output=True,timeout=40,check=False)
        if cp.returncode:
            raise ValueError('Telegram did not accept the token or api.telegram.org is unreachable')
        username=cp.stdout.strip()
        if not re.fullmatch(r'[A-Za-z0-9_]{1,32}',username): raise ValueError('Invalid response from Telegram')
    if existing and not confirming:
        _systemctl('stop','awg31-bot.service')
    try:
        if not confirming and not direct:
            cp=subprocess.run([str(python),str(bot),'list-candidates'],input=token+'\n',text=True,capture_output=True,timeout=40,check=False)
            if cp.returncode:
                raise ValueError('Could not check the private /start message; try again')
            candidates=json.loads(cp.stdout)
            if not isinstance(candidates,list): raise ValueError('Invalid Telegram administrator response')
            valid={}
            for item in candidates:
                if not isinstance(item,dict) or not re.fullmatch(r'[1-9][0-9]{2,14}',str(item.get('id',''))): continue
                valid[str(item['id'])]=str(item.get('label',''))[:100]
            if existing: _systemctl('start','awg31-bot.service')
            setup_id=secrets.token_hex(32)
            _telegram_pending_write({'id':setup_id,'token':token,'username':username,'lang':lang,
                                    'notify':notify,'candidates':valid,'created':time.time()})
            return {'ok':True,'pending':True,'setup_id':setup_id,'expires':TELEGRAM_PENDING_TTL,
                    'username':username,'candidates':[{'id':int(key),'label':value} for key,value in valid.items()]}
        if direct:
            admins=direct
        else:
            admin=str(data.get('admin_id',''))
            if admin not in valid:
                raise ValueError('Select the administrator who sent /start in a private chat')
            admins=[int(admin)]
        group=_telegram_provision()
        viewers=[]
        digest='off'
        if existing:
            old=json.loads(previous)
            viewers=[x for x in _id_list(old.get('viewers',[]),20) if x not in admins]
            try: digest=telegram_schedule(old.get('digest','off'))
            except ValueError: digest='off'
        settings={'token':token,'admins':admins,'viewers':viewers,'lang':lang,'notify':notify,'digest':digest,
                  'username':username}
        if existing:                    # a new token keeps the notification choices made in the panel
            for key in ('events','thresholds','backup_file','api_base','monitor_options'):
                if key in old: settings[key]=old[key]
        _atomic_private_file(config,json.dumps(settings,indent=1)+'\n',mode=0o640)
        os.chown(config,0,group)
        _systemctl('restart','awg31-bot.service')
        active=_systemctl('is-active','awg31-bot.service').strip()
        if active!='active': raise ValueError('Telegram bot did not start; check journalctl -u awg31-bot.service')
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,json.JSONDecodeError):
        # A failure after confirmation must erase the pending token.
        if confirming: _telegram_pending_file().unlink(missing_ok=True)
        _restore_bot(existing,config,previous,ownership)
        raise
    audit({'event':'telegram_changed','target':f'connected @{username}, '+('administrators entered' if direct else 'administrator confirmed')})
    return {'ok':True,'username':username}



def telegram_disconnect(data=None):
    require_panel_password(data or {})
    _systemctl('disable','--now','awg31-bot.service')
    config=bot_config_file()
    if config.is_symlink(): raise ValueError('Invalid Telegram configuration file')
    config.unlink(missing_ok=True)
    _telegram_pending_file().unlink(missing_ok=True)
    sudoers=Path('/etc/sudoers.d/awg31-bot')
    if sudoers.is_symlink(): raise ValueError('Invalid Telegram sudoers file')
    sudoers.unlink(missing_ok=True)
    state=Path('/var/lib/awg31-bot')
    if state.is_dir() and not state.is_symlink(): shutil.rmtree(state)
    audit({'event':'telegram_changed','target':'disconnected; token removed'})
    return {'ok':True}


def validate_link_preferences(opts):
    if not isinstance(opts,dict):
        raise ValueError('Invalid notification settings')
    base = {k:v for k,v in opts.items() if k not in ('grouping','mute','insight')}
    if (set(base)!={'addr','lan','hs','others','recovery','link','url'}
            or any(type(v) is not bool for k,v in base.items() if k!='url')
            or not isinstance(base['url'],str) or len(base['url'])>200
            or (base['url'] and not re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?',base['url']))
            or (base['link'] and not base['url'])):
        raise ValueError('Invalid notification settings')
    if 'grouping' in opts:
        g = opts['grouping']
        flags = {'enabled','down','poor','full','partial'}
        if (not isinstance(g,dict) or set(g)!=flags|{'count','window'} or any(type(g[k]) is not bool for k in flags)
                or type(g['count']) is not int or not 2<=g['count']<=100 or type(g['window']) is not int
                or g['window'] not in (30,60,120,300) or g['enabled'] and not (g['down'] or g['poor'])):
            raise ValueError('Invalid notification grouping')
    if 'insight' in opts:
        extra = opts['insight']
        if not isinstance(extra,dict) or not {'mass','worse'}<=set(extra)<={'mass','worse','branch'} or any(type(v) is not bool for v in extra.values()):
            raise ValueError('Invalid notification settings')
    mute = opts.get('mute',{})
    if mute!={}:
        if (not isinstance(mute,dict) or set(mute)!={'scope','until','iface','name'}
                or mute['scope'] not in ('all','server','group','client')
                or type(mute['until']) is not int or not time.time()<mute['until']<253402300800
                or not isinstance(mute['iface'],str) or not isinstance(mute['name'],str)
                or mute['scope']!='all' and not re.fullmatch(r'awg[0-9]{1,2}',mute['iface'])
                or mute['scope'] in ('client','group') and (not mute['name'].isprintable() or not 1<=len(mute['name'])<=64)):
            raise ValueError('Invalid reminder pause')


def _bot_config_write(file,config):
    original=file.stat()
    fd,path=tempfile.mkstemp(prefix='.telegram-',dir=file.parent)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump(config,fp,indent=1);fp.flush();os.fsync(fp.fileno())
            os.fchmod(fp.fileno(),0o640)
        os.chown(path,original.st_uid,original.st_gid)
        os.replace(path,file)
    finally:
        Path(path).unlink(missing_ok=True)


# ---- 1.19: the report on link quality, for the bot's administrators
QUALITY_PARTS=('totals','attention','better','csv')


def quality_settings(raw):
    if not isinstance(raw,dict): raise ValueError('Invalid notification settings')
    group=raw.get('group','')
    if raw.get('days',7) not in (7,30) or not isinstance(group,str) or len(group)>64 or (group and not group.isprintable()):
        raise ValueError('Invalid notification settings')
    result={'enabled':raw.get('enabled') is True,'schedule':telegram_schedule(raw.get('schedule') or '0 9 * * 1'),
            'days':raw.get('days',7),'group':group,**{k:raw.get(k,k!='csv') is True for k in QUALITY_PARTS}}
    if result['schedule']=='off': raise ValueError('Report schedule: five crontab fields, e.g. 0 9 * * *')
    if not any(result[k] for k in QUALITY_PARTS): raise ValueError('Choose at least one part of the report')
    return result


def _quality_or_default(raw):
    try: return quality_settings(raw if isinstance(raw,dict) else {})
    except ValueError: return quality_settings({})


def telegram_quality(data):
    """Save the settings of the report, or ask the bot to send it now (within a minute)."""
    file=bot_config_file()
    if not file.is_file(): raise ValueError('The bot is not connected: connect it first')
    settings=quality_settings(data.get('settings'))
    if data.get('send'):
        audit({'event':'quality_report','target':'queued'})
        return bot_queue('quality-now.json',settings)
    config=json.loads(file.read_text())
    config['quality']=settings
    _bot_config_write(file,config)
    subprocess.run(['systemctl','try-restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    audit({'event':'telegram_changed','target':'quality report '+(settings['schedule'] if settings['enabled'] else 'off')})
    return {'ok':True}


def telegram_set(data):
    file=bot_config_file()
    if not file.is_file(): raise ValueError('The bot is not connected: connect it first')
    config=json.loads(file.read_text())
    admins=_id_list(data.get('admins',config.get('admins',[])),10)
    if not admins: raise ValueError('At least one administrator is required')
    viewers=[x for x in _id_list(data.get('viewers',config.get('viewers',[])),20) if x not in admins]
    # Who may control the bot is a lasting way into the server: changing it needs the panel password.
    if sorted(admins)!=sorted(int(x) for x in config.get('admins',[])) or \
       sorted(viewers)!=sorted(int(x) for x in config.get('viewers',[])):
        require_panel_password(data)
    lang=str(data.get('lang',config.get('lang','ru')))
    if lang not in ('ru','en'): raise ValueError('Language: ru or en')
    digest=telegram_schedule(data.get('digest',config.get('digest','off')))
    old_groups={g:bool((config.get('notify') or {}).get(g,True)) for g in NOTIFY_GROUPS}
    events=config.get('events') if isinstance(config.get('events'),dict) else {}
    events={key:bool(events.get(key,old_groups.get(group,group!='ports' and key!='mon_ip'))) for key,group in TELEGRAM_EVENTS.items()}
    if 'events' in data:
        if not isinstance(data['events'],dict): raise ValueError('Invalid notification settings')
        events={key:bool(data['events'].get(key,False)) for key in TELEGRAM_EVENTS}
    elif 'notify' in data:                     # the older form: one switch per group
        if not isinstance(data['notify'],dict): raise ValueError('Invalid notification settings')
        events={key:bool(data['notify'].get(group,False)) if group in NOTIFY_GROUPS else events[key]
                for key,group in TELEGRAM_EVENTS.items()}
    thresholds=dict(TELEGRAM_THRESHOLDS)
    if isinstance(config.get('thresholds'),dict): thresholds.update(config['thresholds'])
    if 'thresholds' in data:
        if not isinstance(data['thresholds'],dict): raise ValueError('Invalid thresholds')
        thresholds.update(data['thresholds'])
    for key in TELEGRAM_THRESHOLDS:
        try: thresholds[key]=int(thresholds[key])
        except (TypeError,ValueError): raise ValueError('Thresholds: whole percent from 10 to 100') from None
        if not 10<=thresholds[key]<=100: raise ValueError('Thresholds: whole percent from 10 to 100')
    thresholds={key:thresholds[key] for key in TELEGRAM_THRESHOLDS}
    stored_api=str(config.get('api_base') or TELEGRAM_API)
    api_base=stored_api
    if 'api_base' in data:                     # an unchanged address is kept as it is, even an older free-form one
        wanted=str(data.get('api_base') or '').strip().rstrip('/') or TELEGRAM_API
        if wanted!=stored_api.rstrip('/'): api_base=telegram_api_base(wanted)
    token=str(data.get('token') or '').strip()
    # Where the token is sent and the token itself are as lasting as who the administrators are.
    if api_base!=stored_api or token:
        require_panel_password(data)
    if token:
        if not re.fullmatch(r'[0-9]{5,14}:[A-Za-z0-9_-]{30,60}',token): raise ValueError('Invalid Telegram token format')
        import sys
        probe=TELEGRAM_PROBE
        if not probe.is_file(): raise ValueError('Telegram setup helper is not installed; run scripts/upgrade-core.sh')
        cp=subprocess.run([sys.executable,str(probe),'check-token'],input=token+'\n',text=True,capture_output=True,
                          timeout=40,check=False,env={**os.environ,'AWG31_TELEGRAM_API':api_base})
        username=cp.stdout.strip()
        if cp.returncode or not re.fullmatch(r'[A-Za-z0-9_]{1,32}',username):
            raise ValueError('Telegram did not accept the new token, or the API server is unreachable')
        config.update(token=token,username=username)
    enabled=data.get('enabled',True) is not False
    if 'monitor_options' in data:
        opts = data['monitor_options']
        validate_link_preferences(opts)
        config['monitor_options'] = opts
    if 'requests' in data:
        config['requests']=telegram_requests(data['requests'])
    config.update({'admins':admins,'viewers':viewers,'lang':lang,'digest':digest,'events':events,
                   'thresholds':thresholds,'backup_file':bool(data.get('backup_file',config.get('backup_file',old_groups['backups']))),
                   # Group switches stay for older tools: on while any event of the group is on.
                   'notify':{g:any(on for key,on in events.items() if TELEGRAM_EVENTS[key]==g) for g in NOTIFY_GROUPS}})
    if api_base==TELEGRAM_API: config.pop('api_base',None)
    else: config['api_base']=api_base
    _bot_config_write(file,config)
    if enabled:
        subprocess.run(['systemctl','enable','awg31-bot.service'],capture_output=True,timeout=30,check=False)
        subprocess.run(['systemctl','restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    else:
        subprocess.run(['systemctl','disable','--now','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    detail=f'{len(admins)} admin(s), {len(viewers)} viewer(s)'+('' if enabled else ', bot switched off')
    if token: detail+=f', new token @{config.get("username","")}'
    audit({'event':'telegram_changed','target':detail})
    return {'ok':True}


def telegram_test(data=None):
    """Send the test message to every administrator with the saved settings."""
    if not bot_config_file().is_file(): raise ValueError('The bot is not connected: connect it first')
    import sys
    probe=TELEGRAM_PROBE
    if not probe.is_file(): raise ValueError('Telegram setup helper is not installed; run scripts/upgrade-core.sh')
    cp=subprocess.run([sys.executable,str(probe),'send-test'],capture_output=True,text=True,timeout=60,check=False,
                      env={**os.environ,'AWG31_BOT_CONFIG':str(bot_config_file())})
    if cp.returncode:
        raise ValueError('Telegram did not deliver the message: check the token, the API server and that every '
                         'administrator has sent /start to the bot')
    return {'ok':True}
