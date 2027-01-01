# ------------------------------------------------------------------ Prometheus metrics (0.27)
def metrics_file():
    return Path(os.environ.get('AWG31_METRICS','/etc/awg31-panel/metrics.json'))


def metrics_settings():
    try: data=json.loads(metrics_file().read_text())
    except (OSError,ValueError): data={}
    if not isinstance(data,dict): data={}
    return {'enabled':bool(data.get('enabled')),'per_client':data.get('per_client',True) is not False,
            'token_hash':str(data.get('token_hash','')),'created':str(data.get('created',''))}


def metrics_set(data):
    """Turn /metrics on or off. The bearer token is shown once; only its hash is stored, readable by the panel."""
    require_panel_password(data)
    current=metrics_settings()
    settings={'enabled':bool(data.get('enabled')),'per_client':bool(data.get('per_client',True)),
              'token_hash':current['token_hash'],'created':current['created']}
    token=''
    if settings['enabled'] and (data.get('regenerate') or not settings['token_hash']):
        token=secrets.token_urlsafe(32)
        settings['token_hash']=hashlib.sha256(token.encode()).hexdigest()
        settings['created']=datetime.now(timezone.utc).isoformat(timespec='seconds')
    path=metrics_file()
    _atomic_private_file(path,json.dumps(settings)+'\n',mode=0o640)
    try:
        owner=auth_file().stat()
        os.chown(path,0,owner.st_gid)            # the same group as auth.json: the panel reads it
    except OSError: pass
    audit({'event':'metrics_changed','target':('on' if settings['enabled'] else 'off')+(', per client' if settings['per_client'] else '')
           +(', new token' if token else '')})
    return {'ok':True,'enabled':settings['enabled'],'per_client':settings['per_client'],'token':token}


def metrics_collect(manager):
    """Numbers for /metrics in one call: servers, clients, backups."""
    settings=metrics_settings()
    servers=[]
    for iface in manager.interfaces():
        try: snap=manager.child(iface,'metrics',{})
        except (RuntimeError,ValueError,OSError):
            snap={'interface':iface,'running':False,'error':True,'clients':[]}
        if not settings['per_client']:
            snap={**snap,'per_client':False}
        servers.append(snap)
    backups=list_backups().get('backups') or []
    last=0
    if backups:
        try: last=int(datetime.strptime(backups[0]['created_at'],'%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp())
        except ValueError: last=0
    state=verify_state()
    return {'servers':servers,'per_client':settings['per_client'],
            'backups':{'count':len(backups),'last':last,'verified_at':int(state.get('checked_at') or 0),
                       'verify_ok':bool(state.get('ok')) if state else None}}
