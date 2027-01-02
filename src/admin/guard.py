# ---- 1.27: the certificate of the panel, and the state of what protects this server, in one answer ----
CERT_TIMERS=('certbot.timer','certbot-renew.timer','snap.certbot.renew.timer')


def nginx_site(): return Path(os.environ.get('AWG31_NGINX_SITE','/etc/nginx/conf.d/awg31-panel.conf'))
def cert_state_file(): return Path(os.environ.get('AWG31_CERT_STATE','/var/lib/awg31-panel/cert.json'))


def cert_read(path):
    """(from, until, self-signed) of a PEM file."""
    cp=subprocess.run(['openssl','x509','-in',str(path),'-noout','-startdate','-enddate','-subject','-issuer'],
                      capture_output=True,text=True,timeout=10,check=False,env={**os.environ,'LC_ALL':'C'})
    if cp.returncode: raise ValueError('The certificate cannot be read')
    said=dict(line.split('=',1) for line in cp.stdout.splitlines() if '=' in line)
    when=lambda key: datetime.strptime(' '.join(said[key].split()),'%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc).timestamp()
    return when('notBefore'),when('notAfter'),said.get('subject','').strip()==said.get('issuer','').strip()


def cert_status(now=None):
    """The certificate Nginx shows for the panel. stage: 0 in order, 1 due, 2 a week left, 3 two days left, 4 expired.

    certbot renews when a third of the life is left. One with less than a quarter was missed, whatever its length."""
    now=now or time.time()
    try: text=nginx_site().read_text()
    except OSError: return {'kind':'none'}
    path=re.search(r'^\s*ssl_certificate\s+(/[^;\s]+)\s*;',text,re.M); host=re.search(r'^\s*server_name\s+([A-Za-z0-9.-]+)\s*;',text,re.M)
    if not path: return {'kind':'none'}
    result={'kind':'certbot' if path[1].startswith('/etc/letsencrypt/live/') else 'own','host':host[1] if host else ''}
    try: since,until,own=cert_read(path[1])
    except (OSError,KeyError,ValueError,subprocess.SubprocessError): return {**result,'stage':1,'unreadable':True}
    if own: result['kind']='self'
    left=until-now
    due=(until-since)*.25 if result['kind']=='certbot' else min(14*86400,(until-since)*.25)
    stage=0 if left>due else 4 if left<=0 else 3 if left<=2*86400 else 2 if left<=7*86400 else 1
    result.update(until=int(until),days=max(0,int(left//86400)),stage=stage)
    if result['kind']=='certbot':
        result['timer']=any(subprocess.run(['systemctl','is-enabled','--quiet',x],capture_output=True,timeout=10,check=False).returncode==0 for x in CERT_TIMERS)
    return result


def cert_watch(now=None):
    """From the sampler, once an hour: one message when a renewal was missed, one more at each worse stage, one when it is done."""
    now=now or time.time(); file=cert_state_file()
    try: known=json.loads(file.read_text())
    except (OSError,ValueError): known={}
    if not isinstance(known,dict): known={}
    if 0<=now-float(known.get('at') or 0)<3600: return None
    cert=cert_status(now)
    # 2.0: whoever renewed the file (certbot, acme.sh, a person), Nginx shows the new certificate within the hour.
    mark=[cert.get('host',''),cert.get('until',0)]
    if cert.get('until') and isinstance(known.get('mark'),list) and known['mark']!=mark:
        if subprocess.run(['nginx','-t'],capture_output=True,timeout=30,check=False).returncode==0:
            subprocess.run(['nginx','-s','reload'],capture_output=True,timeout=30,check=False)
    stage,told=int(cert.get('stage') or 0),int(known.get('told') or 0)
    if stage>told and not cert.get('unreadable'):
        audit({'event':'cert_expiring','target':f'{cert["host"] or "HTTPS"}: {cert["days"]} days left' if stage<4 else f'{cert["host"] or "HTTPS"}: expired'})
        told=stage
    elif told and not stage and cert['kind']!='none':
        audit({'event':'cert_renewed','target':f'{cert["host"] or "HTTPS"}: {cert["days"]} days left'}); told=0
    elif cert['kind']=='none': told=0
    _atomic_private_file(file,json.dumps({'at':now,'told':told,'mark':mark})+'\n')
    return cert


def guard_status(manager,dns):
    """What the overview shows under the state of the servers."""
    names=set(manager.interfaces())
    settings=dns.load()['servers']
    on=sorted(k for k,s in settings.items() if s['on'] and k in names)
    filter_={'on':on,'strict':sorted(k for k in on if settings[k]['strict'])}
    if on: filter_['state']=dns.state()
    policy=backup_policy(); copies=list_backups()['backups']
    made=int(datetime.strptime(copies[0]['created_at'],'%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc).timestamp()) if copies else 0
    loaded,pinned=module_loaded(),module_pinned()
    return {'cert':cert_status(),'dns':filter_,'backup':{'at':made,'frequency':policy['frequency'],'encrypted':bool(copies and copies[0]['encrypted'])},
            'module_due':bool(loaded and pinned and loaded!=pinned),'update_bad':sum(x.get('level')=='bad' for x in update_health().get('items',[]))}


def module_status(data=None):
    """The loaded and the pinned AmneziaWG module, and the last module update (Maintenance -> Update)."""
    loaded,pinned=module_loaded(),module_pinned()
    try: state=json.loads(MODULE_STATE.read_text())
    except (OSError,ValueError): state={}
    if not isinstance(state,dict): state={}
    running=_module_running()
    log=''
    if running or state.get('state') in ('running','failed','done'):
        cp=subprocess.run(['journalctl','-t','awg31-module-update','-o','cat','-n','40','--no-pager'],
                          capture_output=True,text=True,timeout=15,check=False)
        log=(cp.stdout or '')[-6000:]
    return {'available':MODULE_SCRIPT.exists(),'loaded':loaded,'pinned':pinned,
            'due':bool(loaded and pinned and loaded!=pinned),'running':running,
            'state':{k:state.get(k) for k in ('state','message','from','to','at') if k in state},'log':log}


def module_update_start(data):
    """sudo awg31 module-update --yes, in a transient unit: the panel keeps working, the VPN pauses a few seconds."""
    require_admin(data)
    if not MODULE_SCRIPT.exists(): raise ValueError('The module updater is not installed; run sudo awg31 update once')
    status=module_status()
    if not status['due']: raise ValueError('The pinned AmneziaWG module is already loaded')
    if status['running']: raise ValueError('A module update is already running')
    if _update_running(): raise ValueError('An update or rollback is running; try again when it has finished')
    lang='ru' if data.get('lang')=='ru' else 'en'
    cp=subprocess.run(['systemd-run','--quiet','--collect','--unit',MODULE_UNIT,'--description',
                       'AmneziaWG kernel module update started from the panel',f'--setenv=AWG31_LANG={lang}',
                       '--property=TimeoutStartSec=30min','/bin/bash',str(MODULE_SCRIPT),'--yes'],
                      capture_output=True,text=True,timeout=20,check=False)
    if cp.returncode: raise RuntimeError('Could not start the module update: '+(cp.stderr or '').strip()[:200])
    audit({'event':'module_update_started','target':f'{status["loaded"]} → {status["pinned"]}'})
    return {'ok':True,'from':status['loaded'],'to':status['pinned']}
