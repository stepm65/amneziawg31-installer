# ------------------------------------------------------------------ 2.0: one panel for several servers
# A node is an ordinary server with this console. It gives the management panel a key that only lets it look.
# The management panel (role "manager") has no VPN of its own; it keeps the keys of its nodes, root-only, and
# awg31-nodes.service, a process without rights, asks the nodes and writes down what they said.
NODE_KEY='awgnode1:'
NODE_LABEL='Management panel'
NODES_MAX=50
NODE_DOWN=90                                       # seconds of silence, and three questions in a row, before a node counts as gone
NODE_EVENTS=('mon_down','mon_back','server_stopped','server_started','server_restarted','server_deleted','server_created','server_silent','server_back','server_rotated','server_rotate_failed',
             'server_settings_reverted','server_settings_revert_failed','backup_created','backup_failed','backup_upload_failed','backup_verify_failed','dns_failed','dns_failed_strict','dns_back',
             'cert_expiring','cert_renewed','panel_updated','panel_update_failed','panel_rolled_back','update_checked_bad','firewall_reverted','config_shared','owner_blocked','owner_unblocked')
_NODE_TEXT=re.compile(r'[^\x00-\x1f\x7f<>"]{1,40}')


def role_file(): return Path(os.environ.get('AWG31_ROLE_FILE','/etc/awg31-panel/role.json'))
def node_access_file(): return Path(os.environ.get('AWG31_NODE_ACCESS','/etc/awg31-panel/node-access.json'))
def nodes_file(): return Path(os.environ.get('AWG31_NODES','/etc/awg31-panel/nodes.json'))
def nodes_state_file(): return Path(os.environ.get('AWG31_NODES_STATE','/var/lib/private/awg31-nodes/state.json'))
def nodes_told_file(): return base_dir()/'nodes-told.json'
def nodes_tool(): return Path(os.environ.get('AWG31_NODES_TOOL','/usr/local/libexec/awg31/awg31nodes.py'))


def _json_dict(path,limit=0):
    """A JSON object, or nothing. A file another user writes is never followed through a link."""
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,encoding='utf-8') as stream: text=stream.read(limit or -1)
        found=json.loads(text)
    except (OSError,ValueError): return {}
    return found if isinstance(found,dict) else {}


def is_manager(): return _json_dict(role_file()).get('role')=='manager'


def _panel_reads(path):
    try: os.chown(path,0,auth_file().stat().st_gid)
    except OSError: pass


# ---- on a node: who may look
def _node_address():
    """(domain, port) the management panel opens: the panel's own site, with a certificate others accept."""
    try: text=nginx_site().read_text()
    except OSError: raise ValueError('The panel has no HTTPS site yet: sudo awg31 nginx') from None
    cert=cert_status(); host=str(cert.get('host') or '').lower()
    port=re.search(r'^\s*listen\s+(?:[0-9.]+:)?([0-9]{1,5})\s+ssl',text,re.M)
    if not re.search(r'[a-z]',host) or '.' not in host: raise ValueError('The panel opens by an IP address; the management panel needs a domain name (sudo awg31 nginx)')
    if cert['kind']=='self': raise ValueError('The panel has a self-signed certificate; the management panel needs a valid one (sudo awg31 nginx)')
    return host,int(port[1]) if port else 443


def node_access(manager):
    saved=_json_dict(node_access_file())
    result={'enabled':bool(saved.get('token_hash')),'address':str(saved.get('address','')),'created':str(saved.get('created',''))}
    try: result['host'],result['port']=_node_address()
    except ValueError as exc: result['problem']=str(exc)
    return result


def _node_allow(manager,add='',drop=''):
    """The address list of the panel lets the management panel in, and out again. Nothing to do when everyone may open it."""
    state=panel_allow_state(manager)
    if not state.get('available') or state.get('mode')!='list': return False
    if state.get('pending'): raise ValueError('The address list of the panel waits for a confirmation; confirm or revert it first')
    entries=[e for e in state['entries'] if not (drop and e['net']==drop and e['label']==NODE_LABEL)]
    if add and not _allow_covers(manager,add,entries,False):
        if len(entries)>=PANEL_ALLOW_MAX: raise ValueError(f'At most {PANEL_ALLOW_MAX} addresses')
        entries.append({'net':add,'label':NODE_LABEL})
    if entries==state['entries'] or not entries and not state.get('vpn'): return False
    _allow_apply(manager,'list',entries,state.get('vpn'))
    audit({'event':'panel_allow_changed','target':_allow_summary('list',entries,state.get('vpn'))})
    return True


def node_access_set(manager,data):
    """A new key for the management panel at one address (shown once), or none at all."""
    require_admin(data)
    path=node_access_file(); before=_json_dict(path)
    if not data.get('enabled'):
        _node_allow(manager,drop=str(before.get('address','')))
        path.unlink(missing_ok=True)
        if before: audit({'event':'node_access_changed','target':'off'})
        return {'ok':True,'enabled':False}
    if is_manager(): raise ValueError('This is the management panel itself')
    address=_allow_net(data.get('address'))
    if '/' in address or ipaddress.ip_address(address).is_loopback: raise ValueError('One IPv4 address of the management panel is needed')
    host,port=_node_address()
    _node_allow(manager,add=address,drop=str(before.get('address','')) if before.get('address')!=address else '')
    token=secrets.token_urlsafe(32)
    number=before.get('node') if re.fullmatch(r'[0-9a-f]{24}',str(before.get('node'))) else secrets.token_hex(12)      # the same after a new key
    _atomic_private_file(path,json.dumps({'node':number,'token_hash':hashlib.sha256(token.encode()).hexdigest(),'address':address,
                                          'created':datetime.now(timezone.utc).isoformat(timespec='seconds')})+'\n',mode=0o640)
    _panel_reads(path)
    audit({'event':'node_access_changed','target':address})
    key=NODE_KEY+base64.urlsafe_b64encode(json.dumps({'h':host,'p':port,'t':token},separators=(',',':')).encode()).decode().rstrip('=')
    return {'ok':True,'enabled':True,'key':key}


def node_status(manager,dns):
    """Everything the management panel sees of this server. No keys, no configurations, no public addresses of people."""
    if not _json_dict(node_access_file()).get('token_hash'): raise ValueError('The management panel has no access')
    now=int(time.time()); servers,clients=[],[]
    try: owners={o['id']:o['name'] for o in owners_list(manager)['owners']}
    except (OSError,ValueError,KeyError,RuntimeError,sqlite3.Error): owners={}
    for iface in manager.interfaces():
        about={'interface':iface}
        try:
            about=manager.info(iface); snap=manager.child(iface,'metrics',{})
        except (KeyError,OSError,RuntimeError,ValueError,sqlite3.Error,subprocess.SubprocessError):
            servers.append({'interface':iface,'subnet':about.get('subnet',''),'port':about.get('port',0),'running':bool(about.get('running')),'clients':0,'online':0,'error':True}); continue
        rows=[]
        for c in snap.get('clients') or []:
            vpn=next((x for x in c.get('links') or [] if x.get('target')=='vpn'),{})
            rows.append({'name':c['name'],'interface':iface,'ip':str(c.get('ip','')).split('/')[0],'owner':owners.get(c.get('owner'),''),'group':c.get('group',''),'enabled':c['enabled'],
                         'handshake':c['handshake'],'ping':vpn.get('avg')})
        clients+=rows
        servers.append({'interface':iface,'subnet':about['subnet'],'port':about['port'],'running':about['running'],'clients':len(rows),
                        'online':sum(bool(about['running'] and r['enabled'] and now-r['handshake']<=180) for r in rows)})
    points=host_metrics_history({'window':'5m'})['points']; last=points[-1] if points and now-points[-1]['ts']<200 else {}
    guard=guard_status(manager,dns); filter_=guard['dns']; state=filter_.get('state') or {}
    try: uptime=int(float(Path('/proc/uptime').read_text().split()[0]))
    except (OSError,ValueError,IndexError): uptime=None
    return {'v':1,'version':_installed_version(),'node':_json_dict(node_access_file()).get('node',''),'at':now,'host':{**{k:last.get(k) for k in ('cpu','ram','disk','rx','tx')},'uptime':uptime},'servers':servers,'clients':clients,'events':_node_events(),
            'guard':{'cert':{k:guard['cert'].get(k) for k in ('kind','days','stage','unreadable','timer')},
                     'dns':{'on':filter_['on'],'phase':state.get('phase',''),'shut':bool(filter_['strict'] and (state.get('held') or state.get('phase')=='stopped'))},
                     'backup':{k:guard['backup'][k] for k in ('at','frequency')},'module_due':guard['module_due'],'update_bad':bool(guard['update_bad'])}}


def _node_events(most=40):
    """The newest entries of the action journal the other side may need. Sign-ins and account changes stay here."""
    path=audit_file()
    if not path.is_file() or path.is_symlink(): return []
    with open(path,'rb') as stream:
        stream.seek(max(0,path.stat().st_size-512*1024)); lines=stream.read().decode('utf-8',errors='replace').splitlines()
    found=[]
    for line in reversed(lines):
        try: item=json.loads(line); at=int(datetime.fromisoformat(item['timestamp']).timestamp())
        except (ValueError,KeyError,TypeError): continue
        if item.get('event') in NODE_EVENTS: found.append({'at':at,'event':item['event'],'target':str(item.get('target',''))[:120]})
        if len(found)>=most: break
    return found


# ---- on the management panel: its nodes
def _nodes(): return [n for n in _json_dict(nodes_file()).get('nodes',[]) if isinstance(n,dict)]


def _need_manager():
    if not is_manager(): raise ValueError('This server is not a management panel')


def _nodes_save(rows):
    _atomic_private_file(nodes_file(),json.dumps({'nodes':rows},ensure_ascii=False)+'\n')
    rows=[n for n in rows if not n.get('off')]
    command=['systemctl','restart' if rows else 'stop','awg31-nodes.service']
    cp=subprocess.run(command,capture_output=True,text=True,timeout=30,check=False)
    if cp.returncode and rows: raise RuntimeError('The node is saved, but the service awg31-nodes did not start; see its journal')


def node_look(node,record,now):
    """ok, down, new or off, and since when."""
    if node.get('off'): return {'state':'off'}
    if not record or not record.get('tried_at'): return {'state':'new'}
    if not record.get('fails'): return {'state':'ok'}
    since=int(record.get('ok_at') or record.get('since') or 0)
    if record['fails']>=3 and now-int(record.get('since') or now)>=NODE_DOWN-35: return {'state':'down','since':since,'error':str(record.get('error',''))[:20]}
    return {'state':'ok' if record.get('data') else 'new','late':True}


def nodes_list(data=None):
    """The nodes with what they said last; the keys never leave root."""
    _need_manager()
    now=time.time(); said=_json_dict(nodes_state_file(),limit=64*1024*1024); records=said.get('nodes') if isinstance(said.get('nodes'),dict) else {}
    rows=[]
    for n in _nodes():
        record=records.get(n['id']); record=record if isinstance(record,dict) and record.get('where')==f'{n["host"]}:{n["port"]}' else {}
        rows.append({**{k:n.get(k,'') for k in ('id','name','note','host','port','added')},**node_look(n,record,now),'ok_at':int(record.get('ok_at') or 0),'ms':int(record.get('ms') or 0),'data':record.get('data')})
    return {'nodes':rows,'at':int(said.get('at') or 0),'watching':all(n.get('off') for n in _nodes()) or now-int(said.get('at') or 0)<120}


def _node_key(text):
    text=''.join(str(text or '').split())
    if not text.startswith(NODE_KEY) or len(text)>600: raise ValueError('Not a node key: it starts with awgnode1:')
    raw=text[len(NODE_KEY):]
    try: found=json.loads(base64.urlsafe_b64decode(raw+'='*(-len(raw)%4)))
    except ValueError: found=None
    if not isinstance(found,dict): raise ValueError('The node key is damaged; copy it again')
    return {'host':str(found.get('h','')).lower(),'port':found.get('p'),'token':str(found.get('t',''))}


NODE_FAULTS={'address':'The node key is damaged; copy it again','name':'The domain name of the node was not found','timeout':'The node did not answer in time',
             'refused':'The node refused the connection: check its HTTPS port','network':'The node cannot be reached','certificate':'The certificate of the node is not valid',
             'tls':'No secure connection to the node','key':'The node does not accept this key: make a new one there','denied':'The node does not let this server in: check the address given there',
             'off':'The node has no access for a management panel, or its version is older than 2.0','busy':'The node asks to wait: try again in a few minutes'}


def _node_probe(node):
    """One question, asked by a process without rights."""
    account=pwd.getpwnam('nobody')
    who={'user':account.pw_uid,'group':account.pw_gid,'extra_groups':[]} if os.geteuid()==0 else {}
    cp=subprocess.run([sys.executable,'-I',str(nodes_tool()),'probe'],input=json.dumps(node),capture_output=True,text=True,timeout=30,check=False,cwd='/',**who)
    try: found=json.loads(cp.stdout)
    except ValueError: raise RuntimeError('The node could not be asked') from None
    if found.get('error'): raise ValueError(NODE_FAULTS.get(found['error'],'The answer of the node could not be read'))
    return found['data']


def node_preview(data):
    """What is behind a key, before it is saved."""
    _need_manager()
    node=_node_key(data.get('key')); said=_node_probe(node)
    known=next((n['name'] for n in _nodes() if (n['host'],n['port'])==(node['host'],node['port'])),'')
    return {'host':node['host'],'port':node['port'],'version':said['version'],'servers':len(said['servers']),'clients':len(said['clients']),'known':known}


def _node_names(data,rows,own=''):
    name,about=str(data.get('name','')).strip(),str(data.get('note','')).strip()
    if not _NODE_TEXT.fullmatch(name) or about and not _NODE_TEXT.fullmatch(about): raise ValueError('The name and the note of a node: up to 40 characters, without < > "')
    if any(n['name'].casefold()==name.casefold() and n['id']!=own for n in rows): raise ValueError('There is a node with this name')
    return name,about


def node_add(data):
    """A new node, or a new key for the one at the same address."""
    _need_manager(); require_admin(data)
    node=_node_key(data.get('key')); rows=_nodes()
    old=next((n for n in rows if (n['host'],n['port'])==(node['host'],node['port'])),None)
    if not old and len(rows)>=NODES_MAX: raise ValueError(f'At most {NODES_MAX} nodes')
    name,about=_node_names(data,rows,old['id'] if old else '')
    number=_node_probe(node).get('node','')
    twin=next((n['name'] for n in rows if number and n is not old and n.get('node')==number),'')
    if twin: raise ValueError(f'This server is already here under another address: {twin}')
    fresh={'node':number,'id':old['id'] if old else secrets.token_hex(6),'name':name,'note':about,**node,'added':old['added'] if old else int(time.time())}
    _nodes_save([fresh if n is old else n for n in rows] if old else [*rows,fresh])
    audit({'event':'node_changed' if old else 'node_added','target':name})
    return {'ok':True,'id':fresh['id']}


def _node_find(data,rows):
    found=next((n for n in rows if n['id']==str(data.get('id',''))),None)
    if not found: raise ValueError('Node not found')
    return found


def node_edit(data):
    _need_manager(); rows=_nodes(); node=_node_find(data,rows)
    node['name'],node['note']=_node_names(data,rows,node['id'])
    paused=bool(data.get('off')); changed=paused!=bool(node.get('off')); node['off']=paused
    if changed: _nodes_save(rows)
    else: _atomic_private_file(nodes_file(),json.dumps({'nodes':rows},ensure_ascii=False)+'\n')          # the service needs no names
    audit({'event':'node_changed','target':node['name']})
    return {'ok':True}


def node_delete(data):
    _need_manager(); require_admin(data); rows=_nodes(); node=_node_find(data,rows)
    _nodes_save([n for n in rows if n is not node])
    audit({'event':'node_deleted','target':node['name']})
    return {'ok':True}


def nodes_ask(data=None):
    """Check now: the service asks every node without waiting for the next turn."""
    _need_manager()
    cp=subprocess.run(['systemctl','kill','-s','HUP','awg31-nodes.service'],capture_output=True,text=True,timeout=20,check=False)
    if cp.returncode: raise RuntimeError('The service awg31-nodes does not run; see its journal')
    return {'ok':True}


def nodes_watch():
    """From the sampler, every minute: one entry in the journal when a node is gone, one when it is back. The bot tells them."""
    if not is_manager() or not nodes_file().exists(): return None
    state=nodes_list(); told=_json_dict(nodes_told_file()); before=dict(told)
    if not state['watching']:
        subprocess.run(['systemctl','start','awg31-nodes.service'],capture_output=True,timeout=30,check=False)
        return None
    now=int(time.time())
    for n in state['nodes']:
        if n['state']=='down' and n['id'] not in told:
            audit({'event':'node_down','target':f'{n["name"]}: {n["error"]}'}); told[n['id']]=n['since'] or now
        elif n['state']=='ok' and not n.get('late') and n['id'] in told:
            audit({'event':'node_up','target':f'{n["name"]}: {max(1,round((n["ok_at"]-told.pop(n["id"]))/60))} min'})
    told={k:v for k,v in told.items() if any(n['id']==k and n['state']!='off' for n in state['nodes'])}
    if told!=before: _atomic_private_file(nodes_told_file(),json.dumps(told)+'\n')
    return {'down':len(told)}
