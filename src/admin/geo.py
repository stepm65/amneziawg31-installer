# ---- Per-client routing (0.30): country network lists and the addresses of sites.

GEO_SOURCES=('https://stat.ripe.net/data/country-resource-list/data.json?resource={cc}&v4_format=prefix&sourceapp=awg31-console',
             'https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone',
             # 0.38: a third source on GitHub, which is reachable where the other two are not.
             'https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc}/ipv4-aggregated.txt')
# A company's networks by its AS number: the prefixes it announces (RIPEstat sees every RIR).
# RIPEstat answers this one slowly at times: a longer wait. Since 0.38 ipverse/as-ip-blocks on GitHub
# (the same announcements, rebuilt daily, CC0) is the second source instead of asking RIPEstat again.
ASN_SOURCES=('https://stat.ripe.net/data/announced-prefixes/data.json?resource={cc}&sourceapp=awg31-console',
             'https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/{asn}/ipv4-aggregated.txt')
# Ready lists of networks (0.36): what is blocked in Russia, the mobile whitelist, the networks of some services.
# runetfreedom/russia-blocked-geoip rebuilds them every 6 hours; the same names as ROUTE_LISTS in awg31ctl.
GEO_LISTS=('ru-blocked-community','re-filter','ru-blocked','ru-whitelist','telegram','google','facebook','twitter','netflix','cloudflare')
LIST_SOURCES=('https://raw.githubusercontent.com/runetfreedom/russia-blocked-geoip/release/text/{name}.txt',
              'https://cdn.jsdelivr.net/gh/runetfreedom/russia-blocked-geoip@release/text/{name}.txt')
GEO_CODE=re.compile(r'[a-z]{2}|as[1-9][0-9]{0,9}|list-[a-z0-9-]{2,40}')
GEO_MAX_AGE=7*86400          # a country list older than a week is fetched again
LIST_MAX_AGE=86400           # a ready list changes several times a day: fetched again after a day
GEO_LIMIT=8<<20
ROUTES_EVERY=86400           # sites are resolved again and lists checked once a day


def geo_dir():
    return Path(os.environ.get('AWG31_GEO_DIR',str(base_dir()/'geo')))


def _geo_parse(body):
    """IPv4 networks from a RIPEstat answer (JSON) or a plain list of CIDRs, one per line."""
    import ipaddress
    text=body.decode('utf-8','replace')
    items=[]
    if text.lstrip().startswith('{'):
        data=json.loads(text).get('data') or {}
        items=(data.get('resources') or {}).get('ipv4') or [x.get('prefix','') for x in data.get('prefixes') or () if isinstance(x,dict)]
    else:
        items=[line.split('#',1)[0].strip() for line in text.splitlines()]
    nets=[]
    for item in items:
        item=str(item).strip()
        if not item: continue
        try:
            if '-' in item:
                first,last=(ipaddress.IPv4Address(x.strip()) for x in item.split('-',1))
                nets.extend(ipaddress.summarize_address_range(first,last))
            else:
                net=ipaddress.ip_network(item,strict=False)
                if net.version==4 and net.prefixlen: nets.append(net)
        except ValueError:
            continue
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def geo_fetch(code,opener=None):
    """Download the IPv4 networks of one country; the first source that answers wins."""
    import urllib.request
    if not GEO_CODE.fullmatch(code) or (code.startswith('list-') and code[5:] not in GEO_LISTS):
        raise ValueError('Неверный код страны, AS или списка')
    opener=opener or urllib.request.urlopen
    errors=[]
    sources=(LIST_SOURCES if code.startswith('list-') else ASN_SOURCES if code.startswith('as') else GEO_SOURCES)
    for template in sources:
        url=template.format(cc=code,name=code[5:],asn=code[2:])
        try:
            request=urllib.request.Request(url,headers={'User-Agent':'awg31-console'})
            with opener(request,timeout=45 if code.startswith('as') else 25) as reply:
                body=reply.read(GEO_LIMIT+1)
            if len(body)>GEO_LIMIT: raise ValueError('ответ слишком большой')
            nets=_geo_parse(body)
            if not nets: raise ValueError('пустой список')
        except (OSError,ValueError) as exc:
            reason=re.sub(r'^<urlopen error (.*)>$',r'\1',str(exc).strip())       # "timed out", not "<urlopen error timed out>"
            errors.append(f'{url.split("/")[2]}: {reason[:80]}'); continue
        folder=geo_dir(); folder.mkdir(parents=True,exist_ok=True,mode=0o755)
        _geo_note(code,'')
        record={'cc':code,'source':url.split('/')[2],'at':datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'v4':nets}
        tmp=folder/f'.{code}.json.tmp'
        tmp.write_text(json.dumps(record,separators=(',',':'))); os.chmod(tmp,0o644); os.replace(tmp,folder/f'{code}.json')
        return record
    what=(f'списка {code[5:]}' if code.startswith('list-') else f'компании {code.upper()}' if code.startswith('as')
          else f'страны {code.upper()}')
    _geo_note(code,'; '.join(errors))
    raise RuntimeError(f'Не удалось получить сети {what}: '+'; '.join(errors))


GEO_NOTES='.status.json'     # the last failed attempt per list: the panel shows it until a download succeeds


def _geo_notes():
    try: data=json.loads((geo_dir()/GEO_NOTES).read_text())
    except (OSError,ValueError): return {}
    return data if isinstance(data,dict) else {}


def _geo_note(code,error):
    """Remember why a list could not be downloaded; a successful download clears it."""
    notes=_geo_notes()
    if not error and code not in notes: return
    if error: notes[code]={'at':datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'error':error[:240]}
    else: notes.pop(code,None)
    try:
        folder=geo_dir(); folder.mkdir(parents=True,exist_ok=True,mode=0o755)
        tmp=folder/f'.{GEO_NOTES}.tmp'
        tmp.write_text(json.dumps(notes,separators=(',',':'))); os.chmod(tmp,0o644); os.replace(tmp,folder/GEO_NOTES)
    except OSError:
        pass


def _geo_used(manager):
    """Which cached lists the clients and the routing templates of every server use: {code: [clients, templates]}."""
    used={}
    def mark(rule,slot):
        rule=_routing_rule(rule)
        if not rule.get('mode'): return
        codes={c for c in _rule_items(rule,'countries') if re.fullmatch(r'[a-z]{2}',c)}
        codes|={'as'+re.sub(r'^as','',c) for c in _rule_items(rule,'asns')}
        codes|={'list-'+c for c in _rule_items(rule,'lists') if c in GEO_LISTS}
        for code in codes: used.setdefault(code,[0,0])[slot]+=1
    for iface in manager.interfaces():
        try:
            for c in manager.child(iface,'list',{}).get('clients') or []: mark(c.get('routing'),0)
            for x in manager.child(iface,'routing-templates',{'action':'list'}).get('templates') or []: mark(x.get('routing'),1)
        except (RuntimeError,ValueError,OSError):
            continue
    return used


def geo_status(manager):
    """The ready lists, countries and companies the server keeps: when each was downloaded, how big it is,
    what failed last time, and who uses it (0.37)."""
    folder=geo_dir(); notes=_geo_notes(); used=_geo_used(manager)
    now=time.time()
    cached=set()
    try: cached={p.stem for p in folder.glob('*.json') if GEO_CODE.fullmatch(p.stem)}
    except OSError: pass
    codes=['list-'+x for x in GEO_LISTS]+sorted(c for c in cached|set(used) if not c.startswith('list-'))
    items=[]
    for code in codes:
        if not GEO_CODE.fullmatch(code): continue
        kind='list' if code.startswith('list-') else 'company' if code.startswith('as') else 'country'
        item={'code':code,'kind':kind,'name':code[5:] if kind=='list' else code,
              'clients':used.get(code,[0,0])[0],'templates':used.get(code,[0,0])[1]}
        path=folder/f'{code}.json'
        try:
            stat=path.stat()
            data=json.loads(path.read_text())
            item.update({'at':str(data.get('at','')),'source':str(data.get('source','')),'count':len(data.get('v4') or ()),
                         'size':stat.st_size,'age':int(now-stat.st_mtime)})
            item['stale']=item['age']>=(LIST_MAX_AGE if kind=='list' else GEO_MAX_AGE)
        except (OSError,ValueError):
            item['missing']=True
        if code in notes: item.update({'error':notes[code].get('error',''),'error_at':notes[code].get('at','')})
        items.append(item)
    try: checked=datetime.fromtimestamp((folder/'refreshed').stat().st_mtime,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except OSError: checked=''
    return {'items':items,'checked':checked,'every':ROUTES_EVERY,'list_max_age':LIST_MAX_AGE,'geo_max_age':GEO_MAX_AGE}


def geo_refresh(manager,data,opener=None,deadline=150.0):
    """Download lists again now, whatever their age (0.37); then clients whose routes changed get new configurations.
    Without codes: every ready list, country and company the server keeps or uses."""
    asked=data.get('codes')
    if asked:
        if not isinstance(asked,list) or len(asked)>80: raise ValueError('Неверный список')
        codes=[str(c) for c in asked]
    else:
        # "Refresh all" (0.37.1): every ready list, downloaded or not, plus the countries and companies the server keeps or uses.
        status=geo_status(manager)
        codes=[x['code'] for x in status['items'] if x['kind']=='list' or not x.get('missing') or x['clients'] or x['templates']]
    for code in codes:
        if not GEO_CODE.fullmatch(code) or (code.startswith('list-') and code[5:] not in GEO_LISTS):
            raise ValueError('Неверный код списка')
    done,failed,left=[],[],[]
    until=time.monotonic()+deadline
    for code in dict.fromkeys(codes):
        if time.monotonic()>until: left.append(code); continue
        try: geo_fetch(code,opener); done.append(code)
        except RuntimeError as exc: failed.append(str(exc)[:200])
    routes={}
    if done:
        try: routes=routing_refresh(manager,force=True)
        except (OSError,ValueError,RuntimeError) as exc: routes={'ok':False,'failed':[str(exc)[:150]]}
    changed=sum(len(x) for x in (routes.get('changed') or {}).values())
    try: audit({'event':'routing_lists_refreshed','target':f'{len(done)} ok, {len(failed)} failed, {changed} clients'[:120]})
    except ValueError: pass
    return {'ok':not failed,'done':done,'failed':failed,'left':left,'changed':changed}


def geo_ensure(codes,force=False,opener=None,deadline=100.0):
    """Country lists for these codes, fetched when missing or older than a week.
    A list that cannot be refreshed stays as it was; a missing one is an error."""
    failed=[]
    until=time.monotonic()+deadline
    for code in codes:
        if time.monotonic()>until:
            raise ValueError('Списки стран загружаются слишком долго; повторите позже')
        path=geo_dir()/f'{code}.json'
        try: fresh=not force and time.time()-path.stat().st_mtime<(LIST_MAX_AGE if code.startswith('list-') else GEO_MAX_AGE)
        except OSError: fresh=False
        if fresh: continue
        try: geo_fetch(code,opener)
        except RuntimeError as exc:
            if not path.exists(): raise ValueError(str(exc)) from None
            failed.append(str(exc))
    return failed


def resolve_sites(domains,deadline=15.0,lookup=None):
    """IPv4 addresses of sites, all looked up at once; a name that does not answer in time is left out.
    Daemon threads: a resolver that hangs cannot keep the manager from exiting."""
    import queue,socket,threading
    lookup=lookup or (lambda name:sorted({info[4][0] for info in socket.getaddrinfo(name,None,socket.AF_INET,socket.SOCK_STREAM)}))
    answers=queue.Queue()
    def worker(names):
        for name in names:
            try: answers.put((name,list(lookup(name))[:32]))
            except (OSError,UnicodeError,ValueError): answers.put((name,None))
    names=list(dict.fromkeys(domains))
    lanes=min(8,len(names))
    for i in range(lanes):
        threading.Thread(target=worker,args=(names[i::lanes],),daemon=True).start()
    result,left,until=({},len(names),time.monotonic()+deadline)
    while left:
        try: name,found=answers.get(timeout=max(0.0,until-time.monotonic()))
        except queue.Empty: break
        left-=1
        if found: result[name]=found
    return result


def _routing_rule(raw):
    if isinstance(raw,str):
        try: raw=json.loads(raw) if raw else {}
        except ValueError: return {}
    return raw if isinstance(raw,dict) else {}


def _rule_items(raw,key):
    value=raw.get(key) or []
    items=value if isinstance(value,list) else re.split(r'[\s,;]+',str(value))
    return [str(x).strip().lower() for x in items if str(x).strip()][:60]


def routing_prepare(payload):
    """Before the controller saves a client's routing: the country lists it needs and its sites' addresses."""
    rule=_routing_rule(payload.get('routing'))
    if not rule.get('mode'): return payload
    codes=[c for c in _rule_items(rule,'countries') if re.fullmatch(r'[a-z]{2}',c)]
    codes+=['as'+re.sub(r'^as','',c) for c in _rule_items(rule,'asns')]
    codes+=['list-'+c for c in _rule_items(rule,'lists') if c in GEO_LISTS]
    geo_ensure([c for c in codes if GEO_CODE.fullmatch(c)])
    domains=[]
    for item in _rule_items(rule,'domains'):
        item=item.rstrip('.')
        if item.startswith(('http://','https://')): item=item.split('//',1)[1].split('/',1)[0]
        try: domains.append(item.encode('idna').decode('ascii'))
        except UnicodeError: pass
    payload['resolved']=resolve_sites(domains)
    return payload


def routing_check_prepare(payload):
    """An address or a site name to check: a name is resolved here, where the network is."""
    query=str(payload.get('query','')).strip().lower()[:253]
    if query.startswith(('http://','https://')): query=query.split('//',1)[1].split('/',1)[0]
    query=query.split(':',1)[0].rstrip('.')
    try:
        ipaddress.ip_address(query)
        addresses=[query]
    except ValueError:
        try: name=query.encode('idna').decode('ascii')
        except UnicodeError: raise ValueError('Неверное имя сайта') from None
        if not re.fullmatch(r'(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',name):
            raise ValueError('Укажите адрес IPv4 или имя сайта')
        addresses=resolve_sites([name],deadline=8.0).get(name) or []
        if not addresses: raise ValueError(f'{name}: адрес не найден')
    return {'name':str(payload.get('name','')),'query':query,'addresses':addresses[:8]}


def routing_refresh(manager,now=None,force=False):
    """Once a day: country lists older than a week are fetched again, sites are resolved again,
    and clients whose list changed get a new configuration (the bot sends it where allowed)."""
    now=time.time() if now is None else now
    stamp=geo_dir()/'refreshed'
    try: last=stamp.stat().st_mtime
    except OSError: last=0
    if not force and now-last<ROUTES_EVERY: return {'ok':True,'skipped':True}
    stamp.parent.mkdir(parents=True,exist_ok=True,mode=0o755); stamp.touch(); os.utime(stamp,(now,now))
    summary={'ok':True,'changed':{},'failed':[]}
    # Downloaded ready lists stay fresh even when no client uses them yet (a template may, the panel shows them) (0.37.1).
    try: kept=sorted(p.stem for p in geo_dir().glob('list-*.json') if GEO_CODE.fullmatch(p.stem) and p.stem[5:] in GEO_LISTS)
    except OSError: kept=[]
    if kept:
        try: summary['failed']+=geo_ensure(kept)
        except ValueError as exc: summary['failed'].append(str(exc))
    for iface in manager.interfaces():
        try: clients=manager.child(iface,'list',{}).get('clients') or []
        except (RuntimeError,ValueError,OSError) as exc:
            summary['failed'].append(f'{iface}: {exc}'); continue
        rules=[_routing_rule(c.get('routing')) for c in clients if c.get('routing')]
        if not rules: continue
        countries=sorted({c for r in rules for c in _rule_items(r,'countries')+_rule_items(r,'asns')+
                          ['list-'+x for x in _rule_items(r,'lists') if x in GEO_LISTS] if GEO_CODE.fullmatch(c)})
        try: summary['failed']+=geo_ensure(countries)
        except ValueError as exc: summary['failed'].append(str(exc))
        domains=sorted({d for r in rules for d in _rule_items(r,'domains')})
        try: result=manager.child(iface,'routing-refresh',{'resolved':resolve_sites(domains)})
        except (RuntimeError,ValueError,OSError) as exc:
            summary['failed'].append(f'{iface}: {exc}'); continue
        summary['failed']+=result.get('failed') or []
        summary['changed'][iface]=result.get('changed') or []
        for name in result.get('changed') or []:
            audit({'event':'client_routes_updated','target':f'{iface}/{name} (auto)'})
    if summary['failed']:
        try: audit({'event':'country_lists_failed','target':'; '.join(summary['failed'])[:120]})
        except ValueError: pass
    return summary
