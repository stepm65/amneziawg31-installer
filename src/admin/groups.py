# ------------------------------------------------------------------ 1.26: client groups
GROUPS_MAX=200


def _group_name(raw):
    """The same rules as in awg31ctl (valid_group); "+" is the forms' own word for "a new group"."""
    name=' '.join(str(raw or '').split())
    if not 1<=len(name)<=32 or name=='+' or any(ord(c)<32 or c in '<>"\'`;' for c in name):
        raise ValueError('Имя группы: от 1 до 32 символов, без < > " \' ` ;')
    return name


def _group_clients(manager):
    found=[]
    for iface in manager.interfaces():
        try:
            with sqlite3.connect(f'file:{manager.db_path(iface)}?mode=ro',uri=True,timeout=10) as con:
                if 'group_name' not in {row[1] for row in con.execute('PRAGMA table_info(clients)')}: continue
                found+=[{'interface':iface,'name':name,'group':group,'enabled':bool(enabled),'last_handshake':int(seen or 0)}
                        for name,group,enabled,seen in con.execute('SELECT name,group_name,enabled,last_handshake FROM clients ORDER BY created_at,name')]
        except sqlite3.Error:
            continue
    return found


def _groups_made():
    if not owners_db().exists(): return set()
    con,_=_owners_open()
    try: return {row['name'] for row in con.execute('SELECT name FROM client_groups')}
    finally: con.close()


def groups_list(manager):
    """Every group: the ones made here, with or without clients, and any name that a client carries."""
    clients=_group_clients(manager)
    names=_groups_made()|{c['group'] for c in clients if c['group']}
    return {'groups':sorted(names,key=lambda x:(x.casefold(),x)),'clients':clients}


def _group_in_bot(old, new=''):
    """The bot's report and pause name a group: they follow a rename. Returns whether the report is about this group."""
    file=bot_config_file()
    try: config=json.loads(file.read_text())
    except (OSError,ValueError): return False
    report=config.get('quality') if isinstance(config.get('quality'),dict) else {}
    pause=(config.get('monitor_options') or {}).get('mute') or {}
    used=report.get('group')==old
    paused=pause.get('scope')=='group' and pause.get('name')==old
    if new and (used or paused):
        if used: report['group']=new
        if paused: pause['name']=new
        _bot_config_write(file,config)
        subprocess.run(['systemctl','try-restart','awg31-bot.service'],capture_output=True,timeout=30,check=False)
    return used


def group_set(manager, data):
    """create, rename, delete, or members (add and remove: clients as {"interface","name"})."""
    action=data.get('action'); name=_group_name(data.get('name'))
    if action not in ('create','rename','delete','members'): raise ValueError('Invalid group action')
    with _OwnersLock():
        clients=_group_clients(manager); made=_groups_made()
        known=made|{c['group'] for c in clients if c['group']}
        if action!='create' and name not in known: raise ValueError('Группа не найдена')
        new=_group_name(data.get('new_name')) if action=='rename' else name
        if action=='create' or new!=name:
            if any(new.casefold()==g.casefold() and not (action=='rename' and g==name) for g in known): raise ValueError('Группа с таким именем уже есть')
            if action=='create' and len(known)>=GROUPS_MAX: raise ValueError('Слишком много групп')
        if action=='delete' and _group_in_bot(name): raise ValueError('По этой группе приходит отчёт о качестве связи. Сначала выберите в нём другую группу')
        add,remove=[],[]
        if action=='members':
            here={(c['interface'],c['name']):c['group'] for c in clients}
            def chosen(key):
                rows=data.get(key) or []
                if not isinstance(rows,list) or len(rows)>5000: raise ValueError('Invalid client selection')
                return [(str(r.get('interface','')),str(r.get('name',''))) for r in rows if isinstance(r,dict)]
            # What somebody else changed meanwhile stays: only clients that are still there, and still in this group, are touched.
            add=[x for x in dict.fromkeys(chosen('add')) if x in here and here[x]!=name]
            remove=[x for x in dict.fromkeys(chosen('remove')) if here.get(x)==name]
        con,_=_owners_open()
        try:
            now=datetime.now(timezone.utc).isoformat(timespec='seconds')
            if action=='delete': con.execute('DELETE FROM client_groups WHERE name=?',(name,))
            else:
                if action=='rename': con.execute('DELETE FROM client_groups WHERE name=?',(name,))
                con.execute('INSERT OR IGNORE INTO client_groups VALUES (?,?)',(new,now))      # a group somebody takes care of stays when it is empty
            con.commit()
        finally: con.close()
        if action=='delete' or new!=name:
            for iface in manager.interfaces(): manager.child(iface,'group-move',{'from':name,'to':'' if action=='delete' else new})
        for picked,group in ((add,name),(remove,'')):
            for iface in dict.fromkeys(i for i,_ in picked):
                names=[n for i,n in picked if i==iface]
                for start in range(0,len(names),256): manager.child(iface,'client-batch',{'names':names[start:start+256],'action':'group','group':group})
        if new!=name: _group_in_bot(name,new)
    if action=='create': audit({'event':'group_created','target':name})
    elif action=='rename' and new!=name: audit({'event':'group_renamed','target':f'{name} -> {new}'})
    elif action=='delete': audit({'event':'group_deleted','target':name})
    elif add or remove: audit({'event':'group_members_changed','target':f'{name}: +{len(add)} -{len(remove)}'})
    return {'ok':True,'name':new,'added':len(add),'removed':len(remove)}


def owner_get(owner_id):
    if not OWNER_ID.fullmatch(str(owner_id or '')) or not owners_db().exists(): return None
    con,_=_owners_open()
    try:
        row=con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone()
        return dict(row) if row else None
    finally: con.close()


def sub_usage_card(usage, now=None):
    """1.3: the figures of a subscription's traffic card. The client's own limit and end date, or its owner's
    shared ones when they run out first; the card shows whichever ends the connection sooner."""
    now=now or datetime.now(timezone.utc)
    usage=dict(usage or {})
    owner=owner_get(usage.get('owner_id')) if usage.get('owner_id') else None

    def stamp(value):
        try:
            when=datetime.fromisoformat(str(value))
            return int((when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp())
        except ValueError: return 0
    used,upload,limit,period,source=int(usage.get('used',0)),int(usage.get('upload',0)),int(usage.get('limit',0)),usage.get('period',''),'client'
    if owner and int(owner.get('traffic_limit_bytes') or 0):
        o_used,o_limit=int(owner.get('used_bytes') or 0),int(owner['traffic_limit_bytes'])
        if not limit or o_limit-o_used<limit-used:
            used,limit,period,source=o_used,o_limit,'monthly' if owner.get('quota_period')=='monthly' else '','owner'
            upload=min(upload,used)
    ends=[x for x in (stamp(usage.get('expires_at')) if usage.get('expires_at') else 0,
                      stamp(owner.get('expires_at')) if owner and owner.get('expires_at') else 0) if x]
    expire=min(ends) if ends else 0
    reason=usage.get('reason','')
    if reason in ('expired','owner_expired') or (expire and expire<=now.timestamp()): state='expired'
    elif reason in ('quota','owner_quota') or (limit and used>=limit): state='quota'
    elif reason: state='off'
    else: state='active'
    reset=''
    if period=='monthly':
        first=now.replace(day=1,hour=0,minute=0,second=0,microsecond=0)
        reset=(first.replace(year=first.year+1,month=1) if first.month==12 else first.replace(month=first.month+1)).isoformat()
    return {'used':used,'upload':upload,'download':max(0,used-upload),'total':limit,'remaining':max(0,limit-used) if limit else None,
            'expire':expire,'expires_at':datetime.fromtimestamp(expire,timezone.utc).isoformat() if expire else '',
            'period':period,'reset':reset,'state':state,'source':source}


def owner_by_telegram(telegram, *, create_name=None):
    """The owner with this Telegram ID; with create_name a new one is made when there is none."""
    if not OWNER_TELEGRAM.fullmatch(str(telegram or '')): return None
    con,_=_owners_open()
    try:
        row=con.execute('SELECT * FROM owners WHERE telegram_id=?',(str(telegram),)).fetchone()
        if row or not create_name: return dict(row) if row else None
        owner_id=_owner_insert(con,{'name':_owner_name(create_name),'telegram_id':str(telegram)})
        con.commit()
        audit({'event':'owner_created','target':f'{create_name} ({owner_id})'[:120]})
        return dict(con.execute('SELECT * FROM owners WHERE id=?',(owner_id,)).fetchone())
    finally: con.close()


def owner_resolve(manager, op, iface, payload):
    """Before a client gets an owner (add, client-policy, client-batch owner): the owner must exist,
    the device count must fit, and the client's telegram_id becomes the owner's. A bare telegram_id (the bot,
    older forms) is turned into that person's owner, made on the spot when needed."""
    if 'owner_id' in payload:
        owner_id=str(payload.get('owner_id') or '')
        owner=owner_get(owner_id) if owner_id else None
        if owner_id and not owner: raise ValueError('Владелец не найден')
    elif 'telegram_id' in payload:
        telegram=str(payload.get('telegram_id') or '').strip()
        if telegram in ('','0'):
            owner=None
        else:
            if not OWNER_TELEGRAM.fullmatch(telegram):
                raise ValueError('Telegram ID: только цифры (числовой ID пользователя, не @имя)')
            owner=owner_by_telegram(telegram,create_name=f'Telegram {telegram}')
    else:
        return payload
    payload['owner_id']=owner['id'] if owner else ''
    payload['telegram_id']=owner['telegram_id'] if owner else ''
    if not owner: return payload
    if owner['max_devices']:
        mine=owner_devices(manager).get(owner['id'],[])
        here={d['name'] for d in mine if d['interface']==iface}
        if op=='add': new=1
        elif op=='client-batch': new=len([n for n in payload.get('names') or [] if n not in here])
        else: new=0 if str(payload.get('name','')) in here else 1
        if len(mine)+new>owner['max_devices']:
            raise ValueError(f'У владельца «{owner["name"]}» уже {len(mine)} из {owner["max_devices"]} устройств')
    return payload


def owners_sample(manager, usage, now=None):
    """After every sample: add the traffic, start a new month, and work out who is blocked now.
    Returns the new blocked map and the owners whose state changed."""
    if not owners_db().exists() and not usage: return {'blocked':{},'changed':[]}
    now=now or datetime.now(timezone.utc)
    month=now.strftime('%Y-%m')
    with _OwnersLock():
        con,_=_owners_open()
        try:
            for owner_id,amount in (usage or {}).items():
                if OWNER_ID.fullmatch(str(owner_id)) and int(amount)>0:
                    con.execute('UPDATE owners SET used_bytes=used_bytes+? WHERE id=?',(int(amount),owner_id))
            changed=[]
            for row in con.execute('SELECT * FROM owners').fetchall():
                if row['quota_period']=='monthly' and row['quota_month']!=month:
                    con.execute('UPDATE owners SET quota_month=?, used_bytes=? WHERE id=?',
                                (month,0 if row['quota_month'] else row['used_bytes'],row['id']))
                    row=con.execute('SELECT * FROM owners WHERE id=?',(row['id'],)).fetchone()
                state=_owner_state(row,now)
                if state!=row['blocked']:
                    con.execute('UPDATE owners SET blocked=? WHERE id=?',(state,row['id']))
                    changed.append({'id':row['id'],'name':row['name'],'telegram_id':row['telegram_id'],'from':row['blocked'],'to':state})
            con.commit()
            blocked={r['id']:r['blocked'] for r in con.execute("SELECT id,blocked FROM owners WHERE blocked<>''")}
        finally: con.close()
    return {'blocked':blocked,'changed':changed}


def _device_name(owner, kind, taken):
    slug=re.sub(r'[^a-z0-9]+','-',owner['name'].lower()).strip('-')[:16].strip('-')
    if not slug or slug.startswith('telegram'): slug='user'
    for n in range(1,1000):
        name=f'{slug}-{kind}' if n==1 else f'{slug}-{kind}-{n}'
        if name not in taken: return name
    raise ValueError('Не удалось подобрать имя устройства')


def owner_device_add(manager, data):
    """A new device for an owner. From the bot (telegram_id of the person asking): only when the
    administrator allowed it, within the maximum, and while the owner is not blocked."""
    kind=str(data.get('kind','phone'))
    if kind not in OWNER_KINDS: raise ValueError('Неверный тип устройства')
    by_bot='telegram_id' in data
    with _OwnersLock():
        owner=owner_by_telegram(data.get('telegram_id')) if by_bot else owner_get(data.get('owner_id'))
        if not owner: raise ValueError('Владелец не найден')
        if by_bot and not owner['self_add']: raise ValueError('Добавлять устройства самому не разрешено')
        if by_bot and not owner['max_devices']: raise ValueError('Для владельца не задан максимум устройств')
        if owner['blocked']: raise ValueError('У владельца исчерпан общий лимит или истёк срок')
        mine=owner_devices(manager).get(owner['id'],[])
        if owner['max_devices'] and len(mine)>=owner['max_devices']:
            raise ValueError(f'Уже {len(mine)} из {owner["max_devices"]} устройств')
        servers=manager.interfaces()
        iface=str(data.get('interface') or owner['home_server'] or (servers[0] if servers else ''))
        if iface not in servers: raise ValueError('Сервер не найден')
        with sqlite3.connect(f'file:{manager.db_path(iface)}?mode=ro',uri=True,timeout=10) as db:
            taken={row[0] for row in db.execute('SELECT name FROM clients')}
        name=str(data.get('name') or '') or _device_name(owner,kind,taken)
        comment='Добавлено владельцем в Telegram' if by_bot else str(data.get('comment','') or '')
        created=manager.child(iface,'add',{'name':name,'owner_id':owner['id'],'telegram_id':owner['telegram_id'],
                                           'owner_export':bool(owner['telegram_id']) and (by_bot or bool(data.get('owner_export'))),
                                           'comment':comment})
    audit({'event':'client_added','target':f'{iface}/{name} (owner {owner["id"]}{", telegram" if by_bot else ""})'[:120]})
    return {'ok':True,'interface':iface,'name':name,'owner':owner['name'],'config':created.get('config','')}
