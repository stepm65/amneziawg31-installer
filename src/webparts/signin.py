# Server switching and creation, language and theme, sign-in and sign-out.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


@app.get('/server/{interface}')
def server_switch(request:Request, interface:str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface) or interface not in [x['interface'] for x in server_list()]:
        raise HTTPException(404)
    response = RedirectResponse(f'/servers/{interface}/overview', status_code=303)
    response.set_cookie('awg31_server',interface,secure=COOKIE_SECURE,httponly=True,
                        samesite='strict',path='/',max_age=365*86400)
    return response

@app.post('/server/create')
async def server_create(request:Request):
    body = await request.form()
    require_csrf(request,body.get('csrf',''))
    lang=lang_of(request)
    data = {k:str(body.get(k,'')) for k in
            ('interface','subnet','port','mtu','endpoint','dns','mode','uplink')}
    if body.get('random_subnet') == '1':
        data['random_subnet'] = True
    try:
        iface=data['interface']
        if not SERVER_RE.fullmatch(iface):
            raise RuntimeError('Use an interface name such as awg1')
        ctl('server-create',data)
        audit_event('server_created',iface)
    except RuntimeError as exc:
        return error_page(request,tr(lang,'server_create_failed'),exc)
    response=RedirectResponse(f'/servers/{iface}/overview',status_code=303)
    response.set_cookie('awg31_server',iface,secure=COOKIE_SECURE,httponly=True,
                        samesite='strict',path='/',max_age=365*86400)
    return response

@app.post('/server/{interface}/{action}')
async def server_service_action(request:Request,interface:str,action:str):
    body=await request.form()
    require_csrf(request,body.get('csrf',''))
    if not SERVER_RE.fullmatch(interface) or action not in ('start','stop','restart','delete'):
        raise HTTPException(404)
    if interface not in {entry['interface'] for entry in server_list()}:
        raise HTTPException(404)
    try:
        payload={'interface':interface}
        if action=='delete':
            payload['confirm']=str(body.get('confirm',''))
            payload['password']=str(body.get('password',''))
        ctl('server-'+action, payload)
        audit_event('server_'+{'start':'started','stop':'stopped','restart':'restarted','delete':'deleted'}[action],interface)
    except RuntimeError as exc:
        return error_page(request,tr(lang_of(request),'error'),exc)
    if action == 'delete':
        response=RedirectResponse('/servers',status_code=303)
        response.delete_cookie('awg31_server')
        return response
    return RedirectResponse(f'/servers/{interface}/overview',status_code=303)


@app.get('/lang/{language}')
def change_language(request: Request, language: str, next: str = '/'):
    if language not in TEXT:
        raise HTTPException(status_code=404)
    # No external redirects or hidden control characters in redirect target.
    next = safe_next(next)
    response = RedirectResponse(next, status_code=303)
    response.set_cookie('awg31_lang', language, max_age=365 * 24 * 60 * 60,
                        httponly=True, secure=COOKIE_SECURE, samesite='strict', path='/')
    return response


@app.get('/theme/{name}')
def change_theme(request: Request, name: str, next: str = '/'):
    if name not in THEMES:
        raise HTTPException(status_code=404)
    next = safe_next(next)
    response = RedirectResponse(next, status_code=303)
    response.set_cookie('awg31_theme', name, max_age=365 * 24 * 60 * 60,
                        httponly=True, secure=COOKIE_SECURE, samesite='strict', path='/')
    return response


def login_form(request, error='', next_path='/'):
    lang = lang_of(request)
    msg = f'<p class="error-message" role="alert">{h(error)}</p>' if error else ''
    why = request.query_params.get('why')
    if why in ('idle', 'limit') and not error: msg = f'<p class="info-line login-why" role="status">{h(tr(lang, "login_why_" + why))}</p>'
    try:
        auth = read_auth()
        names = accounts_of(auth)
        second = any(account_record(auth, n).get('totp_secret') for n in names)
    except (OSError, ValueError):
        names, second = [], False
    try: has_keys = any(account_record(auth, n).get('passkeys') for n in names)
    except (NameError, ValueError): has_keys = False
    passkey_login = (f'<div class="passkey-login" data-passkey-login="/login/passkey" data-next="{h(safe_next(next_path))}" hidden>'
                     f'<span class="passkey-or">{h(tr(lang,"passkey_or"))}</span>'
                     f'<button class="btn btn-secondary full-width" type="button" data-passkey-signin>{icon("key",18)}{h(tr(lang,"passkey_signin"))}</button>'
                     f'<p class="error-message" role="alert" data-passkey-status hidden></p></div>') if has_keys and rp_of(request) else ''
    user_field = (f'<label class="field" for="username"><span>{h(tr(lang,"account_name"))}</span>'
                  '<input id="username" name="username" required autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" autofocus></label>'
                  ) if names else ''      # always asked (0.32.4); one account named "admin" also signs in by password alone
    totp_field = (f'<label class="field" for="code"><span>{h(tr(lang,"totp_code"))}</span>'
                  '<input id="code" name="code" pattern="[0-9 ]{6,7}|[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}" maxlength="11" required autocomplete="one-time-code" spellcheck="false">'
                  f'<small>{h(tr(lang,"login_code_hint"))}</small></label>') if second else ''
    return page(tr(lang, 'sign_in'), f'''<section class="card login-card">
        <div class="login-mark">{icon('lock',28)}</div>
        <div class="login-card-kicker">AMNEZIAWG 3.1 / ACCESS</div>
        <h2>{h(tr(lang,'login_card_title'))}</h2>
        <p class="login-card-hint">{h(tr(lang,'login_card_hint'))}</p>
        {msg}<form method="post" action="/login">
        <input type="hidden" name="next" value="{h(safe_next(next_path))}">
        {user_field}<label class="field" for="password"><span>{h(tr(lang,'account_your_password' if user_field else 'password'))}</span>
        <input id="password" type="password" name="password" required autocomplete="current-password"{'' if user_field else ' autofocus'}></label>
        {totp_field}
        <button class="btn btn-primary full-width" type="submit">{h(tr(lang,'login'))}{icon('arrow',18)}</button>
        </form>{passkey_login}</section>''', request)


PROCESS_STARTED = f'{time.time():.3f}'


@app.get('/health')
def health():
    # "started" changes when the panel restarts: the restore page waits for that (0.47.1).
    return {'ok': True, 'service': 'awg31-panel', 'started': PROCESS_STARTED}


ACCOUNT_TRIES = {}                # account name -> times of wrong sign-ins from anywhere
ACCOUNT_BUSY, ACCOUNT_PAUSE = 20, 10
FAMILIAR = set()                  # (account, address) that signed in before: a guessing crowd does not slow the owner down


def account_wait(name, address, now):
    """1.22.1: guessing one account from many addresses. After 20 wrong sign-ins in 15 minutes unknown addresses get
    one try in ten seconds between them all; nobody is locked out, and a passkey is not affected. An account that
    does not exist answers the same."""
    if (name, address) in FAMILIAR or any(e['account'] == name and e['addr'] == address[:64] for e in PANEL_SESSIONS.values()): return False
    tries = [t for t in ACCOUNT_TRIES.get(name, []) if now - t < 900][-200:]
    if len(ACCOUNT_TRIES) > 1000 and name not in ACCOUNT_TRIES:
        ACCOUNT_TRIES.pop(min(ACCOUNT_TRIES, key=lambda n: max(ACCOUNT_TRIES[n], default=0)))
    ACCOUNT_TRIES[name] = tries
    return len(tries) >= ACCOUNT_BUSY and now - tries[-1] < ACCOUNT_PAUSE


@app.get('/login')
def login_get(request: Request, next: str = '/'):
    target = safe_next(next)
    return RedirectResponse(target, status_code=303) if logged(request) else login_form(request, next_path=target)


def hash_cost(record):
    cost = record.get('password_cost', 1) if isinstance(record, dict) else 1
    return cost if type(cost) is int and 1 <= cost <= 16 else 1


@app.post('/login')
def login_post(request: Request, password: str = Form(...), next: str = Form('/'), code: str = Form(''), username: str = Form('')):
    lang = lang_of(request)
    target = safe_next(next)
    now = time.monotonic()
    address = str(request.client.host if request.client else 'unknown')[:80]
    attempts = [t for t in login_attempts.get(address,[]) if now-t<300]
    # Cap the dictionary size and avoid unlimited entries from varied addresses.
    if len(login_attempts)>4096:
        # Drop idle addresses first; never wipe the counters of active attackers.
        for stale in [a for a, times in login_attempts.items() if not any(now-t<300 for t in times)]:
            login_attempts.pop(stale, None)
        while len(login_attempts)>4096:
            login_attempts.pop(min(login_attempts, key=lambda a: max(login_attempts[a], default=0)))
    login_attempts[address]=attempts
    wanted = username.strip().lower()[:32]
    if len(attempts) >= 5 or account_wait(wanted, address, now):
        return page(tr(lang, 'sign_in'),
                    '<section class="card"><p role="alert">'+h(tr(lang,'login_limited'))+'</p></section>',request)
    attempts.append(now)          # counted before it is checked: many at once do not slip through
    ACCOUNT_TRIES[wanted] = [*ACCOUNT_TRIES.get(wanted, []), now]
    name = ''
    try:
        auth=read_auth()
        name=username.strip().lower() or ('' if name_required(auth) else primary_name(auth))
        try: record=account_record(auth,name) if name else None
        except ValueError: record=None
        # An unknown name costs the same scrypt round as a wrong password.
        # Accounts with an older hash (1.23) do the missing rounds for nothing, so the time tells nothing either.
        salt=bytes.fromhex(record['salt']) if record else b'awg31-no-such-account'
        most=max(hash_cost(r) for r in (auth, *(auth.get('users') or {}).values()))
        cost=hash_cost(record) if record else most
        candidate=hashlib.scrypt(password.encode('utf-8'),salt=salt,n=2**14,r=8,p=cost,dklen=32)
        if cost<most: hashlib.scrypt(b'',salt=salt,n=2**14,r=8,p=most-cost,dklen=32)
        valid=bool(record) and hmac.compare_digest(candidate.hex(),record['password_hash'])
        if valid and record.get('totp_secret'):
            primary = record is auth
            if re.fullmatch(r'\s*[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}\s*', code) and not re.fullmatch(r'[0-9 ]+', code):
                # A recovery code instead of the app: checked and crossed out by the root helper.
                try:
                    ctl('totp-recovery-use', {'password': password, 'code': code, **({} if primary else {'account': name})})
                except RuntimeError:
                    valid = False
            else:
                # Second factor; a code is accepted once, so a watched code cannot be replayed.
                last = LAST_TOTP_STEP if primary else LAST_TOTP_STEPS.setdefault(name, [0])
                step=totp_step(record['totp_secret'],code)
                valid=step is not None and step>last[0]
                if valid: last[0]=step
    except (ValueError,OverflowError,OSError,KeyError,TypeError): valid=False
    if not valid:
        audit_event('login_failed',address)
        return login_form(request, tr(lang,'login_error'), target)
    ACCOUNT_TRIES[wanted] = ACCOUNT_TRIES.get(wanted, [])[:-1]
    FAMILIAR.add((wanted, address))
    while len(FAMILIAR) > 1000: FAMILIAR.pop()
    begin_session(request, name, auth, address)
    if hash_cost(record)<5:
        try: ctl('password-strengthen', {'account': name, 'password': password})
        except RuntimeError: pass                    # next time
    return RedirectResponse(target, status_code=303)


def begin_session(request, name, auth, address, how=''):
    login_attempts.pop(address,None)
    ACTOR.set(name)
    audit_event('login_success',address+how)
    sid=secrets.token_urlsafe(32)
    now=int(time.time())
    PANEL_SESSIONS[sid_hash(sid)]={'hash':sid_hash(sid),'account':name,'addr':client_address(request)[:64],
                                   'agent':re.sub(r'[\x00-\x1f\x7f]','',request.headers.get('user-agent',''))[:160],
                                   'created':now,'seen':now}
    while len(PANEL_SESSIONS)>MAX_SESSIONS:
        PANEL_SESSIONS.pop(min(PANEL_SESSIONS, key=lambda k: PANEL_SESSIONS[k]['seen']), None)
    save_sessions()
    request.session.clear()
    request.session['authenticated']=True
    release_signed_in()
    request.session['auth_version']=auth.get('auth_version','')
    request.session['sid']=sid
    request.session['csrf']=secrets.token_urlsafe(32)


@app.get('/logout')
def logout(request: Request):
    me = current(request)
    if me:
        # This sign-in only; the cookie (and any copy of it) stops working at once.
        end_sessions(only={me['hash']}, why=f'{me["name"]}: logout')
        audit_event('logout', me['name'])
    request.session.clear()
    return RedirectResponse('/login', status_code=303)


# Texts of the features added in 0.10.
