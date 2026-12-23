# Panel sessions, accounts and passkeys.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ------------------------------------------------------------------ 0.24: accounts, roles and sessions
def my_record(request):
    me = current(request)
    if not me: return {}
    try: return account_record(read_auth(), me['name'])
    except (OSError, ValueError): return {}


def panel_sessions_section(request, t, lang):
    me = current(request)
    admin = me['role'] == 'admin'
    items = sorted((e for e in PANEL_SESSIONS.values() if admin or e['account'] == me['name']
                    if session_alive(e)), key=lambda e: (e['hash'] != me['hash'], -e['seen']))
    rows = ''
    for entry in items:
        mine = entry['hash'] == me['hash']
        action = (f'<span class="acc-badge is-ok">{h(t("psess_this"))}</span>' if mine else
                  f'<form method="post" action="/maintenance/sessions/end" class="inline viewer-ok">{csrf(request)}'
                  f'<input type="hidden" name="id" value="{h(entry["hash"][:16])}">'
                  f'<button class="btn btn-secondary btn-small" type="submit">{h(t("psess_end"))}</button></form>')
        rows += (f'<tr{" class=is-current" if mine else ""}>' + (f'<td>{h(entry["account"])}</td>' if admin else '')
                 + f'<td>{h(ua_short(entry["agent"]))}</td><td class="mono">{h(entry["addr"] or "—")}</td>'
                 f'<td>{h(utc_minute(entry["created"]))}</td><td>{h(ago(entry["seen"], lang))}</td><td>{action}</td></tr>')
    head = ((f'<th>{h(t("account_name"))}</th>' if admin else '') + f'<th>{h(t("psess_device"))}</th><th>{h(t("sessions_address"))}</th>'
            f'<th>{h(t("psess_since"))}</th><th>{h(t("psess_seen"))}</th><th></th>')
    others = sum(1 for e in items if e['account'] == me['name'] and e['hash'] != me['hash'])
    buttons = ''
    if others:
        buttons += (f'<form method="post" action="/maintenance/sessions/others" class="inline viewer-ok">{csrf(request)}'
                    f'<button class="btn btn-secondary" type="submit">{icon("logout",16)}{h(t("psess_others"))}</button></form>')
    if admin:
        buttons += (f'<form method="post" action="/maintenance/sessions/all" class="inline" data-confirm="{h(t("psess_all_confirm"))}">{csrf(request)}'
                    f'<button class="btn btn-danger" type="submit">{icon("logout",16)}{h(t("psess_all"))}</button></form>')
    return (f'<section class="maint-form-panel panel-sessions" id="panel-sessions"><h3>{icon("activity",19)}{h(t("psess_title"))}</h3>'
            f'<p class="info-line">{h(t("psess_hint"))}</p>'
            f'<div class="table-scroll"><table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>'
            f'<div class="tg-actions">{buttons}</div></section>')


def _session_id_owner(entry_id):
    return next((k for k in PANEL_SESSIONS if k[:16] == entry_id), None)


@app.post('/maintenance/sessions/end')
async def panel_session_end(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    me = current(request)
    entry_id = str(form.get('id', ''))
    key = _session_id_owner(entry_id) if re.fullmatch(r'[0-9a-f]{16}', entry_id) else None
    if not key or (me['role'] != 'admin' and PANEL_SESSIONS[key]['account'] != me['name']): raise HTTPException(404)
    who = PANEL_SESSIONS[key]['account']
    end_sessions(only={key}, why=f'{who}: ended by {me["name"]}')
    if key == me['hash']:
        request.session.clear()
        return RedirectResponse('/login', status_code=303)
    return RedirectResponse('/maintenance?tab=sessions#panel-sessions', status_code=303)


@app.post('/maintenance/sessions/others')
async def panel_session_others(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    me = current(request)
    end_sessions(account=me['name'], keep=me['hash'], why=f'{me["name"]}: other sessions ended')
    return RedirectResponse('/maintenance?tab=sessions#panel-sessions', status_code=303)


@app.post('/maintenance/sessions/all')
async def panel_session_all(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('session-revoke', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    PANEL_SESSIONS.clear()
    request.session.clear()
    return RedirectResponse('/login', status_code=303)


def accounts_tab(request, t, lang):
    auth = read_auth()
    me = current(request)
    counts = {}
    for entry in PANEL_SESSIONS.values():
        if session_alive(entry, auth): counts[entry['account']] = counts.get(entry['account'], 0) + 1
    own_password = (f'<label class="field"><span>{h(t("account_your_password"))}</span>'
                    '<input type="password" name="password" required autocomplete="current-password"></label>')
    rows = ''
    for name in accounts_of(auth):
        record = account_record(auth, name)
        primary = record is auth
        role = account_role(auth, name)
        badges = (f'<span class="acc-badge">{h(t("account_main"))}</span>' if primary else '') + \
                 (f'<span class="acc-badge is-ok">{h(t("account_you"))}</span>' if name == me['name'] else '')
        role_select = ('' if primary or name == me['name'] else
                       f'<label class="field"><span>{h(t("account_role"))}</span><select name="role">'
                       + ''.join(f'<option value="{r}"{" selected" if r == role else ""}>{h(t("role_" + r))}</option>' for r in ('admin', 'viewer'))
                       + '</select></label>')
        name_url = quote(name, safe='')
        edit = (f'<details class="account-edit"><summary class="btn btn-secondary btn-small">{icon("settings",14)}{h(t("account_edit"))}</summary>'
                f'<form method="post" action="/maintenance/accounts/{name_url}" class="account-form" data-confirm-op="account-set">{csrf(request)}<div class="fields-grid">'
                f'<label class="field"><span>{h(t("account_name"))}</span><input name="new_name" value="{h(name)}" required pattern="[a-z][a-z0-9_.\\-]{{1,31}}"'
                f' maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false"></label>{role_select}'
                f'<label class="field"><span>{h(t("password_new"))}</span><input type="password" name="new" minlength="12" autocomplete="new-password"'
                f' placeholder="{h(t("account_keep_password"))}"></label>'
                f'<label class="field"><span>{h(t("password_confirm"))}</span><input type="password" name="confirm" minlength="12" autocomplete="new-password"></label>'
                f'{own_password}</div><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("save"))}</button></form>'
                + ('' if primary or name == me['name'] else
                   f'<form method="post" action="/maintenance/accounts/{name_url}/delete" class="account-form account-delete" data-confirm-op="account-delete"'
                   f' data-confirm="{h(t("account_delete_confirm").format(name=name))}">{csrf(request)}<div class="fields-grid">{own_password}</div>'
                   f'<button class="btn btn-danger" type="submit">{icon("trash",16)}{h(t("account_delete"))}</button></form>')
                + '</details>')
        rows += (f'<tr><td><strong>{h(name)}</strong> {badges}</td><td>{h(t("role_" + role))}</td>'
                 f'<td>{h(t("account_2fa_on") if record.get("totp_secret") else t("account_2fa_off"))}</td>'
                 f'<td>{counts.get(name, 0)}</td><td>{h(utc_when(record.get("created", ""), "d") or "—")}</td><td>{edit}</td></tr>')
    done = request.query_params.get('account')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("account_done_" + done))}</span></p>'
              if done in ('created', 'changed', 'deleted') else '')
    add = (f'<section class="maint-form-panel"><h3>{icon("plus",19)}{h(t("account_add"))}</h3>'
           f'<p class="info-line">{h(t("account_roles_hint"))}</p>'
           f'<form method="post" action="/maintenance/accounts" class="account-form" data-confirm-op="account-set">{csrf(request)}<div class="fields-grid">'
           f'<label class="field"><span>{h(t("account_name"))}</span><input name="name" required pattern="[a-z][a-z0-9_.\\-]{{1,31}}" maxlength="32"'
           f' autocomplete="off" autocapitalize="none" spellcheck="false"><small>{h(t("account_name_hint"))}</small></label>'
           f'<label class="field"><span>{h(t("account_role"))}</span><select name="role"><option value="viewer" selected>{h(t("role_viewer"))}</option>'
           f'<option value="admin">{h(t("role_admin"))}</option></select></label>'
           f'<label class="field"><span>{h(t("password_new"))}</span><input type="password" name="new" minlength="12" required autocomplete="new-password"></label>'
           f'<label class="field"><span>{h(t("password_confirm"))}</span><input type="password" name="confirm" minlength="12" required autocomplete="new-password"></label>'
           f'{own_password}</div><button class="btn btn-primary" type="submit">{icon("plus",16)}{h(t("account_create"))}</button></form></section>')
    return (f'{notice}<section class="maint-form-panel"><h3>{icon("users",19)}{h(t("maint_accounts"))}</h3>'
            f'<div class="table-scroll accounts-table"><table><thead><tr><th>{h(t("account_name"))}</th><th>{h(t("account_role"))}</th>'
            f'<th>{h(t("account_2fa"))}</th><th>{h(t("account_sessions"))}</th><th>{h(t("account_created"))}</th><th></th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div></section>{add}')


@app.post('/maintenance/accounts')
async def account_create(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    new = str(form.get('new', ''))
    if new != str(form.get('confirm', '')): return error_page(request, tr(lang, 'maintenance_error'), tr(lang, 'password_mismatch'))
    name = str(form.get('name', '')).strip().lower()
    try: ctl('account-set', {'create': True, 'name': name, 'role': str(form.get('role', 'viewer')), 'new_password': new,
                             'actor': current(request)['name'], 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=accounts&account=created', status_code=303)


@app.post('/maintenance/accounts/{name}')
async def account_change(request: Request, name: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    if not ACCOUNT_RE.fullmatch(name): raise HTTPException(404)
    new = str(form.get('new', ''))
    if new != str(form.get('confirm', '')): return error_page(request, tr(lang, 'maintenance_error'), tr(lang, 'password_mismatch'))
    payload = {'name': name, 'actor': current(request)['name'], 'password': str(form.get('password', ''))}
    if form.get('role'): payload['role'] = str(form.get('role'))
    new_name = str(form.get('new_name', '')).strip().lower()
    if new_name and new_name != name: payload['new_name'] = new_name
    if new: payload['new_password'] = new
    try: result = ctl('account-set', payload)
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    me = current(request)
    if result.get('renamed'):
        # Signed-in sessions follow the account to its new name.
        for entry in PANEL_SESSIONS.values():
            if entry['account'] == name: entry['account'] = result['renamed']
        save_sessions()
        if name in LAST_TOTP_STEPS: LAST_TOTP_STEPS[result['renamed']] = LAST_TOTP_STEPS.pop(name)
        name = result['renamed']
    if result.get('ended'):
        end_sessions(account=name, keep=me['hash'] if name == me['name'] or result.get('renamed') and me['name'] == payload['name'] else '',
                     why=f'{name}: account changed')
    return RedirectResponse('/maintenance?tab=accounts&account=changed', status_code=303)


@app.post('/maintenance/accounts/{name}/delete')
async def account_remove(request: Request, name: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    if not ACCOUNT_RE.fullmatch(name): raise HTTPException(404)
    try: ctl('account-delete', {'name': name, 'actor': current(request)['name'], 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    end_sessions(account=name, why=f'{name}: account deleted')
    return RedirectResponse('/maintenance?tab=accounts&account=deleted', status_code=303)


# ------------------------------------------------------------------ 0.25: passkeys (WebAuthn)
PASSKEY_TTL = 300


def rp_of(request):
    """The site a passkey belongs to: the host name the browser used. WebAuthn needs a name, not an IP address,
    and HTTPS (plain HTTP only for localhost, e.g. through an SSH tunnel)."""
    host = request.headers.get('host', '').strip().lower()
    name = host[:-len(host.rsplit(':', 1)[1]) - 1] if re.fullmatch(r'.+:[0-9]{1,5}', host) else host
    if not re.fullmatch(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*', name):
        return None
    if re.fullmatch(r'[0-9.]+', name): return None
    return name


def passkey_origin(request, rp_id):
    origin = request.headers.get('origin', '')
    parts = urlsplit(origin)
    scheme_ok = parts.scheme == 'https' or (parts.scheme == 'http' and rp_id == 'localhost')
    if not scheme_ok or parts.hostname != rp_id or parts.path or parts.query: raise webauthn.WebAuthnError('Wrong origin')
    return origin


def passkey_challenge(request, kind):
    challenge = secrets.token_bytes(32)
    request.session['wa'] = {'c': webauthn.b64u(challenge), 'k': kind, 't': int(time.time())}
    return challenge


def take_challenge(request, kind):
    item = request.session.pop('wa', None)
    if not isinstance(item, dict) or item.get('k') != kind or time.time() - int(item.get('t', 0)) > PASSKEY_TTL:
        raise webauthn.WebAuthnError('Wrong or expired challenge')
    return webauthn.unb64u(item['c'])


def passkey_user_id(name):
    return webauthn.b64u(hashlib.sha256(('awg31-account:' + name).encode()).digest()[:16])


async def json_body(request, limit=16384):
    raw = await request.body()
    if len(raw) > limit: raise HTTPException(413)
    try: data = json.loads(raw)
    except ValueError: raise HTTPException(422) from None
    if not isinstance(data, dict): raise HTTPException(422)
    return data


@app.post('/login/passkey/options')
async def passkey_login_options(request: Request):
    rp_id = rp_of(request)
    if not rp_id: return JSONResponse({'error': tr(lang_of(request), 'passkey_need_name')}, status_code=400)
    challenge = passkey_challenge(request, 'get')
    return JSONResponse({'challenge': webauthn.b64u(challenge), 'rpId': rp_id, 'timeout': 60000,
                         'userVerification': 'required', 'allowCredentials': []}, headers={'Cache-Control': 'no-store'})


@app.post('/login/passkey')
async def passkey_login(request: Request):
    lang = lang_of(request)
    data = await json_body(request)
    address = str(request.client.host if request.client else 'unknown')[:80]
    now = time.monotonic()
    attempts = [t for t in login_attempts.get(address, []) if now - t < 300]
    login_attempts[address] = attempts
    if len(attempts) >= 5: return JSONResponse({'error': tr(lang, 'login_limited')}, status_code=429)
    try:
        rp_id = rp_of(request)
        if not rp_id: raise webauthn.WebAuthnError('No site name')
        challenge = take_challenge(request, 'get')
        origin = passkey_origin(request, rp_id)
        credential = str(data.get('id', ''))
        auth = read_auth()
        found = None
        for name in accounts_of(auth):
            for key in account_record(auth, name).get('passkeys') or []:
                if isinstance(key, dict) and hmac.compare_digest(str(key.get('id', '')), credential): found = (name, key)
        if not found: raise webauthn.WebAuthnError('Unknown passkey')
        name, key = found
        count = webauthn.verify_assertion(key, webauthn.unb64u(data.get('authenticatorData')), webauthn.unb64u(data.get('clientDataJSON')),
                                          webauthn.unb64u(data.get('signature')), challenge, origin, rp_id)
        record = account_record(auth, name)
        ctl('passkey-used', {'id': credential, 'count': count, **({} if record is auth else {'account': name})})
    except (webauthn.WebAuthnError, RuntimeError, ValueError, KeyError, TypeError, OSError) as exc:
        attempts.append(now)
        audit_event('login_failed', address)
        print(f'awg31 panel: passkey sign-in refused: {exc}', file=sys.stderr, flush=True)
        return JSONResponse({'error': tr(lang, 'passkey_failed')}, status_code=400)
    begin_session(request, name, auth, address, ' (passkey)')
    return JSONResponse({'ok': True, 'next': safe_next(str(data.get('next', '/')))})


@app.post('/maintenance/passkeys/options')
async def passkey_register_options(request: Request):
    data = await json_body(request)
    require_csrf(request, data.get('csrf', ''))
    lang = lang_of(request)
    rp_id = rp_of(request)
    if not rp_id: return JSONResponse({'error': tr(lang, 'passkey_need_name')}, status_code=400)
    me = current(request)
    challenge = passkey_challenge(request, 'create')
    known = [{'type': 'public-key', 'id': k['id']} for k in my_record(request).get('passkeys') or [] if isinstance(k, dict) and k.get('id')]
    return JSONResponse({'challenge': webauthn.b64u(challenge), 'rp': {'id': rp_id, 'name': 'AWG31 Console'},
                         'user': {'id': passkey_user_id(me['name']), 'name': me['name'], 'displayName': me['name']},
                         'pubKeyCredParams': [{'type': 'public-key', 'alg': webauthn.ES256}, {'type': 'public-key', 'alg': webauthn.RS256}],
                         'authenticatorSelection': {'residentKey': 'required', 'requireResidentKey': True, 'userVerification': 'required'},
                         'attestation': 'none', 'timeout': 120000, 'excludeCredentials': known}, headers={'Cache-Control': 'no-store'})


@app.post('/maintenance/passkeys')
async def passkey_register(request: Request):
    data = await json_body(request)
    require_csrf(request, data.get('csrf', ''))
    lang = lang_of(request)
    try:
        rp_id = rp_of(request)
        if not rp_id: raise webauthn.WebAuthnError(tr(lang, 'passkey_need_name'))
        challenge = take_challenge(request, 'create')
        made = webauthn.verify_registration(webauthn.unb64u(data.get('attestationObject')), webauthn.unb64u(data.get('clientDataJSON')),
                                            challenge, passkey_origin(request, rp_id), rp_id)
        name = re.sub(r'[\x00-\x1f\x7f]', '', str(data.get('name', ''))).strip()[:40] or ua_short(request.headers.get('user-agent', ''))[:40]
        ctl('passkey-add', {'password': str(data.get('password', '')), 'credential': {**made, 'name': name}, **acct_payload(request)})
    except (webauthn.WebAuthnError, RuntimeError) as exc:
        return JSONResponse({'error': controller_message(lang, str(exc))}, status_code=400)
    return JSONResponse({'ok': True, 'next': '/maintenance?tab=security&passkey=added#passkeys'})


@app.post('/maintenance/passkeys/delete')
async def passkey_remove(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('passkey-delete', {'id': str(form.get('id', '')), **acct_payload(request)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=security&passkey=deleted#passkeys', status_code=303)


def passkeys_section(request, t, lang):
    keys = [k for k in my_record(request).get('passkeys') or [] if isinstance(k, dict)]
    rows = ''.join(
        f'<tr><td><strong>{h(k.get("name", ""))}</strong></td><td>{h(utc_when(k.get("created", "")))}</td>'
        f'<td>{h(utc_when(k.get("used")) or t("passkey_never"))}</td>'
        f'<td><form method="post" action="/maintenance/passkeys/delete" class="inline viewer-ok" data-confirm="{h(t("passkey_delete_confirm"))}">'
        f'{csrf(request)}<input type="hidden" name="id" value="{h(k.get("id", ""))}">'
        f'<button class="btn btn-secondary btn-small" type="submit">{icon("trash",14)}{h(t("passkey_delete"))}</button></form></td></tr>'
        for k in keys)
    table = (f'<div class="table-scroll"><table><thead><tr><th>{h(t("passkey_name"))}</th><th>{h(t("passkey_added"))}</th>'
             f'<th>{h(t("passkey_used"))}</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>') if rows else \
        f'<p class="info-line">{h(t("passkey_none"))}</p>'
    done = request.query_params.get('passkey')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("passkey_done_" + done))}</span></p>'
              if done in ('added', 'deleted') else '')
    if not rp_of(request):
        add = f'<p class="info-line">{icon("info",14)}<span>{h(t("passkey_need_name"))}</span></p>'
    else:
        add = (f'<div class="passkey-add" data-passkey-register="/maintenance/passkeys" data-csrf="{h(request.session.get("csrf", ""))}">'
               f'<p class="info-line passkey-unsupported" hidden>{icon("info",14)}<span>{h(t("passkey_unsupported"))}</span></p>'
               f'<div class="fields-grid"><label class="field"><span>{h(t("passkey_name"))}</span>'
               f'<input name="passkey_name" maxlength="40" placeholder="{h(t("passkey_name_hint"))}" autocomplete="off"></label>'
               f'<label class="field"><span>{h(t("account_your_password"))}</span><input type="password" name="passkey_password" autocomplete="current-password"></label></div>'
               f'<button class="btn btn-primary" type="button" data-passkey-create>{icon("key",16)}{h(t("passkey_add"))}</button>'
               f'<p class="error-message" role="alert" data-passkey-status hidden></p></div>')
    return (f'<section class="maint-form-panel passkeys" id="passkeys"><h3>{icon("key",19)}{h(t("passkey_title"))}</h3>{notice}'
            f'<p class="info-line">{h(t("passkey_hint"))}</p>{table}{add}</section>')
