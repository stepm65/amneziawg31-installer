# 1.22: how long a sign-in lives, and confirming an action with a passkey instead of the password.
# The settings are written by the root helper (access-policy-set); this process only reads them.
ACCESS_FILE = Path(os.environ.get('AWG31_ACCESS_POLICY') or AUTH_FILE.with_name('access-policy.json'))
ACCESS_DEFAULTS = {'idle': 60, 'limit': 24, 'viewer_idle': -1, 'warn': True, 'bind': False, 'passkey': True}
ACCESS_IDLE = (5, 15, 30, 60, 240, 720)
ACCESS_LIMIT = (8, 24, 168, 720, 0)
ACCESS_CHOICES = {'idle': ACCESS_IDLE, 'limit': ACCESS_LIMIT, 'viewer_idle': (-1, 0) + ACCESS_IDLE}
_ACCESS = {'stamp': None, 'settings': dict(ACCESS_DEFAULTS)}
SESSION_SAVED = {}             # when "last activity" of a session was last handed to the helper


def access_settings():
    try:
        info = ACCESS_FILE.stat()
        stamp = (info.st_mtime_ns, info.st_size, info.st_ino)
        if stamp != _ACCESS['stamp']:
            kept = json.loads(ACCESS_FILE.read_text())
            _ACCESS['settings'] = {key: kept[key] if type(kept.get(key)) is type(value) and (key not in ACCESS_CHOICES or kept[key] in ACCESS_CHOICES[key]) else value
                                   for key, value in ACCESS_DEFAULTS.items()}
            _ACCESS['stamp'] = stamp
    except (OSError, ValueError, AttributeError):
        _ACCESS.update(stamp=None, settings=dict(ACCESS_DEFAULTS))
    return _ACCESS['settings']


def session_idle(role):
    """Seconds without an action after which the sign-in ends; 0: it does not end by itself (a monitoring screen)."""
    settings = access_settings()
    minutes = settings['viewer_idle'] if role != 'admin' and settings['viewer_idle'] >= 0 else settings['idle']
    return minutes * 60


def session_over(entry, role, now, address=None):
    """'' while the sign-in is good, otherwise why it is not."""
    settings = access_settings()
    if now - entry['seen'] >= (session_idle(role) or SESSION_KEEP): return 'idle'
    if settings['limit'] and now - entry['created'] >= settings['limit'] * 3600: return 'limit'
    if settings['bind'] and address is not None and entry['addr'] and address[:64] != entry['addr']: return 'address'
    return ''


def session_alive(entry, auth=None):
    try: role = account_role(auth or read_auth(), entry['account'])
    except (OSError, ValueError): return False
    return not session_over(entry, role, time.time())


def automatic(request):
    """The page asked by itself (panel.js marks such requests): that is not somebody working."""
    return request.headers.get('x-awg31-auto') == '1' or request.cookies.get('awg31_auto') == '1'


def session_use(request, entry, role, key):
    """Called for every request of a signed-in browser: is the sign-in still good, and is this an action?"""
    now, address = time.time(), client_address(request)[:64]
    why = session_over(entry, role, now, address)
    if why:
        end_sessions(only={key}, why=f'{entry["account"]}: {why}')
        SESSION_SAVED.pop(key, None)
        return False
    if automatic(request) and session_idle(role): return True
    SESSION_SAVED.setdefault(key, entry['seen'])
    entry['seen'] = int(now)
    if now - SESSION_SAVED[key] > min(SESSION_TOUCH, (session_idle(role) or SESSION_KEEP) // 5):
        SESSION_SAVED[key] = now
        request.session['at'] = int(now)     # a changed session is sent again: its cookie is counted from the last work, not from the sign-in
        entry['addr'] = address
        save_sessions()
    return True


def session_state(request):
    """What the page needs to warn in time: seconds left without an action and until the next sign-in at the latest."""
    me = current(request)
    entry, settings, now = PANEL_SESSIONS[me['hash']], access_settings(), time.time()
    idle = session_idle(me['role'])
    return {'every': idle, 'idle': max(0, int(entry['seen'] + idle - now)) if idle else None,
            'limit': max(0, int(entry['created'] + settings['limit'] * 3600 - now)) if settings['limit'] else None}


def access_attributes(request):
    """For <body>: the clock of the sign-in, and whether this browser can confirm with a passkey."""
    if current(request)['hash'] not in PANEL_SESSIONS: return ''     # this very request has ended it
    state = session_state(request)
    out = f' data-session="{state["every"]}|{"" if state["idle"] is None else state["idle"]}|{"" if state["limit"] is None else state["limit"]}"'
    if access_settings()['warn']: out += ' data-session-warn'
    if is_admin(request) and access_settings()['passkey'] and rp_of(request):
        out += f' data-passkey="{"ready" if my_record(request).get("passkeys") else "none"}" data-csrf="{h(request.session.get("csrf", ""))}"'
    return out


@app.get('/api/session')
def session_api(request: Request):
    require_auth(request)
    return JSONResponse(session_state(request), headers={'Cache-Control': 'no-store'})


@app.post('/api/confirm')
async def confirm_api(request: Request):
    """The question for the passkey. It is made and later checked by the root helper; the page and this process only carry it."""
    require_admin(request)
    data = await json_body(request)
    require_csrf(request, str(data.get('csrf', '')))
    lang, rp_id = lang_of(request), rp_of(request)
    if not rp_id: return JSONResponse({'error': tr(lang, 'passkey_need_name')}, status_code=400)
    try: made = ctl('confirm-begin', {'op': str(data.get('op', ''))[:40]})
    except RuntimeError as exc: return JSONResponse({'error': controller_message(lang, exc)}, status_code=400)
    return JSONResponse({'challenge': made['challenge'], 'keys': made['keys'], 'rpId': rp_id, 'timeout': made['ttl'] * 1000}, headers={'Cache-Control': 'no-store'})


def confirm_field(t):
    """For forms without a place for a password: the dialog of panel.js asks for it; without scripts it stands here."""
    return (f'<noscript><label class="field"><span>{h(t("password"))}</span>'
            '<input type="password" name="password" required autocomplete="current-password"></label></noscript>')


def access_password(t):
    return (f'<div class="fields-grid"><label class="field"><span>{h(t("password"))}</span>'
            '<input type="password" name="password" required autocomplete="current-password"></label></div>')


def access_box(t, name, checked, hint=True):
    return (f'<label class="check-field"><input type="checkbox" name="{name}" value="1"{" checked" if checked else ""}><span>{h(t("ac_" + name))}'
            + (f'<small>{h(t("ac_" + name + "_hint"))}</small>' if hint else '') + '</span></label>')


def session_settings_section(request, t):
    if not is_admin(request): return ''
    settings = access_settings()

    def field(key, hint=''):
        def title(v): return t(f'ac_{key}_same' if v < 0 else f'ac_{key}_0' if not v else f'ac_h{v}' if key == 'limit' else f'ac_m{v}')
        options = ''.join(f'<option value="{v}"{" selected" if v == settings[key] else ""}>{h(title(v))}</option>' for v in ACCESS_CHOICES[key])
        return f'<label class="field"><span>{h(t("ac_" + key))}</span><select name="{key}">{options}</select>{f"<small>{h(hint)}</small>" if hint else ""}</label>'
    done = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("ac_saved"))}</span></p>' if request.query_params.get('access') == 'session' else '')
    return (f'<section class="maint-form-panel access-panel" id="session-time"><h3>{icon("clock",19)}{h(t("ac_title"))}</h3>{done}<p class="info-line">{h(t("ac_hint"))}</p>'
            f'<form method="post" action="/maintenance/access" data-confirm-op="access-policy-set">{csrf(request)}<input type="hidden" name="part" value="session">'
            f'<div class="access-fields">{field("idle")}{field("limit", t("ac_limit_hint"))}{field("viewer_idle", t("ac_viewer_hint"))}</div>'
            f'{access_box(t, "warn", settings["warn"])}{access_box(t, "bind", settings["bind"])}{access_password(t)}'
            f'<div class="access-save"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("save"))}</button></div></form></section>')


def confirm_settings_section(request, t):
    if not is_admin(request): return ''
    done = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("ac_saved"))}</span></p>' if request.query_params.get('access') == 'passkey' else '')
    return (f'<section class="maint-form-panel access-panel" id="confirm-actions"><h3>{icon("shield",19)}{h(t("ac_confirm_title"))}</h3>{done}'
            f'<form method="post" action="/maintenance/access" data-confirm-op="access-policy-set">{csrf(request)}<input type="hidden" name="part" value="passkey">'
            f'{access_box(t, "passkey", access_settings()["passkey"])}<p class="info-line">{h(t("ac_confirm_hint"))}</p>{access_password(t)}'
            f'<div class="access-save"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("save"))}</button></div></form></section>')


@app.post('/maintenance/access')
async def access_save(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    part = 'passkey' if form.get('part') == 'passkey' else 'session'
    if part == 'passkey': data = {'passkey': form.get('passkey') == '1'}
    else:
        data = {'warn': form.get('warn') == '1', 'bind': form.get('bind') == '1'}
        for key, choices in ACCESS_CHOICES.items():
            value = str(form.get(key, ''))
            if value not in map(str, choices): raise HTTPException(422)
            data[key] = int(value)
    try: ctl('access-policy-set', {**data, 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back=f'/maintenance?tab={"security" if part == "passkey" else "sessions"}')
    if part == 'passkey': return RedirectResponse('/maintenance?tab=security&access=passkey#confirm-actions', status_code=303)
    return RedirectResponse('/maintenance?tab=sessions&access=session#session-time', status_code=303)
