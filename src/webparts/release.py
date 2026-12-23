# 1.21.1: when the panel asks GitHub about a new release: at a sign-in, by a schedule, by the button.
RELEASE_FILE = Path(os.environ.get('AWG31_UPDATE_SETTINGS', '/etc/awg31-panel/update-check.json'))
RELEASE_DEFAULTS = dict(login=True, schedule='hourly', hour=9, minute=0, weekday=0, telegram=False)
RELEASE_EVERY = {'hourly': 3600, '6h': 6 * 3600, '12h': 12 * 3600}
RELEASE_MODES = ('off', *RELEASE_EVERY, 'daily', 'weekly')
RELEASE_RETRY = 600                            # seconds until the next try when GitHub did not answer


def release_allowed():
    """AWG31_UPDATE_CHECK=0 in the panel's unit switches every check but the button off."""
    return os.environ.get('AWG31_UPDATE_CHECK', '1') != '0'


def release_settings():
    """Written by the root helper (update-check-set), read here; anything unreadable means the defaults."""
    result = dict(RELEASE_DEFAULTS)
    try: data = json.loads(RELEASE_FILE.read_text())
    except (OSError, ValueError): return result
    if isinstance(data, dict):
        for key, value in data.items():
            if key in result and type(value) is type(result[key]): result[key] = value
    if result['schedule'] not in RELEASE_MODES: result['schedule'] = 'hourly'
    if not (0 <= result['hour'] <= 23 and 0 <= result['minute'] <= 59 and 0 <= result['weekday'] <= 6): result.update(hour=9, minute=0, weekday=0)
    return result


def release_slot(settings, now, following=False):
    """The last moment of a daily or weekly schedule before `now` (or the next one), in the time of the server."""
    local = datetime.fromtimestamp(now)
    for shift in range(0, 9):
        day = local.date() + timedelta(days=shift if following else -shift)
        at = datetime(day.year, day.month, day.day, settings['hour'], settings['minute']).timestamp()
        if (settings['schedule'] == 'daily' or day.weekday() == settings['weekday']) and (at > now if following else at <= now): return at
    return now


def release_next(settings, now):
    """When the schedule asks next; None when it is off."""
    mode, tried = settings['schedule'], _latest['tried']
    if mode == 'off': return None
    due = tried + RELEASE_EVERY[mode] if mode in RELEASE_EVERY else tried if tried < release_slot(settings, now) else release_slot(settings, now, True)
    if tried > _latest['checked']: due = min(due, tried + RELEASE_RETRY)
    return max(due, now)


def release_check():
    """Ask GitHub in the background, one request at a time."""
    if not release_allowed() or _latest['busy']: return
    import threading
    _latest.update(tried=time.time(), busy=True)
    threading.Thread(target=_fetch_latest_release, name='release-check', daemon=True).start()


def release_signed_in():
    """Somebody has signed in: the first page should know. A check of the last minute is fresh enough."""
    if release_settings()['login'] and time.time() - _latest['tried'] > 60: release_check()


def newer_release():
    """A newer published release, if one is known."""
    if not release_allowed(): return ''
    installed, latest = _version_tuple(panel_version()), _version_tuple(_latest['tag'])
    return _latest['tag'] if installed and latest and latest > installed else ''


def release_tick(told):
    """One look at the clock. Returns the release the bot has been told about."""
    settings, now = release_settings(), time.time()
    due = release_next(settings, now)
    if due is not None and due <= now: release_check()
    newer = newer_release()
    if newer and newer != told and settings['telegram']:
        ctl('update-found', {'tag': newer})     # the helper remembers it too: one message for a release, whatever restarts
        return newer
    return told


def release_start():
    import threading

    def loop():
        told = ''
        while True:
            try: told = release_tick(told)
            except Exception: pass              # the next minute tries again
            time.sleep(30)
    if release_allowed(): threading.Thread(target=loop, name='release-schedule', daemon=True).start()


def release_form(request, t):
    """Maintenance -> Update: when to look for a new release."""
    settings, now, allowed = release_settings(), time.time(), release_allowed()
    def options(values, chosen): return ''.join(f'<option value="{h(v)}"{" selected" if v == chosen else ""}>{h(text)}</option>' for v, text in values)
    def box(key): return f'<label class="check-field"><input type="checkbox" name="{key}" value="1"{" checked" if settings[key] else ""}><span>{h(t("rc_" + key))}<small>{h(t("rc_" + key + "_hint"))}</small></span></label>'
    def stamp(at): return f'{page_when(at, "dt")} {zone_mark(at)}'
    due = release_next(settings, now) if allowed else None
    failed = _latest['tried'] > _latest['checked'] and not _latest['busy']
    facts = [t('rc_last').format(at=stamp(_latest['checked'])) if _latest['checked'] else t('rc_never')]
    if due: facts.append(t('rc_next').format(at=stamp(due)))
    note = f'<p class="bulk-notice is-warn">{icon("alert",16)}<span>{h(t("update_check_failed"))}</span></p>' if failed else ''
    if not allowed: note = f'<p class="info-line">{h(t("rc_disabled"))}</p>'
    days = tuple(enumerate(t('rc_days').split(',')))
    return (f'<section class="maint-form-panel release-check" id="release-check"><h3>{icon("clock",18)}{h(t("rc_title"))}</h3><p class="info-line">{h(" · ".join(facts))}</p>{note}'
            f'<form method="post" action="/maintenance/update/schedule">{csrf(request)}{box("login")}'
            f'<div class="release-fields"><label class="field"><span>{h(t("rc_schedule"))}</span><select name="schedule">{options([(m, t("rc_m_" + m)) for m in RELEASE_MODES], settings["schedule"])}</select></label>'
            f'<label class="field release-day"><span>{h(t("backup_weekday"))}</span><select name="weekday">{options(days, settings["weekday"])}</select></label>'
            f'<label class="field release-time"><span>{h(t("rc_time"))}</span><input type="time" name="time" value="{settings["hour"]:02}:{settings["minute"]:02}" required>'
            f'<small>{h(t("rc_clock").format(now=nice_moment(datetime.fromtimestamp(now), lang_of(request), "t")))}</small></label></div>'
            f'{box("telegram")}<div class="release-save"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("save"))}</button></div></form></section>')


@app.post('/maintenance/update/schedule')
async def release_schedule(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    at, day, mode = re.fullmatch(r'([01][0-9]|2[0-3]):([0-5][0-9])', str(form.get('time', ''))), str(form.get('weekday', '')), str(form.get('schedule', ''))
    if not at or not re.fullmatch('[0-6]', day) or mode not in RELEASE_MODES: raise HTTPException(422)
    try: ctl('update-check-set', dict(login=form.get('login') == '1', schedule=mode, hour=int(at[1]), minute=int(at[2]), weekday=int(day), telegram=form.get('telegram') == '1'))
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=update')
    return RedirectResponse('/maintenance?tab=update&saved=1', status_code=303)


@app.get('/api/release')
def release_api(request: Request):
    """The hint about a newer release for a page that is already open."""
    require_admin(request)
    return JSONResponse({'busy': bool(_latest['busy']), 'html': release_hint(request)}, headers={'Cache-Control': 'no-store'})


def release_hint(request):
    newer, t = newer_release(), lambda key: tr(lang_of(request), key)
    return (f'<a class="sidebar-update" href="/maintenance?tab=update" title="{h(t("version_update_hint"))}">{icon("arrow-up",14)}'
            f'<span>{h(t("version_available").format(version=newer))}</span></a>') if newer else ''
