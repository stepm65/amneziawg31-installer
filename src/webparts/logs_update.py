# Logs, audit, sessions list, update and rollback.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# ------------------------------------------------------------------ 0.14: logs, connection history, masking
def utc_minute(stamp):
    try: return utc_when(int(stamp))
    except (TypeError, ValueError, OverflowError, OSError): return '—'


def logs_tab(request, t, lang, part='connections'):
    status = ctl('logging-status', {})
    settings, debug = status.get('settings', {}), status.get('debug', {})
    def options(pairs, current):
        return ''.join(f'<option value="{h(value)}"{" selected" if str(value) == str(current) else ""}>{h(label)}</option>'
                       for value, label in pairs)
    masking = settings.get('masking', 'partial')
    history_form = f'''<section class="logs-card">
      <h3>{icon('clock', 18)}{h(t('logs_history'))}</h3>
      <form method="post" action="/maintenance/logs/settings">{csrf(request)}
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_history_on'))}</strong><small>{h(t('logs_history_hint'))}</small></div>
          <div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="history" value="1"{" checked" if settings.get('history') else ""} aria-label="{h(t('logs_history_on'))}"><span aria-hidden="true"></span></label></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_retention'))}</strong><small>{h(t('logs_retention_hint'))}</small></div>
          <div class="tg-row-control"><input type="number" name="retention_days" min="1" max="365" required value="{int(settings.get('retention_days', 30))}"></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_traffic_days'))}</strong><small>{h(t('logs_traffic_days_hint'))}</small></div>
          <div class="tg-row-control"><input type="number" name="traffic_days" min="7" max="730" required value="{int(settings.get('traffic_days', 32))}"></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_client_days'))}</strong><small>{h(t('logs_client_days_hint'))}</small></div>
          <div class="tg-row-control"><input type="number" name="client_traffic_days" min="7" max="730" required value="{int(settings.get('client_traffic_days', 62))}"></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_masking'))}</strong><small>{h(t('logs_masking_hint'))}</small></div>
          <div class="tg-row-control"><select name="masking">{options((('none', t('logs_mask_none')), ('partial', t('logs_mask_partial')), ('full', t('logs_mask_full'))), masking)}</select></div></div>
        <div class="tg-actions logs-save"><button class="btn btn-primary" type="submit">{icon('check', 16)}{h(t('logs_save'))}</button></div>
      </form></section>'''
    until = int(debug.get('until') or 0)
    if debug.get('enabled'):
        debug_state = f'<span class="tg-state is-on">{h(t("logs_debug_on").format(until=utc_minute(until)))}</span>'
        debug_button = f'<button class="btn btn-secondary" type="submit" name="enable" value="0">{h(t("logs_debug_stop"))}</button>'
    else:
        debug_state = f'<span class="tg-state">{h(t("logs_debug_off"))}</span>'
        debug_button = (f'<button class="btn btn-primary" type="submit" name="enable" value="1"'
                        f'{"" if debug.get("available", True) else " disabled"}>{icon("activity", 16)}{h(t("logs_debug_start"))}</button>')
    debug_card = f'''<section class="logs-card">
      <div class="logs-card-head"><h3>{icon('activity', 18)}{h(t('logs_debug'))}</h3>{debug_state}</div>
      <p class="logs-warning">{icon('alert', 16)}{h(t('logs_debug_warning'))}</p>
      <p class="info-line">{h(t('logs_debug_hint'))}</p>
      <form method="post" action="/maintenance/logs/debug" class="tg-actions">{csrf(request)}{debug_button}
        <a class="btn btn-secondary" href="/maintenance?tab=logs&amp;source=kernel&amp;hours=1">{h(t('logs_debug_view'))}</a></form>
    </section>'''
    report_card = f'''<section class="logs-card">
      <h3>{icon('archive', 18)}{h(t('logs_report'))}</h3>
      <p class="info-line">{h(t('logs_report_hint'))}</p>
      <form method="post" action="/maintenance/logs/report" class="tg-actions">{csrf(request)}
        <button class="btn btn-secondary" type="submit">{icon('download', 16)}{h(t('logs_report_button'))}</button></form>
    </section>'''
    if part == 'connections': inner = history_form + database_card(request, t, lang)
    else: inner = debug_card + report_card
    return f'<div class="logs-workspace">{inner}</div>'


def audit_tab(request, t):
    params = request.query_params
    query = {'event': params.get('event', ''), 'since': params.get('since', '')[:10], 'until': params.get('until', '')[:10],
             'query': params.get('query', '')[:80], 'page': params.get('page', '1')}
    result = ctl('audit-search', query)
    def keep(**changes):
        merged = {**{k: v for k, v in query.items() if v and k != 'page'}, **changes}
        return '/maintenance?tab=audit&' + '&'.join(f'{quote(str(k))}={quote(str(v))}' for k, v in merged.items() if v)
    events = ''.join(f'<option value="{h(e)}"{" selected" if e == query["event"] else ""}>{h(e)}</option>' for e in result.get('events', []))
    rows = ''.join(f'''<li class="audit-entry"><span class="audit-time" title="{h(utc_when(item.get('timestamp', ''), 'dts'))}">{h(utc_when(item.get('timestamp', '')))}</span>
        <span class="audit-event">{h(item.get('event', ''))}</span><span class="audit-target">{h(item.get('target', ''))}</span>{f'<span class="audit-actor">{icon("users",13)}{h(item["actor"])}</span>' if item.get('actor') else ''}</li>'''
        for item in result.get('entries', []))
    page_no, pages = int(result.get('page', 1)), int(result.get('pages', 1))
    pager = (f'<nav class="audit-pager" aria-label="{h(t("audit_pages"))}">'
             + (f'<a class="btn btn-secondary btn-small" href="{h(keep(page=page_no - 1))}">← {h(t("audit_newer"))}</a>' if page_no > 1 else '')
             + f'<span>{h(t("audit_page").format(page=page_no, pages=pages, total=result.get("total", 0)))}</span>'
             + (f'<a class="btn btn-secondary btn-small" href="{h(keep(page=page_no + 1))}">{h(t("audit_older"))} →</a>' if page_no < pages else '')
             + '</nav>')
    return f'''<form class="logs-filter audit-filter" method="get" action="/maintenance">
        <input type="hidden" name="tab" value="audit">
        <label><span>{h(t('audit_event'))}</span><select name="event"><option value="">{h(t('audit_all_events'))}</option>{events}</select></label>
        <label><span>{h(t('audit_since'))}</span><input type="date" name="since" value="{h(query['since'])}"></label>
        <label><span>{h(t('audit_until'))}</span><input type="date" name="until" value="{h(query['until'])}"></label>
        <label class="logs-search"><span>{h(t('logs_search'))}</span><input name="query" value="{h(query['query'])}" maxlength="80" autocomplete="off"></label>
        <div class="logs-buttons"><button class="btn btn-primary" type="submit">{icon('search', 16)}{h(t('logs_show'))}</button>
        <button class="btn btn-secondary" type="submit" formaction="/maintenance/audit.csv">{icon('download', 16)}CSV</button></div>
      </form>
      <ol class="audit-entries">{rows or '<li class="empty-state">' + h(t('audit_empty')) + '</li>'}</ol>{pager}'''


def sessions_section(request, name, t, lang):
    try: data = control(request, 'sessions', {'name': name, 'limit': 50})
    except RuntimeError: return ''
    items = data.get('sessions', [])
    if not data.get('history') and not items:
        return (f'<section class="card detail-card client-sessions"><div class="section-title"><h2>{icon("clock", 20)}{h(t("sessions_title"))}</h2></div>'
                f'<p class="info-line">{h(t("sessions_off"))} <a href="/maintenance?tab=connections">{h(t("sessions_enable"))}</a></p></section>')
    now = time.time()
    rows = ''
    for item in items:
        active = not item.get('ended')
        end = int(item.get('ended') or item.get('last_seen') or 0)
        rows += (f'<tr><td>{h(utc_minute(item.get("started")))}</td>'
                 f'<td>{h(t("sessions_now")) if active else h(utc_minute(end))}</td>'
                 f'<td>{h(duration_text((now if active else end) - int(item.get("started") or 0), lang))}</td>'
                 f'<td class="mono">{h(item.get("address") or "—")}</td>'
                 f'<td>{h(human_size(int(item.get("rx") or 0) + int(item.get("tx") or 0)))}</td></tr>')
    table = (f'<div class="table-scroll sessions-table"><table><thead><tr><th>{h(t("sessions_start"))}</th><th>{h(t("sessions_end"))}</th>'
             f'<th>{h(t("sessions_length"))}</th><th>{h(t("sessions_address"))}</th><th>{h(t("sessions_traffic"))}</th></tr></thead>'
             f'<tbody>{rows}</tbody></table></div>') if rows else f'<p class="info-line">{h(t("sessions_empty"))}</p>'
    note = t('sessions_note').format(days=data.get('retention_days', 30)) + (' ' + t('sessions_paused') if not data.get('history') else '')
    return (f'<section class="card detail-card client-sessions"><div class="section-title"><h2>{icon("clock", 20)}{h(t("sessions_title"))}</h2></div>'
            f'<p class="info-line">{h(note)}</p>{table}</section>')


# ---------------------------------------------------------------- 0.16: update and rollback from the panel
RELEASE_NOTES_HEADS = {'en': "What's new", 'ru': 'Что нового'}


def release_notes_text(body, lang='en', limit=4000):
    """GitHub release notes as plain text: no markup reaches the page. 1.0.3: the release text holds
    "What's new" and "Что нового"; only the panel's language is shown (the whole text otherwise)."""
    text = re.sub(r'\r\n?', '\n', str(body or '')).strip()
    head = RELEASE_NOTES_HEADS.get(lang)
    match = head and re.search(rf'^##\s*{re.escape(head)}\s*\n(.*?)(?=^##\s|\Z)', text, re.M | re.S)
    if match and match.group(1).strip():
        text = match.group(1).strip()
    text = re.sub(r'^#{1,6}\s*', '', text, flags=re.M)
    text = re.sub(r'\*\*(.+?)\*\*', r'\1', text)
    text = re.sub(r'`([^`]+)`', r'\1', text)
    text = re.sub(r'\[([^\]]+)\]\((https?://[^)]+)\)', r'\1', text)
    return text[:limit] + ('…' if len(text) > limit else '')


def release_parts(item):
    """1.27.2: a release also tells about the versions before it that never got one, each under "### X.Y.Z"."""
    body = re.sub(r'\r\n?', '\n', str(item.get('body') or ''))
    own, skipped = [], {}
    for block in re.split(r'(?m)^(?=## )', body):
        head = block.split('\n', 1)[0]
        first, *rest = re.split(r'(?m)^### (\d+\.\d+\.\d+)[ \t]*$', block)
        own.append(first)
        for name, text in zip(rest[::2], rest[1::2]): skipped[name] = skipped.get(name, '') + head + '\n' + text.strip() + '\n\n'
    return [dict(item, body=''.join(own)) if skipped else item, *(dict(tag='v' + name, body=text) for name, text in skipped.items())]


def release_range(version, newer, t, lang):
    start, end = _version_tuple(version), _version_tuple(newer)
    dev = _latest.get('dev') if newer.startswith('dev-') else None
    history = _latest.get('history', {})
    releases = [history[v] for v in sorted(history, reverse=True) if start and end and start < v <= end]
    if dev: releases = [dev]
    elif not releases or releases[0]['tag'] != newer:
        releases = [dict(tag=newer, body=_latest.get('body'))]
    told = {item['tag'] for item in releases}
    releases = [part for item in releases for i, part in enumerate(release_parts(item))
                if not i or part['tag'] not in told and start and _version_tuple(part['tag']) > start]
    rows = []
    for i, item in enumerate(releases):
        notes = (release_notes_text(item['body'], lang, limit=65536) if item.get('body') is not None
                 else release_notes_text(_latest.get('body'), lang))
        date = item.get('date', '')
        if re.fullmatch(r'\d{4}-\d\d-\d\d', date):
            date = '.'.join(reversed(date.split('-'))) if lang == 'ru' else date
        else:
            date = ''
        lines = re.split(r'(?m)^[-*] ', notes)
        bullets = [x.strip() for x in lines if x.strip()]
        first = bullets[0].splitlines()[0] if bullets else t('rel_empty')
        title = first.split('. ')[0].rstrip('.:') if len(bullets)>1 else ''
        if len(title) > 85:
            title = title[:82].rsplit(' ', 1)[0] + '…'
        body = ''.join(f'<li>{h(line)}</li>' for line in bullets) or f'<li>{h(t("rel_empty"))}</li>'
        rows.append(f'<details{" open" if not i else ""}><summary>{icon("chevron-right",14)}'
                    f'<b class="mono">{h(item["tag"])}</b><span>{h(title)}</span><small>{h(date)}</small>'
                    f'</summary><ul>{body}</ul></details>')
    warning = f'<p class="info-line">{h(t("rel_partial"))}</p>' if _latest.get('partial') else ''
    return (f'<div class="release-range"><div class="link-row"><span><b>{h(RELEASE_NOTES_HEADS[lang])}</b> · '
            f'{h(t("rel_after").format(version=version, count=len(rows)))}</span>'
            f'<button type="button" class="quiet-link" id="release-toggle" data-open="{h(t("rel_open"))}" '
            f'data-close="{h(t("rel_close"))}" hidden>{h(t("rel_open"))}</button></div>{warning}'
            f'<div class="release-list">{"".join(rows)}</div></div>')


HEALTH_ICONS = {'vpn': 'shield', 'clients': 'users', 'routes': 'activity', 'rules': 'lock', 'dns': 'shield', 'panel': 'home', 'services': 'cpu', 'files': 'archive'}


def health_note(item, t):
    key, level = item['key'], item['level']
    if level == 'off': return t('uh_off')
    if level == 'bad': return t('uh_n_' + key)
    if level == 'same': return t('uh_same')
    if key == 'clients': return t('uh_y_clients').format(n=item.get('total', 0), online=item.get('online', 0), before=item.get('online_before', 0))
    if key == 'panel': return t('uh_y_panel' if item.get('https') else 'uh_y_panel_local')
    return t('uh_y_' + key).format(n=item.get('total', 0))


def health_card(request, status, t):
    """1.28: is everything as it was before the last update? Shown until the next one; the details of what is in order are folded."""
    found = status.get('health') or {}
    items = [x for x in found.get('items') or [] if isinstance(x, dict) and x.get('key') in HEALTH_ICONS and x.get('level') in ('ok', 'bad', 'same', 'off')]
    if not items or status.get('running'): return ''
    bad = [x for x in items if x['level'] == 'bad']
    rows = ''
    for x in items:
        names = ''.join(f'<code>{h(n)}</code>' for n in x.get('names', []))
        if x.get('count', 0) > len(x.get('names', [])): names += f'<small>{h(t("uh_more").format(n=x["count"] - len(x["names"])))}</small>'
        rows += (f'<li class="is-{x["level"]}">{icon(HEALTH_ICONS[x["key"]], 18)}<div><strong>{h(t("uh_" + x["key"]))}</strong><span>{h(health_note(x, t))}</span>'
                 + (f'<div class="health-names">{names}</div>' if names else '') + f'</div><b>{h(t("uh_l_" + x["level"]))}</b></li>')
    way = f'v{found.get("from") or "?"} → v{found.get("to") or "?"}'
    when = page_when(int(found.get('again') or found.get('at') or 0))
    title = t('uh_rollback' if found.get('action') == 'rollback' else 'uh_title')
    buttons = (f'<div class="health-foot"><p class="info-line">{h(t("uh_hint"))}</p><form method="post" action="/maintenance/update/recheck">{csrf(request)}'
               f'<button class="btn btn-secondary" type="submit">{icon("restart", 16)}{h(t("uh_again"))}</button></form>'
               f'<a class="btn btn-secondary" href="/maintenance?tab=rollback">{icon("clock", 16)}{h(t("uh_back"))}</a></div>') if bad else ''
    return (f'<section class="maint-form-panel update-health" id="update-health"><header><div><h3>{icon("activity", 18)}{h(title)}</h3><small class="mono">{h(way)} · {h(when)}</small></div>'
            f'<span class="update-state is-{"failed" if bad else "ok"}">{h(t("uh_bad").format(n=len(bad)) if bad else t("uh_ok"))}</span></header><ul>{rows}</ul>{buttons}</section>')


def update_tab(request, t, lang, part='version'):
    status = ctl('update-status')
    state = status.get('state') or {}
    version = status.get('version') or panel_version()
    for _ in range(40):                                # a check has just started: wait a little for its answer
        if not _latest['busy']: break
        time.sleep(.1)
    newer = newer_release()
    running = bool(status.get('running'))
    notice = ''
    if request.query_params.get('checked') == '1':
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>'
                  f'{h(t("update_checked_new").format(version=newer) if newer else t("update_checked_none"))}</span></p>')
    elif request.query_params.get('channel') in RELEASE_CHANNELS:
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("ch_saved_" + release_settings()["channel"]))}</span></p>'
    elif request.query_params.get('saved') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("rc_saved"))}</span></p>'
    elif request.query_params.get('checked') == '0' or request.query_params.get('channel') == 'unknown':
        notice = f'<p class="bulk-notice is-warn" role="status">{icon("alert",16)}<span>{h(t("update_check_failed"))}</span></p>'
    elif request.query_params.get('snapshot') == 'keep' and request.query_params.get('n', '').isdigit():
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>'
                  f'{h(t("update_snap_keep_saved").format(n=int(request.query_params["n"])))}</span></p>')
    elif request.query_params.get('snapshot') == 'deleted':
        many = request.query_params.get('n', '1')
        text = t('update_snap_deleted_n').format(n=int(many)) if many.isdigit() and int(many) > 1 else t('update_snap_deleted')
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(text)}</span></p>'
    check = (f'<form method="post" action="/maintenance/update/check" class="inline">{csrf(request)}'
             f'<button class="btn btn-secondary btn-small" type="submit"{" disabled" if running else ""}>{icon("restart",15)}{h(t("update_check"))}</button></form>')
    dev = _latest.get('dev') if release_settings()['channel'] == 'dev' else None
    build = int(status.get('build') or 0)
    known = f'v{".".join(map(str, dev["version"]))} · {dev["tag"]}' if dev and (newer or '').startswith('dev-') or dev and not newer and build else _latest.get('tag') or ''
    head = (f'<section class="maint-form-panel update-card"><div class="update-versions">'
            f'<div><span class="update-label">{h(t("update_installed"))}</span><strong class="mono">{h(version_label(version or "?", build))}</strong></div>'
            f'<div><span class="update-label">{h(t("update_latest"))}</span><strong class="mono">{h(known or "—")}</strong>'
            '</div>'
            f'<div class="update-check">{check}</div></div>')
    if not status.get('available'):
        unavailable = f'<p class="info-line">{icon("info",14)}<span>{h(t("update_unavailable"))}</span></p></section>'
        if part == 'rollback':                                      # no updater, so no snapshots either
            return notice + '<section class="maint-form-panel update-card">' + unavailable
        return notice + head + unavailable + channel_form(request, t) + release_form(request, t) + module_card(request, t)   # 1.1: the module has its own updater
    if newer:
        url = (dev['url'] if newer.startswith('dev-') else _latest.get('url')) or f'https://github.com/{REPOSITORY}/releases/tag/{newer}'
        head += (f'<div class="update-new"><h3>{icon("arrow-up",18)}{h(t("update_available").format(version=newer))}</h3>'
                 + release_range(version, newer, t, lang)
                 + f'<p><a href="{h(url)}" target="_blank" rel="noopener noreferrer">{h(t("update_notes_link"))}</a></p>'
                 f'<form method="post" action="/maintenance/update" class="update-form" data-confirm-op="update-start" data-confirm="{h(t("update_confirm").format(version=newer))}">{csrf(request)}'
                 f'<input type="hidden" name="action" value="update"><input type="hidden" name="target" value="{h(newer)}">'
                 f'<label class="field"><span>{h(t("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'
                 f'<button class="btn btn-primary" type="submit"{" disabled" if running else ""}>{icon("arrow-up",16)}{h(t("update_button").format(version=newer))}</button></form>'
                 f'<p class="info-line">{h(t("update_how"))}</p></div>')
    elif build and release_settings()['channel'] == 'stable':        # ahead of the releases: nothing to go to yet
        head += f'<p class="info-line">{icon("info",14)}<span>{h(t("ch_ahead").format(build=f"dev-{build}", version=version))}</span></p>'
        back = release_back()
        if back:
            head += (f'<div class="update-new"><h3>{icon("restart",18)}{h(t("ch_back_title").format(version=back))}</h3><p>{h(t("ch_back_hint"))}</p>'
                     f'<form method="post" action="/maintenance/update" class="update-form" data-confirm-op="update-start" data-confirm="{h(t("ch_back_confirm").format(version=back))}">{csrf(request)}'
                     f'<input type="hidden" name="action" value="return"><input type="hidden" name="target" value="{h(back)}">'
                     f'<label class="field"><span>{h(t("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'
                     f'<button class="btn btn-primary" type="submit"{" disabled" if running else ""}>{icon("restart",16)}{h(t("ch_back_button").format(version=back))}</button></form></div>')
    else:
        head += f'<p class="update-latest-ok">{icon("check",16)}<span>{h(t("update_none"))}</span></p>'
    health = health_card(request, status, t)
    # 1.28: what is wrong comes first; "everything in place" stands under the version.
    wrong = 'update-state is-failed' in health
    head = (health if wrong else '') + head + '</section>' + ('' if wrong else health) + channel_form(request, t) + release_form(request, t) + module_card(request, t)
    # Progress of the last run (live while it runs: the page asks for it every two seconds).
    progress = ''
    if state:
        label = {'running': 'update_running', 'ok': 'update_ok', 'failed': 'update_failed'}.get(state.get('status'), 'update_running')
        what = (t('update_what_update').format(target=state.get('target', '')) if state.get('action') == 'update'
                else t('update_what_rollback').format(target=state.get('target', '')))
        progress = (f'<section class="maint-form-panel update-progress" id="update-progress" data-update-status="{h(state.get("status",""))}"'
                    f' data-update-version="{h(version_label(version, build))}" data-update-running="{"1" if running else "0"}"'
                    f' data-text-restarting="{h(t("update_restarting"))}" data-text-ok="{h(t("update_ok"))}"'
                    f' data-text-failed="{h(t("update_failed"))}" data-text-running="{h(t("update_running"))}">'
                    f'<header><h3>{icon("activity",18)}{h(what)}</h3><span class="update-state is-{h(state.get("status",""))}" data-update-label>{h(t(label))}</span></header>'
                    f'<p class="info-line" data-update-times>{h(utc_when(state.get("started","")))}{" → " + h(utc_when(state.get("finished",""))) if state.get("finished") else ""}</p>'
                    f'<pre class="update-log" id="update-log" tabindex="0">{h(status.get("log",""))}</pre>'
                    f'<p class="update-reload" hidden data-update-reload><a class="btn btn-primary" href="/maintenance?tab=update">{h(t("update_reload"))}</a></p>'
                    f'</section>')
    usable = [x for x in status.get('snapshots', []) if x.get('usable')]
    # One small form per snapshot for deleting it; the buttons sit in the rows and point at them.
    deletes = ''.join(f'<form method="post" action="/maintenance/update/snapshot-delete" id="snapdel-{n}" class="snapshot-delete-form" '
                      f'data-confirm-op="snapshot-delete" data-confirm="{h(t("update_snap_delete_confirm").format(version=item.get("version") or "?"))}">{csrf(request)}{confirm_field(t)}'
                      f'<input type="hidden" name="name" value="{h(item["name"])}"></form>'
                      for n, item in enumerate(status.get('snapshots', [])))
    partial = [(n, x) for n, x in enumerate(status.get('snapshots', [])) if not x.get('usable')]
    snaps = status.get('snapshots', [])
    keep = int(status.get('keep') or 5)
    # 0.38: how many snapshots to keep (1-20); extra ones go at the next update.
    keep_options = ''.join(f'<option value="{n}"{" selected" if n == keep else ""}>{n}</option>' for n in (1, 2, 3, 4, 5, 7, 10, 15, 20))
    if keep not in (1, 2, 3, 4, 5, 7, 10, 15, 20): keep_options = f'<option value="{keep}" selected>{keep}</option>' + keep_options
    keep_form = (f'<form method="post" action="/maintenance/update/snapshot-keep" class="snap-keep">{csrf(request)}'
                 f'<div class="snap-keep-text"><strong>{h(t("update_snap_keep"))}</strong><small>{h(t("update_snap_keep_hint"))}</small></div>'
                 f'<label class="field snap-keep-field"><span class="sr-only">{h(t("update_snap_keep"))}</span><select name="keep">{keep_options}</select></label>'
                 f'<button class="btn btn-secondary" type="submit">{icon("check",16)}{h(t("save"))}</button></form>')
    many = ''
    if len(snaps) > 1:
        # 0.37: several snapshots at once, in a dialog with tick boxes.
        ticks = ''.join(
            f'<label class="snap-pick"><input type="checkbox" name="name" value="{h(item["name"])}" data-snap-pick>'
            f'<strong class="mono">{h("v" + item["version"] if item.get("usable") and item.get("version") else t("update_snap_partial"))}</strong>'
            f'<small class="mono">{h(utc_when(item.get("created","")))} UTC</small></label>' for item in snaps)
        many = (f'<button class="btn btn-secondary snap-many" type="button" data-modal-open="snap-delete-many"{" disabled" if running else ""}>'
                f'{icon("trash",15)}{h(t("update_snap_many"))}</button>'
                f'<dialog id="snap-delete-many" class="awg-modal awg-modal-small">'
                f'<div class="modal-header"><h2>{icon("trash",20)}{h(t("update_snap_many_title"))}</h2>'
                f'<button type="button" class="icon-btn modal-close" aria-label="{h(t("close_window"))}">{icon("x",20)}</button></div>'
                f'<div class="modal-body"><form method="post" action="/maintenance/update/snapshot-delete" class="snap-many-form" data-snap-many '
                f'data-confirm-op="snapshot-delete" data-confirm="{h(t("update_snap_many_confirm"))}">{csrf(request)}{confirm_field(t)}'
                f'<label class="check-field snap-all"><input type="checkbox" data-snap-all><span>{h(t("update_snap_all"))}</span></label>'
                f'<div class="snap-picks">{ticks}</div>'
                f'<p class="info-line">{icon("info",14)}<span>{h(t("update_snap_many_hint"))}</span></p>'
                f'<div class="modal-footer"><button class="btn btn-danger" type="submit" disabled data-snap-submit data-label="{h(t("update_snap_many_run"))}">'
                f'{icon("trash",16)}<span>{h(t("update_snap_many_run").format(n=0))}</span></button></div></form></div></dialog>')
    if usable:
        rows = ''
        for index, item in enumerate(usable):
            n = status['snapshots'].index(item)
            why = (t('update_snap_before').format(version=item.get('to', '')) if item.get('reason') == 'upgrade' and item.get('to')
                   else t('update_snap_rollback') if str(item.get('reason', '')).startswith('before rollback') else item.get('reason', ''))
            rows += (f'<div class="update-snapshot-row"><label class="update-snapshot"><input type="radio" name="target" value="{h(item["name"])}"{" checked" if index == 0 else ""}>'
                     f'<strong class="mono">v{h(item.get("version",""))}{h(" · " + item["build"] if item.get("build") else "")}</strong><span>{h(why)}</span>'
                     f'<small class="mono">{h(utc_when(item.get("created","")))} UTC</small></label>'
                     f'<button class="icon-btn snapshot-delete" type="submit" form="snapdel-{n}" title="{h(t("update_snap_delete"))}" '
                     f'aria-label="{h(t("update_snap_delete"))}: v{h(item.get("version",""))}"{" disabled" if running else ""}>{icon("trash",16)}</button></div>')
        rows += ''.join(f'<div class="update-snapshot-row is-partial"><span class="update-snapshot"><span>{h(t("update_snap_partial"))}</span>'
                        f'<small class="mono">{h(utc_when(item.get("created","")))} UTC</small></span>'
                        f'<button class="icon-btn snapshot-delete" type="submit" form="snapdel-{n}" title="{h(t("update_snap_delete"))}" '
                        f'aria-label="{h(t("update_snap_delete"))}"{" disabled" if running else ""}>{icon("trash",16)}</button></div>'
                        for n, item in partial)
        rollback = (f'<section class="maint-form-panel update-rollback"><h3>{icon("restart",18)}{h(t("update_rollback_title"))}</h3>'
                    f'<p class="info-line">{h(t("update_rollback_hint").format(n=keep))}</p>'
                    f'<form method="post" action="/maintenance/update" data-confirm-op="update-start" data-confirm="{h(t("update_rollback_confirm"))}">{csrf(request)}'
                    f'<input type="hidden" name="action" value="rollback"><div class="update-snapshots">{rows}</div>'
                    f'<label class="field"><span>{h(t("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'
                    f'<button class="btn btn-secondary" type="submit"{" disabled" if running else ""}>{icon("restart",16)}{h(t("update_rollback_button"))}</button>'
                    f'</form>{deletes}<div class="snap-foot"><p class="info-line">{icon("info",14)}<span>{h(t("update_snap_delete_hint"))}</span></p>'
                    f'{many}</div>{keep_form}</section>')
    else:
        leftovers = ''.join(f'<div class="update-snapshot-row is-partial"><span class="update-snapshot"><span>{h(t("update_snap_partial"))}</span>'
                            f'<small class="mono">{h(utc_when(item.get("created","")))} UTC</small></span>'
                            f'<button class="icon-btn snapshot-delete" type="submit" form="snapdel-{n}" title="{h(t("update_snap_delete"))}" '
                            f'aria-label="{h(t("update_snap_delete"))}">{icon("trash",16)}</button></div>' for n, item in partial)
        rollback = (f'<section class="maint-form-panel update-rollback"><h3>{icon("restart",18)}{h(t("update_rollback_title"))}</h3>'
                    f'<p class="info-line">{h(t("update_rollback_none"))}</p>'
                    + (f'<div class="update-snapshots">{leftovers}</div>{deletes}<div class="snap-foot">{many}</div>' if leftovers else '') + keep_form + '</section>')
    return notice + (rollback if part == 'rollback' else head + progress)


@app.post('/maintenance/update/snapshot-keep')
async def snapshot_keep_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    keep = str(form.get('keep', ''))
    if not keep.isdigit() or not 1 <= int(keep) <= 20: raise HTTPException(422)
    try: ctl('snapshot-keep', {'keep': int(keep)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse(f'/maintenance?tab=rollback&snapshot=keep&n={int(keep)}', status_code=303)


@app.post('/maintenance/update/snapshot-delete')
async def snapshot_delete_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    names = [str(x) for x in form.getlist('name')]
    if not 1 <= len(names) <= 20 or any(not re.fullmatch(r'awg31-upgrade\.[A-Za-z0-9_.-]{4,64}', n) for n in names): raise HTTPException(422)
    # One trash button sends one name; the dialog "delete several" (0.37) sends the ticked ones.
    try: ctl('snapshot-delete', {**({'name': names[0]} if len(names) == 1 else {'names': names}), 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=rollback&snapshot=deleted' + (f'&n={len(names)}' if len(names) > 1 else ''), status_code=303)


@app.post('/maintenance/update/recheck')
async def update_recheck_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    from starlette.concurrency import run_in_threadpool             # the check asks this panel whether it answers
    try: await run_in_threadpool(ctl, 'update-recheck', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=update')
    return RedirectResponse('/maintenance?tab=update#update-health', status_code=303)


@app.post('/maintenance/update/check')
async def update_check(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    from starlette.concurrency import run_in_threadpool
    ok = await run_in_threadpool(_fetch_latest_release, force=True)
    _latest['tried'] = time.time()
    return RedirectResponse('/maintenance?tab=update&checked=' + ('1' if ok else '0'), status_code=303)


def module_card(request, t):
    """1.1: the AmneziaWG kernel module: loaded and pinned versions, the update with its progress."""
    try: status = ctl('module-status')
    except RuntimeError: return ''
    if not status.get('available') or not status.get('loaded'): return ''
    loaded, pinned, state = status.get('loaded', ''), status.get('pinned', ''), status.get('state') or {}
    running, due = bool(status.get('running')), bool(status.get('due'))
    card = (f'<section class="maint-form-panel module-card" id="module-update"><h3>{icon("cpu",18)}{h(t("module_title"))}</h3>'
            f'<div class="update-versions"><div><span class="update-label">{h(t("module_loaded"))}</span><strong class="mono">{h(loaded)}</strong></div>'
            f'<div><span class="update-label">{h(t("module_pinned"))}</span><strong class="mono">{h(pinned or "—")}</strong></div></div>')
    log = f'<pre class="update-log">{h(status.get("log", ""))}</pre>' if status.get('log') else ''
    if running:
        card += (f'<div class="module-wait" data-module-wait><p class="update-state is-running">{icon("activity",16)}<span>{h(t("module_running"))}</span></p>'
                 f'<p class="info-line">{h(t("module_running_hint"))}</p>{log}</div>')
    elif state.get('state') == 'failed':
        card += (f'<p class="bulk-notice is-warn" role="status">{icon("alert",16)}<span>{h(t("module_failed"))} '
                 f'{h(controller_message(lang_of(request), state.get("message", "")))}</span></p>{log}')
    elif state.get('state') == 'done' and not due:
        card += f'<p class="update-latest-ok">{icon("check",16)}<span>{h(t("module_done").format(version=loaded))}</span></p>'
    if due and not running:
        card += (f'<div class="update-new module-new"><h4>{icon("arrow-up",16)}{h(t("module_available").format(version=pinned))}</h4>'
                 f'<p class="info-line">{h(t("module_what"))}</p>'
                 f'<form method="post" action="/maintenance/module-update" class="update-form" data-confirm-op="module-update-start" data-confirm="{h(t("module_confirm"))}">{csrf(request)}'
                 f'<label class="field"><span>{h(t("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'
                 f'<button class="btn btn-primary" type="submit">{icon("arrow-up",16)}{h(t("module_button"))}</button></form>'
                 f'<p class="info-line">{h(t("module_how"))}</p></div>')
    elif not due and state.get('state') != 'done':
        card += f'<p class="update-latest-ok">{icon("check",16)}<span>{h(t("module_current"))}</span></p>'
    return card + '</section>'


@app.post('/maintenance/module-update')
async def module_update_route(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try:
        ctl('module-update-start', {'password': str(form.get('password', '')), 'lang': lang_of(request)})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=update')
    return RedirectResponse('/maintenance?tab=update#module-update', status_code=303)


@app.get('/api/module-status')
def module_status_api(request: Request):
    require_auth(request)
    try: status = ctl('module-status')
    except RuntimeError as exc: return JSONResponse({'error': controller_message(lang_of(request), exc)}, status_code=400)
    return JSONResponse({'running': bool(status.get('running')), 'loaded': status.get('loaded', ''), 'log': status.get('log', ''),
                         'state': status.get('state') or {}}, headers={'Cache-Control': 'no-store'})


@app.post('/maintenance/update')
async def update_start_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    action = str(form.get('action', ''))
    target = str(form.get('target', ''))
    if action not in ('update', 'return', 'rollback') or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+|dev-[1-9][0-9]{0,6}|awg31-upgrade\.[A-Za-z0-9_.-]{4,64}', target):
        raise HTTPException(422)
    try:
        ctl('update-start', {'action': action, 'target': target, 'password': str(form.get('password', ''))})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=update', status_code=303)


@app.get('/api/update-status')
def update_status_api(request: Request):
    require_auth(request)
    try: status = ctl('update-status')
    except RuntimeError as exc: return JSONResponse({'error': controller_message(lang_of(request), exc)}, status_code=400)
    return JSONResponse({'state': status.get('state') or {}, 'running': bool(status.get('running')),
                         'log': status.get('log', ''), 'version': version_label(status.get('version', ''), int(status.get('build') or 0))},
                        headers={'Cache-Control': 'no-store'})


@app.post('/maintenance/logs/settings')
async def logs_settings(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('logging-set', {'history': form.get('history') == '1', 'retention_days': str(form.get('retention_days', '30')),
                             'masking': str(form.get('masking', 'partial')),
                             'traffic_days': str(form.get('traffic_days', '32')),
                             'client_traffic_days': str(form.get('client_traffic_days', '62'))})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=connections', status_code=303)


@app.post('/maintenance/logs/debug')
async def logs_debug(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('handshake-debug', {'enable': form.get('enable') == '1'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=debug', status_code=303)


@app.post('/maintenance/logs/report')
async def logs_report(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: report = ctl('support-report', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    name = str(report.get('name', ''))
    if not re.fullmatch(r'awg31-support-[0-9]{8}T[0-9]{6}Z\.tar\.gz', name): raise HTTPException(500, detail='Invalid report')
    return Response(base64.b64decode(report.get('data', '')), media_type='application/gzip',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})


@app.get('/maintenance/audit.csv')
def audit_csv(request: Request):
    require_auth(request)
    import csv
    params = request.query_params
    query = {'event': params.get('event', ''), 'since': params.get('since', '')[:10], 'until': params.get('until', '')[:10],
             'query': params.get('query', '')[:80], 'size': 1000}
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(['timestamp', 'event', 'target', 'account'])
    try:
        page_no = 1
        while page_no <= 50:                       # at most 50 000 rows
            result = ctl('audit-search', {**query, 'page': page_no})
            for item in result.get('entries', []):
                target = str(item.get('target', ''))
                if target[:1] in '=+-@': target = "'" + target   # no formulas when opened in a spreadsheet
                writer.writerow([item.get('timestamp', ''), item.get('event', ''), target, item.get('actor', '')])
            if page_no >= int(result.get('pages', 1)): break
            page_no += 1
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    name = f"awg31-audit-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.csv"
    return Response(out.getvalue(), media_type='text/csv; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})
