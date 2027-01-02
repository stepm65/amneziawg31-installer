# 1.26: search over the whole panel (Ctrl+K): sections, settings, servers and clients. The list is made for the one who
# asks and holds only what that person can open; panel.js looks through it in the browser.
FINDER_SETTINGS = {'connect': 'fd_w_connect', 'access': 'fd_w_access', 'obf': 'fd_w_obf', 'rotate': 'fd_w_rotate', 'guard': 'fd_w_guard', 'new': 'fd_w_new', 'history': 'fd_w_versions'}
FINDER_MAINT = {'diagnostics': 'fd_w_diag', 'metrics': 'fd_w_metrics', 'backups': 'fd_w_backup', 'backup-schedule': 'fd_w_backup', 'backup-encryption': 'fd_w_encrypt', 'restore': 'fd_w_backup',
                'profiles': 'fd_w_move', 'import': 'fd_w_move', 'templates': 'fd_w_routes', 'service-sets': 'fd_w_routes', 'lists': 'fd_w_routes', 'security': 'fd_w_password',
                'sessions': 'fd_w_sessions', 'panel-allow': 'fd_w_allow', 'accounts': 'fd_w_accounts', 'telegram': 'fd_w_bot', 'telegram-requests': 'fd_w_bot', 'telegram-broadcast': 'fd_w_bot',
                'audit': 'fd_w_logs', 'logs': 'fd_w_logs', 'connections': 'fd_w_logs', 'debug': 'fd_w_debug', 'log-storage': 'fd_w_logs', 'log-forward': 'fd_w_syslog',
                'update': 'fd_w_update', 'rollback': 'fd_w_update'}


def finder_box(request, lang):
    """The button in the top bar and the empty dialog; the list is asked for when it is first opened."""
    t = lambda key: h(tr(lang, key))
    return (f'<button type="button" class="finder-open" data-finder aria-label="{t("fd_title")}" title="{t("fd_title")} · Ctrl+K">{icon("search", 17)}<span>{t("fd_open")}</span><kbd>Ctrl K</kbd></button>'
            f'<dialog id="finder" class="finder" aria-label="{t("fd_title")}" data-url="/api/finder" data-none="{t("fd_none")}" data-fail="{t("fd_fail")}">'
            f'<div class="finder-line">{icon("search", 20)}<input type="search" class="finder-input" role="combobox" aria-expanded="true" aria-controls="finder-list" aria-autocomplete="list" '
            f'aria-label="{t("fd_title")}" placeholder="{t("fd_hint")}" autocomplete="off" spellcheck="false" maxlength="64">'
            f'<button type="button" class="icon-btn" data-finder-close aria-label="{t("close_window")}">{icon("x", 20)}</button></div>'
            f'<ul class="finder-list" id="finder-list" role="listbox" aria-label="{t("fd_title")}"></ul><p class="finder-none" role="status" hidden></p></dialog>')


def finder_items(request):
    lang, admin = lang_of(request), is_admin(request)
    t = lambda key: tr(lang, key)
    found = []

    def add(title, note, url, *words):
        found.append(dict(t=str(title), n=str(note), u=url, w=' '.join(str(w) for w in words if w)))

    def named(key, note, url, *words):
        """A thing of the panel itself: found by its name and words in both languages."""
        add(t(key), note, url, *(TEXT[code].get(k, '') for code in TEXT for k in (key, *words)))
    if is_manager():
        manager_finder(request, add, named)
        for _, group, _, parts in MAINT_GROUPS:
            for key, label in parts:
                if (admin or key in VIEWER_TABS) and key not in MANAGER_HIDDEN_TABS: named(label, f'{t("nav_maintenance_short")} · {t(group)}', f'/maintenance?tab={key}#part-{key}', FINDER_MAINT.get(key, ''))
        return found
    named('nav_overview', '', '/', 'fd_w_load')
    named('home_tree', t('nav_overview'), '/?view=network')
    named('all_servers', '', '/servers')
    if admin: named('nav_monitoring', '', '/monitor')
    try: servers = [s for s in server_list() if SERVER_RE.fullmatch(s.get('interface', ''))]
    except RuntimeError: servers = []
    for s in servers: add(s['interface'], t('fd_server'), f'/servers/{s["interface"]}/overview', s.get('subnet'), s.get('port'), TEXT['ru']['fd_server'], TEXT['en']['fd_server'])
    named('wm_tab_map', t('all_servers'), '/servers?view=map')
    named('owners', '', '/owners')
    named('groups', '', '/groups')
    for name in groups_all().get('groups', []): add(name, t('group').lower(), '/groups?open=' + quote(name, safe='') + '#group')
    if admin:
        for key in ('overview', 'incidents', 'pairs', 'sites', 'reports', 'work', 'policy', 'service'):
            named('nx_' + key if key in ('pairs', 'sites') else 'mb_' + key, t('nav_monitoring'), '/monitor?view=' + key, 'fd_w_policy' if key == 'policy' else '')
    for _, group, _, parts in MAINT_GROUPS:
        for key, label in parts:
            if admin or key in VIEWER_TABS: named(label, f'{t("nav_maintenance_short")} · {t(group)}', f'/maintenance?tab={key}#part-{key}', FINDER_MAINT.get(key, ''))
    for s in servers:
        iface = s['interface']
        root = f'/servers/{iface}/'
        for key, label in (('clients', 'clients'), ('addresses', 'map_addresses'), ('network', 'map_network'), ('monitoring', 'traffic'), *((('ports', 'ports_tab'), ('dns', 'dns_tab')) if admin else ())):
            named(label, iface, root + key, {'ports': 'fd_w_ports', 'dns': 'fd_w_dns'}.get(key, ''))
        for key, _ in CONF_PARTS:
            if admin or key in ('connect', 'access'): named('set_part_' + key, f'{iface} · {t("fd_settings")}', f'{root}settings?part={key}#part-{key}', FINDER_SETTINGS.get(key, ''), 'fd_settings')
    for s in servers:
        try: clients = ctl('list', {'interface': s['interface']}).get('clients', [])
        except (RuntimeError, AttributeError): continue
        for c in clients:
            add(c.get('name', ''), ' · '.join(str(x) for x in (s['interface'], c.get('ip'), c.get('comment')) if x), f'/servers/{s["interface"]}/clients/{quote(str(c.get("name", "")), safe="")}',
                c.get('group_name'), c.get('routed_subnets'), t('fd_client'))
    try: owners = ctl('owners', {}).get('owners', []) if admin else []
    except (RuntimeError, AttributeError): owners = []
    for o in owners: add(o.get('name') or o.get('id', ''), t('fd_owner'), f'/owners/{quote(str(o.get("id", "")), safe="")}')
    return found


@app.get('/api/finder')
def finder_api(request: Request):
    require_auth(request)
    return JSONResponse({'items': finder_items(request)}, headers={'Cache-Control': 'no-store'})
