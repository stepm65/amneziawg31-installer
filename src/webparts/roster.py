# The table of clients: the page "Clients" shows it for every server, the page of a server for its own.
#
# Part of web.py (1.26): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


def add_client_dialogs(request, state, t, lang, owners_known, groups_known):
    return f'''<dialog id="add-client-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('plus',20)}{h(t('add_client'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients">{csrf(request)}
          <label class="field" for="client-name"><span>{h(t('client_name'))}</span>
          <input id="client-name" name="name" placeholder="{h(t('client_placeholder'))}"
          pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="32" required autofocus></label>
          <label class="field" for="new-client-ip"><span>{h(t('peer_address'))}</span>
          <input id="new-client-ip" name="ip" type="text" inputmode="decimal" autocomplete="off" maxlength="15"
          value="{h(request.query_params.get('new_ip','')[:15])}" placeholder="{h(t('map_auto'))}">
          <small>{h(state['subnet'])} · {h(t('map_optional'))}</small></label>
          {mask_field(state, t)}
          <div class="peer-network-options">
            <label class="field" for="routed-subnets-new"><span>{h(t('peer_routes'))}</span>
            <textarea id="routed-subnets-new" name="routed_subnets" rows="2" placeholder="192.168.50.0/24"></textarea>
            <small>{h(t('peer_routes_hint'))}</small></label>
            <div class="fields-grid">
              {form_field('comment','',t('comment'),required=False,field_id='new-comment')}
              {expiry_field('', 'new-expires', lang)}
              {form_field('quota_gib','0',t('quota'),required=False,field_id='new-quota')}
              {owner_select(owners_known, '', 'new-owner', lang)}
              {policy_extra_fields({'_lang':lang, '_groups':groups_known}, 'new')}
            </div>
            <label class="check-field"><input type="checkbox" name="owner_export" value="1"><span>{h(t('owner_export'))}</span></label>
            {cps_block('new', *mask_defaults(state), lang)}
          </div>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('plus',16)}{h(t('add_client_submit'))}</button></div>
          </form>
          </div>
        </dialog>

        <!-- Batch create modal -->
        <dialog id="batch-client-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('users',20)}{h(t('batch_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" data-batch-download method="post" action="/servers/{h(state['interface'])}/clients/batch">{csrf(request)}
          <p class="info-line">{h(t('batch_hint'))}</p>
          <div class="fields-grid">
            <label class="field" for="batch-prefix"><span>{h(t('batch_prefix'))}</span>
            <input id="batch-prefix" name="prefix" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="27" required></label>
            {form_field('count','5',t('batch_count'),field_id='batch-count')}
            {form_field('start','1',t('batch_start'),field_id='batch-start')}
            {expiry_field('', 'batch-expires', lang)}
            {form_field('quota_gib','0',t('quota'),required=False,field_id='batch-quota')}
            {policy_extra_fields({'_lang':lang, '_groups':groups_known}, 'batch')}
          </div>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('download',16)}{h(t('batch_create'))}</button></div>
          </form>
          </div>
        </dialog>'''


def client_table(request, states, t, lang, everywhere=False):
    """The clients of the given servers: search, filters, sorting, one menu for each and actions for several at once.
    With more than one server a client is chosen as "awg1/name", and the actions go to every server they concern."""
    state, many = states[0], len(states) > 1
    tail = '?from=all' if everywhere else ''
    found = [(s['interface'], c) for s in states for c in s.get('clients', [])]
    clients_all = [c for _, c in found]
    groups_used = [c.get('group_name') or '' for c in clients_all]
    groups_known = known_groups(groups_used) if is_admin(request) else groups_used
    now_ts = int(time.time())
    soon = datetime.fromtimestamp(now_ts + 3 * 86400, timezone.utc).isoformat()
    def sort_head(key, label):
        # A button in each header: click sorts, a second click reverses; panel.js remembers the choice.
        return (f'<th aria-sort="none" data-sort-column="{key}"><button type="button" class="sort-button" data-sort-key="{key}">'
                f'<span>{h(label)}</span><svg class="sort-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="sort-up" d="M3 4.5 6 1.5l3 3"/><path class="sort-down" d="M3 7.5l3 3 3-3"/></svg></button></th>')
    rows = ''
    owners_known = owners_all()
    owner_names = {o['id']: o['name'] for o in owners_known}
    for server, c in found:
        st = c.get('stats', {})
        name = h(c['name'])
        encoded_name = quote(c['name'], safe='')
        active = bool(c['enabled'])
        base = f'/servers/{quote(server, safe="")}/clients/{encoded_name}'
        toggle = 'disable' if active else 'enable'
        traffic_total = int(st.get('received', 0) or 0) + int(st.get('sent', 0) or 0)
        group = c.get('group_name') or ''
        hs = int(st.get('handshake') or 0)
        is_online = bool(hs) and now_ts - hs <= 180
        flag_on = dict((
            ('online', is_online),
            ('never', not hs), ('stale', bool(c.get('config_stale'))),
            ('sub', bool(c.get('subscription'))), ('owner', bool(c.get('owner_id') or c.get('telegram_id'))),
            ('owner_limit', str(c.get('disabled_reason') or '').startswith('owner_')),
            ('expired', c.get('disabled_reason') == 'expired'), ('quota', c.get('disabled_reason') == 'quota'),
            ('schedule', bool(c.get('schedule'))), ('routing', bool(c.get('routing'))), ('shared', bool(c.get('shared_at'))),
            ('expiring', bool(c.get('expires_at')) and active and c['expires_at'] <= soon),
            ('recent', bool(hs) and now_ts - hs <= 86400), ('quota_near', quota_near(c))))
        if is_admin(request):
            status = monitor_status(c,now_ts)
            if status:
                flag_on.update({'mon_all':True,'mon_'+status:True})
        flags = ' '.join(flag for flag, on in flag_on.items() if on)
        # Presence (is the tunnel up right now?) and access (is the client allowed?) are different questions.
        if hs:
            stamp = page_when(hs, 'dt') + ' ' + zone_mark(hs)
            last = (f'<small class="handshake" data-since="{hs}" title="{h(t("last_seen"))}: {h(stamp)}">'
                    f'{h(ago_text(lang, now_ts - hs))}</small>')
        else:
            last = f'<small class="handshake">{h(t("never"))}</small>'
        presence_cell = (f'<td><span class="presence-state {"is-online" if is_online else "is-offline"}"><i aria-hidden="true"></i>'
                         f'{h(t("online_now" if is_online else "offline_now"))}</span>{last}</td>')
        reason = ('filter_expired' if flag_on['expired'] else 'filter_quota' if flag_on['quota']
                  else 'schedule_off_note' if c.get('disabled_reason') == 'schedule'
                  else 'shared_off_note' if c.get('disabled_reason') == 'shared' else 'filter_shared' if flag_on['shared']
                  else 'owner_limit_note' if flag_on['owner_limit'] else 'filter_expiring' if flag_on['expiring'] else '')
        owner_name = owner_names.get(c.get('owner_id') or '', '')
        quota = int(c.get('traffic_limit_bytes') or 0)
        limits = ([t('row_until').format(when=utc_when(c['expires_at'], 'd'))] if active and c.get('expires_at') else []) + (
            [f'{human_size(c.get("used_bytes", 0))} / {human_size(quota)}'] if quota else [])
        access_cell = (f'<td><span class="access-pill {"is-on" if active else "is-off"}">{h(t("access_on" if active else "access_off"))}</span>'
                       + (f'<small class="access-note{" is-warn" if reason in ("filter_shared", "shared_off_note") else ""}">{h(t(reason))}</small>' if reason else '')
                       + ''.join(f'<small class="access-note">{h(x)}</small>' for x in limits)
                       + (f'<small class="config-stale" title="{h(t("config_stale_hint"))}">{icon("info",12)}{h(t("config_stale"))}</small>'
                          if c.get('config_stale') else '') + '</td>')
        identity = hashlib.sha256((c.get('public_key') or '').encode()).hexdigest()
        rename = (f'<button type="button" data-modal-open="rename-client-modal" data-name="{name}" data-server="{h(server)}" '
                  f'data-ip="{h(c["ip"])}" data-identity="{identity}">{icon("pencil",16)}{h(t("rename_peer"))}</button>'
                  if is_admin(request) else '')
        # One main action (the .conf file) and the rest behind a menu: the row stays calm.
        actions = (f'<div class="action-group" role="group" aria-label="{h(t("actions"))}: {name}">'
                   f'<a class="btn btn-secondary btn-small" href="{base}/download" download aria-label="{h(t("download"))}: {name}">'
                   f'{icon("download",16)}{h(t("config_short"))}</a>'
                   f'<details class="row-menu"><summary class="action-icon" aria-label="{h(t("more_actions"))}: {name}">{icon("more",18)}</summary>'
                   f'<div class="row-menu-list">'
                   f'<a href="{base}">{icon("file",16)}{h(t("client_details"))}</a>'
                   f'{rename}'
                   f'<a href="{base}/diagnostics">{icon("activity",16)}{h(t("map_diag"))}</a>'
                   f'<form method="post" action="{base}/{toggle}{tail}" class="inline">{csrf(request)}'
                   f'<button type="submit">{icon("pause" if active else "play",16)}{h(t("disable" if active else "enable"))}</button></form>'
                   f'<form method="post" action="{base}/delete{tail}" class="inline" data-confirm="{h(t("confirm_delete"))}">{csrf(request)}'
                   f'<button class="is-danger" type="submit">{icon("trash",16)}{h(t("delete"))}</button></form>'
                   '</div></details></div>')
        rows += (f'<tr class="client-row {tone(server)}" data-server="{h(server)}" data-owner="{h(owner_name)}" data-name="{h(c["name"].lower())}" data-ip="{h(c["ip"])}" data-enabled="{int(active)}" '
                 f'data-group="{h(group)}" data-flags="{flags}" data-text="{h(" ".join(x for x in (group, owner_name, c.get("comment") or "", c.get("routed_subnets") or "") if x).lower())}" '
                 f'data-handshake="{hs}" data-traffic="{traffic_total}" data-presence="{"online" if is_online else "offline"}"><td><input class="peer-select" type="checkbox" form="bulk-delete-form" data-monitor="{h(c.get("monitor_revision",""))}" name="names" value="{h(server) + "/" if many else ""}{name}" aria-label="{name}"></td><td class="client-name">'
                 # A dot on the client icon marks extra [Interface] lines (variant B chosen by the author).
                 + (f'<span class="client-icon has-extra" title="{h(t("extra_badge_hint"))}">{icon("server",16)}'
                    f'<span class="extra-dot" aria-hidden="true"></span><span class="sr-only">{h(t("extra_badge_hint"))}</span></span>'
                    if c.get('extra_lines') is True else icon("server",16))
                 + f'<a class="client-link" href="{base}">{h(c["name"])}</a>'
                 + (f'<span class="group-chip">{h(group)}</span>' if group else '')
                 + (f'<a class="owner-chip" href="/owners/{h(c["owner_id"])}" title="{h(t("owner"))}">{icon("users",12)}{h(owner_name)}</a>'
                    if owner_name else '')
                 + (f'<small class="client-note">{h(c["comment"])}</small>' if c.get('comment') else '') + '</td>'
                 + (f'<td class="client-server"><a href="/servers/{h(server)}/clients">{h(server)}</a></td>' if many else '')
                 + f'<td><code class="ip-pill">{h(c["ip"])}</code>'
                 f'<small class="peer-routes-compact">{h(c.get("routed_subnets", ""))}</small></td>'
                 + presence_cell + (monitor_cell(c,base,now_ts,t,lang) if is_admin(request) else '<td>—</td>') + access_cell +
                 f'<td class="client-traffic"><b data-rate="{h(server)}/{name}">{"0 " + h(t("unit_kbit")) if is_online else "—"}</b><span class="traffic mono">↓ {h(human_size(st.get("received",0)))} <span class="traffic-divider"></span> '
                 f'↑ {h(human_size(st.get("sent",0)))}</span></td>'
                 f'<td class="actions-cell">{actions}</td></tr>')

    if not rows:
        rows = (f'<tr><td colspan="{9 if many else 8}"><div class="empty-state">{icon("users",26)}'
                f'<strong>{h(t("no_clients"))}</strong><span>{h(t("no_clients_hint"))}</span>'
                '</div></td></tr>')
    def chip_matches(chip, c):
        on = bool(c.get('enabled'))
        online = bool(int(c.get('stats', {}).get('handshake') or 0)) and now_ts - int(c.get('stats', {}).get('handshake') or 0) <= 180
        return {'all': True, 'online': on and online, 'offline': on and not online, 'disabled': not on}[chip]
    chips = ''.join(
        f'<button type="button" class="filter-chip" data-client-chip="{chip}" aria-pressed="{"true" if chip == "all" else "false"}">'
        f'<span>{h(t("chip_" + chip))}</span><b>{sum(chip_matches(chip, c) for c in clients_all)}</b></button>'
        for chip in ('all', 'online', 'offline', 'disabled'))
    pick = lambda key, label, options, empty: (f'<label class="table-filter"><span class="sr-only">{h(t(label))}</span><select data-client-pick="{key}" aria-label="{h(t(label))}">'
                                               f'<option value="*">{h(t(label))}</option>' + ''.join(f'<option value="{h(x)}">{h(x or t(empty))}</option>' for x in options) + '</select></label>')
    people = sorted({owner_names.get(c.get('owner_id') or '', '') for c in clients_all}, key=lambda x: (not x, x.lower()))
    picks = ((pick('server', 'mb_servers', [s['interface'] for s in states], '') if many else '')
             + (pick('owner', 'every_owners', people, 'owner_none') if any(people) else ''))
    bulk = '/clients/many' if many else f'/servers/{h(state["interface"])}/clients'
    act, extra, delete = (bulk + x + tail for x in (('/action', '/extra', '/delete') if many else ('/bulk-action', '/bulk-extra', '/bulk-delete')))
    # What depends on the server itself (its routing templates, its measurements) opens there, with the same clients picked.
    def one_server(modal, sign, label):
        if not many: return f'<button type="button" class="btn btn-secondary btn-small" data-modal-open="{modal}" data-needs-selection disabled>{icon(sign, 15)}{h(t(label))}</button>'
        return (f'<button type="button" class="btn btn-secondary btn-small" data-on-server="{modal}" title="{h(t("every_one_server"))}" disabled>'
                f'{icon(sign, 15)}{h(t(label))}</button>')
    routed = [s['interface'] for s in states if s.get('mode') == 'full']
    routing_button = one_server('bulk-routing-modal', 'route', 'bulk_routing') if routed else ''
    mon_button = one_server('mon-batch', 'activity', 'nav_monitoring') if is_admin(request) else ''
    title = '' if everywhere else f'''<div class="section-title"><div><span class="section-overline">PEERS / ACCESS</span>
        <h2>{icon('users',20)}{h(t('clients'))}</h2>
        <p class="section-subtitle">{h(t('client_help'))}</p></div>
        <div class="clients-actions">
        <button type="button" class="btn btn-secondary" data-modal-open="batch-client-modal">{icon('users',16)}{h(t('batch_title'))}</button>
        <button type="button" class="btn btn-primary" data-modal-open="add-client-modal">{icon('plus',16)}{h(t('add_client'))}</button>
        </div></div>'''
    page_html = f'''<section class="card clients-card {tone(state['interface'])}{" is-many" if many else ""}" id="clients" data-kbit="{h(t('unit_kbit'))}" data-mbit="{h(t('unit_mbit'))}" data-gbit="{h(t('unit_gbit'))}">{title}
        <div class="table-tools"><label class="table-search">{icon('search',16)}<input id="client-search" type="search" placeholder="{h(t('search_clients'))}" aria-label="{h(t('search_clients'))}"></label>
        <div class="filter-chips" role="group" aria-label="{h(t('status_filters'))}">{chips}</div>
        <div class="table-tools-more">{picks}<label class="table-filter"><span class="sr-only">{h(t('group'))}</span><select id="client-group-filter" aria-label="{h(t('group'))}">
          <option value="*">{h(t('group_all'))}</option>{''.join(f'<option value="{h(g)}">{h(g)}</option>' for g in sorted(set(groups_used)) if g)}
          <option value="">{h(t('group_none'))}</option></select></label>
        <label class="table-filter"><span class="sr-only">{h(t('filter_state'))}</span><select id="client-state-filter" aria-label="{h(t('filter_state'))}">
          {''.join(f'<option value="{key}">{h(t("filter_" + (key or "all")))}</option>' for key in ('', 'expiring', 'stale', 'quota_near', 'quota', 'expired', 'recent', 'sub', 'owner', 'schedule', 'routing', 'shared'))}
          {monitor_options(request,t)}</select></label>
        <span class="table-count mono" id="client-count" data-total="{len(clients_all)}" aria-live="polite">{len(clients_all)} {h('клиентов' if lang=='ru' else 'peers')}</span>
        <a class="btn btn-secondary btn-small" href="{'/clients/export.csv' if everywhere else '/servers/' + h(state['interface']) + '/export/clients.csv'}" download title="{h(t('export_csv_hint'))}">{icon('download',15)}{h(t('export_csv'))}</a></div></div>
        {bulk_notice(request, t)}
        <form id="bulk-enable-form" method="post" action="{act}" data-bulk-names hidden>{csrf(request)}<input type="hidden" name="action" value="enable"></form>
        <form id="bulk-disable-form" method="post" action="{act}" data-bulk-names hidden>{csrf(request)}<input type="hidden" name="action" value="disable"></form>
        <form id="bulk-delete-form" method="post" action="{delete}" data-confirm="{h(t('bulk_delete_confirm'))}">{csrf(request)}
        <div class="bulk-toolbar" id="bulk-toolbar" role="region" aria-label="{h(t('bulk_region'))}" hidden><span id="bulk-selection-count" aria-live="polite">{h(t('selected_count'))}: 0</span>
        <button type="submit" form="bulk-enable-form" class="btn btn-secondary btn-small" data-needs-selection disabled>{icon('play',15)}{h(t('bulk_enable'))}</button>
        <button type="submit" form="bulk-disable-form" class="btn btn-secondary btn-small" data-needs-selection disabled>{icon('pause',15)}{h(t('bulk_disable'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-extend-modal" data-needs-selection disabled>{icon('calendar',15)}{h(t('bulk_extend'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-limit-modal" data-needs-selection disabled>{icon('activity',15)}{h(t('bulk_limit'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-group-modal" data-needs-selection disabled>{icon('tag',15)}{h(t('bulk_group'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-owner-modal" data-needs-selection disabled>{icon('users',15)}{h(t('owner'))}</button>
        <button id="bulk-extra-button" type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-extra-modal" data-needs-selection disabled>{icon('file',16)}{h(t('extra_bulk'))}</button>
        {routing_button}{mon_button}<button id="bulk-delete-button" type="submit" class="btn btn-danger btn-small" disabled>{icon('trash',16)}{h(t('bulk_delete'))}</button>
        <button type="button" class="bulk-clear" id="bulk-clear" aria-label="{h(t('selected_clear'))}" title="{h(t('selected_clear'))}">{icon('x',18)}</button></div></form>
        <div class="table-scroll"><table><thead><tr>
        <th><input type="checkbox" id="select-all-peers" aria-label="{h(t('select_all'))}"></th>{sort_head('name',t('name'))}{sort_head('server',t('every_server')) if many else ''}{sort_head('ip',t('vpn_ip'))}{sort_head('presence',t('presence'))}<th>{h(t('mon_column'))}</th>{sort_head('status',t('access'))}
        {sort_head('traffic',t('traffic'))}<th class="actions-head">{h(t('actions'))}</th></tr></thead><tbody data-sortable-clients>{rows}</tbody></table></div>
        </section>

        <p class="every-none" id="client-none" hidden>{h(t('mb_noresults'))}</p>
        {'' if many else monitor_batch_dialog(request,state['interface'],t)}
        {'' if many else add_client_dialogs(request, state, t, lang, owners_known, groups_known)}
        <!-- Extend / quota for the selected clients -->
        <dialog id="bulk-extend-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('calendar',20)}{h(t('bulk_extend_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="{act}" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="extend">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field" for="bulk-extend-days"><span>{h(t('bulk_extend_days'))}</span>
          <input id="bulk-extend-days" name="days" type="number" inputmode="numeric" min="1" max="3650" value="30" required list="bulk-extend-presets"></label>
          <datalist id="bulk-extend-presets"><option value="7"><option value="30"><option value="90"><option value="365"></datalist>
          <p class="info-line">{h(t('bulk_extend_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>
        <dialog id="bulk-limit-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('activity',20)}{h(t('bulk_limit_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="{act}" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="limit">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field" for="bulk-limit-gib"><span>{h(t('quota'))}</span>
          <input id="bulk-limit-gib" name="quota_gib" type="number" inputmode="decimal" min="0" max="100000" step="any" value="50" required></label>
          <p class="info-line">{h(t('bulk_limit_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        <dialog id="bulk-group-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('tag',20)}{h(t('bulk_group_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="{act}" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="group">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {group_field('', 'bulk', lang, groups_known)}
          <p class="info-line">{h(t('bulk_group_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        <dialog id="bulk-owner-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('users',20)}{h(t('bulk_owner_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="{act}" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="owner">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {owner_select(owners_known, '', 'bulk-owner', lang)}
          <p class="info-line">{h(t('bulk_owner_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        {'' if many else bulk_routing_modal(request, state, t, tail)}

        {rename_dialog(request, state['interface'], t, tail) if is_admin(request) else ''}

        <!-- Extra [Interface] lines for the selected clients -->
        <dialog id="bulk-extra-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('file',20)}{h(t('extra_bulk_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form id="bulk-extra-form" class="add-client-form" method="post" action="{extra}" data-bulk-names>{csrf(request)}
          <p class="info-line">{h(t('extra_bulk_hint'))}</p>
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {extra_lines_block('bulk', '', t)}
          <fieldset class="extra-mode"><legend class="sr-only">{h(t('extra_bulk'))}</legend>
          <label class="check-field"><input type="radio" name="mode" value="replace" checked><span>{h(t('extra_mode_replace'))}</span></label>
          <label class="check-field"><input type="radio" name="mode" value="append"><span>{h(t('extra_mode_append'))}</span></label>
          <small>{h(t('extra_mode_hint'))}</small></fieldset>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('extra_bulk_save'))}</button></div>
          </form>
          </div>
        </dialog>'''
    return page_html
