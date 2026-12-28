# Maintenance: tabs, diagnostics, backups and restore, two-factor, Telegram, password.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


# Maintenance panels are fetched/rendered independently. A failed backup/audit
# command must not make the diagnostics tab unavailable (or vice versa).
# 0.39: seven groups with their own parts instead of fourteen tabs in one row. A part key is what ?tab= takes;
# the keys of the old tabs stay, so old links, bookmarks and redirects keep working.
MAINT_GROUPS = (
    ('state', 'maint_g_state', 'activity', (('diagnostics', 'maint_diagnostics'), ('metrics', 'maint_metrics'))),
    ('backups', 'maint_g_backups', 'archive', (('backups', 'maint_p_copies'), ('backup-schedule', 'maint_p_schedule'),
                                               ('backup-encryption', 'maint_p_encryption'), ('restore', 'maint_restore'))),
    ('transfer', 'maint_g_transfer', 'file', (('profiles', 'maint_profiles'), ('import', 'maint_import'))),
    ('routing', 'maint_g_routing', 'route', (('templates', 'maint_p_templates'), ('service-sets', 'maint_p_service_sets'), ('lists', 'maint_lists'))),
    ('access', 'maint_g_access', 'lock', (('security', 'maint_p_signin'), ('sessions', 'maint_p_sessions'), ('panel-allow', 'maint_p_panel_allow'), ('accounts', 'maint_accounts'))),
    ('telegram', 'maint_g_telegram', 'send', (('telegram', 'maint_telegram'), ('telegram-requests', 'maint_p_tg_requests'),
                                              ('telegram-broadcast', 'maint_p_tg_broadcast'))),
    ('logs', 'maint_g_logs', 'logs', (('audit', 'maint_audit'), ('logs', 'maint_p_services'), ('connections', 'maint_p_connections'),
                                      ('debug', 'maint_p_debug'), ('log-storage', 'maint_p_storage'), ('log-forward', 'maint_p_forward'))),
    ('update', 'maint_g_update', 'arrow-up', (('update', 'maint_p_version'), ('rollback', 'maint_p_rollback'))),
)
MAINT_ALIASES = {'system': 'diagnostics'}
# Parts drawn by an older tab: (tab, part of its page). Leading content of such a page belongs to the first part.
MAINT_SPLIT = {'backups': ('backups', 'copies'), 'backup-schedule': ('backups', 'schedule'), 'backup-encryption': ('backups', 'encryption'),
               'security': ('security', 'signin'), 'sessions': ('security', 'sessions'),
               'telegram': ('telegram', 'settings'), 'telegram-requests': ('telegram', 'requests'), 'telegram-broadcast': ('telegram', 'broadcast'),
               'connections': ('logs', 'connections'), 'debug': ('logs', 'debug'),
               'update': ('update', 'version'), 'rollback': ('update', 'rollback')}
MAINT_FIRST = {'backups': 'copies', 'security': 'signin', 'telegram': 'settings', 'update': 'version'}
MAINTENANCE_TABS = tuple((key, label, glyph) for _, _, glyph, parts in MAINT_GROUPS for key, label in parts)


def pick_part(html, part, first):
    """The piece of a page that belongs to one part: <!--part:NAME--> starts a piece, the lead belongs to `first`."""
    pieces = re.split(r'<!--part:([a-z-]+)-->', html)
    found = {first: pieces[0]}
    for name, piece in zip(pieces[1::2], pieces[2::2]):
        found[name] = found.get(name, '') + piece
    return found.get(part, '')


DIAG_LABELS = {
    'kernel':('maint_kern','cpu'), 'installed_module':('maint_mod_installed','layers'),
    'loaded_module':('maint_mod_loaded','shield'), 'dkms':('maint_dkms','hard-drive'),
    'device':('maint_device','server'), 'forwarding':('maint_forward','route'),
    'service':('maint_service','activity'), 'secure_boot':('maint_secureboot','lock'),
    'panel':('maint_panel','globe'), 'upload_shaping':('maint_upload','activity'),
    'mode':('maint_mode','globe'), 'uplink':('maint_uplink','network'), 'nat':('maint_nat','route'),
    'history':('maint_history','hard-drive'),
}


def diagnostic_card(lang, key, value):
    if not isinstance(value,dict): return ''
    t=lambda key:tr(lang,key)
    label_key,icon_name=DIAG_LABELS.get(key,(None,'info'))
    title=t(label_key) if label_key else key.replace('_',' ').title()
    ok=value.get('ok') is True
    raw=str(value.get('output') or '')
    short=raw.strip().splitlines()[0] if raw.strip() else t('maint_missing')
    if key=='device':
        match=re.search(r'awg(?:0|[1-9][0-9]?)',short)
        if match:short=f'{match.group(0)} · '+('UP' if ',UP,' in short else t('maint_unknown'))
    elif key=='dkms':
        short='installed' if 'installed' in short.lower() else short[:64]
    elif len(short)>80:short=short[:77]+'…'
    if key=='forwarding': short=t('maint_status_enabled') if short=='1' else t('maint_status_disabled') if short=='0' else short
    if key in ('service','panel') and short=='active':short=t('maint_status_active')
    if key=='upload_shaping': short=t('maint_upload_'+short) if short in ('ifb','police','none') else short
    if key=='mode': short=t(short) if short in ('full','split') else short
    if key=='uplink': short=short.replace('default route:',t('maint_uplink_route')).replace('no default route',t('maint_uplink_noroute')).replace('interface not found',t('maint_uplink_missing'))
    if key=='history': short=t('maint_history_waits')+' · '+raw.replace('need',t('maint_history_need')).replace('free',t('maint_history_free'))
    if key=='nat': short=t('maint_nat_ok' if ok else 'maint_nat_missing')
    if key=='secure_boot' and value.get('state') in ('enabled','disabled','none'):     # 1.0.2
        short=t('maint_sb_blocked' if value['state']=='enabled' and not ok else 'maint_sb_'+value['state'])
    warn=ok and key=='loaded_module' and bool(value.get('pinned'))           # 1.1: works, an update is available
    if warn: short=t('maint_module_due').format(loaded=short,pinned=value['pinned'])
    return f'''<div class="diag-row {'diag-warn' if warn else 'diag-ok' if ok else 'diag-bad'}">
      <span class="diag-icon">{icon(icon_name,18)}</span>
      <div class="diag-entry"><strong>{h(title)}</strong><span>{h(short)}</span></div>
      <span class="diag-state"><span class="system-status-dot {'is-warn' if warn else 'is-up' if ok else 'is-down'}"></span>
        {h(t('maint_update_due' if warn else 'maint_healthy' if ok else 'maint_attention'))}</span>
      <details class="diag-details"><summary aria-label="{h(t('maint_details'))}">{icon('chevron-right',16)}</summary>
        <pre>{h(raw or t('maint_missing'))}</pre></details></div>'''


def maint_brief(request, key, t):
    """What is set now, for the row of a part. Only what is cheap to ask; the rest says what is inside."""
    try:
        if key == 'backups':
            kept = ctl('backup-list', {}).get('backups', [])
            return t('brief_copies').format(when=backup_when(kept[0]), n=len(kept)) if kept else t('brief_no_copies')
        if key == 'backup-schedule':
            policy = ctl('backup-policy', {}).get('policy') or {}
            if policy.get('frequency') not in ('daily', 'weekly'): return t('backup_off')
            return f'{t("backup_" + policy["frequency"])}, {int(policy["hour"]):02}:{int(policy["minute"]):02} UTC'
        if key == 'backup-encryption': return t('row_on' if ctl('backup-encryption', {}).get('enabled') else 'row_off')
        if key == 'telegram': return t('brief_bot_on' if ctl('telegram-status', {}).get('configured') else 'brief_bot_off')
        if key == 'accounts': return t('brief_accounts').format(n=len(accounts_of(read_auth())))
        if key == 'sessions': return t('brief_sessions').format(n=len(PANEL_SESSIONS))
        if key == 'update':
            newer = newer_release()
            return version_label(panel_version()) + (' · ' + t('home_n_build' if newer.startswith('dev-') else 'home_n_release').format(v=newer) if newer else '')
    except (RuntimeError, ValueError, KeyError, TypeError, OSError): pass
    return t('brief_' + key.replace('-', '_'))


@app.get('/maintenance')
def maintenance(request: Request, tab: str = 'diagnostics'):
    require_auth(request)
    lang=lang_of(request);t=lambda k:tr(lang,k)
    tab=MAINT_ALIASES.get(tab,tab)
    known={key for key, _, _ in MAINTENANCE_TABS}
    if tab not in known: raise HTTPException(status_code=404,detail='Unknown maintenance section')
    allowed=lambda key: is_admin(request) or key in VIEWER_TABS
    if not allowed(tab): raise HTTPException(status_code=403,detail=t('viewer_denied'))
    group=next(g for g in MAINT_GROUPS if tab in {k for k,_ in g[3]})
    page_title=t(group[1])
    parts=[(k,label) for k,label in group[3] if allowed(k)]
    if group[0]=='telegram' and is_admin(request):
        # Requests and broadcast exist once the bot is connected.
        try: bot_ready=bool(ctl('telegram-status',{}).get('configured'))
        except RuntimeError: bot_ready=False
        if not bot_ready: parts=[(k,label) for k,label in parts if not k.startswith('telegram-')]
    nav=''
    for key,label,glyph,items in MAINT_GROUPS:
        visible=[k for k,_ in items if allowed(k)]
        if not visible: continue
        active=key==group[0]
        nav+=(f'<a class="maint-nav-link{" is-active" if active else ""}" href="/maintenance?tab={visible[0]}" '
              f'aria-current="{"page" if active else "false"}">{icon(glyph,19)}<span>{h(t(label))}</span></a>')
    # 1.26: the parts of a group are rows; the open one has its page under it.
    before=after=''
    for k,label in parts:
        row=(f'<a class="set-row maint-part{" is-open" if k==tab else ""}" id="part-{k}" href="/maintenance?tab={k}#part-{k}" aria-current="{"page" if k==tab else "false"}">'
             f'<span>{h(t(label))}</span><b>{h(maint_brief(request,k,t))}</b><i>{h(t("row_opened" if k==tab else "row_open"))}</i></a>')
        if after or k!=tab and before.count('is-open'): after+=row
        else: before+=row
    info_key={
        'diagnostics':'maint_diagnostics_hint','backups':'maint_backups_hint','restore':'maint_restore_hint',
        'backup-schedule':'maint_p_schedule_hint','backup-encryption':'maint_p_encryption_hint',
        'profiles':'maint_profile_hint','lists':'route_lists_intro','templates':'maint_p_templates_hint','service-sets':'maint_p_service_sets_hint','security':'maint_security_hint','sessions':'maint_p_sessions_hint','panel-allow':'maint_p_panel_allow_hint',
        'audit':'maint_audit_hint','import':'maint_import_hint',
        'accounts':'maint_accounts_hint','metrics':'maint_metrics_hint',
        'telegram':'maint_telegram_hint','telegram-requests':'maint_p_tg_requests_hint','telegram-broadcast':'maint_p_tg_broadcast_hint',
        'logs':'maint_logs_hint','connections':'maint_p_connections_hint','debug':'maint_p_debug_hint','log-storage':'maint_p_storage_hint','log-forward':'maint_p_forward_hint',
        'update':'maint_update_hint','rollback':'maint_p_rollback_hint'}
    section_title=next(t(label) for key,label,_ in MAINTENANCE_TABS if key==tab)
    page_tab,part=MAINT_SPLIT.get(tab,(tab,''))
    body=f'''<div class="maint-workspace"><nav class="maint-tabs" aria-label="{h(t('maint_choose'))}">
      {nav}</nav><div class="set-rows maint-rows">{before}
      <div class="maint-panel set-body" id="maintenance-panel"><div class="maint-panel-heading">
      <div><h2>{h(section_title)}</h2><p>{h(t(info_key[tab]))}</p></div>
      </div>'''
    start=len(body)
    tab=page_tab
    try:
        if tab in ('diagnostics','system'):
            diag=control(request,'diagnostics')
            if not isinstance(diag,dict): raise RuntimeError('Invalid diagnostics data')
            items=[(k,v) for k,v in diag.items() if isinstance(v,dict)]
            passed=sum(v.get('ok') is True for _,v in items)
            if tab=='diagnostics':
                core_keys=('kernel','installed_module','loaded_module','dkms','secure_boot')
                runtime_keys=('device','service','mode','uplink','nat','forwarding','panel','upload_shaping','history')
                known_keys=set(core_keys+runtime_keys)
                def diag_group(title,keys):
                    rows=''.join(diagnostic_card(lang,k,diag[k]) for k in keys if k in diag)
                    return f'<section class="diag-group"><h3>{h(title)}</h3><div class="diag-list">{rows}</div></section>' if rows else ''
                checks=(diag_group('Платформа и модуль' if lang=='ru' else 'Platform and module',core_keys)+
                        diag_group('Сеть и службы' if lang=='ru' else 'Network and services',runtime_keys)+
                        diag_group('Прочее' if lang=='ru' else 'Other',tuple(k for k,_ in items if k not in known_keys)))
                checked=nice_moment(datetime.now(timezone.utc),lang,'t')+' UTC'
                upcoming=diag.get('next_kernel') or {}
                kernel_warning=(f'<p class="error-message" role="alert">{h(t("next_kernel_bad").format(version=upcoming.get("output") or "?"))}</p>'
                                if upcoming.get('ok') is False else '')
                # 0.39: the commands of the former "System" tab sit under the checks.
                commands=f'''<section class="maint-command-box"><h3>{icon('terminal',18)}{h(t('maint_system_cmds'))}</h3>
                 <p>{h(t('maint_system_hint_vpn'))}</p>
                 <code>sudo awg31 doctor</code><code>sudo awg31 status</code><code>sudo awg31 restart-panel</code>
                 </section>'''
                body+=f'''<div class="diagnostics-toolbar"><span class="system-status-dot {'is-up' if passed==len(items) else 'is-down'}"></span>
                    <strong>{passed} / {len(items)}</strong><span>{h(t('maint_checks_passed'))}</span>
                    <span class="diagnostics-checked">{h(checked)}</span>
                    <a class="quiet-link" href="/maintenance?tab=diagnostics">{icon('restart',15)}{h(t('maint_refresh'))}</a></div>
                    {kernel_warning}{checks}{commands}'''
            else:
                core=''.join(diagnostic_card(lang,k,diag[k]) for k in ('kernel','installed_module','loaded_module','dkms') if k in diag)
                upcoming=diag.get('next_kernel') or {}
                if upcoming.get('ok') is False:
                    body+=f'<p class="error-message" role="alert">{h(t("next_kernel_bad").format(version=upcoming.get("output") or "?"))}</p>'
                body+=f'''<div class="health-grid health-grid-compact">{core}</div>
                 <section class="maint-command-box"><h3>{icon('terminal',18)}{h(t('maint_system_cmds'))}</h3>
                 <p>{h(t('maint_system_hint_vpn'))}</p>
                 <code>sudo awg31 doctor</code><code>sudo awg31 status</code><code>sudo awg31 restart-panel</code>
                 </section>'''
        elif tab in ('backups','restore'):
            backups=ctl('backup-list',{}).get('backups',[])
            if tab=='backups':
                policy_reply=ctl('backup-policy',{})
                remote=ctl('backup-remote',{})
                policy=policy_reply.get('policy') or {'frequency':'off','hour':3,'minute':0,'weekday':0,
                       'retention_days':30,'max_copies':20,'verify':'weekly'}
                verify_card=backup_verify_card(request,t,policy_reply.get('verify') or {},bool(backups))
                cards=''.join(f'''<article class="backup-item"><label class="backup-pick"><input type="checkbox" name="name" value="{h(item['name'])}" form="backup-bulk" data-bulk-pick="backup-bulk" aria-label="{h(t('backup_pick'))}"></label><div class="backup-icon">{icon('archive',20)}</div>
                  <div class="backup-meta"><strong>{h(item['name'])}</strong><span>{h(backup_when(item))} · {h(human_size(item['size']))}</span>{backup_holds(item,t,lang)}</div>
                  <form class="inline" method="post" action="/maintenance/backup/download" data-confirm-op="backup-export" data-confirm="{h(t('backup_download_confirm'))}">{csrf(request)}{confirm_field(t)}<input type="hidden" name="name" value="{h(item['name'])}">
                  <button class="btn btn-secondary btn-small" type="submit">{icon('download',17)}{h(t('backup_download'))}</button></form>
                  <form class="inline" method="post" action="/maintenance/backup/delete" data-confirm-op="backup-delete" data-confirm="{h(t('backup_delete_confirm'))}">
                  {csrf(request)}{confirm_field(t)}<input type="hidden" name="name" value="{h(item['name'])}">
                  <button class="btn btn-danger btn-small" type="submit">{icon('trash',16)}{h(t('backup_delete'))}</button></form></article>'''
                  for item in backups)
                freq_options=''.join(f'<option value="{x}" {"selected" if policy["frequency"]==x else ""}>{h(t("backup_"+x))}</option>'
                     for x in ('off','daily','weekly'))
                weekdays = (('Пн','Вт','Ср','Чт','Пт','Сб','Вс') if lang=='ru'
                            else ('Mon','Tue','Wed','Thu','Fri','Sat','Sun'))
                weekday_opts=''.join(f'<option value="{i}" {"selected" if int(policy["weekday"])==i else ""}>{h(day)}</option>'
                                     for i,day in enumerate(weekdays))
                enc_state = ctl('backup-encryption',{})
                enc_enabled, enc_key = enc_state.get('enabled', False), str(enc_state.get('key') or '')
                enc_class = 'encryption-enabled' if enc_enabled else 'encryption-disabled'
                enc_icon = 'lock' if enc_enabled else 'info'
                enc_text = t('enc_key_on').format(key=enc_key) if enc_key else t('enc_on') if enc_enabled else t('enc_off')
                enc_change_form = '' if not enc_enabled or enc_key else f'''<details class="cps-details"><summary>{h(t('enc_change'))}</summary>
                     <p class="info-line">{h(t('enc_change_hint'))}</p>
                     <form method="post" action="/maintenance/backup/encryption/change" data-confirm-op="backup-encryption-change">{csrf(request)}
                     <div class="fields-grid"><label class="field"><span>{h(t('enc_passphrase_new'))}</span><input type="password" name="passphrase" required minlength="16" maxlength="200" autocomplete="new-password"></label>
                     <label class="field"><span>{h(t('enc_passphrase_repeat'))}</span><input type="password" name="confirm" required minlength="16" maxlength="200" autocomplete="new-password"></label>
                     <label class="field"><span>{h(t('panel_password'))}</span><input type="password" name="password" required autocomplete="current-password"></label></div>
                     <button class="btn btn-primary" type="submit">{icon('lock',16)}{h(t('enc_change'))}</button></form></details>'''
                enc_fields = '' if enc_enabled else f'''<div class="fields-grid"><label class="field"><span>{h(t('enc_passphrase'))}</span><input type="password" name="passphrase" required minlength="16" maxlength="200" autocomplete="new-password"></label><label class="field"><span>{h(t('enc_passphrase_repeat'))}</span><input type="password" name="confirm" required minlength="16" maxlength="200" autocomplete="new-password"></label></div><p class="info-line">{h(t('enc_passphrase_hint'))}</p>'''
                body+=f'''<section class="maint-info-block"><span class="info-chip">{h(t('maint_backup_count'))}: {len(backups)}</span>
                  <p>{h(t('backup_global_note'))}</p><p>{h(t('backup_secret'))}</p>
                  <form method="post" action="/maintenance/backup">{csrf(request)}
                  <button class="btn btn-primary" type="submit">{icon('plus',19)}{h(t('backup_make'))}</button></form></section>

                  <!--part:encryption--><section class="backup-encryption-panel">
                    <h3>{icon('lock',18)}{'Шифрование резервных копий' if lang=='ru' else 'Backup Encryption'}</h3>
                    <div class="encryption-status {enc_class}">{icon(enc_icon,14)}{h(enc_text)}</div>
                    <form method="post" action="/maintenance/backup/encryption/{'disable' if enc_enabled else 'enable'}" data-confirm-op="backup-encryption-set">{csrf(request)}
                     {enc_fields}
                     <div class="fields-grid"><label class="field"><span>{h(t('panel_password'))}</span><input type="password" name="password" required autocomplete="current-password"></label></div>
                     <button class="btn {'btn-danger' if enc_enabled else 'btn-primary'}" type="submit"
                       {'data-confirm="'+h(t('enc_key_disable_confirm' if enc_key else 'enc_disable_confirm'))+'"' if enc_enabled else ''}>
                       {icon('lock',16)}{h(t('enc_disable' if enc_enabled else 'enc_enable'))}
                     </button></form>
                     {enc_change_form}
                     <p class="info-line">{h(t('enc_key_restore' if enc_key else 'enc_restore_note'))}</p>
                   </section>
                   {backup_key_panel(request,t,enc_key)}

                   {remote_storage_panel(request,t,remote,enc_enabled)}
                  <!--part:schedule-->{verify_card}
                  <!--part:copies-->{'' if enc_enabled else plain_backups_note(t)}{backup_bulk_bar(request,t,len(backups))}<div class="backup-list">{cards or '<p class="empty-state">'+h(t('maint_no_backups'))+'</p>'}</div>
                  <!--part:schedule--><section class="backup-policy-card"><div class="section-title"><h3>{icon('clock',20)}{h(t('backup_policy_title'))}</h3></div>
                   <p class="info-line">{h(t('backup_policy_note'))}</p>
                   <form method="post" action="/maintenance/backup/policy">{csrf(request)}
                     <div class="backup-policy-grid">
                       <label class="field"><span>{h(t('backup_frequency'))}</span><select name="frequency" id="backup-frequency">{freq_options}</select></label>
                       <label class="field"><span>{h(t('backup_time'))}</span><input type="time" name="time" value="{int(policy['hour']):02}:{int(policy['minute']):02}" required></label>
                       <label class="field"><span>{h(t('backup_weekday'))}</span><select name="weekday">{weekday_opts}</select></label>
                       <label class="field"><span>{h(t('backup_keep_days'))}</span><input type="number" name="retention_days" min="1" max="365" value="{h(policy['retention_days'])}" required></label>
                       <label class="field"><span>{h(t('backup_keep_count'))}</span><input type="number" name="max_copies" min="1" max="30" value="{h(policy['max_copies'])}" required></label>
                       <label class="field"><span>{h(t('bverify_mode'))}</span><select name="verify">{''.join(f'<option value="{x}"{" selected" if policy.get("verify","weekly")==x else ""}>{h(t("bverify_"+x))}</option>' for x in ('weekly','each','off'))}</select></label>
                     </div><button type="submit" class="btn btn-primary">{icon('check',16)}{h(t('backup_policy_save'))}</button>
                   </form></section>'''
            else:
                body+=restore_panel(request,t,lang,backups)
        elif tab=='profiles':
            body+=profile_tab(request,t,lang)
        elif tab=='lists':
            body+=routing_lists_panel(request,t,lang)
        elif tab=='templates':
            body+=templates_panel(request,t,lang)
        elif tab=='service-sets':
            body+=service_sets_panel(request,t)
        elif tab=='security':
            body+=f'''<section class="maint-form-panel"><h3>{icon('key',19)}{h(t('password_change'))}</h3>
                <form method="post" action="/maintenance/password" class="viewer-ok">{csrf(request)}
                <div class="fields-grid"><label class="field"><span>{h(t('password_old'))}</span>
                <input type="password" name="old" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('password_new'))}</span>
                <input type="password" name="new" minlength="12" required autocomplete="new-password"></label>
                <label class="field"><span>{h(t('password_confirm'))}</span>
                <input type="password" name="confirm" minlength="12" required autocomplete="new-password"></label></div>
                <button class="btn btn-primary" type="submit">{icon('lock',18)}{h(t('password_change'))}</button></form>
                </section>'''
            if my_record(request).get('totp_secret'):
                secret=base64.b32encode(secrets.token_bytes(20)).decode()
                uri='otpauth://totp/AWG31%20Console:'+quote(current_account(request)['name'])+'?secret='+secret+'&issuer=AWG31%20Console'
                picture=io.BytesIO(); qrcode.make(uri).save(picture,format='PNG')
                new_qr_base64 = base64.b64encode(picture.getvalue()).decode()
                body+=f'''<section class="maint-form-panel"><h3>{icon('shield',19)}{h(t('totp_title'))}</h3>
                <p class="info-line">{h(t('totp_on'))} {h(t('totp_lost'))}</p>
                {recovery_block(request, t)}
                <details class="totp-regenerate">
                <summary class="btn btn-secondary">{icon('restart',16)}{'Перегенерировать ключ' if lang=='ru' else 'Regenerate key'}</summary>
                <div class="totp-new-key">
                <p class="info-line">{'Новый ключ TOTP' if lang=='ru' else 'New TOTP key'}</p>
                <p><img class="totp-qr" width="200" height="200" alt="TOTP QR" src="data:image/png;base64,{new_qr_base64}"></p>
                <p>{h(t('totp_secret'))}: <code class="totp-secret-display">{secret}</code></p>
                <p class="info-line">{'Сохраните ключ перед перегенерацией. Старый ключ перестанет работать после применения.' if lang=='ru' else 'Save the key before regenerating. The old key will stop working after applying.'}</p>
                <form method="post" action="/maintenance/totp/regenerate" class="viewer-ok">{csrf(request)}
                <input type="hidden" name="secret" value="{secret}">
                <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
                <input type="password" name="password" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('totp_code_current'))}</span>
                <input name="current_code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label>
                <label class="field"><span>{h(t('totp_code_new'))}</span>
                <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
                <button class="btn btn-primary" type="submit">{icon('shield',18)}{'Применить новый ключ' if lang=='ru' else 'Apply new key'}</button></form>
                </div></details>
                <form method="post" action="/maintenance/totp/disable" class="totp-disable-form viewer-ok">{csrf(request)}
                <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
                <input type="password" name="password" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('totp_code'))}</span>
                <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
                <button class="btn btn-danger" type="submit">{h(t('totp_disable'))}</button></form></section>'''
            else:
                secret=base64.b32encode(secrets.token_bytes(20)).decode()
                uri='otpauth://totp/AWG31%20Console:'+quote(current_account(request)['name'])+'?secret='+secret+'&issuer=AWG31%20Console'
                picture=io.BytesIO(); qrcode.make(uri).save(picture,format='PNG')
                body+=f'''<section class="maint-form-panel"><h3>{icon('shield',19)}{h(t('totp_title'))}</h3>
                <p class="info-line">{h(t('totp_off_hint'))}</p>
                <p><img class="totp-qr" width="220" height="220" alt="TOTP QR" src="data:image/png;base64,{base64.b64encode(picture.getvalue()).decode()}"></p>
                <p>{h(t('totp_secret'))}: <code>{secret}</code></p>
                <form method="post" action="/maintenance/totp/enable" class="viewer-ok">{csrf(request)}
                <input type="hidden" name="secret" value="{secret}">
                <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
                <input type="password" name="password" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('totp_code'))}</span>
                <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
                <button class="btn btn-primary" type="submit">{icon('shield',18)}{h(t('totp_enable'))}</button></form></section>'''
            body+=passkeys_section(request,t,lang)+confirm_settings_section(request,t)+'<!--part:sessions-->'+panel_sessions_section(request,t,lang)+session_settings_section(request,t)
        elif tab=='panel-allow':
            body+=panel_allow_tab(request,t,lang)
        elif tab=='accounts':
            body+=accounts_tab(request,t,lang)
        elif tab=='metrics':
            body+=metrics_tab(request,t,lang)
        elif tab=='telegram':
            bot=ctl('telegram-status',{})
            sub='notify' if request.query_params.get('sub')=='notify' and bot.get('configured') else 'panel'
            def tg_row(title, hint, control, row_class=''):
                return (f'<div class="tg-row{" "+row_class if row_class else ""}"><div class="tg-row-text"><strong>{h(title)}</strong>'
                        f'{"<small>"+h(hint)+"</small>" if hint else ""}</div><div class="tg-row-control">{control}</div></div>')
            def tg_switch(name, checked, label):
                return (f'<label class="tg-switch"><input type="checkbox" role="switch" name="{name}" value="1"'
                        f'{" checked" if checked else ""} aria-label="{h(label)}"><span aria-hidden="true"></span></label>')
            def tg_lang_select(current):
                return ('<select name="lang">'+''.join(f'<option value="{v}"{" selected" if v==current else ""}>{label}</option>'
                                                       for v,label in (('ru','Русский'),('en','English')))+'</select>')
            def tg_token(placeholder, required):
                return (f'<div class="tg-inline"><input id="tg-token" type="password" name="token" maxlength="100" autocomplete="off" '
                        f'spellcheck="false"{" required" if required else ""} pattern="[0-9]{{5,14}}:[a-zA-Z0-9_\\-]{{30,60}}" '
                        f'title="{h(t("tg_token_hint"))}" placeholder="{h(placeholder)}">'
                        f'<button class="btn btn-secondary tg-eye" type="button" data-reveal="tg-token" aria-label="{h(t("tg_reveal"))}" '
                        f'title="{h(t("tg_reveal"))}">{icon("eye",17)}</button>')
            configured=bool(bot.get('configured'))
            tabs=(f'<div class="cfgx-tabs tg-tabs" role="tablist" aria-label="{h(t("tg_title"))}">'
                  f'<button class="cfgx-tab{" is-active" if sub=="panel" else ""}" type="button" role="tab" id="tg-tab-panel" '
                  f'aria-controls="tg-panel-panel" aria-selected="{str(sub=="panel").lower()}" data-tab-target="tg-panel-panel" data-tab-name="panel">'
                  f'{icon("settings",17)}<span>{h(t("tg_tab_panel"))}</span></button>'
                  f'<button class="cfgx-tab{" is-active" if sub=="notify" else ""}" type="button" role="tab" id="tg-tab-notify" '
                  f'aria-controls="tg-panel-notify" aria-selected="{str(sub=="notify").lower()}" data-tab-target="tg-panel-notify" data-tab-name="notify"'
                  f'{"" if configured else " disabled"}>{icon("bell",17)}<span>{h(t("tg_tab_notify"))}</span></button>@@STATE@@</div>')
            notice={'saved':'tg_saved','tested':'tg_tested'}.get(request.query_params.get('done',''))
            notice_html=f'<p class="tg-notice" role="status">{icon("check",16)}{h(t(notice))}</p>' if notice and configured else ''
            if not configured:
                rows=''.join((
                    tg_row(t('tg_token'),t('tg_connect_hint'),tg_token('123456789:AA…',True)+'</div>'),
                    tg_row(t('tg_admins'),t('tg_admins_connect_hint'),
                           '<input name="admins" placeholder="123456789, 987654321" spellcheck="false" autocomplete="off" '
                           'pattern="[0-9 ,;]*" inputmode="numeric">'),
                    tg_row(t('tg_lang'),'',tg_lang_select(lang)),
                    tg_row(t('panel_password'),'','<input type="password" name="password" required autocomplete="current-password">'),
                ))
                tabs=tabs.replace('@@STATE@@',f'<span class="tg-state">{h(t("tg_not_connected"))}</span>')
                body+=(f'<section class="tg-block">'
                       f'<form method="post" action="/maintenance/telegram/connect" data-confirm-op="telegram-connect">{csrf(request)}{tabs}'
                       f'<div class="tg-tab-panel" id="tg-panel-panel" role="tabpanel" aria-labelledby="tg-tab-panel">{rows}</div>'
                       f'<div class="tg-footer"><div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("radio",16)}{h(t("tg_connect"))}</button></div></div>'
                       f'</form></section>')
            else:
                running=bot.get('active')=='active'
                state=(f'<span class="tg-state{" is-on" if running else ""}">{h(t("tg_running") if running else t("tg_stopped"))}'
                       f'{" · @"+h(bot["username"]) if bot.get("username") else ""}</span>')
                ids=lambda key:', '.join(str(x) for x in bot[key])
                api_value='' if bot.get('api_base')=='https://api.telegram.org' else bot.get('api_base','')
                panel_rows=''.join((
                    tg_row(t('tg_enable'),t('tg_enable_hint'),tg_switch('enabled',bot.get('enabled'),t('tg_enable'))),
                    tg_row(t('tg_token'),t('tg_token_set'),tg_token(t('tg_token_placeholder'),False)
                           +f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/telegram/disconnect" formnovalidate data-confirm-op="telegram-disconnect" '
                            f'data-confirm-submit="{h(t("tg_clear_confirm"))}">{h(t("tg_clear"))}</button></div>'),
                    tg_row(t('tg_admins'),t('tg_admins_hint'),f'<input name="admins" required value="{h(ids("admins"))}" placeholder="123456789" spellcheck="false">'),
                    tg_row(t('tg_viewers'),t('tg_viewers_hint'),f'<input name="viewers" value="{h(ids("viewers"))}" spellcheck="false">'),
                    tg_row(t('tg_lang'),'',tg_lang_select(bot['lang'])),
                    tg_row(t('tg_api'),t('tg_api_hint'),f'<input name="api_base" value="{h(api_value)}" placeholder="https://api.telegram.org" spellcheck="false" autocomplete="off">'),
                ))
                groups=bot.get('notify') or {}
                chosen=bot.get('events') or {e:bool(groups.get(g,g!='ports' and e!='mon_ip')) for g,_,events in TG_EVENT_GROUPS for e in events}
                limits=bot.get('thresholds') or {}
                presets=dict(TG_SCHEDULES)
                current={'daily':'0 9 * * *','weekly':'0 9 * * 1'}.get(bot.get('digest','off'),bot.get('digest','off'))
                custom=current!='off' and current not in presets
                schedule=(f'<select name="digest_preset" id="tg-schedule" data-tg-schedule>'
                          f'<option value="off"{" selected" if current=="off" else ""}>{h(t("tg_s_off"))}</option>'
                          +''.join(f'<option value="{h(cron)}"{" selected" if cron==current else ""}>{h(cron)} — {h(t(key))}</option>' for cron,key in TG_SCHEDULES)
                          +f'<option value="custom"{" selected" if custom else ""}>{h(t("tg_custom"))}</option></select>'
                          +f'<label class="tg-custom" data-tg-custom><span>{h(t("tg_custom_hint"))}</span>'
                          +f'<input name="digest_custom" value="{h(current if custom else "")}" placeholder="30 8 * * 1-5" spellcheck="false" autocomplete="off"></label>')
                cards=''
                for group,glyph,events in TG_EVENT_GROUPS:
                    items=''
                    for event in events:
                        on=chosen.get(event)
                        check=(f'<label class="tg-check"><input type="checkbox" name="ev_{event}" value="1"{" checked" if on else ""} data-tg-event>'
                               f'<span>{h(t("tg_e_"+event))}</span></label>')
                        if event in TG_THRESHOLD_EVENTS:     # "CPU load above [90] %" on one line
                            check=(f'<div class="tg-check-line">{check}<label class="tg-threshold"><input type="number" name="th_{event}" '
                                   f'min="10" max="100" step="1" required value="{int(limits.get(event,90))}" '
                                   f'aria-label="{h(t("tg_e_"+event))}, %"><span>%</span></label></div>')
                        items+=check
                    count=sum(1 for e in events if chosen.get(e))
                    title=h(t('tg_g_'+group))
                    cards+=(f'<fieldset class="tg-card" data-tg-group="{h(group)}"><legend class="tg-legend">{title}</legend>'
                            f'<div class="tg-card-head" aria-hidden="false">{icon(glyph,17)}<strong aria-hidden="true">{title}</strong>'
                            f'<span class="tg-count" data-tg-count>{count}/{len(events)}</span>'
                            f'<input type="checkbox" class="tg-group-toggle" data-tg-all aria-label="{h(t("tg_all"))}: {title}"'
                            f'{" checked" if count==len(events) else ""}></div><div class="tg-card-body">{items}</div></fieldset>')
                notify_rows=''.join((
                    tg_row(t('tg_schedule'),t('tg_schedule_hint'),schedule),
                    tg_row(t('tg_backup_file'),t('tg_backup_file_on') if bot.get('encrypted_backups') else t('tg_backup_file_off'),
                           tg_switch('backup_file',bot.get('backup_file'),t('tg_backup_file'))),
                    f'<div class="tg-row tg-row-events"><div class="tg-row-text"><strong>{h(t("tg_events"))}</strong><small>{h(t("tg_events_hint"))}</small></div>'
                    f'<div class="tg-cards">{cards}</div></div>{monitor_telegram(bot,t)}',
                ))
                tabs=tabs.replace('@@STATE@@',state)
                body+=(f'<section class="tg-block">{notice_html}'
                       f'<form method="post" action="/maintenance/telegram" id="tg-form" data-confirm-op="telegram-set" data-confirm-when="admins viewers api_base token">{csrf(request)}'
                       f'<input type="hidden" name="sub" value="{sub}" data-tab-memory>'
                       f'<input type="hidden" name="events_form" value="1">{tabs}'
                       f'<div class="tg-tab-panel" id="tg-panel-panel" role="tabpanel" aria-labelledby="tg-tab-panel"{" hidden" if sub!="panel" else ""}>{panel_rows}</div>'
                       f'<div class="tg-tab-panel" id="tg-panel-notify" role="tabpanel" aria-labelledby="tg-tab-notify"{" hidden" if sub!="notify" else ""}>{notify_rows}</div>'
                       f'<div class="tg-footer"><label class="tg-password"><span>{h(t("tg_password_row"))}</span>'
                       f'<input type="password" name="password" autocomplete="current-password"><small>{h(t("tg_password_row_hint"))}</small></label>'
                       f'<div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("check",17)}{h(t("tg_save"))}</button>'
                       f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/telegram/test" formnovalidate>{icon("send",16)}{h(t("tg_test"))}</button>'
                       f'</div></div></form></section>')
                body+=telegram_extras(request,t,bot)
        elif tab=='import':
            body+=import_tab(request,t)
        elif page_tab=='logs' and part:
            body+=logs_tab(request,t,lang,part)
        elif tab in ('logs','log-storage','log-forward'):
            body+=lg_page(request,tab)
        elif tab=='update':
            body+=update_tab(request,t,lang,part)
        elif tab=='audit':
            body+=nx_audit(request,t)
    except (RuntimeError,ValueError,KeyError,TypeError) as exc:
        return error_page(request,t('maintenance_error'),exc)
    if part and page_tab in ('backups','security','telegram'):
        body=body[:start]+pick_part(body[start:],part,MAINT_FIRST[page_tab])
    body+=f'</div>{after}</div></div>'
    return page(page_title,body,request)


@app.post('/maintenance/backup')
async def make_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    try: ctl('backup-create',{})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse('/maintenance?tab=backups',status_code=303)


def backup_key_panel(request, t, number):
    """1.25: a key instead of a passphrase. The server keeps the half that encrypts, the owner the half that opens."""
    done = request.query_params.get('key') == 'on' and number
    notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("enc_key_done"))}</span></p>' if done else ''
    return (f'<section class="backup-encryption-panel backup-key-panel"><h3>{icon("key",18)}{h(t("enc_key_new_title" if number else "enc_key_title"))}</h3>{notice}'
            f'<p class="info-line">{h(t("enc_key_new_hint" if number else "enc_key_hint"))}</p>'
            f'<ol class="backup-key-steps"><li><div><strong>{h(t("enc_key_step1"))}</strong><p>{h(t("enc_key_step1_hint"))}</p></div>'
            f'<form method="post" action="/maintenance/backup/key/new" data-confirm-op="backup-key-new">{csrf(request)}{confirm_field(t)}'
            f'<button class="btn btn-secondary" type="submit">{icon("download",16)}{h(t("enc_key_download"))}</button></form></li>'
            f'<li><form method="post" action="/maintenance/backup/key/use" enctype="multipart/form-data" data-confirm-op="backup-key-use">{csrf(request)}{confirm_field(t)}'
            f'<div><strong>{h(t("enc_key_step2"))}</strong><p>{h(t("enc_key_step2_hint"))}</p>'
            f'{key_drop(t, True)}</div>'
            f'<button class="btn btn-primary" type="submit">{icon("lock",16)}{h(t("enc_key_use"))}</button></form></li></ol></section>')


def key_drop(t, needed=False):
    """A place for the key file with the words of the panel: the native field speaks the language of the browser."""
    return (f'<label class="profile-drop key-drop" data-file-drop><input type="file" name="key"{" required" if needed else ""} data-file-input accept=".asc,.txt,.key,application/pgp-keys,text/plain">'
            f'{icon("key",18)}<strong data-file-label data-many="{{n}}">{h(t("enc_key_file"))}</strong></label>')


async def key_text(form):
    """The key file of a form, '' without one."""
    item = form.get('key')
    if not hasattr(item, 'read'): return ''
    return (await item.read(20001)).decode('utf-8', 'replace')


@app.post('/maintenance/backup/key/new')
async def backup_key_new(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: made = ctl('backup-key-new', {'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back='/maintenance?tab=backup-encryption')
    name = re.sub(r'[^A-Za-z0-9.-]', '', str(made['name']))[:80]
    return Response(made['private'], media_type='application/octet-stream',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


@app.post('/maintenance/backup/key/use')
async def backup_key_use(request: Request):
    form = await request.form(max_files=1, max_fields=8); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request); back = '/maintenance?tab=backup-encryption'
    try: reply = ctl('backup-key-use', {'password': str(form.get('password', '')), 'key': await key_text(form)})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc, back=back)
    if reply.get('skipped'): return skipped_page(request, lang, reply, 'enc_key_use', 'enc_key_skipped', back + '&key=on')
    return RedirectResponse(back + '&key=on', status_code=303)


def skipped_page(request, lang, reply, title, why, back):
    body = (f'<section class="card message-card"><h2>{icon("lock",20)} {h(tr(lang,title))}</h2>'
            f'<p>{h(tr(lang,"enc_reencrypted").format(count=reply.get("reencrypted",0)))}</p>'
            f'<p class="info-line">{h(tr(lang,why))}</p><ul>'
            + ''.join(f'<li class="mono">{h(name)}</li>' for name in reply['skipped'])
            + f'</ul><a class="btn btn-primary" href="{h(back)}">{h(tr(lang,"back"))}</a></section>')
    return page(tr(lang, title), body, request)


def restore_key_field(t, numbers):
    """Where a backup is sealed with a key, the owner brings the key; it is used once and not kept."""
    names = ', '.join(f'awg31-backup-key-{n}.asc' for n in numbers[:3])
    return f'<div class="restore-key">{key_drop(t)}<small>{h(t("restore_key_hint"))}{h(" " + names) if names else ""}</small></div>'


def plain_backups_note(t):
    """1.23: backups that are not encrypted hold every key as plain text."""
    return (f'<div class="bulk-notice is-warn plain-backups" role="status">{icon("info",18)}<div><strong>{h(t("enc_warn"))}</strong><p>{h(t("enc_warn_text"))}</p></div>'
            f'<a class="btn btn-primary btn-small" href="/maintenance?tab=backup-encryption">{icon("lock",16)}{h(t("enc_enable"))}</a></div>')


def backup_bulk_bar(request, t, count):
    """0.43: several backups deleted at once: tick them on the cards, then one button."""
    if count < 2: return ''
    deleted = request.query_params.get('deleted', '')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("backup_deleted_n").format(n=deleted))}</span></p>'
              if deleted.isdigit() and int(deleted) > 1 else '')
    return (f'{notice}<form method="post" action="/maintenance/backup/delete" id="backup-bulk" class="backup-bulk" data-bulk-form '
            f'data-confirm-op="backup-delete" data-confirm="{h(t("backup_bulk_confirm"))}">{csrf(request)}{confirm_field(t)}'
            f'<label class="check-field"><input type="checkbox" data-bulk-all="backup-bulk"><span>{h(t("backup_pick_all"))}</span></label>'
            f'<span class="backup-bulk-count" data-bulk-count data-label="{h(t("backup_picked"))}">{h(t("backup_picked").format(n=0))}</span>'
            f'<button class="btn btn-danger btn-small" type="submit" disabled data-bulk-submit>{icon("trash",15)}{h(t("backup_delete_picked"))}</button></form>')


def remote_storage_panel(request, t, remote, encrypted):
    """0.43: remote backup storage set up from the panel (it was "sudo awg31 backup-remote s3|sftp" only)."""
    remote = remote or {}
    configured = bool(remote.get('configured'))
    kind = remote.get('type') or 's3'
    state = request.query_params.get('remote', '')
    notice = ''
    if state == 'tested':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("remote_tested"))}</span></p>'
    elif state == 'off':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("remote_turned_off"))}</span></p>'
    elif state == 'failed':
        notice = (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(t("remote_failed"))} '
                  f'<span class="mono">{h(request.session.pop("remote_error", ""))}</span></span></p>')
    status = (f'<div class="encryption-status encryption-enabled">{icon("upload",14)}<span>{h(t("remote_on"))} '
              f'<span class="mono">{h(remote.get("target", ""))}</span></span></div>' if configured else
              f'<div class="encryption-status remote-none">{icon("info",14)}<span>{h(t("remote_off_web"))}</span></div>')
    if not encrypted:
        return (f'<section class="backup-encryption-panel remote-panel" id="remote-storage"><h3>{icon("upload",18)}{h(t("remote_title"))}</h3>'
                f'{notice}{status}<p class="info-line">{icon("info",14)}<span>{h(t("remote_need_encryption"))}</span></p></section>')
    val = lambda key, default='': h(str(remote.get(key, default) if configured else default))
    def field(name, label, value='', kind_='text', extra='', hint=''):
        return (f'<label class="field"><span>{h(label)}</span><input type="{kind_}" name="{name}" value="{value}" autocomplete="off" '
                f'spellcheck="false" {extra}>' + (f'<small>{h(hint)}</small>' if hint else '') + '</label>')
    s3 = ('<div class="fields-grid" data-remote-kind="s3">'
          + field('endpoint', t('remote_endpoint'), val('endpoint', 'https://s3.amazonaws.com'), extra='data-need-s3')
          + field('region', t('remote_region'), val('region', 'us-east-1'))
          + field('bucket', t('remote_bucket'), val('bucket'), extra='data-need-s3')
          + field('prefix', t('remote_prefix'), val('prefix'), hint=t('remote_prefix_hint'))
          + field('access_key', t('remote_access'), '', extra='' if configured and kind == 's3' else 'data-need-s3',
                  hint=t('remote_secret_keep') if configured and kind == 's3' else '')
          + field('secret_key', t('remote_secret'), '', 'password',
                  'autocomplete="new-password"' + ('' if configured and kind == 's3' else ' data-need-s3'),
                  t('remote_secret_keep') if configured and kind == 's3' else '')
          + '</div>')
    sftp = ('<div class="fields-grid" data-remote-kind="sftp">'
            + field('host', t('remote_host'), val('host'), extra='data-need-sftp')
            + field('port', t('remote_port'), val('port', '22'), 'number', 'min="1" max="65535"')
            + field('user', t('remote_user'), val('user'), extra='data-need-sftp')
            + field('path', t('remote_path'), val('path', '/'), hint=t('remote_path_hint'))
            + '</div>')
    key = ''
    if configured and kind == 'sftp' and remote.get('public_key'):
        key = (f'<div class="remote-key"><span>{h(t("remote_key_hint").format(user=remote.get("user", ""), host=remote.get("host", "")))}</span>'
               f'<code class="mono" data-copy-source>{h(remote["public_key"])}</code></div>')
    kinds = ''.join(f'<label class="mode-card"><input type="radio" name="type" value="{k}"{" checked" if kind == k else ""} data-remote-type>'
                    f'<span class="mode-card-body"><strong>{icon("archive" if k == "s3" else "terminal",17)}<span>{h(t("remote_" + k))}</span></strong>'
                    f'<small>{h(t("remote_" + k + "_hint"))}</small></span></label>' for k in ('s3', 'sftp'))
    buttons = (f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/backup/remote/off" formnovalidate data-confirm-op="backup-remote-set" '
               f'data-confirm-submit="{h(t("remote_off_confirm"))}">{icon("x",15)}{h(t("remote_turn_off"))}</button>'
               f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/backup/remote/test" formnovalidate>'
               f'{icon("activity",15)}{h(t("remote_test"))}</button>' if configured else '')
    return (f'<section class="backup-encryption-panel remote-panel" id="remote-storage"><h3>{icon("upload",18)}{h(t("remote_title"))}</h3>'
            f'{notice}{status}<p class="info-line">{h(t("remote_intro"))}</p>{key}'
            f'<form method="post" action="/maintenance/backup/remote/save" class="remote-form" data-remote-form data-confirm-op="backup-remote-set">{csrf(request)}'
            f'<fieldset class="mode-choice"><legend>{h(t("remote_type"))}</legend>{kinds}</fieldset>{s3}{sftp}'
            f'<div class="fields-grid"><label class="field"><span>{h(t("panel_password"))}</span>'
            f'<input type="password" name="password" required autocomplete="current-password"></label></div>'
            f'<div class="form-actions">{buttons}<button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("remote_save"))}</button></div>'
            f'</form></section>')


@app.post('/maintenance/backup/delete')
async def remove_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    names=list(dict.fromkeys(str(x) for x in form.getlist('name')))
    if not names or len(names)>100 or not all(re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',n) for n in names):
        raise HTTPException(400,detail='Invalid backup name')
    try: ctl('backup-delete',{**({'name':names[0]} if len(names)==1 else {'names':names}),'password':str(form.get('password',''))})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse(f'/maintenance?tab=backups&deleted={len(names)}',status_code=303)


@app.post('/maintenance/backup/remote/{action}')
async def backup_remote_change(request: Request, action: str):
    """0.43: remote backup storage from the panel: save (and test at once), test, or turn off."""
    form=await request.form();require_csrf(request,form.get('csrf',''))
    if action not in ('save','test','off'): raise HTTPException(404)
    back='/maintenance?tab=backup-encryption'
    try:
        if action=='off':
            ctl('backup-remote-set',{'off':True,'password':str(form.get('password',''))})
            return RedirectResponse(back+'&remote=off#remote-storage',status_code=303)
        if action=='save':
            kind=str(form.get('type',''))
            if kind=='s3':
                payload={'type':'s3',**{k:str(form.get(k,'')).strip()[:300] for k in ('endpoint','region','bucket','prefix','access_key')},
                         'secret_key':str(form.get('secret_key',''))[:300]}
                if not payload['secret_key'] or not payload['access_key']: payload['keep_secret']=True
            elif kind=='sftp':
                payload={'type':'sftp',**{k:str(form.get(k,'')).strip()[:300] for k in ('host','port','user','path')}}
            else: raise HTTPException(422)
            ctl('backup-remote-set',{**payload,'password':str(form.get('password',''))})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    try: ctl('backup-remote-test',{})
    except RuntimeError as exc:
        request.session['remote_error']=controller_message(lang_of(request),exc)[:300]
        return RedirectResponse(back+'&remote=failed#remote-storage',status_code=303)
    return RedirectResponse(back+'&remote=tested#remote-storage',status_code=303)


@app.post('/maintenance/backup/policy')
async def backup_schedule_update(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    fields=('frequency','hour','minute','weekday','retention_days','max_copies','verify')
    data={key: str(form.get(key,'')) for key in fields}
    if form.get('time'):                          # 1.22: one field instead of hours and minutes apart
        clock=re.fullmatch(r'([01][0-9]|2[0-3]):([0-5][0-9])',str(form.get('time')))
        if not clock: raise HTTPException(422)
        data.update(hour=str(int(clock[1])),minute=str(int(clock[2])))
    try: ctl('backup-policy-set',data)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse('/maintenance?tab=backup-schedule',status_code=303)


@app.post('/maintenance/backup/encryption/{action}')
async def backup_encryption_change(request: Request, action: str):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    if action not in ('enable','disable','change'): raise HTTPException(404)
    password = str(form.get('password', ''))
    reply = {}
    try:
        if action in ('enable', 'change'):
            passphrase = str(form.get('passphrase', ''))
            confirm = str(form.get('confirm', ''))
            if passphrase != confirm:
                raise RuntimeError('Passwords do not match')
            if action == 'enable':
                ctl('backup-encryption-set', {'enabled': True, 'passphrase': passphrase, 'password': password})
            else:
                reply = ctl('backup-encryption-change', {'passphrase': passphrase, 'password': password})
        else:
            ctl('backup-encryption-set', {'enabled': False, 'password': password})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    if reply.get('skipped'):
        return skipped_page(request, lang_of(request), reply, 'enc_change', 'enc_skipped', '/maintenance?tab=backup-encryption')
    return RedirectResponse('/maintenance?tab=backup-encryption',status_code=303)


def backup_when(item):
    """The time of a backup in words (the archive keeps it as 20261113T115105Z)."""
    stamp = str(item.get('created_at') or item.get('name', '')[6:22])
    found = re.fullmatch(r'([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})[0-9]{2}Z?', stamp[:16])
    return utc_when(f'{found[1]}-{found[2]}-{found[3]}T{found[4]}:{found[5]}Z') + ' UTC' if found else (stamp + ' UTC' if stamp else '')


def backup_upload_panel(request, t):
    """0.47: a backup file from the computer joins the copies (checked first), ready to restore."""
    return f'''<section class="maint-form-panel backup-upload" id="backup-upload">
      <h3>{icon('upload',19)}{h(t('backup_upload_title'))}</h3>
      <p class="info-line">{h(t('backup_upload_hint'))}</p>
      <form method="post" action="/maintenance/backup/upload" enctype="multipart/form-data" class="backup-upload-form" data-confirm-op="backup-import">{csrf(request)}{confirm_field(t)}
        <label class="profile-drop file-drop" data-file-drop>
          <input type="file" name="file" required data-file-input accept=".gz,.gpg,application/gzip,application/pgp-encrypted,application/octet-stream">
          {icon('upload',24)}<strong data-file-label data-many="{{n}}">{h(t('backup_upload_drop'))}</strong>
          <small>awg31-YYYYMMDDTHHMMSSZ-….tar.gz[.gpg]</small></label>
        {restore_key_field(t,[])}
        <div class="backup-upload-footer"><p class="info-line">{icon('info',14)}<span>{h(t('backup_upload_note'))}</span></p>
          <button class="btn btn-primary" type="submit" data-busy-text="{h(t('backup_upload_busy'))}">{icon('upload',16)}{h(t('backup_upload_button'))}</button></div>
      </form></section>'''


RESTORE_UNIT = re.compile(r'^awg31-restore-[0-9a-f]{10}$')


def restore_progress(request, t):
    """0.47.1: while a restore runs the tab waits for the panel to restart; then it shows what happened."""
    running = request.query_params.get('restoring', '')
    if RESTORE_UNIT.fullmatch(running):
        return (f'<div class="restore-progress" role="status" data-restore-wait data-started="{PROCESS_STARTED}" '
                f'data-done="/maintenance?tab=restore&amp;restored={running}">'
                f'<span class="restore-spinner" aria-hidden="true"></span><p data-restore-text>{h(t("restore_running"))}</p>'
                f'<p class="restore-slow" data-restore-slow hidden>{h(t("restore_slow"))} '
                f'<a href="/maintenance?tab=restore&amp;restored={running}">{h(t("restore_see"))}</a></p></div>')
    done = request.query_params.get('restored', '')
    if not RESTORE_UNIT.fullmatch(done):
        return ''
    try:
        state = ctl('backup-restore-status', {'unit': done})
    except RuntimeError:
        state = {}
    if state.get('ok'):
        text = t('restore_done').format(name=state.get('restored', ''), servers=', '.join(state.get('interfaces') or []),
                                        safe=state.get('pre_restore_backup', ''))
        return f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(text)}</span></p>'
    if state.get('error'):
        return f'<div class="maint-warning is-error" role="alert">{icon("alert",20)}<p>{h(t("restore_failed").format(error=controller_message(lang_of(request), state["error"])))}</p></div>'
    return f'<p class="bulk-notice" role="status">{icon("info",16)}<span>{h(t("restore_unknown"))}</span></p>'


def backup_holds(item, t, lang):
    """"3 servers · 24 clients" of an archive that was checked, as a link to its contents."""
    inside = item.get('holds')
    if not inside: return ''
    text = f"{plural_n(inside['servers'], lang, 'br_servers_n')} · {plural_n(inside['clients'], lang, 'br_clients_n')}"
    return f'<a class="backup-holds" href="/maintenance?tab=restore&amp;look={h(item["name"])}#backup-report">{h(text)}</a>'


def plural_n(n, lang, key):
    """"1 сервер|{n} сервера|{n} серверов": the form a number takes."""
    forms = tr(lang, key).split('|')
    if lang == 'ru': form = 0 if n % 10 == 1 and n % 100 != 11 else 1 if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else 2
    else: form = int(n != 1)
    return forms[form].replace('{n}', str(n))


def backup_report_card(request, t, lang, name):
    """1.26.3: what an archive holds and what a restore would change here now."""
    try: r = ctl('backup-report', {'name': name})
    except RuntimeError as exc: return f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(controller_message(lang, str(exc)))}</span></p>'
    if not r.get('known'): return ''
    def names(items, limit=8): return ', '.join(items[:limit]) + (' ' + t('br_more').format(n=len(items) - limit) if len(items) > limit else '')
    rows, calm = '', True
    for s in r['servers']:
        lines = []
        if s['now'] is None: lines.append(('', t('br_new')))
        if s['server']: lines.append(('is-bad', t('br_server')))
        if s['gone']: lines.append(('is-bad', t('br_gone').format(names=names(s['gone']))))
        if s['back']: lines.append(('', t('br_back').format(names=names(s['back']))))
        if s['changed'] and not s['server']: lines.append(('is-bad', t('br_changed').format(names=names(s['changed']))))
        if s['renamed']: lines.append(('', t('br_renamed').format(names=names([f'{a} → {b}' for a, b in s['renamed']]))))
        calm = calm and not lines
        said = ''.join(f'<p class="{css}">{h(text)}</p>' for css, text in lines) or f'<p class="is-good">{h(t("br_same"))}</p>'
        rows += (f'<tr><td class="mono" data-label="{h(t("br_c_server"))}">{h(s["interface"])}<small>{h(s["subnet"])} · UDP {h(s["port"])}</small></td>'
                 f'<td data-label="{h(t("br_c_then"))}">{s["clients"]}</td><td data-label="{h(t("br_c_now"))}">{"—" if s["now"] is None else s["now"]}</td><td data-label="{h(t("br_c_what"))}">{said}</td></tr>')
    warn = lambda text: f'<div class="maint-warning is-error" role="alert">{icon("alert",20)}<p>{h(text)}</p></div>'
    notes = ''
    if r['missing']: notes += warn(t('br_missing').format(names=', '.join(r['missing'])))
    if r['newer']: notes += warn(t('br_newer').format(v=r['version']))
    facts = [(t('br_f_made'), backup_when({'name': name})), (t('br_f_version'), r['version'] or t('br_unknown')), (t('br_f_owners'), str(r['owners'])),
             (t('br_f_checked'), utc_minute(int(r['at'])) + ' UTC')]
    return (f'<section class="maint-form-panel backup-report" id="backup-report"><h3>{icon("archive",19)}{h(t("br_title"))}</h3>'
            f'<dl class="backup-facts">{"".join(f"<div><dt>{h(a)}</dt><dd>{h(b)}</dd></div>" for a, b in facts)}</dl>{notes}'
            f'<h4>{h(t("br_after"))}</h4><div class="table-scroll"><table class="backup-diff"><thead><tr>{"".join(f"<th>{h(t(k))}</th>" for k in ("br_c_server", "br_c_then", "br_c_now", "br_c_what"))}</tr></thead>'
            f'<tbody>{rows}</tbody></table></div><p class="info-line">{h(t("br_note"))}</p></section>')


def restore_panel(request, t, lang, backups):
    """0.39.1: the archives as a list to pick from, the check and the restore side by side."""
    word = 'ВОССТАНОВИТЬ' if lang == 'ru' else 'RESTORE'
    warning = restore_progress(request, t) + f'<div class="maint-warning">{icon("alert",20)}<p>{h(t("maint_restore_warning_short"))}</p></div>'
    if not backups:
        return (warning + f'<section class="maint-form-panel restore-panel"><div class="restore-empty">{icon("archive",28)}'
                f'<strong>{h(t("maint_no_backups"))}</strong><p>{h(t("restore_empty_hint"))}</p>'
                f'<a class="btn btn-secondary" href="/maintenance?tab=backups">{icon("plus",16)}{h(t("restore_go_copies"))}</a></div></section>'
                + backup_upload_panel(request, t))
    checked = request.query_params.get('checked', '')
    notice = ''
    if checked and any(item['name'] == checked for item in backups):
        said = t('backup_uploaded_ok') if request.query_params.get('uploaded') == '1' else t('backup_check_good')
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(said)}: '
                  f'<span class="mono">{h(checked)}</span></span></p>')
    look = checked if notice else request.query_params.get('look', '')
    look = look if any(item['name'] == look for item in backups) else ''
    if look: notice += backup_report_card(request, t, lang, look)
    keys = list(dict.fromkeys(str(item['key']) for item in backups if item.get('key')))
    chosen = look or backups[0]['name']
    items = ''
    for item in backups:
        when = backup_when(item)
        lock = (f'<span class="restore-tag is-locked">{icon("lock",13)}{h(t("restore_encrypted"))}</span>'
                if item.get('encrypted') or item['name'].endswith('.gpg') else '')
        good = (f'<span class="restore-tag is-good">{icon("check",13)}{h(t("restore_verified"))}</span>'
                if item['name'] == checked else '')
        if item.get('key'): lock = f'<span class="restore-tag is-locked">{icon("key",13)}{h(t("restore_by_key"))}</span>'
        items += (f'<label class="restore-item"><input type="radio" name="name" value="{h(item["name"])}"'
                  f'{" checked" if item["name"] == chosen else ""} required>'
                  f'<span class="restore-item-main"><strong>{h(when)}</strong><small class="mono">{h(item["name"])}</small></span>{backup_holds(item, t, lang)}'
                  f'<span class="restore-item-meta">{good}{lock}<span class="restore-size">{h(human_size(int(item.get("size") or 0)))}</span></span></label>')
    return (warning + notice + f'''<section class="maint-form-panel restore-panel">
      <div class="restore-head"><h3>{icon('archive',19)}{h(t('backup_select'))}</h3><span class="info-chip">{h(t('maint_backup_count'))}: {len(backups)}</span></div>
      <p class="info-line">{h(t('backup_global_note'))}</p>
      <form method="post" action="/maintenance/restore" class="restore-picker" {'enctype="multipart/form-data" ' if keys else ''}data-restore-form data-confirm-op="backup-restore">{csrf(request)}{confirm_field(t)}
        <fieldset class="restore-list"><legend class="sr-only">{h(t('backup_select'))}</legend>{items}</fieldset>
        {restore_key_field(t,keys) if keys else ''}
        <div class="restore-actions">
          <label class="field restore-word"><span>{h(t('restore_confirm'))}</span>
            <input type="text" name="confirmation" autocomplete="off" required placeholder="{word}" data-restore-word="{word}"></label>
          <div class="restore-buttons">
            <button class="btn btn-secondary" type="submit" formaction="/maintenance/backup/check" formnovalidate>{icon('check',16)}{h(t('backup_check'))}</button>
            <button class="btn btn-danger" type="submit" data-restore-submit data-confirm-op="backup-restore" data-confirm-submit="{h(t('restore_warn'))}">{icon('restart',16)}{h(t('backup_restore'))}</button>
          </div></div>
      </form></section>''' + backup_upload_panel(request, t))


BACKUP_UPLOAD_LIMIT = 20 * 1024 * 1024


@app.post('/maintenance/backup/upload')
async def upload_backup(request: Request):
    require_admin(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    form = await request.form(max_files=2, max_fields=8, max_part_size=BACKUP_UPLOAD_LIMIT + 1024 * 1024)
    require_csrf(request, form.get('csrf', ''))
    item = form.get('file')
    if not hasattr(item, 'read'): raise HTTPException(422)
    data = await item.read(BACKUP_UPLOAD_LIMIT + 1)
    if not data: raise HTTPException(422)
    back, key = '/maintenance?tab=restore', await key_text(form)
    if len(data) > BACKUP_UPLOAD_LIMIT:
        return error_page(request, t('backup_upload_error'), RuntimeError(t('backup_upload_big')), back=back)
    try:
        result = ctl('backup-import', {'name': str(getattr(item, 'filename', '') or '')[:200],
                                       'content': base64.b64encode(data).decode(), 'password': str(form.get('password', '')),
                                       **({'key': key} if key else {})})
    except RuntimeError as exc:
        # "Not a usable backup: ERROR: <why>" from the check: the reason in the panel's language.
        reason = re.sub(r'^Not a usable backup:\s*(?:ERROR:\s*)?', '', str(exc)).strip()
        return error_page(request, t('backup_upload_error'), RuntimeError(reason), back=back)
    return RedirectResponse(f'/maintenance?tab=restore&checked={quote(result["name"])}&uploaded=1', status_code=303)


@app.post('/maintenance/backup/check')
async def verify_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    name=str(form.get('name',''))
    if not re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',name):
        raise HTTPException(400)
    key = await key_text(form)
    try: ctl('backup-check',{'name':name, **({'key':key} if key else {})})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc,back='/maintenance?tab=restore')
    return RedirectResponse(f'/maintenance?tab=restore&checked={quote(name)}',status_code=303)


@app.post('/maintenance/restore')
async def restore_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    expected='ВОССТАНОВИТЬ' if lang=='ru' else 'RESTORE'
    if str(form.get('confirmation','')).strip()!=expected:
        raise HTTPException(status_code=400,detail='Restore confirmation mismatch')
    name=str(form.get('name',''))
    if not re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',name):
        raise HTTPException(400,detail='Invalid backup name')
    try:
        key = await key_text(form); extra = {'key':key} if key else {}
        ctl('backup-check',{'name':name,**extra})
        result=ctl('backup-restore',{'name':name,'password':str(form.get('password','')),**extra})
    except RuntimeError as exc:
        return error_page(request,tr(lang,'maintenance_error'),exc,back='/maintenance?tab=restore')
    # 0.47.1: back to the tab (a refresh cannot send the form again), which waits for the restart.
    return RedirectResponse(f"/maintenance?tab=restore&restoring={quote(str(result.get('scheduled','')))}",status_code=303)


@app.post('/maintenance/backup/download')
async def download_backup(request: Request):
    """1.22.1: a copy holds every key of the server, so it is given out only after the password or a passkey."""
    form=await request.form(); require_csrf(request,form.get('csrf',''))
    name=str(form.get('name',''))
    if not re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',name):
        raise HTTPException(404)
    try: value=ctl('backup-export',{'name':name,'password':str(form.get('password',''))})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc,back='/maintenance?tab=backups')
    return Response(base64.b64decode(value['content'],validate=True),
                    media_type='application/octet-stream',headers={
         'Content-Disposition':f'attachment; filename="{name}"',
         'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


@app.post('/maintenance/totp/{action}')
async def totp_change(request: Request, action: str):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    if action not in ('enable','disable','regenerate'): raise HTTPException(404)
    payload={'password':str(form.get('password','')),'code':str(form.get('code',''))}
    if action in ('enable','regenerate'): payload['secret']=str(form.get('secret',''))
    if action=='regenerate': payload['current_code']=str(form.get('current_code',''))
    payload.update(acct_payload(request))
    me=current(request)
    try: result=ctl('totp-enable' if action in ('enable','regenerate') else 'totp-disable',payload)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    end_sessions(account=me['name'], why=f'{me["name"]}: two-factor changed')
    request.session.clear()            # this account's sessions ended: sign in again, now with the new rule
    if result.get('recovery_codes'):
        lang=lang_of(request)
        return recovery_codes_page(request, result['recovery_codes'], lambda key: tr(lang, key))
    return RedirectResponse('/login',status_code=303)


@app.post('/maintenance/telegram')
async def telegram_update(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    payload={'admins':str(form.get('admins','')),'viewers':str(form.get('viewers','')),'lang':str(form.get('lang','ru'))}
    if form.get('events_form')=='1':
        preset=str(form.get('digest_preset','off'))
        if 'monitor_preferences' in form:
            opts = {k:'mb_'+k in form for k in ('addr','lan','hs','others','recovery','link')}
            opts['url'] = str(form.get('mb_url','')).strip().rstrip('/')
            if 'mx_count' in form:
                opts.update(mb_telegram_parse(form))
            payload['monitor_options'] = opts
        payload.update(
            digest=str(form.get('digest_custom','')).strip() if preset=='custom' else preset,
            enabled=form.get('enabled')=='1', backup_file=form.get('backup_file')=='1',
            api_base=str(form.get('api_base','')).strip(), token=str(form.get('token','')).strip(),
            events={event:form.get('ev_'+event)=='1' for _,_,events in TG_EVENT_GROUPS for event in events},
            thresholds={event:str(form.get('th_'+event,'')).strip() for event in TG_THRESHOLD_EVENTS})
    else:                                   # an older page still open in a browser tab
        payload.update(digest=str(form.get('digest','off')),
                       notify={g:form.get('notify_'+g)=='1' for g in NOTIFY_GROUPS})
    if form.get('password'): payload['password']=str(form.get('password'))
    try: ctl('telegram-set',payload)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    sub='notify' if form.get('sub')=='notify' else 'panel'
    return RedirectResponse(f'/maintenance?tab=telegram&sub={sub}&done=saved',status_code=303)


@app.post('/maintenance/telegram/test')
async def telegram_test(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    try: ctl('telegram-test',{})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    sub='notify' if form.get('sub')=='notify' else 'panel'
    return RedirectResponse(f'/maintenance?tab=telegram&sub={sub}&done=tested',status_code=303)


@app.post('/maintenance/telegram/connect')
async def telegram_connect(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    if form.get('cancel')=='1':
        try: ctl('telegram-connect',{'cancel':True})
        except RuntimeError as exc: return error_page(request,tr(lang,'maintenance_error'),exc)
        return RedirectResponse('/maintenance?tab=telegram',status_code=303)
    confirming=form.get('confirm')=='1'
    payload={'admin_id':str(form.get('admin_id','')).strip(),'confirm':confirming,
             'setup_id':str(form.get('setup_id','')).strip()}
    if not confirming:
        payload.update(token=str(form.get('token','')).strip(),lang=str(form.get('lang',lang)),
                       admins=str(form.get('admins','')).strip(),
                       notify={group:form.get('notify_'+group)=='1' for group in NOTIFY_GROUPS},
                       password=str(form.get('password','')))
    try: result=ctl('telegram-connect',payload)
    except RuntimeError as exc: return error_page(request,tr(lang,'maintenance_error'),exc)
    if result.get('pending'):
        candidates=result.get('candidates',[])
        choices=''.join(f'<label class="check-field"><input type="radio" name="admin_id" value="{h(item["id"])}" required><span>{h(item["label"] or "Telegram")} · ID {h(item["id"])}</span></label>' for item in candidates)
        content=f'''<section class="maint-form-panel"><h3>{icon('radio',19)}{h(tr(lang,'tg_confirm_title'))}</h3>
            <p class="info-line">{h(tr(lang,'tg_confirm_hint'))}</p>
            <form method="post" action="/maintenance/telegram/connect">{csrf(request)}
            <input type="hidden" name="setup_id" value="{h(result.get('setup_id',''))}">
            {choices or '<p class="error-message">'+h(tr(lang,'tg_no_candidates'))+'</p>'}
            <button class="btn btn-primary" type="submit" name="confirm" value="1" {'disabled' if not candidates else ''}>{h(tr(lang,'tg_confirm'))}</button>
            <button class="btn btn-secondary" type="submit" name="cancel" value="1" formnovalidate>{h(tr(lang,'cancel_action'))}</button>
            </form></section>'''
        response=page(tr(lang,'maint_telegram'),content,request)
        response.headers['Cache-Control']='no-store'
        return response
    return RedirectResponse('/maintenance?tab=telegram',status_code=303)


@app.post('/maintenance/telegram/disconnect')
async def telegram_disconnect(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    try: ctl('telegram-disconnect',{'password':str(form.get('password',''))})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse('/maintenance?tab=telegram',status_code=303)


@app.get('/maintenance/profile')
@app.get('/servers/{interface}/settings/profile')
def export_profile(request: Request, interface: str = ''):
    require_auth(request)
    try: profile=control(request,'profile-export')
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    iface=selected_server(request)
    return Response(json.dumps(profile,indent=2,ensure_ascii=False),media_type='application/json',
      headers={'Content-Disposition':f'attachment; filename="{iface}-profile.json"',
               'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


@app.post('/maintenance/password')
async def change_password(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    new=str(form.get('new',''))
    if new!=str(form.get('confirm','')):
        return error_page(request,tr(lang,'maintenance_error'),tr(lang,'password_mismatch'))
    me=current(request)
    try: ctl('password-change',{'old_password':str(form.get('old','')),'new_password':new,**acct_payload(request)})
    except RuntimeError as exc: return error_page(request,tr(lang,'maintenance_error'),exc)
    end_sessions(account=me['name'], why=f'{me["name"]}: password changed')
    request.session.clear()
    return RedirectResponse('/login',status_code=303)
