# Diagnostics and scoped, temporary IPv4 INPUT rules.


def manager_name(report):
    return 'UFW' if report['tool'] == 'ufw' else report['tool']


def manager_title(t, report):
    if not report.get('native'):
        return str(report['tool']) + ' · IPv4 · INPUT'
    scope = t('nf_zone_tag').format(zone=report['zone']) if report['zone'] else t('nf_incoming')
    return f'{manager_name(report)} · {scope} · IPv4'


def native_status(current, saved):
    if 'blocked' in (current, saved) or 'unknown' in (current, saved):
        return 'blocked'
    if current in ('accept','policy'):
        return 'accept' if saved in ('accept','policy') else 'save'
    return 'activate' if saved in ('accept','policy') else current


def native_statuses(report):
    saved = report.get('saved', report)
    return (native_status(report['udp'], saved['udp']),
            [native_status(k, v) for k,v in zip(report['access'], saved['access'])])


def native_diagnostics(t, report, row, labels, message):
    name, device = manager_name(report), report['device']
    status, access = native_statuses(report)
    zone = report['zone']
    params = dict(tool=name, device=device, zone=zone, port=report['port'])
    special = {'save': 'temporary', 'activate': 'disabled', 'missing': 'missing'}
    if message in ('stopped', 'mismatch', 'unreadable'):
        summary = hint = ''
    elif status in special:
        key = 'nf_'+special[status]
        summary, hint = t(key).format(**params), t(key+'_hint').format(**params)
    elif status == 'blocked':
        summary, hint = t('nf_complex'), t('nf_blocked')
    else:
        summary = t('ports_summary_'+status).format(**params)
        hint = t('nf_restricted_hint' if status == 'restricted' else 'nf_allowed_hint').format(**params)

    def state(value, compact=False):
        if value in ('policy', 'accept'):
            return t('nf_yes' if compact else 'nf_allow'), 'ports-ok'
        if value == 'missing' and compact:
            return t('nf_no'), 'ports-warn'
        return labels[value], 'ports-warn'

    def table(title, names, live, stored):
        if not names:
            return ''
        if not zone:
            values = ''.join(row(label, *state(v)) for label,v in zip(names,live))
            return f'<div class="nf-rows"><strong>{h(title)}</strong><dl class="ports-list">{values}</dl></div>'
        items = []
        for label, now, after in zip(names,live,stored):
            cells = ''
            for value in (now, after):
                text, style = state(value, True)
                cells += f'<span class="{style}">{h(text)}</span>'
            items.append(f'<div><span class="mono">{h(label)}</span>{cells}</div>')
        return (f'<div class="nf-grid"><div><span>{h(title)}</span><span>{h(t("nf_now"))}</span>'
                f'<span>{h(t("nf_saved"))}</span></div>{"".join(items)}</div>')

    link = row(t('server_uplink'), device)
    if zone:
        fields = link + row(t('nf_zone'), zone) + row(t('nf_zone_devs'), ', '.join(report['interfaces']))
    else:
        fields = row(t('nf_inbound'), t('nf_'+report['policy']), '') + row(t('nf_outbound'), t('nf_'+report['outgoing']), '') + link
    stored = report.get('saved', report)
    ports = table(t('nf_ports'), ['UDP '+p for p in [report['port'], *report['other']]],
                  [report['udp'], *report['others']], [stored['udp'], *stored['others']])
    rules = f'''<section class="card nm-card"><div class="nm-bar"><h2>{icon('shield')}{h(name)}</h2>
        <span class="nf-active">{h(t('nf_active'))}</span></div><dl class="ports-list">{fields}</dl>{ports}</section>'''
    nets = report['nets']
    title = t('nf_nets') if nets else t('ports_public')
    if nets and not zone:
        title += ' · ' + t('ports_coverage').format(count=sum(v in ('accept','policy') for v in report['access']), total=len(nets))
    networks = table(title, nets or ['0.0.0.0/0'], report['access'], stored['access']) if report['https'] else ''
    return summary, hint, rules, networks


def udp_check(t, report):
    """Short warning, diagnostic text and tri-state result for the live IPv4 port."""
    port, live = report.get('port'), report.get('live')
    tool = manager_name(report) if report.get('tool') else ''
    if not live:
        return '', t('ports_stopped' if live == '' else 'ports_unknown'), None
    if live != port:
        return t('port_diff'), t('ports_summary_mismatch').format(
            port=port, live=live, iface=report.get('interface', 'VPN')), False
    verdict = report.get('udp')
    if verdict in ('missing', 'blocked'):
        key = 'port_absent' if verdict == 'missing' else 'port_denied'
        return t(key).format(tool=tool), t(key+'_detail').format(tool=tool, port=port), False
    if verdict in ('accept', 'policy'):
        key = 'port_allow_detail' if verdict == 'accept' else 'port_policy_detail'
        return '', t(key).format(tool=tool, port=port), True
    if verdict == 'restricted':
        return '', t('ports_summary_restricted').format(port=port), None
    return '', t('ports_unknown'), None


def fleet_port_warning(server, lang):
    report = server.get('port_health')
    if not server.get('running') or not report:
        return None
    label, detail, _ = udp_check(lambda key: tr(lang, key), dict(report, interface=server['interface']))
    if label:
        return {'label': label, 'detail': server['interface']+' · '+detail}
    return None


def firewall_history(t, iface):
    rows = []
    try:
        entries = ctl('audit-list', {}).get('entries', [])
    except RuntimeError:
        entries = None
    for entry in reversed(entries or []):
        event = entry.get('event')
        if event not in ('firewall_applied', 'firewall_confirmed', 'firewall_reverted'):
            continue
        match = re.fullmatch(r'(awg[0-9]{1,2}) [\w-]+ ((?:UDP|TCP) \d+(?: (?:UDP|TCP) \d+)?)(?: (.*))?',
                             str(entry.get('target', '')))
        if not match or match[1] != iface:
            continue
        key = event.removeprefix('firewall_')
        if key == 'reverted':
            key = {'timeout':'timeout', 'manual':'manual', 'sync':'sync', 'failed':'failed',
                   'confirmation failed':'failed'}.get(match[3], 'reverted')
        ports = match[2]
        try: at = datetime.fromisoformat(str(entry.get('timestamp', ''))[:19]+'+00:00').timestamp()
        except ValueError: continue
        stamp = page_when(at)
        style = 'ports-warn' if event == 'firewall_reverted' else ''
        rows.append(f'<div><dt>{h(stamp)} {zone_mark(at)} · {h(ports)}</dt><dd class="{style}">{h(t("fw_history_"+key))}</dd></div>')
    body = ('<dl class="ports-list">'+''.join(rows)+'</dl>' if rows else
            '<p class="nm-sub">'+h(t('fw_history_error' if entries is None else 'fw_history_none'))+'</p>')
    return f'''<details class="card nm-card"><summary class="nm-bar"><h2>{icon('clock',19)} {h(t('fw_history'))}</h2>
        <span class="nm-sub">{h(iface)} · {h(t('fw_history_count').format(count=len(rows)))} {icon('chevron-right',15)}</span>
        </summary>{body}</details>'''


def ports_page(request):
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    title = t('ports_title')
    try:
        report = control(request, 'port-status')
    except RuntimeError as exc:
        return error_page(request, title, exc, back=scoped_prefix(request) + '/overview')

    def row(label, value, style='mono'):
        return f'<div><dt>{h(label)}</dt><dd class="{style}">{h(value)}</dd></div>'

    iface = selected_server(request)
    path = scoped_prefix(request) + '/ports'
    pending = report.get('pending')
    if pending and pending['interface'] == iface:
        return firewall_pending(request, t, path, pending, report)
    action = notice_html = ''
    managed = report.get('native', False)
    if managed:
        udp, access = native_statuses(report)
        if 'blocked' in (udp, *access):
            notice_html = f'<div class="ports-notice ports-warn">{icon("alert")}{h(t("nf_blocked"))}</div>'
    elif report['tool'] in ('ufw', 'firewalld', 'conflict'):
        reason = 'nf_conflict' if report['tool']=='conflict' else 'nf_shared' if report.get('shared') else 'nf_complex_hint'
        notice_html = f'<div class="ports-notice ports-warn">{icon("alert")}{h(t(reason))}</div>'
    if pending:
        target = h(pending['interface'])
        action = f'<a class="btn btn-secondary" href="/servers/{target}/ports">{h(t("fw_other").format(iface=target))}</a>'
    elif report['tool'] in ('iptables', 'iptables-nft', 'iptables-legacy') or (managed and not notice_html):
        if request.query_params.get('configure') == '1':
            return firewall_pick(request, t, path, report)
        action = f'<a class="btn btn-primary" href="{path}?configure=1">{icon("shield",18)}{h(t("fw_manage"))}</a>'
    result = request.session.pop('firewall_result', '')
    if result in ('saved', 'reverted'):
        notice_html = f'<div role="status" class="ports-notice ports-ok">{icon("check")}{h(t("fw_"+result))}</div>'
    number, live, device = report['port'], report['live'], report['device']
    verdict = report['udp']
    if managed:
        verdict = native_statuses(report)[0]
    labels = {'accept': 'ACCEPT', 'policy': t('ports_policy_accept'), 'missing': t('ports_missing'),
              'blocked': t('ports_blocked'), 'restricted': t('ports_restricted'), 'unknown': t('ports_unknown')}
    labels.update(save=t('nf_runtime'), activate=t('nf_permanent'))
    if managed:
        labels['accept'] = t('nf_allow')
    tone = 'ok' if verdict in ('accept', 'policy') else 'warn'
    message = verdict
    if not live:
        message = 'stopped' if live == '' else 'unreadable'
    elif live != number:
        message = 'mismatch'
    notice = 'error' if message == 'mismatch' else 'warn' if message != verdict else tone
    if managed:
        summary, hint, native_rules, native_networks = native_diagnostics(t, report, row, labels, message)
    if not managed or message != verdict:
        summary = t('ports_summary_' + message).format(port=number, live=live, iface=iface)
        hint = t('ports_hint_' + message)
    if verdict == 'unknown' and report['tool'] in ('ufw', 'firewalld') and message == verdict:
        summary, hint = t('nf_complex'), t('ports_manager').format(tool=manager_name(report))
    listening = f'UDP {live}' if live else t('ports_stopped' if live == '' else 'ports_unknown')
    udp = f'UDP {number}'
    metrics = (row(t('ports_config'), udp) + row(t('ports_live').format(iface=iface), listening,
               'mono ports-error' if message == 'mismatch' else 'mono')
               + row(t('nf_access').format(tool=manager_name(report)) if managed else t('ports_rule').format(port=number),
                     labels[verdict], 'ports-' + tone))
    stamp = report.get('checked_at')
    checked = (page_when(stamp)+' '+zone_mark(stamp)) if stamp else ''
    vpn = ports_way(t, iface, number, live, tone if message == verdict else 'warn') + f'''<section class="card nm-card nm-stack">
        <div class="nm-bar"><h2>{icon('activity')}VPN · {h(iface)}</h2>
        <span class="nm-sub">{h(t('server_uplink'))} · {h(device or '—')}
        {h(' · '+t('fw_checked')+' '+checked) if checked else ''}</span></div>
        <dl class="ports-metrics">{metrics}</dl>
        <div class="ports-notice ports-{notice}">{icon('check' if notice == 'ok' else 'alert', 20)}
        <div><strong>{h(summary)}</strong><p>{h(hint)}</p></div></div></section>'''

    tool = report['tool']
    firewall = tool or t('ports_unknown' if tool is None else 'ports_undetected')
    rows = row(t('ports_policy'), report['policy'] or '—')
    suffix = f' · {device}' if device else ''
    rows += row(udp + suffix, labels[verdict], 'ports-' + tone)
    for other in report['other']:
        rows += row(f'UDP {other}' + suffix, 'ACCEPT', 'ports-ok')
    if report['tail']:
        rows += row(t('ports_tail'), ' → '.join(report['tail']))
    command = 'sudo awg31 firewall --check'
    rules = f'''<section class="card nm-card">
        <div class="nm-bar"><h2>{icon('shield')}{h(t('ports_firewall'))}</h2><span class="nm-sub">{h(firewall)}</span></div>
        <dl class="ports-list">{rows}</dl>
        <label class="nm-sub" for="ports-check">{h(t('ports_check'))}</label>
        <div class="nm-bar ports-command"><input id="ports-check" class="mono" readonly value="{command}">
        <button type="button" class="quiet-link" data-copy-target="ports-check">{h(t('copy'))}</button></div>
        <p class="nm-sub" id="copy-status" aria-live="polite" data-copy-ok="{h(t('copy_ok'))}"
           data-copy-failed="{h(t('copy_failed'))}"></p></section>'''

    if managed:
        rules = native_rules
    elif tool in ('ufw', 'firewalld', 'conflict'):
        name = manager_name(report) if tool != 'conflict' else 'UFW + firewalld'
        rules = f'''<section class="card nm-card"><h2>{icon('shield')}{h(name)}</h2>
            <p class="nm-sub">{h(t(reason))}</p></section>'''
    https, local, nets = report['https'], report['local'], report['nets']
    access = report['access']
    rows = row(t('ports_https'), f'TCP {https}' if https else '—')
    rows += row(t('ports_backend'), f'127.0.0.1:{local}' if local else '—')
    details = ''
    if https:
        rows += row(t('ports_signin'), t('ports_list' if nets else 'ports_public'), '')
        if nets:
            count = sum(item in ('accept', 'policy') for item in access)
            coverage = t('ports_coverage').format(count=count, total=len(nets))
            confirmed = count == len(nets)
            items = ''.join(row(net, labels[access[i]] if access else labels['unknown'], '')
                            for i, net in enumerate(nets))
            details = f'''<details><summary>{h(t('ports_nets'))} ({len(nets)})</summary>
                <dl class="ports-list ports-nets">{items}</dl></details>'''
        else:
            coverage = labels[access[0]] if access else labels['unknown']
            confirmed = bool(access and access[0] in ('accept', 'policy'))
        if not access or (nets and all(item == 'unknown' for item in access)):
            coverage = labels['unknown']
        if managed:
            details = native_networks
        else:
            rows += row(t('ports_input'), coverage, 'ports-ok' if confirmed else 'ports-warn')
    else:
        details = f'<p class="nm-sub">{h(t("ports_site_error" if https is None else "ports_local"))}</p>'
    panel = f'''<section class="card nm-card">
        <div class="nm-bar"><h2>{icon('lock')}{h(t('ports_panel'))}</h2><span class="nm-sub">Nginx</span></div>
        <dl class="ports-list">{rows}</dl>{details}</section>'''
    return page(title, f'''<div class="nm-stack ports">{notice_html}{vpn}<div class="ports-columns">{rules}{panel}</div>
        {firewall_history(t, iface)}
        <p class="nm-sub">{h(t('nf_scope' if managed else 'ports_scope'))}</p></div>''', request, heading_action=action)


def firewall_step(request, t, path, step, content):
    phases = []
    for i, key in enumerate(('choose', 'review', 'confirm'), 1):
        state = 'done' if i < step else 'now' if i == step else ''
        mark = icon('check', 16) if i < step else i
        phases.append(f'<span class="phase {state}"><b>{mark}</b>{h(t("fw_"+key))}</span>')
    back = (f'<a class="back" href="{path}">{icon("chevron-left",18)}{h(t("fw_back"))}</a>'
            if step < 3 else '<span></span>')
    return page(t('ports_title'), f'''<div id="fw-flow" class="nm-stack ports">
        <div class="tools">{back}<div class="phases">{'<i></i>'.join(phases)}</div></div>
        {content}<p class="nm-sub">{h(t('nf_scope'))}</p></div>''', request)


def firewall_pick(request, t, path, report):
    choice = request.query_params.get('choice')
    parts = []

    def pick(key, label, desc, badge, count, details=''):
        checked = ' checked' if choice in (key, 'both') else ''
        parts.append(f'''<label class="pick">
            <input type="checkbox" name="{key}" value="1" data-rules="{count}"{checked}>
            <span><span class="lead">{h(label)}</span><span class="desc">{h(desc)}</span></span>
            <span class="badge">{h(badge)}</span>{details}</label>''')

    managed = report.get('native')
    missing = ('missing', 'restricted', 'save', 'activate') if managed else ('missing', 'restricted', 'blocked')
    udp, access = native_statuses(report) if managed else (report['udp'], report['access'])
    if report['device'] and report['live'] == report['port'] and udp in missing:
        desc = t('nf_'+udp+'_vpn') if udp in ('save','activate') else t('fw_udp')
        badge = {'save':'nf_runtime','activate':'nf_permanent'}.get(udp,'ports_'+udp)
        pick('vpn', 'VPN · '+selected_server(request),
             desc.format(port=report['port'], device=report['device'], zone=report.get('zone')), t(badge), 1)
    nets = report['nets']
    if (report['https'] and nets and len(nets) == len(access) and 'unknown' not in access
            and '0.0.0.0/0' not in nets and any(v in missing for v in access) and report.get('panel_eligible', True)):
        rows = []
        count = 0
        for net, verdict in zip(nets, access):
            absent = verdict in missing
            count += int(absent)
            style = 'warn' if absent else 'ok'
            label = t('fw_missing' if absent else 'fw_already')
            attrs = f' data-fw-add="{h(t("fw_add"))}"' if absent else ''
            if verdict in ('save', 'activate'):
                label = t('nf_runtime' if verdict=='save' else 'nf_permanent')
                attrs = f' data-fw-add="{h(t("nf_"+verdict))}"'
            rows.append(f'<span class="ip"><span class="mono">{h(net)}</span><strong class="ports-{style}">'
                        f'{icon("plus" if absent else "check",16)}<span{attrs}>{h(label)}</span></strong></span>')
        pick('panel', t('fw_web')+' · HTTPS', t('fw_tcp').format(port=report['https']),
             t('ports_coverage').format(count=len(nets)-count, total=len(nets)), count,
             f'<span class="ips">{"".join(rows)}</span>')
    intro = t('nf_pick_'+report['tool']).format(**report) if managed else t('fw_pick')
    actions = (f'''<div class="actions"><span class="mut" aria-live="polite" data-fw-count="{h(t('nf_total' if managed else 'fw_total'))}"
        data-empty="{h(t('fw_none'))}"></span><button class="btn btn-primary" type="submit">{h(t('fw_check'))}
        {icon('arrow',18)}</button></div>''' if parts else f'<p class="desc">{h(t("fw_unavailable"))}</p>')
    return firewall_step(request, t, path, 1, f'''<form class="card nm-card" method="post" action="{path}/preview">
        {csrf(request)}<div class="row"><h2>{icon('shield')}{h(t('fw_title'))}</h2>
        <span class="mut">{h(manager_title(t,report))}</span></div>
        <p class="desc">{h(intro) if parts else ''}</p>{''.join(parts)}{actions}</form>''')


def firewall_review(request, t, path, choice, plan):
    report = plan['status']
    managed = report.get('native')
    only_save = all(e.get('mode') == 'save' for e in plan['changes'])
    rows = []
    for item in plan['changes']:
        vpn = item['protocol'] == 'udp'
        label = 'VPN · '+selected_server(request) if vpn else t('fw_web')
        detail = item['device'] if vpn else 'HTTPS · Nginx'
        mode = item.get('mode','allow')
        if mode == 'save':
            detail = t('nf_unchanged')
        action = t('nf_'+('add' if mode=='allow' else mode)) if managed else 'ACCEPT'
        rows.append(f'''<div class="line"><span class="mono">{h(item['protocol'].upper())} {h(item['number'])}</span>
            <span>{h(label)}<small>{h(detail)}</small></span><span class="mono">{h(item['source'])}
            <small>{h(t('fw_any' if vpn else 'fw_list'))}</small></span>
            <span class="mono add">{icon('archive' if mode=='save' else 'plus',16)} {h(action)}</span></div>''')
    heading = ''.join(f'<span>{h(t("fw_"+key))}</span>' for key in ('port','purpose','source','action'))
    tail = ' → '.join(report['tail'])
    position = t('fw_insert' if tail else 'fw_end').format(tail=tail, policy=report['policy'])
    if managed:
        position = t('nf_review_'+report['tool']).format(**report)
    timer = report['tool'] == 'firewalld'
    keep = [t('fw_existing')] + ['UDP '+p for p in report['other']]
    if report['local']:
        keep.append('127.0.0.1:'+report['local'])
    access = native_statuses(report)[1] if managed else report['access']
    keep += [net for net, verdict in zip(report['nets'], access) if verdict == 'accept']
    return firewall_step(request, t, path, 2, f'''<form class="card nm-card" method="post" action="{path}/apply">
        {csrf(request)}<input type="hidden" name="digest" value="{h(plan['digest'])}">
        <input type="hidden" name="choice" value="{choice}">
        <div class="row"><h2>{icon('list')}{h(t('fw_preview'))}</h2>
        <span class="mut">{h(manager_title(t,report))}</span></div>
        <p class="desc">{h(position)}</p><div class="changes"><div class="line head">{heading}</div>{''.join(rows)}</div>
        <div class="unchanged">{icon('lock',18)}<span><b>{h(t('fw_keep'))}</b> · {h(', '.join(keep))}</span></div>
        <div class="ports-notice ports-warn">{icon('clock')}<div><strong>{h(t('nf_timer' if timer else 'fw_warning'))}</strong>
        <p>{h(t('nf_timer_hint' if timer else 'fw_hint'))}</p></div></div><div class="actions">
        <a class="btn btn-secondary" href="{path}?configure=1&amp;choice={choice}">{icon('chevron-left',18)}{h(t('fw_choose'))}</a>
        <button class="btn btn-primary" type="submit">{icon('shield',18)}{h(t('nf_to_confirm' if only_save else 'fw_apply'))}</button></div></form>''')


def firewall_pending(request, t, path, trial, report):
    left = trial['left']
    entries = trial.get('entries', [])
    only_save = entries and all(e['mode']=='save' for e in entries)
    tag = f'<p class="nm-sub">{h(manager_title(t,report))}</p>' if entries else ''
    instructions = t('nf_verify_hint' if entries else 'fw_verify') if left else t('fw_expired')
    rows = []
    for port in trial['ports']:
        vpn = port.startswith('UDP')
        label = 'VPN' if vpn else t('fw_web')
        detail = report['device'] if vpn else 'Nginx'
        matching = [e for e in entries if e['protocol']==('udp' if vpn else 'tcp')]
        added = t('nf_unchanged' if matching and all(e['mode']=='save' for e in matching) else 'fw_added')
        rows.append(f'<div class="ip"><span>{h(label)} · <b class="mono">{h(port)}</b> · {h(detail)}</span>'
                    f'<strong>{icon("check",16)}{h(added)}</strong></div>')
    return firewall_step(request, t, path, 3, f'''<section class="card nm-card pending">
        <div class="clockbox"><div class="dial"><div class="face">
        <span class="mono" data-fw-clock="{left}">{left//60:02}:{left%60:02}</span><small>{h(t('nf_remaining' if only_save else 'fw_left'))}</small></div></div>
        <div>{tag}<h2>{h(t('nf_verify' if entries else 'fw_temporary'))}</h2><p class="desc">{h(instructions)}</p></div></div>
        {''.join(rows)}<div class="ip"><span>{h(t('fw_session'))} · <b class="mono">{h(client_address(request))}</b></span>
        <strong>{icon('activity',18)}{h(t('fw_responding'))}</strong></div>
        <form class="actions" method="post" action="{path}/revert">{csrf(request)}
        <input type="hidden" name="id" value="{h(trial['id'])}"><div class="buttons">
        <button class="btn btn-secondary" type="submit">{icon('restart',18)}{h(t('nf_cancel' if only_save else 'fw_revert'))}</button>
        <button class="btn btn-primary" type="submit" formaction="{path}/confirm" {'' if left else 'disabled'}>
        {icon('check',18)}{h(t('fw_save'))}</button></div></form></section>''')


@app.post('/servers/{interface}/ports/{action}')
async def firewall_action(request: Request, interface: str, action: str):
    require_admin(request)
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    path = scoped_prefix(request) + '/ports'
    if action not in ('preview', 'apply', 'confirm', 'revert') or interface not in [s['interface'] for s in server_list()]:
        raise HTTPException(404)
    t = lambda key: tr(lang_of(request), key)
    if action == 'preview':
        chosen = [key for key in ('vpn','panel') if form.get(key) == '1']
        if not chosen:
            return error_page(request, t('fw_title'), t('fw_none'), back=path+'?configure=1')
        data = {'choice': 'both' if len(chosen) == 2 else chosen[0]}
    elif action == 'apply':
        data = {'choice': str(form.get('choice','')), 'digest': str(form.get('digest',''))}
    else:
        data = {'id': str(form.get('id',''))}
    try:
        result = control(request, 'firewall-'+action, data)
    except RuntimeError as exc:
        key = {'Review earlier INPUT rules': 'fw_blocked', 'Check the panel access list': 'fw_acl',
               'Check native firewall rules': 'nf_complex_hint',
               'Pending firewall confirmation': 'fw_pending', 'Firewall confirmation expired': 'fw_expired',
               'Firewall settings changed': 'fw_changed', 'Firewall trial changed': 'fw_changed',
               'No new rules': 'fw_changed', 'Check the live VPN port': 'fw_changed'}.get(str(exc))
        return error_page(request, t('fw_title'), t(key) if key else exc, back=path)
    if action == 'preview':
        return firewall_review(request, t, path, data['choice'], result)
    if action != 'apply':
        request.session['firewall_result'] = 'saved' if action == 'confirm' else 'reverted'
    return RedirectResponse(path, status_code=303)
