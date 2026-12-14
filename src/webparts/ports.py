# Diagnostics and scoped, temporary IPv4 INPUT rules.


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
    if pending:
        target = h(pending['interface'])
        action = f'<a class="btn btn-secondary" href="/servers/{target}/ports">{h(t("fw_other").format(iface=target))}</a>'
    elif report['tool'] in ('iptables', 'iptables-nft', 'iptables-legacy'):
        if request.query_params.get('configure') == '1':
            return firewall_pick(request, t, path, report)
        action = f'<a class="btn btn-primary" href="{path}?configure=1">{icon("shield",18)}{h(t("fw_manage"))}</a>'
    result = request.session.pop('firewall_result', '')
    if result in ('saved', 'reverted'):
        notice_html = f'<div role="status" class="ports-notice ports-ok">{icon("check")}{h(t("fw_"+result))}</div>'
    number, live, device = report['port'], report['live'], report['device']
    verdict = report['udp']
    labels = {'accept': 'ACCEPT', 'policy': t('ports_policy_accept'), 'missing': t('ports_missing'),
              'blocked': t('ports_blocked'), 'restricted': t('ports_restricted'), 'unknown': t('ports_unknown')}
    tone = 'ok' if verdict in ('accept', 'policy') else 'warn'
    message = verdict
    if not live:
        message = 'stopped' if live == '' else 'unreadable'
    elif live != number:
        message = 'mismatch'
    notice = 'error' if message == 'mismatch' else 'warn' if message != verdict else tone
    summary = t('ports_summary_' + message).format(port=number, live=live, iface=iface)
    hint = t('ports_hint_' + message)
    if verdict == 'unknown' and report['tool'] in ('ufw', 'firewalld') and message == verdict:
        hint = t('ports_manager').format(tool=report['tool'])
    listening = f'UDP {live}' if live else t('ports_stopped' if live == '' else 'ports_unknown')
    udp = f'UDP {number}'
    metrics = (row(t('ports_config'), udp) + row(t('ports_live').format(iface=iface), listening,
               'mono ports-error' if message == 'mismatch' else 'mono')
               + row(t('ports_rule').format(port=number), labels[verdict], 'ports-' + tone))
    vpn = f'''<section class="card nm-card nm-stack">
        <div class="nm-bar"><h2>{icon('activity')}VPN · {h(iface)}</h2>
        <span class="nm-sub">{h(t('server_uplink'))} · {h(device or '—')}</span></div>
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
        rows += row(t('ports_input'), coverage, 'ports-ok' if confirmed else 'ports-warn')
    else:
        details = f'<p class="nm-sub">{h(t("ports_site_error" if https is None else "ports_local"))}</p>'
    panel = f'''<section class="card nm-card">
        <div class="nm-bar"><h2>{icon('lock')}{h(t('ports_panel'))}</h2><span class="nm-sub">Nginx</span></div>
        <dl class="ports-list">{rows}</dl>{details}</section>'''
    return page(title, f'''<div class="nm-stack ports">{notice_html}{vpn}<div class="ports-columns">{rules}{panel}</div>
        <p class="nm-sub">{h(t('ports_scope'))}</p></div>''', request, heading_action=action)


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
        {content}<p class="nm-sub">{h(t('ports_scope'))}</p></div>''', request)


def firewall_pick(request, t, path, report):
    choice = request.query_params.get('choice')
    parts = []

    def pick(key, label, desc, badge, count, details=''):
        checked = ' checked' if choice in (key, 'both') else ''
        parts.append(f'''<label class="pick">
            <input type="checkbox" name="{key}" value="1" data-rules="{count}"{checked}>
            <span><span class="lead">{h(label)}</span><span class="desc">{h(desc)}</span></span>
            <span class="badge">{h(badge)}</span>{details}</label>''')

    missing = ('missing', 'restricted', 'blocked')
    if report['device'] and report['live'] == report['port'] and report['udp'] in missing:
        pick('vpn', 'VPN · '+selected_server(request),
             t('fw_udp').format(port=report['port'], device=report['device']), t('ports_'+report['udp']), 1)
    nets = report['nets']
    access = report['access']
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
            rows.append(f'<span class="ip"><span class="mono">{h(net)}</span><strong class="ports-{style}">'
                        f'{icon("plus" if absent else "check",16)}<span{attrs}>{h(label)}</span></strong></span>')
        pick('panel', t('fw_web')+' · HTTPS', t('fw_tcp').format(port=report['https']),
             t('ports_coverage').format(count=len(nets)-count, total=len(nets)), count,
             f'<span class="ips">{"".join(rows)}</span>')
    actions = (f'''<div class="actions"><span class="mut" aria-live="polite" data-fw-count="{h(t('fw_total'))}"
        data-empty="{h(t('fw_none'))}"></span><button class="btn btn-primary" type="submit">{h(t('fw_check'))}
        {icon('arrow',18)}</button></div>''' if parts else f'<p class="desc">{h(t("fw_unavailable"))}</p>')
    return firewall_step(request, t, path, 1, f'''<form class="card nm-card" method="post" action="{path}/preview">
        {csrf(request)}<div class="row"><h2>{icon('shield')}{h(t('fw_title'))}</h2>
        <span class="mut">{h(report['tool'])} · IPv4 · INPUT</span></div>
        <p class="desc">{h(t('fw_pick')) if parts else ''}</p>{''.join(parts)}{actions}</form>''')


def firewall_review(request, t, path, choice, plan):
    report = plan['status']
    rows = []
    for item in plan['changes']:
        vpn = item['protocol'] == 'udp'
        label = 'VPN · '+selected_server(request) if vpn else t('fw_web')
        detail = item['device'] if vpn else 'HTTPS · Nginx'
        rows.append(f'''<div class="line"><span class="mono">{h(item['protocol'].upper())} {h(item['number'])}</span>
            <span>{h(label)}<small>{h(detail)}</small></span><span class="mono">{h(item['source'])}
            <small>{h(t('fw_any' if vpn else 'fw_list'))}</small></span>
            <span class="mono add">{icon('plus',16)} ACCEPT</span></div>''')
    heading = ''.join(f'<span>{h(t("fw_"+key))}</span>' for key in ('port','purpose','source','action'))
    tail = ' → '.join(report['tail'])
    position = t('fw_insert' if tail else 'fw_end').format(tail=tail, policy=report['policy'])
    keep = [t('fw_existing')] + ['UDP '+p for p in report['other']]
    if report['local']:
        keep.append('127.0.0.1:'+report['local'])
    keep += [net for net, verdict in zip(report['nets'], report['access']) if verdict == 'accept']
    return firewall_step(request, t, path, 2, f'''<form class="card nm-card" method="post" action="{path}/apply">
        {csrf(request)}<input type="hidden" name="digest" value="{h(plan['digest'])}">
        <input type="hidden" name="choice" value="{choice}">
        <div class="row"><h2>{icon('list')}{h(t('fw_preview'))}</h2>
        <span class="mut">{h(report['tool'])} · IPv4 · INPUT</span></div>
        <p class="desc">{h(position)}</p><div class="changes"><div class="line head">{heading}</div>{''.join(rows)}</div>
        <div class="unchanged">{icon('lock',18)}<span><b>{h(t('fw_keep'))}</b> · {h(', '.join(keep))}</span></div>
        <div class="ports-notice ports-warn">{icon('clock')}<div><strong>{h(t('fw_warning'))}</strong>
        <p>{h(t('fw_hint'))}</p></div></div><div class="actions">
        <a class="btn btn-secondary" href="{path}?configure=1&amp;choice={choice}">{icon('chevron-left',18)}{h(t('fw_choose'))}</a>
        <button class="btn btn-primary" type="submit">{icon('shield',18)}{h(t('fw_apply'))}</button></div></form>''')


def firewall_pending(request, t, path, trial, report):
    left = trial['left']
    rows = []
    for port in trial['ports']:
        vpn = port.startswith('UDP')
        label = 'VPN' if vpn else t('fw_web')
        detail = report['device'] if vpn else 'Nginx'
        rows.append(f'<div class="ip"><span>{h(label)} · <b class="mono">{h(port)}</b> · {h(detail)}</span>'
                    f'<strong>{icon("check",16)}{h(t("fw_added"))}</strong></div>')
    return firewall_step(request, t, path, 3, f'''<section class="card nm-card pending">
        <div class="clockbox"><div class="dial"><div class="face">
        <span class="mono" data-fw-clock="{left}">{left//60:02}:{left%60:02}</span><small>{h(t('fw_left'))}</small></div></div>
        <div><h2>{h(t('fw_temporary'))}</h2><p class="desc">{h(t('fw_verify' if left else 'fw_expired'))}</p></div></div>
        {''.join(rows)}<div class="ip"><span>{h(t('fw_session'))} · <b class="mono">{h(client_address(request))}</b></span>
        <strong>{icon('activity',18)}{h(t('fw_responding'))}</strong></div>
        <form class="actions" method="post" action="{path}/revert">{csrf(request)}
        <input type="hidden" name="id" value="{h(trial['id'])}"><div class="buttons">
        <button class="btn btn-secondary" type="submit">{icon('restart',18)}{h(t('fw_revert'))}</button>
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
               'Pending firewall confirmation': 'fw_pending', 'Firewall confirmation expired': 'fw_expired',
               'Firewall settings changed': 'fw_changed', 'Firewall trial changed': 'fw_changed',
               'No new rules': 'fw_changed', 'Check the live VPN port': 'fw_changed'}.get(str(exc))
        return error_page(request, t('fw_title'), t(key) if key else exc, back=path)
    if action == 'preview':
        return firewall_review(request, t, path, data['choice'], result)
    if action != 'apply':
        request.session['firewall_result'] = 'saved' if action == 'confirm' else 'reverted'
    return RedirectResponse(path, status_code=303)
