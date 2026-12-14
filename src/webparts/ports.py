# Read-only port diagnostics for the selected server and the shared panel.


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
    return page(title, f'''<div class="nm-stack ports">{vpn}<div class="ports-columns">{rules}{panel}</div>
        <p class="nm-sub">{h(t('ports_scope'))}</p></div>''', request)
