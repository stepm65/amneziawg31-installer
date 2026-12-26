# 1.26: the second view of the overview (/?view=network; the first one, the load, is in servers.py). The network as a tree: this machine in the middle, its servers around it and their clients
# at the ends. panel.js draws it from /api/overview/telemetry?tree=1; here are the frame, the links that work
# without it and the list of what needs attention.


def tone(interface):
    """The colour of a server: by its number, so that it is the same on every page and after another is deleted."""
    return 'tone-' + str(int(re.sub(r'\D', '', str(interface)) or 0) % 6)


def tree_clients(clients, now=None):
    """[name, received, sent, state] for the tree; state: 2 connected, 1 not connected, 0 disabled."""
    now = now or time.time()
    result = []
    for c in clients:
        stats = c.get('stats') or {}
        fresh = int(stats.get('handshake') or 0) > now - 180
        result.append([str(c.get('name', '')), max(0, int(stats.get('received') or 0)), max(0, int(stats.get('sent') or 0)),
                       (2 if fresh else 1) if c.get('enabled') else 0])
    return result


def home_notices(request, servers, t, lang):
    """What needs attention: (title, text, button)."""
    admin = is_admin(request)
    found = []
    def go(url, label): return f'<a class="btn btn-secondary" href="{h(url)}">{h(t(label))}</a>'
    soon = datetime.fromtimestamp(time.time() + 3 * 86400, timezone.utc).isoformat()
    for server in servers:
        name = server['interface']
        if not server.get('running'):
            button = (f'<form method="post" action="/server/{h(name)}/start">{csrf(request)}<button type="submit" class="btn btn-primary">'
                      f'{h(t("home_start"))}</button></form>' if admin else '')
            found.append((t('home_n_stopped').format(name=name), t('home_n_stopped_text'), button))
        warning = fleet_port_warning(server, lang) if admin else None
        if warning: found.append((f'{name}: {warning["label"]}', warning['detail'], go(f'/servers/{name}/ports', 'home_open')))
        try: clients = ctl('list', {'interface': name}).get('clients', [])
        except (RuntimeError, ValueError, TypeError): clients = []
        for key, number in (('expiring', sum(1 for c in clients if c.get('enabled') and c.get('expires_at') and c['expires_at'] <= soon)),
                            ('quota_near', sum(1 for c in clients if quota_near(c)))):
            if number: found.append((name, t('status_i_' + key).format(n=number), go(f'/servers/{name}/clients?flag={key}', 'home_open')))
    if admin:
        try: sealed = ctl('backup-encryption', {}).get('enabled')
        except (RuntimeError, AttributeError): sealed = None
        if sealed is False: found.append((t('home_n_plain'), t('home_n_plain_text'), go('/maintenance?tab=backup-encryption', 'home_n_plain_do')))
        newer = newer_release()
        if newer: found.append((t('home_n_build' if newer.startswith('dev-') else 'home_n_release').format(v=newer), t('home_n_release_text'), go('/maintenance?tab=update', 'home_open')))
    return found


def count_word(n, lang, key):
    """«1 замечание», «3 замечания», «5 замечаний»: three forms in one line of the dictionary, divided by |."""
    one, few, many = tr(lang, key).split('|')
    if lang != 'ru': return f'{n} {one if n == 1 else many}'
    return f'{n} ' + (one if n % 10 == 1 and n % 100 != 11 else few if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else many)


def home_tabs(view, t):
    links = ''.join(f'<a class="server-tab{" active" if key == view else ""}" href="{url}"{" aria-current=page" if key == view else ""}>{h(t(label))}</a>'
                    for key, url, label in (('load', '/', 'home_load'), ('tree', '/?view=network', 'home_tree')))
    return f'<nav class="server-tabs" aria-label="{h(t("nav_overview"))}">{links}</nav>'


def tree_box(request, servers, t, only=''):
    """The place of the tree; only: one server with its clients as rows."""
    listed = ''.join(f'<li><a href="/servers/{h(s["interface"])}/overview">{h(s["interface"])}</a> '
                     f'{h(t("home_up" if s.get("running") else "home_down"))}</li>' for s in servers)
    starts = ''.join(f'<form method="post" action="/server/{h(s["interface"])}/start" data-tree-start="{h(s["interface"])}" hidden>{csrf(request)}'
                     f'<button type="submit" class="btn btn-primary">{h(t("home_start"))}</button></form>' for s in servers) if is_admin(request) else ''
    words = {'cpu': 'home_cpu', 'ram': 'home_ram', 'disk': 'home_disk', 'more': 'home_more', 'kbit': 'unit_kbit', 'mbit': 'unit_mbit', 'gbit': 'unit_gbit',
             'lost': 'home_lost', 'label': 'home_tree_label', 'off': 'path_lost', 'down': 'home_down', 'none': 'no_clients'}
    data = ' '.join(f'data-{key}="{h(t(word))}"' for key, word in words.items())
    return (f'<div class="net-tree{" is-single" if only else ""}" id="net-tree" data-only="{h(only)}" {data}>'
            f'<ul class="net-list">{listed}</ul>{starts}<p class="net-lost" role="status"></p></div>')


def home_attention(request, servers, t, lang):
    """The button with the number of notices, for the heading of both views, and its dialog."""
    notices = home_notices(request, servers, t, lang)
    rows = ''.join(f'<li><div><h3>{h(title)}</h3><p>{h(text)}</p></div>{button}</li>' for title, text, button in notices)
    action = (f'<button type="button" class="btn btn-secondary home-notices-open" data-modal-open="home-notices">{h(count_word(len(notices), lang, "home_notices_n"))}</button>'
              if notices else f'<span class="home-fine">{icon("check",16)}{h(t("home_fine"))}</span>')
    dialog = (f'<dialog class="awg-modal home-notices" id="home-notices" aria-labelledby="home-notices-title"><div class="modal-header">'
              f'<h2 id="home-notices-title">{h(t("home_notices"))}</h2><button type="button" class="icon-btn modal-close" aria-label="{h(t("close_window"))}">{icon("x",20)}</button></div>'
              f'<div class="modal-body"><ul>{rows}</ul></div></dialog>' if notices else '')
    return action, dialog


def home_tree(request, servers, t, lang):
    action, dialog = home_attention(request, servers, t, lang)
    if not servers:
        body = (f'<div class="infra-empty"><p>{h(t("home_empty"))}</p>'
                f'<a class="btn btn-primary" href="/servers">{h(t("home_empty_do"))}</a></div>')
    else:
        body = tree_box(request, servers, t)
    return page(t('nav_overview'), home_tabs('tree', t) + body + dialog, request, heading_action=action)
