# The second view of the overview (/?view=network; the first one, the load, is in servers.py). The network as a tree:
# this machine in the middle, its servers around it and their clients at the ends. panel.js draws it from
# /api/overview/telemetry?tree=1; here are the frame and the links that work without it.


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


def home_tabs(view, t):
    links = ''.join(f'<a class="server-tab{" active" if key == view else ""}" href="{url}"{" aria-current=page" if key == view else ""}>{h(t(label))}</a>'
                    for key, url, label in (('load', '/', 'home_load'), ('tree', '/?view=network', 'home_tree')))
    return f'<nav class="server-tabs" aria-label="{h(t("nav_overview"))}">{links}</nav>'


def tree_box(request, servers, t):
    """The place of the tree."""
    listed = ''.join(f'<li><a href="/servers/{h(s["interface"])}/overview">{h(s["interface"])}</a> '
                     f'{h(t("home_up" if s.get("running") else "home_down"))}</li>' for s in servers)
    starts = ''.join(f'<form method="post" action="/server/{h(s["interface"])}/start" data-tree-start="{h(s["interface"])}" hidden>{csrf(request)}'
                     f'<button type="submit" class="btn btn-primary">{h(t("home_start"))}</button></form>' for s in servers) if is_admin(request) else ''
    words = {'cpu': 'home_cpu', 'ram': 'home_ram', 'disk': 'home_disk', 'more': 'home_more', 'kbit': 'unit_kbit', 'mbit': 'unit_mbit', 'gbit': 'unit_gbit',
             'lost': 'home_lost', 'label': 'home_tree_label'}
    data = ' '.join(f'data-{key}="{h(t(word))}"' for key, word in words.items())
    return (f'<div class="net-tree" id="net-tree" {data}>'
            f'<ul class="net-list">{listed}</ul>{starts}<p class="net-lost" role="status"></p></div>')


def home_tree(request, servers, t):
    if servers: body = f'<section class="card net-panel">{tree_box(request, servers, t)}</section>'
    else: body = f'<div class="infra-empty">{h(t("home_empty"))}</div>'
    return page(t('global_overview'), home_tabs('tree', t) + body, request)
