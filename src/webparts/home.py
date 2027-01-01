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


_guard = {'at': 0.0, 'data': None}


def guard_data():
    """The certificate, the filter and the backup as the root helper sees them; asked at most every 15 seconds."""
    if _guard['data'] is None or time.monotonic() - _guard['at'] > 15:
        try: found = ctl('guard-status', {})
        except RuntimeError: found = {}
        if not isinstance(found, dict) or 'cert' not in found: return {}          # not remembered: an update may be under way
        _guard.update(at=time.monotonic(), data=found)
    return _guard['data']


def guard_days(n, lang):
    if lang == 'ru': return f'{n} ' + ('день' if n % 10 == 1 and n % 100 != 11 else 'дня' if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14) else 'дней')
    return f'{n} day' + ('' if n == 1 else 's')


def guard_tiles(data, t, lang, now=None):
    """(glyph, title, value, note, tone, link) for each thing that protects this server."""
    now = now or time.time()
    cert, dns, backup = data.get('cert') or {}, data.get('dns') or {}, data.get('backup') or {}
    tiles = []
    stage = int(cert.get('stage') or 0)
    if cert.get('kind') not in ('certbot', 'own', 'self'): tiles.append(('lock', 'guard_cert', t('guard_cert_none'), t('guard_cert_none_hint'), '', '/maintenance'))
    elif cert.get('unreadable'): tiles.append(('lock', 'guard_cert', t('guard_cert_unread'), t('guard_cert_unread_hint'), 'warn', '/maintenance'))
    else:
        value = t('guard_cert_over') if stage == 4 else t('guard_cert_left').format(days=guard_days(int(cert.get('days') or 0), lang))
        note = t('guard_cert_' + ('certbot' if cert['kind'] == 'certbot' else 'own') + ('_late' if stage else '')) if stage or cert['kind'] == 'certbot' else t('guard_cert_' + cert['kind'])
        if not stage and cert['kind'] == 'certbot' and cert.get('timer') is False: note = t('guard_cert_no_timer')
        tiles.append(('lock', 'guard_cert', value, note, 'crit' if stage > 2 else 'warn' if stage else 'ok', '/maintenance'))
    on, state = dns.get('on') or [], dns.get('state') or {}
    way = f'/servers/{on[0]}/dns' if on else ''
    if not on: tiles.append(('shield', 'guard_dns', t('dns_is_off'), t('guard_dns_off'), '', '/servers'))
    else:
        where = ', '.join(on)
        good, soon = state.get('phase') == 'run', state.get('phase') in ('install', 'download', 'build', 'starting')
        shut = not good and dns.get('strict') and (state.get('held') or state.get('phase') == 'stopped')
        tiles.append(('shield', 'guard_dns', t('guard_dns_on' if good else 'guard_dns_soon' if soon else 'guard_dns_bad'), where if good or soon and not shut else t('guard_dns_shut' if shut else 'guard_dns_direct'),
                      'ok' if good else 'crit' if shut else 'warn', way))
    made, often = int(backup.get('at') or 0), backup.get('frequency')
    late = often in ('daily', 'weekly') and now - made > {'daily': 2, 'weekly': 9}[often] * 86400
    tiles.append(('archive', 'guard_backup', page_when(made) if made else t('guard_backup_none'), t('guard_backup_late' if late else 'guard_backup_' + (often if often in ('daily', 'weekly') else 'off')),
                  'warn' if late or not made or often == 'off' else 'ok', '/maintenance?tab=backups'))
    newer = newer_release()
    if data.get('update_bad'): tiles.append(('alert', 'guard_update', t('guard_update_bad'), t('guard_update_bad_hint'), 'crit', '/maintenance?tab=update#update-health'))      # 1.28
    else: tiles.append(('arrow-up', 'guard_update', newer or t('guard_module_name' if data.get('module_due') else 'guard_update_ok'), t('guard_update_new' if newer else 'guard_module' if data.get('module_due') else 'guard_update_none'), 'warn' if newer or data.get('module_due') else 'ok', '/maintenance?tab=update'))
    return tiles


def guard_strip(request, t, lang):
    """Under the state of the servers: what protects this server and when somebody has to look."""
    data = guard_data() if is_admin(request) else {}
    if not data: return ''
    cells = ''.join(f'<a class="guard-tile" href="{h(way)}"{f""" data-level="{tone}" """ if tone else ""}><span class="guard-name">{icon(glyph, 16)}{h(t(title))}</span><strong>{h(value)}</strong><small>{h(note)}</small></a>'
                    for glyph, title, value, note, tone, way in guard_tiles(data, t, lang))
    return f'<section class="guard-strip" aria-label="{h(t("guard_title"))}">{cells}</section>'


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
