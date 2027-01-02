# 2.0: one panel for several servers. A node lets the management panel look (/node/v1/status, Maintenance → Access →
# Management panel); the management panel shows its nodes, their clients and what happened on them, and changes nothing there.
#
# Part of web.py: it runs in web.py's own namespace, in the order of web.PARTS. Names repeat on the nodes (every one has
# an awg0, and the same person may have a client of the same name on each): a server is never named without its node,
# and clients of one name are one line.
NODE_ID_RE = re.compile(r'[0-9a-f]{12}')
NODE_CACHE = {'at': 0.0, 'body': None}
NODE_TTL = 10
NODE_REFRESH = 30
NODE_DISK_HIGH = 90
# What a management panel has no use for: its own VPN, clients and everything about them.
MANAGER_HIDDEN_TABS = frozenset({'metrics', 'profiles', 'import', 'templates', 'service-sets', 'lists', 'connections', 'debug', 'node-access', 'telegram-requests', 'telegram-broadcast'})
MANAGER_CLOSED = re.compile(r'/(?:servers?|clients?|settings|owners|groups|monitor|sub|invite|once|routing|network|map|backup-all|metrics|node)(?:/|$)|/api/(?:history|traffic|overview|obfuscation|cps|module-status)(?:/|$)')
_role = {'mark': None, 'manager': False}


def is_manager():
    """The role is chosen at the installation; the file is read again only when it changes."""
    path = Path(os.environ.get('AWG31_ROLE_FILE', '/etc/awg31-panel/role.json'))
    try:
        mark = (str(path), path.stat().st_mtime_ns)
        if mark != _role['mark']: _role.update(mark=mark, manager=json.loads(path.read_text()).get('role') == 'manager')
    except (OSError, ValueError, AttributeError): _role.update(mark=None, manager=False)
    return _role['manager']


def tg_event_groups():
    """The notifications this panel can send: a management panel has nodes, a VPN server has clients."""
    keep = {'panel', 'update', 'cert', 'node', 'login', 'login_failed', 'password', 'totp_recovery', 'backup_created', 'backup_failed', 'upload_failed', 'verify_failed', 'cpu', 'memory', 'disk'}
    found = [(group, glyph, tuple(e for e in events if (e in keep if is_manager() else e != 'node'))) for group, glyph, events in TG_EVENT_GROUPS]
    return tuple(x for x in found if x[2])


class RoleGate:
    """ASGI middleware: pages of a VPN server do not exist on a management panel, and the other way round."""

    def __init__(self, app): self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            path, manager = scope.get('path', ''), is_manager()
            if manager and MANAGER_CLOSED.match(path): return await PlainTextResponse('Not Found', status_code=404)(scope, receive, send)
            if not manager and re.match(r'/(?:nodes|node-clients|node-events)(?:/|$)', path): return await PlainTextResponse('Not Found', status_code=404)(scope, receive, send)
        await self.app(scope, receive, send)


app.add_middleware(RoleGate)


# ------------------------------------------------------------------ on a node
def node_settings():
    try: found = json.loads(Path(os.environ.get('AWG31_NODE_ACCESS', '/etc/awg31-panel/node-access.json')).read_text())
    except (OSError, ValueError): return {}
    return found if isinstance(found, dict) else {}


@app.get('/node/v1/status')
def node_status_endpoint(request: Request):
    saved = node_settings()
    if not saved.get('token_hash'): raise HTTPException(404)
    address = client_address(request)
    if not sub_allowed('node ' + address): return Response('wait\n', status_code=429, media_type='text/plain')
    header = request.headers.get('authorization', '')
    supplied = header[7:].strip() if header.lower().startswith('bearer ') else ''
    if not supplied or not hmac.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), str(saved['token_hash'])):
        _sub_failures.setdefault('node ' + address, []).append(time.monotonic())
        return Response('unauthorized\n', status_code=401, media_type='text/plain', headers={'WWW-Authenticate': 'Bearer'})
    if address != saved.get('address'): return Response('this key belongs to another address\n', status_code=403, media_type='text/plain')
    if NODE_CACHE['body'] is None or time.monotonic() - NODE_CACHE['at'] > NODE_TTL:
        try: NODE_CACHE.update(body=ctl('node-status', {}), at=time.monotonic())
        except RuntimeError: return Response('not ready\n', status_code=503, media_type='text/plain')
    return JSONResponse(NODE_CACHE['body'], headers={'Cache-Control': 'no-store'})


def node_access_tab(request, t, lang):
    state = ctl('node-access', {})
    if state.get('problem'):
        return (f'<section class="maint-form-panel"><div class="logs-card-head"><h3>{icon("globe",19)}{h(t("nd_access"))}</h3></div>'
                f'<p class="bulk-notice is-warn" role="status">{icon("alert",16)}<span>{h(controller_message(lang, state["problem"]))}</span></p></section>')
    on = state.get('enabled')
    mark = (f'<span class="tg-state is-on">{h(t("nd_access_on").format(address=state.get("address", "")))}</span>' if on else f'<span class="tg-state">{h(t("nd_access_off"))}</span>')
    off = (f'<form method="post" action="/maintenance/node-access" class="inline" data-confirm-op="node-access-set" data-confirm="{h(t("nd_revoke_ask"))}">{csrf(request)}{confirm_field(t)}'
           f'<input type="hidden" name="enabled" value="0"><button class="btn btn-danger" type="submit">{icon("trash",16)}{h(t("nd_revoke"))}</button></form>') if on else ''
    return (f'<section class="maint-form-panel"><div class="logs-card-head"><h3>{icon("globe",19)}{h(t("nd_access"))}</h3>{mark}</div>'
            f'<p class="info-line"><span>{h(t("nd_access_what"))}</span></p>'
            f'<form method="post" action="/maintenance/node-access" data-confirm-op="node-access-set" id="nd-key">{csrf(request)}{confirm_field(t)}<input type="hidden" name="enabled" value="1">'
            f'<div class="fields-grid"><label class="field"><span>{h(t("nd_address"))}</span><input name="address" class="mono" required maxlength="15" inputmode="decimal" '
            f'pattern="[0-9]{{1,3}}(\\.[0-9]{{1,3}}){{3}}" placeholder="203.0.113.10" autocomplete="off" value="{h(state.get("address", ""))}"></label></div>'
            f'<p class="info-line"><span>{h(t("nd_address_hint").format(site=state.get("host", "") + ("" if state.get("port") == 443 else ":" + str(state.get("port")))))}</span></p></form>'
            f'<div class="tg-actions nd-foot">{off}<button class="btn btn-primary" type="submit" form="nd-key">{icon("key",16)}{h(t("nd_key_again" if on else "nd_key_make"))}</button></div></section>')


@app.post('/maintenance/node-access')
async def node_access_change(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try: result = ctl('node-access-set', {'enabled': form.get('enabled') == '1', 'address': str(form.get('address', ''))[:20].strip(), 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, t('maintenance_error'), exc, back='/maintenance?tab=node-access')
    NODE_CACHE.update(at=0.0, body=None)
    if not result.get('key'): return RedirectResponse('/maintenance?tab=node-access', status_code=303)
    body = f"""<section class="card detail-card invite-card"><div class="section-title"><h2>{icon('key',20)}{h(t('nd_key'))}</h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('nd_key_once'))}</span></p>
      <label class="field" for="node-key"><span>{h(t('nd_key'))}</span><textarea id="node-key" class="mono nd-key" readonly rows="4">{h(result['key'])}</textarea></label>
      <div class="cfgx-actions nd-foot"><a class="btn btn-secondary" href="/maintenance?tab=node-access">{h(t('back'))}</a>
      <button class="btn btn-primary" type="button" data-copy-target="node-key">{icon('copy',16)}{h(t('copy'))}</button></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p></section>"""
    return page(t('nd_access'), body, request)


# ------------------------------------------------------------------ on the management panel
def nodes_all(request=None):
    """{'nodes': […], 'watching': bool}; every node with .problems and .tone. Nothing at all while the controller is silent."""
    lang = lang_of(request) if request else 'ru'
    try: found = ctl('nodes', {})
    except RuntimeError: return {'nodes': [], 'watching': False, 'broken': True}
    for n in found.get('nodes', []):
        n['data'] = n.get('data') if isinstance(n.get('data'), dict) else None
        n['alive'] = bool(n['data'] and n['state'] == 'ok')
        n['problems'] = node_problems(n, lang)
        n['tone'] = 'crit' if n['state'] == 'down' else '' if n['state'] in ('new', 'off') else max((x[0] for x in n['problems']), key=('', 'warn', 'crit').index, default='ok')
    found['nodes'] = sorted(found.get('nodes', []), key=lambda n: (('crit', 'warn', '', 'ok').index(n['tone']), str(n['name']).casefold()))
    return found


def node_problems(n, lang):
    """(tone, words) of what somebody has to look at, the worst first."""
    t = lambda key, **more: tr(lang, key).format(**more)
    if n['state'] == 'down': return [('crit', t('nd_fault_' + (n.get('error') or 'network')))]
    data = n['data']
    if not data or n['state'] == 'off': return []
    found, guard = [], data['guard']
    stopped = [s['interface'] for s in data['servers'] if not s['running'] and not s['error']]
    if stopped: found.append(('crit' if len(stopped) == len(data['servers']) else 'warn', t('nd_p_stopped', names=', '.join(stopped))))
    unread = [s['interface'] for s in data['servers'] if s['error']]
    if unread: found.append(('warn', t('nd_p_unread', names=', '.join(unread))))
    disk = data['host'].get('disk')
    if disk is not None and disk >= NODE_DISK_HIGH: found.append(('warn', t('nd_p_disk', n=round(disk))))
    cert = guard['cert']
    if cert['stage']: found.append(('crit' if cert['stage'] > 2 else 'warn', t('nd_p_cert_over') if cert['stage'] == 4 else t('nd_p_cert', days=guard_days(cert['days'], lang))))
    dns = guard['dns']
    if dns['on'] and dns['phase'] not in ('run', 'install', 'download', 'build', 'starting'): found.append(('crit' if dns['shut'] else 'warn', t('nd_p_dns')))
    made, often = guard['backup']['at'], guard['backup']['frequency']
    if often in ('daily', 'weekly') and data['at'] - made > {'daily': 2, 'weekly': 9}[often] * 86400: found.append(('warn', t('nd_p_backup')))
    if guard['update_bad']: found.append(('warn', t('nd_p_update')))
    return sorted(found, key=lambda x: x[0] != 'crit')


def node_online(client, data, alive=True): return bool(alive and client['enabled'] and client['handshake'] and data['at'] - client['handshake'] <= 180)


def node_people(nodes):
    """Clients of every node by name: the same name on several nodes is one person with several configurations."""
    people = {}
    for n in nodes:
        running = {s['interface'] for s in (n['data'] or {}).get('servers', []) if s['running']}
        for c in (n['data'] or {}).get('clients', []):
            people.setdefault(c['name'].casefold(), []).append({**c, 'node': n, 'online': node_online(c, n['data'], n['alive'] and c['interface'] in running)})
    return people


def node_rate(value):
    """Megabits a second, as the network is usually counted."""
    return '—' if value is None else f'{value * 8 / 1e6:.1f}'.replace('.', ',' if _PAGE_LANG.get() == 'ru' else '.')


def node_state(n, t, lang, full=True):
    if n['state'] == 'off': return f'<span class="nd-state" data-tone="">{h(t("nd_paused"))}</span>'
    words = {'crit': 'nd_down' if n['state'] == 'down' else 'nd_bad', 'warn': 'nd_warn', 'ok': 'nd_ok', '': 'nd_new'}[n['tone']]
    note = '; '.join(text for _, text in n['problems'])
    if n['alive']: note += (' · ' if note else '') + f'{n["ms"]} {t("nd_ms")}'
    if n['state'] == 'down': note += ' · ' + (t('nd_since').format(when=page_when(n['since'])) if n.get('since') else t('nd_never'))
    return f'<span class="nd-state" data-tone="{n["tone"]}">{h(t(words))}</span>' + (f'<small>{h(note)}</small>' if full and note else '')


def node_share(value): return '—' if value is None else f'{round(value)} %'


def node_bar(value):
    if value is None: return '—'
    return f'{round(value)} %<svg class="nd-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="6" class="nd-bar-all"/><rect width="{round(value)}" height="6" class="{"nd-bar-high" if value >= NODE_DISK_HIGH else "nd-bar-on"}"/></svg>'


def node_table(heads, rows, name='nd-table'):
    body = ''.join('<tr>' + ''.join(f'<td data-label="{h(head)}">{cell}</td>' for head, cell in zip(heads, row)) + '</tr>' for row in rows)
    return f'<div class="mb-table nd-table {name}"><table><thead><tr>{"".join(f"<th>{h(x)}</th>" for x in heads)}</tr></thead><tbody>{body}</tbody></table></div>'


def node_live(content, t, at=None):
    """The part of a page that asks for itself again (panel.js)."""
    return f'<div data-nodes-live="{NODE_REFRESH}">{content}<p class="nd-clock" data-nodes-clock data-fail="{h(t("nd_stale"))}">{h(t("nd_updated").format(when=page_time(time.time()).strftime("%H:%M"), zone=zone_mark()))}</p></div>'


def node_notices(found, t):
    if found.get('broken') or not found.get('watching'): return f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(t("nd_not_watching"))} <code>systemctl status awg31-nodes</code></span></p>'
    return ''


def node_link(n, path, label, kind='quiet-link'):
    """Into the panel of the node itself, in a new tab; it asks for its own sign-in."""
    port = '' if n['port'] == 443 else f':{n["port"]}'
    return f'<a class="{kind}" href="https://{h(n["host"])}{port}{h(path)}" target="_blank" rel="noopener noreferrer">{h(label)}{icon("external" if "external" in ICONS else "chevron-right", 14)}</a>'


def nodes_page(request):
    lang = lang_of(request); t = lambda key: tr(lang, key)
    found = nodes_all(request); nodes = found['nodes']; admin = is_admin(request)
    add = f'<a class="btn btn-primary" href="/nodes/add">{icon("plus",16)}{h(t("nd_add"))}</a>' if admin else ''
    again = f'<form method="post" action="/nodes/ask" class="inline">{csrf(request)}<button class="btn btn-secondary" type="submit">{icon("restart",16)}{h(t("nd_ask"))}</button></form>' if admin else ''
    if not nodes:
        empty = '' if found.get('broken') else (f'<section class="card mb-card nd-empty"><h2>{icon("server",20)}{h(t("nd_empty"))}</h2><ol><li>{h(t("nd_empty_1"))}</li><li>{h(t("nd_empty_2"))}</li><li>{h(t("nd_empty_3"))}</li></ol>'
                                              f'<div class="nd-foot">{add}</div></section>')
        return page(t('nd_nodes'), node_notices(found, t) + empty, request)
    alive = [n for n in nodes if n['alive']]; watched = [n for n in nodes if n['state'] != 'off']
    servers = [s for n in watched for s in (n['data'] or {}).get('servers', [])]
    up = sum(s['running'] for n in alive for s in n['data']['servers'])
    people = node_people(watched); online = sum(any(c['online'] for c in rows) for rows in people.values())
    told = [f'{n["name"]}: {"; ".join(x for _, x in n["problems"])}' for n in nodes if n['problems']]
    worst = 'bad' if any(n['tone'] == 'crit' for n in nodes) else 'warn' if told else 'ok'
    of = lambda a, b: f'{a} {t("nd_of")} {b}'
    total = sum(len(x) for x in people.values())
    status = f'''<section class="fleet-status" data-state="{'crit' if worst == 'bad' else worst}" aria-label="{h(t('nd_nodes'))}"><div class="fleet-status-main" role="status"><span class="fleet-status-mark" aria-hidden="true"><i></i></span>
      <div><h2>{h(t('nd_all_ok' if worst == 'ok' else 'nd_look'))}</h2><p>{h(' · '.join(told[:3]) + (f' · +{len(told) - 3}' if len(told) > 3 else '') if told else t('nd_all_ok_note'))}</p></div></div>
      <dl class="fleet-facts"><div><dt>{h(t('nd_f_nodes'))}</dt><dd>{of(len(alive), len(watched))}</dd></div><div><dt>{h(t('nd_f_servers'))}</dt><dd>{of(up, len(servers))}</dd></div>
      <div><dt>{h(t('nd_f_clients'))}</dt><dd title="{h(t('nd_f_clients_tip').format(n=total))}">{of(online, len(people))}</dd></div></dl></section>'''
    rows = []
    for n in nodes:
        data = n['data']; servers = (data or {}).get('servers', [])
        here = sum(s['online'] for s in servers); all_ = sum(s['clients'] for s in servers); host = (data or {}).get('host', {})
        rows.append((f'<a class="nd-name" href="/nodes/{h(n["id"])}"><b>{h(n["name"])}</b></a>{"<small>" + h(n["note"]) + "</small>" if n["note"] else ""}', node_state(n, t, lang),
                     h(of(sum(s['running'] for s in servers), len(servers)) if n['alive'] else len(servers) if data else '—'), h(f'{here if n["alive"] else "—"} / {all_}') if data else '—',
                     f'<span class="nd-rate">↓ {node_rate(host.get("rx"))} ↑ {node_rate(host.get("tx"))}</span><small>{h(t("nd_mbit"))}</small>' if n['alive'] and host.get('rx') is not None else '—',
                     node_bar(host.get('disk')) + f'<small>CPU {node_share(host.get("cpu"))} · RAM {node_share(host.get("ram"))}</small>' if n['alive'] else '—', h((data or {}).get('version') or '—'), f'<a class="quiet-link" href="/nodes/{h(n["id"])}">{h(t("nd_open"))}{icon("chevron-right",14)}</a>'))
    table = node_table([t(x) for x in ('nd_h_node', 'nd_h_state', 'nd_h_vpn', 'nd_h_clients', 'nd_h_speed', 'nd_h_disk', 'nd_h_version')] + [''], rows)
    return page(t('nd_nodes'), node_notices(found, t) + node_live(f'{status}<section class="card mb-card"><div class="cp-line"><h2>{icon("server",20)}{h(t("nd_physical"))}</h2><div class="cp-row">{again}{add}</div></div>{table}</section>', t), request)


def node_or_404(request, ident):
    found = nodes_all(request)
    n = next((x for x in found['nodes'] if x['id'] == ident), None) if NODE_ID_RE.fullmatch(ident) else None
    if not n: raise HTTPException(404)
    return found, n


@app.get('/nodes')
def nodes_route(request: Request):
    require_auth(request)
    return nodes_page(request)


def node_form_page(request, key='', seen=None, error='', name='', note=''):
    lang = lang_of(request); t = lambda k: tr(lang, k)
    fault = f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(error)}</span></p>' if error else ''
    steps = (f'<section class="card mb-card"><h2>{icon("key",20)}{h(t("nd_step_1"))}</h2><p class="info-line"><span>{h(t("nd_step_1_text"))}</span></p>'
             f'<ul class="nd-steps"><li>{h(t("nd_step_1_a"))}</li><li>{h(t("nd_step_1_b"))}</li><li>{h(t("nd_step_1_c"))}</li></ul></section>')
    if not seen:
        form = (f'<section class="card mb-card"><h2>{icon("server",20)}{h(t("nd_step_2"))}</h2><form method="post" action="/nodes/check" class="nd-form">{csrf(request)}'
                f'<label class="field"><span>{h(t("nd_key"))}</span><textarea name="key" class="mono nd-key" rows="4" required maxlength="700" spellcheck="false" autocomplete="off" placeholder="awgnode1:…">{h(key)}</textarea></label>'
                f'<div class="nd-foot"><a class="btn btn-secondary" href="/nodes">{h(t("nd_cancel"))}</a><button class="btn btn-primary" type="submit">{icon("search",16)}{h(t("nd_check"))}</button></div></form></section>')
    else:
        port = '' if seen['port'] == 443 else f':{seen["port"]}'
        facts = ((t('nd_v_address'), f'https://{seen["host"]}{port}'), (t('nd_v_cert'), t('nd_v_cert_ok')), (t('nd_v_version'), seen['version'] or '—'), (t('nd_v_inside'), f'{seen["servers"]} / {seen["clients"]}'), (t('nd_v_rights'), t('nd_v_look')))
        form = (f'<section class="card mb-card"><h2>{icon("server",20)}{h(t("nd_step_2"))}</h2><dl class="nd-facts">{"".join(f"<div><dt>{h(a)}</dt><dd>{h(b)}</dd></div>" for a, b in facts)}</dl>'
                + (f'<p class="info-line"><span>{h(t("nd_known").format(name=seen["known"]))}</span></p>' if seen.get('known') else '')
                + f'<form method="post" action="/nodes/add" class="nd-form" data-confirm-op="node-add">{csrf(request)}{confirm_field(t)}<input type="hidden" name="key" value="{h(key)}">'
                f'<label class="field"><span>{h(t("nd_name"))}</span><input name="name" required maxlength="40" value="{h(name or seen.get("known") or seen["host"].split(".")[0])}" autocomplete="off"></label>'
                f'<label class="field"><span>{h(t("nd_note"))}</span><input name="note" maxlength="40" value="{h(note)}" placeholder="{h(t("nd_note_hint"))}" autocomplete="off"></label>'
                f'<div class="nd-foot"><a class="btn btn-secondary" href="/nodes/add">{h(t("nd_cancel"))}</a><button class="btn btn-primary" type="submit">{icon("plus",16)}{h(t("nd_add"))}</button></div></form></section>')
    return page(t('nd_add'), f'{fault}<div class="nd-two">{steps}{form}</div>', request)


@app.get('/nodes/add')
def node_add_page(request: Request):
    require_admin(request)
    return node_form_page(request)


@app.post('/nodes/check')
async def node_check(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    key = ''.join(str(form.get('key', '')).split())[:700]
    try: seen = await run_in_threadpool(ctl, 'node-preview', {'key': key})
    except RuntimeError as exc: return node_form_page(request, key, error=controller_message(lang_of(request), exc))
    return node_form_page(request, key, seen)


@app.post('/nodes/add')
async def node_add_route(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    said = {k: str(form.get(k, '')).strip()[:700] for k in ('key', 'name', 'note', 'password')}
    try: made = await run_in_threadpool(ctl, 'node-add', said)
    except RuntimeError as exc:
        error = controller_message(lang_of(request), exc)
        try: seen = await run_in_threadpool(ctl, 'node-preview', {'key': said['key']})
        except RuntimeError: seen = None
        return node_form_page(request, said['key'], seen, error, said['name'], said['note'])
    return RedirectResponse(f'/nodes/{made["id"]}', status_code=303)


@app.post('/nodes/ask')
async def nodes_ask_route(request: Request):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: await run_in_threadpool(ctl, 'nodes-ask', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    await asyncio.sleep(2)                          # the answers usually come within a second
    return RedirectResponse('/nodes', status_code=303)


@app.get('/nodes/{ident}')
def node_page(request: Request, ident: str):
    require_auth(request)
    found, n = node_or_404(request, ident)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    data, admin = n['data'], is_admin(request)
    if data:
        host, servers, guard = data['host'], data['servers'], data['guard']
        facts = ((t('nd_f_servers'), f'{sum(s["running"] for s in servers)} {t("nd_of")} {len(servers)}'), (t('nd_f_clients'), f'{sum(s["online"] for s in servers) if n["alive"] else "—"} {t("nd_of")} {sum(s["clients"] for s in servers)}'),
                 (t('nd_f_load'), f'{node_share(host.get("cpu"))} · {node_share(host.get("ram"))} · {node_share(host.get("disk"))}' if n['alive'] else '—'),
                 (t('nd_f_uptime'), duration_text(host['uptime'], lang) if n['alive'] and host.get('uptime') else '—'))
    else: facts = ()
    if n['state'] == 'off': n['tone'] = ''
    title = 'nd_paused' if n['state'] == 'off' else {'crit': 'nd_down' if n['state'] == 'down' else 'nd_look', 'warn': 'nd_look', 'ok': 'nd_ok', '': 'nd_new'}[n['tone']]
    note = '; '.join(x for _, x in n['problems']) or t({'new': 'nd_new_note', 'off': 'nd_paused_note'}.get(n['state'], 'nd_ok_note'))
    if n['state'] == 'down' and data: note += ' · ' + t('nd_data_at').format(when=page_when(data['at']))
    body = f'''<section class="fleet-status" data-state="{n['tone'] or 'idle'}"><div class="fleet-status-main" role="status"><span class="fleet-status-mark" aria-hidden="true"><i></i></span>
      <div><h2>{h(t(title))}</h2><p>{h(note)}</p></div></div><dl class="fleet-facts">{''.join(f'<div><dt>{h(a)}</dt><dd>{h(b)}</dd></div>' for a, b in facts)}</dl></section>'''
    if data:
        cert, dns, made = guard['cert'], guard['dns'], guard['backup']['at']
        tile = lambda glyph, name, value, small, tone: f'<div class="guard-tile"{f""" data-level="{tone}" """ if tone else ""}><span class="guard-name">{icon(glyph,16)}{h(t(name))}</span><strong>{h(value)}</strong><small>{h(small)}</small></div>'
        working = dns['phase'] == 'run'; often = guard['backup']['frequency']; late = any(x == t('nd_p_backup') for _, x in n['problems'])
        body += ('<section class="guard-strip">'
                 + tile('lock', 'guard_cert', t('guard_cert_unread') if cert['unreadable'] else t('guard_cert_over') if cert['stage'] == 4 else t('guard_cert_left').format(days=guard_days(cert['days'], lang)),
                        t('guard_cert_' + (cert['kind'] if cert['kind'] in ('certbot', 'own') else 'own')), 'crit' if cert['stage'] > 2 else 'warn' if cert['stage'] else 'ok')
                 + tile('shield', 'guard_dns', t('guard_dns_on' if working else 'guard_dns_bad') if dns['on'] else t('dns_is_off'), ', '.join(dns['on']) or t('guard_dns_off'), ('ok' if working else 'warn') if dns['on'] else '')
                 + tile('archive', 'guard_backup', page_when(made) if made else t('guard_backup_none'), t('guard_backup_' + ('late' if late else often if often in ('daily', 'weekly') else 'off')), 'warn' if late or not made or often not in ('daily', 'weekly') else 'ok')
                 + tile('arrow-up', 'nd_h_version', data['version'] or '—', t('guard_update_bad') if guard['update_bad'] else t('guard_module') if guard['module_due'] else t('nd_same_version' if data['version'] == panel_version() else 'nd_other_version'),
                        'warn' if guard['update_bad'] or guard['module_due'] or data['version'] != panel_version() else 'ok') + '</section>')
        rows = ''.join(f'<div class="server-row"><div class="server-row-main"><span class="instance-nav-status {"is-up" if s["running"] and n["alive"] else "is-down"}" aria-hidden="true"></span><div><strong>{h(s["interface"])}</strong>'
                       f'<small class="mono">{h(s["subnet"])} · UDP {s["port"]}</small></div></div><span class="pill {"pill-running" if s["running"] else "pill-stopped"}">{h(t("nd_vpn_on" if s["running"] else "nd_vpn_off"))}</span>'
                       f'<div class="server-row-actions"><span class="nd-rate">{h(t("nd_online_of").format(n=s["online"] if n["alive"] else "—", all=s["clients"]))}</span>'
                       f'<a class="quiet-link" href="/node-clients?view=all&amp;node={h(n["id"])}&amp;server={h(s["interface"])}">{h(t("clients"))}{icon("chevron-right",14)}</a></div></div>' for s in servers)
        body += f'<section class="card mb-card"><div class="cp-line"><h2>{icon("server",20)}{h(t("nd_f_servers"))}</h2>{node_link(n, "/", t("nd_open_panel"), "btn btn-primary")}</div><div class="server-list">{rows or "<p>—</p>"}</div></section>'
        body += f'<section class="card mb-card"><div class="cp-line"><h2>{icon("activity",20)}{h(t("nd_events_here"))}</h2><a class="quiet-link" href="/node-events?node={h(n["id"])}">{h(t("nd_all_events"))}{icon("chevron-right",14)}</a></div>{node_event_table(node_events([n], t)[:8], t, one=True)}</section>'
    settings = '' if not admin else f'''<details class="card mb-card nd-settings"><summary>{icon("settings",18)}{h(t("nd_settings"))}</summary>
      <form method="post" action="/nodes/{h(n["id"])}/edit" class="nd-form" id="nd-edit">{csrf(request)}<div class="nd-pair"><label class="field"><span>{h(t("nd_name"))}</span><input name="name" required maxlength="40" value="{h(n["name"])}"></label>
      <label class="field"><span>{h(t("nd_note"))}</span><input name="note" maxlength="40" value="{h(n["note"])}"></label></div><label class="check-field"><input type="checkbox" name="off" value="1"{" checked" if n["state"] == "off" else ""}><span>{h(t("nd_pause"))}</span></label><p class="info-line"><span>https://{h(n["host"])}{"" if n["port"] == 443 else ":" + str(n["port"])}</span></p></form>
      <div class="nd-foot"><form method="post" action="/nodes/{h(n["id"])}/delete" class="inline" data-confirm-op="node-delete" data-confirm="{h(t("nd_delete_ask"))}">{csrf(request)}{confirm_field(t)}<button class="btn btn-danger" type="submit">{icon("trash",16)}{h(t("nd_delete"))}</button></form>
      <button class="btn btn-primary" type="submit" form="nd-edit">{icon("check",16)}{h(t("save"))}</button></div></details>'''
    return page(n['name'], node_notices(found, t) + node_live(body, t) + settings, request)


@app.post('/nodes/{ident}/{act}')
async def node_change(request: Request, ident: str, act: str):
    require_admin(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if act not in ('edit', 'delete') or not NODE_ID_RE.fullmatch(ident): raise HTTPException(404)
    data = {'id': ident, **({'password': str(form.get('password', ''))} if act == 'delete' else {**{k: str(form.get(k, ''))[:60] for k in ('name', 'note')}, 'off': form.get('off') == '1'})}
    try: ctl('node-delete' if act == 'delete' else 'node-edit', data)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc, back=f'/nodes/{ident}')
    return RedirectResponse('/nodes' if act == 'delete' else f'/nodes/{ident}', status_code=303)


# ---- clients of every node
def node_options(nodes, chosen, t):
    return f'<option value="">{h(t("nd_any_node"))}</option>' + ''.join(f'<option value="{h(n["id"])}"{" selected" if n["id"] == chosen else ""}>{h(n["name"])}</option>' for n in sorted(nodes, key=lambda n: n['name'].casefold()))


def node_client_link(c, label):
    return node_link(c['node'], f'/servers/{c["interface"]}/clients/{quote(c["name"], safe="")}', label)


@app.get('/node-clients')
def node_clients_page(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    found = nodes_all(request); nodes = found['nodes']; q = request.query_params
    text, node, state, server = q.get('q', '').strip()[:64], q.get('node', ''), q.get('state', ''), q.get('server', '')
    view = 'all' if q.get('view') == 'all' else 'name'
    fits = lambda c: (not text or any(text.casefold() in str(c[k]).casefold() for k in ('name', 'ip', 'owner', 'group'))) and (not node or c['node']['id'] == node) and (not server or c['interface'] == server)
    good = lambda rows: state == '' or (state == 'on') == any(c['online'] for c in rows)
    groups = [[c for c in rows if fits(c)] for rows in node_people(nodes).values()]
    if view == 'all': groups = [[c] for rows in groups for c in rows]
    groups = sorted((rows for rows in groups if rows and good(rows)), key=lambda rows: (not any(c['online'] for c in rows), rows[0]['name'].casefold(), rows[0]['node']['name'].casefold(), rows[0]['interface']))
    count = sum(len(x) for x in groups); size = 100
    pages = max(1, -(-len(groups) // size)); number = min(pages, max(1, int(q.get('page')) if q.get('page', '').isdecimal() and len(q.get('page', '')) < 6 else 1))
    when = lambda rows: (lambda at: page_when(at) if at else t('nd_never_seen'))(max(c['handshake'] for c in rows))
    ping = lambda c: f'{round(c["ping"])} {t("nd_ms")}' if c['ping'] is not None and c['online'] else '—'
    place = lambda c: f'{c["node"]["name"]} · {c["interface"]}'
    rows = []
    for group in groups[(number - 1) * size:number * size]:
        on = [c for c in group if c['online']]; c = (on or group)[0]
        if view == 'all':
            lost = not c['node']['alive']
            mark = '<span class="nd-state" data-tone="{}">{}</span>'.format('ok' if c['online'] else 'crit' if lost else '', h(t('nd_c_on' if c['online'] else 'nd_c_lost' if lost else 'nd_c_off' if c['enabled'] else 'nd_c_disabled')))
            rows.append((f'<b>{h(c["name"])}</b><small class="mono">{h(c["ip"])}</small>{"<small>" + h(c["owner"]) + "</small>" if c["owner"] else ""}', h(place(c)), mark, h(ping(c)), h(when([c])), node_client_link(c, t('nd_open'))))
        else:
            mark = f'<span class="nd-state" data-tone="{"ok" if on else ""}">{h(t("nd_c_on" if on else "nd_c_off"))}</span>'
            where = '<br>'.join(f'<b>{h(place(x))}</b>' + (f' · {h(ping(x))}' if x['ping'] is not None else '') for x in on) or '—'
            chips = ''.join(f'<a class="nd-chip" data-tone="{"ok" if x["online"] else "crit" if not x["node"]["alive"] else "off" if not x["enabled"] else ""}" title="{h(place(x))} · {h(x["ip"])}{" · " + h(t("nd_c_disabled")) if not x["enabled"] else ""}" '
                            f'href="https://{h(x["node"]["host"])}{"" if x["node"]["port"] == 443 else ":" + str(x["node"]["port"])}/servers/{h(x["interface"])}/clients/{h(quote(x["name"], safe=""))}" target="_blank" rel="noopener noreferrer">'
                            f'{h(x["node"]["name"] if sum(y["node"]["id"] == x["node"]["id"] for y in group) == 1 else place(x))}</a>' for x in sorted(group, key=lambda x: (x['node']['name'].casefold(), x['interface'])))
            people = sorted({x['owner'] for x in group if x['owner']})
            rows.append((f'<b>{h(c["name"])}</b>{"<small>" + h(", ".join(people[:3])) + "</small>" if people else ""}', mark, where, h(when(group)), f'<div class="nd-chips">{chips}</div>'))
    heads = [t(x) for x in (('nd_h_client', 'nd_h_where', 'nd_h_state', 'nd_h_ping', 'nd_h_seen') if view == 'all' else ('nd_h_client', 'nd_h_state', 'nd_h_now', 'nd_h_seen', 'nd_h_nodes'))] + ([''] if view == 'all' else [])
    keep = lambda **more: '/node-clients?' + urlencode({k: v for k, v in {'q': text, 'node': node, 'state': state, 'server': server, 'view': view, **more}.items() if v})
    tabs = ''.join(f'<a href="{h(keep(view=key))}"{" aria-current=page" if key == view else ""}>{h(t("nd_view_" + key))}</a>' for key in ('name', 'all'))
    pager = '' if pages < 2 else ('<nav class="audit-pager">' + (f'<a class="btn btn-secondary btn-small" href="{h(keep(page=number - 1))}">←</a>' if number > 1 else '') + f'<span>{number} / {pages}</span>'
                                  + (f'<a class="btn btn-secondary btn-small" href="{h(keep(page=number + 1))}">→</a>' if number < pages else '') + '</nav>')
    lost = [n['name'] for n in nodes if not n['alive'] and n['data']]
    line = t('nd_found_all' if view == 'all' else 'nd_found').format(n=len(groups), all=count) + (' ' + t('nd_old_data').format(names=', '.join(lost)) if lost else '')
    table = node_table(heads, rows, 'nd-clients-' + view) if rows else f'<p class="empty-state">{h(t("nd_no_clients"))}</p>'
    body = f'''<nav class="cp-tabs" aria-label="{h(t('clients'))}">{tabs}</nav><section class="card mb-card"><form method="get" action="/node-clients" class="nd-filter"><input type="hidden" name="view" value="{view}">
      {f'<input type="hidden" name="server" value="{h(server)}">' if SERVER_RE.fullmatch(server) else ''}
      <label class="field"><span>{h(t('nd_search'))}</span><input type="search" name="q" value="{h(text)}" maxlength="64"></label><label class="field"><span>{h(t('nd_h_node'))}</span><select name="node">{node_options(nodes, node, t)}</select></label>
      <label class="field"><span>{h(t('nd_h_state'))}</span><select name="state">{''.join(f'<option value="{k}"{" selected" if k == state else ""}>{h(t(w))}</option>' for k, w in (('', 'nd_s_any'), ('on', 'nd_c_on'), ('off', 'nd_c_off')))}</select></label>
      <div class="nd-foot"><a class="btn btn-secondary" href="/node-clients?view={view}">{h(t('nd_reset'))}</a><button class="btn btn-primary" type="submit">{icon('search',16)}{h(t('nd_show'))}</button></div></form></section>
      {node_live(f'<section class="card mb-card"><p class="nd-line">{h(line)}</p>{table}{pager}</section>', t)}'''
    return page(t('clients'), node_notices(found, t) + body, request)


# ---- what happened on every node
NODE_EVENT_BAD = frozenset({'mon_down', 'server_stopped', 'server_silent', 'server_rotate_failed', 'server_settings_revert_failed', 'backup_failed', 'backup_upload_failed', 'backup_verify_failed', 'dns_failed',
                            'dns_failed_strict', 'cert_expiring', 'panel_update_failed', 'update_checked_bad', 'node_down'})


def node_events(nodes, t, own=()):
    rows = [{**e, 'node': n} for n in nodes for e in (n['data'] or {}).get('events', [])] + list(own)
    return sorted(rows, key=lambda e: -e['at'])


def nodes_own_events(nodes):
    """Nodes that went away and came back, from the journal of this panel."""
    found, names = [], {n['name']: n for n in nodes}
    try: entries = ctl('audit-list', {}).get('entries', [])
    except (RuntimeError, AttributeError): entries = []
    for e in entries:
        if e.get('event') not in ('node_down', 'node_up'): continue
        name, _, rest = str(e.get('target', '')).rpartition(': ')
        try: at = int(datetime.fromisoformat(e['timestamp']).timestamp())
        except (KeyError, TypeError, ValueError): continue
        found.append({'at': at, 'event': e['event'], 'target': rest, 'node': names.get(name) or {'name': name, 'id': ''}})
    return found


def node_event_text(e, t):
    target = e['target']
    if e['event'] == 'node_down': target = t('nd_fault_' + target) if re.fullmatch('[a-z]{2,12}', target) else target
    if e['event'] == 'node_up': target = t('nd_away').format(n=target.split(' ')[0])
    if e['event'] == 'backup_created': target = ''                # the name of the file says nothing here
    return f'<b>{h(t("nev_" + e["event"]))}</b>' + (f'<small>{h(target)}</small>' if target else '')


def node_event_table(rows, t, one=False):
    if not rows: return f'<p class="empty-state">{h(t("nd_no_events"))}</p>'
    return node_table([t('nd_h_time'), *([] if one else [t('nd_h_node')]), t('nd_h_event')],
                      [(h(page_when(e['at'])), *([] if one else [f'<a class="nd-name" href="/nodes/{h(e["node"]["id"])}"><b>{h(e["node"]["name"])}</b></a>' if e['node'].get('id') else f'<b>{h(e["node"]["name"])}</b>']),
                        f'<div class="nd-event" data-tone="{"warn" if e["event"] in NODE_EVENT_BAD else "ok"}">{node_event_text(e, t)}</div>') for e in rows], 'nd-events')


@app.get('/node-events')
def node_events_page(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    found = nodes_all(request); nodes = found['nodes']; q = request.query_params
    node, bad = q.get('node', ''), q.get('bad') == '1'
    rows = [e for e in node_events(nodes, t, nodes_own_events(nodes)) if (not node or e['node'].get('id') == node) and (not bad or e['event'] in NODE_EVENT_BAD)][:200]
    body = f'''<section class="card mb-card"><form method="get" action="/node-events" class="nd-filter"><label class="field"><span>{h(t('nd_h_node'))}</span><select name="node">{node_options(nodes, node, t)}</select></label>
      <label class="check-field"><input type="checkbox" name="bad" value="1"{" checked" if bad else ""}><span>{h(t('nd_only_bad'))}</span></label>
      <div class="nd-foot"><button class="btn btn-primary" type="submit">{icon('search',16)}{h(t('nd_show'))}</button></div></form></section>
      {node_live(f'<section class="card mb-card">{node_event_table(rows, t)}</section>', t)}<p class="info-line"><span>{h(t('nd_events_note'))}</span></p>'''
    return page(t('nd_events'), node_notices(found, t) + body, request)


def manager_sidebar(request, t, nav_link):
    """The menu of a management panel: its nodes stand where a VPN server lists awg0, awg1…"""
    path = request.url.path
    nodes = sorted(nodes_all(request)['nodes'], key=lambda n: n['name'].casefold())
    links = ''.join(f'<a class="instance-nav-link{" instance-current" if path == "/nodes/" + n["id"] else ""}" href="/nodes/{h(n["id"])}"{" aria-current=page" if path == "/nodes/" + n["id"] else ""}>'
                    f'<span class="instance-nav-status {"is-down" if n["tone"] == "crit" else "is-warn" if n["tone"] == "warn" else "is-up" if n["tone"] else ""}"></span><span class="instance-nav-text"><strong>{h(n["name"])}</strong>'
                    f'{"<small>" + h(n["note"]) + "</small>" if n["note"] else ""}</span><span class="instance-nav-chevron">{icon("chevron-right",16)}</span></a>' for n in nodes)
    return (f'<div class="nav-group"><div class="nav-group-label">{h(t("nav_scope_global"))}</div>{nav_link(t("nd_nodes"), "/", "globe", "nodes")}{nav_link(t("clients"), "/node-clients", "users", "node-clients")}'
            f'{nav_link(t("nd_events"), "/node-events", "activity", "node-events")}</div>'
            f'<div class="nav-group nav-server-group"><div class="nav-group-label">{h(t("nd_nodes").upper())}<span class="instance-count">{len(nodes)}</span></div><div class="instance-nav-list">{links}</div></div>')


def manager_finder(request, add, named):
    """Ctrl+K on a management panel: its pages, nodes and every client name once."""
    t = lambda key: tr(lang_of(request), key)
    named('nd_nodes', '', '/'); named('clients', '', '/node-clients'); named('nd_events', '', '/node-events')
    if is_admin(request): named('nd_add', t('nd_nodes'), '/nodes/add')
    nodes = nodes_all(request)['nodes']
    for n in nodes: add(n['name'], t('nd_h_node').lower(), f'/nodes/{n["id"]}', n['note'], n['host'])
    for rows in node_people(nodes).values():
        on = next((c for c in rows if c['online']), None)
        add(rows[0]['name'], f'{on["node"]["name"]} · {on["interface"]}' if on else t('nd_c_off'), '/node-clients?q=' + quote(rows[0]['name'], safe=''), *{c['ip'] for c in rows}, *{c['owner'] for c in rows})
