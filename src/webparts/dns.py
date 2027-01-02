# 1.26: DNS of the clients: the page of a server, the row of a client, and what they post. The work is done by
# awg31-dns.service (src/awg31dns.py); from here only its settings change.

DNS_LEVELS = (('none', 'globe'), ('light', 'shield'), ('pro', 'shield'))
DNS_UPSTREAMS = ('cloudflare', 'google', 'quad9', 'yandex', 'clients')
DNS_SIZE = {'light': 104, 'pro': 241, 'threats': 125}                    # thousands, until the list itself is here


def dns_number(n, lang): return f'{int(n):,}'.replace(',', '\u202f' if lang == 'ru' else ',')


DNS_PARTS = (('sum', 'activity', 'dns_p_sum'), ('level', 'shield', 'dns_what'), ('lists', 'file', 'dns_own'), ('rules', 'check', 'dns_rules'), ('clients', 'users', 'clients'), ('upstream', 'globe', 'dns_part_who'), ('strict', 'lock', 'dns_strict'))


def dns_url(iface, part=''): return f'/servers/{iface}/dns' + (f'?part={part}' if part else '')


def dns_cards(name, legend, options, chosen):
    """Choices as cards: (value, glyph, title, what it means)."""
    cards = ''.join(f'<label class="mode-card"><input type="radio" name="{name}" value="{h(v)}"{" checked" if v == chosen else ""}><span class="mode-card-body">'
                    f'<strong>{icon(glyph, 17)}<span>{h(title)}</span></strong><small>{h(hint)}</small></span></label>' for v, glyph, title, hint in options)
    return f'<fieldset class="mode-choice dns-cards"><legend>{h(legend)}</legend>{cards}</fieldset>'


def dns_form(request, action, body, label='', confirm='', css='', kind='primary'):
    foot = f'<div class="dns-save"><button class="btn btn-{kind}" type="submit">{h(label)}</button></div>' if label else ''
    return f'<form method="post" action="{h(action)}" class="dns-form {css}"{f""" data-confirm="{h(confirm)}" """ if confirm else ""}>{csrf(request)}{body}{foot}</form>'


def dns_allow(request, iface, domain, t, back=''):
    return (f'<form method="post" action="/servers/{h(iface)}/dns/rule" class="dns-allow">{csrf(request)}<input type="hidden" name="kind" value="allow"><input type="hidden" name="domains" value="{h(domain)}">'
            f'<input type="hidden" name="client" value="{h(back)}"><button class="btn btn-secondary btn-small" type="submit" aria-label="{h(t("dns_allow"))}: {h(domain)}">{h(t("dns_allow"))}</button></form>')


def dns_state(data, t):
    """(tone, words, more, wait): what the service is doing. wait: the page looks again by itself."""
    now = data['state']
    phase, detail = now.get('phase', ''), str(now.get('detail', ''))
    if not data['on']: return '', '', '', False
    shut = data.get('strict') and (now.get('held') or phase == 'stopped')
    if phase in ('install', 'download', 'build', 'starting', 'off', 'stopped'):
        key = 'starting' if phase in ('off', 'stopped') else phase
        return 'error' if shut else 'info', t('dns_s_' + key), t('dns_s_shut' if shut else 'dns_s_wait'), True
    if phase == 'error':
        kind, *numbers = detail.split(':')
        words = t('dns_e_' + (kind if kind in ('universe', 'install', 'memory', 'port', 'upstream', 'firewall') else 'start'))
        if kind == 'memory' and len(numbers) == 2: words = words.format(need=numbers[0], free=numbers[1])
        return 'error', words, t('dns_e_shut' if data.get('strict') and now.get('held') else 'dns_e_direct'), kind not in ('universe', 'memory', 'port')
    if detail.startswith('memory'):
        numbers = detail.split(':')[1:]
        return 'warn', t('dns_e_memory').format(need=numbers[0], free=numbers[1]) if len(numbers) == 2 else t('dns_e_start'), t('dns_e_former'), False
    if detail == 'lists': return 'warn', t('dns_w_lists'), '', bool(now.get('fetching'))
    return '', '', '', False


def dns_when(at, lang): return page_when(int(at)) if at else ''


def dns_list_rows(request, data, iface, t, lang):
    """The administrator's own lists: a switch, what is inside, download again, delete."""
    rows = ''
    for x in (x for x in data['lists'] if not x['builtin']):
        facts = [t('dns_count').format(n=dns_number(x['count'], lang)) if x.get('count') else t('dns_not_yet'),
                 (t('dns_renewed').format(when=dns_when(x['at'], lang)) if x.get('at') else '') if x['url'] else t('dns_from_file')]
        problem = f'<small class="dns-problem">{h(t("dns_list_error").format(why=controller_message(lang, x["error"])))}</small>' if x.get('error') else ''
        def act(action, label, css='btn-secondary', confirm=''):
            return (f'<form method="post" action="/servers/{h(iface)}/dns/list"{f""" data-confirm="{h(confirm)}" """ if confirm else ""}>{csrf(request)}<input type="hidden" name="id" value="{h(x["id"])}">'
                    f'<input type="hidden" name="action" value="{action}"><button class="btn {css} btn-small" type="submit">{h(label)}</button></form>')
        source = f'<small class="dns-source">{h(x["url"])}</small>' if x['url'] else ''
        rows += (f'<li class="{"" if x["on"] else "is-off"}"><div><b>{h(x["name"])}</b><small>{h(" · ".join(f for f in facts if f))}{"" if x["on"] else " · " + h(t("row_off"))}</small>{source}{problem}</div><div class="dns-acts">'
                 + (act('refresh', t('dns_again')) if x['url'] and x['on'] else '') + act('off' if x['on'] else 'on', t('dns_list_off' if x['on'] else 'dns_list_on'))
                 + act('delete', t('delete'), 'btn-danger', t('dns_list_delete').format(name=x['name'])) + '</div></li>')
    return f'<ul class="dns-lists">{rows}</ul>' if rows else ''


def dns_words(domains):
    return ''.join(f'<span class="dns-word">{h(d)}</span>' for d in domains)


def dns_page(request, iface):
    lang = lang_of(request); t = lambda key: tr(lang, key)
    days = request.query_params.get('days', '1')
    try: data = ctl('dns-status', {'interface': iface, 'hours': int(days) * 24 if days in ('1', '2', '7', '30') else 24})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    post, number = f'/servers/{iface}/dns/', lambda x: dns_number(x, lang)
    part = request.query_params.get('part', 'sum')
    if part not in {k for k, _, _ in DNS_PARTS}: raise HTTPException(404)
    lists = {x['id']: x for x in data['lists']}
    size = lambda key: number(lists[key]['count']) if lists[key].get('count') else f'{DNS_SIZE[key]} {t("dns_thousand")}'
    memory = lambda *keys: round(18 + .00056 * sum(lists[k].get('count') or DNS_SIZE[k] * 1000 for k in keys))
    kind, words, more, wait = dns_state(data, t)
    done = request.session.pop('dns_done', None)
    notice = f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("dns_done_" + done[1]).format(what=done[2]))}</span></p>' if isinstance(done, list) and len(done) == 3 and done[0] == iface else ''
    if words:
        glyph = 'clock' if kind == 'info' else 'info'
        notice += (f'<div class="bulk-notice dns-state{"" if kind == "info" else " is-warn"}" role="status"{" data-dns-wait" if wait else ""}>{icon(glyph, 17)}<span><b>{h(words)}</b>'
                   f'{" " + h(more) if more else ""}</span></div>')
    split = data['mode'] != 'full' and data['server_ip'] not in data['dns']
    if split and data['on']:
        notice += (f'<div class="bulk-notice is-warn dns-state">{icon("info", 17)}<span>{h(t("dns_split").format(ip=data["server_ip"]))} '
                   f'<a href="/servers/{h(iface)}/settings?part=connect#part-connect">{h(t("dns_split_open"))}</a></span></div>')
    level = t('dns_l_' + data['level'])
    chosen = level + (' + ' + t('dns_threats_short') if data['threats'] else '') if data['level'] != 'none' or not data['threats'] else t('dns_threats_only')
    switch = dns_form(request, post + 'set', f'<p class="info-line">{h(t("dns_about_off" if data["on"] else "dns_about"))}</p><input type="hidden" name="on" value="{0 if data["on"] else 1}">',
                      t('dns_turn_off' if data['on'] else 'dns_turn_on'), kind='secondary' if data['on'] else 'primary')
    options = [(k, glyph, t('dns_l_' + k), t(f'dns_l_{k}_hint').format(n=size(k) if k != 'none' else '', mb=memory(k) if k != 'none' else '')) for k, glyph in DNS_LEVELS]
    renewed = max((lists[k].get('at') or 0 for k in lists), default=0)
    choose = dns_form(request, post + 'set', dns_cards('level', t('dns_ads'), options, data['level'])
                      + mb_check('threats', t('dns_threats').format(n=size('threats'), mb=round(.00056 * (lists['threats'].get('count') or 125000))), data['threats']) + '<input type="hidden" name="level_present" value="1">'
                      + f'<p class="info-line"><span>{h(t("dns_source"))} <a href="https://github.com/hagezi/dns-blocklists" target="_blank" rel="noopener noreferrer">HaGeZi DNS Blocklists</a>. {h(t("dns_daily"))}'
                      + (f' {h(t("dns_renewed").format(when=dns_when(renewed, lang)))}.' if renewed else '') + '</span></p>', t('save'))
    own = [x for x in data['lists'] if not x['builtin']]
    room = data['limits']['own'] - len(own)
    add = (f'<form method="post" action="/servers/{h(iface)}/dns/list" class="dns-form">{csrf(request)}<input type="hidden" name="action" value="add"><h3>{h(t("dns_add_links"))}</h3>'
           f'<label class="field"><span>{h(t("dns_links"))}</span><textarea name="urls" rows="3" maxlength="5000" required spellcheck="false" placeholder="https://example.com/list.txt"></textarea><small>{h(t("dns_links_hint"))}</small></label>'
           f'<div class="dns-save"><button class="btn btn-primary" type="submit">{h(t("dns_add"))}</button></div></form>'
           f'<form method="post" action="/maintenance/import" enctype="multipart/form-data" class="dns-form">{csrf(request)}<input type="hidden" name="dns_lists" value="{h(iface)}"><h3>{h(t("dns_add_files"))}</h3>'
           f'<label class="field"><span>{h(t("dns_files"))}</span><input type="file" name="files" multiple required accept=".txt,.list,.hosts,.conf,text/plain"><small>{h(t("dns_files_hint"))}</small></label>'
           f'<div class="dns-save"><button class="btn btn-primary" type="submit">{h(t("dns_upload"))}</button></div></form>') if room > 0 else f'<p class="info-line">{h(t("dns_list_full"))}</p>'
    rules = data['rules']
    def rule_block(name, title, hint):
        listed = ''.join(f'<li><span>{h(d)}</span><form method="post" action="{post}rule">{csrf(request)}<input type="hidden" name="kind" value="forget"><input type="hidden" name="part" value="rules"><input type="hidden" name="domains" value="{h(d)}">'
                         f'<button class="icon-btn" type="submit" aria-label="{h(t("delete"))}: {h(d)}" title="{h(t("delete"))}">{icon("trash", 15)}</button></form></li>' for d in rules[name])
        return (f'<section><h3>{h(title)}</h3>{f"<ul>{listed}</ul>" if listed else ""}' + f'<form method="post" action="{post}rule" class="dns-line">{csrf(request)}<input type="hidden" name="kind" value="{name}"><input type="hidden" name="part" value="rules">'
                f'<label class="field"><span>{h(hint)}</span><input name="domains" required maxlength="2000" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="example.com"></label>'
                f'<button class="btn btn-secondary" type="submit">{h(t("dns_add"))}</button></form></section>')
    by_hand = f'<div class="dns-rules">{rule_block("allow", t("dns_allowed"), t("dns_allow_hint"))}{rule_block("block", t("dns_blocked"), t("dns_block_hint"))}</div><p class="info-line">{h(t("dns_shared"))}</p>'
    modes = {'': 'dns_c_same', 'strong': 'dns_c_strong', 'off': 'dns_c_off'}
    people = mb_table([t('client'), t('dns_protection'), t('dns_day_short'), ''],
                      [[f'<b>{h(c["name"])}</b>', h(t(modes[c['mode']])), h(number(data['by_client'].get(c['name'], 0))),
                        f'<a class="btn btn-secondary btn-small" href="/servers/{h(iface)}/clients/{quote(c["name"], safe="")}?tab=dns">{h(t("row_edit"))}</a>'] for c in data['clients']], t('groups_none'))
    bare = sum(1 for c in data['clients'] if c['mode'] == 'off')
    now_dns = ', '.join(data['client_dns']) or '—'
    ask = dns_form(request, post + 'set', '<label class="field dns-narrow"><span>' + h(t('dns_upstream')) + '</span><select name="upstream">' + ''.join(
        f'<option value="{k}"{" selected" if k == data["upstream"] else ""}>{h(t("dns_u_" + k).format(dns=now_dns))}</option>' for k in DNS_UPSTREAMS) + f'</select><small>{h(t("dns_upstream_hint"))}</small></label>', t('save'))
    strict = bool(data.get('strict'))
    shut = (''.join(f'<p>{h(t(k))}</p>' for k in ('dns_strict_what', 'dns_strict_price', 'dns_strict_limits')) + f'<p class="info-line">{h(t("dns_strict_console").format(iface=iface))}</p>'
            + dns_form(request, post + 'set', f'<input type="hidden" name="strict" value="{0 if strict else 1}"><input type="hidden" name="part" value="strict">', t('dns_strict_off' if strict else 'dns_strict_on'),
                       confirm='' if strict else t('dns_strict_confirm').format(iface=iface), kind='secondary' if strict else 'primary'))
    # 1.29: what is kept longer than a day can be looked at for longer.
    kept, hours = data.get('stats') or {'hours': 48, 'names': True}, data.get('hours', 24)
    span = '' if hours == 24 else '_long'
    spans = [n for n in (24, 48, 168, 720) if n <= kept['hours'] and n != 48 or n == 48 == kept['hours']]
    periods = mb_div('mb-pills', *(mb_link(dns_url(iface) + ('' if n == 24 else f'?days={n // 24}'), t('dns_days').format(n=n // 24), 'selected' if n == hours else 'item') for n in spans)) if len(spans) > 1 else ''
    private = (t('dns_private_n').format(n=kept['hours'] // 24) if kept['names'] else t('dns_private_no')) + ' ' + t('dns_private_never')
    top = ''
    if data['top']:
        top = f'<h3 class="dns-top-title">{h(t("dns_top"))}</h3>' + mb_table([t('dns_address'), t('dns_asked_by'), t('dns_day_short' + span), ''],
                         [[f'<b>{h(x["domain"])}</b>', h(', '.join(x['clients']) or '—'), h(number(x['n'])), '' if x['domain'] in rules['allow'] else dns_allow(request, iface, x['domain'], t)] for x in data['top']], '')
    share = 100 * data['blocked'] / data['asked'] if data['asked'] else 0
    if part == 'sum' and data['on']:
        body = (periods + mb_stats((t('dns_asked_short' + span), number(data['asked'])), (t('dns_day_short' + span), number(data['blocked'])), (t('dns_share'), f'{share:.0f} %' if share >= 1 or not data['blocked'] else '<1 %'), (t('dns_with'), f'{len(data["clients"]) - bare} / {len(data["clients"])}'))
                + f'<p class="info-line">{h(t("dns_what"))}: {h(chosen)}{" · " + h(t("dns_strict")) if strict else ""}</p>'
                + top + f'<p class="info-line"><span>{h(private)} {mb_link("/maintenance?tab=log-storage#dns-keep", t("dns_private_set"))}</span></p>' + switch)
    elif part == 'sum':
        body = f'<p>{h(t("dns_intro_text"))}</p><p class="info-line">{h(t("dns_intro_limits"))}</p>' + switch
    else:
        body = {'level': choose, 'lists': dns_list_rows(request, data, iface, t, lang) + add + f'<p class="info-line">{h(t("dns_shared"))}</p>', 'rules': by_hand, 'clients': people, 'upstream': ask, 'strict': shut}[part]
    glyph, label = next((g, k) for key, g, k in DNS_PARTS if key == part)
    title = t('dns_intro') if part == 'sum' and not data['on'] else t({'sum': 'dns_row', 'upstream': 'dns_who'}.get(part, label))
    if part == 'strict': mark = f'<span class="mb-dot mb-{"ok" if strict else "unknown"}">{h(t("dns_strict_is_on" if strict else "dns_strict_is_off"))}</span>'
    else: mark = f'<span class="mb-dot mb-{"unknown" if not data["on"] else "poor" if kind in ("error", "warn") else "ok"}">{h(t("dns_is_on" if data["on"] else "dns_is_off"))}</span>'
    # The same frame as the settings of a server: the parts on the left, a list of them on a phone.
    rail = ''.join(f'<a href="{h(dns_url(iface, k))}"{" aria-current=page" if k == part else ""}>{icon(g, 17)}{h(t(name))}</a>' for k, g, name in DNS_PARTS)
    options_ = ''.join(f'<option value="{h(dns_url(iface, k))}"{" selected" if k == part else ""}>{h(t(name))}</option>' for k, _, name in DNS_PARTS)
    return page(t('dns_parts'), f'''{notice}<div class="cp conf dns" data-conf><label class="cp-mobile card">{h(t("dns_parts"))}<select data-conf-nav>{options_}</select></label>
      <div class="cp-grid"><nav class="card cp-rail" aria-label="{h(t("dns_parts"))}"><strong>{h(t("dns_parts"))}</strong>{rail}</nav>
      <div class="client-detail">{mb_card(mb_title(title, glyph, mark), body)}</div></div></div>''', request)


def dns_client_card(request, name, t, lang):
    """The part of a client under «Access and limits». Nothing when the controller does not know about DNS yet."""
    iface = selected_server(request)
    try: data = control(request, 'dns-status', {'client': name})
    except RuntimeError: return ''
    mine = data.get('client') if isinstance(data, dict) else None
    if not isinstance(mine, dict): return ''
    title = f'<h2>{icon("shield", 20)}{h(t("dns_row"))}</h2>'
    if not data['on']: return f'<section class="card nm-card nm-stack dns" data-cp="dns">{title}<p>{h(t("dns_row_off"))}</p><div class="dns-save"><a class="btn btn-secondary" href="{h(dns_url(iface))}">{h(t("owner_open"))}</a></div></section>'
    same = t('dns_l_' + data['level']) + (' + ' + t('dns_threats_short') if data['threats'] else '')
    cards = dns_cards('mode', t('dns_c_title'), [('', 'shield', t('dns_c_same'), t('dns_c_same_hint').format(what=same)), ('strong', 'shield', t('dns_c_strong'), t('dns_c_strong_hint')),
                                                 ('off', 'globe', t('dns_c_off'), t('dns_c_off_hint'))], mine['mode'])
    table = mb_table([t('dns_address'), t('dns_day_short'), ''], [[f'<b>{h(x["domain"])}</b>', h(dns_number(x['n'], lang)), '' if x['domain'] in data['rules']['allow'] else dns_allow(request, iface, x['domain'], t, name)]
                                                                  for x in data['top'][:10]], '') if data['top'] else ''
    stopped = f'<small>{h(t("dns_stopped").format(n=dns_number(data["blocked"], lang)))}</small>' if data['blocked'] else ''
    form = dns_form(request, f'/servers/{iface}/clients/{quote(name, safe="")}/dns', cards, t('save'))
    return f'<section class="card nm-card nm-stack dns" data-cp="dns"><div class="cp-line">{title}{stopped}</div>{form}' + (f'<h3 class="dns-top-title">{h(t("dns_top"))}</h3>{table}' if table else '') + '</section>'


def dns_back(request, iface, part, done='', what=''):
    if done: request.session['dns_done'] = [iface, done, str(what)[:120]]
    return RedirectResponse(dns_url(iface, part), status_code=303)


async def dns_post(request, interface):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    return form


@app.post('/servers/{interface}/dns/set')
async def dns_set(request: Request, interface: str):
    form = await dns_post(request, interface)
    sent = {}
    if 'on' in form: sent['on'] = form.get('on') == '1'
    if form.get('level_present') == '1': sent.update(level=str(form.get('level', '')), threats=form.get('threats') == '1')
    if 'strict' in form: sent['strict'] = form.get('strict') == '1'
    if 'upstream' in form: sent['upstream'] = str(form.get('upstream', ''))
    if not sent: raise HTTPException(422)
    try: ctl('dns-set', {'interface': interface, **sent})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    if 'strict' in sent: return dns_back(request, interface, 'strict', 'strict_on' if sent['strict'] else 'strict_off')
    return dns_back(request, interface, '', ('on' if sent['on'] else 'off') if 'on' in sent else 'saved')


@app.post('/servers/{interface}/dns/rule')
async def dns_rule(request: Request, interface: str):
    form = await dns_post(request, interface)
    kind = str(form.get('kind', ''))
    if kind not in ('allow', 'block', 'forget'): raise HTTPException(422)
    try: found = ctl('dns-rule', {'kind': kind, 'domains': str(form.get('domains', ''))[:2000]})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    client = str(form.get('client', ''))
    if client: return RedirectResponse(f'/servers/{interface}/clients/{quote(client, safe="")}?tab=dns', status_code=303)
    return dns_back(request, interface, 'rules' if form.get('part') == 'rules' else '', kind, ', '.join(found.get('domains', [])))


@app.post('/servers/{interface}/dns/list')
async def dns_list(request: Request, interface: str):
    form = await dns_post(request, interface)
    action = str(form.get('action', ''))
    if action not in ('add', 'delete', 'refresh', 'on', 'off'): raise HTTPException(422)
    sent = {'action': 'add', 'urls': str(form.get('urls', ''))[:5000]} if action == 'add' else {'action': action, 'id': str(form.get('id', ''))}
    try: ctl('dns-list', sent)
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    return dns_back(request, interface, 'lists', 'list_' + action)


async def dns_upload(request, form):
    """Lists given as files. They come through the address of the client import: Nginx lets bigger bodies in only there."""
    interface = str(form.get('dns_lists', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(422)
    files = []
    for item in form.getlist('files'):
        if not hasattr(item, 'read'): continue
        body = await item.read((8 << 20) + 1)
        if body: files.append({'name': str(getattr(item, 'filename', '') or 'list')[:60], 'text': body.decode('utf-8', 'replace')})
    try: ctl('dns-list', {'action': 'add', 'files': files})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    return dns_back(request, interface, 'lists', 'list_add')


@app.post('/servers/{interface}/clients/{name}/dns')
async def dns_client(request: Request, interface: str, name: str):
    form = await dns_post(request, interface)
    try: control(request, 'client-dns', {'name': name, 'mode': str(form.get('mode', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('client_dns_changed', f'{interface}/{name}: {str(form.get("mode", "")) or "server"}')
    request.session['cp_saved'] = [interface, name]
    return RedirectResponse(f'/servers/{interface}/clients/{quote(name, safe="")}?tab=dns', status_code=303)


_before_catch_all('/servers/{interface}/clients/{name}/dns')
