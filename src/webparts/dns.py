# 1.26: DNS of the clients: the page of a server, the row of a client, and what they post. The work is done by
# awg31-dns.service (src/awg31dns.py); from here only its settings change.

DNS_LEVELS = (('none', 'globe'), ('light', 'shield'), ('pro', 'shield'))
DNS_UPSTREAMS = ('cloudflare', 'google', 'quad9', 'yandex', 'clients')
DNS_SIZE = {'light': 104, 'pro': 241, 'threats': 125}                    # thousands, until the list itself is here


def dns_number(n, lang): return f'{int(n):,}'.replace(',', '\u202f' if lang == 'ru' else ',')


def dns_url(iface, part=''): return f'/servers/{iface}/dns' + (f'?open={part}#dns-{part}' if part else '')


def dns_picture(data, iface, t, lang):
    """Where the requests of the last day went: on to the internet, or down here."""
    asked, stopped = data['asked'], data['blocked']
    share = 100 * stopped / asked if asked else 0
    said = f'{share:.0f} %' if share >= 1 or not stopped else '<1 %'
    count = sum(1 for c in data['clients'] if c['enabled'])
    who = count_word(count, lang, 'group_clients_n')
    n = lambda x: dns_number(x, lang)
    def draw(tall):
        a, s, i = ((80, 60), (80, 250), (80, 440)) if tall else ((150, 130), (664, 130), (1178, 130))
        ra, rs = (46, 62) if tall else (62, 84)
        def way(d, width, css='', pace=3): return (f'<g class="net-line {css}"><path class="net-band" d="{d}" stroke-width="{width}"/>'
                                                   f'<path class="net-run" d="{d}" data-pace="{pace if asked else 0}"/></g>')
        def line(p, q): return f'M{q[0]} {q[1]}L{p[0]} {p[1]}'
        def text(x, y, words, size, css='path-name', anchor='middle'): return f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" class="{css}">{h(words)}</text>'
        down = f'M268 {s[1]}H{s[0] + rs + 4}' if tall else f'M{s[0]} 300V{s[1] + rs}'
        around = 2 * math.pi * rs
        art = (way(line(a, s), 16 if tall else 22) + way(line(s, i), 13 if tall else 18) + (way(down, 7, 'dns-stop', 1) if stopped else '')
               + f'<circle class="path-node is-client" cx="{a[0]}" cy="{a[1]}" r="{ra}"/><circle class="path-node" cx="{s[0]}" cy="{s[1]}" r="{rs}"/>'
               + (f'<circle class="dns-share" cx="{s[0]}" cy="{s[1]}" r="{rs}" stroke-dasharray="{around * max(share, 1.5) / 100:.1f} {around:.1f}" transform="rotate({0 if tall else 90} {s[0]} {s[1]})"/>' if stopped else '')
               + f'<circle class="path-node" cx="{i[0]}" cy="{i[1]}" r="{ra}"/>'
               + text(s[0], s[1] + (4 if tall else 6), said, 27 if tall else 36) + text(s[0], s[1] + (24 if tall else 32), t('dns_stopped_word'), 14 if tall else 17, 'net-soft'))
        if tall:
            art += (text(166, 58, who, 22, anchor='start') + text(166, 83, t('dns_asked').format(n=n(asked)), 16, 'net-soft', 'start')
                    + text(166, 222, n(stopped), 22, 'path-name dns-ink', 'start') + text(166, 290, t('dns_a_day'), 16, 'net-soft', 'start')
                    + text(166, 438, t('path_net'), 22, anchor='start') + text(166, 463, t('dns_passed').format(n=n(asked - stopped)), 16, 'net-soft', 'start'))
        else:
            art += (text(a[0], 226, who, 25) + text(a[0], 251, t('dns_asked').format(n=n(asked)), 17, 'net-soft') + text(i[0], 226, t('path_net'), 25)
                    + text(i[0], 251, t('dns_passed').format(n=n(asked - stopped)), 17, 'net-soft') + text(s[0], 345, n(stopped), 32, 'path-name dns-ink') + text(s[0], 373, t('dns_a_day'), 17, 'net-soft'))
        return f'<svg class="path-{"tall" if tall else "wide"}" viewBox="0 0 {"354 510" if tall else "1328 390"}" aria-hidden="true">{art}</svg>'
    words = f'{t("dns_asked").format(n=n(asked))}. {t("dns_stopped").format(n=n(stopped))}'
    return f'<div class="net-tree net-path is-live dns-pic {tone(iface)}">{draw(False)}{draw(True)}<p class="sr-only">{h(words)}</p></div>'


def dns_cards(name, legend, options, chosen):
    """Choices as cards: (value, glyph, title, what it means)."""
    cards = ''.join(f'<label class="mode-card"><input type="radio" name="{name}" value="{h(v)}"{" checked" if v == chosen else ""}><span class="mode-card-body">'
                    f'<strong>{icon(glyph, 17)}<span>{h(title)}</span></strong><small>{h(hint)}</small></span></label>' for v, glyph, title, hint in options)
    return f'<fieldset class="mode-choice dns-cards"><legend>{h(legend)}</legend>{cards}</fieldset>'


def dns_form(request, action, body, label='', confirm='', css=''):
    foot = f'<div class="set-save"><button class="btn btn-primary" type="submit">{h(label)}</button></div>' if label else ''
    return f'<form method="post" action="{h(action)}" class="dns-form {css}"{f""" data-confirm="{h(confirm)}" """ if confirm else ""}>{csrf(request)}{body}{foot}</form>'


def dns_allow(request, iface, domain, t, back=''):
    return (f'<form method="post" action="/servers/{h(iface)}/dns/rule" class="dns-allow">{csrf(request)}<input type="hidden" name="kind" value="allow"><input type="hidden" name="domains" value="{h(domain)}">'
            f'<input type="hidden" name="client" value="{h(back)}"><button class="btn btn-secondary btn-small" type="submit" aria-label="{h(t("dns_allow"))}: {h(domain)}">{h(t("dns_allow"))}</button></form>')


def dns_state(data, t):
    """(tone, words, more, wait): what the service is doing. wait: the page looks again by itself."""
    now = data['state']
    phase, detail = now.get('phase', ''), str(now.get('detail', ''))
    if not data['on']: return '', '', '', False
    if phase in ('install', 'download', 'build', 'starting', 'off', 'stopped'):
        key = 'starting' if phase in ('off', 'stopped') else phase
        return 'info', t('dns_s_' + key), t('dns_s_wait'), True
    if phase == 'error':
        kind, *numbers = detail.split(':')
        words = t('dns_e_' + (kind if kind in ('universe', 'install', 'memory', 'port', 'upstream', 'firewall') else 'start'))
        if kind == 'memory' and len(numbers) == 2: words = words.format(need=numbers[0], free=numbers[1])
        return 'error', words, t('dns_e_direct'), kind not in ('universe', 'memory', 'port')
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
    try: data = ctl('dns-status', {'interface': iface})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    post, number = f'/servers/{iface}/dns/', lambda x: dns_number(x, lang)
    opened = request.query_params.get('open', '')
    row = lambda key, label, value, body, button='row_edit': set_row(t, label, value, body, key, button=button, opened=opened == key).replace('<details ', f'<details id="dns-{key}" ', 1)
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
                      t('dns_turn_off' if data['on'] else 'dns_turn_on'))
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
           f'<div class="set-save"><button class="btn btn-primary" type="submit">{h(t("dns_add"))}</button></div></form>'
           f'<form method="post" action="/maintenance/import" enctype="multipart/form-data" class="dns-form">{csrf(request)}<input type="hidden" name="dns_lists" value="{h(iface)}"><h3>{h(t("dns_add_files"))}</h3>'
           f'<label class="field"><span>{h(t("dns_files"))}</span><input type="file" name="files" multiple required accept=".txt,.list,.hosts,.conf,text/plain"><small>{h(t("dns_files_hint"))}</small></label>'
           f'<div class="set-save"><button class="btn btn-primary" type="submit">{h(t("dns_upload"))}</button></div></form>') if room > 0 else f'<p class="info-line">{h(t("dns_list_full"))}</p>'
    rules = data['rules']
    def rule_block(name, title, hint):
        listed = ''.join(f'<li><span>{h(d)}</span><form method="post" action="{post}rule">{csrf(request)}<input type="hidden" name="kind" value="forget"><input type="hidden" name="part" value="rules"><input type="hidden" name="domains" value="{h(d)}">'
                         f'<button class="icon-btn" type="submit" aria-label="{h(t("delete"))}: {h(d)}" title="{h(t("delete"))}">{icon("trash", 15)}</button></form></li>' for d in rules[name])
        return (f'<section><h3>{h(title)}</h3>{f"<ul>{listed}</ul>" if listed else ""}' + f'<form method="post" action="{post}rule" class="dns-line">{csrf(request)}<input type="hidden" name="kind" value="{name}"><input type="hidden" name="part" value="rules">'
                f'<label class="field"><span>{h(hint)}</span><input name="domains" required maxlength="2000" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="example.com"></label>'
                f'<button class="btn btn-secondary" type="submit">{h(t("dns_add"))}</button></form></section>')
    by_hand = f'<div class="dns-rules">{rule_block("allow", t("dns_allowed"), t("dns_allow_hint"))}{rule_block("block", t("dns_blocked"), t("dns_block_hint"))}</div><p class="info-line">{h(t("dns_shared"))}</p>'
    rule_text = ', '.join(x for x in (count_word(len(rules['allow']), lang, 'dns_allowed_n') if rules['allow'] else '', count_word(len(rules['block']), lang, 'dns_blocked_n') if rules['block'] else '') if x) or t('row_none')
    modes = {'': 'dns_c_same', 'strong': 'dns_c_strong', 'off': 'dns_c_off'}
    people = mb_table([t('client'), t('dns_protection'), t('dns_day_short'), ''],
                      [[f'<b>{h(c["name"])}</b>', h(t(modes[c['mode']])), h(number(data['by_client'].get(c['name'], 0))),
                        f'<a class="btn btn-secondary btn-small" href="/servers/{h(iface)}/clients/{quote(c["name"], safe="")}?tab=profile&amp;open=dns">{h(t("row_edit"))}</a>'] for c in data['clients']], t('groups_none'))
    bare = sum(1 for c in data['clients'] if c['mode'] == 'off')
    strong = sum(1 for c in data['clients'] if c['mode'] == 'strong')
    people_text = ', '.join([t('dns_n_with').format(n=len(data['clients']) - bare) + (t('dns_n_strong').format(n=strong) if strong else ''), *([t('dns_n_without').format(n=bare)] if bare else [])]) if data['clients'] else t('row_none')
    now_dns = ', '.join(data['client_dns']) or '—'
    ask = dns_form(request, post + 'set', '<label class="field dns-narrow"><span>' + h(t('dns_upstream')) + '</span><select name="upstream">' + ''.join(
        f'<option value="{k}"{" selected" if k == data["upstream"] else ""}>{h(t("dns_u_" + k).format(dns=now_dns))}</option>' for k in DNS_UPSTREAMS) + f'</select><small>{h(t("dns_upstream_hint"))}</small></label>', t('save'))
    body = (row('switch', t('dns_protection'), t('dns_is_on' if data['on'] else 'dns_is_off'), switch)
            + row('level', t('dns_what'), chosen, choose)
            + row('lists', t('dns_own'), count_word(len(own), lang, 'dns_lists_n') + (' · ' + t('dns_count').format(n=number(sum(x.get('count') or 0 for x in own if x['on']))) if any(x.get('count') for x in own) else '') if own else t('row_none'),
                  dns_list_rows(request, data, iface, t, lang) + add + f'<p class="info-line">{h(t("dns_shared"))}</p>')
            + row('rules', t('dns_rules'), rule_text, by_hand)
            + row('clients', t('clients'), people_text, people, 'row_more')
            + row('upstream', t('dns_who'), t('dns_u_' + data['upstream']).format(dns=now_dns), ask))
    top = ''
    if data['top']:
        table = mb_table([t('dns_address'), t('dns_asked_by'), t('dns_day_short'), ''],
                         [[f'<b>{h(x["domain"])}</b>', h(', '.join(x['clients']) or '—'), h(number(x['n'])), '' if x['domain'] in rules['allow'] else dns_allow(request, iface, x['domain'], t)] for x in data['top']], '')
        top = f'<section class="dns-top"><h2>{h(t("dns_top"))}</h2>{table}</section>'
    intro = (dns_picture(data, iface, t, lang) if data['on'] else
             f'<section class="dns-intro"><h2>{h(t("dns_intro"))}</h2><p>{h(t("dns_intro_text"))}</p><p class="info-line">{h(t("dns_intro_limits"))}</p>'
             + dns_form(request, post + 'set', '<input type="hidden" name="on" value="1">', t('dns_turn_on')) + '</section>')
    return page(iface + ' · DNS', f'{notice}{intro}<div class="set-rows dns-rows">{body}</div>{top}' + (f'<p class="info-line dns-quiet">{h(t("dns_private"))}</p>' if data['on'] else ''), request)


def dns_client_row(request, name, t, lang, opened):
    """The row of a client under «Limits». Nothing when the controller does not know about DNS yet."""
    iface = selected_server(request)
    try: data = control(request, 'dns-status', {'client': name})
    except RuntimeError: return ''
    mine = data.get('client') if isinstance(data, dict) else None
    if not isinstance(mine, dict): return ''
    if not data['on']: return f'<div class="set-rows is-next">{set_link(t("dns_row"), t("dns_row_off"), dns_url(iface), t("row_open"))}</div>'
    same = t('dns_l_' + data['level']) + (' + ' + t('dns_threats_short') if data['threats'] else '')
    cards = dns_cards('mode', t('dns_c_title'), [('', 'shield', t('dns_c_same'), t('dns_c_same_hint').format(what=same)), ('strong', 'shield', t('dns_c_strong'), t('dns_c_strong_hint')),
                                                 ('off', 'globe', t('dns_c_off'), t('dns_c_off_hint'))], mine['mode'])
    table = mb_table([t('dns_address'), t('dns_day_short'), ''], [[f'<b>{h(x["domain"])}</b>', h(dns_number(x['n'], lang)), '' if x['domain'] in data['rules']['allow'] else dns_allow(request, iface, x['domain'], t, name)]
                                                                  for x in data['top'][:10]], '') if data['top'] else ''
    value = t({'': 'dns_c_same', 'strong': 'dns_c_strong', 'off': 'dns_c_off'}[mine['mode']]) + (' · ' + t('dns_stopped').format(n=dns_number(data['blocked'], lang)) if data['blocked'] else '')
    body = dns_form(request, f'/servers/{iface}/clients/{quote(name, safe="")}/dns', cards, t('save')) + (f'<h3>{h(t("dns_top"))}</h3>{table}' if table else '')
    return f'<div class="set-rows is-next">{set_row(t, t("dns_row"), value, body, "dns", opened="dns" in opened)}</div>'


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
    if 'upstream' in form: sent['upstream'] = str(form.get('upstream', ''))
    if not sent: raise HTTPException(422)
    try: ctl('dns-set', {'interface': interface, **sent})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    return dns_back(request, interface, '', ('on' if sent['on'] else 'off') if 'on' in sent else 'saved')


@app.post('/servers/{interface}/dns/rule')
async def dns_rule(request: Request, interface: str):
    form = await dns_post(request, interface)
    kind = str(form.get('kind', ''))
    if kind not in ('allow', 'block', 'forget'): raise HTTPException(422)
    try: found = ctl('dns-rule', {'kind': kind, 'domains': str(form.get('domains', ''))[:2000]})
    except RuntimeError as exc: return error_page(request, 'DNS', exc)
    client = str(form.get('client', ''))
    if client: return RedirectResponse(f'/servers/{interface}/clients/{quote(client, safe="")}?tab=profile&open=dns', status_code=303)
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
    return RedirectResponse(f'/servers/{interface}/clients/{quote(name, safe="")}?tab=profile', status_code=303)


_before_catch_all('/servers/{interface}/clients/{name}/dns')
