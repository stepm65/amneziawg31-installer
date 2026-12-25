# 1.26: the servers over the last day, one line each: the wider, the more traffic; it breaks off where a server stopped.

def rivers_page(view, nav):
    request, lang = view.req, view.lang
    t = lambda key: tr(lang, key)
    now = view.now
    bucket, bins = 1800, 48
    since = now - now % bucket - (bins - 1) * bucket
    lanes = []
    for server in server_list():
        if not SERVER_RE.fullmatch(server.get('interface', '')): continue
        try: data = ctl('overview', {'interface': server['interface']})
        except RuntimeError: data = None
        amounts, passed = [0] * bins, now - since - (bins - 1) * bucket
        for p in (data or {}).get('points') or []:
            n = (int(p.get('ts') or 0) - since) // bucket
            if 0 <= n < bins: amounts[n] += int(p.get('rx') or 0) + int(p.get('tx') or 0)
        speeds = [amount * 8 / bucket / 1e6 for amount in amounts]
        # The last part is still being measured. While it is young, a reading may cover more time than it has: it is taken with the part before.
        speeds[-1] = amounts[-1] * 8 / passed / 1e6 if passed >= 900 else (amounts[-2] + amounts[-1]) * 8 / (bucket + passed) / 1e6
        lanes.append((server, data, speeds))
    if not lanes: return page(t('nav_servers'), nav + f'<div class="infra-empty"><p>{h(t("home_empty"))}</p></div>', request)
    top = max([0.1] + [v for _, _, speeds in lanes for v in speeds])
    clock = lambda ts: page_when(ts, 't')
    def flow(speeds, end):
        # The outline of a line up to the part where the server stopped.
        smooth = [sum(speeds[max(0, i - 1):i + 2]) / len(speeds[max(0, i - 1):i + 2]) for i in range(end)]
        points = [(1000 * i / (bins - 1), 4 + 42 * v / top) for i, v in enumerate(smooth)]
        def curve(items, sign):
            # Through the middles between the points, bent at the points: no corners and no waves that were not measured.
            path = ''.join(f'Q{x0:.1f} {50 + sign * y0:.1f} {(x0 + x1) / 2:.1f} {50 + sign * (y0 + y1) / 2:.1f}' for (x0, y0), (x1, y1) in zip(items, items[1:]))
            return path + f'L{items[-1][0]:.1f} {50 + sign * items[-1][1]:.1f}'
        if len(points) < 2: return '', 0
        back = points[::-1]
        return f'M0 {50 - points[0][1]:.1f}{curve(points, -1)}L{back[0][0]:.1f} {50 + back[0][1]:.1f}{curve(back, 1)}Z', points[-1][0]
    rows = ''
    for server, data, speeds in lanes:
        name, up = server['interface'], bool(server.get('running'))
        stopped = int((data or {}).get('stopped') or 0) if not up else 0
        end = bins if up else max(0, min(bins, (stopped - since) // bucket + 1)) if stopped else bins
        shape, last = flow(speeds, end)
        parts = f'<path class="river-band" d="{shape}"/><path class="river-run" d="M0 50H{last:.1f}" vector-effect="non-scaling-stroke"/>' if shape else ''
        if not up and last < 1000: parts += f'<path class="river-lost" d="M{last:.1f} 50H1000" vector-effect="non-scaling-stroke"/><path class="river-end" d="M{last:.1f} 12V88" vector-effect="non-scaling-stroke"/>'
        if data is None: note = t('river_unknown')
        elif up: note = t('home_up')
        else: note = t('river_stopped').format(when=page_when(stopped, 'dt')) if stopped else t('home_down')
        start = (f'<form method="post" action="/server/{h(name)}/start">{csrf(request)}<button type="submit" class="btn btn-primary">{h(t("home_start"))}</button></form>' if not up else '')
        rows += (f'<li class="river {tone(name)}{"" if up else " is-down"}" data-speeds="{h(json.dumps([round(v, 5) for v in speeds[:end]]))}">'
                 f'<div class="river-name"><a href="/servers/{h(name)}/monitoring">{h(name)}</a><span data-river-note>{h(note)}</span></div>'
                 f'<svg viewBox="0 0 1000 100" preserveAspectRatio="none" role="img" aria-label="{h(name)}: {h(note)}">{parts}<path class="river-cursor" d="" vector-effect="non-scaling-stroke"/></svg>{start}</li>')
    marks = ''.join(f'<span>{h(clock(since + i * 6 * bucket))}</span>' for i in range(8))
    times = [clock(since + i * bucket) for i in range(bins)]
    body = (f'{nav}<ul class="rivers" id="rivers" data-times="{h(json.dumps(times))}" data-kbit="{h(t("unit_kbit"))}" data-mbit="{h(t("unit_mbit"))}" data-gbit="{h(t("unit_gbit"))}">{rows}</ul>'
            f'<div class="river-times" aria-hidden="true"><b data-river-time></b><div>{marks}</div></div>'
            f'<p class="info-line">{h(t("river_hint").format(tz=zone_mark()))}</p>')
    return page(t('nav_servers'), body, request)


def ports_way(t, iface, number, live, tone_name):
    # From the internet through the firewall to the server: where a packet gets through.
    open_, heard = tone_name == 'ok', bool(live) and live == number
    points = [(t('path_net'), t('way_any'), True), (t('ports_firewall'), t('way_open' if open_ else 'way_check').format(port=number), open_),
              (iface, t('way_heard').format(port=live) if live else t('ports_stopped'), heard)]
    def draw(tall):
        at = [(56, 50 + 130 * i) for i in range(3)] if tall else [(150 + 514 * i, 80) for i in range(3)]
        r, parts = 38 if tall else 54, []
        for i in (0, 1):
            ok = points[i + 1][2] and points[i][2]
            d = f'M{at[i][0]} {at[i][1]}L{at[i + 1][0]} {at[i + 1][1]}'
            parts.append(f'<g class="net-line{"" if ok else " is-off"}"><path class="net-band" d="{d}" stroke-width="{12 if tall else 16}"/><path class="net-run" d="{d}" data-pace="{2 if ok else 0}"/></g>')
        for (x, y), (name, text, ok) in zip(at, points):
            sign = f'M{x - 18} {y}l12 14 24-28' if ok else f'M{x} {y - 18}v22M{x} {y + 17}v.5'
            tx, ty, anchor = (x + 62, y - 2, 'start') if tall else (x, y + r + 32, 'middle')
            parts.append(f'<g class="{"" if ok else "is-down"}"><circle class="path-node" cx="{x}" cy="{y}" r="{r}"/><path class="way-sign" d="{sign}"/></g>'
                         f'<text x="{tx}" y="{ty}" text-anchor="{anchor}" class="path-name" font-size="{20 if tall else 23}">{h(name)}</text>'
                         f'<text x="{tx}" y="{ty + 24}" text-anchor="{anchor}" class="net-soft" font-size="{15 if tall else 16}">{h(text)}</text>')
        return f'<svg class="path-{"tall" if tall else "wide"}" viewBox="0 0 {"354 370" if tall else "1328 200"}" aria-hidden="true">{"".join(parts)}</svg>'
    return f'<div class="net-tree net-path is-live {tone(iface)}">{draw(False)}{draw(True)}</div>'


def once_named(title, body):
    # The heading of a page is not written once more over its first block; a screen reader still gets it.
    first = re.search(r'<h2>(?:<svg.*?</svg>)?' + re.escape(h(title)) + '</h2>', body, re.S)
    return body[:first.start()] + f'<h2 class="sr-only">{h(title)}</h2>' + body[first.end():] if first else body
