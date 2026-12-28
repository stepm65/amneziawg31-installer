# The colour of a ping and of losses: green, yellow, red. The bounds are the client's own: red begins at its threshold
# for warnings, so a colour never contradicts a warning. Yellow begins at 100 ms; at half of a threshold above 200 ms and
# at three quarters of one below 134 ms, so that there is always some yellow before the red.
#
# Part of web.py (1.26): it runs in web.py's own namespace, in the order of web.PARTS.
LAT_LIMITS = {'avg': 200, 'loss': 5}


def lat_bounds(kind, cfg):
    """(yellow from, red from) for 'avg' in milliseconds or 'loss' in percent."""
    cfg = cfg or {}
    if kind == 'avg':
        limit = cfg.get('rtt') or LAT_LIMITS['avg']
        return max(limit / 2, min(100, limit * .75)), limit        # the same as an_fair in awg31ctl
    limit = cfg.get('loss') or LAT_LIMITS['loss']
    return min(1, limit), limit


def lat_mean(kind, sample):
    """(what the colour is chosen by, number of checks): the mean of the last three, so that it does not blink."""
    recent = [x[kind != 'avg'] for x in sample.get('recent') or [] if x[kind != 'avg'] is not None]
    return (sum(recent) / len(recent), len(recent)) if len(recent) > 1 else (sample.get(kind), 1)


def lat_level(kind, sample, cfg):
    value, _ = lat_mean(kind, sample or {})
    if value is None or (kind == 'loss' and (sample or {}).get('avg') is None): return ''
    fair, poor = lat_bounds(kind, cfg)
    return 'down' if value >= poor else 'poor' if value >= fair else 'ok'


def lat_tip(kind, sample, cfg, lang):
    """In words, for those who do not tell the colours apart: "Fair: 100–200 ms"."""
    level = lat_level(kind, sample, cfg)
    if not level: return ''
    unit = tr(lang, 'quality_ms') if kind == 'avg' else '%'
    plain = lambda v: f'{round(v, 1):g}'.replace('.', ',' if lang == 'ru' else '.')
    fair, poor = lat_bounds(kind, cfg)
    text = tr(lang, 'lat_' + level).format(a=plain(fair), b=plain(poor), unit=unit)
    value, n = lat_mean(kind, sample)
    return text + (' · ' + tr(lang, 'lat_mean').format(n=n, v=f'{plain(value)} {unit}') if n > 1 else '')


def lat_mark(kind, sample, cfg, lang, text):
    """The number with its colour, a dot and the words in the tip; without a measurement only the text."""
    level = lat_level(kind, sample, cfg)
    return f'<span class="lat lat-{level}" title="{h(lat_tip(kind, sample, cfg, lang))}">{h(text)}</span>' if level else h(text)


def lat_worst(sample, cfg):
    """The worse of the two, for a dot or a line that speaks for the whole link."""
    levels = {lat_level(kind, sample, cfg) for kind in ('avg', 'loss')}
    return next((x for x in ('down', 'poor', 'ok') if x in levels), '')
