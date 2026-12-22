# 1.16: monitoring, diagnostics and the network log show the time zone of the browser. panel.js keeps its
# name in a cookie; without one (or without time zone data on the server) the pages stay in UTC.
_PAGE_ZONE = contextvars.ContextVar('awg31_zone', default=timezone.utc)
ZONE_RE = re.compile(r'[A-Za-z][A-Za-z0-9_+-]{0,31}(?:/[A-Za-z0-9_+-]{1,31}){0,2}')


@functools.lru_cache(maxsize=64)
def zone_of(name):
    if not ZONE_RE.fullmatch(name or ''): return timezone.utc
    try: return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError): return timezone.utc


class PageZone:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        token = _PAGE_ZONE.set(zone_of(Request(scope).cookies.get('awg31_tz', '')))
        try:
            await self.app(scope, receive, send)
        finally:
            _PAGE_ZONE.reset(token)


app.add_middleware(PageZone)


def page_time(ts):
    return datetime.fromtimestamp(ts, _PAGE_ZONE.get())


def zone_mark(ts=None):
    """UTC, UTC+3 or UTC+5:30: always beside a time, so nobody has to guess."""
    minutes = int(page_time(time.time() if ts is None else ts).utcoffset().total_seconds()) // 60
    if not minutes: return 'UTC'
    hours, rest = divmod(abs(minutes), 60)
    return f'UTC{"+" if minutes > 0 else "−"}{hours}' + (f':{rest:02}' if rest else '')
