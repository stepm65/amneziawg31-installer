"""Bilingual charcoal/amber AWG 3.1 console. Unprivileged; localhost only."""
import asyncio  # noqa: F401
import contextvars
import copy
import csv
import functools
import hashlib
import hmac
import io
import ipaddress
import base64
import contextlib
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time
import zoneinfo
from urllib.parse import quote, urlsplit, urlencode

import awg31client
import re
from datetime import datetime, timedelta, timezone

import qrcode
from amnezialink import build_vpn_uri
import quicinitial
import awg31import
import awg31webauthn as webauthn
# 0.49: pure helpers (icons, escaping, sizes and times, TOTP, the subscription script) live in panelkit;
# they use none of the module state that tests replace, so they stay importable from here.
from panelkit import (  # noqa: F401
    ICONS, icon, h, _version_tuple, human_size, gib_format, nice_bytes_max, CT_UNITS, CT_STEPS,
    traffic_scale, traffic_label, duration_text, ago, nice_moment, age_text, uptime_text, csv_cell, prom_label,
    ua_short, totp_step, dtls_client_hello, certificate_pin, watchdog_script, error_translator,
    quality_figure, quality_dates, quality_total, quality_change, quality_report, quality_rows, quality_csv,
    log_hint, log_source_name, log_alert, mass_verdict, mass_message, mass_back, worse_message,
)
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response  # noqa: F401
from fastapi.exception_handlers import http_exception_handler
from starlette.concurrency import run_in_threadpool  # noqa: F401
from starlette.middleware.sessions import SessionMiddleware

AUTH_FILE = Path(os.environ.get('AWG31_AUTH', '/etc/awg31-panel/auth.json'))
AUTH = json.loads(AUTH_FILE.read_text())
STYLESHEET = Path(__file__).with_name('panel.css')
SCRIPT = Path(__file__).with_name('panel.js')
FONT_DIR = Path(__file__).with_name('fonts')
_asset_versions = {}


def asset_version(name):
    """Cache-busting token derived from the file itself, so it is never stale."""
    path = Path(__file__).with_name(name)
    try:
        stamp = path.stat().st_mtime_ns
        cached = _asset_versions.get(name)
        if not cached or cached[0] != stamp:
            cached = (stamp, hashlib.sha256(path.read_bytes()).hexdigest()[:12])
            _asset_versions[name] = cached
        return cached[1]
    except OSError:
        return '0'
COOKIE_SECURE = os.environ.get('AWG31_COOKIE_SECURE', '1') == '1'
REPOSITORY = 'stepm65/amneziawg31-installer'
_latest = {'checked': 0.0, 'tried': 0.0, 'tag': '', 'busy': False, 'body': '', 'url': ''}


def panel_version():
    """The installed release: VERSION next to web.py (installed) or at the project root (checkout)."""
    for path in (Path(__file__).with_name('VERSION'), Path(__file__).resolve().parent.parent / 'VERSION'):
        try:
            text = path.read_text(encoding='utf-8').strip()
        except OSError:
            continue
        if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', text):
            return text
    return ''


def panel_build():
    """1.26: the number of an installed build of the dev branch, 0 for a release."""
    try: found = re.match(r'dev-([1-9][0-9]{0,6})(?:\s|$)', Path(__file__).with_name('BUILD').read_text(encoding='utf-8'))
    except OSError: return 0
    return int(found.group(1)) if found else 0


def release_ready(item, version):
    """1.27.2: may servers be offered this release? Not before its archive, the sum and (since 1.23) the signature are uploaded."""
    have = {a.get('name') for a in item.get('assets') or [] if isinstance(a, dict) and a.get('state', 'uploaded') == 'uploaded'}
    archive = f'awg31-console-v{".".join(map(str, version))}.tar.gz'
    return {archive, archive + '.sha256', *([archive + '.sigstore.json'] if version >= (1, 23, 0) else [])} <= have


def _fetch_latest_release(force=False):
    import urllib.request
    try:
        installed = _version_tuple(panel_version())
        history = {}
        complete = False
        deadline = time.monotonic() + 16
        for page_number in range(1, 21):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            url = f'https://api.github.com/repos/{REPOSITORY}/releases?per_page=30'
            if page_number > 1:
                url += f'&page={page_number}'
            request = urllib.request.Request(url, headers={'Accept': 'application/vnd.github+json',
                                                           'User-Agent': 'awg31-console'})
            try:
                with urllib.request.urlopen(request, timeout=min(remaining, 8)) as reply:
                    releases = json.loads(reply.read(4 << 20))
                if not isinstance(releases, list):
                    break
            except (OSError, ValueError):
                break
            for item in releases:
                if not isinstance(item, dict) or item.get('draft') or item.get('prerelease'):
                    continue
                tag = str(item.get('tag_name', ''))
                version = _version_tuple(tag)
                if not version or version > installed and not release_ready(item, version):
                    continue
                link = str(item.get('html_url', ''))
                history.setdefault(version, dict(tag=tag, body=str(item.get('body') or '')[:65536],
                    date=str(item.get('published_at') or '')[:10],
                    url=link if link.startswith(f'https://github.com/{REPOSITORY}/') else ''))
            # Releases are ordered by creation, not SemVer. Don't stop at the first lower tag.
            if len(releases) < 30 or installed in history:
                complete = True
                break
        if not history or not release_dev_fetch():
            return False
        latest = history[max(history)]
        _latest.update(**latest, history=history, partial=not complete, checked=time.time())
        return True
    except Exception:
        return False                           # offline, rate-limited or blocked: simply no hint
    finally:
        _latest['busy'] = False


@contextlib.asynccontextmanager
async def lifespan(_):
    release_start()                            # 1.21.1: looks for new releases by the schedule (webparts/release.py)
    yield


app = FastAPI(title='AWG 3.1 Panel', lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=AUTH['session_key'],
                   session_cookie='awg31_session', max_age=46800,   # how long a sign-in lives is decided in webparts/access.py
                   same_site='strict', https_only=COOKIE_SECURE)
login_attempts = {}

# 0.48: the texts of the panel live in locales/ru.json and locales/en.json (one key, both languages).
LOCALES = Path(__file__).resolve().with_name('locales')
TEXT = {lang: json.loads((LOCALES / f'{lang}.json').read_text(encoding='utf-8')) for lang in ('ru', 'en')}

# Errors of the privileged controller in the other language (0.50: all of them). A key is the exact message,
# or a template whose {fields} stand for the varying parts; an unfamiliar error stays visible as it is, escaped.
KNOWN_ERRORS = json.loads((LOCALES / 'controller-errors.json').read_text(encoding='utf-8'))

ERROR_TRANSLATE = {lang: error_translator(table) for lang, table in KNOWN_ERRORS.items()}


def lang_of(request):
    value = request.cookies.get('awg31_lang', 'ru')
    return value if value in TEXT else 'ru'


THEMES = ('system', 'light', 'dark')


def theme_of(request):
    value = request.cookies.get('awg31_theme', 'system')
    return value if value in THEMES else 'system'


def theme_button(request):
    """One button that goes round: as the system, light, dark (0.32)."""
    lang, theme = lang_of(request), theme_of(request)
    following = THEMES[(THEMES.index(theme) + 1) % len(THEMES)]
    current = request.url.path + (f'?{request.url.query}' if request.url.query else '')
    if not current.startswith('/') or current.startswith('//'): current = '/'
    label = tr(lang, 'theme_' + theme) + ' — ' + tr(lang, 'theme_next').format(next=tr(lang, 'theme_' + following).lower())
    glyph = {'system': 'contrast', 'light': 'sun', 'dark': 'moon'}[theme]
    return (f'<a class="icon-btn theme-toggle" href="/theme/{following}?next={quote(current, safe="")}" '
            f'aria-label="{h(label)}" title="{h(label)}">{icon(glyph, 17)}</a>')


def light_link(theme):
    """The light colours come last: always for the light theme, by the device's setting for "as the system"."""
    if theme == 'dark': return ''
    media = ' media="(prefers-color-scheme: light)"' if theme == 'system' else ''
    return f'\n    <link rel="stylesheet" href="/assets/theme-light.css?v={asset_version("md3.css")}"{media}>'


def tr(lang, key):
    return TEXT[lang].get(key, key)


def controller_message(lang, message):
    translate = ERROR_TRANSLATE.get(lang)
    return translate(message) if translate else str(message)


# Operations that only read. Within one request their answers are reused: a page
# that needs the server list three times asks the controller once. A change made
# in the same request forgets everything read so far.
NOTIFY_GROUPS = ('server', 'clients', 'security', 'backups')
# The Telegram notification cards: (group, icon, events). Same keys as awg31bot.EVENTS.
TG_EVENT_GROUPS = (
    ('server', 'server', ('server_state', 'module', 'kernel', 'panel', 'update', 'rotation', 'blocking', 'dns', 'cert', 'node')),
    ('clients', 'users', ('client_auto', 'client_expiring', 'client_quota', 'invite', 'owner_limit', 'shared')),
    ('security', 'shield', ('login', 'login_failed', 'password', 'owner_export', 'totp_recovery')),
    ('backups', 'archive', ('backup_created', 'backup_failed', 'upload_failed', 'verify_failed')),
    ('system', 'cpu', ('cpu', 'memory', 'disk')),
    ('ports', 'shield', ('allow_missing', 'udp_diff', 'fw_undo')),
    ('monitor', 'activity', ('mon_down', 'mon_back', 'mon_poor', 'mon_ip')),
)
TG_THRESHOLD_EVENTS = ('cpu', 'memory', 'disk')
TG_SCHEDULES = (('0 * * * *', 'tg_s_hourly'), ('0 */6 * * *', 'tg_s_6h'), ('0 */12 * * *', 'tg_s_12h'),
                ('0 9 * * *', 'tg_s_daily9'), ('0 21 * * *', 'tg_s_daily21'), ('0 9 * * 1', 'tg_s_weekly'))
READ_ONLY_OPS = frozenset({'servers', 'list', 'owners', 'status', 'diagnostics', 'history', 'host-history', 'backup-list', 'backup-report',
                           'backup-policy', 'backup-encryption', 'backup-remote', 'telegram-status', 'audit-list',
                           'audit-search', 'logging-status', 'logs-read', 'sessions', 'db-status', 'metrics',
                           'geo-status', 'profile-undo-info', 'client-check', 'client-network-preview', 'port-status', 'analytics', 'access-live', 'insight', 'world',
                           'logs-view', 'logs-text', 'logs-storage', 'logs-forward-status', 'dns-status', 'groups', 'guard-status', 'nodes', 'node-access'})
_REQUEST_CACHE = contextvars.ContextVar('awg31_ctl_cache', default=None)


def ctl(command, data=None):
    cache = _REQUEST_CACHE.get()
    key = None
    if cache is not None:
        if command in READ_ONLY_OPS:
            key = (command, json.dumps(data, sort_keys=True))
            if key in cache:
                return copy.deepcopy(cache[key])
        else:
            cache.clear()
    result = _ctl_call(command, data)
    if key is not None:
        cache[key] = copy.deepcopy(result)
    return result


def _ctl_call(command, data=None):
    timeout = 200 if command in ('telegram-connect', 'backup-verify', 'backup-key-new', 'backup-key-use', 'client-routing', 'routes-refresh', 'geo-refresh') else 120 if command == 'db-vacuum' else \
        90 if command in ('server-create','backup-create','backup-export','backup-restore','backup-check','backup-import') else \
        72 if command == 'client-mtu' and (data or {}).get('path')=='observe' else 35
    who = ACTOR.get()
    if who and isinstance(data, dict) and command not in READ_ONLY_OPS:
        data = {**data, '_actor': who}                 # the audit log names the account
    try:
        code, stdout, stderr = awg31client.call(command, json.dumps(data) if data is not None else None, timeout)
    except subprocess.TimeoutExpired:
        # Not "Internal Server Error": the operation may still finish on the server (0.37.1).
        print(f'awg31mgr {command}: no answer within {timeout} s', file=sys.stderr, flush=True)
        raise RuntimeError(f'Сервер не ответил за {timeout} с. Операция может завершиться позже: обновите страницу через минуту.') from None
    except (OSError, ConnectionError) as exc:
        print(f'awg31mgr {command}: control helper failed: {exc}', file=sys.stderr, flush=True)
        raise RuntimeError('Ошибка контроллера: см. журнал службы') from None
    if code:
        try:
            msg = json.loads(stderr).get('error', 'Ошибка контроллера')
        except ValueError:
            msg = 'Ошибка контроллера: см. журнал службы'
            # The message points at the journal, so the reason has to be there.
            print(f'awg31mgr {command} failed ({code}): {stderr.strip()[-600:]}', file=sys.stderr, flush=True)
        raise RuntimeError(str(msg)[:300])
    return json.loads(stdout)


class ControllerCache:
    """ASGI middleware: one fresh cache of read-only controller answers per HTTP request."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        token = _REQUEST_CACHE.set({})
        try:
            await self.app(scope, receive, send)
        finally:
            _REQUEST_CACHE.reset(token)


app.add_middleware(ControllerCache)


SERVER_RE = re.compile(r'^awg(?:0|[1-9][0-9]?)$')
OBF_EDIT_FIELDS = ('Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4',
                   'HeaderProtectionKey','ContentPaddingAddition','RandomTrailers',
                   'DisableCookies','RekeyAfterTime','RekeyTimeout','RejectAfterTime',
                   'KeepaliveTimeout','MaxHandshakeAttempts')


def selected_server(request):
    # URL path takes priority over legacy cookie, preventing cross-tab confusion.
    explicit = request.path_params.get('interface')
    if explicit is not None:
        if not SERVER_RE.fullmatch(explicit): raise HTTPException(404)
        return explicit
    value = request.cookies.get('awg31_server','awg0')
    # awg0 can be deleted; a stale cookie must never hide remaining servers.
    available = [item['interface'] for item in server_list()
                 if SERVER_RE.fullmatch(item.get('interface',''))]
    return value if SERVER_RE.fullmatch(value) and value in available else (available[0] if available else 'awg0')


def scoped_prefix(request):
    interface = request.path_params.get('interface')
    if interface is not None:
        if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
        return f'/servers/{interface}'
    return ''


def scoped_client(request, name):
    prefix = scoped_prefix(request)
    return f'{prefix}/clients/{quote(name, safe="")}' if prefix else f'/client/{quote(name, safe="")}'


def scope_content(request, content):
    prefix = scoped_prefix(request)
    if not prefix: return content
    # Only rewrite URLs in HTML attributes, never textareas containing private
    # client configs, user-supplied comments or other literal configuration.
    def route_attr(match):
        attr, path = match.groups()
        if path.startswith('/client/'):
            path = prefix + '/clients/' + path[len('/client/'):]
        elif path == '/client':
            path = prefix + '/clients'
        elif path == '/settings':
            path = prefix + '/settings'
        elif path == '/#clients':
            path = prefix + '/clients'
        return attr + path + '"'
    return re.sub(r'((?:href|src|action)=")(/(?:client(?:/[^" ]*)?|settings|#clients))"', route_attr, content)


def control(request, command, data=None):
    payload = dict(data or {})
    payload['interface'] = selected_server(request)
    return ctl(command, payload)


def server_list():
    return ctl('servers',{}).get('servers', [])


def read_auth():
    return json.loads(AUTH_FILE.read_text())


# ---- 0.24: panel accounts and the list of signed-in sessions
ACCOUNT_RE = re.compile(r'^[a-z][a-z0-9_.-]{1,31}$')
SESSIONS_FILE = AUTH_FILE.with_name('sessions.json')
SESSION_KEEP = 43200           # nothing is remembered longer than this without a request; the setting is in access.py
SESSION_TOUCH = 300            # how often "last activity" is written down
MAX_SESSIONS = 100
PANEL_SESSIONS = {}            # sha256 of the cookie's session number -> entry; the number itself is only in the cookie
ACTOR = contextvars.ContextVar('awg31_actor', default='')


def primary_name(auth):
    name = str(auth.get('name') or 'admin')
    return name if ACCOUNT_RE.fullmatch(name) else 'admin'


def account_record(auth, name=''):
    """Credentials of one account: the main one is the top of auth.json, the others are under 'users'."""
    name = str(name or '')
    if not name or name == primary_name(auth): return auth
    users = auth.get('users') if isinstance(auth.get('users'), dict) else {}
    record = users.get(name)
    if not ACCOUNT_RE.fullmatch(name) or not isinstance(record, dict): raise ValueError('No such account')
    return record


def account_role(auth, name=''):
    record = account_record(auth, name)
    return 'admin' if record is auth else (record.get('role') if record.get('role') in ('admin', 'viewer') else 'viewer')


def name_required(auth):
    """The sign-in page asks for the account once there are several or the main one has its own name."""
    return primary_name(auth) != 'admin' or len(accounts_of(auth)) > 1


def accounts_of(auth):
    users = auth.get('users') if isinstance(auth.get('users'), dict) else {}
    return [primary_name(auth)] + sorted(n for n in users if ACCOUNT_RE.fullmatch(n) and isinstance(users[n], dict))


def sid_hash(sid):
    return hashlib.sha256(('awg31-panel-session:' + str(sid)).encode()).hexdigest()


def _load_sessions():
    try: items = json.loads(SESSIONS_FILE.read_text()).get('sessions', [])
    except (OSError, ValueError, AttributeError): return
    now = time.time()
    for item in items if isinstance(items, list) else []:
        try:
            entry = {'hash': str(item['hash']), 'account': str(item['account']), 'addr': str(item.get('addr', ''))[:64],
                     'agent': str(item.get('agent', ''))[:160], 'created': int(item.get('created', 0)), 'seen': int(item.get('seen', 0))}
        except (KeyError, TypeError, ValueError, AttributeError): continue
        if re.fullmatch(r'[0-9a-f]{64}', entry['hash']) and ACCOUNT_RE.fullmatch(entry['account']) and now - entry['seen'] < SESSION_KEEP:
            PANEL_SESSIONS[entry['hash']] = entry


_load_sessions()


def save_sessions(ended=''):
    """Hand the list to the root helper, so a panel restart signs nobody out. Best effort."""
    now = time.time()
    for key, entry in list(PANEL_SESSIONS.items()):
        if now - entry['seen'] >= SESSION_KEEP: PANEL_SESSIONS.pop(key, None)
    payload = {'sessions': sorted(PANEL_SESSIONS.values(), key=lambda e: -e['seen'])[:MAX_SESSIONS]}
    if ended: payload['ended'] = ended[:120]
    try: ctl('session-save', payload)
    except Exception as exc:                       # never fail a request because of this
        print(f'awg31 panel: cannot save the session list: {exc}', file=sys.stderr, flush=True)


def end_sessions(account=None, keep='', only=None, why=''):
    """End sessions: of one account, or the given hashes; `keep` is a hash left alone. Returns how many ended."""
    gone = [k for k, e in PANEL_SESSIONS.items() if k != keep and (only is None or k in only) and (account is None or e['account'] == account)]
    for key in gone: PANEL_SESSIONS.pop(key, None)
    if gone: save_sessions(why or f'{account or "all"}: {len(gone)}')
    return len(gone)


def current(request):
    """The signed-in account of this request ({'name','role','hash'}), or None."""
    state = getattr(request, 'state', None)
    cached = getattr(state, 'awg31_account', None) if state is not None else None
    if cached is not None: return cached or None
    result = {}
    try:
        auth = read_auth()
        session = request.session
        if session.get('authenticated') is True and session.get('auth_version', '') == auth.get('auth_version', ''):
            sid = str(session.get('sid', ''))
            key = sid_hash(sid) if sid else ''
            entry = PANEL_SESSIONS.get(key) if key else None
            record = account_record(auth, entry['account']) if entry else None
            if entry and session_use(request, entry, account_role(auth, entry['account']), key):
                result = {'name': entry['account'], 'role': account_role(auth, entry['account']), 'hash': key,
                          'primary': record is auth}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        result = {}
    if state is not None:
        try: state.awg31_account = result
        except AttributeError: pass
    if result: ACTOR.set(result['name'])
    return result or None


current_account = current        # for functions that have their own local `current`


def logged(request):
    return bool(current(request))


def is_admin(request):
    me = current(request)
    return bool(me) and me['role'] == 'admin'


def acct_payload(request):
    """Operations on one's own credentials name the account; the main one is the default."""
    me = current(request)
    return {} if not me or me.get('primary') else {'account': me['name']}


# A viewer sees the panel but changes nothing and gets no keys.
VIEWER_GET_DENY = re.compile(r'(?:^/client/[^/]+|^/servers/[^/]+/clients/[^/]+)/(?:download|qr|vpn-link)$|^/maintenance/backup/|'
                             r'^/maintenance/logs/download$|/(?:subscription|once)/show$|/settings/profile$|^/maintenance/profile$|/profile/import$|/export/clients\.csv$')
VIEWER_POST_OK = re.compile(r'^/maintenance/(?:password|totp/(?:enable|disable|regenerate)|totp-recovery|sessions/(?:end|others)|passkeys(?:/options|/delete)?)$')
VIEWER_TABS = ('diagnostics', 'security', 'sessions', 'audit')


def audit_event(event,target=''):
    # Audit errors must not undo an already-applied VPN operation.
    try: ctl('audit',{'event':event,'target':target})
    except (RuntimeError,ValueError): pass


def require_auth(request):
    if not logged(request):
        raise HTTPException(status_code=401, detail=tr(lang_of(request), 'auth_required'))
    if request.method in ('GET', 'HEAD') and not is_admin(request) and VIEWER_GET_DENY.search(request.url.path):
        raise HTTPException(status_code=403, detail=tr(lang_of(request), 'viewer_denied'))


def require_admin(request):
    require_auth(request)
    if not is_admin(request):
        raise HTTPException(status_code=403, detail=tr(lang_of(request), 'viewer_denied'))


def safe_next(value, fallback='/'):
    value = str(value or '')
    parsed = urlsplit(value)
    if (parsed.scheme or parsed.netloc or not parsed.path.startswith('/') or
            parsed.path.startswith('//') or '\\' in value or any(ord(char) < 32 for char in value)):     # a browser reads /\\ as //
        return fallback
    return parsed.path + (f'?{parsed.query}' if parsed.query else '')


def login_redirect(request, next_path=''):
    if not next_path and request.method in ('GET', 'HEAD'):
        next_path = request.url.path + (f'?{request.url.query}' if request.url.query else '')
    return '/login?next=' + quote(safe_next(next_path), safe='')


@app.exception_handler(HTTPException)
async def panel_http_exception(request: Request, exc: HTTPException):
    path = request.url.path
    is_api = path.startswith('/api/') or '/api/' in path
    if exc.status_code == 401 and not is_api:
        next_path = ''
        if request.method not in ('GET', 'HEAD'):
            try:
                next_path = (await request.form()).get('next', '')
            except (RuntimeError, ValueError):
                pass
        return RedirectResponse(login_redirect(request, next_path), status_code=303)
    return await http_exception_handler(request, exc)


def require_csrf(request, token):
    require_auth(request)
    if not hmac.compare_digest(str(token), str(request.session.get('csrf', ''))):
        raise HTTPException(status_code=403, detail=tr(lang_of(request), 'csrf_error'))
    if not is_admin(request) and not VIEWER_POST_OK.fullmatch(request.url.path):
        raise HTTPException(status_code=403, detail=tr(lang_of(request), 'viewer_denied'))


def csrf(request):
    next_path = request.url.path + (f'?{request.url.query}' if request.url.query else '')
    return (f'<input type="hidden" name="csrf" value="{h(request.session.get("csrf", ""))}">'
            f'<input type="hidden" name="next" value="{h(next_path)}">')


def language_picker(request):
    selected = lang_of(request)
    current = request.url.path
    if not current.startswith('/') or current.startswith('//'):
        current = '/'
    return (f'<nav class="language-picker" aria-label="{h(tr(selected,"language"))}">'
            + ''.join(f'<a class="{"selected" if selected == lang else ""}" '
                      f'href="/lang/{lang}?next={quote(current, safe="")}" '
                      f'aria-current="{"true" if selected == lang else "false"}">{lang.upper()}</a>'
                      for lang in ('ru', 'en')) + '</nav>')


def page(title, content, request, *, heading_action=''):
    lang = lang_of(request)
    authenticated = logged(request)
    path = request.url.path
    is_maintenance = path.startswith('/maintenance')

    scoped = scoped_prefix(request) if authenticated else ''
    context = selected_server(request) if authenticated else 'awg0'
    section = request.path_params.get('section', 'overview')
    if '/clients/' in path: section = 'clients'
    if '/ports/' in path: section = 'ports'
    if '/dns/' in path: section = 'dns'
    if '/settings/' in path or '/routing-templates/' in path or '/routing-services/' in path: section = 'settings'
    if '/profile/' in path: section = 'maintenance'
    if path.startswith('/maintenance'): section = 'maintenance'
    if path == '/servers': section = 'servers'
    if path == '/': section = 'overview'

    def version_block():
        # Shown to signed-in administrators only, at the foot of the sidebar (as in 3x-ui).
        version = panel_version()
        if not version:
            return ''
        newer = newer_release()
        update = release_hint(request)
        # 1.21.1: the page asks for the answer of the check that its own opening has started (panel.js).
        watch = ' data-release-watch' if not newer and is_admin(request) and release_allowed() else ''
        return (f'<div class="sidebar-version{" has-update" if newer else ""}"{watch}>{update}'
                f'<a class="sidebar-version-link" href="{release_page(version)}" target="_blank" '
                f'rel="noopener noreferrer" title="{h(t("version_notes"))}">{icon("tag",15)}<span>{h(version_label(version))}</span></a></div>')
    def nav_link(label, href, icon_name, nav_key):
        active = ((href == '/' and path == '/') or (href == '/servers' and path == '/servers')
                  or (nav_key == 'maintenance' and path.startswith('/maintenance'))
                  or (nav_key == 'monitor' and path == '/monitor') or
                  (nav_key == 'owners' and path.startswith('/owners')) or (nav_key == 'nodes' and path in ('/nodes', '/nodes/add', '/nodes/check')) or (nav_key in ('node-clients', 'node-events') and path == '/' + nav_key))
        return (f'<a class="side-link{" side-active" if active else ""}" href="{h(href)}" '
                f'data-nav-key="{h(nav_key)}" title="{h(label)}"'
                f'{" aria-current=page" if active else ""}>'
                f'{icon(icon_name,19)}<span class="side-link-label">{h(label)}</span></a>')

    sidebar = ''
    nav_overlay = ''
    nav_toggle = ''
    server_tabs = ''
    active_metadata = None
    if authenticated:
        t = lambda key: tr(lang,key)
        news = bool(newer_release())                                  # 1.24: a dot, as the sidebar is folded away on a phone
        nav_toggle = (f'<button type="button" id="mobile-nav-toggle" class="icon-btn mobile-menu-toggle{" has-news" if news else ""}" '
                      f'aria-label="{h(t("nav_toggle_news" if news else "nav_toggle"))}" data-news="{h(t("nav_toggle_news"))}" aria-expanded="false" '
                      f'aria-controls="app-sidebar">{icon("menu",22)}</button>')
        available = server_list()
        for server in available:
            if server.get('interface') == context:
                active_metadata = server
                break
        top_links=(nav_link(t('nav_overview'), '/', 'home','overview')+
                   nav_link(t('all_servers'), '/servers', 'server', 'servers')+
                   nav_link(t('owners'), '/owners', 'users', 'owners')+
                   nav_link(t('groups'), '/groups', 'tag', 'groups'))
        if is_admin(request):
            top_links += nav_link(t('mb_board'), '/monitor', 'activity', 'monitor')
        server_links=''.join(
            f'<a class="instance-nav-link{" instance-current" if scoped.startswith("/servers/"+item["interface"]) else ""}" '
            f'href="/servers/{h(item["interface"])}/overview" '
            f'aria-label="{h(item["interface"])} — {h(item.get("subnet",""))}" '
            f'{"aria-current=location" if scoped.startswith("/servers/"+item["interface"]) else ""}>'
            f'<span class="instance-nav-status {"is-up" if item.get("running") else "is-down"}"></span>'
            f'<span class="instance-nav-text"><strong>{h(item["interface"])}</strong>'
            f'<small>{h(item.get("subnet",""))}</small></span>'
            f'<span class="instance-nav-chevron">{icon("chevron-right",16)}</span></a>'
            for item in available if SERVER_RE.fullmatch(item.get('interface','')))
        menu = manager_sidebar(request, t, nav_link) if is_manager() else f'''<div class="nav-group"><div class="nav-group-label">{h(t('nav_scope_global'))}</div>{top_links}</div>
            <div class="nav-group nav-server-group"><div class="nav-group-label">{h('ЭКЗЕМПЛЯРЫ' if lang=='ru' else 'INSTANCES')}
              <span class="instance-count">{len(available)}</span></div>
              <div class="instance-nav-list">{server_links}</div></div>'''
        sidebar = f'''<aside class="sidebar" id="app-sidebar" aria-label="{h(t('dashboard'))}">
          <div class="sidebar-header"><span class="sidebar-nav-caption">AWG CONSOLE</span>
          <button type="button" id="sidebar-collapse" class="sidebar-collapse" aria-expanded="true"
            aria-label="{h(t('nav_collapse'))}" title="{h(t('nav_collapse'))}">{icon('chevron-left',18)}</button>
          <button type="button" class="sidebar-mobile-close" id="sidebar-mobile-close"
            aria-label="{h(t('nav_close'))}">{icon('chevron-left',18)}</button></div>
          <nav class="sidebar-navigation" aria-label="{h(t('dashboard'))}">
            {menu}
            <div class="nav-group"><div class="nav-group-label">{h(t('nav_group_system'))}</div>
              {nav_link(t('nav_maintenance_short'),'/maintenance?tab=diagnostics','settings','maintenance')}</div>
          </nav>{version_block()}</aside>'''
        nav_overlay = '<button type="button" class="nav-scrim" id="nav-scrim" aria-label="'+h(t('nav_close'))+'" tabindex="-1"></button>'
        if scoped and active_metadata:
            section_labels = {'overview':t('nav_overview'), 'clients':t('clients'),
                              'addresses':t('map_addresses'), 'network':t('map_network'),
                              'monitoring':t('traffic'), 'settings':'Настройки' if lang == 'ru' else 'Settings'}
            if is_admin(request):
                section_labels.update(ports=t('ports_tab'), dns='DNS')
            active_section = section if section in section_labels else 'clients'
            server_tabs = '<nav class="server-tabs" aria-label="'+h(t('nav_scope_server'))+'">'+''.join(
                f'<a class="server-tab{" active" if key==active_section else ""}" '
                f'href="/servers/{h(context)}/{key}" '
                f'{"aria-current=page" if key==active_section else ""}>'
                f'{h(label)}</a>' for key,label in section_labels.items())+'</nav>'
    subtitle = (f'{active_metadata.get("subnet","")}  ·  UDP {active_metadata.get("port","")}'
                if scoped and active_metadata else
                '')
    status_link = (f'<a class="top-link" href="/logout" title="{h(tr(lang,"logout"))}">{icon("logout",18)}<span>{h(tr(lang,"logout"))}</span></a>'
                   if authenticated else '')
    me = current(request) if authenticated else None
    if me:
        # 0.47: the role as an icon (shield: administrator, eye: viewer) and in words under the name.
        role = tr(lang, 'role_' + me['role'])
        status_link = (f'<a class="account-chip role-{"admin" if me["role"] == "admin" else "viewer"}" href="/maintenance?tab=security" '
                       f'title="{h(tr(lang,"account_mine"))} · {h(role)}">'
                       f'<span class="role-ic">{icon("shield" if me["role"] == "admin" else "eye", 18)}</span>'
                       f'<span class="chip-text"><span>{h(me["name"])}</span><small>{h(role)}</small></span></a>') + status_link
    viewer = bool(me) and me['role'] != 'admin'
    viewer_note = (f'<p class="viewer-banner" role="status">{icon("info",16)}<span>{h(tr(lang,"viewer_banner"))}</span></p>' if viewer else '')
    refresh_button = (f'<button class="icon-btn" id="refresh-page" type="button" aria-label="{h(tr(lang,"refresh"))}" title="{h(tr(lang,"refresh"))}">{icon("restart",18)}</button>'
                      if authenticated else '')
    login_intro = '' if authenticated else f'''<div class="login-overview">
      <p class="login-lede">{h(tr(lang,'login_intro'))}</p>
      <div class="login-features">
        <div>{icon('server',18)}<span>{h(tr(lang,'login_feature_servers'))}</span></div>
        <div>{icon('activity',18)}<span>{h(tr(lang,'login_feature_monitor'))}</span></div>
        <div>{icon('shield',18)}<span>{h(tr(lang,'login_feature_backup'))}</span></div>
      </div></div>'''
    theme = theme_of(request)
    body = f'''<!doctype html><html lang="{lang}" data-theme="{theme}"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="{ {'system': 'light dark', 'light': 'light', 'dark': 'dark'}[theme] }">
    <link rel="icon" href="data:,">
    <title>{h(title)} — AmneziaWG 3.1</title>
    <link rel="stylesheet" href="/assets/panel.css?v={asset_version('panel.css')}">
    <link rel="stylesheet" href="/assets/md3.css?v={asset_version('md3.css')}">{light_link(theme)}
    <script defer src="/assets/panel.js?v={asset_version('panel.js')}"></script>
    </head><body data-server-scope="{h(scoped)}"{' class="role-viewer"' if viewer else ''}{access_attributes(request) if authenticated else ''}>
    <header class="topbar"><div class="topbar-left">{nav_toggle}<a href="/" class="brand"><span class="brand-emblem">{icon('shield',18)}</span><span>AmneziaWG <b>3.1</b></span></a></div>
    <div class="topbar-right">{finder_box(request, lang) if authenticated else ""}{language_picker(request)}{theme_button(request)}{refresh_button}{status_link}</div></header>
    {nav_overlay}<div class="shell {'shell-auth' if not authenticated else ''}">{sidebar}<main class="main {'main-login' if not authenticated else ''}">
    <div class="page-heading"><div><div class="eyebrow">{h((('СЕРВЕРЫ / ' if lang=='ru' else 'SERVERS / ')+context.upper()) if scoped else ('AWG CONSOLE / '+tr(lang,'nav_maintenance_short').upper() if is_maintenance else 'AWG CONSOLE'+(' / '+tr(lang,'mb_board').upper() if path=='/monitor' else '')))}</div>
    <h1>{h(title)}</h1>{f'<p class="heading-subtitle">{h(subtitle)}</p>' if subtitle else ''}{login_intro}</div>{heading_action}</div>
    {viewer_note}{conf_trial_note(request) if authenticated else ''}{server_tabs}{scope_content(request, content)}</main></div></body></html>'''
    return HTMLResponse(body, headers={
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
    })


@app.get('/assets/panel.css')
def stylesheet():
    return Response(STYLESHEET.read_text(encoding='utf-8'), media_type='text/css',
                    headers={'Cache-Control': 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff'})


LIGHT_MARK = '/* ==== light theme: generated by scripts/light-theme.py'


def md3_parts():
    """md3.css holds the dark theme and, after a marker, the light theme generated from it (0.32)."""
    text = Path(__file__).with_name('md3.css').read_text(encoding='utf-8')
    at = text.find(LIGHT_MARK)
    return (text, '') if at < 0 else (text[:at], text[at:])


@app.get('/assets/md3.css')
def material_theme():
    return Response(md3_parts()[0],
                    media_type='text/css', headers={'Cache-Control':'public, max-age=3600',
                                                     'X-Content-Type-Options':'nosniff'})


@app.get('/assets/theme-light.css')
def light_theme():
    return Response(md3_parts()[1],
                    media_type='text/css', headers={'Cache-Control':'public, max-age=3600',
                                                     'X-Content-Type-Options':'nosniff'})


@app.get('/assets/fonts/{name}')
def font_file(name: str):
    # Self-hosted OFL fonts only; the name is matched against real files, never joined blindly.
    if not re.fullmatch(r'[a-z0-9-]{1,64}\.woff2', name):
        raise HTTPException(404)
    path = FONT_DIR / name
    if path.is_symlink() or not path.is_file():
        raise HTTPException(404)
    return Response(path.read_bytes(), media_type='font/woff2',
                    headers={'Cache-Control': 'public, max-age=2592000', 'X-Content-Type-Options': 'nosniff'})


@app.get('/assets/panel.js')
def javascript():
    return Response(SCRIPT.read_text(encoding='utf-8'), media_type='text/javascript',
                    headers={'Cache-Control': 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff'})


# 1.0.3: the pages and routes live in webparts/*.py. They run here, in this module's namespace and in
# this order (routes are matched in the order they are added), exactly as if they were written below.
PARTS = ('zone', 'telemetry', 'signin', 'access', 'servers', 'home', 'clients', 'network', 'diagnostics', 'monitor', 'monitor_board', 'monitor_reports', 'network_tools', 'ports', 'delivery', 'maintenance', 'release', 'logs_update', 'owners_import', 'once', 'panel_allow', 'accounts', 'metrics_telegram', 'routing', 'profiles', 'settings', 'topology', 'world', 'analytics', 'insight', 'logs', 'finder', 'groups', 'pings', 'dns', 'nodes')
for _part in PARTS:
    _path = Path(__file__).resolve().with_name('webparts') / f'{_part}.py'
    exec(compile(_path.read_text(encoding='utf-8'), str(_path), 'exec'), globals())
del _part, _path
