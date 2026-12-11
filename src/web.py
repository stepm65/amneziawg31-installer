"""Bilingual charcoal/amber AWG 3.1 console. Unprivileged; localhost only."""
import contextvars
import copy
import csv
import hashlib
import hmac
import html
import io
import base64
import json
import math
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time
from urllib.parse import quote, urlsplit

import awg31client
import re
from datetime import datetime, timezone

import qrcode
from amnezialink import build_vpn_uri
import quicinitial
import awg31import
import awg31webauthn as webauthn
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.exception_handlers import http_exception_handler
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
_latest = {'checked': 0.0, 'tag': '', 'busy': False, 'body': '', 'url': ''}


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


def _version_tuple(text):
    match = re.fullmatch(r'v?([0-9]+)\.([0-9]+)\.([0-9]+)', str(text or ''))
    return tuple(int(x) for x in match.groups()) if match else None


def _fetch_latest_release(force=False):
    import urllib.request
    try:
        # The highest version among the releases, not GitHub's "Latest" mark: an older version
        # published later takes that mark (0.32.1).
        request = urllib.request.Request(f'https://api.github.com/repos/{REPOSITORY}/releases?per_page=30',
                                         headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'awg31-console'})
        with urllib.request.urlopen(request, timeout=8) as reply:
            releases = json.loads(reply.read(4 << 20))
        releases = [r for r in releases if isinstance(r, dict) and not r.get('draft') and not r.get('prerelease')
                    and _version_tuple(r.get('tag_name'))] if isinstance(releases, list) else []
        data = max(releases, key=lambda r: _version_tuple(r['tag_name']), default={})
        tag = str(data.get('tag_name', ''))
        if _version_tuple(tag):
            url = str(data.get('html_url', ''))
            _latest.update(tag=tag, body=str(data.get('body') or '')[:20000],
                           url=url if url.startswith(f'https://github.com/{REPOSITORY}/') else '')
            return True
        return False
    except Exception:
        return False                           # offline, rate-limited or blocked: simply no hint
    finally:
        _latest['busy'] = False


def newer_release():
    """A newer published release, if one is known. GitHub is asked in the background at most twice a day;
    AWG31_UPDATE_CHECK=0 in the panel's unit switches the check off."""
    if os.environ.get('AWG31_UPDATE_CHECK', '1') == '0':
        return ''
    now = time.time()
    if now - _latest['checked'] > 12 * 3600 and not _latest['busy']:
        import threading
        _latest.update(checked=now, busy=True)
        threading.Thread(target=_fetch_latest_release, name='release-check', daemon=True).start()
    installed, latest = _version_tuple(panel_version()), _version_tuple(_latest['tag'])
    return _latest['tag'] if installed and latest and latest > installed else ''
app = FastAPI(title='AWG 3.1 Panel', docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=AUTH['session_key'],
                   session_cookie='awg31_session', max_age=3600,
                   same_site='strict', https_only=COOKIE_SECURE)
login_attempts = {}

# 0.48: the texts of the panel live in locales/ru.json and locales/en.json (one key, both languages).
LOCALES = Path(__file__).resolve().with_name('locales')
TEXT = {lang: json.loads((LOCALES / f'{lang}.json').read_text(encoding='utf-8')) for lang in ('ru', 'en')}


# Dedicated server-aware navigation and backup administration.

# Operations/maintenance translations; all UI strings remain self-hosted.

# New peer routing / CPS labels. Kept in both locales and without CDN resources.



# Layout and maintenance navigation labels.

# Translate expected validation errors from the privileged controller; unfamiliar errors
# remain escaped and visible for debugging (no controller functionality is changed).
KNOWN_ERRORS = {
    'en': {
        'Поддерживаются IPv4-сети с маской /24…/29': 'Only IPv4 subnets /24 through /29 are supported',
        'Недопустимая VPN-сеть': 'Invalid VPN subnet',
        'IPv6 endpoint не поддерживается': 'IPv6 endpoints are not supported',
        'Нужен IPv4 или DNS-имя (без порта)': 'Enter an IPv4 address or a DNS name (without port)',
        'DNS должен быть IPv4': 'DNS must be an IPv4 address',
        'Порт 1…65535': 'Port must be 1–65535',
        'MTU должен быть 576…1420': 'MTU must be 576–1420',
        'Пустой JSON запрос': 'Empty JSON request',
        'Нужен JSON объект': 'A JSON object is required',
        'Имя: латиница, цифры, -, _; до 32 символов': 'Name: Latin letters, numbers, - and _, up to 32 characters',
        'Свободных адресов нет': 'No available IP addresses',
        'Неверное имя клиента': 'Invalid client name',
        'Адрес клиента должен быть IPv4': 'Client address must be IPv4',
        'Адрес должен быть свободным хостом в VPN-подсети': 'Address must be an unused host inside the VPN subnet',
        'Адрес зарезервирован сервером': 'Address is reserved for the server',
        'Адрес уже назначен другому клиенту': 'Address is already assigned to another client',
        'Клиент не найден': 'Client not found',
        'Клиент отключён': 'Client is disabled',
        'Сервер не инициализирован': 'Server is not initialized',
        'Неподдерживаемая команда': 'Unsupported command',
    },
    # 0.47: an uploaded backup file (the controller answers in English).
    'ru': {
        'Invalid backup file': 'Файл копии повреждён',
        'The file is empty or larger than 20 MiB': 'Файл пустой или больше 20 МиБ',
        'Not a backup archive (.tar.gz or .tar.gz.gpg)': 'Это не архив резервной копии (.tar.gz или .tar.gz.gpg)',
        'A different backup with this name is already on the server': 'На сервере уже есть другая копия с таким именем',
        'Cannot decrypt the backup: wrong passphrase or damaged file':
            'Копию не удалось расшифровать: она зашифрована другой парольной фразой или повреждена. Задайте ту же фразу в «Шифрование и вынос» и загрузите снова.',
        'This backup is encrypted. Enter its passphrase first: sudo awg31 backup-encryption on':
            'Копия зашифрована. Сначала задайте её парольную фразу в «Шифрование и вынос» (или sudo awg31 backup-encryption on).',
        'Unsupported backup format': 'Неизвестный формат копии',
        'Invalid backup archive': 'Архив копии повреждён',
        'Backup manifest does not match files': 'Состав копии не совпадает с её описанием',
        'Backup checksum mismatch': 'Контрольные суммы копии не совпадают: файл повреждён',
    },
}

ICONS = {
    'sun': '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
    'moon': '<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>',
    'contrast': '<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor" stroke="none"/>',
    'home': '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z"/>',
    'users': '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
    'settings': '<path d="M4 7h9m4 0h3M4 17h3m4 0h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    'server': '<rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
    'network': '<rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v6M5 17v-4h14v4"/>',
    'radio': '<circle cx="12" cy="12" r="2"/><path d="M16.2 7.8a6 6 0 0 1 0 8.4m-8.4 0a6 6 0 0 1 0-8.4m11.2-2.8a10 10 0 0 1 0 14M5 19a10 10 0 0 1 0-14"/>',
    'layers': '<path d="m12 2 9 5-9 5-9-5 9-5Zm-9 10 9 5 9-5M3 17l9 5 9-5"/>',
    'shield': '<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"/><path d="m9 12 2 2 4-4"/>',
    'globe': '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/>',
    'plus': '<path d="M12 5v14M5 12h14"/>',
    'file': '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>',
    'pause': '<path d="M9 5v14M15 5v14"/>',
    'play': '<path d="m8 5 11 7-11 7z"/>',
    'trash': '<path d="M3 6h18m-2 0-1 14H6L5 6m4 0V4h6v2M10 10v6M14 10v6"/>',
    'restart': '<path d="M20 7v5h-5"/><path d="M20 12a8 8 0 1 0-2.3 5.7"/>',
    'logout': '<path d="M10 17l5-5-5-5M15 12H3"/><path d="M12 3h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7"/>',
    'lock': '<rect x="4" y="10" width="16" height="12" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    'activity': '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
    'link': '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
    'search': '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    'clock': '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    'calendar': '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 11h18"/>',
    'info': '<circle cx="12" cy="12" r="10"/><path d="M12 11v6M12 7h.01"/>',
    'check': '<path d="m5 12 4 4L19 6"/>',
    'arrow': '<path d="M5 12h14m-6-6 6 6-6 6"/>',
    'menu': '<path d="M4 7h16M4 12h16M4 17h16"/>',
    'chevron-left': '<path d="m15 18-6-6 6-6"/>',
    'chevron-right': '<path d="m9 18 6-6-6-6"/>',
    'download': '<path d="M12 3v12m-4-4 4 4 4-4M4 17v4h16v-4"/>',
    'logs': '<rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/>',
    'tag': '<path d="M3 12V4a1 1 0 0 1 1-1h8l9 9-9 9z"/><circle cx="7.5" cy="7.5" r="1.5"/>',
    'arrow-up': '<path d="M12 19V5M5 12l7-7 7 7"/>',
    'archive': '<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v12h14V9M10 14h4"/>',
    'alert': '<path d="M12 3 2 21h20L12 3zM12 9v5M12 18h.01"/>',
    'more': '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
    'terminal': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 4 3-4 3m6 0h4"/>',
    'key': '<circle cx="8" cy="15" r="4"/><path d="m11 12 10-10m-5 5 3 3"/>',
    'list': '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    'bell': '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
    'send': '<path d="M22 2 11 13M22 2l-7 20-4-9-9-4z"/>',
    'eye': '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    'cpu': '<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 1v4M15 1v4M9 19v4M15 19v4M1 9h4M1 15h4M19 9h4M19 15h4"/>',
    'hard-drive': '<rect x="2" y="7" width="20" height="11" rx="2"/><path d="M6 14h.01M10 14h.01"/>',
    'route': '<circle cx="5" cy="6" r="2"/><circle cx="19" cy="18" r="2"/><path d="M5 8v7a3 3 0 0 0 3 3h9M19 16V9a3 3 0 0 0-3-3H9"/>',
    'x': '<path d="M18 6L6 18M6 6l12 12"/>',
    'upload': '<path d="M12 15V3m-4 4 4-4 4 4M4 17v4h16v-4"/>',

}


def icon(name, size=20):
    path = ICONS.get(name, ICONS['info'])
    return (f'<svg class="icon" width="{size}" height="{size}" viewBox="0 0 24 24" '
            'fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
            f'{path}</svg>')


def h(value):
    return html.escape(str(value), quote=True)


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
    return KNOWN_ERRORS.get(lang, {}).get(str(message), str(message))


# Operations that only read. Within one request their answers are reused: a page
# that needs the server list three times asks the controller once. A change made
# in the same request forgets everything read so far.
NOTIFY_GROUPS = ('server', 'clients', 'security', 'backups')
# The Telegram notification cards: (group, icon, events). Same keys as awg31bot.EVENTS.
TG_EVENT_GROUPS = (
    ('server', 'server', ('server_state', 'module', 'kernel', 'panel', 'update', 'rotation', 'blocking')),
    ('clients', 'users', ('client_auto', 'client_expiring', 'client_quota', 'invite', 'owner_limit', 'shared')),
    ('security', 'shield', ('login', 'login_failed', 'password', 'owner_export', 'totp_recovery')),
    ('backups', 'archive', ('backup_created', 'backup_failed', 'upload_failed', 'verify_failed')),
    ('system', 'cpu', ('cpu', 'memory', 'disk')),
)
TG_THRESHOLD_EVENTS = ('cpu', 'memory', 'disk')
TG_SCHEDULES = (('0 * * * *', 'tg_s_hourly'), ('0 */6 * * *', 'tg_s_6h'), ('0 */12 * * *', 'tg_s_12h'),
                ('0 9 * * *', 'tg_s_daily9'), ('0 21 * * *', 'tg_s_daily21'), ('0 9 * * 1', 'tg_s_weekly'))
READ_ONLY_OPS = frozenset({'servers', 'list', 'owners', 'status', 'diagnostics', 'history', 'host-history', 'backup-list',
                           'backup-policy', 'backup-encryption', 'backup-remote', 'telegram-status', 'audit-list',
                           'audit-search', 'logging-status', 'logs-read', 'sessions', 'db-status', 'metrics',
                           'geo-status', 'profile-undo-info'})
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
    timeout = 200 if command in ('telegram-connect', 'backup-verify', 'client-routing', 'routes-refresh', 'geo-refresh') else 120 if command == 'db-vacuum' else \
        90 if command in ('server-create','backup-create','backup-export','backup-restore','backup-check','backup-import') else 35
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
SESSION_IDLE = 3600            # the cookie lives an hour after the last request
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
        if re.fullmatch(r'[0-9a-f]{64}', entry['hash']) and ACCOUNT_RE.fullmatch(entry['account']) and now - entry['seen'] < SESSION_IDLE:
            PANEL_SESSIONS[entry['hash']] = entry


_load_sessions()


def save_sessions(ended=''):
    """Hand the list to the root helper, so a panel restart signs nobody out. Best effort."""
    now = time.time()
    for key, entry in list(PANEL_SESSIONS.items()):
        if now - entry['seen'] >= SESSION_IDLE: PANEL_SESSIONS.pop(key, None)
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
            now = time.time()
            if entry and now - entry['seen'] < SESSION_IDLE:
                record = account_record(auth, entry['account'])
                result = {'name': entry['account'], 'role': account_role(auth, entry['account']), 'hash': key,
                          'primary': record is auth}
                if now - entry['seen'] > SESSION_TOUCH:
                    entry['seen'] = int(now)
                    entry['addr'] = client_address(request)[:64]
                    save_sessions()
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
                             r'^/maintenance/logs/download$|/settings/profile$|^/maintenance/profile$|/profile/import$|/export/clients\.csv$')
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
            parsed.path.startswith('//') or any(ord(char) < 32 for char in value)):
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


def page(title, content, request):
    lang = lang_of(request)
    authenticated = logged(request)
    path = request.url.path
    is_maintenance = path.startswith('/maintenance')

    scoped = scoped_prefix(request) if authenticated else ''
    context = selected_server(request) if authenticated else 'awg0'
    section = request.path_params.get('section', 'overview')
    if '/clients/' in path: section = 'clients'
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
        update = (f'<a class="sidebar-update" href="/maintenance?tab=update" '
                  f'title="{h(t("version_update_hint"))}">{icon("arrow-up",14)}'
                  f'<span>{h(t("version_available").format(version=newer))}</span></a>') if newer else ''
        return (f'<div class="sidebar-version{" has-update" if newer else ""}">{update}'
                f'<a class="sidebar-version-link" href="https://github.com/{REPOSITORY}/releases/tag/v{h(version)}" target="_blank" '
                f'rel="noopener noreferrer" title="{h(t("version_notes"))}">{icon("tag",15)}<span>v{h(version)}</span></a></div>')
    def nav_link(label, href, icon_name, nav_key):
        active = ((href == '/' and path == '/') or (href == '/servers' and path == '/servers')
                  or (nav_key == 'maintenance' and path.startswith('/maintenance'))
                  or (nav_key == 'owners' and path.startswith('/owners')))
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
        nav_toggle = (f'<button type="button" id="mobile-nav-toggle" class="icon-btn mobile-menu-toggle" '
                      f'aria-label="{h(t("nav_toggle"))}" aria-expanded="false" '
                      f'aria-controls="app-sidebar">{icon("menu",22)}</button>')
        available = server_list()
        for server in available:
            if server.get('interface') == context:
                active_metadata = server
                break
        top_links=(nav_link(t('nav_overview'), '/', 'home','overview')+
                   nav_link(t('all_servers'), '/servers', 'server', 'servers')+
                   nav_link(t('owners'), '/owners', 'users', 'owners'))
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
        sidebar = f'''<aside class="sidebar" id="app-sidebar" aria-label="{h(t('dashboard'))}">
          <div class="sidebar-header"><span class="sidebar-nav-caption">AWG CONSOLE</span>
          <button type="button" id="sidebar-collapse" class="sidebar-collapse" aria-expanded="true"
            aria-label="{h(t('nav_collapse'))}" title="{h(t('nav_collapse'))}">{icon('chevron-left',18)}</button>
          <button type="button" class="sidebar-mobile-close" id="sidebar-mobile-close"
            aria-label="{h(t('nav_close'))}">{icon('chevron-left',18)}</button></div>
          <nav class="sidebar-navigation" aria-label="{h(t('dashboard'))}">
            <div class="nav-group"><div class="nav-group-label">{h(t('nav_scope_global'))}</div>{top_links}</div>
            <div class="nav-group nav-server-group"><div class="nav-group-label">{h('ЭКЗЕМПЛЯРЫ' if lang=='ru' else 'INSTANCES')}
              <span class="instance-count">{len(available)}</span></div>
              <div class="instance-nav-list">{server_links}</div></div>
            <div class="nav-group"><div class="nav-group-label">{h(t('nav_group_system'))}</div>
              {nav_link(t('nav_maintenance_short'),'/maintenance?tab=diagnostics','settings','maintenance')}</div>
          </nav>{version_block()}</aside>'''
        nav_overlay = '<button type="button" class="nav-scrim" id="nav-scrim" aria-label="'+h(t('nav_close'))+'" tabindex="-1"></button>'
        if scoped and active_metadata:
            active_section = section if section in ('overview','clients','monitoring','settings') else 'clients'
            section_labels = [('overview','Обзор','Overview'),('clients','Клиенты','Clients'),
                              ('monitoring','Трафик','Traffic'),('settings','Настройки','Settings')]
            server_tabs = '<nav class="server-tabs" aria-label="'+h(t('nav_scope_server'))+'">'+''.join(
                f'<a class="server-tab{" active" if key==active_section else ""}" '
                f'href="/servers/{h(context)}/{key}" '
                f'{"aria-current=page" if key==active_section else ""}>'
                f'{h(ru if lang=="ru" else en)}</a>' for key,ru,en in section_labels)+'</nav>'
    subtitle = (f'{active_metadata.get("subnet","")}  ·  UDP {active_metadata.get("port","")}'
                if scoped and active_metadata else
                (tr(lang,'maint_page_subtitle') if is_maintenance else ''))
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
    </head><body data-server-scope="{h(scoped)}"{' class="role-viewer"' if viewer else ''}>
    <header class="topbar"><div class="topbar-left">{nav_toggle}<a href="/" class="brand"><span class="brand-emblem">{icon('shield',18)}</span><span>AmneziaWG <b>3.1</b></span></a></div>
    <div class="topbar-right">{language_picker(request)}{theme_button(request)}{refresh_button}{status_link}</div></header>
    {nav_overlay}<div class="shell {'shell-auth' if not authenticated else ''}">{sidebar}<main class="main {'main-login' if not authenticated else ''}">
    <div class="page-heading"><div><div class="eyebrow">{h((('СЕРВЕРЫ / ' if lang=='ru' else 'SERVERS / ')+context.upper()) if scoped else ('AWG CONSOLE / SYSTEM' if is_maintenance else 'AWG CONSOLE'))}</div>
    <h1>{h(title)}</h1>{f'<p class="heading-subtitle">{h(subtitle)}</p>' if subtitle else ''}{login_intro}</div></div>
    {viewer_note}{server_tabs}{scope_content(request, content)}</main></div></body></html>'''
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


@app.get('/api/traffic')
@app.get('/servers/{interface}/api/traffic')
def traffic(request: Request, interface: str = ''):
    require_auth(request)
    # Only aggregate counters and enabled/connected client counts. Never send
    # private keys, PSKs, configs or privileged controller metadata to JS.
    try:
        state = control(request,'list')
    except RuntimeError:
        raise HTTPException(status_code=503, detail=tr(lang_of(request), 'traffic_unavailable'))
    clients = state.get('clients', [])
    rx = sum(int(c.get('stats', {}).get('received', 0)) for c in clients)
    tx = sum(int(c.get('stats', {}).get('sent', 0)) for c in clients)
    recent = sum(1 for c in clients if c.get('enabled') and
                 int(c.get('stats', {}).get('handshake', 0)) > time.time() - 180)
    return Response(json.dumps({'rx': rx, 'tx': tx, 'connected': recent,
                                'clients': len(clients), 'running': bool(state.get('running'))}),
                    media_type='application/json', headers={'Cache-Control': 'no-store'})


def _linux_socket_counts():
    """Count active TCP connections and UDP sockets without using netstat/ss."""
    tcp = udp = 0
    for protocol in ('tcp', 'tcp6', 'udp', 'udp6'):
        try:
            lines = (Path('/proc/net') / protocol).read_text().splitlines()[1:]
        except OSError:
            continue  # IPv6 may be disabled in this kernel.
        for line in lines:
            fields = line.split()
            if len(fields) < 4: continue
            if protocol.startswith('tcp'):
                tcp += int(fields[3] == '01')  # ESTABLISHED, not LISTEN.
            else:
                udp += 1  # UDP is connectionless; report sockets, not connections.
    return {'tcp_established':tcp,'udp_sockets':udp}


def _default_uplink():
    """Select the lowest-metric IPv4 default route; never double-count awgN."""
    try:
        rows = Path('/proc/net/route').read_text().splitlines()[1:]
        candidates = []
        for row in rows:
            cols=row.split()
            if len(cols)<8: continue
            iface,dest,flags=cols[0],cols[1],int(cols[3],16)
            if dest=='00000000' and flags & 1 and not iface.startswith(('awg','tun','wg','lo')):
                candidates.append((int(cols[6]),iface))
        return min(candidates)[1] if candidates else None
    except (OSError,ValueError,IndexError):
        return None


def _proc_telemetry():
    """Host-only resource counters. Each unavailable metric remains null."""
    result = {'cpu_total':None,'cpu_idle':None,'cpu_count':os.cpu_count(),
              'mem_total':None,'mem_available':None,'swap_total':None,'swap_free':None,
              'disk_total':None,'disk_free':None,'uptime':None,'panel_rss':None,
              'uplink':None,'wan_rx':None,'wan_tx':None,'tcp_established':None,'udp_sockets':None}
    try:
        cpu = Path('/proc/stat').read_text().splitlines()[0].split()
        counters = [int(v) for v in cpu[1:]]
        result['cpu_total'] = sum(counters)
        result['cpu_idle'] = counters[3] + counters[4]
    except (OSError, ValueError, IndexError): pass
    try:
        memory = {}
        for line in Path('/proc/meminfo').read_text().splitlines():
            key, _, raw = line.partition(':')
            if key in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):
                memory[key] = int(raw.strip().split()[0])*1024
        for target,key in (('mem_total','MemTotal'),('mem_available','MemAvailable'),
                           ('swap_total','SwapTotal'),('swap_free','SwapFree')):
            result[target]=memory.get(key)
    except (OSError, ValueError, IndexError): pass
    try:
        fs=os.statvfs('/')
        result['disk_total']=fs.f_blocks*fs.f_frsize
        result['disk_free']=fs.f_bavail*fs.f_frsize
    except OSError: pass
    try: result['uptime'] = int(float(Path('/proc/uptime').read_text().split()[0]))
    except (OSError, ValueError, IndexError): pass
    try:
        for line in Path('/proc/self/status').read_text().splitlines():
            if line.startswith('VmRSS:'):
                result['panel_rss']=int(line.split()[1])*1024
                break
    except (OSError,ValueError,IndexError): pass
    result.update(_linux_socket_counts())
    uplink=_default_uplink()
    if uplink and re.fullmatch(r'[a-zA-Z0-9_.:-]{1,32}',uplink):
        stats=Path('/sys/class/net')/uplink/'statistics'
        try:
            result['wan_rx']=int((stats/'rx_bytes').read_text())
            result['wan_tx']=int((stats/'tx_bytes').read_text())
            result['uplink']=uplink
        except (OSError,ValueError): pass
    return result


def _interface_uptime(name):
    """Read systemd activation time; no extra privileges, do not guess."""
    if not SERVER_RE.fullmatch(name):return None
    try:
        proc=subprocess.run(['systemctl','show',f'awg-quick@{name}.service',
                             '--property=ActiveEnterTimestampMonotonic','--value'],
                             capture_output=True,text=True,timeout=2,check=False)
        microseconds=int(proc.stdout.strip()) if proc.returncode==0 else 0
        elapsed=time.monotonic()-microseconds/1_000_000
        return int(elapsed) if microseconds>0 and elapsed>=0 else None
    except (ValueError,OSError,subprocess.TimeoutExpired):return None


@app.get('/api/overview/telemetry')
def fleet_telemetry(request: Request):
    require_auth(request)
    instances=[]
    total_rx=total_tx=total_connected=0
    for server in server_list():
        name=server.get('interface','')
        if not SERVER_RE.fullmatch(name):continue
        stats={'interface':name,'running':bool(server.get('running')),
               'clients':int(server.get('clients',0)),'rx':None,'tx':None,
               'connected':None,'recorded_bytes':None,'uptime':None}
        try:
            detail=ctl('list',{'interface':name})
            clients=detail.get('clients',[])
            stats['rx']=sum(max(0,int((c.get('stats') or {}).get('received') or 0)) for c in clients)
            stats['tx']=sum(max(0,int((c.get('stats') or {}).get('sent') or 0)) for c in clients)
            stats['recorded_bytes']=sum(max(0,int(c.get('used_bytes') or 0)) for c in clients)
            stats['connected']=sum(int(bool(c.get('enabled') and
                int((c.get('stats') or {}).get('handshake') or 0)>time.time()-180)) for c in clients)
            stats['clients']=len(clients)
            total_rx+=stats['rx'];total_tx+=stats['tx'];total_connected+=stats['connected']
        except (RuntimeError,ValueError,TypeError,KeyError):
            # A stopped/unavailable peer must not blank all other servers.
            pass
        if stats['running']:stats['uptime']=_interface_uptime(name)
        instances.append(stats)
    return Response(json.dumps({'rx':total_rx,'tx':total_tx,'connected':total_connected,
                                'instances':instances,**_proc_telemetry()}),
                    media_type='application/json',headers={'Cache-Control':'no-store'})


@app.get('/api/overview/series')
def overview_series(request:Request,window:str='15m'):
    require_auth(request)
    if window not in ('5m','15m','1h'):raise HTTPException(422,'Invalid window')
    series=[]
    for server in server_list():
        name=server.get('interface','')
        if not SERVER_RE.fullmatch(name):continue
        try:
            history=ctl('history',{'interface':name,'window':window})
            points=[{'ts':int(p['ts']),'rx':max(0,int(p['rx'])),
                     'tx':max(0,int(p['tx']))} for p in history.get('points',[]) if isinstance(p,dict)]
            series.append({'interface':name,'points':points})
        except (ValueError,KeyError,TypeError,RuntimeError):
            series.append({'interface':name,'points':[]})
    try: host=ctl('host-history',{'window':window}).get('points',[])
    except (RuntimeError,KeyError,ValueError,TypeError):host=[]
    return Response(json.dumps({'window':window,'bucket_seconds':60,'series':series,'host':host}),
                    media_type='application/json',headers={'Cache-Control':'no-store'})


@app.get('/api/obfuscation/generate')
@app.get('/servers/{interface}/api/obfuscation/generate')
def obfuscation_generate(request: Request, interface: str = '', timing_ranges: bool = False):
    require_auth(request)
    try:
        params = ctl('obfuscation-generate', {})
    except RuntimeError:
        raise HTTPException(status_code=503, detail='Generator unavailable') from None
    params = {key: value for key, value in params.items() if value != ''}
    if timing_ranges:
        params.update({'RekeyAfterTime':'112-118', 'RekeyTimeout':'4-6',
                       'RejectAfterTime':'176-184', 'KeepaliveTimeout':'9-11',
                       'MaxHandshakeAttempts':'8-12'})
    return Response(json.dumps(params),media_type='application/json',
                    headers={'Cache-Control':'no-store'})

CPS_PRESETS = ('random', 'dns', 'stun', 'dtls', 'steam', 'quictls', 'quic')
CPS_SNI_SUGGESTIONS = ('www.google.com', 'www.cloudflare.com', 'www.youtube.com', 'yandex.ru', 'vk.com')
CPS_DNS_NAMES = ('www.google.com', 'www.cloudflare.com', 'www.microsoft.com', 'www.apple.com',
                 'www.wikipedia.org', 'www.github.com')


def cps_value(preset='random', host=''):
    """Build one I-packet expression accepted by awg31ctl.validate_i_fields.

    Only the framing is fixed; identifiers and payload stay random on every send.
    """
    if preset == 'dns':
        # RFC 1035 query: random ID, RD flag, one question, QTYPE=A, QCLASS=IN.
        labels = secrets.choice(CPS_DNS_NAMES).split('.')
        qname = b''.join(bytes([len(part)]) + part.encode('ascii') for part in labels) + b'\x00'
        return '<r 2><b 0x01000001000000000000' + qname.hex() + '00010001>'
    if preset == 'stun':
        # RFC 5389 Binding Request: type, zero length, magic cookie, 96-bit transaction ID.
        return '<b 0x000100002112a442><r 12>'
    if preset == 'dtls':
        # DTLS 1.2 ClientHello of a WebRTC call (use_srtp), with a fresh random field.
        return dtls_client_hello()
    if preset == 'steam':
        # A2S_INFO, the query a Steam client sends to a Source engine game server.
        return '<b 0xffffffff54' + b'Source Engine Query\x00'.hex() + '>'
    if preset == 'quictls':
        # A complete QUIC v1 Initial with a TLS 1.3 ClientHello for `host`: unlike
        # the shape-only template below, it survives decryption by a middlebox.
        return '<b 0x' + quicinitial.build_initial(host or CPS_SNI_SUGGESTIONS[0]).hex() + '>'
    if preset == 'quic':
        # RFC 9000 long header of an Initial packet padded to 1200 bytes:
        # flags, version 1, 8-byte DCID, empty SCID and token, 2-byte length.
        return '<b 0xc30000000108><r 8><b 0x0000449e><r 1000><r 182>'
    return f'<r {secrets.randbelow(80) + 40}>'


@app.get('/api/cps/generate')
def cps_generate(request: Request, preset: str = 'random', host: str = ''):
    require_auth(request)
    if preset not in CPS_PRESETS:
        raise HTTPException(422, 'Invalid preset')
    try:
        value = cps_value(preset, host)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return Response(json.dumps({'preset': preset, 'value': value}),
                    media_type='application/json', headers={'Cache-Control': 'no-store'})


# Extra [Interface] lines: awg-quick on a router, a container or a Linux gateway.
# The templates stay generic: the LAN interface is found when the tunnel comes up.
# Blocks of the templates: each with its own comment, set apart by a blank line.
# awg-quick runs every hook as (eval "$hook") under set -e -o pipefail: any
# failing step, even an expected one, tears the whole tunnel down again.
EXTRA_BLOCKS = {
    'nat': (
        'PostUp = iptables -t nat -A POSTROUTING -o %i -j MASQUERADE',
        'PostDown = iptables -t nat -D POSTROUTING -o %i -j MASQUERADE || true',
    ),
    'mss': (
        'PostUp = iptables -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu',
        'PostDown = iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true',
    ),
    'table': (
        'Table = 200',
    ),
    'rule': (
        'PostUp = dev=$(ip -o -4 route show default | awk \'{print $5; exit}\' || true); '
        '[ -n "$dev" ] || dev=$(ip -o link show | awk -F\': \' \'$2 != "lo" && $2 !~ /^%i/ {sub(/@.*/, "", $2); print $2; exit}\' || true); '
        'ip rule del priority 300 2>/dev/null || true; ip rule add priority 300 iif "$dev" lookup 200 || true',
        'PostDown = ip rule del priority 300 2>/dev/null || true',
    ),
}
EXTRA_TEMPLATES = (
    ('gateway', ('nat', 'mss', 'table', 'rule')),
    ('mss', ('mss',)),
    ('nat', ('nat',)),
)


def extra_template_text(key, t):
    blocks = dict(EXTRA_TEMPLATES)[key]
    return '\n\n'.join('\n'.join((*(f'# {line}' for line in t('extra_blk_' + block).split('\n')), *EXTRA_BLOCKS[block]))
                       for block in blocks)


# Comments of the templates before 0.29 (one line per template), Russian and English.
EXTRA_OLD_COMMENTS = (
    ('Шлюз для локальной сети: трафик из LAN уходит в туннель', 'Gateway for a local network: LAN traffic goes into the tunnel'),
    ('Clamp MSS: TCP-пакеты подгоняются под MTU туннеля', 'MSS clamping: TCP packets fit the tunnel MTU'),
    ('NAT: трафик за клиентом выходит с его адреса в туннеле', 'NAT: traffic behind the client leaves with its tunnel address'),
)


def localize_extra(value, t):
    """The comments of our own templates in the panel's language: a template inserted in Russian reads in English
    when the panel is in English, and back. Other lines, the user's own comments included, stay as written."""
    if not value: return value
    here = {key: t(key) for key in (f'extra_blk_{b}' for b in EXTRA_BLOCKS)}
    swap = {}
    for lang in TEXT:
        for key, text in here.items():
            other = TEXT[lang].get(key, '')
            if other and other != text:
                for theirs, ours in zip(other.split('\n'), text.split('\n')):
                    swap['# ' + theirs] = '# ' + ours
    english = t('extra_title') == TEXT['en']['extra_title']
    for ru, en in EXTRA_OLD_COMMENTS:
        swap['# ' + (ru if english else en)] = '# ' + (en if english else ru)
    return '\n'.join(swap.get(line.rstrip(), line) for line in value.split('\n'))


def extra_lines_block(prefix, value, t):
    """Textarea with the «Insert a template ▾» menu (variant B chosen by the author)."""
    stored, value = value, localize_extra(value, t)
    field = f'{prefix}-extra-lines'
    items = ''.join(
        f'<button type="button" class="extra-menu-item" role="menuitem" data-extra-target="{field}" '
        f'data-extra-text="{h(extra_template_text(key, t))}"><strong>{h(t("extra_tpl_" + key))}</strong>'
        f'<small>{h(t("extra_tpl_" + key + "_hint"))}</small></button>'
        for key, _ in EXTRA_TEMPLATES)
    return (f'<div class="extra-lines" data-extra-lines>'
            f'<div class="extra-lines-head"><label for="{field}"><strong>{h(t("extra_title"))}</strong></label>'
            f'<details class="extra-menu"><summary class="btn btn-secondary btn-small">{icon("plus",15)}{h(t("extra_insert"))}'
            f'<span class="extra-caret" aria-hidden="true">▾</span></summary>'
            f'<div class="extra-menu-list" role="menu">{items}</div></details></div>'
            f'<textarea id="{field}" name="extra_lines" class="extra-text" rows="{min(14, value.count(chr(10)) + 2) if value else 3}" spellcheck="false" '
            f'autocomplete="off" maxlength="4096" placeholder="PostUp = …">{h(value)}</textarea>'
            # The text as stored: saving with only our comments translated keeps it, so the .conf does not change.
            + (f'<input type="hidden" name="extra_lines_stored" value="{h(stored)}">' if stored != value else '')
            + f'<small>{h(t("extra_hint"))}</small></div>')




def cps_block(prefix, values, checked, lang, extra=''):
    """I1–I5 editor shared by the new-client and client-detail forms."""
    t = lambda key: tr(lang, key)
    fields = ''.join(
        f'<div class="field cps-field"><div class="cps-field-head"><label for="{prefix}-i{x}">I{x}</label>'
        f'<button type="button" class="btn btn-secondary btn-small" data-cps-generate="{prefix}-i{x}">'
        f'{icon("restart",14)}{h(t("cps_generate"))}</button></div>'
        f'<textarea id="{prefix}-i{x}" name="i{x}" rows="{3 if x==1 else 2}" maxlength="16384" '
        f'spellcheck="false" autocapitalize="off" autocomplete="off" '
        f'placeholder="&lt;r 48&gt;">{h(values.get(f"i{x}",""))}</textarea></div>'
        for x in range(1, 6))
    options = ''.join(f'<option value="{name}">{h(t("cps_preset_"+name))}</option>' for name in CPS_PRESETS)
    return f'''<details class="cps-box" data-cps data-cps-error="{h(t('cps_generate_failed'))}"><summary>{h(t('cps_label'))}</summary>
          <label class="check-field"><input type="checkbox" name="i_enabled" value="1"{' checked' if checked else ''} data-cps-enabled><span>{h(t('cps_enabled'))}</span></label>
          <p class="info-line">{h(t('cps_hint'))}</p>{extra}
          <div class="cps-preset"><label class="field" for="{prefix}-cps-preset"><span>{h(t('cps_preset'))}</span>
          <select id="{prefix}-cps-preset" data-cps-preset>{options}</select></label>
          <label class="field" for="{prefix}-cps-host"><span>{h(t('cps_host'))}</span>
          <input id="{prefix}-cps-host" type="text" data-cps-host list="{prefix}-cps-hosts" value="{CPS_SNI_SUGGESTIONS[0]}"
                 maxlength="100" spellcheck="false" autocapitalize="off" autocomplete="off" title="{h(t('cps_host_hint'))}">
          <datalist id="{prefix}-cps-hosts">{''.join(f'<option value="{name}">' for name in CPS_SNI_SUGGESTIONS)}</datalist></label>
          <button type="button" class="btn btn-secondary" data-cps-apply="{prefix}-i1">{h(t('cps_preset_apply'))}</button></div>
          <p class="cps-warning">{h(t('cps_preset_note'))}</p>
          <div class="cps-fields">{fields}</div></details>'''


@app.get('/server/{interface}')
def server_switch(request:Request, interface:str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface) or interface not in [x['interface'] for x in server_list()]:
        raise HTTPException(404)
    response = RedirectResponse(f'/servers/{interface}/overview', status_code=303)
    response.set_cookie('awg31_server',interface,secure=COOKIE_SECURE,httponly=True,
                        samesite='strict',path='/',max_age=365*86400)
    return response

@app.post('/server/create')
async def server_create(request:Request):
    body = await request.form()
    require_csrf(request,body.get('csrf',''))
    lang=lang_of(request)
    data = {k:str(body.get(k,'')) for k in
            ('interface','subnet','port','mtu','endpoint','dns','mode','uplink')}
    if body.get('random_subnet') == '1':
        data['random_subnet'] = True
    try:
        iface=data['interface']
        if not SERVER_RE.fullmatch(iface):
            raise RuntimeError('Use an interface name such as awg1')
        ctl('server-create',data)
        audit_event('server_created',iface)
    except RuntimeError as exc:
        return error_page(request,tr(lang,'server_create_failed'),exc)
    response=RedirectResponse(f'/servers/{iface}/overview',status_code=303)
    response.set_cookie('awg31_server',iface,secure=COOKIE_SECURE,httponly=True,
                        samesite='strict',path='/',max_age=365*86400)
    return response

@app.post('/server/{interface}/{action}')
async def server_service_action(request:Request,interface:str,action:str):
    body=await request.form()
    require_csrf(request,body.get('csrf',''))
    if not SERVER_RE.fullmatch(interface) or action not in ('start','stop','restart','delete'):
        raise HTTPException(404)
    if interface not in {entry['interface'] for entry in server_list()}:
        raise HTTPException(404)
    try:
        payload={'interface':interface}
        if action=='delete':
            payload['confirm']=str(body.get('confirm',''))
        ctl('server-'+action, payload)
        audit_event('server_'+{'start':'started','stop':'stopped','restart':'restarted','delete':'deleted'}[action],interface)
    except RuntimeError as exc:
        return error_page(request,tr(lang_of(request),'error'),exc)
    if action == 'delete':
        response=RedirectResponse('/servers',status_code=303)
        response.delete_cookie('awg31_server')
        return response
    return RedirectResponse(f'/servers/{interface}/overview',status_code=303)


@app.get('/lang/{language}')
def change_language(request: Request, language: str, next: str = '/'):
    if language not in TEXT:
        raise HTTPException(status_code=404)
    # No external redirects or hidden control characters in redirect target.
    if not next.startswith('/') or next.startswith('//') or any(ord(c) < 32 for c in next):
        next = '/'
    response = RedirectResponse(next, status_code=303)
    response.set_cookie('awg31_lang', language, max_age=365 * 24 * 60 * 60,
                        httponly=True, secure=COOKIE_SECURE, samesite='strict', path='/')
    return response


@app.get('/theme/{name}')
def change_theme(request: Request, name: str, next: str = '/'):
    if name not in THEMES:
        raise HTTPException(status_code=404)
    if not next.startswith('/') or next.startswith('//') or any(ord(c) < 32 for c in next):
        next = '/'
    response = RedirectResponse(next, status_code=303)
    response.set_cookie('awg31_theme', name, max_age=365 * 24 * 60 * 60,
                        httponly=True, secure=COOKIE_SECURE, samesite='strict', path='/')
    return response


def login_form(request, error='', next_path='/'):
    lang = lang_of(request)
    msg = f'<p class="error-message" role="alert">{h(error)}</p>' if error else ''
    try:
        auth = read_auth()
        names = accounts_of(auth)
        second = any(account_record(auth, n).get('totp_secret') for n in names)
    except (OSError, ValueError):
        names, second = [], False
    try: has_keys = any(account_record(auth, n).get('passkeys') for n in names)
    except (NameError, ValueError): has_keys = False
    passkey_login = (f'<div class="passkey-login" data-passkey-login="/login/passkey" data-next="{h(safe_next(next_path))}" hidden>'
                     f'<span class="passkey-or">{h(tr(lang,"passkey_or"))}</span>'
                     f'<button class="btn btn-secondary full-width" type="button" data-passkey-signin>{icon("key",18)}{h(tr(lang,"passkey_signin"))}</button>'
                     f'<p class="error-message" role="alert" data-passkey-status hidden></p></div>') if has_keys and rp_of(request) else ''
    user_field = (f'<label class="field" for="username"><span>{h(tr(lang,"account_name"))}</span>'
                  '<input id="username" name="username" required autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" autofocus></label>'
                  ) if names else ''      # always asked (0.32.4); one account named "admin" also signs in by password alone
    totp_field = (f'<label class="field" for="code"><span>{h(tr(lang,"totp_code"))}</span>'
                  '<input id="code" name="code" pattern="[0-9 ]{6,7}|[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}" maxlength="11" required autocomplete="one-time-code" spellcheck="false">'
                  f'<small>{h(tr(lang,"login_code_hint"))}</small></label>') if second else ''
    return page(tr(lang, 'sign_in'), f'''<section class="card login-card">
        <div class="login-mark">{icon('lock',28)}</div>
        <div class="login-card-kicker">AMNEZIAWG 3.1 / ACCESS</div>
        <h2>{h(tr(lang,'login_card_title'))}</h2>
        <p class="login-card-hint">{h(tr(lang,'login_card_hint'))}</p>
        {msg}<form method="post" action="/login">
        <input type="hidden" name="next" value="{h(safe_next(next_path))}">
        {user_field}<label class="field" for="password"><span>{h(tr(lang,'account_your_password' if user_field else 'password'))}</span>
        <input id="password" type="password" name="password" required autocomplete="current-password"{'' if user_field else ' autofocus'}></label>
        {totp_field}
        <button class="btn btn-primary full-width" type="submit">{h(tr(lang,'login'))}{icon('arrow',18)}</button>
        </form>{passkey_login}</section>''', request)


PROCESS_STARTED = f'{time.time():.3f}'


@app.get('/health')
def health():
    # "started" changes when the panel restarts: the restore page waits for that (0.47.1).
    return {'ok': True, 'service': 'awg31-panel', 'started': PROCESS_STARTED}


@app.get('/login')
def login_get(request: Request, next: str = '/'):
    target = safe_next(next)
    return RedirectResponse(target, status_code=303) if logged(request) else login_form(request, next_path=target)


@app.post('/login')
def login_post(request: Request, password: str = Form(...), next: str = Form('/'), code: str = Form(''), username: str = Form('')):
    lang = lang_of(request)
    target = safe_next(next)
    now = time.monotonic()
    address = str(request.client.host if request.client else 'unknown')[:80]
    attempts = [t for t in login_attempts.get(address,[]) if now-t<300]
    # Cap the dictionary size and avoid unlimited entries from varied addresses.
    if len(login_attempts)>4096:
        # Drop idle addresses first; never wipe the counters of active attackers.
        for stale in [a for a, times in login_attempts.items() if not any(now-t<300 for t in times)]:
            login_attempts.pop(stale, None)
        while len(login_attempts)>4096:
            login_attempts.pop(min(login_attempts, key=lambda a: max(login_attempts[a], default=0)))
    login_attempts[address]=attempts
    if len(attempts) >= 5:
        return page(tr(lang, 'sign_in'),
                    '<section class="card"><p role="alert">'+h(tr(lang,'login_limited'))+'</p></section>',request)
    name = ''
    try:
        auth=read_auth()
        name=username.strip().lower() or ('' if name_required(auth) else primary_name(auth))
        try: record=account_record(auth,name) if name else None
        except ValueError: record=None
        # An unknown name costs the same scrypt round as a wrong password.
        salt=bytes.fromhex(record['salt']) if record else b'awg31-no-such-account'
        candidate=hashlib.scrypt(password.encode('utf-8'),salt=salt,n=2**14,r=8,p=1,dklen=32)
        valid=bool(record) and hmac.compare_digest(candidate.hex(),record['password_hash'])
        if valid and record.get('totp_secret'):
            primary = record is auth
            if re.fullmatch(r'\s*[A-Za-z0-9]{5}-?[A-Za-z0-9]{5}\s*', code) and not re.fullmatch(r'[0-9 ]+', code):
                # A recovery code instead of the app: checked and crossed out by the root helper.
                try:
                    ctl('totp-recovery-use', {'password': password, 'code': code, **({} if primary else {'account': name})})
                except RuntimeError:
                    valid = False
            else:
                # Second factor; a code is accepted once, so a watched code cannot be replayed.
                last = LAST_TOTP_STEP if primary else LAST_TOTP_STEPS.setdefault(name, [0])
                step=totp_step(record['totp_secret'],code)
                valid=step is not None and step>last[0]
                if valid: last[0]=step
    except (ValueError,OverflowError,OSError,KeyError,TypeError): valid=False
    if not valid:
        attempts.append(now)
        audit_event('login_failed',address)
        return login_form(request, tr(lang,'login_error'), target)
    begin_session(request, name, auth, address)
    return RedirectResponse(target, status_code=303)


def begin_session(request, name, auth, address, how=''):
    login_attempts.pop(address,None)
    ACTOR.set(name)
    audit_event('login_success',address+how)
    sid=secrets.token_urlsafe(32)
    now=int(time.time())
    PANEL_SESSIONS[sid_hash(sid)]={'hash':sid_hash(sid),'account':name,'addr':client_address(request)[:64],
                                   'agent':re.sub(r'[\x00-\x1f\x7f]','',request.headers.get('user-agent',''))[:160],
                                   'created':now,'seen':now}
    while len(PANEL_SESSIONS)>MAX_SESSIONS:
        PANEL_SESSIONS.pop(min(PANEL_SESSIONS, key=lambda k: PANEL_SESSIONS[k]['seen']), None)
    save_sessions()
    request.session.clear()
    request.session['authenticated']=True
    request.session['auth_version']=auth.get('auth_version','')
    request.session['sid']=sid
    request.session['csrf']=secrets.token_urlsafe(32)


@app.get('/logout')
def logout(request: Request):
    me = current(request)
    if me:
        # This sign-in only; the cookie (and any copy of it) stops working at once.
        end_sessions(only={me['hash']}, why=f'{me["name"]}: logout')
        audit_event('logout', me['name'])
    request.session.clear()
    return RedirectResponse('/login', status_code=303)


def human_size(value):
    """Bytes as B / KiB / MiB / GiB / TiB for tables (exact values stay in the API)."""
    try: n = float(value)
    except (TypeError, ValueError): return '—'
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if n < 1024 or unit == 'TiB':
            return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
        n /= 1024


# Texts of the features added in 0.10.


LAST_TOTP_STEP = [0]
LAST_TOTP_STEPS = {}


def totp_step(secret, code):
    """RFC 6238 check with one step of clock drift; returns the matching time step or None."""
    code = str(code).strip().replace(' ', '')
    if not re.fullmatch(r'[0-9]{6}', code): return None
    try: key = base64.b32decode(secret, casefold=True)
    except ValueError: return None
    now = int(time.time() // 30)
    for step in (now, now - 1, now + 1):
        digest = hmac.new(key, step.to_bytes(8, 'big'), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = (int.from_bytes(digest[offset:offset + 4], 'big') & 0x7fffffff) % 1000000
        if hmac.compare_digest(f'{value:06d}', code): return step
    return None


def known_groups(request):
    try: return [c.get('group_name', '') for c in control(request, 'list').get('clients', [])]
    except RuntimeError: return []


def policy_extras(form):
    def mbit(key):
        try: value = int(str(form.get(key, '0')).strip() or 0)
        except ValueError: raise HTTPException(422, detail='Invalid speed limit') from None
        if not 0 <= value <= 10000: raise HTTPException(422, detail='Invalid speed limit')
        return value
    # Download (to the client) and upload (from the client) apart; a form with the first field only caps both.
    speed = mbit('speed_limit_mbit')
    upload = mbit('speed_up_mbit') if 'speed_up_mbit' in form else speed
    return {'speed_limit_mbit': speed, 'speed_up_mbit': upload,
            'quota_period': 'monthly' if form.get('quota_monthly') == '1' else '',
            'group': ' '.join(str(form.get('group', '')).split())[:64]}


def group_field(value, prefix, lang, groups=()):
    options = ''.join(f'<option value="{h(g)}">' for g in sorted(set(groups)) if g)
    return (f'<label class="field" for="{prefix}-group"><span>{h(tr(lang, "group"))}</span>'
            f'<input id="{prefix}-group" name="group" value="{h(value)}" maxlength="32" list="{prefix}-groups" autocomplete="off">'
            f'<datalist id="{prefix}-groups">{options}</datalist><small>{h(tr(lang, "group_hint"))}</small></label>')


def policy_extra_fields(obj, prefix):
    # Download and upload stand side by side; the group follows them.
    return (form_field('speed_limit_mbit', str(int(obj.get('speed_limit_mbit') or 0)), tr(obj['_lang'], 'speed_down'),
                         tr(obj['_lang'], 'speed_down_hint'), required=False, field_id=prefix + '-speed')
            + form_field('speed_up_mbit', str(int(obj.get('speed_up_mbit') or 0)), tr(obj['_lang'], 'speed_up'),
                         tr(obj['_lang'], 'speed_up_hint'), required=False, field_id=prefix + '-speed-up')
            + group_field(obj.get('group_name', ''), prefix, obj['_lang'], obj.get('_groups', ()))
            + f'<label class="check-field"><input type="checkbox" name="quota_monthly" value="1"'
              f'{" checked" if obj.get("quota_period") == "monthly" else ""}><span>{h(tr(obj["_lang"], "quota_monthly"))}</span></label>')


def switch_field(field_id, name, text_prefix, state, lang, order=('on', 'off')):
    """An on/off server switch as a labelled select with a one-line explanation."""
    current = state.get(name, order[0])
    options = ''.join(f'<option value="{value}"{" selected" if current == value else ""}>'
                      f'{h(tr(lang, text_prefix + "_" + value))}</option>' for value in order)
    return (f'<label class="field" for="{field_id}"><span>{h(tr(lang, text_prefix + "_label"))}</span>'
            f'<select id="{field_id}" name="{name}">{options}</select>'
            f'<small>{h(tr(lang, text_prefix + "_hint"))}</small></label>')


def split_notice(state, t, link=True):
    """A server without the full tunnel says so where it is looked at (0.41): a handshake and no internet was the symptom."""
    if state.get('mode') == 'full': return ''
    more = f' <a href="/servers/{h(state["interface"])}/settings#server-mode">{h(t("mode_switch_link"))}</a>' if link else ''
    return f'<p class="bulk-notice is-warn mode-notice" role="status">{icon("alert",16)}<span>{h(t("mode_split_notice"))}{more}</span></p>'


def mode_choice(current, t, prefix):
    """The two modes of a server as cards with what each means (0.41): a list of two short names was easy to misread."""
    cards = ''
    for mode in ('full', 'split'):
        cards += (f'<label class="mode-card"><input type="radio" name="mode" value="{mode}"{" checked" if current == mode else ""}>'
                  f'<span class="mode-card-body"><strong>{icon("globe" if mode == "full" else "network",17)}<span>{h(t(mode))}</span></strong>'
                  f'<small>{h(t("mode_" + mode + "_hint"))}</small></span></label>')
    return f'<fieldset class="mode-choice" id="{prefix}-mode"><legend>{h(t("server_mode"))}</legend>{cards}</fieldset>'


def uplink_field(value, t, field_id):
    found = _default_uplink()
    hint = t('uplink_found').format(name=found) if found else t('uplink_unknown')
    return form_field('uplink', value or found, t('server_uplink'), hint, field_id=field_id)


def form_field(name, val, label, help='', required=True, field_id=None):
    extra = ' inputmode="numeric"' if name in ('port', 'mtu', 'telegram_id', 'speed_limit_mbit', 'speed_up_mbit', 'count', 'start') else ''
    field_id = field_id or name
    req = " required" if required else ""
    return (f'<label class="field" for="{field_id}"><span>{h(label)}</span>'
            f'<input id="{field_id}" name="{name}" value="{h(val)}"{extra}{req}>'
            f'{"<small>"+h(help)+"</small>" if help else ""}</label>')


def expiry_field(value, field_id, lang):
    russian = lang == 'ru'
    date_format = '%d.%m.%Y' if russian else '%Y-%m-%d'
    if value.endswith('T23:59:59+00:00'):
        value = datetime.fromisoformat(value).strftime(date_format)
    calendar = 'Календарь' if russian else 'Calendar'
    hint = ('ДД.ММ.ГГГГ или ГГГГ-ММ-ДД. Доступ действует до конца указанного дня по UTC.'
            if russian else 'DD.MM.YYYY or YYYY-MM-DD. Access lasts through the selected day in UTC.')
    return f'''<div class="field">
      <label for="{field_id}"><span>{h(tr(lang, 'expires'))}</span></label>
      <div class="expiry-input">
        <input id="{field_id}" name="expires_at" value="{h(value)}"
               placeholder="{'ДД.ММ.ГГГГ' if russian else 'YYYY-MM-DD'}" aria-describedby="{field_id}-hint">
        <button type="button" class="expiry-calendar-button" data-expiry-open="{field_id}"
                aria-label="{h(calendar)}" title="{h(calendar)}" aria-expanded="false"
                aria-controls="{field_id}-calendar" aria-haspopup="dialog" hidden>{icon('calendar',20)}</button>
        <div id="{field_id}-calendar" class="expiry-calendar" role="dialog"
             aria-label="{h(calendar)}" lang="{lang}" hidden></div>
      </div>
      <small id="{field_id}-hint">{h(hint)}</small>
    </div>'''


def stat(icon_name, label, value, *, mono=True, detail=''):
    klass = 'mono' if mono else ''
    return (f'<div class="stat"> <span class="stat-icon">{icon(icon_name,22)}</span>'
            f'<div class="stat-body"><span class="stat-label">{h(label)}</span>'
            f'<span class="stat-value {klass}">{h(value)}</span>'
            + ('<span class="stat-caption">' + h(detail) + '</span>' if detail else '')
            + '</div></div>')


def error_page(request, heading, exc, status_code=400, back='/'):
    lang = lang_of(request)
    response = page(heading, '<section class="card message-card"><p class="error-message" role="alert">'
                + h(controller_message(lang, exc)) + '</p>'
                + f'<a class="btn btn-secondary" href="{h(back)}">{icon("arrow",18)}{h(tr(lang,"back"))}</a></section>', request)
    response.status_code = status_code
    return response


def client_export(request, name):
    """Fetch one client's export data and note that it was handed out.

    An unknown or invalid name is a 404. Only real exports (file, QR, link) come
    through here; merely opening the client page does not count.
    """
    try:
        return control(request, 'download', {'name': name, 'mark': True})
    except RuntimeError:
        raise HTTPException(status_code=404, detail=tr(lang_of(request), 'not_available')) from None


def quota_near(c):
    """An enabled client that has used more than 80% of its quota."""
    limit = int(c.get('traffic_limit_bytes') or 0)
    return bool(c.get('enabled')) and limit > 0 and int(c.get('used_bytes') or 0) >= limit * 0.8


def uptime_text(seconds, t):
    seconds = max(0, int(seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days: return t('dur_dh').format(d=days, h=hours)
    if hours: return t('dur_hm').format(h=hours, m=minutes)
    return t('dur_m').format(m=max(1, minutes))


def sparkline(points, bucket, since, width=300, height=56):
    """The last day of traffic as two SVG paths (received, sent); time on x, bytes per bin on y."""
    bins = 86400 // bucket
    rx, tx = [0] * bins, [0] * bins
    for p in points:
        n = (int(p.get('ts', 0)) - since) // bucket
        if 0 <= n < bins: rx[n] += int(p.get('rx') or 0); tx[n] += int(p.get('tx') or 0)
    top = max(rx + tx) or 1
    def path(values, area=False):
        step = width / (bins - 1)
        coords = [(round(i * step, 1), round(height - 2 - (v / top) * (height - 6), 1)) for i, v in enumerate(values)]
        line = 'M' + ' L'.join(f'{x},{y}' for x, y in coords)
        return line + f' L{width},{height} L0,{height} Z' if area else line
    return (f'<svg class="status-spark" viewBox="0 0 {width} {height}" preserveAspectRatio="none" aria-hidden="true">'
            f'<path class="spark-area" d="{path(rx, True)}"/><path class="spark-rx" d="{path(rx)}"/><path class="spark-tx" d="{path(tx)}"/></svg>')


def status_card(request, state, t, lang, clients, connected, total, friendly_size, overview):
    """0.42: the Status card of a server page: up time, live speed, the last day of traffic, the clients by state
    and what needs attention."""
    iface = h(state['interface'])
    running = bool(state['running'])
    now = int(time.time())
    started = (overview or {}).get('started')
    if running and started:
        stamp = time.strftime('%d.%m %H:%M UTC', time.gmtime(int(started)))
        uptime = (f'<p class="status-uptime">{icon("clock",14)}<span>{h(t("status_up").format(d=uptime_text(now - int(started), t)))}'
                  f' · <span class="muted">{h(t("status_since").format(when=stamp))}</span></span></p>')
    else:
        uptime = f'<p class="status-uptime">{icon("clock",14)}<span>{h(t("status_down" if not running else "status_up_unknown"))}</span></p>'
    points = (overview or {}).get('points') or []
    bucket = int((overview or {}).get('bucket') or 1800)
    since = now - now % bucket - 86400 + bucket
    day_rx = sum(int(p.get('rx') or 0) for p in points); day_tx = sum(int(p.get('tx') or 0) for p in points)
    chart = (sparkline(points, bucket, since) if points else f'<p class="status-spark-empty">{h(t("status_no_history"))}</p>')
    rate = (f'<div class="status-live" data-live-rate data-url="/servers/{iface}/api/traffic" data-unit-k="{h(t("unit_kbit"))}" '
            f'data-unit-m="{h(t("unit_mbit"))}" data-unit-g="{h(t("unit_gbit"))}" data-unit-b="{h(t("unit_bit"))}">'
            f'<span class="status-live-label">{h(t("status_now"))}</span>'
            f'<span><i class="legend-rx"></i>{h(t("status_rx"))} <strong class="mono" data-rate-rx>—</strong></span>'
            f'<span><i class="legend-tx"></i>{h(t("status_tx"))} <strong class="mono" data-rate-tx>—</strong></span></div>')
    traffic = (f'<a class="status-traffic" href="/servers/{iface}/monitoring" aria-label="{h(t("server_monitor"))}">'
               f'<div class="status-traffic-head"><span>{h(t("status_day"))}</span><strong>{h(friendly_size(day_rx + day_tx))}</strong></div>'
               f'{chart}</a>')
    hs = lambda c: int((c.get('stats') or {}).get('handshake') or 0)
    soon = datetime.fromtimestamp(now + 3 * 86400, timezone.utc).isoformat()
    counts = [
        ('online', connected, 'chip=online'),
        ('recent', sum(1 for c in clients if hs(c) and now - hs(c) <= 86400), 'flag=recent'),
        ('disabled', sum(1 for c in clients if not c.get('enabled')), 'chip=disabled'),
        ('expiring', sum(1 for c in clients if c.get('enabled') and c.get('expires_at') and c['expires_at'] <= soon), 'flag=expiring'),
        ('quota_near', sum(1 for c in clients if quota_near(c)), 'flag=quota_near'),
    ]
    chips = ''.join(f'<a class="status-count{" is-zero" if not n else ""}" href="/servers/{iface}/clients?{q}"><strong>{n}</strong>'
                    f'<span>{h(t("status_c_" + key))}</span></a>' for key, n, q in counts)
    issues = [
        ('stale', sum(1 for c in clients if c.get('config_stale')), 'flag=stale'),
        ('quota', sum(1 for c in clients if c.get('disabled_reason') == 'quota'), 'flag=quota'),
        ('expiring', counts[3][1], 'flag=expiring'),
        ('quota_near', counts[4][1], 'flag=quota_near'),
        ('expired', sum(1 for c in clients if c.get('disabled_reason') == 'expired'), 'flag=expired'),
    ]
    issues = [x for x in issues if x[1]]
    attention = ''.join(f'<li><a href="/servers/{iface}/clients?{q}">{icon("alert",14)}<span>{h(t("status_i_" + key).format(n=n))}</span>'
                        f'{icon("chevron-right",14)}</a></li>' for key, n, q in issues[:3])
    if len(issues) > 3:
        attention += f'<li class="status-more">{h(t("status_more").format(n=len(issues) - 3))}</li>'
    attention = (f'<div class="status-attention"><h3>{h(t("status_attention"))}</h3><ul>{attention}</ul></div>' if issues else
                 f'<p class="status-fine">{icon("check",15)}<span>{h(t("status_fine"))}</span></p>')
    return f"""<section class="card server-home-card status-card"><div class="server-home-top">
            <div><h2>{h(t('status_title'))}</h2>
              <span class="pill pill-{'running' if running else 'stopped'}"><span class="dot"></span>{h(t('vpn_running' if running else 'vpn_stopped'))}</span></div>
            <div class="server-state-actions"><a class="btn btn-secondary btn-small" href="/servers/{iface}/monitoring">{h(t('server_monitor'))}</a>
             <form method="post" action="/server/{iface}/{'stop' if running else 'start'}" {'data-confirm="'+h(t('confirm_restart'))+'"' if running else ''}>{csrf(request)}
             <button class="btn {'btn-danger' if running else 'btn-primary'} btn-small" type="submit">{h(t('server_stop' if running else 'server_start'))}</button></form></div></div>
            {uptime}{rate if running else ''}{traffic}
            <div class="server-home-numbers"><div><strong>{len(clients)}</strong><span>{h(t('total_clients'))}</span></div>
              <div><strong id="live-connected">{connected}</strong><span>{h(t('connected'))}</span></div>
              <div><strong>{h(friendly_size(total))}</strong><span>{h(t('total_transfer'))}</span></div></div>
            <div class="status-counts">{chips}</div>
            {attention}
          </section>
"""


def overview_second_row(request, state, t, overview, friendly_size):
    """0.42: under the two cards: the clients that used the most in the last day and the last events of this server."""
    iface = state['interface']
    top = (overview or {}).get('top') or []
    rows = ''.join(f'<li><a href="/servers/{h(iface)}/clients/{quote(x["name"], safe="")}"><span class="status-rank">{n}</span>'
                   f'<strong>{h(x["name"])}</strong><span class="mono">{h(friendly_size(x["rx"] + x["tx"]))}</span></a></li>'
                   for n, x in enumerate(top, 1))
    top_html = (f'<ol class="status-top">{rows}</ol>' if rows else f'<p class="muted micro">{h(t("status_top_empty"))}</p>')
    try: found = ctl('audit-search', {'query': iface, 'page': '1'}).get('entries') or []
    except (RuntimeError, AttributeError): found = []
    mine = [e for e in found if re.match(rf'{re.escape(iface)}(?:[:/ ]|$)', str(e.get('target', '')))][:3]
    events = ''.join(f'<li><span class="audit-time">{h(str(e.get("timestamp", ""))[5:16].replace("T", " "))}</span>'
                     f'<span class="audit-event">{h(e.get("event", ""))}</span><span class="audit-target">{h(e.get("target", ""))}</span></li>'
                     for e in mine)
    events_html = (f'<ul class="status-events">{events}</ul>' if events else f'<p class="muted micro">{h(t("status_events_empty"))}</p>')
    return f"""<div class="server-home-grid server-home-second">
          <section class="card status-side-card"><div class="server-home-top"><h2>{icon('users',18)}{h(t('status_top'))}</h2>
            <a class="quiet-link" href="/servers/{h(iface)}/clients">{h(t('clients'))}{icon('chevron-right',15)}</a></div>{top_html}</section>
          <section class="card status-side-card"><div class="server-home-top"><h2>{icon('logs',18)}{h(t('status_events'))}</h2>
            <a class="quiet-link" href="/maintenance?tab=audit&query={quote(iface)}">{h(t('status_events_all'))}{icon('chevron-right',15)}</a></div>{events_html}</section>
        </div>"""


def server_content(request: Request, section: str = 'overview'):
    if not logged(request):
        return RedirectResponse('/login')
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try:
        state = control(request,'list')
    except RuntimeError as exc:
        if section != 'servers' or server_list():
            return error_page(request, t('error'), exc)
        # The last server was deleted: keep the creation page usable.
        state = {'interface':'awg0','subnet':'10.77.10.0/24','port':51820,
                 'running':False,'clients':[],'mtu':1280,'dns':'1.1.1.1',
                 'endpoint':'vpn.example.com','mode':'full','uplink':'ens3',
                 'obfuscation':{}}

    try:
        instances=server_list()
    except (RuntimeError,AttributeError):
        instances=[]
    if not isinstance(instances,list) or not instances or 'interface' not in instances[0]:
        instances=[{'interface':state['interface'],'subnet':state['subnet'],
                    'port':state['port'],'running':state['running'],'clients':len(state.get('clients',[]))}]
    running = bool(state['running'])
    state_pill = ('running' if running else 'stopped')
    clients_all = state.get('clients', [])
    groups_all = [c.get('group_name') or '' for c in clients_all]
    now = time.time()
    now_ts = int(now)
    soon = datetime.fromtimestamp(now + 3 * 86400, timezone.utc).isoformat()
    connected_count = sum(1 for c in clients_all if c.get('enabled') and
                          int(c.get('stats', {}).get('handshake', 0)) > now - 180)
    total_rx = sum(int(c.get('stats', {}).get('received', 0)) for c in clients_all)
    total_tx = sum(int(c.get('stats', {}).get('sent', 0)) for c in clients_all)
    def friendly_size(n):
        n = float(n)
        for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
            if n < 1024 or unit == 'TiB':
                return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
            n /= 1024
    head = f'''<div class="overview-layout" id="overview">
        <section class="card summary-card" aria-label="{h(t('overview'))}">
        <div class="section-title compact-title"><div><span class="section-overline">SYSTEM / STATUS</span>
        <h2>{h(t('quick_stats'))}</h2></div>
        <span class="pill pill-{state_pill}"><span class="dot"></span>{h(t('vpn_running' if running else 'vpn_stopped'))}</span></div>
        <div class="headline-metrics">
            <div class="headline-metric"><span>{h(t('connected'))}</span><strong id="live-connected">{connected_count}</strong><small>{h(t('last_seen'))} &lt; 3m</small></div>
            <div class="headline-metric"><span>{h(t('total_clients'))}</span><strong>{len(clients_all)}</strong><small>IPv4 / AWG</small></div>
            <div class="headline-metric"><span>{h(t('total_transfer'))}</span><strong>{h(friendly_size(total_rx+total_tx))}</strong><small>RX + TX</small></div>
        </div>
        <div class="stats-grid">
        {stat('server', t('interface'), state['interface'])}
        {stat('network', t('subnet'), state['subnet'])}
        {stat('radio', t('udp_port'), state['port'])}
        {stat('layers', 'MTU', state['mtu'])}
        {stat('shield', t('mode'), t('full' if state['mode']=='full' else 'split'), mono=False)}
        {stat('globe', t('endpoint'), state['endpoint'])}
        {stat('server', t('dns'), state['dns'])}
        {stat('shield', 'IPv4', t('ipv4_only'), mono=False)}
        </div></section>
        <section class="card graph-card" id="monitoring" aria-label="{h(t('live_traffic'))}">
        <div class="section-title compact-title"><div><span class="section-overline">AWG / MONITORING</span>
        <h2>{icon('activity',18)}{h(t('live_traffic'))}</h2></div><span class="tiny-live"><span class="live-beacon"></span>{h(t('traffic_live'))}</span></div>
        <div class="graph-live-values"><div><small><i class="legend-rx"></i>{h(t('chart_rx'))}</small><strong class="mono" id="rx-rate">—</strong></div>
        <div><small><i class="legend-tx"></i>{h(t('chart_tx'))}</small><strong class="mono" id="tx-rate">—</strong></div></div>
        <div class="chart-frame" id="live-frame" data-unit-k="{h(t('unit_kbit'))}" data-unit-m="{h(t('unit_mbit'))}" data-unit-g="{h(t('unit_gbit'))}" data-unit-b="{h(t('unit_bit'))}">
        <div class="graph-area"><div class="chart-axis-y" aria-hidden="true"><span class="tick-max" data-tick="max"></span><span class="tick-mid" data-tick="mid"></span><span class="tick-zero" data-tick="zero">0</span></div>
        <svg id="traffic-chart" viewBox="0 0 620 190" preserveAspectRatio="none" role="img" aria-label="{h(t('live_traffic'))}">
        <path id="chart-rx" fill="none" stroke="#f3a51e" stroke-width="2.7" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
        <path id="chart-tx" fill="none" stroke="#94a9c2" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg></div>
        <div class="chart-axis-x" aria-hidden="true"><span id="live-from" data-ago="{h(t('chart_ago'))}"></span><span>{h(t('chart_now'))}</span></div></div>
        <p id="traffic-chart-message" class="muted micro">{h(t('traffic_wait'))}</p>
        <div class="graph-footnote">{h(t('refresh_time'))} · <span class="mono">0.0.0.0/0</span></div>
        </section></div>'''

    history_html = f'''<section class="card history-card" id="history">
        <div class="section-title"><h2>{icon('activity',20)}{h(t('history'))}</h2>
        <select id="history-window" aria-label="{h(t('history'))}">
          <option value="24h">24h</option><option value="7d">7d</option><option value="30d">30d</option>
        </select></div><p class="info-line">{h(t('history_note'))}</p>
        <div class="chart-frame history-frame" id="history-frame" data-unit-k="{h(t('unit_kbit'))}" data-unit-m="{h(t('unit_mbit'))}" data-unit-g="{h(t('unit_gbit'))}" data-unit-b="{h(t('unit_bit'))}"
             data-avg="{h(t('chart_avg'))}" data-total="{h(t('chart_total'))}" data-lang="{h(lang)}">
        <div class="history-plot"><div class="chart-axis-y" aria-hidden="true"><span class="tick-max" data-tick="max"></span><span class="tick-mid" data-tick="mid"></span><span class="tick-zero" data-tick="zero">0</span></div>
        <svg id="history-chart" viewBox="0 0 620 190" preserveAspectRatio="none" role="img" aria-label="{h(t('history'))}">
        <path id="history-rx" fill="none" stroke="#f3a51e" stroke-width="2.7" vector-effect="non-scaling-stroke"/>
        <path id="history-tx" fill="none" stroke="#94a9c2" stroke-width="2.4" vector-effect="non-scaling-stroke"/>
        <line id="history-cursor" x1="0" x2="0" y1="8" y2="182" visibility="hidden"/></svg>
        <div class="chart-tip" id="history-tip" hidden></div></div>
        <div class="chart-axis-x" aria-hidden="true"><span id="history-from"></span><span id="history-mid"></span><span id="history-to"></span></div></div>
        <div class="graph-legend"><span><i class="legend-rx"></i>{h(t('chart_rx'))}</span><span><i class="legend-tx"></i>{h(t('chart_tx'))}</span>
        <span class="chart-note" id="history-note"></span></div>
        <p id="history-info" class="muted micro">{h(t('history_empty'))}</p>
        </section>'''
    def sort_head(key, label):
        # A button in each header: click sorts, a second click reverses; panel.js remembers the choice.
        return (f'<th aria-sort="none" data-sort-column="{key}"><button type="button" class="sort-button" data-sort-key="{key}">'
                f'<span>{h(label)}</span><svg class="sort-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="sort-up" d="M3 4.5 6 1.5l3 3"/><path class="sort-down" d="M3 7.5l3 3 3-3"/></svg></button></th>')
    rows = ''
    owners_known = owners_all()
    owner_names = {o['id']: o['name'] for o in owners_known}
    for c in state['clients']:
        st = c.get('stats', {})
        name = h(c['name'])
        encoded_name = quote(c['name'], safe='')
        active = bool(c['enabled'])
        base = f'/servers/{quote(state["interface"], safe="")}/clients/{encoded_name}'
        toggle = 'disable' if active else 'enable'
        traffic_total = int(st.get('received', 0) or 0) + int(st.get('sent', 0) or 0)
        group = c.get('group_name') or ''
        hs = int(st.get('handshake') or 0)
        is_online = bool(hs) and now_ts - hs <= 180
        flag_on = dict((
            ('online', is_online),
            ('never', not hs), ('stale', bool(c.get('config_stale'))),
            ('sub', bool(c.get('subscription'))), ('owner', bool(c.get('owner_id') or c.get('telegram_id'))),
            ('owner_limit', str(c.get('disabled_reason') or '').startswith('owner_')),
            ('expired', c.get('disabled_reason') == 'expired'), ('quota', c.get('disabled_reason') == 'quota'),
            ('schedule', bool(c.get('schedule'))), ('routing', bool(c.get('routing'))), ('shared', bool(c.get('shared_at'))),
            ('expiring', bool(c.get('expires_at')) and active and c['expires_at'] <= soon),
            ('recent', bool(hs) and now_ts - hs <= 86400), ('quota_near', quota_near(c))))
        flags = ' '.join(flag for flag, on in flag_on.items() if on)
        # Presence (is the tunnel up right now?) and access (is the client allowed?) are different questions.
        if hs:
            stamp = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(hs))
            last = (f'<small class="handshake" data-since="{hs}" title="{h(t("last_seen"))}: {h(stamp)}">'
                    f'{h(ago_text(lang, now_ts - hs))}</small>')
        else:
            last = f'<small class="handshake">{h(t("never"))}</small>'
        presence_cell = (f'<td><span class="presence-state {"is-online" if is_online else "is-offline"}"><i aria-hidden="true"></i>'
                         f'{h(t("online_now" if is_online else "offline_now"))}</span>{last}</td>')
        reason = ('filter_expired' if flag_on['expired'] else 'filter_quota' if flag_on['quota']
                  else 'schedule_off_note' if c.get('disabled_reason') == 'schedule'
                  else 'shared_off_note' if c.get('disabled_reason') == 'shared' else 'filter_shared' if flag_on['shared']
                  else 'owner_limit_note' if flag_on['owner_limit'] else 'filter_expiring' if flag_on['expiring'] else '')
        owner_name = owner_names.get(c.get('owner_id') or '', '')
        access_cell = (f'<td><span class="access-pill {"is-on" if active else "is-off"}">{h(t("access_on" if active else "access_off"))}</span>'
                       + (f'<small class="access-note{" is-warn" if reason in ("filter_shared", "shared_off_note") else ""}">{h(t(reason))}</small>' if reason else '')
                       + (f'<small class="config-stale" title="{h(t("config_stale_hint"))}">{icon("info",12)}{h(t("config_stale"))}</small>'
                          if c.get('config_stale') else '') + '</td>')
        # One main action (the .conf file) and the rest behind a menu: the row stays calm.
        actions = (f'<div class="action-group" role="group" aria-label="{h(t("actions"))}: {name}">'
                   f'<a class="btn btn-secondary btn-small" href="{base}/download" download aria-label="{h(t("download"))}: {name}">'
                   f'{icon("download",16)}{h(t("config_short"))}</a>'
                   f'<details class="row-menu"><summary class="action-icon" aria-label="{h(t("more_actions"))}: {name}">{icon("more",18)}</summary>'
                   f'<div class="row-menu-list">'
                   f'<a href="{base}">{icon("file",16)}{h(t("client_details"))}</a>'
                   f'<form method="post" action="{base}/{toggle}" class="inline">{csrf(request)}'
                   f'<button type="submit">{icon("pause" if active else "play",16)}{h(t("disable" if active else "enable"))}</button></form>'
                   f'<form method="post" action="{base}/delete" class="inline" data-confirm="{h(t("confirm_delete"))}">{csrf(request)}'
                   f'<button class="is-danger" type="submit">{icon("trash",16)}{h(t("delete"))}</button></form>'
                   '</div></details></div>')
        rows += (f'<tr class="client-row" data-name="{h(c["name"].lower())}" data-ip="{h(c["ip"])}" data-enabled="{int(active)}" '
                 f'data-group="{h(group)}" data-flags="{flags}" data-text="{h(" ".join(x for x in (group, owner_name, c.get("comment") or "") if x).lower())}" '
                 f'data-handshake="{hs}" data-traffic="{traffic_total}" data-presence="{"online" if is_online else "offline"}"><td><input class="peer-select" type="checkbox" form="bulk-delete-form" name="names" value="{name}" aria-label="{name}"></td><td class="client-name">'
                 # A dot on the client icon marks extra [Interface] lines (variant B chosen by the author).
                 + (f'<span class="client-icon has-extra" title="{h(t("extra_badge_hint"))}">{icon("server",16)}'
                    f'<span class="extra-dot" aria-hidden="true"></span><span class="sr-only">{h(t("extra_badge_hint"))}</span></span>'
                    if c.get('extra_lines') is True else icon("server",16))
                 + f'<span>{h(c["name"])}</span>'
                 + (f'<span class="group-chip">{h(group)}</span>' if group else '')
                 + (f'<a class="owner-chip" href="/owners/{h(c["owner_id"])}" title="{h(t("owner"))}">{icon("users",12)}{h(owner_name)}</a>'
                    if owner_name else '') + '</td>'
                 f'<td><code class="ip-pill">{h(c["ip"])}</code>'
                 f'<small class="peer-routes-compact">{h(c.get("routed_subnets", ""))}</small></td>'
                 + presence_cell + access_cell +
                 f'<td><span class="traffic mono">↓ {h(human_size(st.get("received",0)))} <span class="traffic-divider"></span> '
                 f'↑ {h(human_size(st.get("sent",0)))}</span></td>'
                 f'<td class="actions-cell">{actions}</td></tr>')

    if not rows:
        rows = (f'<tr><td colspan="7"><div class="empty-state">{icon("users",26)}'
                f'<strong>{h(t("no_clients"))}</strong><span>{h(t("no_clients_hint"))}</span>'
                '</div></td></tr>')
    def chip_matches(chip, c):
        on = bool(c.get('enabled'))
        online = bool(int(c.get('stats', {}).get('handshake') or 0)) and now_ts - int(c.get('stats', {}).get('handshake') or 0) <= 180
        return {'all': True, 'online': on and online, 'offline': on and not online, 'disabled': not on}[chip]
    chips = ''.join(
        f'<button type="button" class="filter-chip" data-client-chip="{chip}" aria-pressed="{"true" if chip == "all" else "false"}">'
        f'<span>{h(t("chip_" + chip))}</span><b>{sum(chip_matches(chip, c) for c in clients_all)}</b></button>'
        for chip in ('all', 'online', 'offline', 'disabled'))
    clients = f'''<section class="card clients-card" id="clients">
        <div class="section-title"><div><span class="section-overline">PEERS / ACCESS</span>
        <h2>{icon('users',20)}{h(t('clients'))}</h2>
        <p class="section-subtitle">{h(t('client_help'))}</p></div>
        <div class="clients-actions">
        <button type="button" class="btn btn-secondary" data-modal-open="batch-client-modal">{icon('users',16)}{h(t('batch_title'))}</button>
        <button type="button" class="btn btn-primary" data-modal-open="add-client-modal">{icon('plus',16)}{h(t('add_client'))}</button>
        </div></div>
        <div class="table-tools"><label class="table-search">{icon('search',16)}<input id="client-search" type="search" placeholder="{h(t('search_clients'))}" aria-label="{h(t('search_clients'))}"></label>
        <div class="filter-chips" role="group" aria-label="{h(t('status_filters'))}">{chips}</div>
        <div class="table-tools-more"><label class="table-filter"><span class="sr-only">{h(t('group'))}</span><select id="client-group-filter" aria-label="{h(t('group'))}">
          <option value="*">{h(t('group_all'))}</option>{''.join(f'<option value="{h(g)}">{h(g)}</option>' for g in sorted(set(groups_all)) if g)}
          <option value="">{h(t('group_none'))}</option></select></label>
        <label class="table-filter"><span class="sr-only">{h(t('filter_state'))}</span><select id="client-state-filter" aria-label="{h(t('filter_state'))}">
          {''.join(f'<option value="{key}">{h(t("filter_" + (key or "all")))}</option>' for key in ('', 'expiring', 'stale', 'quota_near', 'quota', 'expired', 'recent', 'sub', 'owner', 'schedule', 'routing', 'shared'))}
          </select></label>
        <span class="table-count mono" id="client-count" data-total="{len(clients_all)}" aria-live="polite">{len(clients_all)} {h('клиентов' if lang=='ru' else 'peers')}</span>
        <a class="btn btn-secondary btn-small" href="/servers/{h(state['interface'])}/export/clients.csv" download title="{h(t('export_csv_hint'))}">{icon('download',15)}{h(t('export_csv'))}</a></div></div>
        {bulk_notice(request, t)}
        <form id="bulk-enable-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names hidden>{csrf(request)}<input type="hidden" name="action" value="enable"></form>
        <form id="bulk-disable-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names hidden>{csrf(request)}<input type="hidden" name="action" value="disable"></form>
        <form id="bulk-delete-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-delete" data-confirm="{h(t('bulk_delete_confirm'))}">{csrf(request)}
        <div class="bulk-toolbar" id="bulk-toolbar" role="region" aria-label="{h(t('bulk_region'))}" hidden><span id="bulk-selection-count" aria-live="polite">{h(t('selected_count'))}: 0</span>
        <button type="submit" form="bulk-enable-form" class="btn btn-secondary btn-small" data-needs-selection disabled>{icon('play',15)}{h(t('bulk_enable'))}</button>
        <button type="submit" form="bulk-disable-form" class="btn btn-secondary btn-small" data-needs-selection disabled>{icon('pause',15)}{h(t('bulk_disable'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-extend-modal" data-needs-selection disabled>{icon('calendar',15)}{h(t('bulk_extend'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-limit-modal" data-needs-selection disabled>{icon('activity',15)}{h(t('bulk_limit'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-group-modal" data-needs-selection disabled>{icon('tag',15)}{h(t('bulk_group'))}</button>
        <button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-owner-modal" data-needs-selection disabled>{icon('users',15)}{h(t('owner'))}</button>
        <button id="bulk-extra-button" type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-extra-modal" data-needs-selection disabled>{icon('file',16)}{h(t('extra_bulk'))}</button>
        {'<button type="button" class="btn btn-secondary btn-small" data-modal-open="bulk-routing-modal" data-needs-selection disabled>' + icon('route',15) + h(t('bulk_routing')) + '</button>' if state.get('mode') == 'full' else ''}
        <button id="bulk-delete-button" type="submit" class="btn btn-danger btn-small" disabled>{icon('trash',16)}{h(t('bulk_delete'))}</button>
        <button type="button" class="bulk-clear" id="bulk-clear" aria-label="{h(t('selected_clear'))}" title="{h(t('selected_clear'))}">{icon('x',18)}</button></div></form>
        <div class="table-scroll"><table><thead><tr>
        <th><input type="checkbox" id="select-all-peers" aria-label="{h(t('select_all'))}"></th>{sort_head('name',t('name'))}{sort_head('ip',t('vpn_ip'))}{sort_head('presence',t('presence'))}{sort_head('status',t('access'))}
        {sort_head('traffic',t('traffic'))}<th class="actions-head">{h(t('actions'))}</th></tr></thead><tbody data-sortable-clients>{rows}</tbody></table></div>
        </section>

        <!-- Add client modal -->
        <dialog id="add-client-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('plus',20)}{h(t('add_client'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/client">{csrf(request)}
          <label class="field" for="client-name"><span>{h(t('client_name'))}</span>
          <input id="client-name" name="name" placeholder="{h(t('client_placeholder'))}"
          pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="32" required autofocus></label>
          <div class="peer-network-options">
            <label class="field" for="routed-subnets-new"><span>{h(t('peer_routes'))}</span>
            <textarea id="routed-subnets-new" name="routed_subnets" rows="2" placeholder="192.168.50.0/24"></textarea>
            <small>{h(t('peer_routes_hint'))}</small></label>
            <div class="fields-grid">
              {form_field('comment','',t('comment'),required=False,field_id='new-comment')}
              {expiry_field('', 'new-expires', lang)}
              {form_field('quota_gib','0',t('quota'),required=False,field_id='new-quota')}
              {owner_select(owners_known, '', 'new-owner', lang)}
              {policy_extra_fields({'_lang':lang, '_groups':groups_all}, 'new')}
            </div>
            <label class="check-field"><input type="checkbox" name="owner_export" value="1"><span>{h(t('owner_export'))}</span></label>
            {cps_block('new', *mask_defaults(state), lang)}
          </div>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('plus',16)}{h(t('add_client_submit'))}</button></div>
          </form>
          </div>
        </dialog>

        <!-- Extend / quota for the selected clients -->
        <dialog id="bulk-extend-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('calendar',20)}{h(t('bulk_extend_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="extend">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field" for="bulk-extend-days"><span>{h(t('bulk_extend_days'))}</span>
          <input id="bulk-extend-days" name="days" type="number" inputmode="numeric" min="1" max="3650" value="30" required list="bulk-extend-presets"></label>
          <datalist id="bulk-extend-presets"><option value="7"><option value="30"><option value="90"><option value="365"></datalist>
          <p class="info-line">{h(t('bulk_extend_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>
        <dialog id="bulk-limit-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('activity',20)}{h(t('bulk_limit_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="limit">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field" for="bulk-limit-gib"><span>{h(t('quota'))}</span>
          <input id="bulk-limit-gib" name="quota_gib" type="number" inputmode="decimal" min="0" max="100000" step="any" value="50" required></label>
          <p class="info-line">{h(t('bulk_limit_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        <dialog id="bulk-group-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('tag',20)}{h(t('bulk_group_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="group">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {group_field('', 'bulk', lang, groups_all)}
          <p class="info-line">{h(t('bulk_group_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        <dialog id="bulk-owner-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('users',20)}{h(t('bulk_owner_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-action" data-bulk-names>{csrf(request)}
          <input type="hidden" name="action" value="owner">
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {owner_select(owners_known, '', 'bulk-owner', lang)}
          <p class="info-line">{h(t('bulk_owner_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>

        {bulk_routing_modal(request, state, t)}

        <!-- Extra [Interface] lines for the selected clients -->
        <dialog id="bulk-extra-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('file',20)}{h(t('extra_bulk_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form id="bulk-extra-form" class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-extra" data-bulk-names>{csrf(request)}
          <p class="info-line">{h(t('extra_bulk_hint'))}</p>
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          {extra_lines_block('bulk', '', t)}
          <fieldset class="extra-mode"><legend class="sr-only">{h(t('extra_bulk'))}</legend>
          <label class="check-field"><input type="radio" name="mode" value="replace" checked><span>{h(t('extra_mode_replace'))}</span></label>
          <label class="check-field"><input type="radio" name="mode" value="append"><span>{h(t('extra_mode_append'))}</span></label>
          <small>{h(t('extra_mode_hint'))}</small></fieldset>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('extra_bulk_save'))}</button></div>
          </form>
          </div>
        </dialog>

        <!-- Batch create modal -->
        <dialog id="batch-client-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('users',20)}{h(t('batch_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" data-batch-download method="post" action="/servers/{h(state['interface'])}/clients/batch">{csrf(request)}
          <p class="info-line">{h(t('batch_hint'))}</p>
          <div class="fields-grid">
            <label class="field" for="batch-prefix"><span>{h(t('batch_prefix'))}</span>
            <input id="batch-prefix" name="prefix" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="27" required></label>
            {form_field('count','5',t('batch_count'),field_id='batch-count')}
            {form_field('start','1',t('batch_start'),field_id='batch-start')}
            {expiry_field('', 'batch-expires', lang)}
            {form_field('quota_gib','0',t('quota'),required=False,field_id='batch-quota')}
            {policy_extra_fields({'_lang':lang, '_groups':groups_all}, 'batch')}
          </div>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('download',16)}{h(t('batch_create'))}</button></div>
          </form>
          </div>
        </dialog>'''
    current=selected_server(request)
    def server_row(x):
        """One server: what it is on the left, its state and actions on the right, on one line;
        deleting goes through the ⋯ menu and a dialog where the name is typed."""
        iface, up = x['interface'], bool(x['running'])
        toggle = (f'<form method="post" action="/server/{h(iface)}/{"stop" if up else "start"}" class="inline">{csrf(request)}'
                  f'<button class="btn btn-secondary btn-small" type="submit">{icon("pause" if up else "play",15)}'
                  f'{h(t("server_stop" if up else "server_start"))}</button></form>' if 'clients' in x else '')
        menu = (f'<details class="instance-action-menu opens-down"><summary aria-label="{h(t("more_actions"))}: {h(iface)}">{icon("more",18)}</summary>'
                f'<div class="instance-action-dropdown"><button type="button" class="danger-action" data-modal-open="delete-server-{h(iface)}">'
                f'{icon("trash",16)}{h(t("server_remove"))}…</button></div></details>')
        dialog = (f'<dialog id="delete-server-{h(iface)}" class="awg-modal awg-modal-small">'
                  f'<div class="modal-header"><h2>{icon("trash",20)}{h(t("server_remove"))} <span class="mono">{h(iface)}</span></h2>'
                  f'<button type="button" class="icon-btn modal-close" aria-label="{h(t("close_window"))}">{icon("x",20)}</button></div>'
                  f'<div class="modal-body"><form method="post" action="/server/{h(iface)}/delete" class="add-client-form">{csrf(request)}'
                  f'<p class="info-line">{icon("alert",14)}<span>{h(t("server_remove_confirm"))}</span></p>'
                  f'<label class="field"><span>{h(t("server_remove_type"))}: <b class="mono">{h(iface)}</b></span>'
                  f'<input class="mono" type="text" name="confirm" required autocomplete="off" spellcheck="false" '
                  f'pattern="{h(iface)}" placeholder="{h(iface)}"></label>'
                  f'<div class="modal-footer"><button class="btn btn-danger" type="submit">{icon("trash",16)}{h(t("server_remove"))}</button></div>'
                  f'</form></div></dialog>')
        return (f'<div class="server-row{" is-current" if iface == current else ""}">'
                f'<div class="server-row-main"><span class="instance-nav-status {"is-up" if up else "is-down"}" aria-hidden="true"></span>'
                f'<div><strong>{h(iface)}</strong><small class="mono">{h(x["subnet"])} · UDP {h(x["port"])} · '
                f'{h(t("server_peers").format(n=x.get("clients", 0)))}'
                f'{(" · " + h(t("split"))) if x.get("mode") == "split" else ""}</small></div></div>'
                f'<span class="pill pill-{"running" if up else "stopped"}">{h(t("vpn_running" if up else "vpn_stopped"))}</span>'
                f'<div class="server-row-actions"><a class="btn btn-secondary btn-small" href="/server/{h(iface)}">{h(t("server_switch"))}</a>'
                f'{toggle}{menu}</div></div>{dialog}')
    options = ''.join(server_row(x) for x in instances)
    servers_html=f'''<section class="card instances-card" id="servers"><div class="section-title"><div>
        <span class="section-overline">SERVERS / INSTANCES</span><h2>{icon('server',20)}{h(t('server_instances'))}</h2>
        <p class="section-subtitle">{h(t('new_server_hint'))}</p></div>
        <button type="button" class="btn btn-primary" data-modal-open="create-server-modal">{icon('plus',16)}{h(t('new_server'))}</button></div>
        <div class="server-list">{options}</div></section>
        <dialog id="create-server-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('plus',20)}{h(t('new_server'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form method="post" action="/server/create" class="add-client-form new-instance-form">{csrf(request)}
          <p class="info-line">{h(t('new_server_note'))}</p>
          <div class="fields-grid">
          {form_field('interface','awg1',t('server_name'),field_id='create-interface')}
          {form_field('subnet','10.77.20.0/24',t('server_subnet'),field_id='create-subnet')}
          <label class="check-field random-subnet"><input type="checkbox" name="random_subnet" value="1" data-random-subnet="create-subnet">
          <span>{h(t('random_subnet'))}</span></label>
          {form_field('endpoint',state['endpoint'],t('public_endpoint'),field_id='create-endpoint')}
          {form_field('port','51821',t('server_port'),field_id='create-port')}
          {form_field('mtu','1280',t('mtu_label'),field_id='create-mtu')}
          {form_field('dns',state['dns'],t('client_dns'),t('client_dns_hint'),field_id='create-dns')}
          {uplink_field(_default_uplink() or state.get('uplink', ''), t, 'create-uplink')}</div>
          {mode_choice('full', t, 'create')}
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('plus',16)}{h(t('new_server'))}</button></div>
          </form></div></dialog>'''

    fields = ''.join([
        form_field('endpoint', state['endpoint'], t('public_endpoint')),
        form_field('endpoint_domain', state.get('endpoint_domain', ''), t('domain_label'), t('domain_help'), required=False),
        switch_field('use-domain', 'use_domain', 'dom', state, lang, order=('off', 'on')),
        form_field('port', state['port'], t('server_port')),
        form_field('mtu', state['mtu'], t('mtu_label')),
        form_field('dns', state['dns'], t('client_dns'), t('client_dns_hint')),
        switch_field('client-to-client', 'client_to_client', 'c2c', state, lang),
        switch_field('host-access', 'host_access', 'host', state, lang),
        switch_field('mss-clamp', 'mss_clamp', 'mss', state, lang, order=('off', 'on')),
        *([switch_field('private-access', 'private_access', 'private', state, lang),
           switch_field('ipv6-block', 'ipv6_block', 'ipv6', state, lang, order=('off', 'on'))]
          if state.get('mode') == 'full' else []),
    ])
    obf=state.get('obfuscation') or {}
    obf_labels={key:key for key in OBF_EDIT_FIELDS}
    obf_inputs=''.join(form_field(key, obf.get(key,''), obf_labels[key], required=(key not in ('RekeyAfterTime','RekeyTimeout','RejectAfterTime','KeepaliveTimeout','MaxHandshakeAttempts')))
                       for key in OBF_EDIT_FIELDS if key not in ('RandomTrailers','DisableCookies'))
    obf_inputs+=''.join('<label class="field"><span>'+h(key)+'</span><select name="'+key+'">'
             +''.join('<option value="'+val+'" '+('selected' if obf.get(key,'on')==val else '')+'>'
             +val+'</option>' for val in ('on','off'))+'</select></label>'
             for key in ('RandomTrailers','DisableCookies'))
    static_headers = [str(obf.get(f'H{n}','')) for n in range(1,5)] == ['1','2','3','4']
    static_warning = (f'<p class="obf-static-warning" role="alert">{icon("info",16)}{h(t("obf_static_warning"))}</p>'
                      if static_headers else '')
    advanced=f'''<section class="advanced-box" id="obfuscation"><h3>{icon('settings',16)}{h(t('advanced'))}</h3>
          <p class="info-line">{h(t('advanced_hint'))}</p>{static_warning}
          <div class="obf-generate-controls"><button class="btn btn-secondary" id="generate-obf" type="button">{icon('restart',16)}{h(t('generate'))}</button>
          <label class="obf-timing-switch"><input type="checkbox" id="generate-timings"><span>{'Генерировать тайминги AWG 3.1' if lang=='ru' else 'Generate AWG 3.1 timing ranges'}</span></label></div>
          <p class="obf-help">{'По умолчанию тайминги остаются пустыми; включайте только при необходимости. Изменения применятся после сохранения сервера.' if lang=='ru' else 'Timings remain unset by default. Enable only when needed; save the server to apply changes.'}</p>
          <div class="fields-grid" id="obfuscation-fields">{obf_inputs}</div></section>'''
    saved_notice = (f'<div class="settings-success" role="status">{icon("check",20)}'
                    f'<div><strong>{h(t("settings_saved"))}</strong><p>{h(t("settings_saved_hint"))}</p></div>'
                    f'<a class="btn btn-secondary btn-small" href="/servers/{h(state["interface"])}/clients">{h(t("clients"))}</a></div>'
                    if request.query_params.get('saved') == '1' else '')
    domain_warning = request.query_params.get('domain', '')
    if domain_warning in ('unresolved', 'mismatch') and state.get('endpoint_domain'):
        seen = [a for a in request.query_params.get('seen', '').split(',') if re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', a)][:4]
        key = 'dom_warn_mismatch_seen' if domain_warning == 'mismatch' and seen else 'dom_warn_' + domain_warning
        saved_notice += (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>'
                         f'{h(t(key).format(d=state["endpoint_domain"], ip=state["endpoint"], seen=", ".join(seen)))}</span></p>')
    settings = f'''{saved_notice}{split_notice(state, t, link=False)}<section class="card settings-card" id="settings">
        <form method="post" action="/settings" data-confirm="{h(t('confirm_restart'))}">{csrf(request)}
        <div class="config-group-header"><div><h2>{h('Подключение' if lang=='ru' else 'Connection')}</h2>
        <p>{h('Параметры только этого VPN-интерфейса' if lang=='ru' else 'Settings for this VPN instance only')}</p></div></div>
        <div class="fields-grid config-fields">{fields}</div>
        <section class="server-mode-box" id="server-mode" data-mode-box data-mode="{h(state.get('mode', 'full'))}" data-uplink="{h(state.get('uplink', ''))}"><h3>{icon('route',16)}{h(t('server_routing_title'))}</h3>
          {mode_choice(state.get('mode', 'full'), t, 'settings')}
          <div class="fields-grid">{uplink_field(state.get('uplink', ''), t, 'settings-uplink')}</div>
          <p class="info-line">{icon('info',14)}<span>{h(t('mode_change_note'))}</span></p></section>{advanced}
        <div class="config-savebar"><span>{icon('info',16)}{h(t('settings_hint'))}</span>
        <button class="btn btn-primary" type="submit">{icon('check',18)}{h(t('save_restart'))}</button></div>
        </form></section>''' + rotation_card(request, state, t) + routing_templates_card(request, state, t, lang) \
        + routing_services_card(request, state, t)
    section_titles={'overview':t('server_home'), 'clients':t('server_clients'),
                    'monitoring':t('server_monitor'), 'settings':t('server_settings'),
                    'servers':t('all_servers')}
    if section not in section_titles: raise HTTPException(404)
    # Each route renders only its own section, never an anchor in a giant dashboard.
    section_html={'overview':head.split('<section class="card graph-card"')[0]+'</div>',
                  'clients':clients, 'monitoring':head[head.index('<section class="card graph-card"'):]+history_html,
                  'settings':settings, 'servers':servers_html}[section]
    if section=='overview':
        details = [
            (t('subnet'),state['subnet']),
            (t('udp_port'),str(state['port'])),
            (t('public_endpoint'),state['endpoint']),
            *([(t('dom_in_configs'), state['client_host'])] if state.get('client_host', state['endpoint']) != state['endpoint'] else []),
            ('MTU',str(state['mtu'])),
            (t('client_dns'),state['dns']),
            (t('mode'),t('full' if state['mode']=='full' else 'split')),
            *([(t('server_uplink'), state.get('uplink', ''))] if state['mode'] == 'full' and state.get('uplink') else []),
        ]
        details_html=''.join(f'<div class="server-detail"><dt>{h(label)}</dt><dd>{h(value)}</dd></div>' for label,value in details)
        silent = (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(t("watch_silent_overview"))} '
                  f'<a href="/servers/{h(state["interface"])}/settings#rotation">{h(t("watch_what_now"))}</a></span></p>'
                  if (state.get('watch') or {}).get('state') == 'silent' else '')
        silent += split_notice(state, t)
        try: overview = control(request, 'overview')
        except RuntimeError: overview = {}
        section_html=silent+f'''<div class="server-home-grid">
          {status_card(request, state, t, lang, clients_all, connected_count, total_rx + total_tx, friendly_size, overview)}
          <section class="card server-connection-card"><div class="server-home-top"><h2>{h('Подключение' if lang=='ru' else 'Connection')}</h2>
            <a class="quiet-link" href="/servers/{h(state['interface'])}/settings">{h(t('server_settings'))}{icon('chevron-right',15)}</a></div>
            <dl class="server-details">{details_html}</dl>
            <form method="post" action="/servers/{h(state['interface'])}/probe" class="probe-form">{csrf(request)}
            <small>{h(t('probe_hint'))}</small>
            <button class="btn btn-secondary btn-small" type="submit" data-busy-text="{h(t('probe_running'))}">{icon('activity',15)}{h(t('probe_button'))}</button></form>
          </section></div>{overview_second_row(request, state, t, overview, friendly_size)}'''
    if section=='monitoring':
        section_html = '<div class="server-monitor-stack">' + head[head.index('<section class="card graph-card"'):head.rfind('</section></div>')+10] + history_html + '</div>'
    return page(section_titles[section], section_html, request)


@app.get('/servers')
def servers_page(request: Request):
    require_auth(request)
    return server_content(request, 'servers')


@app.get('/servers/{interface}')
def server_shortcut(request: Request, interface: str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return RedirectResponse(f'/servers/{interface}/overview', status_code=303)


@app.get('/servers/{interface}/{section}')
def server_page(request: Request, interface: str, section: str):
    require_auth(request)
    if section not in ('overview','clients','monitoring','settings') or not SERVER_RE.fullmatch(interface):
        raise HTTPException(404)
    if interface not in [x['interface'] for x in server_list()]: raise HTTPException(404)
    return server_content(request, section)


def _dashboard_plot(name, title, subtitle='', height=144, ru=True, toolbar=True):
    'Accessible inline SVG with real series populated by panel.js.'
    # name is either validated awgN or the fixed prefix 'wan'.
    assert name=='wan' or SERVER_RE.fullmatch(name)
    gid='dash-fill-'+name
    heading=(f'<div class="dash-plot-toolbar"><div><strong>{h(title)}</strong><small>{h(subtitle)}</small></div></div>'
             if toolbar else '')
    return f'''<div class="dash-plot" data-plot="{name}">
      {heading}
      <div class="dash-plot-area">
        <svg viewBox="0 0 680 {height}" preserveAspectRatio="none" role="img" aria-label="{h(title)}">
          <defs><linearGradient id="{gid}-rx" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f8b444" stop-opacity=".30"/><stop offset="100%" stop-color="#f8b444" stop-opacity="0"/></linearGradient>
          <linearGradient id="{gid}-tx" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#8fb4ff" stop-opacity=".22"/><stop offset="100%" stop-color="#8fb4ff" stop-opacity="0"/></linearGradient></defs>
          <path class="dash-grid" d="M0 28H680 M0 67H680 M0 106H680"/>
          <path data-area="rx" fill="url(#{gid}-rx)"/>
          <path data-area="tx" fill="url(#{gid}-tx)"/>
          <path data-line="rx" class="dash-line dash-line-rx"/>
          <path data-line="tx" class="dash-line dash-line-tx"/>
          <line data-cursor x1="0" x2="0" y1="8" y2="{height-12}" class="dash-cursor" visibility="hidden"/>
        </svg>
        <div class="dash-chart-empty" data-chart-empty>{'Сбор данных…' if subtitle!='Traffic history' else 'Collecting data…'}</div>
        <div class="dash-chart-tip" data-chart-tip hidden></div>
      </div>
      <div class="dash-chart-foot"><span data-time-left>{'−15м' if ru else '−15m'}</span><span data-chart-peak>{'Пик' if ru else 'Peak'}: —</span><span data-time-right>{'Сейчас' if ru else 'Now'}</span></div>
    </div>'''


@app.get('/')
def infrastructure_overview(request: Request):
    if not logged(request): return RedirectResponse('/login')
    lang=lang_of(request);t=lambda k:tr(lang,k)
    ru=lang=='ru'
    servers=[x for x in server_list() if SERVER_RE.fullmatch(x.get('interface',''))]
    online=sum(bool(x.get('running')) for x in servers)
    total_clients=sum(int(x.get('clients',0)) for x in servers)
    tx_label='Отправлено' if ru else 'Sent'
    rx_label='Получено' if ru else 'Received'
    dash_metric=lambda key,title,value_title,detail: f'''<article class="host-kpi" data-kpi="{key}" data-level="">
      <div class="host-kpi-heading"><span>{h(title)}</span><span class="kpi-level" data-kpi-level></span></div>
      <div class="host-kpi-value" id="host-{key}">—</div>
      <div class="host-kpi-detail" id="host-{key}-detail">{h(detail)}</div>
      <svg viewBox="0 0 280 100" preserveAspectRatio="none" class="host-kpi-chart" aria-hidden="true">
        <path d="M0 50H280" class="host-kpi-half"/><path data-kpi-area="{key}"/><path data-kpi-line="{key}"/></svg></article>'''
    cards=''.join(dash_metric(key,title,title,detail) for key,title,detail in [
       ('cpu','Процессор' if ru else 'CPU','Логические ядра' if ru else 'Logical cores'),
       ('ram','Память' if ru else 'RAM','Оперативная память' if ru else 'System memory'),
       ('swap','Подкачка' if ru else 'SWAP','Использование подкачки' if ru else 'Swap usage'),
       ('disk','Диск' if ru else 'DISK','Корневая файловая система' if ru else 'Root filesystem')])
    traffic=_dashboard_plot('wan','Трафик внешнего интерфейса' if ru else 'Uplink traffic',
                            'WAN · RX / TX',174,ru=ru,toolbar=False)
    down=[x['interface'] for x in servers if not x.get('running')]
    if not servers:
        state,status_title,status_sub=('idle','Серверов пока нет' if ru else 'No servers yet',
            'Создайте первый сервер на странице «Серверы».' if ru else 'Create the first server on the Servers page.')
    elif down:
        state,status_title,status_sub=('warn','Нужно внимание' if ru else 'Needs attention',
            ('Остановлен: ' if ru else 'Stopped: ')+', '.join(down)+'.')
    else:
        state,status_title,status_sub=('ok','Всё работает' if ru else 'All good',
            'Все серверы запущены.' if ru else 'All servers are running.')
    def period_button(key,label):
        on=key=='15m'
        cls=' class="is-active"' if on else ''
        pressed='true' if on else 'false'
        return f'<button type="button" data-period="{key}"{cls} aria-pressed="{pressed}">{label}</button>'
    periods=''.join(period_button(key,label) for key,label in
                    (('5m','5м' if ru else '5m'),('15m','15м' if ru else '15m'),('1h','1ч' if ru else '1h')))
    status=f'''<section class="fleet-status" data-state="{state}" data-servers-up="{online}" data-servers-total="{len(servers)}"
        data-clients-total="{total_clients}" aria-label="{'Сводка состояния' if ru else 'Status summary'}">
      <div class="fleet-status-main" role="status">
        <span class="fleet-status-mark" aria-hidden="true"><i></i></span>
        <div><h2 id="fleet-title">{h(status_title)}</h2><p id="fleet-sub">{h(status_sub)}</p></div></div>
      <dl class="fleet-facts">
        <div><dt>{'Серверы' if ru else 'Servers'}</dt><dd id="fleet-servers">{online} {'из' if ru else 'of'} {len(servers)}</dd></div>
        <div><dt>{'Клиенты онлайн' if ru else 'Clients online'}</dt><dd id="fleet-clients">— {'из' if ru else 'of'} {total_clients}</dd></div>
        <div><dt>{'Нагрузка' if ru else 'Load'}</dt><dd id="fleet-load">—</dd></div></dl>
      <div class="fleet-controls">
        <div class="period-switch" role="group" aria-label="{'Период графиков' if ru else 'Chart period'}" data-period-switch>{periods}</div>
        <span class="infra-pulse"><i></i>{'Автообновление 5 с' if ru else 'Live · 5 s'}</span></div>
    </section>'''
    host=f'''{status}<div class="infra-section-head"><h2>{'Система' if ru else 'System'}</h2></div>
      <div class="host-kpi-grid">{cards}</div>
      <div class="host-chart-grid"><section class="host-traffic-panel">
        <div class="host-panel-head"><div><span class="host-panel-eyebrow">{'СЕТЬ / ВНЕШНИЙ ИНТЕРФЕЙС' if ru else 'NETWORK / WAN'}</span>
          <h3>{'Скорость трафика хоста' if ru else 'Host traffic speed'}</h3></div>
          <div class="dash-live-legend"><span><i class="dash-dot rx"></i>{'Получение' if ru else 'Download'} <b id="wan-rx-rate">—</b></span>
          <span><i class="dash-dot tx"></i>{'Отправка' if ru else 'Upload'} <b id="wan-tx-rate">—</b></span></div></div>
        {traffic}
        <div class="host-network-totals"><div><small>{rx_label}</small><strong id="wan-rx-total">—</strong></div>
          <div><small>{tx_label}</small><strong id="wan-tx-total">—</strong></div>
          <div><small>{'Сетевой интерфейс' if ru else 'Uplink'}</small><strong id="wan-interface">—</strong></div></div>
      </section>
      <section class="host-connections-panel"><div class="host-panel-head"><div><span class="host-panel-eyebrow">{'СЕТЬ / СОЕДИНЕНИЯ' if ru else 'NETWORK / SOCKETS'}</span>
        <h3>{'Соединения' if ru else 'Connections'}</h3></div></div>
        <strong class="host-connections-number" id="host-sockets-total">—</strong>
        <span class="host-submetric">{'TCP + UDP сокеты' if ru else 'TCP + UDP sockets'}</span>
        <div class="host-socket-split"><div><i class="dash-dot tx"></i> TCP <b id="host-tcp">—</b></div>
        <div><i class="dash-dot rx"></i> UDP <b id="host-udp">—</b></div></div>
        <svg class="socket-trend" viewBox="0 0 280 116" preserveAspectRatio="none" role="img" aria-label="{'Количество сокетов' if ru else 'Socket count'}">
          <path d="M0 30H280 M0 67H280 M0 103H280" class="dash-grid"/>
          <path data-socket-area></path><path data-socket-line></path></svg>
        <div class="socket-panel-foot">{'TCP: установленные; UDP: сокеты' if ru else 'TCP: established; UDP: sockets'}</div>
        <div class="host-network-totals"><div><small>{'Время работы ОС' if ru else 'OS uptime'}</small><strong id="host-uptime">—</strong></div>
          <div><small>{'Панель · RAM' if ru else 'Panel · RAM'}</small><strong id="host-panel-ram">—</strong></div></div>
      </section></div>'''
    instance_cards=[]
    for info in servers:
        iface=info['interface'];running=bool(info.get('running'))
        count=int(info.get('clients') or 0)
        graph=_dashboard_plot(iface,'Скорость RX / TX' if ru else 'RX / TX speed',
                               'Данные каждого экземпляра' if ru else 'Per-instance traffic',144,ru=ru)
        confirm=('Перезапустить '+iface+'? Клиенты временно отключатся.' if ru else 'Restart '+iface+'? Clients will disconnect briefly.')
        stop_confirm=('Остановить '+iface+'? Все его клиенты потеряют VPN-соединение.' if ru else 'Stop '+iface+'? Its clients will disconnect.')
        action=('stop' if running else 'start')
        action_label=('Остановить' if running else 'Запустить') if ru else ('Stop' if running else 'Start')
        card=f'''<article class="instance-dashboard" data-awg-instance="{h(iface)}">
          <header class="instance-dash-heading"><div class="instance-heading-main">
            <span class="instance-emblem">{icon('server',22)}</span>
            <div><h3>{h(iface)}</h3><p class="instance-dash-meta"><span>{h(info.get('subnet',''))}</span>
              <span>UDP {h(info.get('port',''))}</span></p></div></div>
            <span class="instance-state {'up' if running else 'down'}" data-instance-state><i></i>{'Запущен' if running and ru else 'Running' if running else 'Остановлен' if ru else 'Stopped'}</span></header>
          <div class="instance-speed-row">
            <div><small><i class="dash-dot rx"></i>{'Получение' if ru else 'Download'}</small><strong id="{iface}-rx-rate">—</strong></div>
            <div><small><i class="dash-dot tx"></i>{'Отправка' if ru else 'Upload'}</small><strong id="{iface}-tx-rate">—</strong></div>
            <div><small>{'Онлайн / всего' if ru else 'Online / total'}</small><div class="instance-online"><strong id="{iface}-connected">— / {count}</strong><span class="presence" id="{iface}-presence" role="img" hidden></span></div></div>
          </div>{graph}
          <div class="instance-bottom-metrics"><div><span>{rx_label}</span><strong id="{iface}-rx-total">—</strong></div>
            <div><span>{tx_label}</span><strong id="{iface}-tx-total">—</strong></div>
            <div><span>{'Время работы' if ru else 'Uptime'}</span><strong id="{iface}-uptime">—</strong></div></div>
          <footer class="instance-dash-actions">
            <a class="btn btn-primary btn-small" href="/servers/{iface}/overview">{'Управление' if ru else 'Manage'}</a>
            <a class="btn btn-secondary btn-small" href="/servers/{iface}/clients">{'Клиенты' if ru else 'Clients'}</a>
            <a class="btn btn-secondary btn-small" href="/servers/{iface}/settings">{'Настройки' if ru else 'Settings'}</a>
            <details class="instance-action-menu"><summary aria-label="{'Операции с сервером' if ru else 'Server actions'}" title="{'Операции с сервером' if ru else 'Server actions'}">{icon('more',18)}</summary>
             <div class="instance-action-dropdown">'''
        if running:
            card+=f'''<form method="post" action="/server/{iface}/restart" data-confirm="{h(confirm)}">{csrf(request)}
                <button type="submit">{icon('restart',16)}{'Перезапустить' if ru else 'Restart'}</button></form>'''
        card+=f'''<form method="post" action="/server/{iface}/{action}" data-confirm="{h(stop_confirm if running else '')}">{csrf(request)}
                <button type="submit" class="{'danger-action' if running else ''}">{h(action_label)}</button></form></div></details>
          </footer></article>'''
        instance_cards.append(card)
    if not servers:instance_cards.append('<div class="infra-empty">'+h('Серверов пока нет' if ru else 'No servers yet')+'</div>')
    content=f'''<div class="infrastructure-dashboard" data-dashboard="host">
       {host}<div class="infra-section-head instances-title"><div><h2>{'Экземпляры AWG' if ru else 'AWG instances'}</h2>
         <span>{len(servers)} {'серверов' if ru else 'servers'}</span></div>
         <a class="quiet-link" href="/servers">{'Управление серверами' if ru else 'Manage servers'}{icon('chevron-right',16)}</a></div>
       <div class="instance-dash-grid">{''.join(instance_cards)}</div>
       </div>'''
    return page(t('global_overview'),content,request)


@app.post('/settings')
@app.post('/servers/{interface}/settings')
async def settings(request: Request, interface: str = ''):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    payload={k: str(form[k]) for k in ('endpoint','endpoint_domain','use_domain','port','mtu','dns','client_to_client','private_access','ipv6_block','host_access','mss_clamp','mode','uplink') if k in form}
    payload.update({k: str(form[k]) for k in OBF_EDIT_FIELDS if k in form})
    try:
        result = control(request,'settings',payload)
        changed = int((result or {}).get('configs_changed', 0) or 0)
        audit_event('server_settings_changed', selected_server(request) + (f': {changed} client configurations changed' if changed else ''))
    except RuntimeError as exc:
        return error_page(request,tr(lang,'settings_error'),exc)
    warning = str((result or {}).get('domain_warning') or '')
    suffix = f'&domain={warning}' if warning in ('unresolved', 'mismatch') else ''
    seen = [a for a in (result or {}).get('domain_seen') or [] if re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', str(a))][:4]
    if warning == 'mismatch' and seen: suffix += '&seen=' + ','.join(seen)
    return RedirectResponse(f'/servers/{selected_server(request)}/settings?saved=1{suffix}',status_code=303)

@app.post('/client')
@app.post('/servers/{interface}/clients')
async def create(request: Request, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf',''))
    payload = {'name':str(data.get('name','')),
               'comment':str(data.get('comment','')),
               'expires_at':str(data.get('expires_at','')),
               'traffic_limit_bytes':gib_bytes(data.get('quota_gib','0')),
               **owner_choice(data),
               'owner_export':data.get('owner_export')=='1',
               **policy_extras(data),
               'routed_subnets':str(data.get('routed_subnets','')),
               'i_enabled':'1' if data.get('i_enabled')=='1' else '0',
               **{f'i{n}':str(data.get(f'i{n}','')) for n in range(1,6)}}
    try:
        result = control(request, 'add', payload)
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'create_error'), exc)
    audit_event('client_added',f"{selected_server(request)}/{result['name']}")
    return RedirectResponse(scoped_client(request, result['name']), status_code=303)


@app.post('/servers/{interface}/clients/batch')
async def create_batch(request: Request, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf',''))
    payload = {'prefix':str(data.get('prefix','')).strip(), 'count':str(data.get('count','')), 'start':str(data.get('start','1')),
               'expires_at':str(data.get('expires_at','')), 'traffic_limit_bytes':gib_bytes(data.get('quota_gib','0')),
               **policy_extras(data)}
    try: result = control(request, 'add-batch', payload)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'create_error'), exc)
    created = result['clients']
    audit_event('client_added', f"{selected_server(request)}/{created[0]['name']}..{created[-1]['name']} ({len(created)})")
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for item in created:
            archive.writestr(item['name'] + '.conf', item['config'])
    return Response(buffer.getvalue(), media_type='application/zip', headers={
        'Content-Disposition': f'attachment; filename="{payload["prefix"]}-{len(created)}-clients.zip"',
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


def gib_bytes(raw):
    try:
        value=float(raw)
        if not 0<=value<=100000 or not (value < float('inf')):
            raise ValueError()
    except (ValueError,TypeError):
        raise HTTPException(422,detail='Invalid quota (GiB)') from None
    return int(value*1024**3)


def gib_format(value):
    return f'{int(value or 0)/1024**3:.3f}'.rstrip('0').rstrip('.') if value else '0'


def build_client_link(obj, name):
    # The controller supplies only the one requested peer's data after auth.
    # The link carries the configuration without the admin's awg-quick lines.
    return build_vpn_uri(obj.get('link_config') or obj['config'], name=name, server_ip=obj['server_ip'],
                         subnet=obj['subnet'], client_public_key=obj['client_public_key'])


@app.get('/client/{name}')
@app.get('/servers/{interface}/clients/{name}')
def detail(request: Request, name: str, interface: str = ''):
    require_auth(request)
    lang = lang_of(request)
    try:
        obj = control(request,'download', {'name': name})
    except RuntimeError as exc:
        return error_page(request, tr(lang, 'not_available'), exc, status_code=404)
    name_url = quote(name, safe='')
    t = lambda key: tr(lang,key)
    long_cps_warning = f'''<p class="cps-warning">{'Длинная сигнатура I1 может превышать размер QR или MTU. В таком случае используйте .conf или AmneziaVPN Link как текст и проверьте UDP-фрагментацию.' if lang=='ru' else 'Long I1 signatures may exceed QR capacity or UDP MTU. Use the .conf or a text link, and check UDP fragmentation.'}</p>'''
    try:
        share_uri = build_client_link(obj, name)
    except (ValueError, KeyError, TypeError):
        share_uri = None
    safe_name = h(name)
    config = obj['config']
    qr_conf = f'/client/{name_url}/qr?mode=conf'
    qr_vpn = f'/client/{name_url}/qr?mode=vpn'
    qr_conf_available = len(config.encode('utf-8')) <= 2400
    qr_vpn_available = bool(share_uri and len(share_uri.encode('utf-8')) <= 2400)
    # The tab is deliberately disabled rather than inventing a URI for old
    # controllers that do not return a client's public key.
    link_contents = (f'''<div class="cfgx-grid"><figure class="qr-frame">
          {f'<img alt="{h(t("share_link_tab"))} QR" loading="lazy" src="{qr_vpn}">' if qr_vpn_available else f'<p class="qr-too-large">{h(t("qr_overflow"))}</p>'}
          {f'<figcaption><a class="btn btn-secondary btn-small" href="{qr_vpn}&amp;download=1">{h(t("save_qr"))}</a></figcaption>' if qr_vpn_available else ''}
          </figure><div class="cfgx-text-col"><p class="info-line">{h(t('vpn_link_note'))}</p>
          <label class="sr-only" for="cfgx-vpn-text">{h(t('share_link_tab'))}</label>
          <textarea id="cfgx-vpn-text" class="cfgx-text" readonly spellcheck="false">{h(share_uri)}</textarea>
          <div class="cfgx-actions"><button type="button" class="btn btn-secondary" data-copy-target="cfgx-vpn-text">{h(t('copy'))}</button>
          <a class="btn btn-primary" href="/client/{name_url}/vpn-link?download=1">{h(t('save_vpn'))}</a></div></div></div>'''
          if share_uri else f'<p role="status" class="info-line">{h(t("link_unavailable"))}</p>')
    link_disabled = '' if share_uri else ' disabled aria-disabled="true"'
    qr_conf_display = (f'<img alt="{h(t("share_conf_tab"))} QR" loading="lazy" src="{qr_conf}">' if qr_conf_available
                       else f'<p class="qr-too-large">{h(t("qr_overflow"))}</p>')
    qr_conf_download = (f'<figcaption><a class="btn btn-secondary btn-small" href="{qr_conf}&amp;download=1">{h(t("save_qr"))}</a></figcaption>'
                       if qr_conf_available else '')
    contents = f'''<section class="card detail-card cfgx-dialog" aria-label="{h(t('share_config'))}">
        <div class="section-title cfgx-heading"><div><span class="section-overline">PEER / EXPORT</span>
        <h2>{icon('file',21)}{h(t('share_config'))}: <span class="mono">{safe_name}</span></h2></div>
        <a class="btn btn-secondary btn-small" href="/#clients">{icon('arrow',16)}{h(t('close_window'))}</a></div>
        <div class="cfgx-security">{icon('lock',16)}{h(t('sensitive_data'))}</div>
        <div class="cfgx-tabs" role="tablist" aria-label="{h(t('share_config'))}">
          <button class="cfgx-tab is-active" type="button" role="tab" id="cfgx-tab-conf" aria-controls="cfgx-panel-conf" aria-selected="true" data-tab-target="cfgx-panel-conf">{h(t('share_conf_tab'))}</button>
          <button class="cfgx-tab" type="button" role="tab" id="cfgx-tab-vpn" aria-controls="cfgx-panel-vpn" aria-selected="false" data-tab-target="cfgx-panel-vpn"{link_disabled}>{h(t('share_link_tab'))}</button>
        </div>
        <section class="cfgx-tab-panel" role="tabpanel" id="cfgx-panel-conf" aria-labelledby="cfgx-tab-conf">
          <div class="cfgx-grid"><figure class="qr-frame">
            {qr_conf_display}{qr_conf_download}</figure>
            <div class="cfgx-text-col"><p class="info-line">{h(t('conf_qr_note'))}</p></div></div>
          <div class="cfgx-config-content"><h3>{h(t('conf_contents'))}</h3>
            <details class="cfgx-config-details" id="cfgx-config-details" open>
              <summary>{h(t('show_conf_contents'))}</summary>
              <textarea id="cfgx-conf-text" class="cfgx-text" readonly spellcheck="false" aria-label="{h(t('conf_contents'))}">{h(config)}</textarea>
            </details>
            <div class="cfgx-actions"><button class="btn btn-secondary" type="button" data-copy-target="cfgx-conf-text">{h(t('copy'))}</button>
            <a class="btn btn-primary" href="/client/{name_url}/download">{icon('file',16)}{h(t('download'))}</a></div>
          </div></section>
        <section class="cfgx-tab-panel" role="tabpanel" id="cfgx-panel-vpn" aria-labelledby="cfgx-tab-vpn" hidden>{link_contents}</section>
        <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
        </section>'''
    network_form = f'''<section class="card detail-card client-options">
        <div class="section-title"><h2>{icon('network',20)}{h(t('client_options'))}</h2></div>
        <form method="post" action="/client/{name_url}/network" data-confirm="{h(t('routes_apply_warning'))}">
          {csrf(request)}
          <label class="field" for="edit-client-ip"><span>{h(t('peer_address'))}</span>
          <input id="edit-client-ip" name="ip" type="text" inputmode="decimal" autocomplete="off" spellcheck="false" value="{h(obj.get('ip',''))}" required>
          <small>{h(t('peer_address_hint'))}</small></label>
          <label class="field" for="edit-routed-subnets"><span>{h(t('peer_routes'))}</span>
          <textarea id="edit-routed-subnets" name="routed_subnets" rows="3" placeholder="192.168.50.0/24">{h(obj.get('routed_subnets',''))}</textarea>
          <small>{h(t('peer_routes_hint'))}</small></label>
          {cps_block('detail', obj, obj.get('i_enabled'), lang, extra=long_cps_warning)}
          {extra_lines_block('detail', obj.get('extra_lines', ''), t)}
          <p class="info-line">{h(t('client_network_changed'))}</p>
          <button type="submit" class="btn btn-primary">{icon('check',16)}{h(t('save_client_network'))}</button>
        </form></section>'''
    policy_form=f'''<section class="card detail-card client-policy">
      <div class="section-title"><h2>{icon('clock',20)}{h(t('policy'))}</h2></div>
      <p class="info-line">{h(t('policy_note'))}</p>
      <p>{h(t('usage'))}: <strong>{h(gib_format(obj.get('used_bytes',0)))} GiB</strong></p>
      <form method="post" action="/client/{name_url}/policy">{csrf(request)}
      <div class="fields-grid">
        {form_field('comment',obj.get('comment',''),t('comment'),required=False,field_id='policy-comment')}
        {expiry_field(obj.get('expires_at') or '', 'policy-expires', lang)}
        {form_field('quota_gib',gib_format(obj.get('traffic_limit_bytes',0)),t('quota'),required=False,field_id='policy-quota')}
        {owner_select(owners_all(), obj.get('owner_id') or '', 'policy-owner', lang)}
        {policy_extra_fields({**obj,'_lang':lang,'_groups':known_groups(request)}, 'policy')}
      </div>{schedule_fields(obj.get('schedule') or '', t)}<label class="check-field"><input type="checkbox" name="owner_export" value="1"{' checked' if obj.get('owner_export') else ''}><span>{h(t('owner_export'))}</span></label><button class="btn btn-primary" type="submit">{h(t('save_policy'))}</button>
      </form></section>'''
    rekeyed = (f'<p class="bulk-notice" role="status">{icon("key",16)}<span>{h(t("rekeyed"))}</span></p>'
               if request.query_params.get('rekeyed') == '1' else '')
    if request.query_params.get('moved') == '1':
        rekeyed += f'<p class="bulk-notice" role="status">{icon("route",16)}<span>{h(t("moved_notice"))}</span></p>'
    if (obj.get('shared') or {}).get('at') and not (obj.get('shared') or {}).get('trusted') and obj.get('share_guard') != 'off':
        rekeyed += (f'<p class="bulk-notice is-warn" role="status">{icon("users",16)}<span>{h(t("share_notice"))} '
                    f'<a href="#device-guard">{h(t("share_notice_link"))}</a></span></p>')
    if not is_admin(request):
        contents = (f'<section class="card detail-card"><div class="section-title"><h2>{icon("lock",20)}{h(t("share_config"))}: '
                    f'<span class="mono">{safe_name}</span></h2></div><p class="info-line">{h(t("viewer_no_config"))}</p></section>')
    return page(t('client') + ' ' + name,
                '<div class="client-detail">' + rekeyed + contents + network_form + policy_form + routing_card(request, name, obj, t, lang)
                + (access_card(request, name, obj, t) if is_admin(request) else '')
                + client_traffic_section(request, name, t, lang) + sessions_section(request, name, t, lang) + '</div>', request)


@app.post('/client/{name}/network')
@app.post('/servers/{interface}/clients/{name}/network')
async def client_network(request: Request, name: str, interface: str = ''):
    data = await request.form()
    require_csrf(request, data.get('csrf', ''))
    payload = {'name':name, 'routed_subnets':str(data.get('routed_subnets','')),
               'i_enabled':'1' if data.get('i_enabled')=='1' else '0',
               **{f'i{n}':str(data.get(f'i{n}','')) for n in range(1,6)}}
    if 'extra_lines' in data:
        payload['extra_lines'] = str(data.get('extra_lines',''))
        stored = str(data.get('extra_lines_stored', ''))
        lang_t = lambda key: tr(lang_of(request), key)
        if stored and payload['extra_lines'].replace('\r\n', '\n') == localize_extra(stored, lang_t):
            payload['extra_lines'] = stored
    address = str(data.get('ip','')).strip()
    if address:
        payload['ip'] = address
    try:
        control(request,'client-network',payload)
        audit_event('client_modified',f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request,tr(lang_of(request),'error'),exc)
    return RedirectResponse(scoped_client(request,name),status_code=303)


@app.post('/client/{name}/policy')
@app.post('/servers/{interface}/clients/{name}/policy')
async def policy_update(request: Request, name: str, interface: str = ''):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    payload={'name':name,'comment':str(form.get('comment','')),
             'expires_at':str(form.get('expires_at','')),
             'traffic_limit_bytes':gib_bytes(form.get('quota_gib','0')),
             **owner_choice(form),
             'owner_export':form.get('owner_export')=='1', **policy_extras(form)}
    if form.get('schedule_present') == '1':
        payload['schedule'] = schedule_from_form(form)
    try: control(request,'client-policy',payload)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'error'),exc)
    audit_event('client_modified',f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request,name),status_code=303)


@app.get('/api/history')
@app.get('/servers/{interface}/api/history')
def history_api(request: Request, window: str = '24h', interface: str = ''):
    require_auth(request)
    if window not in ('24h','7d','30d'): raise HTTPException(422)
    try: result=control(request,'history',{'window':window})
    except RuntimeError: raise HTTPException(503)
    return Response(json.dumps(result),media_type='application/json',
                    headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


@app.get('/client/{name}/download')
@app.get('/servers/{interface}/clients/{name}/download')
def download(request: Request, name: str, interface: str = ''):
    require_auth(request)
    obj = client_export(request, name)
    return Response(obj['config'], media_type='application/octet-stream',
                    headers={'Content-Disposition': f'attachment; filename="{name}.conf"',
                             'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


@app.get('/client/{name}/vpn-link')
@app.get('/servers/{interface}/clients/{name}/vpn-link')
def vpn_link(request: Request, name: str, download: bool = False, interface: str = ''):
    require_auth(request)
    obj = client_export(request, name)
    try:
        uri = build_client_link(obj, name)
    except (ValueError, KeyError, TypeError):
        raise HTTPException(422, detail=tr(lang_of(request), 'link_unavailable')) from None
    headers = {'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff'}
    if download:
        headers['Content-Disposition'] = f'attachment; filename="{name}.vpn"'
    return Response(uri + '\n', media_type='text/plain; charset=utf-8', headers=headers)


@app.get('/client/{name}/qr')
@app.get('/servers/{interface}/clients/{name}/qr')
def qr(request: Request, name: str, mode: str = 'conf', download: bool = False, interface: str = ''):
    require_auth(request)
    if mode not in ('conf', 'vpn'):
        raise HTTPException(404)
    obj = client_export(request, name)
    if mode == 'vpn':
        try:
            payload = build_client_link(obj, name)
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, detail=tr(lang_of(request), 'link_unavailable')) from None
    else:
        payload = obj['config']
    try:
        pic = qrcode.make(payload, error_correction=qrcode.constants.ERROR_CORRECT_L)
    except (qrcode.exceptions.DataOverflowError, ValueError):
        raise HTTPException(status_code=422, detail=tr(lang_of(request), 'qr_overflow')) from None
    buffer = io.BytesIO()
    pic.save(buffer, format='PNG')
    headers = {'Cache-Control': 'no-store', 'X-Content-Type-Options':'nosniff'}
    if download:
        headers['Content-Disposition'] = f'attachment; filename="{name}-{mode}-qr.png"'
    return Response(buffer.getvalue(), media_type='image/png', headers=headers)


@app.post('/clients/bulk-delete')
@app.post('/servers/{interface}/clients/bulk-delete')
async def clients_bulk_delete(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form.getlist('names')
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names)
            or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name) for name in names)):
        raise HTTPException(422, detail='Invalid client selection')
    try:
        control(request, 'delete-batch', {'names': names})
        for name in names:
            audit_event('client_deleted', f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_prefix(request)+'/clients' if scoped_prefix(request) else '/servers/'+selected_server(request)+'/clients', status_code=303)


@app.post('/servers/{interface}/clients/bulk-extra')
async def clients_bulk_extra(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form.getlist('names')
    mode = str(form.get('mode', 'replace'))
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names) or mode not in ('replace', 'append')
            or any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name) for name in names)):
        raise HTTPException(422, detail='Invalid client selection')
    try:
        result = control(request, 'client-extra', {'names': names, 'mode': mode,
                                                   'extra_lines': str(form.get('extra_lines', ''))})
        for name in result.get('updated', []):
            audit_event('client_modified', f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_prefix(request)+'/clients' if scoped_prefix(request) else '/servers/'+selected_server(request)+'/clients', status_code=303)


# ---------------------------------------------------------------- 0.15: access
CLIENT_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$')
INVITE_DAYS = (1, 7, 30)


def form_names(form):
    names = form.getlist('names')
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names)
            or any(not CLIENT_NAME_RE.fullmatch(name) for name in names)):
        raise HTTPException(422, detail='Invalid client selection')
    return names


def clients_url(request):
    return scoped_prefix(request) + '/clients' if scoped_prefix(request) else '/servers/' + selected_server(request) + '/clients'


def access_card(request, name, obj, t):
    """Telegram invitation and key replacement for one client."""
    name_url = quote(name, safe='')
    try: bot = ctl('telegram-status', {})
    except RuntimeError: bot = {}
    if not bot.get('configured'):
        invite = (f'<p class="info-line">{icon("info",14)}<span>{h(t("invite_no_bot"))} '
                  f'<a href="/maintenance?tab=telegram">{h(t("invite_no_bot_link"))}</a></span></p>')
    else:
        active = obj.get('invite_expires') or ''
        state = (f'<p class="access-state is-on">{icon("send",15)}{h(t("invite_active").format(when=active[:16].replace("T", " ")))}</p>'
                 f'<form method="post" action="/client/{name_url}/invite/revoke" class="inline">{csrf(request)}'
                 f'<button class="btn btn-secondary btn-small" type="submit">{h(t("invite_revoke"))}</button></form>'
                 if active else '')
        owner = obj.get('telegram_id') or ''
        days = ''.join(f'<option value="{n}"{" selected" if n == 7 else ""}>{h(t("invite_days").format(n=n))}</option>' for n in INVITE_DAYS)
        invite = (f'<div class="access-row">{state}</div>'
                  + (f'<p class="info-line">{icon("info",14)}<span>{h(t("invite_replaces").format(id=owner))}</span></p>' if owner else '')
                  + f'''<form method="post" action="/client/{name_url}/invite" class="access-form">{csrf(request)}
                  <label class="field"><span>{h(t('invite_valid'))}</span><select name="days">{days}</select></label>
                  <label class="check-field"><input type="checkbox" name="export" value="1" checked><span>{h(t('invite_export'))}</span></label>
                  <button class="btn btn-primary" type="submit">{icon('send',16)}{h(t('invite_create'))}</button></form>''')
    return f'''<section class="card detail-card client-access">
      <div class="section-title"><h2>{icon('key',20)}{h(t('access_title'))}</h2></div>
      <div class="access-grid">
        <div class="access-block"><div class="access-about"><h3>{icon('send',17)}{h(t('invite_title'))}</h3>
          <p class="access-hint">{h(t('invite_hint'))}</p></div><div class="access-body">{invite}</div></div>
        <div class="access-block"><div class="access-about"><h3>{icon('key',17)}{h(t('rekey_title'))}</h3>
          <p class="access-hint">{h(t('rekey_hint'))}</p></div><div class="access-body">
          <form method="post" action="/client/{name_url}/rekey" data-confirm="{h(t('rekey_confirm'))}">{csrf(request)}
          <button class="btn btn-danger" type="submit">{icon('restart',16)}{h(t('rekey_button'))}</button></form></div></div>
        {subscription_block(request, name, obj, t)}
        {share_block(request, name, obj, t)}
        {once_block(request, name, obj, t)}
        {move_block(request, name, t)}
      </div></section>'''


@app.post('/client/{name}/rekey')
@app.post('/servers/{interface}/clients/{name}/rekey')
async def client_rekey_route(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'client-rekey', {'name': name})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('client_rekeyed', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name) + '?rekeyed=1', status_code=303)


@app.post('/client/{name}/invite/revoke')
@app.post('/servers/{interface}/clients/{name}/invite/revoke')
async def client_invite_revoke(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'client-invite', {'name': name, 'action': 'revoke'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_client(request, name), status_code=303)


@app.post('/client/{name}/invite')
@app.post('/servers/{interface}/clients/{name}/invite')
async def client_invite_create(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try: days = int(form.get('days', 7))
    except (TypeError, ValueError): raise HTTPException(422) from None
    if days not in INVITE_DAYS: raise HTTPException(422)
    try:
        bot = ctl('telegram-status', {})
        username = str(bot.get('username') or '')
        if not bot.get('configured') or not re.fullmatch(r'[A-Za-z0-9_]{3,32}', username):
            raise RuntimeError(t('invite_no_bot'))
        result = control(request, 'client-invite', {'name': name, 'days': days, 'export': form.get('export') == '1'})
    except RuntimeError as exc:
        return error_page(request, t('error'), exc)
    audit_event('client_invite_created', f'{selected_server(request)}/{name}')
    link = f'https://t.me/{username}?start={result["code"]}'
    picture = io.BytesIO()
    qrcode.make(link, error_correction=qrcode.constants.ERROR_CORRECT_M).save(picture, format='PNG')
    when = str(result.get('expires_at', ''))[:16].replace('T', ' ')
    body = f'''<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('send',20)}{h(t('invite_ready'))}: <span class="mono">{h(name)}</span></h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('invite_ready_hint').format(when=when))}</span></p>
      <div class="invite-grid"><img class="invite-qr" width="220" height="220" alt="QR" src="data:image/png;base64,{base64.b64encode(picture.getvalue()).decode()}">
      <div class="invite-text"><label class="field" for="invite-link"><span>{h(t('invite_link'))}</span>
      <input id="invite-link" class="mono" readonly value="{h(link)}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="invite-link">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="{h(scoped_client(request, name))}">{h(t('invite_back'))}</a></div>
      <p class="access-hint">{h(t('invite_once'))}</p></div></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>'''
    return page(t('invite_ready'), body, request)


BULK_ACTIONS = ('enable', 'disable', 'extend', 'limit', 'group', 'owner', 'routing')


@app.post('/servers/{interface}/clients/bulk-action')
async def clients_bulk_action(request: Request, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form_names(form)
    action = str(form.get('action', ''))
    if action not in BULK_ACTIONS: raise HTTPException(422)
    payload = {'names': names, 'action': action}
    if action == 'extend':
        try: payload['days'] = int(form.get('days', 0))
        except (TypeError, ValueError): raise HTTPException(422) from None
    if action == 'limit':
        payload['traffic_limit_bytes'] = gib_bytes(form.get('quota_gib', '0'))
    if action == 'group':
        payload['group'] = ' '.join(str(form.get('group', '')).split())[:64]
    if action == 'owner':
        payload.update(owner_choice({'owner_id': form.get('owner_id', '')}))
    try: result = control(request, 'client-batch', payload)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    server = selected_server(request)
    for name in result.get('enabled', []): audit_event('client_enabled', f'{server}/{name}')
    for name in result.get('disabled', []): audit_event('client_disabled', f'{server}/{name}')
    for name in set(result.get('changed', [])) - set(result.get('enabled', [])) - set(result.get('disabled', [])):
        audit_event('client_modified', f'{server}/{name}')
    # The outcome travels in the address: the list shows who changed and who was skipped and why.
    skipped = ','.join(f'{n}:{r}' for n, r in sorted((result.get('skipped') or {}).items()))[:1500]
    query = f'?bulk={action}&changed={len(result.get("changed", []))}' + (f'&skipped={quote(skipped)}' if skipped else '')
    return RedirectResponse(clients_url(request) + query, status_code=303)


def bulk_routing_modal(request, state, t):
    if state.get('mode') != 'full': return ''
    templates = ''.join(f'<option value="template:{h(x["id"])}">{h(template_name(x, t))}</option>' for x in state.get('routing_templates') or [])
    clients = ''.join(f'<option value="client:{h(c["name"])}">{h(c["name"])}</option>' for c in state.get('clients', []) if c.get('routing'))
    choice = (f'<option value="server:">{h(t("bulk_routing_server"))}</option>'
              + (f'<optgroup label="{h(t("route_tpl_title"))}">{templates}</optgroup>' if templates else '')
              + (f'<optgroup label="{h(t("bulk_routing_like"))}">{clients}</optgroup>' if clients else ''))
    return f'''<dialog id="bulk-routing-modal" class="awg-modal">
          <div class="modal-header"><h2>{icon('route',20)}{h(t('bulk_routing_title'))}</h2>
          <button type="button" class="icon-btn modal-close" aria-label="{h(t('close_window'))}">{icon('x',20)}</button></div>
          <div class="modal-body">
          <form class="add-client-form" method="post" action="/servers/{h(state['interface'])}/clients/bulk-routing" data-bulk-names>{csrf(request)}
          <p class="bulk-extra-count mono" data-bulk-names-count></p>
          <label class="field"><span>{h(t('bulk_routing_source'))}</span><select name="source" required>{choice}</select></label>
          <p class="info-line">{h(t('bulk_routing_hint'))}</p>
          <div class="modal-footer"><button class="btn btn-primary" type="submit">{icon('check',16)}{h(t('bulk_apply'))}</button></div>
          </form></div>
        </dialog>'''


def bulk_notice(request, t):
    action = request.query_params.get('bulk', '')
    if action not in BULK_ACTIONS: return ''
    try: changed = int(request.query_params.get('changed', '0'))
    except ValueError: changed = 0
    groups = {}
    for item in request.query_params.get('skipped', '').split(','):
        name, _, reason = item.partition(':')
        if CLIENT_NAME_RE.fullmatch(name) and reason in ('already', 'expired', 'quota', 'routes', 'no_expiry', 'owner'):
            groups.setdefault(reason, []).append(name)
    lines = ''.join(f'<li>{h(t("bulk_skip_" + reason))}: <span class="mono">{h(", ".join(names))}</span></li>'
                    for reason, names in groups.items())
    return (f'<div class="bulk-notice" role="status">{icon("check",16)}<div><strong>{h(t("bulk_done_" + action).format(n=changed))}</strong>'
            + (f'<ul>{lines}</ul>' if lines else '') + '</div></div>')


def csv_cell(value):
    text = str(value if value is not None else '')
    # A cell that a spreadsheet would read as a formula is written as text.
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


@app.get('/servers/{interface}/export/clients.csv')
def clients_csv(request: Request, interface: str = ''):
    require_auth(request)
    try: state = control(request, 'list', {})
    except RuntimeError: raise HTTPException(404) from None
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(['name', 'ip', 'enabled', 'disabled_reason', 'comment', 'created_at', 'expires_at',
                     'traffic_limit_gib', 'quota_period', 'used_gib', 'received_bytes', 'sent_bytes',
                     'last_handshake_utc', 'speed_down_mbit', 'speed_up_mbit', 'telegram_id', 'owner_export', 'routed_subnets', 'config_stale', 'group', 'owner'])
    owner_names = {o['id']: o['name'] for o in owners_all()}
    for c in state.get('clients', []):
        st = c.get('stats') or {}
        handshake = int(st.get('handshake') or c.get('last_handshake') or 0)
        writer.writerow([csv_cell(x) for x in (
            c.get('name'), c.get('ip'), int(bool(c.get('enabled'))), c.get('disabled_reason', ''), c.get('comment', ''),
            c.get('created_at', ''), c.get('expires_at', ''),
            gib_format(c.get('traffic_limit_bytes', 0)), c.get('quota_period', ''), gib_format(c.get('used_bytes', 0)),
            int(st.get('received', 0) or 0), int(st.get('sent', 0) or 0),
            datetime.fromtimestamp(handshake, timezone.utc).strftime('%Y-%m-%d %H:%M:%S') if handshake else '',
            int(c.get('speed_limit_mbit') or 0), int(c.get('speed_up_mbit') or 0), c.get('telegram_id', ''), int(bool(c.get('owner_export'))),
            c.get('routed_subnets', ''), int(bool(c.get('config_stale'))), c.get('group_name', ''),
            owner_names.get(c.get('owner_id') or '', ''))])
    audit_event('clients_exported', f'{selected_server(request)} ({len(state.get("clients", []))})')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')
    # A BOM lets Excel open the Cyrillic comments as UTF-8.
    return Response('﻿' + out.getvalue(), media_type='text/csv; charset=utf-8', headers={
        'Content-Disposition': f'attachment; filename="clients-{selected_server(request)}-{stamp}.csv"',
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})


def recovery_block(request, t):
    """How many recovery codes are left, and a form for new ones."""
    try: left = len(my_record(request).get('totp_recovery') or [])
    except (OSError, ValueError, TypeError): left = 0
    state = t('recovery_status').format(n=left) if left else t('recovery_none')
    warn = f' <strong>{h(t("recovery_low"))}</strong>' if 0 < left <= 3 else ''
    return f'''<div class="recovery-box{" is-empty" if not left else ""}"><p>{icon('key',16)}<span>{h(state)}{warn}</span></p>
      <details class="totp-regenerate"><summary class="btn btn-secondary btn-small">{h(t('recovery_new'))}</summary>
      <form method="post" action="/maintenance/totp-recovery" class="viewer-ok">{csrf(request)}
      <p class="info-line">{h(t('recovery_new_hint'))}</p>
      <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
      <input type="password" name="password" required autocomplete="current-password"></label>
      <label class="field"><span>{h(t('totp_code'))}</span>
      <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
      <button class="btn btn-primary" type="submit">{icon('key',16)}{h(t('recovery_new'))}</button></form></details></div>'''


def recovery_codes_page(request, codes, t, next_url='/login'):
    items = ''.join(f'<li class="mono">{h(code)}</li>' for code in codes)
    text = '\n'.join(codes)
    return page(t('recovery_title'), f'''<section class="card recovery-card">
      <div class="section-title"><h2>{icon('key',20)}{h(t('recovery_title'))}</h2></div>
      <p class="info-line">{icon('alert',14)}<span>{h(t('recovery_once'))}</span></p>
      <ol class="recovery-codes">{items}</ol>
      <textarea id="recovery-text" class="sr-only" readonly aria-hidden="true" tabindex="-1">{h(text)}</textarea>
      <div class="cfgx-actions"><button class="btn btn-secondary" type="button" data-copy-target="recovery-text">{h(t('copy'))}</button>
      <a class="btn btn-primary" href="{h(next_url)}">{h(t('recovery_continue'))}</a></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>''', request)


@app.post('/maintenance/totp-recovery')
async def totp_recovery_route(request: Request):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    try: result = ctl('totp-recovery-new', {'password': str(form.get('password', '')), 'code': str(form.get('code', '')), **acct_payload(request)})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    return recovery_codes_page(request, result.get('recovery_codes', []), lambda key: tr(lang, key), '/maintenance?tab=security')



# ---------------------------------------------------------------- 0.17: routers, rotation, masking, probe
NGINX_SITE = Path(os.environ.get('AWG31_NGINX_SITE', '/etc/nginx/conf.d/awg31-panel.conf'))
SUB_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{40,64}$')
_sub_hits = {}                # client address -> times of recent requests
_sub_failures = {}            # client address -> times of recent unknown tokens


def public_site():
    """The HTTPS address Nginx serves the panel on, read from the site Nginx was set up with."""
    try:
        text = NGINX_SITE.read_text()
    except OSError:
        return {}
    host = re.search(r'^\s*server_name\s+([A-Za-z0-9.-]+)\s*;', text, re.M)
    port = re.search(r'^\s*listen\s+(?:[0-9.]+:)?([0-9]+)\s+ssl', text, re.M)
    cert = re.search(r'^\s*ssl_certificate\s+(/[^;\s]+)\s*;', text, re.M)
    if not host or not port:
        return {}
    number = int(port.group(1))
    base = f'https://{host.group(1)}' + ('' if number == 443 else f':{number}')
    return {'base': base, 'cert': cert.group(1) if cert else '', 'sub_location': 'location /sub/' in text}


def certificate_pin(path):
    """sha256//… of a self-signed certificate's public key, so a router can trust exactly this one.
    Empty for a certificate from a public CA (it renews, and curl checks it the usual way)."""
    if not path:
        return ''
    try:
        names = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-subject', '-issuer', '-nameopt', 'compat'],
                               capture_output=True, text=True, timeout=10)
        lines = dict(line.split('=', 1) for line in names.stdout.splitlines() if '=' in line)
        if names.returncode or lines.get('subject', '').strip() != lines.get('issuer', '').strip():
            return ''
        pub = subprocess.run(['openssl', 'x509', '-in', path, '-noout', '-pubkey'], capture_output=True, timeout=10)
        der = subprocess.run(['openssl', 'pkey', '-pubin', '-outform', 'der'], input=pub.stdout, capture_output=True, timeout=10)
        if pub.returncode or der.returncode or not der.stdout:
            return ''
        return 'sha256//' + base64.b64encode(hashlib.sha256(der.stdout).digest()).decode()
    except (OSError, subprocess.SubprocessError, ValueError):
        return ''


def watchdog_script(url, pin, lang):
    """A small POSIX sh script for a router or container: it keeps the tunnel's .conf current."""
    note = ('Обновляет конфигурацию туннеля по ссылке-подписке AmneziaWG 3.1 Console.' if lang == 'ru'
            else 'Keeps the tunnel configuration current from an AmneziaWG 3.1 Console subscription.')
    return f'''#!/bin/sh
# {note}
#   sh awg-sub.sh          check once (for cron: */5 * * * *)
#   sh awg-sub.sh --loop   check every INTERVAL seconds
# Needs curl (BusyBox wget works only for a certificate from a public CA).
URL='{url}'
PIN='{pin}'
IFACE="${{AWG_IFACE:-awg0}}"                                   # the tunnel interface = the .conf file name
CONF="${{AWG_CONF:-/etc/amnezia/amneziawg/$IFACE.conf}}"
INTERVAL="${{AWG_INTERVAL:-300}}"
STALE="${{AWG_STALE:-180}}"                                    # seconds without a handshake = tunnel broken

log() {{ echo "awg-sub: $*"; command -v logger >/dev/null 2>&1 && logger -t awg-sub "$*"; return 0; }}

device() {{  # this router's ID for the link: the first router to fetch it becomes the only one
    raw=''
    [ -s /etc/machine-id ] && raw="$(cat /etc/machine-id)"
    [ -n "$raw" ] || raw="$(cat /sys/class/net/*/address 2>/dev/null | grep -v '^00:00:00:00:00:00$' | sort | head -n 1)"
    if [ -z "$raw" ]; then
        [ -s "$CONF.device" ] || {{ head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$CONF.device"; chmod 600 "$CONF.device"; }}
        raw="$(cat "$CONF.device")"
    fi
    if command -v sha256sum >/dev/null 2>&1; then printf '%s %s' "$raw" "$URL" | sha256sum | cut -c1-64
    elif command -v openssl >/dev/null 2>&1; then printf '%s %s' "$raw" "$URL" | openssl dgst -sha256 | sed 's/.*= *//' | cut -c1-64
    fi
}}
DEVICE="$(device)"

fetch() {{  # $1 = file; prints the HTTP status
    etag=''; [ -f "$CONF.etag" ] && etag="$(cat "$CONF.etag")"
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$PIN" ]; then
            curl -sS --max-time 25 -k --pinnedpubkey "$PIN" -H "If-None-Match: $etag" -H "X-AWG31-Device: $DEVICE" -D "$1.h" -o "$1" -w '%{{http_code}}' "$URL" 2>/dev/null || echo 000
        else
            curl -sS --max-time 25 -H "If-None-Match: $etag" -H "X-AWG31-Device: $DEVICE" -D "$1.h" -o "$1" -w '%{{http_code}}' "$URL" 2>/dev/null || echo 000
        fi
    elif [ -z "$PIN" ] && wget -q -T 25 -O "$1" "$URL"; then
        echo 200
    else
        echo 000
    fi
}}

stale() {{
    last="$(awg show "$IFACE" latest-handshakes 2>/dev/null | awk '{{print $2}}' | sort -n | tail -n 1)"
    [ -z "$last" ] || [ "$last" -eq 0 ] || [ $(( $(date +%s) - last )) -gt "$STALE" ]
}}

check() {{
    tmp="$CONF.new"
    code="$(fetch "$tmp")"
    if [ "$code" = 000 ] && stale; then
        # The broken tunnel may carry the default route: ask again without it.
        awg-quick down "$IFACE" >/dev/null 2>&1
        code="$(fetch "$tmp")"
        [ "$code" = 200 ] || awg-quick up "$IFACE" >/dev/null 2>&1
    fi
    case "$code" in
        200)
            if grep -q '^\\[Interface\\]' "$tmp" && ! cmp -s "$tmp" "$CONF"; then
                [ -f "$CONF" ] && cp "$CONF" "$CONF.bak"
                mv "$tmp" "$CONF"; chmod 600 "$CONF"
                sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' "$tmp.h" 2>/dev/null | tr -d '\\r' > "$CONF.etag"
                log "new configuration, restarting $IFACE"
                awg-quick down "$IFACE" >/dev/null 2>&1
                awg-quick up "$IFACE" || {{ log 'the new configuration failed, going back'; mv "$CONF.bak" "$CONF"; awg-quick up "$IFACE"; }}
            else
                sed -n 's/^[Ee][Tt][Aa][Gg]: *//p' "$tmp.h" 2>/dev/null | tr -d '\\r' > "$CONF.etag"
                ip link show "$IFACE" >/dev/null 2>&1 || awg-quick up "$IFACE" >/dev/null 2>&1
            fi ;;
        304) ip link show "$IFACE" >/dev/null 2>&1 || awg-quick up "$IFACE" >/dev/null 2>&1 ;;
        403) log 'the client is switched off in the panel' ;;
        404) log 'the subscription link is no longer valid: ask for a new one' ;;
        409) log 'the link is tied to another router: ask the administrator to unbind it' ;;
        *) log "the subscription is not reachable (HTTP $code)" ;;
    esac
    rm -f "$tmp" "$tmp.h"
}}

if [ "${{1:-}}" = --loop ]; then
    while :; do check; sleep "$INTERVAL"; done
else
    check
fi
'''


def client_address(request):
    """The router's address. The panel listens on 127.0.0.1 only, so a request from there
    came through Nginx, which puts the real address into X-Real-IP."""
    peer = request.client.host if request.client else 'unknown'
    if peer in ('127.0.0.1', '::1'):
        forwarded = request.headers.get('x-real-ip', '').strip()
        if re.fullmatch(r'[0-9A-Fa-f:.]{2,45}', forwarded):
            return forwarded
    return str(peer)[:80]


def sub_allowed(address):
    """30 requests a minute per address; after 10 unknown tokens in 15 minutes, the address waits."""
    now = time.monotonic()
    if len(_sub_hits) > 4096:
        for key in [k for k, v in _sub_hits.items() if not v or now - v[-1] > 60]: _sub_hits.pop(key, None)
    if len(_sub_failures) > 4096:
        for key in [k for k, v in _sub_failures.items() if not v or now - v[-1] > 900]: _sub_failures.pop(key, None)
    hits = [x for x in _sub_hits.get(address, []) if now - x < 60]
    failures = [x for x in _sub_failures.get(address, []) if now - x < 900]
    _sub_failures[address] = failures
    if len(hits) >= 30 or len(failures) >= 10:
        return False
    _sub_hits[address] = hits + [now]
    return True


@app.get('/sub/{interface}/{token}')
def subscription_get(request: Request, interface: str, token: str):
    """A router's configuration by its subscription token. No session: the token is the key."""
    address = client_address(request)
    plain = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
    if not sub_allowed(address):
        return Response('Too many requests\n', status_code=429, media_type='text/plain', headers={**plain, 'Retry-After': '60'})
    if not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return Response('Not found\n', status_code=404, media_type='text/plain', headers=plain)
    result = {}
    device = request.headers.get('x-awg31-device', '').strip().lower()
    device = device if re.fullmatch(r'[0-9a-f]{64}', device) else ''
    try:
        result = ctl('sub-fetch', {'interface': interface, 'token': token, 'addr': address, 'device': device})
    except RuntimeError:
        pass
    if not result.get('found'):
        # The client may have been moved to another server: its link stays the same.
        try: others = [s['interface'] for s in server_list() if s['interface'] != interface]
        except RuntimeError: others = []
        for other in others:
            try: result = ctl('sub-fetch', {'interface': other, 'token': token, 'addr': address, 'device': device})
            except RuntimeError: continue
            if result.get('found'): break
    if not result.get('found'):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return Response('Not found\n', status_code=404, media_type='text/plain', headers=plain)
    if result.get('other_device'):
        # Checked before the ETag: a copy of the link on another device gets neither the file nor a "not modified".
        return Response('This link is tied to another device\n', status_code=409, media_type='text/plain', headers=plain)
    if not result.get('enabled'):
        return Response('The client is switched off\n', status_code=403, media_type='text/plain', headers=plain)
    etag = f'"{result["etag"]}"'
    headers = {**plain, 'ETag': etag}
    if etag in [x.strip() for x in request.headers.get('if-none-match', '').split(',')]:
        return Response(status_code=304, headers=headers)
    headers['Content-Disposition'] = f'inline; filename="{interface}-{result["name"]}.conf"'
    return Response(result['config'], media_type='text/plain; charset=utf-8', headers=headers)


def subscription_block(request, name, obj, t):
    name_url = quote(name, safe='')
    site = public_site()
    sub = obj.get('subscription') or {}
    if not site:
        body = f'<p class="info-line">{icon("info",14)}<span>{h(t("sub_no_https"))}</span></p>'
    else:
        warn = '' if site.get('sub_location') else f'<p class="info-line">{icon("alert",14)}<span>{h(t("sub_no_location"))}</span></p>'
        if sub.get('active'):
            last = (t('sub_last').format(when=str(sub.get('last_fetch', ''))[:16].replace('T', ' '), addr=sub.get('last_addr') or '—',
                                          n=sub.get('fetches', 0)) if sub.get('last_fetch') else t('sub_never'))
            if sub.get('bound'):
                bound = f'<p class="info-line">{icon("lock",14)}<span>{h(t("sub_bound"))}</span></p>'
            elif sub.get('last_fetch'):
                bound = f'<p class="info-line">{icon("info",14)}<span>{h(t("sub_unbound_old"))}</span></p>'
            else:
                bound = f'<p class="info-line">{icon("lock",14)}<span>{h(t("sub_bind_first"))}</span></p>'
            other = ''
            if sub.get('other_at'):
                other = (f'<p class="access-state is-warn">{icon("alert",15)}<span>'
                         f'{h(t("sub_other").format(when=str(sub["other_at"])[:16].replace("T", " "), addr=sub.get("other_addr") or "—"))}</span></p>')
            unbind = (f'<form method="post" action="/client/{name_url}/subscription/unbind" class="inline" data-confirm="{h(t("sub_unbind_confirm"))}">{csrf(request)}'
                      f'<button class="btn btn-secondary btn-small" type="submit">{h(t("sub_unbind"))}</button></form>' if sub.get('bound') else '')
            body = (f'{warn}<p class="access-state is-on">{icon("check",15)}{h(t("sub_active").format(when=str(sub.get("created",""))[:10]))}</p>'
                    f'<p class="access-hint">{h(last)}</p>{bound}{other}<div class="access-row">'
                    f'<form method="post" action="/client/{name_url}/subscription" class="inline" data-confirm="{h(t("sub_renew_confirm"))}">{csrf(request)}'
                    f'<button class="btn btn-secondary btn-small" type="submit">{h(t("sub_renew"))}</button></form>{unbind}'
                    f'<form method="post" action="/client/{name_url}/subscription/revoke" class="inline" data-confirm="{h(t("sub_revoke_confirm"))}">{csrf(request)}'
                    f'<button class="btn btn-secondary btn-small" type="submit">{h(t("sub_revoke"))}</button></form></div>')
        else:
            body = (f'{warn}<form method="post" action="/client/{name_url}/subscription">{csrf(request)}'
                    f'<button class="btn btn-primary" type="submit">{icon("link",16)}{h(t("sub_create"))}</button></form>')
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("link",17)}{h(t("sub_title"))}</h3>'
            f'<p class="access-hint">{h(t("sub_hint"))}</p></div><div class="access-body">{body}</div></div>')


@app.post('/client/{name}/subscription')
@app.post('/servers/{interface}/clients/{name}/subscription')
async def subscription_create(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    site = public_site()
    if not site:
        return error_page(request, t('error'), RuntimeError(t('sub_no_https')))
    try: result = control(request, 'sub-token', {'name': name})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    server = selected_server(request)
    audit_event('subscription_created', f'{server}/{name}')
    url = f'{site["base"]}/sub/{server}/{result["token"]}'
    pin = certificate_pin(site.get('cert', ''))
    script = watchdog_script(url, pin, lang)
    body = f'''<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('link',20)}{h(t('sub_ready'))}: <span class="mono">{h(name)}</span></h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('sub_ready_hint'))}</span></p>
      <label class="field" for="sub-link"><span>{h(t('sub_link'))}</span><input id="sub-link" class="mono" readonly value="{h(url)}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="sub-link">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="{h(scoped_client(request, name))}">{h(t('invite_back'))}</a></div>
      {f'<p class="info-line">{icon("lock",14)}<span>{h(t("sub_pinned"))}</span></p>' if pin else ''}
      <h3 class="sub-script-title">{h(t('sub_script'))}</h3>
      <p class="access-hint">{h(t('sub_script_hint'))}</p>
      <textarea id="sub-script" class="extra-text sub-script" rows="14" readonly spellcheck="false">{h(script)}</textarea>
      <div class="cfgx-actions"><button class="btn btn-secondary" type="button" data-copy-target="sub-script">{h(t('copy'))}</button>
      <button class="btn btn-secondary" type="button" data-download-from="sub-script" data-download-name="awg-sub.sh">{icon('download',15)}{h(t('sub_download'))}</button></div>
      <p class="access-hint">{h(t('invite_once'))}</p>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>'''
    return page(t('sub_ready'), body, request)


@app.post('/client/{name}/subscription/revoke')
@app.post('/servers/{interface}/clients/{name}/subscription/revoke')
async def subscription_revoke(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'sub-token', {'name': name, 'action': 'revoke'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('subscription_revoked', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name), status_code=303)


@app.post('/client/{name}/subscription/unbind')
@app.post('/servers/{interface}/clients/{name}/subscription/unbind')
async def subscription_unbind(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'sub-token', {'name': name, 'action': 'unbind'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('subscription_unbound', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name), status_code=303)


ROTATE_PARTS = ('port', 'obfuscation', 'key', 'client_keys')

def move_block(request, name, t):
    here = selected_server(request)
    others = [s['interface'] for s in server_list() if s['interface'] != here]
    if not others:
        return ''
    options = ''.join(f'<option value="{h(x)}">{h(x)}</option>' for x in others)
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("route",17)}{h(t("move_title"))}</h3>'
            f'<p class="access-hint">{h(t("move_hint"))}</p></div><div class="access-body">'
            f'<form method="post" action="/client/{quote(name, safe="")}/move" class="access-form" data-confirm="{h(t("move_confirm"))}">{csrf(request)}'
            f'<label class="field"><span>{h(t("move_target"))}</span><select name="target">{options}</select></label>'
            f'<button class="btn btn-secondary" type="submit">{icon("route",16)}{h(t("move_button"))}</button></form></div></div>')


@app.post('/client/{name}/move')
@app.post('/servers/{interface}/clients/{name}/move')
async def client_move(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    target = str(form.get('target', ''))
    source = selected_server(request)
    if not SERVER_RE.fullmatch(target) or target == source: raise HTTPException(422)
    try: result = ctl('client-move', {'interface': source, 'name': name, 'target': target})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('client_moved', f'{source}/{name} → {target}/{name} ({result.get("ip", "")})')
    return RedirectResponse(f'/servers/{target}/clients/{quote(name, safe="")}?moved=1', status_code=303)


# Masking profiles: a port plus an I1 of the same kind for every client.
MASK_PROFILES = (('quic', 443, 'quic'), ('stun', 3478, 'stun'), ('dtls', 8801, 'dtls'), ('dns', 53, 'dns'),
                 ('steam', 27015, 'steam'))


def mask_defaults(state):
    """The new-client form starts with an I1 of the server's masking profile, when there is one."""
    if state.get('mask_profile') == 'custom' and state.get('mask_i1'):
        return {'i1': state['mask_i1']}, True
    preset = {key: preset for key, _, preset in MASK_PROFILES}.get(state.get('mask_profile', 'none'))
    return ({'i1': cps_value(preset)}, True) if preset else ({}, False)


def dtls_client_hello():
    """A DTLS 1.2 ClientHello as a WebRTC browser sends it (use_srtp included); the random field changes on every send."""
    suites = bytes.fromhex('c02bc02fcca9cca8c009c013c00ac014009c002f0035')
    extensions = b''.join((
        bytes.fromhex('00170000'),                                 # extended_master_secret
        bytes.fromhex('ff01000100'),                               # renegotiation_info
        bytes.fromhex('000a0008') + bytes.fromhex('0006001d00170018'),   # supported_groups x25519, P-256, P-384
        bytes.fromhex('000b00020100'),                             # ec_point_formats
        bytes.fromhex('000d0014') + bytes.fromhex('0012040308040401050308050501080606010201'),  # signature_algorithms
        bytes.fromhex('000e0007') + bytes.fromhex('000400070001') + b'\x00',  # use_srtp: AEAD_AES_128_GCM, AES128_CM_SHA1_80
    ))
    tail = (b'\x00' + b'\x00' + len(suites).to_bytes(2, 'big') + suites + b'\x01\x00'
            + len(extensions).to_bytes(2, 'big') + extensions)
    body_len = 2 + 32 + len(tail)
    handshake = b'\x01' + body_len.to_bytes(3, 'big') + b'\x00\x00' + b'\x00\x00\x00' + body_len.to_bytes(3, 'big')
    record = b'\x16\xfe\xff' + b'\x00\x00' + b'\x00' * 6 + (len(handshake) + body_len).to_bytes(2, 'big')
    return '<b 0x' + (record + handshake + b'\xfe\xfd').hex() + '><r 32><b 0x' + tail.hex() + '>'


@app.post('/servers/{interface}/mask')
async def server_mask(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    profile = str(form.get('profile', ''))
    choices = {key: (port, preset) for key, port, preset in MASK_PROFILES}
    if profile not in ('none', 'custom') and profile not in choices: raise HTTPException(422)
    lang = lang_of(request)
    payload = {'interface': interface, 'profile': profile}
    try:
        state = ctl('list', {'interface': interface})
        if profile == 'custom':
            own = re.sub(r'>\s+<', '><', re.sub(r'[\r\n]+', '', str(form.get('custom_i1', '')))).strip()
            payload['custom_i1'] = own
            values = {c['name']: own for c in state.get('clients', [])} if form.get('clients') == '1' else {}
            try: port = int(form.get('custom_port') or 0) if form.get('use_port') == '1' else 0
            except ValueError: raise RuntimeError(tr(lang, 'mask_custom_port_bad')) from None
        else:
            values = ({c['name']: cps_value(choices[profile][1]) for c in state.get('clients', [])}
                      if profile != 'none' and form.get('clients') == '1' else {})
            port = choices[profile][0] if profile != 'none' and form.get('use_port') == '1' else 0
        result = ctl('mask-apply', {**payload, 'i1': values, 'port': port})
    except RuntimeError as exc:
        return error_page(request, tr(lang, 'error'), exc)
    audit_event('mask_profile_applied', f'{interface}: {profile}, {len(result.get("updated", []))} clients, '
                                        f'port {result.get("old_port")} → {result.get("port")}')
    return RedirectResponse(f'/servers/{interface}/settings?masked=1#rotation', status_code=303)


@app.post('/servers/{interface}/rotate')
async def server_rotate(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    parts = [p for p in ROTATE_PARTS if form.get(p) == '1']
    if not parts: raise HTTPException(422)
    try: result = ctl('rotate', {'interface': interface, 'parts': parts})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('server_rotated', f'{interface}: {", ".join(parts)}, port {result.get("old_port")} → {result.get("port")}')
    return RedirectResponse(f'/servers/{interface}/settings?rotated=1#rotation', status_code=303)


@app.post('/servers/{interface}/rotate-schedule')
async def server_rotate_schedule(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    try: days = int(form.get('days', 0))
    except (TypeError, ValueError): raise HTTPException(422) from None
    parts = [p for p in ROTATE_PARTS if form.get(p) == '1'] or ['port', 'obfuscation']
    try: ctl('rotate-schedule', {'interface': interface, 'days': days, 'parts': parts})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('server_settings_changed', f'{interface}: rotation every {days} d ({", ".join(parts)})')
    return RedirectResponse(f'/servers/{interface}/settings?scheduled=1#rotation', status_code=303)


def rotation_card(request, state, t):
    iface = state['interface']
    rotation = state.get('rotation') or {}
    clients = state.get('clients', [])
    routers = sum(1 for c in clients if c.get('subscription'))
    notice = ''
    for key, text in (('rotated', 'rot_done'), ('masked', 'mask_done'), ('scheduled', 'rot_scheduled')):
        if request.query_params.get(key) == '1':
            owners = ''
            if key != 'scheduled' and any(c.get('telegram_id') and c.get('owner_export') and not c.get('subscription')
                                          for c in clients):
                owners = ' ' + t('rot_owners_sent')
            notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t(text) + owners)}</span></p>'
    current = state.get('mask_profile', 'none')
    options = ''.join(f'<option value="{key}"{" selected" if key == current else ""}>{h(t("mask_" + key))} — {port}/udp</option>'
                      for key, port, _ in MASK_PROFILES)
    options = (f'<option value="none"{" selected" if current in ("none", "") else ""}>{h(t("mask_none"))}</option>' + options
               + f'<option value="custom"{" selected" if current == "custom" else ""}>{h(t("mask_custom"))}</option>')
    parts = set(rotation.get('parts') or ['port', 'obfuscation'])
    checks = lambda chosen: ''.join(
        f'<label class="check-field"><input type="checkbox" name="{p}" value="1"{" checked" if p in chosen else ""}><span>{h(t("rot_" + p))}</span></label>'
        for p in ROTATE_PARTS)
    days = ''.join(f'<option value="{d}"{" selected" if d == rotation.get("days", 0) else ""}>{h(t("rot_every_" + str(d)))}</option>'
                   for d in (0, 1, 3, 7, 14, 30))
    last = str(rotation.get('rotated_at') or '')[:16].replace('T', ' ')
    return f'''{notice}<section class="card settings-card rotation-card" id="rotation">
      <div class="config-group-header"><div><h2>{h(t('rot_title'))}</h2><p>{h(t('rot_intro'))}</p></div></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('rot_routers').format(n=routers, total=len(clients)))}</span></p>
      <div class="rotation-grid">
        <form method="post" action="/servers/{h(iface)}/mask" class="rotation-block" data-confirm="{h(t('mask_confirm'))}">{csrf(request)}
          <div class="access-about"><h3>{icon('shield',17)}{h(t('mask_title'))}</h3><p class="access-hint">{h(t('mask_hint'))}</p></div><div class="access-body">
          <label class="field"><span>{h(t('mask_profile'))}</span><select name="profile" data-mask-profile>{options}</select></label>
          <div class="mask-custom" data-mask-custom{'' if current == 'custom' else ' hidden'}>
          <label class="field"><span>{h(t('mask_custom_port'))}</span><input name="custom_port" inputmode="numeric" value="{h(state.get('port', ''))}"></label>
          <label class="field"><span>{h(t('mask_custom_i1'))}</span><textarea name="custom_i1" rows="3" maxlength="16384" spellcheck="false"
          placeholder="&lt;b 0x…&gt;&lt;r 32&gt;">{h(state.get('mask_i1', ''))}</textarea></label></div>
          <label class="check-field"><input type="checkbox" name="clients" value="1" checked><span>{h(t('mask_clients'))}</span></label>
          <label class="check-field"><input type="checkbox" name="use_port" value="1"><span>{h(t('mask_port'))}</span></label>
          <button class="btn btn-secondary" type="submit">{h(t('mask_apply'))}</button></div></form>
        <form method="post" action="/servers/{h(iface)}/rotate" class="rotation-block" data-confirm="{h(t('rot_confirm'))}">{csrf(request)}
          <div class="access-about"><h3>{icon('restart',17)}{h(t('rot_now_title'))}</h3><p class="access-hint">{h(t('rot_now_hint'))}</p></div><div class="access-body">
          {checks({'port', 'obfuscation'})}
          <p class="access-hint">{h(t('rot_last').format(when=last) if last else t('rot_never'))}</p>
          <button class="btn btn-danger" type="submit">{icon('restart',16)}{h(t('rot_now'))}</button></div></form>
        <form method="post" action="/servers/{h(iface)}/rotate-schedule" class="rotation-block">{csrf(request)}
          <div class="access-about"><h3>{icon('calendar',17)}{h(t('rot_schedule'))}</h3><p class="access-hint">{h(t('rot_schedule_hint'))}</p></div><div class="access-body">
          <label class="field"><span>{h(t('rot_period'))}</span><select name="days">{days}</select></label>
          {checks(parts)}
          <button class="btn btn-secondary" type="submit">{h(t('rot_save'))}</button></div></form>
        {watch_block(request, state, t)}
        {share_guard_block(request, state, t)}
      </div></section>'''


def watch_block(request, state, t):
    watch = state.get('watch') or {}
    minutes = int(watch.get('minutes', 30) or 0)
    options = ''.join(f'<option value="{m}"{" selected" if m == minutes else ""}>{h(t("watch_off") if not m else t("watch_after").format(n=m))}</option>'
                      for m in (0, 15, 30, 60, 120))
    status = (f'<p class="access-state is-warn">{icon("alert",15)}{h(t("watch_silent_now"))}</p>' if watch.get('state') == 'silent'
              else f'<p class="access-hint">{h(t("watch_seen").format(n=watch.get("count", 0)))}</p>' if watch.get('seen') else '')
    return (f'<form method="post" action="/servers/{h(state["interface"])}/watch" class="rotation-block">{csrf(request)}'
            f'<div class="access-about"><h3>{icon("bell",17)}{h(t("watch_title"))}</h3><p class="access-hint">{h(t("watch_hint"))}</p></div><div class="access-body">'
            f'<label class="field"><span>{h(t("watch_minutes"))}</span><select name="minutes">{options}</select></label>'
            f'<label class="check-field"><input type="checkbox" name="rotate" value="1"{" checked" if watch.get("rotate") == "on" else ""}>'
            f'<span>{h(t("watch_rotate"))}</span></label>{status}'
            f'<button class="btn btn-secondary" type="submit">{h(t("watch_save"))}</button></div></form>')


SHARE_MODES = ('notify', 'disable', 'rekey', 'off')


def share_guard_block(request, state, t):
    mode = state.get('share_guard') or 'notify'
    options = ''.join(f'<option value="{m}"{" selected" if m == mode else ""}>{h(t("share_mode_" + m))}</option>' for m in SHARE_MODES)
    found = sum(1 for c in state.get('clients', []) if c.get('shared_at'))
    status = (f'<p class="access-state is-warn">{icon("users",15)}{h(t("share_found").format(n=found))}</p>' if found
              else f'<p class="access-hint">{h(t("share_none"))}</p>')
    return (f'<form method="post" action="/servers/{h(state["interface"])}/share-guard" class="rotation-block">{csrf(request)}'
            f'<div class="access-about"><h3>{icon("users",17)}{h(t("share_title"))}</h3><p class="access-hint">{h(t("share_hint"))}</p></div><div class="access-body">'
            f'<label class="field"><span>{h(t("share_mode"))}</span><select name="mode">{options}</select></label>{status}'
            f'<button class="btn btn-secondary" type="submit">{h(t("watch_save"))}</button></div></form>')


@app.post('/servers/{interface}/share-guard')
async def server_share_guard(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    mode = str(form.get('mode', ''))
    if mode not in SHARE_MODES: raise HTTPException(422)
    try: ctl('share-set', {'interface': interface, 'mode': mode})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('share_guard_changed', f'{interface}: {mode}')
    return RedirectResponse(f'/servers/{interface}/settings?scheduled=1#rotation', status_code=303)


def share_block(request, name, obj, t):
    """One configuration, one device: what the server noticed about this client and the administrator's answer."""
    name_url = quote(name, safe='')
    shared = obj.get('shared') or {}
    mode = obj.get('share_guard') or 'notify'

    def button(action, label, style='btn-secondary'):
        return (f'<form method="post" action="/client/{name_url}/share" class="inline">{csrf(request)}'
                f'<input type="hidden" name="action" value="{action}">'
                f'<button class="btn {style} btn-small" type="submit">{h(t(label))}</button></form>')
    if mode == 'off':
        body = f'<p class="info-line">{icon("info",14)}<span>{h(t("share_off_server"))}</span></p>'
    elif shared.get('trusted'):
        body = (f'<p class="access-state">{icon("check",15)}{h(t("share_trusted"))}</p>'
                f'<div class="access-row">{button("check", "share_check")}</div>')
    elif shared.get('at'):
        note = shared.get('note') or {}
        when = time.strftime('%Y-%m-%d %H:%M', time.gmtime(int(shared['at'])))
        seen = ', '.join(str(x) for x in note.get('shown') or []) or '—'
        body = (f'<p class="access-state is-warn">{icon("users",15)}{h(t("share_seen").format(when=when, n=note.get("networks", 2)))}</p>'
                f'<p class="access-hint">{h(t("share_seen_where").format(addr=seen))} {h(t("share_done_" + str(note.get("action") or "notify")))}</p>'
                f'<div class="access-row">{button("clear", "share_clear")}{button("trust", "share_trust")}</div>')
    else:
        body = (f'<p class="access-state is-on">{icon("check",15)}{h(t("share_ok"))}</p>'
                f'<div class="access-row">{button("trust", "share_trust")}</div>')
    return (f'<div class="access-block" id="device-guard"><div class="access-about"><h3>{icon("users",17)}{h(t("share_title"))}</h3>'
            f'<p class="access-hint">{h(t("share_client_hint"))}</p></div><div class="access-body">{body}</div></div>')


@app.post('/client/{name}/share')
@app.post('/servers/{interface}/clients/{name}/share')
async def client_share(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    action = str(form.get('action', ''))
    if action not in ('clear', 'trust', 'check'): raise HTTPException(422)
    try: control(request, 'share-set', {'name': name, 'action': action})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('share_mark_changed', f'{selected_server(request)}/{name}: {action}')
    return RedirectResponse(scoped_client(request, name) + '#device-guard', status_code=303)


@app.post('/servers/{interface}/watch')
async def server_watch(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    try: minutes = int(form.get('minutes', 30))
    except (TypeError, ValueError): raise HTTPException(422) from None
    rotate_on = form.get('rotate') == '1'
    try: ctl('watch-set', {'interface': interface, 'minutes': minutes, 'rotate': rotate_on})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('server_settings_changed', f'{interface}: no-handshake signal {minutes} min' + (', rotate' if rotate_on else ''))
    return RedirectResponse(f'/servers/{interface}/settings?scheduled=1#rotation', status_code=303)


@app.post('/servers/{interface}/probe')
async def server_probe(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    lang = lang_of(request)
    t = lambda key: tr(lang, key)
    try: result = ctl('probe', {'interface': interface, 'seconds': 15})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    audit_event('packet_probe', f'{interface}: in {result.get("incoming", 0)}, out {result.get("outgoing", 0)}')
    incoming, outgoing = int(result.get('incoming', 0)), int(result.get('outgoing', 0))
    verdict, tone = (('probe_none', 'is-warn') if not incoming else ('probe_no_answer', 'is-warn') if not outgoing else ('probe_ok', ''))
    sources = ''.join(f'<li><span class="mono">{h(addr)}</span> — {int(count)}</li>' for addr, count in result.get('sources', []))
    sizes = ', '.join(f'{int(size)} B × {int(count)}' for size, count in result.get('sizes', []))
    body = f'''<section class="card detail-card probe-card">
      <div class="section-title"><h2>{icon('activity',20)}{h(t('probe_title'))}: {h(interface)}, {int(result.get('port', 0))}/udp</h2></div>
      <div class="probe-numbers"><div><strong>{incoming}</strong><span>{h(t('probe_in'))}</span></div>
      <div><strong>{outgoing}</strong><span>{h(t('probe_out'))}</span></div><div><strong>{int(result.get('seconds', 15))} {'с' if lang == 'ru' else 's'}</strong><span>{h(t('probe_time'))}</span></div></div>
      <p class="bulk-notice {tone}" role="status">{icon('info',16)}<span>{h(t(verdict).format(port=result.get('port')))}</span></p>
      {f'<h3>{h(t("probe_sources"))}</h3><ul class="probe-list">{sources}</ul>' if sources else ''}
      {f'<p class="access-hint">{h(t("probe_sizes"))}: <span class="mono">{h(sizes)}</span></p>' if sizes else ''}
      <p class="access-hint">{h(t('probe_note').format(init=result.get('expected_init'), jmin=result.get('junk', ['?', '?'])[0], jmax=result.get('junk', ['?', '?'])[1]))}</p>
      <form method="post" action="/servers/{h(interface)}/probe">{csrf(request)}
      <button class="btn btn-primary" type="submit" data-busy-text="{h(t('probe_running'))}">{icon('activity',16)}{h(t('probe_again'))}</button>
      <a class="btn btn-secondary" href="/servers/{h(interface)}/overview">{h(t('back'))}</a></form>
    </section>'''
    return page(t('probe_title'), body, request)




@app.post('/client/{name}/{action}')
@app.post('/servers/{interface}/clients/{name}/{action}')
def client_operation(request: Request, name: str, action: str, csrf: str = Form(...), interface: str = ''):
    require_csrf(request, csrf)
    if action not in ('enable', 'disable', 'delete'):
        raise HTTPException(404)
    try:
        control(request,action, {'name': name})
        audit_event({'enable':'client_enabled','disable':'client_disabled','delete':'client_deleted'}[action],f'{selected_server(request)}/{name}')
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_prefix(request)+'/clients' if scoped_prefix(request) else '/', status_code=303)


# Maintenance panels are fetched/rendered independently. A failed backup/audit
# command must not make the diagnostics tab unavailable (or vice versa).
# 0.39: seven groups with their own parts instead of fourteen tabs in one row. A part key is what ?tab= takes;
# the keys of the old tabs stay, so old links, bookmarks and redirects keep working.
MAINT_GROUPS = (
    ('state', 'maint_g_state', 'activity', (('diagnostics', 'maint_diagnostics'), ('metrics', 'maint_metrics'))),
    ('backups', 'maint_g_backups', 'archive', (('backups', 'maint_p_copies'), ('backup-schedule', 'maint_p_schedule'),
                                               ('backup-encryption', 'maint_p_encryption'), ('restore', 'maint_restore'))),
    ('transfer', 'maint_g_transfer', 'file', (('profiles', 'maint_profiles'), ('import', 'maint_import'))),
    ('routing', 'maint_g_routing', 'route', (('templates', 'maint_p_templates'), ('service-sets', 'maint_p_service_sets'), ('lists', 'maint_lists'))),
    ('access', 'maint_g_access', 'lock', (('security', 'maint_p_signin'), ('sessions', 'maint_p_sessions'), ('accounts', 'maint_accounts'),
                                         ('telegram', 'maint_telegram'), ('telegram-requests', 'maint_p_tg_requests'),
                                         ('telegram-broadcast', 'maint_p_tg_broadcast'))),
    ('logs', 'maint_g_logs', 'logs', (('audit', 'maint_audit'), ('logs', 'maint_p_services'), ('connections', 'maint_p_connections'),
                                      ('debug', 'maint_p_debug'))),
    ('update', 'maint_g_update', 'arrow-up', (('update', 'maint_p_version'), ('rollback', 'maint_p_rollback'))),
)
MAINT_ALIASES = {'system': 'diagnostics'}
# Parts drawn by an older tab: (tab, part of its page). Leading content of such a page belongs to the first part.
MAINT_SPLIT = {'backups': ('backups', 'copies'), 'backup-schedule': ('backups', 'schedule'), 'backup-encryption': ('backups', 'encryption'),
               'security': ('security', 'signin'), 'sessions': ('security', 'sessions'),
               'telegram': ('telegram', 'settings'), 'telegram-requests': ('telegram', 'requests'), 'telegram-broadcast': ('telegram', 'broadcast'),
               'logs': ('logs', 'services'), 'connections': ('logs', 'connections'), 'debug': ('logs', 'debug'),
               'update': ('update', 'version'), 'rollback': ('update', 'rollback')}
MAINT_FIRST = {'backups': 'copies', 'security': 'signin', 'telegram': 'settings', 'logs': 'services', 'update': 'version'}
MAINTENANCE_TABS = tuple((key, label, glyph) for _, _, glyph, parts in MAINT_GROUPS for key, label in parts)


def pick_part(html, part, first):
    """The piece of a page that belongs to one part: <!--part:NAME--> starts a piece, the lead belongs to `first`."""
    pieces = re.split(r'<!--part:([a-z-]+)-->', html)
    found = {first: pieces[0]}
    for name, piece in zip(pieces[1::2], pieces[2::2]):
        found[name] = found.get(name, '') + piece
    return found.get(part, '')



DIAG_LABELS = {
    'kernel':('maint_kern','cpu'), 'installed_module':('maint_mod_installed','layers'),
    'loaded_module':('maint_mod_loaded','shield'), 'dkms':('maint_dkms','hard-drive'),
    'device':('maint_device','server'), 'forwarding':('maint_forward','route'),
    'service':('maint_service','activity'), 'secure_boot':('maint_secureboot','lock'),
    'panel':('maint_panel','globe'), 'upload_shaping':('maint_upload','activity'),
    'mode':('maint_mode','globe'), 'uplink':('maint_uplink','network'), 'nat':('maint_nat','route'),
}


def diagnostic_card(lang, key, value):
    if not isinstance(value,dict): return ''
    t=lambda key:tr(lang,key)
    label_key,icon_name=DIAG_LABELS.get(key,(None,'info'))
    title=t(label_key) if label_key else key.replace('_',' ').title()
    ok=value.get('ok') is True
    raw=str(value.get('output') or '')
    short=raw.strip().splitlines()[0] if raw.strip() else t('maint_missing')
    if key=='device':
        match=re.search(r'awg(?:0|[1-9][0-9]?)',short)
        if match:short=f'{match.group(0)} · '+('UP' if ',UP,' in short else t('maint_unknown'))
    elif key=='dkms':
        short='installed' if 'installed' in short.lower() else short[:64]
    elif len(short)>80:short=short[:77]+'…'
    if key=='forwarding': short=t('maint_status_enabled') if short=='1' else t('maint_status_disabled') if short=='0' else short
    if key in ('service','panel') and short=='active':short=t('maint_status_active')
    if key=='upload_shaping': short=t('maint_upload_'+short) if short in ('ifb','police','none') else short
    if key=='mode': short=t(short) if short in ('full','split') else short
    if key=='uplink': short=short.replace('default route:',t('maint_uplink_route')).replace('no default route',t('maint_uplink_noroute')).replace('interface not found',t('maint_uplink_missing'))
    if key=='nat': short=t('maint_nat_ok' if ok else 'maint_nat_missing')
    return f'''<div class="diag-row {'diag-ok' if ok else 'diag-bad'}">
      <span class="diag-icon">{icon(icon_name,18)}</span>
      <div class="diag-entry"><strong>{h(title)}</strong><span>{h(short)}</span></div>
      <span class="diag-state"><span class="system-status-dot {'is-up' if ok else 'is-down'}"></span>
        {h(t('maint_healthy' if ok else 'maint_attention'))}</span>
      <details class="diag-details"><summary aria-label="{h(t('maint_details'))}">{icon('chevron-right',16)}</summary>
        <pre>{h(raw or t('maint_missing'))}</pre></details></div>'''


@app.get('/maintenance')
def maintenance(request: Request, tab: str = 'diagnostics'):
    require_auth(request)
    lang=lang_of(request);t=lambda k:tr(lang,k)
    tab=MAINT_ALIASES.get(tab,tab)
    known={key for key, _, _ in MAINTENANCE_TABS}
    if tab not in known: raise HTTPException(status_code=404,detail='Unknown maintenance section')
    allowed=lambda key: is_admin(request) or key in VIEWER_TABS
    if not allowed(tab): raise HTTPException(status_code=403,detail=t('viewer_denied'))
    group=next(g for g in MAINT_GROUPS if tab in {k for k,_ in g[3]})
    parts=[(k,label) for k,label in group[3] if allowed(k)]
    if group[0]=='access' and is_admin(request):
        # Requests and broadcast exist once the bot is connected.
        try: bot_ready=bool(ctl('telegram-status',{}).get('configured'))
        except RuntimeError: bot_ready=False
        if not bot_ready: parts=[(k,label) for k,label in parts if not k.startswith('telegram-')]
    nav=''
    for key,label,glyph,items in MAINT_GROUPS:
        visible=[k for k,_ in items if allowed(k)]
        if not visible: continue
        active=key==group[0]
        nav+=(f'<a class="maint-nav-link{" is-active" if active else ""}" href="/maintenance?tab={visible[0]}" '
              f'aria-current="{"page" if active else "false"}">{icon(glyph,19)}<span>{h(t(label))}</span></a>')
    subnav=('' if len(parts)<2 else
            f'<nav class="maint-subtabs" aria-label="{h(t(group[1]))}">'
            + ''.join(f'<a class="maint-subtab{" is-active" if k==tab else ""}" href="/maintenance?tab={k}" '
                      f'aria-current="{"page" if k==tab else "false"}">{h(t(label))}</a>' for k,label in parts)
            + '</nav>')
    info_key={
        'diagnostics':'maint_diagnostics_hint','backups':'maint_backups_hint','restore':'maint_restore_hint',
        'backup-schedule':'maint_p_schedule_hint','backup-encryption':'maint_p_encryption_hint',
        'profiles':'maint_profile_hint','lists':'route_lists_intro','templates':'maint_p_templates_hint','service-sets':'maint_p_service_sets_hint','security':'maint_security_hint','sessions':'maint_p_sessions_hint',
        'audit':'maint_audit_hint','import':'maint_import_hint',
        'accounts':'maint_accounts_hint','metrics':'maint_metrics_hint',
        'telegram':'maint_telegram_hint','telegram-requests':'maint_p_tg_requests_hint','telegram-broadcast':'maint_p_tg_broadcast_hint',
        'logs':'maint_logs_hint','connections':'maint_p_connections_hint','debug':'maint_p_debug_hint',
        'update':'maint_update_hint','rollback':'maint_p_rollback_hint'}
    section_title=next(t(label) for key,label,_ in MAINTENANCE_TABS if key==tab)
    page_tab,part=MAINT_SPLIT.get(tab,(tab,''))
    body=f'''<div class="maint-workspace"><nav class="maint-tabs" aria-label="{h(t('maint_choose'))}">
      {nav}</nav>{subnav}
      <div class="maint-panel" id="maintenance-panel"><div class="maint-panel-heading">
      <div><h2>{h(section_title)}</h2><p>{h(t(info_key[tab]))}</p></div>
      </div>'''
    start=len(body)
    tab=page_tab
    try:
        if tab in ('diagnostics','system'):
            diag=control(request,'diagnostics')
            if not isinstance(diag,dict): raise RuntimeError('Invalid diagnostics data')
            items=[(k,v) for k,v in diag.items() if isinstance(v,dict)]
            passed=sum(v.get('ok') is True for _,v in items)
            if tab=='diagnostics':
                core_keys=('kernel','installed_module','loaded_module','dkms','secure_boot')
                runtime_keys=('device','service','mode','uplink','nat','forwarding','panel','upload_shaping')
                known_keys=set(core_keys+runtime_keys)
                def diag_group(title,keys):
                    rows=''.join(diagnostic_card(lang,k,diag[k]) for k in keys if k in diag)
                    return f'<section class="diag-group"><h3>{h(title)}</h3><div class="diag-list">{rows}</div></section>' if rows else ''
                checks=(diag_group('Платформа и модуль' if lang=='ru' else 'Platform and module',core_keys)+
                        diag_group('Сеть и службы' if lang=='ru' else 'Network and services',runtime_keys)+
                        diag_group('Прочее' if lang=='ru' else 'Other',tuple(k for k,_ in items if k not in known_keys)))
                checked=datetime.now(timezone.utc).strftime('%H:%M UTC')
                upcoming=diag.get('next_kernel') or {}
                kernel_warning=(f'<p class="error-message" role="alert">{h(t("next_kernel_bad").format(version=upcoming.get("output") or "?"))}</p>'
                                if upcoming.get('ok') is False else '')
                # 0.39: the commands of the former "System" tab sit under the checks.
                commands=f'''<section class="maint-command-box"><h3>{icon('terminal',18)}{h(t('maint_system_cmds'))}</h3>
                 <p>{h(t('maint_system_hint_vpn'))}</p>
                 <code>sudo awg31 doctor</code><code>sudo awg31 status</code><code>sudo awg31 restart-panel</code>
                 </section>'''
                body+=f'''<div class="diagnostics-toolbar"><span class="system-status-dot {'is-up' if passed==len(items) else 'is-down'}"></span>
                    <strong>{passed} / {len(items)}</strong><span>{h(t('maint_checks_passed'))}</span>
                    <span class="diagnostics-checked">{h(checked)}</span>
                    <a class="quiet-link" href="/maintenance?tab=diagnostics">{icon('restart',15)}{h(t('maint_refresh'))}</a></div>
                    {kernel_warning}{checks}{commands}'''
            else:
                core=''.join(diagnostic_card(lang,k,diag[k]) for k in ('kernel','installed_module','loaded_module','dkms') if k in diag)
                upcoming=diag.get('next_kernel') or {}
                if upcoming.get('ok') is False:
                    body+=f'<p class="error-message" role="alert">{h(t("next_kernel_bad").format(version=upcoming.get("output") or "?"))}</p>'
                body+=f'''<div class="health-grid health-grid-compact">{core}</div>
                 <section class="maint-command-box"><h3>{icon('terminal',18)}{h(t('maint_system_cmds'))}</h3>
                 <p>{h(t('maint_system_hint_vpn'))}</p>
                 <code>sudo awg31 doctor</code><code>sudo awg31 status</code><code>sudo awg31 restart-panel</code>
                 </section>'''
        elif tab in ('backups','restore'):
            backups=ctl('backup-list',{}).get('backups',[])
            if tab=='backups':
                policy_reply=ctl('backup-policy',{})
                remote=ctl('backup-remote',{})
                policy=policy_reply.get('policy') or {'frequency':'off','hour':3,'minute':0,'weekday':0,
                       'retention_days':30,'max_copies':20,'verify':'weekly'}
                verify_card=backup_verify_card(request,t,policy_reply.get('verify') or {},bool(backups))
                cards=''.join(f'''<article class="backup-item"><label class="backup-pick"><input type="checkbox" name="name" value="{h(item['name'])}" form="backup-bulk" data-bulk-pick="backup-bulk" aria-label="{h(t('backup_pick'))}"></label><div class="backup-icon">{icon('archive',20)}</div>
                  <div class="backup-meta"><strong>{h(item['name'])}</strong><span>{h(backup_when(item))} · {h(human_size(item['size']))}</span></div>
                  <a class="btn btn-secondary btn-small" href="/maintenance/backup/{quote(item['name'],safe='')}">{icon('download',17)}{h(t('backup_download'))}</a>
                  <form class="inline" method="post" action="/maintenance/backup/delete" data-confirm="{h(t('backup_delete_confirm'))}">
                  {csrf(request)}<input type="hidden" name="name" value="{h(item['name'])}">
                  <button class="btn btn-danger btn-small" type="submit">{icon('trash',16)}{h(t('backup_delete'))}</button></form></article>'''
                  for item in backups)
                freq_options=''.join(f'<option value="{x}" {"selected" if policy["frequency"]==x else ""}>{h(t("backup_"+x))}</option>'
                     for x in ('off','daily','weekly'))
                weekdays = (('Пн','Вт','Ср','Чт','Пт','Сб','Вс') if lang=='ru'
                            else ('Mon','Tue','Wed','Thu','Fri','Sat','Sun'))
                weekday_opts=''.join(f'<option value="{i}" {"selected" if int(policy["weekday"])==i else ""}>{h(day)}</option>'
                                     for i,day in enumerate(weekdays))
                enc_enabled = ctl('backup-encryption',{}).get('enabled', False)
                enc_class = 'encryption-enabled' if enc_enabled else 'encryption-disabled'
                enc_icon = 'lock' if enc_enabled else 'info'
                enc_text = t('enc_on') if enc_enabled else t('enc_off')
                enc_change_form = '' if not enc_enabled else f'''<details class="cps-details"><summary>{h(t('enc_change'))}</summary>
                     <p class="info-line">{h(t('enc_change_hint'))}</p>
                     <form method="post" action="/maintenance/backup/encryption/change">{csrf(request)}
                     <div class="fields-grid"><label class="field"><span>{h(t('enc_passphrase_new'))}</span><input type="password" name="passphrase" required minlength="16" maxlength="200" autocomplete="new-password"></label>
                     <label class="field"><span>{h(t('enc_passphrase_repeat'))}</span><input type="password" name="confirm" required minlength="16" maxlength="200" autocomplete="new-password"></label>
                     <label class="field"><span>{h(t('panel_password'))}</span><input type="password" name="password" required autocomplete="current-password"></label></div>
                     <button class="btn btn-primary" type="submit">{icon('lock',16)}{h(t('enc_change'))}</button></form></details>'''
                enc_fields = '' if enc_enabled else f'''<div class="fields-grid"><label class="field"><span>{h(t('enc_passphrase'))}</span><input type="password" name="passphrase" required minlength="16" maxlength="200" autocomplete="new-password"></label><label class="field"><span>{h(t('enc_passphrase_repeat'))}</span><input type="password" name="confirm" required minlength="16" maxlength="200" autocomplete="new-password"></label></div><p class="info-line">{h(t('enc_passphrase_hint'))}</p>'''
                body+=f'''<section class="maint-info-block"><span class="info-chip">{h(t('maint_backup_count'))}: {len(backups)}</span>
                  <p>{h(t('backup_global_note'))}</p><p>{h(t('backup_secret'))}</p>
                  <form method="post" action="/maintenance/backup">{csrf(request)}
                  <button class="btn btn-primary" type="submit">{icon('plus',19)}{h(t('backup_make'))}</button></form></section>

                  <!--part:encryption--><section class="backup-encryption-panel">
                    <h3>{icon('lock',18)}{'Шифрование резервных копий' if lang=='ru' else 'Backup Encryption'}</h3>
                    <div class="encryption-status {enc_class}">{icon(enc_icon,14)}{h(enc_text)}</div>
                    <form method="post" action="/maintenance/backup/encryption/{'disable' if enc_enabled else 'enable'}">{csrf(request)}
                     {enc_fields}
                     <div class="fields-grid"><label class="field"><span>{h(t('panel_password'))}</span><input type="password" name="password" required autocomplete="current-password"></label></div>
                     <button class="btn {'btn-danger' if enc_enabled else 'btn-primary'}" type="submit"
                       {'data-confirm="'+h(t('enc_disable_confirm'))+'"' if enc_enabled else ''}>
                       {icon('lock',16)}{h(t('enc_disable' if enc_enabled else 'enc_enable'))}
                     </button></form>
                     {enc_change_form}
                     <p class="info-line">{h(t('enc_restore_note'))}</p>
                   </section>

                   {remote_storage_panel(request,t,remote,enc_enabled)}
                  <!--part:schedule-->{verify_card}
                  <!--part:copies-->{backup_bulk_bar(request,t,len(backups))}<div class="backup-list">{cards or '<p class="empty-state">'+h(t('maint_no_backups'))+'</p>'}</div>
                  <!--part:schedule--><section class="backup-policy-card"><div class="section-title"><h3>{icon('clock',20)}{h(t('backup_policy_title'))}</h3></div>
                   <p class="info-line">{h(t('backup_policy_note'))}</p>
                   <form method="post" action="/maintenance/backup/policy">{csrf(request)}
                     <div class="backup-policy-grid">
                       <label class="field"><span>{h(t('backup_frequency'))}</span><select name="frequency" id="backup-frequency">{freq_options}</select></label>
                       <label class="field"><span>{h(t('backup_hour'))}</span><input type="number" name="hour" min="0" max="23" value="{h(policy['hour'])}" required></label>
                       <label class="field"><span>{h(t('backup_minute'))}</span><input type="number" name="minute" min="0" max="59" value="{h(policy['minute'])}" required></label>
                       <label class="field"><span>{h(t('backup_weekday'))}</span><select name="weekday">{weekday_opts}</select></label>
                       <label class="field"><span>{h(t('backup_keep_days'))}</span><input type="number" name="retention_days" min="1" max="365" value="{h(policy['retention_days'])}" required></label>
                       <label class="field"><span>{h(t('backup_keep_count'))}</span><input type="number" name="max_copies" min="1" max="30" value="{h(policy['max_copies'])}" required></label>
                       <label class="field"><span>{h(t('bverify_mode'))}</span><select name="verify">{''.join(f'<option value="{x}"{" selected" if policy.get("verify","weekly")==x else ""}>{h(t("bverify_"+x))}</option>' for x in ('weekly','each','off'))}</select></label>
                     </div><button type="submit" class="btn btn-primary">{icon('check',16)}{h(t('backup_policy_save'))}</button>
                   </form></section>'''
            else:
                body+=restore_panel(request,t,lang,backups)
        elif tab=='profiles':
            body+=profile_tab(request,t,lang)
        elif tab=='lists':
            body+=routing_lists_panel(request,t,lang)
        elif tab=='templates':
            body+=templates_panel(request,t,lang)
        elif tab=='service-sets':
            body+=service_sets_panel(request,t)
        elif tab=='security':
            body+=f'''<section class="maint-form-panel"><h3>{icon('key',19)}{h(t('password_change'))}</h3>
                <form method="post" action="/maintenance/password" class="viewer-ok">{csrf(request)}
                <div class="fields-grid"><label class="field"><span>{h(t('password_old'))}</span>
                <input type="password" name="old" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('password_new'))}</span>
                <input type="password" name="new" minlength="12" required autocomplete="new-password"></label>
                <label class="field"><span>{h(t('password_confirm'))}</span>
                <input type="password" name="confirm" minlength="12" required autocomplete="new-password"></label></div>
                <button class="btn btn-primary" type="submit">{icon('lock',18)}{h(t('password_change'))}</button></form>
                </section>'''
            if my_record(request).get('totp_secret'):
                secret=base64.b32encode(secrets.token_bytes(20)).decode()
                uri='otpauth://totp/AWG31%20Console:'+quote(current_account(request)['name'])+'?secret='+secret+'&issuer=AWG31%20Console'
                picture=io.BytesIO(); qrcode.make(uri).save(picture,format='PNG')
                new_qr_base64 = base64.b64encode(picture.getvalue()).decode()
                body+=f'''<section class="maint-form-panel"><h3>{icon('shield',19)}{h(t('totp_title'))}</h3>
                <p class="info-line">{h(t('totp_on'))} {h(t('totp_lost'))}</p>
                {recovery_block(request, t)}
                <details class="totp-regenerate">
                <summary class="btn btn-secondary">{icon('restart',16)}{'Перегенерировать ключ' if lang=='ru' else 'Regenerate key'}</summary>
                <div class="totp-new-key">
                <p class="info-line">{'Новый ключ TOTP' if lang=='ru' else 'New TOTP key'}</p>
                <p><img class="totp-qr" width="200" height="200" alt="TOTP QR" src="data:image/png;base64,{new_qr_base64}"></p>
                <p>{h(t('totp_secret'))}: <code class="totp-secret-display">{secret}</code></p>
                <p class="info-line">{'Сохраните ключ перед перегенерацией. Старый ключ перестанет работать после применения.' if lang=='ru' else 'Save the key before regenerating. The old key will stop working after applying.'}</p>
                <form method="post" action="/maintenance/totp/regenerate" class="viewer-ok">{csrf(request)}
                <input type="hidden" name="secret" value="{secret}">
                <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
                <input type="password" name="password" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('totp_code_current'))}</span>
                <input name="current_code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label>
                <label class="field"><span>{h(t('totp_code_new'))}</span>
                <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
                <button class="btn btn-primary" type="submit">{icon('shield',18)}{'Применить новый ключ' if lang=='ru' else 'Apply new key'}</button></form>
                </div></details>
                <form method="post" action="/maintenance/totp/disable" class="totp-disable-form viewer-ok">{csrf(request)}
                <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
                <input type="password" name="password" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('totp_code'))}</span>
                <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
                <button class="btn btn-danger" type="submit">{h(t('totp_disable'))}</button></form></section>'''
            else:
                secret=base64.b32encode(secrets.token_bytes(20)).decode()
                uri='otpauth://totp/AWG31%20Console:'+quote(current_account(request)['name'])+'?secret='+secret+'&issuer=AWG31%20Console'
                picture=io.BytesIO(); qrcode.make(uri).save(picture,format='PNG')
                body+=f'''<section class="maint-form-panel"><h3>{icon('shield',19)}{h(t('totp_title'))}</h3>
                <p class="info-line">{h(t('totp_off_hint'))}</p>
                <p><img class="totp-qr" width="220" height="220" alt="TOTP QR" src="data:image/png;base64,{base64.b64encode(picture.getvalue()).decode()}"></p>
                <p>{h(t('totp_secret'))}: <code>{secret}</code></p>
                <form method="post" action="/maintenance/totp/enable" class="viewer-ok">{csrf(request)}
                <input type="hidden" name="secret" value="{secret}">
                <div class="fields-grid"><label class="field"><span>{h(t('password'))}</span>
                <input type="password" name="password" required autocomplete="current-password"></label>
                <label class="field"><span>{h(t('totp_code'))}</span>
                <input name="code" inputmode="numeric" maxlength="7" required autocomplete="one-time-code"></label></div>
                <button class="btn btn-primary" type="submit">{icon('shield',18)}{h(t('totp_enable'))}</button></form></section>'''
            body+=passkeys_section(request,t,lang)+'<!--part:sessions-->'+panel_sessions_section(request,t,lang)
        elif tab=='accounts':
            body+=accounts_tab(request,t,lang)
        elif tab=='metrics':
            body+=metrics_tab(request,t,lang)
        elif tab=='telegram':
            bot=ctl('telegram-status',{})
            sub='notify' if request.query_params.get('sub')=='notify' and bot.get('configured') else 'panel'
            def tg_row(title, hint, control, row_class=''):
                return (f'<div class="tg-row{" "+row_class if row_class else ""}"><div class="tg-row-text"><strong>{h(title)}</strong>'
                        f'{"<small>"+h(hint)+"</small>" if hint else ""}</div><div class="tg-row-control">{control}</div></div>')
            def tg_switch(name, checked, label):
                return (f'<label class="tg-switch"><input type="checkbox" role="switch" name="{name}" value="1"'
                        f'{" checked" if checked else ""} aria-label="{h(label)}"><span aria-hidden="true"></span></label>')
            def tg_lang_select(current):
                return ('<select name="lang">'+''.join(f'<option value="{v}"{" selected" if v==current else ""}>{label}</option>'
                                                       for v,label in (('ru','Русский'),('en','English')))+'</select>')
            def tg_token(placeholder, required):
                return (f'<div class="tg-inline"><input id="tg-token" type="password" name="token" maxlength="100" autocomplete="off" '
                        f'spellcheck="false"{" required" if required else ""} pattern="[0-9]{{5,14}}:[a-zA-Z0-9_\\-]{{30,60}}" '
                        f'title="{h(t("tg_token_hint"))}" placeholder="{h(placeholder)}">'
                        f'<button class="btn btn-secondary tg-eye" type="button" data-reveal="tg-token" aria-label="{h(t("tg_reveal"))}" '
                        f'title="{h(t("tg_reveal"))}">{icon("eye",17)}</button>')
            configured=bool(bot.get('configured'))
            tabs=(f'<div class="cfgx-tabs tg-tabs" role="tablist" aria-label="{h(t("tg_title"))}">'
                  f'<button class="cfgx-tab{" is-active" if sub=="panel" else ""}" type="button" role="tab" id="tg-tab-panel" '
                  f'aria-controls="tg-panel-panel" aria-selected="{str(sub=="panel").lower()}" data-tab-target="tg-panel-panel" data-tab-name="panel">'
                  f'{icon("settings",17)}<span>{h(t("tg_tab_panel"))}</span></button>'
                  f'<button class="cfgx-tab{" is-active" if sub=="notify" else ""}" type="button" role="tab" id="tg-tab-notify" '
                  f'aria-controls="tg-panel-notify" aria-selected="{str(sub=="notify").lower()}" data-tab-target="tg-panel-notify" data-tab-name="notify"'
                  f'{"" if configured else " disabled"}>{icon("bell",17)}<span>{h(t("tg_tab_notify"))}</span></button>@@STATE@@</div>')
            notice={'saved':'tg_saved','tested':'tg_tested'}.get(request.query_params.get('done',''))
            notice_html=f'<p class="tg-notice" role="status">{icon("check",16)}{h(t(notice))}</p>' if notice and configured else ''
            if not configured:
                rows=''.join((
                    tg_row(t('tg_token'),t('tg_connect_hint'),tg_token('123456789:AA…',True)+'</div>'),
                    tg_row(t('tg_admins'),t('tg_admins_connect_hint'),
                           '<input name="admins" placeholder="123456789, 987654321" spellcheck="false" autocomplete="off" '
                           'pattern="[0-9 ,;]*" inputmode="numeric">'),
                    tg_row(t('tg_lang'),'',tg_lang_select(lang)),
                    tg_row(t('panel_password'),'','<input type="password" name="password" required autocomplete="current-password">'),
                ))
                tabs=tabs.replace('@@STATE@@',f'<span class="tg-state">{h(t("tg_not_connected"))}</span>')
                body+=(f'<section class="tg-block">'
                       f'<form method="post" action="/maintenance/telegram/connect">{csrf(request)}{tabs}'
                       f'<div class="tg-tab-panel" id="tg-panel-panel" role="tabpanel" aria-labelledby="tg-tab-panel">{rows}</div>'
                       f'<div class="tg-footer"><div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("radio",16)}{h(t("tg_connect"))}</button></div></div>'
                       f'</form></section>')
            else:
                running=bot.get('active')=='active'
                state=(f'<span class="tg-state{" is-on" if running else ""}">{h(t("tg_running") if running else t("tg_stopped"))}'
                       f'{" · @"+h(bot["username"]) if bot.get("username") else ""}</span>')
                ids=lambda key:', '.join(str(x) for x in bot[key])
                api_value='' if bot.get('api_base')=='https://api.telegram.org' else bot.get('api_base','')
                panel_rows=''.join((
                    tg_row(t('tg_enable'),t('tg_enable_hint'),tg_switch('enabled',bot.get('enabled'),t('tg_enable'))),
                    tg_row(t('tg_token'),t('tg_token_set'),tg_token(t('tg_token_placeholder'),False)
                           +f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/telegram/disconnect" formnovalidate '
                            f'data-confirm-submit="{h(t("tg_clear_confirm"))}">{h(t("tg_clear"))}</button></div>'),
                    tg_row(t('tg_admins'),t('tg_admins_hint'),f'<input name="admins" required value="{h(ids("admins"))}" placeholder="123456789" spellcheck="false">'),
                    tg_row(t('tg_viewers'),t('tg_viewers_hint'),f'<input name="viewers" value="{h(ids("viewers"))}" spellcheck="false">'),
                    tg_row(t('tg_lang'),'',tg_lang_select(bot['lang'])),
                    tg_row(t('tg_api'),t('tg_api_hint'),f'<input name="api_base" value="{h(api_value)}" placeholder="https://api.telegram.org" spellcheck="false" autocomplete="off">'),
                ))
                groups=bot.get('notify') or {}
                chosen=bot.get('events') or {e:bool(groups.get(g,True)) for g,_,events in TG_EVENT_GROUPS for e in events}
                limits=bot.get('thresholds') or {}
                presets=dict(TG_SCHEDULES)
                current={'daily':'0 9 * * *','weekly':'0 9 * * 1'}.get(bot.get('digest','off'),bot.get('digest','off'))
                custom=current!='off' and current not in presets
                schedule=(f'<select name="digest_preset" id="tg-schedule" data-tg-schedule>'
                          f'<option value="off"{" selected" if current=="off" else ""}>{h(t("tg_s_off"))}</option>'
                          +''.join(f'<option value="{h(cron)}"{" selected" if cron==current else ""}>{h(cron)} — {h(t(key))}</option>' for cron,key in TG_SCHEDULES)
                          +f'<option value="custom"{" selected" if custom else ""}>{h(t("tg_custom"))}</option></select>'
                          +f'<label class="tg-custom" data-tg-custom><span>{h(t("tg_custom_hint"))}</span>'
                          +f'<input name="digest_custom" value="{h(current if custom else "")}" placeholder="30 8 * * 1-5" spellcheck="false" autocomplete="off"></label>')
                cards=''
                for group,glyph,events in TG_EVENT_GROUPS:
                    items=''
                    for event in events:
                        on=chosen.get(event)
                        check=(f'<label class="tg-check"><input type="checkbox" name="ev_{event}" value="1"{" checked" if on else ""} data-tg-event>'
                               f'<span>{h(t("tg_e_"+event))}</span></label>')
                        if event in TG_THRESHOLD_EVENTS:     # "CPU load above [90] %" on one line
                            check=(f'<div class="tg-check-line">{check}<label class="tg-threshold"><input type="number" name="th_{event}" '
                                   f'min="10" max="100" step="1" required value="{int(limits.get(event,90))}" '
                                   f'aria-label="{h(t("tg_e_"+event))}, %"><span>%</span></label></div>')
                        items+=check
                    count=sum(1 for e in events if chosen.get(e))
                    title=h(t('tg_g_'+group))
                    cards+=(f'<fieldset class="tg-card" data-tg-group><legend class="tg-legend">{title}</legend>'
                            f'<div class="tg-card-head" aria-hidden="false">{icon(glyph,17)}<strong aria-hidden="true">{title}</strong>'
                            f'<span class="tg-count" data-tg-count>{count}/{len(events)}</span>'
                            f'<input type="checkbox" class="tg-group-toggle" data-tg-all aria-label="{h(t("tg_all"))}: {title}"'
                            f'{" checked" if count==len(events) else ""}></div><div class="tg-card-body">{items}</div></fieldset>')
                notify_rows=''.join((
                    tg_row(t('tg_schedule'),t('tg_schedule_hint'),schedule),
                    tg_row(t('tg_backup_file'),t('tg_backup_file_on') if bot.get('encrypted_backups') else t('tg_backup_file_off'),
                           tg_switch('backup_file',bot.get('backup_file'),t('tg_backup_file'))),
                    f'<div class="tg-row tg-row-events"><div class="tg-row-text"><strong>{h(t("tg_events"))}</strong><small>{h(t("tg_events_hint"))}</small></div>'
                    f'<div class="tg-cards">{cards}</div></div>',
                ))
                tabs=tabs.replace('@@STATE@@',state)
                body+=(f'<section class="tg-block">{notice_html}'
                       f'<form method="post" action="/maintenance/telegram" id="tg-form">{csrf(request)}'
                       f'<input type="hidden" name="sub" value="{sub}" data-tab-memory>'
                       f'<input type="hidden" name="events_form" value="1">{tabs}'
                       f'<div class="tg-tab-panel" id="tg-panel-panel" role="tabpanel" aria-labelledby="tg-tab-panel"{" hidden" if sub!="panel" else ""}>{panel_rows}</div>'
                       f'<div class="tg-tab-panel" id="tg-panel-notify" role="tabpanel" aria-labelledby="tg-tab-notify"{" hidden" if sub!="notify" else ""}>{notify_rows}</div>'
                       f'<div class="tg-footer"><label class="tg-password"><span>{h(t("tg_password_row"))}</span>'
                       f'<input type="password" name="password" autocomplete="current-password"><small>{h(t("tg_password_row_hint"))}</small></label>'
                       f'<div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("check",17)}{h(t("tg_save"))}</button>'
                       f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/telegram/test" formnovalidate>{icon("send",16)}{h(t("tg_test"))}</button>'
                       f'</div></div></form></section>')
                body+=telegram_extras(request,t,bot)
        elif tab=='import':
            body+=import_tab(request,t)
        elif tab=='logs':
            body+=logs_tab(request,t,lang,part)
        elif tab=='update':
            body+=update_tab(request,t,lang,part)
        elif tab=='audit':
            body+=audit_tab(request,t)
    except (RuntimeError,ValueError,KeyError,TypeError) as exc:
        return error_page(request,t('maintenance_error'),exc)
    if part and page_tab in ('backups','security','telegram'):
        body=body[:start]+pick_part(body[start:],part,MAINT_FIRST[page_tab])
    body+='</div></div>'
    return page(t('nav_maintenance_short'),body,request)


@app.post('/maintenance/backup')
async def make_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    try: ctl('backup-create',{})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse('/maintenance?tab=backups',status_code=303)


def backup_bulk_bar(request, t, count):
    """0.43: several backups deleted at once: tick them on the cards, then one button."""
    if count < 2: return ''
    deleted = request.query_params.get('deleted', '')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("backup_deleted_n").format(n=deleted))}</span></p>'
              if deleted.isdigit() and int(deleted) > 1 else '')
    return (f'{notice}<form method="post" action="/maintenance/backup/delete" id="backup-bulk" class="backup-bulk" data-bulk-form '
            f'data-confirm="{h(t("backup_bulk_confirm"))}">{csrf(request)}'
            f'<label class="check-field"><input type="checkbox" data-bulk-all="backup-bulk"><span>{h(t("backup_pick_all"))}</span></label>'
            f'<span class="backup-bulk-count" data-bulk-count data-label="{h(t("backup_picked"))}">{h(t("backup_picked").format(n=0))}</span>'
            f'<button class="btn btn-danger btn-small" type="submit" disabled data-bulk-submit>{icon("trash",15)}{h(t("backup_delete_picked"))}</button></form>')


def remote_storage_panel(request, t, remote, encrypted):
    """0.43: remote backup storage set up from the panel (it was "sudo awg31 backup-remote s3|sftp" only)."""
    remote = remote or {}
    configured = bool(remote.get('configured'))
    kind = remote.get('type') or 's3'
    state = request.query_params.get('remote', '')
    notice = ''
    if state == 'tested':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("remote_tested"))}</span></p>'
    elif state == 'off':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("remote_turned_off"))}</span></p>'
    elif state == 'failed':
        notice = (f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(t("remote_failed"))} '
                  f'<span class="mono">{h(request.session.pop("remote_error", ""))}</span></span></p>')
    status = (f'<div class="encryption-status encryption-enabled">{icon("upload",14)}<span>{h(t("remote_on"))} '
              f'<span class="mono">{h(remote.get("target", ""))}</span></span></div>' if configured else
              f'<div class="encryption-status remote-none">{icon("info",14)}<span>{h(t("remote_off_web"))}</span></div>')
    if not encrypted:
        return (f'<section class="backup-encryption-panel remote-panel" id="remote-storage"><h3>{icon("upload",18)}{h(t("remote_title"))}</h3>'
                f'{notice}{status}<p class="info-line">{icon("info",14)}<span>{h(t("remote_need_encryption"))}</span></p></section>')
    val = lambda key, default='': h(str(remote.get(key, default) if configured else default))
    def field(name, label, value='', kind_='text', extra='', hint=''):
        return (f'<label class="field"><span>{h(label)}</span><input type="{kind_}" name="{name}" value="{value}" autocomplete="off" '
                f'spellcheck="false" {extra}>' + (f'<small>{h(hint)}</small>' if hint else '') + '</label>')
    s3 = ('<div class="fields-grid" data-remote-kind="s3">'
          + field('endpoint', t('remote_endpoint'), val('endpoint', 'https://s3.amazonaws.com'), extra='data-need-s3')
          + field('region', t('remote_region'), val('region', 'us-east-1'))
          + field('bucket', t('remote_bucket'), val('bucket'), extra='data-need-s3')
          + field('prefix', t('remote_prefix'), val('prefix'), hint=t('remote_prefix_hint'))
          + field('access_key', t('remote_access'), '', extra='' if configured and kind == 's3' else 'data-need-s3',
                  hint=t('remote_secret_keep') if configured and kind == 's3' else '')
          + field('secret_key', t('remote_secret'), '', 'password',
                  'autocomplete="new-password"' + ('' if configured and kind == 's3' else ' data-need-s3'),
                  t('remote_secret_keep') if configured and kind == 's3' else '')
          + '</div>')
    sftp = ('<div class="fields-grid" data-remote-kind="sftp">'
            + field('host', t('remote_host'), val('host'), extra='data-need-sftp')
            + field('port', t('remote_port'), val('port', '22'), 'number', 'min="1" max="65535"')
            + field('user', t('remote_user'), val('user'), extra='data-need-sftp')
            + field('path', t('remote_path'), val('path', '/'), hint=t('remote_path_hint'))
            + '</div>')
    key = ''
    if configured and kind == 'sftp' and remote.get('public_key'):
        key = (f'<div class="remote-key"><span>{h(t("remote_key_hint").format(user=remote.get("user", ""), host=remote.get("host", "")))}</span>'
               f'<code class="mono" data-copy-source>{h(remote["public_key"])}</code></div>')
    kinds = ''.join(f'<label class="mode-card"><input type="radio" name="type" value="{k}"{" checked" if kind == k else ""} data-remote-type>'
                    f'<span class="mode-card-body"><strong>{icon("archive" if k == "s3" else "terminal",17)}<span>{h(t("remote_" + k))}</span></strong>'
                    f'<small>{h(t("remote_" + k + "_hint"))}</small></span></label>' for k in ('s3', 'sftp'))
    buttons = (f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/backup/remote/off" formnovalidate '
               f'data-confirm-submit="{h(t("remote_off_confirm"))}">{icon("x",15)}{h(t("remote_turn_off"))}</button>'
               f'<button class="btn btn-secondary" type="submit" formaction="/maintenance/backup/remote/test" formnovalidate>'
               f'{icon("activity",15)}{h(t("remote_test"))}</button>' if configured else '')
    return (f'<section class="backup-encryption-panel remote-panel" id="remote-storage"><h3>{icon("upload",18)}{h(t("remote_title"))}</h3>'
            f'{notice}{status}<p class="info-line">{h(t("remote_intro"))}</p>{key}'
            f'<form method="post" action="/maintenance/backup/remote/save" class="remote-form" data-remote-form>{csrf(request)}'
            f'<fieldset class="mode-choice"><legend>{h(t("remote_type"))}</legend>{kinds}</fieldset>{s3}{sftp}'
            f'<div class="fields-grid"><label class="field"><span>{h(t("panel_password"))}</span>'
            f'<input type="password" name="password" required autocomplete="current-password"></label></div>'
            f'<div class="form-actions">{buttons}<button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("remote_save"))}</button></div>'
            f'</form></section>')


@app.post('/maintenance/backup/delete')
async def remove_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    names=list(dict.fromkeys(str(x) for x in form.getlist('name')))
    if not names or len(names)>100 or not all(re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',n) for n in names):
        raise HTTPException(400,detail='Invalid backup name')
    try: ctl('backup-delete',{'name':names[0]} if len(names)==1 else {'names':names})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse(f'/maintenance?tab=backups&deleted={len(names)}',status_code=303)


@app.post('/maintenance/backup/remote/{action}')
async def backup_remote_change(request: Request, action: str):
    """0.43: remote backup storage from the panel: save (and test at once), test, or turn off."""
    form=await request.form();require_csrf(request,form.get('csrf',''))
    if action not in ('save','test','off'): raise HTTPException(404)
    back='/maintenance?tab=backup-encryption'
    try:
        if action=='off':
            ctl('backup-remote-set',{'off':True,'password':str(form.get('password',''))})
            return RedirectResponse(back+'&remote=off#remote-storage',status_code=303)
        if action=='save':
            kind=str(form.get('type',''))
            if kind=='s3':
                payload={'type':'s3',**{k:str(form.get(k,'')).strip()[:300] for k in ('endpoint','region','bucket','prefix','access_key')},
                         'secret_key':str(form.get('secret_key',''))[:300]}
                if not payload['secret_key'] or not payload['access_key']: payload['keep_secret']=True
            elif kind=='sftp':
                payload={'type':'sftp',**{k:str(form.get(k,'')).strip()[:300] for k in ('host','port','user','path')}}
            else: raise HTTPException(422)
            ctl('backup-remote-set',{**payload,'password':str(form.get('password',''))})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    try: ctl('backup-remote-test',{})
    except RuntimeError as exc:
        request.session['remote_error']=str(exc)[:300]
        return RedirectResponse(back+'&remote=failed#remote-storage',status_code=303)
    return RedirectResponse(back+'&remote=tested#remote-storage',status_code=303)


@app.post('/maintenance/backup/policy')
async def backup_schedule_update(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    fields=('frequency','hour','minute','weekday','retention_days','max_copies','verify')
    data={key: str(form.get(key,'')) for key in fields}
    try: ctl('backup-policy-set',data)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse('/maintenance?tab=backup-schedule',status_code=303)


@app.post('/maintenance/backup/encryption/{action}')
async def backup_encryption_change(request: Request, action: str):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    if action not in ('enable','disable','change'): raise HTTPException(404)
    password = str(form.get('password', ''))
    reply = {}
    try:
        if action in ('enable', 'change'):
            passphrase = str(form.get('passphrase', ''))
            confirm = str(form.get('confirm', ''))
            if passphrase != confirm:
                raise RuntimeError('Passwords do not match')
            if action == 'enable':
                ctl('backup-encryption-set', {'enabled': True, 'passphrase': passphrase, 'password': password})
            else:
                reply = ctl('backup-encryption-change', {'passphrase': passphrase, 'password': password})
        else:
            ctl('backup-encryption-set', {'enabled': False, 'password': password})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    if reply.get('skipped'):
        lang = lang_of(request)
        body = (f'<section class="card message-card"><h2>{icon("lock",20)} {h(tr(lang,"enc_change"))}</h2>'
                f'<p>{h(tr(lang,"enc_reencrypted").format(count=reply.get("reencrypted",0)))}</p>'
                f'<p class="info-line">{h(tr(lang,"enc_skipped"))}</p><ul>'
                + ''.join(f'<li class="mono">{h(name)}</li>' for name in reply['skipped'])
                + f'</ul><a class="btn btn-primary" href="/maintenance?tab=backup-encryption">{h(tr(lang,"back"))}</a></section>')
        return page(tr(lang, 'enc_change'), body, request)
    return RedirectResponse('/maintenance?tab=backup-encryption',status_code=303)


def backup_when(item):
    """The time of a backup as 2026-11-13 11:51 UTC (the archive keeps it as 20261113T115105Z)."""
    stamp = str(item.get('created_at') or item.get('name', '')[6:22])
    found = re.fullmatch(r'([0-9]{4})([0-9]{2})([0-9]{2})T([0-9]{2})([0-9]{2})[0-9]{2}Z?', stamp[:16])
    return f'{found[1]}-{found[2]}-{found[3]} {found[4]}:{found[5]} UTC' if found else (stamp + ' UTC' if stamp else '')


def backup_upload_panel(request, t):
    """0.47: a backup file from the computer joins the copies (checked first), ready to restore."""
    return f'''<section class="maint-form-panel backup-upload" id="backup-upload">
      <h3>{icon('upload',19)}{h(t('backup_upload_title'))}</h3>
      <p class="info-line">{h(t('backup_upload_hint'))}</p>
      <form method="post" action="/maintenance/backup/upload" enctype="multipart/form-data" class="backup-upload-form">{csrf(request)}
        <label class="profile-drop file-drop" data-file-drop>
          <input type="file" name="file" required data-file-input accept=".gz,.gpg,application/gzip,application/pgp-encrypted,application/octet-stream">
          {icon('upload',24)}<strong data-file-label data-many="{{n}}">{h(t('backup_upload_drop'))}</strong>
          <small>awg31-YYYYMMDDTHHMMSSZ-….tar.gz[.gpg]</small></label>
        <div class="backup-upload-footer"><p class="info-line">{icon('info',14)}<span>{h(t('backup_upload_note'))}</span></p>
          <button class="btn btn-primary" type="submit" data-busy-text="{h(t('backup_upload_busy'))}">{icon('upload',16)}{h(t('backup_upload_button'))}</button></div>
      </form></section>'''


RESTORE_UNIT = re.compile(r'^awg31-restore-[0-9a-f]{10}$')


def restore_progress(request, t):
    """0.47.1: while a restore runs the tab waits for the panel to restart; then it shows what happened."""
    running = request.query_params.get('restoring', '')
    if RESTORE_UNIT.fullmatch(running):
        return (f'<div class="restore-progress" role="status" data-restore-wait data-started="{PROCESS_STARTED}" '
                f'data-done="/maintenance?tab=restore&amp;restored={running}">'
                f'<span class="restore-spinner" aria-hidden="true"></span><p data-restore-text>{h(t("restore_running"))}</p>'
                f'<p class="restore-slow" data-restore-slow hidden>{h(t("restore_slow"))} '
                f'<a href="/maintenance?tab=restore&amp;restored={running}">{h(t("restore_see"))}</a></p></div>')
    done = request.query_params.get('restored', '')
    if not RESTORE_UNIT.fullmatch(done):
        return ''
    try:
        state = ctl('backup-restore-status', {'unit': done})
    except RuntimeError:
        state = {}
    if state.get('ok'):
        text = t('restore_done').format(name=state.get('restored', ''), servers=', '.join(state.get('interfaces') or []),
                                        safe=state.get('pre_restore_backup', ''))
        return f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(text)}</span></p>'
    if state.get('error'):
        return f'<div class="maint-warning is-error" role="alert">{icon("alert",20)}<p>{h(t("restore_failed").format(error=state["error"]))}</p></div>'
    return f'<p class="bulk-notice" role="status">{icon("info",16)}<span>{h(t("restore_unknown"))}</span></p>'


def restore_panel(request, t, lang, backups):
    """0.39.1: the archives as a list to pick from, the check and the restore side by side."""
    word = 'ВОССТАНОВИТЬ' if lang == 'ru' else 'RESTORE'
    warning = restore_progress(request, t) + f'<div class="maint-warning">{icon("alert",20)}<p>{h(t("maint_restore_warning_short"))}</p></div>'
    if not backups:
        return (warning + f'<section class="maint-form-panel restore-panel"><div class="restore-empty">{icon("archive",28)}'
                f'<strong>{h(t("maint_no_backups"))}</strong><p>{h(t("restore_empty_hint"))}</p>'
                f'<a class="btn btn-secondary" href="/maintenance?tab=backups">{icon("plus",16)}{h(t("restore_go_copies"))}</a></div></section>'
                + backup_upload_panel(request, t))
    checked = request.query_params.get('checked', '')
    notice = ''
    if checked and any(item['name'] == checked for item in backups):
        said = t('backup_uploaded_ok') if request.query_params.get('uploaded') == '1' else t('backup_check_good')
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(said)}: '
                  f'<span class="mono">{h(checked)}</span></span></p>')
    chosen = checked if notice else backups[0]['name']
    items = ''
    for item in backups:
        when = backup_when(item)
        lock = (f'<span class="restore-tag is-locked">{icon("lock",13)}{h(t("restore_encrypted"))}</span>'
                if item.get('encrypted') or item['name'].endswith('.gpg') else '')
        good = (f'<span class="restore-tag is-good">{icon("check",13)}{h(t("restore_verified"))}</span>'
                if notice and item['name'] == checked else '')
        items += (f'<label class="restore-item"><input type="radio" name="name" value="{h(item["name"])}"'
                  f'{" checked" if item["name"] == chosen else ""} required>'
                  f'<span class="restore-item-main"><strong>{h(when)}</strong><small class="mono">{h(item["name"])}</small></span>'
                  f'<span class="restore-item-meta">{good}{lock}<span class="restore-size">{h(human_size(int(item.get("size") or 0)))}</span></span></label>')
    return (warning + notice + f'''<section class="maint-form-panel restore-panel">
      <div class="restore-head"><h3>{icon('archive',19)}{h(t('backup_select'))}</h3><span class="info-chip">{h(t('maint_backup_count'))}: {len(backups)}</span></div>
      <p class="info-line">{h(t('backup_global_note'))}</p>
      <form method="post" action="/maintenance/restore" class="restore-picker" data-restore-form>{csrf(request)}
        <fieldset class="restore-list"><legend class="sr-only">{h(t('backup_select'))}</legend>{items}</fieldset>
        <div class="restore-actions">
          <label class="field restore-word"><span>{h(t('restore_confirm'))}</span>
            <input type="text" name="confirmation" autocomplete="off" required placeholder="{word}" data-restore-word="{word}"></label>
          <div class="restore-buttons">
            <button class="btn btn-secondary" type="submit" formaction="/maintenance/backup/check" formnovalidate>{icon('check',16)}{h(t('backup_check'))}</button>
            <button class="btn btn-danger" type="submit" data-restore-submit data-confirm-submit="{h(t('restore_warn'))}">{icon('restart',16)}{h(t('backup_restore'))}</button>
          </div></div>
      </form></section>''' + backup_upload_panel(request, t))


BACKUP_UPLOAD_LIMIT = 20 * 1024 * 1024


@app.post('/maintenance/backup/upload')
async def upload_backup(request: Request):
    require_admin(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    form = await request.form(max_files=1, max_fields=8, max_part_size=BACKUP_UPLOAD_LIMIT + 1024 * 1024)
    require_csrf(request, form.get('csrf', ''))
    item = form.get('file')
    if not hasattr(item, 'read'): raise HTTPException(422)
    data = await item.read(BACKUP_UPLOAD_LIMIT + 1)
    if not data: raise HTTPException(422)
    back = '/maintenance?tab=restore'
    if len(data) > BACKUP_UPLOAD_LIMIT:
        return error_page(request, t('backup_upload_error'), RuntimeError(t('backup_upload_big')), back=back)
    try:
        result = ctl('backup-import', {'name': str(getattr(item, 'filename', '') or '')[:200],
                                       'content': base64.b64encode(data).decode()})
    except RuntimeError as exc:
        # "Not a usable backup: ERROR: <why>" from the check: the reason in the panel's language.
        reason = re.sub(r'^Not a usable backup:\s*(?:ERROR:\s*)?', '', str(exc)).strip()
        return error_page(request, t('backup_upload_error'), RuntimeError(reason), back=back)
    return RedirectResponse(f'/maintenance?tab=restore&checked={quote(result["name"])}&uploaded=1', status_code=303)


@app.post('/maintenance/backup/check')
async def verify_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    name=str(form.get('name',''))
    if not re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',name):
        raise HTTPException(400)
    try: ctl('backup-check',{'name':name})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse(f'/maintenance?tab=restore&checked={quote(name)}',status_code=303)


@app.post('/maintenance/restore')
async def restore_backup(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    expected='ВОССТАНОВИТЬ' if lang=='ru' else 'RESTORE'
    if str(form.get('confirmation','')).strip()!=expected:
        raise HTTPException(status_code=400,detail='Restore confirmation mismatch')
    name=str(form.get('name',''))
    if not re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',name):
        raise HTTPException(400,detail='Invalid backup name')
    try:
        ctl('backup-check',{'name':name})
        result=ctl('backup-restore',{'name':name})
    except RuntimeError as exc:
        return error_page(request,tr(lang,'maintenance_error'),exc,back='/maintenance?tab=restore')
    # 0.47.1: back to the tab (a refresh cannot send the form again), which waits for the restart.
    return RedirectResponse(f"/maintenance?tab=restore&restoring={quote(str(result.get('scheduled','')))}",status_code=303)


@app.get('/maintenance/backup/{name}')
def download_backup(request: Request, name: str):
    require_auth(request)
    if not re.fullmatch(r'awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?',name):
        raise HTTPException(404)
    try: value=ctl('backup-export',{'name':name})
    except RuntimeError: raise HTTPException(404)
    return Response(base64.b64decode(value['content'],validate=True),
                    media_type='application/octet-stream',headers={
         'Content-Disposition':f'attachment; filename="{name}"',
         'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})


@app.post('/maintenance/totp/{action}')
async def totp_change(request: Request, action: str):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    if action not in ('enable','disable','regenerate'): raise HTTPException(404)
    payload={'password':str(form.get('password','')),'code':str(form.get('code',''))}
    if action in ('enable','regenerate'): payload['secret']=str(form.get('secret',''))
    if action=='regenerate': payload['current_code']=str(form.get('current_code',''))
    payload.update(acct_payload(request))
    me=current(request)
    try: result=ctl('totp-enable' if action in ('enable','regenerate') else 'totp-disable',payload)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    end_sessions(account=me['name'], why=f'{me["name"]}: two-factor changed')
    request.session.clear()            # this account's sessions ended: sign in again, now with the new rule
    if result.get('recovery_codes'):
        lang=lang_of(request)
        return recovery_codes_page(request, result['recovery_codes'], lambda key: tr(lang, key))
    return RedirectResponse('/login',status_code=303)


@app.post('/maintenance/telegram')
async def telegram_update(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    payload={'admins':str(form.get('admins','')),'viewers':str(form.get('viewers','')),'lang':str(form.get('lang','ru'))}
    if form.get('events_form')=='1':
        preset=str(form.get('digest_preset','off'))
        payload.update(
            digest=str(form.get('digest_custom','')).strip() if preset=='custom' else preset,
            enabled=form.get('enabled')=='1', backup_file=form.get('backup_file')=='1',
            api_base=str(form.get('api_base','')).strip(), token=str(form.get('token','')).strip(),
            events={event:form.get('ev_'+event)=='1' for _,_,events in TG_EVENT_GROUPS for event in events},
            thresholds={event:str(form.get('th_'+event,'')).strip() for event in TG_THRESHOLD_EVENTS})
    else:                                   # an older page still open in a browser tab
        payload.update(digest=str(form.get('digest','off')),
                       notify={g:form.get('notify_'+g)=='1' for g in NOTIFY_GROUPS})
    if form.get('password'): payload['password']=str(form.get('password'))
    try: ctl('telegram-set',payload)
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    sub='notify' if form.get('sub')=='notify' else 'panel'
    return RedirectResponse(f'/maintenance?tab=telegram&sub={sub}&done=saved',status_code=303)


@app.post('/maintenance/telegram/test')
async def telegram_test(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    try: ctl('telegram-test',{})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    sub='notify' if form.get('sub')=='notify' else 'panel'
    return RedirectResponse(f'/maintenance?tab=telegram&sub={sub}&done=tested',status_code=303)


@app.post('/maintenance/telegram/connect')
async def telegram_connect(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    if form.get('cancel')=='1':
        try: ctl('telegram-connect',{'cancel':True})
        except RuntimeError as exc: return error_page(request,tr(lang,'maintenance_error'),exc)
        return RedirectResponse('/maintenance?tab=telegram',status_code=303)
    confirming=form.get('confirm')=='1'
    payload={'admin_id':str(form.get('admin_id','')).strip(),'confirm':confirming,
             'setup_id':str(form.get('setup_id','')).strip()}
    if not confirming:
        payload.update(token=str(form.get('token','')).strip(),lang=str(form.get('lang',lang)),
                       admins=str(form.get('admins','')).strip(),
                       notify={group:form.get('notify_'+group)=='1' for group in NOTIFY_GROUPS},
                       password=str(form.get('password','')))
    try: result=ctl('telegram-connect',payload)
    except RuntimeError as exc: return error_page(request,tr(lang,'maintenance_error'),exc)
    if result.get('pending'):
        candidates=result.get('candidates',[])
        choices=''.join(f'<label class="check-field"><input type="radio" name="admin_id" value="{h(item["id"])}" required><span>{h(item["label"] or "Telegram")} · ID {h(item["id"])}</span></label>' for item in candidates)
        content=f'''<section class="maint-form-panel"><h3>{icon('radio',19)}{h(tr(lang,'tg_confirm_title'))}</h3>
            <p class="info-line">{h(tr(lang,'tg_confirm_hint'))}</p>
            <form method="post" action="/maintenance/telegram/connect">{csrf(request)}
            <input type="hidden" name="setup_id" value="{h(result.get('setup_id',''))}">
            {choices or '<p class="error-message">'+h(tr(lang,'tg_no_candidates'))+'</p>'}
            <button class="btn btn-primary" type="submit" name="confirm" value="1" {'disabled' if not candidates else ''}>{h(tr(lang,'tg_confirm'))}</button>
            <button class="btn btn-secondary" type="submit" name="cancel" value="1" formnovalidate>{h(tr(lang,'cancel_action'))}</button>
            </form></section>'''
        response=page(tr(lang,'maint_telegram'),content,request)
        response.headers['Cache-Control']='no-store'
        return response
    return RedirectResponse('/maintenance?tab=telegram',status_code=303)


@app.post('/maintenance/telegram/disconnect')
async def telegram_disconnect(request: Request):
    form=await request.form()
    require_csrf(request,form.get('csrf',''))
    try: ctl('telegram-disconnect',{'password':str(form.get('password',''))})
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    return RedirectResponse('/maintenance?tab=telegram',status_code=303)


@app.get('/maintenance/profile')
@app.get('/servers/{interface}/settings/profile')
def export_profile(request: Request, interface: str = ''):
    require_auth(request)
    try: profile=control(request,'profile-export')
    except RuntimeError as exc: return error_page(request,tr(lang_of(request),'maintenance_error'),exc)
    iface=selected_server(request)
    return Response(json.dumps(profile,indent=2,ensure_ascii=False),media_type='application/json',
      headers={'Content-Disposition':f'attachment; filename="{iface}-profile.json"',
               'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'})




@app.post('/maintenance/password')
async def change_password(request: Request):
    form=await request.form();require_csrf(request,form.get('csrf',''))
    lang=lang_of(request)
    new=str(form.get('new',''))
    if new!=str(form.get('confirm','')):
        return error_page(request,tr(lang,'maintenance_error'),tr(lang,'password_mismatch'))
    me=current(request)
    try: ctl('password-change',{'old_password':str(form.get('old','')),'new_password':new,**acct_payload(request)})
    except RuntimeError as exc: return error_page(request,tr(lang,'maintenance_error'),exc)
    end_sessions(account=me['name'], why=f'{me["name"]}: password changed')
    request.session.clear()
    return RedirectResponse('/login',status_code=303)


# ------------------------------------------------------------------ 0.14: logs, connection history, masking
LOG_SOURCE_KEYS = ('panel', 'bot', 'helper', 'sampler', 'backup', 'kernel-check', 'kernel')
LOG_LINE_CHOICES = (100, 200, 500, 1000)


def utc_minute(stamp):
    try: return datetime.fromtimestamp(int(stamp), timezone.utc).strftime('%Y-%m-%d %H:%M')
    except (TypeError, ValueError, OverflowError, OSError): return '—'


def duration_text(seconds, lang):
    seconds = max(0, int(seconds))
    hours, minutes = seconds // 3600, seconds % 3600 // 60
    if hours >= 24: return f'{hours // 24} {"д" if lang == "ru" else "d"} {hours % 24} {"ч" if lang == "ru" else "h"}'
    if hours: return f'{hours} {"ч" if lang == "ru" else "h"} {minutes} {"мин" if lang == "ru" else "min"}'
    return f'{max(1, minutes)} {"мин" if lang == "ru" else "min"}'


def log_query(request):
    """The viewer's choices from the query string, checked the same way the controller checks them."""
    params = request.query_params
    source = params.get('source', 'panel')
    if source not in LOG_SOURCE_KEYS and not re.fullmatch(r'server:awg(?:0|[1-9][0-9]?)', source): source = 'panel'
    level = params.get('level', 'all')
    if level not in ('error', 'warning', 'all'): level = 'all'
    try: lines = int(params.get('lines', 200))
    except ValueError: lines = 200
    if lines not in LOG_LINE_CHOICES: lines = 200
    query = ''.join(c for c in params.get('query', '')[:100] if ord(c) >= 32)
    return {'source': source, 'level': level, 'lines': lines, 'query': query}


def logs_tab(request, t, lang, part='services'):
    choice = log_query(request)
    status = ctl('logging-status', {})
    settings, debug = status.get('settings', {}), status.get('debug', {})
    servers = [s.get('interface') for s in server_list() if isinstance(s, dict)]
    try:
        lines = ctl('logs-read', choice).get('lines', [])
        log_error = ''
    except RuntimeError as exc:
        lines, log_error = [], str(exc)
    sources = [(key, t('log_src_' + key.replace('-', '_'))) for key in LOG_SOURCE_KEYS] + \
              [(f'server:{iface}', t('log_src_server').format(iface=iface)) for iface in servers]
    def options(pairs, current):
        return ''.join(f'<option value="{h(value)}"{" selected" if str(value) == str(current) else ""}>{h(label)}</option>'
                       for value, label in pairs)
    viewer = f'''<section class="logs-card">
      <h3>{icon('logs', 18)}{h(t('logs_view'))}</h3>
      <p class="logs-warning">{icon('info', 16)}{h(t('logs_view_hint'))}</p>
      <form class="logs-filter" method="get" action="/maintenance" data-logs-form>
        <input type="hidden" name="tab" value="logs">
        <label><span>{h(t('logs_source'))}</span><select name="source">{options(sources, choice['source'])}</select></label>
        <label><span>{h(t('logs_level'))}</span><select name="level">{options((('all', t('logs_level_all')), ('warning', t('logs_level_warning')), ('error', t('logs_level_error'))), choice['level'])}</select></label>
        <label><span>{h(t('logs_lines'))}</span><select name="lines">{options(((n, str(n)) for n in LOG_LINE_CHOICES), choice['lines'])}</select></label>
        <label class="logs-search"><span>{h(t('logs_search'))}</span><input name="query" value="{h(choice['query'])}" maxlength="100" autocomplete="off" spellcheck="false"></label>
        <div class="logs-buttons">
          <button class="btn btn-primary" type="submit">{icon('search', 16)}{h(t('logs_show'))}</button>
          <button class="btn btn-secondary" type="submit" formaction="/maintenance/logs/download">{icon('download', 16)}{h(t('logs_download'))}</button>
          <label class="logs-auto"><input type="checkbox" data-logs-auto><span>{h(t('logs_auto'))}</span></label>
        </div>
      </form>
      {f'<p class="error-message">{h(log_error)}</p>' if log_error else ''}
      <pre class="log-view" data-log-view tabindex="0" aria-label="{h(t('logs_view'))}">{h(chr(10).join(lines)) or h(t('logs_empty'))}</pre>
      <p class="logs-count" data-log-count>{h(t('logs_count').format(n=len(lines)))}</p>
    </section>'''
    masking = settings.get('masking', 'partial')
    history_form = f'''<section class="logs-card">
      <h3>{icon('clock', 18)}{h(t('logs_history'))}</h3>
      <form method="post" action="/maintenance/logs/settings">{csrf(request)}
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_history_on'))}</strong><small>{h(t('logs_history_hint'))}</small></div>
          <div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="history" value="1"{" checked" if settings.get('history') else ""} aria-label="{h(t('logs_history_on'))}"><span aria-hidden="true"></span></label></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_retention'))}</strong><small>{h(t('logs_retention_hint'))}</small></div>
          <div class="tg-row-control"><input type="number" name="retention_days" min="1" max="365" required value="{int(settings.get('retention_days', 30))}"></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_traffic_days'))}</strong><small>{h(t('logs_traffic_days_hint'))}</small></div>
          <div class="tg-row-control"><input type="number" name="traffic_days" min="7" max="730" required value="{int(settings.get('traffic_days', 32))}"></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_client_days'))}</strong><small>{h(t('logs_client_days_hint'))}</small></div>
          <div class="tg-row-control"><input type="number" name="client_traffic_days" min="7" max="730" required value="{int(settings.get('client_traffic_days', 62))}"></div></div>
        <div class="tg-row"><div class="tg-row-text"><strong>{h(t('logs_masking'))}</strong><small>{h(t('logs_masking_hint'))}</small></div>
          <div class="tg-row-control"><select name="masking">{options((('none', t('logs_mask_none')), ('partial', t('logs_mask_partial')), ('full', t('logs_mask_full'))), masking)}</select></div></div>
        <div class="tg-actions logs-save"><button class="btn btn-primary" type="submit">{icon('check', 16)}{h(t('logs_save'))}</button></div>
      </form></section>'''
    until = int(debug.get('until') or 0)
    if debug.get('enabled'):
        debug_state = f'<span class="tg-state is-on">{h(t("logs_debug_on").format(until=utc_minute(until)))}</span>'
        debug_button = f'<button class="btn btn-secondary" type="submit" name="enable" value="0">{h(t("logs_debug_stop"))}</button>'
    else:
        debug_state = f'<span class="tg-state">{h(t("logs_debug_off"))}</span>'
        debug_button = (f'<button class="btn btn-primary" type="submit" name="enable" value="1"'
                        f'{"" if debug.get("available", True) else " disabled"}>{icon("activity", 16)}{h(t("logs_debug_start"))}</button>')
    debug_card = f'''<section class="logs-card">
      <div class="logs-card-head"><h3>{icon('activity', 18)}{h(t('logs_debug'))}</h3>{debug_state}</div>
      <p class="logs-warning">{icon('alert', 16)}{h(t('logs_debug_warning'))}</p>
      <p class="info-line">{h(t('logs_debug_hint'))}</p>
      <form method="post" action="/maintenance/logs/debug" class="tg-actions">{csrf(request)}{debug_button}
        <a class="btn btn-secondary" href="/maintenance?tab=logs&amp;source=kernel">{h(t('logs_debug_view'))}</a></form>
    </section>'''
    report_card = f'''<section class="logs-card">
      <h3>{icon('archive', 18)}{h(t('logs_report'))}</h3>
      <p class="info-line">{h(t('logs_report_hint'))}</p>
      <form method="post" action="/maintenance/logs/report" class="tg-actions">{csrf(request)}
        <button class="btn btn-secondary" type="submit">{icon('download', 16)}{h(t('logs_report_button'))}</button></form>
    </section>'''
    if part == 'connections': inner = history_form + database_card(request, t, lang)
    elif part == 'debug': inner = debug_card + report_card
    else: inner = viewer
    return f'<div class="logs-workspace">{inner}</div>'


def audit_tab(request, t):
    params = request.query_params
    query = {'event': params.get('event', ''), 'since': params.get('since', '')[:10], 'until': params.get('until', '')[:10],
             'query': params.get('query', '')[:80], 'page': params.get('page', '1')}
    result = ctl('audit-search', query)
    def keep(**changes):
        merged = {**{k: v for k, v in query.items() if v and k != 'page'}, **changes}
        return '/maintenance?tab=audit&' + '&'.join(f'{quote(str(k))}={quote(str(v))}' for k, v in merged.items() if v)
    events = ''.join(f'<option value="{h(e)}"{" selected" if e == query["event"] else ""}>{h(e)}</option>' for e in result.get('events', []))
    rows = ''.join(f'''<li class="audit-entry"><span class="audit-time">{h(item.get('timestamp', '')[:19].replace('T', ' '))}</span>
        <span class="audit-event">{h(item.get('event', ''))}</span><span class="audit-target">{h(item.get('target', ''))}</span>{f'<span class="audit-actor">{icon("users",13)}{h(item["actor"])}</span>' if item.get('actor') else ''}</li>'''
        for item in result.get('entries', []))
    page_no, pages = int(result.get('page', 1)), int(result.get('pages', 1))
    pager = (f'<nav class="audit-pager" aria-label="{h(t("audit_pages"))}">'
             + (f'<a class="btn btn-secondary btn-small" href="{h(keep(page=page_no - 1))}">← {h(t("audit_newer"))}</a>' if page_no > 1 else '')
             + f'<span>{h(t("audit_page").format(page=page_no, pages=pages, total=result.get("total", 0)))}</span>'
             + (f'<a class="btn btn-secondary btn-small" href="{h(keep(page=page_no + 1))}">{h(t("audit_older"))} →</a>' if page_no < pages else '')
             + '</nav>')
    return f'''<form class="logs-filter audit-filter" method="get" action="/maintenance">
        <input type="hidden" name="tab" value="audit">
        <label><span>{h(t('audit_event'))}</span><select name="event"><option value="">{h(t('audit_all_events'))}</option>{events}</select></label>
        <label><span>{h(t('audit_since'))}</span><input type="date" name="since" value="{h(query['since'])}"></label>
        <label><span>{h(t('audit_until'))}</span><input type="date" name="until" value="{h(query['until'])}"></label>
        <label class="logs-search"><span>{h(t('logs_search'))}</span><input name="query" value="{h(query['query'])}" maxlength="80" autocomplete="off"></label>
        <div class="logs-buttons"><button class="btn btn-primary" type="submit">{icon('search', 16)}{h(t('logs_show'))}</button>
        <button class="btn btn-secondary" type="submit" formaction="/maintenance/audit.csv">{icon('download', 16)}CSV</button></div>
      </form>
      <ol class="audit-entries">{rows or '<li class="empty-state">' + h(t('audit_empty')) + '</li>'}</ol>{pager}'''


def sessions_section(request, name, t, lang):
    try: data = control(request, 'sessions', {'name': name, 'limit': 50})
    except RuntimeError: return ''
    items = data.get('sessions', [])
    if not data.get('history') and not items:
        return (f'<section class="card detail-card client-sessions"><div class="section-title"><h2>{icon("clock", 20)}{h(t("sessions_title"))}</h2></div>'
                f'<p class="info-line">{h(t("sessions_off"))} <a href="/maintenance?tab=connections">{h(t("sessions_enable"))}</a></p></section>')
    now = time.time()
    rows = ''
    for item in items:
        active = not item.get('ended')
        end = int(item.get('ended') or item.get('last_seen') or 0)
        rows += (f'<tr><td>{h(utc_minute(item.get("started")))}</td>'
                 f'<td>{h(t("sessions_now")) if active else h(utc_minute(end))}</td>'
                 f'<td>{h(duration_text((now if active else end) - int(item.get("started") or 0), lang))}</td>'
                 f'<td class="mono">{h(item.get("address") or "—")}</td>'
                 f'<td>{h(human_size(int(item.get("rx") or 0) + int(item.get("tx") or 0)))}</td></tr>')
    table = (f'<div class="table-scroll sessions-table"><table><thead><tr><th>{h(t("sessions_start"))}</th><th>{h(t("sessions_end"))}</th>'
             f'<th>{h(t("sessions_length"))}</th><th>{h(t("sessions_address"))}</th><th>{h(t("sessions_traffic"))}</th></tr></thead>'
             f'<tbody>{rows}</tbody></table></div>') if rows else f'<p class="info-line">{h(t("sessions_empty"))}</p>'
    note = t('sessions_note').format(days=data.get('retention_days', 30)) + (' ' + t('sessions_paused') if not data.get('history') else '')
    return (f'<section class="card detail-card client-sessions"><div class="section-title"><h2>{icon("clock", 20)}{h(t("sessions_title"))}</h2></div>'
            f'<p class="info-line">{h(note)}</p>{table}</section>')


# ---------------------------------------------------------------- 0.16: update and rollback from the panel
def release_notes_text(body, limit=4000):
    """GitHub release notes as plain text: no markup reaches the page."""
    text = re.sub(r'\r\n?', '\n', str(body or '')).strip()
    text = re.sub(r'^#{1,6}\s*', '', text, flags=re.M)
    text = re.sub(r'\*\*(.+?)\*\*', r'\1', text)
    text = re.sub(r'`([^`]+)`', r'\1', text)
    text = re.sub(r'\[([^\]]+)\]\((https?://[^)]+)\)', r'\1', text)
    return text[:limit] + ('…' if len(text) > limit else '')


def nice_time(stamp):
    return str(stamp or '').replace('T', ' ').replace('Z', ' UTC')


def update_tab(request, t, lang, part='version'):
    status = ctl('update-status')
    state = status.get('state') or {}
    version = status.get('version') or panel_version()
    newer = newer_release()
    running = bool(status.get('running'))
    notice = ''
    if request.query_params.get('checked') == '1':
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>'
                  f'{h(t("update_checked_new").format(version=newer) if newer else t("update_checked_none"))}</span></p>')
    elif request.query_params.get('checked') == '0':
        notice = f'<p class="bulk-notice is-warn" role="status">{icon("alert",16)}<span>{h(t("update_check_failed"))}</span></p>'
    elif request.query_params.get('snapshot') == 'keep' and request.query_params.get('n', '').isdigit():
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>'
                  f'{h(t("update_snap_keep_saved").format(n=int(request.query_params["n"])))}</span></p>')
    elif request.query_params.get('snapshot') == 'deleted':
        many = request.query_params.get('n', '1')
        text = t('update_snap_deleted_n').format(n=int(many)) if many.isdigit() and int(many) > 1 else t('update_snap_deleted')
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(text)}</span></p>'
    check = (f'<form method="post" action="/maintenance/update/check" class="inline">{csrf(request)}'
             f'<button class="btn btn-secondary btn-small" type="submit"{" disabled" if running else ""}>{icon("restart",15)}{h(t("update_check"))}</button></form>')
    known = _latest.get('tag') or ''
    checked_at = (datetime.fromtimestamp(_latest['checked'], timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
                  if _latest.get('checked') else '')
    checked_note = f'<small>{h(t("update_checked_at").format(when=checked_at))}</small>' if checked_at else ''
    head = (f'<section class="maint-form-panel update-card"><div class="update-versions">'
            f'<div><span class="update-label">{h(t("update_installed"))}</span><strong class="mono">v{h(version or "?")}</strong></div>'
            f'<div><span class="update-label">{h(t("update_latest"))}</span><strong class="mono">{h(known or "—")}</strong>'
            f'{checked_note}</div>'
            f'<div class="update-check">{check}</div></div>')
    if not status.get('available'):
        unavailable = f'<p class="info-line">{icon("info",14)}<span>{h(t("update_unavailable"))}</span></p></section>'
        if part == 'rollback':                                      # no updater, so no snapshots either
            return notice + '<section class="maint-form-panel update-card">' + unavailable
        return notice + head + unavailable
    if newer:
        notes = release_notes_text(_latest.get('body'))
        url = _latest.get('url') or f'https://github.com/{REPOSITORY}/releases/tag/{newer}'
        head += (f'<div class="update-new"><h3>{icon("arrow-up",18)}{h(t("update_available").format(version=newer))}</h3>'
                 + (f'<pre class="release-notes">{h(notes)}</pre>' if notes else '')
                 + f'<p><a href="{h(url)}" target="_blank" rel="noopener noreferrer">{h(t("update_notes_link"))}</a></p>'
                 f'<form method="post" action="/maintenance/update" class="update-form" data-confirm="{h(t("update_confirm").format(version=newer))}">{csrf(request)}'
                 f'<input type="hidden" name="action" value="update"><input type="hidden" name="target" value="{h(newer)}">'
                 f'<label class="field"><span>{h(t("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'
                 f'<button class="btn btn-primary" type="submit"{" disabled" if running else ""}>{icon("arrow-up",16)}{h(t("update_button").format(version=newer))}</button></form>'
                 f'<p class="info-line">{h(t("update_how"))}</p></div>')
    else:
        head += f'<p class="update-latest-ok">{icon("check",16)}<span>{h(t("update_none"))}</span></p>'
    head += '</section>'
    # Progress of the last run (live while it runs: the page asks for it every two seconds).
    progress = ''
    if state:
        label = {'running': 'update_running', 'ok': 'update_ok', 'failed': 'update_failed'}.get(state.get('status'), 'update_running')
        what = (t('update_what_update').format(target=state.get('target', '')) if state.get('action') == 'update'
                else t('update_what_rollback').format(target=state.get('target', '')))
        progress = (f'<section class="maint-form-panel update-progress" id="update-progress" data-update-status="{h(state.get("status",""))}"'
                    f' data-update-version="{h(version)}" data-update-running="{"1" if running else "0"}"'
                    f' data-text-restarting="{h(t("update_restarting"))}" data-text-ok="{h(t("update_ok"))}"'
                    f' data-text-failed="{h(t("update_failed"))}" data-text-running="{h(t("update_running"))}">'
                    f'<header><h3>{icon("activity",18)}{h(what)}</h3><span class="update-state is-{h(state.get("status",""))}" data-update-label>{h(t(label))}</span></header>'
                    f'<p class="info-line" data-update-times>{h(nice_time(state.get("started","")))}{" → " + h(nice_time(state.get("finished",""))) if state.get("finished") else ""}</p>'
                    f'<pre class="update-log" id="update-log" tabindex="0">{h(status.get("log",""))}</pre>'
                    f'<p class="update-reload" hidden data-update-reload><a class="btn btn-primary" href="/maintenance?tab=update">{h(t("update_reload"))}</a></p>'
                    f'</section>')
    usable = [x for x in status.get('snapshots', []) if x.get('usable')]
    # One small form per snapshot for deleting it; the buttons sit in the rows and point at them.
    deletes = ''.join(f'<form method="post" action="/maintenance/update/snapshot-delete" id="snapdel-{n}" class="snapshot-delete-form" '
                      f'data-confirm="{h(t("update_snap_delete_confirm").format(version=item.get("version") or "?"))}">{csrf(request)}'
                      f'<input type="hidden" name="name" value="{h(item["name"])}"></form>'
                      for n, item in enumerate(status.get('snapshots', [])))
    partial = [(n, x) for n, x in enumerate(status.get('snapshots', [])) if not x.get('usable')]
    snaps = status.get('snapshots', [])
    keep = int(status.get('keep') or 5)
    # 0.38: how many snapshots to keep (1-20); extra ones go at the next update.
    keep_options = ''.join(f'<option value="{n}"{" selected" if n == keep else ""}>{n}</option>' for n in (1, 2, 3, 4, 5, 7, 10, 15, 20))
    if keep not in (1, 2, 3, 4, 5, 7, 10, 15, 20): keep_options = f'<option value="{keep}" selected>{keep}</option>' + keep_options
    keep_form = (f'<form method="post" action="/maintenance/update/snapshot-keep" class="snap-keep">{csrf(request)}'
                 f'<div class="snap-keep-text"><strong>{h(t("update_snap_keep"))}</strong><small>{h(t("update_snap_keep_hint"))}</small></div>'
                 f'<label class="field snap-keep-field"><span class="sr-only">{h(t("update_snap_keep"))}</span><select name="keep">{keep_options}</select></label>'
                 f'<button class="btn btn-secondary" type="submit">{icon("check",16)}{h(t("save"))}</button></form>')
    many = ''
    if len(snaps) > 1:
        # 0.37: several snapshots at once, in a dialog with tick boxes.
        ticks = ''.join(
            f'<label class="snap-pick"><input type="checkbox" name="name" value="{h(item["name"])}" data-snap-pick>'
            f'<strong class="mono">{h("v" + item["version"] if item.get("usable") and item.get("version") else t("update_snap_partial"))}</strong>'
            f'<small class="mono">{h(str(item.get("created",""))[:16].replace("T", " "))} UTC</small></label>' for item in snaps)
        many = (f'<button class="btn btn-secondary snap-many" type="button" data-modal-open="snap-delete-many"{" disabled" if running else ""}>'
                f'{icon("trash",15)}{h(t("update_snap_many"))}</button>'
                f'<dialog id="snap-delete-many" class="awg-modal awg-modal-small">'
                f'<div class="modal-header"><h2>{icon("trash",20)}{h(t("update_snap_many_title"))}</h2>'
                f'<button type="button" class="icon-btn modal-close" aria-label="{h(t("close_window"))}">{icon("x",20)}</button></div>'
                f'<div class="modal-body"><form method="post" action="/maintenance/update/snapshot-delete" class="snap-many-form" data-snap-many '
                f'data-confirm="{h(t("update_snap_many_confirm"))}">{csrf(request)}'
                f'<label class="check-field snap-all"><input type="checkbox" data-snap-all><span>{h(t("update_snap_all"))}</span></label>'
                f'<div class="snap-picks">{ticks}</div>'
                f'<p class="info-line">{icon("info",14)}<span>{h(t("update_snap_many_hint"))}</span></p>'
                f'<div class="modal-footer"><button class="btn btn-danger" type="submit" disabled data-snap-submit data-label="{h(t("update_snap_many_run"))}">'
                f'{icon("trash",16)}<span>{h(t("update_snap_many_run").format(n=0))}</span></button></div></form></div></dialog>')
    if usable:
        rows = ''
        for index, item in enumerate(usable):
            n = status['snapshots'].index(item)
            why = (t('update_snap_before').format(version=item.get('to', '')) if item.get('reason') == 'upgrade' and item.get('to')
                   else t('update_snap_rollback') if str(item.get('reason', '')).startswith('before rollback') else item.get('reason', ''))
            rows += (f'<div class="update-snapshot-row"><label class="update-snapshot"><input type="radio" name="target" value="{h(item["name"])}"{" checked" if index == 0 else ""}>'
                     f'<strong class="mono">v{h(item.get("version",""))}</strong><span>{h(why)}</span>'
                     f'<small class="mono">{h(str(item.get("created",""))[:16].replace("T", " "))} UTC</small></label>'
                     f'<button class="icon-btn snapshot-delete" type="submit" form="snapdel-{n}" title="{h(t("update_snap_delete"))}" '
                     f'aria-label="{h(t("update_snap_delete"))}: v{h(item.get("version",""))}"{" disabled" if running else ""}>{icon("trash",16)}</button></div>')
        rows += ''.join(f'<div class="update-snapshot-row is-partial"><span class="update-snapshot"><span>{h(t("update_snap_partial"))}</span>'
                        f'<small class="mono">{h(str(item.get("created",""))[:16].replace("T", " "))} UTC</small></span>'
                        f'<button class="icon-btn snapshot-delete" type="submit" form="snapdel-{n}" title="{h(t("update_snap_delete"))}" '
                        f'aria-label="{h(t("update_snap_delete"))}"{" disabled" if running else ""}>{icon("trash",16)}</button></div>'
                        for n, item in partial)
        rollback = (f'<section class="maint-form-panel update-rollback"><h3>{icon("restart",18)}{h(t("update_rollback_title"))}</h3>'
                    f'<p class="info-line">{h(t("update_rollback_hint").format(n=keep))}</p>'
                    f'<form method="post" action="/maintenance/update" data-confirm="{h(t("update_rollback_confirm"))}">{csrf(request)}'
                    f'<input type="hidden" name="action" value="rollback"><div class="update-snapshots">{rows}</div>'
                    f'<label class="field"><span>{h(t("password"))}</span><input type="password" name="password" required autocomplete="current-password"></label>'
                    f'<button class="btn btn-secondary" type="submit"{" disabled" if running else ""}>{icon("restart",16)}{h(t("update_rollback_button"))}</button>'
                    f'</form>{deletes}<div class="snap-foot"><p class="info-line">{icon("info",14)}<span>{h(t("update_snap_delete_hint"))}</span></p>'
                    f'{many}</div>{keep_form}</section>')
    else:
        leftovers = ''.join(f'<div class="update-snapshot-row is-partial"><span class="update-snapshot"><span>{h(t("update_snap_partial"))}</span>'
                            f'<small class="mono">{h(str(item.get("created",""))[:16].replace("T", " "))} UTC</small></span>'
                            f'<button class="icon-btn snapshot-delete" type="submit" form="snapdel-{n}" title="{h(t("update_snap_delete"))}" '
                            f'aria-label="{h(t("update_snap_delete"))}">{icon("trash",16)}</button></div>' for n, item in partial)
        rollback = (f'<section class="maint-form-panel update-rollback"><h3>{icon("restart",18)}{h(t("update_rollback_title"))}</h3>'
                    f'<p class="info-line">{h(t("update_rollback_none"))}</p>'
                    + (f'<div class="update-snapshots">{leftovers}</div>{deletes}<div class="snap-foot">{many}</div>' if leftovers else '') + keep_form + '</section>')
    return notice + (rollback if part == 'rollback' else head + progress)


@app.post('/maintenance/update/snapshot-keep')
async def snapshot_keep_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    keep = str(form.get('keep', ''))
    if not keep.isdigit() or not 1 <= int(keep) <= 20: raise HTTPException(422)
    try: ctl('snapshot-keep', {'keep': int(keep)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse(f'/maintenance?tab=rollback&snapshot=keep&n={int(keep)}', status_code=303)


@app.post('/maintenance/update/snapshot-delete')
async def snapshot_delete_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    names = [str(x) for x in form.getlist('name')]
    if not 1 <= len(names) <= 20 or any(not re.fullmatch(r'awg31-upgrade\.[A-Za-z0-9_.-]{4,64}', n) for n in names): raise HTTPException(422)
    # One trash button sends one name; the dialog "delete several" (0.37) sends the ticked ones.
    try: ctl('snapshot-delete', {'name': names[0]} if len(names) == 1 else {'names': names})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=rollback&snapshot=deleted' + (f'&n={len(names)}' if len(names) > 1 else ''), status_code=303)


@app.post('/maintenance/update/check')
async def update_check(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    ok = _fetch_latest_release(force=True)
    _latest['checked'] = time.time()
    return RedirectResponse('/maintenance?tab=update&checked=' + ('1' if ok else '0'), status_code=303)


@app.post('/maintenance/update')
async def update_start_route(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    action = str(form.get('action', ''))
    target = str(form.get('target', ''))
    if action not in ('update', 'rollback') or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+|awg31-upgrade\.[A-Za-z0-9_.-]{4,64}', target):
        raise HTTPException(422)
    try:
        ctl('update-start', {'action': action, 'target': target, 'password': str(form.get('password', ''))})
    except RuntimeError as exc:
        return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=update', status_code=303)


@app.get('/api/update-status')
def update_status_api(request: Request):
    require_auth(request)
    try: status = ctl('update-status')
    except RuntimeError as exc: return JSONResponse({'error': str(exc)}, status_code=400)
    return JSONResponse({'state': status.get('state') or {}, 'running': bool(status.get('running')),
                         'log': status.get('log', ''), 'version': status.get('version', '')},
                        headers={'Cache-Control': 'no-store'})




@app.get('/api/logs')
def logs_api(request: Request):
    require_auth(request)
    try: return JSONResponse(ctl('logs-read', log_query(request)), headers={'Cache-Control': 'no-store'})
    except RuntimeError as exc: return JSONResponse({'error': str(exc)}, status_code=400)


@app.get('/maintenance/logs/download')
def logs_download(request: Request):
    require_auth(request)
    choice = log_query(request)
    try: lines = ctl('logs-read', choice).get('lines', [])
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    name = f"awg31-{choice['source'].replace(':', '-')}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.txt"
    return Response('\n'.join(lines) + '\n', media_type='text/plain; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})


@app.post('/maintenance/logs/settings')
async def logs_settings(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('logging-set', {'history': form.get('history') == '1', 'retention_days': str(form.get('retention_days', '30')),
                             'masking': str(form.get('masking', 'partial')),
                             'traffic_days': str(form.get('traffic_days', '32')),
                             'client_traffic_days': str(form.get('client_traffic_days', '62'))})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=connections', status_code=303)


@app.post('/maintenance/logs/debug')
async def logs_debug(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('handshake-debug', {'enable': form.get('enable') == '1'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=debug', status_code=303)


@app.post('/maintenance/logs/report')
async def logs_report(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: report = ctl('support-report', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    name = str(report.get('name', ''))
    if not re.fullmatch(r'awg31-support-[0-9]{8}T[0-9]{6}Z\.tar\.gz', name): raise HTTPException(500, detail='Invalid report')
    return Response(base64.b64decode(report.get('data', '')), media_type='application/gzip',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})


@app.get('/maintenance/audit.csv')
def audit_csv(request: Request):
    require_auth(request)
    import csv
    params = request.query_params
    query = {'event': params.get('event', ''), 'since': params.get('since', '')[:10], 'until': params.get('until', '')[:10],
             'query': params.get('query', '')[:80], 'size': 1000}
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(['timestamp', 'event', 'target', 'account'])
    try:
        page_no = 1
        while page_no <= 50:                       # at most 50 000 rows
            result = ctl('audit-search', {**query, 'page': page_no})
            for item in result.get('entries', []):
                target = str(item.get('target', ''))
                if target[:1] in '=+-@': target = "'" + target   # no formulas when opened in a spreadsheet
                writer.writerow([item.get('timestamp', ''), item.get('event', ''), target, item.get('actor', '')])
            if page_no >= int(result.get('pages', 1)): break
            page_no += 1
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    name = f"awg31-audit-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.csv"
    return Response(out.getvalue(), media_type='text/csv; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{name}"', 'Cache-Control': 'no-store'})









def ago_text(lang, seconds):
    'A short "12 s ago" for the presence column; the exact time stays in the tooltip.'
    seconds = max(0, int(seconds))
    for limit, size, unit in ((60, 1, 'unit_s'), (3600, 60, 'unit_m'), (86400, 3600, 'unit_h'), (None, 86400, 'unit_d')):
        if limit is None or seconds < limit:
            return tr(lang, 'ago').format(t=f'{seconds // size} {tr(lang, unit)}')






# ------------------------------------------------------------------ 0.20: owners with several devices
OWNER_ID_RE = re.compile(r'^o[0-9a-f]{10}$')
OWNER_KINDS = ('phone', 'laptop', 'tablet', 'router', 'tv')


def owners_all():
    try: result = ctl('owners', {})
    except RuntimeError: return []
    owners = result.get('owners') if isinstance(result, dict) else None
    return [o for o in owners if isinstance(o, dict) and OWNER_ID_RE.fullmatch(str(o.get('id', '')))] if isinstance(owners, list) else []


def owner_choice(form):
    """The owner picked in a client form; a bare Telegram ID (older forms, scripts) still works."""
    if 'owner_id' in form:
        owner = str(form.get('owner_id', '')).strip()
        if owner and not OWNER_ID_RE.fullmatch(owner): raise HTTPException(422, detail='Invalid owner')
        return {'owner_id': owner}
    if 'telegram_id' in form:
        return {'telegram_id': str(form.get('telegram_id', '')).strip()}
    return {}


def owner_devices_text(o, lang):
    count = int(o.get('device_count') or 0)
    return f'{count} / {o["max_devices"]}' if o.get('max_devices') else str(count)


def owner_select(owners, current, field_id, lang):
    options = [f'<option value="">{h(tr(lang, "owner_none"))}</option>']
    for o in owners:
        label = o['name'] + (f' · {o["telegram_id"]}' if o.get('telegram_id') else '') + f' ({owner_devices_text(o, lang)})'
        options.append(f'<option value="{h(o["id"])}"{" selected" if o["id"] == current else ""}>{h(label)}</option>')
    return (f'<label class="field" for="{field_id}"><span>{h(tr(lang, "owner"))}</span>'
            f'<select id="{field_id}" name="owner_id">{"".join(options)}</select>'
            f'<small>{h(tr(lang, "owner_hint"))} <a href="/owners">{h(tr(lang, "owners_manage"))}</a></small></label>')


def owner_state(o, lang):
    blocked = o.get('blocked') or ''
    key = {'quota': 'owner_state_quota', 'expired': 'owner_state_expired'}.get(blocked, 'owner_state_ok')
    return f'<span class="access-pill {"is-off" if blocked else "is-on"}">{h(tr(lang, key))}</span>'


def owner_traffic(o, lang, period=True):
    used = human_size(o.get('used_bytes') or 0)
    if not o.get('traffic_limit_bytes'):
        return used
    text = f'{used} / {human_size(o["traffic_limit_bytes"])}'
    return text + (f' {tr(lang, "owner_per_month")}' if period and o.get('quota_period') == 'monthly' else '')


def owner_form(request, o, servers, lang, action):
    t = lambda key: tr(lang, key)
    o = o or {}
    homes = ''.join(f'<option value="{h(x)}"{" selected" if o.get("home_server") == x else ""}>{h(x)}</option>' for x in servers)
    return f'''<form method="post" action="{h(action)}" class="owner-form">{csrf(request)}
      <div class="fields-grid">
        {form_field('name', o.get('name', ''), t('owner_name'), field_id=('owner-name-' + o.get('id', 'new')))}
        {form_field('telegram_id', o.get('telegram_id', ''), t('telegram_id'), t('owner_telegram_hint'), required=False, field_id=('owner-telegram-' + o.get('id', 'new')))}
        {form_field('quota_gib', gib_format(o.get('traffic_limit_bytes', 0)), t('owner_quota'), t('owner_quota_hint'), required=False, field_id=('owner-quota-' + o.get('id', 'new')))}
        {expiry_field(o.get('expires_at') or '', 'owner-expires-' + o.get('id', 'new'), lang)}
        {form_field('max_devices', str(int(o.get('max_devices') or 0)), t('owner_max'), t('owner_max_hint'), required=False, field_id=('owner-max-' + o.get('id', 'new')))}
        <label class="field" for="owner-home-{h(o.get('id', 'new'))}"><span>{h(t('owner_home'))}</span>
          <select id="owner-home-{h(o.get('id', 'new'))}" name="home_server"><option value="">{h(t('owner_home_first'))}</option>{homes}</select>
          <small>{h(t('owner_home_hint'))}</small></label>
        {form_field('comment', o.get('comment', ''), t('comment'), required=False, field_id=('owner-comment-' + o.get('id', 'new')))}
      </div>
      <label class="check-field"><input type="checkbox" name="quota_monthly" value="1"{' checked' if o.get('quota_period') == 'monthly' else ''}><span>{h(t('quota_monthly'))}</span></label>
      <label class="check-field"><input type="checkbox" name="self_add" value="1"{' checked' if o.get('self_add') else ''}><span>{h(t('owner_self_add'))}</span></label>
      {('<label class="check-field"><input type="checkbox" name="reset_used" value="1"><span>' + h(t('owner_reset')) + '</span></label>') if o.get('id') else ''}
      <button class="btn btn-primary" type="submit">{icon('check', 16)}{h(t('owner_save' if o.get('id') else 'owner_create'))}</button>
    </form>'''


def owner_payload(form):
    try: max_devices = int(str(form.get('max_devices', '0')).strip() or 0)
    except ValueError: raise HTTPException(422, detail='Invalid device maximum') from None
    return {'name': str(form.get('name', '')), 'telegram_id': str(form.get('telegram_id', '')).strip(),
            'comment': str(form.get('comment', '')), 'traffic_limit_bytes': gib_bytes(form.get('quota_gib', '0') or '0'),
            'quota_period': 'monthly' if form.get('quota_monthly') == '1' else '', 'expires_at': str(form.get('expires_at', '')),
            'max_devices': max_devices, 'self_add': form.get('self_add') == '1',
            'home_server': str(form.get('home_server', '')), 'reset_used': form.get('reset_used') == '1'}


def server_names():
    return [x['interface'] for x in server_list() if SERVER_RE.fullmatch(x.get('interface', ''))]


@app.get('/owners')
def owners_page(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    owners = owners_all()
    rows = ''.join(
        f'''<tr data-text="{h((o['name'] + ' ' + (o.get('telegram_id') or '') + ' ' + (o.get('comment') or '')).lower())}">
          <td class="client-name">{icon('users', 16)}<a href="/owners/{h(o['id'])}"><strong>{h(o['name'])}</strong></a>
            {('<small class="muted">' + h(o['comment']) + '</small>') if o.get('comment') else ''}</td>
          <td>{('<code>' + h(o['telegram_id']) + '</code>') if o.get('telegram_id') else '<span class="muted">—</span>'}</td>
          <td class="mono">{h(owner_devices_text(o, lang))}</td>
          <td class="mono">{h(owner_traffic(o, lang))}</td>
          <td class="mono">{h((o.get('expires_at') or '')[:10] or '—')}</td>
          <td>{owner_state(o, lang)}</td>
          <td class="actions-cell"><a class="btn btn-secondary btn-small" href="/owners/{h(o['id'])}">{h(t('owner_open'))}</a></td></tr>'''
        for o in owners)
    if not rows:
        rows = (f'<tr><td colspan="7"><div class="empty-state">{icon("users", 26)}<strong>{h(t("owners_empty"))}</strong>'
                f'<span>{h(t("owners_empty_hint"))}</span></div></td></tr>')
    saved = request.query_params.get('deleted') == '1'
    body = (f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("owner_deleted"))}</span></p>' if saved else '') + f'''
    <section class="card owners-card" id="owners"><div class="section-title"><div>
      <span class="section-overline">OWNERS</span><h2>{icon('users', 20)}{h(t('owners'))}</h2>
      <p class="section-subtitle">{h(t('owners_hint'))}</p></div></div>
      <div class="table-scroll"><table class="owners-table"><thead><tr><th>{h(t('owner'))}</th><th>Telegram</th>
      <th>{h(t('owner_devices'))}</th><th>{h(t('traffic'))}</th><th>{h(t('expires'))}</th><th>{h(t('owner_state'))}</th><th></th></tr></thead>
      <tbody>{rows}</tbody></table></div>
      <details class="new-instance new-owner"><summary class="btn btn-primary">{icon('plus', 16)}{h(t('owner_new'))}</summary>
      <p class="info-line">{h(t('owner_new_hint'))}</p>{owner_form(request, None, server_names(), lang, '/owners')}</details>
    </section>'''
    return page(t('owners'), body, request)


@app.post('/owners')
async def owner_create(request: Request):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    try: result = ctl('owner-set', owner_payload(form))
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/owners/{result["owner"]["id"]}?saved=1', status_code=303)


def find_owner(owner_id):
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    found = next((o for o in owners_all() if o['id'] == owner_id), None)
    if not found: raise HTTPException(404)
    return found


@app.get('/owners/{owner_id}')
def owner_page(request: Request, owner_id: str):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    o = find_owner(owner_id)
    servers = server_names()
    now_ts = int(time.time())
    devices = ''.join(
        f'''<tr><td><code>{h(d['interface'])}</code></td>
          <td class="client-name">{icon('server', 16)}<a href="/servers/{h(d['interface'])}/clients/{quote(d['name'], safe='')}">{h(d['name'])}</a></td>
          <td><span class="access-pill {'is-on' if d.get('enabled') else 'is-off'}">{h(t('access_on' if d.get('enabled') else 'access_off'))}</span>
            {('<small class="access-note">' + h(t('owner_limit_note')) + '</small>') if str(d.get('disabled_reason') or '').startswith('owner_') else ''}</td>
          <td class="mono">{h(human_size(d.get('used_bytes') or 0))}</td>
          <td><small class="handshake">{h(ago_text(lang, now_ts - int(d['last_handshake'])) if d.get('last_handshake') else t('never'))}</small></td></tr>'''
        for d in o.get('devices', []))
    if not devices:
        devices = f'<tr><td colspan="5"><div class="empty-state"><span>{h(t("owner_no_devices"))}</span></div></td></tr>'
    limit = int(o.get('traffic_limit_bytes') or 0)
    share = min(100, round(100 * int(o.get('used_bytes') or 0) / limit)) if limit else 0
    full = bool(o.get('max_devices')) and int(o.get('device_count') or 0) >= int(o['max_devices'])
    kinds = ''.join(f'<option value="{k}">{h(t("kind_" + k))}</option>' for k in OWNER_KINDS)
    homes = ''.join(f'<option value="{h(x)}"{" selected" if (o.get("home_server") or servers[0] if servers else "") == x else ""}>{h(x)}</option>' for x in servers)
    add_device = (f'<p class="info-line">{icon("info", 14)}<span>{h(t("owner_full"))}</span></p>' if full else f'''
      <form method="post" action="/owners/{h(o['id'])}/device" class="owner-device-form">{csrf(request)}
      <div class="fields-grid">
        <label class="field" for="device-server"><span>{h(t('owner_server'))}</span><select id="device-server" name="interface">{homes}</select></label>
        <label class="field" for="device-kind"><span>{h(t('owner_kind'))}</span><select id="device-kind" name="kind">{kinds}</select></label>
        <label class="field" for="device-name"><span>{h(t('client_name'))}</span>
          <input id="device-name" name="name" pattern="[A-Za-z0-9][A-Za-z0-9_\\-]*" maxlength="32" placeholder="{h(t('owner_name_auto'))}"></label>
      </div>
      {('<label class="check-field"><input type="checkbox" name="owner_export" value="1" checked><span>' + h(t('owner_export')) + '</span></label>') if o.get('telegram_id') else ''}
      <button class="btn btn-primary" type="submit">{icon('plus', 16)}{h(t('owner_add_device'))}</button></form>''')
    notice = ''
    if request.query_params.get('saved') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check", 16)}<span>{h(t("owner_saved"))}</span></p>'
    body = notice + f'''<div class="owner-detail">
    <section class="card owner-summary"><div class="section-title"><div>
      <span class="section-overline"><a href="/owners">{h(t('owners'))}</a></span>
      <h2>{icon('users', 20)}{h(o['name'])}</h2>
      <p class="section-subtitle">{h(o.get('comment') or '')}</p></div>{owner_state(o, lang)}</div>
      <div class="server-home-numbers owner-numbers">
        <div><strong>{h(owner_devices_text(o, lang))}</strong><span>{h(t('owner_devices'))}</span></div>
        <div><strong>{h(owner_traffic(o, lang, False))}</strong><span>{h(t('owner_traffic_month' if o.get('quota_period') == 'monthly' else 'owner_traffic_all'))}</span>
          {('<progress class="owner-meter" max="100" value="' + str(share) + '" aria-label="' + h(t('owner_quota')) + '">' + str(share) + '%</progress>') if limit else ''}</div>
        <div><strong>{h((o.get('expires_at') or '')[:10] or t('owner_no_term'))}</strong><span>{h(t('expires'))}</span></div>
        <div><strong>{h(o.get('telegram_id') or '—')}</strong><span>Telegram{(' · ' + h(t('owner_self_add_on'))) if o.get('self_add') else ''}</span></div>
      </div></section>
    <section class="card owner-devices"><div class="section-title"><h2>{icon('server', 20)}{h(t('owner_devices'))}</h2></div>
      <div class="table-scroll"><table><thead><tr><th>{h(t('owner_server'))}</th><th>{h(t('name'))}</th><th>{h(t('access'))}</th>
      <th>{h(t('traffic'))}</th><th>{h(t('last_seen'))}</th></tr></thead><tbody>{devices}</tbody></table></div>
      <h3>{icon('plus', 17)}{h(t('owner_add_device'))}</h3>{add_device}</section>
    <section class="card owner-edit"><div class="section-title"><h2>{icon('settings', 20)}{h(t('owner_limits'))}</h2></div>
      <p class="info-line">{h(t('owner_limits_hint'))}</p>
      {owner_form(request, o, servers, lang, '/owners/' + o['id'])}
      <form method="post" action="/owners/{h(o['id'])}/delete" class="owner-delete" data-confirm="{h(t('owner_delete_confirm'))}">{csrf(request)}
      <button class="btn btn-danger" type="submit">{icon('trash', 16)}{h(t('owner_delete'))}</button></form></section></div>'''
    return page(o['name'], body, request)


@app.post('/owners/{owner_id}')
async def owner_update(request: Request, owner_id: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    try: ctl('owner-set', {'id': owner_id, **owner_payload(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/owners/{owner_id}?saved=1', status_code=303)


@app.post('/owners/{owner_id}/delete')
async def owner_remove(request: Request, owner_id: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    try: ctl('owner-delete', {'id': owner_id})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse('/owners?deleted=1', status_code=303)


@app.post('/owners/{owner_id}/device')
async def owner_device(request: Request, owner_id: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not OWNER_ID_RE.fullmatch(owner_id): raise HTTPException(404)
    iface = str(form.get('interface', ''))
    kind = str(form.get('kind', 'phone'))
    name = str(form.get('name', '')).strip()
    if not SERVER_RE.fullmatch(iface) or kind not in OWNER_KINDS or (name and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,31}', name)):
        raise HTTPException(422)
    try:
        made = ctl('owner-device-add', {'owner_id': owner_id, 'interface': iface, 'kind': kind, 'name': name,
                                        'owner_export': form.get('owner_export') == '1'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/servers/{made["interface"]}/clients/{quote(made["name"], safe="")}', status_code=303)





# ------------------------------------------------------------------ 0.21: clients from other panels
IMPORT_SKIP_REASONS = ('key_mismatch', 'key_exists', 'no_address', 'invalid')


def import_options(t, servers, chosen='', keep_keys=True, keep_addresses=True, create_owners=True):
    options = ''.join(f'<option value="{h(x)}"{" selected" if x == chosen else ""}>{h(x)}</option>' for x in servers)
    def box(name, on, label):
        return f'<label class="check-field"><input type="checkbox" name="{name}" value="1"{" checked" if on else ""}><span>{h(t(label))}</span></label>'
    return (f'<label class="field" for="import-server"><span>{h(t("import_target"))}</span>'
            f'<select id="import-server" name="interface">{options}</select></label>'
            + box('keep_keys', keep_keys, 'import_keep_keys') + box('keep_addresses', keep_addresses, 'import_keep_addresses')
            + box('create_owners', create_owners, 'import_create_owners'))


def import_where(text):
    """Paths and file names of a source as code, the words around them as text."""
    parts = re.split(r'(/[A-Za-z0-9_./-]+|\b[A-Za-z0-9_-]+\.(?:conf|db|json)\b|\bclientsTable\b)', text)
    return ''.join(f'<code>{h(x[:1]) + h(x[1:]).replace("/", "/<wbr>")}</code>' if n % 2 else h(x) for n, x in enumerate(parts))


def import_tab(request, t):
    servers = server_names()
    sources = ''.join(f'<li><strong>{h(t("import_src_" + key))}</strong><span>{import_where(t("import_where_" + key))}</span></li>'
                      for key in ('wg_easy', 'xui', 'amnezia', 'conf'))
    return f"""<section class="maint-form-panel import-panel">
      <h3>{icon('file', 19)}{h(t('import_title'))}</h3>
      <ul class="import-sources">{sources}</ul>
      <form method="post" action="/maintenance/import" enctype="multipart/form-data" class="import-form">{csrf(request)}
        <div class="import-setup">
          <div class="import-files">
            <span class="import-label">{h(t('import_files'))}</span>
            <label class="profile-drop file-drop" data-file-drop>
              <input id="import-files" type="file" name="files" multiple required data-file-input
                accept=".db,.json,.conf,.sqlite,.sqlite3,clientsTable,application/json,text/plain">
              {icon('upload', 26)}<strong data-file-label data-many="{h(t('import_files_many'))}">{h(t('import_drop'))}</strong>
              <small>{h(t('import_files_hint'))}</small></label>
            <ul class="file-drop-list" data-file-list hidden></ul>
          </div>
          <div class="import-target">{import_options(t, servers, servers[0] if servers else '')}</div>
        </div>
        <div class="import-footer"><p class="info-line">{icon('info', 14)}<span>{h(t('import_note'))}</span></p>
          <button class="btn btn-primary" type="submit" data-busy-text="{h(t('import_reading'))}">{icon('search', 16)}{h(t('import_preview'))}</button></div>
      </form></section>"""


def no_store(response):
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.post('/maintenance/import')
async def import_clients(request: Request):
    require_auth(request)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    form = await request.form(max_files=8, max_fields=1200, max_part_size=4 * 1024 * 1024)
    require_csrf(request, form.get('csrf', ''))
    servers = server_names()
    iface = str(form.get('interface', ''))
    if iface not in servers: raise HTTPException(422)
    keep_keys, keep_addresses, create_owners = (form.get(k) == '1' for k in ('keep_keys', 'keep_addresses', 'create_owners'))
    if 'records' in form:
        return no_store(import_apply(request, form, t, iface, keep_keys, keep_addresses, create_owners))
    files = []
    for item in form.getlist('files'):
        if not hasattr(item, 'read'): continue
        data = await item.read(awg31import.MAX_FILE + 1)
        if data: files.append((str(getattr(item, 'filename', '') or 'file')[:80], data))
    if not files: raise HTTPException(422)
    try: found = awg31import.parse(files)
    except (ValueError, sqlite3.Error) as exc:
        return error_page(request, t('import_error'), RuntimeError(str(exc)[:300]))
    if not found['clients']:
        return error_page(request, t('import_error'), RuntimeError(t('import_empty')))
    rows = ''.join(
        f"""<tr><td><input type="checkbox" class="peer-select" name="pick" value="{n}" checked aria-label="{h(c['name'])}"></td>
          <td class="client-name"><strong>{h(c['name'])}</strong>{('<small class="muted">' + h(c['source_name']) + '</small>') if c['source_name'] != c['name'] else ''}</td>
          <td class="mono">{h(c['address'] or '—')}</td>
          <td>{h(t('import_key_kept' if c['private_key'] and keep_keys else 'import_key_new'))}</td>
          <td><span class="access-pill {'is-on' if c['enabled'] else 'is-off'}">{h(t('access_on' if c['enabled'] else 'access_off'))}</span></td>
          <td class="mono">{h((c['expires_at'] or '')[:10] or '—')}</td>
          <td class="mono">{h(human_size(c['traffic_limit_bytes']) if c['traffic_limit_bytes'] else '—')}</td>
          <td>{h(c['owner'] or (('Telegram ' + c['telegram_id']) if c['telegram_id'] else '—'))}</td></tr>"""
        for n, c in enumerate(found['clients']))
    owners = ''.join(f'<li><strong>{h(o["name"])}</strong> · {h(t("owner_quota"))}: {h(human_size(o["traffic_limit_bytes"]) if o["traffic_limit_bytes"] else "—")}'
                     f' · {h(t("expires"))}: {h((o["expires_at"] or "")[:10] or "—")}</li>' for o in found['owners'])
    warnings = ''.join(f'<p class="bulk-notice is-warn" role="alert">{icon("alert", 16)}<span>{h(t("import_warn_" + w))}</span></p>'
                       for w in found['warnings'])
    payload = json.dumps({'source': found['source'], 'clients': found['clients'], 'owners': found['owners']}, ensure_ascii=False)
    body = f"""<section class="card import-preview"><div class="section-title"><div>
      <span class="section-overline">{h(awg31import.SOURCES.get(found['source'], ''))}</span>
      <h2>{icon('users', 20)}{h(t('import_found').format(n=len(found['clients'])))}</h2>
      <p class="section-subtitle">{h(t('import_check'))}</p></div></div>{warnings}
      {('<div class="import-owners"><h3>' + h(t('import_owners')) + '</h3><ul>' + owners + '</ul></div>') if owners else ''}
      <form method="post" action="/maintenance/import">{csrf(request)}
      <textarea name="records" hidden>{h(payload)}</textarea>
      <div class="table-scroll"><table><thead><tr><th><input type="checkbox" id="select-all-peers" checked aria-label="{h(t('select_all'))}"></th>
        <th>{h(t('name'))}</th><th>{h(t('import_address'))}</th><th>{h(t('import_keys'))}</th><th>{h(t('access'))}</th>
        <th>{h(t('expires'))}</th><th>{h(t('quota'))}</th><th>{h(t('owner'))}</th></tr></thead><tbody>{rows}</tbody></table></div>
      <div class="import-options">{import_options(t, servers, iface, keep_keys, keep_addresses, create_owners)}</div>
      <div class="config-savebar"><span>{icon('info', 16)}{h(t('import_after'))}</span>
      <button class="btn btn-primary" type="submit" data-busy-text="{h(t('import_running'))}">{icon('check', 18)}{h(t('import_go'))}</button></div>
      </form></section>"""
    return no_store(page(t('maint_import'), body, request))


def import_apply(request, form, t, iface, keep_keys, keep_addresses, create_owners):
    try:
        found = json.loads(str(form.get('records', '')))
        picks = {int(x) for x in form.getlist('pick')}
    except (ValueError, TypeError):
        raise HTTPException(422) from None
    if not isinstance(found, dict) or not isinstance(found.get('clients'), list): raise HTTPException(422)
    chosen = [c for n, c in enumerate(found['clients']) if n in picks and isinstance(c, dict)]
    if not chosen: raise HTTPException(422)
    try:
        result = ctl('clients-import', {'interface': iface, 'source': str(found.get('source', '')), 'clients': chosen,
                                        'owners': found.get('owners') or [], 'keep_keys': keep_keys,
                                        'keep_addresses': keep_addresses, 'create_owners': create_owners})
    except RuntimeError as exc:
        return error_page(request, t('import_error'), exc)
    created = ''.join(f'<li><a href="/servers/{h(iface)}/clients/{quote(c["name"], safe="")}">{h(c["name"])}</a> '
                      f'<span class="mono">{h(c["ip"])}</span>{(" · " + h(t("import_key_kept"))) if c.get("kept_key") else ""}</li>'
                      for c in result.get('created', []))
    skipped = ''.join(f'<li><strong>{h(name)}</strong>: {h(t("import_skip_" + reason) if reason in IMPORT_SKIP_REASONS else reason)}</li>'
                      for name, reason in (result.get('skipped') or {}).items())
    body = f"""<section class="card import-result"><div class="section-title"><div>
      <h2>{icon('check', 20)}{h(t('import_done').format(n=len(result.get('created', [])), server=iface))}</h2>
      <p class="section-subtitle">{h(t('import_done_hint'))}</p></div></div>
      {('<p>' + h(t('import_owners_made').format(n=result.get('owners_created', 0))) + ' <a href="/owners">' + h(t('owners')) + '</a></p>') if result.get('owners_created') else ''}
      <ul class="import-list">{created}</ul>
      {('<h3>' + h(t('import_skipped')) + '</h3><ul class="import-list">' + skipped + '</ul>') if skipped else ''}
      <a class="btn btn-primary" href="/servers/{h(iface)}/clients">{h(t('clients'))}</a></section>"""
    return page(t('maint_import'), body, request)




# ------------------------------------------------------------------ 0.23: traffic chart of one client
CLIENT_WINDOWS = ('24h', '7d', '30d')


def nice_bytes_max(value):
    """A round top for the scale: 1, 2 or 5 times a power of 1024 units."""
    value = max(int(value or 0), 1)
    unit = 1
    while value > unit * 1024 and unit < 1024 ** 4:
        unit *= 1024
    for step in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000):
        if value <= step * unit:
            return step * unit
    return 1024 * unit


CT_UNITS = (('B', 1), ('KiB', 1024), ('MiB', 1024 ** 2), ('GiB', 1024 ** 3), ('TiB', 1024 ** 4))
CT_STEPS = (0.1, 0.2, 0.25, 0.5, 1, 2, 2.5, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000)


def traffic_scale(peak):
    """Round steps in one unit, as few as fit the peak in at most five: 0, 50, 100, 150 MiB."""
    peak = max(int(peak or 0), 1)
    name, size = CT_UNITS[0]
    for unit_name, unit_size in CT_UNITS:
        if peak >= unit_size: name, size = unit_name, unit_size
    for step in CT_STEPS:
        if (size > 1 or step >= 1) and math.ceil(peak / (step * size) - 1e-9) <= 5: break
    return name, size, step, max(2, math.ceil(peak / (step * size) - 1e-9))


def traffic_label(value, unit):
    return '0' if not value else f'{value:g} {unit}'


def client_traffic_svg(points, bucket, lang, t):
    """Bars in an SVG that stretches, labels in HTML that do not: the text keeps its size at any width."""
    n = max(len(points), 1)
    unit, size, step, rows = traffic_scale(max((p['rx'] + p['tx'] for p in points), default=0))
    top = rows * step * size
    days = ('пн', 'вт', 'ср', 'чт', 'пт', 'сб', 'вс') if lang == 'ru' else ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
    grid = ''.join(f'<line class="ct-grid" x1="0" x2="{n * 10}" y1="{min(99.5, max(0.5, 100 * k / rows)):.2f}" '
                   f'y2="{min(99.5, max(0.5, 100 * k / rows)):.2f}"/>' for k in range(rows + 1))
    bars, xs, skip = '', '', 0
    for i, p in enumerate(points):
        start = datetime.fromtimestamp(p['t'], timezone.utc)
        finish = datetime.fromtimestamp(p['t'] + bucket, timezone.utc)
        when = (f'{start.strftime("%d.%m %H:%M")}–{finish.strftime("%H:%M")}' if bucket < 86400 else start.strftime('%d.%m'))
        tip = f'{when} UTC · ↓ {human_size(p["tx"])} · ↑ {human_size(p["rx"])}'
        down, up = 100 * p['tx'] / top, 100 * p['rx'] / top
        x = i * 10 + 1.5
        current = ' is-current' if i == len(points) - 1 else ''
        bars += (f'<g class="ct-bar{current}" data-tip="{h(tip)}"><rect class="ct-hit" x="{i * 10}" y="0" width="10" height="100"/>'
                 + (f'<rect class="ct-tx" x="{x}" y="{100 - down:.2f}" width="7" height="{down:.2f}"/>' if down >= 0.05 else '')
                 + (f'<rect class="ct-rx" x="{x}" y="{100 - down - up:.2f}" width="7" height="{up:.2f}"/>' if up >= 0.05 else '')
                 + '</g>')
        if skip:
            skip -= 1
        elif bucket < 21600:
            xs += f'<span>{h(start.strftime("%H:%M") if start.hour % 3 == 0 else "")}</span>'
        elif bucket < 86400 and start.hour == 0:
            # A day's label sits under the middle of its four bars.
            width = min(86400 // bucket, len(points) - i)
            xs += f'<span class="ct-span-{width}">{h(days[start.weekday()] + " " + start.strftime("%d.%m"))}</span>'
            skip = width - 1
        elif bucket < 86400:
            xs += '<span></span>'
        else:
            xs += f'<span>{h(start.strftime("%d.%m") if (n - 1 - i) % 5 == 0 else "")}</span>'
    ys = ''.join(f'<span>{h(traffic_label(round(step * k, 2), unit))}</span>' for k in range(rows, -1, -1))
    return (f'<div class="ct-chart ct-cols-{n}" data-ct>'
            f'<div class="ct-yaxis" aria-hidden="true">{ys}</div>'
            f'<div class="ct-plot"><svg class="client-traffic-chart" viewBox="0 0 {n * 10} 100" preserveAspectRatio="none" role="img" '
            f'aria-label="{h(t("client_traffic_title"))}">{grid}{bars}</svg><div class="ct-tip" data-ct-tip hidden></div></div>'
            f'<div class="ct-xaxis" aria-hidden="true">{xs}</div></div>')


def client_traffic_section(request, name, t, lang):
    window = request.query_params.get('traffic', '24h')
    if window not in CLIENT_WINDOWS: window = '24h'
    try: data = control(request, 'client-history', {'name': name, 'window': window})
    except RuntimeError: return ''
    points = data.get('points') or []
    base = request.url.path
    tabs = ''.join(f'<a class="ct-tab{" is-active" if w == window else ""}" href="{h(base)}?traffic={w}#client-traffic"'
                   f'{" aria-current=page" if w == window else ""}>{h(t("client_traffic_" + w))}</a>' for w in CLIENT_WINDOWS)
    total_rx, total_tx = int(data.get('total_rx') or 0), int(data.get('total_tx') or 0)
    body = (client_traffic_svg(points, int(data.get('bucket') or 3600), lang, t) if total_rx + total_tx
            else f'<p class="info-line">{h(t("client_traffic_empty"))}</p>')
    busiest = max(points, key=lambda p: p['rx'] + p['tx'], default=None)
    peak = ''
    if busiest and busiest['rx'] + busiest['tx'] and len(points) > 1:
        bucket = int(data.get('bucket') or 3600)
        moment = datetime.fromtimestamp(busiest['t'], timezone.utc)
        when = (moment.strftime('%d.%m %H:%M') if bucket < 86400 else moment.strftime('%d.%m'))
        peak = f'<span class="ct-peak">{h(t("client_traffic_peak"))}: <strong>{h(human_size(busiest["rx"] + busiest["tx"]))}</strong> · {h(when)}</span>'
    per = t('client_traffic_per_hour' if int(data.get('bucket') or 3600) == 3600 else
            'client_traffic_per_6h' if int(data.get('bucket') or 0) == 21600 else 'client_traffic_per_day')
    return f"""<section class="card detail-card client-traffic" id="client-traffic">
      <div class="section-title"><h2>{icon('activity', 20)}{h(t('client_traffic_title'))}</h2><nav class="ct-tabs">{tabs}</nav></div>
      <p class="ct-totals"><span><i class="legend-tx"></i>{h(t('client_traffic_down'))}: <strong>{h(human_size(total_tx))}</strong></span>
        <span><i class="legend-rx"></i>{h(t('client_traffic_up'))}: <strong>{h(human_size(total_rx))}</strong></span>
        {peak}<small>{h(per)} · UTC</small></p>
      {body}</section>"""




# ------------------------------------------------------------------ 0.23: one-time configuration links
ONCE_HOURS = (1, 24, 72, 168)


def once_block(request, name, obj, t):
    base = scoped_client(request, name)
    site = public_site()
    active = obj.get('once') or {}
    if not site:
        body = f'<p class="info-line">{icon("info",14)}<span>{h(t("once_no_https"))}</span></p>'
    else:
        warn = '' if site.get('sub_location') else f'<p class="info-line">{icon("alert",14)}<span>{h(t("sub_no_location"))}</span></p>'
        state = ''
        if active:
            state = (f'<p class="access-state is-on">{icon("link",15)}'
                     f'{h(t("once_active").format(when=str(active.get("expires",""))[:16].replace("T", " "), n=active.get("uses", 0)))}</p>'
                     f'<form method="post" action="{h(base)}/once/revoke" class="inline">{csrf(request)}'
                     f'<button class="btn btn-secondary btn-small" type="submit">{h(t("once_revoke"))}</button></form>')
        hours = ''.join(f'<option value="{n}"{" selected" if n == 24 else ""}>{h(t("once_h" + str(n)))}</option>' for n in ONCE_HOURS)
        body = (f'{warn}<div class="access-row">{state}</div>'
                f'<form method="post" action="{h(base)}/once" class="access-form"'
                + (f' data-confirm="{h(t("once_replace_confirm"))}"' if active else '') + f'>{csrf(request)}'
                f'<label class="field"><span>{h(t("once_valid"))}</span><select name="hours">{hours}</select></label>'
                f'<label class="field"><span>{h(t("once_uses"))}</span><select name="uses"><option value="1" selected>1</option>'
                f'<option value="3">3</option></select></label>'
                f'<button class="btn btn-primary" type="submit">{icon("link",16)}{h(t("once_create"))}</button></form>')
    return (f'<div class="access-block"><div class="access-about"><h3>{icon("link",17)}{h(t("once_title"))}</h3>'
            f'<p class="access-hint">{h(t("once_hint"))}</p></div><div class="access-body">{body}</div></div>')


@app.post('/client/{name}/once')
@app.post('/servers/{interface}/clients/{name}/once')
async def once_create(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    site = public_site()
    if not site: return error_page(request, t('error'), RuntimeError(t('once_no_https')))
    try: hours, uses = int(form.get('hours', 24)), int(form.get('uses', 1))
    except (TypeError, ValueError): raise HTTPException(422) from None
    if hours not in ONCE_HOURS or uses not in (1, 3): raise HTTPException(422)
    try: result = control(request, 'once-link', {'name': name, 'hours': hours, 'uses': uses})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    server = selected_server(request)
    audit_event('once_link_created', f'{server}/{name} ({hours} h, {uses})')
    url = f'{site["base"]}/sub/once/{server}/{result["token"]}'
    body = f"""<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('link',20)}{h(t('once_ready'))}: <span class="mono">{h(name)}</span></h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('once_ready_hint').format(when=str(result.get('expires',''))[:16].replace('T', ' '), n=uses))}</span></p>
      <label class="field" for="once-link"><span>{h(t('once_link'))}</span><input id="once-link" class="mono" readonly value="{h(url)}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="once-link">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="{h(scoped_client(request, name))}">{h(t('invite_back'))}</a></div>
      <p class="access-hint">{h(t('invite_once'))}</p>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>"""
    return page(t('once_ready'), body, request)


@app.post('/client/{name}/once/revoke')
@app.post('/servers/{interface}/clients/{name}/once/revoke')
async def once_revoke(request: Request, name: str, interface: str = ''):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: control(request, 'once-link', {'name': name, 'action': 'revoke'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('once_link_revoked', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name), status_code=303)


def _before_catch_all(*paths):
    """Routes added late must come before the generic /client/{name}/{action} handler."""
    routes = app.router.routes
    moving = [r for r in routes if getattr(r, 'path', '') in paths]
    rest = [r for r in routes if r not in moving]
    generic = ('/client/{name}/{action}', '/servers/{interface}/clients/{name}/{action}')
    at = next((i for i, r in enumerate(rest) if getattr(r, 'path', '') in generic), len(rest))
    routes[:] = rest[:at] + moving + rest[at:]


_before_catch_all('/client/{name}/once', '/servers/{interface}/clients/{name}/once')


ONCE_STYLE = """body{margin:0;background:#111418;color:#e4e8ed;font:16px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}
main{max-width:560px;margin:0 auto;padding:28px 18px}h1{font-size:22px;margin:0 0 6px}p{color:#aeb6bf}
.box{background:#1b1f24;border:1px solid #2c3139;border-radius:16px;padding:20px;margin:16px 0}
button,.btn{display:inline-block;background:#f3a51e;color:#1a1300;border:0;border-radius:999px;padding:12px 22px;font:600 16px system-ui,sans-serif;text-decoration:none;cursor:pointer}
.btn.alt{background:#2a3038;color:#e4e8ed}img{display:block;width:100%;max-width:320px;height:auto;margin:0 auto;background:#fff;border-radius:12px;padding:10px;box-sizing:border-box}
pre,textarea{width:100%;box-sizing:border-box;background:#0d1013;color:#cfd6de;border:1px solid #2c3139;border-radius:10px;padding:12px;font:12px/1.45 ui-monospace,monospace;white-space:pre-wrap;word-break:break-all}
.row{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}small{color:#8a939d}.warn{color:#f0b46e}"""


def once_page(lang, title, content, status=200):
    nonce = secrets.token_urlsafe(16)
    body = (f'<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="robots" content="noindex"><title>{h(title)}</title><style nonce="{nonce}">{ONCE_STYLE}</style></head>'
            f'<body><main>{content}</main></body></html>')
    return HTMLResponse(body, status_code=status, headers={
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
        'X-Robots-Tag': 'noindex, nofollow',
        'Content-Security-Policy': f"default-src 'none'; style-src 'nonce-{nonce}'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"})


def once_lang(request):
    wanted = request.headers.get('accept-language', '').lower()
    return 'ru' if wanted.startswith('ru') or ',ru' in wanted else 'en' if wanted else 'ru'


def once_lookup(interface, token, data):
    """The link's client, also after the client moved to another server."""
    order = [interface] + [s['interface'] for s in server_list() if s['interface'] != interface]
    for server in order:
        try: result = ctl('once-fetch', {'interface': server, 'token': token, **data})
        except RuntimeError: continue
        if result.get('found'):
            return server, result
    return interface, {}


@app.get('/sub/once/{interface}/{token}')
def once_open(request: Request, interface: str, token: str):
    """The first screen only: link previews in messengers open links too, so nothing is used up here."""
    lang = once_lang(request); t = lambda key: tr(lang, key)
    address = client_address(request)
    if not sub_allowed(address) or not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    server, result = once_lookup(interface, token, {'peek': True})
    if not result:
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    if not result.get('enabled'):
        return once_page(lang, t('once_off_title'), f'<h1>{h(t("once_off_title"))}</h1><p>{h(t("once_off"))}</p>', 403)
    content = (f'<h1>{h(t("once_public_title"))}</h1><p>{h(t("once_public_hint").format(n=result.get("uses", 1)))}</p>'
               f'<form method="post" class="box"><p><strong>{h(result["name"])}</strong></p>'
               f'<button type="submit">{h(t("once_show"))}</button></form>'
               f'<p><small>{h(t("once_apps"))}</small></p>')
    return once_page(lang, t('once_public_title'), content)


@app.post('/sub/once/{interface}/{token}')
def once_take(request: Request, interface: str, token: str):
    lang = once_lang(request); t = lambda key: tr(lang, key)
    address = client_address(request)
    if not sub_allowed(address) or not SERVER_RE.fullmatch(interface) or not SUB_TOKEN_RE.fullmatch(token):
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    server, result = once_lookup(interface, token, {})
    if not result or not result.get('enabled') or not result.get('config'):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return once_page(lang, t('once_gone_title'), f'<h1>{h(t("once_gone_title"))}</h1><p>{h(t("once_gone"))}</p>', 404)
    name = result['name']
    audit_event('once_link_used', f'{server}/{name} from {address} ({result.get("uses_left", 0)} left)'[:120])
    config = result['config']
    try:
        pic = qrcode.make(config, error_correction=qrcode.constants.ERROR_CORRECT_L)
        buffer = io.BytesIO(); pic.save(buffer, format='PNG')
        qr_html = f'<img alt="QR" src="data:image/png;base64,{base64.b64encode(buffer.getvalue()).decode()}">'
    except (qrcode.exceptions.DataOverflowError, ValueError):
        qr_html = f'<p class="warn">{h(t("qr_overflow"))}</p>'
    try: link = build_client_link(result, name)
    except (ValueError, KeyError, TypeError): link = ''
    conf_href = 'data:text/plain;charset=utf-8;base64,' + base64.b64encode(config.encode()).decode()
    left = int(result.get('uses_left') or 0)
    content = (f'<h1>{h(t("once_public_title"))}: {h(name)}</h1>'
               f'<p class="warn">{h(t("once_taken_left").format(n=left) if left else t("once_taken_last"))}</p>'
               f'<div class="box"><p>{h(t("once_step_qr"))}</p>{qr_html}</div>'
               f'<div class="box"><p>{h(t("once_step_file"))}</p><div class="row">'
               f'<a class="btn" href="{conf_href}" download="{h(name)}.conf">{h(t("once_download"))}</a></div>'
               f'<pre>{h(config)}</pre></div>'
               + (f'<div class="box"><p>{h(t("once_step_link"))}</p><textarea rows="4" readonly>{h(link)}</textarea></div>' if link else '')
               + f'<p><small>{h(t("once_apps"))}</small></p>')
    return once_page(lang, t('once_public_title'), content)




# ------------------------------------------------------------------ 0.24: accounts, roles and sessions
def my_record(request):
    me = current(request)
    if not me: return {}
    try: return account_record(read_auth(), me['name'])
    except (OSError, ValueError): return {}


def ua_short(agent):
    agent = str(agent or '')
    browser = next((name for pattern, name in ((r'Edg/', 'Edge'), (r'OPR/|Opera', 'Opera'), (r'YaBrowser/', 'Yandex'),
                                                (r'Firefox/', 'Firefox'), (r'Chrome/|CriOS/', 'Chrome'), (r'Version/.*Safari/', 'Safari'),
                                                (r'curl/', 'curl')) if re.search(pattern, agent)), '')
    system = next((name for pattern, name in ((r'iPhone|iPad', 'iOS'), (r'Android', 'Android'), (r'Windows', 'Windows'),
                                               (r'Mac OS X|Macintosh', 'macOS'), (r'CrOS', 'ChromeOS'), (r'Linux', 'Linux'))
                   if re.search(pattern, agent)), '')
    return ' · '.join(x for x in (browser, system) if x) or (agent[:40] or '—')


def ago(stamp, lang):
    seconds = max(0, int(time.time() - int(stamp or 0)))
    if seconds < 90: return 'только что' if lang == 'ru' else 'just now'
    return duration_text(seconds, lang) + (' назад' if lang == 'ru' else ' ago')


def panel_sessions_section(request, t, lang):
    me = current(request)
    admin = me['role'] == 'admin'
    items = sorted((e for e in PANEL_SESSIONS.values() if admin or e['account'] == me['name']
                    if time.time() - e['seen'] < SESSION_IDLE), key=lambda e: (e['hash'] != me['hash'], -e['seen']))
    rows = ''
    for entry in items:
        mine = entry['hash'] == me['hash']
        action = (f'<span class="acc-badge is-ok">{h(t("psess_this"))}</span>' if mine else
                  f'<form method="post" action="/maintenance/sessions/end" class="inline viewer-ok">{csrf(request)}'
                  f'<input type="hidden" name="id" value="{h(entry["hash"][:16])}">'
                  f'<button class="btn btn-secondary btn-small" type="submit">{h(t("psess_end"))}</button></form>')
        rows += (f'<tr{" class=is-current" if mine else ""}>' + (f'<td>{h(entry["account"])}</td>' if admin else '')
                 + f'<td>{h(ua_short(entry["agent"]))}</td><td class="mono">{h(entry["addr"] or "—")}</td>'
                 f'<td>{h(utc_minute(entry["created"]))}</td><td>{h(ago(entry["seen"], lang))}</td><td>{action}</td></tr>')
    head = ((f'<th>{h(t("account_name"))}</th>' if admin else '') + f'<th>{h(t("psess_device"))}</th><th>{h(t("sessions_address"))}</th>'
            f'<th>{h(t("psess_since"))}</th><th>{h(t("psess_seen"))}</th><th></th>')
    others = sum(1 for e in items if e['account'] == me['name'] and e['hash'] != me['hash'])
    buttons = ''
    if others:
        buttons += (f'<form method="post" action="/maintenance/sessions/others" class="inline viewer-ok">{csrf(request)}'
                    f'<button class="btn btn-secondary" type="submit">{icon("logout",16)}{h(t("psess_others"))}</button></form>')
    if admin:
        buttons += (f'<form method="post" action="/maintenance/sessions/all" class="inline" data-confirm="{h(t("psess_all_confirm"))}">{csrf(request)}'
                    f'<button class="btn btn-danger" type="submit">{icon("logout",16)}{h(t("psess_all"))}</button></form>')
    return (f'<section class="maint-form-panel panel-sessions" id="panel-sessions"><h3>{icon("activity",19)}{h(t("psess_title"))}</h3>'
            f'<p class="info-line">{h(t("psess_hint"))}</p>'
            f'<div class="table-scroll"><table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>'
            f'<div class="tg-actions">{buttons}</div></section>')


def _session_id_owner(entry_id):
    return next((k for k in PANEL_SESSIONS if k[:16] == entry_id), None)


@app.post('/maintenance/sessions/end')
async def panel_session_end(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    me = current(request)
    entry_id = str(form.get('id', ''))
    key = _session_id_owner(entry_id) if re.fullmatch(r'[0-9a-f]{16}', entry_id) else None
    if not key or (me['role'] != 'admin' and PANEL_SESSIONS[key]['account'] != me['name']): raise HTTPException(404)
    who = PANEL_SESSIONS[key]['account']
    end_sessions(only={key}, why=f'{who}: ended by {me["name"]}')
    if key == me['hash']:
        request.session.clear()
        return RedirectResponse('/login', status_code=303)
    return RedirectResponse('/maintenance?tab=sessions#panel-sessions', status_code=303)


@app.post('/maintenance/sessions/others')
async def panel_session_others(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    me = current(request)
    end_sessions(account=me['name'], keep=me['hash'], why=f'{me["name"]}: other sessions ended')
    return RedirectResponse('/maintenance?tab=sessions#panel-sessions', status_code=303)


@app.post('/maintenance/sessions/all')
async def panel_session_all(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('session-revoke', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    PANEL_SESSIONS.clear()
    request.session.clear()
    return RedirectResponse('/login', status_code=303)


def accounts_tab(request, t, lang):
    auth = read_auth()
    me = current(request)
    counts = {}
    for entry in PANEL_SESSIONS.values():
        if time.time() - entry['seen'] < SESSION_IDLE: counts[entry['account']] = counts.get(entry['account'], 0) + 1
    own_password = (f'<label class="field"><span>{h(t("account_your_password"))}</span>'
                    '<input type="password" name="password" required autocomplete="current-password"></label>')
    rows = ''
    for name in accounts_of(auth):
        record = account_record(auth, name)
        primary = record is auth
        role = account_role(auth, name)
        badges = (f'<span class="acc-badge">{h(t("account_main"))}</span>' if primary else '') + \
                 (f'<span class="acc-badge is-ok">{h(t("account_you"))}</span>' if name == me['name'] else '')
        role_select = ('' if primary or name == me['name'] else
                       f'<label class="field"><span>{h(t("account_role"))}</span><select name="role">'
                       + ''.join(f'<option value="{r}"{" selected" if r == role else ""}>{h(t("role_" + r))}</option>' for r in ('admin', 'viewer'))
                       + '</select></label>')
        name_url = quote(name, safe='')
        edit = (f'<details class="account-edit"><summary class="btn btn-secondary btn-small">{icon("settings",14)}{h(t("account_edit"))}</summary>'
                f'<form method="post" action="/maintenance/accounts/{name_url}" class="account-form">{csrf(request)}<div class="fields-grid">'
                f'<label class="field"><span>{h(t("account_name"))}</span><input name="new_name" value="{h(name)}" required pattern="[a-z][a-z0-9_.\\-]{{1,31}}"'
                f' maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false"></label>{role_select}'
                f'<label class="field"><span>{h(t("password_new"))}</span><input type="password" name="new" minlength="12" autocomplete="new-password"'
                f' placeholder="{h(t("account_keep_password"))}"></label>'
                f'<label class="field"><span>{h(t("password_confirm"))}</span><input type="password" name="confirm" minlength="12" autocomplete="new-password"></label>'
                f'{own_password}</div><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("save"))}</button></form>'
                + ('' if primary or name == me['name'] else
                   f'<form method="post" action="/maintenance/accounts/{name_url}/delete" class="account-form account-delete"'
                   f' data-confirm="{h(t("account_delete_confirm").format(name=name))}">{csrf(request)}<div class="fields-grid">{own_password}</div>'
                   f'<button class="btn btn-danger" type="submit">{icon("trash",16)}{h(t("account_delete"))}</button></form>')
                + '</details>')
        rows += (f'<tr><td><strong>{h(name)}</strong> {badges}</td><td>{h(t("role_" + role))}</td>'
                 f'<td>{h(t("account_2fa_on") if record.get("totp_secret") else t("account_2fa_off"))}</td>'
                 f'<td>{counts.get(name, 0)}</td><td>{h(str(record.get("created", ""))[:10] or "—")}</td><td>{edit}</td></tr>')
    done = request.query_params.get('account')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("account_done_" + done))}</span></p>'
              if done in ('created', 'changed', 'deleted') else '')
    add = (f'<section class="maint-form-panel"><h3>{icon("plus",19)}{h(t("account_add"))}</h3>'
           f'<p class="info-line">{h(t("account_roles_hint"))}</p>'
           f'<form method="post" action="/maintenance/accounts" class="account-form">{csrf(request)}<div class="fields-grid">'
           f'<label class="field"><span>{h(t("account_name"))}</span><input name="name" required pattern="[a-z][a-z0-9_.\\-]{{1,31}}" maxlength="32"'
           f' autocomplete="off" autocapitalize="none" spellcheck="false"><small>{h(t("account_name_hint"))}</small></label>'
           f'<label class="field"><span>{h(t("account_role"))}</span><select name="role"><option value="viewer" selected>{h(t("role_viewer"))}</option>'
           f'<option value="admin">{h(t("role_admin"))}</option></select></label>'
           f'<label class="field"><span>{h(t("password_new"))}</span><input type="password" name="new" minlength="12" required autocomplete="new-password"></label>'
           f'<label class="field"><span>{h(t("password_confirm"))}</span><input type="password" name="confirm" minlength="12" required autocomplete="new-password"></label>'
           f'{own_password}</div><button class="btn btn-primary" type="submit">{icon("plus",16)}{h(t("account_create"))}</button></form></section>')
    return (f'{notice}<section class="maint-form-panel"><h3>{icon("users",19)}{h(t("maint_accounts"))}</h3>'
            f'<div class="table-scroll accounts-table"><table><thead><tr><th>{h(t("account_name"))}</th><th>{h(t("account_role"))}</th>'
            f'<th>{h(t("account_2fa"))}</th><th>{h(t("account_sessions"))}</th><th>{h(t("account_created"))}</th><th></th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div></section>{add}')


@app.post('/maintenance/accounts')
async def account_create(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    new = str(form.get('new', ''))
    if new != str(form.get('confirm', '')): return error_page(request, tr(lang, 'maintenance_error'), tr(lang, 'password_mismatch'))
    name = str(form.get('name', '')).strip().lower()
    try: ctl('account-set', {'create': True, 'name': name, 'role': str(form.get('role', 'viewer')), 'new_password': new,
                             'actor': current(request)['name'], 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=accounts&account=created', status_code=303)


@app.post('/maintenance/accounts/{name}')
async def account_change(request: Request, name: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    if not ACCOUNT_RE.fullmatch(name): raise HTTPException(404)
    new = str(form.get('new', ''))
    if new != str(form.get('confirm', '')): return error_page(request, tr(lang, 'maintenance_error'), tr(lang, 'password_mismatch'))
    payload = {'name': name, 'actor': current(request)['name'], 'password': str(form.get('password', ''))}
    if form.get('role'): payload['role'] = str(form.get('role'))
    new_name = str(form.get('new_name', '')).strip().lower()
    if new_name and new_name != name: payload['new_name'] = new_name
    if new: payload['new_password'] = new
    try: result = ctl('account-set', payload)
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    me = current(request)
    if result.get('renamed'):
        # Signed-in sessions follow the account to its new name.
        for entry in PANEL_SESSIONS.values():
            if entry['account'] == name: entry['account'] = result['renamed']
        save_sessions()
        if name in LAST_TOTP_STEPS: LAST_TOTP_STEPS[result['renamed']] = LAST_TOTP_STEPS.pop(name)
        name = result['renamed']
    if result.get('ended'):
        end_sessions(account=name, keep=me['hash'] if name == me['name'] or result.get('renamed') and me['name'] == payload['name'] else '',
                     why=f'{name}: account changed')
    return RedirectResponse('/maintenance?tab=accounts&account=changed', status_code=303)


@app.post('/maintenance/accounts/{name}/delete')
async def account_remove(request: Request, name: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    if not ACCOUNT_RE.fullmatch(name): raise HTTPException(404)
    try: ctl('account-delete', {'name': name, 'actor': current(request)['name'], 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    end_sessions(account=name, why=f'{name}: account deleted')
    return RedirectResponse('/maintenance?tab=accounts&account=deleted', status_code=303)




# ------------------------------------------------------------------ 0.25: passkeys (WebAuthn)
PASSKEY_TTL = 300


def rp_of(request):
    """The site a passkey belongs to: the host name the browser used. WebAuthn needs a name, not an IP address,
    and HTTPS (plain HTTP only for localhost, e.g. through an SSH tunnel)."""
    host = request.headers.get('host', '').strip().lower()
    name = host[:-len(host.rsplit(':', 1)[1]) - 1] if re.fullmatch(r'.+:[0-9]{1,5}', host) else host
    if not re.fullmatch(r'(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*', name):
        return None
    if re.fullmatch(r'[0-9.]+', name): return None
    return name


def passkey_origin(request, rp_id):
    origin = request.headers.get('origin', '')
    parts = urlsplit(origin)
    scheme_ok = parts.scheme == 'https' or (parts.scheme == 'http' and rp_id == 'localhost')
    if not scheme_ok or parts.hostname != rp_id or parts.path or parts.query: raise webauthn.WebAuthnError('Wrong origin')
    return origin


def passkey_challenge(request, kind):
    challenge = secrets.token_bytes(32)
    request.session['wa'] = {'c': webauthn.b64u(challenge), 'k': kind, 't': int(time.time())}
    return challenge


def take_challenge(request, kind):
    item = request.session.pop('wa', None)
    if not isinstance(item, dict) or item.get('k') != kind or time.time() - int(item.get('t', 0)) > PASSKEY_TTL:
        raise webauthn.WebAuthnError('Wrong or expired challenge')
    return webauthn.unb64u(item['c'])


def passkey_user_id(name):
    return webauthn.b64u(hashlib.sha256(('awg31-account:' + name).encode()).digest()[:16])


async def json_body(request, limit=16384):
    raw = await request.body()
    if len(raw) > limit: raise HTTPException(413)
    try: data = json.loads(raw)
    except ValueError: raise HTTPException(422) from None
    if not isinstance(data, dict): raise HTTPException(422)
    return data


@app.post('/login/passkey/options')
async def passkey_login_options(request: Request):
    rp_id = rp_of(request)
    if not rp_id: return JSONResponse({'error': tr(lang_of(request), 'passkey_need_name')}, status_code=400)
    challenge = passkey_challenge(request, 'get')
    return JSONResponse({'challenge': webauthn.b64u(challenge), 'rpId': rp_id, 'timeout': 60000,
                         'userVerification': 'required', 'allowCredentials': []}, headers={'Cache-Control': 'no-store'})


@app.post('/login/passkey')
async def passkey_login(request: Request):
    lang = lang_of(request)
    data = await json_body(request)
    address = str(request.client.host if request.client else 'unknown')[:80]
    now = time.monotonic()
    attempts = [t for t in login_attempts.get(address, []) if now - t < 300]
    login_attempts[address] = attempts
    if len(attempts) >= 5: return JSONResponse({'error': tr(lang, 'login_limited')}, status_code=429)
    try:
        rp_id = rp_of(request)
        if not rp_id: raise webauthn.WebAuthnError('No site name')
        challenge = take_challenge(request, 'get')
        origin = passkey_origin(request, rp_id)
        credential = str(data.get('id', ''))
        auth = read_auth()
        found = None
        for name in accounts_of(auth):
            for key in account_record(auth, name).get('passkeys') or []:
                if isinstance(key, dict) and hmac.compare_digest(str(key.get('id', '')), credential): found = (name, key)
        if not found: raise webauthn.WebAuthnError('Unknown passkey')
        name, key = found
        count = webauthn.verify_assertion(key, webauthn.unb64u(data.get('authenticatorData')), webauthn.unb64u(data.get('clientDataJSON')),
                                          webauthn.unb64u(data.get('signature')), challenge, origin, rp_id)
        record = account_record(auth, name)
        ctl('passkey-used', {'id': credential, 'count': count, **({} if record is auth else {'account': name})})
    except (webauthn.WebAuthnError, RuntimeError, ValueError, KeyError, TypeError, OSError) as exc:
        attempts.append(now)
        audit_event('login_failed', address)
        print(f'awg31 panel: passkey sign-in refused: {exc}', file=sys.stderr, flush=True)
        return JSONResponse({'error': tr(lang, 'passkey_failed')}, status_code=400)
    begin_session(request, name, auth, address, ' (passkey)')
    return JSONResponse({'ok': True, 'next': safe_next(str(data.get('next', '/')))})


@app.post('/maintenance/passkeys/options')
async def passkey_register_options(request: Request):
    data = await json_body(request)
    require_csrf(request, data.get('csrf', ''))
    lang = lang_of(request)
    rp_id = rp_of(request)
    if not rp_id: return JSONResponse({'error': tr(lang, 'passkey_need_name')}, status_code=400)
    me = current(request)
    challenge = passkey_challenge(request, 'create')
    known = [{'type': 'public-key', 'id': k['id']} for k in my_record(request).get('passkeys') or [] if isinstance(k, dict) and k.get('id')]
    return JSONResponse({'challenge': webauthn.b64u(challenge), 'rp': {'id': rp_id, 'name': 'AWG31 Console'},
                         'user': {'id': passkey_user_id(me['name']), 'name': me['name'], 'displayName': me['name']},
                         'pubKeyCredParams': [{'type': 'public-key', 'alg': webauthn.ES256}, {'type': 'public-key', 'alg': webauthn.RS256}],
                         'authenticatorSelection': {'residentKey': 'required', 'requireResidentKey': True, 'userVerification': 'required'},
                         'attestation': 'none', 'timeout': 120000, 'excludeCredentials': known}, headers={'Cache-Control': 'no-store'})


@app.post('/maintenance/passkeys')
async def passkey_register(request: Request):
    data = await json_body(request)
    require_csrf(request, data.get('csrf', ''))
    lang = lang_of(request)
    try:
        rp_id = rp_of(request)
        if not rp_id: raise webauthn.WebAuthnError(tr(lang, 'passkey_need_name'))
        challenge = take_challenge(request, 'create')
        made = webauthn.verify_registration(webauthn.unb64u(data.get('attestationObject')), webauthn.unb64u(data.get('clientDataJSON')),
                                            challenge, passkey_origin(request, rp_id), rp_id)
        name = re.sub(r'[\x00-\x1f\x7f]', '', str(data.get('name', ''))).strip()[:40] or ua_short(request.headers.get('user-agent', ''))[:40]
        ctl('passkey-add', {'password': str(data.get('password', '')), 'credential': {**made, 'name': name}, **acct_payload(request)})
    except (webauthn.WebAuthnError, RuntimeError) as exc:
        return JSONResponse({'error': controller_message(lang, str(exc))}, status_code=400)
    return JSONResponse({'ok': True, 'next': '/maintenance?tab=security&passkey=added#passkeys'})


@app.post('/maintenance/passkeys/delete')
async def passkey_remove(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('passkey-delete', {'id': str(form.get('id', '')), **acct_payload(request)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=security&passkey=deleted#passkeys', status_code=303)


def passkeys_section(request, t, lang):
    keys = [k for k in my_record(request).get('passkeys') or [] if isinstance(k, dict)]
    rows = ''.join(
        f'<tr><td><strong>{h(k.get("name", ""))}</strong></td><td>{h(str(k.get("created", ""))[:16].replace("T", " "))}</td>'
        f'<td>{h(str(k.get("used") or "")[:16].replace("T", " ") or t("passkey_never"))}</td>'
        f'<td><form method="post" action="/maintenance/passkeys/delete" class="inline viewer-ok" data-confirm="{h(t("passkey_delete_confirm"))}">'
        f'{csrf(request)}<input type="hidden" name="id" value="{h(k.get("id", ""))}">'
        f'<button class="btn btn-secondary btn-small" type="submit">{icon("trash",14)}{h(t("passkey_delete"))}</button></form></td></tr>'
        for k in keys)
    table = (f'<div class="table-scroll"><table><thead><tr><th>{h(t("passkey_name"))}</th><th>{h(t("passkey_added"))}</th>'
             f'<th>{h(t("passkey_used"))}</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>') if rows else \
        f'<p class="info-line">{h(t("passkey_none"))}</p>'
    done = request.query_params.get('passkey')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("passkey_done_" + done))}</span></p>'
              if done in ('added', 'deleted') else '')
    if not rp_of(request):
        add = f'<p class="info-line">{icon("info",14)}<span>{h(t("passkey_need_name"))}</span></p>'
    else:
        add = (f'<div class="passkey-add" data-passkey-register="/maintenance/passkeys" data-csrf="{h(request.session.get("csrf", ""))}">'
               f'<p class="info-line passkey-unsupported" hidden>{icon("info",14)}<span>{h(t("passkey_unsupported"))}</span></p>'
               f'<div class="fields-grid"><label class="field"><span>{h(t("passkey_name"))}</span>'
               f'<input name="passkey_name" maxlength="40" placeholder="{h(t("passkey_name_hint"))}" autocomplete="off"></label>'
               f'<label class="field"><span>{h(t("account_your_password"))}</span><input type="password" name="passkey_password" autocomplete="current-password"></label></div>'
               f'<button class="btn btn-primary" type="button" data-passkey-create>{icon("key",16)}{h(t("passkey_add"))}</button>'
               f'<p class="error-message" role="alert" data-passkey-status hidden></p></div>')
    return (f'<section class="maint-form-panel passkeys" id="passkeys"><h3>{icon("key",19)}{h(t("passkey_title"))}</h3>{notice}'
            f'<p class="info-line">{h(t("passkey_hint"))}</p>{table}{add}</section>')




# ------------------------------------------------------------------ 0.27: backup checks, databases, Prometheus metrics
def backup_verify_card(request, t, state, has_backups):
    if state.get('checked_at'):
        when = utc_minute(int(state['checked_at']))
        if state.get('ok'):
            remote = {'ok': t('bverify_remote_ok'), 'skipped': t('bverify_remote_skipped')}.get(state.get('remote'), '')
            line = (f'<span class="tg-state is-on">{h(t("bverify_ok").format(when=when))}</span>'
                    f'<small>{h(state.get("name", ""))} · {h(remote)}</small>')
        else:
            line = (f'<span class="tg-state is-off">{h(t("bverify_failed").format(when=when))}</span>'
                    f'<small>{h(state.get("name", ""))}: {h(state.get("error", ""))}</small>')
    else:
        line = f'<span class="tg-state">{h(t("bverify_never"))}</span>'
    return (f'<section class="backup-verify-card"><div class="backup-verify-head"><h3>{icon("shield",18)}{h(t("bverify_title"))}</h3>'
            f'<div class="backup-verify-state">{line}</div></div><p class="info-line">{h(t("bverify_hint"))}</p>'
            f'<form method="post" action="/maintenance/backup/verify">{csrf(request)}'
            f'<button class="btn btn-secondary" type="submit"{"" if has_backups else " disabled"}>{icon("check",16)}{h(t("bverify_now"))}</button>'
            f'</form></section>')


@app.post('/maintenance/backup/verify')
async def backup_verify_now(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('backup-verify', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=backup-schedule', status_code=303)


def database_card(request, t, lang):
    try: items = ctl('db-status', {}).get('databases') or []
    except RuntimeError: items = []
    rows = ''.join(
        f'<tr><td class="mono">{h(item.get("name", ""))}</td><td>{h(human_size(int(item.get("size") or 0)))}</td>'
        f'<td>{h(utc_minute(int(item["vacuumed_at"])) if item.get("vacuumed_at") else "—")}</td></tr>' for item in items)
    done = request.query_params.get('compacted')
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("db_compacted").format(size=human_size(int(done))))}</span></p>'
              if done and done.isdigit() else '')
    return (f'<section class="logs-card" id="databases"><h3>{icon("archive", 18)}{h(t("db_title"))}</h3>{notice}'
            f'<p class="info-line">{h(t("db_hint"))}</p>'
            f'<div class="table-scroll"><table><thead><tr><th>{h(t("db_name"))}</th><th>{h(t("db_size"))}</th><th>{h(t("db_vacuumed"))}</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
            f'<form method="post" action="/maintenance/databases/vacuum" class="tg-actions">{csrf(request)}'
            f'<button class="btn btn-secondary" type="submit">{icon("restart", 16)}{h(t("db_vacuum"))}</button></form></section>')


@app.post('/maintenance/databases/vacuum')
async def databases_vacuum(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: result = ctl('db-vacuum', {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse(f'/maintenance?tab=connections&compacted={int(result.get("freed") or 0)}#databases', status_code=303)


METRICS_FILE = AUTH_FILE.with_name('metrics.json')
METRICS_CACHE = {'at': 0.0, 'body': ''}
METRICS_TTL = 10


def metrics_settings():
    try: data = json.loads(METRICS_FILE.read_text())
    except (OSError, ValueError): return {'enabled': False, 'per_client': True, 'token_hash': ''}
    if not isinstance(data, dict): return {'enabled': False, 'per_client': True, 'token_hash': ''}
    return {'enabled': bool(data.get('enabled')), 'per_client': data.get('per_client', True) is not False,
            'token_hash': str(data.get('token_hash', '')), 'created': str(data.get('created', ''))}


def prom_label(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')


def render_metrics(data):
    """The Prometheus text format (version 0.0.4)."""
    out = []
    def metric(name, kind, text, samples):
        out.append(f'# HELP {name} {text}')
        out.append(f'# TYPE {name} {kind}')
        for labels, value in samples:
            tag = ','.join(f'{k}="{prom_label(v)}"' for k, v in labels.items())
            out.append(f'{name}{{{tag}}} {value}' if tag else f'{name} {value}')
    now = time.time()
    servers = data.get('servers') or []
    per_client = data.get('per_client', True)
    metric('awg31_info', 'gauge', 'Console version.', [({'version': panel_version() or 'unknown'}, 1)])
    metric('awg31_server_up', 'gauge', 'The VPN interface exists (1) or not (0).',
           [({'server': s['interface']}, int(bool(s.get('running')))) for s in servers])
    metric('awg31_server_listen_port', 'gauge', 'UDP port of the server.',
           [({'server': s['interface']}, int(s.get('port') or 0)) for s in servers if s.get('port')])
    clients_state, online, rx, tx = [], [], [], []
    for s in servers:
        rows = s.get('clients') or []
        enabled = sum(1 for c in rows if c.get('enabled'))
        clients_state += [({'server': s['interface'], 'state': 'enabled'}, enabled),
                          ({'server': s['interface'], 'state': 'disabled'}, len(rows) - enabled)]
        online.append(({'server': s['interface']}, sum(1 for c in rows if c.get('handshake') and now - int(c['handshake']) < 180)))
        rx.append(({'server': s['interface']}, sum(int(c.get('received') or 0) for c in rows)))
        tx.append(({'server': s['interface']}, sum(int(c.get('sent') or 0) for c in rows)))
    metric('awg31_server_clients', 'gauge', 'Clients by state.', clients_state)
    metric('awg31_server_clients_online', 'gauge', 'Clients with a handshake in the last 3 minutes.', online)
    metric('awg31_server_receive_bytes_total', 'counter', 'Bytes received from clients (their upload); resets when the interface restarts.', rx)
    metric('awg31_server_transmit_bytes_total', 'counter', 'Bytes sent to clients (their download); resets when the interface restarts.', tx)
    if per_client:
        def each(field, cast=int):
            return [({'server': s['interface'], 'client': c['name']}, cast(c.get(field) or 0))
                    for s in servers for c in (s.get('clients') or [])]
        metric('awg31_client_enabled', 'gauge', 'The client is switched on.', each('enabled', lambda v: int(bool(v))))
        metric('awg31_client_receive_bytes_total', 'counter', 'Bytes received from the client.', each('received'))
        metric('awg31_client_transmit_bytes_total', 'counter', 'Bytes sent to the client.', each('sent'))
        metric('awg31_client_used_bytes', 'gauge', 'Traffic counted against the client quota.', each('used'))
        metric('awg31_client_limit_bytes', 'gauge', 'Traffic quota of the client (0: none).', each('limit'))
        metric('awg31_client_last_handshake_timestamp_seconds', 'gauge', 'Unix time of the latest handshake (0: never).', each('handshake'))
    backups = data.get('backups') or {}
    metric('awg31_backups', 'gauge', 'Backups kept on the server.', [({}, int(backups.get('count') or 0))])
    metric('awg31_backup_last_timestamp_seconds', 'gauge', 'Unix time of the newest backup (0: none).', [({}, int(backups.get('last') or 0))])
    metric('awg31_backup_verify_timestamp_seconds', 'gauge', 'Unix time of the latest backup check (0: never).',
           [({}, int(backups.get('verified_at') or 0))])
    if backups.get('verify_ok') is not None:
        metric('awg31_backup_verify_ok', 'gauge', 'The latest backup check passed.', [({}, int(bool(backups['verify_ok'])))])
    metric('awg31_panel_sessions', 'gauge', 'Signed-in panel sessions.',
           [({}, sum(1 for e in PANEL_SESSIONS.values() if now - e['seen'] < SESSION_IDLE))])
    return '\n'.join(out) + '\n'


@app.get('/metrics')
def metrics_endpoint(request: Request):
    settings = metrics_settings()
    if not settings['enabled'] or not settings['token_hash']: raise HTTPException(404)
    address = client_address(request)
    if not sub_allowed(address): return Response('rate limited\n', status_code=429, media_type='text/plain')
    header = request.headers.get('authorization', '')
    supplied = header[7:].strip() if header.lower().startswith('bearer ') else ''
    if not supplied or not hmac.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(), settings['token_hash']):
        _sub_failures.setdefault(address, []).append(time.monotonic())
        return Response('unauthorized\n', status_code=401, media_type='text/plain', headers={'WWW-Authenticate': 'Bearer'})
    if time.monotonic() - METRICS_CACHE['at'] > METRICS_TTL:
        try: data = ctl('metrics', {})
        except RuntimeError as exc:
            return Response(f'# error: {str(exc)[:200]}\n', status_code=503, media_type='text/plain')
        METRICS_CACHE.update(at=time.monotonic(), body=render_metrics(data))
    return Response(METRICS_CACHE['body'], media_type='text/plain; version=0.0.4; charset=utf-8', headers={'Cache-Control': 'no-store'})


def metrics_tab(request, t, lang):
    settings = metrics_settings()
    site = public_site()
    url = f'{site["base"]}/metrics' if site else f'http://127.0.0.1:{request.url.port or 8080}/metrics'
    target = urlsplit(url)
    scrape = (f"scrape_configs:\n  - job_name: awg31\n    scheme: {target.scheme}\n    metrics_path: /metrics\n"
              f"    authorization:\n      credentials: <{t('metrics_token')}>\n    static_configs:\n      - targets: ['{target.netloc}']\n")
    if target.scheme == 'https' and site and site.get('cert'):
        scrape += "    tls_config:\n      insecure_skip_verify: false   # " + t('metrics_selfsigned') + "\n"
    state = (f'<span class="tg-state is-on">{h(t("metrics_on"))}</span>' if settings['enabled']
             else f'<span class="tg-state">{h(t("metrics_off"))}</span>')
    checked = lambda flag: ' checked' if flag else ''
    return (f'<section class="maint-form-panel"><div class="logs-card-head"><h3>{icon("activity",19)}{h(t("maint_metrics"))}</h3>{state}</div>'
            f'<p class="info-line">{h(t("metrics_hint"))}</p>'
            f'<form method="post" action="/maintenance/metrics">{csrf(request)}'
            f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("metrics_enable"))}</strong><small>{h(t("metrics_enable_hint"))}</small></div>'
            f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="enabled" value="1"{checked(settings["enabled"])} aria-label="{h(t("metrics_enable"))}"><span aria-hidden="true"></span></label></div></div>'
            f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("metrics_per_client"))}</strong><small>{h(t("metrics_per_client_hint"))}</small></div>'
            f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="per_client" value="1"{checked(settings["per_client"])} aria-label="{h(t("metrics_per_client"))}"><span aria-hidden="true"></span></label></div></div>'
            f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("metrics_regenerate"))}</strong><small>{h(t("metrics_regenerate_hint"))}</small></div>'
            f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="regenerate" value="1" aria-label="{h(t("metrics_regenerate"))}"><span aria-hidden="true"></span></label></div></div>'
            f'<div class="fields-grid"><label class="field"><span>{h(t("panel_password"))}</span><input type="password" name="password" required autocomplete="current-password"></label></div>'
            f'<div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("logs_save"))}</button></div></form></section>'
            f'<section class="maint-form-panel"><h3>{icon("file",19)}{h(t("metrics_scrape"))}</h3>'
            f'<p class="info-line">{h(t("metrics_scrape_hint").format(url=url))}</p>'
            f'<pre class="log-view metrics-sample">{h(scrape)}</pre>'
            f'<p class="info-line">{h(t("metrics_list"))}</p></section>')


@app.post('/maintenance/metrics')
async def metrics_change(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try:
        result = ctl('metrics-set', {'enabled': form.get('enabled') == '1', 'per_client': form.get('per_client') == '1',
                                     'regenerate': form.get('regenerate') == '1', 'password': str(form.get('password', ''))})
    except RuntimeError as exc: return error_page(request, t('maintenance_error'), exc)
    METRICS_CACHE.update(at=0.0, body='')
    if not result.get('token'): return RedirectResponse('/maintenance?tab=metrics', status_code=303)
    body = f"""<section class="card detail-card invite-card">
      <div class="section-title"><h2>{icon('activity',20)}{h(t('metrics_token'))}</h2></div>
      <p class="info-line">{icon('info',14)}<span>{h(t('metrics_token_once'))}</span></p>
      <label class="field" for="metrics-token"><span>{h(t('metrics_token'))}</span><input id="metrics-token" class="mono" readonly value="{h(result['token'])}"></label>
      <div class="cfgx-actions"><button class="btn btn-primary" type="button" data-copy-target="metrics-token">{h(t('copy'))}</button>
      <a class="btn btn-secondary" href="/maintenance?tab=metrics">{h(t('back'))}</a></div>
      <p class="sr-only" aria-live="polite" id="copy-status" data-copy-ok="{h(t('copy_ok'))}" data-copy-failed="{h(t('copy_failed'))}"></p>
    </section>"""
    return page(t('metrics_token'), body, request)




# ------------------------------------------------------------------ 0.28: access schedule
SCHEDULE_ZONES = ('UTC', 'Europe/Kaliningrad', 'Europe/Moscow', 'Europe/Samara', 'Asia/Yekaterinburg', 'Asia/Omsk',
                  'Asia/Novosibirsk', 'Asia/Krasnoyarsk', 'Asia/Irkutsk', 'Asia/Yakutsk', 'Asia/Vladivostok', 'Asia/Magadan',
                  'Asia/Kamchatka', 'Europe/Minsk', 'Europe/Kyiv', 'Europe/Chisinau', 'Asia/Tbilisi', 'Asia/Yerevan', 'Asia/Baku',
                  'Asia/Almaty', 'Asia/Tashkent', 'Asia/Bishkek', 'Asia/Dushanbe', 'Europe/Istanbul', 'Europe/Riga', 'Europe/Berlin',
                  'Europe/London', 'Asia/Dubai', 'America/New_York', 'America/Los_Angeles')


def server_zone():
    """The server's own time zone, as the default for new schedules."""
    try:
        text = Path('/etc/timezone').read_text().strip()
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}', text): return text
    except OSError: pass
    try:
        target = os.readlink('/etc/localtime')
        if '/zoneinfo/' in target: return target.split('/zoneinfo/', 1)[1]
    except OSError: pass
    return 'UTC'


def schedule_from_form(form):
    if form.get('schedule_on') != '1': return ''
    days = sorted({int(x) for x in form.getlist('schedule_day') if str(x) in '0123456' and len(str(x)) == 1})
    return {'days': days, 'from': str(form.get('schedule_from', '')).strip()[:5], 'to': str(form.get('schedule_to', '')).strip()[:5],
            'tz': str(form.get('schedule_tz', 'UTC')).strip()[:40]}


def schedule_text(raw, lang):
    """Mon-Fri 07:00-22:00 (Europe/Moscow)."""
    try: rule = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError: return ''
    if not rule: return ''
    names = ('Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс') if lang == 'ru' else ('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')
    days = sorted(rule.get('days') or [])
    runs, start = [], None
    for i, d in enumerate(days):
        if start is None: start = d
        if i + 1 == len(days) or days[i + 1] != d + 1:
            runs.append(names[start] if start == d else f'{names[start]}–{names[d]}'); start = None
    label = ('ежедневно' if lang == 'ru' else 'daily') if len(days) == 7 else ', '.join(runs)
    return f"{label} {rule.get('from')}–{rule.get('to')} ({rule.get('tz')})"


def schedule_fields(raw, t):
    try: rule = json.loads(raw) if raw else {}
    except ValueError: rule = {}
    on = bool(rule)
    days = set(rule.get('days') or [0, 1, 2, 3, 4, 5, 6])
    zone = rule.get('tz') or server_zone()
    zones = SCHEDULE_ZONES if zone in SCHEDULE_ZONES else (zone,) + SCHEDULE_ZONES
    names = [t('sched_d' + str(i)) for i in range(7)]
    day_boxes = ''.join(f'<label class="schedule-day"><input type="checkbox" name="schedule_day" value="{i}"{" checked" if i in days else ""}>'
                        f'<span>{h(name)}</span></label>' for i, name in enumerate(names))
    options = ''.join(f'<option value="{h(z)}"{" selected" if z == zone else ""}>{h(z)}</option>' for z in zones)
    return (f'<fieldset class="schedule-field"><legend>{icon("clock",16)}{h(t("sched_title"))}</legend>'
            f'<input type="hidden" name="schedule_present" value="1">'
            f'<label class="check-field"><input type="checkbox" name="schedule_on" value="1"{" checked" if on else ""}>'
            f'<span>{h(t("sched_on"))}</span></label>'
            f'<div class="schedule-days" role="group" aria-label="{h(t("sched_days"))}">{day_boxes}</div>'
            f'<div class="fields-grid schedule-times">'
            f'<label class="field"><span>{h(t("sched_from"))}</span><input type="time" name="schedule_from" value="{h(rule.get("from", "07:00"))}"></label>'
            f'<label class="field"><span>{h(t("sched_to"))}</span><input type="time" name="schedule_to" value="{h(rule.get("to", "22:00"))}"></label>'
            f'<label class="field"><span>{h(t("sched_tz"))}</span><select name="schedule_tz">{options}</select></label></div>'
            f'<small class="field-hint">{h(t("sched_hint"))}</small></fieldset>')




# ------------------------------------------------------------------ 0.28: access requests and messages to owners
def telegram_extras(request, t, bot):
    req = bot.get('requests') or {}
    servers = server_list()
    options = ''.join(f'<option value="{h(x["interface"])}"{" selected" if x["interface"] == req.get("server") else ""}>{h(x["interface"])}</option>'
                      for x in servers)
    checked = lambda flag: ' checked' if flag else ''
    try: owners = ctl('owners', {}).get('owners') or []
    except RuntimeError: owners = []
    reach = sum(1 for o in owners if o.get('telegram_id'))
    done = request.query_params.get('done', '')
    notice = (f'<p class="tg-notice" role="status">{icon("check",16)}{h(t("tg_" + done))}</p>'
              if done in ('requests_saved', 'broadcast_queued') else '')
    requests_card = (
        f'<!--part:requests--><section class="maint-form-panel" id="tg-requests"><h3>{icon("users",18)}{h(t("tg_requests"))}</h3>'
        f'<p class="info-line">{h(t("tg_requests_hint"))}</p>'
        f'<form method="post" action="/maintenance/telegram/requests">{csrf(request)}'
        f'<div class="tg-row"><div class="tg-row-text"><strong>{h(t("tg_requests_on"))}</strong><small>{h(t("tg_requests_on_hint"))}</small></div>'
        f'<div class="tg-row-control"><label class="tg-switch"><input type="checkbox" role="switch" name="enabled" value="1"{checked(req.get("enabled"))}'
        f' aria-label="{h(t("tg_requests_on"))}"><span aria-hidden="true"></span></label></div></div>'
        f'<div class="fields-grid">'
        f'<label class="field"><span>{h(t("tg_requests_server"))}</span><select name="server">{options}</select></label>'
        f'<label class="field"><span>{h(t("tg_requests_days"))}</span><input type="number" name="days" min="0" max="3650" value="{int(req.get("days") or 0)}"></label>'
        f'<label class="field"><span>{h(t("tg_requests_quota"))}</span><input type="number" name="quota_gb" min="0" max="100000" value="{int(req.get("quota_gb") or 0)}"></label>'
        f'<label class="field"><span>{h(t("tg_requests_speed"))}</span><input type="number" name="speed" min="0" max="10000" value="{int(req.get("speed") or 0)}"></label>'
        f'</div><label class="check-field"><input type="checkbox" name="export" value="1"{checked(req.get("export", True))}><span>{h(t("tg_requests_export"))}</span></label>'
        f'<div class="tg-actions"><button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("tg_save"))}</button></div></form></section>')
    broadcast_card = (
        f'<!--part:broadcast--><section class="maint-form-panel" id="tg-broadcast"><h3>{icon("send",18)}{h(t("tg_broadcast"))}</h3>'
        f'<p class="info-line">{h(t("tg_broadcast_hint").format(n=reach))}</p>'
        f'<form method="post" action="/maintenance/telegram/broadcast" data-confirm="{h(t("tg_broadcast_confirm").format(n=reach))}">{csrf(request)}'
        f'<label class="field"><span>{h(t("tg_broadcast_text"))}</span><textarea name="text" rows="4" maxlength="1000" required></textarea></label>'
        f'<label class="check-field"><input type="checkbox" name="button" value="1" checked><span>{h(t("tg_broadcast_button"))}</span></label>'
        f'<div class="tg-actions"><button class="btn btn-primary" type="submit"{"" if reach else " disabled"}>{icon("send",16)}{h(t("tg_broadcast_send"))}</button></div>'
        f'</form></section>')
    return notice + requests_card + broadcast_card


@app.post('/maintenance/telegram/requests')
async def telegram_requests_save(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    lang = lang_of(request)
    try:
        status = ctl('telegram-status', {})
        ctl('telegram-set', {'enabled': bool(status.get('enabled')),
                             'requests': {'enabled': form.get('enabled') == '1', 'server': str(form.get('server', '')),
                                          'days': str(form.get('days', '0') or 0), 'quota_gb': str(form.get('quota_gb', '0') or 0),
                                          'speed': str(form.get('speed', '0') or 0), 'export': form.get('export') == '1'}})
    except RuntimeError as exc: return error_page(request, tr(lang, 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=telegram-requests&done=requests_saved#tg-requests', status_code=303)


@app.post('/maintenance/telegram/broadcast')
async def telegram_broadcast_send(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: ctl('telegram-broadcast', {'text': str(form.get('text', ''))[:1000], 'button': form.get('button') == '1'})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'maintenance_error'), exc)
    return RedirectResponse('/maintenance?tab=telegram-broadcast&done=broadcast_queued#tg-broadcast', status_code=303)




# ------------------------------------------------------------------ 0.30: a client's own routing
ROUTE_LIMIT_CHOICES = (100, 500, 2000, 5000, 0)


def routing_rule(raw):
    try: rule = json.loads(raw) if isinstance(raw, str) and raw else raw or {}
    except ValueError: rule = {}
    return rule if isinstance(rule, dict) else {}


def routing_summary(obj, t, lang='ru'):
    """One line about what the client sends into the tunnel."""
    rule, info = routing_rule(obj.get('routing')), obj.get('routing_info') or {}
    if not rule.get('mode'): return ''
    n = int(info.get('count') or 0)
    form = ('one' if n == 1 else 'many') if lang != 'ru' else 'one' if n % 10 == 1 and n % 100 != 11 else 'few' if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else 'many'
    parts = [t('route_count_' + form).format(n=n)]
    if rule.get('countries') or rule.get('asns') or rule.get('lists'):
        accuracy = info.get('accuracy')
        if (rule.get('countries') or rule.get('lists')) and accuracy is not None and accuracy < 100:
            parts.append(t('route_accuracy' if rule.get('countries') else 'route_accuracy_lists').format(p=f'{accuracy:g}'))
        dates = info.get('geo') or {}
        codes = (rule.get('countries') or []) + (rule.get('asns') or [])
        if codes: parts.append(', '.join(f'{c.upper()} {dates[c]}' if dates.get(c) else c.upper() for c in codes))
    if rule.get('lists'):
        dates = info.get('geo') or {}
        parts.append(', '.join(f'{list_label(x, t)} {dates[x]}' if dates.get(x) else list_label(x, t) for x in rule['lists']))
    if info.get('missing'): parts.append(t('route_missing').format(c=', '.join(list_label(x, t) if '-' in x or x in ROUTE_SERVICE_LISTS else x.upper() for x in info['missing'])))
    if info.get('unresolved'): parts.append(t('route_unresolved').format(d=', '.join(info['unresolved'][:5])))
    return ' · '.join(parts)


# 0.34: ready sets of sites and company networks for popular services (ticked boxes fill the fields below).
ROUTE_SERVICES = (
    ('youtube', 'YouTube', ('youtube.com', 'www.youtube.com', 'm.youtube.com', 'youtu.be', 'youtubei.googleapis.com',
                            'i.ytimg.com', 'yt3.ggpht.com'), ('google',)),
    ('meta', 'Instagram · Facebook · WhatsApp', ('instagram.com', 'www.instagram.com', 'facebook.com', 'www.facebook.com',
                                                  'whatsapp.com', 'web.whatsapp.com'), ('facebook',)),
    ('telegram', 'Telegram', ('telegram.org', 'web.telegram.org', 't.me'), ('telegram',)),
    ('x', 'X (Twitter)', ('x.com', 'twitter.com', 'abs.twimg.com', 'pbs.twimg.com', 't.co'), ('twitter',)),
    ('chatgpt', 'ChatGPT', ('chatgpt.com', 'chat.openai.com', 'openai.com', 'api.openai.com', 'auth.openai.com',
                            'cdn.oaistatic.com', 'ab.chatgpt.com'), ()),
    ('claude', 'Claude', ('claude.ai', 'anthropic.com', 'api.anthropic.com', 'console.anthropic.com'), ()),
    ('discord', 'Discord', ('discord.com', 'discord.gg', 'discordapp.com', 'cdn.discordapp.com', 'gateway.discord.gg',
                            'media.discordapp.net'), ()),
    ('netflix', 'Netflix', ('netflix.com', 'www.netflix.com'), ('netflix',)),
)
# 0.36: ready lists of networks from runetfreedom/russia-blocked-geoip, shown as tick boxes (the service lists come with the sets above).
ROUTE_BLOCK_LISTS = ('ru-blocked-community', 're-filter', 'ru-blocked', 'ru-whitelist')
ROUTE_SERVICE_LISTS = ('telegram', 'google', 'facebook', 'twitter', 'netflix', 'cloudflare')
ROUTE_MODES = ('', 'except', 'only')


def list_label(key, t):
    text = t('route_list_' + key.replace('-', '_'))
    return text if not text.startswith('route_list_') else key


def template_name(x, t):
    """A built-in template is named in the panel's language; one the person saved keeps its name."""
    if x.get('builtin'):
        text = t('route_tpl_name_' + str(x.get('id', '')))
        if not text.startswith('route_tpl_name_'): return text
    return str(x.get('name', ''))


def service_sets(items=None):
    """The server's service sets (0.37: editable), or the built-in ones from an older controller."""
    if items: return [x for x in items if isinstance(x, dict) and x.get('name')]
    return [{'id': key, 'name': label, 'domains': list(domains), 'lists': list(lists)} for key, label, domains, lists in ROUTE_SERVICES]


def routing_fields(rule, t, modes_keys=ROUTE_MODES, extra='', services=None, iface=''):
    """The mode cards and the fields of a routing: the client card and the template editor share them."""
    mode = rule.get('mode') or ''
    modes = ''.join(
        f'<label class="route-mode"><input type="radio" name="routing_mode" value="{key}"{" checked" if key == mode else ""}>'
        f'<span><strong>{h(t("route_mode_" + (key or "server")))}</strong><small>{h(t("route_mode_" + (key or "server") + "_hint"))}</small></span></label>'
        for key in modes_keys)
    limit = int(rule['limit']) if str(rule.get('limit', '')).isdigit() else 2000
    limits = ''.join(f'<option value="{n}"{" selected" if n == limit else ""}>{h(t("route_limit_" + str(n)))}</option>'
                     for n in ROUTE_LIMIT_CHOICES)
    lan_checked = ' checked' if rule.get('lan') or not mode else ''
    domains_now = {d.lower() for d in rule.get('domains') or ()}
    lists_now = set(rule.get('lists') or ())
    services = ''.join(
        f'<label class="route-service"><input type="checkbox" data-route-service data-domains="{h(" ".join(x["domains"]))}" '
        f'data-lists="{h(" ".join(x["lists"]))}"{" checked" if set(x["domains"]) <= domains_now and set(x["lists"]) <= lists_now else ""}>'
        f'<span>{h(x["name"])}</span></label>'
        for x in service_sets(services))
    manage = (f'<a class="route-manage" href="/maintenance?tab=service-sets">{icon("settings",13)}{h(t("route_svc_manage"))}</a>'
              if iface else '')
    lists_state = (f'<a class="route-manage" href="/maintenance?tab=lists">{icon("restart",13)}{h(t("route_lists_state_link"))}</a>'
                   if iface else '')
    block_lists = ''.join(
        f'<label class="route-service route-list"><input type="checkbox" name="routing_lists" value="{key}"{" checked" if key in lists_now else ""}>'
        f'<span>{h(t("route_list_" + key.replace("-", "_")))}</span></label>' for key in ROUTE_BLOCK_LISTS)
    # The service lists come with the service sets: kept as hidden fields that the tick boxes add and remove.
    service_lists = ''.join(f'<input type="hidden" name="routing_lists" value="{h(key)}" data-service-list>'
                            for key in ROUTE_SERVICE_LISTS if key in lists_now)
    return f'''<fieldset class="route-modes route-modes-{len(modes_keys)}"><legend class="sr-only">{h(t("route_mode"))}</legend>{modes}</fieldset>
      <div class="route-fields">
        <div class="route-services"><span class="route-label">{h(t("route_lists"))}{lists_state}</span>
          <div class="route-service-list">{block_lists}</div><small>{h(t("route_lists_hint"))}</small></div>
        <div class="route-services" data-service-lists>{service_lists}<span class="route-label">{h(t("route_services"))}{manage}</span>
          <div class="route-service-list">{services}</div><small>{h(t("route_services_hint"))}</small></div>
        <div class="fields-grid route-grid">
          <div class="field route-countries"><label for="route-countries">{h(t("route_countries"))}</label>
            <input id="route-countries" name="routing_countries" type="text" autocomplete="off" spellcheck="false" maxlength="60" placeholder="ru, by"
             value="{h(', '.join(rule.get('countries') or []))}" data-country-input
             data-search="{h(t('route_country_search'))}" data-remove="{h(t('route_country_remove'))}" data-none="{h(t('route_country_none'))}">
            <small>{h(t("route_countries_hint"))}</small></div>
          <label class="field"><span>{h(t("route_asns"))}</span>
            <input name="routing_asns" type="text" autocomplete="off" spellcheck="false" maxlength="300" placeholder="AS13238"
             value="{h(', '.join(a.upper() for a in rule.get('asns') or []))}" data-route-asns><small>{h(t("route_asns_hint"))}</small></label>
          <label class="field"><span>{h(t("route_networks"))}</span>
            <textarea name="routing_networks" rows="3" spellcheck="false" placeholder="203.0.113.0/24">{h(chr(10).join(rule.get('networks') or []))}</textarea>
            <small>{h(t("route_networks_hint"))}</small></label>
          <label class="field"><span>{h(t("route_domains"))}</span>
            <textarea name="routing_domains" rows="3" spellcheck="false" placeholder="example.com" data-route-domains>{h(chr(10).join(rule.get('domains') or []))}</textarea>
            <small>{h(t("route_domains_hint"))}</small></label>
          <label class="field"><span>{h(t("route_limit"))}</span><select name="routing_limit">{limits}</select>
            <small>{h(t("route_limit_hint"))}</small></label>
        </div>
        <label class="check-field route-lan"><input type="checkbox" name="routing_lan" value="1"{lan_checked}><span>{h(t("route_lan"))}</span></label>
        {extra}
        <div class="route-preview" data-route-preview hidden>
          <div class="route-preview-result" data-route-preview-result aria-live="polite"
               data-routes="{h(t('route_preview_routes'))}" data-qr-yes="{h(t('route_preview_qr_yes'))}" data-qr-no="{h(t('route_preview_qr_no'))}"
               data-accuracy="{h(t('route_accuracy'))}" data-accuracy-lists="{h(t('route_accuracy_lists'))}" data-missing="{h(t('route_missing'))}" data-unresolved="{h(t('route_unresolved'))}"
               data-failed="{h(t('route_preview_failed'))}" data-same="{h(t('route_preview_server'))}"></div>
          <button class="btn btn-secondary btn-small" type="button" data-route-preview-run data-busy="{h(t('route_preview_busy'))}">{icon("activity",15)}{h(t("route_preview"))}</button>
        </div>
      </div>'''


def routing_card(request, name, obj, t, lang):
    name_url = quote(name, safe='')
    rule = routing_rule(obj.get('routing'))
    mode = rule.get('mode') or ''
    head = (f'<div class="section-title"><div><h2>{icon("route",20)}{h(t("route_title"))}</h2>'
            f'<p class="section-subtitle">{h(t("route_subtitle"))}</p></div></div>')
    if obj.get('server_mode') and obj.get('server_mode') != 'full':
        return f'<section class="card detail-card client-routing" id="routing">{head}<p class="info-line">{icon("info",14)}<span>{h(t("route_split_server"))}</span></p></section>'
    notice = ''
    if request.query_params.get('routed') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_saved"))}</span></p>'
    elif request.query_params.get('template') == '1':
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_tpl_saved"))}</span></p>'
    elif request.query_params.get('copied', '').isdigit():
        notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>'
                  f'{h(t("route_copied").format(n=int(request.query_params["copied"])))}</span></p>')
    summary = routing_summary(obj, t, lang)
    current = (f'<p class="route-summary">{icon("info",14)}<span>{h(summary)}</span></p>' if summary else '')
    templates = obj.get('routing_templates') or []
    template_row = ''
    if templates:
        options = ''.join(f'<option value="{h(x["id"])}">{h(template_name(x, t))}</option>' for x in templates)
        data = json.dumps({x['id']: x['routing'] for x in templates}, ensure_ascii=False, separators=(',', ':'))
        template_row = (f'<div class="route-template" data-route-template hidden><label class="field"><span>{h(t("route_tpl_use"))}</span>'
                        f'<select data-route-template-select data-templates="{h(data)}"><option value="">—</option>{options}</select>'
                        f'<small>{h(t("route_tpl_use_hint"))}</small></label></div>')
    copy_form = ''
    if mode:
        try: others = [c for c in control(request, 'list').get('clients', []) if c.get('name') != name]
        except RuntimeError: others = []
        groups = sorted({c.get('group_name') for c in others if c.get('group_name')})
        if others:
            count = lambda g: sum(1 for c in others if c.get('group_name') == g)
            choice = (f'<optgroup label="{h(t("route_copy_groups"))}">'
                      + ''.join(f'<option value="group:{h(g)}">{h(g)} · {count(g)}</option>' for g in groups) + '</optgroup>' if groups else '')
            choice += (f'<optgroup label="{h(t("route_copy_clients"))}">'
                       + ''.join(f'<option value="client:{h(c["name"])}">{h(c["name"])}</option>' for c in others) + '</optgroup>')
            copy_form = (f'<form method="post" action="/client/{name_url}/routing/copy" class="route-copy" data-confirm="{h(t("route_copy_confirm"))}">'
                         f'{csrf(request)}<label class="field"><span>{h(t("route_copy"))}</span><select name="target" required>'
                         f'<option value="">—</option>{choice}</select><small>{h(t("route_copy_hint"))}</small></label>'
                         f'<button class="btn btn-secondary" type="submit">{icon("route",15)}{h(t("route_copy_run"))}</button></form>')
    save_template = (f'<details class="route-save-template"><summary>{icon("plus",14)}{h(t("route_tpl_save_open"))}</summary>'
                     f'<div class="route-save-template-row"><label class="field"><span>{h(t("route_tpl_name"))}</span>'
                     f'<input name="template_name" type="text" maxlength="40" autocomplete="off" placeholder="{h(t("route_tpl_name_ph"))}"></label>'
                     f'<button class="btn btn-secondary" type="submit" formaction="/client/{name_url}/routing/template">{h(t("route_tpl_save"))}</button></div>'
                     f'<small>{h(t("route_tpl_save_hint"))}</small></details>')
    return f'''<section class="card detail-card client-routing" id="routing">{head}{notice}{current}
      <form method="post" action="/client/{name_url}/routing" class="route-form" data-route-form data-mode="{mode}"
            data-preview-url="/client/{name_url}/routing/preview" data-lang="{h(lang)}">{csrf(request)}
      {template_row}{routing_fields(rule, t, extra=save_template, services=obj.get('routing_services'), iface=obj.get('interface') or selected_server(request))}
      <p class="info-line">{icon("info",14)}<span>{h(t("route_note"))}</span></p>
      <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("route_save"))}</button>
      </form>
      <form method="get" action="/client/{name_url}/routing/check" class="route-check" data-route-check
            data-tunnel="{h(t('route_check_tunnel'))}" data-direct="{h(t('route_check_direct'))}" data-failed="{h(t('route_preview_failed'))}"
            {" ".join(f'data-why-{k.replace("_", "-")}="{h(t("route_why_" + k))}"' for k in ROUTE_WHY)}>
        <label class="field"><span>{h(t("route_check"))}</span>
          <input name="q" type="text" autocomplete="off" spellcheck="false" maxlength="253" placeholder="youtube.com, 1.1.1.1" required>
          <small>{h(t("route_check_hint"))}</small></label>
        <button class="btn btn-secondary" type="submit">{icon("search",15)}{h(t("route_check_run"))}</button>
        <div class="route-check-result" data-route-check-result aria-live="polite"></div>
      </form>{copy_form}</section>'''


ROUTE_WHY = ('all', 'split', 'default', 'server', 'vpn_subnet', 'dns', 'site', 'network', 'lan', 'company', 'service', 'list',
             'list_merged', 'country', 'country_merged')


@app.post('/client/{name}/routing/preview')
@app.post('/servers/{interface}/clients/{name}/routing/preview')
async def client_routing_preview(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: result = control(request, 'client-routing', {'name': name, 'routing': routing_from_form(form), 'preview': True})
    except RuntimeError as exc: return JSONResponse({'error': str(exc)}, status_code=400)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


@app.get('/client/{name}/routing/check')
@app.get('/servers/{interface}/clients/{name}/routing/check')
def client_routing_check(request: Request, name: str, q: str = '', interface: str = ''):
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    try: result = control(request, 'routing-check', {'name': name, 'query': q[:253]})
    except RuntimeError as exc: return JSONResponse({'error': str(exc)}, status_code=400)
    t = lambda key: tr(lang_of(request), key)
    for item in result.get('results') or []:
        if item.get('reason') in ('service', 'list', 'list_merged'): item['match'] = list_label(str(item.get('match', '')), t)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


@app.post('/client/{name}/routing/template')
@app.post('/servers/{interface}/clients/{name}/routing/template')
async def client_routing_template(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    title = str(form.get('template_name', '')).strip()[:40]
    try: control(request, 'routing-templates', {'action': 'save', 'name': title, 'routing': routing_from_form(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'{selected_server(request)}: {title} saved')
    return RedirectResponse(scoped_client(request, name) + '?template=1#routing', status_code=303)


def routing_apply(request, names, routing):
    """One routing for several clients; owners of the changed ones get the new configuration from the bot."""
    result = control(request, 'routing-batch', {'names': names, 'routing': routing})
    for changed in result.get('changed', []):
        audit_event('client_routes_updated', f'{selected_server(request)}/{changed}')
    return result


@app.post('/client/{name}/routing/copy')
@app.post('/servers/{interface}/clients/{name}/routing/copy')
async def client_routing_copy(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not CLIENT_NAME_RE.fullmatch(name): raise HTTPException(404)
    kind, _, value = str(form.get('target', '')).partition(':')
    try:
        source = control(request, 'download', {'name': name})
        clients = control(request, 'list').get('clients', [])
        if kind == 'group': names = [c['name'] for c in clients if c.get('group_name') == value and c['name'] != name]
        elif kind == 'client' and any(c['name'] == value for c in clients) and value != name: names = [value]
        else: raise HTTPException(422)
        if not names: raise HTTPException(422)
        routing_apply(request, names, routing_rule(source.get('routing')))
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(scoped_client(request, name) + f'?copied={len(names)}#routing', status_code=303)


@app.post('/servers/{interface}/clients/bulk-routing')
async def clients_bulk_routing(request: Request, interface: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    names = form.getlist('names')
    if (not 1 <= len(names) <= 256 or len(set(names)) != len(names)
            or any(not CLIENT_NAME_RE.fullmatch(n) for n in names)):
        raise HTTPException(422, detail='Invalid client selection')
    kind, _, value = str(form.get('source', '')).partition(':')
    try:
        if kind == 'server': routing = {}
        elif kind == 'template':
            listed = control(request, 'routing-templates', {'action': 'list'})
            chosen = next((x for x in listed.get('templates', []) if x['id'] == value), None)
            if not chosen: raise HTTPException(422)
            routing = chosen['routing']
        elif kind == 'client' and CLIENT_NAME_RE.fullmatch(value):
            routing = routing_rule(control(request, 'download', {'name': value}).get('routing'))
            if not routing: raise HTTPException(422)
        else: raise HTTPException(422)
        result = routing_apply(request, names, routing)
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/servers/{interface}/clients?bulk=routing&changed={len(result.get("names", []))}', status_code=303)


def library_server():
    """Templates and service sets are shared by every server (0.40): any server's controller reads them."""
    names = server_names()
    if not names: raise HTTPException(404, detail='No servers yet')
    return names[0]


@app.post('/servers/{interface}/routing-templates')
async def server_routing_templates(request: Request, interface: str):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    action = str(form.get('action', ''))
    if action not in ('delete', 'default'): raise HTTPException(422)
    tid = str(form.get('id', ''))
    try: ctl('routing-templates', {'interface': interface, 'action': action, 'id': tid})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'{interface}: {action} {tid or "none"}')
    if action == 'delete': return RedirectResponse('/maintenance?tab=templates&saved=1', status_code=303)
    return RedirectResponse(f'/servers/{interface}/settings?templates=1#routing-templates', status_code=303)


@app.post('/routing/templates')
async def library_templates(request: Request):
    require_auth(request)
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    tid = str(form.get('id', ''))
    if str(form.get('action', '')) != 'delete' or not re.fullmatch(r't[0-9a-f]{8}', tid): raise HTTPException(422)
    try: ctl('routing-templates', {'interface': library_server(), 'action': 'delete', 'id': tid})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'delete {tid}')
    return RedirectResponse('/maintenance?tab=templates&saved=1', status_code=303)


def routing_templates_card(request, state, t, lang):
    """The server keeps only the template its new clients get (0.40); the templates themselves are shared."""
    iface = state['interface']
    if state.get('mode') != 'full':
        return ''
    items = state.get('routing_templates') or []
    default = state.get('routing_default') or ''
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_tpl_updated"))}</span></p>'
              if request.query_params.get('templates') == '1' else '')
    options = ''.join(f'<option value="{h(x["id"])}"{" selected" if x["id"] == default else ""}>{h(template_name(x, t))}</option>' for x in items)
    return (f'{notice}<section class="card settings-card routing-default-card" id="routing-templates"><div class="config-group-header"><div>'
            f'<h2>{h(t("route_tpl_default_title"))}</h2><p>{h(t("route_tpl_default_hint"))}</p></div>'
            f'<div class="tpl-links"><a class="btn btn-secondary btn-small" href="/maintenance?tab=templates">{icon("route",14)}{h(t("route_tpl_title"))}</a>'
            f'<a class="btn btn-secondary btn-small" href="/maintenance?tab=service-sets">{icon("layers",14)}{h(t("route_svc_title"))}</a></div></div>'
            f'<form method="post" action="/servers/{h(iface)}/routing-templates" class="tpl-default-form">{csrf(request)}'
            f'<input type="hidden" name="action" value="default"><label class="field"><span>{h(t("route_tpl_default"))}</span>'
            f'<select name="id"><option value="">{h(t("route_tpl_default_none"))}</option>{options}</select></label>'
            f'<button class="btn btn-secondary" type="submit">{icon("check",15)}{h(t("watch_save"))}</button></form>'
            f'<p class="info-line">{icon("info",14)}<span>{h(t("route_tpl_shared_note"))}</span></p></section>')


def templates_panel(request, t, lang):
    """Maintenance → Routing → Templates (0.40): one list for every server, and which server gives which to new clients."""
    defaults, listed = {}, None
    for iface in server_names():
        try: listed = ctl('routing-templates', {'interface': iface, 'action': 'list'})   # also brings the server's own ones in
        except RuntimeError: continue
        if listed.get('default'): defaults.setdefault(listed['default'], []).append(iface)
    if listed is None:
        return f'<section class="maint-form-panel"><p class="info-line">{icon("info",14)}<span>{h(t("route_lib_no_servers"))}</span></p></section>'
    items = listed.get('templates') or []
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_tpl_updated"))}</span></p>'
              if request.query_params.get('saved') == '1' else '')
    rows = ''
    for x in items:
        mark = f'<span class="tpl-builtin">{h(t("route_tpl_builtin"))}</span>' if x.get('builtin') else ''
        if defaults.get(x['id']): mark += f'<span class="tpl-default">{h(t("route_tpl_default_on").format(servers=", ".join(defaults[x["id"]])))}</span>'
        edit = f'/routing/templates/{h(x["id"])}'
        rows += (f'<tr><td><a class="tpl-name" href="{edit}"><strong>{h(template_name(x, t))}</strong></a>{mark}</td>'
                 f'<td>{h(template_summary(x["routing"], t))}</td><td class="actions-cell"><div class="tpl-actions">'
                 f'<a class="btn btn-secondary btn-small" href="{edit}">{icon("file" if x.get("builtin") else "settings",14)}'
                 f'{h(t("route_tpl_open" if x.get("builtin") else "route_tpl_edit"))}</a>'
                 + ('' if x.get('builtin') else
                    f'<form method="post" action="/routing/templates" class="inline" '
                    f'data-confirm="{h(t("route_tpl_delete_confirm"))}">{csrf(request)}<input type="hidden" name="action" value="delete">'
                    f'<input type="hidden" name="id" value="{h(x["id"])}"><button class="btn btn-secondary btn-small" type="submit">'
                    f'{icon("trash",14)}{h(t("delete"))}</button></form>') + '</div></td></tr>')
    return (f'{notice}<section class="maint-form-panel lib-panel"><div class="lib-head"><h3>{icon("route",19)}{h(t("route_tpl_title"))}</h3>'
            f'<a class="btn btn-primary btn-small" href="/routing/templates/new">{icon("plus",15)}{h(t("route_tpl_new"))}</a></div>'
            f'<p class="info-line">{h(t("route_lib_tpl_intro"))}</p>'
            f'<div class="table-scroll"><table class="tpl-table"><thead><tr><th>{h(t("route_tpl_name"))}</th><th>{h(t("route_tpl_what"))}</th>'
            f'<th></th></tr></thead><tbody>{rows}</tbody></table></div></section>')


@app.get('/servers/{interface}/routing-templates/{tid}')
def routing_template_page_old(request: Request, interface: str, tid: str):
    """The editor moved to Maintenance → Routing (0.40): old links still open it."""
    if not SERVER_RE.fullmatch(interface) or not (tid == 'new' or re.fullmatch(r't[0-9a-f]{8}', tid)): raise HTTPException(404)
    return RedirectResponse(f'/routing/templates/{tid}', status_code=307)


@app.get('/routing/templates/{tid}')
def routing_template_page(request: Request, tid: str):
    """View or edit one routing template; a built-in one is saved as a copy under another name."""
    require_auth(request)
    if not (tid == 'new' or re.fullmatch(r't[0-9a-f]{8}', tid)): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    interface = library_server()
    try: listed = ctl('routing-templates', {'interface': interface, 'action': 'list'})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    found = next((x for x in listed.get('templates') or [] if x['id'] == tid), None)
    if tid != 'new' and not found: raise HTTPException(404)
    builtin = bool(found and found.get('builtin'))
    rule = (found or {}).get('routing') or {'mode': 'only', 'lan': False, 'limit': 2000}
    title = t('route_tpl_new') if not found else template_name(found, t)
    name_value = (template_name(found, t) + ' ' + t('route_tpl_copy_suffix')) if builtin else (found or {}).get('name', '')
    note = (f'<p class="info-line">{icon("info",14)}<span>{h(t("route_tpl_builtin_note"))}</span></p>' if builtin else '')
    back = '/maintenance?tab=templates'
    body = f'''<section class="card detail-card client-routing template-editor" id="routing">
      <div class="section-title"><div><span class="section-overline">ROUTING / TEMPLATE</span>
        <h2>{icon("route",20)}{h(title)}</h2><p class="section-subtitle">{h(t("route_tpl_editor_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="{back}">{icon("chevron-left",15)}{h(t("route_tpl_back"))}</a></div>
      {note}
      <form method="post" action="/routing/templates/save" class="route-form" data-route-form data-mode="{h(rule.get('mode') or 'only')}"
            data-preview-url="/routing/templates/preview" data-lang="{h(lang)}">{csrf(request)}
        <input type="hidden" name="id" value="{h('' if builtin or not found else found['id'])}">
        <label class="field template-name"><span>{h(t("route_tpl_name"))}</span>
          <input name="template_name" type="text" maxlength="40" required autocomplete="off" value="{h(name_value)}" placeholder="{h(t('route_tpl_name_ph'))}"></label>
        {routing_fields(rule, t, modes_keys=('except', 'only'), services=listed_services(interface), iface=interface)}
        <div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("route_tpl_cancel"))}</a>
          <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("route_tpl_save_as") if builtin else t("route_tpl_save"))}</button></div>
      </form></section>'''
    return page(title, body, request)


async def _template_save(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    title = str(form.get('template_name', '')).strip()[:40]
    tid = str(form.get('id', '') or '')
    if tid and not re.fullmatch(r't[0-9a-f]{8}', tid): raise HTTPException(422)
    try: ctl('routing-templates', {'interface': interface, 'action': 'save', 'id': tid, 'name': title, 'routing': routing_from_form(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_template_changed', f'{title} saved')
    return RedirectResponse('/maintenance?tab=templates&saved=1', status_code=303)


@app.post('/routing/templates/save')
async def routing_template_save(request: Request):
    require_auth(request)
    return await _template_save(request, library_server())


@app.post('/servers/{interface}/routing-templates/save')
async def routing_template_save_old(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _template_save(request, interface)


async def _template_preview(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    try: result = ctl('client-routing', {'interface': interface, 'name': '', 'routing': routing_from_form(form), 'preview': True})
    except RuntimeError as exc: return JSONResponse({'error': str(exc)}, status_code=400)
    return JSONResponse(result, headers={'Cache-Control': 'no-store'})


@app.post('/routing/templates/preview')
async def routing_template_preview(request: Request):
    require_auth(request)
    return await _template_preview(request, library_server())


@app.post('/servers/{interface}/routing-templates/preview')
async def routing_template_preview_old(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _template_preview(request, interface)


def template_summary(rule, t):
    mode = t('route_mode_' + rule.get('mode', 'except'))
    parts = []
    if rule.get('countries'): parts.append(', '.join(c.upper() for c in rule['countries']))
    if rule.get('lists'): parts.append(', '.join(list_label(x, t) for x in rule['lists']))
    if rule.get('asns'): parts.append(t('route_tpl_n_asns').format(n=len(rule['asns'])))
    if rule.get('domains'): parts.append(t('route_tpl_n_sites').format(n=len(rule['domains'])))
    if rule.get('networks'): parts.append(t('route_tpl_n_nets').format(n=len(rule['networks'])))
    return f'{mode} ' + ' · '.join(parts)


def listed_services(interface):
    try: return ctl('routing-services', {'interface': interface, 'action': 'list'}).get('services')
    except RuntimeError: return None


def routing_services_card(request, state, t):
    """Before 0.40 the server settings had the sets; they are in Maintenance → Routing now."""
    return ''


def service_sets_panel(request, t):
    """Maintenance → Routing → Service sets (0.40): the tick boxes of the routing fields, for every server."""
    try:
        interface = library_server()
        for iface in server_names():                                           # every server's own sets join the library first
            if iface != interface: ctl('routing-services', {'interface': iface, 'action': 'list'})
        listed = ctl('routing-services', {'interface': interface, 'action': 'list'})
    except HTTPException:
        return f'<section class="maint-form-panel"><p class="info-line">{icon("info",14)}<span>{h(t("route_lib_no_servers"))}</span></p></section>'
    except RuntimeError as exc:
        return f'<p class="bulk-notice is-warn" role="alert">{icon("alert",16)}<span>{h(str(exc))}</span></p>'
    items, missing = listed.get('services') or [], listed.get('missing') or []
    notice = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("route_svc_updated"))}</span></p>'
              if request.query_params.get('saved') == '1' else '')
    rows = ''
    for x in items:
        mark = ''
        if x.get('builtin'): mark = f'<span class="tpl-builtin">{h(t("route_svc_changed" if x.get("changed") else "route_tpl_builtin"))}</span>'
        edit = f'/routing/services/{h(x["id"])}'
        what = [t('route_tpl_n_sites').format(n=len(x['domains']))] if x['domains'] else []
        what += [list_label(k, t) for k in x['lists']]
        rows += (f'<tr><td><a class="tpl-name" href="{edit}"><strong>{h(x["name"])}</strong></a>{mark}</td>'
                 f'<td>{h(" · ".join(what))}</td><td class="actions-cell"><div class="tpl-actions">'
                 f'<a class="btn btn-secondary btn-small" href="{edit}">{icon("settings",14)}{h(t("route_tpl_edit"))}</a>'
                 f'<form method="post" action="/routing/services" class="inline" '
                 f'data-confirm="{h(t("route_svc_delete_confirm").format(name=x["name"]))}">{csrf(request)}<input type="hidden" name="action" value="delete">'
                 f'<input type="hidden" name="id" value="{h(x["id"])}"><button class="btn btn-secondary btn-small" type="submit">'
                 f'{icon("trash",14)}{h(t("delete"))}</button></form></div></td></tr>')
    body = (f'<div class="table-scroll"><table class="tpl-table"><thead><tr><th>{h(t("route_tpl_name"))}</th><th>{h(t("route_svc_what"))}</th>'
            f'<th></th></tr></thead><tbody>{rows}</tbody></table></div>' if items else
            f'<p class="info-line">{icon("info",14)}<span>{h(t("route_svc_empty"))}</span></p>')
    changed = missing or any(x.get('changed') for x in items)
    reset = (f'<form method="post" action="/routing/services" class="tpl-foot" data-confirm="{h(t("route_svc_reset_confirm"))}">'
             f'{csrf(request)}<input type="hidden" name="action" value="reset"><p class="info-line">{icon("info",14)}<span>'
             f'{h(t("route_svc_reset_hint"))}</span></p><button class="btn btn-secondary" type="submit">{icon("restart",15)}{h(t("route_svc_reset"))}</button></form>'
             if changed else '')
    return (f'{notice}<section class="maint-form-panel lib-panel" id="routing-services"><div class="lib-head"><h3>{icon("layers",19)}{h(t("route_svc_title"))}</h3>'
            f'<a class="btn btn-primary btn-small" href="/routing/services/new">{icon("plus",15)}{h(t("route_svc_new"))}</a></div>'
            f'<p class="info-line">{h(t("route_lib_svc_intro"))}</p>{body}{reset}</section>')


async def _services_action(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    action = str(form.get('action', ''))
    if action not in ('delete', 'reset'): raise HTTPException(422)
    sid = str(form.get('id', ''))
    if action == 'delete' and not re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid): raise HTTPException(422)
    try: ctl('routing-services', {'interface': interface, 'action': action, 'id': sid})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_services_changed', f'{action} {sid}'.strip())
    return RedirectResponse('/maintenance?tab=service-sets&saved=1', status_code=303)


@app.post('/routing/services')
async def library_services(request: Request):
    require_auth(request)
    return await _services_action(request, library_server())


@app.post('/servers/{interface}/routing-services')
async def server_routing_services(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _services_action(request, interface)


@app.get('/servers/{interface}/routing-services/{sid}')
def routing_service_page_old(request: Request, interface: str, sid: str):
    if not SERVER_RE.fullmatch(interface) or not (sid == 'new' or re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid)): raise HTTPException(404)
    return RedirectResponse(f'/routing/services/{sid}', status_code=307)


@app.get('/routing/services/{sid}')
def routing_service_page(request: Request, sid: str):
    """Add or change one service set: its name, its sites and the ready networks of the service."""
    require_auth(request)
    if not (sid == 'new' or re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid)): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try: listed = ctl('routing-services', {'interface': library_server(), 'action': 'list'})
    except RuntimeError as exc: return error_page(request, t('error'), exc)
    found = next((x for x in listed.get('services') or [] if x['id'] == sid), None)
    if sid != 'new' and not found: raise HTTPException(404)
    item = found or {'id': '', 'name': '', 'domains': [], 'lists': []}
    lists = ''.join(f'<label class="route-service route-list"><input type="checkbox" name="lists" value="{key}"{" checked" if key in item["lists"] else ""}>'
                    f'<span>{h(list_label(key, t))}</span></label>' for key in ROUTE_SERVICE_LISTS)
    note = (f'<p class="info-line">{icon("info",14)}<span>{h(t("route_svc_builtin_note"))}</span></p>' if found and found.get('builtin') else '')
    back = '/maintenance?tab=service-sets'
    title = item['name'] or t('route_svc_new')
    body = f'''<section class="card detail-card client-routing template-editor service-editor">
      <div class="section-title"><div><span class="section-overline">ROUTING / SERVICE</span>
        <h2>{icon("route",20)}{h(title)}</h2><p class="section-subtitle">{h(t("route_svc_editor_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="{back}">{icon("chevron-left",15)}{h(t("route_svc_back"))}</a></div>
      {note}
      <form method="post" action="/routing/services/save" class="service-form">{csrf(request)}
        <input type="hidden" name="id" value="{h(item['id'])}">
        <div class="fields-grid">
          <label class="field"><span>{h(t("route_tpl_name"))}</span>
            <input name="name" type="text" maxlength="40" required autocomplete="off" value="{h(item['name'])}" placeholder="{h(t('route_svc_name_ph'))}"></label>
          <label class="field service-domains"><span>{h(t("route_domains"))}</span>
            <textarea name="domains" rows="7" spellcheck="false" placeholder="example.com&#10;cdn.example.com">{h(chr(10).join(item['domains']))}</textarea>
            <small>{h(t("route_svc_domains_hint"))}</small></label>
        </div>
        <div class="route-services"><span class="route-label">{h(t("route_svc_lists"))}</span>
          <div class="route-service-list">{lists}</div><small>{h(t("route_svc_lists_hint"))}</small></div>
        <div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("route_tpl_cancel"))}</a>
          <button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("route_svc_save"))}</button></div>
      </form></section>'''
    return page(title, body, request)


async def _service_save(request, interface):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    sid = str(form.get('id', '') or '')
    if sid and not re.fullmatch(r'[a-z][a-z0-9-]{0,19}', sid): raise HTTPException(422)
    name = str(form.get('name', '')).strip()[:40]
    service = {'id': sid, 'name': name, 'domains': str(form.get('domains', ''))[:4000],
               'lists': [str(x)[:40] for x in form.getlist('lists')][:10]}
    try: ctl('routing-services', {'interface': interface, 'action': 'save', 'service': service})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    audit_event('routing_services_changed', f'{name} saved')
    return RedirectResponse('/maintenance?tab=service-sets&saved=1', status_code=303)


@app.post('/routing/services/save')
async def routing_service_save(request: Request):
    require_auth(request)
    return await _service_save(request, library_server())


@app.post('/servers/{interface}/routing-services/save')
async def routing_service_save_old(request: Request, interface: str):
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    return await _service_save(request, interface)


def age_text(seconds, t):
    seconds = max(0, int(seconds or 0))
    if seconds < 3600: return t('age_min').format(n=max(1, seconds // 60))
    if seconds < 2 * 86400: return t('age_hours').format(n=seconds // 3600)
    return t('age_days').format(n=seconds // 86400)


GEO_COUNTRY_NAMES = {
    'ru': {'ru': 'Россия', 'by': 'Беларусь', 'kz': 'Казахстан', 'ua': 'Украина', 'us': 'США', 'de': 'Германия', 'cn': 'Китай',
           'nl': 'Нидерланды', 'fi': 'Финляндия', 'tr': 'Турция', 'ir': 'Иран'},
    'en': {'ru': 'Russia', 'by': 'Belarus', 'kz': 'Kazakhstan', 'ua': 'Ukraine', 'us': 'United States', 'de': 'Germany', 'cn': 'China',
           'nl': 'Netherlands', 'fi': 'Finland', 'tr': 'Türkiye', 'ir': 'Iran'}}


def geo_label(x, t, lang):
    if x['kind'] == 'list': return list_label(x['name'], t)
    if x['kind'] == 'company': return t('route_lists_company').format(asn=x['name'].upper())
    name = GEO_COUNTRY_NAMES.get(lang, GEO_COUNTRY_NAMES['en']).get(x['name'])
    return t('route_lists_country').format(name=name or x['name'].upper())


def routing_lists_panel(request, t, lang):
    """Ready lists, countries and companies (0.37; in Maintenance since 0.38, they are shared by every server):
    when each was downloaded, what failed, and a refresh now."""
    try: status = ctl('geo-status')
    except RuntimeError: return ''
    notice = ''
    q = request.query_params
    if q.get('lists') == '1':
        done, failed, changed = (int(q.get(k, '0')) if q.get(k, '0').isdigit() else 0 for k in ('done', 'failed', 'changed'))
        text = t('route_lists_refreshed').format(done=done, changed=changed)
        if failed: text += ' ' + t('route_lists_refresh_failed').format(n=failed)
        notice = (f'<p class="bulk-notice{" is-warn" if failed else ""}" role="status">{icon("alert" if failed else "check",16)}'
                  f'<span>{h(text)}</span></p>')
    rows = ''
    for x in status.get('items') or []:
        name = geo_label(x, t, lang)
        if x.get('missing'): chip, chip_text = 'is-muted', t('route_lists_missing')
        elif x.get('error'): chip, chip_text = 'is-bad', t('route_lists_error')
        elif x.get('stale'): chip, chip_text = 'is-warn', t('route_lists_stale')
        else: chip, chip_text = 'is-ok', t('route_lists_fresh')
        when = '—' if x.get('missing') else f'{nice_time(x.get("at", ""))[:16]} UTC'
        ago = '' if x.get('missing') else age_text(x.get('age'), t)
        error = (f'<small class="geo-error">{icon("alert",12)}<span>{h(t("route_lists_error_at").format(at=nice_time(x.get("error_at", ""))[:16]))}: '
                 f'{h(x["error"][:140])}</span></small>' if x.get('error') else '')
        used = []
        if x.get('clients'): used.append(t('route_lists_used_clients').format(n=x['clients']))
        if x.get('templates'): used.append(t('route_lists_used_templates').format(n=x['templates']))
        count = '—' if x.get('missing') else f'{int(x.get("count") or 0):,}'.replace(',', ' ')
        rows += (f'<tr class="{"is-missing" if x.get("missing") else ""}"><td><strong>{h(name)}</strong>{error}</td>'
                 f'<td><span class="geo-chip {chip}">{h(chip_text)}</span></td>'
                 f'<td class="num mono">{h(count)}</td>'
                 f'<td><span class="geo-when"><span class="mono">{h(when)}</span><small>{h(ago)}</small></span></td>'
                 f'<td><small>{h(", ".join(used)) or "—"}</small></td>'
                 f'<td class="actions-cell"><form method="post" action="/maintenance/lists/refresh" class="inline" data-busy-form>{csrf(request)}'
                 f'<input type="hidden" name="code" value="{h(x["code"])}"><button class="icon-btn geo-refresh" type="submit" '
                 f'title="{h(t("route_lists_download" if x.get("missing") else "route_lists_refresh_one"))}" '
                 f'aria-label="{h(t("route_lists_download" if x.get("missing") else "route_lists_refresh_one"))}: {h(name)}">'
                 f'{icon("download" if x.get("missing") else "restart",16)}</button></form></td></tr>')
    checked = status.get('checked') or ''
    foot = t('route_lists_auto').format(when=(nice_time(checked)[:16] + ' UTC') if checked else t('route_lists_never'))
    return (f'{notice}<section class="maint-form-panel lists-panel" id="routing-lists"><div class="lists-head">'
            f'<p class="info-line">{icon("info",14)}<span>{h(foot)}</span></p>'
            f'<form method="post" action="/maintenance/lists/refresh" class="inline" data-busy-form data-confirm="{h(t("route_lists_refresh_confirm"))}">{csrf(request)}'
            f'<button class="btn btn-primary" type="submit">{icon("restart",16)}{h(t("route_lists_refresh_all"))}</button></form></div>'
            f'<div class="table-scroll"><table class="tpl-table geo-table"><thead><tr><th>{h(t("route_lists_name"))}</th><th>{h(t("route_lists_state"))}</th>'
            f'<th class="num">{h(t("route_lists_count"))}</th><th>{h(t("route_lists_updated"))}</th><th>{h(t("route_lists_used"))}</th><th></th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div></section>')


@app.post('/maintenance/lists/refresh')
async def routing_lists_refresh(request: Request):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    code = str(form.get('code', '') or '')
    if code and not re.fullmatch(r'[a-z]{2}|as[1-9][0-9]{0,9}|list-[a-z0-9-]{2,40}', code): raise HTTPException(422)
    try: result = ctl('geo-refresh', {'codes': [code]} if code else {})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    return RedirectResponse(f'/maintenance?tab=lists&lists=1&done={len(result.get("done") or [])}'
                            f'&failed={len(result.get("failed") or []) + len(result.get("left") or [])}'
                            f'&changed={int(result.get("changed") or 0)}', status_code=303)


# Server profiles (0.37): export, import from a file, a text or another server, a preview of the changes
# with groups to tick, and one step back.
PROFILE_GROUP_ORDER = ('obfuscation', 'access', 'timers', 'network', 'routing')
PROFILE_SECRET_KEYS = ('HeaderProtectionKey',)


def profile_tab(request, t, lang):
    servers = [x for x in server_list() if SERVER_RE.fullmatch(x['interface'])]
    q = request.query_params
    notice = ''
    if q.get('applied') and SERVER_RE.fullmatch(q['applied']):
        n = int(q['changed']) if q.get('changed', '').isdigit() else 0
        text = t('prof_applied').format(server=q['applied']) + (' ' + t('prof_applied_reimport').format(n=n) if n else '')
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(text)}</span></p>'
    elif q.get('undone') and SERVER_RE.fullmatch(q['undone']):
        notice = f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("prof_undone").format(server=q["undone"]))}</span></p>'
    rows = ''
    for x in servers:
        iface = x['interface']
        try: points = ctl('profile-undo-info', {'interface': iface}).get('points') or []
        except RuntimeError: points = []
        back = ''

        def describe(point):
            what = ', '.join(t('prof_group_' + g) for g in point.get('groups') or [] if g in PROFILE_GROUP_ORDER)
            src = t('prof_undo_from').format(server=point['source']) if point.get('source') and point['source'] != iface else t('prof_undo_file')
            return f'{src} · {what}'

        def undo_form(point, label, confirm, small=True):
            return (f'<form method="post" action="/servers/{h(iface)}/profile/undo" class="inline" data-confirm="{h(confirm)}">'
                    f'{csrf(request)}<input type="hidden" name="point" value="{h(point["id"])}">'
                    f'<button class="btn btn-secondary btn-small" type="submit">{h(label)}</button></form>')
        if points:
            newest = points[0]
            back = (f'<div class="profile-undo">{icon("restart",14)}<span>{h(t("prof_undo_point").format(at=nice_time(newest.get("at",""))[:16]))}'
                    f' · {h(describe(newest))}</span>{undo_form(newest, t("prof_undo"), t("prof_undo_confirm").format(server=iface))}</div>')
            if len(points) > 1:
                # 0.38: older points too; going back to one also takes back every import after it.
                older = ''.join(
                    f'<li><span><span class="mono">{h(nice_time(p.get("at",""))[:16])} UTC</span> · {h(describe(p))}</span>'
                    f'{undo_form(p, t("prof_undo_to"), t("prof_undo_to_confirm").format(server=iface, n=n + 2))}</li>'
                    for n, p in enumerate(points[1:]))
                back += (f'<details class="profile-history"><summary>{icon("clock",14)}{h(t("prof_history").format(n=len(points) - 1))}</summary>'
                         f'<ul>{older}</ul></details>')
        rows += (f'<div class="server-row profile-row"><div class="server-row-main"><span class="instance-nav-status '
                 f'{"is-up" if x.get("running") else "is-down"}" aria-hidden="true"></span>'
                 f'<div><strong>{h(iface)}</strong><small class="mono">{h(x["subnet"])} · UDP {h(x["port"])}</small></div></div>'
                 f'<div class="server-row-actions"><a class="btn btn-secondary btn-small" href="/servers/{h(iface)}/settings/profile" download>'
                 f'{icon("download",15)}{h(t("prof_export"))}</a>'
                 f'<a class="btn btn-primary btn-small" href="/servers/{h(iface)}/profile/import">{icon("upload",15)}{h(t("prof_import"))}</a></div>'
                 f'{back}</div>')
    return (f'{notice}<section class="maint-form-panel profiles-panel"><div class="profile-rows">{rows}</div>'
            f'<div class="profile-explain">'
            + ''.join(f'<div><strong>{icon(glyph,16)}{h(t("prof_tip_" + key))}</strong><p>{h(t("prof_tip_" + key + "_text"))}</p></div>'
                      for key, glyph in (('what', 'file'), ('where', 'server'), ('safe', 'restart')))
            + '</div></section>')


@app.get('/servers/{interface}/profile/import')
def profile_import_page(request: Request, interface: str):
    require_auth(request)
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    servers = [x for x in server_list() if SERVER_RE.fullmatch(x['interface'])]
    if interface not in [x['interface'] for x in servers]: raise HTTPException(404)
    others = [x['interface'] for x in servers if x['interface'] != interface]
    options = ''.join(f'<option value="{h(o)}">{h(o)}</option>' for o in others)
    sources = (('file', 'upload', True), ('text', 'file', True), ('server', 'server', bool(others)))
    cards = ''.join(f'<label class="route-mode profile-source"><input type="radio" name="source" value="{key}"{" checked" if key == "file" else ""}'
                    f'{"" if ok else " disabled"}><span><strong>{icon(glyph,16)}{h(t("prof_src_" + key))}</strong>'
                    f'<small>{h(t("prof_src_" + key + "_hint") if ok else t("prof_src_server_none"))}</small></span></label>'
                    for key, glyph, ok in sources)
    back = '/maintenance?tab=profiles'
    body = f'''<section class="card detail-card profile-import">
      <div class="section-title"><div><span class="section-overline">PROFILE / IMPORT</span>
        <h2>{icon("upload",20)}{h(t("prof_import_title").format(server=interface))}</h2>
        <p class="section-subtitle">{h(t("prof_import_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="{back}">{icon("chevron-left",15)}{h(t("prof_back"))}</a></div>
      <form method="post" action="/servers/{h(interface)}/profile/preview" enctype="multipart/form-data" class="profile-form" data-profile-form>{csrf(request)}
        <fieldset class="route-modes route-modes-3"><legend class="sr-only">{h(t("prof_source"))}</legend>{cards}</fieldset>
        <div class="profile-panel" data-source-panel="file">
          <label class="profile-drop" data-profile-drop>
            <input type="file" name="profile_file" accept=".json,application/json" data-profile-file>
            {icon("upload",28)}<strong data-drop-label>{h(t("prof_drop"))}</strong><small>{h(t("prof_drop_hint"))}</small></label></div>
        <div class="profile-panel" data-source-panel="text">
          <label class="field"><span>{h(t("profile_content"))}</span>
          <textarea name="profile" rows="10" maxlength="200000" spellcheck="false" class="mono" placeholder='{{"format": "awg31-profile-v2", …}}'></textarea></label></div>
        <div class="profile-panel" data-source-panel="server">
          <label class="field"><span>{h(t("prof_src_server_pick"))}</span><select name="from">{options}</select>
          <small>{h(t("prof_src_server_note"))}</small></label></div>
        <div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("route_tpl_cancel"))}</a>
          <button class="btn btn-primary" type="submit">{icon("search",16)}{h(t("prof_show_changes"))}</button></div>
      </form></section>'''
    return page(t('prof_import_title').format(server=interface), body, request)


async def profile_from_form(request, form, interface):
    """The profile the person chose: an uploaded file, pasted text or another server's current profile."""
    source = str(form.get('source', '') or ('text' if form.get('profile') else 'file'))
    if source == 'server':
        other = str(form.get('from', ''))
        if not SERVER_RE.fullmatch(other) or other == interface: raise ValueError(tr(lang_of(request), 'prof_err_server'))
        return ctl('profile-export', {'interface': other}), other
    if source == 'file':
        upload = form.get('profile_file')
        if upload is None or not hasattr(upload, 'read'): raise ValueError(tr(lang_of(request), 'prof_err_nofile'))
        raw = await upload.read(200001)
        if len(raw) > 200000: raise ValueError(tr(lang_of(request), 'prof_err_big'))
        text = raw.decode('utf-8-sig', 'replace')
    else:
        text = str(form.get('profile', ''))
    if not text.strip(): raise ValueError(tr(lang_of(request), 'prof_err_empty'))
    try: profile = json.loads(text)
    except ValueError: raise ValueError(tr(lang_of(request), 'prof_err_json')) from None
    return profile, ''


def profile_value(key, value, t):
    if value in ('', None): return t('prof_value_none')
    if key in PROFILE_SECRET_KEYS: return str(value)[:6] + '…'
    if value in ('on', 'off'): return t('prof_on' if value == 'on' else 'prof_off')
    return str(value)


@app.post('/servers/{interface}/profile/preview')
@app.post('/servers/{interface}/settings/profile')
async def profile_preview_route(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    lang = lang_of(request); t = lambda key: tr(lang, key)
    try:
        profile, other = await profile_from_form(request, form, interface)
        result = ctl('profile-preview', {'interface': interface, 'profile': profile})
    except (RuntimeError, ValueError) as exc: return error_page(request, t('prof_err_title'), exc)
    same = result.get('same_server')
    groups = result.get('groups') or {}
    sections = ''
    total = 0
    for group in PROFILE_GROUP_ORDER:
        if group == 'routing':
            routing = result.get('routing')
            if routing is None: continue
            items = [(t('prof_tpl'), x) for x in routing.get('templates') or []] + [(t('prof_svc'), x) for x in routing.get('services') or []]
            changes = [(kind, x) for kind, x in items if x['state'] in ('add', 'replace')]
            listing = ''.join(f'<tr><td>{h(kind)}</td><td>{h(x["name"])}</td><td><span class="geo-chip is-{"ok" if x["state"] == "add" else "warn"}">'
                              f'{h(t("prof_state_" + x["state"]))}</span></td></tr>' for kind, x in changes)
            count = len(changes)
            # What stays as it is is counted, not listed.
            rest = [t('prof_rest_' + state).format(n=n) for state in ('same', 'builtin')
                    if (n := sum(1 for _, x in items if x['state'] == state))]
            table = ((f'<table class="profile-diff"><thead><tr><th>{h(t("prof_col_kind"))}</th><th>{h(t("route_tpl_name"))}</th>'
                      f'<th>{h(t("prof_col_result"))}</th></tr></thead><tbody>{listing}</tbody></table>' if changes else '')
                     + (f'<p class="profile-rest">{h(" · ".join(rest) if items else t("prof_routing_empty"))}</p>' if rest or not items else ''))
            note = t('prof_routing_note')
        else:
            info = groups.get(group) or {}
            if not info.get('present'): continue
            changes = info.get('changes') or []
            count = len(changes)
            listing = ''.join(f'<tr><td class="mono">{h(x["key"])}</td><td class="mono is-old">{h(profile_value(x["key"], x["now"], t))}</td>'
                              f'<td class="mono is-new">{h(profile_value(x["key"], x["new"], t))}</td></tr>' for x in changes)
            table = (f'<table class="profile-diff"><thead><tr><th>{h(t("prof_col_param"))}</th><th>{h(t("prof_col_now"))}</th>'
                     f'<th>{h(t("prof_col_new"))}</th></tr></thead><tbody>{listing}</tbody></table>' if changes else '')
            note = t('prof_note_' + group)
        total += count
        checked = count and (same or group != 'network')
        warn = ''
        if group == 'network' and result.get('port_taken'):
            warn = f'<p class="info-line is-warn">{icon("alert",14)}<span>{h(t("prof_port_taken").format(server=result["port_taken"]))}</span></p>'
        if group == 'network' and not same and count:
            warn += f'<p class="info-line">{icon("info",14)}<span>{h(t("prof_network_other"))}</span></p>'
        if group == 'obfuscation' and count:
            warn = f'<p class="info-line is-warn">{icon("alert",14)}<span>{h(t("prof_obf_warn").format(n=result.get("clients", 0)))}</span></p>'
        sections += (f'<section class="profile-group{"" if count else " is-same"}"><label class="profile-group-head">'
                     f'<input type="checkbox" name="groups" value="{group}"{" checked" if checked else ""}{"" if count else " disabled"}>'
                     f'<span><strong>{h(t("prof_group_" + group))}</strong><small>{h(note)}</small></span>'
                     f'<span class="profile-count{" is-zero" if not count else ""}">{h(t("prof_changes").format(n=count) if count else t("prof_no_changes"))}</span></label>'
                     f'{warn}{table}</section>')
    origin = (t('prof_origin_server').format(server=other) if other else
              t('prof_origin_file').format(server=result.get('source') or '?', at=nice_time(result.get('exported', ''))[:16] or '—',
                                           version=('v' + result['version']) if result.get('version') else t('prof_old_format')))
    head = (f'<div class="profile-route"><div><small>{h(t("prof_from"))}</small><strong>{h(origin)}</strong></div>{icon("arrow",20)}'
            f'<div><small>{h(t("prof_to"))}</small><strong class="mono">{h(interface)}</strong></div></div>')
    payload = json.dumps(profile, ensure_ascii=False, separators=(',', ':'))
    back = f'/servers/{h(interface)}/profile/import'
    if total:
        actions = (f'<p class="info-line">{icon("info",14)}<span>{h(t("prof_apply_note"))}</span></p>'
                   f'<div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("prof_back_choose"))}</a>'
                   f'<button class="btn btn-primary" type="submit">{icon("check",16)}{h(t("prof_apply"))}</button></div>')
    else:
        actions = (f'<p class="bulk-notice" role="status">{icon("check",16)}<span>{h(t("prof_nothing"))}</span></p>'
                   f'<div class="form-actions"><a class="btn btn-secondary" href="{back}">{h(t("prof_back_choose"))}</a></div>')
    body = f'''<section class="card detail-card profile-preview">
      <div class="section-title"><div><span class="section-overline">PROFILE / PREVIEW</span>
        <h2>{icon("search",20)}{h(t("prof_preview_title"))}</h2><p class="section-subtitle">{h(t("prof_preview_hint"))}</p></div>
        <a class="btn btn-secondary btn-small" href="/maintenance?tab=profiles">{icon("chevron-left",15)}{h(t("prof_back"))}</a></div>
      {head}
      <form method="post" action="/servers/{h(interface)}/profile/apply" class="profile-apply" data-confirm="{h(t("prof_apply_confirm").format(server=interface))}">{csrf(request)}
        <textarea name="profile" hidden>{h(payload)}</textarea><input type="hidden" name="from" value="{h(other)}">
        {sections}{actions}
      </form></section>'''
    return page(t('prof_preview_title'), body, request)


@app.post('/servers/{interface}/profile/apply')
async def profile_apply_route(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    groups = [g for g in form.getlist('groups') if g in PROFILE_GROUP_ORDER]
    lang = lang_of(request)
    if not groups: return error_page(request, tr(lang, 'prof_err_title'), ValueError(tr(lang, 'prof_err_groups')))
    other = str(form.get('from', ''))
    try:
        profile = json.loads(str(form.get('profile', '')))
        result = ctl('profile-apply', {'interface': interface, 'profile': profile, 'groups': groups,
                                       'note': other if SERVER_RE.fullmatch(other) else ''})
    except ValueError: return error_page(request, tr(lang, 'prof_err_title'), ValueError(tr(lang, 'prof_err_json')))
    except RuntimeError as exc: return error_page(request, tr(lang, 'prof_err_title'), exc)
    audit_event('profile_imported', f'{interface}: {",".join(groups)}' + (f' from {other}' if SERVER_RE.fullmatch(other) else ''))
    return RedirectResponse(f'/maintenance?tab=profiles&applied={interface}&changed={int(result.get("configs_changed") or 0)}', status_code=303)


@app.post('/servers/{interface}/profile/undo')
async def profile_undo_route(request: Request, interface: str):
    form = await request.form(); require_csrf(request, form.get('csrf', ''))
    if not SERVER_RE.fullmatch(interface): raise HTTPException(404)
    point = str(form.get('point', '') or '')
    if point and not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}', point): raise HTTPException(422)
    try: result = ctl('profile-undo', {'interface': interface, 'point': point})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'prof_err_title'), exc)
    audit_event('profile_undone', f'{interface}: {int(result.get("undone") or 1)} import(s)')
    return RedirectResponse(f'/maintenance?tab=profiles&undone={interface}', status_code=303)


def routing_from_form(form):
    mode = str(form.get('routing_mode', ''))
    return {} if mode not in ('except', 'only') else {
        'mode': mode, 'lan': form.get('routing_lan') == '1',
        'countries': str(form.get('routing_countries', ''))[:200],
        'asns': str(form.get('routing_asns', ''))[:300],
        'networks': str(form.get('routing_networks', ''))[:12000],
        'domains': str(form.get('routing_domains', ''))[:4000],
        'lists': ','.join(dict.fromkeys(str(x)[:40] for x in form.getlist('routing_lists')))[:600],
        'limit': str(form.get('routing_limit', '2000'))[:5]}


@app.post('/client/{name}/routing')
@app.post('/servers/{interface}/clients/{name}/routing')
async def client_routing(request: Request, name: str, interface: str = ''):
    form = await request.form()
    require_csrf(request, form.get('csrf', ''))
    try: result = control(request, 'client-routing', {'name': name, 'routing': routing_from_form(form)})
    except RuntimeError as exc: return error_page(request, tr(lang_of(request), 'error'), exc)
    if result.get('config_changed'):
        # The bot sends the new configuration to an owner allowed to get it.
        audit_event('client_routes_updated', f'{selected_server(request)}/{name}')
    return RedirectResponse(scoped_client(request, name) + '?routed=1#routing', status_code=303)


_before_catch_all('/client/{name}/routing', '/servers/{interface}/clients/{name}/routing',
                  '/client/{name}/routing/template', '/servers/{interface}/clients/{name}/routing/template',
                  '/client/{name}/routing/copy', '/servers/{interface}/clients/{name}/routing/copy',
                  '/client/{name}/routing/preview', '/servers/{interface}/clients/{name}/routing/preview',
                  '/client/{name}/routing/check', '/servers/{interface}/clients/{name}/routing/check')










