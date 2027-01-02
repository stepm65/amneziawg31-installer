#!/usr/bin/env python3
"""1.26: DNS of the VPN clients through this server, with lists of addresses that are not answered.

Two halves. The operations (dns_status, dns_set, dns_list, dns_rule) are called by awg31mgr: they read and write
settings and return at once. `awg31dns.py serve` is the service awg31-dns.service: it downloads the lists, writes the
configuration of Unbound, runs it as a child and sends the DNS requests of the clients to it.

What keeps the internet of the clients working whatever happens here:
* requests are redirected only while Unbound answers; when it stops, is replaced or cannot reach the DNS it asks,
  the rules are taken away first and the clients talk to the DNS of their own configuration again;
  A server in strict mode (1.27) chose the opposite: its clients get no DNS until Unbound answers again, and DNS over TLS
  is refused to them, because Android moves to it by itself;
* a list that did not download, is damaged or suddenly lost most of its lines never replaces the one in use;
* Unbound listens on the VPN addresses only.

Unbound itself is the package of the system, installed the first time somebody turns this on. Its own service stays off.
Only requests that were stopped are written down, never the sites that were opened.
"""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path

RUN = Path(os.environ.get('AWG31_DNS_RUN', '/run/awg31-dns'))
UNBOUND_DIR = Path(os.environ.get('AWG31_DNS_CONF', '/var/lib/unbound/awg31'))
UNIT = 'awg31-dns.service'
SBIN = Path(__file__).resolve().parent
RAW = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/{0}-onlydomains.txt'
MIRROR = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/{0}-onlydomains.txt'
BUILTIN = {'light': 'light', 'pro': 'pro', 'threats': 'tif.mini'}
LEVELS = ('none', 'light', 'pro')
CLIENT_MODES = ('', 'strong', 'off')
# Who answers what is not stopped. All but "clients" are asked over TLS.
UPSTREAMS = {
    'cloudflare': ('cloudflare-dns.com', '1.1.1.1', '1.0.0.1'),
    'google': ('dns.google', '8.8.8.8', '8.8.4.4'),
    'quad9': ('dns.quad9.net', '9.9.9.9', '149.112.112.112'),
    'yandex': ('common.dot.dns.yandex.net', '77.88.8.8', '77.88.8.1'),
    'clients': (),
}
MAX_OWN = 10                             # lists added by the administrator
MAX_RULES = 500                          # addresses allowed or blocked by hand, each kind
MAX_BYTES = 32 << 20                     # one downloaded list
MAX_TEXT = 8 << 20                       # one list given as a file
MAX_DOMAINS = 1_000_000
REFRESH = 86400
RETRY = 1800
KEEP_HOURS = 48                          # what was stopped is forgotten after two days, unless another term is chosen (1.29)
KEEP_CHOICES = (24, 48, 168, 720)
MEMORY = (18, 0.00056)                   # MB: measured with Unbound 1.19, a base and what one address takes
PRIVATE = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10')
CANARY = 'use-application-dns.net'       # Firefox keeps to the DNS of the system when this name does not exist
PROBED = ('example.com', 'cloudflare.com', 'wikipedia.org')
DOT, NOWHERE = 853, 9                    # DNS over TLS; the port it is sent to in strict mode, refused there
PORTS = (5335, 5453, 15335, 25335)       # Unbound listens on the first free one: port 53 may belong to another DNS server
STATS = 30                               # seconds between the numbers Unbound reports
PROBE = 'probe.awg31.internal'
DOMAIN = re.compile(r'(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z][a-z0-9-]{0,61}[a-z0-9])')
OWN_ID = re.compile(r'own-[0-9a-f]{8}')
BLOCKED = re.compile(r'info: (\S+)\. always_nxdomain ([0-9.]+)@\d+ ')
NUMBERS = re.compile(r'server stats for thread \d+: (\d+) queries')
TAGS = {'light': 1, 'pro': 2, 'threats': 4, 'own': 8}


def base_dir(): return Path(os.environ.get('AWG31_ROOT', '/var/lib/awg31-panel'))
def settings_file(): return base_dir() / 'dns.json'
def lists_dir(): return base_dir() / 'dns'


def write_file(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(prefix='.awg31-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text); stream.flush(); os.fchmod(stream.fileno(), mode)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def read_json(path, default):
    try: data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError): return default
    return data if isinstance(data, type(default)) else default


# ------------------------------------------------------------------ settings
def load():
    """The settings, every part checked: the file can come from a backup made elsewhere."""
    raw = read_json(settings_file(), {})
    servers = {}
    for name, item in (raw.get('servers') or {}).items() if isinstance(raw.get('servers'), dict) else ():
        if re.fullmatch(r'awg(?:0|[1-9][0-9]?)', str(name)) and isinstance(item, dict):
            servers[name] = {'on': item.get('on') is True, 'level': item.get('level') if item.get('level') in LEVELS else 'light',
                             'threats': item.get('threats') is not False, 'strict': item.get('strict') is True}
    rules = raw.get('rules') if isinstance(raw.get('rules'), dict) else {}
    clean = lambda kind: sorted({d for d in rules.get(kind) or () if isinstance(d, str) and DOMAIN.fullmatch(d)})[:MAX_RULES]
    own = []
    for item in raw.get('lists') or () if isinstance(raw.get('lists'), list) else ():
        if not isinstance(item, dict) or not OWN_ID.fullmatch(str(item.get('id'))) or len(own) >= MAX_OWN: continue
        url = str(item.get('url') or '')
        if url and not valid_url(url, quiet=True): continue
        own.append({'id': item['id'], 'name': clean_name(item.get('name')) or item['id'], 'url': url, 'on': item.get('on') is not False})
    return {'servers': servers, 'upstream': raw.get('upstream') if raw.get('upstream') in UPSTREAMS else '',
            'rules': {'allow': clean('allow'), 'block': clean('block')}, 'lists': own, 'stats': kept(raw.get('stats'))}


def kept(raw):
    """1.29: how long the counts stay, and whether the names of stopped sites are written down at all."""
    raw = raw if isinstance(raw, dict) else {}
    return {'hours': raw.get('hours') if raw.get('hours') in KEEP_CHOICES else KEEP_HOURS, 'names': raw.get('names') is not False}


def save(data): write_file(settings_file(), json.dumps(data, ensure_ascii=False, indent=1) + '\n')


def clean_name(value): return ' '.join(''.join(c for c in str(value or '') if ord(c) >= 32).split())[:60]


def clean_domain(value):
    """One address as a person types it: a link, *.name and capitals are fine."""
    text = str(value or '').strip().lower()
    text = re.sub(r'^[a-z]+://', '', text).split('/')[0].split(':')[0].strip('.')
    text = text[2:] if text.startswith('*.') else text
    if not text.isascii():
        try: text = text.encode('idna').decode()
        except UnicodeError: text = ''
    if not DOMAIN.fullmatch(text): raise ValueError('Адрес сайта: нужен вид example.com')
    return text


def valid_url(url, quiet=False):
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url)
        fine = (parts.scheme == 'https' and bool(parts.hostname) and not parts.username and not parts.password and len(url) <= 500
                and parts.port in (None, 443) and not re.search(r'[\s\x00-\x1f"\\<>]', url))
    except ValueError: fine = False
    if fine or quiet: return fine
    raise ValueError('Ссылка на список: нужна вида https://адрес/список.txt')


# ------------------------------------------------------------------ lists
def parse_list(text):
    """Addresses of a list in any of the usual forms: one per line, hosts, AdBlock ||name^, dnsmasq, RPZ."""
    found = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in '#!;[@$': continue
        line = line.split(' #', 1)[0].split('\t#', 1)[0].strip().lower()
        if line.startswith('||'):
            name, mark, rest = line[2:].partition('^')
            if not mark or rest not in ('', '$important', '$all', '|'): continue      # a rule for a part of a page, not for DNS
            names = [name]
        elif line.startswith(('address=/', 'local=/', 'server=/')):
            names = line.split('/')[1:-1]
        else:
            words = line.split()
            if re.fullmatch(r'[0-9.]{7,15}|[0-9a-f:]*:[0-9a-f:]*', words[0]): names = words[1:]
            elif len(words) == 1 or 'cname' in words[1:3]: names = words[:1]
            else: continue
        for name in names:
            name = name.strip('.')
            if name.startswith('*.'): name = name[2:]
            if not name.isascii():
                try: name = name.encode('idna').decode()
                except UnicodeError: continue
            if DOMAIN.fullmatch(name) and not name.endswith(('.localdomain', '.local', '.arpa')): found.add(name)
        if len(found) > MAX_DOMAINS: raise ValueError('В списке больше миллиона адресов')
    if not found: raise ValueError('В списке нет ни одного адреса сайта')
    return found


def notes(): return read_json(lists_dir() / 'lists.json', {})


_notes_lock = threading.Lock()


def note(key, **values):
    with _notes_lock:
        data = notes()
        item = data.setdefault(key, {})
        item.update(values)
        for name in [k for k, v in item.items() if v is None]: item.pop(name)
        write_file(lists_dir() / 'lists.json', json.dumps(data, ensure_ascii=False))


def store_list(key, domains, forced=False):
    """Put a list in place. One that lost more than half of its addresses is suspicious: the former one stays."""
    before = int((notes().get(key) or {}).get('count') or 0)
    path = lists_dir() / f'{key}.txt'
    if not forced and path.is_file() and before > 1000 and len(domains) < before / 2:
        raise ValueError('Новый список вдвое короче прежнего: оставлен прежний')
    text = '\n'.join(sorted(domains)) + '\n'
    write_file(path, text)
    note(key, count=len(domains), at=int(time.time()), tried=int(time.time()), error=None, sum=hashlib.sha256(text.encode()).hexdigest()[:16])


def public_host(host):
    """The service runs as root inside the network of the server: it only fetches from the internet."""
    for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(info[4][0].split('%')[0]).is_global: raise ValueError('Адрес списка находится в частной сети')


def download(url):
    import urllib.request

    class Careful(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            valid_url(newurl); public_host(urllib.parse.urlsplit(newurl).hostname)
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    import urllib.parse
    valid_url(url); public_host(urllib.parse.urlsplit(url).hostname)
    request = urllib.request.Request(url, headers={'User-Agent': 'awg31-console'})
    with urllib.request.build_opener(Careful).open(request, timeout=40) as reply:
        body = reply.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES: raise ValueError('Список больше 32 МБ')
    return body.decode('utf-8', 'replace')


def fetch_list(key, url='', opener=None, forced=False):
    """Download one list. Returns '' or why it did not work; the list in use stays then."""
    opener = opener or download
    sources = [x.format(BUILTIN[key]) for x in (RAW, MIRROR)] if key in BUILTIN else [url]
    problem = ''
    for source in sources:
        try:
            store_list(key, parse_list(opener(source)), forced)
            return ''
        except (OSError, ValueError) as exc:
            problem = re.sub(r'^<urlopen error (.*)>$', r'\1', str(exc).strip())[:160] or type(exc).__name__
    note(key, tried=int(time.time()), error=problem)
    return problem


# ------------------------------------------------------------------ what the servers and their clients want
def server_facts(manager, iface):
    """What the database of a server says, read only."""
    uri = Path(manager.db_path(iface)).resolve().as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as con:
        cfg = dict(con.execute('SELECT key,value FROM config').fetchall())
        columns = {row[1] for row in con.execute('PRAGMA table_info(clients)')}
        mode = 'dns_mode' if 'dns_mode' in columns else "''"
        key = 'public_key' if 'public_key' in columns else 'name'
        rows = con.execute(f'SELECT name,ip,enabled,routed_subnets,{mode},{key} FROM clients ORDER BY name').fetchall()
    clients = [{'name': n, 'ip': ip, 'enabled': bool(on), 'nets': [x.strip() for x in str(nets or '').split(',') if x.strip()],
                'mode': m if m in CLIENT_MODES else '', 'key': hashlib.sha256(key.encode()).hexdigest()[:24]} for n, ip, on, nets, m, key in rows]
    return {'subnet': cfg['subnet'], 'server_ip': str(cfg['server_ip']), 'mode': cfg.get('mode', ''),
            'dns': [x.strip() for x in str(cfg.get('dns') or '').split(',') if x.strip()], 'clients': clients}


def tags_for(server, mode=''):
    """Which lists apply to a client: the names of the tags."""
    if mode == 'off': return []
    level = 'pro' if mode == 'strong' else server['level']
    return [*(['light'] if level != 'none' else []), *(['pro'] if level == 'pro' else []), *(['threats'] if server['threats'] else []), 'own']


def plan(manager, data=None):
    """Everything the configuration depends on, or None when no server uses this."""
    data = data or load()
    servers = {}
    for iface in manager.interfaces():
        item = data['servers'].get(iface)
        if not item or not item['on']: continue
        try: facts = server_facts(manager, iface)
        except (sqlite3.Error, KeyError, OSError) as exc:
            print(f'{iface}: {exc}', file=sys.stderr); continue
        servers[iface] = {**facts, **{k: item[k] for k in ('level', 'threats', 'strict')}}
    if not servers: return None
    used = set()
    for s in servers.values():
        for mode in {'', *(c['mode'] for c in s['clients'])}: used.update(tags_for(s, mode))
    wanted = [k for k in BUILTIN if k in used]
    own = [x for x in data['lists'] if x['on']]
    return {'servers': servers, 'upstream': data['upstream'] or 'clients', 'rules': data['rules'], 'lists': wanted, 'own': own}


def with_parents(name):
    while name:
        yield name
        name = name.partition('.')[2]


def zones(wanted, folder=None):
    """{address: tags} of the lists in use, without what a wider entry covers already and what is allowed by hand."""
    folder = folder or lists_dir()
    found = {}
    for key in (*wanted['lists'], *(x['id'] for x in wanted['own'])):
        bit = TAGS[key] if key in TAGS else TAGS['own']
        try: lines = (folder / f'{key}.txt').read_text(encoding='ascii').splitlines()
        except (OSError, UnicodeError): continue
        for name in lines: found[name] = found.get(name, 0) | bit
    for name in wanted['rules']['block']: found[name] = found.get(name, 0) | TAGS['own']
    allowed = set(wanted['rules']['allow'])
    result = {}
    for name, bits in found.items():
        cover = 0
        free = name in allowed
        for parent in with_parents(name.partition('.')[2]):
            cover |= found.get(parent, 0)
            free = free or parent in allowed
        if not free and bits & ~cover: result[name] = bits
    return result


def client_dns(wanted):
    """The DNS servers named in the files of the clients, without the addresses of the VPN itself."""
    mine = {s['server_ip'] for s in wanted['servers'].values()}
    seen = []
    for s in wanted['servers'].values():
        for address in s['dns']:
            if address not in mine and address not in seen: seen.append(address)
    return seen


def forwarders(wanted):
    """(asked over TLS, [forward-addr]). Without a usable DNS in the clients' files Cloudflare is asked."""
    chosen = wanted['upstream']
    if chosen == 'clients':
        found = client_dns(wanted)
        if found: return False, found
        chosen = 'cloudflare'
    host, *addresses = UPSTREAMS[chosen]
    return True, [f'{a}@853#{host}' for a in addresses]


def ca_bundle():
    for path in ('/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'):
        if Path(path).is_file(): return path
    return ''


def unbound_config(wanted, blocked, port, user='unbound'):
    """The whole configuration as text. Every client keeps rules of its own through the tags of its address."""
    lines = ['# Written by awg31-dns.service. Changes made here are lost.', 'server:']
    add = lambda text: lines.append('  ' + text)
    for s in wanted['servers'].values(): add(f'interface: {s["server_ip"]}@{port}')
    for text in ('ip-freebind: yes', 'do-ip6: no', 'do-daemonize: no', f'username: "{user}"', 'chroot: ""', 'pidfile: ""', 'directory: "/"', 'use-syslog: no',
                 'logfile: ""', 'verbosity: 0', 'log-local-actions: yes', 'num-threads: 1', 'module-config: "iterator"', 'msg-cache-size: 8m',
                 'rrset-cache-size: 16m', 'prefetch: yes', 'serve-expired: yes', 'serve-expired-ttl: 3600', 'hide-identity: yes', 'hide-version: yes',
                 'unblock-lan-zones: yes', 'insecure-lan-zones: yes', 'infra-keep-probing: yes', f'statistics-interval: {STATS}'):
        add(text)
    add('define-tag: "' + ' '.join(TAGS) + '"')
    add('access-control: 0.0.0.0/0 refuse')
    add('access-control: 127.0.0.0/8 allow')
    for s in wanted['servers'].values():
        add(f'access-control: {s["server_ip"]}/32 allow')
        for net, tags in ((s['subnet'], tags_for(s)), *((net, tags_for(s, c['mode'])) for c in s['clients'] if c['mode'] or c['nets'] for net in (c['ip'] + '/32', *c['nets']))):
            add(f'access-control: {ipaddress.ip_network(net, strict=False)} allow')
            if tags: add(f'access-control-tag: {ipaddress.ip_network(net, strict=False)} "{" ".join(tags)}"')
    tls, addresses = forwarders(wanted)
    if tls and ca_bundle(): add(f'tls-cert-bundle: "{ca_bundle()}"')
    add(f'local-zone: "{PROBE}." static')
    add(f'local-data: "{PROBE}. 1 IN A 127.0.0.31"')
    every = {bits: ' '.join(tag for tag, bit in TAGS.items() if bits & bit) for bits in range(1, 16)}
    if CANARY not in blocked:
        add(f'local-zone: "{CANARY}." always_nxdomain'); add(f'local-zone-tag: "{CANARY}." "own"')
    for name in wanted['rules']['allow']:
        # An address under a blocked one: the nearer entry decides, and this one lets it through.
        if any(parent in blocked for parent in with_parents(name)): add(f'local-zone: "{name}." always_transparent')
    for name, bits in blocked.items():
        lines.append(f'  local-zone: "{name}." always_nxdomain\n  local-zone-tag: "{name}." "{every[bits]}"')
    lines += ['remote-control:', '  control-enable: no', 'forward-zone:', '  name: "."', *(['  forward-tls-upstream: yes'] if tls else []),
              *(f'  forward-addr: {a}' for a in addresses)]
    return '\n'.join(lines) + '\n'


def can_listen(address, port):
    """Is this port free here, for UDP and TCP?"""
    try:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.setsockopt(socket.IPPROTO_IP, 15, 1)                              # IP_FREEBIND: the VPN may be stopped now
                if kind == socket.SOCK_STREAM: sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((address, port))
    except OSError: return False
    return True


def free_port(addresses):
    """The first port nobody holds on any of these addresses; 0 when there is none."""
    return next((port for port in PORTS if all(can_listen(a, port) for a in addresses)), 0)


def other_dns(servers):
    """The interfaces where a DNS server of the administrator (BIND, AdGuard Home) holds port 53."""
    return {iface for iface, s in servers.items() if not can_listen(s['server_ip'], 53)}


def memory_need(count): return round(MEMORY[0] + MEMORY[1] * count)


def memory_free():
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'): return int(line.split()[1]) // 1024
    except (OSError, ValueError): pass
    return 0


# ------------------------------------------------------------------ redirecting the requests
MARK = '-m comment --comment awg31-dns'


def chain(iface): return f'AWG31-DNS-{iface}'
def tls_chain(iface): return chain(iface) + '-TLS'


def tables(*args, check=False):
    try: done = subprocess.run(['iptables', '-w', '5', *args], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc: raise RuntimeError(f'iptables: {exc}') from None
    if check and done.returncode: raise RuntimeError(f'iptables: {done.stderr.strip()[:160]}')
    return done


def entry_rules(iface, address, port):
    """(table, chain, rule): the way of a request to this server and into its own chain."""
    into = f'-i {iface} -d {address}/32'
    return ([('mangle', 'INPUT', f'{into} -p {p} -m {p} --dport {port} {MARK} -j ACCEPT') for p in ('tcp', 'udp')]
            + [('filter', 'INPUT', f'{into} -p {p} -m {p} --dport {port} {MARK} -j ACCEPT') for p in ('tcp', 'udp')]
            + [('nat', 'PREROUTING', f'-i {iface} -p {p} -m {p} --dport 53 {MARK} -j {chain(iface)}') for p in ('tcp', 'udp')])


def tls_rules(iface, address):
    """Strict mode: DNS over TLS ends here with a refusal, so a phone goes back to the usual DNS at once."""
    into = f'-i {iface} -d {address}/32'
    return ([('mangle', 'INPUT', f'{into} -p {p} -m {p} --dport {NOWHERE} {MARK} -j ACCEPT') for p in ('tcp', 'udp')]
            + [('filter', 'INPUT', f'{into} -p {p} -m {p} --dport {NOWHERE} {MARK} -j REJECT --reject-with {how}') for p, how in (('tcp', 'tcp-reset'), ('udp', 'icmp-port-unreachable'))]
            + [('nat', 'PREROUTING', f'-i {iface} -p {p} -m {p} --dport {DOT} {MARK} -j {tls_chain(iface)}') for p in ('tcp', 'udp')]
            # 1.27.1: whatever was not turned to us leaves the server here, and does not.
            + [('filter', 'FORWARD', f'-i {iface} -p {p} -m {p} --dport {port} {MARK} -j {tls_chain(iface)}') for p in ('tcp', 'udp') for port in (53, DOT)])


def unprotected(server):
    return [f'-s {ipaddress.ip_network(net, strict=False)} -j RETURN' for c in server['clients'] if c['mode'] == 'off' for net in (c['ip'] + '/32', *c['nets'])]


def chain_rules(server, port, other=False):
    """Where the requests of the clients go; the first rule that fits decides. other: port 53 here belongs to another DNS server.

    What is meant for that server must reach it: a DNS master behind the VPN tells its secondary here about a changed zone."""
    ours = lambda where='': [f'{where}-p {p} -j DNAT --to-destination {server["server_ip"]}:{port}' for p in ('udp', 'tcp')]  # noqa: E731
    here = f'-d {server["server_ip"]}/32 '
    private = [a for a in server['dns'] if ipaddress.ip_address(a).is_private and a != server['server_ip']]
    left = unprotected(server)
    return [*([] if other else ours(here)), *left, *([] if not other else ours(here) if server['server_ip'] in server['dns'] else [f'{here}-j RETURN']),
            *(rule for a in private for rule in ours(f'-d {a}/32 ')), *(f'-d {net} -j RETURN' for net in PRIVATE), *ours()]


def redirected(servers):
    """Are the rules in place, and above everything else said about these interfaces? (A restarted VPN puts its own on top.)"""
    for table, where in (('mangle', 'INPUT'), ('filter', 'INPUT'), ('nat', 'PREROUTING')):
        listed = [x.replace('"', '') for x in tables('-t', table, '-S', where).stdout.splitlines()]
        for iface in servers:
            mine = [x for x in listed if f' -i {iface} ' in x][:2]
            if len(mine) < 2 or not all('--comment awg31-dns' in x for x in mine): return False
    strict = strict_servers() & set(servers)
    listed = [x.replace('"', '') for x in tables('-t', 'filter', '-S', 'FORWARD').stdout.splitlines()] if strict else []
    for iface in strict:
        mine = [x for x in listed if f' -i {iface} ' in x][:4]
        if len(mine) < 4 or not all('--comment awg31-dns' in x for x in mine): return False
    return True


def attributes(data):
    """Netlink attributes: {type: value}."""
    found, at = {}, 0
    while at + 4 <= len(data):
        size, kind = struct.unpack_from('=HH', data, at)
        if size < 4: break
        found[kind & 0x3fff] = data[at + 4:at + size]
        at += (size + 3) & ~3
    return found


def flow_ends(data):
    """(protocol, source, destination, destination port) of a tuple of conntrack, IPv4 only."""
    parts = attributes(data); ip, proto = attributes(parts.get(1, b'')), attributes(parts.get(2, b''))
    if len(ip.get(1, b'')) != 4 or len(ip.get(2, b'')) != 4 or len(proto.get(3, b'')) != 2: return None
    return proto.get(1, b'\0')[0], ipaddress.ip_address(ip[1]), ipaddress.ip_address(ip[2]), int.from_bytes(proto[3], 'big')


def stale_flow(wanted, turned, orig, reply):
    """Is this a DNS conversation that goes the former way? turned: the requests come to us from now on.
    wanted: [(the address of the server, the networks of its clients that are protected)]."""
    if not orig or not reply or orig[3] not in (53, DOT): return False
    _, source, target, _ = orig
    for address, nets in wanted:
        if any(source in net for net in nets):
            ours = str(reply[1]) == address                  # who answers
            return not ours and not any(target in ipaddress.ip_network(x) for x in PRIVATE) if turned else ours and str(target) != address
    return False


def forget(servers, turned):
    """1.27.1: the kernel leads a conversation the way it began. A router that asks from one port all the time would go
    past the filter for as long as it asks, so DNS conversations of the former way are forgotten."""
    wanted = [(s['server_ip'], [ipaddress.ip_network(net, strict=False) for c in s['clients'] if c['mode'] != 'off' for net in (c['ip'] + '/32', *c['nets'])]) for s in servers.values()]
    request = lambda kind, flags, body=b'': struct.pack('=IHHII', 20 + len(body), 0x100 | kind, flags, 1, 0) + struct.pack('=BBH', socket.AF_INET, 0, 0) + body  # noqa: E731
    gone = []
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:                # NETLINK_NETFILTER
            sock.settimeout(5); sock.bind((0, 0)); sock.send(request(1, 0x301)); going = True
            while going:
                data, at = sock.recv(1 << 18), 0
                while at + 16 <= len(data):
                    size, kind = struct.unpack_from('=IH', data, at)
                    if size < 16 or kind in (2, 3): going = False; break                   # an error, or the end
                    inside = attributes(data[at + 20:at + size])
                    if stale_flow(wanted, turned, flow_ends(inside.get(1, b'')), flow_ends(inside.get(2, b''))):
                        gone.append(b''.join(struct.pack('=HH', len(inside[k]) + 4, k | flag) + inside[k] + b'\0' * (-len(inside[k]) % 4) for k, flag in ((1, 0x8000), (18, 0)) if k in inside))
                    at += (size + 3) & ~3
            for flow in gone: sock.send(request(2, 1, flow))
    except (OSError, ValueError, struct.error) as exc: print(f'conntrack: {exc}', file=sys.stderr)
    return len(gone)


def drop_rule(table, line): tables('-t', table, '-D', *line.replace('"', '').split()[1:])


def swap(table, chains, entries):
    """The rules of a table change in one step (1.27.1): no request meets an empty chain and gets past the filter."""
    lines = [f'*{table}', *(f':{name} - [0:0]' for name in chains), *(f'-A {name} {rule}' for name, rules in chains.items() for rule in rules)]
    for where, rule in entries:                              # to the top again: a restarted VPN puts its own rules there
        if not tables('-t', table, '-C', where, *rule.split()).returncode: lines.append(f'-D {where} {rule}')
        lines.append(f'-I {where} 1 {rule}')
    try: done = subprocess.run(['iptables-restore', '-w', '5', '--noflush'], input='\n'.join([*lines, 'COMMIT', '']), capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc: raise RuntimeError(f'iptables: {exc}') from None
    if done.returncode: raise RuntimeError(f'iptables: {done.stderr.strip()[:160]}')


def redirect_on(servers, port, others=()):
    for iface, server in servers.items():
        if server.get('strict'):                             # may still be in place from before, perhaps for another port
            for table in ('filter', 'mangle'):
                for line in tables('-t', table, '-S', 'INPUT').stdout.splitlines():
                    if '--comment awg31-dns' in line.replace('"', '') and f' -i {iface} ' in line and f'--dport {port} ' not in line: drop_rule(table, line)
        chains, entries = {'nat': {chain(iface): chain_rules(server, port, iface in others)}}, entry_rules(iface, server['server_ip'], port)
        if server.get('strict'):
            free = [*unprotected(server), *(f'-d {net} -j RETURN' for net in PRIVATE)]
            chains['nat'][tls_chain(iface)] = [*free, *(f'-p {p} -j DNAT --to-destination {server["server_ip"]}:{NOWHERE}' for p in ('udp', 'tcp'))]
            chains['filter'] = {tls_chain(iface): [*free, '-j REJECT --reject-with icmp-port-unreachable']}
            entries = tls_rules(iface, server['server_ip']) + entries
        for table in ('mangle', 'filter', 'nat'):            # the redirect is the last thing
            swap(table, chains.get(table, {}), [(where, rule) for name, where, rule in entries if name == table])
        firewalld(iface, server['server_ip'], port, True)
    forget(servers, True)


def strict_servers():
    """Servers whose clients must not get past the filter, by the settings."""
    return {k for k, s in load()['servers'].items() if s['on'] and s['strict']}


def redirect_off(keep=()):
    """Take away every rule of ours, whatever settings made it, but for the servers to keep. The redirect goes first."""
    stay = {n for iface in keep for n in (chain(iface), tls_chain(iface))}
    for table in ('nat', 'filter', 'mangle'):
        try: listed = tables('-t', table, '-S').stdout.splitlines()
        except RuntimeError as exc: print(exc, file=sys.stderr); continue
        chains = []
        for line in listed:
            if line.startswith('-A ') and '--comment awg31-dns' in line.replace('"', ''):
                if any(f' -i {iface} ' in line for iface in keep): continue
                drop_rule(table, line)
                found = re.search(r'-d ([0-9.]+)/32 -i (awg\d+) -p udp .*--dport (\d+)', line)
                if table == 'filter' and found: firewalld(found.group(2), found.group(1), found.group(3), False)
            elif line.startswith('-N AWG31-DNS-') and line.split()[1] not in stay: chains.append(line.split()[1])
        for name in chains:
            tables('-t', table, '-F', name); tables('-t', table, '-X', name)


def firewalld(iface, address, port, on):
    """firewalld keeps tables of its own: an ACCEPT of iptables does not count there."""
    if not shutil.which('firewall-cmd'): return
    def cmd(*args): return subprocess.run(['firewall-cmd', *args], capture_output=True, text=True, timeout=10)
    try:
        if cmd('--state').returncode: return
        zone = cmd(f'--get-zone-of-interface={iface}').stdout.strip() or cmd('--get-default-zone').stdout.strip()
        rules = [f'rule family="ipv4" destination address="{address}/32" port port="{port}" protocol="{p}" accept' for p in ('udp', 'tcp')]
        cmd(f'--zone={zone}', *(f'--{"add" if on else "remove"}-rich-rule={x}' for x in rules))
    except (OSError, subprocess.TimeoutExpired) as exc: print(f'firewalld: {exc}', file=sys.stderr)


def asked_counts():
    """{iface: requests that reached this server} since the rules were made."""
    found = {}
    try: listed = tables('-t', 'mangle', '-nvxL', 'INPUT').stdout
    except RuntimeError: return found
    for line in listed.splitlines():
        words = line.split()
        if 'awg31-dns' in line and 'udp' in line and f'dpt:{NOWHERE} ' not in line and len(words) > 6 and words[0].isdigit(): found[words[5]] = int(words[0])
    return found


# ------------------------------------------------------------------ statistics
def stats_db():
    lists_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
    con = sqlite3.connect(lists_dir() / 'stats.sqlite3', timeout=10)
    con.execute('PRAGMA secure_delete=ON')                   # what is forgotten is not left in the file
    # 1.26.2: by the client that asked. The address may belong to somebody else tomorrow.
    con.execute('CREATE TABLE IF NOT EXISTS stops (hour INTEGER, iface TEXT, client TEXT, domain TEXT, n INTEGER, PRIMARY KEY (hour, iface, client, domain)) WITHOUT ROWID')
    con.execute('CREATE TABLE IF NOT EXISTS asked (hour INTEGER, iface TEXT, n INTEGER, PRIMARY KEY (hour, iface)) WITHOUT ROWID')
    return con


def flush(hits, asked, now=None):
    if not hits and not asked: return
    hour = int(now or time.time()) // 3600
    names = load()['stats']['names']
    with closing(stats_db()) as con, con:
        for (iface, client, domain), n in hits.items():
            if not names: domain = ''                        # counted, not named
            con.execute('INSERT INTO stops VALUES (?,?,?,?,?) ON CONFLICT(hour,iface,client,domain) DO UPDATE SET n=n+excluded.n', (hour, iface, client, domain, n))
        for iface, n in asked.items():
            con.execute('INSERT INTO asked VALUES (?,?,?) ON CONFLICT(hour,iface) DO UPDATE SET n=n+excluded.n', (hour, iface, n))
    expire(now)


def expire(now=None):
    """1.27.2: what is older than the term goes, also when nobody asks and when the service is off."""
    if not (lists_dir() / 'stats.sqlite3').is_file(): return
    hour, wanted = int(now or time.time()) // 3600, load()['stats']
    with closing(stats_db()) as con, con:
        if not wanted['names']: forget_names(con)
        for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('stops','asked','hits')").fetchall():
            con.execute(f'DELETE FROM {name} WHERE hour<?', (hour - wanted['hours'],))


def forget_names(con):
    """The sums stay, the sites do not."""
    if not con.execute("SELECT 1 FROM stops WHERE domain<>'' LIMIT 1").fetchone(): return
    rows = con.execute('SELECT hour,iface,client,SUM(n) FROM stops GROUP BY hour,iface,client').fetchall()
    con.execute('DELETE FROM stops')
    con.executemany("INSERT INTO stops VALUES (?,?,?,'',?)", rows)


def storage():
    """For Maintenance, Storage: how much there is and since when."""
    path, wanted = lists_dir() / 'stats.sqlite3', load()['stats']
    found = {'rows': 0, 'bytes': 0, 'oldest': 0, **wanted}
    if not path.is_file(): return found
    with closing(stats_db()) as con:
        rows, first = con.execute('SELECT COUNT(*),MIN(hour) FROM (SELECT hour FROM stops UNION ALL SELECT hour FROM asked)').fetchone()
    return {**found, 'rows': rows, 'bytes': path.stat().st_size, 'oldest': (first or 0) * 3600}


def clean(hours):
    """Deletes what is older than so many hours (0: everything) and gives the space back."""
    if not (lists_dir() / 'stats.sqlite3').is_file(): return 0
    edge = int(time.time()) // 3600 - hours + (1 if not hours else 0)
    with closing(stats_db()) as con:
        with con: gone = sum(con.execute(f'DELETE FROM {name} WHERE hour<?', (edge,)).rowcount for name in ('stops', 'asked'))
        con.execute('VACUUM')
    return gone


def keep(hours, names):
    if type(hours) is not int or hours not in KEEP_CHOICES or type(names) is not bool: raise ValueError('Неверные настройки DNS')
    data = load()
    data['stats'] = {'hours': hours, 'names': names}
    save(data)
    expire()


def owner_of(clients, ip):
    """The key of the client an address belongs to now: its own, or one of a network behind it."""
    for c in clients:
        if c['ip'] == ip: return c['key']
    address = ipaddress.ip_address(ip)
    for c in clients:
        if any(address in ipaddress.ip_network(net, strict=False) for net in c['nets']): return c['key']
    return ''


def adopt_former(manager):
    """What 1.26.0 and 1.26.1 counted by address, once: to the present owner, as it was shown until now."""
    if not (lists_dir() / 'stats.sqlite3').is_file(): return
    with closing(stats_db()) as con, con:
        if not con.execute("SELECT 1 FROM sqlite_master WHERE name='hits'").fetchone(): return
        unread = False
        for iface in manager.interfaces():
            try: clients = server_facts(manager, iface)['clients']
            except (sqlite3.Error, KeyError, OSError): unread = True; continue            # 1.27.2: kept for the next start
            for hour, ip, domain, n in con.execute('SELECT hour,ip,domain,n FROM hits WHERE iface=?', (iface,)).fetchall():
                con.execute('INSERT INTO stops VALUES (?,?,?,?,?) ON CONFLICT(hour,iface,client,domain) DO UPDATE SET n=n+excluded.n', (hour, iface, owner_of(clients, ip), domain, n))
            con.execute('DELETE FROM hits WHERE iface=?', (iface,))
        if not unread: con.execute('DROP TABLE hits')


def day_stats(iface, clients, only='', now=None, hours=24):
    """The last 24 hours, or a longer stretch when it is kept: requests, stopped ones, what was stopped most and for whom."""
    if not (lists_dir() / 'stats.sqlite3').is_file(): return {'asked': 0, 'blocked': 0, 'top': [], 'by_client': {}}
    since = int(now or time.time()) // 3600 - hours + 1
    with closing(stats_db()) as con:
        asked = con.execute('SELECT COALESCE(SUM(n),0) FROM asked WHERE iface=? AND hour>=?', (iface, since)).fetchone()[0]
        rows = con.execute('SELECT client,domain,SUM(n) FROM stops WHERE iface=? AND hour>=? GROUP BY client,domain', (iface, since)).fetchall()
    who = {c['key']: c['name'] for c in clients}
    by_client, domains = {}, {}
    for key, domain, n in rows:
        name = who.get(key, '')                              # a deleted client: counted, not named
        by_client[name] = by_client.get(name, 0) + n
        if only and name != only or not domain: continue
        entry = domains.setdefault(domain, {'domain': domain, 'n': 0, 'clients': {}})
        entry['n'] += n
        entry['clients'][name] = entry['clients'].get(name, 0) + n
    top = sorted(domains.values(), key=lambda x: (-x['n'], x['domain']))[:20]
    for entry in top: entry['clients'] = [n for n, _ in sorted(entry['clients'].items(), key=lambda x: -x[1]) if n][:6]
    blocked = by_client.get(only, 0) if only else sum(by_client.values())
    return {'asked': max(asked, blocked), 'blocked': blocked, 'top': top, 'by_client': {k: v for k, v in by_client.items() if k}}


# ------------------------------------------------------------------ operations of the panel (awg31mgr)
def service(*args):
    return subprocess.run(['systemctl', *args, UNIT], capture_output=True, text=True, timeout=60, check=False)


def state():
    """What the service said last. A service that went silent is not running."""
    data = read_json(RUN / 'status.json', {})
    if time.time() - float(data.get('at') or 0) > (1000 if data.get('phase') == 'install' else 90): return {'phase': 'stopped'}
    return data


def list_rows(data):
    known = notes()
    rows = [{'id': key, 'name': key, 'builtin': True, 'on': True, 'url': RAW.format(BUILTIN[key])} for key in BUILTIN]
    rows += [{**x, 'builtin': False} for x in data['lists']]
    for row in rows:
        item = known.get(row['id']) or {}
        row.update({k: item[k] for k in ('count', 'at', 'error', 'tried') if k in item})
    return rows


def dns_status(manager, payload):
    iface = payload['interface']
    data = load()
    facts = server_facts(manager, iface)
    mine = data['servers'].get(iface) or {'on': False, 'level': 'light', 'threats': True, 'strict': False}
    only = str(payload.get('client') or '')
    if only and only not in {c['name'] for c in facts['clients']}: raise ValueError('Клиент не найден')
    wanted = {'servers': {iface: facts}}
    hours = payload.get('hours') if payload.get('hours') in KEEP_CHOICES and payload['hours'] <= data['stats']['hours'] else 24
    result = {'on': mine['on'], 'level': mine['level'], 'threats': mine['threats'], 'strict': mine['strict'], 'upstream': data['upstream'] or suggested(facts), 'rules': data['rules'],
              'lists': list_rows(data), 'state': state() if any(s['on'] for s in data['servers'].values()) else {'phase': 'off'},
              'client_dns': client_dns(wanted), 'server_ip': facts['server_ip'], 'mode': facts['mode'], 'dns': facts['dns'],
              'others': sorted(k for k, s in data['servers'].items() if s['on'] and k != iface and k in manager.interfaces()),
              'clients': [{'name': c['name'], 'mode': c['mode'], 'enabled': c['enabled']} for c in facts['clients']],
              'installed': bool(shutil.which('unbound')), 'free': memory_free(), 'limits': {'own': MAX_OWN, 'rules': MAX_RULES},
              'stats': data['stats'], 'hours': hours, **day_stats(iface, facts['clients'], only, hours=hours)}
    if only: result['client'] = next({'name': c['name'], 'mode': c['mode']} for c in facts['clients'] if c['name'] == only)
    return result


def suggested(facts):
    """The company the clients ask already, over TLS from now on; otherwise what is in their files."""
    for key, (host, *addresses) in ((k, v) for k, v in UPSTREAMS.items() if v):
        if facts['dns'] and facts['dns'][0] in addresses: return key
    return 'clients'


def follow(data, was):
    """The service runs while at least one server uses it; it sees changed settings by itself."""
    now = any(s['on'] for s in data['servers'].values())
    if now:
        done = service('enable', '--now')
        if done.returncode: raise RuntimeError('Служба DNS не запустилась: ' + (done.stderr.strip()[-200:] or 'systemctl'))
    elif was: service('disable', '--now')


def ensure():
    """Once a minute: a restored backup or a rollback changed the settings without asking for the service."""
    try: expire()
    except (sqlite3.Error, OSError) as exc: print(f'dns statistics: {exc}', file=sys.stderr)
    wanted = any(s['on'] for s in load()['servers'].values())
    enabled = Path(f'/etc/systemd/system/multi-user.target.wants/{UNIT}').exists()
    if wanted and not enabled and Path(f'/etc/systemd/system/{UNIT}').exists(): service('enable', '--now')
    elif enabled and not wanted: service('disable', '--now')


def dns_set(manager, payload, admin):
    iface = payload['interface']
    data = load()
    was = any(s['on'] for s in data['servers'].values())
    mine = data['servers'].setdefault(iface, {'on': False, 'level': 'light', 'threats': True, 'strict': False})
    said = []
    if 'on' in payload:
        if type(payload['on']) is not bool: raise ValueError('Неверные настройки DNS')
        mine['on'] = payload['on']; said.append('on' if mine['on'] else 'off')
        if mine['on'] and not data['upstream']: data['upstream'] = suggested(server_facts(manager, iface))
    if 'level' in payload:
        if payload['level'] not in LEVELS: raise ValueError('Неверные настройки DNS')
        mine['level'] = payload['level']; said.append(mine['level'])
    if 'threats' in payload:
        if type(payload['threats']) is not bool: raise ValueError('Неверные настройки DNS')
        mine['threats'] = payload['threats']; said.append(f'threats {"on" if mine["threats"] else "off"}')
    if 'strict' in payload:
        if type(payload['strict']) is not bool: raise ValueError('Неверные настройки DNS')
        mine['strict'] = payload['strict']; said.append(f'strict {"on" if mine["strict"] else "off"}')
    if 'upstream' in payload:
        if payload['upstream'] not in UPSTREAMS: raise ValueError('Неверные настройки DNS')
        data['upstream'] = payload['upstream']; said.append(data['upstream'])
    for name in [k for k in data['servers'] if k not in manager.interfaces()]: data['servers'].pop(name)
    save(data)
    follow(data, was)
    admin.audit({'event': 'dns_changed', 'target': f'{iface}: {", ".join(said)}'[:120]})
    return {'ok': True}


def dns_rule(payload, admin):
    """Allow or block one address for everybody, or forget what was said about it."""
    data = load()
    kind = payload.get('kind')
    if kind not in ('allow', 'block', 'forget'): raise ValueError('Неверные настройки DNS')
    names = list(dict.fromkeys(clean_domain(x) for x in re.split(r'[\s,;]+', str(payload.get('domains') or '')) if x))
    if not names: raise ValueError('Адрес сайта: нужен вид example.com')
    for name in names:
        for where in data['rules'].values():
            if name in where: where.remove(name)
        if kind != 'forget': data['rules'][kind].append(name)
    if any(len(x) > MAX_RULES for x in data['rules'].values()): raise ValueError('Своих правил: не больше 500')
    save(data)
    admin.audit({'event': 'dns_changed', 'target': f'{kind}: {", ".join(names)}'[:120]})
    return {'ok': True, 'domains': names}


def dns_list(payload, admin):
    """The administrator's own lists: by a link (renewed daily) or as a text (kept as it was given)."""
    data = load()
    action = payload.get('action')
    if action == 'add':
        added = []
        links = [x for x in re.split(r'\s+', str(payload.get('urls') or '')) if x]
        files = payload.get('files') or []
        if not isinstance(files, list) or not links and not files: raise ValueError('Укажите ссылку или выберите файл')
        if len(data['lists']) + len(links) + len(files) > MAX_OWN: raise ValueError('Своих списков: не больше 10')
        for url in links:
            valid_url(url)
            if any(x['url'] == url for x in data['lists']) or url in {x.format(v) for v in BUILTIN.values() for x in (RAW, MIRROR)}: raise ValueError('Этот список уже есть')
            tail = url.split('//', 1)[1].split('?')[0].rstrip('/').split('/')
            added.append({'id': 'own-' + secrets.token_hex(4), 'name': clean_name(payload.get('name') if len(links) == 1 and not files else '') or clean_name(f'{tail[-1]} ({tail[0]})' if len(tail) > 1 else tail[0]), 'url': url, 'on': True})
        bodies = []
        for item in files:
            if not isinstance(item, dict) or len(str(item.get('text') or '')) > MAX_TEXT: raise ValueError('Файл списка больше 8 МБ')
            entry = {'id': 'own-' + secrets.token_hex(4), 'name': clean_name(payload.get('name') if len(files) == 1 and not links else '') or clean_name(item.get('name')) or 'list', 'url': '', 'on': True}
            bodies.append((entry['id'], parse_list(str(item.get('text') or ''))))
            added.append(entry)
        for key, domains in bodies: store_list(key, domains, forced=True)
        data['lists'] += added
        said = 'list added: ' + ', '.join(x['name'] for x in added)
    else:
        key = str(payload.get('id') or '')
        found = next((x for x in data['lists'] if x['id'] == key), None)
        if action == 'refresh':
            # The service does the download: this answer must not wait for a slow site.
            for name in ([key] if key else [*BUILTIN, *(x['id'] for x in data['lists'] if x['url'])]):
                if name not in BUILTIN and not any(x['id'] == name for x in data['lists']): raise ValueError('Список не найден')
                note(name, tried=0, asked=1)
            return {'ok': True}
        if not found: raise ValueError('Список не найден')
        if action == 'delete':
            data['lists'].remove(found); (lists_dir() / f'{key}.txt').unlink(missing_ok=True)
            with _notes_lock:
                known = notes(); known.pop(key, None); write_file(lists_dir() / 'lists.json', json.dumps(known, ensure_ascii=False))
        elif action in ('on', 'off'): found['on'] = action == 'on'
        else: raise ValueError('Неверные настройки DNS')
        said = f'list {action}: {found["name"]}'
    save(data)
    admin.audit({'event': 'dns_changed', 'target': said[:120]})
    return {'ok': True}


def operation(op, manager, payload, admin):
    if op == 'dns-status': return dns_status(manager, payload)
    if op == 'dns-set': return dns_set(manager, payload, admin)
    if op == 'dns-rule': return dns_rule(payload, admin)
    if op == 'dns-list': return dns_list(payload, admin)
    raise ValueError('Unsupported operation')


# ------------------------------------------------------------------ the service
def ask(server, name, port=53, timeout=3):
    """One DNS question (A). Returns the answer code, or None when nobody answered."""
    ident = secrets.token_bytes(2)
    body = ident + struct.pack('>HHHHH', 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(x)]) + x.encode() for x in name.split('.')) + b'\0' + struct.pack('>HH', 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(body, (server, port))
            reply, _ = sock.recvfrom(4096)
        except OSError: return None
    return reply[3] & 15 if reply[:2] == ident and len(reply) >= 12 else None


INSTALL = r'''
set -u
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  # The package starts a DNS server of its own: not here.
  systemctl mask unbound.service unbound-resolvconf.service >/dev/null 2>&1
  apt-get -o DPkg::Lock::Timeout=180 update -q >/dev/null 2>&1
  apt-get -o DPkg::Lock::Timeout=180 install -y -q --no-install-recommends unbound; code=$?
  systemctl unmask unbound.service unbound-resolvconf.service >/dev/null 2>&1
  systemctl disable unbound.service unbound-resolvconf.service >/dev/null 2>&1
else
  dnf install -y -q unbound; code=$?
fi
exit $code
'''


def install_package():
    """In a unit of its own: turning the filter off must not cut the package manager in half."""
    since = int(time.time())
    done = subprocess.run(['systemd-run', '--quiet', '--wait', '--collect', '--unit', 'awg31-dns-install', '/bin/sh', '-c', INSTALL],
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=900)
    if shutil.which('unbound'): return ''
    # Its words are in the journal: SELinux lets nobody hand the service manager a pipe for them.
    said = subprocess.run(['journalctl', '-u', 'awg31-dns-install', '--since', f'@{since}', '-o', 'cat', '--no-pager', '-n', '30'], capture_output=True, text=True, timeout=30)
    text = ' '.join(f'{done.stderr} {said.stdout}'.split())
    if 'Unable to locate package' in text or 'has no installation candidate' in text or 'No match for argument' in text: return 'universe'
    return text[-200:] or 'install'


class Service:
    """One loop. Whatever goes wrong, the redirect is taken away before anything else is tried."""

    def __init__(self, manager, admin):
        self.manager, self.admin = manager, admin
        self.child = None
        self.reader = None
        self.servers = {}                                    # what the running Unbound serves
        self.clients = {}                                    # who has which address, a few seconds old at most
        self.made = ''                                       # the fingerprint of its configuration
        self.count = 0
        self.port = 0                                        # where that Unbound listens
        self.others = set()                                  # where another DNS server holds port 53
        self.directed = False
        self.strict = set()                                  # servers whose clients get no other DNS
        self.ruled = set()                                   # servers with rules in place, whether Unbound answers or not
        self.phase, self.detail = 'starting', ''
        self.hits, self.lock = {}, threading.Lock()
        self.counters = {}
        self.fetching = None
        self.failures = 0
        self.next_start = 0.0
        self.up_failed = 0
        self.unseen = 0                                      # reports of Unbound without a single request of a client
        self.waiting = 0                                     # requests that came to the server since the last report
        self.probes, self.queries = 0, None
        self.shut_until = 0.0
        self.alarmed = False
        self.last_error = ''
        self.stop = threading.Event()
        self.wake = threading.Event()                        # something happened: do not wait for the next turn
        self.times = {}

    # -- state
    def say(self, phase, detail=''):
        if (phase, detail) != (self.phase, self.detail): print(f'{phase}{": " + detail if detail else ""}', flush=True)
        self.phase, self.detail = phase, detail
        size = 0
        if self.child and self.child.poll() is None:
            try: size = next(int(x.split()[1]) // 1024 for x in Path(f'/proc/{self.child.pid}/status').read_text().splitlines() if x.startswith('VmRSS'))
            except (OSError, StopIteration, ValueError): pass
        try: write_file(RUN / 'status.json', json.dumps({'phase': phase, 'detail': detail, 'at': time.time(), 'redirect': self.directed, 'held': sorted(self.ruled) if not self.directed else [], 'memory': size, 'domains': self.count,
                                                         'servers': sorted(self.servers), 'fetching': bool(self.fetching and self.fetching.is_alive())}), 0o644)
        except OSError as exc: print(f'status: {exc}', file=sys.stderr)

    def alarm(self, broken, why=''):
        """One message when the protection stops working and one when it is back."""
        if broken == self.alarmed: return
        self.alarmed = broken
        strict = broken and ', '.join(sorted(self.strict))
        try: self.admin.audit({'event': 'dns_failed_strict' if strict else 'dns_failed' if broken else 'dns_back', 'target': (strict or ', '.join(self.servers) or 'DNS') + (f': {why}' if why else '')[:90]})
        except (OSError, ValueError) as exc: print(f'audit: {exc}', file=sys.stderr)

    def due(self, name, seconds):
        now = time.monotonic()
        if now - self.times.get(name, -1e9) < seconds: return False
        self.times[name] = now
        return True

    # -- the redirect
    def direct(self, on):
        if on:
            self.count_asked()
            self.others = other_dns(self.servers)
            redirect_on(self.servers, self.port, self.others); self.counters = {}
            self.ruled = set(self.servers)
        else:
            self.count_asked()
            self.ruled &= self.strict
            redirect_off(self.ruled); self.counters = {}
            forget({k: s for k, s in self.servers.items() if k not in self.ruled}, False)
        self.directed = on

    def hold(self, servers):
        """Strict mode without a working Unbound: the requests stay with us and get no answer."""
        if self.directed: return
        if self.ruled - self.strict: self.ruled &= self.strict; redirect_off(self.ruled)
        # Not before Unbound worked here once: turning the protection on must not cut anybody off while it is installed.
        if not self.strict or not (UNBOUND_DIR / 'awg31.conf').is_file(): return
        if self.strict - self.ruled or self.due('held', 10) and not redirected(self.strict):
            mine = {k: s for k, s in servers.items() if k in self.strict}
            redirect_on(mine, self.port or PORTS[0], other_dns(mine))
            self.ruled = set(mine)

    def count_asked(self):
        if not self.directed: return {}
        now = asked_counts()
        fresh = {k: v - self.counters.get(k, 0) for k, v in now.items() if v > self.counters.get(k, 0)}
        self.counters = now
        self.waiting += sum(fresh.values())
        with self.lock:
            for iface, n in fresh.items(): self.hits[iface] = self.hits.get(iface, 0) + n
        return fresh

    # -- Unbound
    def listen(self, stream, servers):
        nets = [(ipaddress.ip_network(net, strict=False), iface) for iface, s in servers.items() for net in (s['subnet'], *(n for c in s['clients'] for n in c['nets']))]
        for line in stream:
            found = BLOCKED.search(line)
            if not found:
                number = NUMBERS.search(line)
                if number: self.queries = int(number.group(1)); continue
                if 'error' in line or 'fatal' in line:
                    said = line.split('] ', 1)[-1].strip()[:200]; print(said, file=sys.stderr, flush=True)
                    if 'could not open ports' not in said: self.last_error = said      # the line before it says which one and why
                continue
            domain, ip = found.group(1).lower(), found.group(2)
            if domain == CANARY: continue
            address = ipaddress.ip_address(ip)
            iface = next((name for net, name in nets if address in net), '')
            if iface:
                with self.lock:
                    key = (iface, owner_of(self.clients.get(iface) or servers[iface]['clients'], ip), domain)
                    if key in self.hits or len(self.hits) < 50000: self.hits[key] = self.hits.get(key, 0) + 1
        stream.close()
        self.wake.set()                                      # Unbound closed its output: it has ended

    def end_child(self):
        child, self.child = self.child, None
        if not child: return
        if child.poll() is None:
            child.terminate()
            try: child.wait(8)
            except subprocess.TimeoutExpired: child.kill(); child.wait(5)
        if self.reader: self.reader.join(5)

    def begin(self, wanted, print_, blocked):
        """Replace the running Unbound. The clients are on their usual DNS for that second."""
        path = UNBOUND_DIR / 'awg31.conf'
        former = path.read_text() if path.is_file() and self.made else None
        if self.directed: self.direct(False)
        self.end_child()
        was, self.port = self.port, free_port([s['server_ip'] for s in wanted['servers'].values()])
        text = unbound_config(wanted, blocked, self.port or PORTS[0])
        write_file(path, text, 0o644)
        os.chmod(UNBOUND_DIR, 0o755)
        if self.run(wanted['servers'], len(blocked), print_): return True
        if former is not None and former != text:            # the settings before this change did work
            print('the former configuration comes back', file=sys.stderr, flush=True)
            problem, before = self.last_error, (self.servers, self.count, self.made)
            write_file(path, former, 0o644); self.port = was
            if not self.run(*before): self.made = ''
            self.last_error = problem
        return False

    def run(self, servers, count, print_):
        self.last_error = ''
        self.child = subprocess.Popen(['unbound', '-d', '-c', str(UNBOUND_DIR / 'awg31.conf')], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.PIPE, text=True, errors='replace')
        self.reader = threading.Thread(target=self.listen, args=(self.child.stderr, servers), daemon=True)
        self.reader.start()
        until = time.monotonic() + 60
        first = next(iter(servers.values()))['server_ip']
        while time.monotonic() < until and self.child.poll() is None and not self.stop.is_set():
            if ask(first, PROBE, self.port, timeout=1) == 0:
                self.servers, self.made, self.count, self.up_failed, self.probes, self.queries = servers, print_, count, 0, 0, None
                return True
            time.sleep(.2)
        self.end_child()
        return False

    # -- lists
    def missing(self, wanted):
        """Lists to download now: (id, link, by hand)."""
        now, known, todo = time.time(), notes(), []
        for key, url in (*((k, '') for k in wanted['lists']), *((x['id'], x['url']) for x in wanted['own'] if x['url'])):
            item = known.get(key) or {}
            there = (lists_dir() / f'{key}.txt').is_file()
            age = now - (item.get('at') or 0)
            if (item.get('asked') or not there or age > REFRESH) and now - (item.get('tried') or 0) > (60 if not there else RETRY): todo.append((key, url, bool(item.get('asked'))))
        return todo

    def fetch(self, todo):
        for key, url, asked in todo:
            if self.stop.is_set(): return
            if asked: note(key, asked=None)
            problem = fetch_list(key, url, forced=asked and key not in BUILTIN)
            print(f'list {key}: {problem or "downloaded"}', flush=True)

    # -- the loop
    def step(self):
        wanted = plan(self.manager)
        self.strict = {k for k, s in wanted['servers'].items() if s['strict']} if wanted else set()
        if not wanted:
            if self.directed or self.ruled: self.direct(False)
            self.end_child(); self.servers, self.made = {}, ''
            return self.say('off')
        self.clients = {k: v['clients'] for k, v in wanted['servers'].items()}
        self.hold(wanted['servers'])
        if not shutil.which('unbound'):
            if self.due('install', 600):
                self.say('install')
                problem = install_package()
                self.blocker = problem
                if problem: print(f'install: {problem}', file=sys.stderr, flush=True)
            if not shutil.which('unbound'): return self.say('error', 'universe' if self.blocker == 'universe' else 'install')
        todo = self.missing(wanted)
        if todo and not (self.fetching and self.fetching.is_alive()):
            self.fetching = threading.Thread(target=self.fetch, args=(todo,), daemon=True)
            self.fetching.start()
        ready = {k: v.get('sum') for k, v in notes().items() if (lists_dir() / f'{k}.txt').is_file()}
        needed = [*wanted['lists'], *(x['id'] for x in wanted['own'])]
        if not self.made and any(k not in ready for k in wanted['lists']) and self.fetching and self.fetching.is_alive(): return self.say('download')
        # A name or the state of a client changes nothing here; its address, networks and choice do.
        facts = {k: {**{x: y for x, y in v.items() if x != 'strict'}, 'clients': [(c['ip'], c['nets'], c['mode']) for c in v['clients'] if c['nets'] or c['mode']]} for k, v in wanted['servers'].items()}
        print_ = hashlib.sha256(json.dumps([facts, wanted['upstream'], wanted['rules'], [(k, ready.get(k)) for k in needed]], sort_keys=True).encode()).hexdigest()
        alive = self.child is not None and self.child.poll() is None
        if self.child is not None and not alive:
            print(f'unbound ended ({self.child.returncode}) {self.last_error}', file=sys.stderr, flush=True)
            if self.directed: self.direct(False)
            self.end_child(); self.made = ''
        if print_ != self.made and time.monotonic() >= self.next_start:
            if not self.made: self.say('build')
            blocked = zones(wanted)
            mine = 0 if not alive else memory_need(self.count)
            if memory_free() and memory_need(len(blocked)) > (memory_free() + mine) * .8:
                self.next_start = time.monotonic() + 120
                self.trouble = f'memory:{memory_need(len(blocked))}:{memory_free() + mine}'
            elif self.begin(wanted, print_, blocked): self.trouble, self.next_start, self.failures = '', 0.0, 0
            else:
                self.failures += 1
                self.next_start = time.monotonic() + min(300, 5 * 2 ** self.failures)
                self.trouble = 'port' if 'bind' in self.last_error or 'in use' in self.last_error else 'start'
        alive = self.child is not None and self.child.poll() is None
        if not alive:
            self.alarm(True, self.trouble.split(':')[0])
            return self.say('error', self.trouble or 'start')
        self.watch(ready, wanted)

    def watch(self, ready, wanted):
        """Is the DNS behind us answering, do the requests get here, are the rules still in place?"""
        first = next(iter(self.servers.values()))['server_ip']
        if self.due('health', 5 if self.up_failed else 20):
            # A name nobody asked before: an answer kept in memory would hide that nothing comes back.
            code = ask(first, f'{secrets.token_hex(5)}.{secrets.choice(PROBED)}', self.port, timeout=4)
            self.probes += 1
            self.up_failed = 0 if code in (0, 3) else self.up_failed + 1
        # One lost answer is nothing; three in a row with the requests on us would be an outage for everybody.
        if self.up_failed >= (3 if self.directed else 1):
            if self.directed: self.direct(False)
            self.alarm(True, 'upstream')
            return self.say('error', 'upstream')
        if self.queries is not None:
            # Requests come to the server and Unbound sees none of them: another firewall stops them on the way.
            seen, self.queries = self.queries - self.probes, None
            self.probes = 0
            self.count_asked()
            self.unseen = self.unseen + 1 if self.waiting >= 10 and seen <= 0 else 0
            self.waiting = 0
            if self.unseen >= 2:
                self.shut_until, self.unseen = time.monotonic() + 1800, 0
                if self.directed: self.direct(False)
        if time.monotonic() < self.shut_until:
            self.alarm(True, 'firewall')
            return self.say('error', 'firewall')
        if self.directed and self.due('rules', 10) and (not redirected(self.servers) or other_dns(self.servers) != self.others): self.direct(True)
        if self.turned(wanted) and self.directed: self.direct(False)
        if not self.directed: self.direct(True)
        if self.alarmed: self.alarm(False)
        empty = [k for k in (*wanted['lists'], *(x['id'] for x in wanted['own'])) if k not in ready]
        self.say('run', 'lists' if empty else (self.trouble if self.trouble.startswith('memory') else ''))

    def turned(self, wanted):
        """Strict mode was switched on or off: the rules change, Unbound does not."""
        changed = [k for k, s in wanted['servers'].items() if k in self.servers and self.servers[k].get('strict') != s['strict']]
        for k in changed: self.servers[k] = {**self.servers[k], 'strict': wanted['servers'][k]['strict']}
        return bool(changed)

    trouble = ''
    blocker = ''

    def save_stats(self):
        self.count_asked()
        with self.lock: taken, self.hits = self.hits, {}
        try: flush({k: n for k, n in taken.items() if isinstance(k, tuple)}, {k: n for k, n in taken.items() if isinstance(k, str)})
        except (OSError, sqlite3.Error):
            with self.lock:                                  # the next turn writes them
                for k, n in taken.items(): self.hits[k] = self.hits.get(k, 0) + n
            raise

    def loop(self):
        try: adopt_former(self.manager)
        except (OSError, sqlite3.Error) as exc: print(f'statistics: {exc}', file=sys.stderr, flush=True)
        while not self.stop.is_set():
            try: self.step()
            except (OSError, RuntimeError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
                print(f'{type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
                if self.directed: self.direct(False)
                self.say('error', 'start')
            if self.due('stats', 30):
                try: self.save_stats()
                except (OSError, sqlite3.Error) as exc: print(f'statistics: {exc}', file=sys.stderr, flush=True)
            self.wake.wait(3); self.wake.clear()
        if self.directed: self.direct(False)
        self.end_child()
        try: self.save_stats()
        except (OSError, sqlite3.Error): pass


def load_part(name, path):
    from importlib.machinery import SourceFileLoader
    from importlib.util import module_from_spec, spec_from_loader
    loader = SourceFileLoader(name, str(path))
    module = module_from_spec(spec_from_loader(name, loader))
    sys.modules[name] = module
    loader.exec_module(module)
    return module


def main():
    if os.geteuid() != 0: raise SystemExit('Run as root')
    if sys.argv[1:] == ['clear', '--all']: return redirect_off()
    if sys.argv[1:] == ['clear']:                            # after the service ended, however it ended
        redirect_off(strict_servers())                       # strict: no other DNS until the service is back
        return
    if sys.argv[1:] != ['serve']: raise SystemExit('Usage: awg31dns.py serve|clear [--all]')
    os.umask(0o077)
    redirect_off(strict_servers())                           # rules of a run that was killed
    running = Service(load_part('awg31mgr_dns', SBIN / 'awg31mgr'), load_part('awg31admin_dns', SBIN / 'awg31admin.py'))
    for name in (signal.SIGTERM, signal.SIGINT): signal.signal(name, lambda *_: (running.stop.set(), running.wake.set()))
    running.loop()


if __name__ == '__main__':
    main()
