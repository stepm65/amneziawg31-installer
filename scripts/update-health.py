#!/usr/bin/env python3
"""Is everything as it was before the update? (1.28)

  update-health.py before                    remembers the state; upgrade-core.sh calls it before anything is replaced
  update-health.py after --source DIR        compares, writes the result for the panel and the bot, prints it
  update-health.py again                     looks once more at what was not in order
  update-health.py show                      prints the last result

An update does not touch the VPN, so what worked before has to work after it. What did not work before is named
apart and not blamed on the update. Nothing is repaired or rolled back here: that is for a person to decide.
Runs on the Python of the system (3.9 and newer) and needs nothing but its own file."""
import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from contextlib import closing
from pathlib import Path

ROOT = Path(os.environ.get('AWG31_HEALTH_ROOT', '/'))
BASE = ROOT / 'var/lib/awg31-panel'
HOME = BASE / 'update-health'                    # before.json, result.json, files.json; root only
CONF = ROOT / 'etc/amnezia/amneziawg'
APP = ROOT / 'opt/awg31-panel'
LIB = ROOT / 'usr/local/libexec/awg31'
UNITS = ROOT / 'etc/systemd/system'
SERVICES = ('awg31-panel.service', 'awg31-helper.service', 'awg31-nodes.service', 'awg31-bot.service', 'awg31-network.service',
            'awg31-sampler.timer', 'awg31-kernel-check.timer', 'awg31-backup.timer', 'nginx.service')
ORDER = ('vpn', 'clients', 'routes', 'rules', 'dns', 'panel', 'services', 'files')
FITTED = ('awg31-panel.service', 'awg31-bot.service')                              # these get limits that fit the systemd of the server
PATIENCE = 75                                    # seconds a service gets to come up again


def run(*args, timeout=15):
    try: done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env={**os.environ, 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired): return 1, ''
    return done.returncode, done.stdout


def read_json(path):
    try: data = json.loads(path.read_text())
    except (OSError, ValueError): return {}
    return data if isinstance(data, dict) else {}


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fresh = path.with_name('.' + path.name + '.new')
    fd = os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as out: json.dump(data, out, ensure_ascii=False, indent=1)
    os.replace(fresh, path)


def version():
    try: text = (APP / 'VERSION').read_text().strip()
    except OSError: return ''
    return text if re.fullmatch(r'[0-9.]{5,20}', text) else ''


# ------------------------------------------------------------------ the state of the server
def servers(): return sorted((p.stem for p in CONF.glob('awg*.conf') if re.fullmatch(r'awg[0-9]{1,2}', p.stem)), key=lambda x: int(x[3:]))


def database(iface): return BASE / 'state.sqlite3' if iface == 'awg0' else BASE / 'servers' / f'{iface}.sqlite3'


def server_state(iface):
    found = {'running': run('ip', 'link', 'show', 'dev', iface)[0] == 0 and run('systemctl', 'is-active', '--quiet', f'awg-quick@{iface}.service')[0] == 0,
             'peers': sorted(run('awg', 'show', iface, 'peers')[1].split())}
    times = [line.split() for line in run('awg', 'show', iface, 'latest-handshakes')[1].splitlines()]
    found['online'] = sum(len(x) == 2 and x[1].isdigit() and 0 <= time.time() - int(x[1]) < 180 for x in times)
    try:
        with closing(sqlite3.connect(f'file:{database(iface)}?mode=ro', uri=True, timeout=10)) as con:
            found['database'] = con.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
            found['clients'] = {key: name for name, key in con.execute('SELECT name,public_key FROM clients')}
            config = dict(con.execute("SELECT key,value FROM config WHERE key IN ('port','subnet')").fetchall())
            found.update(port=str(config.get('port', '')), subnet=str(config.get('subnet', '')))
    except sqlite3.Error: found.update(database=False, clients={}, port='', subnet='')
    return found


def rules(ports, subnets=()):
    """The rules that carry the VPN: they name its interface, its subnet (NAT does only that) or its port.
    Those of the DNS filter change with its port and are judged by whether it works."""
    found = set()
    table = ''
    for line in run('iptables-save')[1].splitlines():
        if line.startswith('*'): table = line[1:]
        elif line.startswith('-A ') and 'awg31-dns' not in line.lower() and (
                re.search(r'(?:^|[\s:])awg[0-9]{1,2}\b', line) or 'AWG31' in line or any(f' {net} ' in line for net in subnets) or any(re.search(rf'--dports? (?:\S*,)?{p}(?:\s|,|$)', line) for p in ports)):
            found.add(f'{table}: {line[3:]}')
    return sorted(found)


def routes():
    found = [' '.join(x.split()) for x in run('ip', '-4', 'route', 'show', 'table', 'all')[1].splitlines() if re.search(r'\bdev awg[0-9]{1,2}\b', x)]
    return sorted(found + ['rule ' + ' '.join(x.split(':', 1)[1].split()) for x in run('ip', '-4', 'rule')[1].splitlines() if ':' in x])


def forwarding():
    try: return (ROOT / 'proc/sys/net/ipv4/ip_forward').read_text().strip()
    except OSError: return ''


def dns_state():
    """'' when no server uses the filter."""
    if not any(isinstance(s, dict) and s.get('on') for s in (read_json(BASE / 'dns.json').get('servers') or {}).values()): return ''
    said = read_json(ROOT / 'run/awg31-dns/status.json')
    if time.time() - float(said.get('at') or 0) > (1000 if said.get('phase') == 'install' else 90): return 'stopped'
    return str(said.get('phase') or 'stopped')


def panel_state():
    """Does the panel answer, here and through Nginx?"""
    answers = {}
    unit = run('systemctl', 'cat', 'awg31-panel.service')[1]
    port = re.findall(r'--port\s+([0-9]+)', unit)
    ask = lambda *more: run('curl', '--noproxy', '*', '-ksS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '6', *more)[1] == '200'  # noqa: E731
    if port: answers['local'] = ask(f'http://127.0.0.1:{port[-1]}/health')
    try: site = (ROOT / 'etc/nginx/conf.d/awg31-panel.conf').read_text()
    except OSError: return answers
    listen, name = re.search(r'^\s*listen\s+(?:[0-9.]+:)?([0-9]+)\s+ssl', site, re.M), re.search(r'^\s*server_name\s+([A-Za-z0-9.-]+)\s*;', site, re.M)
    if listen and name: answers['https'] = ask('--resolve', f'{name[1]}:{listen[1]}:127.0.0.1', f'https://{name[1]}:{listen[1]}/health')
    return answers


def state():
    vpn = {iface: server_state(iface) for iface in servers()}
    default = re.search(r'\bdev\s+(\S+)', run('ip', '-4', 'route', 'show', 'default')[1])
    return {'at': int(time.time()), 'version': version(), 'servers': vpn, 'rules': rules({s['port'] for s in vpn.values() if s['port']}, {s['subnet'] for s in vpn.values() if s['subnet']}), 'routes': routes(),
            'forwarding': forwarding(), 'uplink': default[1] if default else '', 'dns': dns_state(), 'panel': panel_state(),
            'services': {name: run('systemctl', 'is-active', '--quiet', name)[0] == 0 for name in SERVICES
                         if run('systemctl', 'is-enabled', '--quiet', name)[0] == 0 or run('systemctl', 'is-active', '--quiet', name)[0] == 0}}


# ------------------------------------------------------------------ the files of the program
def installed_from(source):
    """{installed file: the file of the release it must be equal to}."""
    src, scripts = source / 'src', source / 'scripts'
    pairs = {ROOT / 'usr/local/sbin' / name: src / name for name in ('awg31ctl', 'awg31mgr', 'awg31admin.py', 'awg31dns.py', 'awg31helper')}
    pairs.update({APP / p.name: p for p in src.iterdir() if p.suffix in ('.css', '.js') or p.name in ('requirements.txt', 'web.py', 'panelkit.py', 'amnezialink.py', 'quicinitial.py',
                                                                                                    'awg31import.py', 'awg31webauthn.py', 'awg31bot.py', 'awg31client.py')})
    for folder, target in (('webparts', APP), ('locales', APP), ('fonts', APP), ('ctl', LIB), ('admin', LIB)):
        pairs.update({target / folder / p.name: p for p in (src / folder).iterdir() if p.is_file()})
    pairs.update({APP / 'VERSION': source / 'VERSION', LIB / 'install.sh': source / 'install.sh', ROOT / 'usr/local/bin/awg31': scripts / 'awg31-menu'})
    for folder in (LIB / 'scripts', UNITS):                  # only what this installation has: a bot, a firewall, a DNS filter are a choice
        if folder.is_dir(): pairs.update({p: scripts / p.name for p in folder.iterdir() if p.is_file() and (scripts / p.name).is_file() and (folder != UNITS or p.name not in FITTED)})
    return pairs


def digest(path):
    try: return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError: return ''


def remember_files(source=None, archive=None):
    """What the installed files have to be from now on: the release itself, or the snapshot that was put back."""
    if source: wanted = {str(k.relative_to(ROOT)): digest(v) for k, v in installed_from(source).items()}
    else: wanted = archive or {}
    write_json(HOME / 'files.json', wanted)
    return wanted


def changed_files():
    return sorted(name for name, value in read_json(HOME / 'files.json').items() if digest(ROOT / name) != value)


# ------------------------------------------------------------------ the comparison
def compare(was, now, files=None):
    """[{key, level, ...}]. level: ok, bad (worked before), same (did not work before either), off (not in use)."""
    out = {}
    def put(key, bad, same=(), used=True, **more):
        out[key] = {'key': key, 'level': 'bad' if bad else 'same' if same else 'ok' if used else 'off', **more}
        names = list(bad) or list(same)
        if names: out[key].update(names=[str(x)[:160] for x in names[:6]], count=len(names))
    before, after = was.get('servers') or {}, now['servers']
    bad = [i for i, s in before.items() if s['running'] and not after.get(i, {}).get('running')]
    put('vpn', bad, [i for i, s in before.items() if not s['running'] and not after.get(i, {}).get('running')], total=sum(s['running'] for s in after.values()))
    lost, broken = [], []
    for iface, s in before.items():
        there = after.get(iface, {})
        if not there.get('database'): broken.append(f'{iface}: database')
        else: lost += [f'{iface}/{name}' for key, name in s['clients'].items() if key not in there['clients']]
        # Clients switched off meanwhile (a term, a limit) leave the interface by themselves; a whole server of them does not.
        gone = set(s['peers']) - set(there.get('peers') or [])
        if s['running'] and there.get('running') and gone and len(gone) == len(s['peers']): broken.append(f'{iface}: no clients on the interface')
    put('clients', broken + lost, total=sum(len(s['clients']) for s in after.values()), online=sum(s['online'] for s in after.values()), online_before=sum(s['online'] for s in before.values()))
    gone = [x for x in was.get('routes') or [] if x not in now['routes']]
    if was.get('forwarding') == '1' and now['forwarding'] != '1': gone.insert(0, 'net.ipv4.ip_forward')
    if was.get('uplink') and now['uplink'] != was['uplink']: gone.insert(0, f'default route: {was["uplink"]} → {now["uplink"] or "—"}')
    put('routes', gone, total=sum(not x.startswith('rule ') for x in now['routes']))
    put('rules', [x for x in was.get('rules') or [] if x not in now['rules']], total=len(now['rules']))
    dns, former = now['dns'], was.get('dns') or ''
    put('dns', ['awg31-dns.service'] if former == 'run' and dns != 'run' else [], ['awg31-dns.service'] if former != 'run' and dns not in ('', 'run') else [], used=bool(dns))
    asked, answered = was.get('panel') or {}, now['panel']
    put('panel', [k for k, v in asked.items() if v and not answered.get(k)] + (['local'] if not asked and not answered.get('local') else []),
        [k for k, v in answered.items() if not v and not asked.get(k)], https='https' in answered)
    had, have = was.get('services') or {}, now['services']
    put('services', [x for x, v in had.items() if v and not have.get(x)], [x for x, v in have.items() if not v and not had.get(x)], total=sum(have.values()))
    files = changed_files() if files is None else files
    put('files', files, total=len(read_json(HOME / 'files.json')))
    return [out[k] for k in ORDER]


def verdict(items): return 'bad' if any(x['level'] == 'bad' for x in items) else 'ok'


def settle(was, patience):
    """Services need a moment after the update; what stays broken is reported."""
    end = time.monotonic() + patience
    while True:
        now = state(); items = compare(was, now)
        if verdict(items) == 'ok' or time.monotonic() >= end: return now, items
        time.sleep(4)


def report(result):
    names = dict(vpn='VPN servers', clients='Clients and databases', routes='Routes and forwarding', rules='Firewall and NAT rules', dns='DNS filter',
                 panel='Panel', services='Services', files='Program files')
    words = dict(ok='OK', bad='NOT AS BEFORE', same='did not work before either', off='not in use')
    print(f'Check after {result["from"] or "?"} -> {result["to"] or "?"}: ' + ('everything is as it was' if result['level'] == 'ok' else 'LOOK AT THIS'))
    for x in result['items']:
        print(f'  {names[x["key"]]:24} {words[x["level"]]}')
        for name in x.get('names', []): print(f'      {name}')
        if x.get('count', 0) > len(x.get('names', [])): print(f'      ... {x["count"]} in all')
    clients = next(x for x in result['items'] if x['key'] == 'clients')
    print(f'  Connected now: {clients.get("online", 0)}, before: {clients.get("online_before", 0)}')
    if result['level'] == 'bad': print('  To look again: sudo awg31 update-check    To go back: sudo awg31 rollback')


def audit(result):
    if ROOT != Path('/') or os.environ.get('AWG31_HEALTH_NO_AUDIT') == '1': return
    bad = [x['key'] for x in result['items'] if x['level'] == 'bad']
    said = json.dumps({'event': 'update_checked_bad' if bad else 'update_checked', 'target': f'{result["from"] or "?"} → {result["to"] or "?"}' + (': ' + ', '.join(bad) if bad else '')})
    try: subprocess.run(['/usr/local/sbin/awg31mgr', 'audit'], input=said, text=True, capture_output=True, timeout=40, check=False)
    except (OSError, subprocess.TimeoutExpired): pass


def before():
    write_json(HOME / 'before.json', state())


def after(source=None, archive=None, action='update', patience=PATIENCE):
    was = read_json(HOME / 'before.json')
    if not was.get('servers') and not was.get('panel'): raise SystemExit('There is nothing to compare with')
    remember_files(source, archive)
    now, items = settle(was, patience)
    result = {'at': now['at'], 'action': action, 'from': was.get('version', ''), 'to': now['version'], 'level': verdict(items), 'items': items}
    write_json(HOME / 'result.json', result)
    audit(result)
    return result


def again():
    """Only what was not in order: since then clients may have been deleted and settings changed by a person."""
    result, was = read_json(HOME / 'result.json'), read_json(HOME / 'before.json')
    if not result.get('items') or not was: raise SystemExit('No update was checked yet')
    now, items = settle(was, 0)
    fresh = {x['key']: x for x in items}
    result['items'] = [fresh[x['key']] if x['level'] == 'bad' else x for x in result['items']]
    result.update(level=verdict(result['items']), again=now['at'])
    write_json(HOME / 'result.json', result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('before')
    last = sub.add_parser('after'); last.add_argument('--source', required=True)
    for name in ('again', 'show'): sub.add_parser(name).add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    if ROOT == Path('/') and os.geteuid() != 0: raise SystemExit('Run as root')
    if not shutil.which('ip'): raise SystemExit('The command ip is missing')
    if args.command == 'before': return before()
    if args.command == 'after': return report(after(Path(args.source)))
    result = again() if args.command == 'again' else read_json(HOME / 'result.json')
    if args.json: return print(json.dumps(result, ensure_ascii=False))
    if not result: raise SystemExit('No update was checked yet')
    report(result)
    return None


if __name__ == '__main__':
    main()
