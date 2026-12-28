#!/usr/bin/env python3
"""Root-only, opt-in IPv4 rules for iptables, UFW and firewalld."""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import importlib.util

_spec = importlib.util.spec_from_file_location('awg31native', Path(__file__).with_name('awg31native.py'))
native = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(native)

BASE = Path('/var/lib/awg31-panel')
STATE = Path('/etc/awg31-panel/firewall.json')
SITE = Path('/etc/nginx/conf.d/awg31-panel.conf')
ACME = SITE.with_name('awg31-acme.conf')
CONF = Path('/etc/amnezia/amneziawg')
UNIT = 'awg31-firewall.service'
PANEL_UNIT = Path('/etc/systemd/system/awg31-panel.service')
TAG = 'awg31-managed-v1'
BACKENDS = ('iptables-nft', 'iptables-legacy', 'iptables')
RU = os.environ.get('AWG31_LANG', 'ru') != 'en'
LOCK = Path('/run/lock/awg31-firewall.lock')
PENDING = Path('/run/awg31-firewall-pending.json')
HEALTH = Path('/run/awg31-port-health.json')
WAIT = 180


def msg(ru, en):
    return ru if RU else en


def run(*args, check=True, text=None):
    return subprocess.run(args, input=text, capture_output=True, text=True, timeout=15, check=check,
                          env={**os.environ, 'LC_ALL': 'C'})


def frontend():
    status = run('ufw', 'status').stdout if shutil.which('ufw') else 'Status: inactive'
    if not status.startswith(('Status: active', 'Status: inactive')):
        raise ValueError(native.ERROR)
    ufw = status.startswith('Status: active')
    fire = bool(shutil.which('firewall-cmd') and not run('systemctl', 'is-active', '--quiet', 'firewalld', check=False).returncode)
    if ufw and fire:
        return 'conflict'
    return 'ufw' if ufw else 'firewalld' if fire else ''


def read_chain(tool):
    lines = run(tool, '-w', '5', '-S', 'INPUT').stdout.splitlines()
    if not lines or lines[0] not in ('-P INPUT ACCEPT', '-P INPUT DROP'):
        raise ValueError(f'{tool}: INPUT ?')
    return lines[0].split()[-1], [shlex.split(line)[2:] for line in lines[1:] if line.startswith('-A INPUT ')]


def detect(saved='', *, include_empty=False):
    """An installed binary alone does not mean INPUT is filtered."""
    manager = frontend()
    if manager:
        return manager, '', []
    active = {}
    empty = {}
    seen = set()
    failed = []
    for tool in BACKENDS:
        path = shutil.which(tool)
        if not path or os.path.realpath(path) in seen:
            continue
        try:
            policy, rules = read_chain(tool)
        except (ValueError, OSError, subprocess.SubprocessError):
            failed.append(tool)
            continue
        seen.add(os.path.realpath(path))
        if policy == 'DROP' or rules or tool == saved:
            active[tool] = (policy, rules)
        else:
            empty[os.path.realpath(path)] = tool
    if len(active) > 1:
        raise ValueError(msg('Активны два набора правил iptables. Проверьте вручную.',
                             'Two iptables backends are active. Review manually.'))
    if active:
        tool, (policy, rules) = next(iter(active.items()))
        if saved and saved != tool:
            raise ValueError('iptables backend changed')
        return tool, policy, rules
    if failed or saved:
        raise ValueError('INPUT unavailable: ' + ', '.join(failed or [saved]))
    if include_empty and empty:
        primary = os.path.realpath(shutil.which('iptables') or 'iptables')
        return empty.get(primary, next(iter(empty.values()))), 'ACCEPT', []
    return '', '', []


def port(raw):
    value = int(raw)
    if not 1 <= value <= 65535:
        raise ValueError('Invalid port')
    return str(value)


def servers(selected=None, *, sampling=False):
    result = []
    for conf in sorted(CONF.glob('awg*.conf')):
        name = conf.stem
        if selected is not None and name not in selected:
            continue
        if not re.fullmatch(r'awg(?:0|[1-9][0-9]?)', name):
            continue
        db = BASE / ('state.sqlite3' if name == 'awg0' else f'servers/{name}.sqlite3')
        if not db.is_file():
            continue
        with sqlite3.connect(f'file:{db}?mode=ro', uri=True) as con:
            cfg = dict(con.execute("SELECT key,value FROM config WHERE key IN ('port','uplink')"))
        configured = port(cfg['port'])
        device = cfg.get('uplink') or ''
        if not re.fullmatch(r'[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,14}', device):
            raise ValueError(f'{name}: invalid uplink')
        live = ''
        try:
            if not run('ip', 'link', 'show', 'dev', name, check=False).returncode:
                live = port(run('awg', 'show', name, 'listen-port').stdout.strip())
        except (OSError, ValueError, subprocess.SubprocessError):
            if not sampling:
                raise
            # An interface can disappear between the two probes.
            live = None
        result.append((name, device, configured, live))
    return result


def site():
    acme = ACME.exists() and ACME.read_text().startswith('# AWG31 managed:')
    if not SITE.exists():
        return '', [], acme
    text = SITE.read_text()
    listen = re.findall(r'^\s*listen (\d+) ssl;', text, re.M)
    if not text.startswith('# AWG31 managed virtual host') or len(listen) != 1:
        raise ValueError(f'Check {SITE}')
    # Only the server block. The subscription location has its own "allow all".
    block = text.split('    location ', 1)[0]
    acl = [line.strip() for line in block.splitlines() if re.match(r'\s*(?:allow|deny)\s', line)]
    nets = []
    if acl:
        if acl[-1] != 'deny all;':
            raise ValueError('Unexpected Nginx ACL')
        for line in acl[:-1]:
            match = re.fullmatch(r'allow ([0-9./]+);', line)
            if not match:
                raise ValueError('Unexpected Nginx ACL')
            if match[1] != '127.0.0.1':
                nets.append(str(ipaddress.IPv4Network(match[1], strict=False)))
        if not nets:
            raise ValueError('No external addresses in Nginx ACL')
    return port(listen[0]), list(dict.fromkeys(nets)), acme


def desired(vpns, https, nets, acme, public):
    rules = []
    def allow(proto, number, interface='', source=''):
        rule = (['-s', source] if source and source != '0.0.0.0/0' else []) + (['-i', interface] if interface else [])
        rule += ['-p', proto, '-m', proto, '--dport', port(number), '-m', 'comment', '--comment', TAG, '-j', 'ACCEPT']
        if rule not in rules:
            rules.append(rule)
    for name, dev, number, live in vpns:
        if live and live != number:
            raise ValueError(f'{name}: UDP {number} ≠ {live}. ' + msg('Сверьте порт в панели и awg.', 'Check panel and awg ports.'))
        allow('udp', number, interface=dev)
    if https:
        for net in (nets if nets and not public else ['']):
            allow('tcp', https, source=net)
    if acme:
        allow('tcp', 80)
    return rules


def owned(rule):
    if rule[-6:] != ['-m', 'comment', '--comment', TAG, '-j', 'ACCEPT']:
        return False
    proto = option(rule, '-p')
    if proto not in ('tcp', 'udp') or not option(rule, '--dport').isdigit():
        return False
    prefix = rule[:-12]
    return (rule[-12:-7] == ['-p', proto, '-m', proto, '--dport']
            and ((proto == 'tcp' and not prefix)
                 or (len(prefix) == 2 and prefix[0] == ('-i' if proto == 'udp' else '-s'))))


def option(rule, key):
    return rule[rule.index(key)+1] if key in rule[:-1] else ''


def covers(rule, wanted):
    """Recognise unconditional ACCEPTs and simple source, interface and destination-port matches."""
    if rule[-2:] != ['-j', 'ACCEPT'] or len(rule) % 2:
        return False
    for key, value in zip(rule[::2], rule[1::2]):
        if key == '-s':
            if not ipaddress.IPv4Network(option(wanted, '-s') or '0.0.0.0/0').subnet_of(ipaddress.IPv4Network(value)):
                return False
        elif key in ('-i', '-p', '--dport'):
            if option(wanted, key) != value:
                return False
        elif key == '-m' and value in ('tcp', 'udp', 'comment'):
            continue
        elif key not in ('--comment', '-j'):
            return False
    return True


def input_verdict(rules, policy, proto, number, device='', source='0.0.0.0/0'):
    """Inspect simple INPUT rules for new IPv4 packets in order, without following custom chains."""
    network = ipaddress.IPv4Network(source)
    partial = False
    for rule in rules:
        target = option(rule, '-j')
        if target in ('LOG', 'NFLOG'):
            continue
        if '!' in rule:
            return 'unknown'
        if option(rule, '-p') not in ('', 'all', proto):
            continue
        incoming = option(rule, '-i')
        if incoming and not incoming.endswith('+') and (incoming == 'lo' or (device and incoming != device)):
            continue
        dest = option(rule, '--dport')
        if dest.isdigit() and dest != number:
            continue
        states = option(rule, '--ctstate') or option(rule, '--state')
        if states and not set(states.split(',')) & {'NEW', 'DNAT', 'SNAT', 'UNTRACKED'}:
            continue
        subnet = ipaddress.IPv4Network(option(rule, '-s') or '0.0.0.0/0')
        if not network.overlaps(subnet):
            continue
        if target not in ('ACCEPT', 'DROP', 'REJECT', 'RETURN') or len(rule) % 2:
            return 'unknown'
        if any(key not in ('-s', '-i', '-p', '-m', '--dport', '--comment', '--reject-with',
                           '--ctstate', '--state', '-j') for key in rule[::2]):
            return 'unknown'
        if any(key == '-m' and value not in (proto, 'comment', 'conntrack', 'state')
               for key, value in zip(rule[::2], rule[1::2])):
            return 'unknown'
        if (dest and not dest.isdigit()) or (incoming and incoming != device) or (states and 'NEW' not in states.split(',')):
            return 'unknown'
        if not network.subnet_of(subnet):
            if target != 'ACCEPT':
                return 'unknown'
            partial = True
            continue
        if target == 'ACCEPT':
            return 'accept'
        if target != 'RETURN':
            return 'restricted' if partial else 'blocked'
        break
    if policy == 'ACCEPT':
        return 'policy'
    return 'restricted' if partial else 'missing'


def input_report(tool, policy, rules, device, number, https, nets):
    report = {'tool': tool, 'policy': policy, 'udp': 'unknown', 'other': [], 'tail': [], 'access': []}
    if tool not in BACKENDS:
        return report
    report['udp'] = input_verdict(rules, policy, 'udp', number, device)
    # Report only simple UDP ports allowed on this uplink, never raw firewall lines.
    ports = {option(rule, '--dport') for rule in rules if option(rule, '-p') == 'udp'
             and option(rule, '-i') in ('', device) and option(rule, '-j') == 'ACCEPT'
             and option(rule, '--dport').isdigit()}
    for other in sorted(ports - {number}, key=int)[:32]:
        if input_verdict(rules, policy, 'udp', other, device) == 'accept':
            report['other'].append(other)
            if len(report['other']) == 8:
                break
    index = insertion(rules)
    for rule in rules[index:index + 2]:
        target = option(rule, '-j')
        if target in ('LOG', 'DROP', 'REJECT', 'RETURN'):
            report['tail'].append(target)
    if https:
        report['access'] = [input_verdict(rules, policy, 'tcp', https, source=net)
                            for net in nets or ['0.0.0.0/0']]
    return report


def port_status(server, snapshot=None):
    """Read-only report for one managed server. Keep partial results when a probe fails."""
    number = port(server['port'])
    device = server['uplink']
    live = ''
    if server['running']:
        try:
            live = port(run('awg', 'show', server['interface'], 'listen-port').stdout.strip())
        except (OSError, ValueError, subprocess.SubprocessError):
            live = None
    try:
        https, nets, _ = site()
    except (OSError, ValueError):
        https, nets = None, []
    local = ''
    try:
        match = re.search(r'^ExecStart=.* --host 127\.0\.0\.1 --port (\d+)\b', PANEL_UNIT.read_text(), re.M)
        if match:
            local = port(match[1])
    except (OSError, ValueError):
        pass
    try:
        tool, policy, rules = detect(include_empty=True)
        report = input_report(tool, policy, rules, device, number, https, nets)
        if snapshot is not None:
            snapshot['rules'] = rules
    except (OSError, ValueError, subprocess.SubprocessError):
        report = input_report(None, '', [], device, number, https, nets)
    report.update(port=number, live=live, device=device, https=https, nets=nets, local=local)
    if report['tool'] in native.TOOLS:
        try:
            view = native.inspect(run, report['tool'], device)
            native.describe(report, view)
            if snapshot is not None:
                snapshot['view'] = view
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            report['shared'] = isinstance(exc, native.SharedZone)
            report['native'] = False
    return report


def insertion(rules):
    """Respect earlier scoped restrictions. Insert ahead of the terminal LOG/DROP pair or default policy."""
    for i, rule in enumerate(rules):
        if option(rule, '-j') not in ('DROP', 'REJECT', 'RETURN'):
            continue
        if any(k not in ('-m', '--comment', '-j', '--reject-with') for k in rule[::2]):
            continue
        if '-m' in rule and option(rule, '-m') != 'comment':
            continue
        return i - 1 if i and option(rules[i-1], '-j') == 'LOG' else i
    return len(rules) - 1 if rules and option(rules[-1], '-j') == 'LOG' else len(rules)


def plan(rules, wanted):
    """Build a single filter-table transaction. Never flush INPUT, even temporarily."""
    others = [r for r in rules if not owned(r)]
    index = insertion(others)
    needed = [r for r in wanted if not any(covers(existing, r) for existing in others[:index])]
    if rules == others[:index] + needed + others[index:]:
        return []
    ops = [['-D', 'INPUT', *r] for r in rules if owned(r)]
    ops += [['-I', 'INPUT', str(index+1), *r] for r in reversed(needed)]
    return ops


def apply(tool, rules, wanted):
    ops = plan(rules, wanted)
    if not ops:
        return
    transaction(tool, rules, ops)
    if plan(read_chain(tool)[1], wanted):
        raise RuntimeError(msg('Проверьте порядок правил INPUT.', 'Check INPUT rule order.'))


def transaction(tool, rules, ops):
    # Only generated, tagged rules belong in restore input. Reject any unexpected syntax.
    if any(not re.fullmatch(r'[a-zA-Z0-9./:_-]+', arg) for op in ops for arg in op):
        raise ValueError('Unexpected rule syntax')
    text = '*filter\n' + ''.join(' '.join(op) + '\n' for op in ops) + 'COMMIT\n'
    if read_chain(tool)[1] != rules:
        raise ValueError(msg('INPUT изменился. Повторите проверку.', 'INPUT changed. Check again.'))
    run(tool + '-restore', '-w', '5', '--noflush', text=text)


def describe(tool, policy, rules, vpns, https, nets, acme, public):
    print(f'{tool} · INPUT {policy}')
    for name, dev, number, live in vpns:
        status = '' if live is None else (f' · {msg("слушает", "listening on")} {live}' if live else
                  ' · ' + msg('интерфейс остановлен', 'interface stopped'))
        print(f'{name} · {dev} · UDP {number}{status}')
    if https:
        scope = msg('все IPv4', 'all IPv4') if public or not nets else ', '.join(nets)
        print(f'Nginx · TCP {https} · {scope}')
    if acme:
        print("Let's Encrypt · TCP 80 · " + msg('только на время запроса сертификата', 'only while a certificate is requested'))
    print(msg('Внутренний порт панели остаётся локальным.', 'The panel backend remains local.'))
    for rule in rules:
        if not owned(rule) and option(rule, '-p') == 'udp' and option(rule, '--dport') and option(rule, '-j') == 'ACCEPT':
            print(msg('Сохранить', 'Keep'), 'UDP', option(rule, '--dport'))
    wanted = desired(vpns, https, nets, acme, public)
    operations = plan(rules, wanted)
    for op in operations:
        print('+' if op[0] == '-I' else '−', option(op, '-p').upper(), option(op, '--dport'),
              option(op, '-i'), option(op, '-s'))
    if not operations:
        print(msg('Изменения правил не нужны.', 'No rule changes needed.'))
    print(msg('Существующие правила сохранятся. Проверьте также фильтры провайдера.',
              'Existing third-party rules stay in place. Check provider filters too.'))
    return wanted


def confirm(prompt):
    return input(prompt + ' [y/N] ').strip().lower() in ('y', 'yes', 'д', 'да')


def save(tool, public):
    write_json(STATE, {'tool': tool, 'public': public})


def write_json(path, data):
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def web_plan(server, payload, report, saved, rules):
    """Derive every argument locally. Never accept ports, networks or restore text from HTTP."""
    choice = payload.get('choice')
    if choice not in ('vpn', 'panel', 'both'):
        raise ValueError('Invalid firewall selection')
    tool = report['tool']
    if tool not in BACKENDS or (saved and saved['tool'] != tool):
        raise ValueError('Firewall unavailable')
    dev, number = report['device'], report['port']
    iface = server['interface']
    wanted = []
    if choice in ('vpn', 'both'):
        if (not re.fullmatch(r'[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,14}', dev)
                or dev == 'lo' or report['live'] != number):
            raise ValueError('Check the live VPN port')
        wanted += desired([(iface, dev, number, number)], '', [], False, False)
    if choice in ('panel', 'both'):
        nets = report['nets']
        if (not report['https'] or not nets or '0.0.0.0/0' in nets or saved.get('public')
                or report['https'] == report['local'] or (BASE/'panel-allow-pending.json').exists()):
            raise ValueError('Check the panel access list')
        wanted += desired([], report['https'], nets, False, False)

    index = insertion(rules)
    new = []
    for rule in wanted:
        proto, dest = option(rule, '-p'), option(rule, '--dport')
        args = (proto, dest, option(rule, '-i'), option(rule, '-s') or '0.0.0.0/0')
        verdict = input_verdict(rules, report['policy'], *args)
        if verdict in ('accept', 'policy'):
            continue
        if (verdict == 'unknown' or rule in rules or
                input_verdict(rules[:index] + [rule], 'DROP', *args) != 'accept'):
            raise ValueError('Review earlier INPUT rules')
        new.append(rule)
    if not new:
        raise ValueError('No new rules')
    digest = hashlib.sha256(json.dumps([iface, choice, report, rules, saved], sort_keys=True).encode()).hexdigest()
    return digest, new


def trial_path():
    return STATE.with_name('firewall-trial.json')


def current_trial():
    path = trial_path() if trial_path().exists() else PENDING
    return json.loads(path.read_text()) if path.exists() else None


def arm_timer(key):
    run('systemd-run', '--quiet', '--collect', '--unit=awg31-firewall-' + key,
        f'--on-active={WAIT}s', '--timer-property=AccuracySec=1s', '--property=Restart=on-failure',
        '--property=RestartSec=5s', '/usr/bin/python3', '/usr/local/libexec/awg31/scripts/awg31-firewall.py',
        'timeout', '--trial', key)


def start_native(server, report, saved, changes, admin):
    tool = report['tool']
    trial = dict(id=secrets.token_hex(16), interface=server['interface'], tool=tool,
                 until=time.monotonic()+WAIT, saved=saved, port=report['port'], device=report['device'],
                 https=report['https'], nets=report['nets'], zone=report['zone'],
                 entries=[dict(e, tag=native.tag(tool), layers=[]) for e in changes])
    # UFW writes persistent configuration immediately. Journal the inverse across reboot.
    run('systemctl', 'enable', UNIT)
    arm_timer(trial['id'])
    write_json(trial_path(), trial)
    try:
        native.apply_layer(run, trial, 'live', lambda data: write_json(trial_path(), data))
        native.verify(native.inspect(run, tool, trial['device']), trial['entries'])
        if time.monotonic() >= trial['until']:
            raise ValueError('Firewall confirmation expired')
        record(trial, 'applied', admin=admin)
    except Exception:
        rollback(trial, 'failed', admin)
        raise
    return pending_info(trial)


def confirm_native(trial, report, saved, view, admin):
    tool = trial['tool']
    vpn = any(e['protocol'] == 'udp' for e in trial['entries'])
    panel = any(e['protocol'] == 'tcp' for e in trial['entries'])
    if (trial['saved'] != saved or report['tool'] != tool or not view or report['device'] != trial['device']
            or (vpn and (report['live'] != trial['port'] or report['port'] != trial['port']))
            or (panel and (not report['panel_eligible'] or report['https'] != trial['https']
                           or report['nets'] != trial['nets']))):
        raise ValueError('Firewall settings changed')
    if time.monotonic() >= trial['until']:
        raise ValueError('Firewall confirmation expired')
    native.verify(view, trial['entries'])
    if tool == 'firewalld':
        native.apply_layer(run, trial, 'saved', lambda data: write_json(trial_path(), data))
        native.verify(native.inspect(run, tool, trial['device']), trial['entries'], confirmed=True)
    state = saved or dict(tool=tool, interfaces=[], panel='', owned=[], zones={})
    state['zones'][trial['device']] = trial['zone']
    if vpn:
        state['interfaces'] = sorted(set(state['interfaces']) | {trial['interface']})
    if panel:
        state['panel'] = trial['device']
    state['owned'].extend(trial['entries'])
    if time.monotonic() >= trial['until']:
        raise ValueError('Firewall confirmation expired')
    write_json(STATE, dict(state, confirmed=trial['id']))
    trial_path().unlink(missing_ok=True)
    record(trial, 'confirmed', admin=admin)
    return {'ok': True}


def pending_info(trial):
    if 'entries' in trial:
        ports = {e['protocol'].upper()+' '+e['number'] for e in trial['entries']}
        return dict(id=trial['id'], interface=trial['interface'], ports=sorted(ports),
                    left=max(0, int(trial['until']-time.monotonic())),
                    entries=[dict(protocol=e['protocol'], mode=e['mode']) for e in trial['entries']])
    return {'id': trial['id'], 'interface': trial['interface'],
            'left': max(0, int(trial['until'] - time.monotonic())),
            'ports': sorted({option(r, '-p').upper() + ' ' + option(r, '--dport') for r in trial['rules']})}


def audit_admin():
    # The independent systemd timer does not go through awg31mgr.
    sys.path.insert(0, '/usr/local/sbin')
    import awg31admin
    return awg31admin


def record(trial, event, reason='', admin=None):
    admin = admin or audit_admin()
    target = ' '.join([trial['interface'], trial['tool'], *pending_info(trial)['ports'], reason]).strip()
    admin.audit({'event': 'firewall_' + event, 'target': target})


def rollback(trial, reason, admin=None):
    # A crash after the atomic confirmation must not undo the committed change.
    try:
        committed = STATE.exists() and json.loads(STATE.read_text()).get('confirmed') == trial['id']
    except (OSError, ValueError):
        committed = False
    if 'entries' in trial:
        if not committed:
            native.undo(run, trial)
        trial_path().unlink(missing_ok=True)
        if not committed:
            record(trial, 'reverted', reason, admin)
        return
    if committed:
        PENDING.unlink(missing_ok=True)
        return
    tool = trial['tool']
    rules = read_chain(tool)[1]
    ops = [['-D', 'INPUT', *r] for r in trial['rules'] if r in rules and owned(r)]
    if ops:
        transaction(tool, rules, ops)
        remaining = read_chain(tool)[1]
        if any(r in remaining for r in trial['rules']):
            raise RuntimeError('Check firewall rollback')
    PENDING.unlink(missing_ok=True)
    record(trial, 'reverted', reason, admin)


def start_trial(server, report, saved, rules, new, admin):
    tool = report['tool']
    index = insertion(rules)
    expected = rules[:index] + new + rules[index:]
    key = secrets.token_hex(16)
    trial = {'id': key, 'interface': server['interface'], 'tool': tool, 'until': time.monotonic() + WAIT,
             'rules': new, 'saved': saved, 'policy': report['policy'], 'https': report['https'],
             'nets': report['nets'], 'port': report['port'], 'device': report['device']}
    write_json(PENDING, trial)
    try:
        # Arm before changing INPUT. The root-only record in /run is never restored on boot.
        arm_timer(key)
        transaction(tool, rules, [['-I', 'INPUT', str(index + 1), *r] for r in reversed(new)])
        if read_chain(tool) != (report['policy'], expected):
            raise RuntimeError('INPUT changed')
        record(trial, 'applied', admin=admin)
    except Exception:
        rollback(trial, 'failed', admin)
        raise
    return pending_info(trial)


def confirm_trial(trial, report, saved, rules, admin):
    vpn = any(option(r, '-p') == 'udp' for r in trial['rules'])
    panel = any(option(r, '-p') == 'tcp' for r in trial['rules'])
    if (saved != trial['saved'] or report['tool'] != trial['tool'] or report['policy'] != trial['policy']
            or not all(r in rules for r in trial['rules'])
            or (vpn and (report['port'] != trial['port'] or report['device'] != trial['device']
                         or report['live'] != trial['port'] or report['udp'] != 'accept'))
            or (panel and (report['https'] != trial['https'] or report['nets'] != trial['nets']
                           or any(x not in ('accept', 'policy') for x in report['access'])))):
        raise ValueError('Firewall settings changed')
    state = saved.copy() or {'tool': trial['tool'], 'public': False, 'interfaces': [], 'panel': False}
    if 'interfaces' in state:
        if vpn:
            state['interfaces'] = sorted(set(state['interfaces']) | {trial['interface']})
        if panel:
            state['panel'] = True
    if time.monotonic() >= trial['until']:
        raise ValueError('Firewall confirmation expired')
    run('systemctl', 'enable', UNIT)
    if time.monotonic() >= trial['until'] or read_chain(trial['tool']) != (trial['policy'], rules):
        raise ValueError('Firewall settings changed')
    write_json(STATE, dict(state, confirmed=trial['id']))
    PENDING.unlink(missing_ok=True)
    record(trial, 'confirmed', admin=admin)
    return {'ok': True}


def web_operation(op, server, payload, admin):
    with LOCK.open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        trial = current_trial()
        if op == 'firewall-revert':
            if not trial or trial['id'] != payload.get('id') or trial['interface'] != server['interface']:
                raise ValueError('Firewall trial changed')
            rollback(trial, 'manual', admin)
            return {'ok': True}
        snapshot = {}
        report = port_status(server, snapshot)
        saved = json.loads(STATE.read_text()) if STATE.exists() else {}
        report['panel_eligible'] = (not (BASE/'panel-allow-pending.json').exists()
                                    and not saved.get('public') and report['local'] != report['https'])
        if report['tool'] in native.TOOLS:
            report['panel_eligible'] &= saved.get('panel') in (None, '', report['device'])
            if saved and (saved['tool'] != report['tool'] or
                          saved.get('zones', {}).get(report['device'], report.get('zone')) != report.get('zone')):
                report['native'] = False
        if op == 'port-status':
            report['checked_at'] = int(time.time())
            if trial:
                report['pending'] = pending_info(trial)
            return report
        rules = snapshot.get('rules', [])
        if op == 'firewall-confirm':
            if not trial or trial['id'] != payload.get('id') or trial['interface'] != server['interface']:
                raise ValueError('Firewall trial changed')
            try:
                if 'entries' in trial:
                    return confirm_native(trial, report, saved, snapshot.get('view'), admin)
                return confirm_trial(trial, report, saved, rules, admin)
            except Exception:
                rollback(trial, 'confirmation failed', admin)
                raise
        if trial:
            raise ValueError('Pending firewall confirmation')
        if report['tool'] in native.TOOLS:
            digest, changes = native.plan(server, report, snapshot.get('view'), payload.get('choice'), saved)
            if op == 'firewall-preview':
                return dict(digest=digest, changes=changes, status=report)
            if op != 'firewall-apply' or digest != payload.get('digest'):
                raise ValueError('Firewall settings changed')
            return start_native(server, report, saved, changes, admin)
        digest, new = web_plan(server, payload, report, saved, rules)
        if op == 'firewall-preview':
            return {'digest': digest, 'status': report, 'changes': [
                {'protocol': option(r, '-p'), 'number': option(r, '--dport'),
                 'device': option(r, '-i'), 'source': option(r, '-s') or '0.0.0.0/0'} for r in new]}
        if op != 'firewall-apply' or digest != payload.get('digest'):
            raise ValueError('Firewall settings changed')
        return start_trial(server, report, saved, rules, new, admin)


def follow_port(args, saved):
    """Legacy rotations can follow an explicit UDP grant, never delete an unowned rule."""
    name = args.interface
    if name in saved.get('interfaces', []) or (saved and saved['tool'] not in native.TOOLS):
        return
    tool = frontend()
    if tool not in native.TOOLS or tool != saved.get('tool', tool):
        return
    selected = servers([name])
    if not selected:
        return
    _, device, number, live = selected[0]
    if live != number or number != port(args.udp):
        return
    view = native.inspect(run, tool, device)
    if view['zone'] != saved.get('zones', {}).get(device, view['zone']):
        return
    for layer in (view['live'], view.get('saved', view['live'])):
        old = port(args.previous)
        if not any(r[:4] == ('udp', old, native.ANY, 'ALLOW') for r in layer['rules']):
            return
        if native.verdict(layer, 'udp', old, native.ANY) != 'accept':
            return
        if native.verdict(layer, 'udp', number, native.ANY) != 'missing':
            return
    state = saved or dict(tool=tool, interfaces=[], panel='', owned=[], zones={})
    state['zones'][device] = view['zone']
    state['interfaces'].append(name)
    run('systemctl', 'enable', UNIT)
    native.reconcile(run, state, servers(state['interfaces']), site, lambda data: write_json(STATE, data))
    print(tool)


def monitor():
    """One read-only sample per minute, outside the manager lock. Never sample trial rules."""
    if current_trial():
        return
    try:
        tool, policy, rules = detect(include_empty=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        tool, policy, rules = None, '', []
    try:
        https, nets, _ = site()
    except (OSError, ValueError):
        https, nets = None, []
    views, samples = {}, {}
    for name, dev, number, live in servers(sampling=True):
        if not live and not https:
            continue
        row = dict(port=number, device=dev, live=live, tool=tool, udp='unknown')
        samples[name] = row
        try:
            if tool in native.TOOLS:
                if dev not in views:
                    views[dev] = None
                    views[dev] = native.inspect(run, tool, dev)
                if not views[dev]:
                    continue
                view = views[dev]['live']
                if live:
                    row['udp'] = native.verdict(view, 'udp', number, native.ANY)
                access = [native.verdict(view, 'tcp', https, net) for net in nets or [native.ANY]] if https else []
            elif tool in BACKENDS:
                if live:
                    row['udp'] = input_verdict(rules, policy, 'udp', number, dev)
                access = [input_verdict(rules, policy, 'tcp', https, source=net)
                          for net in nets or [native.ANY]] if https else []
            else:
                continue
            if https and access:
                # A changed ACL is a new baseline. Do not copy addresses to the bot.
                scope = hashlib.sha256(json.dumps(nets).encode()).hexdigest()[:16]
                row.update(https=https, scope=scope, access=access)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
    if not current_trial():
        write_json(HEALTH, samples)


def main(args):
    command = args.command
    if command == 'monitor':
        return monitor()
    if command == 'timeout':
        trial = current_trial()
        if trial and trial['id'] == args.trial:
            rollback(trial, 'timeout')
        return
    saved = json.loads(STATE.read_text()) if STATE.exists() else {}
    if command not in ('detect', 'preview', 'check') and current_trial():
        if command in ('sync', 'remove'):
            rollback(current_trial(), 'sync')
        else:
            raise ValueError('Pending firewall confirmation')
    if command == 'follow-port':
        return follow_port(args, saved)
    if command in ('sync', 'remove') and not saved:
        return
    if command in ('sync', 'remove') and saved['tool'] in native.TOOLS:
        if frontend() != saved['tool']:
            raise ValueError('Firewall backend changed')
        native.reconcile(run, saved, servers(saved['interfaces']) if command == 'sync' else [],
                         site, lambda data: write_json(STATE, data), remove=command == 'remove')
        if command == 'remove':
            STATE.unlink()
        return
    if command == 'remove':
        tool = saved['tool']
        if tool not in BACKENDS:
            raise ValueError('Unknown backend')
        apply(tool, read_chain(tool)[1], [])
        STATE.unlink()
        return
    tool, policy, rules = detect(saved.get('tool', ''))
    if command == 'detect':
        print(tool, policy, sep=':')
        return
    if saved and saved.get('tool') != tool:
        raise ValueError('Firewall backend changed')
    if tool not in BACKENDS:
        print(tool or msg('Фильтрация INPUT через iptables не обнаружена.', 'No iptables INPUT filter detected.'))
        if command in ('check','configure'):
            for name, dev, number, live in servers():
                print(f'{name} · {dev} · UDP {number} · live {live or "—"}')
                if tool in native.TOOLS:
                    view = native.inspect(run, tool, dev)
                    https, nets, _ = site()
                    report = dict(port=number, https=https, nets=nets)
                    native.describe(report, view)
                    print(f'{tool} {view["zone"]} · UDP {report["udp"]} · HTTPS {https} {report["access"]}')
                    if 'saved' in report:
                        print(f'permanent · UDP {report["saved"]["udp"]} · HTTPS {report["saved"]["access"]}')
            if tool in native.TOOLS:
                print(msg('Настройка в панели → Порты.', 'Configure in the panel → Ports.'))
                return
            print(msg('Изменений нет. Проверьте правила вручную.', 'No changes. Check rules manually.'))
            return
        raise ValueError('Direct iptables management unavailable')
    if command == 'preview':
        name, dev, number = 'awg0', args.dev, port(args.udp)
        nets = [str(ipaddress.IPv4Network(x, strict=False)) for x in args.allow.split(',') if x]
        describe(tool, policy, rules, [(name, dev, number, None)], args.https, nets, args.acme, args.public)
        return
    public = saved.get('public', False)
    if command == 'sync':
        if 'interfaces' in saved:
            # A web opt-in is scoped. Legacy console/installer opt-ins still cover all services.
            vpns = servers(saved['interfaces'])
            https, nets, _ = site() if saved['panel'] else ('', [], False)
            if not nets or '0.0.0.0/0' in nets:
                https = ''
            acme = False
            # Deleting an instance must not opt in a future server reusing its name.
            remaining = sorted(v[0] for v in vpns)
            if remaining != saved['interfaces']:
                write_json(STATE, dict(saved, interfaces=remaining))
        else:
            vpns = servers()
            https, nets, acme = site()
        apply(tool, rules, desired(vpns, https, nets, acme, public))
        return
    vpns = servers()
    https, nets, acme = site()
    if command == 'install':
        if tool != args.backend:
            raise ValueError('Firewall backend changed')
        public = args.public
    elif command == 'configure' and https and nets:
        public = confirm(msg(f'Разрешить TCP {https} со всех IPv4 для подписок? Вход по списку Nginx.',
                             f'Allow TCP {https} from all IPv4 for subscriptions? Nginx still restricts sign-in.'))
    wanted = describe(tool, policy, rules, vpns, https, nets, acme, public)
    if command == 'check':
        return
    if command == 'configure' and not confirm(msg('Применить и восстанавливать правила AWG31 при загрузке?',
                                                  'Apply and restore AWG31 rules at boot?')):
        return
    if vpns != servers() or (https, nets, acme) != site():
        raise ValueError('Settings changed. Run sudo awg31 firewall again.')
    run('systemctl', 'enable', UNIT)
    try:
        save(tool, public)
        apply(tool, rules, wanted)
    except Exception:
        if saved:
            write_json(STATE, saved)
        else:
            STATE.unlink(missing_ok=True)
            run('systemctl', 'disable', UNIT, check=False)
        raise
    print(msg('Правила AWG31 проверены. Автозагрузка включена.', 'AWG31 rules checked. Boot restore enabled.'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['detect','preview','configure','install','sync','check','remove','timeout','follow-port','monitor'])
    parser.add_argument('--interface')
    parser.add_argument('--previous')
    parser.add_argument('--trial')
    parser.add_argument('--backend', choices=BACKENDS)
    parser.add_argument('--public', action='store_true')
    parser.add_argument('--dev')
    parser.add_argument('--udp')
    parser.add_argument('--https', default='')
    parser.add_argument('--allow', default='')
    parser.add_argument('--acme', action='store_true')
    options = parser.parse_args()
    try:
        if options.command in ('detect', 'preview', 'check', 'monitor'):
            main(options)
        else:
            with LOCK.open('a') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                main(options)
    except (OSError, EOFError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f'AWG31 firewall: {exc}', file=sys.stderr)
        sys.exit(1)
