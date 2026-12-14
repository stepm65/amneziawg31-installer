#!/usr/bin/env python3
"""Root-only, opt-in IPv4 INPUT rules for hosts managed directly with iptables."""
import argparse
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile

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


def msg(ru, en):
    return ru if RU else en


def run(*args, check=True, text=None):
    return subprocess.run(args, input=text, capture_output=True, text=True, timeout=15, check=check,
                          env={**os.environ, 'LC_ALL': 'C'})


def frontend():
    if shutil.which('ufw') and run('ufw', 'status', check=False).stdout.startswith('Status: active'):
        return 'ufw'
    if shutil.which('firewall-cmd') and not run('systemctl', 'is-active', '--quiet', 'firewalld', check=False).returncode:
        return 'firewalld'
    return ''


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


def servers():
    result = []
    for conf in sorted(CONF.glob('awg*.conf')):
        name = conf.stem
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
        if not run('ip', 'link', 'show', 'dev', name, check=False).returncode:
            live = port(run('awg', 'show', name, 'listen-port').stdout.strip())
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
    return port(listen[0]), nets, acme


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


def port_status(server):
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
    except (OSError, ValueError, subprocess.SubprocessError):
        report = input_report(None, '', [], device, number, https, nets)
    report.update(port=number, live=live, device=device, https=https, nets=nets, local=local)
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
    # Only generated, tagged rules belong in restore input. Reject any unexpected syntax.
    if any(not re.fullmatch(r'[a-zA-Z0-9./:_-]+', arg) for op in ops for arg in op):
        raise ValueError('Unexpected rule syntax')
    text = '*filter\n' + ''.join(' '.join(op) + '\n' for op in ops) + 'COMMIT\n'
    if read_chain(tool)[1] != rules:
        raise ValueError(msg('INPUT изменился. Повторите проверку.', 'INPUT changed. Check again.'))
    run(tool + '-restore', '-w', '5', '--noflush', text=text)
    if plan(read_chain(tool)[1], wanted):
        raise RuntimeError(msg('Проверьте порядок правил INPUT.', 'Check INPUT rule order.'))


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
        print("Let's Encrypt · TCP 80")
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
    with tempfile.NamedTemporaryFile('w', dir=STATE.parent, delete=False) as out:
        json.dump({'tool': tool, 'public': public}, out)
    os.replace(out.name, STATE)


def main(args):
    command = args.command
    saved = json.loads(STATE.read_text()) if STATE.exists() else {}
    if command in ('sync', 'remove') and not saved:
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
    if tool not in BACKENDS:
        print(tool or msg('Фильтрация INPUT через iptables не обнаружена.', 'No iptables INPUT filter detected.'))
        if command in ('check','configure'):
            for name, dev, number, live in servers():
                print(f'{name} · {dev} · UDP {number} · live {live or "—"}')
            print(msg('Изменений нет. Проверьте правила вручную.', 'No changes. Check rules manually.'))
            return
        raise ValueError('Direct iptables management unavailable')
    if command == 'preview':
        name, dev, number = 'awg0', args.dev, port(args.udp)
        nets = [str(ipaddress.IPv4Network(x, strict=False)) for x in args.allow.split(',') if x]
        describe(tool, policy, rules, [(name, dev, number, None)], args.https, nets, args.acme, args.public)
        return
    vpns = servers()
    https, nets, acme = site()
    public = saved.get('public', False)
    if command == 'sync':
        apply(tool, rules, desired(vpns, https, nets, acme, public))
        return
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
            save(saved['tool'], saved['public'])
        else:
            STATE.unlink(missing_ok=True)
            run('systemctl', 'disable', UNIT, check=False)
        raise
    print(msg('Правила AWG31 проверены. Автозагрузка включена.', 'AWG31 rules checked. Boot restore enabled.'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['detect','preview','configure','install','sync','check','remove'])
    parser.add_argument('--backend', choices=BACKENDS)
    parser.add_argument('--public', action='store_true')
    parser.add_argument('--dev')
    parser.add_argument('--udp')
    parser.add_argument('--https', default='')
    parser.add_argument('--allow', default='')
    parser.add_argument('--acme', action='store_true')
    options = parser.parse_args()
    try:
        if options.command in ('detect', 'preview', 'check'):
            main(options)
        else:
            with open('/run/lock/awg31-firewall.lock', 'a') as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                main(options)
    except (OSError, EOFError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f'AWG31 firewall: {exc}', file=sys.stderr)
        sys.exit(1)
