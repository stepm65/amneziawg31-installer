"""Read native IPv4 policy and manage only the specific rules added by AWG31."""
import hashlib
import ipaddress
import json
import re
import secrets
import shlex

ANY = '0.0.0.0/0'
TOOLS = ('ufw', 'firewalld')
PERMITTED = ('accept', 'policy')
ERROR = 'Check native firewall rules'


class SharedZone(ValueError):
    pass


def network(address):
    return str(ipaddress.IPv4Network(ANY if address == 'Anywhere' else address, strict=False))


def ufw_rules(text, device):
    defaults = re.search(r'^Default:\s+(allow|deny|reject) \(incoming\),\s+(\w+) \(outgoing\)', text, re.M)
    if not text.startswith('Status: active') or not defaults:
        raise ValueError(ERROR)
    result = {'policy': defaults[1], 'outgoing': defaults[2], 'rules': []}
    for line in text.splitlines():
        line, _, tag = line.partition('#')
        if '(v6)' in line or not re.search(r'\b(?:ALLOW|DENY|REJECT|LIMIT)\b', line):
            continue
        match = re.fullmatch(r'(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+(IN|OUT|FWD)\s+(.+?)\s*', line)
        if not match:
            raise ValueError(ERROR)
        dest, action, direction, source = match.groups()
        if direction != 'IN':
            continue
        dest, _, link = dest.partition(' on ')
        if link and link != device:
            if '+' in link:
                raise ValueError(ERROR)
            continue
        # Applications with an explicit single port, e.g. "22/tcp (OpenSSH)".
        dest = re.sub(r' \([^()]*\)$', '', dest)
        target = re.fullmatch(r'(Anywhere|\d+(?::\d+)?)(?:/(tcp|udp))?', dest)
        if not target:
            result['complex'] = True
            continue
        result['rules'].append((target[2] or '', target[1], network(source), action, tag.strip(), link))
    return result


def firewall_zone(run, device):
    active = run('firewall-cmd', '--get-active-zones').stdout
    zone = run('firewall-cmd', '--get-zone-of-interface='+device).stdout.strip()
    if re.search(r'^\s*sources:\s*\S', active, re.M):
        raise SharedZone(ERROR)
    if not re.fullmatch(r'[A-Za-z0-9_-]+', zone) or zone == 'no':
        raise ValueError(ERROR)
    return zone


def zone_rules(run, zone, device, permanent):
    command = ['firewall-cmd'] + (['--permanent'] if permanent else [])
    text = run(*command, '--zone='+zone, '--list-all').stdout
    fields = dict(re.findall(r'^[ \t]+([\w-]+):[ \t]*(.*)$', text, re.M))
    links = fields.get('interfaces', '').split()
    if fields.get('sources') or set(links) - {device}:
        raise SharedZone(ERROR)
    if (fields.get('forward-ports') or fields.get('source-ports')
            or fields.get('protocols') or (not permanent and device not in links)
            or 'ports' not in fields or 'rich rules:' not in text):
        raise ValueError(ERROR)
    target = fields.get('target')
    if target not in ('default', 'DROP', 'REJECT', '%%REJECT%%', 'ACCEPT'):
        raise ValueError(ERROR)
    result = {'policy': 'allow' if target == 'ACCEPT' else 'deny', 'rules': [], 'interfaces': links}
    ports = fields['ports'].split()
    for service in fields.get('services', '').split():
        info = run(*command, '--info-service='+service).stdout
        if re.search(r'^\s*(?:includes|protocols|source-ports):[ \t]*\S', info, re.M):
            raise ValueError(ERROR)
        found = re.search(r'^\s*ports:[ \t]*(.*)$', info, re.M)
        if not found:
            raise ValueError(ERROR)
        if re.search(r'^\s*destination:[ \t]*\S', info, re.M):
            if re.search(r'^\s*destination:[ \t]*ipv6:\S+\s*$', info, re.M):
                continue
            raise ValueError(ERROR)
        ports.extend(found[1].split())
    for item in ports:
        number, _, proto = item.partition('/')
        if proto in ('tcp','udp') and re.fullmatch(r'\d+(?:-\d+)?', number):
            result['rules'].append((proto, number.replace('-', ':'), ANY, 'ALLOW', '', ''))
    for raw in text.split('rich rules:', 1)[1].splitlines():
        if not raw.strip():
            continue
        tokens = shlex.split(raw)
        if tokens[1:2] == ['family=ipv4'] and len(tokens) > 2 and tokens[2].startswith('priority='):
            tokens[1], tokens[2] = tokens[2], tokens[1]
        if 'family=ipv6' in tokens:
            continue
        match = re.fullmatch(r'rule(?: priority=(-?\d+))?(?: family=ipv4)?(?: source address=([0-9./]+))? '
                             r'port port=(\d+(?:-\d+)?) protocol=(udp|tcp) (accept|drop|reject)', ' '.join(tokens))
        if not match:
            raise ValueError(ERROR)
        priority, source, number, proto, action = match.groups()
        result['rules'].append((proto, number.replace('-', ':'), network(source or ANY),
                                'ALLOW' if action == 'accept' else 'DENY', priority or '', ''))
    return result


def inspect(run, tool, device):
    if not device or device == 'lo' or not re.fullmatch(r'[A-Za-z0-9_.:][A-Za-z0-9_.:-]{0,14}', device):
        raise ValueError(ERROR)
    if tool == 'ufw':
        live = ufw_rules(run('ufw', 'status', 'verbose').stdout, device)
        if live.get('complex'):
            raise ValueError(ERROR)
        return {'live': live, 'zone': ''}
    if tool != 'firewalld':
        raise ValueError(ERROR)
    zone = firewall_zone(run, device)
    return {'zone': zone, 'live': zone_rules(run, zone, device, False),
            'saved': zone_rules(run, zone, device, True)}


def verdict(view, proto, port, source):
    requested = ipaddress.IPv4Network(source)
    partial = allowed = False
    for kind, number, net, action, _, _ in view['rules']:
        if kind and kind != proto:
            continue
        if number != 'Anywhere':
            ends = number.split(':')
            if not int(ends[0]) <= int(port) <= int(ends[-1]):
                continue
        subnet = ipaddress.IPv4Network(net)
        if not requested.overlaps(subnet):
            continue
        if action != 'ALLOW':
            return 'blocked'
        if requested.subnet_of(subnet):
            allowed = True
        else:
            partial = True
    if allowed:
        return 'accept'
    if view['policy'] == 'allow':
        return 'policy'
    return 'restricted' if partial else 'missing'


def describe(report, view):
    live = view['live']
    report.update(policy=live['policy'], outgoing=live.get('outgoing'), zone=view['zone'],
                  interfaces=live.get('interfaces', []))
    ports = sorted({n for v in (live, view.get('saved', live)) for p,n,_,a,_,_ in v['rules']
                    if p == 'udp' and n.isdigit() and n != report['port'] and a == 'ALLOW'}, key=int)
    report['other'] = ports[:8]
    for key in ('live', 'saved'):
        if key not in view:
            continue
        data = report if key == 'live' else report.setdefault('saved', {})
        data['udp'] = verdict(view[key], 'udp', report['port'], ANY)
        data['others'] = [verdict(view[key], 'udp', p, ANY) for p in report['other']]
        data['access'] = ([verdict(view[key], 'tcp', report['https'], n) for n in report['nets'] or [ANY]]
                          if report['https'] else [])
    report['native'] = True


def change(view, proto, number, source):
    now = verdict(view['live'], proto, number, source)
    after = verdict(view.get('saved', view['live']), proto, number, source)
    if 'blocked' in (now, after) or 'unknown' in (now, after):
        raise ValueError(ERROR)
    if now in PERMITTED and after in PERMITTED:
        return ''
    if now in PERMITTED:
        return 'save'
    if after in PERMITTED:
        return 'activate'
    return 'allow'


def plan(server, report, view, choice, saved):
    if not report.get('native') or not view or report['tool'] != saved.get('tool', report['tool']):
        raise ValueError(ERROR)
    entries = []
    for data in (report, report.get('saved', report)):
        if 'blocked' in (data['udp'], *data['access']):
            raise ValueError(ERROR)
    def add(proto, number, source):
        mode = change(view, proto, number, source)
        if mode:
            entries.append(dict(protocol=proto, number=number, source=source, mode=mode,
                                device=report['device'], zone=view['zone'], interface=server['interface']))
    if choice in ('vpn', 'both'):
        if report['live'] != report['port']:
            raise ValueError('Check the live VPN port')
        add('udp', report['port'], ANY)
    if choice in ('panel', 'both'):
        if not report.get('panel_eligible') or not report['https'] or not report['nets'] or ANY in report['nets']:
            raise ValueError('Check the panel access list')
        for net in report['nets']:
            add('tcp', report['https'], net)
    if not entries:
        raise ValueError('No new rules')
    digest = hashlib.sha256(json.dumps([choice, report, view, saved, entries], sort_keys=True).encode()).hexdigest()
    return digest, entries


def tag(tool):
    return 'awg31-'+secrets.token_hex(10) if tool == 'ufw' else str(10000+secrets.randbelow(22000))


def rich(entry):
    source = '' if entry['source'] == ANY else 'source address="'+entry['source']+'" '
    return ('rule priority="'+entry['tag']+'" family="ipv4" '+source+
            'port port="'+entry['number']+'" protocol="'+entry['protocol']+'" accept')


def edit(run, tool, entry, layer, remove=False):
    """Match the exact generated rule. Never delete an arbitrary port, rule index or whole zone."""
    if tool == 'ufw':
        if remove:
            live = ufw_rules(run('ufw', 'status', 'verbose').stdout, entry['device'])
            match = (entry['protocol'], entry['number'], entry['source'], 'ALLOW', entry['tag'], entry['device'])
            if match not in live['rules']:
                return
        args = ['ufw'] + (['delete'] if remove else [])
        run(*args, 'allow', 'in', 'on', entry['device'], 'proto', entry['protocol'], 'from', entry['source'],
            'to', ANY, 'port', entry['number'], 'comment', entry['tag'])
    else:
        args = ['firewall-cmd', '--zone='+entry['zone']] + (['--permanent'] if layer == 'saved' else [])
        rule = rich(entry)
        if remove:
            query = run(*args, '--query-rich-rule='+rule, check=False)
            if query.returncode == 1 and query.stdout.strip() == 'no':
                return
            if query.returncode:
                raise RuntimeError(ERROR)
        run(*args, ('--remove-rich-rule=' if remove else '--add-rich-rule=')+rule)


def check_owned(view, entry, layer):
    return (entry['protocol'], entry['number'], entry['source'], 'ALLOW', entry['tag'],
            '' if entry['zone'] else entry['device']) in view[layer]['rules']


def undo(run, trial):
    for entry in reversed(trial['entries']):
        layers = list(entry['layers'])
        if 'saved' in layers and 'live' not in layers:
            # A reload may have copied our permanent rule to runtime.
            layers.insert(0, 'live')
        for layer in reversed(layers):
            edit(run, trial['tool'], entry, layer, remove=True)


def apply_layer(run, trial, layer, journal):
    for entry in trial['entries']:
        if (layer == 'live' and entry['mode'] == 'save') or (layer == 'saved' and entry['mode'] == 'activate'):
            continue
        entry['layers'].append(layer)
        journal(trial)
        edit(run, trial['tool'], entry, layer)


def verify(view, entries, confirmed=False):
    for entry in entries:
        if entry['zone'] != view['zone']:
            raise ValueError(ERROR)
        for layer in entry['layers']:
            if not check_owned(view, entry, layer):
                raise ValueError(ERROR)
        mode = change(view, entry['protocol'], entry['number'], entry['source'])
        if mode and (confirmed or mode != 'save'):
            raise ValueError(ERROR)


def reconcile(run, state, vpns, site, persist, remove=False):
    """Update only previously approved scopes. Keep exact identities for later removal."""
    tool = state['tool']
    wanted = []
    remaining = []
    if not remove:
        for name, dev, number, live in vpns:
            if name in state['interfaces']:
                if live and live != number:
                    raise ValueError(ERROR)
                remaining.append(name)
                wanted.append((name, dev, 'udp', number, ANY))
        if state.get('panel'):
            https, networks, _ = site()
            if https and networks and ANY not in networks:
                wanted.extend(('', state['panel'], 'tcp', https, net) for net in networks)
    def identity(e):
        return e['device'], e['protocol'], e['number'], e['source']
    keep = {w[1:] for w in wanted}
    owned = state['owned']
    # Drop obsolete permissions including networks removed from the panel allow list.
    for entry in owned.copy():
        if identity(entry) not in keep:
            undo(run, {'tool': tool, 'entries': [entry]})
            owned.remove(entry)
            persist(state)
    state['interfaces'] = remaining
    persist(state)
    views = {}
    for name, dev, proto, number, source in wanted:
        if dev not in views:
            views[dev] = inspect(run, tool, dev)
        view = views[dev]
        if view['zone'] != state['zones'].get(dev):
            raise ValueError(ERROR)
        mode = change(view, proto, number, source)
        if not mode:
            continue
        entry = next((e for e in owned if identity(e) == (dev,proto,number,source)), None)
        if not entry:
            entry = dict(device=dev, zone=view['zone'], protocol=proto, number=number, source=source,
                         interface=name, tag=tag(tool), layers=[])
            owned.append(entry)
        for layer in ('live', 'saved'):
            if layer not in view or (mode == 'save' and layer == 'live') or (mode == 'activate' and layer == 'saved'):
                continue
            if layer not in entry['layers']:
                entry['layers'].append(layer)
                persist(state)
            edit(run, tool, entry, layer)
    for dev in views:
        current = inspect(run, tool, dev)
        for _, device, proto, number, source in wanted:
            if dev == device and change(current, proto, number, source):
                raise ValueError(ERROR)
