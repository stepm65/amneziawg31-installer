PRIVATE_NETWORKS = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
SETTINGS_BACKUPS = Path('/var/backups/awg31-panel/settings')
SWITCHES = {'client_to_client': None, 'client_subnet': 'off', 'private_access': 'on', 'ipv6_block': 'off', 'host_access': 'on', 'mss_clamp': 'off',
            # Client configurations name the server by endpoint_domain instead of the endpoint.
            'use_domain': 'off'}


def switch(cfg, name):
    """on/off server switches with defaults that keep older servers unchanged."""
    default = SWITCHES[name]
    if default is None:                      # client_to_client: full tunnels forwarded, split ones did not
        default = 'on' if cfg.get('mode') == 'full' else 'off'
    value = str(cfg.get(name, default)).lower()
    return value if value in ('on', 'off') else default


def firewall_rules(cfg, net, peers):
    """Every rule of this interface as (setting, wanted, chain, table, rule), the one evaluated first at the end."""
    rules = []

    def add(key, wanted, rule, chain='FORWARD', table=''):
        rules.append((key, wanted, chain, table, rule))

    # TCP sessions of clients are fitted to the tunnel MTU here, on the server:
    # sites that hang half-loaded on a phone are the usual symptom without it.
    for direction in ('-o', '-i'):
        add('mss_clamp', switch(cfg, 'mss_clamp') == 'on', f'{direction} {IFACE} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu',
            'FORWARD', 'mangle')

    # Services of the server itself (SSH, the panel behind Nginx, ...) as seen from
    # VPN clients. Off: replies, ping and - when the server is the clients' DNS -
    # DNS still pass; everything else a client sends to the server is dropped.
    closed = switch(cfg, 'host_access') == 'off'
    dns_here = closed and str(cfg['server_ip']) in dns_list(cfg)
    # 1.20.1: twice. The filter table lets replies and ping past the firewall of the server; the mangle table is
    # passed before it, so a rule put on top of the filter chain later (a firewall, by hand) opens nothing.
    for table in ('mangle', ''):
        add('host_access', closed, f'-i {IFACE} -j DROP', 'INPUT', table)
        for proto in ('tcp', 'udp'):
            add('host_access', dns_here, f'-i {IFACE} -d {cfg["server_ip"]} -p {proto} --dport 53 -j ACCEPT', 'INPUT', table)
        add('host_access', closed, f'-i {IFACE} -p icmp --icmp-type echo-request -j ACCEPT', 'INPUT', table)
        add('host_access', closed, f'-i {IFACE} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', 'INPUT', table)
    # 1.20: a port published by Docker is a service of the server too, but its packets are forwarded, not received.
    # 1.20.1: in the mangle table, because Docker puts its own rules on top of the filter table each time it starts;
    # and only what a client begins, so that a port forwarded from the internet to a client goes on working.
    begun = '-m conntrack --ctstate DNAT --ctdir ORIGINAL'
    add('host_access', closed, f'-i {IFACE} {begun} -j DROP', 'FORWARD', 'mangle')
    add('', False, f'-i {IFACE} -m conntrack --ctstate DNAT -j DROP')               # rule shape used by 1.20.0
    for proto in ('tcp', 'udp'):
        dns = f'--ctorigdst {cfg["server_ip"]} --ctorigdstport 53 -j ACCEPT'
        add('host_access', dns_here, f'-i {IFACE} -p {proto} {begun} {dns}', 'FORWARD', 'mangle')
        add('', False, f'-i {IFACE} -p {proto} -m conntrack --ctstate DNAT {dns}')

    routed_networks = sorted(routed_from_rows(peers))
    add('', False, f'-i {IFACE} -o {IFACE} -s {net} -d {net} -j DROP')          # rule shape used by 0.9.7
    # Isolation covers clients of this server and of every other awgN server.
    together = switch(cfg, 'client_to_client') == 'on'
    add('client_to_client', together, f'-i {IFACE} -o {IFACE} -s {net} -d {net} -j ACCEPT')
    add('client_to_client', not together, f'-i {IFACE} -o awg+ -s {net} -j DROP')
    add('client_to_client', not together, f'-i awg+ -o {IFACE} -d {net} -j DROP')
    if cfg['mode'] == 'full':
        # Optional: keep VPN clients out of the private networks the server itself sits in.
        apart = switch(cfg, 'private_access') == 'off'
        for private in PRIVATE_NETWORKS:
            add('private_access', apart, f'-i {IFACE} -o {cfg["uplink"]} -s {net} -d {private} -j DROP')
            # 1.20: also behind any other network card. What Docker publishes belongs to the setting above.
            # 1.20.1: in the mangle table and without the replies to that network, for the reasons above.
            add('private_access', apart, f'-d {private} -i {IFACE} ! -o awg+ -m conntrack ! --ctstate DNAT --ctdir ORIGINAL -j DROP', 'FORWARD', 'mangle')
            add('', False, f'-d {private} -i {IFACE} ! -o awg+ -m conntrack ! --ctstate DNAT -j DROP')
    # Link-local is never a legitimate destination behind NAT. On cloud hosts
    # 169.254.169.254 is the instance metadata service (credentials, user-data).
    add('', True, f'-i {IFACE} -s {net} -d 169.254.0.0/16 -j DROP')
    # Networks behind a client stay reachable in every switch state: top of the chain.
    for network in routed_networks:
        for rule in routing_firewall(network):
            add('', True, rule)
    return rules


def firewall_lines(cfg, net, peers):
    """Rules owned by this interface, as awg-quick PostUp/PostDown lines.

    Every rule is deleted and re-inserted at position 1, so the order of firewall_rules is
    the order in the chain no matter what was left behind: the last rule there
    is evaluated first. Rules of the opposite switch state are removed in
    PostUp and all variants in PostDown, which keeps the chain clean when a
    switch changes between restarts.
    """
    lines = []
    for _, wanted, chain, table, rule in firewall_rules(cfg, net, peers):
        t = f'-t {table} ' if table else ''
        lines.append(f'PostUp = iptables -w {t}-D {chain} {rule} 2>/dev/null || true')
        if wanted: lines.append(f'PostUp = iptables -w {t}-I {chain} 1 {rule}')
        lines.append(f'PostDown = iptables -w {t}-D {chain} {rule} 2>/dev/null || true')
    if cfg['mode'] != 'full' and (switch(cfg, 'client_to_client') == 'on' or routed_from_rows(peers)):
        # Without a full tunnel nothing else turns forwarding on.
        lines.append('PostUp = sysctl -q -w net.ipv4.ip_forward=1')
    return lines


def access_live(con):
    """1.20: do the access switches work right now? The rules on the server are compared with the saved settings.
    on/off: the rules are as the setting wants. differs: they are not. stopped, unknown: cannot tell."""
    cfg = get_settings(con)
    peers = peer_rows(con)
    result = {}
    if subprocess.run(['ip', 'link', 'show', IFACE], capture_output=True).returncode:
        return {'running': False, 'switches': {}, 'reissue': 0, 'policy': ''}
    for key, wanted, chain, table, rule in firewall_rules(cfg, parse_network(cfg['subnet']), peers):
        if not key or result.get(key) == 'unknown': continue
        try:
            code = subprocess.run(['iptables', '-w', '2', *(['-t', table] if table else []), '-C', chain, *rule.split()], capture_output=True, timeout=5).returncode
        except (OSError, subprocess.TimeoutExpired): code = 9
        if code not in (0, 1): result[key] = 'unknown'
        elif (code == 0) != wanted: result[key] = 'differs'
        else: result.setdefault(key, switch(cfg, key))
    try:
        done = subprocess.run(['iptables', '-w', '2', '-S'], capture_output=True, text=True, timeout=5)
        listing, found = done.stdout, re.search(r'^-P FORWARD (\w+)', done.stdout, re.M)
        # 1.26.2: rules that could not be read say nothing: neither "accept" nor "works".
        if done.returncode or not found: raise OSError
        policy = found[1].lower()
        # 1.20.1: the rules between clients may be there and still lose to one put above them.
        one, two = [str(ip) for ip, _ in zip(parse_network(cfg['subnet']).hosts(), range(4))][-2:]
        verdict = forward_decision(listing, one, two)
        if verdict in (('drop', 'reject') if switch(cfg, 'client_to_client') == 'on' else ('accept',)): result['client_to_client'] = 'differs'
    except (OSError, subprocess.TimeoutExpired):
        policy = ''
        if 'client_to_client' in result: result['client_to_client'] = 'unknown'
    # What only the clients' files hold (IPv6) works for those who have the present file.
    stale = sum(bool(p['enabled'] and p.get('exported_hash')) and p['exported_hash'] != config_fingerprint(client_config(cfg, p, peers)) for p in peers)
    return {'running': True, 'switches': result, 'reissue': stale, 'policy': policy}


def ifb_name():
    """The helper device that takes the clients' upload so it can be queued like the download (0.31)."""
    return (IFACE + '-up')[:15]


def shaping_commands(cfg, peers):
    """tc commands that cap the speed of selected clients in both directions.

    Download (server -> client) is shaped with HTB on the way out of the VPN
    interface. Upload (client -> server) is redirected to an ifb device and
    shaped there the same way, so it runs evenly instead of being cut (0.31).
    Without ifb the redirect fails and the old policer takes its place:
    a command "A || B" means "B when A fails". Traffic of clients without a
    limit matches no filter and is not touched.
    """
    net = parse_network(cfg['subnet'])
    def down(p): return int(p.get('speed_limit_mbit') or 0)
    def up(p): return int(p.get('speed_up_mbit') or 0)
    limited = [p for p in peers if p['enabled'] and (down(p) > 0 or up(p) > 0)]
    if not limited: return []
    ifb = ifb_name()
    commands = [f'tc qdisc add dev {IFACE} root handle 1: htb default 0',
                f'tc qdisc add dev {IFACE} handle ffff: ingress']
    if any(up(p) > 0 for p in limited):
        commands += [f'ip link del {ifb}', f'ip link add {ifb} type ifb', f'ip link set dev {ifb} up',
                     f'tc qdisc add dev {ifb} root handle 1: htb default 0']
    for p in limited:
        number = int(ipaddress.ip_address(p['ip'])) - int(net.network_address)
        if not 1 <= number <= 0xfffe: continue
        addresses = [p['ip'] + '/32', *string_routes(p.get('routed_subnets'))]
        if down(p) > 0:                           # to the client: a queue of its own, nothing dropped
            mbit = down(p)
            commands.append(f'tc class add dev {IFACE} parent 1: classid 1:{number:x} htb rate {mbit}mbit ceil {mbit}mbit')
            commands.append(f'tc qdisc add dev {IFACE} parent 1:{number:x} fq_codel')
            for address in addresses:
                commands.append(f'tc filter add dev {IFACE} parent 1: protocol ip prio 1 u32 match ip dst {address} flowid 1:{number:x}')
        if up(p) > 0:                             # from the client: queued on the ifb device, or policed without one
            mbit = up(p)
            burst = max(64000, mbit * 25000)      # bytes: about 0.2 s at the configured rate
            commands.append(f'tc class add dev {ifb} parent 1: classid 1:{number:x} htb rate {mbit}mbit ceil {mbit}mbit')
            commands.append(f'tc qdisc add dev {ifb} parent 1:{number:x} fq_codel')
            for address in addresses:
                commands.append(f'tc filter add dev {ifb} parent 1: protocol ip prio 1 u32 match ip src {address} flowid 1:{number:x}')
                commands.append(f'tc filter add dev {IFACE} parent ffff: protocol ip prio 1 u32 match ip src {address} '
                                f'action mirred egress redirect dev {ifb}'
                                f' || tc filter add dev {IFACE} parent ffff: protocol ip prio 1 u32 match ip src {address} '
                                f'police rate {mbit}mbit burst {burst}b drop flowid :1')
    return commands


def run_alternatives(command):
    """Run "A || B": B only when A fails. Never raises for a failed command."""
    for alternative in command.split(' || '):
        if subprocess.run(alternative.split(), capture_output=True, check=False).returncode == 0:
            return True
    return False


def shape_now(cfg, peers, former=''):
    """Apply the speed limits to a running interface. Never fatal: the VPN matters more."""
    commands = shaping_commands(cfg, peers)
    if not commands and 'tc qdisc add' not in (former or ''): return
    try:
        for clear in (['tc','qdisc','del','dev',IFACE,'root'], ['tc','qdisc','del','dev',IFACE,'ingress'],
                      ['ip','link','del',ifb_name()]):
            subprocess.run(clear, capture_output=True, check=False)
        for command in commands:
            run_alternatives(command)
    except OSError:
        pass          # no `tc` on this system (package iproute-tc / iproute2): the limit is simply not applied


def upload_shaping():
    """How the upload of limited clients is capped right now: 'ifb', 'police' or '' (none)."""
    try:
        if subprocess.run(['ip', 'link', 'show', ifb_name()], capture_output=True).returncode == 0: return 'ifb'
        shown = subprocess.run(['tc', 'filter', 'show', 'dev', IFACE, 'parent', 'ffff:'], capture_output=True, text=True).stdout
    except OSError:
        return ''
    return 'police' if 'police' in shown else ''


PLAIN_VALUE = re.compile(r'[A-Za-z0-9+/=.,:_-]{0,200}')


def checked_config(cfg, peers):
    """The file of a server holds commands that root runs, so nothing gets into it unread (1.22.1). The settings
    form checks its values itself; a database can also come from a backup made elsewhere."""
    def wrong(what): raise ValueError(f'Недопустимое значение в базе сервера: {what}')
    if cfg.get('mode') not in ('full', 'split'): wrong('mode')
    if cfg['mode'] == 'full' and not UPLINK_RE.fullmatch(str(cfg.get('uplink', ''))): wrong('uplink')
    try:
        if ipaddress.IPv4Address(str(cfg['server_ip'])) not in parse_network(cfg['subnet']): wrong('server_ip')
    except (ipaddress.AddressValueError, KeyError): wrong('server_ip')
    for key in ('port', 'mtu', 'private_key', 'header_key', 'Jc', 'Jmin', 'Jmax', 'ContentPaddingAddition', *S_KEYS, *H_KEYS, *TIMING_KEYS):
        if not PLAIN_VALUE.fullmatch(str(cfg.get(key) or '')): wrong(key)
    for peer in peers:
        name = str(peer.get('name', ''))
        if not NAME_RE.fullmatch(name): wrong('client')
        for key in ('public_key', 'psk'):
            if not PLAIN_VALUE.fullmatch(str(peer.get(key) or '')): wrong(f'{name}: {key}')
        try:
            ipaddress.IPv4Address(str(peer['ip']))
            for item in str(peer.get('routed_subnets') or '').split(','):
                if item.strip(): ipaddress.IPv4Network(item.strip())
        except (ValueError, KeyError): wrong(f'{name}: ip')


def server_config(cfg, peers):
    checked_config(cfg, peers)
    net = parse_network(cfg['subnet'])
    lines = [
        '[Interface]', f'Address = {cfg["server_ip"]}/{net.prefixlen}',
        f'ListenPort = {cfg["port"]}', f'PrivateKey = {cfg["private_key"]}',
        f'MTU = {cfg["mtu"]}', *awg_lines(cfg)
    ]
    if cfg['mode'] == 'full':
        # IPv4 full tunnel: forwarding, stateful return traffic, and source NAT.
        # Keep the rules scoped to the VPN subnet and selected uplink.
        # -C/|| avoids duplicate rules after an interrupted service restart.
        iface = cfg['uplink']
        forward_out = f'-i {IFACE} -o {iface} -s {net} -j ACCEPT'
        forward_back = (f'-i {iface} -o {IFACE} -d {net} '
                        '-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
        nat = f'-s {net} -o {iface} -j MASQUERADE'
        lines.extend([
            f'PostUp = iptables -w -C FORWARD {forward_out} || iptables -w -I FORWARD 1 {forward_out}',
            f'PostUp = iptables -w -C FORWARD {forward_back} || iptables -w -I FORWARD 1 {forward_back}',
            f'PostUp = iptables -w -t nat -C POSTROUTING {nat} || iptables -w -t nat -A POSTROUTING {nat}',
            f'PostDown = iptables -w -t nat -D POSTROUTING {nat} || true',
            f'PostDown = iptables -w -D FORWARD {forward_back} || true',
            f'PostDown = iptables -w -D FORWARD {forward_out} || true',
        ])
    lines.extend(firewall_lines(cfg, net, peers))
    # A failed limit must not keep the VPN from starting.
    shaping = shaping_commands(cfg, peers)
    lines.extend(f'PostUp = {command} || true' for command in shaping)
    if any('type ifb' in command for command in shaping):
        lines.append(f'PostDown = ip link del {ifb_name()} || true')
    for p in peers:
        if p['enabled']:
            lines += ['', f'# Client: {p["name"]}', '[Peer]',
                      f'PublicKey = {p["public_key"]}',
                      f'PresharedKey = {p["psk"]}',
                      f'AllowedIPs = {p["ip"]}/32' + (', ' + p['routed_subnets'] if p.get('routed_subnets') else '')]
    return '\n'.join(lines) + '\n'
