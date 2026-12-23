#!/usr/bin/env python3
"""The access switches of a server, tried with real packets (1.20).

Network namespaces stand for a server with two network cards, its clients, a router with a LAN and the internet.
The server gets the very rules awg31ctl writes into its configuration; then connections are made and must pass
or fail as the settings page says. The tunnel itself is a plain link here: only the rules are on trial.
Root, iproute2, iptables, curl. It touches nothing outside its own namespaces.

  python3 tests/smoke/check_access.py [path of awg31ctl]
"""
import subprocess
import sys
import time
from importlib.machinery import SourceFileLoader
from pathlib import Path

SOURCE = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parents[2] / 'src/awg31ctl')
ctl = SourceFileLoader('awg31ctl_access', SOURCE).load_module()
PREFIX = 'awga-'
NAMES = ('srv', 'sw', 'c1', 'c2', 'r', 'rl', 'c3', 'net', 'l2')
# Not HTTPServer: it asks DNS for its own name when it starts, and there is no DNS in here.
WEB = '''import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "300000"); self.end_headers(); self.wfile.write(b"x" * 300000)
    def log_message(self, *a): pass
class S(socketserver.ThreadingTCPServer): allow_reuse_address = daemon_threads = True
S(("", 80), H).serve_forever()'''


def sh(command, check=True):
    done = subprocess.run(command, shell=True, capture_output=True, text=True)
    if check and done.returncode: raise SystemExit(f'{command}\n{done.stderr}')
    return done


def ip(name, *commands):
    for command in commands: sh(f'ip -n {PREFIX}{name} {command}')


def inside(name, command, check=True):
    return sh(f'ip netns exec {PREFIX}{name} {command}', check)


def link(a, dev_a, b, dev_b):
    sh(f'ip link add {dev_a} netns {PREFIX}{a} type veth peer name {dev_b} netns {PREFIX}{b}')
    ip(a, f'link set {dev_a} up')
    ip(b, f'link set {dev_b} up')


def build():
    for name in NAMES:
        sh(f'ip netns del {PREFIX}{name}', False)
        sh(f'ip netns add {PREFIX}{name}')
        ip(name, 'link set lo up')
    link('srv', 'awg0', 'sw', 'p0')
    # sw hands everything from a client to the server first, as a tunnel does.
    inside('sw', 'sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.all.send_redirects=0')
    ip('sw', 'addr add 10.77.10.250/32 dev p0', 'route add 10.77.10.1 dev p0', 'route add default via 10.77.10.1 table 100')
    for n, (client, address) in enumerate((('c1', '10.77.10.2'), ('c2', '10.77.10.3'), ('r', '10.77.10.4')), 1):
        link(client, 'tun', 'sw', f'p{n}')
        ip('sw', f'addr add 10.99.{n}.1/24 dev p{n}', f'route add {address} dev p{n}', f'rule add iif p{n} lookup 100')
        inside('sw', f'sysctl -qw net.ipv4.conf.p{n}.rp_filter=0')
        ip(client, f'addr add {address}/32 dev tun', f'route add 10.99.{n}.1 dev tun', f'route add default via 10.99.{n}.1')
    ip('sw', 'route add 192.168.50.0/24 via 10.77.10.4 dev p3')
    ip('srv', 'addr add 10.77.10.1/32 dev awg0', 'route add 10.77.10.250 dev awg0', 'route add 10.77.10.0/24 via 10.77.10.250')
    link('srv', 'awg1', 'c3', 'tun')
    ip('srv', 'addr add 10.77.11.1/24 dev awg1', 'route add 192.168.50.0/24 via 10.77.10.250')
    ip('c3', 'addr add 10.77.11.2/32 dev tun', 'route add 10.77.11.1 dev tun', 'route add default via 10.77.11.1')
    link('r', 'lan', 'rl', 'e')
    ip('r', 'addr add 192.168.50.1/24 dev lan')
    ip('rl', 'addr add 192.168.50.10/24 dev e', 'route add default via 192.168.50.1')
    link('srv', 'eth0', 'net', 'e')
    ip('srv', 'addr add 198.51.100.2/24 dev eth0', 'addr add 192.168.1.2/24 dev eth0', 'route add default via 198.51.100.1')
    ip('net', 'addr add 198.51.100.1/24 dev e', 'addr add 192.168.1.10/24 dev e', 'addr add 203.0.113.5/32 dev lo')
    link('srv', 'eth1', 'l2', 'e')
    ip('srv', 'addr add 172.20.0.2/24 dev eth1')
    ip('l2', 'addr add 172.20.0.10/24 dev e', 'route add default via 172.20.0.2')
    for name in ('srv', 'r'):
        inside(name, 'sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.all.send_redirects=0')
        for dev in ('awg0', 'awg1', 'eth0', 'eth1') if name == 'srv' else ('tun', 'lan'): inside(name, f'sysctl -qw net.ipv4.conf.{dev}.rp_filter=0')
    # What Docker does for a published port, and a port of a client opened to the internet.
    inside('srv', 'iptables -t nat -A PREROUTING -p tcp --dport 8080 -j DNAT --to 172.20.0.10:80')
    inside('srv', 'iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 8090 -j DNAT --to 10.77.10.2:80')


def rules(which, **switches):
    ctl.awg_lines = lambda cfg: []                     # the parameters of the tunnel do not matter here
    peers = [dict(name='r', enabled=1, ip='10.77.10.4', routed_subnets='192.168.50.0/24', public_key='x', psk='y')]
    cfg = {'subnet': '10.77.10.0/24', 'server_ip': '10.77.10.1', 'mode': 'full', 'uplink': 'eth0', 'dns': '1.1.1.1', 'port': 51820, 'private_key': 'x', 'mtu': 1280, **switches}
    lines = [x for x in ctl.server_config(cfg, []).splitlines() if ' eth0 ' in x and 'PRIVATE' not in x and '-j DROP' not in x]
    for line in lines + ctl.firewall_lines(cfg, ctl.parse_network(cfg['subnet']), peers):
        if line.startswith(which): inside('srv', f"sh -c '{line.split(' = ', 1)[1]}'", False)


def reaches(name, address):
    return inside(name, f'curl --noproxy "*" -s -m 2 -o /dev/null http://{address}/', False).returncode == 0


PATHS = {'client to client': ('c1', '10.77.10.3'), 'to a client of another server': ('c1', '10.77.11.2'), 'from a client of another server': ('c3', '10.77.10.2'),
         'network behind a client': ('c1', '192.168.50.10'), 'from that network': ('rl', '10.77.10.2'), 'server by its VPN address': ('c1', '10.77.10.1'),
         'server by its public address': ('c1', '198.51.100.2'), 'published port': ('c1', '10.77.10.1:8080'), 'internet': ('c1', '203.0.113.5'),
         'private network at the uplink': ('c1', '192.168.1.10'), 'private network at another card': ('c1', '172.20.0.10')}
PATHS.update({'port of a client from the internet': ('net', '198.51.100.2:8090'), 'network at another card to a client': ('l2', '10.77.10.2')})
# What comes on top of the chains later: Docker does this each time it starts, an administrator by hand.
LATER = ('-N DOCKER-FORWARD', '-A DOCKER-FORWARD -d 172.20.0.10/32 ! -i eth1 -o eth1 -p tcp --dport 80 -j ACCEPT', '-I FORWARD -j DOCKER-FORWARD',
         '-I INPUT -p tcp --dport 80 -j ACCEPT')
CASES = (
    ('everything allowed', {}, set()),
    ('clients apart', {'client_to_client': 'off'}, {'client to client', 'to a client of another server', 'from a client of another server'}),
    ('server closed', {'host_access': 'off'}, {'server by its VPN address', 'server by its public address', 'published port'}),
    ('private networks closed', {'private_access': 'off'}, {'private network at the uplink', 'private network at another card'}),
    ('all closed', {'client_to_client': 'off', 'host_access': 'off', 'private_access': 'off'},
     {'client to client', 'to a client of another server', 'from a client of another server', 'server by its VPN address', 'server by its public address',
      'published port', 'private network at the uplink', 'private network at another card'}))


def main():
    servers, problems = [], []
    try:
        build()
        clean = inside('srv', 'iptables-save').stdout.count('\n-A ')
        for name in NAMES: servers.append(subprocess.Popen(['ip', 'netns', 'exec', PREFIX + name, 'python3', '-c', WEB]))
        for name in NAMES:
            for _ in range(60):
                if reaches(name, '127.0.0.1'): break
                time.sleep(.5)
            else: raise SystemExit(f'no web server in {name}')
        for title, switches, shut in CASES:
            rules('PostUp', **switches)
            for later in (False, True):
                # 1.21: the map of all servers reads the rules; what it says is compared with what the packets do.
                said = inside('srv', f"python3 -c \"import sys; sys.dont_write_bytecode=True; from importlib.machinery import SourceFileLoader as L; c=L('c','{SOURCE}').load_module(); "
                              "c.IFACE='awg0'; print(*c.world_firewall([('awg1','10.77.10.2','10.77.11.2','NEW'),('awg1','10.77.10.2','10.77.11.2','ESTABLISHED')]))\"").stdout.split()
                want = 'drop' if 'to a client of another server' in shut else 'accept'
                if said != [want, want]: problems.append(f'{title}: the map says {said}, not {want}')
                if later:
                    for line in LATER: inside('srv', 'iptables ' + line)
                for path, (name, address) in PATHS.items():
                    if reaches(name, address) == (path in shut):
                        problems.append(f'{title}{", other rules on top" if later else ""}: {path} should {"not " if path in shut else ""}pass')
            for line in ('-D FORWARD -j DOCKER-FORWARD', '-F DOCKER-FORWARD', '-X DOCKER-FORWARD', '-D INPUT -p tcp --dport 80 -j ACCEPT'): inside('srv', 'iptables ' + line)
            if inside('c1', 'ping -c1 -W2 10.77.10.1', False).returncode: problems.append(f'{title}: no ping of the server')
            rules('PostDown', **switches)
            if inside('srv', 'iptables-save').stdout.count('\n-A ') != clean: problems.append(f'{title}: rules left behind')
            print(f'{title}: checked')
        # A site that takes no ICMP and a device with a larger MTU: the page loads only with the clamp.
        for name, dev in (('srv', 'awg0'), ('sw', 'p0'), ('r', 'tun')): ip(name, f'link set {dev} mtu 1280')
        inside('r', 'iptables -t nat -A POSTROUTING -o tun -j MASQUERADE')
        inside('net', 'iptables -A INPUT -p icmp -j DROP')
        for name in ('net', 'rl'): inside(name, 'sysctl -qw net.ipv4.tcp_mtu_probing=0', False)
        for state in ('off', 'on'):
            rules('PostUp', mss_clamp=state)
            got = inside('rl', 'curl --noproxy "*" -s -m 6 -o /dev/null -w "%{size_download}" http://203.0.113.5/', False).stdout
            if (got == '300000') != (state == 'on'): problems.append(f'MSS clamp {state}: {got} of 300000 bytes')
            rules('PostDown', mss_clamp=state)
        print('MSS clamp: checked')
    finally:
        for server in servers: server.kill()
        for name in NAMES: sh(f'ip netns del {PREFIX}{name}', False)
    if problems: raise SystemExit('\n'.join(problems))
    print('ACCESS SWITCHES PASSED')


if __name__ == '__main__': main()
