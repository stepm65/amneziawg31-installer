"""0.32.2: deleting a large snapshot does not keep the panel waiting; Nginx waits as long as the panel's longest actions."""
import time
from pathlib import Path

import pytest

from test_v016 import fake_root  # noqa: F401  (pytest fixture)
from test_v017 import nginx

ROOT = Path(__file__).resolve().parents[1]


def test_a_snapshot_is_renamed_at_once_and_removed_in_the_background(fake_root):
    root, snap = fake_root
    first = snap.create('upgrade', '0.16.0').name
    second = snap.create('upgrade', '0.17.0').name
    bulk = snap.BACKUPS / first / 'many'
    bulk.mkdir()
    for i in range(300):
        (bulk / f'f{i}').write_text('x')
    assert snap.delete(first, background=True) == first
    assert [x['name'] for x in snap.snapshots()] == [second]          # out of the list right away
    for _ in range(100):
        if not any(p.name.startswith(snap.TRASH) for p in snap.BACKUPS.iterdir()): break
        time.sleep(0.05)
    assert not (snap.BACKUPS / first).exists()
    assert not any(p.name.startswith(snap.TRASH) for p in snap.BACKUPS.iterdir())
    # A removal cut short (a reboot) is finished by the next delete.
    left = snap.BACKUPS / f'{snap.TRASH}20261101T000000Z-old.42'
    (left / 'x').mkdir(parents=True)
    snap.main(['delete', second])
    for _ in range(100):
        if not left.exists(): break
        time.sleep(0.05)
    assert not left.exists() and snap.snapshots() == []
    with pytest.raises(SystemExit):
        snap.delete(second)


def test_the_panel_location_waits_240_seconds_and_old_sites_get_it(tmp_path):
    site = nginx('proxy_render_config vpn.example.net 443 8080 /c.pem /k.pem "203.0.113.7"')
    panel = site[site.index('    location / {'):]
    assert 'proxy_read_timeout 240s;' in panel and 'proxy_read_timeout 30s;' in site      # /sub/ keeps its 30 seconds
    path = tmp_path / 'awg31-panel.conf'
    old = site.replace('# Some panel actions take minutes (a backup check, connecting the bot, country lists).\n        ', '')
    old = old.replace('proxy_read_timeout 240s;', 'proxy_read_timeout 30s;')
    path.write_text(old)
    out = nginx('proxy_raise_timeout', env={'AWG31_NGINX_SITE': str(path)})
    patched = path.read_text()
    assert 'up to 240 seconds' in out and patched.count('proxy_read_timeout 240s;') == 1
    assert patched[:patched.index('    location / {')] == old[:old.index('    location / {')]   # /sub/ and the rest unchanged
    assert nginx('proxy_raise_timeout', env={'AWG31_NGINX_SITE': str(path)}) == '' and path.read_text() == patched
    hand = patched.replace('proxy_read_timeout 240s;', 'proxy_read_timeout 600s;')
    path.write_text(hand)
    nginx('proxy_raise_timeout', env={'AWG31_NGINX_SITE': str(path)})
    assert path.read_text() == hand and not list(tmp_path.glob('*.awg31-before-timeout'))
    assert 'proxy_add_import; proxy_add_upload; proxy_raise_timeout; return 0' in (ROOT / 'scripts/setup-nginx.sh').read_text()


# ------------------------------------------------------------------ 0.32.3: the domain check and the server address
import struct

from test_v015 import ctl


def dns_reply(ident, name, addresses, rcode=0):
    """A DNS answer as a resolver sends it: the question, then A records with a compressed name."""
    labels = b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\0'
    head = struct.pack('>HHHHHH', ident, 0x8180 | rcode, 1, len(addresses), 0, 0)
    body = labels + struct.pack('>HH', 1, 1)
    body += struct.pack('>HHHIH', 0xC00C, 5, 1, 60, 2) + b'\xc0\x0c'          # a CNAME first: skipped
    head = head[:6] + struct.pack('>H', len(addresses) + 1) + head[8:]
    for address in addresses:
        body += struct.pack('>HHHIH', 0xC00C, 1, 1, 60, 4) + bytes(int(x) for x in address.split('.'))
    return head + body


class FakeSocket:
    answers = {}
    sent = []

    def __init__(self, *a): self.reply = None
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def settimeout(self, value): pass

    def sendto(self, data, target):
        FakeSocket.sent.append(target)
        ident = struct.unpack('>H', data[:2])[0]
        answer = FakeSocket.answers.get(target[0])
        if isinstance(answer, Exception): raise answer
        self.reply = (dns_reply(ident, 'vpn.example.net', *answer), target)

    def recvfrom(self, size): return self.reply


def test_the_domain_is_checked_with_public_dns_not_the_servers_own_names(monkeypatch):
    import socket
    monkeypatch.setattr(socket, 'socket', FakeSocket)
    # /etc/hosts on the server names the domain with a local address: that must not count.
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: [(2, 2, 17, '', ('127.0.1.1', 0))])
    FakeSocket.sent.clear()
    FakeSocket.answers = {'1.1.1.1': (['203.0.113.10', '203.0.113.11'],)}
    cfg = {'endpoint': '203.0.113.10', 'endpoint_domain': 'vpn.example.net', 'use_domain': 'on'}
    assert ctl.domain_addresses('vpn.example.net') == ['203.0.113.10', '203.0.113.11']
    seen = []
    assert ctl.domain_check(cfg, seen) == '' and seen == ['203.0.113.10', '203.0.113.11']
    seen = []
    assert ctl.domain_check({**cfg, 'endpoint': '198.51.100.7'}, seen) == 'mismatch' and seen == ['203.0.113.10', '203.0.113.11']
    # The first resolver silent: the second answers. Both silent: the system resolver.
    FakeSocket.answers = {'1.1.1.1': OSError('timed out'), '8.8.8.8': (['203.0.113.10'],)}
    assert ctl.domain_addresses('vpn.example.net') == ['203.0.113.10']
    FakeSocket.answers = {'1.1.1.1': OSError('blocked'), '8.8.8.8': OSError('blocked')}
    assert ctl.domain_addresses('vpn.example.net') == ['127.0.1.1']
    FakeSocket.answers = {'1.1.1.1': ([], 3)}                                   # NXDOMAIN
    assert ctl.domain_addresses('vpn.example.net') is None and ctl.domain_check(cfg) == 'unresolved'


def test_the_server_address_is_an_ipv4_address():
    assert ctl.valid_endpoint('203.0.113.10') == '203.0.113.10'
    with pytest.raises(ValueError, match='Домен сервера'):
        ctl.valid_endpoint('vpn.example.net')
    with pytest.raises(ValueError, match='Домен сервера'):
        ctl.valid_endpoint('vpn.example.net', '203.0.113.10')
    assert ctl.valid_endpoint('old.example.net', 'old.example.net') == 'old.example.net'   # kept from an older version
    with pytest.raises(ValueError):
        ctl.valid_endpoint('2001:db8::1')
