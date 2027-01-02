#!/usr/bin/env python3
"""2.0: the management panel asks its nodes how they are (awg31-nodes.service).

An unprivileged process of its own: it reads the list of nodes given by systemd (the keys only let it look), asks every
node over HTTPS with the certificate checked, and writes what came back into one file. Root reads that file; nothing a
node says is ever run, and everything is cut to known fields and lengths first.

  awg31nodes.py serve      the service
  awg31nodes.py probe      one question: {"host","port","token"} on stdin, the answer on stdout
"""
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

PATH = '/node/v1/status'
EVERY = 30                          # seconds between two questions to one node
TIMEOUT = 12
LIMIT = 4 * 1024 * 1024             # a node with a thousand clients answers with about 200 KB
HOST_RE = re.compile(r'(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])')
IFACE_RE = re.compile(r'awg(?:0|[1-9][0-9]?)')
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{32,64}')


# ------------------------------------------------------------------ what a node may say
def _text(value, most=64):
    return ''.join(c for c in str('' if value is None else value)[:most * 2] if ord(c) >= 32 and ord(c) != 127)[:most]


def _number(value, low=0, high=2 ** 62, none=None):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value: return none
    return min(high, max(low, value))


def _whole(value, high=2 ** 62):
    return int(_number(value, 0, high, 0))


def _share(value):
    found = _number(value, 0, 100)
    return None if found is None else round(found, 1)


def _dict(value): return value if isinstance(value, dict) else {}
def _rows(value, most): return [x for x in (value if isinstance(value, list) else [])[:most] if isinstance(x, dict)]


def clean(said):
    """Known fields, known types, known lengths: the rest of an answer is not kept."""
    said = _dict(said)
    if said.get('v') != 1: raise ValueError('answer')
    host, guard = _dict(said.get('host')), _dict(said.get('guard'))
    cert, dns, backup = (_dict(guard.get(k)) for k in ('cert', 'dns', 'backup'))
    servers = [{'interface': s['interface'], 'subnet': _text(s.get('subnet'), 18), 'port': _whole(s.get('port'), 65535), 'running': s.get('running') is True,
                'clients': _whole(s.get('clients'), 100000), 'online': _whole(s.get('online'), 100000), 'error': s.get('error') is True}
               for s in _rows(said.get('servers'), 32) if IFACE_RE.fullmatch(str(s.get('interface')))]
    clients = [{'name': _text(c.get('name')), 'interface': c['interface'], 'ip': _text(c.get('ip'), 18), 'owner': _text(c.get('owner'), 80), 'group': _text(c.get('group')),
                'enabled': c.get('enabled') is True, 'handshake': _whole(c.get('handshake')), 'ping': _number(c.get('ping'), 0, 60000)}
               for c in _rows(said.get('clients'), 5000) if IFACE_RE.fullmatch(str(c.get('interface')))]
    events = [{'at': _whole(e.get('at')), 'event': _text(e.get('event'), 40), 'target': _text(e.get('target'), 120)} for e in _rows(said.get('events'), 60)]
    return {'version': _text(said.get('version'), 16), 'at': _whole(said.get('at')), 'node': said['node'] if re.fullmatch(r'[0-9a-f]{24}', str(said.get('node'))) else '',
            'host': {**{k: _share(host.get(k)) for k in ('cpu', 'ram', 'disk')}, **{k: _number(host.get(k)) for k in ('rx', 'tx', 'uptime')}},
            'servers': servers, 'clients': clients, 'events': events,
            'guard': {'cert': {'kind': _text(cert.get('kind'), 10), 'days': _whole(cert.get('days'), 36500), 'stage': _whole(cert.get('stage'), 9), 'unreadable': cert.get('unreadable') is True,
                               'timer': cert.get('timer') is not False},
                      'dns': {'on': [x for x in (dns.get('on') if isinstance(dns.get('on'), list) else [])[:32] if IFACE_RE.fullmatch(str(x))], 'phase': _text(dns.get('phase'), 16),
                              'shut': dns.get('shut') is True},
                      'backup': {'at': _whole(backup.get('at')), 'frequency': _text(backup.get('frequency'), 10)},
                      'module_due': guard.get('module_due') is True, 'update_bad': guard.get('update_bad') is True}}


# ------------------------------------------------------------------ one question
def valid(node):
    """A domain name, never an address: the certificate is the proof that the answer comes from the node."""
    host = str(node.get('host', '')).lower()
    try: ipaddress.ip_address(host); return False
    except ValueError: pass
    port = node.get('port')
    return bool(HOST_RE.fullmatch(host) and isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 and TOKEN_RE.fullmatch(str(node.get('token', ''))))


def ask(node, timeout=TIMEOUT):
    """(answer, '') or (None, a short word for what went wrong). No redirects; the system's authorities are trusted."""
    if not valid(node): return None, 'address'
    connection = http.client.HTTPSConnection(node['host'], node['port'], timeout=timeout, context=ssl.create_default_context())
    until = time.monotonic() + timeout * 2
    try:
        connection.request('GET', PATH, headers={'Authorization': 'Bearer ' + node['token'], 'Accept': 'application/json', 'User-Agent': 'awg31-nodes'})
        answer = connection.getresponse()
        if answer.status != 200: return None, {401: 'key', 403: 'denied', 404: 'off', 429: 'busy'}.get(answer.status, 'status')
        body = b''
        while True:
            piece = answer.read1(65536)
            if not piece: break
            body += piece
            if len(body) > LIMIT: return None, 'answer'
            if time.monotonic() > until: return None, 'timeout'
        return clean(json.loads(body)), ''
    except ssl.SSLCertVerificationError: return None, 'certificate'
    except ssl.SSLError: return None, 'tls'
    except socket.gaierror: return None, 'name'
    except (TimeoutError, socket.timeout): return None, 'timeout'
    except ConnectionRefusedError: return None, 'refused'
    except (OSError, http.client.HTTPException): return None, 'network'
    except (ValueError, KeyError, TypeError, RecursionError): return None, 'answer'
    finally: connection.close()


# ------------------------------------------------------------------ the service
def load_nodes(path):
    found = json.loads(Path(path).read_text())
    return [n for n in found.get('nodes', []) if isinstance(n, dict) and not n.get('off') and re.fullmatch(r'[0-9a-f]{12}', str(n.get('id')))]


def note(known, answer, fault, now, ms=0):
    """The record of one node after one question. What it said last stays while it is silent."""
    if answer is not None: return {'ok_at': int(now), 'tried_at': int(now), 'fails': 0, 'error': '', 'since': 0, 'ms': ms, 'data': answer}
    known = dict(known or {})
    return {'ok_at': known.get('ok_at', 0), 'tried_at': int(now), 'fails': known.get('fails', 0) + 1, 'error': fault,
            'since': known.get('since') or int(now), 'data': known.get('data')}


class Watch:
    def __init__(self, nodes, file):
        self.nodes, self.file, self.lock, self.stop = nodes, Path(file), threading.Lock(), threading.Event()
        self.calls = [threading.Event() for _ in nodes]
        try: before = json.loads(self.file.read_text()).get('nodes', {})
        except (OSError, ValueError, AttributeError): before = {}
        marks = {n['id']: f'{n["host"]}:{n["port"]}' for n in nodes}
        self.state = {k: v for k, v in before.items() if k in marks and isinstance(v, dict) and v.get('where') == marks[k]}

    def save(self):
        text = json.dumps({'at': int(time.time()), 'nodes': self.state}, ensure_ascii=False)
        temp = self.file.with_suffix('.new')
        temp.write_text(text)
        os.replace(temp, self.file)

    def now(self, *_):
        """SIGHUP, "Check now": nobody waits for the next turn."""
        for call in self.calls: call.set()

    def one(self, node, wait, call):
        call.wait(wait)
        while not self.stop.is_set():
            call.clear()
            began = time.monotonic()
            answer, fault = ask(node)
            ms = round((time.monotonic() - began) * 1000)
            with self.lock:
                self.state[node['id']] = {**note(self.state.get(node['id']), answer, fault, time.time(), ms), 'where': f'{node["host"]}:{node["port"]}'}
                try: self.save()
                except OSError as exc: print(f'state: {exc}', file=sys.stderr, flush=True)
            call.wait(max(5, EVERY - (time.monotonic() - began)))

    def run(self):
        with self.lock: self.save()
        # Spread over the first seconds, so that the answers do not all come at once.
        threads = [threading.Thread(target=self.one, args=(n, min(i * .7, 15), self.calls[i]), daemon=True) for i, n in enumerate(self.nodes)]
        for thread in threads: thread.start()
        while not self.stop.wait(20):
            with self.lock:
                try: self.save()                    # also the sign that the service is alive
                except OSError: pass


def main():
    if sys.argv[1:] == ['probe']:
        answer, fault = ask(json.loads(sys.stdin.read(4096)))
        print(json.dumps({'error': fault} if answer is None else {'data': answer}, ensure_ascii=False))
    elif sys.argv[1:] == ['serve']:
        folder = Path(os.environ.get('CREDENTIALS_DIRECTORY', '/nonexistent'))
        watch = Watch(load_nodes(folder / 'nodes'), Path(os.environ['STATE_DIRECTORY']) / 'state.json')
        signal.signal(signal.SIGTERM, lambda *_: watch.stop.set())
        signal.signal(signal.SIGHUP, watch.now)
        watch.run()
    else: raise SystemExit('Usage: awg31nodes.py serve|probe')


if __name__ == '__main__':
    main()
