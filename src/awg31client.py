"""How the panel and the bot reach the root controller.

Through the control helper (awg31helper, a local socket). Since 1.23 the services may not gain
privileges, so sudo is closed to them: while the helper restarts, a call waits for it. Where the
service runs without those limits (the helper could not be started), `sudo -n awg31mgr` is used as
before; the helper reads its permissions from the same sudo rules.
"""
import json
import os
import socket
import struct
import subprocess
import time

SOCKET = os.environ.get('AWG31_HELPER_SOCKET', '/run/awg31/control.sock')
MANAGER = os.environ.get('AWG31_MGR_PATH', '/usr/local/sbin/awg31mgr')
WAIT = 8                              # seconds a call waits for the helper to come back
MAX_REPLY = 96 * 1024 * 1024          # a backup export is up to ~27 MiB of base64


def _read_exact(connection, size):
    chunks, left = [], size
    while left:
        chunk = connection.recv(min(left, 1 << 20))
        if not chunk:
            raise ConnectionError('the control helper closed the connection')
        chunks.append(chunk)
        left -= len(chunk)
    return b''.join(chunks)


def sudo_closed():
    """True when this process may not gain privileges (NoNewPrivileges of the service)."""
    try:
        with open('/proc/self/status') as status: return any(line.split() == ['NoNewPrivs:', '1'] for line in status)
    except OSError:
        return False


def call(command, text=None, timeout=35):
    """Run one controller operation; returns (returncode, stdout, stderr) like subprocess.run."""
    until = time.monotonic() + min(WAIT, timeout)
    while True:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(timeout)
        try:
            connection.connect(SOCKET)
            break
        except OSError:
            # Not started yet or restarting. Nothing was sent, so trying again cannot run the operation twice.
            connection.close()
            if not sudo_closed():
                return via_sudo(command, text, timeout)
            if time.monotonic() >= until:
                raise RuntimeError('The control helper does not answer. On the server: sudo systemctl restart awg31-helper') from None
            time.sleep(0.25)
    try:
        body = json.dumps({'op': command, 'input': text}).encode('utf-8')
        connection.sendall(struct.pack('>I', len(body)) + body)
        size = struct.unpack('>I', _read_exact(connection, 4))[0]
        if size > MAX_REPLY:
            raise ConnectionError('reply too large')
        reply = json.loads(_read_exact(connection, size).decode('utf-8'))
        return int(reply['rc']), str(reply['stdout']), str(reply['stderr'])
    except socket.timeout:
        raise subprocess.TimeoutExpired(command, timeout) from None
    finally:
        connection.close()


def via_sudo(command, text=None, timeout=35):
    proc = subprocess.run(['sudo', '-n', MANAGER, command], input=text, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr
