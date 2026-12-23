"""A software passkey for the tests; the standard library only, so the installation test can use it as well."""
import hashlib
import json
import os
import secrets
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import awg31webauthn as wa  # noqa: E402

SITE = 'panel.example.test'
ORIGIN = 'https://' + SITE


def cbor(value):
    def head(major, n):
        if n < 24: return bytes([major << 5 | n])
        for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
            if n < 1 << (8 * size): return bytes([major << 5 | info]) + n.to_bytes(size, 'big')
    if value is None: return b'\xf6'
    if isinstance(value, bool): return bytes([0xf5 if value else 0xf4])
    if isinstance(value, int): return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes): return head(2, len(value)) + value
    if isinstance(value, str): return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list): return head(4, len(value)) + b''.join(cbor(x) for x in value)
    if isinstance(value, dict): return head(5, len(value)) + b''.join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(value)


def der(r, s):
    def integer(n):
        raw = n.to_bytes((n.bit_length() + 8) // 8, 'big')
        return b'\x02' + bytes([len(raw)]) + raw
    body = integer(r) + integer(s)
    return b'\x30' + bytes([len(body)]) + body


class Authenticator:
    def __init__(self, rp_id=SITE):
        self.secret = secrets.randbelow(wa.N - 1) + 1
        self.point = wa._to_affine(wa.scalar_mult(self.secret, wa.G))
        self.id = os.urandom(32)
        self.count = 0
        self.rp_id = rp_id

    def cose(self):
        return cbor({1: 2, 3: -7, -1: 1, -2: self.point[0].to_bytes(32, 'big'), -3: self.point[1].to_bytes(32, 'big')})

    def sign(self, message):
        e = int.from_bytes(hashlib.sha256(message).digest(), 'big')
        while True:
            k = secrets.randbelow(wa.N - 1) + 1
            r = wa._to_affine(wa.scalar_mult(k, wa.G))[0] % wa.N
            s = pow(k, wa.N - 2, wa.N) * (e + r * self.secret) % wa.N
            if r and s: return der(r, s)

    def client(self, kind, challenge, origin=ORIGIN):
        return json.dumps({'type': kind, 'challenge': challenge, 'origin': origin, 'crossOrigin': False}).encode()

    def auth_data(self, flags, extra=b'', rp_id=None):
        return hashlib.sha256((rp_id or self.rp_id).encode()).digest() + bytes([flags]) + struct.pack('>I', self.count) + extra

    def create(self, challenge, origin=ORIGIN, flags=0x45):
        self.count += 1
        data = self.auth_data(flags, b'\x00' * 16 + struct.pack('>H', len(self.id)) + self.id + self.cose())
        return {'attestationObject': wa.b64u(cbor({'fmt': 'none', 'attStmt': {}, 'authData': data})),
                'clientDataJSON': wa.b64u(self.client('webauthn.create', challenge, origin))}

    def get(self, challenge, origin=ORIGIN, flags=0x05, rp_id=None, bump=1):
        self.count += bump
        data = self.auth_data(flags, rp_id=rp_id)
        client = self.client('webauthn.get', challenge, origin)
        return {'id': wa.b64u(self.id), 'authenticatorData': wa.b64u(data), 'clientDataJSON': wa.b64u(client),
                'signature': wa.b64u(self.sign(data + hashlib.sha256(client).digest()))}
