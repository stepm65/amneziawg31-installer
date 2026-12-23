"""1.22, on an installed server: a passkey confirms one action through the helper, as the panel does it (run as root)."""
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from authenticator import Authenticator, wa  # noqa: E402

device = Authenticator()


def call(op, data):
    """(answer, error) of one operation asked by the panel's user through sudo."""
    done = subprocess.run(['runuser', '-u', 'awgpanel', '--', 'sudo', '-n', '/usr/local/sbin/awg31mgr', op],
                          input=json.dumps({**data, '_actor': 'admin'}), text=True, capture_output=True, check=False)
    return (json.loads(done.stdout), '') if not done.returncode else ({}, done.stderr)


def proof(op):
    asked, error = call('confirm-begin', {'op': op})
    assert asked.get('keys') == [wa.b64u(device.id)], error
    return 'awg31-passkey:' + json.dumps(device.get(asked['challenge']))


key = {'id': wa.b64u(device.id), 'key': wa.b64u(device.cose()), 'alg': -7, 'count': 0, 'name': 'smoke'}
assert not call('passkey-add', {'password': os.environ['PW'], 'credential': key})[1]
answer = proof('access-policy-set')
assert not call('access-policy-set', {'password': answer, 'idle': 30})[1], 'the passkey was not accepted'
assert 'not accepted' in call('access-policy-set', {'password': answer, 'idle': 5})[1], 'an answer worked twice'
assert 'not accepted' in call('access-policy-set', {'password': proof('metrics-set'), 'idle': 5})[1], 'an answer worked for another action'
assert 'password' in call('access-policy-set', {'idle': 5})[1]
kept = subprocess.run(['runuser', '-u', 'awgpanel', '--', 'cat', '/etc/awg31-panel/access-policy.json'], text=True, capture_output=True, check=True)
assert json.loads(kept.stdout)['idle'] == 30
assert os.stat('/run/awg31-confirm.json').st_mode & 0o777 == 0o600
assert not call('passkey-delete', {'id': key['id']})[1]
os.unlink('/etc/awg31-panel/access-policy.json')
