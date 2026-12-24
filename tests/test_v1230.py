"""1.23: the signature of a release, services without privileges, a stronger password hash, encrypted backups from the start."""
import base64
import copy
import hashlib
import importlib.util
import json
import os
import re
import socket
import subprocess
from pathlib import Path

import pytest

from test_v010_features import auth  # noqa: F401
from test_v1220 import root  # noqa: F401
from test_workflows import token, ui  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
REPO, TAG = 'stepm65/amneziawg31-installer', 'v1.22.1'
DIGEST = 'c5a46270ea235da5ca9ce11cd8bdcbae66246824306f136092d8ad9476e2dd5c'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = load('verify_release', 'scripts/verify-release.py')


# ------------------------------------------------------------------ the signature of a release
@pytest.fixture
def bundle(): return json.loads((ROOT / 'tests/release-v1.22.1.sigstore.json').read_text())


def test_the_signature_of_a_real_release_is_accepted(bundle):
    verify.check(bundle, DIGEST, REPO, TAG)


@pytest.mark.parametrize('digest,repo,tag', [('0' * 64, REPO, TAG), (DIGEST, 'evil/amneziawg31-installer', TAG), (DIGEST, REPO, 'v1.22.0'), (DIGEST, REPO, 'v1.22.10')])
def test_a_signature_for_something_else_is_refused(bundle, digest, repo, tag):
    with pytest.raises(verify.Refused): verify.check(bundle, digest, repo, tag)


def flipped(text, at=-9):
    raw = bytearray(base64.b64decode(text)); raw[at] ^= 1
    return base64.b64encode(raw).decode()


def test_a_forged_signature_is_refused(bundle):
    def changed(change):
        other = copy.deepcopy(bundle); change(other)
        with pytest.raises((verify.Refused, KeyError, IndexError, ValueError)): verify.check(other, DIGEST, REPO, TAG)
    entry = lambda b: b['verificationMaterial']['tlogEntries'][0]  # noqa: E731
    changed(lambda b: b['dsseEnvelope'].update(payload=flipped(b['dsseEnvelope']['payload'])))
    changed(lambda b: b['dsseEnvelope']['signatures'][0].update(sig=flipped(b['dsseEnvelope']['signatures'][0]['sig'])))
    changed(lambda b: b['dsseEnvelope'].update(signatures=[]))
    changed(lambda b: b['verificationMaterial']['certificate'].update(rawBytes=flipped(b['verificationMaterial']['certificate']['rawBytes'])))
    changed(lambda b: entry(b).update(integratedTime=str(int(entry(b)['integratedTime']) + 86400)))
    changed(lambda b: entry(b)['inclusionPromise'].update(signedEntryTimestamp=flipped(entry(b)['inclusionPromise']['signedEntryTimestamp'])))
    changed(lambda b: entry(b)['logId'].update(keyId='AAAA'))
    changed(lambda b: b['verificationMaterial'].update(tlogEntries=[]))


def test_the_certificate_must_come_from_the_known_authority(bundle, monkeypatch, tmp_path):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-subj', '/O=sigstore.dev/CN=sigstore',
                    '-keyout', tmp_path / 'k', '-outform', 'DER', '-out', tmp_path / 'c'], check=True, capture_output=True)
    own = base64.b64encode((tmp_path / 'c').read_bytes()).decode()
    monkeypatch.setattr(verify, 'AUTHORITIES', [(own, verify.AUTHORITIES[0][1])])
    with pytest.raises(verify.Refused, match='authority'): verify.check(bundle, DIGEST, REPO, TAG)


def test_how_the_program_answers(tmp_path, monkeypatch, bundle, capsys):
    archive = tmp_path / 'awg31-console-v1.22.1.tar.gz'; archive.write_bytes(b'x')
    asked = []

    def answer(replies):
        def download(url):
            asked.append(url); reply = replies.pop(0)
            if isinstance(reply, Exception): raise reply
            return reply
        monkeypatch.setattr(verify, 'download', download)
        monkeypatch.setattr('sys.argv', ['verify-release.py', str(archive), TAG])
        return verify.main()
    assert answer([None, None]) == 1 and 'no signature' in capsys.readouterr().err
    assert asked == [f'https://github.com/{REPO}/releases/download/{TAG}/awg31-console-{TAG}.tar.gz.sigstore.json',
                     f'https://api.github.com/repos/{REPO}/attestations/sha256:{hashlib.sha256(b"x").hexdigest()}']
    assert answer([bundle, None]) == 1 and 'another file' in capsys.readouterr().err
    assert answer([{'odd': 1}, None]) == 1
    assert answer([verify.Unreachable('down'), verify.Unreachable('down')]) == 3
    monkeypatch.setattr(verify, 'check', lambda item, *rest: None if item == 'good' else verify.check_failed)
    assert answer([None, {'attestations': [{'bundle': 'good'}]}]) == 0


def test_a_script_in_a_public_directory_does_not_take_what_lies_beside_it(tmp_path):
    installer = (ROOT / 'install.sh').read_text()
    part = installer[installer.index("SCRIPT_DIR=''"):installer.index('valid_project(){')] + 'echo "[$SCRIPT_DIR]"\n'
    script = tmp_path / 'install.sh'; script.write_text(part)
    def beside(): return subprocess.run(['bash', script], capture_output=True, text=True, check=True).stdout.strip()
    tmp_path.chmod(0o755); assert beside() == f'[{tmp_path}]'
    tmp_path.chmod(0o1777); assert beside() == '[]'
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert 'work="$(mktemp -d /tmp/awg31-update.' in menu and 'runner="$work/install.sh"' in menu


# ------------------------------------------------------------------ services
def shell(tmp_path, command, version=255, socket_there=True):
    (tmp_path / 'systemctl').write_text(f'#!/bin/sh\necho "systemd {version}"\n'); (tmp_path / 'systemctl').chmod(0o755)
    path = tmp_path / 's'
    if socket_there and not path.exists(): socket.socket(socket.AF_UNIX).bind(str(path))
    subprocess.run(['bash', '-c', f'set -Eeuo pipefail; source {ROOT}/scripts/os-support.sh; {command}'], check=True, capture_output=True,
                   env={**os.environ, 'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'AWG31_HELPER_SOCKET': str(path)})


OLD = '[Service]\nUser=awgpanel\nPrivateTmp=true\nProtectHome=true\nProtectControlGroups=true\nRestrictAddressFamilies=AF_INET AF_UNIX AF_NETLINK\n\n[Install]\nWantedBy=multi-user.target\n'


@pytest.mark.parametrize('version', [252, 255])
def test_limits_of_the_services(tmp_path, version):
    unit = tmp_path / 'x.service'; unit.write_text(OLD)
    shell(tmp_path, f'awg31_service_limits {unit}; awg31_service_limits {unit}', version)
    text = unit.read_text(); keys = re.findall(r'^(\w+)=', text, re.M)
    for line in ('NoNewPrivileges=true', 'CapabilityBoundingSet=', 'ProtectSystem=strict', 'PrivateDevices=true', 'SystemCallFilter=@system-service'): assert f'\n{line}\n' in text
    assert len(keys) == len(set(keys)) and text.endswith('\n[Install]\nWantedBy=multi-user.target\n')
    shell(tmp_path, f'awg31_service_limits_off {unit}', version)                   # the way back leaves sudo working
    text = unit.read_text()
    assert 'NoNewPrivileges' not in text and 'SystemCall' not in text and 'Restrict' not in text.replace('RestrictAddressFamilies', '') and text.count('ProtectControlGroups=true') == 1
    assert ('RestrictAddressFamilies' in text) == (version >= 254)


def test_without_the_helper_the_service_keeps_sudo(tmp_path):
    unit = tmp_path / 'x.service'; unit.write_text(OLD)
    shell(tmp_path, f'awg31_service_limits {unit}', socket_there=False)
    assert 'NoNewPrivileges' not in unit.read_text()


def test_every_place_that_starts_the_services_limits_them():
    for name in ('scripts/setup-wizard.sh', 'scripts/resume-panel.sh', 'scripts/upgrade-core.sh'): assert 'awg31_start_limited awg31-panel.service awg31_wait_panel' in (ROOT / name).read_text(), name
    for name in ('scripts/setup-telegram.sh', 'scripts/upgrade-core.sh'): assert 'awg31_bot_runs' in (ROOT / name).read_text(), name
    helper = (ROOT / 'scripts/awg31-helper.service').read_text()
    assert 'StartLimitIntervalSec=0' in helper.split('[Service]')[0] and 'RestrictNamespaces=true' in helper


def test_a_call_waits_for_the_helper_and_never_takes_sudo(monkeypatch, tmp_path):
    client = load('client_v1230', 'src/awg31client.py')
    monkeypatch.setattr(client, 'SOCKET', str(tmp_path / 'none')); monkeypatch.setattr(client, 'WAIT', 0.6)
    monkeypatch.setattr(client, 'via_sudo', lambda *a: (0, 'sudo', ''))
    monkeypatch.setattr(client, 'sudo_closed', lambda: False); assert client.call('servers')[1] == 'sudo'
    monkeypatch.setattr(client, 'sudo_closed', lambda: True)
    with pytest.raises(RuntimeError, match='control helper does not answer'): client.call('servers')
    probe = f'import sys; sys.path.insert(0, {str(ROOT / "src")!r}); import awg31client; print(awg31client.sudo_closed())'
    assert subprocess.run(['setpriv', '--no-new-privs', 'python3', '-c', probe], capture_output=True, text=True, check=True).stdout.strip() == 'True'


# ------------------------------------------------------------------ the password hash
def record(password, cost=None):
    salt = os.urandom(16)
    return {'salt': salt.hex(), 'password_hash': hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=cost or 1, dklen=32).hex(), **({'password_cost': cost} if cost else {})}


@pytest.fixture
def admin(tmp_path, monkeypatch):
    module = load('admin_v1230', 'src/awg31admin.py')
    monkeypatch.setenv('AWG31_AUTH', str(tmp_path / 'auth.json')); monkeypatch.setenv('AWG31_AUDIT', str(tmp_path / 'audit.jsonl'))
    monkeypatch.setattr(module, 'SNAPSHOT_TOOL', tmp_path / 'snapshots.py')
    (tmp_path / 'auth.json').write_text(json.dumps({**record('main-password-1'), 'session_key': 'S' * 48, 'auth_version': 'v', 'users': {'olga': {**record('olga-password-1'), 'role': 'viewer'}}}))
    module.stored = lambda: json.loads((tmp_path / 'auth.json').read_text())
    module.keep = lambda *versions: (tmp_path / 'snapshots.py').write_text(f'print({json.dumps([{"version": v, "usable": True} for v in versions])!r})')
    return module


def test_a_password_gets_the_stronger_hash_at_a_sign_in(admin):
    before = admin.stored()
    assert admin.password_strengthen({'account': 'admin', 'password': 'wrong'})['changed'] is False and admin.stored() == before
    assert admin.password_strengthen({'account': 'admin', 'password': 'main-password-1'})['changed'] is True
    assert admin.password_strengthen({'account': 'olga', 'password': 'olga-password-1'})['changed'] is True
    now = admin.stored()
    for new, password in ((now, 'main-password-1'), (now['users']['olga'], 'olga-password-1')):
        assert new['password_cost'] == 5 and admin._password_fits(new, password) and not admin._password_fits(new, 'x')
        assert new['password_hash'] == hashlib.scrypt(password.encode(), salt=bytes.fromhex(new['salt']), n=2**14, r=8, p=5, dklen=32).hex()
    assert (now['auth_version'], now['session_key'], now['users']['olga']['role']) == ('v', 'S' * 48, 'viewer')     # nobody is signed out
    assert admin.password_strengthen({'account': 'admin', 'password': 'main-password-1'})['changed'] is False


def test_the_hash_stays_readable_for_a_version_one_can_roll_back_to(admin):
    admin.keep('1.23.0', '1.22.1')
    assert admin.password_strengthen({'account': 'admin', 'password': 'main-password-1'})['changed'] is False
    admin.password_reset({'new_password': 'another-password-1'})
    now = admin.stored(); assert 'password_cost' not in now and admin._password_fits(now, 'another-password-1')
    (admin.SNAPSHOT_TOOL).write_text('raise SystemExit(1)'); assert admin._older_version_kept()         # not known: careful
    admin.keep('1.24.0', '1.23.0')
    assert admin.password_strengthen({'account': 'admin', 'password': 'another-password-1'})['changed'] is True
    admin.keep('1.22.1'); admin.password_reset({'new_password': 'third-password-1'}); assert 'password_cost' not in admin.stored()


def test_the_panel_signs_in_with_both_and_asks_for_the_stronger_one(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    file = app.AUTH_FILE
    file.write_text(json.dumps({**record('main-password-1'), 'session_key': 'S' * 48, 'users': {'olga': {**record('olga-password-1', 5), 'role': 'viewer'}}}))
    asked, rounds, real = [], [], hashlib.scrypt
    before = app.ctl
    monkeypatch.setattr(app, 'ctl', lambda op, data=None, *a, **k: asked.append((op, data)) or {'ok': True} if op == 'password-strengthen' else before(op, data, *a, **k))
    monkeypatch.setattr(app.hashlib, 'scrypt', lambda *a, **k: rounds.append(k['p']) or real(*a, **k))

    def sign_in(name, password):
        rounds.clear(); client.cookies.clear(); app.login_attempts.clear(); app.ACCOUNT_TRIES.clear()
        done = client.post('/login', data={'username': name, 'password': password}, follow_redirects=False)
        assert sum(rounds) == 5                                                # the same work for every name
        return done.status_code == 303
    assert sign_in('admin', 'main-password-1') and asked == [('password-strengthen', {'account': 'admin', 'password': 'main-password-1'})]
    assert sign_in('olga', 'olga-password-1') and len(asked) == 1
    assert not sign_in('olga', 'main-password-1') and not sign_in('nobody', 'main-password-1') and not sign_in('admin', 'x') and len(asked) == 1
    lists = (ROOT / 'scripts/sudoers.sh').read_text().split('AWG31_BOT_SUDO_COMMANDS=(')
    assert 'password-strengthen' in lists[0] and 'password-strengthen' not in lists[1].split(')')[0]


# ------------------------------------------------------------------ backups
def test_the_wizard_offers_encryption_and_unattended_asks_for_it():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    line = next(x for x in wizard.splitlines() if x.startswith('WIZ_BACKUP_ENC="'))
    for env, want in (({'UNATTENDED': '1'}, 'no'), ({'UNATTENDED': '0'}, 'yes'), ({'UNATTENDED': '1', 'AWG31_BACKUP_ENCRYPTION': 'yes'}, 'yes'), ({'UNATTENDED': '0', 'AWG31_BACKUP_ENCRYPTION': 'no'}, 'no')):
        assert subprocess.run(['bash', '-c', line + '; echo "$WIZ_BACKUP_ENC"'], env={'PATH': os.environ['PATH'], **env}, capture_output=True, text=True).stdout.strip() == want
    assert '/root/awg31-backup-passphrase.txt' in wizard and 'unset AWG31_BACKUP_PASSPHRASE' in wizard
