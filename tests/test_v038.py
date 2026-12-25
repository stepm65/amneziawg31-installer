"""0.38: pinned Python packages, the public address without a single third party, network lists in
Maintenance, a second source for company networks, several profile undo points, the number of snapshots
kept, and vpn:// links checked against the AmneziaVPN client."""
import re
from pathlib import Path
from websource import web_source

ROOT = Path(__file__).resolve().parents[1]


def test_every_package_is_pinned_with_hashes():
    wanted = {re.split(r'[<>=\[ ;]', line, maxsplit=1)[0].lower() for line in (ROOT / 'src/requirements.in').read_text().splitlines()
              if line.strip() and not line.startswith('#')}
    lock = (ROOT / 'src/requirements.txt').read_text()
    blocks = re.findall(r'^([a-z0-9_.-]+)==([^ ;\\]+)([^\n]*)\n((?:    --hash=sha256:[0-9a-f]{64}[^\n]*\n)+)', lock, re.M)
    pinned = {name for name, *_ in blocks}
    assert wanted <= pinned, wanted - pinned
    assert len(blocks) == len(re.findall(r'^[a-z0-9_.-]+[=<>~!]', lock, re.M))              # every requirement is pinned and hashed
    for name, version, marker, hashes in blocks:
        assert '==' not in version and hashes.count('--hash=sha256:') >= 1, name
    # 1.26: one pin of each package, for Python 3.11 and newer; nothing for the versions that get no more fixes.
    assert len(pinned) == len(blocks) and 'python_full_version' not in lock
    assert {'fastapi', 'starlette', 'uvicorn', 'pillow', 'pydantic-core'} <= pinned


def test_no_installation_without_a_new_enough_python():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    check = wizard.index('PANEL_PY="$(awg31_panel_python)" || die ')
    assert wizard.index('\nstep 25 deps') < check < wizard.index('\nstep 30 module') < wizard.index('"$PANEL_PY" -m venv')


def test_installs_and_ci_use_the_lock_alone():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    upgrade = (ROOT / 'scripts/upgrade-core.sh').read_text()
    assert 'pip install --disable-pip-version-check -r /opt/awg31-panel/requirements.txt' in wizard
    assert 'pip" install --disable-pip-version-check --quiet --upgrade -r "$APP/requirements.txt"' in upgrade
    assert 'checked by hash' in upgrade
    for workflow in ('test.yml', 'release.yml'):
        text = (ROOT / '.github/workflows' / workflow).read_text()
        # Test tools on the same command line would switch hash checking off for nothing but refuse them.
        assert 'python -m pip install -r src/requirements.txt\n' in text and 'requirements.txt pytest' not in text
    audit = (ROOT / '.github/workflows/deps-audit.yml').read_text()
    assert "cron: '17 4 * * 1'" in audit and 'pip-audit --strict --require-hashes "${known[@]}" -r src/requirements.txt' in audit
    assert 'uv pip compile' in (ROOT / 'scripts/lock-requirements.sh').read_text()


def _public_ip(tmp_path, addresses, answers):
    """Run awg31_public_ipv4 with fake ip and curl: addresses of the interfaces, answers of the services."""
    import os
    import subprocess
    fake = tmp_path / 'bin'
    fake.mkdir(exist_ok=True)
    (fake / 'ip').write_text('#!/bin/sh\n' + ''.join(f'echo "2: eth0    inet {a}/24 brd x scope global eth0"\n' for a in addresses))
    log = tmp_path / 'asked'
    cases = ''.join(f'  *{url}*) echo "{answer}"; exit 0;;\n' for url, answer in answers.items())
    (fake / 'curl').write_text(f'#!/bin/sh\nfor a; do last="$a"; done\necho "$last" >> {log}\ncase "$last" in\n{cases}esac\nexit 7\n')
    for tool in ('ip', 'curl'):
        os.chmod(fake / tool, 0o755)
    env = {'PATH': f'{fake}:/usr/bin:/bin', 'HOME': str(tmp_path)}
    out = subprocess.run(['bash', '-c', f'source {ROOT}/scripts/public-ip.sh; awg31_public_ipv4 eth0'], capture_output=True, text=True, env=env)
    asked = log.read_text().split() if log.exists() else []
    return out.stdout.strip(), asked


def test_a_public_interface_address_needs_no_outside_service(tmp_path):
    (tmp_path / 'a').mkdir(); (tmp_path / 'b').mkdir()
    found, asked = _public_ip(tmp_path / 'a', ['10.0.0.5', '203.0.113.7'], {})
    assert found == '' and len(asked) == 4                # documentation space is not public: every service was tried
    found, asked = _public_ip(tmp_path / 'b', ['10.0.0.5', '45.12.33.4'], {'icanhazip': '9.9.9.9'})
    assert found == '45.12.33.4' and asked == []


def test_behind_nat_the_services_are_asked_in_turn(tmp_path):
    found, asked = _public_ip(tmp_path, ['10.0.0.5', '100.64.1.2'],
                              {'checkip.amazonaws.com': '<html>blocked</html>', 'api.ipify.org': '45.12.33.4'})
    assert found == '45.12.33.4'
    assert [a.split('/')[2] for a in asked] == ['ipv4.icanhazip.com', 'checkip.amazonaws.com', 'api.ipify.org']   # a bad answer is skipped
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'api.ipify.org' not in wizard and 'awg31_public_ipv4 "${DEFAULT_UPLINK:-}"' in wizard
    assert 'DEFAULT_IP="$AWG31_ENDPOINT"' in wizard                                    # given address: nothing is asked


def test_vpn_links_are_what_the_amneziavpn_app_writes():
    import base64
    import json
    import struct
    import sys
    import zlib
    sys.path.insert(0, str(ROOT / 'src'))
    import amnezialink
    conf = ('[Interface]\nPrivateKey = ' + 'A' * 43 + '=\nAddress = 10.77.10.2/32\nDNS = 1.1.1.1, 9.9.9.9\nMTU = 1280\nJc = 4\nJmin = 40\n'
            'Jmax = 70\nS1 = 15\nS2 = 18\nS3 = 20\nS4 = 6\nH1 = 100-200\nH2 = 300-400\nH3 = 500-600\nH4 = 700-800\n'
            'HeaderProtectionKey = ' + 'K' * 43 + '=\nRandomTrailers = on\nDisableCookies = on\n\n'
            '[Peer]\nPublicKey = ' + 'B' * 43 + '=\nPresharedKey = ' + 'C' * 43 + '=\nEndpoint = 203.0.113.5:51820\n'
            'AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n')
    uri = amnezialink.build_vpn_uri(conf, name='phone', server_ip='10.77.10.1', subnet='10.77.10.0/24', client_public_key='D' * 43 + '=')
    body = uri[len('vpn://'):]
    assert '=' not in body and '+' not in body and '/' not in body                      # Base64UrlEncoding | OmitTrailingEquals
    raw = base64.urlsafe_b64decode(body + '=' * (-len(body) % 4))
    size, = struct.unpack('>I', raw[:4])
    data = zlib.decompress(raw[4:])
    assert size == len(data) and amnezialink.q_uncompress(raw) == data                  # qCompress: length, then zlib
    root = json.loads(data)
    # SelfHostedAdminServerConfig, connection-only: no SSH user, password or port.
    assert root['format_version'] == 1 and root['defaultContainer'] == 'amnezia-awg2' and root['hostName'] == '203.0.113.5'
    assert root['dns1'] == '1.1.1.1' and root['dns2'] == '9.9.9.9' and not {'userName', 'password', 'port'} & set(root)
    (container,) = root['containers']
    assert container['container'] == 'amnezia-awg2' and set(container) == {'container', 'awg'}
    awg = container['awg']
    assert awg['protocol_version'] == '3.1' and awg['port'] == '51820' and awg['HeaderProtectionKey'] == 'K' * 43 + '='
    client = json.loads(awg['last_config'])
    for key in ('hostName', 'port', 'client_ip', 'client_priv_key', 'client_pub_key', 'server_pub_key', 'psk_key', 'clientId',
                'allowed_ips', 'mtu', 'persistent_keep_alive', 'config'):
        assert key in client, key
    assert client['port'] == 51820 and client['allowed_ips'] == ['0.0.0.0/0'] and client['RandomTrailers'] == 'on'
    assert amnezialink.q_uncompress(b'{"containers":[]}') == b''                          # plain JSON is not qCompress output
    assert len(uri) < len('vpn://') + len(base64.urlsafe_b64encode(data))                   # and the link is shorter than before


# ------------------------------------------------------------------ profile undo history
import json  # noqa: E402
import pytest  # noqa: E402
from test_v037 import servers, mgr  # noqa: E402,F401  (pytest fixture)


def test_undo_points_are_a_history(servers, monkeypatch):
    state, applied, admin_stub, tmp = servers
    stamps = iter(f'2026120{d}T1000{n:02d}Z' for d in range(1, 10) for n in range(60))
    real = mgr.datetime

    class Clock(real):
        @classmethod
        def now(cls, tz=None):
            return real.strptime(next(stamps), '%Y%m%dT%H%M%SZ').replace(tzinfo=tz)
    monkeypatch.setattr(mgr, 'datetime', Clock)
    base = {'format': 'awg31-profile-v2', 'interface': 'awg0', 'settings': {}}
    for jc in (11, 12, 13):
        mgr.profile_apply('awg1', mgr.profile_parse({**base, 'settings': {'Jc': jc}}), ['obfuscation'], admin_stub)
    mgr.profile_apply('awg1', mgr.profile_parse({**base, 'settings': {'mtu': 1300}}), ['network'], admin_stub)
    info = mgr.profile_undo_info('awg1')
    assert len(info['points']) == 4 and info['undo'] == info['points'][0] and info['undo']['groups'] == ['network']
    assert [p['id'] for p in info['points']] == sorted((p['id'] for p in info['points']), reverse=True)
    # Back to the point before the second import: that import and both later ones are taken back.
    target = info['points'][2]['id']
    result = mgr.profile_undo('awg1', admin_stub, target)
    assert result['undone'] == 3 and state['awg1']['settings']['Jc'] == 11 and state['awg1']['settings']['mtu'] == 1380
    left = mgr.profile_undo_info('awg1')['points']
    assert len(left) == 1 and left[0]['id'] == info['points'][3]['id']                 # older points stay
    with pytest.raises(ValueError, match='не найдена'):
        mgr.profile_undo('awg1', admin_stub, target)
    with pytest.raises(ValueError, match='Неверная'):
        mgr.profile_undo('awg1', admin_stub, '../x')
    # The newest ten are kept.
    for jc in range(20, 32):
        mgr.profile_apply('awg1', mgr.profile_parse({**base, 'settings': {'Jc': jc}}), ['obfuscation'], admin_stub)
    assert len(mgr.profile_undo_info('awg1')['points']) == mgr.UNDO_KEEP == 10


def test_the_undo_point_of_037_joins_the_history(servers):
    state, applied, admin_stub, tmp = servers
    folder = tmp / 'profiles'
    folder.mkdir()
    old = {'at': '2026-12-07T08:57:00Z', 'note': '', 'groups': ['obfuscation'], 'source': 'awg0',
           'profile': mgr.profile_build('awg1', admin_stub)}
    (folder / 'awg1.undo.json').write_text(json.dumps(old))
    info = mgr.profile_undo_info('awg1')
    assert info['undo']['id'] == '20261207T085700Z-000000' and info['undo']['groups'] == ['obfuscation']
    assert not (folder / 'awg1.undo.json').exists() and (folder / 'awg1' / '20261207T085700Z-000000.json').exists()

from test_workflows import ui, token  # noqa: E402,F401  (pytest fixture)


def test_the_tab_lists_earlier_points(ui):
    app, client, calls = ui
    original = app.ctl
    points = [{'id': f'2026120{d}T100000Z-abcdef', 'at': f'2026-12-0{d}T10:00:00Z', 'note': '', 'groups': ['obfuscation'], 'source': 'awg0'}
              for d in (7, 6, 5)]

    def fake(op, data=None):
        if op == 'profile-undo-info':
            return {'undo': points[0], 'points': points} if (data or {}).get('interface') == 'awg1' else {'undo': None, 'points': []}
        if op == 'profile-undo':
            calls.append((op, dict(data))); return {'ok': True, 'undone': 2}
        return original(op, data)
    app.ctl = fake
    page = client.get('/maintenance?tab=profiles')
    history = page.text.split('class="profile-history"')[1].split('</details>')[0]
    assert 'Более ранние точки возврата: 2' in history and history.count('name="point"') == 2
    assert 'value="20261206T100000Z-abcdef"' in history and 'Отменятся последние импорты: 2' in history
    assert 'Отменятся последние импорты: 3' in history
    done = client.post('/servers/awg1/profile/undo', data={'csrf': token(page), 'point': '20261206T100000Z-abcdef'}, follow_redirects=False)
    assert done.status_code == 303 and ('profile-undo', {'interface': 'awg1', 'point': '20261206T100000Z-abcdef'}) in calls
    assert client.post('/servers/awg1/profile/undo', data={'csrf': token(page), 'point': '../x'}).status_code == 422


# ------------------------------------------------------------------ company networks: a second source
from test_password_guards import admin  # noqa: E402,F401  (pytest fixture)
from test_v030 import Reply  # noqa: E402


def test_company_networks_come_from_github_when_ripestat_is_down(admin, monkeypatch, tmp_path):
    module, tmp = admin
    monkeypatch.setenv('AWG31_GEO_DIR', str(tmp_path / 'geo'))
    asked = []

    def opener(request, timeout):
        asked.append(request.full_url)
        if 'stat.ripe.net' in request.full_url: raise OSError('timed out')
        return Reply(b'# AS13238 (YANDEX)\n# YANDEX LLC\n#\n5.45.192.0/18\n77.88.0.0/18\n')
    record = module.geo_fetch('as13238', opener)
    assert record['v4'] == ['5.45.192.0/18', '77.88.0.0/18'] and record['source'] == 'raw.githubusercontent.com'
    assert asked[1] == 'https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/13238/ipv4-aggregated.txt'
    asked.clear()
    module.geo_fetch('ru', lambda request, timeout: asked.append(request.full_url) or (_ for _ in ()).throw(OSError('down'))
                     if 'ipverse' not in request.full_url else Reply(b'5.0.0.0/8\n'))
    assert [u.split('/')[2] for u in asked] == ['stat.ripe.net', 'www.ipdeny.com']           # the third one answered
    assert json.loads((tmp_path / 'geo/ru.json').read_text())['source'] == 'raw.githubusercontent.com'


# ------------------------------------------------------------------ snapshots kept
def test_the_number_of_snapshots_kept(tmp_path, monkeypatch):
    from importlib.machinery import SourceFileLoader
    monkeypatch.setenv('AWG31_SNAPSHOT_ROOT', str(tmp_path))
    tool = SourceFileLoader('awg31snapshot_v038', str(ROOT / 'scripts/awg31-snapshot.py')).load_module()
    assert tool.keep_count() == 5
    backups = tmp_path / 'var/backups'
    for n in range(8):
        item = backups / f'awg31-upgrade.2026120{n}T100000Z-abcd'
        item.mkdir(parents=True)
        (item / 'manifest.json').write_text(json.dumps({'format': 1, 'version': f'0.3{n}.0', 'created': f'2026-12-0{n + 1}T10:00:00+00:00'}))
    tool.main(['keep', '3'])
    assert json.loads((tmp_path / 'var/lib/awg31-panel/snapshots.json').read_text()) == {'keep': 3} and tool.keep_count() == 3
    assert len(tool.snapshots()) == 8                       # nothing is removed when the number is set
    tool.prune()
    assert [x['version'] for x in tool.snapshots()] == ['0.37.0', '0.36.0', '0.35.0']
    with pytest.raises(SystemExit):
        tool.main(['keep', '21'])
    (tmp_path / 'var/lib/awg31-panel/snapshots.json').write_text('{"keep": 99}')
    assert tool.keep_count() == 20                           # a hand-edited file is clamped
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert 'exec python3 "$tool" keep ${2:+"$2"}' in menu


def test_the_manager_sets_the_number(admin, monkeypatch):
    module, tmp = admin
    ran = []
    monkeypatch.setattr(module, 'SNAPSHOT_TOOL', tmp / 'tool.py')
    (tmp / 'tool.py').write_text('')
    monkeypatch.setattr(module.subprocess, 'run', lambda args, **k: ran.append(args[2:]) or
                        __import__('types').SimpleNamespace(returncode=0, stdout='{"keep": 5}', stderr=''))
    assert module.snapshot_keep({}) == {'ok': True, 'keep': 5}
    assert module.snapshot_keep({'keep': 7}) == {'ok': True, 'keep': 7} and ['keep', '7'] in ran
    for bad in (0, 21, '7', True):
        with pytest.raises(ValueError):
            module.snapshot_keep({'keep': bad})


def test_the_panel_sets_the_number(ui):
    app, client, calls = ui
    original = app.ctl

    def fake(op, data=None):
        if op == 'update-status':
            return {'state': {}, 'running': False, 'log': '', 'version': '0.38.0', 'available': True, 'keep': 7,
                    'snapshots': [{'name': 'awg31-upgrade.20261121T100000Z-abcd', 'usable': True, 'version': '0.37.0', 'reason': 'upgrade',
                                   'to': '0.37.1', 'created': '2026-11-21T10:00:00Z'}]}
        if op == 'snapshot-keep':
            calls.append((op, dict(data))); return {'ok': True, 'keep': data['keep']}
        return original(op, data)
    app.ctl = fake
    page = client.get('/maintenance?tab=rollback')
    assert '<option value="7" selected>7</option>' in page.text and 'Хранятся последние снимки: 7.' in page.text
    assert 'action="/maintenance/update/snapshot-keep"' in page.text
    done = client.post('/maintenance/update/snapshot-keep', data={'csrf': token(page), 'keep': '10'}, follow_redirects=False)
    assert done.headers['location'] == '/maintenance?tab=rollback&snapshot=keep&n=10' and ('snapshot-keep', {'keep': 10}) in calls
    assert 'Теперь хранятся последние снимки: 10.' in client.get(done.headers['location']).text
    assert client.post('/maintenance/update/snapshot-keep', data={'csrf': token(page), 'keep': '50'}).status_code == 422


# ------------------------------------------------------------------ the panel's Python on Rocky Linux 9
def _panel_python(tmp_path, pythons, dnf_gives=()):
    """awg31_panel_python with fake interpreters: {name: (major, minor)}; dnf installs dnf_gives."""
    import os
    import subprocess
    fake = tmp_path / 'bin'
    fake.mkdir()
    def interpreter(name, version):
        old = 'exit 1' if version < (3, 11) else 'exit 0'
        (fake / name).write_text(f'#!/bin/sh\ncase "$*" in *version_info*) {old};; *-V*) echo "Python {version[0]}.{version[1]}.0";; esac\nexit 0\n')
        os.chmod(fake / name, 0o755)
    for name, version in pythons.items():
        interpreter(name, version)
    if dnf_gives is not None:
        log = tmp_path / 'dnf.log'
        script = '#!/bin/sh\necho "$*" >> ' + str(log) + '\n' + ''.join(
            f"printf '#!/bin/sh\\nexit 0\\n' > {fake}/{name}\nchmod 755 {fake}/{name}\n" for name in dnf_gives) + 'exit 0\n'
        (fake / 'dnf').write_text(script)
        os.chmod(fake / 'dnf', 0o755)
    tools = tmp_path / 'tools'                       # chmod for the fake dnf, and no real python on the PATH
    tools.mkdir()
    os.symlink('/bin/chmod', tools / 'chmod')
    out = subprocess.run(['/bin/bash', '-c', f'source {ROOT}/scripts/os-support.sh; awg31_panel_python'], capture_output=True, text=True,
                         env={'PATH': f'{fake}:{tools}'})
    installed = (tmp_path / 'dnf.log').read_text() if (tmp_path / 'dnf.log').exists() else ''
    return out.returncode, out.stdout.strip().rsplit('/', 1)[-1], installed


def test_rocky9_gets_python312_for_the_panel(tmp_path):
    (tmp_path / 'a').mkdir(); (tmp_path / 'b').mkdir(); (tmp_path / 'c').mkdir()
    assert _panel_python(tmp_path / 'a', {'python3': (3, 12)}, dnf_gives=None)[:2] == (0, 'python3')        # Ubuntu, Rocky 10
    code, chosen, installed = _panel_python(tmp_path / 'b', {'python3': (3, 9)}, dnf_gives=('python3.12',))
    assert (code, chosen) == (0, 'python3.12') and 'install python3.12 python3.12-pip' in installed      # Rocky 9
    code, chosen, installed = _panel_python(tmp_path / 'c', {'python3': (3, 9)}, dnf_gives=())
    assert (code, chosen) == (1, 'python3')                                                               # nothing newer: old one, flagged


def test_the_update_moves_an_old_environment_and_can_put_it_back():
    upgrade = (ROOT / 'scripts/upgrade-core.sh').read_text()
    aside = upgrade.index('mv "$APP/.venv" "$APP/.venv.old"')
    built = upgrade.index('"$newpy" -m venv "$APP/.venv" &&')
    assert aside < built and '.venv.new' not in upgrade                                    # built at its final path: a venv cannot move
    assert upgrade.index('chgrp -R awgpanel "$APP/.venv" && chmod -R g+rX "$APP/.venv"', built) < upgrade.index("WARNING: the new Python", built)
    failed = upgrade[upgrade.index('else', built):upgrade.index("WARNING: the new Python", built)]
    assert 'mv "$APP/.venv.old" "$APP/.venv"' in failed                                    # a failed build puts the old one back
    assert "import fastapi, uvicorn, qrcode, PIL, multipart, itsdangerous" in upgrade
    restore = upgrade[upgrade.index('restore(){'):upgrade.index('completed=0')]
    assert restore.index('mv "$APP/.venv.old" "$APP/.venv"') < restore.index('awg31-snapshot.py" restore')  # before the snapshot wipes it
    assert upgrade.index('rm -rf "$APP/.venv.old"', upgrade.index('completed=1')) > upgrade.index('completed=1')
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'PANEL_PY="$(awg31_panel_python)"' in wizard and '"$PANEL_PY" -m venv /opt/awg31-panel/.venv' in wizard
    snapshot = (ROOT / 'scripts/awg31-snapshot.py').read_text()
    assert "rel.parts[0].startswith('.venv')" in snapshot                                  # no .venv.old in a snapshot
    smoke = (ROOT / '.github/workflows/smoke-vm.yml').read_text()
    rocky = smoke[smoke.index('- name: rocky9'):smoke.index('- name: ubuntu2604')]
    assert "from_previous: 'yes'" in rocky
    assert "python: ['3.12', '3.14']" in (ROOT / '.github/workflows/deps-audit.yml').read_text()


def test_calculate_sits_on_the_right():
    web = web_source()
    block = web[web.index('<div class="route-preview" data-route-preview hidden>'):]
    block = block[:block.index('</div>\n      </div>')]
    assert block.index('data-route-preview-result') < block.index('data-route-preview-run')        # the result first, the button after it
    css = (ROOT / 'src/md3.css').read_text()
    assert '.route-preview > [data-route-preview-run] {margin-left:auto}' in css
