"""Regression tests for installer, controller and panel fixes.

Covers the installer allowlist, primary-server obfuscation, numeric input,
password recovery, backups at the archive limit, host metrics without awg0,
client export errors, typed server deletion, I1-I5 generation and local fonts.
No test touches a real interface, systemd, sudo or the system configuration.
"""
import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import time
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

from test_workflows import ui, token  # noqa: F401  (pytest fixture)
from websource import web_source, whole

ROOT = Path(__file__).resolve().parents[1]
ctl = SourceFileLoader('awg31ctl_v093', str(ROOT / 'src' / 'awg31ctl')).load_module()


def load_admin(name='admin_v093'):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'src/awg31admin.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rendered_sudo_commands():
    output = subprocess.run(
        ['bash', '-c', 'source "$1" && awg31_render_sudoers', '_', str(ROOT / 'scripts/sudoers.sh')],
        capture_output=True, text=True, check=True).stdout
    assert output.strip()
    for line in output.splitlines():
        assert line.startswith('awgpanel ALL=(root) NOPASSWD: ')
        commands = line.split('NOPASSWD: ')[1].split(', ')
        assert 1 <= len(commands) <= 64
        assert all(re.fullmatch('/usr/local/sbin/awg31mgr [a-z0-9-]+', command) for command in commands)
    assert '*' not in output and 'ALL=(ALL' not in output
    return set(re.findall(r'/usr/local/sbin/awg31mgr ([a-z-]+)', output))


# --- 2. one sudoers allowlist for every installer ---------------------------

def test_sudoers_allowlist_covers_every_command_the_panel_calls():
    allowed = rendered_sudo_commands()
    web = web_source()
    called = set(re.findall(r"\bctl\(\s*'([a-z-]+)'", web)) | set(re.findall(r"\bcontrol\(\s*request\s*,\s*'([a-z-]+)'", web))
    called.discard('server-')  # dynamic: 'server-' + action
    called.discard('firewall-')
    called |= {'firewall-preview', 'firewall-apply', 'firewall-confirm', 'firewall-revert'}
    called |= {'server-start', 'server-stop', 'server-restart', 'server-delete', 'enable', 'disable', 'delete'}
    assert called <= allowed, sorted(called - allowed)
    # Regression: these were missing after a fresh install.
    assert {'backup-delete', 'backup-policy', 'backup-policy-set'} <= allowed


def test_sudoers_never_exposes_root_only_operations():
    allowed = rendered_sudo_commands()
    assert not allowed & {'init', 'sample-all', 'backup-run', 'password-reset'}
    manager = (ROOT / 'src/awg31mgr').read_text()
    for command in allowed:
        assert f"'{command}'" in manager, command


def test_installers_share_the_allowlist_instead_of_copies():
    for name in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh', 'scripts/resume-panel.sh'):
        script = (ROOT / name).read_text()
        assert 'awg31_install_sudoers' in script, name
        assert 'awgpanel ALL=' not in script, name


# --- 1. primary server obfuscation -------------------------------------------

def test_installer_requests_random_obfuscation_for_awg0():
    script = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'AWG31_GENERATE_PARAMS=1 /usr/local/sbin/awg31ctl init' in script


def test_fresh_obfuscation_is_not_plain_wireguard():
    profile = ctl.fresh_obfuscation()
    headers = [int(profile[key]) for key in ctl.H_KEYS]
    assert len(set(headers)) == 4 and min(headers) > 4
    assert ctl.validate_obfuscation({}, {**profile, 'mtu': 1280})['H1'] == profile['H1']


def test_settings_page_warns_about_static_headers(ui):
    module, client, _ = ui
    original = module.ctl

    def static(op, data=None):
        result = original(op, data)
        if op == 'list':
            result['obfuscation'] = {'H1': '1', 'H2': '2', 'H3': '3', 'H4': '4'}
        return result
    module.ctl = static
    assert 'obf-static-warning' in client.get('/servers/awg0/settings?part=obf').text
    module.ctl = original
    assert 'obf-static-warning' not in client.get('/servers/awg0/settings?part=obf').text


# --- 7. numeric input ---------------------------------------------------------

@pytest.mark.parametrize('bad', ['8_080', '+8080', '８０８０', '80.0', '', '0x50', '999999', '-1'])
def test_ports_reject_non_plain_digits(bad):
    with pytest.raises(ValueError):
        ctl.valid_port(bad)


def test_ports_and_mtu_accept_plain_values():
    assert ctl.valid_port('51820') == 51820 and ctl.valid_port(443) == 443
    assert ctl.valid_mtu(' 1280 ') == 1280
    with pytest.raises(ValueError):
        ctl.valid_mtu('1_280')


@pytest.mark.parametrize('value,ok', [('8080', True), ('8_080', False), ('+8080', False),
                                      ('８０８０', False), ('0', False), ('70000', False)])
def test_installer_number_check(value, ok):
    script = (ROOT / 'scripts/setup-wizard.sh').read_text()
    function = re.search(r'need_number\(\) \{.*?\n\}', script, flags=re.S).group(0)
    run = subprocess.run(['bash', '-c', 'die(){ exit 9; }\n' + function + '\nneed_number port "$1" 1 65535', '_', value],
                         capture_output=True, text=True)
    assert (run.returncode == 0) is ok


# --- 8. password confirmation and console reset ------------------------------

def test_installer_asks_for_the_password_twice():
    script = (ROOT / 'scripts/setup-wizard.sh').read_text()
    ui = (ROOT / 'scripts/wizard-ui.sh').read_text()
    assert 'Повторите пароль' in script and 'Пароли не совпадают' in ui
    assert 'reset-password' in script


def test_console_password_reset(tmp_path, monkeypatch):
    admin = load_admin('admin_reset_v093')
    auth = tmp_path / 'auth.json'
    auth.write_text(json.dumps({'salt': '00' * 16, 'password_hash': 'x', 'session_key': 'S' * 48,
                                'auth_version': 'old'}))
    monkeypatch.setenv('AWG31_AUTH', str(auth))
    monkeypatch.setenv('AWG31_AUDIT', str(tmp_path / 'audit.jsonl'))
    with pytest.raises(ValueError):
        admin.password_reset({'new_password': 'short'})
    assert admin.password_reset({'new_password': 'a-brand-new-password'}) == {'ok': True, 'name': 'admin'}
    stored = json.loads(auth.read_text())
    assert stored['session_key'] == 'S' * 48          # signing key kept
    assert stored['auth_version'] != 'old'            # every session expired
    assert stored['password_hash'] != 'x' and 'a-brand-new-password' not in auth.read_text()
    # The same hash the login form computes.
    import hashlib
    expected = hashlib.scrypt(b'a-brand-new-password', salt=bytes.fromhex(stored['salt']), n=2**14, r=8, p=5, dklen=32)
    assert stored['password_hash'] == expected.hex() and stored['password_cost'] == 5
    assert 'console reset' in (tmp_path / 'audit.jsonl').read_text()


def test_menu_offers_reset_and_keeps_password_off_argv():
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert 'reset-password)' in menu and 'awg31mgr password-reset' in menu
    assert "printf '%s' \"$first\"" in menu and 'password-reset "$' not in menu


# --- 3. backups at the archive limit -----------------------------------------

def test_restore_snapshot_ignores_the_manual_archive_limit():
    script = (ROOT / 'scripts/restore-backup.py').read_text()
    assert 'mod.create_backup(manager, enforce_limit=False)' in script


def test_backup_can_be_created_past_the_limit_only_when_asked(tmp_path, monkeypatch):
    admin = load_admin('admin_limit_v093')
    monkeypatch.setenv('AWG31_BACKUP_DIR', str(tmp_path / 'full'))
    monkeypatch.setenv('AWG31_AUTH', str(tmp_path / 'missing-auth.json'))
    monkeypatch.setenv('AWG31_AUDIT', str(tmp_path / 'audit.jsonl'))
    (tmp_path / 'full').mkdir()
    for index in range(30):
        (tmp_path / 'full' / f'awg31-202611{index % 28 + 1:02}T0000{index:02}Z-{index:010x}.tar.gz').write_bytes(b'x')

    class NoServers:
        @staticmethod
        def interfaces():
            return []
    with pytest.raises(ValueError, match='limit'):
        admin.create_backup(NoServers)
    assert admin.create_backup(NoServers, enforce_limit=False)['ok'] is True


# --- 4. host metrics survive without awg0; deletion needs a typed name --------

def test_host_metrics_work_without_awg0_and_keep_old_history(tmp_path, monkeypatch):
    admin = load_admin('admin_host_v093')
    monkeypatch.setenv('AWG31_ROOT', str(tmp_path))
    assert admin.sample_host_metrics()['ok'] is True      # no awg0 database at all
    assert (tmp_path / 'host.sqlite3').is_file() and not (tmp_path / 'state.sqlite3').exists()
    # Upgrade path: history that older installations kept in state.sqlite3 is carried over once.
    (tmp_path / 'host.sqlite3').unlink()
    with sqlite3.connect(tmp_path / 'state.sqlite3') as legacy:
        legacy.execute(admin._HOST_SCHEMA)
        legacy.execute('INSERT INTO host_samples (measured_at, tcp, udp) VALUES (?,?,?)', (int(time.time()) - 3600, 1, 2))
        legacy.execute('INSERT INTO host_samples (measured_at, tcp, udp) VALUES (?,?,?)', (1234567890, 1, 2))
    assert admin.sample_host_metrics()['ok'] is True
    with sqlite3.connect(tmp_path / 'host.sqlite3') as current:
        # recent legacy row + the new sample; the 2009 row is past the 32-day retention
        assert current.execute('SELECT count(*) FROM host_samples').fetchone()[0] == 2
    assert admin.host_metrics_history({'window': '5m'})['points']


def test_server_delete_form_requires_typing_the_name(ui):
    _, client, calls = ui
    page = client.get('/servers')
    form = re.search(r'<form method="post" action="/server/awg1/delete".*?</form>', page.text, flags=re.S).group(0)
    assert 'type="hidden" name="confirm"' not in form
    assert 'type="text" name="confirm" required' in form and 'pattern="awg1"' in form
    client.post('/server/awg1/delete', data={'csrf': token(page), 'confirm': 'awg1'})
    assert ('server-delete', {'interface': 'awg1', 'confirm': 'awg1', 'password': ''}) in calls


# --- 5. unknown client exports ------------------------------------------------

def test_unknown_client_exports_are_404_not_500(ui):
    module, client, _ = ui
    original = module.ctl

    def missing(op, data=None):
        if op == 'download':
            raise RuntimeError('Клиент не найден')
        return original(op, data)
    module.ctl = missing
    for path in ('/servers/awg0/clients/ghost/download', '/servers/awg0/clients/ghost/qr',
                 '/servers/awg0/clients/ghost/vpn-link', '/servers/awg0/clients/ghost'):
        assert client.get(path).status_code == 404, path


def test_error_pages_carry_an_error_status(ui):
    module, client, _ = ui
    page = client.get('/servers')
    original = module.ctl

    def failing(op, data=None):
        if op == 'server-create':
            raise RuntimeError('UDP port already used by awg0')
        return original(op, data)
    module.ctl = failing
    reply = client.post('/server/create', data={'csrf': token(page), 'interface': 'awg2', 'subnet': '10.9.0.0/24',
                                                'port': '45678', 'mtu': '1280', 'endpoint': 'vpn.example.test',
                                                'dns': '1.1.1.1', 'mode': 'full', 'uplink': 'ens3'})
    assert reply.status_code == 400 and 'UDP-порт уже занят: awg0' in reply.text   # 0.50: in the panel's language


# --- 6. asset versions --------------------------------------------------------

def test_asset_version_follows_file_content(ui):
    module, client, _ = ui
    home = client.get('/').text
    for name in ('panel.css', 'md3.css', 'panel.js'):
        assert f'/assets/{name}?v={module.asset_version(name)}"' in home
        assert re.fullmatch(r'[0-9a-f]{12}', module.asset_version(name))


# --- I1-I5 generation ---------------------------------------------------------

def test_enabling_cps_with_empty_fields_generates_i1():
    result = ctl.validate_i_fields({'i_enabled': '1', **{f'i{n}': '' for n in range(1, 6)}})
    assert result['i_enabled'] == 1 and re.fullmatch(r'<r [0-9]{2,3}>', result['i1'])
    assert all(result[f'i{n}'] == '' for n in range(2, 6))
    # Disabled stays untouched; an explicit value is never replaced.
    assert ctl.validate_i_fields({'i_enabled': '0'})['i1'] == ''
    assert ctl.validate_i_fields({'i_enabled': '1', 'i1': '<r 48>'})['i1'] == '<r 48>'


@pytest.mark.parametrize('preset', ['random', 'dns', 'stun', 'quic'])
def test_cps_presets_pass_the_controller_validator(ui, preset):
    module, client, _ = ui
    assert preset in module.CPS_PRESETS
    reply = client.get('/api/cps/generate', params={'preset': preset})
    assert reply.status_code == 200 and reply.headers['cache-control'] == 'no-store'
    value = reply.json()['value']
    checked = ctl.validate_i_fields({'i_enabled': '1', 'i1': value})
    assert checked['i1'] == value
    # Every other field accepts it too (the per-field button uses "random").
    assert ctl.validate_i_fields({'i_enabled': '1', 'i1': '<r 40>', 'i5': value})['i5'] == value


def test_cps_preset_packets_have_the_documented_shape(ui):
    module, _, _ = ui

    def size(expression):
        total = 0
        for tag in re.findall(r'<([^>]+)>', expression):
            total += len(tag[4:]) // 2 if tag.startswith('b 0x') else int(tag.split()[1])
        return total
    stun = module.cps_value('stun')
    assert stun == '<b 0x000100002112a442><r 12>' and size(stun) == 20           # RFC 5389 header
    assert size(module.cps_value('quic')) == 1200                                # RFC 9000 minimum Initial
    assert module.cps_value('quic').startswith('<b 0xc30000000108><r 8><b 0x0000449e>')
    dns = module.cps_value('dns')
    question = bytes.fromhex(re.search(r'<b 0x([0-9a-f]+)>', dns).group(1))
    assert dns.startswith('<r 2><b 0x0100000100000000000') and question[-4:] == b'\x00\x01\x00\x01'
    labels, position = [], 10
    while question[position]:
        labels.append(question[position + 1:position + 1 + question[position]].decode())
        position += question[position] + 1
    assert '.'.join(labels) in module.CPS_DNS_NAMES


def test_cps_generator_requires_login_and_known_preset(ui):
    module, client, _ = ui
    assert client.get('/api/cps/generate', params={'preset': 'nope'}).status_code == 422
    from fastapi.testclient import TestClient
    assert TestClient(module.app).get('/api/cps/generate').status_code == 401


def test_cps_editor_has_generate_buttons_and_templates(ui):
    _, client, _ = ui
    for path, prefix in (('/servers/awg0/clients', 'new'), ('/servers/awg0/clients/alpha', 'detail')):
        html = client.get(path).text
        for number in range(1, 6):
            assert f'data-cps-generate="{prefix}-i{number}"' in html
            assert f'<textarea id="{prefix}-i{number}" name="i{number}"' in html
        assert f'data-cps-apply="{prefix}-i1"' in html and 'data-cps-preset' in html
        assert all(f'<option value="{name}">' in html for name in ('random', 'dns', 'stun', 'quic'))
    script = (ROOT / 'src/panel.js').read_text()
    assert "'/api/cps/generate?'" in script and 'innerHTML = data' not in script


# --- self-hosted fonts --------------------------------------------------------

FONT_FILES = ('exo-2-latin-wght-normal.woff2', 'exo-2-cyrillic-wght-normal.woff2',
              'jetbrains-mono-latin-wght-normal.woff2', 'jetbrains-mono-cyrillic-wght-normal.woff2')


def test_fonts_are_served_locally_with_a_strict_name_check(ui):
    _, client, _ = ui
    for name in FONT_FILES:
        reply = client.get(f'/assets/fonts/{name}')
        assert reply.status_code == 200 and reply.headers['content-type'] == 'font/woff2'
        assert reply.content[:4] == b'wOF2'
    for bad in ('OFL-Exo2.txt', '..%2Fweb.py', 'missing.woff2', 'EXO.woff2'):
        assert client.get(f'/assets/fonts/{bad}').status_code == 404


def test_css_uses_only_local_fonts_and_csp_allows_them(ui):
    _, client, _ = ui
    css = client.get('/assets/md3.css').text + client.get('/assets/panel.css').text
    for name in FONT_FILES:
        assert f'url("/assets/fonts/{name}")' in css
    assert '--font-ui:"Exo 2"' in css and '--font-mono:"JetBrains Mono"' in css
    assert 'http://' not in css and 'https://' not in css and '@import' not in css
    assert 'U+0400-045F' in css                                       # Cyrillic subset is declared
    policy = client.get('/').headers['Content-Security-Policy']
    assert "font-src 'self'" in policy and "default-src 'none'" in policy


def test_fonts_ship_with_their_licence_and_are_installed():
    fonts = ROOT / 'src/fonts'
    assert {path.name for path in fonts.glob('*.woff2')} == set(FONT_FILES)
    for licence in ('OFL-Exo2.txt', 'OFL-JetBrainsMono.txt'):
        assert 'SIL Open Font License' in (fonts / licence).read_text()
    for name in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh', 'scripts/upgrade-ui.sh'):
        assert '/src/fonts/*' in (ROOT / name).read_text(), name


# --- readable sizes in tables -------------------------------------------------

def test_tables_show_human_readable_sizes(ui):
    module, client, _ = ui
    assert module.human_size(0) == '0 B' and module.human_size(1536) == '1.5 KiB'
    assert module.human_size(901878932) == '860.1 MiB' and module.human_size(None) == '—'
    original = module.ctl

    def busy(op, data=None):
        result = original(op, data)
        if op == 'list':
            result['clients'][0]['stats'] = {'received': 901878932, 'sent': 3354137308, 'handshake': 0}
        return result
    module.ctl = busy
    html = client.get('/servers/awg0/clients').text
    assert '860.1 MiB' in html and '3.1 GiB' in html and '901878932 B' not in html
    assert '1.0 KiB' in client.get('/maintenance?tab=backups').text


def test_dashboard_chart_labels_follow_the_interface_language(ui):
    _, client, _ = ui
    russian = client.get('/').text
    assert 'Сейчас' in russian and '>15м<' in russian
    client.get('/lang/en?next=/')
    english = client.get('/').text
    assert '>Now<' in english and '>15m<' in english and 'Peak: —' in english
    assert 'Сейчас' not in english and '15м' not in english
    assert "'−5m'" in (ROOT / 'src/panel.js').read_text()


# --- genuine QUIC Initial template and large I1 values -----------------------

def load_quic():
    spec = importlib.util.spec_from_file_location('quicinitial_tests', ROOT / 'src/quicinitial.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_builtin_aes_gcm_matches_published_vectors():
    quic = load_quic()
    # FIPS-197 appendix C.1
    assert quic.aes128_encrypt_block(bytes(range(16)), bytes.fromhex('00112233445566778899aabbccddeeff')).hex() == \
        '69c4e0d86a7b0430d8cdb78070b4c55a'
    # GCM specification, test case 2
    assert quic.aes128_gcm_encrypt(bytes(16), bytes(12), bytes(16), b'').hex() == \
        '0388dace60b6a392f328c2b971b2fe78' + 'ab6e47d42cec13bdf53a67b21257bddf'
    # RFC 9001 appendix A.1
    key, iv, hp = quic.client_initial_keys(bytes.fromhex('8394c8f03e515708'))
    assert (key.hex(), iv.hex(), hp.hex()) == ('1f369613dd76d5467730efcbe3b1a22d', 'fa044b2f42a3fd3b46fb255c',
                                               '9f50449e04a0e810283a1e9933adedd2')


def test_quic_initial_has_the_wire_format_of_a_client_initial():
    quic = load_quic()
    packet = quic.build_initial('WWW.Example.com.')
    assert len(packet) == 1200 and packet[0] & 0xf0 == 0xc0          # long header, Initial
    assert packet[1:5] == b'\x00\x00\x00\x01' and packet[5] == 8     # QUIC v1, 8-byte DCID
    assert packet[14:16] == b'\x00\x00'                              # empty SCID and token
    assert int.from_bytes(packet[16:18], 'big') & 0x3fff == 1200 - 18
    assert quic.build_initial('www.example.com') != quic.build_initial('www.example.com')
    for bad in ('localhost', '1.2.3.4', 'a..b', 'exa mple.com', '-a.com', 'a.com;id', 'x' * 120 + '.com', ''):
        with pytest.raises(ValueError):
            quic.build_initial(bad)


def test_quic_initial_decrypts_with_an_independent_implementation():
    aead = pytest.importorskip('cryptography.hazmat.primitives.ciphers.aead')
    ciphers = pytest.importorskip('cryptography.hazmat.primitives.ciphers')
    quic = load_quic()
    for _ in range(20):
        data, key = os.urandom(16), os.urandom(16)
        reference = ciphers.Cipher(ciphers.algorithms.AES(key), ciphers.modes.ECB()).encryptor().update(data)
        assert quic.aes128_encrypt_block(key, data) == reference
    packet = quic.build_initial('www.example.com')
    key, iv, hp = quic.client_initial_keys(packet[6:14])
    mask = ciphers.Cipher(ciphers.algorithms.AES(hp), ciphers.modes.ECB()).encryptor().update(packet[22:38])
    first = packet[0] ^ (mask[0] & 0x0f)
    assert first == 0xc0                                             # 1-byte packet number, reserved bits clear
    number = bytes([packet[18] ^ mask[1]])
    nonce = bytes(a ^ b for a, b in zip(iv, number.rjust(12, b'\x00')))
    plain = aead.AESGCM(key).decrypt(nonce, packet[19:], bytes([first]) + packet[1:18] + number)
    assert plain[:2] == b'\x06\x00'                                  # CRYPTO frame at offset 0
    length = int.from_bytes(plain[2:4], 'big') & 0x3fff
    hello = plain[4:4 + length]
    assert hello[0] == 1 and int.from_bytes(hello[1:4], 'big') == len(hello) - 4   # ClientHello
    assert b'\x00\x0fwww.example.com' in hello and b'\x02h3' in hello and b'\x03\x04' in hello
    assert set(plain[4 + length:]) == {0}                            # PADDING only


def test_quic_clienthello_template_is_offered_and_validated(ui):
    module, client, _ = ui
    assert module.CPS_PRESETS.index('quictls') < module.CPS_PRESETS.index('quic')
    reply = client.get('/api/cps/generate', params={'preset': 'quictls', 'host': 'www.example.com'})
    assert reply.status_code == 200
    value = reply.json()['value']
    assert re.fullmatch(r'<b 0x[0-9a-f]{2400}>', value)
    assert ctl.validate_i_fields({'i_enabled': '1', 'i1': value})['i1'] == value
    bad = client.get('/api/cps/generate', params={'preset': 'quictls', 'host': 'not a host'})
    assert bad.status_code == 422 and 'DNS name' in bad.json()['detail']
    page = client.get('/servers/awg0/clients').text
    assert 'data-cps-host' in page and '<option value="quictls">' in page
    script = (ROOT / 'src/panel.js').read_text()
    assert "preset === 'quictls' ? '&host='" in script


def test_large_captured_packet_is_kept_exactly_and_line_breaks_are_joined():
    captured = '<b 0xc70000000108ce1bf31eec7d93360000449e' + 'ab' * 1182 + '>'      # 1200 bytes, like a real capture
    assert len(captured) == 2406
    kept = ctl.validate_i_fields({'i_enabled': '1', 'i1': captured})
    assert kept['i1'] == captured
    wrapped = captured[:900] + '\r\n' + captured[900:1700] + '\n' + captured[1700:]
    assert ctl.validate_i_fields({'i_enabled': '1', 'i1': wrapped})['i1'] == captured
    five = ctl.validate_i_fields({'i_enabled': '1', **{f'i{n}': captured for n in range(1, 6)}})   # 6000 bytes
    assert all(five[f'i{n}'] == captured for n in range(1, 6))
    with pytest.raises(ValueError, match='8192'):
        ctl.validate_i_fields({'i_enabled': '1', **{f'i{n}': '<b 0x' + 'ab' * 1700 + '>' for n in range(1, 6)}})
    cfg = dict(subnet='10.77.10.0/24', server_ip='10.77.10.1', port=51820, mtu=1280, endpoint='vpn.example.net',
               dns='1.1.1.1', mode='full', uplink='ens3', private_key='a' * 44, public_key='b' * 44,
               header_key='c' * 44, Jc=4, Jmin=10, Jmax=50, S1=20, S2=30, S3=40, S4=50)
    peer = {'name': 'p', 'ip': '10.77.10.2', 'private_key': 'q' * 44, 'public_key': 'p' * 44, 'psk': 'k' * 44,
            'enabled': 1, **kept}
    assert f'\nI1 = {captured}\n' in ctl.client_config(cfg, peer)
    assert 'I1 =' not in ctl.server_config(cfg, [peer])              # client-side only


def test_oversized_qr_is_a_clean_422_and_the_page_explains_it(ui):
    module, client, _ = ui
    original = module.ctl
    huge = '[Interface]\nPrivateKey = TEST_ONLY\nI1 = <b 0x' + 'ab' * 1600 + '>\n'

    def big(op, data=None):
        result = original(op, data)
        if op == 'download':
            result['config'] = huge
        return result
    module.ctl = big
    assert client.get('/servers/awg0/clients/alpha/qr?mode=conf').status_code == 422
    page = client.get('/servers/awg0/clients/alpha')
    assert page.status_code == 200 and 'qr-too-large' in page.text and 'qr?mode=conf"' not in page.text
    assert client.get('/servers/awg0/clients/alpha/download').text == huge
    # The .conf text must be readable without any script: a native <details>, closed by default,
    # never a checkbox whose effect depends on JavaScript or on an inline style the CSP blocks.
    details = re.search(r'<details class="cfgx-config-details" id="cfgx-config-details">(.*?)</details>',
                        page.text, re.S)
    assert details and 'id="cfgx-conf-text"' in details.group(1) and 'TEST_ONLY' in details.group(1)
    assert 'cfgx-config-checkbox' not in page.text and ' style="' not in page.text


def test_every_installer_ships_the_quic_module():
    for name in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh', 'scripts/upgrade-ui.sh'):
        assert 'quicinitial.py' in (ROOT / name).read_text(), name


# --- panel start-up: wait for the port instead of probing once ----------------

WAIT_STUBS = '''#!/bin/sh
case "$0" in
  */systemctl) [ "$1" = "is-failed" ] && [ -f "$STUB_DIR/failed" ] && exit 0; exit 1 ;;
  */journalctl) echo "stub journal: boom"; exit 0 ;;
esac
'''


def run_wait(tmp_path, port, seconds, *, failed=False):
    for name in ('systemctl', 'journalctl'):
        stub = tmp_path / name
        stub.write_text(WAIT_STUBS)
        stub.chmod(0o755)
    if failed:
        (tmp_path / 'failed').write_text('')
    env = {**os.environ, 'PATH': f'{tmp_path}:{os.environ["PATH"]}', 'STUB_DIR': str(tmp_path)}
    started = time.monotonic()
    result = subprocess.run(['bash', '-c', f'source "{ROOT}/scripts/os-support.sh"; awg31_wait_panel {port} {seconds}'],
                            capture_output=True, text=True, env=env, timeout=60)
    return result, time.monotonic() - started


def free_port():
    import socket
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def test_wait_panel_succeeds_when_the_port_opens_a_few_seconds_late(tmp_path):
    import sys
    port = free_port()
    late = subprocess.Popen([sys.executable, '-c', f'''
import time, http.server
time.sleep(3)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{{"ok": true}}')
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", {port}), H).serve_forever()
'''])
    try:
        result, elapsed = run_wait(tmp_path, port, 30)
        assert result.returncode == 0, result.stderr
        assert 2.5 < elapsed < 15                      # it waited, and did not wait for the full timeout
    finally:
        late.kill()


def test_wait_panel_times_out_with_the_service_log(tmp_path):
    result, elapsed = run_wait(tmp_path, free_port(), 3)
    assert result.returncode == 1 and 'stub journal: boom' in result.stderr
    # $SECONDS counts whole seconds: a 3-second deadline ends after 2 to 3 seconds of real time.
    assert 1.5 < elapsed < 10


def test_wait_panel_stops_early_when_the_unit_failed(tmp_path):
    result, elapsed = run_wait(tmp_path, free_port(), 30, failed=True)
    assert result.returncode == 1 and elapsed < 5


def test_no_script_probes_health_once_right_after_a_start():
    for name in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh', 'scripts/upgrade-ui.sh', 'scripts/resume-panel.sh'):
        script = (ROOT / name).read_text()
        assert 'awg31_wait_panel' in script, name
        assert not re.search(r'^sleep 2$', script, flags=re.M), name
        assert '/health" >/dev/null || die' not in script, name


# --- client-to-client switch and site-to-site in split mode -------------------

def p2p_config(**overrides):
    cfg = dict(subnet='10.10.54.0/24', server_ip='10.10.54.1', port=45678, mtu=1380, endpoint='vpn.example.net',
               dns='1.1.1.1', mode='full', uplink='ens3', private_key='a' * 44, public_key='b' * 44,
               header_key='c' * 44, Jc=4, Jmin=10, Jmax=50, S1=20, S2=30, S3=40, S4=50)
    cfg.update(overrides)
    return cfg


def p2p_peer(name, ip, routed='', enabled=1):
    return {'name': name, 'ip': ip, 'private_key': 'q' * 44, 'public_key': (name[0] * 43) + '=', 'psk': 'k' * 44,
            'enabled': enabled, 'routed_subnets': routed}


NET = '10.10.54.0/24'
BETWEEN = f'-i awg0 -o awg0 -s {NET} -d {NET} -j ACCEPT'
ISOLATE = (f'-i awg0 -o awg+ -s {NET} -j DROP', f'-i awg+ -o awg0 -d {NET} -j DROP')
METADATA = f'-i awg0 -s {NET} -d 169.254.0.0/16 -j DROP'


class Chain:
    """Replays the generated PostUp/PostDown lines against an in-memory FORWARD chain."""

    def __init__(self):
        self.rules = []
        self.sysctl = False

    def run(self, config, hook):
        for line in config.splitlines():
            if not line.startswith(hook + ' = '):
                continue
            command = line.split(' = ', 1)[1]
            if command.startswith('sysctl'):
                self.sysctl = True
                continue
            for part in command.split(' || '):                       # "check || insert", "delete || true"
                words = part.replace(' 2>/dev/null', '').split()
                if words == ['true']:
                    break
                assert words[:2] == ['iptables', '-w'], part
                words = words[2:]
                table = 'filter'
                if words[0] == '-t':
                    table, words = words[1], words[2:]
                action, chain, rest = words[0], words[1], words[2:]
                if action == '-I' and rest[0].isdigit():
                    rest = rest[1:]
                rule = (table, chain, ' '.join(rest))
                if action == '-C':
                    if rule in self.rules: break
                    continue
                if action == '-I': self.rules.insert(0, rule); break
                if action == '-A': self.rules.append(rule); break
                if action == '-D':
                    if rule in self.rules: self.rules.remove(rule); break
                    continue

    def forward(self):
        return [rule for table, chain, rule in self.rules if table == 'filter' and chain == 'FORWARD']

    def verdict(self, iface_in, iface_out, source, destination):
        """First matching rule wins, like the kernel; None means the chain policy decides."""
        import ipaddress
        for rule in self.forward():
            words = rule.split()
            options = dict(zip(words[0::2], words[1::2]))
            def interface(pattern, name):
                return name.startswith(pattern[:-1]) if pattern.endswith('+') else pattern == name
            if '-i' in options and not interface(options['-i'], iface_in): continue
            if '-o' in options and not interface(options['-o'], iface_out): continue
            if '-s' in options and ipaddress.ip_address(source) not in ipaddress.ip_network(options['-s']): continue
            if '-d' in options and ipaddress.ip_address(destination) not in ipaddress.ip_network(options['-d']): continue
            if '-m' in options: continue                              # conntrack return traffic: not modelled
            return options['-j']
        return None


def test_client_to_client_allowed_is_an_explicit_rule():
    chain = Chain()
    chain.run(ctl.server_config(p2p_config(client_to_client='on'), []), 'PostUp')
    assert BETWEEN in chain.forward() and not set(ISOLATE) & set(chain.forward())
    assert chain.verdict('awg0', 'awg0', '10.10.54.2', '10.10.54.3') == 'ACCEPT'


def test_isolation_covers_this_server_and_the_other_servers():
    chain = Chain()
    chain.run(ctl.server_config(p2p_config(client_to_client='off'), []), 'PostUp')
    assert chain.verdict('awg0', 'awg0', '10.10.54.2', '10.10.54.3') == 'DROP'      # same server
    assert chain.verdict('awg0', 'awg1', '10.10.54.2', '10.77.20.2') == 'DROP'      # to another server's client
    assert chain.verdict('awg1', 'awg0', '10.77.20.2', '10.10.54.2') == 'DROP'      # from another server's client
    assert chain.verdict('awg0', 'ens3', '10.10.54.2', '93.184.216.34') == 'ACCEPT'  # internet still works
    assert chain.verdict('ens3', 'awg0', '93.184.216.34', '10.10.54.2') is None      # only the stateful rule applies


def test_existing_servers_keep_their_behaviour_without_the_setting():
    full, split = Chain(), Chain()
    full.run(ctl.server_config(p2p_config(mode='full'), []), 'PostUp')
    split.run(ctl.server_config(p2p_config(mode='split'), []), 'PostUp')
    assert full.verdict('awg0', 'awg0', '10.10.54.2', '10.10.54.3') == 'ACCEPT'
    assert split.verdict('awg0', 'awg0', '10.10.54.2', '10.10.54.3') == 'DROP'


def test_switching_states_and_stopping_leaves_no_rules_behind():
    chain = Chain()
    on = ctl.server_config(p2p_config(client_to_client='on'), [])
    off = ctl.server_config(p2p_config(client_to_client='off', private_access='off'), [])
    legacy = f'-i awg0 -o awg0 -s {NET} -d {NET} -j DROP'             # left by the previous release
    chain.rules.append(('filter', 'FORWARD', legacy))
    chain.run(on, 'PostUp')
    assert legacy not in chain.forward()
    chain.run(off, 'PostUp')                                          # worst case: the old PostDown never ran
    assert BETWEEN not in chain.forward() and set(ISOLATE) <= set(chain.forward())
    chain.run(on, 'PostUp')
    assert not set(ISOLATE) & set(chain.forward()) and not any('10.0.0.0/8' in r for r in chain.forward())
    chain.run(on, 'PostUp')                                           # running twice does not duplicate rules
    assert len(chain.forward()) == len(set(chain.forward()))
    chain.run(on, 'PostDown')
    assert chain.rules == []


def test_metadata_service_is_always_closed_to_clients():
    for overrides in ({}, {'client_to_client': 'off'}, {'mode': 'split'}, {'private_access': 'on'}):
        chain = Chain()
        chain.run(ctl.server_config(p2p_config(**overrides), []), 'PostUp')
        assert METADATA in chain.forward(), overrides
        assert chain.verdict('awg0', 'ens3', '10.10.54.2', '169.254.169.254') == 'DROP', overrides


def test_private_networks_behind_the_server_are_closed_only_on_request():
    opened, closed = Chain(), Chain()
    opened.run(ctl.server_config(p2p_config(), []), 'PostUp')
    closed.run(ctl.server_config(p2p_config(private_access='off'), []), 'PostUp')
    for destination in ('10.0.0.5', '172.16.4.4', '192.168.1.1'):
        assert opened.verdict('awg0', 'ens3', '10.10.54.2', destination) == 'ACCEPT'
        assert closed.verdict('awg0', 'ens3', '10.10.54.2', destination) == 'DROP'
    assert closed.verdict('awg0', 'ens3', '10.10.54.2', '93.184.216.34') == 'ACCEPT'
    assert '10.0.0.0/8' not in ctl.server_config(p2p_config(mode='split', private_access='off'), [])   # no uplink in split


def test_networks_behind_a_client_work_in_every_state():
    router = p2p_peer('router', '10.10.54.2', '10.10.11.0/24')
    for overrides in ({}, {'client_to_client': 'off'}, {'client_to_client': 'off', 'private_access': 'off'}):
        chain = Chain()
        # Rules added earlier at run time must not end up below the isolation rules.
        chain.rules.append(('filter', 'FORWARD', '-i awg0 -o awg0 -d 10.10.11.0/24 -j ACCEPT'))
        chain.run(ctl.server_config(p2p_config(**overrides), [router]), 'PostUp')
        assert chain.verdict('awg0', 'awg0', '10.10.54.3', '10.10.11.7') == 'ACCEPT', overrides
        assert chain.verdict('awg0', 'awg0', '10.10.11.7', '10.10.54.3') == 'ACCEPT', overrides
        chain.run(ctl.server_config(p2p_config(**overrides), [router]), 'PostDown')
        assert chain.rules == [], overrides


def test_split_mode_turns_forwarding_on_only_when_it_is_needed():
    def forwarding(config):
        chain = Chain(); chain.run(config, 'PostUp'); return chain.sysctl
    assert not forwarding(ctl.server_config(p2p_config(mode='split', client_to_client='off'), []))
    assert forwarding(ctl.server_config(p2p_config(mode='split', client_to_client='on'), []))
    router = p2p_peer('router', '10.10.54.2', '10.10.11.0/24')
    assert forwarding(ctl.server_config(p2p_config(mode='split', client_to_client='off'), [router]))


def test_ipv6_block_adds_the_default_route_only_when_enabled():
    laptop = p2p_peer('laptop', '10.10.54.3')
    assert 'AllowedIPs = 0.0.0.0/0\n' in ctl.client_config(p2p_config(), laptop)
    assert 'AllowedIPs = 0.0.0.0/0, ::/0\n' in ctl.client_config(p2p_config(ipv6_block='on'), laptop)
    assert '::/0' not in ctl.client_config(p2p_config(mode='split', ipv6_block='on'), laptop)
    assert '::/0' not in ctl.server_config(p2p_config(ipv6_block='on'), [laptop])


def test_obfuscation_headers_use_the_whole_range_above_wireguard_types():
    seen = set()
    for _ in range(200):
        profile = ctl.fresh_obfuscation()
        headers = [int(profile[key]) for key in ctl.H_KEYS]
        assert len(set(headers)) == 4 and all(5 <= value < 2**31 for value in headers)
        seen.update(headers)
    assert max(seen) > 2_500_000                                     # no longer squeezed into a narrow band
    assert "ctl('obfuscation-generate'" in web_source()
    assert 'range(10000, 2500000)' not in web_source()


def test_client_networks_live_on_the_server_and_in_other_split_clients():
    router = p2p_peer('router', '10.10.54.2', '10.10.11.0/24, 10.10.20.0/24, 10.10.7.0/24')
    laptop = p2p_peer('laptop', '10.10.54.3')
    guest = p2p_peer('guest', '10.10.54.4', '172.16.9.0/24', enabled=0)
    peers = [router, laptop, guest]
    server = ctl.server_config(p2p_config(), peers)
    assert 'AllowedIPs = 10.10.54.2/32, 10.10.11.0/24, 10.10.20.0/24, 10.10.7.0/24' in server
    # Full tunnel: 0.0.0.0/0 already covers every LAN; a client never lists its own networks.
    assert 'AllowedIPs = 0.0.0.0/0\n' in ctl.client_config(p2p_config(), router, peers)
    assert 'AllowedIPs = 0.0.0.0/0\n' in ctl.client_config(p2p_config(), laptop, peers)
    split = p2p_config(mode='split')
    assert 'AllowedIPs = 10.10.54.0/24\n' in ctl.client_config(split, router, peers)               # own LANs excluded
    assert 'AllowedIPs = 10.10.54.0/24, 10.10.11.0/24, 10.10.20.0/24, 10.10.7.0/24\n' in ctl.client_config(split, laptop, peers)
    assert '172.16.9.0/24' not in ctl.client_config(split, laptop, peers)                          # disabled peer
    assert 'Address = 10.10.54.3/32' in ctl.client_config(split, laptop, peers)


def test_settings_form_offers_the_client_to_client_switch(ui):
    module, client, calls = ui
    page = client.get('/servers/awg0/settings?part=access')
    assert '<select id="client-to-client" name="client_to_client">' in page.text
    assert '<option value="on" selected>' in page.text
    client.post('/servers/awg0/settings', data={'csrf': token(page), 'endpoint': 'vpn.example.test', 'port': '45678',
                                                'mtu': '1380', 'dns': '1.1.1.1', 'client_to_client': 'off'})
    sent = [data for op, data in calls if op == 'settings'][-1]
    assert sent['client_to_client'] == 'off' and sent['interface'] == 'awg0'


# --- second audit round: sessions, stale configurations, profiles, installer --

def test_logout_revokes_every_issued_cookie(tmp_path, monkeypatch):
    admin = load_admin('admin_logout')
    auth = tmp_path / 'auth.json'
    auth.write_text(json.dumps({'salt': '00' * 16, 'password_hash': 'x', 'session_key': 'S' * 48, 'auth_version': 'v1'}))
    monkeypatch.setenv('AWG31_AUTH', str(auth))
    monkeypatch.setenv('AWG31_AUDIT', str(tmp_path / 'audit.jsonl'))
    assert admin.session_revoke() == {'ok': True}
    stored = json.loads(auth.read_text())
    assert stored['auth_version'] != 'v1' and stored['password_hash'] == 'x' and stored['session_key'] == 'S' * 48
    assert '"logout"' in (tmp_path / 'audit.jsonl').read_text()


def test_panel_logout_ends_this_session_and_its_copies(ui):
    module, client, calls = ui
    from fastapi.testclient import TestClient
    stolen = TestClient(module.app, follow_redirects=False)
    stolen.cookies.update(dict(client.cookies))
    assert stolen.get('/servers').status_code == 200
    other = TestClient(module.app, follow_redirects=False)
    assert other.post('/login', data={'password': 'correct-test-password'}).status_code == 303
    client.get('/logout')
    assert ('session-revoke', {}) not in calls                # 0.24: only this sign-in ends
    assert stolen.get('/servers').status_code == 303         # the copied cookie is dead
    assert other.get('/servers').status_code == 200          # another sign-in is not
    saved = [d for op, d in calls if op == 'session-save'][-1]
    assert len(saved['sessions']) == 1 and saved['ended'] == 'admin: logout'
    assert all('sid' not in json.dumps(e) and len(e['hash']) == 64 for e in saved['sessions'])
    calls.clear()
    TestClient(module.app, follow_redirects=False).get('/logout')
    assert not [op for op, _ in calls if op == 'session-save']   # an anonymous request ends nothing


def test_login_rate_limit_table_evicts_idle_entries_not_everyone(ui):
    module, client, _ = ui
    import time as clock
    now = clock.monotonic()
    module.login_attempts.clear()
    module.login_attempts['203.0.113.9'] = [now] * 5                       # an address being limited right now
    for index in range(5000):
        module.login_attempts[f'198.51.{index // 250}.{index % 250}'] = [now - 900]   # long idle
    reply = client.post('/login', data={'password': 'wrong-password'})
    assert reply.status_code == 200
    assert len(module.login_attempts['203.0.113.9']) == 5 and len(module.login_attempts) <= 4097
    module.login_attempts.clear()


def test_stale_configuration_is_tracked_from_the_moment_of_export(tmp_path, monkeypatch):
    monkeypatch.setattr(ctl, 'DB', tmp_path / 'state.sqlite3')
    monkeypatch.setattr(ctl, 'CONF', tmp_path / 'awg0.conf')
    monkeypatch.setattr(ctl, 'live_stats', lambda: {})
    monkeypatch.setattr(ctl.subprocess, 'run', lambda *a, **k: type('P', (), {'returncode': 1, 'stdout': '', 'stderr': ''})())
    import sys
    from io import StringIO
    con = ctl.get_conn(True)
    ctl.put_settings(con, {**p2p_config(mode='split'), **ctl.fresh_obfuscation()})
    for name, ip in (('laptop', '10.10.54.3'), ('router', '10.10.54.2')):
        con.execute('INSERT INTO clients (name,ip,private_key,public_key,psk,enabled,created_at) VALUES (?,?,?,?,?,?,?)',
                    (name, ip, 'x' * 44, name[0] * 43 + '=', 'z' * 44, 1, 'now'))
    con.commit()

    def stale():
        return {c['name']: c['config_stale'] for c in ctl.get_status(con, True)['clients']}

    def download(name, mark):
        monkeypatch.setattr(sys, 'stdin', StringIO(json.dumps({'name': name, 'mark': mark})))
        return ctl.clients_action(con, 'download')['config']
    assert stale() == {'laptop': False, 'router': False}          # never handed out: nothing to be stale
    download('laptop', False)                                     # opening the page is not an export
    assert con.execute("SELECT exported_hash FROM clients WHERE name='laptop'").fetchone()[0] == ''
    first = download('laptop', True)
    assert stale()['laptop'] is False
    con.execute("UPDATE clients SET routed_subnets='10.10.11.0/24' WHERE name='router'")   # a LAN appears behind the router
    con.commit()
    assert stale() == {'laptop': True, 'router': False}           # only the laptop's AllowedIPs changed
    assert download('laptop', True) != first and stale()['laptop'] is False
    con.close()


def test_clients_table_shows_the_stale_badge_and_exports_are_marked(ui):
    module, client, calls = ui
    original = module.ctl

    def with_stale(op, data=None):
        result = original(op, data)
        if op == 'list':
            result['clients'][0]['config_stale'] = True
        return result
    module.ctl = with_stale
    assert 'class="config-stale"' in client.get('/servers/awg0/clients').text
    module.ctl = original
    assert 'class="config-stale"' not in client.get('/servers/awg0/clients').text
    calls.clear()
    client.get('/servers/awg0/clients/alpha')                                  # viewing
    assert [d.get('mark') for op, d in calls if op == 'download'] == [None]
    calls.clear()
    client.get('/servers/awg0/clients/alpha/download')                         # taking the file
    assert [d.get('mark') for op, d in calls if op == 'download'] == [True]


def test_settings_show_the_right_switches_for_each_mode(ui):
    module, client, calls = ui
    full = client.get('/servers/awg0/settings?part=access').text
    for name in ('client_to_client', 'private_access', 'ipv6_block'):
        assert f'name="{name}"' in full
    original = module.ctl

    def split(op, data=None):
        result = original(op, data)
        if op == 'list': result['mode'] = 'split'
        return result
    module.ctl = split
    page = client.get('/servers/awg0/settings?part=access')
    assert 'name="client_to_client"' in page.text and 'name="private_access"' not in page.text
    module.ctl = original
    client.post('/servers/awg0/settings', data={'csrf': token(page), 'endpoint': 'vpn.example.test', 'port': '45678',
                                                'mtu': '1380', 'dns': '1.1.1.1', 'private_access': 'off', 'ipv6_block': 'on'})
    sent = [data for op, data in calls if op == 'settings'][-1]
    assert sent['private_access'] == 'off' and sent['ipv6_block'] == 'on'


def test_profile_carries_the_switches_and_old_profiles_still_import():
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert "OPTIONAL_PROFILE = ('client_to_client', 'private_access', 'ipv6_block', 'host_access', 'mss_clamp', 'endpoint_domain', 'use_domain')" in manager
    # 0.37: a profile may carry only some groups; old v1 profiles (without the switches) still import.
    assert "PROFILE_FORMATS = ('awg31-profile-v1', 'awg31-profile-v2')" in manager
    assert 'not set(settings) <= PROFILE_KEYS' in manager and 'set(OPTIONAL_PROFILE) <= PROFILE_KEYS' not in manager
    assert "'session-revoke'" in manager and "'obfuscation-generate'" in manager


def test_restore_never_brings_back_an_old_password():
    script = (ROOT / 'scripts/restore-backup.py').read_text()
    guard = script.index("if AUTH.exists():\n        desired.pop('auth/auth.json')")
    assert guard < script.index('stop_services()\n        if full:')


def test_nginx_site_has_hsts_login_limit_and_optional_allow_list():
    def render(allow=''):
        return subprocess.run(['bash', '-c', 'source "$1"; proxy_render_config vpn.example.net 443 8080 /c.pem /k.pem "$2"',
                               '_', str(ROOT / 'scripts/setup-nginx.sh'), allow], capture_output=True, text=True, check=True).stdout
    site = render()
    assert 'add_header Strict-Transport-Security "max-age=31536000" always;' in site
    assert 'limit_req_zone $binary_remote_addr zone=awg31_login:10m rate=10r/m;' in site
    assert re.search(r'location = /login \{\s+limit_req zone=awg31_login burst=5 nodelay;', site)
    assert 'deny all' not in site and 'allow ' not in site.replace('        allow all;\n', '')
    limited = render('203.0.113.7, 198.51.100.0/24')
    assert limited.index('allow 127.0.0.1;') < limited.index('allow 203.0.113.7;') < limited.index('allow 198.51.100.0/24;') < limited.index('deny all;')
    def valid(value):
        return subprocess.run(['bash', '-c', 'source "$1"; proxy_validate_allow "$2"', '_',
                               str(ROOT / 'scripts/setup-nginx.sh'), value], capture_output=True, text=True).returncode == 0
    assert valid('') and valid('203.0.113.7,198.51.100.0/24') and not valid('203.0.113.7; include /etc/passwd') and not valid('2001:db8::/32')


def wizard_function(name):
    script = (ROOT / 'scripts/setup-wizard.sh').read_text()
    return re.search(r'^%s\(\) \{.*?^\}' % name, script, flags=re.S | re.M).group(0)


def test_unattended_wizard_takes_environment_values_and_never_reads_the_terminal():
    code = wizard_function('ask') + '\n' + wizard_function('confirm') + '''
ask PORT 'UDP port' 51820; ask MTU 'MTU' 1280
confirm 'Proceed? [y/N]:' && echo "PORT=$PORT MTU=$MTU confirmed"'''
    env = {**os.environ, 'UNATTENDED': '1', 'AWG31_PORT': '45678'}
    result = subprocess.run(['bash', '-c', code], capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=10)
    assert result.returncode == 0 and 'PORT=45678 MTU=1280 confirmed' in result.stdout
    interactive = subprocess.run(['bash', '-c', code], capture_output=True, text=True, input='\n\nn\n',
                                 env={**os.environ, 'UNATTENDED': '0', 'AWG31_PORT': '45678'}, timeout=10)
    assert 'confirmed' not in interactive.stdout          # typed "n"; environment presets are ignored when asking
    yes_default = wizard_function('confirm') + "\nconfirm 'Open? [Y/n]:' yes_default && echo opened"
    assert 'opened' in subprocess.run(['bash', '-c', yes_default], capture_output=True, text=True, input='\n',
                                      env={**os.environ, 'UNATTENDED': '0'}, timeout=10).stdout


def test_installer_states_downgrade_guard_and_new_modes_are_present():
    script = (ROOT / 'install.sh').read_text()
    assert '-f /etc/systemd/system/awg31-panel.service && -f /etc/awg31-panel/auth.json' in script   # "complete" needs both
    assert 'installing over them' in script and '--uninstall --purge' in script
    assert '--allow-downgrade' in script and 'sort -V' in script
    assert 'install -o root -g root -m 755 "$PROJECT/install.sh" /usr/local/libexec/awg31/install.sh' in script
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'for rule in "$PORT/udp"' in wizard and 'ufw allow "$rule"' in wizard and 'firewall-cmd --permanent --add-port="$rule"' in wizard
    upgrade = (ROOT / 'scripts/upgrade-core.sh').read_text()
    assert 'pip" install --disable-pip-version-check --quiet --upgrade -r "$APP/requirements.txt"' in upgrade
    assert 'linux-headers-$flavour' in (ROOT / 'scripts/os-support.sh').read_text()
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert '  port)' in menu and '  uninstall)' in menu
    uninstall = (ROOT / 'scripts/uninstall.sh').read_text()
    assert 'Type $word to continue' in uninstall and 'rm -rf /var/lib/awg31-panel' in uninstall
    assert uninstall.index('if ((PURGE)); then\n    say \'Deleting VPN data\'') > uninstall.index("say 'Removing program files'")


def test_ci_lints_shell_and_python():
    workflow = (ROOT / '.github/workflows/test.yml').read_text()
    assert 'shellcheck -s bash -S warning install.sh scripts/*.sh scripts/awg31-menu' in workflow
    assert 'python3 -m ruff check' in workflow and 'select = ["E9", "F"]' in (ROOT / 'ruff.toml').read_text()


def test_no_function_is_defined_twice():
    # A second definition silently replaces the first (0.42 found duration_text that way).
    import ast
    from collections import Counter
    split = {'src/web.py': 'web', 'src/awg31ctl': 'ctl', 'src/awg31admin.py': 'admin'}
    for name in ('src/web.py', 'src/awg31ctl', 'src/awg31mgr', 'src/awg31admin.py', 'src/awg31bot.py', 'src/awg31client.py'):
        tree = ast.parse(whole(split[name]) if name in split else (ROOT / name).read_text())   # 1.0.3: with its parts
        seen = Counter(node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
        assert not {k: v for k, v in seen.items() if v > 1}, name


def test_no_grep_q_at_the_end_of_a_pipe_under_pipefail():
    # 0.46.3: `dkms status | grep -q KERNEL` failed on a server with two kernels: grep -q exits at the first
    # match, dkms gets SIGPIPE writing the second line, and pipefail turns that into a failed pipeline.
    import re
    offenders = []
    for path in [ROOT / 'install.sh', ROOT / 'scripts/awg31-menu', *sorted((ROOT / 'scripts').glob('*.sh'))]:
        text = path.read_text()
        if 'pipefail' not in text and path.name not in ('wizard-ui.sh', 'os-support.sh', 'sudoers.sh', 'public-ip.sh'):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if '<<<' in line or line.lstrip().startswith('#'):
                continue
            if re.search(r'\|\s*grep\s+(-[A-Za-z]*q[A-Za-z]*\s)', line):
                offenders.append(f'{path.name}:{number}: {line.strip()}')
    assert not offenders, '\n'.join(offenders)
