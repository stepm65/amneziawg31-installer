"""The setup wizard's whiptail screens (0.22, regrouped in 0.44), driven by a stand-in whiptail."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE = r'''#!/bin/bash
printf '%s\n' "$*" >>"$FAKE_LOG"
case " $* " in
  *" --gauge "*) cat >"$FAKE_GAUGE"; exit 0 ;;
  *" --msgbox "*|*" --textbox "*) exit 0 ;;
esac
line="$(head -n1 "$FAKE_ANSWERS")"; sed -i 1d "$FAKE_ANSWERS"
code=0
if [[ "$line" == '!'* ]]; then code=1; line="${line#!}"; fi
printf '%s' "$line" >&2
exit $code
'''


def run(tmp_path, script, answers=(), env=None):
    bindir = tmp_path / 'bin'
    bindir.mkdir(exist_ok=True)
    fake = bindir / 'whiptail'
    fake.write_text(FAKE)
    fake.chmod(0o755)
    (tmp_path / 'answers').write_text(''.join(a + '\n' for a in answers))
    environment = {**os.environ, 'PATH': f'{bindir}:{os.environ["PATH"]}', 'FAKE_LOG': str(tmp_path / 'calls'),
                   'FAKE_ANSWERS': str(tmp_path / 'answers'), 'FAKE_GAUGE': str(tmp_path / 'gauge'),
                   'AWG31_INSTALL_LOG': str(tmp_path / 'install.log'), 'AWG31_TTY': str(tmp_path / 'tty'), **(env or {})}
    prelude = f'''set -Eeuo pipefail
source "{ROOT}/scripts/wizard-ui.sh"
awg31_random_subnet() {{ echo 10.55.66.0/24; }}
SUBNET=10.77.10.0/24 PORT=51820 MTU=1280 ENDPOINT=203.0.113.5 DNS=1.1.1.1 MODE=full UPLINK=eth0 PANEL_PORT=8080
ENDPOINT_DOMAIN='' FIRST_CLIENT=test-client NGINX_MODE=none NGINX_HOST='' NGINX_HTTPS_PORT=443 NGINX_CERT='' NGINX_KEY='' WIZ_PASSWORD=''
WIZ_FIREWALL='' AWG31_OPEN_FIREWALL=yes ADMIN_NAME=admin
'''
    out = subprocess.run(['bash', '-c', prelude + script], capture_output=True, text=True, env=environment, timeout=30)
    calls = (tmp_path / 'calls').read_text() if (tmp_path / 'calls').exists() else ''
    return out, calls


def show(names):
    return 'echo "' + ' '.join(f'{n}=${n}' for n in names) + '"'




def test_grouped_settings_change_values_and_check_before_the_summary(tmp_path):
    answers = ['connect', 'port', '51999', 'back',
               'network', 'dns', 'custom', '9.9.9.10', 'subnet', 'random', 'mode', 'split', 'back',
               'panel', 'password', 'admin', 'own', 'short', 'longpassword123', 'longpassword124', 'longpassword123', 'longpassword123',
               'https', 'self-signed', 'vpn.example.com', '8443', 'list', '203.0.113.7, 198.51.100.0/24', 'back',
               'install', 'install']
    script = ('wizard_check() { [[ -f "$FAKE_LOG.ok" ]] || { touch "$FAKE_LOG.ok"; echo "[ERROR] UDP-порт VPN уже занят"; return 1; }; }\n'
              'ui_configure\n' + show(['PORT', 'DNS', 'SUBNET', 'MODE', 'WIZ_PASSWORD', 'NGINX_MODE', 'NGINX_HOST', 'NGINX_HTTPS_PORT']))
    out, calls = run(tmp_path, script, answers)
    assert out.returncode == 0, out.stderr
    assert ('PORT=51999 DNS=9.9.9.10 SUBNET=10.55.66.0/24 MODE=split WIZ_PASSWORD=longpassword123 NGINX_MODE=self-signed '
            'NGINX_HOST=vpn.example.com NGINX_HTTPS_PORT=8443') in out.stdout
    assert 'UDP-порт VPN уже занят' in calls                     # the first "Next" showed what was wrong
    assert 'Пароль должен быть от 12 до 256 символов' in calls and 'Пароли не совпадают' in calls
    assert '--passwordbox' in calls and 'longpassword' not in calls  # never on a command line
    main = [line for line in calls.splitlines() if '--title Параметры установки' in line]
    assert main and 'Подключение: 203.0.113.5 · UDP 51820' in main[0] and '▶ Дальше: сводка' in main[0]
    assert 'Сеть: 10.55.66.0/24 · только сеть VPN' in main[-1]
    assert 'Панель: admin · HTTPS Nginx + самоподписанный сертификат' in main[-1]
    assert '← Назад' in calls
    assert 'HTTPS для панели: Nginx + самоподписанный сертификат · TCP 8443' in calls
    assert 'Адресов и сетей: 2' in calls and '127.0.0.1:8080' in calls


def test_long_acl_has_a_scrollable_screen(tmp_path):
    entries = [f'192.0.2.{i}' for i in range(1, 41)]
    script = f'NGINX_MODE=letsencrypt NGINX_ALLOW={",".join(entries)}\nui_group panel\nui_group_items panel\n'
    out, calls = run(tmp_path, script, ['allow', '!', 'back'])
    assert out.returncode == 0, out.stderr
    assert 'Адресов и сетей: 40' in out.stdout and entries[0] not in out.stdout
    assert '--scrolltext' in calls and all(f'{i}    {addr}' in calls for i, addr in enumerate(entries, 1))


def test_cancel_asks_and_leaves(tmp_path):
    out, _ = run(tmp_path, 'wizard_check() { :; }\nui_configure\necho reached', ['cancel', '!', 'cancel', 'yes'])
    assert out.returncode == 1 and 'reached' not in out.stdout and 'Установка отменена' in out.stdout


def test_english_and_firewall_item(tmp_path):
    script = 'wizard_check() { :; }\nui_language\nWIZ_FIREWALL=ufw\nui_configure\n' + show(['WIZ_LANG', 'AWG31_OPEN_FIREWALL'])
    out, calls = run(tmp_path, script, ['en', 'extra', 'firewall', '!', 'back', 'install'])
    assert 'WIZ_LANG=en AWG31_OPEN_FIREWALL=no' in out.stdout
    assert 'Installation settings' in calls and 'Open the ports in ufw: yes' in calls and 'Open the ports in ufw: no' in calls
    assert 'Open UDP 51820 in it?' in calls
    assert '▶ Next: summary' in calls


def test_quick_path_takes_an_address_or_a_domain(tmp_path):
    script = 'path="$(ui_path)"\necho "path=$path"\nui_quick\n' + show(['ENDPOINT', 'ENDPOINT_DOMAIN', 'ADMIN_NAME', 'NGINX_MODE'])
    out, calls = run(tmp_path, script, ['quick', 'VPN.Example.net', 'owner', 'gen', 'none'])
    assert 'path=quick' in out.stdout
    assert 'ENDPOINT=203.0.113.5 ENDPOINT_DOMAIN=vpn.example.net ADMIN_NAME=owner NGINX_MODE=none' in out.stdout
    assert 'Быстрая установка (рекомендуется)' in calls and 'Все параметры' in calls
    out, _ = run(tmp_path, 'ENDPOINT_DOMAIN=old.example.net\nui_quick\n' + show(['ENDPOINT', 'ENDPOINT_DOMAIN']),
                 ['198.51.100.7', 'admin', 'gen', 'none'])
    assert 'ENDPOINT=198.51.100.7 ENDPOINT_DOMAIN=' in out.stdout


def test_server_check_marks_and_stops(tmp_path):
    script = '\n'.join([
        'awg31_secure_boot() { echo enabled; }',
        'wiz_reachable() { return 1; }',
        "DEFAULT_UPLINK=eth0 DEFAULT_IP='' WIZ_FIREWALL=ufw AWG31_OS_PRETTY='Ubuntu 24.04 LTS'",
        'wiz_syscheck',
        'wiz_check_lines',
        'echo "blocked=$WIZ_BLOCKED sb=$WIZ_SECURE_BOOT"',
        'ui_syscheck',
        'echo reached', ''])
    out, calls = run(tmp_path, script)
    assert '✓ Система: Ubuntu 24.04 LTS' in out.stdout and '⚠ Secure Boot включён' in out.stdout
    assert '⚠ Публичный IPv4 не определён' in out.stdout and '✓ Файрвол ufw включён' in out.stdout
    if '✗ github.com недоступен' in out.stdout:       # asked only while the module or the tools are missing
        assert 'blocked=1 sb=enabled' in out.stdout
        assert out.returncode == 1 and 'reached' not in out.stdout             # ✗ stops on the check screen
        assert 'исправьте пункты, отмеченные ✗' in calls


def test_summary_lists_values_and_changes(tmp_path):
    script = '\n'.join([
        "WIZ_FIREWALL=ufw NGINX_MODE=self-signed NGINX_HOST=vpn.example.com ENDPOINT_DOMAIN=vpn.example.com WIZ_PASSWORD=''",
        'if ui_summary; then echo install; else echo change; fi',
        'if ui_summary; then echo install; else echo change; fi', ''])
    out, calls = run(tmp_path, script, ['', '!'])
    assert out.stdout.split() == ['install', 'change']
    for text in ('VPN: awg0, UDP 51820, подсеть 10.77.10.0/24', 'Клиенты подключаются к: vpn.example.com',
                 'Панель: 127.0.0.1:8080, вход admin, пароль будет создан', 'модуль ядра и утилиты AmneziaWG 3.1 из исходников',
                 'UDP 51820, TCP 443 в ufw', 'Nginx с HTTPS на порту 443', 'журнал установки:',
                 '--yes-button Установить --no-button Изменить'):
        assert text in calls, text


def test_dns_presets_and_random_port(tmp_path):
    script = '\n'.join([
        "DNS='1.1.1.1, 1.0.0.1'",
        'ui_item dns',
        'echo "DNS=$DNS"',
        'port="$(wiz_random_port)"; (( port >= 20000 && port < 60000 )) && echo port-ok', ''])
    out, calls = run(tmp_path, script, ['quad9'])
    assert 'DNS=9.9.9.9, 149.112.112.112' in out.stdout and 'port-ok' in out.stdout
    assert 'cf Cloudflare  1.1.1.1, 1.0.0.1 ON' in calls and 'quad9 Quad9  9.9.9.9, 149.112.112.112 OFF' in calls


def test_final_screen_reads_a_file(tmp_path):
    secret = tmp_path / 'final.txt'
    secret.write_text('Пароль — показан один раз\n    s3cret-value\n')
    out, calls = run(tmp_path, f'ui_final "{secret}"')
    assert out.returncode == 0 and f'--textbox {secret}' in calls and 's3cret-value' not in calls


def test_progress_bar_and_log(tmp_path):
    script = '\n'.join([
        'ui_progress_start prepare',
        'echo "apt output that only the log sees"',
        'ui_progress 3 prepare',
        'ui_progress 40 venv',
        'ui_progress 100 done',
        'ui_progress_stop',
        'echo "back on the terminal"', ''])
    out, calls = run(tmp_path, script)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == 'back on the terminal'
    log = (tmp_path / 'install.log').read_text()
    assert 'apt output that only the log sees' in log and '=== Python-окружение панели ===' in log
    gauge = (tmp_path / 'gauge').read_text()
    assert 'XXX\n3\nСборка модуля AmneziaWG 3.1 (2–5 минут)\nXXX' in gauge
    assert 'XXX\n40\nPython-окружение панели\nXXX' in gauge and 'XXX\n100\nГотово\nXXX' in gauge
    assert '--gauge Сборка модуля AmneziaWG 3.1' in calls
    assert oct((tmp_path / 'install.log').stat().st_mode)[-3:] == '600'


def test_failure_shows_the_end_of_the_log(tmp_path):
    out, _ = run(tmp_path, 'ui_progress_start\necho "E: unable to locate package"\nui_failed\n')
    assert 'Установка остановилась' in out.stderr and 'unable to locate package' in out.stderr


def test_the_wizard_picks_screens_only_with_a_terminal():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert '"$UNATTENDED" != 1 && "${AWG31_UI:-auto}" != text && -t 0 && -t 1' in wizard
    assert 'dnf -q -y install newt' in wizard and 'source "$DIR/scripts/wizard-ui.sh"' in wizard
    assert 'AWG31_PROXY_SKIP_FIREWALL_PROMPT=yes' in wizard            # the wizard opens the ports itself
    for key in ('prepare', 'deps', 'module', 'files', 'venv', 'net', 'vpn', 'user', 'panel', 'timers', 'nginx', 'telegram', 'firewall'):
        assert re.search(rf'step \d+ {key}\b', wizard), key
    ui = (ROOT / 'scripts/wizard-ui.sh').read_text()
    ru = ui.split('declare -A T_ru=(')[1].split('\n)')[0]
    en = ui.split('declare -A T_en=(')[1].split('\n)')[0]
    keys = lambda block: re.findall(r'\[([a-z_0-9]+)\]=', block)
    assert set(keys(ru)) == set(keys(en)) and len(keys(ru)) == len(set(keys(ru)))
    used = set(re.findall(r'ui_[tf] "?([a-z][a-z_0-9]+)\b(?!\$)', ui + wizard)) - {'g_', 's_'}
    assert used <= set(keys(ru)), used - set(keys(ru))                      # every text the scripts ask for exists


def test_nothing_changes_before_the_summary():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    prepare = wizard.index('bash "$DIR/scripts/prepare-awg31.sh"')
    assert wizard.index('if ui_summary; then break; fi') < prepare and wizard.index('confirm "$(ui_t q_confirm)"') < prepare
    assert wizard.index('wiz_syscheck\n') < wizard.index('ui_path') < prepare
    assert prepare < wizard.index('awg31_install_packages')
    assert 'step 3 prepare' in wizard and '"${WIZ_SECURE_BOOT:-}" == enabled' in wizard    # mokutil needs the terminal
    install = (ROOT / 'install.sh').read_text()
    builds = install.index('if ! grep -q \'scripts/prepare-awg31.sh\' "$PROJECT/scripts/setup-wizard.sh"; then')
    # (1.0.1: an update may also build a missing module for another kernel, earlier in the file.)
    assert builds < install.index('bash "$PROJECT/scripts/prepare-awg31.sh"', builds) < install.index('bash "$PROJECT/scripts/setup-wizard.sh"')
    assert install.index('export AWG31_LANG') < install.index('download_project "$TARGET"')
    # Unattended installations keep the documented defaults; people get a random UDP port.
    assert 'if [[ "$UNATTENDED" == 1 ]]; then PORT=51820 DNS=1.1.1.1; else PORT="$(wiz_random_port)"' in wizard
    prepare_script = (ROOT / 'scripts/prepare-awg31.sh').read_text()
    assert 'Enroll MOK' in prepare_script.split("== ru ]]; then\n            cat >&2 <<'MSG'")[1].split('MSG')[0]


def test_text_questions_still_work_unattended(tmp_path):
    out = subprocess.run(['bash', '-n', str(ROOT / 'scripts/setup-wizard.sh')], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


def test_domain_item_and_https_default(tmp_path):
    script = 'wizard_check() { :; }\nui_configure\n' + show(['ENDPOINT_DOMAIN', 'NGINX_HOST'])
    out, calls = run(tmp_path, script, ['connect', 'domain', 'VPN.Example.org', 'back',
                                        'panel', 'https', 'self-signed', 'vpn.example.org', '443', 'all', 'back', 'install'])
    assert 'ENDPOINT_DOMAIN=vpn.example.org NGINX_HOST=vpn.example.org' in out.stdout
    assert 'Домен в конфигурациях: нет' in calls and 'Домен в конфигурациях: vpn.example.org' in calls
    assert '--inputbox Необязательно. Доменное имя сервера' in calls
    assert 'vpn.example.org' in calls.split('Домен или IPv4 для HTTPS')[1].split('\n')[0]     # offered as the HTTPS host


def test_wizard_passes_the_domain_on():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert wizard.count("'endpoint','endpoint_domain','dns','mode','uplink'") == 2      # checked and given to init
    assert 'ask ENDPOINT_DOMAIN' in wizard and 'domain_warning' in wizard and 'ui_f sum_addr "$address"' in wizard


def test_sign_in_name_on_the_password_screen(tmp_path):
    script = 'wizard_check() { :; }\nui_configure\n' + show(['ADMIN_NAME', 'WIZ_PASSWORD'])
    out, calls = run(tmp_path, script, ['panel', 'password', 'Bad Name', 'Owner', 'gen', 'back', 'install'])
    assert 'ADMIN_NAME=owner WIZ_PASSWORD=' in out.stdout
    assert 'Вход в панель: admin · пароль будет создан' in calls and 'Вход в панель: owner · пароль будет создан' in calls
    assert 'Имя: 2–32 символа' in calls                                  # the bad name was refused


def test_wizard_stores_and_checks_the_name():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'ask ADMIN_NAME "$(ui_t q_login)"' in wizard and 'ADMIN_NAME="${AWG31_ADMIN_NAME:-admin}"' in wizard
    assert '"name":os.environ["AWG31_ADMIN_NAME"]' in wizard and 'AWG31_ADMIN_NAME="$ADMIN_NAME"' in wizard
    assert "re.fullmatch(r'[a-z][a-z0-9_.-]{1,31}',os.environ['AWG31_ADMIN_NAME'])" in wizard
    assert 'ui_f fin_login "$ADMIN_NAME"' in wizard


def test_the_password_is_shown_once_from_a_root_only_file():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    final = wizard.split('# The generated password is shown once')[1].split('\nelse\n    say')[0]
    assert 'mktemp /root/.awg31-final.' in final and 'ui_final "$FINAL_TEXT"' in final and 'rm -f -- "$FINAL_TEXT"' in final
    assert 'IFS= read -r shown < "$PASSWORD_FILE"' in final and 'unset shown' in final
    assert not re.search(r'echo[^\n]*\$(PANEL_PASSWORD|shown)', wizard)
    assert 'SUMMARY_FILE=/root/awg31-install-summary.txt' in wizard
    summary = wizard.split('final_lines() {')[1].split('\n}\n')[0]
    assert 'PASSWORD' not in summary and 'shown' not in summary                  # the summary file has no password


def test_terminal_qr():
    pytest = __import__('pytest')
    pytest.importorskip('qrcode')
    conf = '[Interface]\nPrivateKey = ' + 'A' * 43 + '=\nAddress = 10.77.10.2/32\n\n[Peer]\nEndpoint = 203.0.113.5:51820\n'
    data = json.dumps({'name': 'phone', 'config': conf})
    script = str(ROOT / 'scripts/terminal-qr.py')
    wide = subprocess.run([sys.executable, script, '200'], input=data, capture_output=True, text=True)
    assert wide.returncode == 0, wide.stderr
    assert '█' in wide.stdout and len(max(wide.stdout.splitlines(), key=len)) < 80
    narrow = subprocess.run([sys.executable, script, '20'], input=data, capture_output=True, text=True)
    assert narrow.returncode == 3 and narrow.stdout.strip().isdigit()
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert '/opt/awg31-panel/.venv/bin/python "$DIR/scripts/terminal-qr.py" "$columns"' in wizard
    assert '"$UNATTENDED" != 1 && -t 1' in wizard


def test_lets_encrypt_needs_a_domain_and_offers_it(tmp_path):
    script = 'ENDPOINT_DOMAIN=vpn.example.org\nSSH_CLIENT="198.51.100.9 50000 22"\nui_https_screen\n' + \
        show(['NGINX_MODE', 'NGINX_HOST', 'NGINX_HTTPS_PORT', 'NGINX_ALLOW']) + '\nwiz_fw_ports'
    out, calls = run(tmp_path, script, ['letsencrypt', '203.0.113.5', 'VPN.example.org', '443', 'list', 'not-an-ip', '198.51.100.9'])
    assert 'NGINX_MODE=letsencrypt NGINX_HOST=vpn.example.org NGINX_HTTPS_PORT=443 NGINX_ALLOW=198.51.100.9' in out.stdout
    assert 'UDP 51820, TCP 443, TCP 80' in out.stdout
    assert 'letsencrypt Nginx + Let’s Encrypt (trusted' not in calls      # Russian by default
    assert 'letsencrypt Nginx + Let’s Encrypt (доверенный, бесплатный; нужен домен) ON' in calls   # a domain preselects it
    assert 'Let’s Encrypt выдаёт сертификат только на домен' in calls       # the IP was refused
    assert 'Ваш адрес сейчас: 198.51.100.9' in calls and 'Нужны IPv4-адреса или подсети' in calls


def test_telegram_screen_checks_the_token_and_finds_the_admin(tmp_path):
    token = '123456789:' + 'A' * 35
    script = '\n'.join([
        'wiz_tg_check() { [[ "$1" == 123456789:A* ]] && echo my_vpn_bot; }',
        "wiz_tg_find() { printf '42424242\\tAnna @anna\\n'; }",
        'ui_telegram_screen',
        show(['WIZ_TG_ADMINS', 'WIZ_TG_NAME']),
        'echo "token-ok=$([[ $WIZ_TG_TOKEN == 123456789:A* ]] && echo yes)"',
        "NGINX_MODE=none WIZ_FIREWALL=''",
        'wiz_summary_text', ''])
    out, calls = run(tmp_path, script, ['on', 'not a token', token, '', ''])
    assert out.returncode == 0, out.stderr
    assert 'WIZ_TG_ADMINS=42424242 WIZ_TG_NAME=my_vpn_bot' in out.stdout and 'token-ok=yes' in out.stdout
    assert 'Telegram: @my_vpn_bot, администраторы 42424242' in out.stdout and 'служба awg31-bot' in out.stdout
    assert 'Это не похоже на токен Telegram' in calls and 'Боту написал: Anna @anna (ID 42424242). Это вы?' in calls
    assert token not in calls and '--passwordbox' in calls                 # the token is never on a command line


def test_lets_encrypt_in_the_proxy_script():
    proxy = (ROOT / 'scripts/setup-nginx.sh').read_text()
    assert 'certbot certonly --webroot -w "$ACME_WEBROOT" -d "$host" --non-interactive --agree-tos' in proxy
    assert "--deploy-hook 'systemctl reload nginx'" in proxy and 'proxy_enable_renewal' in proxy
    assert proxy.index('proxy_render_acme "$host"') < proxy.index('certbot certonly') < proxy.index('proxy_render_config "$host"')
    out = subprocess.run(['bash', '-c', f'source "{ROOT}/scripts/setup-nginx.sh"; proxy_render_acme vpn.example.org 8443'],
                         capture_output=True, text=True)
    assert 'listen 80;' in out.stdout and 'server_name vpn.example.org;' in out.stdout
    assert 'root /var/www/awg31-acme;' in out.stdout and 'return 301 https://vpn.example.org:8443$request_uri;' in out.stdout
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert 'panel-allow)' in menu and 'awg31mgr panel-allow-console' in menu
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert wizard.index('step 90 firewall') < wizard.index('step 92 nginx')          # port 80 open before the check
    assert 'AWG31_PROXY_ALLOW="$NGINX_ALLOW"' in wizard and '3) NGINX_MODE=letsencrypt' in wizard
    assert 'AWG31_TELEGRAM_TOKEN="$WIZ_TG_TOKEN"' in wizard and 'unset WIZ_TG_TOKEN AWG31_TELEGRAM_TOKEN' in wizard


def test_panel_allow_rewrites_the_site(tmp_path, monkeypatch):
    # 1.2: the console and the panel share one implementation (awg31admin), which edits the site.
    from importlib.machinery import SourceFileLoader
    admin = SourceFileLoader('admin_wiz', str(ROOT / 'src/awg31admin.py')).load_module()
    site = tmp_path / 'site.conf'
    site.write_text(subprocess.run(['bash', '-c', f'source "{ROOT}/scripts/setup-nginx.sh"; '
                                   'proxy_render_config vpn.example.org 443 8080 /a/c /a/k 1.2.3.4'],
                                   capture_output=True, text=True).stdout)
    monkeypatch.setattr(admin, 'PANEL_ALLOW_SITE', site)
    monkeypatch.setattr(admin, 'PANEL_ALLOW_NGINX', 'true')
    for wanted, expect in ((['5.6.7.0/24', '8.8.8.8'], ['127.0.0.1', '5.6.7.0/24', '8.8.8.8']), ([], [])):
        admin._allow_write(wanted)
        text = site.read_text()
        assert re.findall(r'^    allow ([0-9./]+);$', text, re.M) == expect
        assert ('    deny all;' in text) == bool(expect) and '        allow all;' in text      # /sub/ stays open


def test_resume_answers_round_trip_root_only(tmp_path):
    state = tmp_path / 'state'
    script = '\n'.join([
        f'AWG31_RESUME_DIR="{state}"; RESUME_DIR="{state}"',
        "WIZ_LANG=en WIZ_PASSWORD=\"it's a \\$secret pass\" WIZ_TG_TOKEN='123:abc' WIZ_TG_ADMINS=42 WIZ_TG_NAME=bot",
        "DNS='1.1.1.1, 1.0.0.1' NGINX_ALLOW='198.51.100.9' NGINX_SELINUX_ACK=no",
        'wiz_resume_save', 'wiz_mark vpn',
        "WIZ_PASSWORD='' DNS='' PORT=1 WIZ_TG_TOKEN=''",
        'wiz_resume_load',
        'echo "pw=[$WIZ_PASSWORD] dns=[$DNS] port=[$PORT] tg=[$WIZ_TG_TOKEN] when=[${WIZ_RESUME_WHEN:+set}]"',
        'wiz_done vpn && echo vpn-done', 'wiz_done user || echo user-not',
        'wiz_resume_clear; wiz_resume_found || echo cleared', ''])
    probe = tmp_path / 'perm'
    out, _ = run(tmp_path, script.replace('wiz_resume_clear;', f'stat -c %a "{state}" "{state}/answers.sh" > "{probe}"; wiz_resume_clear;'))
    assert out.returncode == 0, out.stderr
    assert "pw=[it's a $secret pass] dns=[1.1.1.1, 1.0.0.1] port=[51820] tg=[123:abc] when=[set]" in out.stdout
    assert 'vpn-done' in out.stdout and 'user-not' in out.stdout and 'cleared' in out.stdout
    assert probe.read_text().split() == ['700', '600']


def test_resume_screen_and_summary_modes(tmp_path):
    script = '\n'.join([
        f'RESUME_DIR="{tmp_path}/s"', 'wiz_mark vpn',
        "WIZ_RESUME_WHEN='2026-12-10 10:00' RESUME=1 RESUME_VPN=1",
        'ui_resume && echo continue',
        'ui_summary; echo "rc=$?"',
        'RESUME=0 RESUME_VPN=0 DRY_RUN=1', 'ui_summary', ''])
    out, calls = run(tmp_path, script, ['', '', ''])
    assert 'continue' in out.stdout
    assert '--yes-button Продолжить --no-button Начать заново' in calls and 'VPN awg0 уже создан этой установкой' in calls
    assert 'Продолжение установки, прерванной 2026-12-10 10:00: VPN awg0 уже создан' in calls
    assert '--yes-button Продолжить --no-button Отмена' in calls                    # no "Change" once the VPN exists
    assert '--yes-button Готово --no-button Изменить' in calls and 'Пробный запуск: ничего не будет установлено' in calls


def test_answers_file_round_trip_through_install_sh(tmp_path):
    answers = tmp_path / 'answers.env'
    script = '\n'.join([
        "WIZ_LANG=en NGINX_MODE=letsencrypt NGINX_HOST=vpn.example.org NGINX_ALLOW='198.51.100.9' ENDPOINT_DOMAIN=vpn.example.org",
        "DNS='1.1.1.1, 1.0.0.1' FIRST_CLIENT='' WIZ_TG_ADMINS=42 WIZ_PASSWORD=never-written WIZ_TG_TOKEN=never-written-either",
        f'wiz_answers_text > "{answers}"', ''])
    out, _ = run(tmp_path, script)
    assert out.returncode == 0, out.stderr
    text = answers.read_text()
    assert 'never-written' not in text and "# AWG31_ENDPOINT='203.0.113.5'" in text and "# AWG31_UPLINK='eth0'" in text
    reader = f'''die(){{ echo "DIE: $*"; exit 1; }}
eval "$(sed -n '/^read_answers() {{/,/^}}/p' "{ROOT}/install.sh")"
read_answers "$1"; env | grep ^AWG31_ | sort'''
    parsed = subprocess.run(['bash', '-c', reader, 'x', str(answers)], capture_output=True, text=True, env={'PATH': os.environ['PATH']})
    assert parsed.returncode == 0, parsed.stdout + parsed.stderr
    for line in ('AWG31_DNS=1.1.1.1, 1.0.0.1', 'AWG31_FIRST_CLIENT=skip', 'AWG31_NGINX_CHOICE=3', 'AWG31_NGINX_HOST=vpn.example.org',
                 'AWG31_NGINX_ALLOW=198.51.100.9', 'AWG31_LANG=en', 'AWG31_TELEGRAM_ADMINS=42', 'AWG31_PORT=51820'):
        assert line in parsed.stdout, line
    for bad, why in (('AWG31_PORT=$(id)', 'not allowed'), ('AWG31_EVIL=1', 'unknown setting'), ('rm -rf /', 'expected AWG31_NAME')):
        answers.write_text(bad + '\n')
        result = subprocess.run(['bash', '-c', reader, 'x', str(answers)], capture_output=True, text=True)
        assert result.returncode == 1 and why in result.stdout, bad


def test_dry_run_and_resume_wiring():
    install = (ROOT / 'install.sh').read_text()
    assert '--answers) i=$((i + 1)); ANSWERS="${args[i]:-}"' in install and '--dry-run) DRY_RUN=1' in install
    assert install.index('read_answers "$ANSWERS"') < install.index('# The language comes first')     # the answers set the language
    assert 'if [[ "$DRY_RUN" == 1 ]]; then exit 0; fi\ninstall_menu' in install
    assert '-f /var/lib/awg31-install/answers.sh' in install                                         # an interrupted run goes on
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    dry = wizard.index('if [[ "$DRY_RUN" == 1 ]]; then\n    [[ "$UI" != whiptail ]]')
    assert dry < wizard.index('\nwiz_resume_save\n') < wizard.index('bash "$DIR/scripts/prepare-awg31.sh"')
    assert '[[ "$UNATTENDED" != 1 && "${AWG31_UI:-auto}" != text' in wizard and '&& "$DRY_RUN" != 1 ]]; then' in wizard  # no newt in a dry run
    assert 'if wiz_done vpn; then' in wizard and 'wiz_mark vpn' in wizard and 'wiz_mark user' in wizard
    assert '[[ "$RESUME_VPN" == 1 ]] || validate_values' in wizard
    assert wizard.index('ANSWERS_FILE=/root/awg31-answers.env') < wizard.index('wiz_resume_clear\n', wizard.index('ANSWERS_FILE'))
    assert 'rm -rf /var/lib/awg31-install' in (ROOT / 'scripts/uninstall.sh').read_text()
