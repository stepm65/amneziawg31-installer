"""1.0: the promises of docs/STABILITY.md are checked against the code; the final screen names the account once."""
import re
import subprocess
from pathlib import Path
from websource import web_source

ROOT = Path(__file__).resolve().parents[1]


def test_the_metrics_promised_are_the_metrics_served():
    web = web_source()
    body = web[web.index('def render_metrics'):]
    body = body[:body.index('\n\n\n')]
    served = set(re.findall(r'awg31_[a-z_]+', body))
    for page in ('docs/STABILITY.md', 'docs/STABILITY.ru.md'):
        promised = set(re.findall(r'`(awg31_[a-z_]+)`', (ROOT / page).read_text()))
        assert promised == served, (page, promised ^ served)


def test_the_installer_options_promised_exist():
    installer = (ROOT / 'install.sh').read_text()
    for page in ('docs/STABILITY.md', 'docs/STABILITY.ru.md'):
        text = (ROOT / page).read_text()
        options = set(re.findall(r'(?<![a-z-])(--[a-z][a-z-]+)', text))
        assert options >= {'--upgrade', '--doctor', '--uninstall', '--purge', '--allow-downgrade', '--answers', '--dry-run'}
        for option in options:
            assert re.search(rf'^\s+{re.escape(option)}[)=|]', installer, re.M), option


def test_every_console_command_in_the_readme_exists():
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    known = set(re.findall(r'^  ([a-z][a-z0-9-]*)\)', menu, re.M)) | set(re.findall(r'^  ([a-z][a-z0-9-]*)\|', menu, re.M))
    for readme in ('README.md', 'README.ru.md'):
        block = (ROOT / readme).read_text().split('```text\n', 1)[1].split('```', 1)[0]
        listed = set(re.findall(r'^sudo awg31 ([a-z][a-z0-9-]*)', block, re.M))
        assert len(listed) > 20 and listed <= known | {'telegram'}, listed - known


def test_backups_keep_one_format():
    restore = (ROOT / 'scripts/restore-backup.py').read_text()
    admin = (ROOT / 'src/awg31admin.py').read_text()
    assert "manifest.get('format')!='awg31-backup-v1'" in restore and "'format':'awg31-backup-v1'" in admin


def final_screen(with_login):
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    function = 'final_lines() {' + wizard.split('final_lines() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
    script = ('ui_f() { local key=$1; shift; printf "%s:%s" "$key" "$*"; }\nui_t() { printf "%s" "$1"; }\n'
              'L() { printf "%s" "$2"; }\n' + function +
              'PORT=51820 SUBNET=10.77.10.0/24 ENDPOINT=203.0.113.5 PANEL_PORT=8443 NGINX_RESULT=ready NGINX_HOST=vpn.example.com '
              'NGINX_HTTPS_PORT=443 ADMIN_NAME=olga TELEGRAM_RESULT=skipped MODE=full FIREWALL_NOTE=fw\n'
              + ('final_lines\n' if with_login else 'final_lines no\n'))
    return subprocess.run(['bash', '-c', script], capture_output=True, text=True, check=True).stdout


def test_the_final_screen_names_the_account_once():
    assert final_screen(True).count('fin_login:olga') == 1          # the summary file and the terminal
    assert 'fin_login' not in final_screen(False)                    # the window: the name is above, with the password
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    window = wizard.split('# The generated password is shown once', 1)[1].split('ui_final "$FINAL_TEXT"', 1)[0]
    assert 'final_lines no' in window and window.count('ADMIN_NAME') == 2   # once for each kind of password
