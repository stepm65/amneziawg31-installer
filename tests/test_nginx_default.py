"""1.26.3: the welcome page of the Nginx package does not hold port 80 after a clean installation."""
import hashlib
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
PAGE = 'server {\n\tlisten 80 default_server;\n\troot /var/www/html;\n}\n'
ROCKY = """user nginx;
http {
    include /etc/nginx/conf.d/*.conf;

    server {
        listen       80;
        listen       [::]:80;
        server_name  _;
        root         /usr/share/nginx/html;

        # Load configuration files for the default server block.
        include /etc/nginx/default.d/*.conf;

        error_page 404 /404.html;
        location = /404.html {
        }

        error_page 500 502 503 504 /50x.html;
        location = /50x.html {
        }
    }

# Settings for a TLS enabled server.
#
#    server {
#    }
}
"""


def shell(tmp, family, command):
    script = f'source "{ROOT}/scripts/setup-nginx.sh"; NGINX_ETC={tmp}; AWG31_OS_FAMILY={family}; PATH={tmp}/bin:$PATH; moved=(); {command}'
    return subprocess.run(['bash', '-c', script], capture_output=True, text=True, check=False)


@pytest.fixture
def debian(tmp_path):
    for name in ('sites-enabled', 'sites-available', 'bin'): (tmp_path / name).mkdir()
    (tmp_path / 'sites-available/default').write_text(PAGE)
    (tmp_path / 'sites-enabled/default').symlink_to(tmp_path / 'sites-available/default')
    tool = tmp_path / 'bin/dpkg-query'
    tool.write_text(f"#!/bin/sh\necho ' /etc/nginx/nginx.conf 0123'\necho ' /etc/nginx/sites-available/default {hashlib.md5(PAGE.encode()).hexdigest()}'\n"); tool.chmod(0o755)
    return tmp_path


def test_only_the_untouched_page_of_the_package_is_named(debian):
    found = lambda: shell(debian, 'deb', 'proxy_vendor_site').stdout.strip()  # noqa: E731
    site, page = debian / 'sites-enabled/default', debian / 'sites-available/default'
    assert found() == str(site)
    page.with_name('default.awg31-before-ipv6').write_text(PAGE); page.write_text(PAGE + '# our change')
    assert found() == str(site)                                                      # changed by this setup only
    page.with_name('default.awg31-before-ipv6').unlink()
    assert found() == ''                                                             # changed by the administrator
    page.write_text(PAGE); site.unlink(); assert found() == ''                       # switched off already
    site.write_text(PAGE); assert found() == ''                                      # a file of its own, not the link of the package


def test_the_server_inside_nginx_conf(tmp_path):
    conf = tmp_path / 'nginx.conf'; conf.write_text(ROCKY)
    assert shell(tmp_path, 'rpm', 'proxy_vendor_site').stdout.strip() == str(conf)
    assert shell(tmp_path, 'rpm', f'proxy_vendor_block off {conf}').returncode == 0
    text = conf.read_text(); alive = [x for x in text.splitlines() if x.strip() and not x.lstrip().startswith('#')]
    assert alive == ['user nginx;', 'http {', '    include /etc/nginx/conf.d/*.conf;', '}']
    assert shell(tmp_path, 'rpm', 'proxy_vendor_site').stdout.strip() == ''          # nothing more to do
    for changed in (ROCKY.replace('server_name  _;', 'server_name  shop.example;'), ROCKY.replace('/usr/share/nginx/html', '/srv/www'),
                    ROCKY.replace('location = /404.html {', 'location /api {'), ROCKY.split('    server {')[0] + '}\n'):
        conf.write_text(changed)
        assert shell(tmp_path, 'rpm', 'proxy_vendor_site').stdout.strip() == '' and conf.read_text() == changed


def test_a_person_decides_about_an_nginx_that_was_here_before():
    text = (ROOT / 'scripts/setup-nginx.sh').read_text()
    part = text[text.index('vendor_site="$(proxy_vendor_site'):text.index('if [[ "$replace_site" == 1 ]]; then')]
    assert part.index('fresh_nginx') < part.index('PROXY_INTERACTIVE') < part.index('stays on')
    assert text.count('moved+=("$site|$kept")') == 2                                  # goes back when the setup fails


# Port 80 is open only while the certificate is requested.
RENEWAL = '''version = 2.9.0
fullchain = /etc/letsencrypt/live/vpn.example.org/fullchain.pem

[renewalparams]
account = 0123
authenticator = webroot
webroot_path = /var/www/awg31-acme,
renew_hook = systemctl reload nginx
[[webroot_map]]
vpn.example.org = /var/www/awg31-acme
'''


@pytest.fixture
def acme(tmp_path):
    """The script with its own folders, a pretended Nginx (port 80 follows the site) and the hook in place."""
    (tmp_path / 'bin').mkdir(); (tmp_path / 'on').mkdir(); (tmp_path / 'renewal').mkdir()
    site, kept, renewal = tmp_path / 'on/awg31-acme.conf', tmp_path / 'awg31-acme.conf', tmp_path / 'renewal/vpn.example.org.conf'
    hook = tmp_path / 'acme-port.sh'
    hook.write_text((ROOT / 'scripts/acme-port.sh').read_text().replace('ACME_HOOK=/usr/local/libexec/awg31/scripts/acme-port.sh', f'ACME_HOOK={hook}')
                    .replace('{1..20}', '{1..2}').replace('/etc/awg31-panel/firewall.json', str(tmp_path / 'firewall.json')))
    hook.chmod(0o755)
    (tmp_path / 'awg31-firewall.py').write_text(f"open({str(tmp_path / 'sync.log')!r}, 'a').write('sync' + str(__import__('os').path.exists({str(site)!r})) + ' ')")
    (tmp_path / 'firewall.json').write_text('{}')
    for name, text in (('nginx', 'exit 0'), ('systemctl', 'exit 0'), ('curl', f'[ -e {tmp_path}/other ] || printf https://vpn.example.org/'), ('ss', f'[ -e {site} ] && [ ! -e {tmp_path}/busy ] && echo "LISTEN users:((nginx,1))"; exit 0')):
        (tmp_path / 'bin' / name).write_text('#!/bin/sh\n' + text + '\n'); (tmp_path / 'bin' / name).chmod(0o755)
    env = {'PATH': f'{tmp_path}/bin:/usr/bin:/bin', 'AWG31_ACME_SITE': str(site), 'AWG31_ACME_KEPT': str(kept), 'AWG31_ACME_RENEWAL': str(tmp_path / 'renewal')}
    text = subprocess.run(['bash', '-c', f'source "{ROOT}/scripts/setup-nginx.sh"; proxy_render_acme vpn.example.org 443'], capture_output=True, text=True, check=True).stdout
    return dict(site=site, kept=kept, renewal=renewal, hook=hook, text=text, log=tmp_path / 'sync.log', busy=tmp_path / 'busy',
                run=lambda command: subprocess.run(['bash', str(hook), command], env=env, capture_output=True, text=True, check=False))


def test_port_80_opens_for_a_request_and_closes_after_it(acme):
    assert acme['run']('open').returncode == 1                                       # nothing to serve
    acme['kept'].write_text(acme['text'])
    assert acme['run']('open').returncode == 0 and acme['site'].read_text() == acme['text']
    assert acme['run']('close').returncode == 0 and not acme['site'].exists() and acme['kept'].exists()
    assert acme['log'].read_text().split() == ['syncTrue', 'syncFalse']              # the rule of iptables follows
    acme['busy'].with_name('other').touch()
    found = acme['run']('open'); assert found.returncode == 0 and 'another site of Nginx answers' in found.stdout
    acme['busy'].touch()
    assert acme['run']('open').returncode == 1 and not acme['site'].exists()         # another program has the port
    acme['site'].write_text('server { listen 80; }')
    acme['run']('close'); assert acme['site'].exists()                               # not our file


def test_an_older_server_is_moved_to_it_with_its_renewals(acme):
    acme['site'].write_text(acme['text']); acme['renewal'].write_text(RENEWAL)
    assert acme['run']('adopt').returncode == 0
    text = acme['renewal'].read_text()
    assert f"[renewalparams]\npre_hook = {acme['hook']} open\npost_hook = {acme['hook']} close\naccount = 0123\n" in text
    assert text.endswith(RENEWAL.split('account = 0123\n')[1]) and not acme['site'].exists() and acme['kept'].read_text() == acme['text']
    acme['run']('adopt'); assert acme['renewal'].read_text() == text                 # once is enough


@pytest.mark.parametrize('renewal, closed', [
    (RENEWAL.replace('authenticator = webroot', 'authenticator = standalone'), True),    # certbot needs the port itself
    (RENEWAL.replace('account', 'pre_hook = /root/mine\naccount'), False),               # commands of the administrator
    (RENEWAL.replace('webroot_path = /var/www/awg31-acme', 'webroot_path = /srv/www'), False),
    ('', False)])
def test_a_renewal_that_is_not_ours_is_not_broken(acme, renewal, closed):
    acme['site'].write_text(acme['text'])
    if renewal: acme['renewal'].write_text(renewal)
    assert acme['run']('adopt').returncode == 0
    assert acme['site'].exists() is not closed
    assert not renewal or acme['renewal'].read_text() == renewal


def test_the_hook_is_installed_before_it_is_used_and_leaves_with_the_panel():
    for name in ('setup-wizard.sh', 'upgrade-core.sh'):
        assert '"$DIR/scripts/acme-port.sh" /usr/local/libexec/awg31/scripts/acme-port.sh' in (ROOT / 'scripts' / name).read_text()
    core = (ROOT / 'scripts/upgrade-core.sh').read_text()
    assert core.index('"$DIR/scripts/acme-port.sh"') < core.index('acme-port.sh adopt')
    main = (ROOT / 'scripts/setup-nginx.sh').read_text().split('proxy_main() {', 1)[1]
    assert main.index('"$ACME_HOOK" open') < main.index('certbot certonly') < main.index('"$ACME_HOOK" adopt')
    gone = (ROOT / 'scripts/uninstall.sh').read_text()
    assert '/etc/nginx/awg31-acme.conf' in gone and '/etc/letsencrypt/renewal/*.conf' in gone
