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
