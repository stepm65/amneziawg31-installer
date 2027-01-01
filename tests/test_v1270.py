"""1.27: the certificate that was not renewed, and the state of the protection in the overview."""
import json
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from test_workflows import token, ui  # noqa: F401,E402

DAY = 86400


@pytest.fixture
def admin(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location('awg31admin_v1270', ROOT / 'src/awg31admin.py'); module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    site = tmp_path / 'panel.conf'
    monkeypatch.setenv('AWG31_NGINX_SITE', str(site)); monkeypatch.setenv('AWG31_CERT_STATE', str(tmp_path / 'cert.json'))
    said = []
    monkeypatch.setattr(module, 'audit', lambda entry: said.append((entry['event'], entry['target'])))
    def serve(path='/etc/letsencrypt/live/vpn.example.org/fullchain.pem'): site.write_text(f'server {{\n    server_name vpn.example.org;\n    ssl_certificate {path};\n}}\n')
    return types.SimpleNamespace(module=module, said=said, serve=serve, site=site, tmp=tmp_path)


def test_a_real_certificate_is_read(admin):
    pem = admin.tmp / 'own.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365', '-subj', '/CN=vpn.example.org', '-keyout', str(admin.tmp / 'k.pem'), '-out', str(pem)], check=True, capture_output=True)
    assert admin.module.cert_status() == {'kind': 'none'}
    admin.serve(pem)
    cert = admin.module.cert_status()
    assert cert['kind'] == 'self' and cert['stage'] == 0 and cert['days'] == 364 and cert['host'] == 'vpn.example.org' and 'timer' not in cert
    assert admin.module.cert_status(time.time() + 352 * DAY)['stage'] == 1 and admin.module.cert_status(time.time() + 366 * DAY)['stage'] == 4
    pem.write_text('x'); cert = admin.module.cert_status()
    assert cert['unreadable'] and cert['stage'] == 1


@pytest.mark.parametrize('life, left, stage', [(90, 89, 0), (90, 30, 0), (90, 23, 0), (90, 22, 1), (90, 7, 2), (90, 2, 3), (90, -1, 4), (45, 15, 0), (45, 11, 1), (6, 2.5, 0), (6, 1.4, 3)])
def test_a_missed_renewal_whatever_the_length_of_the_certificate(admin, monkeypatch, life, left, stage):
    admin.serve(); now = 1_800_000_000
    monkeypatch.setattr(admin.module, 'cert_read', lambda path: (now + left * DAY - life * DAY, now + left * DAY, False))
    monkeypatch.setattr(admin.module.subprocess, 'run', lambda args, **k: types.SimpleNamespace(returncode=0 if args[-1] == 'certbot-renew.timer' else 1))
    cert = admin.module.cert_status(now)
    assert (cert['kind'], cert['stage'], cert['timer']) == ('certbot', stage, True)


def test_one_message_for_each_worse_stage_and_one_when_it_is_done(admin, monkeypatch):
    admin.serve(); start, until = 1_800_000_000, [1_800_000_000 + 30 * DAY]
    monkeypatch.setattr(admin.module, 'cert_read', lambda path: (until[0] - 90 * DAY, until[0], False))
    for hour in range(0, 31 * 24): admin.module.cert_watch(start + hour * 3600)
    assert [x[1] for x in admin.said] == ['vpn.example.org: 22 days left', 'vpn.example.org: 7 days left', 'vpn.example.org: 2 days left', 'vpn.example.org: expired']
    assert {x[0] for x in admin.said} == {'cert_expiring'} and admin.module.cert_watch(start + 31 * DAY - 3540) is None         # not every minute
    until[0] = start + 121 * DAY; admin.module.cert_watch(start + 31 * DAY); admin.module.cert_watch(start + 32 * DAY)
    assert admin.said[4:] == [('cert_renewed', 'vpn.example.org: 90 days left')]
    assert json.loads((admin.tmp / 'cert.json').read_text())['told'] == 0 and {'cert_expiring', 'cert_renewed', 'dns_failed_strict'} <= admin.module.VALID_AUDIT


def guard(**more):
    return {'cert': {'kind': 'certbot', 'host': 'x', 'stage': 0, 'days': 61, 'timer': True}, 'dns': {'on': ['awg0'], 'strict': [], 'state': {'phase': 'run'}},
            'backup': {'at': int(time.time()) - 3600, 'frequency': 'daily', 'encrypted': True}, 'module_due': False, **more}


@pytest.mark.parametrize('change, level, words', [
    ({}, None, ('61 days left', 'Renewed by itself', 'Works', 'Every day on schedule', 'Up to date')),
    ({'cert': {'kind': 'certbot', 'stage': 1, 'days': 1}}, 'warn', ('1 day left', 'sudo certbot renew --dry-run')),
    ({'cert': {'kind': 'self', 'stage': 4, 'days': 0}}, 'crit', ('Expired', 'sudo awg31 nginx')),
    ({'cert': {'kind': 'certbot', 'stage': 0, 'days': 60, 'timer': False}}, None, ('The certbot timer is off',)),
    ({'cert': {'kind': 'none'}}, None, ('No HTTPS',)), ({'cert': {'kind': 'own', 'stage': 1, 'unreadable': True}}, 'warn', ('Cannot be read',)),
    ({'dns': {'on': []}}, None, ('Ads are not blocked',)),
    ({'dns': {'on': ['awg0'], 'strict': [], 'state': {'phase': 'error'}}}, 'warn', ('Does not work', 'The clients use their usual DNS')),
    ({'dns': {'on': ['awg0'], 'strict': ['awg0'], 'state': {'phase': 'error', 'held': ['awg0']}}}, 'crit', ('Sites do not open for the clients',)),
    ({'backup': {'at': 0, 'frequency': 'off'}}, 'warn', ('No backups', 'The schedule is off')),
    ({'backup': {'at': 1_700_000_000, 'frequency': 'weekly'}}, 'warn', ('No new backup for longer',)),
    ({'module_due': True}, 'warn', ('Kernel module', 'There is a new version'))])
def test_the_overview_says_what_protects_the_server(ui, monkeypatch, change, level, words):  # noqa: F811
    app, client, _ = ui
    old = app.ctl
    monkeypatch.setattr(app, 'ctl', lambda op, data=None: guard(**change) if op == 'guard-status' else old(op, data)); app._guard['data'] = None
    client.cookies.set('awg31_lang', 'en')
    page = client.get('/').text
    strip = page[page.index('<section class="guard-strip"'):].split('</section>')[0]
    assert all(w in strip for w in words) and strip.count('class="guard-tile"') == 4
    levels = {x for x in ('warn', 'crit') if f'data-level="{x}"' in strip}
    assert levels == ({level} if level else set())


def test_the_overview_opens_without_it_and_days_are_counted_in_russian(ui, monkeypatch):  # noqa: F811
    app, client, _ = ui
    old = app.ctl
    def ctl(op, data=None):
        if op == 'guard-status': raise RuntimeError('Unsupported operation')
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', ctl); app._guard['data'] = None
    page = client.get('/')
    assert page.status_code == 200 and 'guard-strip' not in page.text
    assert [app.guard_days(n, 'ru') for n in (1, 2, 5, 11, 12, 21, 64)] == ['1 день', '2 дня', '5 дней', '11 дней', '12 дней', '21 день', '64 дня']


def test_the_bot_says_it_in_words():
    bot = (ROOT / 'src/awg31bot.py').read_text()
    assert all(bot.count(f"'{k}':") == 2 for k in ('n_cert_late', 'n_cert_expired', 'n_cert_renewed', 'n_dns_failed_strict'))
    assert 'amneziawg-go' in (ROOT / 'tests/upkeep/upstream.sh').read_text() and 'clear --all' in (ROOT / 'scripts/uninstall.sh').read_text()
