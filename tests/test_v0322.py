"""0.32.2: deleting a large snapshot does not keep the panel waiting; Nginx waits as long as the panel's longest actions."""
import time
from pathlib import Path

import pytest

from test_v016 import fake_root  # noqa: F401  (pytest fixture)
from test_v017 import nginx

ROOT = Path(__file__).resolve().parents[1]


def test_a_snapshot_is_renamed_at_once_and_removed_in_the_background(fake_root):
    root, snap = fake_root
    first = snap.create('upgrade', '0.16.0').name
    second = snap.create('upgrade', '0.17.0').name
    bulk = snap.BACKUPS / first / 'many'
    bulk.mkdir()
    for i in range(300):
        (bulk / f'f{i}').write_text('x')
    assert snap.delete(first, background=True) == first
    assert [x['name'] for x in snap.snapshots()] == [second]          # out of the list right away
    for _ in range(100):
        if not any(p.name.startswith(snap.TRASH) for p in snap.BACKUPS.iterdir()): break
        time.sleep(0.05)
    assert not (snap.BACKUPS / first).exists()
    assert not any(p.name.startswith(snap.TRASH) for p in snap.BACKUPS.iterdir())
    # A removal cut short (a reboot) is finished by the next delete.
    left = snap.BACKUPS / f'{snap.TRASH}20261101T000000Z-old.42'
    (left / 'x').mkdir(parents=True)
    snap.main(['delete', second])
    for _ in range(100):
        if not left.exists(): break
        time.sleep(0.05)
    assert not left.exists() and snap.snapshots() == []
    with pytest.raises(SystemExit):
        snap.delete(second)


def test_the_panel_location_waits_240_seconds_and_old_sites_get_it(tmp_path):
    site = nginx('proxy_render_config vpn.example.net 443 8080 /c.pem /k.pem "203.0.113.7"')
    panel = site[site.index('    location / {'):]
    assert 'proxy_read_timeout 240s;' in panel and 'proxy_read_timeout 30s;' in site      # /sub/ keeps its 30 seconds
    path = tmp_path / 'awg31-panel.conf'
    old = site.replace('# Some panel actions take minutes (a backup check, connecting the bot, country lists).\n        ', '')
    old = old.replace('proxy_read_timeout 240s;', 'proxy_read_timeout 30s;')
    path.write_text(old)
    out = nginx('proxy_raise_timeout', env={'AWG31_NGINX_SITE': str(path)})
    patched = path.read_text()
    assert 'up to 240 seconds' in out and patched.count('proxy_read_timeout 240s;') == 1
    assert patched[:patched.index('    location / {')] == old[:old.index('    location / {')]   # /sub/ and the rest unchanged
    assert nginx('proxy_raise_timeout', env={'AWG31_NGINX_SITE': str(path)}) == '' and path.read_text() == patched
    hand = patched.replace('proxy_read_timeout 240s;', 'proxy_read_timeout 600s;')
    path.write_text(hand)
    nginx('proxy_raise_timeout', env={'AWG31_NGINX_SITE': str(path)})
    assert path.read_text() == hand and not list(tmp_path.glob('*.awg31-before-timeout'))
    assert 'proxy_add_import; proxy_raise_timeout; return 0' in (ROOT / 'scripts/setup-nginx.sh').read_text()
