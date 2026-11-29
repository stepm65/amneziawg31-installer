"""0.32: the light theme (derived from the dark one), the theme switch, browsers other than Chromium."""
import importlib.util
import subprocess
import sys
from pathlib import Path

from test_workflows import ui  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('light_theme', ROOT / 'scripts/light-theme.py')
light = importlib.util.module_from_spec(spec)
spec.loader.exec_module(light)


def test_the_generated_light_theme_is_current():
    run = subprocess.run([sys.executable, str(ROOT / 'scripts/light-theme.py'), '--check'], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr


def test_colours_change_by_their_role():
    assert max(light.parse_color(light.convert('#eef0f3', 'text'))[:3]) < 40          # light text becomes dark
    assert light.convert('#17120b', 'text') == '#17120b'                         # dark text on an amber button stays
    assert light.convert('#f3a51e', 'surface') == '#f3a51e'                      # an amber button stays amber
    assert light.convert('#f5f5f5', 'surface') == '#f5f5f5'                      # the white frame of a QR code stays
    assert light.convert('rgba(243,165,30,.11)', 'surface') == 'rgba(243,165,30,.11)'   # an accent tint keeps its alpha
    dark_panel = light.parse_color(light.convert('#171a1f', 'surface'))
    assert min(dark_panel[:3]) > 220                                             # dark panels become light
    text = light.oklch(*light.parse_color(light.convert('#f3a51e', 'text'))[:3])
    assert text[0] < 0.5 and 50 < text[2] < 90                                   # amber text: darker, still amber
    assert light.convert('rgba(0,0,0,.3)', 'shadow').startswith('rgba(20,24,30,')


def test_every_colour_declaration_has_its_twin_in_the_same_order():
    css = 'a{color:#eef0f3;margin:0}\n.b.c{background:#171a1f;border:1px solid #30353c}\n@media(max-width:600px){a{color:#fff}}\n@keyframes x{to{color:#fff}}'
    out = light.rules(light.strip_comments(css))
    assert out.splitlines()[0].startswith('a{color:#') and 'margin' not in out
    assert '.b.c{background:' in out and 'border:1px solid #' in out
    assert '@media(max-width:600px){' in out and '@keyframes' not in out
    assert light.rules(':root{--amber:#f3a51e;--text:#eef0f3}') .startswith(':root{--amber:#f3a51e;--amber-ink:#')
    assert 'var(--amber-ink,var(--amber))' in light.rules('.x{color:var(--amber)}')
    assert light.rules('.y{background:var(--amber)}') == '.y{background:var(--amber)}'


def test_the_theme_switch(ui):
    app, client, _ = ui
    page = client.get('/servers/awg0/clients')
    assert '<html lang="ru" data-theme="system">' in page.text and 'content="light dark"' in page.text
    assert 'href="/assets/theme-light.css?v=' in page.text and 'media="(prefers-color-scheme: light)"' in page.text
    assert 'href="/theme/light?next=%2Fservers%2Fawg0%2Fclients"' in page.text
    moved = client.get('/theme/light?next=/servers/awg0/clients', follow_redirects=False)
    assert moved.status_code == 303 and moved.headers['location'] == '/servers/awg0/clients'
    assert 'awg31_theme=light' in moved.headers['set-cookie'] and 'HttpOnly' in moved.headers['set-cookie']
    lit = client.get('/servers/awg0/clients').text
    assert 'data-theme="light"' in lit and 'theme-light.css' in lit and 'prefers-color-scheme' not in lit
    client.get('/theme/dark')
    assert 'theme-light.css' not in client.get('/servers/awg0/clients').text
    client.cookies.clear()
    client.cookies.set('awg31_theme', 'neon')
    assert 'data-theme="system"' in client.get('/login').text
    assert client.get('/theme/neon', follow_redirects=False).status_code == 404
    assert client.get('/theme/dark?next=//evil.example', follow_redirects=False).headers['location'] == '/'
    dark, generated = client.get('/assets/md3.css').text, client.get('/assets/theme-light.css').text
    assert light.BEGIN not in dark and generated.startswith(light.BEGIN) and generated.rstrip().endswith(light.END)
    assert 'color-scheme:light' in generated and client.get('/assets/theme-light.css').headers['content-type'].startswith('text/css')


def test_browser_engines_are_chosen_by_the_environment(monkeypatch):
    import browsers
    import importlib
    monkeypatch.setenv('AWG31_TEST_BROWSERS', 'firefox, webkit,netscape')
    assert importlib.reload(browsers).ENGINES == ['firefox', 'webkit']
    monkeypatch.delenv('AWG31_TEST_BROWSERS')
    assert importlib.reload(browsers).ENGINES == ['chromium']
    workflow = (ROOT / '.github/workflows/test.yml').read_text()
    assert 'AWG31_TEST_BROWSERS: chromium,firefox,webkit' in workflow and 'install --with-deps chromium firefox webkit' in workflow
