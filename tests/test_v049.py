"""0.49: controller errors in locales/controller-errors.json, pure helpers in panelkit.py."""
import ast
import json
import re
from pathlib import Path

import controller_messages
from websource import web_source

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('src/awg31ctl', 'src/awg31mgr', 'src/awg31admin.py', 'src/awg31dns.py', 'scripts/restore-backup.py')


def test_controller_errors_are_messages_the_controller_really_sends():
    errors = json.loads((ROOT / 'src/locales/controller-errors.json').read_text(encoding='utf-8'))
    assert set(errors) == {'ru', 'en'}
    sent, labels = controller_messages.messages(), controller_messages.constants()
    for lang, table in errors.items():
        assert table
        for message, translated in table.items():
            # Every key is a message somebody raises, or a label that goes into one ("Порт").
            assert message in sent or ('{' not in message and message in labels), f'{lang}: nobody sends {message!r}'
            assert translated.strip() and translated != message
            assert sorted(re.findall(r'\{([a-z0-9_]+)\}', message)) == sorted(re.findall(r'\{([a-z0-9_]+)\}', translated)), message
        # A translation into Russian is Russian, into English has no Cyrillic.
        for translated in table.values():
            assert bool(re.search('[а-яё]', translated, re.I)) == (lang == 'ru'), translated
    assert 'KNOWN_ERRORS = {' not in web_source()


# A message that only repeats another program's words: nothing to translate.
UNTRANSLATED = {'journalctl: {detail}', 'iptables: {detail}'}


def test_every_controller_message_has_a_translation():
    errors = json.loads((ROOT / 'src/locales/controller-errors.json').read_text(encoding='utf-8'))
    missing = []
    for message, where in controller_messages.messages().items():
        target = 'en' if re.search('[а-яё]', message, re.I) else 'ru'
        if message not in errors[target] and message not in UNTRANSLATED:
            missing.append(f'{where[0]}: {message}')
    assert not missing, '\n'.join(missing)


def test_panelkit_holds_only_pure_helpers():
    source = (ROOT / 'src/panelkit.py').read_text()
    tree = ast.parse(source)
    imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names} | {node.module.split('.')[0] for node in ast.walk(tree)
                                            if isinstance(node, ast.ImportFrom) and node.module}
    # Standard library only: no web framework, no controller client, nothing from web.py.
    assert imported <= {'base64', 'datetime', 'hashlib', 'hmac', 'html', 'math', 're', 'subprocess', 'time', 'os', 'secrets'}, imported
    defined = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    web = web_source()
    block = re.search(r'from panelkit import \((.*?)\)', web, re.S).group(1)
    exported = set(re.findall(r'\w+', block.split('\n', 1)[1]))
    assert defined <= exported, defined - exported
    for name in defined:
        assert not re.search(rf'^def {name}\(', web, re.M), f'{name} is defined twice'


def test_web_still_offers_the_helpers():
    import importlib.util
    spec = importlib.util.spec_from_file_location('panelkit049', ROOT / 'src/panelkit.py')
    kit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kit)
    assert kit.h('<a href="x">') == '&lt;a href=&quot;x&quot;&gt;'
    assert kit.human_size(1536) == '1.5 KiB' and kit.human_size('x') == '—'
    assert kit.csv_cell('=SUM(A1)') == "'=SUM(A1)" and kit.csv_cell(None) == ''
    assert kit.duration_text(90061, 'en') == '1 d 1 h' and kit.duration_text(30, 'ru') == '1 мин'
    assert kit.traffic_scale(150 * 1024 ** 2)[0] == 'MiB'
    assert kit.totp_step('JBSWY3DPEHPK3PXP', 'abcdef') is None
    assert kit.icon('nope', 10).startswith('<svg') and 'width="10"' in kit.icon('nope', 10)


def test_installation_and_updates_carry_panelkit_and_the_errors():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    core = (ROOT / 'scripts/upgrade-core.sh').read_text()
    ui = (ROOT / 'scripts/upgrade-ui.sh').read_text()
    assert '"$DIR/src/panelkit.py" /opt/awg31-panel/panelkit.py' in wizard
    assert '"$DIR/src/panelkit.py" "$APP/panelkit.py"' in core and '"$DIR/src/panelkit.py"' in core.split('py_compile', 1)[1].split('\n', 1)[0]
    assert 'for f in ru en controller-errors; do' in core
    assert 'panelkit.py' in ui.split('assets=(')[1].split(')')[0] and 'locales/controller-errors.json' in ui.split('assets=(')[1].split(')')[0]


def test_readme_is_short_and_every_link_of_the_documentation_leads_somewhere():
    pages = [ROOT / 'README.md', ROOT / 'README.ru.md', *sorted((ROOT / 'docs').glob('*.md'))]
    for page in pages:
        text = page.read_text()
        for target in re.findall(r'\]\(([^)\s]+)\)', text):
            if target.startswith(('http://', 'https://', '#')):
                continue
            path = target.split('#', 1)[0]
            assert (page.parent / path).exists(), f'{page.name}: {target}'
    for readme, suffix in (('README.md', '.md'), ('README.ru.md', '.ru.md')):
        text = (ROOT / readme).read_text()
        assert len(text.splitlines()) < 200
        for name in ('INSTALL', 'PANEL', 'TELEGRAM', 'UPDATE', 'SECURITY-NOTES', 'DEVELOPMENT', 'TROUBLESHOOTING'):
            assert f'(docs/{name}{suffix})' in text, (readme, name)
        # A version number in the README went stale for a dozen releases: the README points to the releases instead.
        assert not re.search(r'\*\*0\.[0-9]+\.[0-9]+\*\*', text)
    # Every guide exists in both languages and links to its twin.
    for page in (ROOT / 'docs').glob('*.md'):
        twin = page.name.replace('.ru.md', '.md') if page.name.endswith('.ru.md') else page.name.replace('.md', '.ru.md')
        assert (ROOT / 'docs' / twin).exists(), twin
