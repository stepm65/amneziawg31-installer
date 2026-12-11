"""0.48: the texts of the panel live in src/locales/{ru,en}.json, one key in both languages."""
import importlib.util
import json
import re
import string
from pathlib import Path
from websource import web_source

ROOT = Path(__file__).resolve().parents[1]
LOCALES = ROOT / 'src/locales'


def load(lang):
    return json.loads((LOCALES / f'{lang}.json').read_text(encoding='utf-8'))


def fields(text):
    return sorted(name for _, name, _, _ in string.Formatter().parse(text) if name is not None)


def test_both_languages_have_the_same_keys_and_no_empty_text():
    ru, en = load('ru'), load('en')
    assert len(ru) > 1000
    assert set(ru) == set(en), (sorted(set(ru) - set(en))[:10], sorted(set(en) - set(ru))[:10])
    for lang, texts in (('ru', ru), ('en', en)):
        for key, value in texts.items():
            assert re.fullmatch(r'[a-z][a-z0-9_]*', key), key
            assert isinstance(value, str) and value.strip(), f'{lang}: {key} is empty'


def test_placeholders_match_between_languages():
    ru, en = load('ru'), load('en')
    for key in ru:
        assert fields(ru[key]) == fields(en[key]), key


def test_russian_texts_are_russian():
    ru, en = load('ru'), load('en')
    cyrillic = sum(bool(re.search('[а-яё]', value, re.I)) for value in ru.values())
    assert cyrillic > 0.9 * len(ru)
    assert not [key for key, value in en.items() if re.search('[а-яё]', value, re.I)]


def test_every_literal_key_the_panel_asks_for_exists():
    source = web_source()
    keys = set(load('ru'))
    used = set(re.findall(r"""\b(?:t\(|tr\(\w+,\s*)['"]([a-z][a-z0-9_]*)['"]\)""", source))
    assert len(used) > 900
    assert sorted(used - keys) == []
    # The texts are not kept in the code any more.
    assert 'TEXT = {\n' not in source and "TEXT['ru'].update(" not in source


def test_the_panel_reads_the_files_next_to_it(tmp_path, monkeypatch):
    monkeypatch.setenv('AWG31_AUTH', str(tmp_path / 'auth.json'))
    (tmp_path / 'auth.json').write_text(json.dumps({'salt': '00' * 16, 'password_hash': '00' * 32, 'session_key': 'Z' * 48}))
    spec = importlib.util.spec_from_file_location('web048', ROOT / 'src/web.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.TEXT['ru'] == load('ru') and module.TEXT['en'] == load('en')
    assert module.tr('ru', 'restore_running') == load('ru')['restore_running']


def test_installation_and_updates_carry_the_texts():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    core = (ROOT / 'scripts/upgrade-core.sh').read_text()
    ui = (ROOT / 'scripts/upgrade-ui.sh').read_text()
    assert 'install -o root -g root -m 644 "$DIR"/src/locales/*.json /opt/awg31-panel/locales/' in wizard
    assert 'install -o root -g root -m 644 "$DIR"/src/locales/*.json "$APP/locales/"' in core
    # The update refuses a project with broken texts before it touches the installed panel.
    assert core.index('src/locales/$f.json') < core.index('install -o root -g root -m 644 "$DIR/src/web.py"')
    assert ui.count('locales/ru.json locales/en.json') == 1 and ui.count('"${assets[@]}"') == 4   # 1.0.3: one list
    smoke = (ROOT / 'tests/smoke/check_install.sh').read_text()
    assert '/opt/awg31-panel/locales/$lang.json' in smoke
