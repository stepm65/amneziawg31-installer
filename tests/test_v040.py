"""0.40: routing templates and service sets shared by every server, in Maintenance → Routing."""
import json
from pathlib import Path

import pytest

from test_v015 import ctl, db  # noqa: F401  (pytest fixture)
from websource import whole  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
R1 = '{"mode":"only","lan":false,"countries":[],"asns":[],"networks":["10.9.0.0/16"],"domains":[],"limit":2000}'
R2 = '{"mode":"except","lan":true,"countries":["ru"],"asns":[],"networks":[],"domains":[],"limit":2000}'
R3 = '{"mode":"only","lan":false,"countries":[],"asns":[],"networks":[],"domains":["example.com"],"limit":2000}'


def second_server(tmp_path, monkeypatch):
    """awg1 of the same panel: its database sits in servers/, the library stays next to awg0's."""
    (tmp_path / 'servers').mkdir(exist_ok=True)
    monkeypatch.setattr(ctl, 'DB', tmp_path / 'servers/awg1.sqlite3')
    monkeypatch.setattr(ctl, 'IFACE', 'awg1')
    from test_v015 import profile
    con = ctl.get_conn(True)
    ctl.put_settings(con, profile()); con.commit()
    return con


def test_the_servers_own_ones_join_one_library(db, tmp_path, monkeypatch):
    con, call, _ = db
    youtube = {'id': 'youtube', 'name': 'YouTube', 'domains': ['youtube.com', 'googlevideo.com'], 'lists': ['google']}
    ctl.put_settings(con, {'routing_templates': json.dumps([{'id': 't11111111', 'name': 'Office', 'routing': R1}]),
                           'routing_default': 't11111111',
                           'routing_services': json.dumps([youtube, {'id': 'sabc', 'name': 'Spotify', 'domains': ['spotify.com'], 'lists': []}])})
    con.commit()
    ctl.library_migrate(con)
    library = json.loads((tmp_path / 'routing-library.json').read_text())
    assert [x['name'] for x in library['templates']] == ['Office']
    assert next(x for x in library['services'] if x['id'] == 'youtube')['domains'] == youtube['domains']   # a built-in set changed here is kept
    assert ctl.get_settings(con)['routing_library'] == '1'
    other = second_server(tmp_path, monkeypatch)
    builtin_youtube = next(dict(x, domains=list(x['domains']), lists=list(x['lists'])) for x in ctl.BUILTIN_SERVICES if x['id'] == 'youtube')
    ctl.put_settings(other, {'routing_templates': json.dumps([{'id': 't11111111', 'name': 'Office', 'routing': R2},
                                                              {'id': 't22222222', 'name': 'Home', 'routing': R3},
                                                              {'id': 't33333333', 'name': 'office', 'routing': R1}]),
                             'routing_default': 't11111111',
                             'routing_services': json.dumps([builtin_youtube, {'id': 'sdef', 'name': 'Spotify', 'domains': ['open.spotify.com'], 'lists': []}])})
    other.commit()
    ctl.library_migrate(other)
    library = json.loads((tmp_path / 'routing-library.json').read_text())
    names = [x['name'] for x in library['templates']]
    assert names == ['Office', 'Office (awg1)', 'Home']                       # the same one merges, a different one is renamed
    renamed = next(x for x in library['templates'] if x['name'] == 'Office (awg1)')
    assert renamed['id'] != 't11111111' and ctl.get_settings(other)['routing_default'] == renamed['id']   # awg1's default follows it
    sets = {x['name']: x for x in library['services']}
    assert sets['YouTube']['domains'] == youtube['domains'] and 'YouTube (awg1)' not in sets   # an unchanged built-in brings nothing
    assert sets['Spotify']['domains'] == ['spotify.com'] and sets['Spotify (awg1)']['domains'] == ['open.spotify.com']
    before = (tmp_path / 'routing-library.json').read_text()
    ctl.library_migrate(other)                                                 # once only
    assert (tmp_path / 'routing-library.json').read_text() == before
    # Every server sees the same library; the default stays the server's own.
    monkeypatch.setattr(ctl.sys, 'stdin', __import__('io').StringIO(json.dumps({'action': 'save', 'name': 'Shared', 'routing': R2})))
    ctl.routing_templates_op(other)
    other.close()
    listed = call(ctl.routing_templates_op, {'action': 'list'})
    assert 'Shared' in [x['name'] for x in listed['templates']] and listed['default'] == 't11111111'


def test_an_import_never_empties_the_library(db):
    con, call, _ = db
    call(ctl.routing_templates_op, {'action': 'save', 'name': 'Mine', 'routing': {'mode': 'only', 'networks': '10.1.0.0/16'}})
    done = call(ctl.routing_templates_op, {'action': 'import', 'replace': True, 'templates': [{'name': 'New', 'routing': json.loads(R2)}]})
    assert [x['name'] for x in done['templates'] if not x['builtin']] == ['Mine', 'New']
    assert ctl.TEMPLATES_MAX == 40


def test_a_damaged_library_is_not_overwritten(db, tmp_path):
    con, call, _ = db
    (tmp_path / 'routing-library.json').write_text('{broken')
    with pytest.raises(RuntimeError, match='повреждена'):
        call(ctl.routing_templates_op, {'action': 'save', 'name': 'X', 'routing': {'mode': 'only', 'networks': '10.1.0.0/16'}})
    assert (tmp_path / 'routing-library.json').read_text() == '{broken'


def test_the_library_goes_into_backups_and_comes_back():
    import importlib.util
    spec = importlib.util.spec_from_file_location('restore_v040', ROOT / 'scripts/restore-backup.py')
    restore = importlib.util.module_from_spec(spec); spec.loader.exec_module(restore)
    assert restore.target_files(['awg0'], False, True)['routing/library.json'] == restore.BASE / 'routing-library.json'
    assert 'routing/library.json' not in restore.target_files(['awg0'])
    admin = whole('admin')
    assert "sources['routing/library.json']=library" in admin
    manager = (ROOT / 'src/awg31mgr').read_text()
    assert "'AWG31_ROUTING_LIBRARY':str(BASE/'routing-library.json')" in manager


def test_collect_adds_the_library(tmp_path):
    import types
    from test_password_guards import load_admin
    admin = load_admin('admin_v040')
    (tmp_path / 'routing-library.json').write_text('{"templates":[]}')
    fake = types.SimpleNamespace(BASE=tmp_path, interfaces=lambda: [], conf_path=lambda x: tmp_path / x)
    assert admin._collect(fake)['routing/library.json'] == tmp_path / 'routing-library.json'
