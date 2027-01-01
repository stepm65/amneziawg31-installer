"""1.26: update channels: finished releases, or signed builds of the dev branch as well."""
import io
import json
import os
import subprocess
import urllib.error
import urllib.request

import pytest

from test_password_guards import PASSWORD, admin  # noqa: F401
from test_quickstart import ROOT, github, requests  # noqa: F401
from test_v016 import fake_root, load_snapshot, runner, updater, write  # noqa: F401
from test_v1211 import panel  # noqa: F401
from test_v1230 import REPO, bundle, verify  # noqa: F401
from test_workflows import token, ui  # noqa: F401


# ------------------------------------------------------------------ the installer
@pytest.fixture
def dev_github(github, tmp_path):  # noqa: F811
    fake, tag, run = github
    done = subprocess.run(['bash', str(ROOT / 'scripts/build-release.sh'), 'dev-57', str(fake / 'assets')], capture_output=True, text=True, cwd=ROOT)
    assert done.returncode == 0, done.stderr
    (fake / 'dev.json').write_text('{\n  "tag_name": "dev-build",\n  "name": "dev-57 (%s)",\n  "assets": [\n    {\n      "name": "awg31-console-dev-57.tar.gz"\n    }\n  ]\n}\n' % tag[1:])
    (fake / 'verify-dev.py').write_text('import sys\nassert sys.argv[2] == "dev-57"\nprint("Signature verified by the program of dev")\n')
    run.env['AWG31_UPDATE_SETTINGS'] = str(tmp_path / 'update-check.json')
    return fake, tag, run


@pytest.mark.parametrize('target', ['dev', 'dev-57'])
def test_a_build_of_dev_is_downloaded_and_checked(dev_github, target):
    fake, _, run = dev_github
    done = run(target)
    assert done.returncode == 0, done.stderr
    assert 'Downloading dev-57, a build of the dev branch' in done.stdout and 'SHA256 verified' in done.stdout and 'program of dev' in done.stdout
    assert any(u.endswith('/releases/download/dev-build/awg31-console-dev-57.tar.gz') for u in requests(fake))
    listed = subprocess.run(['tar', '-xzOf', str(fake / 'assets/awg31-console-dev-57.tar.gz'), 'awg31-console-dev-57/BUILD'], capture_output=True, text=True)
    assert listed.stdout.split() == ['dev-57', subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True, cwd=ROOT).stdout.strip()]


def test_the_chosen_channel_decides_what_an_update_without_a_version_takes(dev_github, tmp_path):
    fake, tag, run = dev_github
    settings = tmp_path / 'update-check.json'
    assert f'Downloading release {tag}' in run().stdout                              # nothing chosen: releases
    settings.write_text('{\n "schedule": "daily",\n "channel": "dev"\n}\n')
    assert 'Downloading dev-57' in run().stdout and f'Downloading release {tag}' in run(tag).stdout
    (fake / 'dev.json').write_text('{\n  "name": "dev-57 (0.9.0)"\n}\n')              # a release has gone past the last build
    assert f'Downloading release {tag}' in run().stdout
    (fake / 'dev.json').unlink()
    assert f'Downloading release {tag}' in run().stdout
    missing = run('dev')
    assert missing.returncode == 1 and 'No build of the dev branch' in missing.stderr
    assert run('dev-0').returncode == 1 and run('dev-x').returncode == 1


# ------------------------------------------------------------------ who built it
def test_a_release_cannot_pass_for_a_build_of_dev(bundle):  # noqa: F811
    from test_v1230 import DIGEST
    with pytest.raises(verify.Refused, match='dev-build workflow'): verify.check(bundle, DIGEST, REPO, 'dev-57')


def test_the_signature_of_a_real_build_is_accepted_for_that_build_only():
    real = json.loads((ROOT / 'tests/dev-1.sigstore.json').read_text())
    digest = 'd3385f1b5e0585097aedc739860b2e902ac815d406fa029607ab7f1372b7a0ae'
    verify.check(real, digest, REPO, 'dev-1')
    for wrong in ((digest, REPO, 'dev-2'), (digest, REPO, 'v1.26.0'), ('0' * 64, REPO, 'dev-1'), (digest, 'evil/amneziawg31-installer', 'dev-1')):
        with pytest.raises(verify.Refused): verify.check(real, *wrong)


def test_only_the_dev_branch_publishes_builds():
    flow = (ROOT / '.github/workflows/dev-build.yml').read_text()
    assert 'branches: [dev]' in flow and 'pull_request' not in flow and 'workflow_dispatch' not in flow and 'needs: checks' in flow
    names = {(ROOT / '.github/workflows' / f).read_text().split('\n')[0].removeprefix('name: ') for f in ('test.yml', 'smoke-install.yml', 'smoke-vm.yml')}
    assert all(f"'{name}'" in flow for name in names)


FAKE_GH = '''#!/bin/bash
echo "$*" >> "$GH_STATE/calls"
case "$1 $2" in
  "release view") [[ -f "$GH_STATE/name" ]] || exit 1
    case "$*" in *"--json name"*) cat "$GH_STATE/name" ;; *assets*) for n in 57 56 55 54; do echo "awg31-console-dev-$n.tar.gz"; echo "awg31-console-dev-$n.tar.gz.sha256"; done ;; esac ;;
esac
'''


def test_builds_lie_on_one_page_marked_as_a_pre_release(tmp_path):
    dist = tmp_path / 'dist'; dist.mkdir()
    for end in ('', '.sha256', '.sigstore.json'): (dist / f'awg31-console-dev-57.tar.gz{end}').write_text('x')
    write(tmp_path / 'bin/gh', FAKE_GH, 0o755)
    version = (ROOT / 'VERSION').read_text().strip()

    def publish():
        (tmp_path / 'calls').write_text('')
        done = subprocess.run(['bash', str(ROOT / 'scripts/publish-dev.sh'), 'dev-57', str(dist)], capture_output=True, text=True,
                              env={**os.environ, 'PATH': f'{tmp_path}/bin:{os.environ["PATH"]}', 'GH_STATE': str(tmp_path), 'GITHUB_SHA': 'a' * 40})
        assert done.returncode == 0, done.stderr
        return (tmp_path / 'calls').read_text()
    first = publish()
    assert 'release create dev-build' in first and '--prerelease --latest=false' in first and f'--title dev-57 ({version})' in first
    (tmp_path / 'name').write_text('dev-56 (1.0.0)')
    calls = publish()
    assert calls.index('release upload') < calls.index('release edit') and '--prerelease' in calls
    assert 'delete-asset dev-build awg31-console-dev-54.tar.gz --yes' in calls and 'delete-asset dev-build awg31-console-dev-55' not in calls
    (tmp_path / 'name').write_text('dev-58 (1.0.0)')                                 # an old run started again
    assert 'upload' not in publish()


# ------------------------------------------------------------------ the program that updates
def test_a_build_is_named_in_the_log_and_in_the_snapshot(tmp_path, fake_root, monkeypatch):  # noqa: F811
    (tmp_path / 'run').mkdir(); (tmp_path / 'run/BUILD').write_text('dev-57 ' + 'a' * 40 + '\n')
    code, state, log, audit = runner(tmp_path / 'run', 0, target='dev-58')
    assert code == 0 and 'menu update dev-58' in log and '0.16.0 dev-57 → 9.9.9 dev-57' in audit
    assert subprocess.run(['bash', str(ROOT / 'scripts/update-run.sh'), 'update', 'dev-latest'], capture_output=True).returncode == 2
    root = fake_root[0] if isinstance(fake_root, tuple) else fake_root
    tool = load_snapshot(root, monkeypatch)
    write(root / 'opt/awg31-panel/BUILD', 'dev-57 abc\n')
    tool.create('upgrade', '1.26.0')
    assert tool.snapshots()[0]['build'] == 'dev-57'
    for script in ('upgrade-core.sh', 'setup-wizard.sh'): assert 'BUILD; fi' in (ROOT / 'scripts' / script).read_text().replace('"', '')


def test_the_helper_installs_builds_only_on_the_dev_channel(updater, monkeypatch):  # noqa: F811
    module, tmp, calls, _ = updater
    monkeypatch.setattr(module, 'UPDATE_CHECK', tmp / 'etc/update-check.json')
    start = lambda target: module.update_start({'password': PASSWORD, 'action': 'update', 'target': target})  # noqa: E731
    with pytest.raises(ValueError, match='development channel'): start('dev-57')
    good = dict(login=True, schedule='weekly', hour=9, minute=0, weekday=1, telegram=True)
    with pytest.raises(ValueError): module.update_check_set(dict(good, channel='main'))
    module.update_check_set(dict(good, channel='dev'))
    module.update_check_set(good)                                                    # the schedule alone leaves the channel
    assert json.loads(module.UPDATE_CHECK.read_text())['channel'] == 'dev' and 'stable -> dev' in (tmp / 'audit.jsonl').read_text()
    assert start('dev-57')['target'] == 'dev-57' and module.update_status()['build'] == 0
    (tmp / 'BUILD').write_text('dev-57 abc\n')
    assert module.update_status()['build'] == 57
    for old in ('dev-57', 'dev-56', 'v0.15.0', 'dev-latest', 'dev-0', 'dev-58; id'):
        with pytest.raises(ValueError): start(old)
    assert start('dev-58') and start('v0.16.0')                                      # the release of a version follows its builds
    back = lambda target: module.update_start({'password': PASSWORD, 'action': 'return', 'target': target})  # noqa: E731
    monkeypatch.setattr(module, '_installed_version', lambda: '1.27.0')
    with pytest.raises(ValueError, match='Going back'): back('v1.26.3')               # still on the dev channel
    module.update_check_set(dict(good, channel='stable'))
    assert back('v1.26.3')['target'] == 'v1.26.3' and calls[-1][-2:] == ['return', 'v1.26.3']
    for wrong in ('v1.25.0', 'v1.27.0', 'v1.28.0', 'dev-56', 'v1.26.3; id'):
        with pytest.raises(ValueError): back(wrong)
    (tmp / 'BUILD').unlink()
    with pytest.raises(ValueError): back('v1.26.3')                                  # a release goes back by a snapshot only
    assert 'channel' not in json.loads(module.UPDATE_CHECK.read_text())


# ------------------------------------------------------------------ the panel
def dev(number, version=(1, 26, 0)): return dict(tag=f'dev-{number}', number=number, version=version, body='## Что нового\n- **Дерево.** Да', date='2026-12-24', url='https://github.com/x')


@pytest.mark.parametrize('channel,installed,build,release,built,offer', [
    ('stable', '1.25.0', 0, 'v1.25.0', 57, ''), ('stable', '1.25.0', 0, 'v1.26.0', 57, 'v1.26.0'),
    ('stable', '1.26.0', 57, 'v1.25.0', 60, ''), ('stable', '1.26.0', 57, 'v1.26.0', 60, 'v1.26.0'),
    ('dev', '1.25.0', 0, 'v1.25.0', 57, 'dev-57'), ('dev', '1.26.0', 57, 'v1.25.0', 57, ''), ('dev', '1.26.0', 57, 'v1.25.0', 58, 'dev-58'),
    ('dev', '1.26.0', 57, 'v1.26.0', 57, ''), ('dev', '1.26.0', 57, 'v1.27.0', 58, 'v1.27.0'), ('dev', '1.27.0', 0, 'v1.27.0', 58, ''),
    ('dev', '1.26.0', 57, 'v1.26.0', None, 'v1.26.0'),
    ('frozen', '1.26.0', 57, 'v1.26.0', 57, 'v1.26.0'), ('frozen', '1.27.0', 0, 'v1.27.0', (58, (1, 27, 0)), ''), ('frozen', '1.26.0', 20, 'v1.26.0', 57, 'v1.26.0')])
def test_what_is_offered(panel, monkeypatch, channel, installed, build, release, built, offer):  # noqa: F811
    app, _, save = panel
    monkeypatch.setattr(app, 'DEV_OPEN', channel != 'frozen')
    save(channel='stable' if channel == 'stable' else 'dev')
    monkeypatch.setattr(app, 'panel_version', lambda: installed); monkeypatch.setattr(app, 'panel_build', lambda: build)
    app._latest.update(tag=release, dev=(dev(*built) if isinstance(built, tuple) else dev(built)) if built else None)
    assert app.newer_release() == offer


def test_the_newest_build_is_read_from_github(panel, monkeypatch):  # noqa: F811
    app, _, save = panel
    asked, answer = [], {}

    def urlopen(request, timeout):
        asked.append(request.full_url)
        if isinstance(answer['is'], Exception): raise answer['is']
        return io.BytesIO(json.dumps(answer['is']).encode())
    monkeypatch.setattr(urllib.request, 'urlopen', urlopen)
    assert app.release_dev_fetch() and not asked                                     # the main channel does not ask
    save(channel='dev')
    answer['is'] = dict(name='dev-57 (1.26.0)', body='text', assets=[dict(name='awg31-console-dev-57.tar.gz', created_at='2026-12-24T10:00:00Z')])
    assert app.release_dev_fetch() and asked[0].endswith('/releases/tags/dev-build')
    assert app._latest['dev']['number'] == 57 and app._latest['dev']['version'] == (1, 26, 0) and app._latest['dev']['date'] == '2026-12-24'
    for other in (dict(name='dev-58 (1.26.0)', assets=[]), dict(name='<b>', assets=[]), {}):          # its files are not there yet
        answer['is'] = other
        assert app.release_dev_fetch() and app._latest['dev'] is None
    answer['is'] = urllib.error.HTTPError('u', 404, 'x', {}, None)
    assert app.release_dev_fetch() and app._latest['dev'] is None
    for trouble in (urllib.error.HTTPError('u', 403, 'x', {}, None), OSError(), []):
        answer['is'] = trouble
        assert not app.release_dev_fetch()


def test_the_channel_is_chosen_in_the_panel(panel, monkeypatch):  # noqa: F811
    app, client, save = panel
    calls, old, build = [], app.ctl, [0]

    def ctl(op, data=None):
        if op == 'update-check-set':
            calls.append(data); save(**data)
            return {'ok': True}
        if op == 'update-start': calls.append(data); return {'ok': True}
        if op == 'update-status': return dict(state={}, running=False, version='1.26.0' if build[0] else '1.25.0', build=build[0], available=True, snapshots=[])
        if op == 'module-status': return {}
        return old(op, data)
    monkeypatch.setattr(app, 'ctl', ctl)
    monkeypatch.setattr(app, 'panel_version', lambda: '1.26.0' if build[0] else '1.25.0'); monkeypatch.setattr(app, 'panel_build', lambda: build[0])
    monkeypatch.setattr(app, '_fetch_latest_release', lambda force=False: app._latest.update(tag='v1.25.0', history={}, checked=1.0, dev=dev(57)) or True)
    assert 'release-channel' not in client.get('/maintenance?tab=update').text        # 1.27: the branch is frozen, nobody is invited
    save(channel='dev'); assert 'Ветка разработки заморожена' in client.get('/maintenance?tab=update').text; save(channel='stable')
    monkeypatch.setattr(app, 'DEV_OPEN', True)
    page = client.get('/maintenance?tab=update')
    assert 'name="channel" value="stable" checked' in page.text
    form = dict(csrf=token(page), channel='dev')
    assert client.post('/maintenance/update/channel', data=dict(form, channel='x')).status_code == 422
    assert client.post('/maintenance/update/channel', data=dict(form, csrf='x')).status_code == 403 and not calls
    page = client.post('/maintenance/update/channel', data=form).text
    assert calls[0]['channel'] == 'dev' and calls[0]['schedule'] == 'hourly' and 'Выбран канал разработки' in page
    assert 'Обновить до dev-57' in page and 'name="target" value="dev-57"' in page and 'v1.26.0 · dev-57' in page and 'Дерево. Да' in page
    sent = client.post('/maintenance/update', data=dict(csrf=form['csrf'], action='update', target='dev-57', password='p'), follow_redirects=False)
    assert sent.status_code == 303 and calls[-1]['target'] == 'dev-57'
    build[0] = 57
    page = client.get('/maintenance?tab=update').text
    assert 'Установлена последняя версия' in page and '/releases/tag/dev-build' in page
    save(channel='stable')
    page = client.get('/maintenance?tab=update').text
    assert 'Установлена сборка dev-57, она новее последнего выпуска' in page and 'value="return"' not in page        # v1.25.0 knows no channels
    monkeypatch.setattr(app, 'panel_version', lambda: '1.27.0'); app._latest['tag'] = 'v1.26.3'
    page = client.get('/maintenance?tab=update').text
    assert 'Вернуться на v1.26.3' in page and 'name="action" value="return"' in page and 'name="target" value="v1.26.3"' in page
    client.post('/maintenance/update', data=dict(csrf=form['csrf'], action='return', target='v1.26.3', password='p'), follow_redirects=False)
    assert calls[-1] == dict(action='return', target='v1.26.3', password='p')
