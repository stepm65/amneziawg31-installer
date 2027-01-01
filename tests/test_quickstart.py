"""One-command installer: arguments, release download, SHA256 verification.

The download tests run the real install.sh with a stand-in `curl` that serves a
locally built release, in read-only `--doctor` mode. They need root (the
installer refuses to run otherwise) and a git checkout, and are skipped elsewhere.
"""
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / 'install.sh'
RAW = 'https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh'


def test_shell_files_parse():
    files = ['install.sh', 'scripts/setup-wizard.sh', 'scripts/prepare-awg31.sh', 'scripts/awg31-menu',
             'scripts/build-release.sh', 'scripts/upgrade-core.sh']
    p = subprocess.run(['bash', '-n', *[str(ROOT / f) for f in files]], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr


def test_entry_point_is_install_sh_and_wizard_moved():
    assert not (ROOT / 'bootstrap.sh').exists()
    script = INSTALL.read_text()
    assert f'bash <(curl -Ls {RAW})' in script
    assert 'scripts/setup-wizard.sh' in script and 'scripts/prepare-awg31.sh' in script
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'dirname -- "${BASH_SOURCE[0]}")/.."' in wizard     # project root, not scripts/


def test_installer_never_overwrites_an_existing_vpn():
    s = INSTALL.read_text()
    assert 'state.sqlite3' in s and 'awg0.conf' in s
    assert '--upgrade' in s and '--doctor' in s
    assert 'switching to update mode' in s                      # re-running the command updates
    assert 'Nothing was overwritten' in s


def test_release_archives_are_checksum_verified_before_unpacking():
    s = INSTALL.read_text()
    check = s.index('sha256sum --check --status')
    unpack = s.index('tar -xzf "$WORK/$asset"')
    assert check < unpack
    assert 'SHA256 file for $tag is missing; refusing to install' in s
    assert '--no-same-owner --no-same-permissions' in s


def test_safe_without_a_project_directory():
    s = INSTALL.read_text()
    assert '${BASH_SOURCE[0]:-}' in s
    assert "SCRIPT_DIR=''" in s
    assert '-f "${BASH_SOURCE[0]}"' in s                        # /dev/fd/N is not a project


def test_secure_boot_resume_not_disable_security():
    s = (ROOT / 'scripts/prepare-awg31.sh').read_text()
    assert 'awg31_secure_boot' in s
    assert 'mokutil --sb-state' in (ROOT / 'scripts/os-support.sh').read_text()
    assert 'Enroll MOK' in s
    assert '--disable-validation' not in s
    pins = (ROOT / 'scripts/module-pins.sh').read_text()       # 1.1: the versions live in one file
    assert '. "$ROOT/scripts/module-pins.sh"' in s
    assert 'KERNEL_COMMIT=63ed35de3d3f135b17e8eae0b84949e7700303be' in pins
    assert 'EXPECTED_VERSION=3.1.20261113-02' in pins and 'TOOLS_TAG=v3.1.20260812' in pins


def test_the_udp_tunnel_patch_is_retired():
    # 1.1: upstream 3.1.20261113 covers the Ubuntu backport of setup_udp_tunnel_sock itself; the weekly
    # kernel check builds the pinned source without a patch for every supported system.
    assert not (ROOT / 'patches').exists()
    assert 'patch' not in (ROOT / 'scripts/kmod-source.sh').read_text().split('set -Eeuo pipefail', 1)[1]


def test_generated_password_goes_to_a_root_only_file_not_the_terminal():
    wizard = (ROOT / 'scripts/setup-wizard.sh').read_text()
    assert 'secrets.token_urlsafe(18)' in wizard
    assert 'PASSWORD_FILE=/root/awg31-initial-password.txt' in wizard and 'chmod 600 "$PASSWORD_FILE"' in wizard
    assert not re.search(r'echo[^\n]*\$PANEL_PASSWORD', wizard)        # the secret itself is never printed
    assert 'Повторите пароль' in wizard                               # a typed password is still confirmed


def test_menu_has_update_and_version():
    menu = (ROOT / 'scripts/awg31-menu').read_text()
    assert 'update)' in menu and 'version)' in menu
    # The installed, already verified installer is preferred over a download from main.
    assert 'installer=/usr/local/libexec/awg31/install.sh' in menu and 'bash "$runner" --upgrade "$@"' in menu
    assert menu.index('installer=/usr/local/libexec/awg31/install.sh') < menu.index(RAW)
    for script in ('scripts/setup-wizard.sh', 'scripts/upgrade-core.sh'):
        assert '/VERSION' in (ROOT / script).read_text()


def test_release_workflow_builds_what_the_installer_downloads():
    workflow = (ROOT / '.github/workflows/release.yml').read_text()
    assert "'v[0-9]+.[0-9]+.[0-9]+'" in workflow and 'contents: write' in workflow
    assert 'scripts/build-release.sh "$GITHUB_REF_NAME" dist' in workflow
    assert 'python -m pytest -q' in workflow                     # no release from a red tree
    # A release drafted on github.com gets the same files instead of failing the job.
    assert 'types: [published]' in workflow and 'scripts/publish-release.sh "$GITHUB_REF_NAME" dist' in workflow
    build = (ROOT / 'scripts/build-release.sh').read_text()
    assert 'asset="awg31-console-$tag.tar.gz"' in build
    assert 'asset="awg31-console-$tag.tar.gz"' in INSTALL.read_text()
    assert 'sha256sum "$asset" > "$asset.sha256"' in build


def run_installer(*args, env=None):
    return subprocess.run(['bash', str(INSTALL), *args], capture_output=True, text=True, env=env, timeout=120)


def test_argument_validation_needs_no_network():
    # Parsed before the root and OS checks, so this runs anywhere.
    assert run_installer('--help').returncode == 0
    for bad in ('latest', 'v1', 'v1.2', '0.9.6', 'v1.2.3-rc1', '--force', 'v1.2.3;id'):
        result = run_installer(bad)
        assert result.returncode == 1 and 'ERROR' in result.stderr, bad


def test_non_root_gets_the_exact_commands_to_run():
    if os.geteuid() == 0:
        pytest.skip('needs a non-root user')
    result = run_installer('v0.9.6')
    assert result.returncode == 1
    assert f'bash <(curl -Ls {RAW}) v0.9.6' in result.stderr
    assert f'curl -Ls {RAW} | sudo bash -s -- v0.9.6' in result.stderr


# --- real download path against a stand-in for GitHub -------------------------

FAKE_CURL = r'''#!/usr/bin/env bash
# Stand-in for curl: serves files from $FAKE_GITHUB by URL, logs every request.
out=''; url=''; head=0; fmt=''
while (($#)); do
  case "$1" in
    -o) out="$2"; shift ;;
    -w) fmt="$2"; shift ;;
    -H|--retry|--connect-timeout|--max-time) shift ;;
    --head) head=1 ;;
    http*) url="$1" ;;
  esac
  shift
done
echo "$url" >> "$FAKE_GITHUB/requests.log"
if ((head)); then
  [[ -f "$FAKE_GITHUB/latest-redirect" ]] && printf '%s' "$(cat "$FAKE_GITHUB/latest-redirect")"
  exit 0
fi
case "$url" in
  https://api.github.com/*/releases/tags/dev-build) file="$FAKE_GITHUB/dev.json" ;;
  https://raw.githubusercontent.com/*/dev/scripts/verify-release.py) file="$FAKE_GITHUB/verify-dev.py" ;;
  https://api.github.com/*/releases/latest) file="$FAKE_GITHUB/latest.json" ;;
  'https://api.github.com/'*'/releases?per_page='*) file="$FAKE_GITHUB/releases.json" ;;
  https://github.com/*/releases/download/*) file="$FAKE_GITHUB/assets/${url##*/}" ;;
  https://raw.githubusercontent.com/*/main/scripts/verify-release.py) file="$FAKE_GITHUB/verify-release.py" ;;
  https://github.com/*/archive/refs/heads/main.tar.gz) file="$FAKE_GITHUB/main.tar.gz" ;;
  *) exit 22 ;;
esac
[[ -f "$file" ]] || exit 22
if [[ -n "$out" ]]; then cp "$file" "$out"; else cat "$file"; fi
'''


@pytest.fixture
def github(tmp_path):
    if os.geteuid() != 0:
        pytest.skip('install.sh requires root')
    if not (ROOT / '.git').exists() or not shutil.which('git'):
        pytest.skip('needs a git checkout to build a release archive')
    os_release = Path('/etc/os-release').read_text()
    if not re.search(r'^ID="?(ubuntu|rocky)"?$', os_release, flags=re.M):
        pytest.skip('unsupported OS for the installer')
    version = (ROOT / 'VERSION').read_text().strip()
    tag = f'v{version}'
    fake = tmp_path / 'github'
    (fake / 'assets').mkdir(parents=True)
    built = subprocess.run(['bash', str(ROOT / 'scripts/build-release.sh'), tag, str(fake / 'assets')],
                           capture_output=True, text=True, cwd=ROOT)
    if built.returncode != 0:
        pytest.skip('release archive needs the VERSION file to be committed: ' + built.stderr.strip()[:120])
    shutil.copy(fake / 'assets' / f'awg31-console-{tag}.tar.gz', fake / 'main.tar.gz')
    (fake / 'latest.json').write_text(listed(tag) + '\n')
    # GitHub's list, pretty-printed as the API sends it; the newest version is not first.
    (fake / 'releases.json').write_text('[\n' + ',\n'.join(listed(x) for x in ('v0.31', 'v0.9.9', tag)) + '\n]\n')
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    (bin_dir / 'curl').write_text(FAKE_CURL)
    # The signature program answers as told: its own tests are in test_v1230.py. An installed copy would come first.
    (fake / 'verify-release.py').write_text(f'import os, sys\nassert sys.argv[2:] == [{tag!r}, "--repo", "stepm65/amneziawg31-installer"] or sys.argv[2] != {tag!r}\n'
                                            'print(os.environ.get("FAKE_SIGNATURE", "Signature verified"))\nsys.exit("FAKE_SIGNATURE" in os.environ)\n')
    (bin_dir / 'curl').chmod(0o755)
    env = {**os.environ, 'PATH': f'{bin_dir}:{os.environ["PATH"]}', 'FAKE_GITHUB': str(fake)}
    env.pop('AWG31_VERSION', None)
    # Run a copy outside the repository, like `bash <(curl ...)`: no local project.
    script = tmp_path / 'install.sh'
    shutil.copy(INSTALL, script)

    def run(*args):
        return subprocess.run(['bash', str(script), '--doctor', *args], capture_output=True, text=True,
                              env=env, timeout=180, cwd=tmp_path)
    run.env = env
    return fake, tag, run


def requests(fake):
    log = fake / 'requests.log'
    return log.read_text().split() if log.exists() else []


def test_release_archive_layout_and_checksum_file(github):
    fake, tag, _ = github
    asset = fake / 'assets' / f'awg31-console-{tag}.tar.gz'
    line = (fake / 'assets' / f'{asset.name}.sha256').read_text()
    assert line == f'{hashlib.sha256(asset.read_bytes()).hexdigest()}  {asset.name}\n'
    names = subprocess.run(['tar', '-tzf', str(asset)], capture_output=True, text=True, check=True).stdout.split('\n')
    prefix = f'awg31-console-{tag}/'
    for needed in ('install.sh', 'VERSION', 'scripts/setup-wizard.sh', 'scripts/upgrade-core.sh',
                   'src/web.py', 'src/awg31ctl', 'src/fonts/exo-2-latin-wght-normal.woff2', 'LICENSE'):
        assert prefix + needed in names, needed
    assert not any(name.startswith((prefix + 'tests/', prefix + '.github/', prefix + 'docs/screenshots/'))
                   for name in names)


def test_default_installs_the_latest_release_after_verifying_it(github):
    fake, tag, run = github
    result = run()
    assert result.returncode == 0, result.stderr
    assert f'Downloading release {tag}' in result.stdout and 'SHA256 verified' in result.stdout
    assert '== OS / kernel ==' in result.stdout                  # doctor.sh from the unpacked release ran
    seen = requests(fake)
    assert any('/releases?per_page=' in u for u in seen) and not any(u.endswith('/releases/latest') for u in seen)
    assert any(u.endswith(f'/releases/download/{tag}/awg31-console-{tag}.tar.gz.sha256') for u in seen)


def test_the_highest_version_wins_over_the_latest_mark(github):
    # 0.32.1: an older version published later takes GitHub's "Latest" mark; the list decides.
    fake, tag, run = github
    (fake / 'latest.json').write_text(listed('v0.31') + '\n')
    # 1.27.2: nor do a pre-release, a draft and a release whose files are not there yet, although their numbers are higher.
    (fake / 'releases.json').write_text('[\n' + ',\n'.join((listed('v99.0.0', prerelease=True), listed('v98.0.0', draft=True), listed('v97.0.0', files=()),
                                        listed('v96.0.0', files=('', '.sha256')), listed(tag), listed('v0.9.9', files=('', '.sha256')))) + '\n]\n')
    result = run()
    assert result.returncode == 0, result.stderr
    assert f'Downloading release {tag}' in result.stdout and 'dev-latest' not in result.stdout
    # Without the list (an outage of that call), the "Latest" release is still asked.
    (fake / 'releases.json').unlink()
    (fake / 'latest.json').write_text(listed(tag) + '\n')
    (fake / 'requests.log').unlink()
    result = run()
    assert result.returncode == 0 and f'Downloading release {tag}' in result.stdout
    assert any(u.endswith('/releases/latest') for u in requests(fake))


def test_specific_version_skips_the_latest_lookup(github):
    fake, tag, run = github
    result = run(tag)
    assert result.returncode == 0, result.stderr
    assert not any('releases/latest' in u or '/releases?' in u for u in requests(fake))


def test_tampered_archive_is_rejected_and_not_unpacked(github):
    fake, tag, run = github
    asset = fake / 'assets' / f'awg31-console-{tag}.tar.gz'
    asset.write_bytes(asset.read_bytes() + b'\0')
    result = run(tag)
    assert result.returncode == 1 and 'SHA256 mismatch' in result.stderr
    assert '== OS / kernel ==' not in result.stdout


@pytest.mark.skipif(Path('/usr/local/libexec/awg31').exists(), reason='AWG31 is installed here')
def test_a_release_without_a_good_signature_is_not_installed(github, monkeypatch):
    fake, tag, run = github
    result = run(tag)
    assert 'Signature verified' in result.stdout and any(u.endswith('/verify-release.py') for u in requests(fake))
    run.env['FAKE_SIGNATURE'] = 'The signature of the release is not accepted: forged'
    result = run(tag)
    assert result.returncode == 1 and 'forged. Nothing was installed' in result.stderr and '== OS / kernel ==' not in result.stdout
    run.env['AWG31_ATTESTATION'] = 'skip'
    result = run(tag)
    assert result.returncode == 0 and 'signature of the release is not checked' in result.stdout


def test_missing_checksum_file_is_refused(github):
    fake, tag, run = github
    (fake / 'assets' / f'awg31-console-{tag}.tar.gz.sha256').unlink()
    result = run(tag)
    assert result.returncode == 1 and 'refusing to install' in result.stderr


def test_checksum_file_naming_another_file_is_refused(github):
    fake, tag, run = github
    asset = fake / 'assets' / f'awg31-console-{tag}.tar.gz'
    digest = hashlib.sha256(asset.read_bytes()).hexdigest()
    (fake / 'assets' / f'{asset.name}.sha256').write_text(f'{digest}  /etc/passwd\n')
    assert run(tag).returncode == 1


def test_unknown_release_fails_cleanly(github):
    _, _, run = github
    result = run('v9.9.9')
    assert result.returncode == 1 and 'Release v9.9.9 not found' in result.stderr


def test_dev_latest_uses_main_and_says_it_is_not_a_release(github):
    fake, _, run = github
    result = run('dev-latest')
    assert result.returncode == 0, result.stderr
    assert 'rolling build from main' in result.stdout and 'SHA256 verified' not in result.stdout
    assert any(u.endswith('/archive/refs/heads/main.tar.gz') for u in requests(fake))


def test_without_any_release_falls_back_to_the_rolling_build(github):
    fake, _, run = github
    (fake / 'latest.json').unlink()                              # API: 404, redirect: none
    (fake / 'releases.json').write_text('[]\n')                  # no releases at all
    result = run()
    assert result.returncode == 0, result.stderr
    assert 'No published release found' in result.stdout


def test_latest_lookup_survives_an_api_outage_through_the_redirect(github):
    fake, tag, run = github
    (fake / 'latest.json').unlink()
    (fake / 'releases.json').unlink()
    (fake / 'latest-redirect').write_text(f'https://github.com/stepm65/amneziawg31-installer/releases/tag/{tag}')
    result = run()
    assert result.returncode == 0, result.stderr
    assert f'Downloading release {tag}' in result.stdout


# --- publishing: titles and notes are filled in, never overwritten ------------

FAKE_GH = r'''#!/usr/bin/env bash
# Stand-in for the gh CLI: one release kept in $GH_STATE, every call logged.
echo "$*" >> "$GH_STATE/calls.log"
[[ "$1" == release ]] || exit 1
case "$2" in
  view)
    [[ -f "$GH_STATE/exists" ]] || exit 1
    case "$*" in
      *"--json name"*) cat "$GH_STATE/name" ;;
      *"--json body"*) cat "$GH_STATE/body" ;;
      *"--json isDraft"*) [[ -f "$GH_STATE/draft" ]] && cat "$GH_STATE/draft" ;;
      *"--json assets"*) [[ -f "$GH_STATE/assets" ]] && cat "$GH_STATE/assets" ;;
    esac ;;
  edit)
    shift 3
    while (($#)); do
      case "$1" in
        --draft) echo true > "$GH_STATE/draft" ;;
        --draft=false) echo false > "$GH_STATE/draft" ;;
        --title) printf '%s' "$2" > "$GH_STATE/name"; shift ;;
        --notes-file) cat "$2" > "$GH_STATE/body"; shift ;;
      esac
      shift
    done ;;
  create) touch "$GH_STATE/exists" ;;
  upload) [[ -f "$GH_STATE/lost" ]] || printf '%s\n' awg31-console-v1.2.3.tar.gz{,.sha256,.sigstore.json} > "$GH_STATE/assets" ;;
  list)
    case "$*" in
      *isDraft*) [[ -f "$GH_STATE/tags" ]] && cat "$GH_STATE/tags" ;;
      *) [[ -f "$GH_STATE/others" ]] && cat "$GH_STATE/others" ;;
    esac ;;
esac
'''


def listed(tag, *, files=('', '.sha256', '.sigstore.json'), draft=False, prerelease=False):
    """One release the way the API prints it."""
    links = ',\n'.join('      {\n        "state": "uploaded",\n        "browser_download_url": "https://github.com/stepm65/amneziawg31-installer/releases/download/%s/awg31-console-%s.tar.gz%s"\n      }' % (tag, tag, end) for end in files)
    return '  {\n    "tag_name": "%s",\n    "draft": %s,\n    "prerelease": %s,\n    "assets": [\n%s\n    ]\n  }' % (tag, str(draft).lower(), str(prerelease).lower(), links)


def publish(tmp_path, *, exists, name='', body='', keep_state=False):
    state = tmp_path / 'gh'
    state.mkdir(exist_ok=keep_state)
    (state / 'name').write_text(name)
    (state / 'body').write_text(body)
    if exists:
        (state / 'exists').write_text('')
    bin_dir = tmp_path / 'ghbin'
    bin_dir.mkdir()
    (bin_dir / 'gh').write_text(FAKE_GH)
    (bin_dir / 'gh').chmod(0o755)
    dist = tmp_path / 'dist'
    dist.mkdir()
    (dist / 'awg31-console-v1.2.3.tar.gz').write_bytes(b'x')
    (dist / 'awg31-console-v1.2.3.tar.gz.sigstore.json').write_text('{}')
    (dist / 'awg31-console-v1.2.3.tar.gz.sha256').write_text('0' * 64 + '  awg31-console-v1.2.3.tar.gz\n')
    env = {**os.environ, 'PATH': f'{bin_dir}:{os.environ["PATH"]}', 'GH_STATE': str(state),
           'GITHUB_REPOSITORY': 'stepm65/amneziawg31-installer'}
    result = subprocess.run(['bash', str(ROOT / 'scripts/publish-release.sh'), 'v1.2.3', str(dist)],
                            capture_output=True, text=True, env=env)
    return result, (state / 'calls.log').read_text(), (state / 'name').read_text(), (state / 'body').read_text()


def test_pushed_tag_creates_the_release_with_title_and_notes(tmp_path):
    result, calls, _, _ = publish(tmp_path, exists=False)
    assert result.returncode == 0, result.stderr
    assert 'release create v1.2.3' in calls and '--title v1.2.3' in calls and 'Console' not in calls
    assert '--verify-tag' in calls and 'release upload' not in calls


def test_release_drafted_on_the_site_gets_files_title_and_notes(tmp_path):
    result, calls, name, body = publish(tmp_path, exists=True)
    assert result.returncode == 0, result.stderr
    assert 'release upload v1.2.3' in calls and '--clobber' in calls and 'release create' not in calls
    assert name == 'v1.2.3'
    assert f'bash <(curl -Ls {RAW}) v1.2.3' in body and 'awg31-console-v1.2.3.tar.gz' in body


def test_title_is_the_version_alone(tmp_path):
    # Already the version: nothing to edit.
    _, calls, name, _ = publish(tmp_path, exists=True, name='v1.2.3', body='notes')
    assert name == 'v1.2.3' and 'release edit' not in calls


def test_long_title_from_earlier_versions_is_shortened(tmp_path):
    _, _, name, _ = publish(tmp_path, exists=True, name='AmneziaWG 3.1 Console 1.2.3', body='notes')
    assert name == 'v1.2.3'


def test_earlier_releases_get_the_short_title_but_authors_titles_stay(tmp_path):
    state = tmp_path / 'gh'
    state.mkdir()
    (state / 'others').write_text('v1.2.2\tAmneziaWG 3.1 Console 1.2.2\nv1.2.1\t\nv1.2.0\tWinter release\n'
                                  'v1.2.3\tAmneziaWG 3.1 Console 1.2.3\n')
    result, calls, _, _ = publish(tmp_path, exists=False, keep_state=True)
    assert result.returncode == 0, result.stderr
    assert 'release edit v1.2.2 --title v1.2.2' in calls and 'release edit v1.2.1 --title v1.2.1' in calls
    assert 'release edit v1.2.0' not in calls


def test_text_written_by_the_author_is_never_replaced(tmp_path):
    result, calls, name, body = publish(tmp_path, exists=True, name='Winter release', body='My own notes')
    assert result.returncode == 0 and name == 'Winter release' and body == 'My own notes'
    assert 'release edit' not in calls and 'release upload v1.2.3' in calls


def test_publish_refuses_bad_tags_and_missing_files(tmp_path):
    for args in (['v1.2', str(tmp_path)], ['v1.2.3', str(tmp_path)]):
        result = subprocess.run(['bash', str(ROOT / 'scripts/publish-release.sh'), *args], capture_output=True, text=True)
        assert result.returncode == 1


def test_publishing_an_older_version_gives_latest_back_to_the_newest(tmp_path):
    """0.32.1: GitHub marks the release published last as Latest; the script hands the mark to the highest version."""
    state = tmp_path / 'gh'
    state.mkdir()
    (state / 'tags').write_text('v0.31\nv1.2.3\nv1.10.0\nv1.9.9\n')
    result, calls, _, _ = publish(tmp_path, exists=True, name='v1.2.3', body='notes', keep_state=True)
    assert result.returncode == 0, result.stderr
    assert 'release edit v1.10.0 --latest' in calls.splitlines()


def test_published_files_are_not_replaced_by_a_second_run(tmp_path):
    """The tag and the release each start the workflow; the second run keeps the files in place."""
    state = tmp_path / 'gh'
    state.mkdir()
    (state / 'assets').write_text('awg31-console-v1.2.3.tar.gz\nawg31-console-v1.2.3.tar.gz.sha256\nawg31-console-v1.2.3.tar.gz.sigstore.json\n')
    result, calls, _, _ = publish(tmp_path, exists=True, name='v1.2.3', body='notes', keep_state=True)
    assert result.returncode == 0 and 'already has' in result.stdout
    assert not any(line.startswith('release upload') for line in calls.splitlines())
    # Only the archive there (a run cut short): both are uploaded again, together.
    (state / 'assets').write_text('awg31-console-v1.2.3.tar.gz\n')
    (state / 'calls.log').unlink()
    for leftover in ('ghbin', 'dist'):
        import shutil
        shutil.rmtree(tmp_path / leftover)
    result, calls, _, _ = publish(tmp_path, exists=True, name='v1.2.3', body='notes', keep_state=True)
    upload = [line for line in calls.splitlines() if line.startswith('release upload')]
    assert len(upload) == 1 and upload[0].endswith('.tar.gz.sigstore.json --clobber')


def test_a_release_without_files_waits_as_a_draft(tmp_path):
    """1.27.2: servers saw a release made on github.com some minutes before they could download it."""
    state = tmp_path / 'gh'
    state.mkdir()
    (state / 'draft').write_text('false\n'); (state / 'exists').write_text('')
    (tmp_path / 'hold').mkdir()
    (tmp_path / 'hold/gh').write_text(FAKE_GH); (tmp_path / 'hold/gh').chmod(0o755)
    env = {**os.environ, 'PATH': f'{tmp_path}/hold:{os.environ["PATH"]}', 'GH_STATE': str(state)}
    hold = lambda tag='v1.2.3': subprocess.run(['bash', str(ROOT / 'scripts/publish-release.sh'), '--hold', tag], capture_output=True, text=True, env=env)  # noqa: E731
    assert hold().returncode == 0 and (state / 'draft').read_text() == 'true\n'
    (state / 'lost').write_text('')                                            # the upload did not work: it stays hidden
    result, _, _, _ = publish(tmp_path, exists=True, keep_state=True)
    assert result.returncode == 1 and 'stays a draft' in result.stderr and (state / 'draft').read_text() == 'true\n'
    (state / 'lost').unlink(); (state / 'calls.log').unlink()
    for name in ('ghbin', 'dist'): shutil.rmtree(tmp_path / name)
    result, calls, _, _ = publish(tmp_path, exists=True, keep_state=True)
    assert result.returncode == 0 and (state / 'draft').read_text() == 'false\n'
    assert calls.index('release upload') < calls.index('--draft=false')
    assert hold().returncode == 0 and (state / 'draft').read_text() == 'false\n'      # a complete release is never hidden
    (state / 'exists').unlink()
    assert hold().returncode == 0 and hold('v1.2').returncode == 1                    # a tag alone: nothing to hide


def test_the_release_waits_for_the_checks_of_its_commit():
    import importlib.util
    spec = importlib.util.spec_from_file_location('release_checks', ROOT / 'scripts/release-checks.py')
    checks = importlib.util.module_from_spec(spec); spec.loader.exec_module(checks)
    good = [dict(name=n, status='completed', conclusion='success') for n in checks.REQUIRED]
    assert checks.verdict(good) == (set(), set()) and checks.verdict([])[1] == set(checks.REQUIRED)
    again = dict(name='fresh', status='in_progress', conclusion=None)
    assert checks.verdict([*good, again]) == (set(), set())                            # the tag started it once more
    rest = [x for x in good if x['name'] != 'fresh']
    bad = dict(name='fresh', status='completed', conclusion='failure')
    assert checks.verdict([*rest, bad]) == ({'fresh'}, set()) and checks.verdict([*rest, bad, again]) == (set(), {'fresh'})
    workflow = (ROOT / '.github/workflows/release.yml').read_text()
    for step in ('--hold "$GITHUB_REF_NAME"', 'release-checks.py "$GITHUB_SHA"', 'changelog-section.py "$GITHUB_REF_NAME" "$file"'): assert step in workflow
    jobs = ''.join((ROOT / '.github/workflows' / f'{n}.yml').read_text() for n in ('test', 'smoke-install', 'smoke-vm'))
    for name in checks.REQUIRED: assert re.search(r'\b' + name.split(' ')[0] + r'\b', jobs), name
