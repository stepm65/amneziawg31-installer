"""0.32.1: the newest version is chosen by its number, not by GitHub's "Latest" mark."""
import io
import json
from pathlib import Path

from test_workflows import ui  # noqa: F401  (pytest fixture)

ROOT = Path(__file__).resolve().parents[1]


def test_the_panel_hint_takes_the_highest_version(ui, monkeypatch):
    app, _, _ = ui
    releases = [{'tag_name': 'v0.31', 'html_url': 'https://github.com/stepm65/amneziawg31-installer/releases/tag/v0.31'},
                {'tag_name': 'v99.1.0', 'draft': True}, {'tag_name': 'v99.0.0', 'prerelease': True},
                {'tag_name': 'v0.30.0', 'body': 'old'},
                {'tag_name': 'v9.2.0', 'body': 'new', 'html_url': 'https://github.com/stepm65/amneziawg31-installer/releases/tag/v9.2.0'},
                {'tag_name': 'v9.10.0', 'body': 'newest', 'html_url': 'https://github.com/stepm65/amneziawg31-installer/releases/tag/v9.10.0'}]
    for x in releases: x['assets'] = [{'name': f"awg31-console-{x['tag_name']}.tar.gz{end}", 'state': 'uploaded'} for end in ('', '.sha256', '.sigstore.json')]
    seen = []
    def urlopen(request, timeout):
        seen.append(request.full_url)
        return io.BytesIO(json.dumps(releases).encode())
    monkeypatch.setattr('urllib.request.urlopen', urlopen)
    assert app._fetch_latest_release() is True
    assert app._latest['tag'] == 'v9.10.0' and app._latest['body'] == 'newest' and app._latest['url'].endswith('/v9.10.0')
    assert seen == ['https://api.github.com/repos/stepm65/amneziawg31-installer/releases?per_page=30']
    # 1.27.2: a version whose files are not there yet is not offered, the one below it is.
    for files in ([], releases[-1]['assets'][:2], [*releases[-1]['assets'][:2], {**releases[-1]['assets'][2], 'state': 'starter'}]):
        releases[-1]['assets'] = files
        assert app._fetch_latest_release() is True and app._latest['tag'] == 'v9.2.0'
    releases[:] = [{'tag_name': 'v0.31'}]
    assert app._fetch_latest_release() is False


def test_publishing_gives_the_latest_mark_back_to_the_highest_version():
    script = (ROOT / 'scripts/publish-release.sh').read_text()
    tail = script[script.index('# GitHub marks the release published last'):]
    assert "select((.isDraft or .isPrerelease)|not)" in tail and 'sort -V | tail -n1' in tail
    assert 'gh release edit "$newest" --latest' in tail
    installer = (ROOT / 'install.sh').read_text()
    assert installer.index('/releases?per_page=50') < installer.index('/releases/latest')
