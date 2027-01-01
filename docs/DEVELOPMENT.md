# Development

**English** · [Русский](DEVELOPMENT.ru.md) · ← [README](../README.md)

```bash
python -m pip install -r src/requirements.txt          # exact versions with hashes
python -m pip install pytest httpx cryptography
python -m pytest -q
```

Python packages are pinned with hashes in `src/requirements.txt`; to update them, change the ranges in `src/requirements.in` and run `bash scripts/lock-requirements.sh` (needs `uv`), then the tests on Python 3.12 and the newest one.

The panel: `src/web.py` holds the core (settings, sign-in, sessions, the page frame) and runs the parts in `src/webparts/` — one file per area — in its own namespace, in the order of `web.PARTS` (routes match in the order they are added). A part has no imports of its own and uses any name of the panel; tests replace `web.ctl` and the like and reach every part. Texts are in `src/locales/{ru,en}.json`, controller errors in `src/locales/controller-errors.json`, pure helpers in `src/panelkit.py`.

The controller and the root-only tools are built the same way: `src/awg31ctl` with its parts in `src/ctl/`, `src/awg31admin.py` with its parts in `src/admin/`. On a server the parts are in `/usr/local/libexec/awg31/{ctl,admin}`; `scripts/install-parts.sh` puts them there before the programs themselves. Add a new part to `PARTS` of its program.

Lint a program with its parts as one module (`web`, `ctl` or `admin`): `python3 tests/websource.py ctl | ruff check --stdin-filename src/ctl_full.py -`. Tests that need the whole text of a program take it from `websource.whole('ctl')`.

The light theme is derived from the dark one by a script: after editing `src/panel.css` or `src/md3.css` run `python3 scripts/light-theme.py` (a test checks that the generated part of `md3.css` is current). Browser tests run in Chromium; `AWG31_TEST_BROWSERS=chromium,firefox,webkit` adds Firefox and WebKit (needs `python -m playwright install firefox webkit`).

Every Monday the "Weekly upkeep" workflow builds the pinned module against the newest kernels of every supported system (`tests/kmod/build-check.sh`, with the installer's own `scripts/kmod-source.sh`), checks upstream AmneziaWG (`tests/upkeep/upstream.sh`) and the Python packages (`tests/upkeep/python-outdated.py`), and keeps one issue, "Еженедельная проверка", with what it found. Run it by hand from the Actions tab (Run workflow).

Releases are built by GitHub Actions: set the number in `VERSION`, then push a tag `vX.Y.Z` or publish a release with that tag on github.com, and the workflow runs the tests, builds `awg31-console-vX.Y.Z.tar.gz` with its `.sha256` and publishes the release. A release published on github.com becomes a draft until its files are uploaded (about six minutes), and nothing is published from a commit whose required checks did not pass. The text of the release also takes in the versions before it that never got a release.

Third-party components and font licences are listed in [THIRD_PARTY.md](../THIRD_PARTY.md).
