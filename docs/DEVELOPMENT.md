# Development

**English** · [Русский](DEVELOPMENT.ru.md) · ← [README](../README.md)

```bash
python -m pip install -r src/requirements.txt          # exact versions with hashes
python -m pip install pytest httpx cryptography
python -m pytest -q
```

Python packages are pinned with hashes in `src/requirements.txt`; to update them, change the ranges in `src/requirements.in` and run `bash scripts/lock-requirements.sh` (needs `uv`), then the tests on Python 3.9 and the newest one.

The light theme is derived from the dark one by a script: after editing `src/panel.css` or `src/md3.css` run `python3 scripts/light-theme.py` (a test checks that the generated part of `md3.css` is current). Browser tests run in Chromium; `AWG31_TEST_BROWSERS=chromium,firefox,webkit` adds Firefox and WebKit (needs `python -m playwright install firefox webkit`).

Releases are built by GitHub Actions: set the number in `VERSION`, then push a tag `vX.Y.Z` or publish a release with that tag on github.com, and the workflow runs the tests, builds `awg31-console-vX.Y.Z.tar.gz` with its `.sha256` and publishes the release.

Third-party components and font licences are listed in [THIRD_PARTY.md](../THIRD_PARTY.md).
