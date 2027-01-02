#!/usr/bin/env python3
"""No release from a commit that was not checked (1.27.2): waits until every required check of it passed once.
Usage: release-checks.py SHA   (needs the gh CLI, GH_TOKEN and GITHUB_REPOSITORY)"""
import json
import os
import subprocess
import sys
import time

REQUIRED = ('lint', 'test (3.9)', 'test (3.12)', 'test (3.14)', 'fresh', 'manager', 'rocky9', 'rocky10', 'ubuntu2604')


def verdict(runs):
    """({checks that failed}, {checks still awaited}). One success is enough: the tag starts the same checks again."""
    failed, waiting = set(), set()
    for name in REQUIRED:
        mine = [r for r in runs if r.get('name') == name]
        if any(r.get('conclusion') == 'success' for r in mine): continue
        (failed if mine and all(r.get('status') == 'completed' for r in mine) else waiting).add(name)
    return failed, waiting


def fetch(sha):
    path = f'repos/{os.environ["GITHUB_REPOSITORY"]}/commits/{sha}/check-runs?per_page=100&filter=all'
    done = subprocess.run(['gh', 'api', '--paginate', path, '--jq', '.check_runs[]|{name,status,conclusion}'], capture_output=True, text=True, timeout=120)
    if done.returncode: raise OSError(done.stderr.strip()[-200:])
    return [json.loads(line) for line in done.stdout.splitlines() if line.strip()]


def main(sha, patience=100 * 60, pause=30):
    end = time.monotonic() + patience
    while True:
        try: failed, waiting = verdict(fetch(sha))
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc: failed, waiting = set(), {f'GitHub did not answer: {exc}'}
        if failed: sys.exit(f'::error::These checks of {sha} failed: {", ".join(sorted(failed))}. The release is not published.')
        if not waiting: return print('Every required check of this commit passed')
        if time.monotonic() > end: sys.exit(f'::error::Still without a result: {", ".join(sorted(waiting))}. The release is not published.')
        print('Waiting for', ', '.join(sorted(waiting)), flush=True)
        time.sleep(pause)


if __name__ == '__main__':
    if len(sys.argv) != 2: sys.exit(__doc__)
    main(sys.argv[1])
