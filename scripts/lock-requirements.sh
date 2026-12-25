#!/usr/bin/env bash
# Regenerate src/requirements.txt (exact versions and hashes) from src/requirements.in.
# One file for Python 3.11 and newer: the panel does not run on an older one (since 0.38 Rocky Linux 9 gets
# python3.12). 1.26: the pins for 3.9 and 3.10 are gone; those versions no longer get security fixes, and the
# tests of the system-Python parts on Rocky 9's Python 3.9 install the ranges of requirements.in instead.
# Needs uv (https://docs.astral.sh/uv/). Run the tests on 3.12 and the newest Python afterwards.
set -Eeuo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
command -v uv >/dev/null || { echo 'uv is required: pip install uv' >&2; exit 1; }
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
uv pip compile "$root/src/requirements.in" --universal --python-version 3.11 --generate-hashes --no-header -o "$tmp" >/dev/null
{
    printf '# Exact versions with hashes: every installation gets exactly what the tests ran with (0.38).\n'
    printf '# Generated from requirements.in by scripts/lock-requirements.sh; do not edit by hand.\n'
    sed 's#-r /[^ ]*/src/requirements.in#-r src/requirements.in#' "$tmp"
} > "$root/src/requirements.txt"
echo "src/requirements.txt: $(grep -c '^[a-z]' "$root/src/requirements.txt") pins"
