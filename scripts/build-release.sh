#!/usr/bin/env bash
# Build the release archive and its SHA256 file exactly as install.sh expects:
#   awg31-console-vX.Y.Z.tar.gz         (top-level directory awg31-console-vX.Y.Z/)
#   awg31-console-vX.Y.Z.tar.gz.sha256  ("<sha256>  <file name>", one line)
# or, for a build of the dev branch (1.26), awg31-console-dev-N.tar.gz with a BUILD file: "dev-N COMMIT".
# Usage: scripts/build-release.sh vX.Y.Z|dev-N [output-dir] [git-ref]
set -Eeuo pipefail
tag="${1:?usage: build-release.sh vX.Y.Z|dev-N [output-dir] [git-ref]}"
out="${2:-dist}"
ref="${3:-HEAD}"
[[ "$tag" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+|dev-[1-9][0-9]{0,6})$ ]] || { echo "Invalid tag: $tag" >&2; exit 1; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(git -C "$root" show "$ref:VERSION" | tr -d '[:space:]')"
extra=()
if [[ "$tag" == dev-* ]]; then
    extra=(--add-virtual-file="awg31-console-$tag/BUILD:$tag $(git -C "$root" rev-parse "$ref")")
elif [[ "v$version" != "$tag" ]]; then echo "VERSION file says $version, tag is $tag" >&2; exit 1
fi
mkdir -p "$out"
asset="awg31-console-$tag.tar.gz"
git -C "$root" archive --format=tar.gz --prefix="awg31-console-$tag/" "${extra[@]}" -o "$(cd "$out" && pwd)/$asset" "$ref"
(cd "$out" && sha256sum "$asset" > "$asset.sha256")
echo "Built $out/$asset"
cat "$out/$asset.sha256"
