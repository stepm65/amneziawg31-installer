#!/usr/bin/env bash
# Publish a build of the dev branch (1.26). Used by .github/workflows/dev-build.yml.
# All builds lie on one page, "dev-build", marked as a pre-release: neither the installer without arguments nor a panel
# on the main channel looks at it. Its title, "dev-57 (1.26.0)", names the newest build; servers read it there.
# Usage: scripts/publish-dev.sh dev-N DIST_DIR   (needs the gh CLI and GH_TOKEN)
set -Eeuo pipefail
build="${1:?usage: publish-dev.sh dev-N DIST_DIR}"
dist="${2:?usage: publish-dev.sh dev-N DIST_DIR}"
page=dev-build
keep=3                      # earlier builds that stay for download
[[ "$build" =~ ^dev-[1-9][0-9]{0,6}$ ]] || { echo "Invalid build: $build" >&2; exit 1; }
asset="awg31-console-$build.tar.gz"
files=("$dist/$asset" "$dist/$asset.sha256" "$dist/$asset.sigstore.json")
for file in "${files[@]}"; do [[ -f "$file" ]] || { echo "Missing $file" >&2; exit 1; }; done
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
repo="${GITHUB_REPOSITORY:-stepm65/amneziawg31-installer}"
commit="${GITHUB_SHA:-$(git -C "$root" rev-parse HEAD)}"
version="$(tr -d '[:space:]' < "$root/VERSION")"
notes="$(mktemp)"
trap 'rm -f -- "$notes"' EXIT
{
    if english="$(python3 "$root/scripts/changelog-section.py" "$version" "$root/CHANGELOG.md" 2>/dev/null)"; then printf "## What's new\n\n%s\n\n" "$english"; fi
    if russian="$(python3 "$root/scripts/changelog-section.py" "$version" "$root/CHANGELOG.ru.md" 2>/dev/null)"; then printf '## Что нового\n\n%s\n\n' "$russian"; fi
    cat <<NOTES
## A build of the dev branch, not a release

Built from $commit after every automatic check of that commit. On a server, as root:

\`\`\`bash
bash <(curl -Ls https://raw.githubusercontent.com/$repo/dev/install.sh) dev
\`\`\`
NOTES
} >"$notes"

if gh release view "$page" >/dev/null 2>&1; then
    # An old run started again must not take the page back.
    shown="$(gh release view "$page" --json name --jq .name)"
    if [[ "$shown" =~ ^dev-([0-9]+) && "${BASH_REMATCH[1]}" -gt "${build#dev-}" ]]; then echo "$shown is newer than $build; nothing to do"; exit 0; fi
    # The files first, the title that sends servers to them last.
    gh release upload "$page" "${files[@]}" --clobber
    gh release edit "$page" --title "$build ($version)" --notes-file "$notes" --prerelease
else
    gh release create "$page" "${files[@]}" --prerelease --latest=false --target "$commit" --title "$build ($version)" --notes-file "$notes"
fi
# "Source code" on the page belongs to its tag: it follows the build. Best effort, like the cleaning below.
gh api -X PATCH "repos/$repo/git/refs/tags/$page" -f sha="$commit" -F force=true >/dev/null 2>&1 || echo "The tag $page stays where it was" >&2
gh release view "$page" --json assets --jq '.assets[].name' | sed -nE 's/^awg31-console-dev-([0-9]+)\.tar\.gz$/\1/p' | sort -rn | tail -n "+$((keep + 1))" |
while read -r old; do
    for end in '' .sha256 .sigstore.json; do gh release delete-asset "$page" "awg31-console-dev-$old.tar.gz$end" --yes >/dev/null 2>&1 || :; done
done || :
echo "Published $build ($version)"
