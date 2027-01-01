#!/usr/bin/env bash
# Publish the built archive for a tag. Used by .github/workflows/release.yml.
# Works for both ways of starting a release:
#   - a pushed tag: the release does not exist yet and is created here;
#   - a release drafted on github.com: files are attached to it, and an empty
#     title or description is filled in (text the author wrote is never replaced).
# The title is the version alone (the tag, e.g. v1.2.3): it reads best in the list.
# Usage: scripts/publish-release.sh vX.Y.Z DIST_DIR   (needs the gh CLI and GH_TOKEN)
#        scripts/publish-release.sh --hold vX.Y.Z     a release without its files becomes a draft until they are there
set -Eeuo pipefail
complete(){  # are the archive, its sum and its signature all there?
    local have; have="$(gh release view "$1" --json assets --jq '.assets[]|select(.state==null or .state=="uploaded")|.name' 2>/dev/null || :)"
    grep -qxF -- "awg31-console-$1.tar.gz" <<<"$have" && grep -qxF -- "awg31-console-$1.tar.gz.sha256" <<<"$have" && grep -qxF -- "awg31-console-$1.tar.gz.sigstore.json" <<<"$have"
}
if [[ "${1:-}" == --hold ]]; then
    # 1.27.2: a release made on github.com is public at once, while its files take minutes: servers saw a version they could not download.
    [[ "${2:-}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid tag: ${2:-}" >&2; exit 1; }
    if [[ "$(gh release view "$2" --json isDraft --jq .isDraft 2>/dev/null || :)" == false ]] && ! complete "$2"; then
        gh release edit "$2" --draft
        echo "The release $2 is a draft until its files are checked and uploaded"
    fi
    exit 0
fi
tag="${1:?usage: publish-release.sh vX.Y.Z DIST_DIR}"
dist="${2:?usage: publish-release.sh vX.Y.Z DIST_DIR}"
repo="${GITHUB_REPOSITORY:-stepm65/amneziawg31-installer}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid tag: $tag" >&2; exit 1; }
asset="awg31-console-$tag.tar.gz"
[[ -f "$dist/$asset" && -f "$dist/$asset.sha256" && -f "$dist/$asset.sigstore.json" ]] || { echo "Missing $asset, its .sha256 or its signature in $dist" >&2; exit 1; }
title="$tag"
# Titles that earlier versions of this script wrote, and so may be replaced.
old_title="AmneziaWG 3.1 Console ${tag#v}"
notes="$(mktemp)"
trap 'rm -f -- "$notes"' EXIT
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# 1.27.2: a version that never got a release is told about in the next one: servers come from the release before.
before="$( (gh release list --limit 200 --json tagName,isDraft,isPrerelease --jq '.[]|select((.isDraft or .isPrerelease)|not)|.tagName' 2>/dev/null || :; echo "$tag") |
           { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || :; } | sort -Vu | sed "/^${tag//./\\.}\$/,\$d" | tail -n1)"
before="${before:-$tag}"
{
    # What is new: the section of this version from the changelogs, when there is one.
    if english="$(python3 "$root/scripts/changelog-section.py" "$tag" "$root/CHANGELOG.md" "$before" 2>/dev/null)"; then
        printf "## What's new\n\n%s\n\n" "$english"
    fi
    if russian="$(python3 "$root/scripts/changelog-section.py" "$tag" "$root/CHANGELOG.ru.md" "$before" 2>/dev/null)"; then
        printf '## Что нового\n\n%s\n\n' "$russian"
    fi
    cat <<NOTES
## Install or update

Run as root:

\`\`\`bash
bash <(curl -Ls https://raw.githubusercontent.com/$repo/main/install.sh) $tag
\`\`\`

The installer verifies \`$asset\` against the \`.sha256\` file published here and aborts on a mismatch.
It also checks the signature (\`$asset.sigstore.json\`): the archive was built by GitHub Actions of this repository for this tag.
By hand: \`gh attestation verify $asset --repo $repo\`.
NOTES
} >"$notes"

if gh release view "$tag" >/dev/null 2>&1; then
    # A tag made together with its release starts this workflow twice (the push and the release).
    # Files already published stay: replacing them deletes them first, and an update that
    # downloads at that moment gets a 404. A half-published pair is replaced whole,
    # so the checksum always belongs to the archive next to it.
    if complete "$tag"; then
        echo "The release $tag already has $asset, its checksum and its signature; they stay as they are"
    else
        gh release upload "$tag" "$dist/$asset" "$dist/$asset.sha256" "$dist/$asset.sigstore.json" --clobber
    fi
    current_title="$(gh release view "$tag" --json name --jq .name)"
    current_notes="$(gh release view "$tag" --json body --jq .body)"
    # GitHub shows the last commit subject when the title is empty.
    if [[ -z "${current_title//[[:space:]]/}" || "$current_title" == "$old_title" ]]; then
        gh release edit "$tag" --title "$title"
    fi
    if [[ -z "${current_notes//[[:space:]]/}" ]]; then
        gh release edit "$tag" --notes-file "$notes"
    fi
    if [[ "$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null || :)" == true ]]; then
        complete "$tag" || { echo "The files of $tag did not arrive; the release stays a draft" >&2; exit 1; }
        gh release edit "$tag" --draft=false
    fi
else
    gh release create "$tag" "$dist/$asset" "$dist/$asset.sha256" "$dist/$asset.sigstore.json" --verify-tag --title "$title" --notes-file "$notes"
fi

# Earlier releases keep the long title that older versions of this script wrote,
# or none at all; give them the version alone too. Titles authors chose stay.
# Best effort: a failure here never fails the release that was just published.
gh release list --limit 200 --json tagName,name --jq '.[]|[.tagName,.name]|@tsv' 2>/dev/null |
while IFS=$'\t' read -r other other_title; do
    [[ "$other" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$other" != "$tag" ]] || continue
    if [[ -z "${other_title//[[:space:]]/}" || "$other_title" == "AmneziaWG 3.1 Console ${other#v}" ]]; then
        gh release edit "$other" --title "$other" >/dev/null || :
    fi
done || :

# GitHub marks the release published last as "Latest", also an older version published
# after a newer one. Give the mark back to the highest version (0.32.1); the installer and
# the panel choose by version number as well. Best effort, like the titles above.
newest="$(gh release list --limit 200 --json tagName,isDraft,isPrerelease \
            --jq '.[]|select((.isDraft or .isPrerelease)|not)|.tagName' 2>/dev/null |
          grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n1 || :)"
if [[ -n "$newest" ]]; then
    gh release edit "$newest" --latest >/dev/null 2>&1 || echo "Could not mark $newest as the latest release" >&2
fi
