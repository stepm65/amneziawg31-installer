#!/usr/bin/env bash
# New upstream versions of what the installer pins (weekly upkeep, 1.0.4): the AmneziaWG kernel module
# commit and the amneziawg-tools tag in scripts/prepare-awg31.sh. One Markdown line per finding.
set -Euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
prepare="$ROOT/scripts/prepare-awg31.sh"
commit="$(sed -nE 's/^KERNEL_COMMIT=([0-9a-f]{40})$/\1/p' "$prepare")"
tools="$(sed -nE 's/^TOOLS_TAG=(v[0-9.]+)$/\1/p' "$prepare")"
module=https://github.com/amnezia-vpn/amneziawg-linux-kernel-module
tools_repo=https://github.com/amnezia-vpn/amneziawg-tools
if head="$(git ls-remote "$module.git" HEAD 2>/dev/null | cut -f1)" && [[ -n "$head" ]]; then
    if [[ "$head" != "$commit" ]]; then
        work="$(mktemp -d)"; trap 'rm -rf -- "$work"' EXIT
        info=''
        if git clone -q --filter=blob:none "$module.git" "$work/m" 2>/dev/null; then
            info=", новых коммитов: $(git -C "$work/m" rev-list --count "$commit..HEAD" 2>/dev/null || echo '?'); последний: $(git -C "$work/m" log -1 --format='%h %cs %s' HEAD)"
        fi
        echo "- Модуль ядра AmneziaWG: в upstream есть изменения после закреплённого ${commit:0:12}${info}. Изменения: $module/compare/$commit...HEAD"
    fi
else
    echo "- Модуль ядра AmneziaWG: не удалось проверить $module"
fi
if tags="$(git ls-remote --tags --refs "$tools_repo.git" 2>/dev/null)" && [[ -n "$tags" ]]; then
    latest="$(sed -nE 's#.*refs/tags/(v[0-9]+\.[0-9]+\.[0-9]+)$#\1#p' <<<"$tags" | sort -V | tail -n1)"
    if [[ -n "$latest" && "$latest" != "$tools" && "$(printf '%s\n%s\n' "$tools" "$latest" | sort -V | tail -n1)" == "$latest" ]]; then
        echo "- Утилиты amneziawg-tools: вышла $latest (закреплена $tools): $tools_repo/releases"
    fi
else
    echo "- Утилиты amneziawg-tools: не удалось проверить $tools_repo"
fi
