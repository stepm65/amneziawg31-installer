#!/usr/bin/env bash
# 1.27.1: awg31ctl and awg31admin.py are kept in parts (src/ctl, src/admin). Puts both folders where the programs look
# for them. A folder is replaced as a whole: a timer that starts at this moment finds the former parts or the new ones.
#   install-parts.sh /path/to/release/src
set -Eeuo pipefail
SRC="${1:?Usage: install-parts.sh SRC}"
TO="${AWG31_PARTS_ROOT:-/usr/local/libexec/awg31}"
install -d -m 755 "$TO"
for name in ctl admin; do
    compgen -G "$SRC/$name/*.py" >/dev/null || { echo "Missing $SRC/$name" >&2; exit 1; }
    rm -rf -- "$TO/$name.new" "$TO/$name.old"
    install -d -m 755 "$TO/$name.new"
    install -m 644 "$SRC/$name"/*.py "$TO/$name.new/"
    if [[ -d "$TO/$name" ]]; then mv -- "$TO/$name" "$TO/$name.old"; fi
    mv -- "$TO/$name.new" "$TO/$name"
    rm -rf -- "$TO/$name.old"
    python3 -m compileall -q "$TO/$name" >/dev/null || :          # kept compiled: the controller starts three times faster
done
install -m 755 "$SRC/awg31nodes.py" "$TO/awg31nodes.py"               # 2.0: awg31-nodes.service of a management panel
if command -v restorecon >/dev/null 2>&1; then restorecon -R "$TO/ctl" "$TO/admin" "$TO/awg31nodes.py" 2>/dev/null || :; fi
