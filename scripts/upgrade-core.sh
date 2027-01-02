#!/usr/bin/env bash
# Upgrade controller and web together, preserving every running AWG interface.
set -Eeuo pipefail
umask 077
say() { printf '[AWG31 upgrade] %s\n' "$*"; }
die() { echo "[ERROR] $*" >&2; exit 1; }
[[ ${EUID} -eq 0 ]] || die 'Run as root'
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
APP=/opt/awg31-panel
CTR=/usr/local/sbin/awg31ctl
MGR=/usr/local/sbin/awg31mgr
SUD=/etc/sudoers.d/awg31-panel
[[ ! -e /run/awg31-firewall-pending.json && ! -e /etc/awg31-panel/firewall-trial.json ]] || die 'Confirm or revert temporary firewall rules before updating'
# Do not require awg0: it may have been deleted while other servers remain.
# The installed application and controller are checked below.
[[ -f "$APP/web.py" && -x "$APP/.venv/bin/python3" && -f "$CTR" ]] || die 'Existing panel/controller missing'
id awgpanel >/dev/null 2>&1 || die 'awgpanel user not found'
for f in web.py panelkit.py amnezialink.py quicinitial.py awg31import.py awg31webauthn.py awg31client.py awg31helper panel.css md3.css panel.js awg31ctl awg31mgr awg31admin.py awg31dns.py awg31bot.py; do
    [[ -f "$DIR/src/$f" ]] || die "Missing src/$f"
done
[[ -f "$DIR/scripts/sudoers.sh" ]] || die 'Missing scripts/sudoers.sh'
# 0.48: the texts of the panel (web.py reads them at start), checked like the code.
compgen -G "$DIR/src/webparts/*.py" >/dev/null || die 'Missing src/webparts'
for f in ru en controller-errors; do
    python3 -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$DIR/src/locales/$f.json" 2>/dev/null || die "Missing or broken src/locales/$f.json"
done
compgen -G "$DIR/src/fonts/*.woff2" >/dev/null || die 'Missing src/fonts/*.woff2'
"$APP/.venv/bin/python3" -m py_compile "$DIR/src/web.py" "$DIR"/src/webparts/*.py "$DIR/src/panelkit.py" "$DIR/src/amnezialink.py" "$DIR/src/quicinitial.py" "$DIR/src/awg31import.py" "$DIR/src/awg31webauthn.py"
python3 -m py_compile "$DIR"/src/ctl/*.py "$DIR"/src/admin/*.py "$DIR/src/awg31ctl" "$DIR/src/awg31mgr" "$DIR/src/awg31admin.py" "$DIR/src/awg31dns.py" "$DIR/src/awg31helper" "$DIR/src/awg31client.py"
# A snapshot of the whole installed program (and, as recovery material, the
# databases and server configurations): a failed update returns to it at once,
# and `sudo awg31 rollback` returns to it later. The newest five are kept.
[[ -f "$DIR/scripts/awg31-snapshot.py" ]] || die 'Missing scripts/awg31-snapshot.py'
backup="$(python3 "$DIR/scripts/awg31-snapshot.py" create --reason upgrade --to "$(tr -d '[:space:]' < "$DIR/VERSION" 2>/dev/null || :)")" ||
    die 'Cannot take a snapshot of the installed version; nothing was changed'
say "Snapshot of the installed version: $backup"
# 1.28: what works now has to work after the update; compared at the end.
python3 "$DIR/scripts/update-health.py" before || say 'WARNING: the state before the update could not be read; there will be no comparison'
restore(){
    say "Update failed: restoring the previous version from $backup"
    if [[ -d "$APP/.venv.old" ]]; then rm -rf "$APP/.venv"; mv "$APP/.venv.old" "$APP/.venv"; fi
    python3 "$DIR/scripts/awg31-snapshot.py" restore "$(basename -- "$backup")" --no-snapshot || say 'WARNING: automatic restore failed; see sudo awg31 rollback'
}
completed=0
trap 'if [[ $completed -eq 0 ]]; then restore; fi' EXIT
say 'Updating root-only controller and multi-server manager'
bash "$DIR/scripts/install-parts.sh" "$DIR/src"          # before the programs that run them
install -o root -g root -m 755 "$DIR/src/awg31ctl" "$CTR"
install -o root -g root -m 755 "$DIR/src/awg31mgr" "$MGR"
install -o root -g root -m 644 "$DIR/src/awg31admin.py" /usr/local/sbin/awg31admin.py
install -o root -g root -m 644 "$DIR/src/awg31dns.py" /usr/local/sbin/awg31dns.py
install -d -o root -g root -m 755 /usr/local/libexec/awg31/scripts
install -o root -g root -m 755 "$DIR/src/awg31bot.py" /usr/local/libexec/awg31/telegram-probe.py
install -o root -g root -m 755 "$DIR/scripts/restore-backup.py" /usr/local/libexec/awg31/scripts/restore-backup.py
install -o root -g root -m 755 "$DIR/scripts/awg31-snapshot.py" /usr/local/libexec/awg31/scripts/awg31-snapshot.py
install -o root -g root -m 755 "$DIR/scripts/update-run.sh" /usr/local/libexec/awg31/scripts/update-run.sh
install -o root -g root -m 755 "$DIR/scripts/update-health.py" /usr/local/libexec/awg31/scripts/update-health.py
say 'Checking existing server inventory'
"$MGR" servers </dev/null
say 'Installing narrowly scoped sudo permission'
source "$DIR/scripts/sudoers.sh"
# Only our own file is validated: an unrelated broken file in sudoers.d must not block updates.
awg31_install_sudoers "$SUD" || die 'Cannot install sudoers allowlist'
say 'Updating web UI files'
install -o root -g root -m 644 "$DIR/src/amnezialink.py" "$APP/amnezialink.py"
install -o root -g root -m 644 "$DIR/src/quicinitial.py" "$APP/quicinitial.py"
install -o root -g root -m 644 "$DIR/src/panelkit.py" "$APP/panelkit.py"
install -o root -g root -m 644 "$DIR/src/awg31import.py" "$APP/awg31import.py"
install -o root -g root -m 644 "$DIR/src/awg31webauthn.py" "$APP/awg31webauthn.py"
install -o root -g root -m 644 "$DIR/src/awg31bot.py" "$APP"/awg31bot.py
install -o root -g root -m 644 "$DIR/src/awg31client.py" "$APP/awg31client.py"
install -d -o root -g root -m 755 "$APP/locales" "$APP/webparts"
# 1.0.3: parts of a newer layout are replaced as a whole; a part that is gone must not linger.
rm -f -- "$APP"/webparts/*.py
install -o root -g root -m 644 "$DIR"/src/webparts/*.py "$APP/webparts/"
install -o root -g root -m 644 "$DIR"/src/locales/*.json "$APP/locales/"
install -o root -g root -m 644 "$DIR/src/web.py" "$APP/web.py"
install -o root -g root -m 644 "$DIR/src/panel.css" "$APP/panel.css"
install -o root -g root -m 644 "$DIR/src/md3.css" "$APP/md3.css"
install -o root -g root -m 644 "$DIR/src/panel.js" "$APP/panel.js"
if [[ -f "$DIR/VERSION" ]]; then install -o root -g root -m 644 "$DIR/VERSION" "$APP/VERSION"; fi
# 1.26: which build of the dev branch this is; a release has no such file.
if [[ -f "$DIR/BUILD" ]]; then install -o root -g root -m 644 "$DIR/BUILD" "$APP/BUILD"; else rm -f -- "$APP/BUILD"; fi
# Self-hosted UI fonts (no CDN); older installations do not have them yet.
install -d -o root -g root -m 755 "$APP/fonts"
install -o root -g root -m 644 "$DIR"/src/fonts/* "$APP/fonts/"
# Exact versions with hashes (0.38): every server gets the packages the tests ran with, and a package
# changed on PyPI is refused. Fixes of FastAPI/Starlette and friends arrive with releases. A failure
# (for example PyPI unreachable) keeps the packages that already work.
install -o root -g root -m 644 "$DIR/src/requirements.txt" "$APP/requirements.txt"
source "$DIR/scripts/os-support.sh"
# 0.38: an environment on Python older than 3.11 (Rocky Linux 9) is built again on a newer one; the old one
# is kept until the panel has started, and put back if the update fails.
if ! "$APP/.venv/bin/python3" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    if newpy="$(awg31_panel_python)"; then
        say "Moving the panel from Python $("$APP/.venv/bin/python3" -V 2>&1 | cut -d' ' -f2) to $("$newpy" -V 2>&1 | cut -d' ' -f2): the packages for the old one have known vulnerabilities"
        # A venv cannot be moved (its scripts name their own path), so it is built in place: the old one steps aside.
        rm -rf "$APP/.venv.old"
        mv "$APP/.venv" "$APP/.venv.old"
        if "$newpy" -m venv "$APP/.venv" &&
           "$APP/.venv/bin/pip" install --disable-pip-version-check --quiet -r "$APP/requirements.txt" &&
           "$APP/.venv/bin/python3" -c 'import fastapi, uvicorn, qrcode, PIL, multipart, itsdangerous'; then
            chgrp -R awgpanel "$APP/.venv" && chmod -R g+rX "$APP/.venv"      # built under umask 077
        else
            rm -rf "$APP/.venv"
            mv "$APP/.venv.old" "$APP/.venv"
            say 'WARNING: the new Python environment could not be built; the panel keeps the old one'
        fi
    else
        say 'WARNING: no Python 3.11 or newer here; the panel keeps its old Python, whose packages get no more fixes. Install python3.12 and update again'
    fi
fi
say 'Installing the tested Python packages (exact versions, checked by hash)'
if "$APP/.venv/bin/pip" install --disable-pip-version-check --quiet --upgrade -r "$APP/requirements.txt"; then
    "$APP/.venv/bin/pip" freeze --disable-pip-version-check > "$APP/installed-packages.txt" 2>/dev/null || :
    chgrp -R awgpanel "$APP/.venv" && chmod -R g+rX "$APP/.venv"
else
    say 'WARNING: Python packages were not refreshed; continuing with the installed ones'
fi
port="$(systemctl cat awg31-panel.service | sed -nE 's/.*--port ([0-9]+).*/\1/p' | tail -n1)"
[[ "$port" =~ ^[0-9]+$ ]] || die 'Cannot detect localhost panel port'
manager=0; if [[ -f /etc/awg31-panel/role.json ]]; then manager=1; fi            # 2.0: a management panel has no VPN
if ((!manager)); then
    say 'Kernel network settings for VPN routing (/etc/sysctl.d/96-awg31-network.conf)'
    awg31_network_sysctl
fi
say 'Updating the control helper'
awg31_install_helper "$DIR" || say 'WARNING: the control helper did not start; the panel keeps working through sudo'
awg31_start_limited awg31-panel.service awg31_wait_panel "$port" || die 'Panel failed to start after the update'
runuser -u awgpanel -- sudo -n "$MGR" servers </dev/null >/dev/null || die 'Panel sudo permission failed'
completed=1
trap - EXIT
rm -rf "$APP/.venv.old"
install -d -o root -g root -m 755 /usr/local/libexec/awg31/scripts
install -o root -g root -m 755 "$DIR/scripts/setup-nginx.sh" /usr/local/libexec/awg31/scripts/setup-nginx.sh
install -o root -g root -m 755 "$DIR/scripts/find-certs.py" /usr/local/libexec/awg31/scripts/find-certs.py
install -o root -g root -m 755 "$DIR/scripts/acme-port.sh" /usr/local/libexec/awg31/scripts/acme-port.sh
install -o root -g root -m 644 "$DIR/scripts/awg31native.py" /usr/local/libexec/awg31/scripts/
install -o root -g root -m 755 "$DIR/scripts/awg31-firewall.py" /usr/local/libexec/awg31/scripts/
install -o root -g root -m 644 "$DIR/scripts/awg31-firewall.service" /etc/systemd/system/
if [[ -f /etc/nginx/conf.d/awg31-panel.conf ]] && command -v nginx >/dev/null 2>&1; then
    bash "$DIR/scripts/setup-nginx.sh" --add-subscription || say 'WARNING: the Nginx site was not extended for subscriptions'
    /usr/local/libexec/awg31/scripts/acme-port.sh adopt || say 'WARNING: TCP/80 was not closed; check nginx -t'
fi
install -o root -g root -m 644 "$DIR/scripts/os-support.sh" /usr/local/libexec/awg31/scripts/os-support.sh
install -o root -g root -m 755 "$DIR/scripts/awg31-menu" /usr/local/bin/awg31
install -o root -g root -m 755 "$DIR/scripts/uninstall.sh" /usr/local/libexec/awg31/scripts/uninstall.sh
install -o root -g root -m 755 "$DIR/install.sh" /usr/local/libexec/awg31/install.sh
install -o root -g root -m 755 "$DIR/scripts/verify-release.py" /usr/local/libexec/awg31/scripts/verify-release.py
install -o root -g root -m 755 "$DIR/scripts/setup-telegram.sh" /usr/local/libexec/awg31/scripts/setup-telegram.sh
install -o root -g root -m 755 "$DIR/src/awg31bot.py" /usr/local/libexec/awg31/telegram-probe.py
install -o root -g root -m 644 "$DIR/scripts/sudoers.sh" /usr/local/libexec/awg31/scripts/sudoers.sh
install -o root -g root -m 644 "$DIR/scripts/awg31-bot.service" /usr/local/libexec/awg31/scripts/awg31-bot.service
# A configured Telegram bot follows the update: new code, unit and sudo rule.
if [[ -f /etc/awg31-bot/telegram.json ]] && id awgbot >/dev/null 2>&1; then
    chmod -R o+rX "$APP/.venv"
    install -o root -g root -m 644 "$DIR/scripts/awg31-bot.service" /etc/systemd/system/awg31-bot.service
    if awg31_install_bot_sudoers; then
        systemctl enable awg31-bot.service >/dev/null 2>&1 || :
        awg31_start_limited awg31-bot.service awg31_bot_runs || say 'WARNING: the Telegram bot did not restart (sudo awg31 telegram status)'
    else
        say 'WARNING: could not update the sudo rule of the Telegram bot'
    fi
fi
# Limit growth of root-owned audit log without exposing credentials.
if command -v logrotate >/dev/null 2>&1; then
    install -o root -g root -m 644 "$DIR/scripts/awg31-audit.logrotate" /etc/logrotate.d/awg31-panel
fi
install -o root -g root -m 755 "$DIR/scripts/kernel-check.sh" /usr/local/libexec/awg31/scripts/kernel-check.sh
# 1.1: sudo awg31 module-update and what it builds with (the pinned versions, the source preparation).
install -o root -g root -m 755 "$DIR/scripts/module-update.sh" "$DIR/scripts/kmod-source.sh" /usr/local/libexec/awg31/scripts/
install -o root -g root -m 644 "$DIR/scripts/module-pins.sh" /usr/local/libexec/awg31/scripts/module-pins.sh
install -o root -g root -m 755 "$DIR/scripts/kmod-compat.py" "$DIR/scripts/module-preflight.py" /usr/local/libexec/awg31/scripts/
for unit in awg31-nodes.service awg31-dns.service awg31-network.service awg31-sampler.service awg31-sampler.timer awg31-kernel-check.service awg31-kernel-check.timer awg31-backup.service; do
    install -o root -g root -m 644 "$DIR/scripts/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --now awg31-sampler.timer
if ((manager)); then
    systemctl enable awg31-nodes.service >/dev/null 2>&1 || :
    systemctl restart awg31-nodes.service || say 'WARNING: awg31-nodes.service did not restart'
else
    systemctl enable --now awg31-kernel-check.timer
    systemctl enable awg31-network.service
    systemctl restart awg31-network.service
fi
# 1.26: the DNS of the clients, only where it is in use; the clients are on their usual DNS for that second.
if systemctl is-enabled --quiet awg31-dns.service 2>/dev/null; then systemctl restart awg31-dns.service || say 'WARNING: awg31-dns.service did not restart'; fi
say "Upgrade completed. Backup: $backup"
say 'Comparing with the state before the update (up to a minute and a half)'
python3 /usr/local/libexec/awg31/scripts/update-health.py after --source "$DIR" || say 'WARNING: the comparison did not work'
say 'VPN interface, private keys, client databases and routing rules were not changed'
