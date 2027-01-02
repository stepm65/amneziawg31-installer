#!/usr/bin/env bash
# Single source of truth for the panel's sudo allowlist.
# Sourced by scripts/setup-wizard.sh, scripts/upgrade-core.sh and scripts/resume-panel.sh so
# the three installers can never drift apart again. Sourcing has no side effects.
#
# Every entry is one exact `awg31mgr <command>` pair: no wildcards, no arguments.
# Root-only operations (init, sample-all, backup-run, password-reset, totp-reset)
# are deliberately absent: they are started by systemd or from a root shell.
# Remote backup storage (backup-remote-set, backup-remote-test) is set up from the
# panel too since 0.43, always with the panel password; the keys are never shown.
# The panel can enable, remove or change backup encryption (always with the panel
# password), but cannot read the passphrase.
AWG31_SUDO_COMMANDS=(
  port-status firewall-preview firewall-apply firewall-confirm firewall-revert
  servers server-create server-start server-stop server-restart server-delete
  status list add download enable disable delete delete-batch settings reserve-ips monitor-set monitor-now client-check client-mtu client-network-preview
  client-network client-extra client-rename client-rekey client-batch client-invite client-move sub-token sub-fetch rotate rotate-schedule mask-apply probe watch-set client-policy history sessions client-history analytics access-live access-apply insight world once-link once-fetch client-routing routes-refresh geo-status geo-refresh share-set routing-check routing-templates routing-batch routing-services overview host-history diagnostics
  profile-export profile-import profile-preview profile-apply profile-undo profile-undo-info owners groups group-set owner-set owner-delete owner-device-add clients-import
  backup-create backup-list backup-report backup-export backup-delete backup-policy
  backup-policy-set backup-check backup-import backup-restore backup-restore-status
  audit audit-list password-change password-strengthen session-revoke obfuscation-generate
  add-batch totp-enable totp-disable totp-recovery-new totp-recovery-use update-status update-recheck update-start update-check-set update-found module-status module-update-start panel-allow panel-allow-set panel-allow-confirm panel-allow-revert snapshot-delete snapshot-keep account-set account-delete session-save access-policy-set confirm-begin passkey-add passkey-delete passkey-used backup-verify db-status db-vacuum metrics metrics-set telegram-broadcast telegram-status telegram-connect telegram-disconnect telegram-set telegram-test telegram-quality
  backup-encryption backup-encryption-set backup-encryption-change backup-key-new backup-key-use backup-remote
  backup-remote-set backup-remote-test
  audit-search logging-status logging-set logs-read handshake-debug support-report
  guard-status dns-status dns-set dns-rule dns-list client-dns
  node-access node-access-set node-status nodes node-preview node-add node-edit node-delete nodes-ask
  logs-view logs-text logs-storage logs-limits logs-clean logs-dns logs-forward-status logs-forward-set telegram-logs
)

# The Telegram bot runs as its own user with a narrower list: it cannot delete
# a server, restore or download a backup, change settings or the panel password.
AWG31_BOT_SUDO_COMMANDS=(
  servers server-start server-stop server-restart
  list add download enable disable delete client-policy client-rekey client-invite invite-redeem probe rotate owners owner-device-add
  diagnostics analytics insight logs-errors backup-create backup-list backup-export-encrypted audit audit-list nodes
)

# shellcheck disable=SC2120  # the manager path is optional; tests pass another one
awg31_render_bot_sudoers() {
  local manager="${1:-/usr/local/sbin/awg31mgr}" line='' command
  for command in "${AWG31_BOT_SUDO_COMMANDS[@]}"; do
    line+="${line:+, }$manager $command"
  done
  printf 'awgbot ALL=(root) NOPASSWD: %s\n' "$line"
}

awg31_install_bot_sudoers() {
  local target="${1:-/etc/sudoers.d/awg31-bot}" candidate
  candidate="$(mktemp /etc/sudoers.d/.awg31-bot.XXXXXX)" || return 1
  if ! { awg31_render_bot_sudoers >"$candidate" && chmod 440 "$candidate" &&
         visudo -cf "$candidate" >/dev/null &&
         install -o root -g root -m 440 "$candidate" "$target"; }; then
    rm -f -- "$candidate"
    return 1
  fi
  rm -f -- "$candidate"
  visudo -cf "$target" >/dev/null
}

# shellcheck disable=SC2120  # the manager path is optional; tests pass another one
awg31_render_sudoers() {
  # sudo-rs limits one command list to 128 entries. Keep exact commands on
  # independent, complete rules also understood by the control helper.
  local manager="${1:-/usr/local/sbin/awg31mgr}" line='' command count=0
  for command in "${AWG31_SUDO_COMMANDS[@]}"; do
    if (( count == 64 )); then
      printf 'awgpanel ALL=(root) NOPASSWD: %s\n' "$line"
      line=''
      count=0
    fi
    line+="${line:+, }$manager $command"
    count=$((count + 1))
  done
  printf 'awgpanel ALL=(root) NOPASSWD: %s\n' "$line"
}

# Validate a candidate in an ignored (dot-prefixed) file, then install it.
awg31_install_sudoers() {
  local target="${1:-/etc/sudoers.d/awg31-panel}" candidate
  candidate="$(mktemp /etc/sudoers.d/.awg31-panel.XXXXXX)" || return 1
  if ! { awg31_render_sudoers >"$candidate" && chmod 440 "$candidate" &&
         visudo -cf "$candidate" >/dev/null &&
         install -o root -g root -m 440 "$candidate" "$target"; }; then
    rm -f -- "$candidate"
    return 1
  fi
  rm -f -- "$candidate"
  visudo -cf "$target" >/dev/null
}
