# What stays the same in 1.x

**English** · [Русский](STABILITY.ru.md) · ← [README](../README.md)

Version 1.0 marks the console as stable. Releases follow [semantic versioning](https://semver.org): `1.x.Y` fixes problems, `1.X.0` adds features, and everything listed below keeps working the same way until 2.0. Anything else (the panel's pages and their addresses, the JSON between the panel and the controller, file layout inside `/opt/awg31-panel`) is internal and may change in any release.

**Version 2.0 keeps everything listed here.** It adds a [management panel for several servers](NODES.md); updating from 1.x is the usual update, and VPN servers work as before even if you need no management panel. The same promise then holds for 2.x.

## Kept in every 1.x release

- **Console commands:** every `sudo awg31 …` command listed in the README, with its arguments. New commands may appear; none of these is removed or changes its meaning.
- **Installer:** `install.sh` with a version tag or `dev-latest`, `--upgrade`, `--doctor`, `--uninstall [--purge]`, `--allow-downgrade`, `--answers FILE` and `--dry-run`; the `AWG31_*` variables of [unattended installation](INSTALL.md#unattended-installation) and the answers file `/root/awg31-answers.env` (an answers file saved by 1.0 installs the same way with any later 1.x).
- **Data:** server configurations in `/etc/amnezia/amneziawg/`, client databases, owners and settings are updated in place by every 1.x update, and the VPN keeps running during it.
- **Backups:** an archive (`awg31-backup-v1`, plain or OpenPGP-encrypted) made by any 1.x release, and by 0.x releases, restores on any later 1.x release, also uploaded from another server.
- **Clients:** `.conf` files, QR codes and `vpn://` links already handed out keep working; router subscription addresses (`/sub/…`) stay valid until you revoke them.
- **Monitoring:** the names and labels of the Prometheus metrics (`awg31_server_up`, `awg31_server_clients`, `awg31_server_clients_online`, `awg31_server_listen_port`, `awg31_server_receive_bytes_total`, `awg31_server_transmit_bytes_total`, `awg31_client_enabled`, `awg31_client_receive_bytes_total`, `awg31_client_transmit_bytes_total`, `awg31_client_used_bytes`, `awg31_client_limit_bytes`, `awg31_client_last_handshake_timestamp_seconds`, `awg31_backups`, `awg31_backup_last_timestamp_seconds`, `awg31_backup_verify_ok`, `awg31_backup_verify_timestamp_seconds`, `awg31_panel_sessions`, `awg31_client_link_up`, `awg31_client_link_rtt_seconds`, `awg31_client_link_jitter_seconds`, `awg31_client_link_loss_ratio`, `awg31_client_link_checked_timestamp_seconds`, `awg31_monitor_last_cycle_timestamp_seconds`, `awg31_monitor_waiting_targets`, `awg31_monitor_open_incidents`, `awg31_info`). New metrics may appear.
- **Telegram bot:** its commands and the owners' screen; a bot connected by 1.0 keeps working after any 1.x update.

## Updating to 1.0

An update to 1.0 is supported from any 0.x release that has `sudo awg31 update`: it was checked on a live server from 0.19.7 and is tested on every change from 0.32.0 and from the previous release. A server with an older release runs the installer with `--upgrade` once (see [Update and rollback](UPDATE.md)). A rollback returns to the version before the update, as before.

## Supported systems

Ubuntu 24.04 and 26.04 LTS, Rocky Linux 9 and 10 (tested on every change), on x86_64 and aarch64; see [Compatibility](../README.md#compatibility). A system is dropped only in a new major version, or when it reaches its end of life.
