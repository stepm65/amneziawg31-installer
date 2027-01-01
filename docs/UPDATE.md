# Update and rollback

**English** · [Русский](UPDATE.ru.md) · ← [README](../README.md)

```bash
sudo awg31 update            # latest release
sudo awg31 update v0.9.6     # a specific release
sudo awg31 update dev        # the newest signed build of the dev branch (dev-57: that one)
sudo awg31 update dev-latest # rolling build from main
```

Running the [Quick Start](../README.md#quick-start) command again on a server that already has the console does the same thing. `awg31 update` uses the installer that came with the installed release, and refuses to install an older version unless `--allow-downgrade` is given. The update replaces the panel, the controller, fonts and the `sudo` allowlist, and refreshes the Python packages within the supported version ranges. Interfaces, keys, clients and firewall rules are left as they are.

Before every update a **snapshot** of the program is saved in `/var/backups/awg31-upgrade.*`: the panel (without its Python packages), the controller, the helper, the menu, the scripts, the `sudo` rules and the systemd units; next to it, as material for a manual recovery, the databases and server configurations. If an update fails, the program returns from the snapshot at once. `sudo awg31 rollback` returns to the version before the last update later: the snapshot is restored, the panel, the helper and the bot restart, the VPN keeps running. Clients, servers and settings made after the update stay: only the program goes back, not the data. The state before a rollback is saved as well, so a second `sudo awg31 rollback` goes forward again. `sudo awg31 rollback list` shows the snapshots. The five newest are kept by default; set another number (1 to 20) in **Maintenance → Update → Rollback and snapshots** or with `sudo awg31 rollback keep N`, and the extra ones go at the next update. Remove one you do not need with `sudo awg31 rollback delete NAME` or the bin button in **Maintenance → Update → Rollback and snapshots**; **Delete several…** there removes the ticked snapshots at once. A rollback does not change the panel’s port.

**The check after an update (since 1.28).** What works is remembered before an update and compared after it: VPN servers, clients and databases, routes and forwarding, firewall and NAT, the DNS filter, the panel (directly and through Nginx), services and the files of the program. Services get up to 75 seconds to start. The result is in **Maintenance → Update** and in the console: `sudo awg31 update-check` (the command also looks once more at what was not in order). The bot adds a good result to the message about the update and sends remarks separately. What did not work before either is not blamed on the update. The check repairs and rolls back nothing. A rollback is checked in the same way.

## Update channels

> Since 1.27 the development branch is frozen: there are no new dev builds, and a server on a release does not show the choice of a channel. If a server runs a dev build, choose “Main channel” and update.

Since 1.26, Maintenance → Update lets you choose where new versions come from:

- **Main channel:** the releases, `vX.Y.Z`. This is the setting from the start.
- **Development channel:** builds of the development branch as well: `dev-57`, `dev-58` and so on. New things come earlier, and so may mistakes.

A dev build appears only when every automatic check of that commit has passed, including installations on Ubuntu and Rocky Linux. It is signed by GitHub, and the server checks the signature as it does for a release. When a release is newer than the last build, the development channel offers the release. `sudo awg31 update` without a version follows the chosen channel.

Versions before 1.26 know no channels. Go to dev for the first time in the console, as root:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/dev/install.sh) dev
```

Then choose the development channel in the panel. **To go back to the main channel**, choose it at any time: the panel moves to a release of the same or a newer version when that comes out. To go back at once, press “Go back to vX.Y.Z” there (since 1.26.4) or run `sudo awg31 update vX.Y.Z --allow-downgrade`. Clients, servers, keys and settings stay.

## Updating from the panel

**Maintenance → Update** shows the installed and the latest version on GitHub, the notes of a new release and the button **Update to vX.Y.Z** (with the administrator password). The update runs in its own systemd unit, so it goes on while the panel, the helper and the bot restart; the page follows the installer’s log and reloads by itself once the new version is up. A **rollback** to any saved snapshot is there too. Only a newer release can be installed from the panel; the archive is checked against its SHA256 as in the console. The bot reports the outcome to the administrators (event “Panel update or rollback”). Updating from the panel is available from 0.16 on: the first update to it is made in the console. On systems where `/run` is mounted `noexec`, the 0.16 panel cannot start an update (it ends at once without a log): update to 0.17 once in the console with `sudo awg31 update`; from then on the panel update works.

The installed version is shown at the foot of the panel's sidebar and links to its release notes. When a newer release is published, a **vX.Y.Z is available** hint appears above it, leading to Maintenance → Update. When the panel asks GitHub is set there too, under **Checking for new versions**: when somebody signs in, and by a schedule (every hour, every 6 or 12 hours, every day or once a week, server time). A Telegram message about a new version is switched on in the same place. `Environment=AWG31_UPDATE_CHECK=0` in `awg31-panel.service` switches every automatic check off; the button stays.

If your installed `awg31` has no `update` command yet, run `bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh) --upgrade` once.

If a server shows a warning that `H1–H4` are `1, 2, 3, 4`, press **Generate parameters** in its settings, save, and hand out the client configurations again.

## The AmneziaWG kernel module

An update of the console does not touch the loaded kernel module: replacing it pauses the VPN. When a release pins a newer module, `sudo awg31 update` says so, Maintenance → Update shows the loaded and the pinned version with an **Update the module** button, and Diagnostics marks the loaded module “Update” in yellow (it keeps working).

```bash
sudo awg31 module-update --check   # loaded and pinned versions; exit 10 when an update is due
sudo awg31 module-update           # asks first; --yes for scripts
```

1. Checks: every server configuration must suit the new module (3.1.20261113 rejects a negative `<r>`/`<rc>`/`<rd>` size and an I1–I5 packet over 65535 bytes; the panel never writes one), kernel headers, 200 MiB of free space. A failed check changes nothing.
2. The new module is built and installed into DKMS while the VPN keeps running on the old one; the old module file and its source are kept in `/var/backups/awg31-module/`.
3. The swap: the VPN interfaces stop, the old module is unloaded, the new one loaded, the interfaces start again — a few seconds without VPN; clients reconnect by themselves. Keys, configurations and clients do not change.
4. If the new module does not load or an interface does not come up, the old module is loaded back from the kept file, the interfaces start again and DKMS gets the old source back.
