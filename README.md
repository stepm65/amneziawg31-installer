# AmneziaWG 3.1 Console

**English** · [Русский](README.ru.md)

An installer and a web console for running **AmneziaWG 3.1** on your own server: a kernel module built with DKMS, an interactive setup wizard and a bilingual (EN/RU) panel for servers, clients, traffic and backups. No Docker, no control plane in the cloud, nothing loaded from a CDN.

Stable since 1.0 ([what that means](docs/STABILITY.md)) · latest release on the [Releases](https://github.com/stepm65/amneziawg31-installer/releases/latest) page · MIT licence · not affiliated with the AmneziaVPN developers.

![Infrastructure overview](docs/screenshots/en-dashboard.png)

![The network and its live traffic](docs/screenshots/en-network.png)

![Availability monitoring](docs/screenshots/en-monitor.png)

![Network map](docs/screenshots/en-map.png)

More screenshots are in the [panel guide](docs/PANEL.md).

## What you get

- **AmneziaWG 3.1 only.** The wizard builds the official kernel module (pinned commit) and tools (pinned tag) and refuses to continue with any other version.
- **Random obfuscation per server.** `S1–S4`, `H1–H4`, `Jc`, junk packet sizes (`Jmin` 40–79, `Jmax` 50–160 above it), a random padding of data packets (`ContentPaddingAddition`) and `HeaderProtectionKey` are generated for every server, including the first one, and can be regenerated in the panel.
- **Several independent servers** (`awg0`, `awg1`, … up to 8), each with its own keys, subnet, UDP port and clients. Each new server can get a random `10.x.y.0/24` subnet; a client can move to another server with the same keys, owner, limits and subscription.
- **Clients:** `.conf` download, QR code, `vpn://` link for AmneziaVPN, comment, expiry date, traffic quota (lifetime or reset every month), speed limit, networks behind a client (site-to-site), creating up to 50 numbered clients at once with a ZIP of configurations, actions on the selected clients (enable, disable, extend, set a quota, delete), a CSV export of the list, key replacement with one button, groups and list filters by group and state.
- **Per-server traffic switches:** clients may reach each other or are isolated (also from clients of the other servers); access to the private networks behind the server can be closed; the server's own services (SSH, the panel) can be closed to clients; client IPv6 can be routed into the tunnel and dropped. The cloud metadata address range is always closed to clients. Networks behind a client keep working in every state.
- **Stale-configuration badge:** the client list shows who needs a new file after settings changed.
- **I1–I5 packets:** a Generate button for each field and ready-made templates for `I1` (random bytes, DNS query, STUN binding request, QUIC-shaped packet). Enabling them with empty fields creates `I1` automatically.
- **Extra [Interface] lines** for clients on a router, in a container or on a Linux gateway: `PostUp`, `PostDown`, `Table` and the like go into the `.conf`, its QR code and the bot, but not into the `vpn://` link. Ready-made templates and applying them to several clients at once.
- **Monitoring:** host CPU, RAM, swap, disk and uplink traffic, per-server traffic charts, 30 days of history collected by a systemd timer.
- **Availability monitoring:** the server checks clients and up to eight LAN devices behind each on a schedule. Round-trip time, loss and jitter for 30 days, incidents, thresholds, maintenance windows, CSV reports, Telegram messages; times in the browser's time zone.
- **Blocking ads and tracking:** the DNS of the clients through the server, with ready lists and your own, a level for each client; when something breaks, the clients are back on their usual DNS at once.
- **Diagnostics and network map:** link quality, MTU tuning, a path check between clients, a network diagram, subnet conflicts, traffic between sites, a log of network changes with restore.
- **Ports and firewall:** checks iptables, UFW and firewalld and adds the missing rules, with an automatic rollback after 3 minutes.
- **Backups:** full archives with checksums, download, schedule (daily or weekly), retention, restore with a safety snapshot (also from a backup file uploaded from your computer, e.g. one taken on another server), scheduled checks (the remote copy too); optional passphrase encryption (OpenPGP), after which the bot delivers every new backup to Telegram.
- **Prometheus metrics:** token-protected metrics — servers, clients, traffic, availability, backups.
- **Two-factor sign-in:** TOTP codes from any authenticator app in addition to the password, and 10 one-time recovery codes for a lost phone.
- **Passkeys:** sign in with the device's fingerprint, face or PIN, without a password or code; a passkey does not work on a fake site.
- **Several accounts:** administrators and viewers (read only, no keys or configurations), the account name in the audit log, and a list of active sessions where any of them can be ended.
- **Security by layout:** the panel runs as an unprivileged user on `127.0.0.1`; root actions go through one narrow `sudo` allowlist, served by a local root helper so pages stay fast with hundreds of clients; strict CSP, CSRF tokens, scrypt password hash, audit log.
- **Telegram bot (optional):** clients, configurations with QR codes, server start and stop, backups and notifications, through its own narrower `sudo` allowlist.
- **Optional Nginx** reverse proxy with a free **Let's Encrypt** certificate (renewed by itself), a self-signed or your own certificate, and an optional list of addresses allowed to open the panel.
- **Router subscriptions:** a permanent HTTPS link from which a router or container fetches its current `.conf` by itself (with `ETag` and a 304 answer when nothing changed), plus a ready script for MikroTik, OpenWrt, Docker and Linux.
- **When the port gets blocked:** masking profiles (port plus a QUIC, STUN, DTLS or DNS shaped `I1`), a new port, obfuscation and server key in one press or on a schedule, and a 15-second incoming packet check in the panel and the bot.
- **Owners:** one person, several devices on any server, with shared traffic (in all or a month), a shared term and a device maximum; the owner adds a device in the Telegram bot by themselves when allowed.
- **Client import** from wg-easy, 3x-ui, AmneziaVPN and any WireGuard configuration — in the panel with a preview, or with `sudo awg31 import`.
- **Server domain:** in the server settings you can enter a domain (e.g. `vpn.example.com`) and switch “Server address in client configurations” to “Domain”: client `Endpoint` lines, the `vpn://` link, the QR code and the subscription then carry the domain instead of the IP. It is optional, the IP stays the default. With a domain the server’s IP can change without handing out configurations again: fix the A record. After saving, the panel checks that the domain resolves to the IP in the Endpoint field and warns when it does not; the bot sends owners their new configurations.
- **Server networking:** TCP fitted to the tunnel MTU on the server (MSS clamping) and protective kernel settings (`rp_filter`, no ICMP redirects, SYN cookies).

## Requirements

| | |
|---|---|
| OS | Ubuntu 24.04 / 26.04 LTS, Rocky Linux 9 / 10 |
| CPU | x86_64 or aarch64 |
| Access | root, an interactive terminal, outbound access to GitHub and PyPI |
| Network | a public IPv4 address and one free UDP port (a domain for clients is optional) |

The installer needs kernel headers that match the running kernel. Secure Boot may stay enabled: the wizard asks you to enrol the DKMS key (MOK) from the server console after a reboot.

## Quick Start

Run as root (`sudo -i` first if you are not):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh)
```

To install a specific version, append its tag (e.g. `v0.9.6`):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh) v0.9.6
```

To install the rolling build (the current `main` branch, not a release), pass `dev-latest`:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh) dev-latest
```

Without a root shell the same installer runs as `curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh | sudo bash` (add `-s -- v0.9.6` for a version).

The installer first asks for the language (Russian or English); everything after it speaks that language, the module build included. Then the wizard shows screens (whiptail) in the terminal:

1. **Server check**: system, kernel and headers, Secure Boot, memory, disk, access to github.com, public address (or NAT), firewall, Docker, other VPNs. ✓ is fine, ⚠ is a warning, ✗ stops the installation until it is fixed. The check changes nothing.
2. **Quick installation** (server address — IPv4 or a domain, panel sign-in name and password, HTTPS) or **every setting** in groups: Connection (address, domain, UDP port), Network (subnet, DNS, mode, uplink, MTU), Panel (sign-in, HTTPS, port), More (first client, Telegram bot, firewall ports). HTTPS can be **Let's Encrypt** (a free trusted certificate for a domain, renewed by itself; TCP port 80 must be open from the internet), and the panel can be opened to everyone or only to listed addresses (your current SSH address is offered). The Telegram bot is connected right there: the wizard checks the token with Telegram and finds your ID when you send the bot /start. DNS comes as ready pairs (Cloudflare, Google, Quad9, AdGuard) or your own list of up to three; the modes are those of the panel: “VPN: all internet through the server” and “VPN network only”. The UDP port defaults to a random free one.
3. **Summary**: every value and what changes on the server (packages, module build, services, sysctl, firewall port, Nginx, log). “Change” goes back to the settings; the wizard checks ports, subnet overlaps with routes and certificates beforehand.
4. Only **Install** changes anything: the AmneziaWG 3.1 module build (2–5 minutes) and everything else run under one progress bar, with the full output in `/var/log/awg31-install.log`; on an error the wizard shows its last lines. With Secure Boot on, the build runs without the bar, as mokutil asks you to make up a password for the key enrolment.
5. **Result**: panel address, SSH tunnel command, sign-in name and the generated password, shown once on the screen, with a copy in `/root/awg31-initial-password.txt` (root only). A summary without the password is saved to `/root/awg31-install-summary.txt`. The first client's QR code (`.conf`, scanned by AmneziaVPN and AmneziaWG) is printed in the terminal when the window is wide enough (about 90 columns).

Without whiptail (on Rocky Linux it is installed from the `newt` package by itself), without a terminal or with `AWG31_UI=text`, the wizard asks the same questions as plain text, offering the quick installation first; every question has a default, so Enter is enough. Unattended installation (`AWG31_UNATTENDED=1`) works as before, with port 51820 and subnet `10.77.10.0/24` by default; `AWG31_LANG=ru|en` sets the language.

After installation, run `sudo awg31` to see the management commands: status, update, backups, password reset, panel port, Nginx setup, uninstall and more.

Unattended installation, the answers file, a dry run, checking the archive and resuming an interrupted installation: [docs/INSTALL.md](docs/INSTALL.md).

Take a snapshot of the VPS before installing on a machine that already does something useful, and keep console access at hand. Then open the UDP port in your provider's firewall.

If you skipped Nginx, reach the panel through an SSH tunnel:

```bash
ssh -L 8080:127.0.0.1:8080 root@your-server
# then open http://localhost:8080
```

If the sign-in page keeps coming back, your browser refuses the secure session cookie over plain HTTP: use Chrome or Firefox for the tunnel, or set up Nginx (`sudo awg31 nginx`).

Prefer to read the code first? Clone the repository and run `sudo bash install.sh` inside it: the result is the same.

## Documentation

- [What stays the same in 1.x](docs/STABILITY.md) — commands, installer options, data, backups, client links and metrics kept until 2.0; updating to 1.0
- [Installation in detail](docs/INSTALL.md) — unattended installation, answers file, dry run, every variable, checksums and attestation, an interrupted installation
- [The panel](docs/PANEL.md) — screenshots and every feature: logs, metrics, I1–I5, routing, subscriptions, blocking, owners, import, profiles
- [Telegram bot](docs/TELEGRAM.md) — connecting, what it can do, notifications, roles, client owners, invitations, access requests
- [Update and rollback](docs/UPDATE.md) — updating in the console and in the panel, snapshots, rollback
- [Security notes and files](docs/SECURITY-NOTES.md) — where things live on the server, keys, backups and encryption, accounts, sessions, passkeys
- [Development](docs/DEVELOPMENT.md) — tests, pinned packages, the light theme, releases
- [Troubleshooting](docs/TROUBLESHOOTING.md) — the panel does not open, a forgotten password, a lost phone with codes, no VPN after a kernel change, a blocked IP
- [What is new](CHANGELOG.md) · [Security](SECURITY.md) · [Third-party components](THIRD_PARTY.md)

## Server console

```text
sudo awg31 status           panel and VPN instances
sudo awg31 update [VER]     update to the latest release, vX.Y.Z, dev or dev-latest
sudo awg31 rollback         return to the version before the last update (list: snapshots, delete NAME: remove one, --yes: no question)
sudo awg31 version          installed version
sudo awg31 servers          configured interfaces
sudo awg31 dns [on|off]     blocking ads through DNS: state, on, off (awgN at the end: another server)
sudo awg31 doctor           kernel, DKMS and interface checks
sudo awg31 firewall --check preview IPv4 INPUT changes without applying them
sudo awg31 firewall         review and enable AWG31 iptables rules and boot restore
sudo awg31 module-update    update the AmneziaWG kernel module (the VPN pauses for a few seconds)
sudo awg31 backup           create a full backup
sudo awg31 backups          list backups
sudo awg31 restore-check N  verify a backup
sudo awg31 backup-verify [N] check the newest (or the named) backup and its copy in the remote storage
sudo awg31 db-vacuum        compact the databases now
sudo awg31 routes-refresh   refresh country lists and site addresses for own routing
sudo awg31 restore N        restore a backup (VPN restarts)
sudo awg31 reset-password   set a new panel password (and, if you like, the sign-in name)
sudo awg31 totp-off         turn off two-factor sign-in (lost authenticator)
sudo awg31 backup-encryption on|off|status|change   encrypt backups with a passphrase
sudo awg31 backup-encryption key [FILE]              seal backups with a key kept away from the server
sudo awg31 backup-remote s3|sftp|test|status|off    upload every new backup to S3 or SFTP
sudo awg31 port N           change the local TCP port of the panel
sudo awg31 uninstall        remove the console; --purge also deletes VPN data
sudo awg31 nginx            configure the Nginx HTTPS proxy (self-signed, your certificate or Let's Encrypt)
sudo awg31 panel-allow [LIST|all]   who may open the panel through Nginx (same list as in the panel)
sudo awg31 telegram         connect the Telegram bot (status | test | off)
sudo awg31 restart-panel    restart the web panel only
sudo awg31 logs             panel logs
```

### IPv4 filtering with iptables

Finish any active firewall trial before upgrading or rolling back the panel. Snapshots before 1.8 cannot preserve web-only scopes. Review those rules from the console before downgrading.

In **Server → Ports → Configure rules**, select the active VPN listener (UDP from any IPv4 on the uplink) or the shared HTTPS panel (only the managed Nginx allow list), or both. Review the additions, apply temporarily and check access from a new connection. Confirm within three minutes to keep the selection across reboots. Otherwise systemd removes the temporary rules even if the browser closes. The panel leaves existing installer and console opt-ins in effect. If a port or access list changes during the trial, check Ports again. Public HTTPS subscriptions and TCP 80 remain console options.

After upgrading, run `sudo awg31 firewall --check`. Verify each VPN UDP port and the public Nginx HTTPS port. Run `sudo awg31 firewall` to review and confirm changes. With a panel address list, allow HTTPS from all IPv4 addresses only if you need public subscriptions. Nginx still restricts sign-in. Let's Encrypt uses TCP 80 for validation and renewal: Nginx listens on it only during a request, but the provider's firewall has to let it through. The panel backend stays local.

**UFW and firewalld.** Ports checks the uplink, UFW defaults and rules, or the active firewalld zone and its runtime and permanent permissions. Changes use the active manager. UFW writes immediately, so AWG31 keeps a rollback journal across reboots. The firewalld preview distinguishes saving a runtime permission from activating a permanent one. Changes leave other zones and existing administrator rules in place. Review old untagged ports after rotation. Explicit denials, shared zones, conflicting managers and unrecognised rules require manual review. Local checks cannot verify provider filters or end-to-end connectivity.

**Direct iptables.** AWG31 inserts missing allowances before the final LOG/DROP and updates its rules tagged `awg31-managed-v1` on port changes and boot. For unattended installs, opt into direct iptables management with `AWG31_OPEN_FIREWALL=yes` and public subscriptions with `AWG31_PUBLIC_SUBSCRIPTIONS=yes`.

## Update

```bash
sudo awg31 update            # latest release
sudo awg31 update v0.9.6     # a specific release
sudo awg31 update dev        # newest build of the dev branch (see Update channels)
sudo awg31 update dev-latest # rolling build from main
```

Interfaces, keys, clients and firewall rules stay as they are; a snapshot of the program is saved first, and `sudo awg31 rollback` brings the previous version back. The panel can update too: **Maintenance → Update**. More in [docs/UPDATE.md](docs/UPDATE.md).

## Compatibility

| Platform | Status |
|---|---|
| Ubuntu 26.04 | confirmed on a live server (installation, update from 0.19.7, restoring an uploaded backup, a Let's Encrypt certificate, `awg31 nginx` replacing a conflicting site of your own, the panel allow list, several servers at once, the IPv6 block with the client apps, `vpn://` links and QR codes in AmneziaVPN, the Telegram bot, uninstall); full installation test on every change (kernel 7.0, sudo-rs, Python 3.14, Nginx) |
| Ubuntu 24.04 | full installation test on every change, Nginx included |
| Rocky Linux 9 | installation and update-from-the-previous-release test on every change with SELinux enforcing, Nginx included (port 443); the panel runs on python3.12 from AppStream (the system 3.9 is not changed); with firewalld check NAT in full mode yourself |
| Rocky Linux 10 | installation test on every change with SELinux enforcing, Nginx included (port 443) (since 1.0.1: the module did not build on its 6.12 kernel before) |

The installation tests run in GitHub Actions on real (virtual) machines: kernel module build, the VPN, firewall rules, the panel, the control helper, the Telegram bot against a stand-in Telegram, backups with restore, two-factor sign-in, a second server, update in place (from the previous release and from v0.32.0) and uninstall.

Every commit is also installed for real on a GitHub Actions Ubuntu 24.04 machine: unattended installation, kernel module, firewall rules, the panel, update in place, port change and purge.

The plain `.conf` is the reference format. Since 0.38 the `vpn://` format is checked against the AmneziaVPN 5.1 source (the same compressed JSON the app writes; it takes AmneziaWG 3.1 since 5.0.1.5) and confirmed with the app on a live server.

## Development

Tests, pinned packages, the light theme and releases: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
