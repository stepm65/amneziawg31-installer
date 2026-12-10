# AmneziaWG 3.1 Console

**English** · [Русский](README.ru.md)

An installer and a web console for running **AmneziaWG 3.1** on your own server: a kernel module built with DKMS, an interactive setup wizard and a bilingual (EN/RU) panel for servers, clients, traffic and backups. No Docker, no control plane in the cloud, nothing loaded from a CDN.

Version **0.36.1** · MIT licence · not affiliated with the AmneziaVPN developers.

![Infrastructure overview](docs/screenshots/en-dashboard.png)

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
- **Backups:** full archives with checksums, download, schedule (daily or weekly), retention, restore with a safety snapshot (also from a backup file uploaded from your computer, e.g. one taken on another server), scheduled checks (the remote copy too); optional passphrase encryption (OpenPGP), after which the bot delivers every new backup to Telegram.
- **Monitoring:** token-protected Prometheus metrics — servers, clients, traffic, backups.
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

Every release is published with a `.sha256` sum next to the archive. Both `install.sh` and `awg31 update` verify the archive against that sum and abort on a mismatch, before anything is unpacked. The sum protects against a damaged or truncated download; it comes from the same release page as the archive. `dev-latest` is not a release and is not checksum-pinned. Since 0.29 the archive also has a **GitHub attestation** — signed proof that this repository's workflow built it from a given commit: `gh attestation verify awg31-console-vX.Y.Z.tar.gz --repo stepm65/amneziawg31-installer`. With `AWG31_ATTESTATION=require` the installer checks it itself (needs a signed-in `gh`) and installs nothing without it.

Take a snapshot of the VPS before installing on a machine that already does something useful, and keep console access at hand. Then open the UDP port in your provider's firewall.

If you skipped Nginx, reach the panel through an SSH tunnel:

```bash
ssh -L 8080:127.0.0.1:8080 root@your-server
# then open http://localhost:8080
```

If the sign-in page keeps coming back, your browser refuses the secure session cookie over plain HTTP: use Chrome or Firefox for the tunnel, or set up Nginx (`sudo awg31 nginx`).

Prefer to read the code first? Clone the repository and run `sudo bash install.sh` inside it: the result is the same.

### Unattended installation

For automation, set `AWG31_UNATTENDED=1`: no questions are asked and defaults are used unless a variable overrides them.

**Answers file.** Every installation saves its answers to `/root/awg31-answers.env` (no password, no bot token; this server's address and interface are commented out). Copy it to another server for the same installation without questions, trying it first with `--dry-run`:

```bash
bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh) --answers awg31-answers.env --dry-run
bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh) --answers awg31-answers.env
```

The file holds `AWG31_NAME='value'` lines from the table below and is read as data, never run: an unknown name or a `$`, quote or backslash in a value stops the installer.

**Dry run.** `--dry-run` checks the server and asks every question (or reads `--answers`), shows the summary and the answers it would install with, and changes nothing — no packages, no files.

```bash
curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh | \
  sudo env AWG31_UNATTENDED=1 AWG31_ENDPOINT=203.0.113.10 AWG31_ENDPOINT_DOMAIN=vpn.example.com AWG31_PORT=51820 bash
```

| Variable | Default |
|---|---|
| `AWG31_SUBNET` | `10.77.10.0/24` |
| `AWG31_RANDOM_SUBNET` | `0`; `1` gives a random `10.x.y.0/24` (when `AWG31_SUBNET` is not set) |
| `AWG31_PORT` | `51820` |
| `AWG31_MTU` | `1280` |
| `AWG31_ENDPOINT` | detected public IPv4 (an address only; a name goes into `AWG31_ENDPOINT_DOMAIN`) |
| `AWG31_ENDPOINT_DOMAIN` | empty; the server domain that client configurations get instead of the IP |
| `AWG31_ADMIN_NAME` | `admin`; the web panel sign-in name (a–z, 0–9, dot, _ and -, starting with a letter) |
| `AWG31_DNS` | `1.1.1.1` |
| `AWG31_MODE` | `full` |
| `AWG31_UPLINK` | interface of the default route |
| `AWG31_PANEL_PORT` | `8080` |
| `AWG31_FIRST_CLIENT` | `test-client` (`skip` for none) |
| `AWG31_PASSWORD_FILE` | none: a password is generated into `/root/awg31-initial-password.txt` |
| `AWG31_OPEN_FIREWALL` | `yes`: open the UDP port in an active ufw/firewalld |
| `AWG31_NGINX_CHOICE` | `0` (no Nginx); `1` self-signed, `2` your certificate, `3` Let's Encrypt; `1`–`3` also need `AWG31_NGINX_HOST` (a domain for `3`), and `2` needs `AWG31_NGINX_CERT`, `AWG31_NGINX_KEY` |
| `AWG31_NGINX_ALLOW` | empty: everyone; or IPv4 addresses/CIDRs, comma-separated, allowed to open the panel |
| `AWG31_TELEGRAM_TOKEN`, `AWG31_TELEGRAM_ADMINS` | none: no bot (see [Telegram bot](#telegram-bot)) |
| `AWG31_LANG` | `ru`; `en` for English messages |

## The panel

| Clients | Export |
|---|---|
| ![Clients](docs/screenshots/en-clients.png) | ![Client export](docs/screenshots/en-client-export.png) |

| Traffic | Server settings |
|---|---|
| ![Traffic](docs/screenshots/en-traffic.png) | ![Settings](docs/screenshots/en-settings.png) |

| I1–I5 editor | Backups |
|---|---|
| ![I1–I5 editor](docs/screenshots/en-i1-i5.png) | ![Backups](docs/screenshots/en-backups.png) |

| Two-factor sign-in | Telegram bot |
|---|---|
| ![Two-factor sign-in](docs/screenshots/en-security.png) | ![Telegram bot](docs/screenshots/en-telegram.png) |

| Logs | Connection history |
|---|---|
| ![Logs](docs/screenshots/en-logs.png) | ![Connection history](docs/screenshots/en-sessions.png) |

Screenshots show demo data.

### Light and dark theme

The button in the top bar switches the theme round: **as the system** (the default: light on a device with a light appearance, dark with a dark one), **light**, **dark**. The choice is remembered in the browser. All text passes the WCAG AA contrast check in both themes; the panel is tested in Chromium, Firefox and WebKit (Safari's engine).

![Light theme](docs/screenshots/en-light.png)

### Logs

AmneziaWG itself writes nothing about connections, and the panel runs without a request log. **Maintenance → Logs** gathers what there is:

- **Journal viewer:** the panel, the bot, the helper, client polling, backups, the new-kernel check, each server's `awg-quick@` unit and the AmneziaWG kernel messages — by level, number of lines and text, refreshed every 5 seconds if you like, or downloaded as `.txt`. Only this fixed list of journals can be read.
- **Connection history** (off by default): built once a minute from handshakes — when a client connected, from which address, how long it stayed and how much it transferred. Shown on the client's page; kept 1–365 days (30 by default).
- **Address masking** of public IPs, as in 3x-ui: none (`203.0.113.45:51820`), partial (`203.0.113.x`, the default) or full (`IP-3f2a1c`, a label that cannot be turned back into the address). It applies to the connection history, the audit log (sign-in attempts), bot notifications and the journal viewer, and it applies when the data is written: with full masking the address is never stored. Tunnel and private addresses are left as they are.
- **Handshake debug** turns on detailed AmneziaWG kernel messages for 15 minutes and switches them off by itself — for a client that cannot connect, for example after the obfuscation was changed.
- **Support report:** one archive with diagnostics, versions, server settings and the latest journal lines. Keys, tokens, `Endpoint` lines and public addresses are replaced; look through it before you send it.
- **Traffic retention and databases:** the per-minute server traffic history is kept 32 days and the hourly per-client traffic 62 days; both can be set from 7 to 730 days. Old rows are deleted by themselves, and once a week (03:xx UTC) the databases are compacted (`VACUUM`) so the files do not grow. The Databases card shows the size of each database and when it was compacted; **Compact now** does it at once (`sudo awg31 db-vacuum`).

The **audit log** has pages, filters by event, dates and text, a CSV export, and reads the rotated files too.

### Backup checks

A backup you cannot restore from is worse than none. So after a scheduled backup the panel checks it — once a week (the default) or every time, as set in the backup schedule. The check opens the archive as a restore would: decryption, checksums, SQLite integrity. With a remote storage (S3 or SFTP) set up, the same copy is downloaded from it and compared byte for byte, which shows it really got there undamaged. The result is under **Maintenance → Backups → Schedule and checks** with a **Check the newest backup** button; a failure is reported by the bot (the “Backup check failed” event). From the console: `sudo awg31 backup-verify [NAME]`.

### Monitoring: Prometheus metrics

For those who already run Prometheus and Grafana. **Maintenance → Health → Monitoring** turns on `/metrics` in the Prometheus format: servers (interface up, port), clients by state and online (a handshake within 3 minutes), traffic of each server and client, quota used, last handshake time, the number of backups, the time and result of the latest check, and panel sessions. No keys or configurations; per-client metrics (with client names as labels) can be turned off.

Access needs a token, `Authorization: Bearer …`: it is shown once when metrics are turned on (the panel keeps only its hash) and can be regenerated. While off the address answers 404, with a wrong token 401, and such attempts are rate limited. Turning metrics on or off needs the panel password. Through HTTPS (`sudo awg31 nginx`) the metrics are reachable from outside — if the site has an address allow list, add the Prometheus address to it. The page shows a `prometheus.yml` example:

```yaml
scrape_configs:
  - job_name: awg31
    scheme: https
    authorization:
      credentials: <token>
    static_configs:
      - targets: ['vpn.example.com:8443']
```

### I1–I5 templates

| Template | What is sent before the handshake |
|---|---|
| Random bytes | one packet of 40–119 random bytes |
| DNS query | a well-formed A-record query for a popular domain, random ID |
| STUN binding request | a 20-byte RFC 5389 request with a random transaction ID |
| DTLS 1.2 ClientHello | the first packet of a WebRTC call (with `use_srtp`), a fresh random field each time |
| QUIC Initial with ClientHello | a complete 1200-byte QUIC v1 Initial with a TLS 1.3 ClientHello and the server name (SNI) you choose; it decrypts as genuine QUIC and is accepted by a real QUIC server implementation in the tests |
| QUIC Initial, shape only | the same header and size, random payload, random connection ID on every send; short notation that fits into a QR code, but it does not decrypt as QUIC |

Short notation does not mean a small packet: `<r 1000>` is 1000 random bytes on the wire. The ClientHello template is written as a 2400-character hex string, is the same on every connection and does not fit into a QR code, so give the client the `.conf` file. You can also paste your own captured packet as `<b 0x…>`.

Templates only set the shape of the first packets. Whether they help against a particular filter depends on that network, so test them where you use the VPN. After changing I1–I5, import the client configuration again.

### Access schedule

The client page has an **Access schedule** in its limits: days of the week, from and to times and a time zone (the server's by default). Outside that time the client switches off by itself (“Outside its schedule” in the list, a “With a schedule” filter) and comes back as soon as the time comes; the check runs every minute with the limits. A window may run over midnight, e.g. 22:00–07:00 — the days then say on which days it starts. A client that expired or used up its quota meanwhile is not switched back on by the schedule. Removing the schedule switches a client it stopped back on at once. The owner sees the schedule on their bot screen.

### A client's own routing

The **Client routing** card on the client page decides what this client sends through the VPN (on a full-tunnel server):

- **All traffic** — as before, `0.0.0.0/0`.
- **Everything except the listed** — e.g. local networks and `ru`: Russian sites open directly, everything else goes through the VPN.
- **Only the listed** — only the given countries, networks and sites go through the VPN.

The mode is chosen with three cards; the fields appear only for the two modes that use them (the local-networks box only for “everything except”). **Countries** are found by name in Russian or English (or by code) and shown as chips. **Services** — YouTube, Instagram · Facebook · WhatsApp, Telegram, X, ChatGPT, Claude, Discord, Netflix — are ready sets: a ticked box adds the service's sites and company networks to the fields, unticking removes them, and you can edit the result. **Calculate** shows, before saving, how many routes the configuration gets, whether it fits a QR code, how much of the countries is covered and what was not found. **Check an address** answers for one site or IPv4 address where it goes for this client with the saved settings, and why: “ya.ru → direct, company AS13238”.

**Templates** keep a routing for reuse: “Save as a template” on the client page stores what is in the fields under a name; “From a template” fills the fields with one. Templates are shared by every server: **Maintenance → Routing → Templates** lists them; **New template**, **Edit** and **Open** lead to an editor with the same fields as the client card (a built-in template is saved as a copy under another name), and **Delete** removes one. A template is copied into a client, so changing it later does not change clients it was already applied to. Each server picks its own template **for new clients** in its settings (**Routing of new clients**): clients created in the panel, in a batch or through the bot then get that routing at once. **Copy this routing** sends the client's saved routing to another client or a whole group; in the client list, the **Routing** action sets one routing for the selected clients — all traffic, a template or “as client …”. Clients whose configuration changes get the new one from the bot (where allowed); routers with a subscription fetch it.

**Service sets** are shared by every server too and are set up under **Maintenance → Routing → Service sets** (a “Manage sets” link sits next to the tick boxes): a set of your own has a name, up to 30 sites and service networks from the ready lists; the built-in ones can be changed and deleted, and **Restore built-in** puts them back as they were without touching yours.

**Ready lists** come from [runetfreedom/russia-blocked-geoip](https://github.com/runetfreedom/russia-blocked-geoip): what is blocked in Russia (the antifilter community list, about 1,000 networks; re:filter, about 25,000; the full antifilter list, about 90,000) and the mobile-internet whitelist. In “Only…”, a blocked list keeps every listed address in the tunnel: to fit the route limit it rather sends some unlisted addresses through the VPN than leaves a listed one outside (the community list fits 2000 routes exactly; the full list at 2000 routes sends about 7% of the IPv4 space through the VPN, at 5000 under 2%). The service sets take their networks from the same source (Telegram, Google for YouTube, Meta, X, Netflix). The server downloads the lists daily from raw.githubusercontent.com (jsDelivr as a fallback); they are not part of this project. Two built-in templates are always there: “Only blocked in Russia” (the community list) and “Everything except Russia”.

**Maintenance → Routing → Network lists** (shared by every server; the “State and refresh” link in client routing and templates leads there) shows every ready list, country and company the server keeps: how many networks, when it was downloaded, whether it is fresh, who uses it (clients, templates) and why the last download failed. **Refresh all** and the button in a row download again at once instead of waiting for the daily check; clients whose routes change get a new configuration. When a download fails, the previous copy keeps working.

Countries are two-letter codes inside; the server takes their networks from RIPEstat (ipdeny and ipverse/country-ip-blocks on GitHub as fallbacks), keeps them in `/var/lib/awg31-panel/geo` and refreshes them weekly. **Companies** are autonomous system numbers (e.g. AS13238 for Yandex): the server takes the networks that AS announces from RIPEstat, or from ipverse/as-ip-blocks on GitHub when RIPEstat does not answer. Sites are resolved by the server and checked again daily. Networks are IPv4 addresses or CIDRs.

A country list can be longer than apps and QR codes can take: the exact “everything except Russia” list is about 22,000 routes. Routers and computers take it, phones not always. So there is a limit: up to 100 routes (fits a QR code), 500, 2000 (the default), 5000, or exact. To fit, the server merges small country networks into larger ones so that as few addresses as possible end up on the wrong side, and shows how much of the country is covered (for Russia at 2000 routes about two thirds of its addresses). It tries hardest not to let addresses that belong in the VPN go direct. Companies, your networks, sites and local networks are never merged, so important services are best listed there. DNS, the VPN subnet and other clients' networks always go through the VPN, the server's own address always goes direct. When the sites' addresses or the country lists change, the client is marked “Needs a new configuration”; the bot sends it to the owner (where allowed), a router with a subscription fetches it. To refresh now: `sudo awg31 routes-refresh`.

### Groups, filters, actions on the selected clients and CSV

A client can have a **group** (“office”, “family”, …): set it in the creation form, on the client page, or for the selected clients with the **Group** button. The group is shown next to the name. Above the list there are the chips All, Online, Offline and Off, a group filter (including “No group”) and a flag filter: expires within 3 days, needs a new configuration, routers with a subscription, with a Telegram owner. The search also looks at the group and the comment. “Select all” selects only the visible rows, so a group can be filtered and then extended, switched off or reconfigured at once.

Select clients in the list and the buttons **Enable**, **Disable**, **Extend**, **Quota**, **Group**, **Extra lines** and **Delete selected** appear above the table. Extending counts from the current expiry, or from today for expired clients; clients without expiry do not change. Clients disabled by expiry or quota come back on their own after an extension or a new quota. A report stays above the list: how many clients changed, who was skipped and why (already in that state, expired, quota used up, no expiry).

The **CSV** button exports the server’s client list: name, address, state, comment, expiry, quota and usage, last handshake, speed limit, owner. The file has no keys; values a spreadsheet would read as a formula are written as text. Every export goes to the audit log.

### Extra [Interface] lines

A client that brings the tunnel up with `awg-quick` itself (a router, a container on MikroTik or OpenWrt, Docker, a Linux gateway) often needs its own commands in the configuration. Set them once in the “Extra [Interface] lines” block on the client page and they are in every downloaded `.conf`, its QR code and the file from the bot. They are left out of the `vpn://` link: AmneziaVPN apps do not run such commands. The commands run on the client, never on the server.

Allowed are `PreUp`, `PostUp`, `PreDown`, `PostDown`, `Table` and comment lines starting with `#`. Sections and the parameters the panel manages (`Address`, `DNS`, `MTU`, `AllowedIPs`, obfuscation, `I1`–`I5`) are refused, and so is `#` inside a command: `awg-quick` would take the rest of the line for a comment.

The “Insert a template ▾” menu:

| Template | What it adds |
|---|---|
| Gateway for a local network | NAT into the tunnel, MSS clamping, `Table = 200` and a rule that sends LAN traffic into the tunnel. The LAN interface is found when the tunnel comes up (the default-route interface, otherwise the only one besides `lo` and the tunnel), so one template fits several containers with different `veth` names. |
| MSS clamping only | fits TCP packets to the tunnel MTU |
| NAT only | masquerades the traffic that goes into the tunnel |

To give several clients the same lines, select them in the list and press “Extra lines”: the lines replace theirs or are added to them, and the panel keeps each identical command once, even when templates overlap (the gateway already includes NAT and MSS clamping). In the list such clients have a blue dot on their icon and need a new `.conf` after a change.

### Router subscriptions

A router or a container that brings the tunnel up with `awg-quick` can fetch its own configuration. On the client page, under “Subscription for a router”, press **Switch the subscription on**: the panel shows a link like `https://your-address/sub/awg0/…` once, with the `awg-sub.sh` script (copy or download it). The panel keeps only a fingerprint of the link; a lost link cannot be shown again, so issue a new one and the old one stops at once.

The link returns the client's current `.conf` with its extra `[Interface]` lines. When nothing changed since the last request, the server answers `304 Not Modified`. Run the script every 5 minutes from cron (`*/5 * * * * sh /etc/amnezia/awg-sub.sh`) or in the background (`sh awg-sub.sh --loop`): it checks a new file, keeps the previous one as `.bak`, restarts the tunnel and goes back to the old file if the new one does not come up. When there has been no handshake for over 3 minutes, the script takes the tunnel down for a moment and asks the link directly, which helps when the tunnel carries the default route. For a self-signed certificate the script carries the fingerprint of its key (`curl --pinnedpubkey`).

Subscriptions work only through the panel's HTTPS address (`sudo awg31 nginx`): the link carries the client's private key. The `/sub/` path is open to every address even when the panel admits only chosen ones, but it is rate limited (by Nginx and by the panel; after 10 wrong links an address waits 15 minutes). A switched-off client gets 403. The time and address of the last request are on the client page.

The link works on one router (0.33). The script sends an ID of the device (a SHA-256 of its machine ID or MAC address together with the link); the first router to fetch the configuration becomes the only one, and the same link from another device gets `409` and no configuration. The client page shows that the link is tied and when another device last asked; the bot tells the administrators (at most once an hour). If the router was replaced, press **Unbind**: the next device to fetch becomes the only one. A new link starts untied. A router running a script from before 0.33 sends no ID and its subscription stays untied until it gets the new script.

### One-time link for somebody without Telegram

On the client page, under “One-time link”, choose how long it is valid (1 hour, 24 hours, 3 or 7 days) and how many times it opens (1 or 3), then press **Create link**. The panel shows a link like `https://your-address/sub/once/awg0/…` once: send it any way you like. The person opens it in a browser, presses “Show the configuration” and gets the QR code, the `.conf` file, the configuration text and the `vpn://` link with short instructions. The first screen uses nothing up, so a messenger's link preview does not burn it; only the button counts. After the last opening or when it expires the link stops working; you can issue a new one at any time (the old one stops at once) or revoke it. Like a subscription, the link works only through the panel's HTTPS address, only its fingerprint is stored and requests are rate limited. Creating, opening (with the address) and revoking go to the audit log.

### Client traffic chart

The client page has a chart of download and upload over 24 hours, 7 days or 30 days. The data is collected hourly along with the usual traffic accounting and kept for 62 days; it goes when the client is deleted.

### When the port gets blocked

Under **Server settings → Masking and parameter change**:

- **Masking profile** moves the server to the profile's port and writes the same kind of `I1` for every client: QUIC (443), STUN (3478), DTLS 1.2 as in WebRTC calls (8801), a DNS query (53) or a Steam game server query (27015). The “Custom” profile takes a port and an `I1` packet by hand. The content is random each time; only the packet shape repeats. A profile does not guarantee getting past blocking: test it on the network where you use the VPN. New clients get the profile's `I1` by themselves.
- **Change now**: a new random port 20000–59999, new `S1–S4`, `H1–H4`, header key and `Jc`, and, if you like, a new server key and new keys for the clients with a subscription (routers fetch them by themselves). Clients, their addresses, keys (other than those chosen) and limits stay; so do your `Jmin/Jmax`, timings, `RandomTrailers` and `DisableCookies`. ufw and firewalld get the new port opened automatically; a cloud firewall is up to you.
- **On a schedule**: the same every 1, 3, 7, 14 or 30 days. Useful when the clients are routers with a subscription: they pick up the new parameters by themselves. Phones and computers without one drop until they import again.

A copy of the server settings is saved before every change. Changes go to the audit log, the bot tells the administrators (event “Server parameter change”), and the bot's server menu has a “🔀 Change port” button.

After a parameter change, a masking profile, a client move, or server settings that change client configurations (address, port, DNS, MTU, obfuscation), the bot sends the new configuration (file and QR code) to every client owner allowed to get it. Owners without that permission are told to ask the administrator for a new one. Routers with a subscription and switched-off clients get no message.

### Owners and shared limits

The **Owners** section in the side menu. An owner is a person who may have several devices (clients) on any server. An owner has a name, an optional Telegram ID and shared limits:

- **shared traffic** — for all devices together, in all or a month (reset on the first day, UTC);
- **shared term** — one date for all devices;
- **maximum devices** — how many clients they may have.

When the traffic is used up or the term ends, all the owner's devices go off (the list says “Owner's shared limit”), and they cannot be switched on one by one. Once the limit allows again (a new month, more traffic, a longer term), the devices come back by themselves. A client's own limits keep applying: whichever comes first wins.

The owner is picked in the new-client form, on the client page or for the selected clients with the **Owner** button; the owner's page shows all their devices and has an **Add device** button. The Telegram ID is set on the owner and goes to all their devices. Clients that had a Telegram ID before the update gather into owners named “Telegram <ID>” by themselves — rename them as you like. A bot invitation also makes the person an owner (named as in Telegram). Deleting an owner does not delete the devices, it only unlinks them.

When the owner has a device maximum and **The owner may add devices in the bot** is on, the bot shows them **➕ Add a device**: they pick a type (phone, computer, tablet, router, TV) and get the `.conf` and QR code at once. The device is created on the server chosen for the owner, and the administrators are told. The owner also sees the shared balance in the bot: “Shared traffic: 38 GiB of 100 GiB (a month)”.

Owners are kept in `/var/lib/awg31-panel/owners.sqlite3` and are part of the backups.

### Importing clients from other panels

**Maintenance → Transfer → Import clients**: pick the files and the server and press **Read and show** — the panel lists the clients it found without changing anything; untick those you do not want and press **Import**.

| From | Files |
|---|---|
| wg-easy 15 | `/etc/wireguard/wg-easy.db` |
| wg-easy 14 and older | `/etc/wireguard/wg0.json` |
| 3x-ui | `/etc/x-ui/x-ui.db` — WireGuard and AmneziaWG inbounds, clients and their devices |
| AmneziaVPN (self-hosted) | from the `amnezia-awg` container: `/opt/amnezia/awg/awg0.conf` (or `wg0.conf`) and `/opt/amnezia/awg/clientsTable` — both together |
| any WireGuard server | `wg0.conf` with `[Peer]` blocks; the name comes from the comment above each peer (`# Client: …`, `### Client …`) |

The name (transliterated to Latin: «Мама» → `Mama`), keys and PSK when the file has them, the address when it is inside the server subnet and free, the enabled state, term, traffic limit, comment, group and Telegram ID come over. A 3x-ui client with several devices becomes an **owner** with shared traffic, term and device maximum, and the devices become its clients. Clients with a Telegram ID get an owner too. A key already on the server is not imported a second time.

AmneziaVPN keeps the private keys on the devices only, so its clients get new keys. But even with their keys kept, every imported client needs a **new configuration**: the AWG 3.1 server has its own key and obfuscation. Hand it out as a file, QR code, subscription or through the bot.

From the console, e.g. for a big file: `sudo awg31 import --server awg0 x-ui.db` (`--new-keys` issues new keys, `--yes` skips the question). Through Nginx, files up to 64 MiB are accepted (at the import address only); they are read in memory and not kept.

### Server profiles

**Maintenance → Transfer → Server profiles** moves a server's settings to another one: obfuscation, access, timers, the network (address, domain, port, MTU, DNS), routing templates and service sets. Server keys and clients are not part of a profile. **Export** saves a JSON file; **Import…** takes a profile from a file (it can be dropped), from pasted text or straight from another server of this panel. A profile fits any server; older files (before 0.37) are accepted too.

Before anything is applied the panel shows what changes, group by group: “now → becomes” for each parameter, which templates and sets are added or replaced. Only the ticked groups apply; the network of another server is unticked by default, and a port another server uses is refused. An undo point is saved before every import, the ten newest are kept: **Undo** gives the server back the settings, templates and sets it had before the last import, and **Earlier undo points** go further back — every import after the chosen point is undone with it.

### Moving a client to another server

On the client page, under “Move to another server”, choose the server and press **Move**. The client moves with the same keys, comment, owner, expiry, limits, traffic used, `I1–I5` packets, extra lines, subscription and pending invitation, and gets a free address in the new server's subnet. If the new server already has a client with that name or key, nothing moves. The client needs a new configuration: its subscription link keeps working and serves it from the new server, and the bot sends it to an owner allowed to get it.

### Blocking signal

In the same settings section there is a **Blocking signal**. When two or more clients were connected and all of them vanish at once, with no handshake for longer than the chosen time (15, 30, 60 or 120 minutes, 30 by default), the server page shows a warning and the bot tells the administrators (event “All clients gone at once”). When clients connect again, the bot says so too. One client leaving or a stopped server is not a signal. If you like, the server changes its port and obfuscation by itself at that moment: routers with a subscription follow, and the bot sends new files to owners allowed to get them.

### One configuration, one device

In the same settings section there is **One configuration, one device**. WireGuard follows a client's last packet, so when two devices use one configuration at once, the client's address jumps back and forth between their networks. The server compares the networks each client connected from in the last 15 minutes: when the address goes back to a network it had already left, twice (A → B → A → B), the client is marked. A phone moving from Wi-Fi to mobile data and back once is not. What then: **Only tell me** (the default: a mark on the client page and in the list, the “Several devices” filter, and a bot message), **Disable the client**, or **Issue a new key** (the copy stops working; an owner allowed to get configurations receives the new one from the bot). On the client page you can clear the mark or say “One device, do not check”. The server keeps the addresses of the last 15 minutes only, as a keyed hash; the page shows them masked as in the logs.

### Incoming packet check

The **Check incoming packets (15 s)** button on the server page (and “📡 Packets 15 s” in the bot) listens on the server's UDP port for 15 seconds. Switch the VPN on at the client right after pressing. Not a single packet: traffic does not reach the server (cloud firewall or the provider's blocking). Packets arrive but the server does not answer: the client has other keys or obfuscation. Both: the network is fine, look at the client. Packet sizes and sender addresses are shown (masked as in the logs).

## Server console

What to do when the panel does not open, a password is forgotten, the phone with codes is lost, the VPN did not come up after a kernel change or the IP got blocked: see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). What is new in each version: [CHANGELOG.md](CHANGELOG.md).

```text
sudo awg31 status           panel and VPN instances
sudo awg31 update [VER]     update to the latest release, vX.Y.Z or dev-latest
sudo awg31 rollback         return to the version before the last update (list: snapshots, delete NAME: remove one, --yes: no question)
sudo awg31 version          installed version
sudo awg31 servers          configured interfaces
sudo awg31 doctor           kernel, DKMS and interface checks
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
sudo awg31 backup-remote s3|sftp|test|status|off    upload every new backup to S3 or SFTP
sudo awg31 port N           change the local TCP port of the panel
sudo awg31 uninstall        remove the console; --purge also deletes VPN data
sudo awg31 nginx            configure the Nginx HTTPS proxy (self-signed, your certificate or Let's Encrypt)
sudo awg31 panel-allow [LIST|all]   who may open the panel through Nginx
sudo awg31 telegram         connect the Telegram bot (status | test | off)
sudo awg31 restart-panel    restart the web panel only
sudo awg31 logs             panel logs
```

## Telegram bot

Optional. The bot manages clients and servers from Telegram and tells you when something happens. It polls Telegram itself, so no inbound port is opened.

```bash
sudo awg31 telegram          # connect: asks for the token from @BotFather and finds your Telegram ID
sudo awg31 telegram status   # is it running, who may use it
sudo awg31 telegram test     # send a test message
sudo awg31 telegram off      # stop the bot and delete the token from the server
```

In the panel: **Maintenance → Access → Telegram bot**. Paste the token and, as in 3x-ui, the numeric Telegram IDs of the administrators separated by commas (@userinfobot shows yours): the bot connects at once. Leave the ID field empty and send `/start` to the new bot in a private chat instead: the panel finds the sender and asks you to confirm. Viewers, language, your own Bot API server and notifications can be changed once it is connected.

| The bot can | Only in the panel or the console |
|---|---|
| create a client and send its `.conf` and QR code | delete a server, create a server |
| enable, disable, delete a client; set expiry and quota | change server settings, obfuscation, client networks |
| show servers, clients, traffic, kernel module and panel state | restore, download or delete a backup |
| start, stop, restart a server | change the panel password |
| create a backup | |

Notifications (each group can be turned off during setup): a server went down or came back, the kernel module is not loaded, the panel service stopped; a client was disabled by expiry or quota, a client expires within three days; sign-in to the panel, failed sign-in attempts, password change; a backup was created or the scheduled backup failed.

Only the numeric Telegram IDs you list are administrators, and only in a private chat with the bot; apart from client owners (below) everybody else gets no answer. Deleting a client and stopping a server ask for confirmation. Everything done through the bot is written to the audit log with the Telegram ID.

### Roles, digest and settings in the panel

**Maintenance → Access → Telegram bot** in the panel has two tabs.

- **Panel:** switch the bot on and off (the token and settings are kept), replace the token (the field never shows the current one; **Clear** disconnects the bot and deletes the token), administrators and **viewers**, the bot language, your own [Bot API server](https://core.telegram.org/bots/api#using-a-local-bot-api-server) instead of api.telegram.org, and **Send a test message**. Viewers see the same screens and get the notifications, but have no action buttons and cannot change anything. Anyone can send `/id` to the bot in a private chat to learn their numeric ID.
- **Notifications:** how often the **report** comes (every hour, every 6 or 12 hours, daily, Mondays, or any crontab line such as `30 8 * * 1-5`; server time): servers, clients online, traffic since the previous report, the most active clients, who expires within a week and who has not connected for a month. Then **backups as files** and a card per group of events — servers, clients, security, backups, system — each event with its own switch. The system card warns when CPU load stays above its threshold for three minutes, or memory or disk use is above theirs, and once more when it is back below.

A new token, other administrators or viewers, another API server and **Clear** ask for the panel password again.

When backup encryption is on (`sudo awg31 backup-encryption on`) and **backups as files** is on, every new backup is sent to the administrators as a `.gpg` file. Unencrypted archives are never sent.

### Client owners

The easiest way is an **invitation**. On the client page, in the block “Access: invitation and key” (or with the **Invite** button of the client in the bot), create a one-time link like `https://t.me/<bot>?start=<code>` and forward it to the person. They open it, press **Start** and become the owner of the client at once; there is no need to learn their ID. The link is valid for 1, 7 or 30 days and only once, a new link for the same client cancels the previous one, and a valid one can be revoked. The panel keeps only a fingerprint of the code, so the link is shown only when it is created. You can allow the owner to get the configuration in the bot right there. The administrators are told who used the invitation (event “Invitation used”), and the audit log keeps a record. Guessing is limited to five attempts in ten minutes per person.

A client can also get an owner by hand (see “Owners” above) with a Telegram ID, or with the **Telegram ID** button in the bot — the owner with that ID is then found or created. That person writes to the same bot and sees a single read-only screen with their own clients: enabled or disabled (and why), traffic used and the quota, last handshake, expiry date. They get a message three days before the expiry date. One ID may be set on several clients, also on different servers.

An owner cannot change anything or see other clients, servers and addresses. By default they cannot download the configuration either. The switch **The owner may get the configuration and QR code from the Telegram bot** (next to the ID field; in the bot — the button under the client) allows it for that one client: the owner then gets **Config** and **QR** buttons while the client is enabled. Each download is written to the audit log and reported to the administrators (group `security`). The switch turns off by itself when the owner's ID is changed or removed.

An owner of a client with an expiry date has an **Extend** button: the administrators get the request with ready answers (+7, +30, +90 days, refuse), and the owner is told the result. One request per client a day. The owner is also told when 80 % of the quota is used, when the client is disabled by expiry or quota, and when a monthly quota starts again. The person finds their numeric ID with any “user info” bot in Telegram, and has to press **Start** in your bot once: Telegram does not let a bot write first.

If a client’s configuration got into the wrong hands, press **Replace the key** on the client page (in the bot — **New key**): the client gets a new key pair and PSK, while address, limits, expiry, owner and history stay. The old configuration stops working at once. The bot sends the administrator the new file and QR code and tells the owner where to get the new configuration.

### Access requests and messages to owners

**Access requests** (off by default) are turned on under **Maintenance → Access → Access requests**. A stranger who writes to the bot then sees **Ask for access**, and the administrators get the person's name, @username and ID with **Grant** and **Refuse** buttons. Grant makes a client from the template (server, term, traffic quota, speed, whether the owner may get the configuration in the bot) named like `tg-username` and makes the person its owner, who at once sees their screen with the configuration. At most 20 requests wait at once, the bot answers one person at most every 30 seconds, and after a refusal a new request is possible in a week. Viewers do not get requests. Grants and refusals go to the audit log.

A **message to owners** is one message to everyone who has a client with a Telegram ID: server work, a new configuration and so on. In the bot it is **📣 Message owners** in the menu (text, a preview with the number of recipients, send); in the panel, the “Message to owners” card in the Telegram tab (the bot sends it within a minute). A **My connections** button can be added that opens the owner's screen with the configuration (where allowed). The text goes as it is, without markup, up to 1000 characters; the result (“sent N of M”) goes to the administrators and the audit log.

Unattended: `AWG31_TELEGRAM_TOKEN` and `AWG31_TELEGRAM_ADMINS` (IDs separated by commas), optionally `AWG31_TELEGRAM_LANG` (`ru`/`en`) and `AWG31_TELEGRAM_NOTIFY` (`all`, `none` or a list of `server,clients,security,backups`). They work both with the installer and with `sudo -E awg31 telegram`.

## Update

```bash
sudo awg31 update            # latest release
sudo awg31 update v0.9.6     # a specific release
sudo awg31 update dev-latest # rolling build from main
```

Running the Quick Start command again on a server that already has the console does the same thing. `awg31 update` uses the installer that came with the installed release, and refuses to install an older version unless `--allow-downgrade` is given. The update replaces the panel, the controller, fonts and the `sudo` allowlist, and refreshes the Python packages within the supported version ranges. Interfaces, keys, clients and firewall rules are left as they are.

Before every update a **snapshot** of the program is saved in `/var/backups/awg31-upgrade.*`: the panel (without its Python packages), the controller, the helper, the menu, the scripts, the `sudo` rules and the systemd units; next to it, as material for a manual recovery, the databases and server configurations. If an update fails, the program returns from the snapshot at once. `sudo awg31 rollback` returns to the version before the last update later: the snapshot is restored, the panel, the helper and the bot restart, the VPN keeps running. Clients, servers and settings made after the update stay: only the program goes back, not the data. The state before a rollback is saved as well, so a second `sudo awg31 rollback` goes forward again. `sudo awg31 rollback list` shows the snapshots. The five newest are kept by default; set another number (1 to 20) in **Maintenance → Update → Rollback and snapshots** or with `sudo awg31 rollback keep N`, and the extra ones go at the next update. Remove one you do not need with `sudo awg31 rollback delete NAME` or the bin button in **Maintenance → Update → Rollback and snapshots**; **Delete several…** there removes the ticked snapshots at once. A rollback does not change the panel’s port.

### Updating from the panel

**Maintenance → Update** shows the installed and the latest version on GitHub, the notes of a new release and the button **Update to vX.Y.Z** (with the administrator password). The update runs in its own systemd unit, so it goes on while the panel, the helper and the bot restart; the page follows the installer’s log and reloads by itself once the new version is up. A **rollback** to any saved snapshot is there too. Only a newer release can be installed from the panel; the archive is checked against its SHA256 as in the console. The bot reports the outcome to the administrators (event “Panel update or rollback”). Updating from the panel is available from 0.16 on: the first update to it is made in the console. On systems where `/run` is mounted `noexec`, the 0.16 panel cannot start an update (it ends at once without a log): update to 0.17 once in the console with `sudo awg31 update`; from then on the panel update works.

The installed version is shown at the foot of the panel's sidebar and links to its release notes. When a newer release is published, a **vX.Y.Z is available** hint appears above it, leading to Maintenance → Update. The panel asks GitHub for the latest release in the background at most twice a day; `Environment=AWG31_UPDATE_CHECK=0` in `awg31-panel.service` switches that off.

If your installed `awg31` has no `update` command yet, run `bash <(curl -Ls https://raw.githubusercontent.com/stepm65/amneziawg31-installer/main/install.sh) --upgrade` once.

If a server shows a warning that `H1–H4` are `1, 2, 3, 4`, press **Generate parameters** in its settings, save, and hand out the client configurations again.

### Interrupted installation

Since 0.46 the wizard keeps its answers (in `/var/lib/awg31-install`, root only, the password and the bot token included) from the moment you press Install until the installation finishes. Run the **same command** again after a failure or after the reboot Secure Boot needs for the key enrolment (MOK): the wizard offers to continue with the same answers and shows the summary first. Steps already done are not repeated: a VPN created by the interrupted run keeps its keys and clients, the administrator password stays. While no VPN exists yet you may also start over. To throw a half-made setup away, run the installer with `--uninstall --purge` (it also deletes the kept answers).

Installations interrupted by versions before 0.46 (no kept answers): if the VPN exists and the stop happened after the administrator password step, finish the setup from a clone of the repository.

```bash
git clone https://github.com/stepm65/amneziawg31-installer.git
sudo bash amneziawg31-installer/scripts/resume-panel.sh
```

## Where things live

| Path | Contents |
|---|---|
| `/etc/amnezia/amneziawg/awgN.conf` | server configurations (private keys) |
| `/var/lib/awg31-panel/` | client databases, owners (`owners.sqlite3`), host metrics, network lists (`geo/`), profile undo points (`profiles/`) |
| `/etc/awg31-panel/auth.json` | password hash and session key |
| `/var/backups/awg31-panel/` | backups and pre-change snapshots |
| `/var/log/awg31-panel/audit.jsonl` | audit log |
| `/etc/awg31-panel/logging.json`, `ip-mask.key` | history and masking settings; the masking key (root only) |
| `/etc/awg31-bot/telegram.json` | Telegram bot token and administrator IDs |
| `/run/awg31/control.sock` | socket of the control helper (`awg31-helper.service`) |
| `/opt/awg31-panel/` | panel code, Python environment, fonts |
| `/etc/sysctl.d/96-awg31-network.conf` | protective kernel network settings (removed with the console) |

## Security notes

- A client `.conf`, `vpn://` link or QR code contains a private key. Whoever has it can connect.
- Backups contain every private key and the panel credentials and are **not encrypted by default**. Turn encryption on with `sudo awg31 backup-encryption on` and keep the passphrase away from the server: without it an encrypted backup cannot be restored elsewhere (`gpg -d file.tar.gz.gpg` opens it on any machine). The passphrase itself is stored on the server, readable by root only, so encryption protects archives that leave the server, not a compromised server.
- `sudo awg31 backup-encryption change` sets a new passphrase and re-encrypts the archives on the server that the current one opens. Copies already sent to Telegram or a remote storage keep the old passphrase.
- **Maintenance → Backups → Encryption and off-site → Remote storage** (with the panel password), or `sudo awg31 backup-remote s3` (AWS S3, MinIO, Backblaze B2, Yandex Object Storage and other S3-compatible services) or `sudo awg31 backup-remote sftp`, uploads every new backup, scheduled or manual, right after it is created. Only encrypted archives are uploaded, so encryption has to be on. The access keys stay on the server, readable by root only (the panel can replace them but never shows them); for SFTP the server gets its own SSH key and remembers the host key at the first connection. A failed upload does not fail the backup: it is written to the audit log and reported by the bot. Old files in the storage are not deleted — use the lifecycle rules of the storage.
- After a kernel update the console checks, several times a day, that the AmneziaWG module is built for the new kernel, and tries to build it. If that fails, the panel (Maintenance → Health → Diagnostics) and the bot warn before the reboot that would leave the VPN down.
- Two-factor sign-in is set up in **Maintenance → Access → My sign-in**. When it is switched on, the panel shows 10 recovery codes once: each replaces an app code for one sign-in, together with the password. Only their hashes are stored; the same place shows how many are left and creates new ones (the previous ones stop working). The bot tells the administrators about a sign-in with a recovery code. Without both the phone and the codes the second factor is reset from the console with `sudo awg31 totp-off`.
- **Accounts** live under **Maintenance → Access → Accounts** (administrators only). The main account is created at installation: the wizard asks for its sign-in name (`admin` by default) together with the password, under “Panel sign-in”. It is always an administrator and cannot be deleted. Any account, the main one included, can be renamed in its Change form without ending its sessions; `sudo awg31 reset-password` shows and can change a forgotten main sign-in name. Up to 19 more can be added with the role **administrator** or **viewer**. A viewer sees servers, clients, statistics, diagnostics and the audit log but changes nothing: the forms are hidden and the panel refuses any change from it; configurations, QR codes, links, backups and profiles are not available to it. Creating, changing and deleting accounts needs your password; after a role or password change that account's sessions end. Everyone changes their own password and two-factor sign-in under My sign-in. The sign-in page always asks for the account name. After an update from an older version without accounts the main one is called `admin` (`sudo awg31 reset-password` shows and can change it). With more than one account, or when the main one has its own name, there is no sign-in without the name. Every audit entry shows who made it (`telegram` for the bot, `console` for the root console); the bot names the account in sign-in and account notices.
- **Active sessions** are under **Maintenance → Access → Sessions**: browser, address, sign-in time and last activity. Any session can be ended (a viewer ends only its own), plus “End my other sessions” and, for administrators, “Sign out everywhere”. **Log out** now ends only the current session. A session ends after an hour without activity; the list survives a panel restart (only hashes of session numbers are stored).
- **Passkeys** are added under **Maintenance → Access → My sign-in** (with the account's password): a phone, a computer with Windows Hello / Touch ID, or a security key. The sign-in page then offers **Sign in with a passkey**: no password, no code, no account name. It works when the panel is opened by a domain name over HTTPS (`sudo awg31 nginx`) or at `localhost` through an SSH tunnel; browsers do not allow passkeys for an IP address. Up to 10 passkeys per account; the password and two-factor sign-in keep working, so a lost passkey is simply deleted in the same place.
- Speed is limited apart for download (to the client) and upload (from the client); 0 means no limit in that direction. It works with `tc` on the VPN interface and covers the networks behind the client. Download goes through the client’s own queue and stays smooth. Since 0.31 the upload is redirected to a helper device `awgN-up` (the `ifb` kernel module) and queued the same way, so it is smooth too. Without the `ifb` module the excess upload is dropped as before; Maintenance → Health → Diagnostics (the Upload limits row) shows which one is in use. The bot sets one number for both directions. After the update to 0.19.6 the former single limit keeps applying both ways. A monthly quota resets on the first day of the month, UTC.
- Do not expose the panel without HTTPS. The generated Nginx site sends HSTS, limits sign-in attempts per address and can restrict access to the addresses you list (`sudo awg31 nginx`).
- The Telegram bot sends client configurations (private keys) into your chat with it; they stay in the Telegram cloud. Whoever controls an administrator's Telegram account can create and delete clients and stop servers, so protect that account with two-step verification. The bot token is removed by `sudo awg31 telegram off` and by uninstalling.
- Signing out ends every session of the panel, including a copied cookie.
- Restoring a backup keeps the current administrator password; the one in the archive is used only when none exists.
- In full mode only IPv4 goes through the tunnel. Turn on “Client IPv6: block” in the server settings (clients then need a new configuration), or disable IPv6 on the clients; otherwise IPv6 traffic bypasses the VPN.
- By default VPN clients can reach services of the server itself on its VPN address (for example SSH). The server setting “Client access to services of the server itself → Denied” closes them: only replies, ping and DNS (when the server is the clients' DNS) pass. Other INPUT rules of the host are not managed by the console.
- After a kernel update, run `sudo awg31 doctor`: the module is rebuilt by DKMS only if headers for the new kernel are installed.

More in [SECURITY.md](SECURITY.md).

## Compatibility

| Platform | Status |
|---|---|
| Ubuntu 26.04 | confirmed on a live server; full installation test on every change (kernel 7.0, sudo-rs, Python 3.14, Nginx) |
| Ubuntu 24.04 | full installation test on every change, Nginx included |
| Rocky Linux 9 | installation and update-from-the-previous-release test on every change with SELinux enforcing, without the Nginx part; the panel runs on python3.12 from AppStream (the system 3.9 is not changed); with firewalld check NAT in full mode yourself |
| Rocky Linux 10 | supported by the installer, not tested |

The installation tests run in GitHub Actions on real (virtual) machines: kernel module build, the VPN, firewall rules, the panel, the control helper, the Telegram bot against a stand-in Telegram, backups with restore, two-factor sign-in, a second server, update in place and uninstall.

Every commit is also installed for real on a GitHub Actions Ubuntu 24.04 machine: unattended installation, kernel module, firewall rules, the panel, update in place, port change and purge.

Not yet confirmed on a live server: restoring a backup, running several servers at once, the IPv6 block with every client app, and `vpn://` links and QR codes with every AmneziaVPN release (the plain `.conf` is the reference format). Since 0.38 the `vpn://` format is checked against the AmneziaVPN 5.1 source (the same compressed JSON the app writes; it takes AmneziaWG 3.1 since 5.0.1.5), but it is still worth trying on the devices.

## Development

```bash
python -m pip install -r src/requirements.txt          # exact versions with hashes
python -m pip install pytest httpx cryptography
python -m pytest -q
```

Python packages are pinned with hashes in `src/requirements.txt`; to update them, change the ranges in `src/requirements.in` and run `bash scripts/lock-requirements.sh` (needs `uv`), then the tests on Python 3.9 and the newest one.

The light theme is derived from the dark one by a script: after editing `src/panel.css` or `src/md3.css` run `python3 scripts/light-theme.py` (a test checks that the generated part of `md3.css` is current). Browser tests run in Chromium; `AWG31_TEST_BROWSERS=chromium,firefox,webkit` adds Firefox and WebKit (needs `python -m playwright install firefox webkit`).

Releases are built by GitHub Actions: set the number in `VERSION`, then push a tag `vX.Y.Z` or publish a release with that tag on github.com, and the workflow runs the tests, builds `awg31-console-vX.Y.Z.tar.gz` with its `.sha256` and publishes the release.

Third-party components and font licences are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
