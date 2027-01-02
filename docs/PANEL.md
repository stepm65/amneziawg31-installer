# The panel

**English** · [Русский](PANEL.ru.md) · ← [README](../README.md)

## Overview: load and network

**Overview** opens on the tab Load: the state of the machine and the graphs of every server. The tab **Network** (1.26) shows the same as a tree.

![The network as a tree](screenshots/en-tree.png)

- In the middle are the processor, memory, disk and the whole VPN speed, around them the servers, at the ends the clients.
- The more traffic, the thicker the line and the larger the circle. The speed is in Mbit/s and is renewed every 5 seconds.
- A client that is not connected is grey with a dotted line. A stopped server has a Start button (administrators only).
- The most active clients of a server are shown by name, the others together as “N more”. A click opens the page of the server or the client.

## Network map and sites

The network map has three tabs (since 1.18):

- **Diagram:** the server, the clients in their groups and the networks behind them. Without groups the clients are split into routers and devices. The colour of a line is the quality of the link, a blue line is the traffic of a watched pair. A click on a client opens its details at the side. From 30 clients on the groups start folded.
- **List:** the same clients as a table with sorting, filters and CSV. On a phone it opens first.
- **Conflicts:** the analysis of overlapping networks. What it finds is marked on the diagram too.

To check a path, press **Find a route** on the diagram and type a client's name, an IP address or a network in both fields. A check runs between two networks or between two devices, not between a network and a single device. "Watch the pair" saves it for monitoring.

Monitoring adds Sites and Network health. Client diagnostics include platform hints and redacted reports. Network changes in the audit log can be compared and client addressing restored after review.

Site monitoring starts observing forwarded IPv4 only after a pair has been saved. The awg31-network service checks for new pairs every 20 seconds and shares one tunnel socket between pairs on each server; the kernel passes it only the packets of saved pairs. A “≥” before a counter means that some packets were not counted under heavy load: traffic did pass, and there was more of it. It retains counters, bytes and last packet times, with a choice of 1, 7 or 30 days. A missing sample or an idle link is not evidence of failure. The path test uses 15-second steps and stops at a step boundary. Only configured hosts may be probed. Subnet tests are passive and use the first host for route checks. Rules for new connections may differ from actual traffic. A tunnel capture does not prove delivery to an application.

The audit stores up to 2,000 network changes per server, starting at upgrade. Only the VPN address, mask and routed LANs of the same peer can be restored. Server settings and routing policy changes are comparison only. Reissue changed files and import them on the affected devices.

## Map of all servers

All servers → Map (since 1.21) shows every `awgN` of this machine together. Other machines with a panel of their own are not on it.

- **Same networks** are looked for between different servers. Within one server Network health watches them.
- **Find a route** takes the name of a client, its address, or an address in the network behind it. When two servers have the name, the panel asks which one. The check sends nothing to the clients: it reads the routes, the firewall and the configurations. The firewall of the device itself cannot be seen from the server.
- **Who reaches whom** describes a server as a whole. A client with its own routing may send fewer addresses into the VPN; Find a route is more exact for it.

## Availability monitoring

1. Open Checks in the client's monitoring settings. Enable VPN checks, choose a 1, 5 or 15 minute interval and save. Under LAN devices, add up to eight addresses in the networks routed through that client. Each device has its own notification switch. Upgrades keep the existing address.
2. Open Monitoring from the administrator sidebar. The overview lists enabled, monitored clients and separates VPN and LAN results. VPN availability uses completed checks, including maintenance. Missing samples do not count as losses. Table preferences and filters can be saved for the session.
3. Open the details to compare VPN and LAN replies with the latest handshake. The server uses ICMP. A missing reply alone does not establish a tunnel failure. Manual checks enter the history without changing alert counters.
4. Review affected clients under Thresholds before applying changes. New checks default to 200 ms latency, 30 ms jitter, 5% loss, three consecutive failures and two successful checks for recovery. Existing individual thresholds are preserved. Enable inheritance in the client's settings to follow server rules.
5. Filter Incidents, open an event chart or export CSV. Client statistics retention limits history to at most 30 days. Each query returns up to 2,000 events per server.
6. In Monitoring → Maintenance select a client, group or server. Membership is captured when saving. Times are in the browser's time zone, windows last up to 30 days. Measurements continue while monitoring alerts pause. Planned downtime is counted separately. Windows can end early.
7. Choose events in Telegram settings and expand the monitoring details. Addresses and links are hidden by default. To include diagnostic links, enter the administrator-facing HTTPS panel address, for example `https://vpn.example.org:8443`. Previews send no messages.

8. Open a status in the overview for an explanation. Select clients to check VPN alone or VPN and LAN. The manual result stays until the next automatic check. The countdown shows when a check is due. A queue can delay it.
9. Choose 10, 20 or 50 packets in Thresholds. One lost packet means 10%, 5% or 2%. Existing checks without a packet setting use 10. New checks default to 20. P95 uses successful sample averages. Each chart point reports the last check time, average latency, maximum loss and total replies in that bucket.
10. Reports → Availability accepts dates within the past 30 days. Availability is the share of checks with a reply. Excluding maintenance removes all checks in planned windows. Downtime sums client durations. Export summaries, interruptions or maintenance separately as CSV.
11. In Service, check timer status, skipped targets and alert thresholds per server. Telegram can group VPN alerts of the same kind on one server. The bot polls every minute. Pausing reminders preserves new alerts and recoveries.
12. Monitoring, diagnostics, the network map and the network log show times in the browser's time zone, always with the offset, for example `UTC+7` (since 1.16). Without a zone from the browser they stay in UTC. Telegram messages, schedules, client end dates and backups remain in UTC.
13. A server runs up to 64 checks at the same time (32 with less than 1 GB of memory); several servers share them equally. With 20 packets a check that is about 500 addresses a minute.
14. **Analytics** (since 1.19) is in Reports:
    - **Rating.** It starts at 100. Points are lost for unavailability (8 for each percent), interruptions (2 each, counted per 30 days), loss (4 for each percent) and round-trip time. The time lowers the rating once it is shown in yellow: from 100 ms with the usual Thresholds. Checks without an answer during planned maintenance are left out. A rating appears after about a day of checks.
    - **Comparison.** The chosen period and the same time before it. The page says so when some days have no measurements.
    - **Heat map.** Clients by day. Press a name to see the client by hour and day of the week over the last 30 days.
    - **Telegram.** A report on link quality for the bot's administrators: schedule, period, group and contents. "Send now" sends the report with the settings in the form and does not save them.
15. **Analysis** (since 1.20) is in Incidents:
    - **An incident** opens with the likely reason and the facts. The reason comes only from the data of the server, so it is a guess: for example, a client that is off and a client without internet look the same from the server.
    - **Getting worse.** The last 24 hours are compared with the same hours of 14 days. A client is listed when at least three hours are worse: the delay by 30 % and 15 ms, loss twofold and by 1.5 pp, or jitter twofold and by 8 ms.
    - **Mass outages.** Three clients of one server, or a whole group of two or more, gone within two minutes. For clients checked less often the tolerance is the interval between the checks.
16. **Sites → Analytics** counts the exchange from one-minute samples, so volumes and speeds are approximate. “Link lost” is time without packets while one of the ends did not reply. Time with simply no traffic cannot be checked and is not counted.

    Daily totals are kept for up to 400 days, the measurements for up to 30. Days in the analytics are UTC days, hours are in the browser's time zone.

| Clients | Export |
|---|---|
| ![Clients](screenshots/en-clients.png) | ![Client export](screenshots/en-client-export.png) |

| Client card | Client monitoring |
|---|---|
| ![Client card](screenshots/en-client.png) | ![Client monitoring](screenshots/en-link.png) |

| Traffic | Server settings |
|---|---|
| ![Traffic](screenshots/en-traffic.png) | ![Settings](screenshots/en-settings.png) |

| I1–I5 editor | Backups |
|---|---|
| ![I1–I5 editor](screenshots/en-i1-i5.png) | ![Backups](screenshots/en-backups.png) |

| Two-factor sign-in | Telegram bot |
|---|---|
| ![Two-factor sign-in](screenshots/en-security.png) | ![Telegram bot](screenshots/en-telegram.png) |

| Logs | Connection history |
|---|---|
| ![Logs](screenshots/en-logs.png) | ![Connection history](screenshots/en-sessions.png) |

Screenshots show demo data.

## IP addresses, network map and client diagnostics

Open **Network** on a client page. Type a VPN address or pick a free one. The panel checks the address and routed networks. **Review changes** shows added and removed routes and whose `.conf` will change. In Split mode other clients receive the enabled client's networks. In Full mode the comparison accounts for individual routing rules.

**Back to editing** retains the form values. Only **Apply changes** writes settings. The panel stops if an address has been taken or the affected clients have changed. After an address change, update the configuration on the device. Check IPv4 forwarding and return routes for networks behind a router.

Select an IP in the **IP addresses** grid or list. Assigned addresses show the client and its LANs. Selecting a free address opens the option to add a client with that IP prefilled. Leave the address blank for automatic assignment.

Administrators can reserve a single IP or an inclusive range per server. Release a reservation before assigning the address. Reservations also apply to batch creation, imports and moves. The whole range is validated before saving. The server, network and broadcast addresses and existing clients' addresses are unavailable.

The **Network map** shows configured paths. Search for an IPv4 address to match a VPN address or a routed LAN. A match does not establish reachability. Open **Diagnostics** from the map or client page to inspect the interface, address, handshake, transfer counters, routes and the last exported configuration's status. Running again and downloading a report both fetch fresh data. The report includes the name and internal addresses but excludes keys and tokens.

## Light and dark theme

The button in the top bar switches the theme round: **as the system** (the default: light on a device with a light appearance, dark with a dark one), **light**, **dark**. The choice is remembered in the browser. All text passes the WCAG AA contrast check in both themes; the panel is tested in Chromium, Firefox and WebKit (Safari's engine).

![Light theme](screenshots/en-light.png)

## Logs

AmneziaWG itself writes nothing about connections, and the panel runs without a request log. **Maintenance → Logs** gathers what there is:

- **Service logs** (one feed since 1.19): the panel, the bot, the helper, statistics, backups, the kernel check, each server's `awg-quick@` unit and the messages of the kernel module. Choose a service, a level and a period of up to 30 days, search, refresh in place. Equal lines are joined and known errors come with an explanation. The services write everything at one level, so the panel also tells errors and warnings by their words. "Hide earlier" hides lines in your panel session only. Only this fixed list of journals can be read.
- **Storage and clean-up** shows how much the logs and the history take. The limit of size and age applies to the system journal of the whole server, not only the VPN, and so does its clean-up. Only entries older than 30 days leave the audit log. Cleaning these two logs and setting the limit need the panel password, and every clean-up leaves an entry in the audit log.
- **Forwarding** sends records to a log server over syslog (RFC 5424): TLS (usually port 6514), TCP or UDP. Records go once a minute, starting from the moment you turn it on. When the log server is down, sending goes on from the same place as long as the system journal still has the records, and the entries of the audit log as long as this server keeps them. The number of entries that wait is shown here. For a self-signed certificate paste the CA certificate. UDP and TCP without TLS send records in the clear: use them only inside the VPN or your own network. **Errors of the services in Telegram** for the bot's administrators are on the same page.
- **Connection history** (off by default): built once a minute from handshakes — when a client connected, from which address, how long it stayed and how much it transferred. Shown on the client's page; kept 1–365 days (30 by default).
- **Address masking** of public IPs, as in 3x-ui: none (`203.0.113.45:51820`), partial (`203.0.113.x`, the default) or full (`IP-3f2a1c`, a label that cannot be turned back into the address). It applies to the connection history, the audit log (sign-in attempts), bot notifications and the journal viewer, and it applies when the data is written: with full masking the address is never stored. Tunnel and private addresses are left as they are.
- **Handshake debug** turns on detailed AmneziaWG kernel messages for 15 minutes and switches them off by itself — for a client that cannot connect, for example after the obfuscation was changed.
- **Support report:** one archive with diagnostics, versions, server settings and the latest journal lines. Keys, tokens, `Endpoint` lines and public addresses are replaced; look through it before you send it.
- **Traffic retention and databases:** the per-minute server traffic history is kept 32 days and the hourly per-client traffic 62 days; both can be set from 7 to 730 days. Old rows are deleted by themselves, and once a week (03:xx UTC) the databases are compacted (`VACUUM`) so the files do not grow. The Databases card shows the size of each database and when it was compacted; **Compact now** does it at once (`sudo awg31 db-vacuum`).

The **audit log** has pages, filters by event, dates and text, a CSV export, and reads the rotated files too.

## Backup checks

A backup you cannot restore from is worse than none. So after a scheduled backup the panel checks it — once a week (the default) or every time, as set in the backup schedule. The check opens the archive as a restore would: decryption, checksums, SQLite integrity. With a remote storage (S3 or SFTP) set up, the same copy is downloaded from it and compared byte for byte, which shows it really got there undamaged. The result is under **Maintenance → Backups → Schedule and checks** with a **Check the newest backup** button; a failure is reported by the bot (the “Backup check failed” event). From the console: `sudo awg31 backup-verify [NAME]`.

**What a backup holds (1.26.3).** A checked backup shows the number of its servers and clients. Click it to open Restore with the contents of the backup and a comparison with the present server: which clients disappear or come back, who needs another configuration, and whether this backup can be restored here at all. A backup sealed with a key before 1.26.3 has to be checked with the key file first. The contents are kept in `/var/backups/awg31-panel/contents.json`, readable by root only; it has no keys, only names of clients and digests.

## Monitoring: Prometheus metrics

For those who already run Prometheus and Grafana. **Maintenance → Health → Monitoring** turns on `/metrics` in the Prometheus format: servers (interface up, port), clients by state and online (a handshake within 3 minutes), traffic of each server and client, quota used, last handshake time, the number of backups, the time and result of the latest check, and panel sessions. Since 1.16 also the availability checks: whether the client or a LAN device answered (`awg31_client_link_up`), round-trip time, jitter and loss of the latest check, open incidents, the time of the latest cycle and the addresses it had no time for. Outdated measurements are left out. No keys or configurations; per-client metrics (with client names as labels) can be turned off.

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

## I1–I5 templates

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

## Access schedule

The client page has an **Access schedule** in its limits: days of the week, from and to times and a time zone (the server's by default). Outside that time the client switches off by itself (“Outside its schedule” in the list, a “With a schedule” filter) and comes back as soon as the time comes; the check runs every minute with the limits. A window may run over midnight, e.g. 22:00–07:00 — the days then say on which days it starts. A client that expired or used up its quota meanwhile is not switched back on by the schedule. Removing the schedule switches a client it stopped back on at once. The owner sees the schedule on their bot screen.

## A client's own routing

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

## Groups, filters, actions on the selected clients and CSV

Since 1.26 groups are managed on **Groups**: create a group in advance, rename it, delete it and tick who is in it, over all servers at once. A client is in one group only. An empty group stays in the list and goes into the backup. When a group is deleted, its clients go on working without a group. Planned work, the report on link quality and the reminder pause in Telegram follow a rename. A group that the report is about cannot be deleted until another one is chosen there.

A client can have a **group** (“office”, “family”, …): set it in the creation form, on the client page, or for the selected clients with the **Group** button. The group is shown next to the name. Above the list there are the chips All, Online, Offline and Off, a group filter (including “No group”) and a flag filter: expires within 3 days, needs a new configuration, routers with a subscription, with a Telegram owner. The search also looks at the group and the comment. “Select all” selects only the visible rows, so a group can be filtered and then extended, switched off or reconfigured at once.

Select clients in the list and the buttons **Enable**, **Disable**, **Extend**, **Quota**, **Group**, **Extra lines** and **Delete selected** appear above the table. Extending counts from the current expiry, or from today for expired clients; clients without expiry do not change. Clients disabled by expiry or quota come back on their own after an extension or a new quota. A report stays above the list: how many clients changed, who was skipped and why (already in that state, expired, quota used up, no expiry).

The **CSV** button exports the server’s client list: name, address, state, comment, expiry, quota and usage, last handshake, speed limit, owner. The file has no keys; values a spreadsheet would read as a formula are written as text. Every export goes to the audit log.

## Extra [Interface] lines

A client that brings the tunnel up with `awg-quick` itself (a router, a container on MikroTik or OpenWrt, Docker, a Linux gateway) often needs its own commands in the configuration. Set them once in the “Extra [Interface] lines” block on the client page and they are in every downloaded `.conf`, its QR code and the file from the bot. They are left out of the `vpn://` link: AmneziaVPN apps do not run such commands. The commands run on the client, never on the server.

Allowed are `PreUp`, `PostUp`, `PreDown`, `PostDown`, `Table` and comment lines starting with `#`. Sections and the parameters the panel manages (`Address`, `DNS`, `MTU`, `AllowedIPs`, obfuscation, `I1`–`I5`) are refused, and so is `#` inside a command: `awg-quick` would take the rest of the line for a comment.

The “Insert a template ▾” menu:

| Template | What it adds |
|---|---|
| Gateway for a local network | NAT into the tunnel, MSS clamping, `Table = 200` and a rule that sends LAN traffic into the tunnel. The LAN interface is found when the tunnel comes up (the default-route interface, otherwise the only one besides `lo` and the tunnel), so one template fits several containers with different `veth` names. |
| MSS clamping only | fits TCP packets to the tunnel MTU |
| NAT only | masquerades the traffic that goes into the tunnel |

To give several clients the same lines, select them in the list and press “Extra lines”: the lines replace theirs or are added to them, and the panel keeps each identical command once, even when templates overlap (the gateway already includes NAT and MSS clamping). In the list such clients have a blue dot on their icon and need a new `.conf` after a change.

## Router subscriptions

A router or a container that brings the tunnel up with `awg-quick` can fetch its own configuration. On the client page, under “Subscription for a router”, press **Switch the subscription on**: the panel shows a link like `https://your-address/sub/awg0/…` once, with the `awg-sub.sh` script (copy or download it). The current link and script can be opened again with **Show the link** (administrators only, written to the audit log), for example to move the subscription to a new router. **New link** issues another one and the old one stops at once. Links made before 1.2 cannot be shown, only their fingerprint is kept; a router with such a link keeps working.

The link returns the client's current `.conf` with its extra `[Interface]` lines. When nothing changed since the last request, the server answers `304 Not Modified`. Run the script every 5 minutes from cron (`*/5 * * * * sh /etc/amnezia/awg-sub.sh`) or in the background (`sh awg-sub.sh --loop`): it checks a new file, keeps the previous one as `.bak`, restarts the tunnel and goes back to the old file if the new one does not come up. When there has been no handshake for over 3 minutes, the script takes the tunnel down for a moment and asks the link directly, which helps when the tunnel carries the default route. For a self-signed certificate the script carries the fingerprint of its key (`curl --pinnedpubkey`).

Since 1.26 the same place shows **the device the link is tied to**: its name, model, system, program, a short ID, when it was tied and from which address it asks. The router says this about itself, so it helps to recognise it and proves nothing: only the ID decides about access. The name, the model and the system come from a script downloaded with 1.26 or newer. To replace the old one, open "Show the link": the link and the binding stay the same.

Subscriptions work only through the panel's HTTPS address (`sudo awg31 nginx`): the link carries the client's private key. The `/sub/` path is open to every address even when the panel admits only chosen ones, but it is rate limited (by Nginx and by the panel; after 10 wrong links an address waits 15 minutes). A switched-off client gets 403. The time and address of the last request are on the client page.

**Traffic and end date in subscription apps (1.3).** Every answer of the link (`200`, `304`, and `403` for a switched-off client) carries the usual subscription headers, which apps turn into a card with the traffic, the remaining amount and the end date:

```
Subscription-Userinfo: upload=…; download=…; total=…; expire=…
Profile-Update-Interval: 12
Profile-Title: <client name>
```

`upload` and `download` are the current period's traffic (the month for a monthly limit, otherwise the whole time) as seen by the client; traffic counted before 1.3 shows as download. `total` is the limit (`0` when there is none), `expire` is the end date in Unix time (`0` for no end date). When the client belongs to an owner whose shared limit or end date runs out sooner, the card shows the owner's. The same figures as JSON, without the configuration and without counting as a fetch or tying the link to a device: `https://your-address/sub/awg0/…/info` returns `state` (`active`, `expired`, `quota`, `off`), `used`, `upload`, `download`, `limit`, `remaining`, `expires_at`, `period` (`monthly` or `total`), `reset_at` (when the monthly counter starts again) and `shared` (the owner's limit). It is rate limited like the link itself.

The link works on one router (0.33). The script sends an ID of the device (a SHA-256 of its machine ID or MAC address together with the link); the first router to fetch the configuration becomes the only one, and the same link from another device gets `409` and no configuration. The client page shows that the link is tied and when another device last asked; the bot tells the administrators (at most once an hour). If the router was replaced, press **Unbind**: the next device to fetch becomes the only one. A new link starts untied. A router running a script from before 0.33 sends no ID and its subscription stays untied until it gets the new script.

## One-time link for somebody without Telegram

On the client page, under “One-time link”, choose how long it is valid (1, 2, 4, 8, 12 or 24 hours, at most a day) and how many times it opens: **once** or **any number of times until it expires**, then press **Create link**. The panel shows a link like `https://your-address/sub/once/awg0/…` once: send it any way you like. The person opens it in a browser, presses “Show the configuration” and gets the QR code, the `.conf` file, the configuration text and the `vpn://` link with short instructions. The first screen uses nothing up, so a messenger's link preview does not burn it; only the button counts. While the link is valid it can be opened again with **Show the link** (administrators only, written to the audit log). A once-only link stops after it is opened, a multi-use one when it expires; you can issue a new one at any time (the old one stops at once) or revoke it. Like a subscription, the link works only through the panel's HTTPS address and requests are rate limited. Creating, opening (with the address) and revoking go to the audit log.


## Panel access by address

**Maintenance → Access → Panel addresses** (administrators only). **Everyone**: the panel opens from any address; **Only from the list**: everyone else gets 403 from Nginx and never reaches the sign-in page. The list holds IPv4 addresses and networks (up to 50, with labels such as “home”, “office”); **Add my address** fills in the address you opened the panel from. **VPN networks** adds the subnets of all servers: VPN clients open the panel through the tunnel (they need a route for all traffic or for the server address). Since 1.3 the networks follow the servers: a new server's subnet joins the list by itself, a deleted one's leaves it.

Saving needs the administrator password. A list without your current address is refused unless you tick “I understand that I will lose access to the panel”. The new list applies at once, but unless you press **Confirm** within **3 minutes** (that is, if the panel no longer opens), the previous list comes back by itself. Changes and put-backs go to the audit log, and the bot tells the administrators (notifications of the “Security” group).

It is the same list as `sudo awg31 panel-allow`: the console shows and changes it (labels are kept) and needs no confirmation, since SSH does not go through Nginx. Running `sudo awg31 nginx` again (a new certificate, another port) offers the current list as the default, so pressing Enter keeps it. Subscription and one-time links (`/sub/…`) open from any address. Without Nginx for the panel (`sudo awg31 nginx`) no list is needed, and the section says so.

## Client traffic chart

The client page has a chart of download and upload over 24 hours, 7 days or 30 days. The data is collected hourly along with the usual traffic accounting and kept for 62 days; it goes when the client is deleted.

## Blocking ads and tracking (DNS)

![Client DNS](screenshots/en-dns.png)

**Server → DNS** (administrators only, 1.26). Once it is on, the DNS requests of all clients of this server go through it, and addresses of ads, tracking and dangerous sites stop opening. The configurations of the clients stay as they are. It is off by default.

- **What to block.** “Basic” (about 100 thousand addresses) should not get in the way. “Strong” (about 240 thousand) blocks more, and now and then something has to be allowed. Phishing and infected sites are a switch of their own. These are the lists Light, Pro and Threat Intelligence Feeds mini of the open project [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists). The server downloads them once a day from GitHub, with jsDelivr as the spare source. When a list did not download, is damaged or lost half of its lines, the former one stays.
- **Your lists.** Up to ten: by an `https://` link (renewed daily) or as a file of up to 8 MB. The formats hosts, AdBlock (`||address^`), dnsmasq, RPZ and plain addresses, one per line, work. Lists given as files are not part of backups.
- **Your rules.** An address can always be allowed or always be blocked, together with everything inside it. Allowing wins over any list. Your lists and rules are shared by all servers with the protection on.
- **Clients.** On the page of a client, Access and limits → Ads: as its server, strong or none. Devices in a network behind a client get what the client gets.
- **Who answers.** Cloudflare, Google, Quad9 or Yandex over encrypted DNS, or the servers named in the clients' configurations, not encrypted.
- **What is written down.** Only stopped addresses and who asked for them, for two days. Since 1.29 the term (1, 2, 7 or 30 days) is chosen in Maintenance → Logs → Storage; the statistics can be cleaned there, and the names of sites can be left out altogether, then only their number stays. The sites that clients open are not recorded.

**What it cannot do.** Ads inside YouTube and some of those in social networks come from the same addresses as the videos, so they stay. Apps and browsers with an encrypted DNS of their own can go past it; Firefox stays on the DNS of the system by default.

**How it works.** The first time, the server installs the package `unbound` from the repository of the system (on Ubuntu the section `universe` is needed). The service `awg31-dns` runs an Unbound of its own that listens on port 5335 (when it is taken: 5453, 15335 or 25335) of the VPN addresses only. It does not need port 53, so another DNS server on the same machine is no obstacle. Rules of iptables send the requests of the clients there. The DNS of the server itself does not change, and the service `unbound` of the package stays off. It takes about 75 MB of memory for “Basic”, 150 MB for “Strong” and 65 MB more for dangerous sites; with too little free memory a new list is not loaded.

**A DNS server of your own next to it (BIND and others).** Requests from the internet are not affected: the rules apply to the VPN interfaces only. When your DNS server holds port 53 of the server's VPN address, requests to that address reach it, including the notices of a master about a changed zone (NOTIFY). The exception: this address is set as “Client DNS”, then requests to it are filtered. Choose “No protection” for a client with a master or a secondary DNS server behind it: the server then leaves its DNS requests alone.

**When something breaks** the clients stay online. Requests are sent to Unbound only while it answers. When it stopped, the DNS behind it is silent or a firewall is in the way, the rules are taken away at once, the clients ask the DNS of their configurations, and the bot tells the administrators. The reason is on the page and in `journalctl -u awg31-dns`. From the console: `sudo awg31 dns`, `sudo awg31 dns off awg0`.

**Strict mode (since 1.27).** A server can do the opposite: while the filter does not work, sites do not open for its clients, and the usual DNS is no way around it. DNS on port 853 (DoT, DoQ), which Android moves to by itself, is closed too. Apps with DNS inside HTTPS still get past, and the clients “Without protection” are not concerned. When the protection is turned on for the very first time, sites open as usual while Unbound is installed and the lists are downloaded. Right after the server boots, until the service has started, the usual DNS works for a few seconds too. Turn it on in DNS → Strict mode or with `sudo awg31 dns strict-on awg0`, and off with `sudo awg31 dns strict-off awg0`.

If only some networks go through the VPN, DNS requests do not reach the server. Set “Client DNS” in its settings to its VPN address and give the clients new configurations.

## When the port gets blocked

**The server settings** are in parts: connection, access and network, obfuscation, parameter change, protection, new clients, history. **Review changes** saves nothing: it shows what was and what will be, whether the VPN restarts, who needs a new configuration and who fetches it by subscription.

- **No needless restarts.** The address and domain of the server, DNS, the clients' address prefix and IPv6 are only in their configurations: the VPN keeps running when these change.
- **Three minutes to confirm.** With “Go back to the former settings…” ticked, the new settings work at once and every page shows a reminder. Without **Keep the new ones** within 3 minutes the former settings come back during the next minute. Until then no other change of this server's settings is accepted, and the bot does not send owners their new configurations. When the way back has failed five times, every page keeps a warning with **Restore former** and **Keep the new ones** until you choose one.
- **History** keeps the last 200 changes: who, when and what. A restore goes through the same review. The server's key is neither stored there nor restored.
- **Copy to another server** (in History, with several servers) takes over MTU, DNS, mode, access rules, junk packets and timings.

Under **Settings → Parameter change**:

- **Masking profile** moves the server to the profile's port and writes the same kind of `I1` for every client: QUIC (443), STUN (3478), DTLS 1.2 as in WebRTC calls (8801), a DNS query (53) or a Steam game server query (27015). The “Custom” profile takes a port and an `I1` packet by hand. The content is random each time; only the packet shape repeats. A profile does not guarantee getting past blocking: test it on the network where you use the VPN. New clients get the profile's `I1` by themselves.
- **Change now**: a new random port 20000–59999, new `S1–S4`, `H1–H4`, header key and `Jc`, and, if you like, a new server key and new keys for the clients with a subscription (routers fetch them by themselves). Clients, their addresses, keys (other than those chosen) and limits stay; so do your `Jmin/Jmax`, timings, `RandomTrailers` and `DisableCookies`. ufw and firewalld get the new port opened automatically; a cloud firewall is up to you.
- **On a schedule**: the same every 1, 3, 7, 14 or 30 days. Useful when the clients are routers with a subscription: they pick up the new parameters by themselves. Phones and computers without one drop until they import again.

A copy of the server settings is saved before every change. Changes go to the audit log, the bot tells the administrators (event “Server parameter change”), and the bot's server menu has a “🔀 Change port” button.

After a parameter change, a masking profile, a client move, or server settings that change client configurations (address, port, DNS, MTU, obfuscation), the bot sends the new configuration (file and QR code) to every client owner allowed to get it. Owners without that permission are told to ask the administrator for a new one. Routers with a subscription and switched-off clients get no message.

## Owners and shared limits

The **Owners** section in the side menu. An owner is a person who may have several devices (clients) on any server. An owner has a name, an optional Telegram ID and shared limits:

- **shared traffic** — for all devices together, in all or a month (reset on the first day, UTC);
- **shared term** — one date for all devices;
- **maximum devices** — how many clients they may have.

When the traffic is used up or the term ends, all the owner's devices go off (the list says “Owner's shared limit”), and they cannot be switched on one by one. Once the limit allows again (a new month, more traffic, a longer term), the devices come back by themselves. A client's own limits keep applying: whichever comes first wins.

The owner is picked in the new-client form, on the client page or for the selected clients with the **Owner** button; the owner's page shows all their devices and has an **Add device** button. The Telegram ID is set on the owner and goes to all their devices. Clients that had a Telegram ID before the update gather into owners named “Telegram <ID>” by themselves — rename them as you like. A bot invitation also makes the person an owner (named as in Telegram). Deleting an owner does not delete the devices, it only unlinks them.

When the owner has a device maximum and **The owner may add devices in the bot** is on, the bot shows them **➕ Add a device**: they pick a type (phone, computer, tablet, router, TV) and get the `.conf` and QR code at once. The device is created on the server chosen for the owner, and the administrators are told. The owner also sees the shared balance in the bot: “Shared traffic: 38 GiB of 100 GiB (a month)”.

Owners are kept in `/var/lib/awg31-panel/owners.sqlite3` and are part of the backups.

## Importing clients from other panels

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

## Server profiles

**Maintenance → Transfer → Server profiles** moves a server's settings to another one: obfuscation, access, timers, the network (address, domain, port, MTU, DNS), routing templates and service sets. Server keys and clients are not part of a profile. **Export** saves a JSON file; **Import…** takes a profile from a file (it can be dropped), from pasted text or straight from another server of this panel. A profile fits any server; older files (before 0.37) are accepted too.

Before anything is applied the panel shows what changes, group by group: “now → becomes” for each parameter, which templates and sets are added or replaced. Only the ticked groups apply; the network of another server is unticked by default, and a port another server uses is refused. An undo point is saved before every import, the ten newest are kept: **Undo** gives the server back the settings, templates and sets it had before the last import, and **Earlier undo points** go further back — every import after the chosen point is undone with it.

## Moving a client to another server

On the client page, under “Move to another server”, choose the server and press **Move**. The client moves with the same keys, comment, owner, expiry, limits, traffic used, `I1–I5` packets, extra lines, subscription and pending invitation, and gets a free address in the new server's subnet. If the new server already has a client with that name or key, nothing moves. The client needs a new configuration: its subscription link keeps working and serves it from the new server, and the bot sends it to an owner allowed to get it.

## Blocking signal

In the same settings section there is a **Blocking signal**. When two or more clients were connected and all of them vanish at once, with no handshake for longer than the chosen time (15, 30, 60 or 120 minutes, 30 by default), the server page shows a warning and the bot tells the administrators (event “All clients gone at once”). When clients connect again, the bot says so too. One client leaving or a stopped server is not a signal. If you like, the server changes its port and obfuscation by itself at that moment: routers with a subscription follow, and the bot sends new files to owners allowed to get them.

## One configuration, one device

In the same settings section there is **One configuration, one device**. WireGuard follows a client's last packet, so when two devices use one configuration at once, the client's address jumps back and forth between their networks. The server compares the networks each client connected from in the last 15 minutes: when the address goes back to a network it had already left, twice (A → B → A → B), the client is marked. A phone moving from Wi-Fi to mobile data and back once is not. What then: **Only tell me** (the default: a mark on the client page and in the list, the “Several devices” filter, and a bot message), **Disable the client**, or **Issue a new key** (the copy stops working; an owner allowed to get configurations receives the new one from the bot). On the client page you can clear the mark or say “One device, do not check”. The server keeps the addresses of the last 15 minutes only, as a keyed hash; the page shows them masked as in the logs.

## Incoming packet check

The **Check incoming packets (15 s)** button on the server page (and “📡 Packets 15 s” in the bot) listens on the server's UDP port for 15 seconds. Switch the VPN on at the client right after pressing. Not a single packet: traffic does not reach the server (cloud firewall or the provider's blocking). Packets arrive but the server does not answer: the client has other keys or obfuscation. Both: the network is fine, look at the client. Packet sizes and sender addresses are shown (masked as in the logs).
