# Changelog

What is new in each release. The release script puts the section of its version into the GitHub release text.
Русский: [CHANGELOG.ru.md](CHANGELOG.ru.md).

## [2.0.0] — 2027-01-02

- **A management panel for several servers.** It is installed on a separate server without a VPN and shows all your nodes on one screen: their state, VPN servers, clients, speed, load and version. The installer asks first what to install. Instructions: [docs/NODES.md](docs/NODES.md).
  - **Clients of the same name on several nodes are one line:** it shows which nodes have the client and where it is now. All configurations can be listed separately too.
  - **The events** of all nodes are in one list.
  - **The bot of the management panel** tells when a node is gone or back, and answers a client's name with the node it is on.
  - A node can be paused while you work on it.
- **A node is added with one key.** The key is made on the node itself: Maintenance → Access → Management panel. It only lets the other side look, works from one address and is revoked with one button. The panel of the node needs a domain name and a valid certificate.
- **The installer offers a certificate that is here already.** It finds those of certbot, acme.sh, other panels and the sites of Nginx and Apache, shows the domain and the days left, and offers them first. Files given by hand are checked at once: the term, the key and the domain. `sudo awg31 nginx` does the same.
  - When such a certificate is renewed, Nginx takes the new one by itself within an hour.
- A node hands over no keys, no configurations and no public addresses of clients. The servers go on by themselves even when the management panel is down.

## [1.29.0] — 2027-01-02

- **An outage of a site is one message.** When the router of a site is gone, the bot lists the devices behind it in the message about it instead of writing about each one.
  - When the router is back and a device is not, that device gets its own message.
  - Several devices lost at once behind a router that is connected are one message too.
  - The exchange of that site with others sends nothing on top while the router is away.
  - A router that does not answer ping but keeps the VPN up does not count as gone.
  - The monitoring journal marks such outages “together with the client”. It is switched off in Maintenance → Telegram.
- **How long the statistics of the DNS filter stay:** 1, 2, 7 or 30 days in Maintenance → Logs → Storage. Their size and the button “Clean” are there too.
  - The names of stopped sites can be left out. Then only their number stays, and the names already written down are deleted.
  - With a term longer than two days the page of the DNS filter shows a longer period as well.

## [1.28.0] — 2027-01-01

- **A check after the update.** Before an update the panel remembers what works, and compares afterwards: VPN servers, clients and databases, routes, firewall and NAT, the DNS filter, the panel, services and the files of the program. The result is in Maintenance → Update.
  - When something stopped working, the card names it. The buttons “Check again” and “To the rollback” are next to it, and the overview shows a remark.
  - What did not work before the update either is marked apart.
  - The panel repairs and rolls back nothing by itself; the decision is yours.
- **The bot tells the result:** a good one is added to the message about the update, remarks come in a message of their own.
- **A rollback is checked in the same way.** In the console: `sudo awg31 update-check`.

## [1.27.2] — 2027-01-01

- **An update is offered only when its files are ready.** The panel and the console saw a new version some minutes before it could be downloaded, and an update at that time ended with an error. `sudo awg31 update` no longer offers pre-releases.
- **“What's new” skips no version.** When a version had no release of its own, its changes are shown with the next one.
- **Restoring a backup reports remarks.** When the data is back but the firewall rules could not be updated, the panel says so and offers to check the ports.
- **A restore that fails puts the network back completely.** IPv4 forwarding and the monitoring timer stay as they were. If something could not be put back, the panel names it.
- **DNS filter:** the names of stopped sites are deleted after two days, also when the filter is off or nobody asks.
- **Exchange between sites:** the share of the time is counted by minutes, not by the number of samples. It could be wrong when the samples were taken at different intervals.
- **The first installation checks the signature on a minimal system too:** when `python3` or `openssl` is missing, the installer installs them first.
- Forwarding of the action journal loses no entries when the journal file is rotated.
- Updating from 1.26.0 and 1.26.1 keeps the statistics of the DNS filter when the database of one of the servers could not be read.

## [1.27.1] — 2027-01-01

- **Restoring a backup on another server is fixed:**
  - When the network card has another name there (`ens3` instead of `eth0`, for example), the clients connected but had no internet. Now the uplink changes by itself, and the panel says so after the restore.
  - The second and further VPN servers of the backup did not start. Now they start at once and after a reboot.
  - When AWG31 manages the firewall, it opens the ports of the restored servers.
- **The move is tested before every release:** the software is installed, makes an encrypted backup and is removed completely. Then it is installed again and restored from the backup, and the clients connect with their old files.
- **DNS filter: no request gets past it any more.**
  - A router that always asks DNS from one port could go on past the filter after it was turned on: the server led the conversation the way it had begun. Now such conversations start anew, and strict mode stops whatever did not reach the filter.
  - When the settings changed, the rules of the filter were gone for a fraction of a second. Now they change in one step.
- **The pages of the panel open faster:** the controller starts almost three times faster.
- The page Access → Telegram bot has its heading back: there was a single letter instead.
- The code of the controller and of the root-only tools is divided into parts, as the code of the panel was before. The commands and the settings did not change.

## [1.27.0] — 2027-01-01

- **DNS filter: strict mode.** When the filter failed, the clients went back to their usual DNS, and ads opened again. In strict mode there is no way around: while the filter does not work, sites do not open for the clients. Encrypted DNS on port 853, which Android moves to by itself, is closed too. It is turned on for each server: server → DNS → “Strict mode”. To turn it off from the console: `sudo awg31 dns strict-off awg0`.
- **The overview shows what protects the server:** how long the certificate lasts, the state of the DNS filter, the last backup and updates.
- **The panel watches its certificate.** When it was not renewed in time, the bot says so, and again a week before the end, two days before it and when it has expired. It also says when the certificate is renewed after that.
- The button “Open” is back in the table of groups on a phone.
- **The development channel is closed:** there will be no new `dev` builds. If a server runs a `dev` build, choose “Main channel” in Maintenance → Update and update to this version.
- The Python packages of the panel are updated: FastAPI 0.170.9, AnyIO 4.17.0, annotated-types 0.9.0.

## [1.26.4] — 2026-12-28

- **A ping under 100 ms is green with a threshold below 200 ms too.** Yellow used to begin at half of the threshold: at 75 ms with a threshold of 150. Now it begins at 100 ms, or at three quarters of a threshold below 134 ms. Red still begins at the threshold itself, and warnings do not change.
- **The bounds on the chart of the round-trip time have names:** a line above it says where yellow and red begin.
- **The monitoring settings of a client are fixed:** instead of the names of the sections they showed internal keys such as `row_open`, without any styling. This came with 1.26.0.
- **From the development channel you can go back to the main one at once.** Choose “Main channel” in Maintenance → Update, and a button “Go back to vX.Y.Z” appears. Before, you had to wait for a release with the same number or roll back to an old snapshot.
- In the menu of a client a row under the pointer no longer looks like the open one.
- The rating of clients takes points for the round-trip time from the same bound at which it turns yellow.

## [1.26.3] — 2026-12-28

- **You see what a backup holds and what a restore would change.** After a check the panel shows the servers and clients of the backup and the version of the panel, and compares them with the server as it is now: which clients disappear or come back, who has other keys or another address, which servers had other keys, another port or other obfuscation. It works for backups sealed with a key too: their contents are written down before the sealing.
- **You learn beforehand that a backup cannot be restored here.** When it lacks one of the present servers, the panel says so right after the check and not after the restore has started.
- **Port 80 is open only while a Let's Encrypt certificate is requested.** Nginx used to listen on it all the time. Now certbot opens the port before a certificate is issued or renewed and closes it afterwards, also when the request fails. The iptables rule that AWG31 keeps follows the port. An update changes the setting by itself. `http://` no longer leads to `https://`: open the panel by its `https://` address.
- **After a clean installation the welcome page of Nginx is off.** It used to stay on port 80 and got in the way of certbot. When Nginx was on the server before, the installer leaves it alone, and `sudo awg31 nginx` asks whether to turn it off. A page that you changed and your other sites are never turned off.
- The list of backups shows the number of servers and clients of the checked ones. `sudo awg31 restore-check` prints the same.

## [1.26.2] — 2026-12-28

- **The audit log reaches the external syslog server in full.** After an outage of that server only the last 100 entries used to be sent. Now the sending goes on from the place where it stopped, also across a rotation of the file. The page shows how many entries are waiting.
- **A confirmation of server settings is about one change.** A page left open since an earlier change can no longer confirm or undo a newer one. After the three minutes a confirmation is refused: the server brings the former settings back.
- **A way back that failed is not forgotten.** When the server could not bring the former settings back five times, the panel keeps warning until you bring them back again or keep the new ones.
- **The numbers of blocked ads belong to the client, not to its address.** A client that gets the address of another one no longer sees its history. The history stays after a rename.
- **The exchange of the sites names only causes that belong to the pair of networks.** A device that is down in another network behind the same client no longer turns silence into a lost link. Durations use the interval of the measurement, not the present one.
- **When the rules of the firewall cannot be read, the panel says so** instead of showing the access as open.

## [1.26.1] — 2026-12-28

- **Ads are blocked also where another DNS server holds port 53.** Unbound did not start there. Now it listens on a port of its own (5335 or the first free one of three more), and rules of iptables bring the requests of the clients to it. The other DNS server keeps working.
- **A BIND of your own on this server and zone transfers over the VPN keep working.** Where another DNS server holds port 53, requests to the VPN address of the server reach it, including the notices of a master (NOTIFY). A client set to “No protection” now asks its own DNS directly; the server does not intercept its requests.
- When Unbound finds no free port, the panel says exactly that instead of “did not start”.
- The hints of the panel no longer mention old versions: in the history of settings, the changes of the network and the traffic of a client.

## [1.26.0] — 2026-12-27

**The panel looks as before; this release adds functions.**

- **Ads, tracking and dangerous sites are blocked on the server.** The new tab “DNS” of a server: one button, and it works for every device of the clients at once, with no new configurations. Two levels, and each client can have its own or none. The page shows what was stopped and for whom, and any address can be allowed.
- **Block lists of your own:** up to ten, by link (renewed daily) or as a file. The formats hosts, AdBlock and dnsmasq work.
- It is off by default. The first time, the server installs Unbound from the repository of the system. When Unbound or the DNS behind it stops answering, the requests of the clients go to their usual DNS at once and the bot sends a message. From the console: `sudo awg31 dns on|off`.
- **The overview has a second tab, Network.** The machine, its servers and their clients are drawn as a tree: the width of the lines and the size of the circles show the speed now, and a stopped server has a Start button. A click on a server or a client opens its page. The former overview still opens first, on the tab Load.
- **You make and keep client groups yourself.** The new page Groups creates, renames and deletes a group, and you tick its clients from all servers at once. In a client's settings the group is chosen from a list, which also has "New group…". An empty group is kept and goes into the backup.
- **You can see which device a subscription is tied to:** its name, model, system and program, when it was tied and from which address it asks. The same is shown about a device that was refused. The name and the model come from the new router script: download it with "Show the link"; the link and the binding stay.
- **Pings and losses have a colour:** green, yellow, red. Red begins at the latency threshold of the client, yellow at half of it (usually 200 and 100 ms), so a colour never contradicts a warning. It is chosen by the mean of three checks and named in words in the tip. The latency chart marks both bounds with lines.
- **Search over the whole panel:** Ctrl+K or the Search button at the top. It finds clients, servers, sections and settings, such as "mtu" or "password", also when a word is typed in the wrong keyboard layout.
- **Update channels.** Maintenance → Update lets you choose where new versions come from: finished releases, or builds of the dev branch as well. A dev build appears only after every automatic check and is signed by GitHub. In the console: `sudo awg31 update dev`.
- **The package list no longer has old versions for Python 3.10 and below.** The panel has long run on Python 3.11 or newer, so nothing changes on servers: the same versions, the same Pillow 13.0.0 for QR codes. A new installation without Python 3.11 now stops and says why instead of installing packages with known vulnerabilities.

## [1.25.0] — 2026-12-24

- **Backups can be sealed with a key instead of a passphrase.** The server keeps a key that can only encrypt, and the file you hold opens the backups. Even somebody who broke into the server cannot read copies kept elsewhere. If the key file is lost, nobody can open the backups.
- It is turned on in two steps in Maintenance → Backups → Encryption and off-site: download the key, then choose the saved file. This shows the panel that you have it. Backups on the server are sealed again, and the passphrase is removed from it.
- To check, upload or restore such a backup, the panel asks for the key file. It is used once and does not stay on the server. The backup also opens without the panel, with plain gpg.
- From the console: `sudo awg31 backup-encryption key`, and `--key FILE` for `restore-check` and `restore`.
- Encryption with a passphrase stays and works as before.

## [1.24.0] — 2026-12-24

- **The map of all servers refreshes itself:** every 30 seconds or at another interval, or by hand. The picked server, the scroll position and a half-typed search stay. The map does not change while a route is being looked for. The choice is shared with the map of one server.
- **A phone shows that a new version is out:** the menu button gets a dot. Before, only a line inside the menu said so.

## [1.23.0] — 2026-12-24

**A security release.** Update if the server has other users: a flaw that could give them root during `sudo awg31 update` is fixed.

- **The signature is checked at every update.** The checksum lies next to the archive and could be replaced together with it. The signature made by GitHub shows that the archive was built in this repository for this version. If it is wrong or cannot be downloaded, the update stops and nothing on the server changes. This works from the next update on: this release is still installed by the previous installer.
- **Fixed: `sudo awg31 update` without a version number could run files of another user from `/tmp` as root.** An attacker needed an ordinary account on the server. The panel and the network were not affected.
- **The panel and the bot are isolated more strictly:** they cannot gain privileges, change the system or reach devices. They talk to the controller only through the helper, and `sudo` is closed to them. Where these limits do not work, the service starts without them and the installer says so.
- **The password hash is 5 times more expensive to guess.** The password stays the same: the new hash appears at the next sign-in. While a snapshot of a version before 1.23 is kept, the hash stays as it was, otherwise nobody could sign in after a rollback.
- **The setup wizard offers to encrypt backups** and shows the generated passphrase. The backups page warns when they are not encrypted.

## [1.22.1] — 2026-12-23

**A security release.** Update if the panel is open to the internet or if you restore backups that come from others.

- **A restore no longer trusts the configuration inside a backup.** The file of a server is built again from its database, and every value is checked. A backup with foreign commands does not run them, and a database with values that are not allowed is refused.
- **The password or a passkey is now needed** to download, upload, delete or restore a backup, to delete a server and to delete a rollback snapshot. An open session alone is not enough.
- **Guessing the password in the confirmation dialog is stopped:** after 5 wrong ones in 5 minutes the password is not accepted, and a warning goes to Telegram. A passkey goes on working.
- **Guessing the sign-in password from many addresses is slowed down** without locking the account.
- **Fixed: a link to the sign-in page could lead to another site** after signing in with a passkey.

## [1.22.0] — 2026-12-23

- **Dates and times look the same across the panel and in the bot's messages:** “Dec 23, 10:00 PM” in English and «23 дек 22:00» in Russian. The year is shown only when it is not the current one. The exact time with seconds is in the tip in monitoring and in the logs. In CSV files dates stay in numbers.
- **Fixed: time fields could show AM and PM in the Russian panel.** Their look was chosen by the browser from its own language. The panel now has its own fields: 24 hours in Russian, 12 hours in English. The time of backups is one field.
- **Session time** in Maintenance → Access → Sessions: sign-out when idle (5 minutes to 12 hours), how often to sign in again, a separate time for viewers, ending a session when the address changes. By default: one idle hour and a new sign-in once a day.
- **Pages that refresh by themselves no longer keep a session alive.** A warning with a “Stay” button appears a minute before the sign-out.
- **Fixed: a session could end an hour after the sign-in even while somebody was working.**
- **A passkey instead of the administrator password** for updates and rollbacks, the kernel module, the addresses of the panel, accounts, Telegram settings, logs, metrics, backup encryption and remote storage. The signature is checked by the service with root rights and is good for one action. The password still works. This can be switched off in My sign-in.
- The password for such actions is now asked in a dialog. Updates, the kernel module and the panel's addresses are confirmed with the administrator's own password; before, only the password of the main account would do.
- **After the update** sessions older than a day end, and you sign in again.

## [1.21.1] — 2026-12-23

- **Fixed: a new version was shown only after “Check now”.** The panel asked GitHub at most twice a day and only when somebody opened a page, and after a failed attempt it was silent for as long.
- **Checking for new versions is set in Maintenance → Update:** when somebody signs in, and by a schedule: every hour, every 6 or 12 hours, every day or once a week at a given time (server time). Both can be switched off; the button always works. By default the panel checks at a sign-in and every hour. After a failure it tries again in ten minutes.
- **A message in Telegram about a new version,** once for each; off by default.
- The hint at the foot of the sidebar appears by itself on an open page; no reload is needed.
- The page shows when the last check was and when the next one is.

## [1.21.0] — 2026-12-23

- **A map of all servers** in All servers → Map: the machine, every `awgN` and its groups of clients, with the state of the links in colour. Groups unfold into clients; a search by name, address or network works across all servers. A click on a server, a group or a client opens its details at the side.
- **Same networks on different servers** are joined by a red line. The machine has one routing table, so packets go to only one of the two clients: a hidden reason why a site cannot be reached.
- **A route between clients of different servers:** step by step, with the place where the way ends, the reason and what to do. The answer comes from the present routes, the firewall and the configurations of the clients.
- **Who reaches whom:** a table of all servers against each other, the internet, the services of the machine and its private networks. The settings are compared with the rules that are in place, and differences are pointed out.
- Viewers see the map without measurements; the route and the table are for administrators.

## [1.20.1] — 2026-12-23

- **Security: “Check an address” in the routing of a client answered without signing in** (since 0.34). Somebody who knew the name of a client could learn that it exists and which addresses go through its VPN, and could make the server look up names in DNS. Keys and configurations could not be read and nothing could be changed. A test now opens every page of the panel without a session.
- **Fixed: ports published by Docker opened to clients again after a restart of Docker**, although access to the server's own services was denied and the panel said the rules were in place. The rules now stand where Docker and other firewalls do not put theirs.
- **Fixed: with access to the server's own services denied, a port forwarded from the internet to a client stopped working in 1.20.0.** Replies from clients to a network behind a second network card pass again too.
- **After the update:** if access to the server's own services or to private networks is denied on a server, open Settings → Access and network and put the rules back. This restarts the VPN of that server for a few seconds; until then the former rules stay.
- Access and network also notices a rule that was put above the ones between clients and cancels them.
- The service of the panel runs with the same system limits as the bot.
- Building a release: the tests with their packages run apart from the job that may publish, and the GitHub actions are pinned to exact commits.

## [1.20.0] — 2026-12-23

- **Why it happened.** An incident opens with the likely reason, a graph and the facts it stands on: the time of day, the client's traffic, the other clients, the address, loss, the handshake, settings changes, planned work. What is not known is said to be unknown. Below is what you can do.
- **Getting worse** in Monitoring → Incidents: clients still within the thresholds but clearly worse than usual at the same hours of the last 14 days. At least 7 days of measurements are needed.
- **Mass outages:** three or more clients of a server, or a whole group, gone at about the same time are one record with a timeline and the likely reason: the server or its provider, the shared network of a group, a settings change. The list covers 30 days.
- **Analytics of the sites** in Monitoring → Sites: the share of time with exchange both ways, one-way periods, lost link, by day and by the hour, what got in the way most often, CSV. Without traffic a pair counts as unverified, not as broken.
- **Telegram:** a mass outage is one message with the likely reason instead of one for each client, and one more when all are back. Alerts about links that got worse can be switched on; they come at most once a day for a client.
- **Settings → Access and network** shows under each switch whether its rules are on the server right now. If they are not, one button puts them back.
- **Fixed: with access to the server's own services denied, clients could still reach ports published by Docker.** They are closed now, except DNS when the server is the clients' DNS.
- **Fixed: with access to private networks denied, networks behind a second network card of the server stayed open.**
- **After the update:** if either of these two is denied on a server, the page offers to put the rules back. This restarts the VPN of that server for a few seconds; until then the former rules stay.
- The hints of the access settings are more exact. The installation test now checks every switch with real packets.

## [1.19.0] — 2026-12-23

- **Rating of clients** in Monitoring → Reports: 0 to 100 points, the worst first, with the reasons points were lost for and the change from the period before. The limit for the round-trip time is the one set in Thresholds. Planned maintenance does not lower the rating.
- **Comparison of periods:** 7, 30, 90 days or a year against the same time before: availability, round-trip time, loss, interruptions, for everything and for each client.
- **Heat map:** clients by day for the round-trip time, loss or availability. A client opens by the hour and day of the week, with its worst time of day in words.
- **Report on link quality in Telegram** for the bot's administrators: on a schedule or at once, with a preview, for one group or all, with a CSV file if you want it. The traffic report stays as it was.
- **Service logs are one feed:** all services together, a period, levels in colour, equal lines joined. Known errors come with an explanation. Earlier lines can be hidden, the choice downloaded or sent to Telegram.
- **Storage and clean-up of the logs:** how much the system journal, the audit log, the connection and the traffic history take. A limit of size and age for the system journal, and manual clean-up. Only entries older than 30 days leave the audit log, and a note of the clean-up always stays in it. Cleaning these two needs the panel password.
- **Forwarding to a log server** (syslog, RFC 5424) over TLS, TCP or UDP. After an outage sending goes on from the same place. Keys, tokens and addresses are masked.
- **Errors of the services in Telegram** for the bot's administrators: the level, how often the same error repeats, silent at night.
- The rating and the comparison download as CSV.
- Interruptions are now kept by day for 400 days. The last month is counted from the measurements after the update.
- **Fixed:** Settings, Network map, Sites and Network health had no heading. In Monitoring and Maintenance the heading now names the open section.
- **Fixed:** the audit log did not show who did it.

## [1.18.0] — 2026-12-22

- **One network map instead of two.** Clients stand in their groups, or as routers and devices when there are no groups. The colour of a line shows the quality of the link, a blue line shows the traffic between the networks of watched sites. A click on a client opens its details at the side: round-trip time, loss, networks, monitored devices, sites.
- **The route is found on the diagram.** Type a client, an address or a network in two fields: the path is highlighted, the steps and the result stand at the side. All options of the former Route tab are there. One end may be a client's own VPN address and the other a device behind another client.
- **Many clients:** from 30 clients on the groups start folded and show how many clients are fine and how many are in trouble. One button unfolds them all, a search looks inside folded groups.
- **The list is a real table:** troubled clients first, sorting by any column, filters by group, state and networks, CSV, a link to the client on the diagram. On a phone the list opens first.
- **Conflicting networks are marked** on the diagram and in the list.
- The diagram refreshes without reloading the page: what is open, chosen and folded stays.
- When measurements are not available, the map still shows the clients and their networks.

## [1.17.0] — 2026-12-22

- **The server settings are in parts** with a menu on the left: connection, access and network, obfuscation, parameter change, protection, new clients, history. Obfuscation is described in plain words, with all 20 parameters folded away.
- **A review before saving:** what was and what will be, whether the VPN restarts, how many connections are cut, who needs a new configuration and who fetches it automatically. The same goes for a parameter change and a masking profile.
- **Three minutes to confirm.** Unconfirmed settings give way to the former ones, even when the connection to the panel is lost. The bot reports it.
- **A history of the settings** with authors, comparison and restore. Scheduled parameter changes are recorded too.
- **Copy the settings to another server**, without the address, port and keys.
- **The VPN no longer restarts needlessly:** changing DNS, the address, the domain, the address prefix or IPv6 of the clients cuts no connection.
- **Fixed: scheduled parameter changes did not run while clients were connected.** The copy of the database waited for itself, and the statistics collected every minute stopped with it. The automatic port change after a blocking signal could be affected too.
- **One menu style across the panel:** the tabs of a server and of Maintenance look like those of Monitoring.
- Viewers no longer see the obfuscation parameters of a server, the header protection key included.

## [1.16.1] — 2026-12-22

- **Renaming a client no longer breaks anything.** Watched pairs, maintenance windows and the restore of network settings go on under the new name, and the network log records the rename. Pairs that stopped because of earlier renames are found and repaired automatically.
- **The panel says why a pair is not watched:** the client is disabled, deleted or moved to another server, its VPN address changed, or the network is no longer behind it. After an address change one button updates the pair and keeps its history.
- **Key changes while the database waits for its compact format.** When the conversion of the history was waiting for disk space, the measurements stayed under the old key. They now follow the new key, and go along when the client is moved.
- **A warning about a waiting conversion** in Monitoring → Service, on the diagnostics page and in `sudo awg31 doctor`: how much space it needs and how much there is.
- **One limit of checks for the machine** (64, or 32 with less than 1 GB of memory) for any number of servers: with 17 or more it was exceeded. Only servers with something to check share it.
- **Daily monitoring totals** are kept for more than a year: checks and replies, round-trip time, jitter and loss of every day. Later versions will use them to compare periods; the panel does not show them yet.
- The buttons under the monitoring forms are on the right.
- **Installation on Rocky Linux right after a kernel release.** When a mirror still offers `kernel-modules-extra` of the previous kernel, the installer asks for the one of the running kernel, and says so plainly if it is not there yet. Before, the installation stopped when starting the VPN.
- Python packages updated: fastapi 0.168.4, starlette 1.11.2, uvicorn 0.58.0, python-multipart 0.0.37, qrcode 8.3.1.

## [1.16.0] — 2026-12-22

- **Many more monitored addresses.** A server now runs up to 64 checks at the same time instead of eight (32 with less than 1 GB of memory), and all servers are checked together. With the default 20 packets a check that is about 500 addresses a minute instead of about 60; with several servers the gain is larger still.
- **Times in the browser's time zone** in monitoring, diagnostics, the network map, the network log and the port checks, on charts, in forms and in CSV, always with the offset, for example `UTC+7`. Telegram messages, schedules, client end dates and backups remain in UTC.
- **Availability in Prometheus:** whether each client and LAN device answered, round-trip time, jitter and loss of the latest check, open incidents, the time of the latest cycle and the addresses it had no time for.
- **Monitoring history survives a change of the client's key.** Measurements, incidents, the connection log, diagnostics, maintenance windows, traffic checks between sites and the network log stay with the client when its key is replaced by hand, on a schedule or because the configuration was shared. Before, all of it started again. History lost in earlier key changes does not come back.
- The README lists monitoring, diagnostics, the network map and the firewall; new screenshots. Buttons of the monitoring pages are on the right.

## [1.15.1] — 2026-12-22

- **Monitoring history takes about 19 times less space.** In a test with 100 addresses checked every minute for 30 days the database went from 1.8 GB to 94 MB, with every measurement kept. The history is converted once after the update; on a very large database this takes up to half a minute, and the freed space goes back to the disk within a day.
- **Monitoring moves with the client.** Moving a client to another server keeps its monitoring settings, the measurements, the incidents and the connection log. Clients that use the server's thresholds take those of the new server.
- The weekly dependency audit has a temporary exception for CVE-2026-137940 in Pillow 13.0.0: there is no fixed release yet, and the panel does not use the affected function. The exception ends by itself when Pillow is updated.

## [1.15.0] — 2026-12-22

- The network map keeps its list and adds a diagram, a path check for VPN and LAN, and routing conflict checks. Monitoring adds Sites and Network health. Client diagnostics include platform hints and redacted reports. Network changes in the audit log can be compared and client addressing restored after review.

## [1.14.1] — 2026-12-22

- Monitoring now explains each status and shows an hourly trend, last reply and next check. Run VPN-only or VPN and LAN checks on selected clients.
- Choose 10, 20 or 50 packets. Client charts show minimum, maximum, P95 and maintenance windows. Compare availability with and without maintenance and export reports as CSV.
- The Service tab shows cycles, queued checks and skip reasons. Optional Telegram alerts cover delayed checks, grouping concurrent VPN incidents and pausing reminders.

## [1.14.0] — 2026-12-21

- Cross-server monitoring with filters, adjustable columns and automatic refresh. Incident log with charts, troubleshooting suggestions and CSV export.
- Up to eight LAN devices per client, each with its own measurements, history and notifications. Existing targets and custom thresholds are retained.
- Inherit server rules or set per-client latency, loss, jitter, failure and recovery thresholds and repeat alerts.
- Schedule maintenance for a client, group or server with automatic expiry and separate planned downtime. Customize Telegram alert details and links to diagnostics.

## [1.13.1] — 2026-12-21

- Run client diagnostics in sequence with progress, results and recommendations. Repeat individual tests on their own tabs. Quality chart shortcuts now share a row on wide screens.
- Pair checks remember the last selection during the session and show packet directions and counts. Separate idle traffic, one-way traffic and confirmed FORWARD blocks.
- Monitoring keeps the VPN or LAN target across periods and reports. Show outage duration and last recovery. Hide the missing-reply legend when every check received a reply.
- Highlight unsaved client changes, allow discarding them and confirm saves. Add space below the action buttons.

## [1.13.0] — 2026-12-21

- Seven sections organize each client page. Use the local side menu on desktop or the section selector on a phone. Each tab has a direct URL.
- Overview shows the tunnel, monitored LAN host, routed networks and access limits. Configuration groups export, I1–I5 and extra interface lines. The .conf text opens independently of QR availability.
- Monitoring covers scheduled checks and outages. Diagnostics groups manual tests. History includes connections, traffic and measurement comparisons.
- Select a pair immediately or refresh the matrix on demand. Previous results stay visible during refresh. Observe another 60 seconds without repeating ping when traffic is missing. Silence alone does not establish a block.

## [1.12.1] — 2026-12-21

- The network map shows traffic between VPN addresses observed over 15 seconds. Select a pair for route diagnostics. Silence alone is never reported as a block.
- The monitoring summary links to filtered client lists and accounts for both the VPN and the host behind the router.
- Configure monitoring for selected clients in bulk. Individual routed hosts are retained when monitoring is turned off.
- Check VPN and LAN on demand from link quality or the client list. Observations update history without advancing the scheduled checks or notification counters.
- What's new covers all stable releases newer than the installed version through the latest one. Expand releases individually or all at once.

## [1.12.0] — 2026-12-18

- The client list shows link quality. Opt in per client to check its VPN address and an optional routed host every 1, 5 or 15 minutes. Existing configurations and keys stay unchanged.
- Client diagnostics chart latency, loss, jitter, availability and periods without replies over one hour, one day, seven days or 30 days. Retention follows client statistics up to 30 days.
- Connection history tracks observed handshakes and endpoint changes under the existing history and address masking settings. Ports are visible with masking off.
- A 30-second live UDP check shows both directions, new handshakes and unmatched sources separately. The existing server check remains available.
- Telegram supports alerts after three consecutive failed or degraded checks, one recovery notification and optional external IP changes. IP alerts default to off.

## [1.11.2] — 2026-12-18

- Rename clients from the existing row menu. The address, keys, history, traffic and Telegram binding are preserved.
- Set a server default for client interface prefixes. New and existing clients can inherit it or explicitly use /32 or the VPN subnet prefix. Upgrades keep /32. Reimport changed configurations on the affected devices. Server peer AllowedIPs stay unchanged.
- FORWARD diagnostics follow nested UFW and firewalld chains and distinguish observed two-way traffic from an indeterminate rule.
- Removed the duplicate extra [Interface] heading in the client editor.

## [1.11.1] — 2026-12-16

- **Clients → Diagnostics → Route between clients** now runs a single 15-second check. The server pings both VPN addresses, checks handshakes, routes and IPv4 forwarding, and evaluates simple iptables FORWARD rules in order.
- Separate counters show forwarded traffic between the two selected addresses. The server's own probes do not count. Idle paths, one-way traffic, missing ping replies and ambiguous firewall rules have separate explanations. No router commands or firewall changes are required.

## [1.11.0] — 2026-12-16

- **Clients → Diagnostics** adds on-demand connection quality measurements. See 20 echo replies on a chart, round-trip times, jitter and loss. For a routed IPv4 host the server also measures the VPN client as a reference.
- Compare two measurements of the same type and destination, including MTU results. Download a comparison as text. Each server keeps its own 30-day history for administrators.
- Select two clients to check handshakes, live AllowedIPs, both local routing decisions and IPv4 forwarding. The dialog explains how to verify end-to-end reachability from the client.

## [1.10.2] — 2026-12-15

- **Diagnostics → Tunnel MTU** adds an optional test above the current MTU. After explicit confirmation, the server temporarily sets the running interface to 1420. All clients on that interface can be affected. Set the test client to 1420 manually and restore it afterwards.
- Ten probes per measurement, repeated boundary checks and a tested suggestion with a margin. Stop early or let the server restore and verify its original MTU. An independent systemd timer provides a fallback if the worker exits. Saved settings and the existing tests are unchanged.

## [1.10.1] — 2026-12-15

- **Diagnostics → Tunnel MTU.** Choose a quick test, an extended test or MTU selection. Enter a single routed IPv4 host behind the selected client or leave the field blank for the client's VPN address.
- The table and downloadable report show packet sizes, replies, loss and mean round-trip time. Selection rechecks both sides of a loss boundary. The interface MTU limits the test. Settings stay unchanged.
- Separated the results heading from the test summary.

## [1.10.0] — 2026-12-15

- **Client diagnostics.** The eighth check compares configured and active MTU and checks TCP MSS rules. Administrators can test IPv4 packets to a connected VPN client. Repeated losses at larger sizes yield a suggested size to retest. Reports include the measurements. Settings stay unchanged.
- **Ports and Telegram.** Ports shows the UTC time of the firewall check. Existing opt-in alerts now include recovery of firewall permissions and resolution of UDP listener mismatches.
- **Maintenance.** Updated FastAPI to 0.168.1 and Uvicorn to 0.57.0 on Python 3.11 and newer.

## [1.9.0] — 2026-12-15

- **Overview.** The existing summary and running server cards warn administrators about mismatched UDP ports, missing permissions or denied access. Select the warning to open Ports.
- **Client diagnostics.** The administrator's checklist and report now cover the incoming UDP port. Expand the history under Ports to see AWG31 rule trials, confirmations and rollbacks.
- **Telegram.** Three optional port and firewall events appear in the existing Notifications section. All three default to off.

## [1.8.1] — 2026-12-15

- **Server → Ports** checks UFW input rules and firewalld zones. Compare current and permanent UDP and HTTPS permissions, including individual Nginx allow-list entries.
- Preview missing IPv4 permissions, test access and confirm within three minutes. Rollback removes only the new AWG31 rules. The panel refuses ambiguous zones, conflicting managers and explicit denials.
- Track confirmed rules across restarts and port changes. Legacy port rotations leave existing administrator rules intact.

## [1.8.0] — 2026-12-14

- **Firewall setup in Ports.** Administrators can review and add missing IPv4 INPUT rules for one VPN listener and the shared HTTPS panel by Nginx allow list. Checks run again before applying the plan.
- **Three-minute trial.** Confirm access or roll back immediately. A server timer removes unconfirmed additions. Confirmed scopes persist across restarts. Apply, confirmation and rollback are audited.

## [1.7.0] — 2026-12-14

- **Ports and firewall.** The new Ports tab lets administrators compare the configured UDP port with the live listener and inspect IPv4 INPUT rules and policy. The panel flags mismatched ports, source restrictions and rules requiring manual review.
- **Panel access.** Review the public Nginx HTTPS port, the local panel address and an expandable list of allowed addresses and networks with individual INPUT checks.

## [1.6.1] — 2026-12-14

- The panel reloads the current tab as soon as the AmneziaWG module update finishes and displays the result.

## [1.6.0] — 2026-12-14

- **Firewall detection.** The wizard checks IPv4 INPUT rules and policy in iptables-nft and iptables-legacy. Active UFW and firewalld keep priority.
- **Port review and repair.** Use `sudo awg31 firewall --check` to preview and `sudo awg31 firewall` to opt in on an existing server. AWG31 manages its own UDP and Nginx rules, preserves other rules and restores its rules at boot. Upgrading alone does not open ports.
- **Panel access.** The wizard shows the full address list in a separate scrollable window and distinguishes public HTTPS from the local panel port.

## [1.5.0] — 2026-12-14

- **Client network.** Pick a free IP in the client editor, see who holds an assigned address and check for reservations and overlapping routes before saving.
- **Review changes.** Compare VPN addresses, added and removed networks and the clients whose `.conf` will change. The comparison covers Split, Full and custom routing. The panel checks again before applying the edit.

## [1.4.0] — 2026-12-14

- **IP addresses.** The grid and list show free, assigned, reserved and system addresses. Pick or enter a client IP, or leave it blank for automatic assignment. Single-address and range reservations also apply to batch creation, imports and client moves.
- **Network map.** Search by IPv4 address to see which client has a configured route to the destination. This lookup does not probe the remote host.
- **Client diagnostics.** From the client page or map, review the interface, VPN address, latest handshake, traffic counters, routes and last exported configuration. The downloadable text report excludes keys and tokens.
- Previewing a QR code on the client page no longer clears the stale configuration warning.

## [1.3.0] — 2026-12-12

- **Traffic and end date for subscription apps.** The router subscription link now answers with the usual `Subscription-Userinfo` header (upload, download, limit, end date), plus `Profile-Update-Interval` and `Profile-Title`, so apps can show a traffic card. The headers come with `304` too, and with `403` when the client is switched off by its end date or limit, so the card says why. When an owner's shared limit or end date runs out sooner, the card shows it. The body of the answer and the router script do not change.
- **`/sub/<server>/<link>/info`**: the same figures as JSON (state, used, upload, download, limit, remaining, end date, monthly reset), for your own app, widget or bot. It does not count as a fetch and does not tie the link to a device; rate limited like the link.
- The panel now counts each client's traffic by direction for the period (reset with the monthly limit); traffic counted before 1.3 shows as download.
- **Panel addresses** (1.2): running `sudo awg31 nginx` again no longer offers “all” but the current list, so Enter keeps it (labels and the VPN switch too); the VPN networks follow the servers: a new server's subnet joins the list, a deleted one's leaves it.

## [1.2.0] — 2026-12-12

- **Panel addresses in the panel.** Maintenance → Access → Panel addresses: everyone, or only a list of IPv4 addresses and networks (up to 50, with labels), with **Add my address** and the VPN networks of all servers in one tick. Saving needs the administrator password; a list without the address you are using is refused unless you tick that you understand you will lose access. A new list applies at once and comes back by itself unless you confirm within 3 minutes that the panel still opens. It is the same list as `sudo awg31 panel-allow`, which now shows the labels and keeps them. Changes go to the audit log and to the administrators in Telegram (“Security” notifications). Subscription and one-time links keep opening from any address.
- **Show the current link again.** “Show the link” on the client page opens the current subscription link with its router script, or the valid one-time link, instead of issuing a new one (administrators only, written to the audit log). For that the clients database (root only, like the clients' private keys) keeps the links themselves; links made before 1.2 cannot be shown, and keep working.
- **One-time links for 1, 2, 4, 8, 12 or 24 hours** (no longer up to 7 days), opened **once** or **any number of times until they expire**. Links made earlier keep their term and number of opens.

## [1.1.0] — 2026-12-12

- **AmneziaWG kernel module 3.1.20261113-02.** Upstream fixes since the pinned 3.1.20260812: the module rejects a negative size in the `<r>`, `<rc>` and `<rd>` tags of I1–I5 packets and an I1–I5 packet over 65535 bytes in total, and it builds on Ubuntu 7.0 kernels with the backported `setup_udp_tunnel_sock` by itself. The protocol, keys and client configurations do not change; the panel never wrote such values (it keeps I1–I5 under 8192 bytes in all). The UDP tunnel patch the installer applied before (upstream PR #265) is no longer needed and is gone; the weekly kernel check builds the new module for the newest kernels of Ubuntu 24.04 (with HWE), 26.04, Rocky Linux 9 and 10. New installations get it at once.
- **`sudo awg31 module-update`** and **Maintenance → Update → AmneziaWG kernel module** for servers that run the older module. It checks that every server configuration suits the new module, builds and installs it while the VPN keeps running, then swaps it in: a few seconds without VPN, clients reconnect by themselves. If the new module does not load or an interface does not come up, the old one is loaded back from a kept copy and the VPN starts again. `sudo awg31 update` and Diagnostics say when a newer module is pinned (the loaded one is marked “Update” in yellow, not as a failure). The installer never swaps a loaded module by itself.
- The module versions live in one file, `scripts/module-pins.sh`, read by the installer, `module-update` and the weekly checks.
- FastAPI 0.168.0 (found by the weekly check); the update of 1.0.5 (FastAPI 0.167.0, idna 3.22) is part of this release too.
- `sudo awg31 nginx` turning off a conflicting site of your own is confirmed on a live server.

## [1.0.5] — 2026-12-11

- The panel's Python packages updated within their ranges: FastAPI 0.165.2 → 0.167.0, idna 3.21 → 3.22 (found by the first weekly upkeep check). No known vulnerabilities in the pinned set; the panel gets the new packages with the update.

## [1.0.4] — 2026-12-11

- **Weekly upkeep in CI.** Every Monday a workflow builds the pinned AmneziaWG module against the newest kernels of every supported system (Ubuntu 24.04 with its HWE kernels, Ubuntu 26.04, Rocky Linux 9 and 10), looks for a newer AmneziaWG kernel module or amneziawg-tools upstream, and for newer versions of the panel's Python packages. Whatever it finds goes into one issue, “Еженедельная проверка”, updated each week and closed by itself when all is clear; a kernel the module no longer builds for also fails the run. So a new distribution kernel that breaks the build shows up before a server reboots into it.
- The installer prepares the module source with the same script as that check (`scripts/kmod-source.sh`): the pinned commit, the Rocky guard, the UDP tunnel patch and the stand-ins the kernel already has. Nothing changes in what gets built.

## [1.0.3] — 2026-12-11

- **Release notes in the panel's language.** Maintenance → Update showed the notes of a new release in English and Russian one after the other; now only the part in the language of the panel is shown (notes without the two headings are shown as they are).
- **`web.py` is split by area.** The core (sign-in, sessions, page frame) stays in `web.py` (about 700 lines instead of 6800); the pages and routes are in `webparts/` — servers, clients, delivery, maintenance, logs and update, owners and import, one-time links, accounts, metrics and Telegram, routing, profiles. The parts run in `web.py`'s own namespace in a fixed order, so the panel works exactly as before; the lint job checks them together as one module. Installation and updates copy the new folder. Nothing changes on the screen.

## [1.0.2] — 2026-12-11

- **Fixed: Secure Boot counted as a problem on servers without UEFI.** Most VPS boot without UEFI and have no Secure Boot at all; Maintenance → Diagnostics then showed “EFI variables are not supported on this system” in red and one check fewer passed. Secure Boot is now a problem only when it is on and keeps the AmneziaWG module out; the card says plainly “None (booted without UEFI)”, “Off”, “On: the module is signed with the MOK key” or “On, and it keeps the module out: enrol the MOK key”. Found on a live server.
- The installation test on Rocky Linux 9 and 10 now covers the Nginx part too: under SELinux Enforcing the site goes on port 443 and the unattended wizard grants Nginx the `httpd_can_network_connect` permission.

## [1.0.1] — 2026-12-11

- **Fixed: the installation stopped on Rocky Linux 10** — the AmneziaWG module did not build on its 6.12 kernel, which already carries several interfaces of kernels 6.15–6.18 (`rtnl_newlink_params`, `netif_threaded_enable`, `sockaddr_inet`, `WQ_PERCPU`) that the module's sources define again for old kernels. Before the build, each such stand-in is now checked against the kernel's own headers and left out when the kernel has it (on Ubuntu nothing changes). Rocky Linux 10 is now in the installation test on every change.
- **`sudo awg31 update` builds a missing module.** When a kernel update left a kernel without the AmneziaWG module (DKMS could not build it), the daily check advised `sudo awg31 update`, but the update did not touch the module. Now it builds the module for the running kernel and for the newest installed one, from the pinned source fitted to that kernel; the newest one loads after the reboot.
- **`sudo awg31 nginx` replaces a site and sees a conflicting one.** Run again, it offers to replace the panel's current site (another certificate, port or name) and keeps the old one in `/root`; if another Nginx site already answers for the same name on the same port, it names that file and offers to turn it off, instead of setting up a second site that Nginx would silently ignore. If the new setup fails, everything moved comes back. Found on a live server, together with confirming the Let's Encrypt certificate and the Telegram bot there.

## [1.0.0] — 2026-12-11

**The first stable release.** Nothing that worked in 0.50 changes; from now on the console commands, the installer options and variables, the answers file, the data and backups, client links and subscriptions, the Prometheus metrics and the bot's commands stay the same until 2.0 — see [What stays the same in 1.x](https://github.com/stepm65/amneziawg31-installer/blob/main/docs/STABILITY.md). An update to 1.0 is supported from any 0.x release with `sudo awg31 update` (checked on a live server from 0.19.7, tested on every change from 0.32.0).

What 1.0 stands on, from the 0.4x stabilization releases: a setup wizard with a server check, a summary and a resumable installation, an answers file and a dry run (0.44–0.46); Let's Encrypt and an allow list for the panel (0.45); shellcheck and ruff in CI and an update test from v0.32.0 (0.46.2); upload and restore of a backup file from your computer with the result on the page (0.47); the panel's texts and every controller error in both languages (0.48–0.50); a short README with guides in `docs/` (0.49).

- Fixed: the last screen of the setup wizard named the sign-in account twice (next to the password and again in the list below).
- The README says what is stable since 1.0 and lists what has not been confirmed on a live server yet (a Let's Encrypt certificate and the panel allow list made by the wizard, among others).

## [0.50.0] — 2026-12-11

- **Every error of the controller now speaks the panel's language.** Until now only about 30 messages were translated: in the English panel most refusals (“Строка 3: пустое значение”, “Сервер не найден”) came in Russian, and in the Russian panel the messages about accounts, backups, Telegram and routes came in English. All about 400 messages are translated now, those with values too: a line number, a port, a server or owner name, a network stay in place (“Line 3: empty value”, “VPN-сеть пересекается с awg1”), and a label inside a message is translated as well (“Port: …”). The Telegram bot shows the same errors in its own language. A test finds every message the controller, the helper and the panel can raise and fails if one has no translation.
- Error messages now reach the panel's language also in the logs, the remote storage check, the routing previews and checks, the service sets, the backup check card and the restore result.

## [0.49.0] — 2026-12-11

- **The README is short now** (about 160 lines instead of 540): what the console does, requirements, installation, the console commands, update and compatibility. The details moved to guides in `docs/`, each in English and Russian: installation in detail (unattended, answers file, dry run, variables, checksums, interrupted installation), the panel, the Telegram bot, update and rollback, security notes and files, development. The stale version number at the top of the README gave way to a link to the latest release; Ubuntu 26.04 lists what was confirmed on a live server, restoring a backup included.
- **The controller's error messages moved into `locales/controller-errors.json`**, with the panel texts. Two translations for messages the controller no longer sends were dropped, and a test keeps each entry tied to a message the controller really sends.
- **Pure helpers moved out of `web.py` into `panelkit.py`:** icons and escaping, sizes and times, the TOTP check, the DTLS probe packet and the router subscription script (`web.py` is 300 lines shorter again). They use no panel state, so `web.py` imports them as they are; installation and updates copy the new file.
- Tests: the one-time 2FA code check no longer fails when the 30-second step changes between two calls.

## [0.48.0] — 2026-12-11

- **The panel's texts moved out of the code** into `locales/ru.json` and `locales/en.json` (about 1500 phrases in each). `web.py` became a quarter shorter, and a wording can be fixed without touching the code. Nothing changes on the screen: the panel reads exactly the same texts. Installation and updates copy the new folder, an update refuses to start if a file is missing or broken, and tests check that both languages have the same keys, the same `{placeholders}` and no empty text, and that every text the panel asks for exists.

## [0.47.2] — 2026-12-10

- **Fixed: the update page could stop following an update** and stay at “Running…” until reloaded by hand. One status request sent while the panel restarted could hang (a proxy holds it), and the page waited for it forever. Each request now gives up after 8 seconds and the page asks again; the restore page waits the same way.

## [0.47.1] — 2026-12-10

- **A restore shows how it went.** After “Restore” the Restore tab says the restore is running and waits for the panel to restart by itself; then it shows which backup was restored, which servers, and the emergency copy the previous state went to (or why it failed and that the previous state is back). The old page only pointed to the systemd journal, and refreshing it could send the form again.
- Fixed the note on the upload card: a restore keeps the current panel password and accounts (0.47.0 said the password came from the backup).

## [0.47.0] — 2026-12-10

- **Upload a backup file from your computer.** Maintenance → Backups → Restore has a new “Backup from your computer” card: drop an `awg31-….tar.gz` or `.tar.gz.gpg` downloaded from this or another server (up to 20 MiB), and it is checked by the same restore script before it joins the list, ready to restore. A file renamed on the way gets its name back from the archive's creation time; an encrypted copy needs the same passphrase under Encryption and off-site; anything that is not a usable backup is refused and removed. The Nginx site takes the upload (sites made by older versions get the location on update).

## [0.46.3] — 2026-12-10

- **Fixed: the installation stopped with “No DKMS build for the running kernel”** on a server with the module built for two kernels (a newer kernel installed, no reboot yet). Under `pipefail` a `dkms status | grep -q` check failed although it matched: grep stops at the first line and dkms gets a broken pipe on the second. All such checks in the scripts now read the whole output (the module, ufw and firewalld state, ports, certbot timers, SELinux, the daily kernel check), and a test keeps the pattern out.
- Checked on a real server: an update from 0.19.7 straight to 0.46.2 kept the VPN, the keys, the clients and the sign-in.

## [0.46.2] — 2026-12-10

- **Linting in CI:** every shell script goes through shellcheck (warnings and errors) and the Python code through ruff (pyflakes: undefined names, unused imports and variables, repeated dictionary keys). The findings are fixed; among them the Telegram bot's access-request button had its Russian label replaced by another one with the same key. A test also refuses a function defined twice in one module (the way a helper was once silently replaced).
- **Update from an old release in CI:** besides the update from the previous release, an installation of v0.32.0 is updated straight to the version under test, and every installation check then runs on it.

## [0.46.1] — 2026-12-10

- **A more compact account button** in the header: a role icon (an orange shield for an administrator, a grey eye for a viewer) and the name with the role in small type under it; on a phone the icon and the name.
- On a phone the header shows the emblem without the product name, which the buttons used to cover.

## [0.46.0] — 2026-12-10

- **An interrupted installation goes on.** From Install until the end the wizard keeps its answers (`/var/lib/awg31-install`, root only). After a failure or after the reboot Secure Boot needs for the key enrolment, the same command offers to continue with them and shows the summary first; steps already done are not repeated (the VPN keeps its keys and clients, the administrator password stays). Before a VPN exists you may start over; `--uninstall --purge` deletes the kept answers too.
- **Answers file:** every installation saves `/root/awg31-answers.env` (no password, no bot token; this server's address and interface commented out). `install.sh --answers FILE` installs the same way without questions on another server; the file is read as data and checked line by line.
- **Dry run:** `install.sh --dry-run` (with or without `--answers`) checks the server, asks or reads everything, shows the summary and the answers, and changes nothing.

## [0.45.0] — 2026-12-10

- **Let's Encrypt for the panel.** HTTPS can now use a free trusted certificate: in the wizard (HTTPS for the panel → Let's Encrypt; preselected when a domain is given), with `sudo awg31 nginx` (option 3) or unattended with `AWG31_NGINX_CHOICE=3`. certbot checks the domain over HTTP on port 80 (a small Nginx site answers the check and sends everything else to HTTPS), the certificate renews by itself and Nginx reloads after each renewal. The wizard warns when the domain does not point to the server and refuses an IP address or a busy port 80.
- **Who may open the panel.** The wizard asks whether the panel opens for everyone or only for listed IPv4 addresses and subnets (it offers the address of your SSH session). Later: `sudo awg31 panel-allow 203.0.113.7,198.51.100.0/24` or `sudo awg31 panel-allow all`; subscription links for routers keep working from anywhere.
- **Telegram bot in the wizard** (More → Telegram bot, or a question in the text mode): the token is checked with Telegram right away, and your ID is found when you send the bot /start; the bot speaks the language of the installation.
- **Ports in the host firewall:** with an active ufw or firewalld the wizard opens the VPN UDP port and, with HTTPS, the HTTPS port (and port 80 for Let's Encrypt) — before Nginx is set up, so the domain check can pass.
- The summary and the server check take the whole terminal width when the text is long.

## [0.44.0] — 2026-12-10

- **A new setup wizard.** It checks the server first, asks next, shows a summary and only then changes anything:
  - **Server check** with ✓/⚠/✗: system, kernel headers, Secure Boot (warned about early: a reboot through the provider console will be needed), memory, disk, github.com, public address or NAT, firewall, Docker, other VPNs. ✗ stops before any change.
  - **Quick installation** — server address (IPv4 or a domain), panel sign-in and HTTPS — or **every setting** in four groups: Connection, Network, Panel, More.
  - **Summary** of every value and of what changes on the server, with Install and Change.
  - The AmneziaWG 3.1 module is built **after** Install, as the first step under the progress bar; cancelling before it changes nothing on the server.
  - **Result screen:** panel address, SSH tunnel command, sign-in, and the generated password shown once (a copy stays in `/root/awg31-initial-password.txt`); a summary without the password goes to `/root/awg31-install-summary.txt`; the first client's QR code is printed in the terminal.
- **One language for everything:** the installer asks for it first, and the installer, the module build, the wizard and the plain-text questions all speak it (`AWG31_LANG=ru|en`).
- **As in the panel:** the modes are “VPN: all internet through the server” and “VPN network only”; DNS is chosen from pairs (Cloudflare, Google, Quad9, AdGuard) or a list of up to three; the VPN port defaults to a random free UDP port. Unattended installations keep port 51820 and the documented defaults.
- The plain-text wizard asks every question, the password included, before the installation starts.

## [0.43.0] — 2026-12-10

- **Several DNS servers for clients.** The client DNS of a server takes up to three IPv4 addresses separated by commas, e.g. `1.1.1.1, 8.8.8.8`; every client configuration gets all of them (a `vpn://` link carries the first two as primary and secondary DNS: the AmneziaVPN format has two fields), and a client asks the next one when the first does not answer. The server's own address counts as its DNS when it is in the list; a private address anywhere in the list still needs private-network access. The installer accepts a list too.
- **Several backups deleted at once:** tick them on the copy cards (or “Select all”) and press “Delete selected”; nothing is deleted if any of them is gone.
- **Remote backup storage from the panel:** Maintenance → Backups → Encryption and off-site → **Remote storage** sets up S3-compatible storage or SFTP with the panel password, saves and uploads a test file at once, and can test or turn it off. The access keys stay on the server: the panel can replace them but never shows them; for SFTP it shows the public key to add on the storage server. `sudo awg31 backup-remote` keeps working.

## [0.42.1] — 2026-12-10

- **Buttons on the right, as everywhere:** “Add a passkey” (Maintenance → Access → My sign-in) and “Connect the bot” (Telegram bot, before the bot is connected) sat at the left; the delete button of a passkey sits at the right of its row.
- **Phone:** the eye button of the bot token stays next to the token field; a backup's “Download” and “Delete” share one row.
- **Backup times** read as `2026-11-13 11:51 UTC` instead of `20261113T115105Z UTC`.
- The layout test now finds a closing button left alone at the left edge of a wide block, so this does not come back.

## [0.42.0] — 2026-12-09

- **A fuller Status card on the server page.** Besides the three counters it now shows:
  - how long the server has been up and when it was started;
  - the speed right now, from and to clients, updated every few seconds;
  - the traffic of the last day as a small chart with the total (it opens Traffic and history);
  - the clients by state — connected, seen within a day, off, expiring within 3 days, quota over 80% — each a link to the client list already filtered;
  - **Needs attention**: up to three lines about clients that need a new configuration, are off because of the quota or the term, or are close to them; “All fine” when there is nothing.
- **A second row under the cards:** the three most active clients of the last day, and the last three events of this server with a link to the whole log.
- The client list opens filtered from links (`?chip=` and `?flag=`), and its “Flag” filter got “Quota more than 80% used”, “Off: quota used”, “Off: term ended” and “Connected within a day”.

## [0.41.0] — 2026-12-09

- **The server mode is explained and can be changed.** Creating a server offers two cards instead of a list: **VPN: all internet through the server** (chosen by default) and **VPN network only** — with what each means. The names “Route all IPv4 through VPN” and “VPN subnet only” were easy to misread: a server made in the second mode gives a handshake and no internet through the tunnel.
- **Change the mode and the uplink later** in the server settings (**Server mode**), without making the server again. The server is stopped with its old configuration first, so the old mode's rules go away, and started with the new one; every client configuration changes, and the panel marks them for reissue as usual.
- **A server in “VPN network only” mode says so** on its page and in its settings, with a link to change it; the server list marks it too.
- **The uplink interface is checked:** the create dialog suggests the interface of this machine's internet route, and a full-tunnel server is not created or switched with an interface the machine does not have — the error lists the ones it has.
- **Diagnostics show the route of the clients:** the server mode, whether the uplink is the interface of the internet route, and whether NAT for the server's clients is in place. The troubleshooting notes start “the tunnel is up but nothing goes through it” with these checks.

## [0.40.0] — 2026-12-08

- **Routing templates and service sets are shared by every server.** They moved from each server's settings to **Maintenance → Routing**, which now has three parts: **Templates**, **Service sets** and **Network lists**. A template made on one server is at once available on the others. The template list shows which servers give a template to their new clients.
- **The server keeps only its choice:** its settings have a short **Routing of new clients** block with the template for new clients and links to the templates and sets. Templates still work only on servers in “all traffic through the VPN” mode.
- **Moving to the shared library:** on the first use after the update, the templates and sets of every server join one library. The same ones merge; a different one with a name already taken gets the server's name added, for example “Office (awg1)”, and the server keeps it for new clients. A built-in set changed on a server keeps the change. Nothing changes for clients: a template and a set are copied into a client when applied.
- **Profiles and backups:** a server profile still carries templates and sets, and its import adds them to the library; undoing an import takes back only what it added. Backups now include the library (`routing/library.json`); restoring an older backup brings its servers' templates into the library the same way.
- Old links to the template and set editors lead to the new pages. “Save as a server template” is now “Save as a template”.

## [0.39.1] — 2026-12-08

- **Restore reworked:** the archives are a list (date, file name, size, “Encrypted”) instead of two drop-downs; pick one and press **Verify backup** or **Restore** — both on one row at the right. Restore becomes available once the confirmation word is typed; the check result now appears on the same page with a “Verified” mark next to the archive. Without archives the page says so and leads to Copies. Fields are no longer stretched or shifted.
- **Client import reworked:** the sources are cards with the paths marked; the browser's “Choose files / No file chosen” field gave way to a drop zone that shows how many files were picked and their names; the server and the options sit beside it, the button at the right.
- **The ⋯ menu of a server closes** on a click anywhere else and on Escape, and opening another one closes the first; before, it stayed open until its own button was pressed again.

## [0.39.0] — 2026-12-08

- **Maintenance in seven groups.** The row of 14 tabs no longer fits a screen, so it became seven groups: **Health** (diagnostics, monitoring), **Backups** (copies, schedule and checks, encryption and off-site, restore), **Transfer** (server profiles, client import), **Routing** (network lists), **Access** (my sign-in, sessions, accounts, Telegram bot, access requests, broadcast), **Logs** (audit, service logs, connections, debugging and report) and **Update** (version, rollback and snapshots). The parts of a group are pills under the group row; on a phone the group row scrolls and keeps the open group in view, and the pills wrap.
- **Shorter pages:** the long ones are split into parts — backups, sign-in and sessions, the bot, logs and update each show one part at a time. The system commands moved to Diagnostics, next to the kernel warning.
- **A compact audit log:** one line per action in a single list instead of a card per entry — a page of 50 entries is almost a third shorter.
- Old links (`?tab=system`, `?tab=backups`, `?tab=logs` and so on) keep working; the guide and troubleshooting notes name the new places.

## [0.38.1] — 2026-12-08

- **The “Calculate” button on the right**, like every button of the panel: in client routing and the template editor the result is on the left and the button at the right edge.

## [0.38.0] — 2026-12-08

- **Python packages pinned:** `src/requirements.txt` now holds exact versions with hashes for every supported Python (3.9 on Rocky 9 to 3.14 on Ubuntu 26.04); the ranges live in `src/requirements.in`. Installs and updates get exactly what passed the tests, and pip refuses a file changed on PyPI. CI looks the pinned versions up in the vulnerability databases weekly.
- **Rocky Linux 9: the panel on Python 3.12.** FastAPI, Starlette, Pillow and friends no longer release fixes for the system Python 3.9: the last versions that support it have 72 known vulnerabilities. The panel's environment is now built on python3.12 from AppStream; existing installations move to it during the update (the old environment is kept until the panel starts and put back if the update fails). The system Python is not changed: the controller and the console keep using it. Nothing changes on Ubuntu 24.04/26.04 and Rocky 10.
- **Public IP without a third party:** the installer takes the public address from the server's interfaces and asks outside only behind NAT — several services in turn (icanhazip, Amazon, ipify, ifconfig.me) instead of ipify alone; with `AWG31_ENDPOINT` set it asks none.
- **`vpn://` links checked against AmneziaVPN:** the format is checked against the 5.1 app source; the link is now compressed the way the app writes it (qCompress), so it is shorter, and carries `format_version`.
- **Several profile undo points:** the ten newest are kept, and you can go back to any of them — every import after it is undone with it. The undo point of 0.37 is kept.
- **Network lists moved to Maintenance:** one shared section instead of a block in every server's settings, so server settings open faster. A “State and refresh” link in client routing and templates leads there.
- **Fallback sources for networks:** company (AS) networks come from ipverse/as-ip-blocks on GitHub when RIPEstat does not answer; countries get ipverse/country-ip-blocks as a third source.
- **Snapshots to keep:** pick the number (1–20) in Maintenance → Update or with `sudo awg31 rollback keep N`; extra snapshots go at the next update.
- Fixed a metrics test that failed when the whole test run took over three minutes.

## [0.37.1] — 2026-12-08

- **“Refresh all” in Network lists downloads every ready list**, including those not downloaded yet; before, only downloaded and used ones were refreshed. The daily check now keeps every downloaded ready list fresh, even when no client uses it yet.
- **Deleting snapshots no longer ends in “Internal Server Error”.** The snapshot tool asked the helper to write the audit entry and waited for the lock the helper itself held: 30 seconds per snapshot. One snapshot took half a minute, two or more outlasted the panel's wait. The helper now writes the entry, and a deletion takes a fraction of a second. If the server still does not answer in time, the panel shows a clear error instead of “Internal Server Error”.

## [0.37.0] — 2026-12-07

- **Service sets of your own:** a “Service sets” block in the server settings — a new set with a name, sites and service networks from the ready lists; built-in sets can be changed or deleted, and “Restore built-in” brings them back. A “Manage sets” link sits next to the “Services” tick boxes.
- **Network lists you can see and refresh:** a “Network lists” block shows, for every ready list, country and company, its number of networks, when it was downloaded, whether it is fresh, who uses it and why the last download failed; “Refresh all” and the button in a row download again at once, and clients whose routes change get a new configuration.
- **Server profiles reworked:** a profile fits any server (before, only the one it came from); import from a file (drop it), from text or straight from another server; before applying, what changes group by group (“now → becomes”), and only the ticked groups apply; another server's network is not copied by default and a taken port is refused; routing templates and service sets travel with the profile; an undo point is saved before an import, with an “Undo” button. Buttons no longer stick to the text.
- **Several snapshots at once:** “Delete several…” in Maintenance → Update removes the ticked snapshots. The extra gap under “Roll back” is gone.

## [0.36.1] — 2026-12-07

- **Built-in template names follow the panel language** (they were Russian in the English interface).
- **Template editor:** “New template”, “Edit” and “Open” in the server settings open a page with the same fields as the client's routing card, with “Calculate”; templates can be renamed and changed; a built-in one is saved as a copy under another name.

## [0.36.0] — 2026-12-07

- **Ready lists in a client's routing** from runetfreedom/russia-blocked-geoip: blocked in Russia (antifilter community, re:filter, full antifilter) and the mobile-internet whitelist, downloaded daily. In “Only…” a blocked list keeps every listed address in the tunnel when it is fitted to the route limit.
- **Service sets use maintained network lists** (Telegram, Google for YouTube, Meta, X, Netflix) instead of hand-written AS numbers.
- **Built-in templates** “Only blocked in Russia” and “Everything except Russia” on every server; they can be chosen for new clients.
- “Check an address” names the list an address belongs to.
- **The server list, tidied:** one row per server — name and details on the left, state and actions on one line on the right; “Delete server” moved into the ⋯ menu and asks for the name in a dialog; “Create server” is a button at the top that opens a dialog. On the overview the online bar stays on its line, so server cards side by side stay level.

## [0.35.0] — 2026-12-07

- **Routing templates:** save a client's routing as a named server template, fill a client's routing from one, and pick one in the server settings for new clients (panel, batch and bot).
- **Copy routing** from a client to another client or a whole group; the **Routing** action in the client list sets all traffic, a template or another client's routing for the selected clients. Owners get the new configuration from the bot where allowed.

## [0.34.0] — 2026-12-07

- **Client routing, easier:** the mode is three cards (all traffic / everything except… / only…), and the fields show only for a mode that uses them. **Countries are found by name** (Russian or English) and shown as chips. **Service sets** — YouTube, Instagram · Facebook · WhatsApp, Telegram, X, ChatGPT, Claude, Discord, Netflix — fill in their sites and company networks with one tick.
- **Calculate before saving:** how many routes the configuration gets, whether it fits a QR code, how much of the countries is covered, what was not found — without saving anything.
- **Check an address:** for a site or an IPv4 address, where it goes for this client and why (a listed site or network, a company, a country, a country merged to fit the limit, the server itself, DNS).

## [0.33.2] — 2026-12-07

- **Client traffic chart:** the labels keep their size at any width (they were stretched with the picture), the scale has round steps fitted to the busiest bar (0, 50, 100, 150 MiB instead of 0 … 500.0 MiB), hours are marked every 3 hours, days under the middle of their bars, the hour still in progress is lighter, and pointing at a bar shows its time and traffic. The busiest bar is named above the chart.
- **Template comments in the panel's language:** comments of the extra-lines templates inserted in one language read in the other when the panel language changes. Saving without other edits keeps the stored text, so the client's configuration does not change.

## [0.33.1] — 2026-12-07

- **Actions on the right everywhere:** the button that closes a form, and a row of actions under a form, sit at the right edge of the form on every page (the client page, backups, security, Telegram, logs, owners, accounts, monitoring, update, server settings), like the main Save of the server settings. A browser test fails a form whose action is anywhere else.
- The Telegram panel settings no longer touch the “Access requests” card below them.

## [0.33.0] — 2026-12-07

- **One configuration, one device:** the server notices when several devices use one configuration at once (its address jumps back and forth between the same networks within 15 minutes) and, as chosen per server, only tells you (default), disables the client or issues it a new key; the bot sends the new key to the owner. The client page shows the mark with “Clear the mark” and “One device, do not check”; the client list has a “Several devices” filter; a new Telegram switch.
- **A router subscription works on one router:** the `awg-sub.sh` script sends a device ID; the first router to fetch the configuration becomes the only one, another device gets `409` and the bot is told. “Unbind” on the client page frees the link for a new router. Routers with the old script stay untied until they get the new one.
- **Access and rotation settings as rows:** on the client page (“Access”) and in the server settings (“Masking and parameter change”) each block is a row — what it does on the left, its state, fields and button on the right — instead of cards of different heights side by side with empty space. Every action starts at the same edge and keeps at least 16 px from the text or fields above it (on every page; a browser test checks it). On a phone the two columns stack.
- **Drop-down lists:** one thin arrow, grey and amber on hover, in both themes and every browser; the traffic history period list is styled like the others.
- **Audit:** the rotation schedule and the blocking signal settings were not written to the audit log; they are now.

## [0.32.4] — 2026-11-30

- **The sign-in page always asks for the account name:** before, it showed the name field only with several accounts or a main account not called `admin`, so a server updated from a version without accounts asked for the password alone. That single `admin` account still signs in when the name is left empty.

## [0.32.3] — 2026-11-30

- **The domain check asks the public DNS:** the A record is checked with 1.1.1.1 and 8.8.8.8, as clients see it, not with the server's own resolver, where `/etc/hosts` or the server's hostname can name the domain with a local address and raise a false warning. The warning shows where the domain points.
- **The server address is an IPv4 address:** the field is now “Public IPv4 address of the server”; a name goes into the server domain field. A name saved by an older version is kept until it is changed; an unattended install with a name in `AWG31_ENDPOINT` is refused with a hint to use `AWG31_ENDPOINT_DOMAIN`.
- **Company networks by AS number:** RIPEstat gets 45 seconds and a second try (it answers this request slowly at times).
- **Release workflow:** a release created together with its tag starts the workflow twice; the second run no longer replaces the files already published (an update downloading at that moment got a 404).

## [0.32.2] — 2026-11-30

- **Deleting a rollback snapshot no longer hangs:** the snapshot leaves the list at once and its files are removed in the background; sending the form again (a reload) is not an error.
- **No more 504 from Nginx on long panel actions:** the panel location waits up to 240 seconds instead of 30 (a backup check, connecting the bot, country lists); an update raises it in existing sites.

## [0.32.1] — 2026-11-30

- **The newest version is chosen by its number:** the installer, `awg31 update` and the panel's update hint take the highest vX.Y.Z among the published releases instead of GitHub's “Latest” mark, which goes to whatever release was published last (also an older version, or a tag without the `.0`). Publishing a release now hands the “Latest” mark back to the highest version.

## [0.32.0] — 2026-11-29

- **Light theme:** a theme button in the top bar — as the system (default), light, dark. The light colours are derived from the dark stylesheet by `scripts/light-theme.py`; every text passes WCAG AA contrast in both themes (checked by a browser test).
- **Firefox and Safari:** the browser tests (every page under the CSP, phone width, client controls) run in Chromium, Firefox and WebKit in CI; pages wider than a phone screen fail the test.

## [0.31.0] — 2026-11-29

- **Own routing, better for long country lists:** route limits 100, 500, 2000 (default), 5000 or exact (no merging, e.g. about 22,000 routes for everything except Russia); **companies by AS number** (their announced prefixes from RIPEstat), never merged; the route reduction now takes well under a second.
- **Smooth upload limit:** a client's upload is redirected to an `ifb` device (`awgN-up`) and queued with HTB and fq_codel like the download, instead of dropping the excess. Without the `ifb` module the old policer is used; Diagnostics shows which.

## [0.30.0] — 2026-11-29

- **A client's own routing:** “everything except” or “only” countries, networks and sites, per client on a full-tunnel server. Country lists from RIPEstat (ipdeny as a fallback), refreshed weekly; sites resolved daily; the route list fits a chosen limit (100 for a QR code, 400, 1500) with as few addresses as possible on the wrong side; the bot sends owners the new configuration when it changes; `sudo awg31 routes-refresh`.

## [0.29.0] — 2026-11-28

- **Changelog in releases:** this file and its Russian version; the GitHub release text is built from the section of its version.
- **Signed releases:** a GitHub build provenance attestation is published for the release archive. Check it with `gh attestation verify awg31-console-vX.Y.Z.tar.gz --repo stepm65/amneziawg31-installer`; the installer does it itself with `AWG31_ATTESTATION=require`.
- **“What to do if…” guide** ([docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)): the module after a kernel change, a forgotten password or name, a lost TOTP or passkey, a blocked port or IP, moving to a new server, a failed update and more.

## [0.28.0] — 2026-11-28

- **Client access schedule:** days, from–to time and a time zone; outside the window the client switches off by itself and comes back. Windows over midnight.
- **Access requests in the bot** (optional): a stranger presses “Ask for access”, an administrator Grant or Refuse; granting makes a client from a template and makes the person its owner.
- **Message to owners** from the bot (📣 Message owners) and from the panel, with an optional “My connections” button.

## [0.27.0] — 2026-11-28

- **Scheduled backup checks** (weekly or every backup): the restore validation plus a byte-for-byte compare of the copy in the remote storage; a bot notice on failure; `sudo awg31 backup-verify`.
- **Configurable traffic history retention** (servers 32 days, clients 62, 7 to 730); weekly database compaction, a Compact now button, `sudo awg31 db-vacuum`.
- **Prometheus metrics** behind a token: servers, clients, traffic, backups; Maintenance → Monitoring.

## [0.26.0] — 2026-11-28

- Your own panel sign-in name: the setup wizard asks for it with the password (`AWG31_ADMIN_NAME`); accounts can be renamed; `sudo awg31 reset-password` shows and changes the name.

## [0.25.0] — 2026-11-28

- Passkey sign-in (WebAuthn): the device's fingerprint, face or PIN instead of a password and code. No new dependencies.

## [0.24.0] — 2026-11-28

- Several panel accounts with the roles administrator and viewer; the account name in the audit log and bot notices.
- A list of active sessions where any can be ended; Log out ends only the current session.

## [0.23.0] — 2026-11-28

- Deleting rollback snapshots (panel and `awg31 rollback delete`).
- A client traffic chart for 24 hours, 7 and 30 days.
- A one-time configuration link for somebody without Telegram.

## [0.22.0–0.22.1] — 2026-11-28

- A setup wizard on whiptail screens: language, one settings screen, checks before installing, a progress bar with a log; the server domain in the wizard.

## [0.21.0] — 2026-11-28

- Importing clients from wg-easy, 3x-ui, AmneziaVPN and any `.conf`: in the panel with a preview and with `sudo awg31 import`.

## [0.20.0] — 2026-11-28

- Owners with several devices and shared limits (traffic, term, device count), adding a device oneself in the bot.

## [0.19.7–0.19.8] — 2026-11-27

- Clear units on traffic charts; an optional server domain in client configurations instead of the IP.

## [0.19.0–0.19.6] — 2026-11-22

- Client groups and filters, a blocking signal, new configurations for owners after settings changes; a new look of the console; separate download and upload speed limits.

## [0.18.0] — 2026-11-22

- New configurations for owners after parameter changes, moving a client to another server, random subnets, Steam and Custom profiles.

## [0.17.0] — 2026-11-22

- Router subscriptions over HTTPS, port and obfuscation rotation by button and schedule, masking profiles, an incoming packet check, MSS clamping, protective sysctls.

## [0.16.0] — 2026-11-20

- A snapshot before every update and `awg31 rollback`, updating and rolling back from the panel, browser checks of every page under the CSP.

## [0.15.0] — 2026-11-20

- Bot invitations by one-time link, client key replacement, TOTP recovery codes, actions on selected clients, CSV export.

Earlier releases are in the commit history.
