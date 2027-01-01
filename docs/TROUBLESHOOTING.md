# What to do if…

## Latency, loss and client routes

Open Clients → Diagnostics as an administrator. Test connection sends 20 ICMP echo requests from the server through the selected tunnel. To test a single IPv4 host behind the peer, enter its address in the expanded row. The server first tests the peer, then the host. A missing reply can also mean ICMP filtering. Jitter here is the mean absolute difference between consecutive round-trip times. Gaps are skipped. A dash means there are too few replies.

The latest measurement appears for ten minutes. Open Measurement history for up to 30 days of results from this version onwards. Select two entries of the same type for the same address. An MTU test at an interface limit cannot establish whether a larger packet would pass. History is scoped to the interface and client identity. Removing a client removes its history.

### Route between clients

Select two clients on the same interface and press Test connection. The server sends ten pings to each VPN address in parallel and checks handshakes, AllowedIPs, both routing decisions and IPv4 forwarding. A router may filter ICMP even when the tunnel is active. The two round-trip times refer to separate server-to-client paths.

For 15 seconds the server counts outgoing IPv4 packets on the tunnel with the two selected VPN addresses as source and destination, in each direction. Server probes and traffic between other addresses, including devices behind the routers, are excluded. The check reads only the first 20 bytes and stores no packets. Idle clients can produce zero counts. The counters show traffic leaving the server and cannot verify delivery to an application. A capture failure or dropped observations are reported separately.

The FORWARD check only evaluates unambiguous rules in the IPv4 iptables filter chain, including the panel's isolation rules. Conditional rules or jumps that could change the decision can yield an unknown result. A local ACCEPT does not guarantee that another firewall layer will allow the packets. No configuration is changed.

## VPN connects but large packets are lost

As an administrator, open Clients → Diagnostics → Tunnel MTU and select Test MTU. The connected client must answer ping. Minimal systems may need the `iputils-ping` (Ubuntu) or `iputils` (Rocky Linux) package after an upgrade.

The server sends three ICMP requests per size. Sizes include IPv4 and ICMP headers. The inner packets have DF set. Congestion can also cause losses. This does not measure the outer path MTU or the path from the client to a website.

- Quick testing starts with a small packet and the upper bound. On loss it narrows the interval to at most 8 bytes.
- Extended testing shows intermediate sizes, loss and mean round-trip times. Leave the address blank for the VPN client, or enter one IPv4 host in a network routed through that client. The host needs to answer ping and have a return route.
- Find optimal MTU checks both sides of the loss boundary down to one byte. Repeat inconsistent tests. Selection is capped by the active interface MTU and the panel maximum of 1420 bytes. Quick and extended tests also respect the configured MTU. Success at an interface limit of 1280 gives no assurance that 1380 will work.

Expand the MTU row or download the report within ten minutes. Settings stay unchanged. The two TCP MSS rules apply to forwarded TCP connections and have no effect on ICMP probes.

### Testing above the current MTU

Use the separate option under Extended test and MTU selection. It requires a running interface with matching saved and active MTU below 1420 and a connected client. Only the client's VPN address is tested. The optional routed host field is ignored.

1. Arrange access outside the VPN. All clients on this interface may lose connectivity briefly. Record the client's MTU, set it to 1420 manually and confirm in the dialog.
2. The server arms a two-minute systemd timer before raising the live MTU to 1420. The worker sends ten probes per measurement and rechecks the boundary. The suggestion leaves at least ten bytes of margin for an increase. A clean 1420 is the test ceiling. Compare multiple clients before changing any shared settings.
3. Stop early or wait for completion. Closing the tab leaves the test running. Reopen diagnostics to check progress and rollback. If rollback is unconfirmed, check the interface with `ip link show dev awg0` using your actual interface name. Restore the client's original MTU manually even if the test failed. The trial never saves an MTU or restarts the interface.

Short recipes for common trouble. Every command runs on the server itself as root (`sudo`). Русский: [TROUBLESHOOTING.ru.md](TROUBLESHOOTING.ru.md).

If nothing helps, make a **support report** (Maintenance → Logs → Debugging and report). Keys, tokens and public addresses are replaced in it, but look through it before you send it.

## The panel does not open

1. `sudo awg31 status` shows whether the panel and the VPN servers run.
2. `sudo awg31 restart-panel` restarts only the panel (the VPN is not touched). Then `sudo awg31 logs` shows its journal.
3. The panel listens on `127.0.0.1` only. Without HTTPS, use an SSH tunnel: `ssh -L 8080:127.0.0.1:8080 root@SERVER`, then open `http://localhost:8080` (use your panel port).
4. Another program took the port: `sudo awg31 port NEW_PORT`.
5. For HTTPS access run `sudo awg31 nginx`. If the site has an address allow list, check that your address is on it.

## Forgotten password or sign-in name

`sudo awg31 reset-password` shows the main account's sign-in name, lets you change it and sets a new password. Every open session ends.

An administrator changes another account's password under Maintenance → Access → Accounts → Change.

## The phone with two-factor sign-in is lost

- At sign-in, enter one of the **recovery codes** (`XXXXX-XXXXX`) given when two-factor sign-in was turned on, instead of the app code. Each code works once. Get new codes under Maintenance → Access → My sign-in.
- Without recovery codes, `sudo awg31 totp-off` turns two-factor sign-in off for the main account. Turn it on again with the new phone.
- For another account the console cannot turn it off: an administrator deletes that account and creates it again.

## A passkey is lost

Sign in with the password (and the code, if two-factor sign-in is on) and delete the lost passkey under Maintenance → Access → My sign-in → Passkeys. The password does not depend on passkeys and keeps working.

## The VPN did not come up after a kernel update

The AmneziaWG module is built by DKMS for each kernel. The console checks a new kernel several times a day and warns in the panel and the bot before the reboot.

1. `sudo awg31 doctor` checks the kernel, DKMS and the interface. DKMS rebuilds the module if the new kernel's headers are installed.
2. If the headers are missing, install them and run `doctor` again:
   - Ubuntu/Debian: `apt install linux-headers-$(uname -r)`
   - Rocky/Alma: `dnf install kernel-devel-$(uname -r)`
3. If DKMS still cannot build it (the new kernel brought a newer interface), run `sudo awg31 update`: since 1.0.1 it builds the module for the running and for the newest installed kernel from the pinned source, fitted to that kernel.
4. With Secure Boot on, enrol the DKMS key (MOK) from the server console after the reboot, as at installation.
5. Meanwhile you can boot the older kernel from the boot menu.

## Another certificate for the panel

`sudo awg31 nginx` sets up the panel's HTTPS site. Run it again to switch to another certificate (Let's Encrypt, your own files, self-signed), another port or name: since 1.0.1 it offers to replace the current site and keeps it in `/root` (it comes back if the new setup fails). If another Nginx site already answers for the same name on the same port (one you made yourself, for example), it names that file and offers to turn it off the same way; without that, Nginx would keep only one of the two.

Since 1.27 the panel watches how long the certificate lasts: the overview shows it, and the bot writes when a
renewal was missed. To check the renewal: `sudo certbot renew --dry-run`. Usually port 80 is closed in the
provider's firewall, or the domain does not point to the server any more.

## Clients cannot connect

1. `sudo awg31 status` shows whether the server runs.
2. The server's UDP port must be open in the provider's cloud firewall too, not only in ufw or firewalld.
3. The “Check incoming packets (15 s)” button on the server page (“📡 Packets 15 s” in the bot) listens on the port for 15 seconds. If no packets arrive, they are cut on the way: a firewall or a block, not the client settings.
4. Maintenance → Logs → Debugging and report shows for 15 minutes what the kernel module thinks of the attempts.
5. A client marked “Need a new configuration” needs one: the server settings changed. The bot sends it to owners itself where allowed.
6. If the tunnel is up but nothing goes through it, check the server mode first: in “VPN network only” mode clients reach the internet directly, past the tunnel. The mode is shown on the server page and changed in its settings (Server mode). Maintenance → Health → Diagnostics shows the mode, whether the uplink interface is the one of the internet route, and whether NAT for clients is in place.
7. If the tunnel is up but sites open only partly, lower the MTU (e.g. to 1200) or turn on MSS clamping in the server settings.

## A client's own routing does not work as expected

- The client is marked “Need a new configuration”: it has the old route list. Give it the configuration again.
- A site still takes the wrong path: sites on a CDN have many addresses that change. Add the networks to the Networks field, or run `sudo awg31 routes-refresh` so the server resolves the names again.
- A country is covered below 90%: choose a larger limit (5000 or exact), and list important services under Companies (AS), Networks or Sites, which are never merged.
- “No data” for a country: the server could not download its list from RIPEstat or ipdeny. Check that `stat.ripe.net` and `www.ipdeny.com` open from the server, then save again.

## A port or the protocol got blocked

- The blocking signal (every client gone at once) comes to the panel and the bot; optionally the server changes its port by itself.
- Server settings → Masking and rotation: pick a masking profile (QUIC, STUN, DTLS, DNS, Steam) or press Rotate now for a new port and obfuscation.
- After a change the bot sends owners their new configurations, and routers with a subscription fetch theirs. Give the others a new configuration.

## The server IP got blocked: moving to a new server

1. On the old server (if reachable), make a fresh backup with `sudo awg31 backup`. If it is not reachable, take the latest copy from the remote storage (S3/SFTP) or one downloaded from the panel.
2. Install the console on the new server, the same version or newer.
3. Put the archive into `/var/backups/awg31-panel/full/`. An encrypted copy needs its passphrase: `sudo awg31 backup-encryption on`. A backup sealed with a key needs the key file: add `--key FILE` to the commands below.
4. Run `sudo awg31 restore-check NAME`, then `sudo awg31 restore NAME`. When the network card of the new server has another name (`ens3` instead of `eth0`), the uplink of the full-tunnel servers changes by itself.
5. Set the new address in the server settings (the Endpoint field). If clients connect by a domain, change its A record instead: the configurations stay the same.
6. The bot sends owners their new configurations where allowed. You can also send a Message to owners with the My connections button.

To make a move fast, set up encrypted backups with a remote storage (`backup-encryption on`, `backup-remote s3|sftp`) and scheduled backup checks in advance.

## An update failed

- An update that breaks halfway returns from its snapshot by itself.
- `sudo awg31 rollback` returns the version before the last update, and `sudo awg31 rollback list` shows the snapshots. Data (clients, servers, settings) is not rolled back.
- To retry, run `sudo awg31 update`, or name the version: `sudo awg31 update vX.Y.Z`.

## A backup fails its check

- `sudo awg31 backup-verify` shows the reason.
- “Cannot decrypt”: the copy was encrypted with another passphrase. `sudo awg31 backup-encryption change` re-encrypts the existing archives; a copy from another server needs that server's passphrase.
- “Remote storage is missing/mismatch”: the copy did not reach the storage or got damaged there. Run `sudo awg31 backup-remote test`, then make a new backup.

## The bot does not answer

1. `sudo awg31 telegram status` shows whether the service runs and the token is accepted.
2. `sudo awg31 telegram test` sends a test message to the administrators.
3. If the token was regenerated in BotFather, connect the bot again with `sudo awg31 telegram`.
4. The bot answers administrators, viewers and client owners only (and strangers when access requests are on). Each must press **Start** once.
5. The bot's journal is under Maintenance → Logs → Service logs (source “Telegram bot”).

## The disk is filling up

- `sudo awg31 db-vacuum` compacts the databases. Shorten the traffic history under Maintenance → Logs → Connections.
- For backups, set the retention and count in the backup schedule, or delete one with `sudo awg31 backup-delete NAME`.
- Update snapshots (`/var/backups/awg31-upgrade.*`): `sudo awg31 rollback delete NAME`.
- The system journal: `journalctl --vacuum-size=200M`.

## The installation stopped halfway

If nothing was created yet, run the installer again. If the VPN already exists, finish with `sudo bash amneziawg31-installer/scripts/resume-panel.sh` from a clone of the repository. To start from scratch, run the installer with `--uninstall --purge`. Details: [Interrupted installation](INSTALL.md#interrupted-installation).
