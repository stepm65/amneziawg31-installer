# Security notes

- Never share client `.conf`, `vpn://` link, private key, preshared key or QR; all of them can grant VPN access.
- The web panel listens on `127.0.0.1` and must be exposed only via a properly secured HTTPS reverse proxy.
- Keep Secure Boot enabled when feasible; register DKMS key via MOK when needed.
- Validate systemd, firewall rules and SELinux policy on the intended target OS before deploying.
- Do not commit files from `/etc/amnezia`, `/var/lib/awg31-panel`, auth JSON, certificates, production logs or backups.
- The project has not been independently security-audited. Report vulnerabilities privately to the repository owner through GitHub (Security → Report a vulnerability) instead of a public issue.

## Backups and passwords (1.22.1)

- The server file inside a backup is never written: awg-quick runs its `PostUp` lines as root. `restore-backup.py` has the controller build the file from the backup's database (`awg31ctl server-file`, not reachable from the panel), and `checked_config` checks every value each time a server file is made.
- `backup-export`, `backup-import`, `backup-delete`, `backup-restore`, `server-delete` and `snapshot-delete` need the password or a passkey of the signed-in administrator, checked on the root side.
- The root side accepts five wrong passwords of one account in five minutes from the panel. A try is counted before it is checked; the sixth is refused without checking and the event `confirm_blocked` is sent to Telegram. Sign-in: five wrong ones from one address in five minutes, and after twenty for one account in fifteen minutes unknown addresses share one try in ten seconds.

## One configuration, one device (0.33)

- The detector reads the peer endpoints the sampler already reads every minute. A client's last networks are kept in the server database (`endpoint_log`) for 15 minutes only: the address as an HMAC-SHA-256 label made with the IP masking key, and the form shown to the administrator masked as the logging settings say. A mark keeps up to four masked addresses with the time.
- “Disable” and “new key” act only on the client marked; a new key saves a copy of the server state first, like a manual key replacement. An administrator can exempt a client (“one device”). The check can be switched off per server.
- A subscription is tied to a router by `sha256("awg31-device:" + id)`, where the id is what the router script sends in `X-AWG31-Device`: a SHA-256 of the router's machine ID (or first MAC address, or a random value kept beside the `.conf`) and the link. The ID is not a secret: it stops a copied link from working on another device, not somebody who also copies the router's identity. A request without an ID or with another one gets `409` before the `ETag` check, so it learns neither the configuration nor whether it changed. Such attempts are recorded (time, masked address) and audited at most once an hour per client. Unbinding and issuing a new link clear the tie.

## Control helper

- The panel and the bot do not start `sudo` for every call. They talk to `awg31-helper.service`, a root service on `/run/awg31/control.sock` (owner `root:awg31ctl`, mode 0660; only `awgpanel` and `awgbot` are in the group).
- The helper does not have a permission list of its own. On every request it reads `/etc/sudoers.d/awg31-panel` and `/etc/sudoers.d/awg31-bot` (only if owned by root and not writable by others) and allows exactly the `awg31mgr` operations listed there for the calling user. The caller is identified by the kernel (`SO_PEERCRED`). Console-only operations (`password-reset`, `totp-reset`, `backup-encryption-change`, `backup-remote-set`, `backup-remote-test`, `init`, `sample-all`, `backup-run`) are in no rule and are refused. Enabling/disabling backup encryption is available to an authenticated panel administrator, but the passphrase remains root-only.
- A request carries only an operation name and the JSON that sudo would have received on stdin: no paths, arguments or environment. Requests are limited to 64 KiB and 150 seconds.
- Since 1.23 the panel and the bot cannot use `sudo` at all: their units set `NoNewPrivileges`, hold no capabilities, see the system read-only (`ProtectSystem=strict`) and may use only the system calls of an ordinary service (`AWG31_SERVICE_LIMITS` in `scripts/os-support.sh`). While the helper restarts, a call waits for it up to 8 seconds. Only where a service does not start with these limits, or the helper could not be started, is it installed without them, and `sudo` with the same rules is the way. A request that has already reached the helper is never repeated.

## Telegram bot

- The bot is a separate service running as the user `awgbot`. Its `sudo` rule (`/etc/sudoers.d/awg31-bot`) lists fewer commands than the panel's: it cannot delete or create a server, change settings, restore, download or delete a backup, or change the panel password. The limit is enforced by `sudo`, not by the bot's own code.
- `awgbot` cannot read the panel secrets (`/etc/awg31-panel`), and the panel user cannot read the bot token (`/etc/awg31-bot/telegram.json`, mode 0640 `root:awgbot`).
- Only the listed numeric Telegram IDs are administrators, in private chats only. A Telegram ID stored on a client gives that person one read-only status screen for that client: no actions, no other clients, and no configuration unless the administrator turns on the per-client export switch (off by default, reset when the owner changes, every download audited and reported). Requests from such owners are rate limited, and unknown users cost one cached lookup per minute at most. The bot uses long polling: no webhook and no inbound port.
- Client configurations sent by the bot contain private keys and are stored by Telegram. An administrator's Telegram account is therefore as sensitive as the panel password for client management.
- Backup archives are never sent to Telegram.

## Panel password for lasting changes (0.12.5)

A valid panel session is not enough for changes that outlive it. The panel password is asked again for: connecting or disconnecting the Telegram bot, changing the bot's administrators or viewers, enabling, disabling or changing backup encryption. Replacing the TOTP key needs a code of the current key as well. The controller recognises panel requests by the caller the kernel reports to the control helper (`SO_PEERCRED`) or by `SUDO_USER` on the sudo path; a request cannot claim to come from the console. The root console is not asked.

## Logs and client addresses (0.14)

- The journal viewer reads a fixed list of systemd units and the kernel journal (only AmneziaWG lines) through `awg31mgr logs-read`; the source, level, line count and search text are checked, and no other `journalctl` arguments can be passed.
- Public IP addresses are masked when they are written (connection history, audit log, and so the bot's notifications) and when journal lines are shown. Full masking stores an HMAC-SHA-256 label made with a random per-server key in `/etc/awg31-panel/ip-mask.key` (root, 0600): the same address gets the same label, and the label cannot be turned back into the address without the key. Changing the masking does not rewrite entries already stored.
- Connection history is off by default; entries older than the retention period are deleted every minute, and a deleted client's history is deleted with it.
- Handshake debug writes to `/sys/kernel/debug/dynamic_debug/control` and schedules a systemd timer that switches it off after 15 minutes, so it cannot be left on by accident.
- The support report removes keys (`[key]`), Telegram tokens (`[token]`), `PrivateKey`/`PresharedKey`/`PublicKey`/`HeaderProtectionKey`/`Endpoint` lines and public addresses (always fully masked). It is generated on request and not stored on the server.

## Release integrity (0.29)

- The panel's Python packages are pinned to exact versions with SHA256 hashes (`src/requirements.txt`, 0.38, generated from `src/requirements.in` by `scripts/lock-requirements.sh`): installs and updates get exactly what the tests ran with, and pip refuses a package whose file changed on PyPI. A weekly workflow (`deps-audit.yml`) looks the pinned versions up in the vulnerability databases; fixes arrive with releases. The panel runs on Python 3.11 or newer: on Rocky Linux 9 its environment uses python3.12 from AppStream, because the packages still released for Python 3.9 carry known vulnerabilities.
- The installer takes the server's public IPv4 from its own interfaces when one is public (0.38); only behind NAT does it ask outside services (icanhazip, Amazon checkip, ipify, ifconfig.me, the first valid answer wins), and with `AWG31_ENDPOINT` set it asks none.
- Every release archive comes with its `.sha256` and, from 0.29, a GitHub build provenance attestation made by `actions/attest-build-provenance` in the release workflow (Sigstore-signed, tied to the repository, workflow, tag and commit). The sum only protects against damage, since it comes from the same page. Since 1.23 `install.sh` and `awg31 update` check the signature as well, before unpacking, with `scripts/verify-release.py` (the Python standard library and openssl): the certificate chain up to the Sigstore root written in the program, the workflow and the tag in the certificate, GitHub-hosted runners, the signature over the SHA256 of the archive, and the entry in the public Rekor log. An update uses the copy that is already installed, not a downloaded one. A wrong, missing or unreachable signature stops the installation; `AWG31_ATTESTATION=skip` goes on without the check. The rolling `dev-latest` build has no signature and is refused with `AWG31_ATTESTATION=require`.
- The limits of that check: it does not help against somebody who can push a tag to the repository (the protection of the GitHub account does), and a first installation trusts the `install.sh` it was started with.

## A client's own routing (0.30)

- Country lists (and, from 0.31, a company's announced prefixes by AS number) are fetched by root (the manager) over HTTPS from `stat.ripe.net` and, if that fails, `www.ipdeny.com` and `raw.githubusercontent.com/ipverse/country-ip-blocks` for countries or `raw.githubusercontent.com/ipverse/as-ip-blocks` for companies (0.38), at most 8 MiB each, parsed as IPv4 prefixes only and stored in `/var/lib/awg31-panel/geo` (755/644: public data). Nothing from them is executed; a list that cannot be refreshed is kept, a missing one makes the save fail. Sites are resolved with the system resolver, at most 50 names, 32 addresses each and 15 seconds in all.
- Ready lists (0.36) are fetched the same way from `raw.githubusercontent.com/runetfreedom/russia-blocked-geoip` (release branch) or `cdn.jsdelivr.net` as a fallback: only names from a fixed list, at most 8 MiB each, IPv4 prefixes only, kept for a day. A third party maintains these lists: they decide which addresses a client using them sends through the VPN.
- From 0.37 the panel shows the lists' state and can download them again on request (`geo-refresh`): only the same fixed names, countries and AS numbers are accepted. The reason of the last failed download is kept in `geo/.status.json` (no addresses or credentials).
- The lists only change the client's `AllowedIPs`; the server's own `AllowedIPs`, NAT and firewall are unchanged, so a client cannot reach more than before. The server's endpoint address is always cut out of the tunnel list (no routing loop on Linux), DNS servers always stay in it.

## Access requests, messages to owners, schedules (0.28)

- Access requests are off by default; while off, strangers get no reply at all, as before. When on, a stranger can only ask: the bot stores the request (name, @username, ID) in its own state, at most 20 waiting, one answer per person per 30 seconds, a week's pause after a refusal. Only administrators (not viewers) get Grant/Refuse, and granting goes through the bot's existing `add` permission with the administrator's template. Requests and decisions are audited.
- A message to owners is plain text (HTML-escaped by the bot), at most 1000 characters, sent only to Telegram IDs that own a client. The panel queues it through the root helper as a file in the bot's state directory (awgbot 600); the bot takes and deletes it. The optional button only opens the owner's own screen, where the usual per-client export permission still applies.
- An access schedule is enforced by the root sampler once a minute; it can only switch a client off, or back on when the schedule itself stopped it and nothing else (term, quota, owner limits) holds it.

## Metrics and backup checks (0.27)

- `/metrics` is off by default. When on, it needs `Authorization: Bearer <token>`; the 256-bit token is shown once and only its sha256 is kept in `/etc/awg31-panel/metrics.json` (root:awgpanel 640), compared in constant time. Off → 404, wrong token → 401 and the same per-address rate limit as subscriptions. Turning it on, off or regenerating the token needs the panel password and an administrator account, and is audited. The output has no keys, configurations or addresses; client names appear only with per-client metrics on.
- A backup check runs the same validation as a restore (`restore-backup.py --check`) as root and, with a remote storage, downloads the copy and compares sha256 with the local file. The SFTP download uses the host key remembered at the first upload. Results go to `/var/backups/awg31-panel/verify.json` (no secrets) and the audit log; a failure is a Telegram event.
- Database compaction (`VACUUM`) runs under the controller lock; it changes no data.

## Passkeys (0.25)

- WebAuthn with user verification required (`uv`), resident keys, `none` attestation, ES256 and RS256. The panel checks the challenge (random 32 bytes, one use, 5 minutes, kept in the signed session cookie), the ceremony type, the origin (must equal the browser's `Origin`, HTTPS or `http://localhost`), the rpId hash (the host name the panel was opened with; IP addresses are refused), the user-presence and user-verification flags, the signature, and that the signature counter grows when the authenticator keeps one.
- Verification uses only the Python standard library (`src/awg31webauthn.py`: a small CBOR reader, P-256 ECDSA and RSA PKCS#1 v1.5 over public data); no new dependency.
- Public keys live in `auth.json` next to the account's password hash. Adding one needs the account's password, checked by the root helper; at most 10 per account; a credential ID belongs to one account only. Deleting needs the signed-in session. A passkey sign-in replaces the password and the TOTP code (it is already two factors: the device and its PIN or biometrics), is rate limited like the password sign-in and is audited as `login_success` with `(passkey)`.
- Since 1.22 a passkey also confirms an action in place of the administrator password. Here the panel is not trusted: the root helper makes the challenge for one operation and one account (`confirm-begin`, 3 minutes, only its hash is kept in a root-only file under `/run`), and itself checks the origin, the flags, the signature and the counter when the operation arrives. A challenge is spent by the first answer, right or wrong. The signature names the operation, not its details (for example, which version to install). Changing the password, adding a passkey and two-factor changes accept only the password.

## Accounts and sessions (0.24)

- Accounts live in `auth.json` (root:awgpanel 640): the main account at the top, the others under `users`, each with its own scrypt hash, TOTP key and recovery codes. Only the root helper writes the file; creating, changing or deleting an account needs an administrator account and that account's password, checked by the helper. The main account cannot be demoted or deleted, nobody can demote or delete themselves.
- A viewer is refused on the server side: every POST except its own password, two-factor and session forms returns 403 before reaching the helper, and the routes that return keys (configuration download, QR, `vpn://` link, backups, profiles, CSV export, log download) refuse it as well. The client page shows a viewer no configuration. Panel-password checks in the helper (backup encryption, Telegram, update) accept only an administrator account.
- The audit log records the account. The panel sends its signed-in account to awg31mgr as `_actor`; awg31mgr believes it only when the caller is the panel user, records `telegram` for the bot user and `console` for root through sudo.
- Sessions: the signed cookie carries a random 256-bit session number; the panel keeps sha256 of it with the account, address, browser and times, and saves that list through the helper to `/etc/awg31-panel/sessions.json` (root:awgpanel 640), so a restart signs nobody out. A cookie is accepted only while its entry exists, its account exists and the global `auth_version` matches, so ending one session or deleting an account takes effect at once. “Sign out everywhere” changes `auth_version` and removes the list. Idle sessions end after an hour and every session after a day unless set otherwise (`access-policy.json`, written by the root helper after a password or passkey); at most 100 are kept.
- Passwords are kept as scrypt hashes with N=2^14, r=8, p=5 (1.23; p=1 before). An older hash is replaced after a successful sign-in by the root helper, sessions go on. While a rollback snapshot of a version before 1.23 is kept, hashes stay at p=1, because that version could not check the new ones. If you install an older version by hand, set the password again with `sudo awg31 reset-password`.
- An unknown account name at sign-in costs the same scrypt work as a wrong password; failures are rate limited per address as before.

## Importing clients (0.21)

- Uploaded files are parsed by the unprivileged panel (`awg31import.py`), from memory and a private temporary copy opened read-only; nothing is kept. The root side gets only the extracted records and checks every field again (names, keys and their pairing, addresses inside the subnet, terms, limits, Telegram IDs); `import-batch`, the controller step, is in no sudo list, and the panel may run `clients-import` while the bot may not.
- Nginx accepts up to 64 MiB only at `/maintenance/import`, behind the same address allow list and session; the rest of the panel keeps the 1 MiB limit. The preview page, which carries the parsed keys back to the browser, is sent with `Cache-Control: no-store`.

## Owners with shared limits (0.20)

- Owners live in `/var/lib/awg31-panel/owners.sqlite3` (root, mode 0600). Clients keep only an owner ID; the owner's Telegram ID is mirrored onto each device, and changing it switches off the configuration export of every device (a permission never passes to another person silently).
- The panel may create, change and delete owners and add their devices; the bot may only list them and add a device. The bot asks for a device only for the Telegram user who pressed the button; the manager then checks that the administrator allowed self-service, that a device maximum is set and not reached, and that the owner is not blocked. Self-added devices are audited and reported to the administrators.
- A blocked owner's devices are switched off on every server and cannot be switched on one by one until the owner's limit allows again. The internal `owner-sync` step that does this is in no sudo list.

## Moving clients and owner delivery (0.18)

- `awg31mgr client-move` copies the whole client record, keys included, between two servers' databases as root. The two steps it uses (`client-export`, `client-import`) are in no sudo list; the panel may run only `client-move`, the bot not even that. If removing the client from the old server fails, it is removed from the new one again, so one key is never active on two servers.
- After a rotation, a masking profile or a move, the bot sends the new configuration only to owners whose client allows it (the same switch as for the bot's Config button), never to administrators' own clients, routers with a subscription or switched-off clients.
- The bot's unit gets the same limits as the panel's (1.23, see “Control helper”). The helper stays root on purpose: it changes the firewall, Nginx and the services. What it never needs is closed to it: namespaces, realtime, the clock, the host name, kernel logs, unusual address families.
- The packet check no longer holds the controller lock while it listens.

## Router subscriptions, rotation and the packet check (0.17)

- A subscription link carries a 256-bit random token; the database keeps only `sha256("awg31-sub:" + token)`, and the panel shows the link once. Issuing a new link or switching the subscription off invalidates the old one at once. The link returns the client's private key, so the panel offers it only when an Nginx HTTPS site exists; for a self-signed certificate the router script pins the certificate's public key.
- `/sub/` is the only path that answers without a session. Nginx admits every address there (the panel's allow list does not apply) but limits it to 30 requests a minute per address; the panel adds its own limit and makes an address wait 15 minutes after 10 unknown tokens. The panel trusts `X-Real-IP` only from 127.0.0.1, i.e. from Nginx. A switched-off client gets 403 and no configuration. Fetch time and the (masked) address are recorded.
- One-time links (0.23) work the same way: a 256-bit token, only `sha256("awg31-once:" + token)` stored, shown once, HTTPS only, the same rate limits under `/sub/once/`. A link is valid 1 hour to 7 days and opens 1 or 3 times; the GET page only describes the link (so messenger previews do not use it up) and the configuration is returned to a POST. The public page has its own strict CSP (no scripts, a nonce for its inline style, images only from `data:`), `no-store` and `noindex`. A switched-off client gets no configuration and the link is not used up. Creating, use (with the address) and revoking are audited.
- The panel user may create, revoke and fetch subscriptions; the bot user may not. The bot may run the packet check and the port/obfuscation change, as the administrator could from the server screen.
- Rotation and masking profiles save a copy of the server configuration and state first (`/var/backups/awg31-panel/settings`). Only ufw and firewalld are changed for the new port; nothing else in the host firewall is touched.
- The packet check opens an `AF_PACKET` socket as root for 5–30 seconds, reads only UDP headers to and from the server port and returns counts, sizes and masked sender addresses; no payload is stored.
- `/etc/sysctl.d/96-awg31-network.conf` sets loose reverse-path filtering, refuses ICMP redirects and source routing, stops sending redirects and enables SYN cookies. It is removed on uninstall.

## Added in 0.10

- **Two-factor sign-in.** TOTP (RFC 6238). Turning it on or off needs the password and a valid code; replacing the key needs the password, a code of the current key and a code of the new one. A code is accepted once. Console recovery: `sudo awg31 totp-off` (root only, not reachable from the panel or the bot).
- **Backup encryption.** OpenPGP symmetric encryption (AES-256) with one passphrase stored in `/etc/awg31-panel/backup-passphrase` (root only; the panel user cannot read it). From the panel encryption can be enabled, removed or given a new passphrase (16–200 characters, existing archives are re-encrypted); the panel can never read the passphrase. The bot may fetch an archive only if it is encrypted.
- **A key instead of the passphrase (1.25).** The server makes a key pair (RSA 4096), gives the private half out once and keeps only the public one (`/etc/awg31-panel/backup-recipient.asc`). The key is turned on when the private half comes back in a file and opens a test message; backups on the server are then sealed again and the passphrase is deleted. The private half passes through the server when it is made and when a backup is checked or restored: in memory (`/run`), for root only, never on a command line, removed right after use. Somebody who already controls the server at such a moment could copy it. An archive is checked before the sealing; later checks compare its SHA256 with the one written down then. A version before 1.25 does not know keys: after a rollback to it, backups are not encrypted until a passphrase is set.
- **Viewers** of the Telegram bot have no action buttons, and every action is refused for them in the handler as well.
- **Bot settings in the panel** edit administrators, viewers and notifications; an already configured bot's token is never returned to the panel. Connecting a new token requires selecting an administrator who sent `/start` in a private chat; their `/start` is not authorization by itself. The discovery helper is root-owned and uses only the standard library; provisioning, unit and sudoers definitions follow `scripts/sudoers.sh`. Between discovery and explicit confirmation the token is kept only in `/etc/awg31-bot/telegram-pending.json` (mode 0600, `root:root`) for at most 15 minutes. The browser receives a random one-time setup ID, never this pending token. Cancellation, disconnection, successful setup, service failure or a new attempt removes the pending file.
- **Host protection.** A per-server switch drops what clients send to the server itself, except replies, ping and DNS.
- **Remote backup storage.** Only encrypted archives are uploaded. S3 keys (`/etc/awg31-panel/backup-remote.json`) and the SFTP private key are readable by root only and are set from the root console; the panel sees only the storage address. SFTP pins the host key at the first connection.

## Server profiles (0.37)

- A profile holds a server's obfuscation, access switches, timers, network settings, routing templates and service sets — never the server's private key, client keys or clients. It does contain the `HeaderProtectionKey` shared with clients: treat an exported file like a client configuration. Viewers cannot export or import profiles.
- The manager accepts only known keys (any other key refuses the whole profile), and every value is checked again by the controller as in the settings form. The panel shows only the first characters of keys in the preview.
- Before an import the server's own profile is saved for one undo in `/var/lib/awg31-panel/profiles/awgN.undo.json` (root, 600, folder 700); a successful undo removes it, a failed import keeps the earlier one.
