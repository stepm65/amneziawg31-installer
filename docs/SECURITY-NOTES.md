# Security notes and files

**English** · [Русский](SECURITY-NOTES.ru.md) · ← [README](../README.md)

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

More in [SECURITY.md](../SECURITY.md).
