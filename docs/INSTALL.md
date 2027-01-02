# Installation in detail

**English** · [Русский](INSTALL.ru.md) · ← [README](../README.md)

## Unattended installation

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
| `AWG31_BACKUP_ENCRYPTION` | `no`; `yes`: encrypt backups. The passphrase is generated in `/root/awg31-backup-passphrase.txt` or taken from `AWG31_BACKUP_PASSPHRASE` |
| `AWG31_NGINX_CHOICE` | `0` (no Nginx); `1` self-signed, `2` your certificate, `3` Let's Encrypt; `1`–`3` also need `AWG31_NGINX_HOST` (a domain for `3`), and `2` needs `AWG31_NGINX_CERT`, `AWG31_NGINX_KEY` |
| `AWG31_NGINX_ALLOW` | empty: everyone; or IPv4 addresses/CIDRs, comma-separated, allowed to open the panel |
| `AWG31_TELEGRAM_TOKEN`, `AWG31_TELEGRAM_ADMINS` | none: no bot (see [Telegram bot](TELEGRAM.md)) |
| `AWG31_ROLE` | `server`; `manager` for a [management panel](NODES.md) without a VPN: the VPN values are not needed |
| `AWG31_LANG` | `ru`; `en` for English messages |

## Checksum and signature

Every release is published with a `.sha256` sum and a GitHub signature (`.sigstore.json`, since 1.23). `install.sh` and `awg31 update` check both before unpacking. The sum protects against a damaged download. The signature shows that GitHub Actions of this repository built the archive for this version, so a file replaced on the release page is not installed. For releases from 0.29 to 1.22 the signature is taken from GitHub.

If the signature is wrong or cannot be downloaded, the installation stops. The check needs `python3` and `openssl`: when they are missing, the installer first installs them from the packages of the system (since 1.27.2). To go on without the check: `sudo env AWG31_ATTESTATION=skip awg31 update`. Builds of the dev branch (`dev-N`, since 1.26) are checked the same way. `dev-latest` is not a release: it has neither a sum nor a signature, and it is refused with `AWG31_ATTESTATION=require`. To check an archive yourself: `gh attestation verify awg31-console-vX.Y.Z.tar.gz --repo stepm65/amneziawg31-installer`.

## Interrupted installation

Since 0.46 the wizard keeps its answers (in `/var/lib/awg31-install`, root only, the password and the bot token included) from the moment you press Install until the installation finishes. Run the **same command** again after a failure or after the reboot Secure Boot needs for the key enrolment (MOK): the wizard offers to continue with the same answers and shows the summary first. Steps already done are not repeated: a VPN created by the interrupted run keeps its keys and clients, the administrator password stays. While no VPN exists yet you may also start over. To throw a half-made setup away, run the installer with `--uninstall --purge` (it also deletes the kept answers).

Installations interrupted by versions before 0.46 (no kept answers): if the VPN exists and the stop happened after the administrator password step, finish the setup from a clone of the repository.

```bash
git clone https://github.com/stepm65/amneziawg31-installer.git
sudo bash amneziawg31-installer/scripts/resume-panel.sh
```
