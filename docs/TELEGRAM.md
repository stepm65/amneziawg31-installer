# Telegram bot

**English** · [Русский](TELEGRAM.ru.md) · ← [README](../README.md)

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

## Roles, digest and settings in the panel

**Maintenance → Access → Telegram bot** in the panel has two tabs.

- **Panel:** switch the bot on and off (the token and settings are kept), replace the token (the field never shows the current one; **Clear** disconnects the bot and deletes the token), administrators and **viewers**, the bot language, your own [Bot API server](https://core.telegram.org/bots/api#using-a-local-bot-api-server) instead of api.telegram.org, and **Send a test message**. Viewers see the same screens and get the notifications, but have no action buttons and cannot change anything. Anyone can send `/id` to the bot in a private chat to learn their numeric ID.
- **Notifications:** how often the **report** comes (every hour, every 6 or 12 hours, daily, Mondays, or any crontab line such as `30 8 * * 1-5`; server time): servers, clients online, traffic since the previous report, the most active clients, who expires within a week and who has not connected for a month. Then **backups as files** and a card per group of events — servers, clients, security, backups, system — each event with its own switch. The system card warns when CPU load stays above its threshold for three minutes, or memory or disk use is above theirs, and once more when it is back below.
- **Report on link quality** (since 1.19) has its own settings in Monitoring → Reports → Telegram: availability, round-trip time, loss and interruptions over 7 or 30 days, the clients that need attention and those that got better. Only the bot's administrators get it. The schedule uses server time.
- **A site in one message** (since 1.29). When the router of a site stops replying, the devices behind it are listed in the message about it instead of coming one by one; the exchange of that site with others sends nothing on top either. When the router is back and a device is not, that device gets its own message after the usual number of checks. Several devices lost at once behind a router that is connected are one message too. A router that does not answer ping but keeps the VPN up does not count as gone. Devices are named only when the name and the LAN address are switched on. It is switched off in Maintenance → Telegram, in the grouping section.
- **A mass outage** (since 1.20) is one message with the likely reason. One more comes when all are back; if somebody is still away ten minutes after the first ones return, the bot names them. This and the “worse than usual” messages (off by default, at most once a day for a client) are set in Maintenance → Telegram, in the grouping section.

A new token, other administrators or viewers, another API server and **Clear** ask for the panel password again.

When backup encryption is on (`sudo awg31 backup-encryption on`) and **backups as files** is on, every new backup is sent to the administrators as a `.gpg` file. Unencrypted archives are never sent.

**Ports and firewall** offers three independent alerts for loss of VPN or panel access, a UDP listener mismatch and firewall trial timeouts. All three default to off. The server samples local rules about once per minute. A loss alert requires previously observed permission. Manual cancellation does not trigger a timeout alert.

The first two switches also enable a single recovery notification. For a shared HTTPS port the bot waits for all lost permissions to return. These checks cover local rules and the UDP listener. Internet reachability also depends on the provider network.

## Client owners

The easiest way is an **invitation**. On the client page, in the block “Access: invitation and key” (or with the **Invite** button of the client in the bot), create a one-time link like `https://t.me/<bot>?start=<code>` and forward it to the person. They open it, press **Start** and become the owner of the client at once; there is no need to learn their ID. The link is valid for 1, 7 or 30 days and only once, a new link for the same client cancels the previous one, and a valid one can be revoked. The panel keeps only a fingerprint of the code, so the link is shown only when it is created. You can allow the owner to get the configuration in the bot right there. The administrators are told who used the invitation (event “Invitation used”), and the audit log keeps a record. Guessing is limited to five attempts in ten minutes per person.

A client can also get an owner by hand (see [Owners](PANEL.md#owners-and-shared-limits) in the panel guide) with a Telegram ID, or with the **Telegram ID** button in the bot — the owner with that ID is then found or created. That person writes to the same bot and sees a single read-only screen with their own clients: enabled or disabled (and why), traffic used and the quota, last handshake, expiry date. They get a message three days before the expiry date. One ID may be set on several clients, also on different servers.

An owner cannot change anything or see other clients, servers and addresses. By default they cannot download the configuration either. The switch **The owner may get the configuration and QR code from the Telegram bot** (next to the ID field; in the bot — the button under the client) allows it for that one client: the owner then gets **Config** and **QR** buttons while the client is enabled. Each download is written to the audit log and reported to the administrators (group `security`). The switch turns off by itself when the owner's ID is changed or removed.

An owner of a client with an expiry date has an **Extend** button: the administrators get the request with ready answers (+7, +30, +90 days, refuse), and the owner is told the result. One request per client a day. The owner is also told when 80 % of the quota is used, when the client is disabled by expiry or quota, and when a monthly quota starts again. The person finds their numeric ID with any “user info” bot in Telegram, and has to press **Start** in your bot once: Telegram does not let a bot write first.

If a client’s configuration got into the wrong hands, press **Replace the key** on the client page (in the bot — **New key**): the client gets a new key pair and PSK, while address, limits, expiry, owner and history stay. The old configuration stops working at once. The bot sends the administrator the new file and QR code and tells the owner where to get the new configuration.

## Access requests and messages to owners

**Access requests** (off by default) are turned on under **Maintenance → Access → Access requests**. A stranger who writes to the bot then sees **Ask for access**, and the administrators get the person's name, @username and ID with **Grant** and **Refuse** buttons. Grant makes a client from the template (server, term, traffic quota, speed, whether the owner may get the configuration in the bot) named like `tg-username` and makes the person its owner, who at once sees their screen with the configuration. At most 20 requests wait at once, the bot answers one person at most every 30 seconds, and after a refusal a new request is possible in a week. Viewers do not get requests. Grants and refusals go to the audit log.

A **message to owners** is one message to everyone who has a client with a Telegram ID: server work, a new configuration and so on. In the bot it is **📣 Message owners** in the menu (text, a preview with the number of recipients, send); in the panel, the “Message to owners” card in the Telegram tab (the bot sends it within a minute). A **My connections** button can be added that opens the owner's screen with the configuration (where allowed). The text goes as it is, without markup, up to 1000 characters; the result (“sent N of M”) goes to the administrators and the audit log.

Unattended: `AWG31_TELEGRAM_TOKEN` and `AWG31_TELEGRAM_ADMINS` (IDs separated by commas), optionally `AWG31_TELEGRAM_LANG` (`ru`/`en`) and `AWG31_TELEGRAM_NOTIFY` (`all`, `none` or a list of `server,clients,security,backups`). They work both with the installer and with `sudo -E awg31 telegram`.
