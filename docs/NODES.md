# A management panel for several servers

**English** · [Русский](NODES.ru.md) · ← [README](../README.md)

Since version 2.0 one separate server can show the state of all your VPN servers. Each VPN server is called a **node** here. The management server has no VPN: no kernel module, no awg0, no clients. The management panel only looks: nothing on a node can be changed through it.

## What you need

- A separate server with Ubuntu 24.04/26.04 or Rocky Linux 9/10 and a **permanent IPv4 address**.
- A domain name for the management panel if it is opened over HTTPS.
- On every node version 2.0 or newer, and a panel that opens **by a domain name with a valid certificate** (`sudo awg31 nginx`). A self-signed certificate or a bare IP address will not do: the certificate is how the management panel knows that your node is the one answering.

## Steps

1. Update the nodes to 2.0: `sudo awg31 update`.
2. On the management server run the usual installation command and answer “What to install” with **“Management panel for several servers, no VPN”**. Without questions: `AWG31_ROLE=manager`. When the server already has a suitable certificate, the installer offers it.
3. On a node open Maintenance → Access → Management panel, enter the IP address of the management server and press “Make a key”. The key is shown once.
4. In the management panel press Nodes → Add a node, paste the key, check the data and name the node.
5. Repeat steps 3 and 4 for every node.

The management server sees all nodes, so let only your addresses open its panel (Maintenance → Access → Panel addresses) and turn on two-factor sign-in.

## Names that repeat

Every node has an awg0 of its own, and the same client often has the same name everywhere. So a VPN server is always shown with its node: “nsk-1 · awg0”. Clients of one name are one line: which nodes have it and where it is connected now. Upper and lower case do not matter. Such a client counts once among the clients online. The tab “All configurations” lists each one.

If one name belongs to different people on different nodes, they share a line too: use the tab “All configurations” or give the clients different names.

## What a node hands over

Every 30 seconds: its version, load and network speed, the VPN servers with subnet and port, the state of the certificate, the DNS filter and the backup, the names and VPN addresses of clients, their owners and groups, when they were last connected, ping, and the latest 40 events.

A node does **not** hand over keys and configurations, public addresses of clients, sign-ins or accounts.

## Security

- The key works from the given address only, only for looking, and only over HTTPS with the certificate checked. The node keeps nothing but its SHA-256 fingerprint.
- Revoke the key on the node: Maintenance → Access → Management panel → Revoke. A new key cancels the former one at once.
- If the panel of the node opens only for a list of addresses, the management server is added to that list when the key is made and removed when it is revoked. That opens the sign-in page to it as well; the password is still needed.
- On the management server only root can read the keys of the nodes. A separate service without rights, `awg31-nodes`, does the asking. The answer of a node is checked: only known fields are taken.
- A backup of the management panel holds the keys of the nodes, so turn on backup encryption. It can be restored on a management panel only.

## When you are told

The bot of the management panel writes when a node has not answered three times in a row, usually within two or three minutes, and once more when it is back. Clients, certificates and backups are still reported by the bots of the nodes. Pause a node before you work on it: the page of the node → Settings of the node.

## When a node does not answer

| Shown | What to check |
|---|---|
| does not answer, cannot be reached | is the node on, is its HTTPS port open to the address of the management server |
| the port is closed | does Nginx run on the node |
| the certificate is not valid | `sudo certbot renew --dry-run` on the node |
| the key is refused | another key was made on the node: make a new one and add the node again |
| the node refuses this address | the IP address of the management server has changed: make a key with the new one |
| access is off on the node | the key was revoked |

The service: `systemctl status awg31-nodes`, its journal: `journalctl -u awg31-nodes`.
