# Third-party components

This project contains its own installer, controller and web UI, licensed as indicated in LICENSE. It does **not** vendor the AmneziaWG kernel module or the AmneziaWG tools.

At runtime the installer downloads sources from the original AmneziaWG projects and uses their respective upstream licenses:

- https://github.com/amnezia-vpn/amneziawg-linux-kernel-module — kernel driver; GPL-2.0 as stated by upstream.
- https://github.com/amnezia-vpn/amneziawg-tools — command-line utilities; see upstream license.
- `src/amnezialink.py` is an original implementation informed by public interoperability documentation about the `vpn://` JSON format. Check its output against the AmneziaVPN client release you deploy.

The project is not affiliated with the AmneziaVPN developers.

## Data downloaded at runtime

These are fetched by the server when a client's routing uses them; none of them is part of this repository.

- Country networks and a company's announced prefixes: RIPEstat (https://stat.ripe.net); fallbacks: ipdeny.com and ipverse/country-ip-blocks for countries, ipverse/as-ip-blocks for companies (0.38; https://github.com/ipverse, CC0-1.0).
- Ready lists for routing (0.36): https://github.com/runetfreedom/russia-blocked-geoip (text lists in the `release` branch; the repository is GPL-3.0, its data comes from antifilter.download, re:filter and other sources named there).
- Block lists for the DNS of the clients (1.26, only when it is turned on): HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists, GPL-3.0), and whatever lists the administrator adds. Unbound (https://nlnetlabs.nl/projects/unbound/, BSD) comes from the package repository of the system.

## Fonts bundled with the web panel

The panel serves its typefaces from `src/fonts/` (installed to `/opt/awg31-panel/fonts/`); nothing is loaded from a CDN.

- **Exo 2** — Copyright 2013 The Exo 2 Project Authors (https://github.com/googlefonts/Exo-2.0), SIL Open Font License 1.1, see `src/fonts/OFL-Exo2.txt`.
- **JetBrains Mono** — Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono), SIL Open Font License 1.1, see `src/fonts/OFL-JetBrainsMono.txt`.

The files are the unmodified variable `woff2` subsets (latin, cyrillic) published as `@fontsource-variable/exo-2` and `@fontsource-variable/jetbrains-mono` 5.3.0.
