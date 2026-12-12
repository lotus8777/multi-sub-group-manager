# Multi-Subscription Group Routing System — Subscription Merging & Routing Rules Panel

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

A lightweight self-hosted panel: pull multiple subscriptions (Clash format), merge and clean them, then regenerate subscriptions with your own policy groups and routing rules, outputting **Clash / V2Ray / Shadowrocket** formats. Pure Python standard library + PyYAML, all data in SQLite (`panel.db`), no framework dependencies.

> **Live demo**: [3x4y.us.ci](https://3x4y.us.ci/) — invite code `FFSEY3CESF` (20 spots, first come first served)

## Features

- **Multi-user**: registration by registration code (admin generates / disables / deletes codes under "Registration Codes" in the user menu, or through the `/api/reg_codes/*` endpoints; the registration page shows no form while no usable code exists); the first registered user automatically becomes admin; each user's data (sources, nodes, groups, rules) is fully isolated — admin can view everything but cannot modify others' data; per-user subscription links (token is the credential), download filename is the username; email verification and password reset by email (admin configures SMTP under Accounts, e.g. Brevo)
- **Subscription sources**: add/enable/edit sources, one-click fetch latest (records last fetch time and node count); view each subscription's own groups
- **Unified group model**: every group is a database record and editable; public groups are templates (copied to each user at registration), private groups are visible only to their creator; each source and each node can be assigned to specific groups; country groups collapse into a single "Country Groups" entry in the UI
- **Seed data**: 24 public groups (Auto Select / Manual Select / Google / Meta / Claude / Apple / YouTube / Telegram / Fallback / Mining / country groups, etc.) and 71 built-in routing rules are stored in the database at initialization — import nodes and build right away
- **Node management**: filter upstream nodes by source/country/keyword/status, per-node enable/disable and group overrides
- **Single nodes**: paste a V2Ray link (vless/vmess/trojan/ss/hysteria2/anytls) to auto-convert it to a Clash node
- **Routing rules**: built-in rules (Google/Meta/Claude/Apple/AI/IP-sensitive services such as X/Twitter, GitHub, PayPal, Stripe, Binance, OKX/mining/ads/GEOIP, etc., including DustinWin/ruleset_geodata, MetaCubeX, and HosheaPDNX rule-sets) + personal rules; built-in rule targets can be overridden per user, and admins can change the defaults (all stored in the database)
- **Shadowrocket**: generates a native .conf (policy groups + rules) and a node bundle
- **Build log**: build records grouped by date (manual/auto) with details, kept for 30 days
- **UI**: Bootstrap 5.3, light/dark/auto (by time) themes, Chinese/English switch (auto-detected from browser language), sortable table columns; recommended clients on the home page
- **Geodata**: generated Clash configs include `geo-auto-update` so clients keep GeoIP/GeoSite data fresh

## Quick Start

```bash
pip install -r requirements.txt
python3 init_panel.py        # create panel.db, set admin username and password (random tokens/secrets generated)
python3 admin.py             # listens on 127.0.0.1:8088
```

Open `http://127.0.0.1:8088/panel/` (path prefix from the `path_prefix` config key, default `/panel`; use an empty string for a standalone site) and log in with the admin username and password set at initialization. Public groups and built-in rules are already seeded in the database — add a subscription source or a personal node, then click "Build & Publish". Other users register with a code the admin generates under "Registration Codes" in the user menu (the registration page shows no form while no usable code exists).

> The panel listens on localhost by default (override with env vars `PANEL_BIND` / `PANEL_PORT`); put nginx with HTTPS in front of it. Subscriptions are served by the panel per user token (`/sub/<token>/clash|v2ray|sr/rules`), or run `publish.py` to publish build outputs to a static directory (env vars `AIRPORT_PUB` / `AIRPORT_USERS_PUB`, optional `SYNC_HOST` to sync to another server).

### Registration codes

Registration requires a valid code: while no usable code exists the registration page shows no form, and a direct `POST /register` is rejected.

The admin manages codes in the panel under user menu → "Registration Codes" (create, edit, disable, delete), or through these endpoints (JSON, admin session required):

| Endpoint | Purpose |
|---|---|
| `GET /api/reg_codes` | List all codes (usage count, enabled flag) |
| `POST /api/reg_codes/add` | Create; omit `code` to generate one, `max_uses` 0 = unlimited |
| `POST /api/reg_codes/update` | Change `max_uses` and `note` |
| `POST /api/reg_codes/toggle` | Disable or enable (`enabled`) |
| `POST /api/reg_codes/delete` | Delete |

Example (`PANEL` is the panel root, `COOKIE` the `adm_sess` value after login; adjust the path prefix per `path_prefix`):

```bash
curl -X POST "$PANEL/panel/api/reg_codes/add" -H "Cookie: adm_sess=$COOKIE" \
     -H 'Content-Type: application/json' -d '{"max_uses":1,"note":"for a friend"}'
```

A code is consumed atomically after the account is created; if a concurrent request exhausts it first, that registration is rolled back so no code-less account is left behind. Create, disable and delete are all recorded in the `op_log` audit table.

## Docker Deployment

```bash
# Provide the admin password via env var (strong password, 8+ chars; admin is created on first start)
PANEL_PASSWORD='your-strong-password' docker compose up -d
```

The port is bound to `127.0.0.1:8088` by default; open `http://localhost:8088/panel/` and log in. Data (`panel.db`, build outputs) lives in `./data`, so image upgrades keep your data; after the first start you can remove the password env vars from the compose file. The login cookie is marked Secure: for public access put an HTTPS reverse proxy (e.g. Caddy / nginx) in front — do not expose the panel port directly to the internet.

### Config table (panel.db)

| key | Description |
|---|---|
| `session_secret` | Login session signing secret |
| `path_prefix` | Panel path prefix, e.g. `/panel` (empty string for a standalone site) |
| `domain` | Domain used for subscription links shown on the home page |
| `trusted_proxies` | Optional: comma-separated trusted reverse proxy IPs (e.g. `127.0.0.1,::1` or Docker gateway IP); `X-Forwarded-For` / `X-Real-IP` are honored only from these peers |
| `google_first_node` | Optional: node name to place first in the Google group (empty = no reordering) |

Example: `sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"` (restart the panel to apply)

### Migrating from legacy JSON data

If an old version stored data in JSON files, run `python3 migrate_to_sqlite.py [dir]` once to import them into `panel.db` (with read-back verification).

## Contact

Questions? Reach the admin on Telegram: [@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram QR code](tg-qr.png)

(Self-hosters: search for `KIRBYOFPOPSTAR` in `admin.py` to set your own contact info.)
