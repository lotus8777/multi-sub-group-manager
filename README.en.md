# MultiSubManager — Multi-Subscription Group Routing System (ASP.NET Core Blazor Server)

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

A lightweight self-hosted subscription fusion and routing rule management panel built with **.NET 10 + ASP.NET Core Blazor Server (InteractiveServer) + EF Core SQLite**. It fetches, merges, deduplicates, and cleans multiple upstream Clash subscriptions alongside personal nodes, then regenerates **Clash / V2Ray / Shadowrocket** subscriptions using customizable policy groups and routing rules.

> **Live Instances**: [3x4y.us.ci](https://3x4y.us.ci/) / [sub.1x2y.uk](https://sub.1x2y.uk/)

## Features

- **Multi-user Isolation & Registration Codes**: First-run setup wizard (`/setup`) or `PANEL_PASSWORD` bootstrap; users register with admin-issued registration codes (also manageable via `/api/reg_codes/*` JSON endpoints); strict per-user data isolation and dedicated subscription URLs (`/sub/{token}/clash|v2ray|sr/rules`) where `sub_token` acts as the credential and the download filename matches the username.
- **Security & Authentication**: PBKDF2-SHA256 (600,000 iterations), SVG captcha on auth forms, 15-minute brute-force rate limiting, MailKit SMTP email verification and password reset, plus optional external SSO integration (Orbital SSO).
- **Subscription Sources**: Single and batch import (multiple delimiters and `Name: URL` format), enable/disable, per-source policy group assignment, one-click refresh, SSRF public-IP validation, and upstream snapshot viewer (`/airport/{id}`).
- **Unified Policy Group Model**: Seeds 24 public policy group templates and 71 built-in routing rules on initial setup; public groups are copied to newly registered users while private groups stay scoped to their owner.
- **Upstream & Personal Nodes**: Filter upstream nodes by source, country/region, keyword, or status with per-node enable/disable and group overrides; paste `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, or `anytls://` share links to auto-convert into Clash proxy definitions.
- **Routing Rules & Multi-Format Output**: Built-in rules (DustinWin/ruleset_geodata, MetaCubeX, HosheaPDNX rule-sets) + personal custom rules; outputs **Clash (`merged.yaml`)**, **V2Ray Base64 (`v2ray.txt`)**, and **Shadowrocket native config (`shadowrocket_rules.conf`)** + URI bundle; built-in 6-hour background auto-build service with 30-day build log retention.
- **Modern Console UI**: Bootstrap 5.3 + Bootstrap Icons, auto (time-based) / light / dark themes, live Chinese/English switching, sortable tables, QR code export, and one-click client import links.

## Quick Start

### Run Locally (.NET 10 SDK)

```bash
dotnet run --project MultiSubManager
```

Open `http://127.0.0.1:8088/`. When no users exist and `PANEL_PASSWORD` is unset, the app redirects to `/setup` to create the initial admin account.

### Self-Contained Publish (Linux x64 example)

```bash
dotnet publish MultiSubManager/MultiSubManager.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=false -o publish-linux-x64
```

### Docker Deployment

```bash
PANEL_PASSWORD='your-strong-password' docker compose up -d
```

Binds to `127.0.0.1:8088` by default with persistent storage under `./data` (`multisub.db`, `_subs`, `_rules`, `users_out`, etc.). Place an HTTPS reverse proxy (Nginx / Caddy) in front for public access.

## Environment Variables

| Variable | Description | Default |
|---|---|---|
| `ASPNETCORE_URLS` | Listening URLs | `http://127.0.0.1:8088` |
| `PANEL_DATA_DIR` | Data directory (SQLite DB and generated outputs) | `./data` |
| `PANEL_PATH_PREFIX` | Optional URL path prefix (e.g. `/panel`) | `""` |
| `PANEL_ADMIN_USER` | Initial admin username when `PANEL_PASSWORD` is set | `admin` |
| `PANEL_PASSWORD` | Initial admin password (>= 8 chars) for headless setup | Empty (`/setup` wizard) |
| `TRUSTED_PROXIES` | Comma-separated trusted reverse proxy IPs | Empty |
| `AIRPORT_USERS_PUB` | Optional static publish directory for per-user outputs | `{PANEL_DATA_DIR}/published/users` |
| `AUTH_VERIFY_URL` / `AUTH_PUBLIC_URL` | Optional external SSO verify & login URLs | Empty |
| `SSO_RETURN_ORIGIN` / `SSO_COOKIE_DOMAIN` | Optional SSO return origin & cookie domain | Empty / `.1x2y.uk` |
| `DOTNET_gcServer` | Recommended `0` on low-memory VPS instances | Runtime default |

## Nginx Reverse Proxy (Blazor Server WebSockets)

Blazor Server (`InteractiveServer`) uses SignalR over WebSockets, so Nginx must forward `Upgrade` and `Connection` headers:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name your.domain;

    location / {
        proxy_pass http://127.0.0.1:8088;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_cache_bypass $http_upgrade;
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
}
```

## Registration Code API (JSON, Admin Session Required)

| Endpoint | Purpose |
|---|---|
| `GET /api/reg_codes` | List all registration codes |
| `POST /api/reg_codes/add` | Create code (`code` optional, `max_uses` 0 = unlimited) |
| `POST /api/reg_codes/update` | Update `max_uses` and `note` |
| `POST /api/reg_codes/toggle` | Enable or disable (`enabled`) |
| `POST /api/reg_codes/delete` | Delete code |

## Migrating from Legacy Python (`panel.db`)

Data from the archived Python version (tagged at [`legacy-python`](../../tree/legacy-python)) can be imported losslessly into `multisub.db` using the built-in CLI migrator:

```bash
PANEL_DATA_DIR=/opt/multi-sub-manager/data \
/opt/multi-sub-manager/MultiSubManager \
  --migrate-from /path/to/backup/panel.db \
  --source-root /opt/airport-handle
```

## Contact

Questions? Reach the admin on Telegram: [@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram QR code](tg-qr.png)
