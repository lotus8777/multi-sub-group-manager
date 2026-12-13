# MultiSubManager — 多訂閱分組分流系統（ASP.NET Core Blazor Server）

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

一個輕量級的自架多訂閱融合與分流規則管理面板，基於 **.NET 10 + ASP.NET Core Blazor Server (InteractiveServer) + EF Core SQLite** 建構。把多個機場訂閱（Clash 格式）與個人節點合併、清洗後，按自己的策略組和分流規則重新產生訂閱，輸出 **Clash / V2Ray / Shadowrocket** 三種格式。

> **線上站點**：[3x4y.us.ci](https://3x4y.us.ci/) / [sub.1x2y.uk](https://sub.1x2y.uk/)

## 核心功能

- **多使用者隔離與註冊碼機制**：支援瀏覽器首次啟動初始化精靈（`/setup`）或環境變數 `PANEL_PASSWORD` 初始化管理員；一般使用者憑管理員產生的註冊碼註冊（支援 `/api/reg_codes/*` JSON 管理介面），第一位註冊或初始化的使用者自動成為管理員；每人資料完全隔離並擁有獨立訂閱連結（`sub_token` 即憑證，下載檔名即使用者名稱）。
- **認證與安全**：PBKDF2-SHA256（600,000 次迭代）、登入/註冊 SVG 圖形驗證碼、15 分鐘防爆破速率限制、MailKit SMTP 信箱驗證與密碼重設；支援可選接入外部統一認證（Orbital SSO）。
- **訂閱源管理**：支援單筆或批次匯入（多種分隔符號及 `名稱: 連結` 格式）、啟停、編輯策略組歸屬、一鍵拉取最新、SSRF 公網 IP 校驗與機場快照檢視（`/airport/{id}`）。
- **統一策略組模型**：建庫時自動寫入 24 個公共策略組範本（自動選擇 / 手動選擇 / 專線自動選擇 / 純淨專線 / Google / Meta / Claude / Apple / YouTube / Telegram / 漏網之魚 / 故障轉移 / 挖礦專用 / Rejected / 各國家自動選擇等）及 71 條內建分流規則；公共分組於註冊時自動複製，私有分組僅建立者可見。
- **機場節點與個人節點**：依來源 / 國家 / 關鍵字 / 狀態篩選上游節點，支援單節點啟停與策略組覆寫；支援貼上 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`、`anytls://` 連結自動轉為 Clash 節點。
- **分流規則與多格式輸出**：內建規則（Google / Meta / Claude / Apple / AI / IP 敏感服務 / 挖礦 / 廣告 / GEOIP 等，含 DustinWin/ruleset_geodata、MetaCubeX 與 HosheaPDNX 規則集）+ 個人規則；輸出 **Clash (`merged.yaml`)**、**V2Ray Base64 (`v2ray.txt`)**、**Shadowrocket 原生規則 (`shadowrocket_rules.conf`)** 與節點清單；內建每 6 小時自動拉取建置背景服務，並保留 30 天建置記錄詳情。
- **現代化控制台 UI**：Bootstrap 5.3 + Bootstrap Icons，支援自動（依時間）/ 淺色 / 深色主題與中/英文即時切換、表格欄位排序、訂閱 QR Code 與用戶端一鍵匯入。

## 快速開始

### 本機執行（.NET 10 SDK）

```bash
dotnet run --project MultiSubManager
```

瀏覽器開啟 `http://127.0.0.1:8088/`。若資料庫尚無使用者且未設定 `PANEL_PASSWORD`，系統將自動導向 `/setup` 初始化精靈建立管理員帳號。

### 發行獨立執行檔（Linux x64 範例）

```bash
dotnet publish MultiSubManager/MultiSubManager.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=false -o publish-linux-x64
```

### Docker 部署

```bash
# 透過環境變數提供管理員密碼（至少 8 位強密碼；首次啟動自動建立管理員）
PANEL_PASSWORD='你的強密碼' docker compose up -d
```

連接埠預設僅綁定 `127.0.0.1:8088`，持久化資料保存於 `./data` 目錄（含 `multisub.db`、`_subs`、`_rules`、`users_out` 等）。公開存取請於前方配置 HTTPS 反向代理（如 Nginx / Caddy）。

## 常用環境變數

| 變數 | 說明 | 預設值 |
|---|---|---|
| `ASPNETCORE_URLS` | 監聽位址與連接埠 | `http://127.0.0.1:8088` |
| `PANEL_DATA_DIR` | 資料目錄（SQLite 資料庫與建置產物） | `./data` |
| `PANEL_PATH_PREFIX` | 面板路徑前綴（如 `/panel`，獨立網域留空） | `""` |
| `PANEL_ADMIN_USER` | 自動初始化管理員使用者名稱 | `admin` |
| `PANEL_PASSWORD` | 自動初始化管理員密碼（>= 8 位） | 空（走 `/setup` 精靈） |
| `TRUSTED_PROXIES` | 逗號分隔的可信反向代理 IP（亦可於面板「設定」調整） | 空 |
| `AIRPORT_USERS_PUB` | 可選：將使用者訂閱產物同步寫入的靜態發布目錄 | `{PANEL_DATA_DIR}/published/users` |
| `AUTH_VERIFY_URL` / `AUTH_PUBLIC_URL` | 可選：外部統一認證校驗與跳轉位址（同時設定後啟用 SSO） | 空 |
| `SSO_RETURN_ORIGIN` / `SSO_COOKIE_DOMAIN` | 可選：SSO 回跳來源網域與 Cookie 網域 | 空 / `.1x2y.uk` |
| `DOTNET_gcServer` | 低記憶體 VPS 建議設為 `0` | 執行階段預設 |

## Nginx 反向代理（Blazor Server WebSocket）

面板互動採用 Blazor Server (`InteractiveServer` SignalR WebSocket)，反向代理需正確轉發 `Upgrade` 與 `Connection` 標頭：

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

## 註冊碼管理介面（JSON，需管理員會話）

| 介面 | 說明 |
|---|---|
| `GET /api/reg_codes` | 列出全部註冊碼 |
| `POST /api/reg_codes/add` | 新增註冊碼（`code` 留空隨機產生，`max_uses` 為 0 表示不限） |
| `POST /api/reg_codes/update` | 修改 `max_uses` 與 `note` |
| `POST /api/reg_codes/toggle` | 啟用或停用（`enabled`） |
| `POST /api/reg_codes/delete` | 刪除註冊碼 |

## 從舊版 Python (`panel.db`) 遷移

原有 Python 版本資料（已封存於 [`legacy-python`](../../tree/legacy-python) 標籤）可使用內建 CLI 參數無損匯入新版 `multisub.db`（保留原有密碼雜湊、`sub_token`、訂閱源、節點、策略組、規則、註冊碼與建置記錄）：

```bash
PANEL_DATA_DIR=/opt/multi-sub-manager/data \
/opt/multi-sub-manager/MultiSubManager \
  --migrate-from /path/to/backup/panel.db \
  --source-root /opt/airport-handle
```

## 聯絡

有問題可透過 Telegram 聯絡管理員：[@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram QR code](tg-qr.png)
