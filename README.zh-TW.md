# 多訂閱分組分流系統 — 多訂閱融合與分流規則管理面板

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

一個輕量級的自架面板：把多個訂閱（Clash 格式）拉取、合併、清洗後，按自己的策略組和分流規則重新產生訂閱，輸出 **Clash / V2Ray / Shadowrocket** 三種格式。純 Python 標準函式庫 + PyYAML，全部資料存 SQLite（`panel.db`），無框架依賴。

> **線上體驗**：[3x4y.us.ci](https://3x4y.us.ci/)，體驗邀請碼 `FFSEY3CESF`（限 20 個名額，先到先得）

## 功能

- **多使用者**：以註冊碼註冊（管理員在使用者選單「註冊碼管理」裡產生/停用/刪除，也可呼叫 `/api/reg_codes/*` 介面；沒有可用註冊碼時註冊頁不提供表單），第一個註冊使用者自動成為管理員；每個使用者的資料（訂閱源、節點、分組、規則）完全隔離，管理員可檢視全部但不能修改他人資料；每人獨立的訂閱連結（token 即憑證），下載檔名即使用者名稱；郵箱驗證與忘記密碼郵件重置（管理員在「帳號管理」設定 SMTP，如 Brevo）
- **訂閱源管理**：新增/啟停/編輯訂閱源，一鍵拉取最新（記錄最後拉取時間與節點數）；訂閱自帶分組檢視頁
- **統一分組模型**：所有分組都是資料庫記錄，可編輯；公共分組是範本（新使用者註冊時自動複製一份），私有分組只有建立者可見；每個訂閱源、每個節點可單獨指定加入哪些組；國家分組在介面上合併顯示為一個「國家分組」
- **初始資料**：24 個公共分組（自動選擇 / 手動選擇 / Google / Meta / Claude / Apple / YouTube / Telegram / 故障轉移 / 挖礦專用 / 國家分組等）與 71 條內建分流規則在建庫時自動存入資料庫，匯入節點後可直接建置
- **機場節點**：按來源/國家/關鍵字/狀態篩選上游節點，個人節點啟停與分組覆寫
- **個人節點**：貼上 V2Ray 連結（vless/vmess/trojan/ss/hysteria2/anytls）自動轉成 Clash 節點
- **分流規則**：內建規則（Google/Meta/Claude/Apple/AI/IP 敏感服務如 X/Twitter、GitHub、PayPal、Stripe、Binance、OKX 等/挖礦/廣告/GEOIP 等，含 DustinWin/ruleset_geodata、MetaCubeX 與 HosheaPDNX 規則集）+ 個人規則；內建規則的目標分組可按使用者覆寫，管理員可改預設分組（均存資料庫）
- **Shadowrocket**：產生原生 .conf（策略組 + 規則）與節點包
- **建置記錄**：按日期分組的建置記錄（手動/自動）+ 詳情，保留 30 天
- **介面**：Bootstrap 5.3，黑/白/自動（按時間）主題，中/英文切換（按瀏覽器語言自動選擇），表格欄位可排序；首頁帶常用用戶端推薦
- **Geodata**：產生的 Clash 設定帶 `geo-auto-update`，用戶端自動更新 GeoIP/GeoSite 資料

## 快速開始

```bash
pip install -r requirements.txt
python3 init_panel.py        # 建立 panel.db，設定管理員使用者名稱和密碼（產生隨機 token/密鑰）
python3 admin.py             # 監聽 127.0.0.1:8088
```

瀏覽器開啟 `http://127.0.0.1:8088/panel/`（路徑前綴由 config 表 `path_prefix` 決定，預設 `/panel`，獨立網站可設為空字串），用初始化時設定的管理員使用者名稱和密碼登入。公共分組與內建規則已作為初始資料存入資料庫，新增訂閱源或個人節點後點「立即建置並發布訂閱」即可；其他使用者憑管理員在使用者選單「註冊碼管理」裡產生的註冊碼註冊（沒有可用註冊碼時註冊頁不提供表單）。

> 面板預設只監聽本機（可用環境變數 `PANEL_BIND` / `PANEL_PORT` 改監聽位址與連接埠），建議用 nginx 反向代理並啟用 HTTPS。訂閱由面板按使用者 token 直接提供（`/sub/<token>/clash|v2ray|sr/rules`），也可執行 `publish.py` 把建置結果發布到靜態目錄（環境變數 `AIRPORT_PUB` / `AIRPORT_USERS_PUB`，可選 `SYNC_HOST` 同步到另一台伺服器）。

### 註冊碼管理

註冊必須憑有效註冊碼：沒有可用註冊碼時註冊頁不提供表單，直接 POST `/register` 也會被拒絕。

管理員在面板右上角使用者選單 →「註冊碼管理」裡新增、編輯、停用、刪除註冊碼；也可以用下面的介面（皆為 JSON，需管理員會話）：

| 介面 | 說明 |
|---|---|
| `GET /api/reg_codes` | 列出全部註冊碼（含已用次數、是否啟用） |
| `POST /api/reg_codes/add` | 新增；`code` 留空則隨機產生，`max_uses` 為 0 表示不限次數 |
| `POST /api/reg_codes/update` | 修改 `max_uses` 與 `note` |
| `POST /api/reg_codes/toggle` | 停用或啟用（`enabled`） |
| `POST /api/reg_codes/delete` | 刪除 |

範例（`PANEL` 為面板根位址，`COOKIE` 為登入後的 `adm_sess` 值；路徑前綴依 `path_prefix` 調整）：

```bash
curl -X POST "$PANEL/panel/api/reg_codes/add" -H "Cookie: adm_sess=$COOKIE" \
     -H 'Content-Type: application/json' -d '{"max_uses":1,"note":"給朋友"}'
```

註冊碼在帳號建立成功後原子扣減；並行下若剛好被用完，該次註冊會回滾，不會留下無碼帳號。產生、停用、刪除均寫入 `op_log` 稽核表。

## Docker 部署

```bash
# 透過環境變數提供管理員密碼（至少 8 位強密碼；首次啟動建立管理員）
PANEL_PASSWORD='你的強密碼' docker compose up -d
```

連接埠預設僅綁定 `127.0.0.1:8088`，瀏覽器開啟 `http://localhost:8088/panel/` 登入。資料（`panel.db`、建置產物）保存在 `./data` 目錄，升級映像不丟資料；首次啟動後可刪掉 compose 裡的密碼環境變數。登入 Cookie 帶 Secure 標記：公網存取請在前面加一層 HTTPS 反向代理（如 Caddy / nginx），不要把面板連接埠直接暴露到公網。

### config 表（panel.db）

| key | 說明 |
|---|---|
| `session_secret` | 登入工作階段簽章密鑰 |
| `path_prefix` | 面板路徑前綴，如 `/panel`（獨立網站可用空字串） |
| `domain` | 面板首頁展示訂閱連結用的域名 |
| `trusted_proxies` | 可選：逗號分隔的可信反向代理位址（如 `127.0.0.1,::1` 或容器閘道 IP）；僅來自這些位址的請求才讀取 `X-Forwarded-For` / `X-Real-IP` |
| `google_first_node` | 可選：Google 組預設出口節點名（留空不調整） |

修改範例：`sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"`（改完重啟面板生效）

### 從舊版 JSON 資料遷移

舊版本使用 JSON 檔案存資料時，可用 `python3 migrate_to_sqlite.py [目錄]` 一次性遷入 `panel.db`（含回讀驗證）。

## 聯絡

有問題可透過 Telegram 聯絡管理員：[@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram QR code](tg-qr.png)

（自行部署者可在 `admin.py` 中搜尋 `KIRBYOFPOPSTAR` 修改為自己的聯絡方式。）
