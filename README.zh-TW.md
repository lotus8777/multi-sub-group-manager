# 多訂閱分組管理 — 多訂閱融合與分流規則管理面板

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

一個輕量級的自架面板：把多個訂閱（Clash 格式）拉取、合併、清洗後，按自己的策略組和分流規則重新產生訂閱，輸出 **Clash / V2Ray / Shadowrocket** 三種格式。純 Python 標準函式庫 + PyYAML，全部資料存 SQLite（`panel.db`），無框架依賴。

## 功能

- **多使用者**：以註冊碼註冊（管理員在面板裡產生/管理註冊碼），第一個註冊使用者自動成為管理員；每個使用者的資料（訂閱源、節點、分組、規則）完全隔離，管理員可檢視全部但不能修改他人資料；每人獨立的訂閱連結（token 即憑證），下載檔名即使用者名稱；郵箱驗證與忘記密碼郵件重置（管理員在「帳號管理」設定 SMTP，如 Brevo）
- **訂閱源管理**：新增/啟停/編輯訂閱源，一鍵拉取最新（記錄最後拉取時間與節點數）；訂閱自帶分組檢視頁
- **統一分組模型**：所有分組都是資料庫記錄，可編輯；公共分組是範本（新使用者註冊時自動複製一份），私有分組只有建立者可見；每個訂閱源、每個節點可單獨指定加入哪些組；國家分組在介面上合併顯示為一個「國家分組」
- **初始資料**：23 個公共分組（自動選擇 / Google / Meta / Claude / Apple / YouTube / Telegram / 故障轉移 / 挖礦專用 / 國家分組等）與 50 條內建分流規則在建庫時自動存入資料庫，匯入節點後可直接建置
- **節點管理**：按來源/國家/關鍵字/狀態篩選上游節點，單節點啟停與分組覆寫
- **單節點**：貼上 V2Ray 連結（vless/vmess/trojan/ss/hysteria2/anytls）自動轉成 Clash 節點
- **分流規則**：內建規則（Google/Meta/Claude/Apple/AI/挖礦/廣告/GEOIP 等，含 Loyalsoldier 與 HosheaPDNX 規則集）+ 個人規則；內建規則的目標分組可按使用者覆寫，管理員可改預設分組（均存資料庫）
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

瀏覽器開啟 `http://127.0.0.1:8088/panel/`（路徑前綴由 config 表 `path_prefix` 決定，預設 `/panel`，獨立網站可設為空字串），用初始化時設定的管理員使用者名稱和密碼登入。公共分組與內建規則已作為初始資料存入資料庫，新增訂閱源或單節點後點「立即建置並發布訂閱」即可；其他使用者由管理員到「註冊碼管理」產生註冊碼後自行註冊。

> 面板預設只監聽本機（可用環境變數 `PANEL_BIND` / `PANEL_PORT` 改監聽位址與連接埠），建議用 nginx 反向代理並啟用 HTTPS。訂閱由面板按使用者 token 直接提供（`/sub/<token>/clash|v2ray|sr/rules`），也可執行 `publish.py` 把建置結果發布到靜態目錄（環境變數 `AIRPORT_PUB` / `AIRPORT_USERS_PUB`，可選 `SYNC_HOST` 同步到另一台伺服器）。

## Docker 部署

```bash
# 修改 docker-compose.yml 裡的 PANEL_ADMIN_USER / PANEL_PASSWORD（首次啟動建立管理員）
docker compose up -d
```

瀏覽器開啟 `http://<伺服器>:8088/panel/` 登入。資料（`panel.db`、建置產物）保存在 `./data` 目錄，升級映像不丟資料；首次啟動後可刪掉 compose 裡的密碼環境變數。登入 Cookie 帶 Secure 標記：透過 `http://localhost:8088` 存取沒問題，區域網路/公網存取建議在前面加一層 HTTPS 反向代理（如 Caddy / nginx）。

### config 表（panel.db）

| key | 說明 |
|---|---|
| `salt` / `pass_hash` | 管理員密碼（pbkdf2-sha256；與管理員帳號密碼同步，使用者名稱留空登入也可用） |
| `session_secret` | 登入工作階段簽章密鑰 |
| `path_prefix` | 面板路徑前綴，如 `/panel`（獨立網站可用空字串） |
| `domain` | 面板首頁展示訂閱連結用的域名 |
| `google_first_node` | 可選：Google 組預設出口節點名（留空不調整） |

修改範例：`sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"`（改完重啟面板生效）

### 從舊版 JSON 資料遷移

舊版本使用 JSON 檔案存資料時，可用 `python3 migrate_to_sqlite.py [目錄]` 一次性遷入 `panel.db`（含回讀驗證）。

## 聯絡

有問題可透過 Telegram 聯絡管理員：[@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram QR code](tg-qr.png)

（自行部署者可在 `admin.py` 中搜尋 `KIRBYOFPOPSTAR` 修改為自己的聯絡方式。）
