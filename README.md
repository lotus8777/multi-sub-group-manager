# MultiSubManager — 多订阅分组分流系统（ASP.NET Core Blazor Server）

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

一个轻量级的自托管多订阅融合与分流规则管理面板，基于 **.NET 10 + ASP.NET Core Blazor Server (InteractiveServer) + EF Core SQLite** 构建。把多个机场订阅（Clash 格式）与个人节点合并、清洗后，按自己的策略组和分流规则重新生成订阅，输出 **Clash / V2Ray / Shadowrocket** 三种格式。

> **在线站点**：[3x4y.us.ci](https://3x4y.us.ci/) / [sub.1x2y.uk](https://sub.1x2y.uk/)

## 核心功能

- **多用户隔离与注册码机制**：支持浏览器首次启动初始化向导（`/setup`）或环境变量 `PANEL_PASSWORD` 初始化管理员；普通用户凭管理员生成的注册码注册（支持 `/api/reg_codes/*` JSON 管理接口），第一个注册或初始化的用户自动成为管理员；每人数据完全隔离与独立订阅链接（`sub_token` 即凭证，下载文件名即用户名）。
- **认证与安全**：PBKDF2-SHA256（600,000 次迭代）、登录/注册 SVG 图形验证码、15 分钟防爆破速率限制、MailKit SMTP 邮箱验证与密码重置；支持可选接入外部统一认证（Orbital SSO）。
- **订阅源管理**：支持单个或批量导入（多种分隔符及 `名称: 链接` 格式）、启停、编辑策略组归属、一键拉取最新、SSRF 公网 IP 校验与机场快照查看（`/airport/{id}`）。
- **统一策略组模型**：建库时自动初始化 24 个公共策略组模板（自动选择 / 手动选择 / 专线自动选择 / 纯净专线 / Google / Meta / Claude / Apple / YouTube / Telegram / 漏网之鱼 / 故障转移 / 挖矿专用 / Rejected / 各国家自动选择等）及 71 条内置分流规则；公共分组在用户注册时自动复制，私有分组仅创建者可见。
- **机场节点与个人节点**：按来源 / 国家 / 关键词 / 状态筛选上游节点，支持单节点启停与策略组覆盖；支持粘贴 `vless://`、`vmess://`、`trojan://`、`ss://`、`hysteria2://`、`anytls://` 链接自动转为 Clash 节点。
- **分流规则与多格式输出**：内置规则（Google / Meta / Claude / Apple / AI / IP 敏感服务 / 挖矿 / 广告 / GEOIP 等，含 DustinWin/ruleset_geodata、MetaCubeX 与 HosheaPDNX 规则集）+ 个人规则；输出 **Clash (`merged.yaml`)**、**V2Ray Base64 (`v2ray.txt`)**、**Shadowrocket 原生规则 (`shadowrocket_rules.conf`)** 及节点列表；内置每 6 小时自动拉取构建后台服务，并保留 30 天构建日志详情。
- **现代化控制台 UI**：Bootstrap 5.3 + Bootstrap Icons，支持自动（按时间）/ 浅色 / 深色主题与中/英文实时切换、表格列排序、订阅二维码与客户端一键导入。

## 快速开始

### 本地运行（.NET 10 SDK）

```bash
dotnet run --project MultiSubManager
```

浏览器打开 `http://127.0.0.1:8088/`。若数据库尚无用户且未设置 `PANEL_PASSWORD`，系统会自动跳转到 `/setup` 初始化向导创建管理员账号。

### 发布独立二进制（Linux x64 示例）

```bash
dotnet publish MultiSubManager/MultiSubManager.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=false -o publish-linux-x64
```

### Docker 部署

```bash
# 通过环境变量提供管理员密码（至少 8 位强密码；首次启动自动创建管理员）
PANEL_PASSWORD='你的强密码' docker compose up -d
```

端口默认仅绑定 `127.0.0.1:8088`，持久化数据保存在 `./data` 目录（内含 `multisub.db`、`_subs`、`_rules`、`users_out` 等）。公网访问请在前面配置 HTTPS 反向代理（如 Nginx / Caddy）。

## 常用环境变量

| 变量 | 说明 | 默认值 |
|---|---|---|
| `ASPNETCORE_URLS` | 监听地址与端口 | `http://127.0.0.1:8088` |
| `PANEL_DATA_DIR` | 数据目录（SQLite 数据库与构建产物） | `./data` |
| `PANEL_PATH_PREFIX` | 面板路径前缀（如 `/panel`，独立域名留空） | `""` |
| `PANEL_ADMIN_USER` | 自动初始化管理员用户名 | `admin` |
| `PANEL_PASSWORD` | 自动初始化管理员密码（>= 8 位） | 空（走 `/setup` 向导） |
| `TRUSTED_PROXIES` | 逗号分隔的可信反向代理 IP（也可在面板「设置」中配置） | 空 |
| `AIRPORT_USERS_PUB` | 可选：将用户订阅产物同步写入的静态发布目录 | `{PANEL_DATA_DIR}/published/users` |
| `AUTH_VERIFY_URL` / `AUTH_PUBLIC_URL` | 可选：外部统一认证校验与跳转地址（同时设置后启用 SSO） | 空 |
| `SSO_RETURN_ORIGIN` / `SSO_COOKIE_DOMAIN` | 可选：SSO 回跳源站与 Cookie 域 | 空 / `.1x2y.uk` |
| `DOTNET_gcServer` | 内存敏感型小内存 VPS 建议设为 `0` | 运行时默认 |

## Nginx 反向代理（Blazor Server WebSocket）

由于面板交互基于 Blazor Server (`InteractiveServer` SignalR WebSocket)，反向代理需透传 `Upgrade` 与 `Connection` 头：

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

## 注册码管理接口（JSON，需管理员会话）

| 接口 | 说明 |
|---|---|
| `GET /api/reg_codes` | 列出全部注册码 |
| `POST /api/reg_codes/add` | 新增注册码（`code` 留空随机生成，`max_uses` 为 0 表示不限） |
| `POST /api/reg_codes/update` | 修改 `max_uses` 与 `note` |
| `POST /api/reg_codes/toggle` | 启用或停用（`enabled`） |
| `POST /api/reg_codes/delete` | 删除注册码 |

## 从旧版 Python (`panel.db`) 迁移

原有 Python 版本数据（已归档于 [`legacy-python`](../../tree/legacy-python) 标签）可使用内置 CLI 参数一键无损迁入新版 `multisub.db`（保留原有账号密码哈希、`sub_token`、订阅源、节点、策略组、规则、注册码与构建日志）：

```bash
PANEL_DATA_DIR=/opt/multi-sub-manager/data \
/opt/multi-sub-manager/MultiSubManager \
  --migrate-from /path/to/backup/panel.db \
  --source-root /opt/airport-handle
```

## 联系

有问题可通过 Telegram 联系管理员：[@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram 二维码](tg-qr.png)
