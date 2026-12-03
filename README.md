# 多订阅分组管理 — 多订阅融合与分流规则管理面板

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md)

一个轻量级的自托管面板：把多个订阅（Clash 格式）拉取、合并、清洗后，按自己的策略组和分流规则重新生成订阅，输出 **Clash / V2Ray / Shadowrocket** 三种格式。纯 Python 标准库 + PyYAML，全部数据存 SQLite（`panel.db`），无框架依赖。

## 功能

- **多用户**：注册码注册（管理员在面板里生成/管理注册码），第一个注册用户自动成为管理员；每个用户的数据（订阅源、节点、分组、规则）完全隔离，管理员可查看全部但不能修改他人数据；每人独立的订阅链接（token 即凭证），下载文件名即用户名；邮箱验证与忘记密码邮件重置（管理员在「账号管理」配置 SMTP，如 Brevo）
- **订阅源管理**：添加/启停/编辑订阅源，一键拉取最新（记录最后拉取时间与节点数）；订阅自带分组查看页
- **统一分组模型**：所有分组都是数据库记录，可编辑；公共分组是模板（新用户注册时自动复制一份），私有分组只有创建人可见；每个订阅源、每个节点可单独指定加入哪些组；国家分组在界面上合并显示为一个「国家分组」
- **初始数据**：23 个公共分组（自动选择 / Google / Meta / Claude / Apple / YouTube / Telegram / 故障转移 / 挖矿专用 / 国家分组等）与 50 条内置分流规则在建库时自动存入数据库，导入节点后可直接构建
- **节点管理**：按来源/国家/关键词/状态筛选上游节点，单节点启停与分组覆盖
- **单节点**：粘贴 V2Ray 链接（vless/vmess/trojan/ss/hysteria2/anytls）自动转 Clash 节点
- **分流规则**：内置规则（Google/Meta/Claude/Apple/AI/挖矿/广告/GEOIP 等，含 Loyalsoldier 与 HosheaPDNX 规则集）+ 个人规则；内置规则的目标分组可按用户覆盖，管理员可改默认分组（均存数据库）
- **Shadowrocket**：生成原生 .conf（策略组 + 规则）与节点包
- **构建日志**：按日期分组的构建记录（手动/自动）+ 详情，保留 30 天
- **界面**：Bootstrap 5.3，黑/白/自动（按时间）主题，中/英文切换（按浏览器语言自动选择），表格列可排序；主页带常用客户端推荐
- **Geodata**：生成的 Clash 配置带 `geo-auto-update`，客户端自动更新 GeoIP/GeoSite 数据

## 快速开始

```bash
pip install -r requirements.txt
python3 init_panel.py        # 创建 panel.db，设置管理员用户名和密码（生成随机 token/密钥）
python3 admin.py             # 监听 127.0.0.1:8088
```

浏览器打开 `http://127.0.0.1:8088/panel/`（路径前缀由 config 表 `path_prefix` 决定，默认 `/panel`，独立站点可设为空字符串），用初始化时设置的管理员用户名和密码登录。公共分组与内置规则已作为初始数据存入数据库，添加订阅源或单节点后点「立即构建并发布订阅」即可；其他用户由管理员到「注册码管理」生成注册码后自行注册。

> 面板默认只监听本机（可用环境变量 `PANEL_BIND` / `PANEL_PORT` 改监听地址与端口），建议用 nginx 反向代理并启用 HTTPS。订阅由面板按用户 token 直接提供（`/sub/<token>/clash|v2ray|sr/rules`），也可运行 `publish.py` 把构建结果发布到静态目录（环境变量 `AIRPORT_PUB` / `AIRPORT_USERS_PUB`，可选 `SYNC_HOST` 同步到另一台服务器）。

## Docker 部署

```bash
# 修改 docker-compose.yml 里的 PANEL_ADMIN_USER / PANEL_PASSWORD（首次启动创建管理员）
docker compose up -d
```

浏览器打开 `http://<服务器>:8088/panel/` 登录。数据（`panel.db`、构建产物）保存在 `./data` 目录，升级镜像不丢数据；首次启动后可删掉 compose 里的密码环境变量。登录 Cookie 带 Secure 标记：通过 `http://localhost:8088` 访问没问题，局域网/公网访问建议在前面加一层 HTTPS 反向代理（如 Caddy / nginx）。

### config 表（panel.db）

| key | 说明 |
|---|---|
| `salt` / `pass_hash` | 管理员密码（pbkdf2-sha256；与管理员账号密码同步，用户名留空登录也可用） |
| `session_secret` | 登录会话签名密钥 |
| `path_prefix` | 面板路径前缀，如 `/panel`（独立站点可用空字符串） |
| `domain` | 面板首页展示订阅链接用的域名 |
| `google_first_node` | 可选：Google 组默认出口节点名（留空不调整） |

修改示例：`sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"`（改完重启面板生效）

### 从旧版 JSON 数据迁移

旧版本使用 JSON 文件存数据时，可用 `python3 migrate_to_sqlite.py [目录]` 一次性迁入 `panel.db`（含回读校验）。

## 联系

有问题可通过 Telegram 联系管理员：[@KIRBYOFPOPSTAR](https://t.me/KIRBYOFPOPSTAR)

![Telegram 二维码](tg-qr.png)

（自行部署者可在 `admin.py` 中搜索 `KIRBYOFPOPSTAR` 修改为自己的联系方式。）
