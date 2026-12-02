# Airport Handle — 机场订阅融合与分流规则管理面板

一个轻量级的自托管面板：把多个机场订阅（Clash 格式）拉取、合并、清洗后，按自己的策略组和分流规则重新生成订阅，输出 **Clash / V2Ray / Shadowrocket** 三种格式。纯 Python 标准库 + PyYAML，数据存 SQLite（`panel.db`），无框架依赖。

## 功能

- **多订阅源管理**：添加/启停/编辑订阅源，一键拉取最新（记录最后拉取时间与节点数）
- **机场自带分组查看**：按机场原始 proxy-groups 展示全部节点（可折叠、筛选、排序）
- **策略组管理**：11 个内置组（自动选择 / 专线自动选择 / 纯净专线 / Google / Meta / Claude / Apple / YouTube / Telegram / 漏网之鱼 / 故障转移）+ 自定义组（select / url-test / fallback）；每个订阅源、每个节点可单独指定加入哪些组
- **节点管理**：按来源/国家/关键词/状态筛选上游节点，单节点启停与分组覆盖
- **单节点**：粘贴 V2Ray 链接（vless/vmess/trojan/ss/hysteria2/anytls）自动转 Clash 节点
- **分流规则**：内置规则（Google/Meta/Claude/Apple/AI/挖矿/广告/GEOIP 等）+ 个人规则 + 内置规则目标覆盖
- **国家分组**：US/JP/SG/TW/KR/HK/GB/IN/DE 自动选择组
- **Shadowrocket**：生成原生 .conf（策略组 + 规则）与节点包
- **主题**：黑/白/自动（按时间）切换，Bootstrap 5.3 界面

## 快速开始

```bash
pip install -r requirements.txt
python3 init_panel.py        # 创建 panel.db 并设置管理员密码（生成随机 token/密钥）
python3 admin.py             # 监听 127.0.0.1:8088
```

浏览器打开 `http://127.0.0.1:8088/panel/` 登录（路径前缀由 config 表 `path_prefix` 决定，默认 `/panel`）。

> 面板只监听本机，建议用 nginx 反向代理并启用 HTTPS；订阅文件由你自己的静态服务对外提供。

### config 表（panel.db）

| key | 说明 |
|---|---|
| `salt` / `pass_hash` | 管理员密码（pbkdf2-sha256） |
| `session_secret` | 登录会话签名密钥 |
| `path_prefix` | 面板路径前缀，如 `/panel` |
| `airport_token` / `self_token` | 订阅链接里的随机 token（自行拼接到你的订阅 URL 规则里） |
| `domain` | 面板首页展示订阅链接用的域名 |
| `google_first_node` | 可选：Google 组默认出口节点名（留空不调整） |

修改示例：`sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"`

## 构建与发布

```bash
python3 build_configs.py --force   # 拉取全部订阅 → 生成 merged_full_*.yaml / shadowrocket_*
python3 publish.py --force         # 构建 + 拷贝到发布目录（AIRPORT_PUB，默认 ./published）
```

`publish.py` 可选通过 scp 同步到另一台服务器（环境变量 `SYNC_HOST` 等，见文件头注释；默认不同步）。

定时自动发布示例（systemd timer 每 6 小时）：

```ini
# /etc/systemd/system/airport-handle.service
[Unit]
Description=Airport subscription publish
[Service]
Type=oneshot
WorkingDirectory=/opt/airport-handle
ExecStart=/usr/bin/python3 /opt/airport-handle/publish.py --force

# /etc/systemd/system/airport-handle.timer
[Unit]
Description=Run airport publish every 6 hours
[Timer]
OnBootSec=5min
OnUnitActiveSec=6h
Persistent=true
[Install]
WantedBy=timers.target
```

面板服务示例：

```ini
# /etc/systemd/system/airport-admin.service
[Unit]
Description=Airport panel admin
After=network.target
[Service]
WorkingDirectory=/opt/airport-handle
ExecStart=/usr/bin/python3 /opt/airport-handle/admin.py
Restart=on-failure
[Install]
WantedBy=multi-user.target
```

nginx 反代示例（面板 + 订阅文件）：

```nginx
location /panel/ {
    proxy_pass http://127.0.0.1:8088/;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}
location /sub/<airport_token>/clash {
    alias /opt/airport-handle/published/merged.yaml;
}
location /sub/<airport_token>/v2ray {
    alias /opt/airport-handle/published/v2ray.txt;
}
location /sub/<airport_token>/sr/rules {
    alias /opt/airport-handle/published/shadowrocket_rules.conf;
}
```

## 文件说明

| 文件 | 作用 |
|---|---|
| `admin.py` | 面板 Web 服务（登录、订阅源/节点/规则/分组管理、机场分组查看页） |
| `build_configs.py` | 拉取订阅快照、合并清洗、生成 Clash/Shadowrocket 配置 |
| `node_loader.py` | 上游节点加载与覆盖逻辑（面板与构建共用） |
| `panel_db.py` | SQLite 存储层（全部数据在 `panel.db`） |
| `rule_overrides.py` | 内置分流规则数据（域名/IP 段） |
| `v2link.py` | V2Ray 链接解析 → Clash 节点 |
| `publish.py` | 构建 + 发布到静态目录（可选同步到另一台服务器） |
| `init_panel.py` | 首次初始化（建表 + 写 config） |
| `migrate_to_sqlite.py` | 旧版 JSON 数据文件 → SQLite 一次性迁移（老用户用） |

运行时数据（不入库）：`panel.db`、`_subs/`（订阅快照）、`merged_*.yaml`、`shadowrocket_*`、`published/`。

## 数据库表结构

`panel_db.py` 里的 `_SCHEMA` 即全部表结构：`config`、`sources`、`single_nodes`、`node_overrides`、`custom_rules`、`rule_overrides`、`custom_groups`、`fetch_meta`。嵌套值（pgroups 列表、clash 节点 dict）以 JSON 文本存列，NULL 表示「未设置」。

## 安全说明

- 面板带登录验证与失败锁定；请务必放在 HTTPS 后面，不要把 8088 直接暴露公网。
- `panel.db` 含订阅地址与 token，文件权限保持 600，不要提交到任何仓库。
- 订阅链接里的 token 相当于密码，泄露后请更换（改 config 表对应 key）。

## License

MIT
