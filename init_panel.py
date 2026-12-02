#!/usr/bin/env python3
"""首次初始化：创建 panel.db（表结构）并写入 config（管理员密码、会话密钥、订阅 token）。

用法：
  python3 init_panel.py [面板目录]        # 交互式输入密码
  PANEL_PASSWORD=xxx python3 init_panel.py  # 非交互（脚本/测试用）

已存在 config 时拒绝重复初始化（删掉 panel.db 后可重来）。
初始化后请按需修改 config 表里的 domain / path_prefix：
  sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"
"""
import getpass
import hashlib
import os
import pathlib
import secrets
import sys

import panel_db


def main():
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).parent
    panel_db.init_db(root)
    if panel_db.load_config(root).get('pass_hash'):
        print('config 已存在，拒绝重复初始化（删除 panel.db 后可重新初始化）')
        return 1
    pw = os.environ.get('PANEL_PASSWORD') or getpass.getpass('设置管理员密码: ')
    if not pw:
        print('密码为空，已取消')
        return 1
    salt = secrets.token_hex(16)
    cfg = {
        'salt': salt,
        'pass_hash': hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000).hex(),
        'session_secret': secrets.token_hex(32),
        'path_prefix': '/panel',
        'airport_token': secrets.token_urlsafe(16),
        'self_token': secrets.token_urlsafe(16),
        'domain': 'example.com',
        'google_first_node': '',
    }
    panel_db.save_config(root, cfg)
    db = panel_db.db_path(root)
    db.chmod(0o600)
    print(f'初始化完成：{db}')
    print('请修改 config 表里的 domain 为你的域名（面板首页订阅链接用），path_prefix 为面板路径前缀（独立站点可用空字符串）。')
    print('启动面板：python3 admin.py  （监听 127.0.0.1:8088，建议用 nginx 反代并加 HTTPS）')
    print('首次登录：用户名留空 + 上面设置的密码（旧版管理员登录）；登录后到「注册码管理」生成注册码，')
    print('再注册第一个账号——第一个注册用户自动成为管理员，公共分组与内置规则已作为初始数据存入数据库，导入节点后可直接构建。')
    return 0


if __name__ == '__main__':
    sys.exit(main())
