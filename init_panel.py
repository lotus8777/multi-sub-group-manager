#!/usr/bin/env python3
"""首次初始化：创建 panel.db（表结构 + 初始数据）并创建管理员账号（用户名 + 密码）。

用法：
  python3 init_panel.py [面板目录]                  # 交互式输入管理员用户名和密码
  PANEL_ADMIN_USER=alice PANEL_PASSWORD=xxx python3 init_panel.py   # 非交互（脚本/测试用）

已初始化（已有管理员密码或已有用户）时拒绝重复初始化（删掉 panel.db 后可重来）。
初始化后请按需修改 config 表里的 domain / path_prefix：
  sqlite3 panel.db "UPDATE config SET value='your.domain' WHERE key='domain';"
"""
import getpass
import hashlib
import os
import pathlib
import re
import secrets
import sys
from datetime import datetime, timezone

import panel_db

USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')


def main():
    root = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).parent
    panel_db.init_db(root)
    if panel_db.load_config(root).get('pass_hash') or _has_users(root):
        print('已初始化，拒绝重复初始化（删除 panel.db 后可重新初始化）')
        return 1
    username = (os.environ.get('PANEL_ADMIN_USER') or '').strip()
    if not username:
        username = input('设置管理员用户名 [admin]: ').strip() or 'admin'
    if not USERNAME_RE.match(username):
        print('用户名不合法：3-32 位字母、数字、_ . -')
        return 1
    pw = os.environ.get('PANEL_PASSWORD') or getpass.getpass('设置管理员密码: ')
    if not pw or len(pw) < 8:
        print('密码至少 8 位，已取消')
        return 1
    salt = secrets.token_hex(16)
    pw_hash = hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 100000).hex()
    cfg = {
        'salt': salt,
        'pass_hash': pw_hash,
        'session_secret': secrets.token_hex(32),
        'path_prefix': '/panel',
        'airport_token': secrets.token_urlsafe(16),
        'self_token': secrets.token_urlsafe(16),
        'domain': 'example.com',
        'google_first_node': '',
    }
    panel_db.save_config(root, cfg)
    created = datetime.now(timezone.utc).isoformat()
    user_salt = secrets.token_hex(8)
    user_hash = hashlib.pbkdf2_hmac('sha256', pw.encode(), user_salt.encode(), 100000).hex()
    if not panel_db.create_user(root, username, user_hash, created, salt=user_salt):
        print(f'创建管理员账号失败：用户名 {username} 已存在')
        return 1
    admin_email = os.environ.get('PANEL_ADMIN_EMAIL', '').strip()
    if admin_email:
        panel_db.set_user_email(root, username, admin_email, True)
    panel_db.init_db(root)  # 管理员已存在 → 种子化公共分组（初始数据）
    db = panel_db.db_path(root)
    db.chmod(0o600)
    print(f'初始化完成：{db}')
    print(f'管理员账号：{username}（用该用户名 + 密码登录；用户名留空 + 同一密码也可登录）')
    print('请修改 config 表里的 domain 为你的域名（面板首页订阅链接用），path_prefix 为面板路径前缀（独立站点可用空字符串）。')
    print('启动面板：python3 admin.py  （监听 127.0.0.1:8088，建议用 nginx 反代并加 HTTPS）')
    print('公共分组与内置规则已作为初始数据存入数据库，导入节点后可直接构建；其他用户可直接注册（需验证邮箱）。')
    return 0


def _has_users(root):
    try:
        import sqlite3
        with sqlite3.connect(panel_db.db_path(root)) as con:
            return bool(con.execute('SELECT 1 FROM users LIMIT 1').fetchone())
    except Exception:
        return False


if __name__ == '__main__':
    sys.exit(main())
