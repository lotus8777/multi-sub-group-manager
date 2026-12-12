#!/usr/bin/env python3
"""SQLite storage for the airport panel (replaces the old JSON data files).

All panel data lives in <root>/panel.db:
  config          key/value (former admin_config.json)
  sources         subscription sources (former sources.json)
  single_nodes    user single nodes (former single_nodes.json)
  node_overrides  per-node overrides (former node_overrides.json)
  custom_rules    personal rules (former custom_rules.json)
  rule_overrides  builtin-rule target overrides (former rule_overrides.json)
  custom_groups   custom policy groups (former groups.json)
  fetch_meta      per-source last-fetch time/count (former fetch_meta.json)

Nested values (pgroups lists, clash proxy dicts) are stored as JSON text in
columns; NULL means "key absent" so the old absent-vs-empty semantics survive.
"""
import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

ADMIN_USER = 'admin'  # fallback only: the real admin is the first registered user


def get_admin_user(root):
    """管理员用户名：is_admin 标记的用户；无标记时取最早注册的；都没有时回退常量。"""
    try:
        init_db(root)
        with _conn(root) as con:
            row = con.execute('SELECT username FROM users WHERE is_admin = 1 AND is_anon = 0 LIMIT 1').fetchone()
            if row:
                return row[0]
            row = con.execute('SELECT username FROM users WHERE is_anon = 0 ORDER BY rowid LIMIT 1').fetchone()
            if row:
                return row[0]
    except Exception:
        pass
    return ADMIN_USER


def is_admin(root, username):
    """该用户是否为管理员（全系统只有一个）。"""
    if not username:
        return False
    try:
        init_db(root)
        with _conn(root) as con:
            row = con.execute('SELECT is_admin, is_anon FROM users WHERE username = ? COLLATE NOCASE',
                              (str(username),)).fetchone()
            if row:
                return bool(row[0]) and not bool(row[1])
    except Exception:
        pass
    return str(username) == get_admin_user(root)

DB_NAME = 'panel.db'

_SCHEMA = """
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS builtin_rules (
    key TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '',
    match TEXT NOT NULL DEFAULT '', default_target TEXT NOT NULL DEFAULT '',
    sort INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sources (
    owner TEXT NOT NULL DEFAULT 'admin', id TEXT, name TEXT, url TEXT, ai INTEGER,
    insecure INTEGER, enabled INTEGER, pgroups TEXT, sort INTEGER,
    PRIMARY KEY (owner, id));
CREATE TABLE IF NOT EXISTS single_nodes (
    owner TEXT NOT NULL DEFAULT 'admin', id TEXT, name TEXT, link TEXT, clash TEXT,
    enabled INTEGER, groups_json TEXT, pgroups TEXT, region TEXT, created TEXT,
    sort INTEGER, PRIMARY KEY (owner, id));
CREATE TABLE IF NOT EXISTS node_overrides (
    owner TEXT NOT NULL DEFAULT 'admin', id TEXT, enabled INTEGER, groups_json TEXT,
    pgroups TEXT, PRIMARY KEY (owner, id));
CREATE TABLE IF NOT EXISTS custom_rules (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL DEFAULT 'admin',
    type TEXT, value TEXT, target TEXT, enabled INTEGER, comment TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS rule_overrides (
    owner TEXT NOT NULL DEFAULT 'admin', key TEXT, target TEXT, enabled INTEGER,
    sort INTEGER, PRIMARY KEY (owner, key));
CREATE TABLE IF NOT EXISTS custom_groups (
    owner TEXT NOT NULL DEFAULT 'admin', name TEXT, type TEXT, interval INTEGER,
    tolerance INTEGER, url TEXT, sort INTEGER,
    visibility TEXT NOT NULL DEFAULT 'private', region TEXT NOT NULL DEFAULT '',
    prefix TEXT, include_country TEXT NOT NULL DEFAULT '', suffix TEXT,
    wide INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (owner, name));
CREATE TABLE IF NOT EXISTS fetch_meta (
    owner TEXT NOT NULL DEFAULT 'admin', sid TEXT, time TEXT, count INTEGER,
    ok INTEGER, error TEXT, last_ok_time TEXT, prev_count INTEGER,
    PRIMARY KEY (owner, sid));
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY COLLATE NOCASE, pw_hash TEXT, created TEXT,
    sub_token TEXT, is_admin INTEGER NOT NULL DEFAULT 0,
    email TEXT, email_verified INTEGER NOT NULL DEFAULT 0,
    is_anon INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS rate_state (
    key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0, lock_until INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS op_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL,
    actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT);
CREATE TABLE IF NOT EXISTS mail_tokens (
    token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, username TEXT NOT NULL,
    email TEXT, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS reg_codes (
    code TEXT PRIMARY KEY, max_uses INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
    note TEXT, created TEXT);
"""


def db_path(root):
    return Path(root) / DB_NAME


@contextmanager
def _conn(root):
    con = sqlite3.connect(str(db_path(root)), timeout=10)
    try:
        con.execute('PRAGMA journal_mode=WAL')
        con.execute('PRAGMA busy_timeout=5000')
        yield con
        con.commit()
    finally:
        con.close()


# tables that gained an owner column (multi-user isolation); existing rows
# belong to the admin account.
_OWNED_TABLES = {
    'sources': ('(owner TEXT NOT NULL DEFAULT \'admin\', id TEXT, name TEXT, url TEXT,'
                ' ai INTEGER, insecure INTEGER, enabled INTEGER, pgroups TEXT,'
                ' sort INTEGER, PRIMARY KEY (owner, id))',
                ['id', 'name', 'url', 'ai', 'insecure', 'enabled', 'pgroups', 'sort']),
    'single_nodes': ('(owner TEXT NOT NULL DEFAULT \'admin\', id TEXT, name TEXT,'
                     ' link TEXT, clash TEXT, enabled INTEGER, groups_json TEXT,'
                     ' pgroups TEXT, region TEXT, created TEXT, sort INTEGER,'
                     ' PRIMARY KEY (owner, id))',
                     ['id', 'name', 'link', 'clash', 'enabled', 'groups_json',
                      'pgroups', 'region', 'created', 'sort']),
    'node_overrides': ('(owner TEXT NOT NULL DEFAULT \'admin\', id TEXT,'
                       ' enabled INTEGER, groups_json TEXT, pgroups TEXT,'
                       ' PRIMARY KEY (owner, id))',
                       ['id', 'enabled', 'groups_json', 'pgroups']),
    'rule_overrides': ('(owner TEXT NOT NULL DEFAULT \'admin\', key TEXT,'
                       ' target TEXT, enabled INTEGER, sort INTEGER,'
                       ' PRIMARY KEY (owner, key))',
                       ['key', 'target', 'enabled', 'sort']),
    'custom_groups': ('(owner TEXT NOT NULL DEFAULT \'admin\', name TEXT, type TEXT,'
                      ' interval INTEGER, tolerance INTEGER, url TEXT, sort INTEGER,'
                      ' visibility TEXT NOT NULL DEFAULT \'private\', region TEXT NOT NULL DEFAULT \'\','
                      ' prefix TEXT, include_country TEXT NOT NULL DEFAULT \'\', suffix TEXT,'
                      ' wide INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (owner, name))',
                      ['name', 'type', 'interval', 'tolerance', 'url', 'sort']),
    'fetch_meta': ('(owner TEXT NOT NULL DEFAULT \'admin\', sid TEXT, time TEXT,'
                   ' count INTEGER, ok INTEGER, error TEXT, last_ok_time TEXT,'
                   ' prev_count INTEGER, PRIMARY KEY (owner, sid))',
                   ['sid', 'time', 'count', 'ok', 'error']),
}


def _table_cols(con, table):
    return [r[1] for r in con.execute(f'PRAGMA table_info({table})')]


def _migrate(con):
    for table, (ddl, cols) in _OWNED_TABLES.items():
        if 'owner' in _table_cols(con, table):
            continue
        col_list = ', '.join(cols)
        con.execute(f'CREATE TABLE {table}_new {ddl}')
        con.execute(f"INSERT INTO {table}_new (owner, {col_list})"
                    f" SELECT '{ADMIN_USER}', {col_list} FROM {table}")
        con.execute(f'DROP TABLE {table}')
        con.execute(f'ALTER TABLE {table}_new RENAME TO {table}')
    # custom_rules keeps its rowid PK; just add the column
    if 'owner' not in _table_cols(con, 'custom_rules'):
        con.execute("ALTER TABLE custom_rules ADD COLUMN owner TEXT NOT NULL DEFAULT 'admin'")
    # custom_groups: unified group model (visibility/region/prefix/...)
    _cg_cols = _table_cols(con, 'custom_groups')
    for _col, _ddl in (('visibility', "TEXT NOT NULL DEFAULT 'private'"),
                       ('region', "TEXT NOT NULL DEFAULT ''"),
                       ('prefix', 'TEXT'),
                       ('include_country', "TEXT NOT NULL DEFAULT ''"),
                       ('suffix', 'TEXT'),
                       ('wide', 'INTEGER NOT NULL DEFAULT 0')):
        if _col not in _cg_cols:
            con.execute(f'ALTER TABLE custom_groups ADD COLUMN {_col} {_ddl}')
    # custom_groups: editable ordering number （序号）, 1-based per owner
    if 'sort_order' not in _table_cols(con, 'custom_groups'):
        con.execute('ALTER TABLE custom_groups ADD COLUMN sort_order INTEGER')
    for (_own,) in con.execute('SELECT DISTINCT owner FROM custom_groups WHERE sort_order IS NULL').fetchall():
        _mx = con.execute('SELECT COALESCE(MAX(sort_order), 0) FROM custom_groups WHERE owner = ?', (_own,)).fetchone()[0]
        for (_rid,) in con.execute('SELECT rowid FROM custom_groups WHERE owner = ? AND sort_order IS NULL ORDER BY sort, rowid', (_own,)).fetchall():
            _mx += 1
            con.execute('UPDATE custom_groups SET sort_order = ? WHERE rowid = ?', (_mx, _rid))
    _fm_cols = _table_cols(con, 'fetch_meta')
    if 'last_ok_time' not in _fm_cols:
        con.execute('ALTER TABLE fetch_meta ADD COLUMN last_ok_time TEXT')
    if 'prev_count' not in _fm_cols:
        con.execute('ALTER TABLE fetch_meta ADD COLUMN prev_count INTEGER')
    con.execute('UPDATE fetch_meta SET last_ok_time = time WHERE ok = 1 AND last_ok_time IS NULL')
    # users: admin flag — the first registered user is the (only) admin
    if 'is_admin' not in _table_cols(con, 'users'):
        con.execute('ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0')
    # users: email for password reset (mail_tokens table comes from _SCHEMA)
    _u_cols = _table_cols(con, 'users')
    if 'email' not in _u_cols:
        con.execute('ALTER TABLE users ADD COLUMN email TEXT')
    if 'email_verified' not in _u_cols:
        con.execute('ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0')
    if not con.execute('SELECT 1 FROM users WHERE is_admin = 1').fetchone():
        first = con.execute('SELECT username FROM users ORDER BY rowid LIMIT 1').fetchone()
        if first:
            con.execute('UPDATE users SET is_admin = 1 WHERE username = ?', (first[0],))
    # users: per-user subscription token
    if 'sub_token' not in _table_cols(con, 'users'):
        con.execute('ALTER TABLE users ADD COLUMN sub_token TEXT')
    # users: session version (bumped on password change to kill old sessions)
    if 'salt' not in _table_cols(con, 'users'):
        con.execute('ALTER TABLE users ADD COLUMN salt TEXT')
    if 'session_ver' not in _table_cols(con, 'users'):
        con.execute('ALTER TABLE users ADD COLUMN session_ver INTEGER NOT NULL DEFAULT 0')
    # users: disabled flag (admin can suspend an account)
    if 'disabled' not in _table_cols(con, 'users'):
        con.execute('ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0')
    # users: anonymous access flag (ephemeral guest session, purged on close)
    if 'is_anon' not in _table_cols(con, 'users'):
        con.execute('ALTER TABLE users ADD COLUMN is_anon INTEGER NOT NULL DEFAULT 0')
    if not con.execute('SELECT 1 FROM users WHERE is_admin = 1 AND is_anon = 0').fetchone():
        first = con.execute('SELECT username FROM users WHERE is_anon = 0 ORDER BY rowid LIMIT 1').fetchone()
        if first:
            con.execute('UPDATE users SET is_admin = 1 WHERE username = ?', (first[0],))
    for (username,) in con.execute(
            'SELECT username FROM users WHERE sub_token IS NULL OR sub_token = \'\'').fetchall():
        con.execute('UPDATE users SET sub_token = ? WHERE username = ?',
                    (secrets.token_hex(16), username))


# ---- unified groups: public templates seeded once, copied to each user ----
# region: '' any / country code / 'OTHER' / 'ASIA' / 'NOT_HK' / 'NONE' (no node members)
# prefix/suffix: proxy names (groups or DIRECT/REJECT) prepended/appended
# include_country: '' / 'all' / 'no_hk' / 'asian' — insert emitted country groups
SEED_GROUPS = [
    {'name': '自动选择', 'type': 'url-test', 'interval': 180, 'tolerance': 25, 'include_country': 'no_hk', 'sort': 10},
    {'name': '专线自动选择', 'type': 'url-test', 'interval': 300, 'tolerance': 50, 'sort': 20},
    {'name': '纯净专线', 'type': 'select', 'prefix': ['专线自动选择', '故障转移'], 'sort': 30},
    {'name': 'Meta', 'type': 'select', 'prefix': ['专线自动选择', '故障转移'], 'sort': 40},
    {'name': 'Claude', 'type': 'select', 'prefix': ['专线自动选择', '故障转移'], 'sort': 50},
    {'name': 'Apple', 'type': 'select', 'prefix': ['专线自动选择', '故障转移'], 'sort': 60},
    {'name': 'Google', 'type': 'select', 'sort': 70},
    {'name': 'YouTube', 'type': 'select', 'prefix': ['自动选择', '漏网之鱼', '故障转移', 'DIRECT'], 'include_country': 'all', 'sort': 80},
    {'name': 'Telegram', 'type': 'select', 'prefix': ['自动选择', '漏网之鱼', '故障转移', 'DIRECT'], 'include_country': 'all', 'sort': 90},
    {'name': '漏网之鱼', 'type': 'select', 'prefix': ['自动选择', '故障转移', 'DIRECT'], 'include_country': 'all', 'sort': 100},
    {'name': '故障转移', 'type': 'fallback', 'interval': 300, 'suffix': ['DIRECT'], 'sort': 110},
    {'name': '挖矿专用', 'type': 'url-test', 'interval': 180, 'tolerance': 25, 'sort': 120},
    {'name': 'Rejected', 'type': 'select', 'region': 'NONE', 'prefix': ['REJECT', 'REJECT-DROP', 'DIRECT', '自动选择'], 'sort': 130},
] + [
    {'name': f'{c}自动选择', 'type': 'url-test', 'interval': 180, 'tolerance': 25,
     'region': c, 'wide': 1 if c == 'HK' else 0, 'sort': 200 + i}
    for i, c in enumerate(('US', 'JP', 'SG', 'TW', 'KR', 'HK', 'GB', 'IN', 'DE'))
] + [
    {'name': '其他国家自动选择', 'type': 'url-test', 'interval': 180, 'tolerance': 25, 'region': 'OTHER', 'sort': 290},
]


def _insert_group(con, owner, g):
    so = g.get('sort_order')
    if not isinstance(so, int) or so < 1:
        so = con.execute('SELECT COALESCE(MAX(sort_order), 0) + 1 FROM custom_groups WHERE owner = ?',
                         (owner,)).fetchone()[0]
    con.execute(
        'INSERT OR IGNORE INTO custom_groups (owner, name, type, interval, tolerance, url,'
        ' sort, visibility, region, prefix, include_country, suffix, wide, sort_order)'
        ' VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        (owner, g['name'], g.get('type', 'select'), g.get('interval'), g.get('tolerance'),
         g.get('url'), g.get('sort', 500), g.get('visibility', 'private'),
         g.get('region', ''), _jdump(g.get('prefix')), g.get('include_country', ''),
         _jdump(g.get('suffix')), 1 if g.get('wide') else 0, so))


def copy_public_groups(root, username):
    """把管理员的公共组模板复制一份到该用户名下（已有的同名组不覆盖）。"""
    init_db(root)
    admin_name = get_admin_user(root)
    with _conn(root) as con:
        rows = con.execute(
            'SELECT name, type, interval, tolerance, url, sort, region, prefix,'
            ' include_country, suffix, wide, sort_order FROM custom_groups'
            ' WHERE owner = ? AND visibility = ?', (admin_name, 'public')).fetchall()
        for name, gtype, interval, tolerance, url, sort, region, prefix, inc, suffix, wide, so in rows:
            _insert_group(con, username, {
                'name': name, 'type': gtype, 'interval': interval, 'tolerance': tolerance,
                'url': url, 'sort': sort, 'visibility': 'public', 'region': region or '',
                'prefix': _jload(prefix), 'include_country': inc or '',
                'suffix': _jload(suffix), 'wide': wide, 'sort_order': so})


def _admin_name(con):
    row = con.execute('SELECT username FROM users WHERE is_admin = 1 AND is_anon = 0 LIMIT 1').fetchone()
    if row:
        return row[0]
    row = con.execute('SELECT username FROM users WHERE is_anon = 0 ORDER BY rowid LIMIT 1').fetchone()
    return row[0] if row else None


def _seed_public_groups(con):
    admin_name = _admin_name(con)
    if not admin_name:
        return  # 还没有注册用户，等第一个用户（管理员）注册后再种子化
    flag = con.execute("SELECT value FROM config WHERE key = 'groups_v2_seeded'").fetchone()
    if not flag:
        n = con.execute('SELECT COUNT(*) FROM custom_groups WHERE owner = ? AND visibility = ?',
                        (admin_name, 'public')).fetchone()[0]
        if n == 0:
            for g in SEED_GROUPS:
                _insert_group(con, admin_name, {**g, 'visibility': 'public'})
        con.execute("INSERT OR REPLACE INTO config (key, value) VALUES ('groups_v2_seeded', '1')")
        users = [r[0] for r in con.execute('SELECT username FROM users').fetchall()]
        # copy templates to pre-existing users once (later deletions stick)
        rows = con.execute(
            'SELECT name, type, interval, tolerance, url, sort, region, prefix,'
            ' include_country, suffix, wide FROM custom_groups'
            ' WHERE owner = ? AND visibility = ?', (admin_name, 'public')).fetchall()
        for username in users:
            if username == admin_name:
                continue
            for name, gtype, interval, tolerance, url, sort, region, prefix, inc, suffix, wide in rows:
                _insert_group(con, username, {
                    'name': name, 'type': gtype, 'interval': interval, 'tolerance': tolerance,
                    'url': url, 'sort': sort, 'visibility': 'public', 'region': region or '',
                    'prefix': _jload(prefix), 'include_country': inc or '',
                    'suffix': _jload(suffix), 'wide': wide})


def _seed_builtin_rules(con):
    """内置分流规则定义作为初始数据存入 builtin_rules 表（只补缺失，已有行不覆盖）。"""
    try:
        from rule_overrides import OVERRIDABLE_RULES
    except Exception:
        return
    for i, e in enumerate(OVERRIDABLE_RULES):
        con.execute('INSERT OR IGNORE INTO builtin_rules (key, label, match, default_target, sort)'
                    ' VALUES (?, ?, ?, ?, ?)',
                    (e['key'], e.get('label', ''), e.get('match', ''), e.get('default', ''), i))
        con.execute('UPDATE builtin_rules SET label = ?, match = ?, sort = ? WHERE key = ?',
                    (e.get('label', ''), e.get('match', ''), i, e['key']))
    flag = con.execute("SELECT value FROM config WHERE key = 'builtin_rules_seeded'").fetchone()
    if not flag:
        # 一次性迁移：旧版 config.builtin_defaults（管理员改过的默认分组）并入表
        row = con.execute("SELECT value FROM config WHERE key = 'builtin_defaults'").fetchone()
        if row:
            try:
                d = json.loads(row[0] or '{}')
                if isinstance(d, dict):
                    for k, v in d.items():
                        con.execute('UPDATE builtin_rules SET default_target = ? WHERE key = ?',
                                    (str(v), str(k)))
            except Exception:
                pass
            con.execute("DELETE FROM config WHERE key = 'builtin_defaults'")
        con.execute("INSERT OR REPLACE INTO config (key, value) VALUES ('builtin_rules_seeded', '1')")


def init_db(root):
    with _conn(root) as con:
        con.executescript(_SCHEMA)
        _migrate(con)
        _seed_public_groups(con)
        _seed_builtin_rules(con)


def _jload(text):
    return json.loads(text) if text is not None else None


def _jdump(value):
    return json.dumps(value, ensure_ascii=False) if value is not None else None


# ---------------- config ----------------

def load_config(root):
    init_db(root)
    with _conn(root) as con:
        return {k: v for k, v in con.execute('SELECT key, value FROM config')}


def save_config(root, cfg):
    init_db(root)
    with _conn(root) as con:
        con.execute('DELETE FROM config')
        con.executemany('INSERT INTO config (key, value) VALUES (?, ?)',
                        [(str(k), str(v)) for k, v in cfg.items()])


def load_builtin_rules(root):
    """内置规则定义（DB 初始数据 builtin_rules 表；表为空时回退代码 OVERRIDABLE_RULES）。"""
    init_db(root)
    with _conn(root) as con:
        rows = con.execute('SELECT key, label, match, default_target FROM builtin_rules'
                           ' ORDER BY sort, key').fetchall()
    if rows:
        return [{'key': k, 'label': l, 'match': m, 'default': d} for k, l, m, d in rows]
    from rule_overrides import OVERRIDABLE_RULES
    return [dict(e) for e in OVERRIDABLE_RULES]


def load_builtin_defaults(root):
    """内置规则默认分组 {key: target}，存 builtin_rules 表。"""
    return {e['key']: e['default'] for e in load_builtin_rules(root) if e.get('default')}


def save_builtin_default(root, key, target):
    """设置内置规则默认分组；target 为空时恢复为代码初始默认值。"""
    init_db(root)
    if not target:
        from rule_overrides import OVERRIDABLE_RULES
        target = next((e['default'] for e in OVERRIDABLE_RULES if e['key'] == key), '')
    with _conn(root) as con:
        con.execute('UPDATE builtin_rules SET default_target = ? WHERE key = ?',
                    (str(target), str(key)))


# ---------------- sources ----------------

def load_sources_list(root, owner=None):
    init_db(root)
    out = []
    with _conn(root) as con:
        q = ('SELECT owner, id, name, url, ai, insecure, enabled, pgroups FROM sources')
        args = ()
        if owner is not None:
            q += ' WHERE owner = ?'
            args = (owner,)
        q += ' ORDER BY owner, sort, rowid'
        for own, sid, name, url, ai, insecure, enabled, pg in con.execute(q, args):
            rec = {'id': sid, 'name': name, 'url': url, 'ai': bool(ai),
                   'insecure': bool(insecure), 'enabled': bool(enabled), 'owner': own}
            if pg is not None:
                rec['pgroups'] = _jload(pg)
            out.append(rec)
    return out


def save_sources_list(root, items, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    seen = set()
    uniq = []
    for it in items:
        sid = str(it.get('id', ''))
        if sid in seen:
            continue
        seen.add(sid)
        uniq.append(it)
    items = uniq
    with _conn(root) as con:
        con.execute('DELETE FROM sources WHERE owner = ?', (owner,))
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO sources (owner, id, name, url, ai, insecure, enabled, pgroups, sort)'
                ' VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (owner, str(it.get('id', '')), str(it.get('name', '')), str(it.get('url', '')),
                 1 if it.get('ai') else 0, 1 if it.get('insecure') else 0,
                 1 if it.get('enabled', True) else 0,
                 _jdump(it['pgroups']) if 'pgroups' in it else None, i))


# ---------------- single nodes ----------------

def load_single_nodes_list(root, owner=None):
    init_db(root)
    out = []
    with _conn(root) as con:
        q = ('SELECT owner, id, name, link, clash, enabled, groups_json, pgroups, region, created'
             ' FROM single_nodes')
        args = ()
        if owner is not None:
            q += ' WHERE owner = ?'
            args = (owner,)
        q += ' ORDER BY owner, sort, rowid'
        for own, nid, name, link, clash, enabled, groups, pg, region, created in con.execute(q, args):
            rec = {'id': nid, 'name': name, 'link': link, 'clash': _jload(clash) or {},
                   'enabled': bool(enabled), 'owner': own}
            if groups is not None:
                rec['groups'] = _jload(groups)
            if pg is not None:
                rec['pgroups'] = _jload(pg)
            if region is not None:
                rec['region'] = region
            if created is not None:
                rec['created'] = created
            out.append(rec)
    return out


def save_single_nodes_list(root, items, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    with _conn(root) as con:
        con.execute('DELETE FROM single_nodes WHERE owner = ?', (owner,))
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO single_nodes (owner, id, name, link, clash, enabled, groups_json,'
                ' pgroups, region, created, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (owner, str(it.get('id', '')), str(it.get('name', '')), str(it.get('link', '')),
                 _jdump(it.get('clash') or {}), 1 if it.get('enabled', True) else 0,
                 _jdump(it['groups']) if 'groups' in it else None,
                 _jdump(it['pgroups']) if 'pgroups' in it else None,
                 it.get('region'), it.get('created'), i))


# ---------------- node overrides ----------------

def load_node_overrides(root, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    out = {}
    with _conn(root) as con:
        for nid, enabled, groups, pg in con.execute(
                'SELECT id, enabled, groups_json, pgroups FROM node_overrides'
                ' WHERE owner = ?', (owner,)):
            ov = {}
            if enabled is not None:
                ov['enabled'] = bool(enabled)
            if groups is not None:
                ov['groups'] = _jload(groups)
            if pg is not None:
                ov['pgroups'] = _jload(pg)
            if ov:
                out[nid] = ov
    return out


def save_node_overrides(root, items, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    with _conn(root) as con:
        con.execute('DELETE FROM node_overrides WHERE owner = ?', (owner,))
        for nid, ov in (items or {}).items():
            if not isinstance(ov, dict) or not ov:
                continue
            con.execute(
                'INSERT INTO node_overrides (owner, id, enabled, groups_json, pgroups)'
                ' VALUES (?, ?, ?, ?, ?)',
                (owner, str(nid),
                 (1 if ov['enabled'] else 0) if 'enabled' in ov else None,
                 _jdump(ov['groups']) if 'groups' in ov else None,
                 _jdump(ov['pgroups']) if 'pgroups' in ov else None))


# ---------------- custom rules ----------------

def load_custom_rules_list(root, owner=None):
    init_db(root)
    with _conn(root) as con:
        q = 'SELECT owner, type, value, target, enabled, comment FROM custom_rules'
        args = ()
        if owner is not None:
            q += ' WHERE owner = ?'
            args = (owner,)
        q += ' ORDER BY owner, sort, rowid'
        return [{'type': t, 'value': v, 'target': tg, 'enabled': bool(en), 'comment': c or '',
                 'owner': own}
                for own, t, v, tg, en, c in con.execute(q, args)]


def save_custom_rules_list(root, items, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    with _conn(root) as con:
        con.execute('DELETE FROM custom_rules WHERE owner = ?', (owner,))
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO custom_rules (owner, type, value, target, enabled, comment, sort)'
                ' VALUES (?, ?, ?, ?, ?, ?, ?)',
                (owner, str(it.get('type', '')), str(it.get('value', '')), str(it.get('target', '')),
                 1 if it.get('enabled', True) else 0, str(it.get('comment', '')), i))


# ---------------- rule overrides ----------------

def load_rule_overrides_list(root, owner=None):
    init_db(root)
    with _conn(root) as con:
        q = 'SELECT owner, key, target, enabled FROM rule_overrides'
        args = ()
        if owner is not None:
            q += ' WHERE owner = ?'
            args = (owner,)
        q += ' ORDER BY owner, sort, rowid'
        return [{'key': k, 'target': t, 'enabled': bool(en), 'owner': own}
                for own, k, t, en in con.execute(q, args)]


def save_rule_overrides_list(root, items, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    # 同 key 多条时后者生效（与 apply_overrides 的覆盖顺序一致），只保留最后一条
    last = {}
    for it in items:
        last[str(it.get('key', ''))] = it
    items = list(last.values())
    with _conn(root) as con:
        con.execute('DELETE FROM rule_overrides WHERE owner = ?', (owner,))
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO rule_overrides (owner, key, target, enabled, sort)'
                ' VALUES (?, ?, ?, ?, ?)',
                (owner, str(it.get('key', '')), str(it.get('target', '')),
                 1 if it.get('enabled', True) else 0, i))


# ---------------- custom groups ----------------

def load_custom_groups_list(root, owner=None):
    init_db(root)
    out = []
    with _conn(root) as con:
        q = ('SELECT owner, name, type, interval, tolerance, url, visibility, region,'
             ' prefix, include_country, suffix, wide, sort_order FROM custom_groups')
        args = ()
        if owner is not None:
            q += ' WHERE owner = ?'
            args = (owner,)
        q += ' ORDER BY owner, sort_order, rowid'
        for own, name, gtype, interval, tolerance, url, vis, region, prefix, inc, suffix, wide, so in con.execute(q, args):
            rec = {'name': name, 'type': gtype, 'interval': interval, 'tolerance': tolerance,
                   'owner': own, 'visibility': vis or 'private', 'region': region or '',
                   'prefix': _jload(prefix) or [], 'include_country': inc or '',
                   'suffix': _jload(suffix) or [], 'wide': bool(wide),
                   'sort_order': so if isinstance(so, int) else None}
            if url is not None:
                rec['url'] = url
            out.append(rec)
    return out


def save_custom_groups_list(root, items, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    seen = set()
    uniq = []
    for it in items:
        name = str(it.get('name', ''))
        if name in seen:
            continue
        seen.add(name)
        uniq.append(it)
    items = uniq
    with _conn(root) as con:
        con.execute('DELETE FROM custom_groups WHERE owner = ?', (owner,))
        _mx = 0
        for it in items:
            _so = it.get('sort_order')
            if isinstance(_so, int) and _so >= 1:
                _mx = max(_mx, _so)
        for i, it in enumerate(items):
            _so = it.get('sort_order')
            if not isinstance(_so, int) or _so < 1:
                _mx += 1
                _so = _mx
            con.execute(
                'INSERT INTO custom_groups (owner, name, type, interval, tolerance, url, sort,'
                ' visibility, region, prefix, include_country, suffix, wide, sort_order)'
                ' VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (owner, str(it.get('name', '')), str(it.get('type', 'select')),
                 it.get('interval'), it.get('tolerance'), it.get('url'), i,
                 str(it.get('visibility') or 'private'), str(it.get('region') or ''),
                 _jdump(it.get('prefix') or None), str(it.get('include_country') or ''),
                 _jdump(it.get('suffix') or None), 1 if it.get('wide') else 0, _so))


# ---------------- fetch meta ----------------

def load_fetch_meta(root, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    out = {}
    with _conn(root) as con:
        for sid, ts, count, ok, error, last_ok_time, prev_count in con.execute(
                'SELECT sid, time, count, ok, error, last_ok_time, prev_count FROM fetch_meta WHERE owner = ?',
                (owner,)):
            rec = {'time': ts, 'count': count, 'ok': bool(ok),
                   'last_ok_time': last_ok_time, 'prev_count': prev_count}
            if error is not None:
                rec['error'] = error
            out[sid] = rec
    return out


def save_fetch_meta(root, meta, owner=None):
    init_db(root)
    owner = owner or get_admin_user(root)
    with _conn(root) as con:
        con.execute('DELETE FROM fetch_meta WHERE owner = ?', (owner,))
        for sid, rec in (meta or {}).items():
            con.execute(
                'INSERT INTO fetch_meta (owner, sid, time, count, ok, error, last_ok_time, prev_count)'
                ' VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                (owner, str(sid), rec.get('time'), rec.get('count'),
                 1 if rec.get('ok') else 0, rec.get('error'),
                 rec.get('last_ok_time'), rec.get('prev_count')))


def record_fetch(root, sid, ok, count=None, error=None, owner=None):
    from datetime import datetime, timezone
    init_db(root)
    owner = owner or get_admin_user(root)
    now = datetime.now(timezone.utc).isoformat()
    with _conn(root) as con:
        if ok:
            row = con.execute(
                'SELECT count, prev_count FROM fetch_meta WHERE owner = ? AND sid = ?',
                (owner, str(sid))).fetchone()
            new_prev = None
            if row is not None:
                old_count, old_prev = row
                new_prev = old_count if old_count is not None else old_prev
            con.execute(
                'INSERT INTO fetch_meta (owner, sid, time, count, ok, error, last_ok_time, prev_count)'
                ' VALUES (?, ?, ?, ?, 1, NULL, ?, ?)'
                ' ON CONFLICT(owner, sid) DO UPDATE SET time=excluded.time,'
                ' count=excluded.count, ok=1, error=NULL,'
                ' last_ok_time=excluded.last_ok_time, prev_count=excluded.prev_count',
                (owner, str(sid), now, count, now, new_prev))
        else:
            con.execute(
                'INSERT INTO fetch_meta (owner, sid, time, count, ok, error, last_ok_time, prev_count)'
                ' VALUES (?, ?, ?, NULL, 0, ?, NULL, NULL)'
                ' ON CONFLICT(owner, sid) DO UPDATE SET time=excluded.time, ok=0,'
                ' error=excluded.error',
                (owner, str(sid), now, str(error)[:200]))


# ---------- users (registered accounts) ----------

def load_users_list(root):
    init_db(root)
    with _conn(root) as con:
        rows = con.execute('SELECT username, created, email, email_verified, is_admin, disabled FROM users WHERE is_anon = 0 ORDER BY username').fetchall()
    return [{'username': r[0], 'created': r[1], 'email': r[2] or '', 'email_verified': bool(r[3]),
             'is_admin': bool(r[4]), 'disabled': bool(r[5])} for r in rows]


def list_usernames(root, include_anon=False):
    init_db(root)
    with _conn(root) as con:
        if include_anon:
            return [r[0] for r in con.execute('SELECT username FROM users ORDER BY username')]
        return [r[0] for r in con.execute('SELECT username FROM users WHERE is_anon = 0 ORDER BY username')]


def user_exists(root, username):
    if not username:
        return False
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT 1 FROM users WHERE username = ? COLLATE NOCASE LIMIT 1',
                          (str(username),)).fetchone()
    return row is not None


def create_anon_user(root, username, created, sub_token=None):
    """Create an ephemeral anonymous user (never admin). Returns True on success."""
    init_db(root)
    with _conn(root) as con:
        try:
            con.execute(
                'INSERT INTO users (username, pw_hash, created, sub_token, is_admin, session_ver, salt, is_anon)'
                ' VALUES (?, ?, ?, ?, 0, ?, NULL, 1)',
                (str(username), '', created,
                 sub_token or secrets.token_hex(16),
                 secrets.randbelow(2 ** 31)))
        except sqlite3.IntegrityError:
            return False
    return True


def is_anon_user(root, username):
    if not username:
        return False
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT is_anon FROM users WHERE username = ? COLLATE NOCASE',
                          (str(username),)).fetchone()
    return bool(row[0]) if row else False


def list_anon_usernames(root):
    init_db(root)
    with _conn(root) as con:
        rows = con.execute('SELECT username FROM users WHERE is_anon = 1 ORDER BY created').fetchall()
    return [r[0] for r in rows]


def get_user_token(root, username):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT sub_token FROM users WHERE username = ?',
                          (str(username),)).fetchone()
    return row[0] if row else None


def get_user_by_token(root, token):
    if not token:
        return None
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT username FROM users WHERE sub_token = ?',
                          (str(token),)).fetchone()
    return row[0] if row else None


def reset_user_token(root, username):
    """Regenerate the user's subscription token; returns the new token (old links die)."""
    init_db(root)
    token = secrets.token_hex(16)
    with _conn(root) as con:
        con.execute('UPDATE users SET sub_token = ? WHERE username = ?', (token, str(username)))
    return token


def get_session_ver(root, username):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT session_ver FROM users WHERE username = ?',
                          (str(username),)).fetchone()
    return int(row[0]) if row and row[0] is not None else 0


def bump_session_ver(root, username):
    init_db(root)
    with _conn(root) as con:
        con.execute('UPDATE users SET session_ver = COALESCE(session_ver, 0) + 1 WHERE username = ?',
                    (str(username),))


def is_disabled(root, username):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT disabled FROM users WHERE username = ?',
                          (str(username),)).fetchone()
    return bool(row[0]) if row else False


def set_disabled(root, username, disabled):
    init_db(root)
    with _conn(root) as con:
        cur = con.execute('UPDATE users SET disabled = ? WHERE username = ?',
                          (1 if disabled else 0, str(username)))
    return cur.rowcount > 0


def get_user_created(root, username):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT created FROM users WHERE username = ?',
                          (str(username),)).fetchone()
    return row[0] if row else ''


def log_op(root, actor, action, detail=''):
    """Record an account-level operation (audit trail; survives account deletion)."""
    init_db(root)
    from datetime import datetime, timezone
    ts = datetime.now(timezone.utc).isoformat()
    with _conn(root) as con:
        con.execute('INSERT INTO op_log (time, actor, action, detail) VALUES (?, ?, ?, ?)',
                    (ts, str(actor), str(action), str(detail or '')))


def list_op_log(root, limit=200, category='all', query=''):
    init_db(root)
    clauses = []
    params = []
    if category == 'anon':
        clauses.append("(action LIKE 'anon_%' OR actor LIKE 'anon_%')")
    elif category == 'account':
        clauses.append("(action NOT LIKE 'anon_%' AND actor NOT LIKE 'anon_%')")
    q = str(query or '').strip()
    if q:
        like = f'%{q}%'
        clauses.append('(actor LIKE ? COLLATE NOCASE OR action LIKE ? COLLATE NOCASE OR detail LIKE ? COLLATE NOCASE)')
        params.extend([like, like, like])
    where = (' WHERE ' + ' AND '.join(clauses)) if clauses else ''
    params.append(max(1, min(1000, int(limit or 200))))
    with _conn(root) as con:
        rows = con.execute(
            f'SELECT id, time, actor, action, detail FROM op_log{where} ORDER BY id DESC LIMIT ?',
            tuple(params)).fetchall()
    return [{'id': r[0], 'time': r[1], 'actor': r[2], 'action': r[3], 'detail': r[4] or ''} for r in rows]


def rate_get(root, key):
    """登录/注册失败计数（持久化，重启不清空）。返回 (count, lock_until)。"""
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT count, lock_until FROM rate_state WHERE key = ?',
                          (str(key),)).fetchone()
    return (int(row[0]), int(row[1])) if row else (0, 0)


def rate_fail(root, key, limit=5, lock_secs=900):
    import time as _time
    init_db(root)
    now = int(_time.time())
    init_lock = now + lock_secs if limit <= 1 else 0
    init_cnt = 0 if limit <= 1 else 1
    with _conn(root) as con:
        con.execute('DELETE FROM rate_state WHERE lock_until > 0 AND lock_until <= ? AND count = 0', (now,))
        con.execute(
            'INSERT INTO rate_state (key, count, lock_until) VALUES (?, ?, ?)'
            ' ON CONFLICT(key) DO UPDATE SET'
            ' count = CASE WHEN (CASE WHEN rate_state.lock_until > 0 AND rate_state.lock_until <= ? THEN 0 ELSE rate_state.count END) + 1 >= ? THEN 0'
            '              ELSE (CASE WHEN rate_state.lock_until > 0 AND rate_state.lock_until <= ? THEN 0 ELSE rate_state.count END) + 1 END,'
            ' lock_until = CASE WHEN (CASE WHEN rate_state.lock_until > 0 AND rate_state.lock_until <= ? THEN 0 ELSE rate_state.count END) + 1 >= ? THEN ?'
            '                   WHEN rate_state.lock_until > 0 AND rate_state.lock_until <= ? THEN 0'
            '                   ELSE rate_state.lock_until END',
            (str(key), init_cnt, init_lock, now, limit, now, now, limit, now + lock_secs, now))
        row = con.execute('SELECT count, lock_until FROM rate_state WHERE key = ?', (str(key),)).fetchone()
    return (int(row[0]), int(row[1])) if row else (0, 0)


def rate_clear(root, key):
    init_db(root)
    with _conn(root) as con:
        con.execute('DELETE FROM rate_state WHERE key = ?', (str(key),))


def get_user_hash(root, username):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT pw_hash FROM users WHERE username = ?', (str(username),)).fetchone()
    return row[0] if row else None


def set_user_hash(root, username, pw_hash):
    init_db(root)
    with _conn(root) as con:
        con.execute('UPDATE users SET pw_hash = ? WHERE username = ?',
                    (pw_hash, str(username)))


def create_user(root, username, pw_hash, created, sub_token=None, salt=None):
    """Returns True if created, False if the username already exists."""
    init_db(root)
    with _conn(root) as con:
        try:
            first = not con.execute('SELECT 1 FROM users WHERE is_anon = 0 LIMIT 1').fetchone()
            con.execute('INSERT INTO users (username, pw_hash, created, sub_token, is_admin, session_ver, salt)'
                        ' VALUES (?, ?, ?, ?, ?, ?, ?)',
                        (str(username), pw_hash, created,
                         sub_token or secrets.token_hex(16), 1 if first else 0,
                         secrets.randbelow(2 ** 31), salt))
        except sqlite3.IntegrityError:
            return False
    return True


def delete_user(root, username):
    init_db(root)
    with _conn(root) as con:
        cur = con.execute('DELETE FROM users WHERE username = ?', (str(username),))
        con.execute('DELETE FROM mail_tokens WHERE username = ?', (str(username),))
    return cur.rowcount > 0


def get_user_salt(root, username):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT salt FROM users WHERE username = ?',
                          (str(username),)).fetchone()
    return row[0] if row and row[0] else None


def set_user_password(root, username, pw_hash, salt):
    init_db(root)
    with _conn(root) as con:
        con.execute('UPDATE users SET pw_hash = ?, salt = ? WHERE username = ?',
                    (pw_hash, salt, str(username)))


def set_user_email(root, username, email, verified):
    init_db(root)
    with _conn(root) as con:
        con.execute('UPDATE users SET email = ?, email_verified = ? WHERE username = ?',
                    (str(email), 1 if verified else 0, str(username)))


def get_username_by_email(root, email):
    """按邮箱（不分大小写）查用户名，未找到返回 None。邮箱在注册/绑定时已保证唯一。"""
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT username FROM users WHERE email = ? COLLATE NOCASE',
                          (str(email),)).fetchone()
    return row[0] if row else None


def get_user_email(root, username):
    """Returns (email, verified); email is None when unset."""
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT email, email_verified FROM users WHERE username = ?',
                          (str(username),)).fetchone()
    if not row:
        return None, False
    return row[0], bool(row[1])


def get_user_by_email(root, email):
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT username FROM users WHERE email = ? COLLATE NOCASE',
                          (str(email),)).fetchone()
    return row[0] if row else None


def _token_hash(raw):
    return hashlib.sha256(str(raw).encode()).hexdigest()


def create_mail_token(root, kind, username, email, ttl_seconds):
    """Create a one-time mail token (kind: 'reset' / 'verify'); returns the raw token."""
    init_db(root)
    raw = secrets.token_urlsafe(32)
    with _conn(root) as con:
        con.execute('DELETE FROM mail_tokens WHERE expires < ?', (int(time.time()),))
        con.execute('INSERT INTO mail_tokens (token_hash, kind, username, email, expires, used)'
                    ' VALUES (?, ?, ?, ?, ?, 0)',
                    (_token_hash(raw), str(kind), str(username), str(email or ''),
                     int(time.time()) + int(ttl_seconds)))
    return raw


def peek_mail_token(root, kind, raw):
    """Validate a token without consuming it; returns (username, email) or None."""
    if not raw:
        return None
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT username, email, expires, used FROM mail_tokens'
                          ' WHERE token_hash = ? AND kind = ?',
                          (_token_hash(raw), str(kind))).fetchone()
    if not row or row[3] or int(row[2]) < time.time():
        return None
    return row[0], row[1]


def consume_mail_token(root, kind, raw):
    """Validate and atomically consume a token (also invalidates the user's other tokens of this kind)."""
    if not raw:
        return None
    init_db(root)
    th = _token_hash(raw)
    now = int(time.time())
    with _conn(root) as con:
        cur = con.execute('UPDATE mail_tokens SET used = 1'
                          ' WHERE token_hash = ? AND kind = ? AND used = 0 AND expires >= ?',
                          (th, str(kind), now))
        if cur.rowcount != 1:
            return None
        row = con.execute('SELECT username, email FROM mail_tokens'
                          ' WHERE token_hash = ? AND kind = ?',
                          (th, str(kind))).fetchone()
        if not row:
            return None
        con.execute('UPDATE mail_tokens SET used = 1 WHERE kind = ? AND username = ?',
                    (str(kind), row[0]))
    return row[0], row[1]


def delete_user_data(root, username):
    """删除某用户的全部面板数据（订阅源/节点/规则/分组/拉取记录）。"""
    init_db(root)
    with _conn(root) as con:
        for table in ('sources', 'single_nodes', 'node_overrides', 'custom_rules',
                      'rule_overrides', 'custom_groups', 'fetch_meta'):
            con.execute(f'DELETE FROM {table} WHERE owner = ?', (str(username),))


# ---------- registration codes ----------

def load_reg_codes_list(root):
    init_db(root)
    with _conn(root) as con:
        rows = con.execute(
            'SELECT code, max_uses, used, enabled, note, created FROM reg_codes'
            ' ORDER BY created, code').fetchall()
    return [{'code': r[0], 'max_uses': r[1], 'used': r[2], 'enabled': bool(r[3]),
             'note': r[4] or '', 'created': r[5]} for r in rows]


def add_reg_code(root, code, max_uses, note, created):
    """Returns True if added, False if the code already exists."""
    init_db(root)
    with _conn(root) as con:
        try:
            con.execute('INSERT INTO reg_codes (code, max_uses, used, enabled, note, created)'
                        ' VALUES (?, ?, 0, 1, ?, ?)',
                        (str(code), int(max_uses or 0), str(note or ''), created))
        except sqlite3.IntegrityError:
            return False
    return True


def update_reg_code(root, code, max_uses, note):
    init_db(root)
    with _conn(root) as con:
        cur = con.execute('UPDATE reg_codes SET max_uses = ?, note = ? WHERE code = ?',
                          (int(max_uses or 0), str(note or ''), str(code)))
    return cur.rowcount > 0


def set_reg_code_enabled(root, code, enabled):
    init_db(root)
    with _conn(root) as con:
        cur = con.execute('UPDATE reg_codes SET enabled = ? WHERE code = ?',
                          (1 if enabled else 0, str(code)))
    return cur.rowcount > 0


def delete_reg_code(root, code):
    init_db(root)
    with _conn(root) as con:
        cur = con.execute('DELETE FROM reg_codes WHERE code = ?', (str(code),))
    return cur.rowcount > 0


def check_reg_code(root, code):
    """注册码是否可用：存在、已启用、且未用完（max_uses=0 表示不限）。"""
    if not code:
        return False
    init_db(root)
    with _conn(root) as con:
        row = con.execute('SELECT max_uses, used, enabled FROM reg_codes WHERE code = ?',
                          (str(code),)).fetchone()
    if not row:
        return False
    max_uses, used, enabled = row
    return bool(enabled) and (not max_uses or used < max_uses)


def use_reg_code(root, code):
    """消耗一次注册码（原子更新）；成功返回 True。"""
    init_db(root)
    with _conn(root) as con:
        cur = con.execute(
            'UPDATE reg_codes SET used = used + 1 WHERE code = ? AND enabled = 1'
            ' AND (max_uses = 0 OR used < max_uses)', (str(code),))
    return cur.rowcount > 0


def any_reg_code_open(root):
    """是否存在可用的注册码（决定注册页是否开放）。"""
    init_db(root)
    with _conn(root) as con:
        row = con.execute(
            'SELECT 1 FROM reg_codes WHERE enabled = 1 AND (max_uses = 0 OR used < max_uses)'
            ' LIMIT 1').fetchone()
    return row is not None
