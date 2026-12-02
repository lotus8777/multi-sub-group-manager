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
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DB_NAME = 'panel.db'

_SCHEMA = """
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY, name TEXT, url TEXT, ai INTEGER, insecure INTEGER,
    enabled INTEGER, pgroups TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS single_nodes (
    id TEXT PRIMARY KEY, name TEXT, link TEXT, clash TEXT, enabled INTEGER,
    groups_json TEXT, pgroups TEXT, region TEXT, created TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS node_overrides (
    id TEXT PRIMARY KEY, enabled INTEGER, groups_json TEXT, pgroups TEXT);
CREATE TABLE IF NOT EXISTS custom_rules (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, value TEXT,
    target TEXT, enabled INTEGER, comment TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS rule_overrides (
    key TEXT PRIMARY KEY, target TEXT, enabled INTEGER, sort INTEGER);
CREATE TABLE IF NOT EXISTS custom_groups (
    name TEXT PRIMARY KEY, type TEXT, interval INTEGER, tolerance INTEGER,
    url TEXT, sort INTEGER);
CREATE TABLE IF NOT EXISTS fetch_meta (
    sid TEXT PRIMARY KEY, time TEXT, count INTEGER, ok INTEGER, error TEXT);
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


def init_db(root):
    with _conn(root) as con:
        con.executescript(_SCHEMA)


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


# ---------------- sources ----------------

def load_sources_list(root):
    init_db(root)
    out = []
    with _conn(root) as con:
        rows = con.execute(
            'SELECT id, name, url, ai, insecure, enabled, pgroups FROM sources ORDER BY sort, rowid')
        for sid, name, url, ai, insecure, enabled, pg in rows:
            rec = {'id': sid, 'name': name, 'url': url, 'ai': bool(ai),
                   'insecure': bool(insecure), 'enabled': bool(enabled)}
            if pg is not None:
                rec['pgroups'] = _jload(pg)
            out.append(rec)
    return out


def save_sources_list(root, items):
    init_db(root)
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
        con.execute('DELETE FROM sources')
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO sources (id, name, url, ai, insecure, enabled, pgroups, sort)'
                ' VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                (str(it.get('id', '')), str(it.get('name', '')), str(it.get('url', '')),
                 1 if it.get('ai') else 0, 1 if it.get('insecure') else 0,
                 1 if it.get('enabled', True) else 0,
                 _jdump(it['pgroups']) if 'pgroups' in it else None, i))


# ---------------- single nodes ----------------

def load_single_nodes_list(root):
    init_db(root)
    out = []
    with _conn(root) as con:
        rows = con.execute(
            'SELECT id, name, link, clash, enabled, groups_json, pgroups, region, created'
            ' FROM single_nodes ORDER BY sort, rowid')
        for nid, name, link, clash, enabled, groups, pg, region, created in rows:
            rec = {'id': nid, 'name': name, 'link': link, 'clash': _jload(clash) or {},
                   'enabled': bool(enabled)}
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


def save_single_nodes_list(root, items):
    init_db(root)
    with _conn(root) as con:
        con.execute('DELETE FROM single_nodes')
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO single_nodes (id, name, link, clash, enabled, groups_json,'
                ' pgroups, region, created, sort) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (str(it.get('id', '')), str(it.get('name', '')), str(it.get('link', '')),
                 _jdump(it.get('clash') or {}), 1 if it.get('enabled', True) else 0,
                 _jdump(it['groups']) if 'groups' in it else None,
                 _jdump(it['pgroups']) if 'pgroups' in it else None,
                 it.get('region'), it.get('created'), i))


# ---------------- node overrides ----------------

def load_node_overrides(root):
    init_db(root)
    out = {}
    with _conn(root) as con:
        for nid, enabled, groups, pg in con.execute(
                'SELECT id, enabled, groups_json, pgroups FROM node_overrides'):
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


def save_node_overrides(root, items):
    init_db(root)
    with _conn(root) as con:
        con.execute('DELETE FROM node_overrides')
        for nid, ov in (items or {}).items():
            if not isinstance(ov, dict) or not ov:
                continue
            con.execute(
                'INSERT INTO node_overrides (id, enabled, groups_json, pgroups)'
                ' VALUES (?, ?, ?, ?)',
                (str(nid),
                 (1 if ov['enabled'] else 0) if 'enabled' in ov else None,
                 _jdump(ov['groups']) if 'groups' in ov else None,
                 _jdump(ov['pgroups']) if 'pgroups' in ov else None))


# ---------------- custom rules ----------------

def load_custom_rules_list(root):
    init_db(root)
    with _conn(root) as con:
        return [{'type': t, 'value': v, 'target': tg, 'enabled': bool(en), 'comment': c or ''}
                for t, v, tg, en, c in con.execute(
                    'SELECT type, value, target, enabled, comment FROM custom_rules'
                    ' ORDER BY sort, rowid')]


def save_custom_rules_list(root, items):
    init_db(root)
    with _conn(root) as con:
        con.execute('DELETE FROM custom_rules')
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO custom_rules (type, value, target, enabled, comment, sort)'
                ' VALUES (?, ?, ?, ?, ?, ?)',
                (str(it.get('type', '')), str(it.get('value', '')), str(it.get('target', '')),
                 1 if it.get('enabled', True) else 0, str(it.get('comment', '')), i))


# ---------------- rule overrides ----------------

def load_rule_overrides_list(root):
    init_db(root)
    with _conn(root) as con:
        return [{'key': k, 'target': t, 'enabled': bool(en)}
                for k, t, en in con.execute(
                    'SELECT key, target, enabled FROM rule_overrides ORDER BY sort, rowid')]


def save_rule_overrides_list(root, items):
    init_db(root)
    # 同 key 多条时后者生效（与 apply_overrides 的覆盖顺序一致），只保留最后一条
    last = {}
    for it in items:
        last[str(it.get('key', ''))] = it
    items = list(last.values())
    with _conn(root) as con:
        con.execute('DELETE FROM rule_overrides')
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO rule_overrides (key, target, enabled, sort) VALUES (?, ?, ?, ?)',
                (str(it.get('key', '')), str(it.get('target', '')),
                 1 if it.get('enabled', True) else 0, i))


# ---------------- custom groups ----------------

def load_custom_groups_list(root):
    init_db(root)
    out = []
    with _conn(root) as con:
        for name, gtype, interval, tolerance, url in con.execute(
                'SELECT name, type, interval, tolerance, url FROM custom_groups'
                ' ORDER BY sort, rowid'):
            rec = {'name': name, 'type': gtype, 'interval': interval, 'tolerance': tolerance}
            if url is not None:
                rec['url'] = url
            out.append(rec)
    return out


def save_custom_groups_list(root, items):
    init_db(root)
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
        con.execute('DELETE FROM custom_groups')
        for i, it in enumerate(items):
            con.execute(
                'INSERT INTO custom_groups (name, type, interval, tolerance, url, sort)'
                ' VALUES (?, ?, ?, ?, ?, ?)',
                (str(it.get('name', '')), str(it.get('type', 'select')),
                 it.get('interval'), it.get('tolerance'), it.get('url'), i))


# ---------------- fetch meta ----------------

def load_fetch_meta(root):
    init_db(root)
    out = {}
    with _conn(root) as con:
        for sid, ts, count, ok, error in con.execute(
                'SELECT sid, time, count, ok, error FROM fetch_meta'):
            rec = {'time': ts, 'count': count, 'ok': bool(ok)}
            if error is not None:
                rec['error'] = error
            out[sid] = rec
    return out


def save_fetch_meta(root, meta):
    init_db(root)
    with _conn(root) as con:
        con.execute('DELETE FROM fetch_meta')
        for sid, rec in (meta or {}).items():
            con.execute(
                'INSERT INTO fetch_meta (sid, time, count, ok, error) VALUES (?, ?, ?, ?, ?)',
                (str(sid), rec.get('time'), rec.get('count'),
                 1 if rec.get('ok') else 0, rec.get('error')))


def record_fetch(root, sid, ok, count=None, error=None):
    from datetime import datetime, timezone
    init_db(root)
    now = datetime.now(timezone.utc).isoformat()
    with _conn(root) as con:
        if ok:
            con.execute(
                'INSERT INTO fetch_meta (sid, time, count, ok, error) VALUES (?, ?, ?, 1, NULL)'
                ' ON CONFLICT(sid) DO UPDATE SET time=excluded.time, count=excluded.count,'
                ' ok=1, error=NULL', (str(sid), now, count))
        else:
            con.execute(
                'INSERT INTO fetch_meta (sid, time, count, ok, error) VALUES (?, ?, NULL, 0, ?)'
                ' ON CONFLICT(sid) DO UPDATE SET time=excluded.time, ok=0, error=excluded.error',
                (str(sid), now, str(error)[:200]))
