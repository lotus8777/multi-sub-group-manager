#!/usr/bin/env python3
"""One-time migration: panel JSON data files -> panel.db (SQLite).

Usage: python3 migrate_to_sqlite.py [root] [--force]
Reads the JSON files in <root> (missing files are treated as empty),
writes panel.db via panel_db, then reads everything back and verifies
it matches the JSON data. Refuses to overwrite an existing panel.db
unless --force is given.
"""
import json
import sys
from pathlib import Path

import panel_db


def _read(root, name, default):
    p = Path(root) / name
    if not p.exists():
        return default
    return json.loads(p.read_text(encoding='utf-8'))


def main():
    args = [a for a in sys.argv[1:] if a != '--force']
    force = '--force' in sys.argv
    root = Path(args[0]) if args else Path(__file__).parent
    db = panel_db.db_path(root)
    if db.exists() and not force:
        print(f'{db} already exists; use --force to overwrite')
        return 1
    if db.exists():
        db.unlink()

    config = _read(root, 'admin_config.json', {})
    sources = _read(root, 'sources.json', [])
    singles = _read(root, 'single_nodes.json', [])
    node_ov = _read(root, 'node_overrides.json', {})
    rules = _read(root, 'custom_rules.json', [])
    rule_ov = _read(root, 'rule_overrides.json', [])
    groups = _read(root, 'groups.json', [])
    fetch_meta = _read(root, 'fetch_meta.json', {})

    panel_db.init_db(root)
    panel_db.save_config(root, config)
    panel_db.save_sources_list(root, sources)
    panel_db.save_single_nodes_list(root, singles)
    panel_db.save_node_overrides(root, node_ov)
    panel_db.save_custom_rules_list(root, rules)
    panel_db.save_rule_overrides_list(root, rule_ov)
    panel_db.save_custom_groups_list(root, groups)
    panel_db.save_fetch_meta(root, fetch_meta)
    db.chmod(0o600)

    # ---- verify round-trip ----
    def norm_sources(items):
        out = []
        for it in items:
            rec = {'id': str(it.get('id', '')), 'name': str(it.get('name', '')),
                   'url': str(it.get('url', '')), 'ai': bool(it.get('ai')),
                   'insecure': bool(it.get('insecure')), 'enabled': bool(it.get('enabled', True))}
            if 'pgroups' in it:
                rec['pgroups'] = it['pgroups']
            out.append(rec)
        return out

    _seed_flags = ('builtin_rules_seeded', 'groups_v2_seeded')
    checks = [
        ('config', {k: v for k, v in panel_db.load_config(root).items() if k not in _seed_flags},
         {k: str(v) for k, v in config.items()}),
        ('sources', panel_db.load_sources_list(root), norm_sources(sources)),
        ('single_nodes', len(panel_db.load_single_nodes_list(root)), len(singles)),
        ('node_overrides', panel_db.load_node_overrides(root),
         {k: v for k, v in node_ov.items() if v}),
        ('custom_rules', len(panel_db.load_custom_rules_list(root)), len(rules)),
        ('rule_overrides', panel_db.load_rule_overrides_list(root),
         [{'key': str(it.get('key', '')), 'target': str(it.get('target', '')),
           'enabled': bool(it.get('enabled', True))} for it in rule_ov]),
        ('custom_groups', len(panel_db.load_custom_groups_list(root)), len(groups)),
        ('fetch_meta', len(panel_db.load_fetch_meta(root)), len(fetch_meta)),
    ]
    ok = True
    for name, got, want in checks:
        good = got == want
        ok = ok and good
        print(f'{name}: {"OK" if good else "MISMATCH"} (db={got if not isinstance(got, (list, dict)) else len(got)}, json={want if not isinstance(want, (list, dict)) else len(want)})')
    print('MIGRATION', 'OK' if ok else 'FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
