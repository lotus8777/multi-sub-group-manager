#!/usr/bin/env python3
"""Shared upstream-node loading for build_configs.py and admin.py.

Reads the _subs/*.yaml snapshots (no network fetch) and applies the
operator overrides stored in panel.db (SQLite, via panel_db). Pure
stdlib + PyYAML, no side effects on import.

Override format (panel.db node_overrides table, keyed by node id):
    {"<sha1hex>": {"enabled": false, "groups": ["full"]}}
Only entries that differ from the default are stored: an entry with
enabled=true and no groups is the default and is dropped on save.
A node id is sha1(node_signature(proxy)) where node_signature is the
proxy dict minus the display name, so renames by the airport do not
orphan an override; a config change (server/port/uuid/...) does.
"""
import hashlib
import json
import re
from pathlib import Path

import yaml

import panel_db

BAD_WORDS = ['连不上', '更新订阅', '剩余', '重置', '距离', '套餐', '官网', '续费']

# 地区关键词：中文/emoji 子串匹配(不区分大小写)；纯字母缩写需前后非字母
REGIONS = {
    "JP": ['日本', 'Japan', 'JP', '🇯🇵', '东京', '大阪'],
    "SG": ['新加坡', 'Singapore', 'SG', '🇸🇬', '狮城'],
    "US": ['美国', 'United States', 'USA', 'US', '🇺🇸', '洛杉矶', '圣何塞', '西雅图', '芝加哥', '纽约', '波特兰'],
    "HK": ['香港', 'Hong Kong', 'HK', '🇭🇰'],
    "TW": ['台湾', 'Taiwan', 'TW', '🇹🇼'],
    "KR": ['韩国', 'Korea', 'KR', '🇰🇷', '首尔'],
    "GB": ['英国', 'United Kingdom', 'UK', 'GB', '🇬🇧', '伦敦'],
    "IN": ['印度', 'India', 'IN', '🇮🇳', '孟买', '新德里'],
    "DE": ['德国', 'Germany', 'DE', '🇩🇪', '柏林', '法兰克福'],
    "FR": ['法国', 'France', 'FR', '🇫🇷', '巴黎'],
    "BR": ['巴西', 'Brazil', 'BR', '🇧🇷', '圣保罗'],
    "MX": ['墨西哥', 'Mexico', 'MX', '🇲🇽'],
    "AE": ['阿联酋', 'United Arab Emirates', 'UAE', 'AE', '🇦🇪', '迪拜'],
    "CA": ['加拿大', 'Canada', 'CA', '🇨🇦', '多伦多'],
    "AU": ['澳大利亚', 'Australia', 'AU', '🇦🇺', '悉尼'],
    "SA": ['沙特', 'Saudi Arabia', 'SA', '🇸🇦', '利雅得'],
    "IL": ['以色列', 'Israel', 'IL', '🇮🇱'],
    "IT": ['意大利', 'Italy', 'IT', '🇮🇹', '罗马', '米兰'],
    "ES": ['西班牙', 'Spain', 'ES', '🇪🇸', '马德里'],
    "SE": ['瑞典', 'Sweden', 'SE', '🇸🇪'],
    "ZA": ['南非', 'South Africa', 'ZA', '🇿🇦'],
    "VN": ['越南', 'Vietnam', 'VN', '🇻🇳'],
    "TH": ['泰国', 'Thailand', 'TH', '🇹🇭', '曼谷'],
    "MY": ['马来西亚', 'Malaysia', 'MY', '🇲🇾'],
    "RU": ['俄罗斯', 'Russia', 'RU', '🇷🇺', '莫斯科'],
    "PH": ['菲律宾', 'Philippines', 'PH', '🇵🇭'],
    "NG": ['尼日利亚', 'Nigeria', 'NG', '🇳🇬'],
    "TR": ['土耳其', 'Turkey', 'Türkiye', 'TR', '🇹🇷', '伊斯坦布尔'],
    "AR": ['阿根廷', 'Argentina', 'AR', '🇦🇷'],
    "NL": ['荷兰', 'Netherlands', 'NL', '🇳🇱', '阿姆斯特丹'],
    "CL": ['智利', 'Chile', 'CL', '🇨🇱'],
    "CH": ['瑞士', 'Switzerland', 'CH', '🇨🇭'],
    "CO": ['哥伦比亚', 'Colombia', 'CO', '🇨🇴'],
    "ID": ['印度尼西亚', 'Indonesia', 'ID', '🇮🇩'],
    "GR": ['希腊', 'Greece', 'GR', '🇬🇷'],
}

# 有独立自动选择组的国家（节点数 >= 5；香港也单列一组）
COUNTRY_GROUP_CODES = ('US', 'JP', 'SG', 'TW', 'KR', 'HK', 'GB', 'IN', 'DE')

ALL_PGROUPS = ['自动选择', '专线自动选择', '纯净专线', 'Google', 'Meta', 'Claude', 'Apple', 'YouTube', 'Telegram', '漏网之鱼', '故障转移']

# 自定义策略组（panel.db custom_groups 表）：在面板「分组管理」里新建，构建时追加到内置组之后。
# 自定义组不进默认成员集合：节点只有被订阅源 pgroups 或节点 override 明确选入才加入。
CUSTOM_GROUP_TYPES = ('select', 'url-test', 'fallback')


def load_custom_groups(root, owner=None):
    """该用户的全部分组（公共组副本 + 私有组），统一分组模型下没有内置/自定义之分。"""
    try:
        items = panel_db.load_custom_groups_list(root, owner)
    except Exception:
        return []
    if not isinstance(items, list):
        return []
    out = []
    seen = set()
    for it in items:
        if not isinstance(it, dict):
            continue
        name = str(it.get('name', '')).strip()
        gtype = str(it.get('type', 'select')).strip()
        if not name or name in seen or gtype not in CUSTOM_GROUP_TYPES:
            continue
        seen.add(name)
        g = {'name': name, 'type': gtype,
             'visibility': it.get('visibility') or 'private',
             'region': it.get('region') or '',
             'prefix': it.get('prefix') or [],
             'include_country': it.get('include_country') or '',
             'suffix': it.get('suffix') or [],
             'wide': bool(it.get('wide')),
             'owner': it.get('owner') or owner}
        for k in ('url', 'interval', 'tolerance', 'sort_order'):
            if it.get(k) not in (None, ''):
                g[k] = it[k]
        out.append(g)
    return out


def public_group_names(root, owner=None):
    """该用户拥有的公共组名（pgroups 缺省时的默认加入范围）。"""
    owner = owner or panel_db.get_admin_user(root)
    return [g['name'] for g in load_custom_groups(root, owner)
            if g.get('visibility') == 'public']


def valid_pgroups(root, owner=None):
    """全部合法策略组名：该用户的全部分组（供 pgroups 校验用）。"""
    owner = owner or panel_db.get_admin_user(root)
    return [g['name'] for g in load_custom_groups(root, owner)]

# 订阅已合并为一个全量包，不再按 us/jp/sg 分包。
PACK_GROUPS = ('full',)
ASIAN_REGIONS = ('JP', 'SG', 'TW', 'KR', 'HK')

# 订阅已合并为一个全量包：自动分组一律只进 full。
AUTO_GROUPS = {'US': ['full'], 'JP': ['full'], 'SG': ['full']}


def region_of(name):
    """按节点名中最先出现的地区词识别落地地区（如 '香港1-JP1' 识别为 HK，'日本1-SG1' 识别为 JP）。"""
    best = (len(name) + 1, None)
    for code, kws in REGIONS.items():
        for kw in kws:
            if re.fullmatch(r'[A-Za-z]{2,3}', kw):
                m = re.search(r'(?<![A-Za-z])' + kw + r'(?![A-Za-z])', name)
            else:
                m = re.search(re.escape(kw), name, re.IGNORECASE)
            if m and m.start() < best[0]:
                best = (m.start(), code)
    return best[1]


def node_signature(proxy):
    """Dedup key: everything except the display name (same as v2link.node_signature)."""
    return repr(sorted((k, repr(v)) for k, v in proxy.items() if k != 'name'))


def node_id(proxy):
    return hashlib.sha1(node_signature(proxy).encode('utf-8')).hexdigest()


def auto_groups(region):
    return list(AUTO_GROUPS.get(region or '', ['full']))


def snapshot_name(owner, sid):
    return f'_subs/{owner}__{sid}.yaml'


def load_sources(root, owner=None):
    owner = owner or panel_db.get_admin_user(root)
    items = panel_db.load_sources_list(root, owner)
    valid = set(valid_pgroups(root, owner))
    out = {}
    for it in items:
        if not it.get('enabled', True):
            continue
        sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(it.get('id', 'sub'))) or 'sub'
        # pgroups：该订阅源的节点默认加入的策略组；缺省（None）= 全部内置组，
        # 显式空列表 = 不加入任何组。节点级 override 仍可覆盖。
        pg = it.get('pgroups')
        if isinstance(pg, list):
            pg = [g for g in pg if g in valid]
        else:
            pg = None
        out[snapshot_name(owner, sid)] = (
            str(it['name']),
            bool(it.get('ai', False)),
            str(it['url']),
            bool(it.get('insecure', False)),
            pg,
        )
    return out


def load_node_overrides(root, owner=None):
    owner = owner or panel_db.get_admin_user(root)
    try:
        return panel_db.load_node_overrides(root, owner)
    except Exception:
        return {}


def save_node_overrides(root, items, owner=None):
    owner = owner or panel_db.get_admin_user(root)
    panel_db.save_node_overrides(root, items, owner)


def load_upstream_nodes(root, owner=None):
    """Return (nodes, stats). Each node: {proxy, region, ai, pgroups, tag,
    id, enabled, groups, overridden}. `groups` is the override pack list
    or None (= auto from region). Disabled nodes are kept in the list so
    the panel can show and re-enable them; build_configs.py filters them
    out before building."""
    owner = owner or panel_db.get_admin_user(root)
    root = Path(root)
    sources = load_sources(root, owner)
    overrides = load_node_overrides(root, owner)
    valid = set(valid_pgroups(root, owner))
    nodes = []
    seen_sig = set()
    seen_name = set()
    stats = {'snapshots': 0, 'raw': 0, 'badword': 0, 'hk': 0, 'dup': 0, 'shown': 0}
    for fname, (tag, ai_ok, _, _, src_pg) in sources.items():
        path = root / fname
        if not path.exists():
            continue
        stats['snapshots'] += 1
        try:
            data = yaml.safe_load(path.read_text(encoding='utf-8'))
        except Exception:
            continue
        for p in (data.get('proxies') or []) if isinstance(data, dict) else []:
            stats['raw'] += 1
            name = str(p.get('name', ''))
            if any(w in name for w in BAD_WORDS):
                stats['badword'] += 1
                continue
            reg = region_of(name)
            auto_reg = reg
            if reg == 'HK':
                # 香港节点照常加载（供挖矿专用分组使用），只在构建时不进任何订阅包；
                # 仍计入 hk 统计，面板上可见、可禁用。
                stats['hk'] += 1
            sig = node_signature(p)
            if sig in seen_sig:
                stats['dup'] += 1
                continue
            seen_sig.add(sig)
            new = dict(p)
            new_name = f'[{tag}] {name}'
            base, i = new_name, 2
            while new_name in seen_name:
                new_name = f'{base} #{i}'
                i += 1
            seen_name.add(new_name)
            new['name'] = new_name
            nid = node_id(p)
            ov = overrides.get(nid) or {}
            groups = ov.get('groups')
            if isinstance(groups, list):
                # An explicit empty list means "in no pack" and must survive
                # (it is not the same as no override).
                groups = [g for g in groups if g in PACK_GROUPS]
            else:
                groups = None
            # 订阅不再分包：地区一律按节点名称推导，分组不再影响地区。
            reg = auto_reg
            pgroups = ov.get('pgroups')
            if isinstance(pgroups, list):
                # An explicit empty list means "in no policy group" and must survive.
                pgroups = [g for g in pgroups if g in valid]
            else:
                pgroups = None
            # 默认 pgroups：订阅源指定了 pgroups 就用它，否则该用户的全部公共组；节点 override 优先。
            default_pg = src_pg if src_pg is not None else public_group_names(root, owner)
            nodes.append({'proxy': new, 'owner': owner, 'region': reg, 'auto_region': auto_reg, 'ai': ai_ok,
                          'pgroups': pgroups if pgroups is not None else list(default_pg), 'tag': tag, 'id': nid,
                          'enabled': bool(ov.get('enabled', True)),
                          'groups': groups, 'overridden': bool(ov)})
    stats['shown'] = len(nodes)
    return nodes, stats
