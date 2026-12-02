#!/usr/bin/env python3
import hashlib
import hmac
import html
import http.cookies
import http.server
import json
import os
import pathlib
import re
import ssl
import urllib.request
from datetime import datetime, timezone

import yaml

from v2link import node_signature, parse_link

import panel_db
from rule_overrides import OVERRIDABLE_KEYS, OVERRIDABLE_RULES, key_pairs
from node_loader import (auto_groups, load_custom_groups, load_node_overrides, load_upstream_nodes,
                         save_node_overrides, valid_pgroups)
import socketserver
import subprocess
import sys
import time
import urllib.parse

BASE = pathlib.Path(os.environ.get('AIRPORT_ROOT', pathlib.Path(__file__).parent))
panel_db.init_db(BASE)
CFG = panel_db.load_config(BASE)
if not CFG:  # 首次迁移兜底：从旧 admin_config.json 导入后以数据库为准
    _cfg_file = BASE / 'admin_config.json'
    if _cfg_file.exists():
        CFG = json.loads(_cfg_file.read_text(encoding='utf-8'))
        panel_db.save_config(BASE, CFG)
VALID_NODE_GROUPS = ['full']  # 订阅已合并为一个全量包，不再分包
VALID_PGROUPS = ['自动选择', '专线自动选择', '纯净专线', 'Google', 'Meta', 'Claude', 'Apple', 'YouTube', 'Telegram', '漏网之鱼', '故障转移']
PREFIX = CFG['path_prefix'].rstrip('/')

VALID_RULE_TYPES = ['DOMAIN-SUFFIX', 'DOMAIN', 'DOMAIN-KEYWORD', 'IP-CIDR', 'IP-CIDR6', 'DST-PORT']
VALID_TARGETS = ['DIRECT', '自动选择', '专线自动选择', '纯净专线', 'Google', 'Meta', 'Claude', 'Apple', 'YouTube', 'Telegram', '漏网之鱼', '故障转移', '挖矿专用', 'US自动选择', 'JP自动选择', 'SG自动选择', 'TW自动选择', 'KR自动选择', 'HK自动选择', 'GB自动选择', 'IN自动选择', 'DE自动选择', '其他国家自动选择', 'Rejected', 'REJECT']


def valid_pgroups_list():
    """内置策略组 + 自定义组（panel.db），每次调用现读，新增组无需重启面板。"""
    return valid_pgroups(BASE)


def valid_targets_list():
    """规则可选目标：内置目标 + 自定义组名。"""
    return VALID_TARGETS + [g['name'] for g in load_custom_groups(BASE)]


def load_groups():
    return load_custom_groups(BASE)


def save_groups(items):
    panel_db.save_custom_groups_list(BASE, items)


def group_member_counts():
    """从最新 merged_full yaml 统计每个策略组的实际节点成员数（不含组引用/DIRECT/REJECT）。"""
    fulls = sorted(BASE.glob('merged_full_*.yaml'))
    if not fulls:
        return {}
    try:
        data = yaml.safe_load(fulls[-1].read_text(encoding='utf-8'))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    proxy_names = {p.get('name') for p in (data.get('proxies') or []) if isinstance(p, dict)}
    counts = {}
    for g in (data.get('proxy-groups') or []):
        if not isinstance(g, dict):
            continue
        members = [m for m in (g.get('proxies') or []) if m in proxy_names]
        counts[g.get('name')] = len(members)
    return counts

FAILED_LOGINS = {}  # ip -> [count, lock_until]


def verify_password(pw: str) -> bool:
    h = hashlib.pbkdf2_hmac('sha256', pw.encode(), CFG['salt'].encode(), 100000).hex()
    return hmac.compare_digest(h, CFG['pass_hash'])


def make_session() -> str:
    exp = str(int(time.time()) + 7 * 86400)
    sig = hmac.new(CFG['session_secret'].encode(), exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def clean_groups(raw, region=''):
    # 订阅不再分包：只保留 full；空列表补 full（单节点无分组即进全量）。
    groups = [g for g in (raw or []) if g in VALID_NODE_GROUPS]
    if not groups:
        groups = ['full']
    return groups


def region_for_groups(groups):
    # 订阅不再分包：地区不再由分组推导（单节点地区由构建时按名称推导）。
    return ''


def load_nodes():
    try:
        items = panel_db.load_single_nodes_list(BASE)
    except Exception:
        return []
    for it in items:
        it['groups'] = clean_groups(it.get('groups'), it.get('region') or '')
        it['pgroups'] = clean_pgroups(it.get('pgroups'))
    return items


def save_nodes(items):
    panel_db.save_single_nodes_list(BASE, items)


def clean_pgroups(raw):
    valid = set(valid_pgroups_list())
    groups = [g for g in (raw or []) if g in valid]
    return groups or list(VALID_PGROUPS)


def load_overrides():
    try:
        items = panel_db.load_rule_overrides_list(BASE)
        return items if isinstance(items, list) else []
    except Exception:
        return []


def save_overrides(items):
    panel_db.save_rule_overrides_list(BASE, items)


def live_rule_targets():
    """{(kind, value): target} from the newest merged_full yaml (first match wins)."""
    fulls = sorted(BASE.glob('merged_full_*.yaml'))
    if not fulls:
        return {}
    out = {}
    try:
        text = fulls[-1].read_text(encoding='utf-8')
    except Exception:
        return {}
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith('- '):
            continue
        rule = line[2:].strip()
        if len(rule) >= 2 and rule[0] in '"\'' and rule[-1] == rule[0]:
            rule = rule[1:-1]
        if rule.startswith('MATCH,'):
            out.setdefault(('MATCH', ''), rule.split(',', 1)[1].strip())
            continue
        parts = rule.split(',')
        if len(parts) >= 3 and parts[0] != 'AND':
            out.setdefault((parts[0], parts[1]), parts[2])
    return out


def builtin_rules():
    overrides = {o['key']: o for o in load_overrides()
                 if isinstance(o, dict) and o.get('enabled', True) and o.get('key') in OVERRIDABLE_KEYS}
    live = live_rule_targets()
    out = []
    for e in OVERRIDABLE_RULES:
        key = e['key']
        eff = overrides[key]['target'] if key in overrides else e['default']
        lives = {live.get(p) for p in key_pairs(key) if live.get(p)}
        if len(lives) == 1:
            live_t = lives.pop()
        elif len(lives) > 1:
            live_t = '混合'
        else:
            live_t = None
        out.append({'key': key, 'label': e['label'], 'match': e['match'], 'default': e['default'],
                    'effective': eff, 'live': live_t, 'modified': eff != e['default']})
    return out


def public_node(it):
    p = it.get('clash') or {}
    return {'id': it.get('id'), 'name': it.get('name'), 'type': p.get('type'),
            'server': p.get('server'), 'port': p.get('port'),
            'groups': it.get('groups') or ['full'], 'pgroups': it.get('pgroups') or list(VALID_PGROUPS),
            'enabled': bool(it.get('enabled', True))}


def public_upstream(n):
    p = n.get('proxy') or {}
    groups = n.get('groups') if n.get('groups') is not None else auto_groups(n.get('region'))
    if not groups:
        disp_region = '无分组'
    elif n.get('region'):
        disp_region = n.get('region')
    else:
        disp_region = '全量' 
    pg = n.get('pgroups')
    pgroups = list(pg) if isinstance(pg, list) else list(VALID_PGROUPS)
    return {'id': n.get('id'), 'name': p.get('name'), 'type': p.get('type'),
            'server': p.get('server'), 'port': p.get('port'),
            'tag': n.get('tag'), 'ai': bool(n.get('ai')),
            'region': disp_region, 'auto_region': n.get('auto_region') or n.get('region') or '',
            'enabled': bool(n.get('enabled', True)),
            'groups': groups, 'pgroups': pgroups, 'overridden': bool(n.get('overridden'))}


def load_fetch_meta():
    try:
        return panel_db.load_fetch_meta(BASE)
    except Exception:
        return {}


def save_fetch_meta(meta):
    panel_db.save_fetch_meta(BASE, meta)


def _snapshot_meta(sid):
    """无拉取记录时从快照推导：节点数 + 文件修改时间。"""
    p = BASE / '_subs' / f'{sid}.yaml'
    if not p.exists():
        return None
    try:
        data = yaml.safe_load(p.read_text(encoding='utf-8'))
        count = len(data.get('proxies') or []) if isinstance(data, dict) else 0
        ts = datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat()
        return {'time': ts, 'count': count, 'ok': True}
    except Exception:
        return None


def fetch_meta_all(sources):
    meta = load_fetch_meta()
    out = {}
    for s in sources:
        sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', '')))
        if not sid:
            continue
        if sid in meta:
            entry = dict(meta[sid])
            if entry.get('count') is None:  # 拉取失败且无历史计数时用快照节点数兜底
                sm = _snapshot_meta(sid)
                if sm:
                    entry['count'] = sm['count']
            out[sid] = entry
        else:
            sm = _snapshot_meta(sid)
            if sm:
                out[sid] = sm
    return out


def fetch_one_source(raw_sid):
    """拉取单个订阅源并更新快照 + fetch_meta。返回 (ok, 节点数或错误信息)。"""
    sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(raw_sid or ''))
    sources = panel_db.load_sources_list(BASE)
    it = next((s for s in sources if re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', ''))) == sid), None)
    if not it:
        return False, '订阅源不存在'
    meta = load_fetch_meta()
    now = datetime.now(timezone.utc).isoformat()
    try:
        ctx = ssl.create_default_context()
        if it.get('insecure'):
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(str(it.get('url', '')), headers={'User-Agent': 'clash-verge/v2.2.3'})
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            text = r.read().decode('utf-8')
        data = yaml.safe_load(text)
        if not isinstance(data, dict) or not data.get('proxies'):
            raise ValueError('返回内容不是含 proxies 的 Clash 配置')
        path = BASE / '_subs' / f'{sid}.yaml'
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix('.tmp')
        tmp.write_text(text, encoding='utf-8', newline='\n')
        tmp.replace(path)
        count = len(data['proxies'])
        meta[sid] = {'time': now, 'count': count, 'ok': True}
        save_fetch_meta(meta)
        return True, count
    except Exception as e:
        prev = meta.get(sid) or {}
        meta[sid] = {'time': now, 'count': prev.get('count'), 'ok': False, 'error': str(e)[:200]}
        save_fetch_meta(meta)
        return False, str(e)[:200]


def airport_page_html(raw_sid):
    """机场自带分组查看页：展示某订阅源快照里机场自带的 proxy-groups 及组内节点。"""
    sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(raw_sid or ''))
    sources = panel_db.load_sources_list(BASE)
    src = next((s for s in sources if s.get('id') == sid), None)
    name = src.get('name') if src else sid
    esc = html.escape
    head = ('<!DOCTYPE html><html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(str(name))} · 机场自带分组</title>'
            "<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;"
            "if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}"
            "document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>"
            '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">'
            '<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">'
            '</head><body><div class="container py-3">')
    snap = BASE / '_subs' / f'{sid}.yaml'
    if not snap.exists():
        return (head + f'<h4>{esc(str(name))}</h4><div class="alert alert-warning">'
                '还没有这个订阅源的快照，先在面板里点「拉取最新」或构建一次。</div></div></body></html>')
    try:
        data = yaml.safe_load(snap.read_text(encoding='utf-8')) or {}
    except Exception as e:
        return (head + f'<h4>{esc(str(name))}</h4><div class="alert alert-danger">'
                f'快照解析失败：{esc(str(e)[:200])}</div></div></body></html>')
    proxies = data.get('proxies') or []
    groups = data.get('proxy-groups') or []
    by_name = {str(p.get('name')): p for p in proxies if isinstance(p, dict)}
    from datetime import timedelta
    mtime = datetime.fromtimestamp(snap.stat().st_mtime, tz=timezone(timedelta(hours=8)))
    grouped = set()

    def member_chip(m, idx):
        m = str(m)
        if m in by_name:
            grouped.add(m)
        return (f'<div class="node-chip border rounded px-2 py-1" data-name="{esc(m)}" data-idx="{idx}" '
                f'title="{esc(m)}">{esc(m)}</div>')

    def group_card(idx, gname, gtype, members, use, expanded):
        chips = ''.join(member_chip(m, i) for i, m in enumerate(members))
        if use:
            chips += (f'<div class="w-100 text-secondary small">使用 proxy-provider：'
                      f'{esc(", ".join(str(u) for u in use))}</div>')
        if not chips:
            chips = '<div class="text-secondary small">（无成员列表）</div>'
        show = ' show' if expanded else ''
        collapsed = '' if expanded else ' collapsed'
        return (
            f'<div class="card mb-3 group-card">'
            f'<div class="card-header p-0"><button class="btn w-100 text-start d-flex justify-content-between align-items-center{collapsed}" '
            f'type="button" data-bs-toggle="collapse" data-bs-target="#grp-{idx}" aria-expanded="{str(expanded).lower()}">'
            f'<span><i class="bi bi-chevron-down me-1 grp-chev"></i><strong>{esc(str(gname))}</strong></span>'
            f'<span><span class="badge text-bg-primary me-1">{esc(str(gtype))}</span>'
            f'<span class="text-secondary small">{len(members)} 个</span></span></button></div>'
            f'<div class="collapse{show}" id="grp-{idx}"><div class="card-body p-2">'
            f'<div class="d-flex flex-wrap gap-2 chips-wrap">{chips}</div></div></div></div>')

    cards = []
    gi = 0
    for g in groups:
        if not isinstance(g, dict):
            continue
        cards.append(group_card(gi, g.get('name', ''), g.get('type', ''),
                                g.get('proxies') or [], g.get('use') or [], gi == 0))
        gi += 1
    ungrouped = [str(p.get('name')) for p in proxies if isinstance(p, dict) and str(p.get('name')) not in grouped]
    if ungrouped:
        cards.append(group_card(gi, '未分组节点', '', ungrouped, [], gi == 0))
    page_js = ("<script src=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js\"></script>"
               "<script>"
               "function setAll(open){document.querySelectorAll('.group-card .collapse').forEach(function(el){"
               "bootstrap.Collapse.getOrCreateInstance(el,{toggle:false})[open?'show':'hide']();});}"
               "function filterNodes(q){q=q.trim().toLowerCase();"
               "document.querySelectorAll('.group-card').forEach(function(c){var any=false;"
               "c.querySelectorAll('.node-chip').forEach(function(r){"
               "var show=!q||r.textContent.toLowerCase().includes(q);"
               "r.style.display=show?'':'none';if(show)any=true;});"
               "c.style.display=any?'':'none';"
               "if(q&&any){var el=c.querySelector('.collapse');"
               "bootstrap.Collapse.getOrCreateInstance(el,{toggle:false}).show();}});}"
               "function sortNodes(mode){"
               "document.querySelectorAll('.chips-wrap').forEach(function(w){"
               "var chips=[...w.querySelectorAll('.node-chip')];"
               "chips.sort(function(a,b){var x=a.dataset.name,y=b.dataset.name;"
               "if(mode==='name-asc')return x.localeCompare(y,'zh-Hans-CN',{numeric:true});"
               "if(mode==='name-desc')return y.localeCompare(x,'zh-Hans-CN',{numeric:true});"
               "if(mode==='len-asc')return x.length-y.length||x.localeCompare(y,'zh-Hans-CN',{numeric:true});"
               "if(mode==='len-desc')return y.length-x.length||x.localeCompare(y,'zh-Hans-CN',{numeric:true});"
               "return (+a.dataset.idx)-(+b.dataset.idx);});"
               "chips.forEach(function(c){w.appendChild(c);});});}"
               "</script>"
               "<style>.grp-chev{transition:transform .2s}"
               "button.collapsed .grp-chev{transform:rotate(-90deg)}"
               ".node-chip{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}</style>")
    return (head
            + f'<div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-3">'
              f'<h4 class="mb-0"><i class="bi bi-diagram-3"></i> {esc(str(name))} · 机场自带分组</h4>'
              f'<span class="text-secondary small">{len(proxies)} 个节点 · {len(groups)} 个分组 · '
              f'快照时间 {mtime.strftime("%Y-%m-%d %H:%M")}（北京时间）</span></div>'
              '<div class="d-flex gap-2 mb-3 flex-wrap"><div class="input-group flex-grow-1" style="min-width:200px">'
              '<span class="input-group-text"><i class="bi bi-search"></i></span>'
              '<input class="form-control" placeholder="筛选节点…" oninput="filterNodes(this.value)"></div>'
              '<select class="form-select w-auto" onchange="sortNodes(this.value)" title="节点排序">'
              '<option value="orig">原始顺序</option><option value="name-asc">名称 A→Z</option>'
              '<option value="name-desc">名称 Z→A</option><option value="len-asc">长度短→长</option>'
              '<option value="len-desc">长度长→短</option></select>'
              '<button class="btn btn-outline-secondary text-nowrap" onclick="setAll(true)">全部展开</button>'
              '<button class="btn btn-outline-secondary text-nowrap" onclick="setAll(false)">全部收起</button></div>'
            + ''.join(cards) + page_js + '</div></body></html>')


def verify_session(token: str) -> bool:
    if not token or '.' not in token:
        return False
    exp, sig = token.split('.', 1)
    if not exp.isdigit() or int(exp) < int(time.time()):
        return False
    expected = hmac.new(CFG['session_secret'].encode(), exp.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


LOGIN_HTML = """<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>订阅与规则管理登录</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
</head><body class="d-flex align-items-center justify-content-center min-vh-100">
<div class="card shadow" style="width:320px">
<div class="card-body p-4">
<form method="POST" action="__PREFIX__/login">
<h2 class="h5 text-info mb-3"><i class="bi bi-shield-lock"></i> 节点与规则管理后台</h2>
__ERR__
<div class="mb-3"><input type="password" class="form-control" name="password" placeholder="请输入管理密码" required autofocus></div>
<button type="submit" class="btn btn-primary w-100">登录</button>
</form>
</div>
</div>
</body></html>"""


APP_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN" data-bs-theme="dark"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AirportHandle & 分流规则管理</title>
<script>(function(){try{var m=localStorage.getItem('panelTheme')||'auto';var t=m;if(m==='auto'){var h=new Date().getHours();t=(h>=6&&h<18)?'light':'dark';}document.documentElement.setAttribute('data-bs-theme',t);}catch(e){}})();</script>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
<style>
.url-cell{max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tab-panel{display:none}
.tab-panel.active{display:block}
.sub-panel{display:none}
.sub-panel.active{display:block}
pre.logbox{max-height:300px;overflow:auto;white-space:pre-wrap}
.badge-toggle{cursor:pointer}
</style></head><body>
<div class="container-fluid py-3">
  <div class="d-flex justify-content-between align-items-center flex-wrap gap-2 mb-3">
    <h1 class="h4 mb-0 text-info"><i class="bi bi-globe2"></i> 机场订阅 &amp; 个人分流规则管理</h1>
    <div class="d-flex gap-2">
      <div class="btn-group" role="group" aria-label="主题切换">
        <button type="button" class="btn btn-outline-secondary" id="themeAuto" onclick="setThemeMode('auto')" title="自动：按时间切换（6:00–18:00 浅色，其余深色）">A</button>
        <button type="button" class="btn btn-outline-secondary" id="themeLight" onclick="setThemeMode('light')" title="浅色"><i class="bi bi-sun"></i></button>
        <button type="button" class="btn btn-outline-secondary" id="themeDark" onclick="setThemeMode('dark')" title="深色"><i class="bi bi-moon"></i></button>
      </div>
      <button class="btn btn-success" onclick="rebuild()"><i class="bi bi-arrow-clockwise"></i> 立即构建并发布订阅</button>
      <a href="__PREFIX__/logout" class="btn btn-secondary"><i class="bi bi-box-arrow-right"></i> 退出</a>
    </div>
  </div>

  <ul class="nav nav-tabs mb-3">
    <li class="nav-item"><button class="nav-link active" data-tab="sources" onclick="showTab('sources')"><i class="bi bi-globe2"></i> 机场订阅</button></li>
    <li class="nav-item"><button class="nav-link" data-tab="nodes" onclick="showTab('nodes')"><i class="bi bi-puzzle"></i> 单节点</button></li>
    <li class="nav-item"><button class="nav-link" data-tab="upnodes" onclick="showTab('upnodes')"><i class="bi bi-hdd-stack"></i> 节点管理</button></li>
    <li class="nav-item"><button class="nav-link" data-tab="groups" onclick="showTab('groups')"><i class="bi bi-people"></i> 分组管理</button></li>
    <li class="nav-item"><button class="nav-link" data-tab="rules" onclick="showTab('rules')"><i class="bi bi-signpost-split"></i> 分流规则</button></li>
    <li class="nav-item"><button class="nav-link" data-tab="subs" onclick="showTab('subs')"><i class="bi bi-link-45deg"></i> 订阅地址</button></li>
    <li class="nav-item"><button class="nav-link" data-tab="log" onclick="showTab('log')"><i class="bi bi-journal-text"></i> 构建日志</button></li>
  </ul>

  <div class="tab-panel active" id="tab-sources">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">机场订阅源</h2>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr><th>#</th><th>状态</th><th>名称</th><th>分组</th><th>节点数</th><th>最后拉取</th><th>操作</th></tr></thead>
      <tbody id="srcBody"></tbody>
    </table></div>
    <div class="d-flex flex-wrap gap-2 mt-3">
      <button class="btn btn-primary" onclick="openAddSourceModal()"><i class="bi bi-plus-lg"></i> 添加机场</button>
    </div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-nodes">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">单节点 <small class="text-secondary fw-normal">粘贴 V2Ray 链接，自动转成 Clash 节点，随订阅一起发布</small></h2>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr><th>状态</th><th>名称</th><th>分组</th><th>操作</th></tr></thead>
      <tbody id="nodeBody"></tbody>
    </table></div>
    <div class="d-flex flex-wrap gap-2 mt-3">
      <button class="btn btn-primary" onclick="openAddNodeModal()"><i class="bi bi-plus-lg"></i> 添加单节点</button>
    </div>
    <pre id="nodePreview" class="logbox border rounded p-2 mt-3" style="display:none"></pre>
    <div class="small text-secondary mt-2">单节点随全量订阅发布；策略组决定节点加入 Clash 配置里的哪些策略组。默认全部加入。添加后点“立即构建并发布订阅”生效。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-upnodes">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 d-flex justify-content-between align-items-center">节点管理 <small class="text-secondary fw-normal">机场订阅节点：搜索、停用、移动分组；改完需点“立即构建并发布订阅”生效</small>
      <button class="btn btn-outline-secondary btn-sm" onclick="loadUpnodes()"><i class="bi bi-arrow-clockwise"></i> 刷新列表</button></h2>
    <div class="d-flex flex-wrap gap-2 mb-2">
      <select id="upSource" class="form-select" style="width:auto" onchange="applyUpFilter()">
        <option value="all">全部来源</option>
      </select>
      <select id="upCountry" class="form-select" style="width:auto" onchange="applyUpFilter()">
        <option value="all">全部国家</option>
      </select>
      <input id="upFilter" class="form-control" placeholder="搜索：名称 / 服务器 / 协议 / 来源，例如 日本、洛杉矶、vless" style="flex:1;min-width:260px" oninput="applyUpFilter()">
      <select id="upStatus" class="form-select" style="width:auto" onchange="applyUpFilter()">
        <option value="all">全部节点</option>
        <option value="enabled">仅已启用</option>
        <option value="disabled">仅已停用</option>
        <option value="modified">仅已修改</option>
      </select>
    </div>
    <div id="upStats" class="small text-secondary mb-2"></div>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr><th>状态</th><th>名称</th><th>协议</th><th>服务器</th><th>端口</th><th>地区</th><th>分组</th><th>操作</th></tr></thead>
      <tbody id="upBody"></tbody>
    </table></div>
    <div id="upEmpty" class="small text-secondary py-2" style="display:none">没有匹配的节点，换个关键字试试。</div>
    <div class="small text-secondary mt-2">订阅已合并为一个全量包，不再按美国 / 日本 / 新加坡分包；点「禁用」可直接把节点从订阅中去掉（分组设置会保留，重新启用后恢复）。节点分组（策略组）决定节点加入 Clash 配置里的哪些策略组（自动选择 / 专线自动选择 / 纯净专线 / Meta / Claude / Apple / YouTube / Telegram / 漏网之鱼 / 故障转移），默认全部加入；点「节点分组」按钮编辑。地区按节点名称自动识别，国家自动选择组按地区生成。单节点请在「单节点」选项卡管理。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-groups">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5 d-flex justify-content-between align-items-center">分组管理 <small class="text-secondary fw-normal">管理策略组：新建自定义组、查看成员数、批量指定哪些订阅源加入该组；改完需点“立即构建并发布订阅”生效</small>
      <button class="btn btn-outline-secondary btn-sm" onclick="loadGroups()"><i class="bi bi-arrow-clockwise"></i> 刷新</button></h2>
    <div class="table-responsive"><table class="table table-hover align-middle">
      <thead><tr><th>组名</th><th>类型</th><th>成员节点数</th><th>订阅源归属</th><th>操作</th></tr></thead>
      <tbody id="groupBody"></tbody>
    </table></div>
    <div class="d-flex flex-wrap gap-2 mt-3">
      <button class="btn btn-primary" onclick="openAddGroupModal()"><i class="bi bi-plus-lg"></i> 新建自定义组</button>
    </div>
    <div class="small text-secondary mt-2">内置组（自动选择 / 专线自动选择 / 纯净专线 / Google / Meta / Claude / Apple / YouTube / Telegram / 漏网之鱼 / 故障转移）不可删除；自定义组可删除。点「订阅源」可批量勾选哪些机场订阅源的节点加入该组（与「机场订阅」里每个源的策略组勾选是同一份设置）。成员数按最近一次构建统计。自定义组也可作为分流规则的目标。</div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-rules">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">分流规则 <small class="text-secondary fw-normal">修改内置规则目标，或添加个人规则；均同时生效于 Clash 与 Shadowrocket</small></h2>
    <ul class="nav nav-pills mb-3">
      <li class="nav-item"><button class="nav-link active" data-subtab="builtin" onclick="showSubTab('builtin')"><i class="bi bi-list-check"></i> 内置规则</button></li>
      <li class="nav-item"><button class="nav-link" data-subtab="personal" onclick="showSubTab('personal')"><i class="bi bi-pencil-square"></i> 个人规则</button></li>
    </ul>
    <div class="sub-panel active" id="sub-builtin">
      <div class="d-flex flex-wrap gap-2 mb-2">
        <input id="builtinFilter" class="form-control" placeholder="筛选：服务 / 匹配内容 / 目标，例如 Apple、YouTube、DIRECT" style="flex:1;min-width:240px" oninput="applyBuiltinFilter()">
      </div>
      <h3 class="h6 d-flex justify-content-between align-items-center">内置规则 <small class="text-secondary fw-normal">改目标后需点“立即构建并发布订阅”生效</small>
        <button class="btn btn-outline-secondary btn-sm" onclick="resetAllOverrides()"><i class="bi bi-arrow-counterclockwise"></i> 全部恢复默认</button></h3>
      <div class="table-responsive"><table class="table table-hover align-middle">
        <thead><tr><th>服务</th><th>匹配</th><th>默认目标</th><th>当前目标</th><th>已生效</th><th>操作</th></tr></thead>
        <tbody id="builtinBody"></tbody>
      </table></div>
      <div id="builtinEmpty" class="small text-secondary py-2" style="display:none">没有匹配的内置规则，换个关键字试试。</div>
    </div>
    <div class="sub-panel" id="sub-personal">
      <div class="d-flex flex-wrap gap-2 mb-2">
        <input id="ruleFilter" class="form-control" placeholder="筛选：类型 / 匹配内容 / 目标 / 备注，例如 apple、DOMAIN" style="flex:1;min-width:240px" oninput="applyPersonalFilter()">
      </div>
      <h3 class="h6">个人规则 <small class="text-secondary fw-normal">高优先级</small></h3>
      <div class="table-responsive"><table class="table table-hover align-middle">
        <thead><tr><th>状态</th><th>类型</th><th>匹配内容</th><th>目标策略</th><th>备注</th><th>操作</th></tr></thead>
        <tbody id="ruleBody"></tbody>
      </table></div>
      <div id="ruleEmpty" class="small text-secondary py-2" style="display:none">没有匹配的个人规则，换个关键字试试。</div>
      <div class="d-flex flex-wrap gap-2 mt-3">
        <button class="btn btn-primary" onclick="openAddRuleModal()"><i class="bi bi-plus-lg"></i> 添加规则</button>
      </div>
    </div>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-log">
  <div class="card mb-3" id="logCard"><div class="card-body">
    <h2 class="card-title h5">构建输出日志</h2>
    <pre id="buildLog" class="logbox border rounded p-2 mb-0"></pre>
  </div></div>
  </div>

  <div class="tab-panel" id="tab-subs">
  <div class="card mb-3"><div class="card-body">
    <h2 class="card-title h5">HTTPS 订阅地址（点击复制）</h2>
    <div id="subLinks"></div>
  </div></div>
  </div>
</div>

<div class="toast-container position-fixed bottom-0 end-0 p-3">
  <div id="toast" class="toast align-items-center text-bg-success border-0" role="alert" aria-live="assertive" aria-atomic="true">
    <div class="d-flex">
      <div class="toast-body" id="toastBody"></div>
      <button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button>
    </div>
  </div>
</div>

<div class="modal fade" id="appModal" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog">
    <div class="modal-content">
      <div class="modal-header">
        <h5 class="modal-title" id="modalTitle"></h5>
        <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <div class="modal-body" id="modalBody"></div>
      <div class="modal-footer">
        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">取消</button>
        <button type="button" class="btn btn-primary" id="modalSaveBtn" onclick="modalSave()">保存</button>
      </div>
    </div>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
<script>
const P = "__PREFIX__";
const RULE_TYPES = __RULE_TYPES__;
const TARGETS = __TARGETS__;
const SUBS = __SUBS__;
const PGROUPS = __PGROUPS__;
const BUILTIN_PGROUPS = __BUILTIN_PGROUPS__;
let state = {sources: [], rules: [], nodes: [], overrides: [], builtin: []};

const TABS = ['sources', 'nodes', 'upnodes', 'groups', 'rules', 'subs', 'log'];
function showTab(name){
  if(!TABS.includes(name)) name = 'sources';
  TABS.forEach(t=>{
    document.getElementById('tab-' + t).classList.toggle('active', t === name);
    document.querySelector('[data-tab="' + t + '"]').classList.toggle('active', t === name);
  });
  try{ localStorage.setItem('panel-tab', name); }catch(e){}
  if(name === 'upnodes') loadUpnodes();
  if(name === 'groups') loadGroups();
}

const SUB_TABS = ['builtin', 'personal'];
function showSubTab(name){
  if(!SUB_TABS.includes(name)) name = 'builtin';
  SUB_TABS.forEach(t=>{
    document.getElementById('sub-' + t).classList.toggle('active', t === name);
    document.querySelector('[data-subtab="' + t + '"]').classList.toggle('active', t === name);
  });
  try{ localStorage.setItem('panel-rule-sub', name); }catch(e){}
}
function rowMatches(tr, kw, cellIdx){
  if(!kw) return true;
  const text = cellIdx.map(i=>tr.cells[i] ? tr.cells[i].textContent : '').join(' ').toLowerCase();
  return text.includes(kw);
}
function applyBuiltinFilter(){
  const kw=(document.getElementById('builtinFilter').value||'').trim().toLowerCase();
  let shown=0;
  document.querySelectorAll('#builtinBody tr').forEach(tr=>{
    const hit=rowMatches(tr, kw, [0,1,2,4]);
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('builtinEmpty').style.display = shown ? 'none' : 'block';
}
function applyPersonalFilter(){
  const kw=(document.getElementById('ruleFilter').value||'').trim().toLowerCase();
  let shown=0;
  document.querySelectorAll('#ruleBody tr').forEach(tr=>{
    const hit=rowMatches(tr, kw, [0,1,2,3,4]);
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('ruleEmpty').style.display = shown ? 'none' : 'block';
}

function toast(msg, err=false){
  const t=document.getElementById('toast');
  t.classList.toggle('text-bg-danger', err);
  t.classList.toggle('text-bg-success', !err);
  document.getElementById('toastBody').textContent = msg;
  bootstrap.Toast.getOrCreateInstance(t, {delay:2400}).show();
}

let _modalSave = null, _bsModal = null;
function openModal(title, bodyHTML, onSave, saveLabel){
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = bodyHTML;
  document.getElementById('modalSaveBtn').textContent = saveLabel || '保存';
  _modalSave = onSave;
  if(!_bsModal) _bsModal = new bootstrap.Modal(document.getElementById('appModal'));
  _bsModal.show();
  const first = document.querySelector('#modalBody input[type=text], #modalBody select');
  if(first) setTimeout(()=>first.focus(), 350);
}
function closeModal(){
  if(_bsModal) _bsModal.hide();
  _modalSave = null;
}
async function modalSave(){
  if(!_modalSave){ closeModal(); return; }
  const ok = await _modalSave();
  if(ok !== false) closeModal();
}
function confirmModal(msg, onOk){
  openModal('确认', `<div>${esc(msg)}</div>`, async ()=>{ await onOk(); }, '确定');
}
function pgCheckboxes(cls, checkedList){
  return `<div class="d-flex flex-wrap gap-2">${PGROUPS.map(g=>`<div class="form-check"><input class="form-check-input ${cls}" type="checkbox" value="${g}" id="pg-${cls}-${g}" ${checkedList.includes(g)?'checked':''}><label class="form-check-label" for="pg-${cls}-${g}">${g}</label></div>`).join('')}</div>
  <div class="mt-2"><button class="btn btn-outline-secondary btn-sm" onclick="document.querySelectorAll('.${cls}').forEach(c=>c.checked=true)">全选</button>
  <button class="btn btn-outline-secondary btn-sm" onclick="document.querySelectorAll('.${cls}').forEach(c=>c.checked=false)">清空</button></div>`;
}
function checkedValues(cls){
  return [...document.querySelectorAll('.' + cls)].filter(c=>c.checked).map(c=>c.value);
}

function initSelects(){
  document.getElementById('subLinks').innerHTML = SUBS.map(([label, url])=>
    `<div class="d-flex justify-content-between align-items-center gap-2 border rounded p-2 mb-2"><span><strong>${label}</strong><br><code class="text-break">${url}</code></span><button class="btn btn-outline-secondary btn-sm text-nowrap" onclick="navigator.clipboard.writeText('${url}');toast('已复制')"><i class="bi bi-clipboard"></i> 复制</button></div>`
  ).join('');
}

async function api(path, body=null){
  const opt = body ? {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)} : {};
  const r = await fetch(P + path, opt);
  if(r.status === 401){ location.href = P + '/'; return null; }
  return await r.json();
}

async function load(){
  const d = await api('/api/state');
  if(!d) return;
  state = d;
  render();
}

function esc(s){ return String(s||'').replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

// 主题：auto（A，按时间：6:00–18:00 浅色，其余深色）/ light（太阳）/ dark（月亮）
function themeEffective(mode){
  if(mode==='auto'){ const h=new Date().getHours(); return (h>=6 && h<18) ? 'light' : 'dark'; }
  return mode;
}
function applyThemeMode(){
  const mode = localStorage.getItem('panelTheme') || 'auto';
  document.documentElement.setAttribute('data-bs-theme', themeEffective(mode));
  [['themeAuto','auto'],['themeLight','light'],['themeDark','dark']].forEach(([id,m])=>{
    const el=document.getElementById(id); if(el) el.classList.toggle('active', m===mode);
  });
}
function setThemeMode(mode){ localStorage.setItem('panelTheme', mode); applyThemeMode(); }

// 分组徽标：每个策略组一种颜色（自定义组按名字哈希取色）
const GROUP_COLORS = {'自动选择':'#6c757d','专线自动选择':'#0d6efd','纯净专线':'#198754','Google':'#3367d6','Meta':'#0068c9','Claude':'#c15f3c','Apple':'#555555','YouTube':'#e62117','Telegram':'#1b87c9','漏网之鱼':'#6f42c1','故障转移':'#d96c06'};
const CUSTOM_COLORS = ['#20c997','#6610f2','#d63384','#0aa2c0','#b8860b','#795548','#607d8b','#e91e63'];
function groupColor(g){
  if(GROUP_COLORS[g]) return GROUP_COLORS[g];
  let h=0; for(const c of g) h=(h*31 + c.codePointAt(0))>>>0;
  return CUSTOM_COLORS[h % CUSTOM_COLORS.length];
}
function pgBadge(g){ return `<span class="badge me-1" style="background-color:${groupColor(g)};color:#fff">${esc(g)}</span>`; }

// 国家代码 → 中文名（下拉显示如 US美国、JP日本）
const COUNTRY_ZH = {'JP':'日本','SG':'新加坡','US':'美国','HK':'香港','TW':'台湾','KR':'韩国','GB':'英国','IN':'印度','DE':'德国','FR':'法国','BR':'巴西','MX':'墨西哥','AE':'阿联酋','CA':'加拿大','AU':'澳大利亚','SA':'沙特','IL':'以色列','IT':'意大利','ES':'西班牙','SE':'瑞典','ZA':'南非','VN':'越南','TH':'泰国','MY':'马来西亚','RU':'俄罗斯','PH':'菲律宾','NG':'尼日利亚','TR':'土耳其','AR':'阿根廷','NL':'荷兰','CL':'智利','CH':'瑞士','CO':'哥伦比亚','ID':'印度尼西亚','GR':'希腊'};
function countryLabel(c){ return c==='NONE' ? '全量' : c + (COUNTRY_ZH[c] || ''); }

function render(){
  document.getElementById('builtinBody').innerHTML = state.builtin.map((b)=>`<tr>
    <td><strong>${esc(b.label)}</strong>${b.modified?' <span class="badge text-bg-success">已修改</span>':''}</td>
    <td><code>${esc(b.match)}</code></td>
    <td>${esc(b.default)}</td>
    <td><select class="form-select form-select-sm" onchange="setOverride('${esc(b.key)}', this.value)">${TARGETS.map(t=>`<option value="${t}" ${t===b.effective?'selected':''}>${t}</option>`).join('')}</select></td>
    <td>${b.live ? esc(b.live) + (b.live!==b.effective?' <span class="text-warning">待构建</span>':'') : '<span class="text-secondary">—</span>'}</td>
    <td>${b.modified?`<button class="btn btn-outline-secondary btn-sm" onclick="resetOverride('${esc(b.key)}')"><i class="bi bi-arrow-counterclockwise"></i> 重置</button>`:''}</td>
  </tr>`).join('');
  applyBuiltinFilter();

  document.getElementById('nodeBody').innerHTML = state.nodes.map((n)=>{
    const pgBadges = n.pgroups.length ? n.pgroups.map(pgBadge).join('') : '<span class="text-secondary">—</span>';
    return `<tr>
    <td><span class="badge badge-toggle ${n.enabled?'text-bg-success':'text-bg-secondary'}" onclick="toggleNode('${n.id}', ${!n.enabled})">${n.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(n.name)}</strong></td>
    <td>${pgBadges}</td>
    <td style="white-space:nowrap">
      <button class="btn btn-outline-secondary btn-sm" onclick="openEditNodeModal('${n.id}')"><i class="bi bi-pencil"></i> 编辑</button>
      <button class="btn btn-outline-danger btn-sm" onclick="delNode('${n.id}')"><i class="bi bi-trash"></i> 删除</button>
    </td>
  </tr>`;
  }).join('');

  document.getElementById('srcBody').innerHTML = state.sources.map((s,i)=>{
    const eff = Array.isArray(s.pgroups) ? s.pgroups : BUILTIN_PGROUPS;
    // 与构建逻辑一致：专线/纯净/Google/Meta/Claude/Apple 需 ai 且选入该组，其余组只需选入
    const AI_GATED = ['专线自动选择','纯净专线','Google','Meta','Claude','Apple'];
    const member = g => eff.includes(g) && (!AI_GATED.includes(g) || s.ai);
    const ordered = [...BUILTIN_PGROUPS, ...eff.filter(g=>!BUILTIN_PGROUPS.includes(g))];
    const shown = ordered.filter(member);
    const pgBadges = shown.length ? shown.map(pgBadge).join('') : '<span class="text-secondary">—</span>';
    const fm = (state.fetch_meta || {})[s.id];
    const cntCell = fm && fm.count != null ? fm.count : '—';
    const timeCell = fm ? fmtFetchTime(fm.time) + (fm.ok === false ? ` <span class="text-danger" title="${esc(fm.error||'')}">失败</span>` : '') : '—';
    return `<tr>
    <td>${i+1}</td>
    <td><span class="badge badge-toggle ${s.enabled?'text-bg-success':'text-bg-secondary'}" onclick="toggleSrc(${i})">${s.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(s.name)}</strong></td>
    <td>${pgBadges}</td>
    <td>${cntCell}</td>
    <td style="white-space:nowrap">${timeCell}</td>
    <td style="white-space:nowrap">
      <button class="btn btn-outline-primary btn-sm" onclick="fetchSource(${i}, this)"><i class="bi bi-cloud-download"></i> 拉取最新</button>
      <button class="btn btn-outline-info btn-sm" onclick="window.open(P+'/airport?id='+encodeURIComponent(state.sources[${i}].id),'_blank')"><i class="bi bi-eye"></i> 查看节点</button>
      <button class="btn btn-outline-secondary btn-sm" onclick="openEditSrcModal(${i})"><i class="bi bi-pencil"></i> 编辑</button>
      <button class="btn btn-outline-danger btn-sm" onclick="delSrc(${i})"><i class="bi bi-trash"></i> 删除</button>
    </td>
  </tr>`;
  }).join('');

  document.getElementById('ruleBody').innerHTML = state.rules.map((r,i)=>`<tr>
    <td><span class="badge badge-toggle ${r.enabled?'text-bg-success':'text-bg-secondary'}" onclick="toggleRule(${i})">${r.enabled?'启用':'停用'}</span></td>
    <td><code>${esc(r.type)}</code></td>
    <td><code>${esc(r.value)}</code></td>
    <td><strong>${esc(r.target)}</strong></td>
    <td class="text-secondary">${esc(r.comment)}</td>
    <td style="white-space:nowrap">
      <button class="btn btn-outline-secondary btn-sm" onclick="moveRule(${i},-1)"><i class="bi bi-arrow-up"></i></button>
      <button class="btn btn-outline-secondary btn-sm" onclick="moveRule(${i},1)"><i class="bi bi-arrow-down"></i></button>
      <button class="btn btn-outline-danger btn-sm" onclick="delRule(${i})"><i class="bi bi-trash"></i> 删除</button>
    </td>
  </tr>`).join('');
  applyPersonalFilter();
}

function fmtFetchTime(iso){
  if(!iso) return '—';
  const d = new Date(iso);
  if(isNaN(d)) return '—';
  const p = n => String(n).padStart(2,'0');
  return `${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
async function fetchSource(i, btn){
  const s = state.sources[i];
  if(!s) return;
  btn.disabled = true;
  const old = btn.innerHTML;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> 拉取中';
  const r = await api('/api/sources/fetch', {id: s.id});
  btn.disabled = false;
  btn.innerHTML = old;
  if(r && r.ok){ toast(`「${s.name}」已拉取 ${r.count} 个节点，构建后发布到订阅`); load(); }
  else { toast(`「${s.name}」拉取失败：${r?.error||'未知错误'}`, true); load(); }
}
async function saveSources(){
  const r = await api('/api/sources', {sources: state.sources});
  if(r && r.ok){ toast('机场列表已保存'); render(); } else toast(r?.error||'保存失败', true);
}
async function saveRules(){
  const r = await api('/api/rules', {rules: state.rules});
  if(r && r.ok){ toast('规则已保存'); render(); } else toast(r?.error||'保存失败', true);
}

function srcFormHTML(s){
  s = s || {};
  const eff = Array.isArray(s.pgroups) ? s.pgroups : BUILTIN_PGROUPS;
  return `<div class="mb-3"><label class="form-label">机场名称</label><input type="text" class="form-control" id="m_s_name" value="${esc(s.name||'')}" placeholder="如: 新机场"></div>
  <div class="mb-3"><label class="form-label">订阅链接</label><input type="text" class="form-control" id="m_s_url" value="${esc(s.url||'')}" placeholder="https://..."></div>
  <div class="mb-3"><div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" id="m_s_enabled" ${s.enabled!==false?'checked':''}><label class="form-check-label" for="m_s_enabled">启用该订阅源</label></div>
  <div class="form-check form-check-inline"><input class="form-check-input" type="checkbox" id="m_s_ins" ${s.insecure?'checked':''}><label class="form-check-label" for="m_s_ins">跳过证书</label></div></div>
  <div class="mb-3"><label class="form-label">加入的策略组（该源节点默认加入）</label>${pgCheckboxes('m-s-pg', eff)}</div>`;
}
function readSrcForm(){
  return {name: document.getElementById('m_s_name').value.trim(),
          url: document.getElementById('m_s_url').value.trim(),
          enabled: document.getElementById('m_s_enabled').checked,
          insecure: document.getElementById('m_s_ins').checked,
          pgroups: checkedValues('m-s-pg')};
}
function normSrcPgroups(rec, pg){
  // 恰为全部内置组时不写 pgroups（=缺省全部），与后端保存规则一致
  if(pg.length === BUILTIN_PGROUPS.length && BUILTIN_PGROUPS.every(g=>pg.includes(g))) delete rec.pgroups;
  else rec.pgroups = pg;
}
function openAddSourceModal(){
  openModal('添加机场订阅源', srcFormHTML(null), async ()=>{
    const f = readSrcForm();
    if(!f.name || !f.url){ toast('请填写名称和订阅地址', true); return false; }
    const rec = {id:'sub_'+Date.now(), name:f.name, url:f.url, ai:false, insecure:f.insecure, enabled:f.enabled};
    normSrcPgroups(rec, f.pgroups);
    state.sources.push(rec);
    saveSources();
  }, '添加');
}
function openEditSrcModal(i){
  openModal('编辑机场订阅源', srcFormHTML(state.sources[i]), async ()=>{
    const f = readSrcForm();
    if(!f.name || !f.url){ toast('请填写名称和订阅地址', true); return false; }
    const rec = state.sources[i];
    rec.name = f.name; rec.url = f.url; rec.insecure = f.insecure; rec.enabled = f.enabled;
    normSrcPgroups(rec, f.pgroups);
    saveSources();
  });
}
function toggleSrc(i){ state.sources[i].enabled = !state.sources[i].enabled; saveSources(); }
function delSrc(i){
  confirmModal('确定删除该机场订阅源？', async ()=>{ state.sources.splice(i,1); saveSources(); });
}

let groupState = {builtin: [], custom: [], counts: {}};
async function loadGroups(){
  const d = await api('/api/groups');
  if(!d) return;
  groupState = d;
  renderGroups();
}
function srcEffPgroups(s){
  return Array.isArray(s.pgroups) ? s.pgroups : BUILTIN_PGROUPS;
}
function renderGroups(){
  const counts = groupState.counts || {};
  const rows = [];
  const mkRow = (name, type, isCustom)=>{
    const srcCount = state.sources.filter(s=>srcEffPgroups(s).includes(name)).length;
    return `<tr>
      <td><strong>${esc(name)}</strong>${isCustom?' <span class="badge text-bg-success">自定义</span>':''}</td>
      <td><code>${esc(type)}</code></td>
      <td>${counts[name] ?? '—'}</td>
      <td><button class="btn btn-outline-secondary btn-sm" onclick="openGroupSrcModal('${esc(name)}')"><i class="bi bi-collection"></i> 订阅源（${srcCount}/${state.sources.length}）</button></td>
      <td>${isCustom?`<button class="btn btn-outline-danger btn-sm" onclick="delGroup('${esc(name)}')"><i class="bi bi-trash"></i> 删除</button>`:''}</td>
    </tr>`;
  };
  (groupState.builtin||[]).forEach(n=>rows.push(mkRow(n, '内置', false)));
  (groupState.custom||[]).forEach(g=>rows.push(mkRow(g.name, g.type, true)));
  document.getElementById('groupBody').innerHTML = rows.join('');
}
function openGroupSrcModal(name){
  const checks = state.sources.map((s,i)=>{
    const on = srcEffPgroups(s).includes(name);
    return `<div class="form-check"><input class="form-check-input m-gsrc" type="checkbox" id="gsrc-${i}" data-si="${i}" ${on?'checked':''}><label class="form-check-label" for="gsrc-${i}">${esc(s.name)}</label></div>`;
  }).join('');
  openModal('订阅源归属 — ' + name,
    `<div class="small text-secondary mb-2">勾选后该订阅源的节点默认加入「${esc(name)}」：</div><div class="d-flex flex-wrap gap-2">${checks}</div>`,
    async ()=>{
      document.querySelectorAll('.m-gsrc').forEach(c=>{
        const s = state.sources[Number(c.dataset.si)];
        let eff = srcEffPgroups(s).slice();
        if(c.checked && !eff.includes(name)) eff.push(name);
        if(!c.checked) eff = eff.filter(g=>g!==name);
        s.pgroups = eff;
      });
      saveSources();
      renderGroups();
    });
}
function openAddGroupModal(){
  openModal('新建自定义组',
    `<div class="mb-3"><label class="form-label">组名</label><input type="text" class="form-control" id="m_g_name" placeholder="如: 游戏加速"></div>
     <div class="mb-3"><label class="form-label">类型</label><select class="form-select" id="m_g_type">
       <option value="select">select（手动选）</option>
       <option value="url-test">url-test（自动测速）</option>
       <option value="fallback">fallback（故障转移）</option></select></div>
     <div class="mb-3"><label class="form-label">测速间隔秒（可选，url-test/fallback）</label><input type="text" class="form-control" id="m_g_interval" placeholder="默认 180 / 300"></div>
     <div class="mb-3"><label class="form-label">容差（可选，url-test）</label><input type="text" class="form-control" id="m_g_tolerance" placeholder="默认 25"></div>`,
    async ()=>{
      const name=document.getElementById('m_g_name').value.trim();
      if(!name){ toast('请填写组名', true); return false; }
      const body={name, type:document.getElementById('m_g_type').value};
      const interval=document.getElementById('m_g_interval').value.trim();
      const tolerance=document.getElementById('m_g_tolerance').value.trim();
      if(interval) body.interval=interval;
      if(tolerance) body.tolerance=tolerance;
      const r = await api('/api/groups/add', body);
      if(r && r.ok){ toast('自定义组已新建，刷新页面后可在各处勾选'); loadGroups(); }
      else { toast(r?.error||'新建失败', true); return false; }
    }, '新建');
}
function delGroup(name){
  confirmModal('确定删除自定义组「'+name+'」？相关订阅源与单节点的该组归属会一并清除。', async ()=>{
    const r = await api('/api/groups/delete', {name});
    if(r && r.ok){ toast('已删除'); load(); loadGroups(); } else toast(r?.error||'删除失败', true);
  });
}

function openAddNodeModal(){
  openModal('添加单节点',
    `<div class="mb-3"><label class="form-label">节点链接</label><input type="text" class="form-control font-monospace" id="m_n_link" placeholder="粘贴 vless:// / vmess:// / trojan:// / ss:// / hysteria2:// 链接"></div>
     <div class="mb-3"><label class="form-label">名称（留空用链接里的名字）</label><input type="text" class="form-control" id="m_n_name"></div>
     <div class="mb-3"><label class="form-label">加入的策略组</label>${pgCheckboxes('m-n-pg', BUILTIN_PGROUPS)}</div>`,
    async ()=>{
      const link=document.getElementById('m_n_link').value.trim();
      const name=document.getElementById('m_n_name').value.trim();
      const pgroups=checkedValues('m-n-pg');
      if(!link){ toast('请粘贴一条 V2Ray 链接', true); return false; }
      if(!pgroups.length){ toast('请至少选择一个策略组', true); return false; }
      const r = await api('/api/nodes/add', {link, name, groups:['full'], pgroups});
      if(r && r.ok){
        const pv=document.getElementById('nodePreview');
        pv.style.display='block'; pv.textContent='已转换为 Clash 节点：\n' + r.yaml;
        toast('单节点已添加：' + r.node.name);
        load();
      } else { toast(r?.error||'添加失败', true); return false; }
    }, '添加');
}
function openEditNodeModal(id){
  const n = state.nodes.find(x=>x.id===id);
  if(!n) return;
  openModal('编辑单节点 — ' + n.name,
    `<div class="mb-3"><label class="form-label">名称</label><input type="text" class="form-control" value="${esc(n.name)}" readonly></div>
     <div class="mb-3"><label class="form-label">协议</label><input type="text" class="form-control" value="${esc(n.type)}" readonly></div>
     <div class="mb-3"><label class="form-label">服务器</label><input type="text" class="form-control" value="${esc(n.server)}" readonly></div>
     <div class="mb-3"><label class="form-label">端口</label><input type="text" class="form-control" value="${esc(n.port)}" readonly></div>
     <div class="mb-3"><label class="form-label">加入的策略组</label>${pgCheckboxes('m-node-pg', n.pgroups)}</div>`,
    async ()=>{
      const pgroups=checkedValues('m-node-pg');
      if(!pgroups.length){ toast('至少要加入一个策略组', true); return false; }
      const r = await api('/api/nodes/pgroups', {id, pgroups});
      if(r && r.ok){ toast('已更新'); load(); } else { toast(r?.error||'更新失败', true); return false; }
    });
}
async function setOverride(key, target){
  const r = await api('/api/overrides/set', {key, target});
  if(r && r.ok){ toast('已更新，构建后生效'); load(); } else { toast(r?.error||'更新失败', true); load(); }
}
async function resetOverride(key){
  const r = await api('/api/overrides/reset', {key});
  if(r && r.ok){ toast('已恢复默认'); load(); } else { toast(r?.error||'操作失败', true); load(); }
}
function resetAllOverrides(){
  confirmModal('确定把全部内置规则恢复默认吗？', async ()=>{
    const r = await api('/api/overrides/reset', {all: true});
    if(r && r.ok){ toast('已全部恢复默认'); load(); } else { toast(r?.error||'操作失败', true); load(); }
  });
}
async function toggleNode(id, enabled){
  const r = await api('/api/nodes/toggle', {id, enabled});
  if(r && r.ok){ toast(enabled?'已启用':'已停用'); load(); } else toast(r?.error||'操作失败', true);
}
function delNode(id){
  confirmModal('确定删除该单节点？', async ()=>{
    const r = await api('/api/nodes/delete', {id});
    if(r && r.ok){ toast('已删除'); load(); } else toast(r?.error||'删除失败', true);
  });
}

let upnodes = [];
async function loadUpnodes(){
  const d = await api('/api/upstream_nodes');
  if(!d) return;
  upnodes = d.nodes || [];
  // 来源筛选下拉：按节点出现顺序列出订阅源（带节点数），保留当前选择
  const srcSel = document.getElementById('upSource');
  const curSrc = srcSel.value;
  const srcCounts = {};
  upnodes.forEach(n=>{ srcCounts[n.tag] = (srcCounts[n.tag]||0) + 1; });
  const srcTags = [...new Set(upnodes.map(n=>n.tag))];
  srcSel.innerHTML = '<option value="all">全部来源</option>' + srcTags.map(t=>`<option value="${esc(t)}">${esc(t)}（${srcCounts[t]}）</option>`).join('');
  srcSel.value = srcTags.includes(curSrc) ? curSrc : 'all';
  // 国家筛选下拉：按节点数从多到少，保留当前选择；无地区归入「全量」
  const ctrySel = document.getElementById('upCountry');
  const curCtry = ctrySel.value;
  const ctryCounts = {};
  upnodes.forEach(n=>{ const c = n.region || 'NONE'; ctryCounts[c] = (ctryCounts[c]||0) + 1; });
  const ctryCodes = Object.keys(ctryCounts).sort((a,b)=>ctryCounts[b]-ctryCounts[a]);
  ctrySel.innerHTML = '<option value="all">全部国家</option>' + ctryCodes.map(c=>`<option value="${esc(c)}">${esc(countryLabel(c))}（${ctryCounts[c]}）</option>`).join('');
  ctrySel.value = ctryCodes.includes(curCtry) ? curCtry : 'all';
  const st = d.stats || {};
  document.getElementById('upStats').textContent =
    `共 ${upnodes.length} 个节点 · 已停用 ${upnodes.filter(n=>!n.enabled).length} 个 · 已修改 ${upnodes.filter(n=>n.overridden).length} 个 · 快照 ${st.snapshots||0} 个订阅源 / ${st.raw||0} 条原始记录（其中香港 ${st.hk||0} 个、广告词 ${st.badword||0}、重复 ${st.dup||0}）`;
  renderUpnodes();
}
function upDisplayRegion(n){
  return n.region || '全量';
}
function renderUpnodes(){
  document.getElementById('upBody').innerHTML = upnodes.map((n)=>{
    const pgBadges = n.pgroups.length ? n.pgroups.map(pgBadge).join('') : '<span class="text-secondary">—</span>';
    return `<tr class="up-row">
    <td><span class="badge badge-toggle ${n.enabled?'text-bg-success':'text-bg-secondary'}" onclick="toggleUpnode('${n.id}', ${!n.enabled})">${n.enabled?'启用':'停用'}</span></td>
    <td><strong>${esc(n.name)}</strong>${n.overridden?' <span class="badge text-bg-success">已改</span>':''}</td>
    <td><code>${esc(n.type)}</code></td>
    <td class="url-cell" title="${esc(n.server)}">${esc(n.server)}</td>
    <td>${esc(n.port)}</td>
    <td>${esc(upDisplayRegion(n))}${n.overridden && n.auto_region ? ` <span class="text-secondary small">(自动:${esc(n.auto_region)})</span>` : ''}</td>
    <td>${pgBadges}</td>
    <td style="white-space:nowrap"><button class="btn btn-outline-secondary btn-sm" onclick="openEditUpModal('${n.id}')"><i class="bi bi-pencil"></i> 编辑</button> <button class="btn ${n.enabled?'btn-outline-danger':'btn-success'} btn-sm" onclick="toggleUpnode('${n.id}', ${!n.enabled})">${n.enabled?'禁用':'启用'}</button> ${n.overridden?`<button class="btn btn-outline-secondary btn-sm" onclick="resetUpnode('${n.id}')"><i class="bi bi-arrow-counterclockwise"></i> 重置</button>`:''}</td>
  </tr>`;
  }).join('');
  applyUpFilter();
}
function applyUpFilter(){
  const kw=(document.getElementById('upFilter').value||'').trim().toLowerCase();
  const st=document.getElementById('upStatus').value;
  const src=document.getElementById('upSource').value;
  const ctry=document.getElementById('upCountry').value;
  let shown=0;
  document.querySelectorAll('#upBody tr.up-row').forEach((tr, i)=>{
    const n=upnodes[i];
    if(!n){ tr.style.display='none'; return; }
    const hitKw=!kw || [n.name, n.server, n.type, n.tag].join(' ').toLowerCase().includes(kw);
    const hitSt=st==='all' || (st==='enabled' && n.enabled) || (st==='disabled' && !n.enabled) || (st==='modified' && n.overridden);
    const hitSrc=src==='all' || n.tag===src;
    const hitCtry=ctry==='all' || (ctry==='NONE' ? !n.region : n.region===ctry);
    const hit=hitKw && hitSt && hitSrc && hitCtry;
    tr.style.display=hit?'':'none';
    if(hit) shown++;
  });
  document.getElementById('upEmpty').style.display = shown ? 'none' : 'block';
}
async function toggleUpnode(id, enabled){
  const r = await api('/api/upstream_nodes/set', {id, enabled});
  if(r && r.ok){ toast(enabled?'已启用':'已停用'); loadUpnodes(); } else toast(r?.error||'操作失败', true);
}
function openEditUpModal(id){
  const n = upnodes.find(x=>x.id===id);
  if(!n) return;
  const info = [`名称：${n.name}`, `协议：${n.type}`, `服务器：${n.server}`, `端口：${n.port}`, `来源：${n.tag}`].join('\n');
  openModal('编辑节点 — ' + n.name,
    `<div class="mb-3"><label class="form-label">节点信息</label><pre class="logbox border rounded p-2 mb-0">${esc(info)}</pre></div>
     <div class="mb-3"><label class="form-label">加入的策略组（清空 = 不加入任何组）</label>${pgCheckboxes('m-up-pg', n.pgroups)}</div>`,
    async ()=>{
      const pgroups=checkedValues('m-up-pg');
      const r = await api('/api/upstream_nodes/set', {id, pgroups});
      if(r && r.ok){ toast(pgroups.length?'策略组已更新':'已移出全部策略组'); loadUpnodes(); } else { toast(r?.error||'更新失败', true); return false; }
    });
}
async function resetUpnode(id){
  const r = await api('/api/upstream_nodes/reset', {id});
  if(r && r.ok){ toast('已恢复默认'); loadUpnodes(); } else toast(r?.error||'操作失败', true);
}

function openAddRuleModal(){
  openModal('添加个人规则',
    `<div class="mb-3"><label class="form-label">类型</label><select class="form-select" id="m_r_type">${RULE_TYPES.map(x=>`<option value="${x}">${x}</option>`).join('')}</select></div>
     <div class="mb-3"><label class="form-label">匹配内容</label><input type="text" class="form-control" id="m_r_val" placeholder="域名/关键词/IP-CIDR (如 example.com)"></div>
     <div class="mb-3"><label class="form-label">目标策略</label><select class="form-select" id="m_r_tgt">${TARGETS.map(x=>`<option value="${x}">${x}</option>`).join('')}</select></div>
     <div class="mb-3"><label class="form-label">备注（可选）</label><input type="text" class="form-control" id="m_r_cmt"></div>`,
    async ()=>{
      const value=document.getElementById('m_r_val').value.trim();
      if(!value){ toast('请填写匹配内容', true); return false; }
      state.rules.push({type:document.getElementById('m_r_type').value, value,
                        target:document.getElementById('m_r_tgt').value,
                        comment:document.getElementById('m_r_cmt').value.trim(), enabled:true});
      saveRules();
    }, '添加');
}
function toggleRule(i){ state.rules[i].enabled = !state.rules[i].enabled; saveRules(); }
function moveRule(i, d){
  const j=i+d; if(j<0||j>=state.rules.length) return;
  [state.rules[i], state.rules[j]] = [state.rules[j], state.rules[i]]; saveRules();
}
function delRule(i){ state.rules.splice(i,1); saveRules(); }

async function rebuild(){
  toast('正在拉取并构建订阅，请稍候...');
  showTab('log');
  document.getElementById('buildLog').textContent='正在执行 publish.py --force ...';
  const r = await api('/api/rebuild', {});
  if(r){
    document.getElementById('buildLog').textContent = (r.output||'') + (r.ok ? '\n[完成] 订阅已更新！' : '\n[失败] 退出码: '+r.code);
    toast(r.ok ? '构建发布成功' : '构建出错', !r.ok);
  }
}

applyThemeMode(); setInterval(applyThemeMode, 60000);
initSelects(); showTab(localStorage.getItem('panel-tab') || 'sources'); showSubTab(localStorage.getItem('panel-rule-sub') || 'builtin'); load();
</script></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def client_ip(self):
        return self.headers.get('X-Real-IP') or self.client_address[0]

    def is_authed(self):
        c = http.cookies.SimpleCookie(self.headers.get('Cookie'))
        return 'adm_sess' in c and verify_session(c['adm_sess'].value)

    def send_html(self, code, html, cookies=None):
        data = html.encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        if cookies:
            for ck in cookies:
                self.send_header('Set-Cookie', ck)
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ('', '/'):
            if not self.is_authed():
                return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', ''))
            subs = [
                ("Clash 融合全量", f"https://{CFG.get('domain', 'example.com')}/sub/{CFG['airport_token']}/clash"),
                ("V2Ray/Shadowrocket 全量", f"https://{CFG.get('domain', 'example.com')}/sub/{CFG['airport_token']}/v2ray"),
                ("Shadowrocket 原生规则 (.conf)", f"https://{CFG.get('domain', 'example.com')}/sub/{CFG['airport_token']}/sr/rules"),
                ("仅自建 VPS Clash", f"https://{CFG.get('domain', 'example.com')}/sub/{CFG['self_token']}"),
                ("仅自建 VPS V2Ray/Shadowrocket", f"https://{CFG.get('domain', 'example.com')}/sub/{CFG['self_token']}/v2ray"),
            ]
            html = (APP_HTML.replace('__PREFIX__', PREFIX)
                    .replace('__RULE_TYPES__', json.dumps(VALID_RULE_TYPES))
                    .replace('__TARGETS__', json.dumps(valid_targets_list(), ensure_ascii=False))
                    .replace('__SUBS__', json.dumps(subs, ensure_ascii=False))
                    .replace('__PGROUPS__', json.dumps(valid_pgroups_list(), ensure_ascii=False))
                    .replace('__BUILTIN_PGROUPS__', json.dumps(VALID_PGROUPS, ensure_ascii=False)))
            return self.send_html(200, html)
        if path == '/logout':
            self.send_response(302)
            self.send_header('Set-Cookie', f'adm_sess=; Path={PREFIX}; HttpOnly; Secure; SameSite=Strict; Max-Age=0')
            self.send_header('Location', PREFIX + '/')
            self.end_headers()
            return
        if path == '/airport':
            if not self.is_authed():
                self.send_response(302)
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            return self.send_html(200, airport_page_html((qs.get('id') or [''])[0]))
        if path == '/api/state':
            if not self.is_authed():
                return self.send_json(401, {'error': 'unauthorized'})
            sources = panel_db.load_sources_list(BASE)
            rules = panel_db.load_custom_rules_list(BASE)
            nodes = [public_node(it) for it in load_nodes()]
            return self.send_json(200, {'sources': sources, 'rules': rules, 'nodes': nodes,
                                        'overrides': load_overrides(), 'builtin': builtin_rules(),
                                        'fetch_meta': fetch_meta_all(sources)})
        if path == '/api/upstream_nodes':
            if not self.is_authed():
                return self.send_json(401, {'error': 'unauthorized'})
            nodes, stats = load_upstream_nodes(BASE)
            return self.send_json(200, {'nodes': [public_upstream(n) for n in nodes], 'stats': stats})
        if path == '/api/groups':
            if not self.is_authed():
                return self.send_json(401, {'error': 'unauthorized'})
            return self.send_json(200, {'builtin': list(VALID_PGROUPS), 'custom': load_groups(),
                                        'counts': group_member_counts()})
        self.send_error(404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get('Content-Length', 0))
        if length > 1048576:
            return self.send_json(413, {'error': 'payload too large'})
        raw = self.rfile.read(length).decode('utf-8', errors='replace')

        if path == '/login':
            ip = self.client_ip()
            rec = FAILED_LOGINS.get(ip, [0, 0])
            if rec[1] > time.time():
                return self.send_html(429, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">尝试次数过多，请 15 分钟后再试</div>'))
            form = urllib.parse.parse_qs(raw)
            pw = (form.get('password') or [''])[0]
            if verify_password(pw):
                FAILED_LOGINS.pop(ip, None)
                ck = f"adm_sess={make_session()}; Path={PREFIX}; HttpOnly; Secure; SameSite=Strict; Max-Age=604800"
                self.send_response(302)
                self.send_header('Set-Cookie', ck)
                self.send_header('Location', PREFIX + '/')
                self.end_headers()
                return
            rec[0] += 1
            if rec[0] >= 5:
                rec[1] = time.time() + 900
                rec[0] = 0
            FAILED_LOGINS[ip] = rec
            return self.send_html(200, LOGIN_HTML.replace('__PREFIX__', PREFIX).replace('__ERR__', '<div class="alert alert-danger py-2">密码错误</div>'))

        if not self.is_authed():
            return self.send_json(401, {'error': 'unauthorized'})

        try:
            data = json.loads(raw) if raw else {}
        except Exception:
            return self.send_json(400, {'error': 'invalid json'})

        if path == '/api/sources/fetch':
            ok, res = fetch_one_source(data.get('id', ''))
            if ok:
                return self.send_json(200, {'ok': True, 'count': res})
            return self.send_json(200, {'ok': False, 'error': res})

        if path == '/api/sources':
            cleaned = []
            for s in data.get('sources', []):
                name = re.sub(r'[\r\n]', '', str(s.get('name', ''))).strip()
                sid = re.sub(r'[^a-zA-Z0-9_-]', '', str(s.get('id', ''))) or f"sub_{len(cleaned)+1}"
                url = re.sub(r'[\r\n\s]', '', str(s.get('url', ''))).strip()
                if not name or not (url.startswith('http://') or url.startswith('https://')):
                    return self.send_json(400, {'error': f'无效的订阅项: {name}'})
                rec = {'id': sid, 'name': name, 'url': url, 'ai': bool(s.get('ai')), 'insecure': bool(s.get('insecure')), 'enabled': bool(s.get('enabled', True))}
                # pgroups：该源节点默认加入的策略组。恰为全部内置组时省略（=缺省全部），
                # 其余（含空列表=不加入任何组、含自定义组）原样保存。
                pg = s.get('pgroups')
                if isinstance(pg, list):
                    valid = set(valid_pgroups_list())
                    pg = [g for g in pg if g in valid]
                    if set(pg) != set(VALID_PGROUPS):
                        rec['pgroups'] = pg
                cleaned.append(rec)
            panel_db.save_sources_list(BASE, cleaned)
            return self.send_json(200, {'ok': True})

        if path == '/api/rules':
            cleaned = []
            for r in data.get('rules', []):
                rt = str(r.get('type', '')).strip()
                val = re.sub(r'[\r\n,\s]', '', str(r.get('value', ''))).strip()
                tgt = str(r.get('target', '')).strip()
                cmt = re.sub(r'[\r\n]', '', str(r.get('comment', ''))).strip()
                if rt not in VALID_RULE_TYPES or tgt not in valid_targets_list() or not val:
                    return self.send_json(400, {'error': f'无效的规则: {rt},{val},{tgt}'})
                cleaned.append({'type': rt, 'value': val, 'target': tgt, 'comment': cmt, 'enabled': bool(r.get('enabled', True))})
            panel_db.save_custom_rules_list(BASE, cleaned)
            return self.send_json(200, {'ok': True})

        if path == '/api/nodes/add':
            link = str(data.get('link', '')).strip()
            if not link or len(link) > 4096:
                return self.send_json(400, {'error': '链接为空或过长'})
            groups = clean_groups(data.get('groups') or VALID_NODE_GROUPS)
            try:
                clash, pname = parse_link(link)
            except ValueError as e:
                return self.send_json(400, {'error': f'链接解析失败: {e}'})
            name = re.sub(r'[\r\n]', '', str(data.get('name', '') or pname)).strip()[:100] or pname
            clash['name'] = name
            items = load_nodes()
            sig = node_signature(clash)
            for it in items:
                if node_signature(it.get('clash') or {}) == sig:
                    return self.send_json(400, {'error': f'该节点已存在: {it.get("name")}'})
            rec = {'id': f"node_{int(time.time() * 1000)}", 'name': name, 'link': link,
                   'clash': clash, 'groups': groups, 'region': region_for_groups(groups),
                   'pgroups': clean_pgroups(data.get('pgroups')), 'enabled': True,
                   'created': time.strftime('%Y-%m-%d %H:%M:%S')}
            items.append(rec)
            save_nodes(items)
            preview = yaml.safe_dump([clash], allow_unicode=True, sort_keys=False)
            return self.send_json(200, {'ok': True, 'node': public_node(rec), 'yaml': preview})

        if path == '/api/nodes/groups':
            nid = str(data.get('id', ''))
            groups = [g for g in (data.get('groups') or []) if g in VALID_NODE_GROUPS]
            if not groups:
                return self.send_json(400, {'error': '至少要加入一个分组'})
            items = load_nodes()
            for it in items:
                if it.get('id') == nid:
                    it['groups'] = groups
                    it['region'] = region_for_groups(groups)
                    save_nodes(items)
                    return self.send_json(200, {'ok': True, 'node': public_node(it)})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/nodes/pgroups':
            nid = str(data.get('id', ''))
            valid = set(valid_pgroups_list())
            pgroups = [g for g in (data.get('pgroups') or []) if g in valid]
            if not pgroups:
                return self.send_json(400, {'error': '至少要加入一个策略组'})
            items = load_nodes()
            for it in items:
                if it.get('id') == nid:
                    it['pgroups'] = pgroups
                    save_nodes(items)
                    return self.send_json(200, {'ok': True, 'node': public_node(it)})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/overrides/set':
            key = str(data.get('key', ''))
            target = str(data.get('target', '')).strip()
            if key not in OVERRIDABLE_KEYS or target not in valid_targets_list():
                return self.send_json(400, {'error': '规则或目标无效'})
            default = next(e['default'] for e in OVERRIDABLE_RULES if e['key'] == key)
            items = [o for o in load_overrides() if o.get('key') != key]
            if target != default:
                items.append({'key': key, 'target': target, 'enabled': True})
            save_overrides(items)
            return self.send_json(200, {'ok': True})

        if path == '/api/overrides/reset':
            if data.get('all'):
                save_overrides([])
                return self.send_json(200, {'ok': True})
            key = str(data.get('key', ''))
            save_overrides([o for o in load_overrides() if o.get('key') != key])
            return self.send_json(200, {'ok': True})

        if path == '/api/nodes/toggle':
            nid = str(data.get('id', ''))
            items = load_nodes()
            for it in items:
                if it.get('id') == nid:
                    it['enabled'] = bool(data.get('enabled', True))
                    save_nodes(items)
                    return self.send_json(200, {'ok': True})
            return self.send_json(404, {'error': '节点不存在'})

        if path == '/api/nodes/delete':
            nid = str(data.get('id', ''))
            items = [it for it in load_nodes() if it.get('id') != nid]
            save_nodes(items)
            return self.send_json(200, {'ok': True})

        if path == '/api/upstream_nodes/set':
            nid = str(data.get('id', ''))
            nodes, _stats = load_upstream_nodes(BASE)
            target = next((n for n in nodes if n.get('id') == nid), None)
            if target is None:
                return self.send_json(404, {'error': '节点不存在'})
            ov = dict(load_node_overrides(BASE).get(nid) or {})
            changed = False
            if 'enabled' in data:
                ov['enabled'] = bool(data.get('enabled', True))
                changed = True
            if 'groups' in data:
                groups = [g for g in (data.get('groups') or []) if g in VALID_NODE_GROUPS]
                if groups == auto_groups(target.get('auto_region')):
                    ov.pop('groups', None)
                else:
                    # An empty list is an explicit "in no pack" override and stays stored.
                    ov['groups'] = groups
                changed = True
            if 'pgroups' in data:
                valid = set(valid_pgroups_list())
                pgs = [g for g in (data.get('pgroups') or []) if g in valid]
                if set(pgs) == set(VALID_PGROUPS):
                    ov.pop('pgroups', None)
                else:
                    # An empty list is an explicit "in no policy group" override.
                    ov['pgroups'] = pgs
                changed = True
            if not changed:
                return self.send_json(400, {'error': '没有可更新的内容'})
            items = load_node_overrides(BASE)
            if ov.get('enabled', True) is True and ov.get('groups') is None and ov.get('pgroups') is None:
                items.pop(nid, None)
            else:
                items[nid] = {'enabled': bool(ov.get('enabled', True))}
                if ov.get('groups') is not None:
                    items[nid]['groups'] = ov['groups']
                if ov.get('pgroups') is not None:
                    items[nid]['pgroups'] = ov['pgroups']
            save_node_overrides(BASE, items)
            nodes, _stats = load_upstream_nodes(BASE)
            target = next((n for n in nodes if n.get('id') == nid), None)
            return self.send_json(200, {'ok': True, 'node': public_upstream(target)})

        if path == '/api/upstream_nodes/reset':
            if data.get('all'):
                save_node_overrides(BASE, {})
                return self.send_json(200, {'ok': True})
            nid = str(data.get('id', ''))
            items = load_node_overrides(BASE)
            if nid in items:
                del items[nid]
                save_node_overrides(BASE, items)
            return self.send_json(200, {'ok': True})

        if path == '/api/groups/add':
            name = re.sub(r'[\r\n,]', '', str(data.get('name', ''))).strip()[:40]
            gtype = str(data.get('type', 'select')).strip()
            if not name:
                return self.send_json(400, {'error': '组名不能为空'})
            if gtype not in ('select', 'url-test', 'fallback'):
                return self.send_json(400, {'error': '组类型无效'})
            if name in valid_targets_list():
                return self.send_json(400, {'error': f'组名已存在或与内置组冲突: {name}'})
            rec = {'name': name, 'type': gtype}
            if gtype in ('url-test', 'fallback'):
                for k, lo, hi in (('interval', 30, 3600), ('tolerance', 0, 1000)):
                    v = data.get(k)
                    if v not in (None, ''):
                        try:
                            rec[k] = max(lo, min(hi, int(v)))
                        except (TypeError, ValueError):
                            return self.send_json(400, {'error': f'{k} 必须是数字'})
            items = load_groups()
            items.append(rec)
            save_groups(items)
            return self.send_json(200, {'ok': True, 'group': rec})

        if path == '/api/groups/delete':
            name = str(data.get('name', '')).strip()
            items = load_groups()
            if name not in [g['name'] for g in items]:
                return self.send_json(404, {'error': '自定义组不存在'})
            save_groups([g for g in items if g['name'] != name])
            # 清理引用：订阅源与单节点的 pgroups 里去掉该组名
            try:
                srcs = panel_db.load_sources_list(BASE)
                changed = False
                for s in srcs:
                    if isinstance(s.get('pgroups'), list) and name in s['pgroups']:
                        s['pgroups'] = [g for g in s['pgroups'] if g != name]
                        changed = True
                if changed:
                    panel_db.save_sources_list(BASE, srcs)
            except Exception:
                pass
            try:
                nodes = load_nodes()
                changed = False
                for it in nodes:
                    if name in (it.get('pgroups') or []):
                        it['pgroups'] = [g for g in it['pgroups'] if g != name] or list(VALID_PGROUPS)
                        changed = True
                if changed:
                    save_nodes(nodes)
            except Exception:
                pass
            return self.send_json(200, {'ok': True})

        if path == '/api/rebuild':
            p = subprocess.run([sys.executable, str(BASE / 'publish.py'), '--force'], cwd=str(BASE), capture_output=True, text=True, timeout=120)
            return self.send_json(200, {'ok': p.returncode == 0, 'code': p.returncode, 'output': p.stdout + p.stderr})

        self.send_error(404)

    def log_message(self, format, *args):
        pass


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == '__main__':
    ThreadedHTTPServer(('127.0.0.1', 8088), Handler).serve_forever()
