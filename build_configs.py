#!/usr/bin/env python3
"""按 README_CONFIG_RULES.md 生成 merged_jp_MMDD.yaml 等配置。

用法: python build_configs.py [--force]   (依赖 pyyaml)
每次运行先重新拉取全部订阅并覆盖 _subs/ 快照；某个订阅拉取失败时沿用其旧快照。
若有效节点与当前目录下的 merged_*_MMDD.yaml 完全一致，则跳过归档与重生成（传 --force 可强制重建）。
非当天的历史配置在生成新配置时会自动移入 _archive/MMDD/。
"""
import base64
import contextlib
import http.client
import io
import ipaddress
import os
import re
import socket
import time
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from rule_overrides import (
    AI_DOMAIN_SUFFIX, APPLE_DOMAIN_SUFFIX, APPLE_IP_CIDRS,
    CLAUDE_DOMAIN_SUFFIX, CLAUDE_IP_CIDRS,
    GOOGLE_DOMAIN_SUFFIX, GROUP_PAIRS, IP_SENSITIVE_GROUP_KEYS,
    META_DOMAIN_SUFFIX, META_IP_CIDRS,
    MINING_DOMAIN_SUFFIX, MINING_IP_CIDRS, OVERRIDABLE_KEYS,
    YOUTUBE_DOMAINS, apply_overrides,
)
from node_loader import (ASIAN_REGIONS, COUNTRY_GROUP_CODES, REGIONS, load_custom_groups,
                         public_group_names, valid_pgroups,
                         load_sources, load_upstream_nodes, node_signature, region_of, valid_pgroups)

ROOT = Path(__file__).parent
sys.stdout.reconfigure(encoding='utf-8')

import json as _json
import panel_db

def load_overrides(owner=None):
    owner = owner or panel_db.get_admin_user(ROOT)
    try:
        items = panel_db.load_rule_overrides_list(ROOT, owner)
    except Exception as e:
        print(f'[规则覆盖] 读取失败: {e}')
        return []
    return items if isinstance(items, list) else []


def load_custom_rules(owner=None):
    owner = owner or panel_db.get_admin_user(ROOT)
    items = panel_db.load_custom_rules_list(ROOT, owner)
    rules = []
    for it in items:
        if not it.get('enabled', True):
            continue
        rtype = str(it.get('type', '')).strip()
        val = str(it.get('value', '')).strip()
        tgt = str(it.get('target', '')).strip()
        if rtype and val and tgt:
            rules.append(f'{rtype},{val},{tgt}')
    return rules

USER_AGENT = 'clash-verge/v2.2.3'  # 让订阅返回 Clash YAML 格式

MAX_FETCH_BYTES = 16 * 1024 * 1024  # 订阅响应大小上限，防内存耗尽


# Python 3.12 的 is_global 会把 100.64.0.0/10（CGNAT 共享地址，含云元数据 100.100.100.200）误判为公网，
# 这里显式拦截这些网段，不依赖 is_global 的版本差异。
_EXTRA_BLOCKED = [ipaddress.ip_network(n) for n in (
    '0.0.0.0/8', '100.64.0.0/10', '192.0.0.0/24', '198.18.0.0/15', '240.0.0.0/4',
    '255.255.255.255/32', '::/128', '::1/128', '64:ff9b::/96', '100::/64',
    '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8')]


def _resolve_global_ip(hostname):
    """解析主机名并校验全部结果均为公网地址，返回第一个 IP（连接时固定使用，防 DNS 重绑定）。"""
    infos = socket.getaddrinfo(hostname, None)
    if not infos:
        raise ValueError('无法解析主机')
    ips = []
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global or any(ip.version == net.version and ip in net for net in _EXTRA_BLOCKED):
            raise ValueError('目标地址非公网，已拒绝')
        ips.append(str(ip))
    return ips[0]


def _validate_fetch_url(url):
    """SSRF 防护：仅允许 http/https，且目标主机必须解析到公网地址。"""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise ValueError('不支持的订阅地址')
    _resolve_global_ip(parts.hostname)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """连接时使用已校验的 IP，不再二次解析域名；Host 头仍为原主机名。"""

    def __init__(self, host, pinned_ip, **kw):
        super().__init__(host, **kw)
        self._pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """同上；TLS 证书按原主机名校验（SNI/主机名验证不受固定 IP 影响）。"""

    def __init__(self, host, pinned_ip, **kw):
        super().__init__(host, **kw)
        self._pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _fetch_url(url, ctx=None, timeout=30, max_bytes=MAX_FETCH_BYTES, ua=None):
    """SSRF 安全拉取：每跳（含重定向）先解析校验公网 IP，连接时固定该 IP；响应大小受限。"""
    for _hop in range(6):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ('http', 'https') or not parts.hostname:
            raise ValueError('不支持的订阅地址')
        pinned = _resolve_global_ip(parts.hostname)
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        path = parts.path or '/'
        if parts.query:
            path += '?' + parts.query
        if parts.scheme == 'https':
            conn = _PinnedHTTPSConnection(parts.hostname, pinned, port=port, timeout=timeout,
                                          context=ctx or ssl.create_default_context())
        else:
            conn = _PinnedHTTPConnection(parts.hostname, pinned, port=port, timeout=timeout)
        try:
            conn.request('GET', path, headers={'User-Agent': ua or USER_AGENT, 'Accept-Encoding': 'identity'})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader('Location')
                if not loc:
                    raise ValueError('重定向缺少 Location')
                url = urllib.parse.urljoin(url, loc)
                continue
            if resp.status != 200:
                raise ValueError(f'HTTP {resp.status}')
            chunks, total = [], 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f'响应超过大小上限 {max_bytes // 1024 // 1024} MB，已中止')
                chunks.append(chunk)
            return b''.join(chunks)
        finally:
            conn.close()
    raise ValueError('重定向次数过多')

def _record_fetch(sid, ok, count=None, error=None, owner=None):
    """记录每个订阅源的最后拉取时间/节点数到 panel.db（面板表格显示用）。"""
    owner = owner or panel_db.get_admin_user(ROOT)
    panel_db.record_fetch(ROOT, sid, ok, count, error, owner=owner)


def fetch_subs(owner, sources):
    """拉取某用户的全部订阅；拉取或校验失败时保留并使用上次的快照。"""
    for fname, (tag, _, url, insecure, _pg) in sources.items():
        path = ROOT / fname
        sid = fname.split('/')[-1][:-5]  # _subs/{owner}__{sid}.yaml
        sid = sid.split('__', 1)[1] if '__' in sid else sid
        try:
            ctx = ssl.create_default_context()
            if insecure:  # 该订阅使用 IP 直连 HTTPS，证书与地址不匹配（仅管理员可开启）
                print(f'[警告] {tag}: 该订阅源跳过 HTTPS 证书验证，存在中间人篡改风险')
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            text = _fetch_url(url, ctx=ctx).decode('utf-8')
            data = yaml.safe_load(text)
            if not isinstance(data, dict) or not data.get('proxies'):
                raise ValueError('返回内容不是含 proxies 的 Clash 配置')
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix('.tmp')
            tmp.write_text(text, encoding='utf-8', newline='\n')
            tmp.replace(path)
            _record_fetch(sid, True, len(data['proxies']), owner=owner)
            print(f'[拉取成功] {tag}: {len(data["proxies"])} 个节点')
        except Exception as e:
            err = '返回内容不是有效的 Clash 配置' if isinstance(e, yaml.YAMLError) else e
            _record_fetch(sid, False, error=err, owner=owner)
            if path.exists():
                print(f'[拉取失败] {tag}: {err}，使用旧快照 {fname}')
            else:
                print(f'[拉取失败] {tag}: {err}，且无旧快照，跳过')


# ---------------- 外部规则集 (Shadowrocket-ADBlock-Rules-Forever@release) ----------------
SR_ADBLOCK_BASE = 'https://cdn.jsdmirror.com/gh/Johnshall/Shadowrocket-ADBlock-Rules-Forever@release'
EXTERNAL_RULES = {
    '_rules/sr_ad_only.conf': f'{SR_ADBLOCK_BASE}/sr_ad_only.conf',
    '_rules/sr_top500_whitelist.conf': f'{SR_ADBLOCK_BASE}/sr_top500_whitelist.conf',
}


def fetch_external_rules():
    """拉取 Shadowrocket-ADBlock-Rules-Forever 最新规则；失败时沿用 _rules/ 本地快照。返回逐文件结果。"""
    results = []
    for fname, url in EXTERNAL_RULES.items():
        path = ROOT / fname
        try:
            text = _fetch_url(url, ua='Mozilla/5.0').decode('utf-8')
            if '[Rule]' not in text:
                raise ValueError('返回内容缺少 [Rule] 段')
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix('.tmp')
            tmp.write_text(text, encoding='utf-8', newline='\n')
            tmp.replace(path)
            print(f'[规则拉取成功] {fname}')
            results.append({'file': fname, 'ok': True, 'msg': f'{len(text) // 1024} KB'})
        except Exception as e:
            if path.exists():
                print(f'[规则拉取失败] {fname}: {e}，使用旧快照')
                results.append({'file': fname, 'ok': False, 'msg': f'{e}'[:120]})
            else:
                print(f'[规则拉取失败] {fname}: {e}，且无旧快照，跳过')
                results.append({'file': fname, 'ok': False, 'msg': f'{e}（无旧快照）'[:120]})
    return results


DUSTIN_GEODATA_BASE = 'https://cdn.jsdmirror.com/gh/DustinWin/ruleset_geodata@mihomo-geodata'
GEOX_URLS = {
    'geoip': f'{DUSTIN_GEODATA_BASE}/geoip.dat',
    'geosite': f'{DUSTIN_GEODATA_BASE}/geosite.dat',
    'mmdb': f'{DUSTIN_GEODATA_BASE}/Country.mmdb',
}


def check_rule_links():
    """逐个下载全部链接型规则集（Clash providers + SR .list + geodata），报告可用性与规模。

    链接类规则的内容由客户端按 interval 自动拉取；这里检测链接本身是否可用。"""
    import concurrent.futures
    targets = [(f'Clash · {name}', prov['url']) for name, prov in PROVIDERS.items()]
    seen = set()
    for names in SR_RULESET_MAP.values():
        for bm in names:
            if bm in seen:
                continue
            seen.add(bm)
            targets.append((f'SR · {bm}', f'{SR_RULE_BASE}/{bm}/{bm}.list'))
    targets += [
        ('GEOIP · geoip.dat', GEOX_URLS['geoip']),
        ('GEOIP · geosite.dat', GEOX_URLS['geosite']),
        ('GEOIP · Country.mmdb', GEOX_URLS['mmdb']),
    ]

    def _one(item):
        name, url = item
        try:
            data = _fetch_url(url, timeout=20, max_bytes=32 * 1024 * 1024, ua='Mozilla/5.0')
            if url.endswith(('.txt', '.list')):
                n = sum(1 for ln in data.decode('utf-8', 'ignore').splitlines()
                        if ln.strip() and not ln.strip().startswith(('#', 'payload:')))
                return {'name': name, 'ok': True, 'detail': f'{n} 条'}
            kb = len(data) / 1024
            return {'name': name, 'ok': True, 'detail': f'{kb:.1f} KB' if kb < 1 else f'{kb:.0f} KB'}
        except Exception as e:
            return {'name': name, 'ok': False, 'detail': f'{type(e).__name__}: {e}'[:120]}

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        return list(ex.map(_one, targets))


TEST_URL = 'https://cp.cloudflare.com/generate_204'

# ---------------- 读取并清洗节点（按用户；停用/分组覆盖见 panel.db node_overrides） ----------------
def load_user_nodes(owner):
    """某用户的全部有效节点（上游启用节点 + 单节点）。"""
    upstream, _stats = load_upstream_nodes(ROOT, owner)
    seen_sig = {node_signature(n['proxy']) for n in upstream}
    seen_name = {n['proxy']['name'] for n in upstream}
    out = [n for n in upstream if n.get('enabled', True)]
    load_single_nodes(owner, out, seen_sig, seen_name)
    return out


# Widened SOCKS5 proxy removed 2026-11-25 (dead node, user request).
# Was 157.238.191.38:8022, Google group only, via kirby AnyTLS dialer-proxy.


# ---------------- 用户单节点（面板粘贴 V2Ray 链接自动转换而来，存 panel.db） ----------------
def load_single_nodes(owner, nodes, seen_sig, seen_name):
    try:
        items = panel_db.load_single_nodes_list(ROOT, owner)
    except Exception as e:
        print(f'[单节点] 读取失败: {e}，跳过')
        return
    if not isinstance(items, list):
        return
    for it in items:
        if not isinstance(it, dict) or not it.get('enabled', True):
            continue
        p = it.get('clash') or {}
        if p.get('type') not in ('vless', 'vmess', 'trojan', 'ss', 'hysteria2', 'anytls'):
            print(f"[单节点] 跳过不支持的协议: {it.get('name')}")
            continue
        if not p.get('server') or not isinstance(p.get('port'), int):
            print(f"[单节点] 跳过缺少服务器/端口的节点: {it.get('name')}")
            continue
        new = dict(p)
        new_name = f"[单节点] {it.get('name') or p.get('name') or 'single'}"
        base, i = new_name, 2
        while new_name in seen_name:
            new_name = f'{base} #{i}'
            i += 1
        seen_name.add(new_name)
        new['name'] = new_name
        sig = repr(sorted((k, repr(v)) for k, v in new.items() if k != 'name'))
        if sig in seen_sig:
            print(f'[单节点] 与已有节点重复，跳过: {new_name}')
            continue
        seen_sig.add(sig)
        reg = it.get('region') or ''
        reg = reg if reg in REGIONS else region_of(new_name)
        # 订阅已合并为一个全量包，不再按 us/jp/sg 分包：单节点只进 full，
        # 旧数据里残留的 us/jp/sg 在这里直接归一化掉。
        groups = ['full']
        _valid_pg = set(valid_pgroups(ROOT, owner))
        _pub_pg = public_group_names(ROOT, owner)
        pgroups = it.get('pgroups')
        if not isinstance(pgroups, list) or not pgroups:
            pgroups = list(_pub_pg)
        pgroups = [g for g in pgroups if g in _valid_pg] or list(_pub_pg)
        nodes.append({'proxy': new, 'region': reg, 'ai': False, 'groups': groups,
                      'pgroups': pgroups, 'single': True})
        print(f"[单节点] 已加载: {new_name} (地区 {reg or '全量'})")


# ---------------- AI 分流规则 ----------------
AI_RULES = [f'DOMAIN-SUFFIX,{d},纯净专线' for d in AI_DOMAIN_SUFFIX] + [
    'RULE-SET,AI-Site,纯净专线',
    'RULE-SET,OpenAI-Site,纯净专线',
    'RULE-SET,AI-IP,纯净专线',
    'RULE-SET,OpenAI-IP,纯净专线',
]

# Google 服务域名 -> Google 策略组（在 AI 规则之前匹配）
GOOGLE_RULES = [f'DOMAIN-SUFFIX,{d},Google' for d in GOOGLE_DOMAIN_SUFFIX]

# Meta 服务域名 + Meta 规则集 -> Meta 策略组（在 AI 规则之前匹配，与 Google 分组同构）
META_RULES = [f'DOMAIN-SUFFIX,{d},Meta' for d in META_DOMAIN_SUFFIX] + [
    'RULE-SET,Meta-Site,Meta',
]
# Meta IP 段（AS32934）-> Meta；放在广告规则之前，避免被广告规则拦截
META_IP_RULES = [f'IP-CIDR,{c},Meta' for c in META_IP_CIDRS]

# Claude 服务域名 -> Claude 策略组（在 AI 规则之前匹配，与 Meta 分组同构；
# HosheaPDNX 没有 Claude 目录，blackmatrix7 的 Claude 列表只有 3 条且其中 2 条已在上面，故不另加规则集）
CLAUDE_RULES = [f'DOMAIN-SUFFIX,{d},Claude' for d in CLAUDE_DOMAIN_SUFFIX]
# Claude IP 段（AS399358）-> Claude；放在广告规则之前，避免被广告规则拦截
CLAUDE_IP_RULES = [f'IP-CIDR,{c},Claude' for c in CLAUDE_IP_CIDRS]

# Apple 服务域名 -> Apple 策略组（在 AI 规则之前匹配，与 Meta 分组同构；
# 域名规则放在白名单 apple.com DIRECT 之前，故 apple.com 优先走 Apple 组）
APPLE_RULES = [f'DOMAIN-SUFFIX,{d},Apple' for d in APPLE_DOMAIN_SUFFIX]
# Apple IP 段（AS714 + AS6185）-> Apple；放在广告规则之前，避免被广告规则拦截；
# 也在 Apple-Site / Apple-IP（DIRECT）之前，故 Apple 域名解析到 Apple IP 时优先走 Apple 组
APPLE_IP_RULES = [f'IP-CIDR,{c},Apple' for c in APPLE_IP_CIDRS]

# 挖矿矿池域名 -> 挖矿专用（在 AI 规则之后、广告规则之前匹配）
MINING_RULES = [f'DOMAIN-SUFFIX,{d},挖矿专用' for d in MINING_DOMAIN_SUFFIX]
# SRBMiner 抽水节点 IP -> 挖矿专用（与矿池域名规则相邻；no-resolve 由 add_no_resolve 统一加）
MINING_IP_RULES = [f'IP-CIDR,{c},挖矿专用' for c in MINING_IP_CIDRS]

# 对 IP 频繁变更敏感的海外服务（各公司独立分组，默认走 手动选择，可在内置规则里单独改向）
IP_SENSITIVE_RULES = [
    f'{kind},{val},手动选择'
    for gk in IP_SENSITIVE_GROUP_KEYS
    for kind, val in GROUP_PAIRS[gk]
]
IP_SENSITIVE_DOMAINS = {
    val
    for gk in IP_SENSITIVE_GROUP_KEYS
    for kind, val in GROUP_PAIRS[gk]
    if kind in ('DOMAIN-SUFFIX', 'DOMAIN')
}

# ---------------- rule-providers ----------------
BASE_URL = 'https://cdn.jsdmirror.com/gh/HosheaPDNX/rule-set@V2.0.0/mihomo'


def provider(name, folder, behavior, fmt='mrs'):
    return {
        'type': 'http', 'behavior': behavior, 'format': fmt,
        'url': f'{BASE_URL}/{folder}/{name}.{fmt}',
        'path': f'./ruleset/{name}.{fmt}', 'proxy': 'DIRECT', 'interval': 86400,
    }


RULE_SETS = [
    ('AI', 'I'), ('OpenAI', 'S I'), ('Apple', 'I'), ('Bahamut', 'S'), ('Bilibili', 'I'),
    ('Discord', 'S'), ('Google', 'I'), ('GoogleFCM', 'S'),
    ('Spotify', 'I'), ('Steam', 'S'), ('Telegram', 'S'),
]

# DustinWin/ruleset_geodata 每日构建的 .mrs 二进制规则集与 .list 规则集（mihomo-ruleset 分支）；
# 其余 3 个 DustinWin 未单独拆分的规则集（icloud / 全量 google / greatfire）继续使用 MetaCubeX .mrs。
DUSTIN_MRS_BASE = 'https://cdn.jsdmirror.com/gh/DustinWin/ruleset_geodata@mihomo-ruleset'
DUSTIN_MRS_SETS = [
    ('AI-Site', 'domain', 'ai.mrs'),
    ('Bilibili-Site', 'domain', 'bilibili.mrs'),
    ('Microsoft-Site', 'domain', 'microsoft-cn.mrs'),
    ('Netflix-Site', 'domain', 'netflix.mrs'),
    ('Netflix-IP', 'ipcidr', 'netflixip.mrs'),
    ('Speedtest-Site', 'domain', 'networktest.mrs'),
    ('Spotify-Site', 'domain', 'spotify.mrs'),
    ('TikTok-Site', 'domain', 'tiktok.mrs'),
    ('reject', 'domain', 'ads.mrs'),
    ('apple', 'domain', 'apple-cn.mrs'),
    ('proxy', 'domain', 'proxy.mrs'),
    ('direct', 'domain', 'cn.mrs'),
    ('private', 'domain', 'private.mrs'),
    ('gfw', 'domain', 'gfw.mrs'),
    ('tld-not-cn', 'domain', 'tld-proxy.mrs'),
    ('telegramcidr', 'ipcidr', 'telegramip.mrs'),
    ('cncidr', 'ipcidr', 'cnip.mrs'),
    ('lancidr', 'ipcidr', 'privateip.mrs'),
]

# MetaCubeX 官方每日构建的 .mrs 二进制规则集（保留 DustinWin 未单独提供的全量规则集：
# google-cn 不含 google.com 等海外全量域名，故 google 保留 MetaCubeX geosite/google.mrs）。
METACUBEX_MRS_BASE = 'https://cdn.jsdmirror.com/gh/MetaCubeX/meta-rules-dat@meta/geo'
METACUBEX_MRS_SETS = [
    ('icloud', 'domain', 'geosite/icloud.mrs'),
    ('google', 'domain', 'geosite/google.mrs'),
    ('greatfire', 'domain', 'geosite/greatfire.mrs'),
]


def extra_providers():
    out = {name: {'type': 'http', 'behavior': behavior, 'format': 'mrs',
                  'url': f'{DUSTIN_MRS_BASE}/{rel}', 'path': f'./ruleset/{name}.mrs',
                  'proxy': 'DIRECT', 'interval': 86400}
           for name, behavior, rel in DUSTIN_MRS_SETS}
    for name, behavior, rel in METACUBEX_MRS_SETS:
        out[name] = {'type': 'http', 'behavior': behavior, 'format': 'mrs',
                     'url': f'{METACUBEX_MRS_BASE}/{rel}', 'path': f'./ruleset/{name}.mrs',
                     'proxy': 'DIRECT', 'interval': 86400}
    # Mihomo 的 .mrs 格式仅支持 domain 与 ipcidr，不支持 classical（PROCESS-NAME 等进程规则），
    # 故 applications 使用 DustinWin 的 applications.list（纯文本格式 format: text）。
    out['applications'] = {
        'type': 'http', 'behavior': 'classical', 'format': 'text',
        'url': f'{DUSTIN_MRS_BASE}/applications.list', 'path': './ruleset/applications.list',
        'proxy': 'DIRECT', 'interval': 86400,
    }
    return out


def make_providers(fmt='mrs'):
    out = {}
    for folder, kinds in RULE_SETS:
        for k in kinds.split():
            if k == 'S':
                out[f'{folder}-Site'] = provider(f'{folder}-Site', folder, 'domain', fmt)
            else:
                out[f'{folder}-IP'] = provider(f'{folder}-IP', folder, 'ipcidr', fmt)
    return out


PROVIDERS = make_providers('mrs')
PROVIDERS.update(extra_providers())

# Meta-Site 不在 V2.0.0 标签里（该标签无 Meta 目录），用提交哈希固定版本
PROVIDERS['Meta-Site'] = {
    'type': 'http', 'behavior': 'domain', 'format': 'mrs',
    'url': 'https://cdn.jsdmirror.com/gh/HosheaPDNX/rule-set@64f73e99a899ff94bbc1e8eb1bee7052223fface/mihomo/Meta/Meta-Site.mrs',
    'path': './ruleset/Meta-Site.mrs', 'proxy': 'DIRECT', 'interval': 86400,
}

# Shadowrocket 原生 .conf 规则集源 (blackmatrix7 Shadowrocket .list)
SR_RULE_BASE = 'https://cdn.jsdmirror.com/gh/blackmatrix7/ios_rule_script@master/rule/Shadowrocket'
SR_RULESET_MAP = {
    'AI': ['OpenAI', 'Claude', 'Gemini', 'Copilot'],
    'OpenAI': ['OpenAI'],
    'Apple': ['Apple'],
    'Bahamut': ['Bahamut'],
    'Bilibili': ['BiliBili'],
    'Discord': ['Discord'],
    'Google': ['Google'],
    'GoogleFCM': ['GoogleFCM'],
    # Whatsapp 的 .list 在 jsdmirror 上返回 421，SR 侧暂不引；WhatsApp 域名与 IP 已由 META 域名规则和 IP 段覆盖
    'Meta': ['Facebook', 'Instagram'],
    'Microsoft': ['Microsoft'],
    'Netflix': ['Netflix'],
    'Speedtest': ['Speedtest'],
    'Spotify': ['Spotify'],
    'Steam': ['Steam'],
    'Telegram': ['Telegram'],
    'TikTok': ['TikTok'],
    # 通用规则集 -> blackmatrix7 对应 .list（applications 无对应，SR 侧不引）
    'reject': ['AdvertisingLite'],
    'apple': ['Apple'],
    'icloud': ['Apple'],
    'google': ['Google'],
    'gfw': ['Global'],
    'greatfire': ['Global'],
    'proxy': ['Global'],
    'tld-not-cn': ['Global'],
    'direct': ['ChinaMax'],
    'cncidr': ['ChinaMax'],
    'private': ['Lan'],
    'lancidr': ['Lan'],
    'telegramcidr': ['Telegram'],
}


PROTECTED_DOMAINS = (
    set(AI_DOMAIN_SUFFIX)
    | set(GOOGLE_DOMAIN_SUFFIX)
    | set(META_DOMAIN_SUFFIX)
    | set(CLAUDE_DOMAIN_SUFFIX)
    | set(YOUTUBE_DOMAINS)
    | set(MINING_DOMAIN_SUFFIX)
    | IP_SENSITIVE_DOMAINS
    | {
    'cp.cloudflare.com', 'ntp.aliyun.com',
    # 2026-12-03 已移除内联（由 Meta-Site / OpenAI-Site 规则集覆盖），但仍保护不被 SR 补充规则改道
    'ai.meta.com', 'llama.meta.com', 'meta.com', 'fb.com', 'fb.me', 'facebook.net',
    'fbcdn.com', 'fbsbx.com', 'facebookmail.com', 'fbmessenger.com', 'fbworkmail.com',
    'messenger.com', 'm.me', 'whatsapp.com', 'whatsapp.net', 'wa.me', 'ig.me',
    'oculus.com', 'workplace.com', 'internet.org', 'freebasics.com',
    'openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com',
}
)


def _iter_section_rules(path):
    """逐行读取 .conf 文件中 [Rule] 段的非空、非注释规则及所属注释标题。"""
    if not path.exists():
        return
    in_rule = False
    section = ''
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('['):
            in_rule = (line == '[Rule]')
            continue
        if not in_rule:
            continue
        if line.startswith('#'):
            section = line
            continue
        yield section, line


def load_sr_ad_rules():
    """加载 sr_ad_only.conf 的全部反广告规则，统一指向 Rejected 策略组并剔除 IPv6。"""
    rules = []
    seen = set()
    for _, line in _iter_section_rules(ROOT / '_rules/sr_ad_only.conf'):
        parts = [p.strip() for p in line.split(',')]
        if len(parts) < 2:
            continue
        kind, val = parts[0], parts[1]
        if kind not in ('DOMAIN-SUFFIX', 'DOMAIN', 'DOMAIN-KEYWORD', 'IP-CIDR'):
            continue
        if kind == 'IP-CIDR' and ':' in val:
            continue  # 关闭 IPv6
        if kind in ('DOMAIN-SUFFIX', 'DOMAIN') and val in PROTECTED_DOMAINS:
            continue
        key = (kind, val)
        if key in seen:
            continue
        seen.add(key)
        rule = f'{kind},{val},Rejected'
        if kind == 'IP-CIDR':
            rule += ',no-resolve'
        rules.append(rule)
    return rules


def load_sr_whitelist_supplements(proxy_group):
    """从 sr_top500_whitelist.conf 提取不与核心策略冲突的补充直连/代理规则。"""
    skip_sections = (
        '苹果', 'APPLE NEWS', 'OneDrive', 'Bing', 'New Bing', '防止 bing',
        'Google Voice', 'Telegram', 'Copilot',
    )
    proxy_rules, direct_rules = [], []
    seen = set()
    for section, line in _iter_section_rules(ROOT / '_rules/sr_top500_whitelist.conf'):
        # 去除行尾内联注释
        clean = line.split('#', 1)[0].strip()
        parts = [p.strip() for p in clean.split(',')]
        if len(parts) < 3:
            continue
        kind, val, target = parts[0], parts[1], parts[2].upper()
        if kind not in ('DOMAIN-SUFFIX', 'DOMAIN', 'DOMAIN-KEYWORD', 'IP-CIDR'):
            continue
        if kind == 'IP-CIDR' and ':' in val:
            continue  # 关闭 IPv6
        if kind == 'DOMAIN-SUFFIX' and val == 'cn':
            continue
        if kind == 'IP-CIDR' and val in ('192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12', '127.0.0.0/8'):
            continue
        if any(kw.lower() in section.lower() for kw in skip_sections):
            continue
        if kind in ('DOMAIN-SUFFIX', 'DOMAIN') and val in PROTECTED_DOMAINS:
            continue
        key = (kind, val)
        if key in seen:
            continue
        seen.add(key)
        if target == 'PROXY':
            r = f'{kind},{val},{proxy_group}'
            if kind == 'IP-CIDR':
                r += ',no-resolve'
            proxy_rules.append(r)
        elif target == 'DIRECT':
            r = f'{kind},{val},DIRECT'
            if kind == 'IP-CIDR':
                r += ',no-resolve'
            direct_rules.append(r)
    return proxy_rules, direct_rules


def add_no_resolve(rules):
    """IP 类规则统一加 no-resolve，避免命中规则时触发本地真实 DNS 解析(防泄露)。"""
    out = []
    for r in rules:
        parts = r.split(',')
        is_ip = (parts[0] in ('GEOIP', 'IP-CIDR', 'IP-CIDR6') or
                 (parts[0] == 'RULE-SET' and (parts[1].endswith('-IP')
                  or parts[1] in ('telegramcidr', 'cncidr', 'lancidr'))))
        if is_ip and 'no-resolve' not in parts:
            r += ',no-resolve'
        out.append(r)
    return out


def common_rules(match_group, owner=None):
    """已识别的国外网站走自动选择；未匹配流量走 match_group。"""
    owner = owner or panel_db.get_admin_user(ROOT)
    proxy = '自动选择'
    sr_proxy_sup, sr_direct_sup = load_sr_whitelist_supplements(proxy)
    _defaults = [{'key': k, 'target': v, 'enabled': True}
                 for k, v in panel_db.load_builtin_defaults(ROOT).items() if k in OVERRIDABLE_KEYS]
    return apply_overrides(add_no_resolve(
        ['DOMAIN,cp.cloudflare.com,DIRECT',
         # DoH 服务器 IP 必须走代理，防止 DNS 查询被直连泄露
         f'IP-CIDR,1.1.1.1/32,{proxy},no-resolve',
         f'IP-CIDR,1.0.0.1/32,{proxy},no-resolve',
         f'IP-CIDR,8.8.8.8/32,{proxy},no-resolve',
         f'IP-CIDR,8.8.4.4/32,{proxy},no-resolve',
         'AND,((DST-PORT,443),(NETWORK,UDP)),REJECT',
         'DOMAIN,ntp.aliyun.com,DIRECT',
         ]
        + load_custom_rules(owner)
        + ['RULE-SET,applications,DIRECT']
        + GOOGLE_RULES
        + META_RULES
        + META_IP_RULES
        + CLAUDE_RULES
        + CLAUDE_IP_RULES
        + APPLE_RULES
        + APPLE_IP_RULES
        + AI_RULES
        + IP_SENSITIVE_RULES
        + MINING_RULES
        + MINING_IP_RULES
        # 广告/追踪：AI 规则之后、其他分流之前，用 DustinWin ads (reject) 交给 Rejected 组
        # （2026-11-21 起不再内联 sr_ad_only 的 5.3 万条：订阅文件 2.5MB 太大、加载太慢；如需恢复，把下面 SR_AD_RULES 加回）
        + ['RULE-SET,reject,Rejected']
        + [f'DOMAIN-KEYWORD,msftconnecttest.com,{proxy}',
           f'DOMAIN-KEYWORD,msftncsi.com,{proxy}']
        + ['RULE-SET,Telegram-Site,Telegram']
        + [f'RULE-SET,{n}-Site,{proxy}' for n in
           ['Bahamut', 'Netflix', 'Speedtest', 'Spotify', 'Steam']]
        + ['RULE-SET,Discord-Site,手动选择',
           'RULE-SET,TikTok-Site,手动选择']
        + sr_proxy_sup
        + ['RULE-SET,Bilibili-Site,DIRECT',
           'RULE-SET,apple,DIRECT',
           'RULE-SET,icloud,DIRECT',
           # YouTube 页面及视频/CDN 资源必须优先于 Google 规则匹配，避免进入 纯净专线。
           'DOMAIN-SUFFIX,youtube.com,YouTube',
           'DOMAIN-SUFFIX,youtu.be,YouTube',
           'DOMAIN-SUFFIX,youtube-nocookie.com,YouTube',
           'DOMAIN-SUFFIX,youtubei.googleapis.com,YouTube',
           'DOMAIN-SUFFIX,youtube.googleapis.com,YouTube',
           'DOMAIN-SUFFIX,googlevideo.com,YouTube',
           'DOMAIN-SUFFIX,ytimg.com,YouTube',
           'DOMAIN-SUFFIX,yt.be,YouTube',
           # Google 相关规则集统一走 Google（YouTube 已在上方优先分流）。
           'RULE-SET,google,Google',
           'RULE-SET,GoogleFCM-Site,Google',
           'RULE-SET,Microsoft-Site,DIRECT',
           f'RULE-SET,gfw,{proxy}',
           f'RULE-SET,greatfire,{proxy}',
           f'RULE-SET,proxy,{proxy}',
           f'RULE-SET,tld-not-cn,{proxy}',
           'RULE-SET,direct,DIRECT',
           'RULE-SET,private,DIRECT']
        + sr_direct_sup
        + ['RULE-SET,lancidr,DIRECT',
           'RULE-SET,Bilibili-IP,DIRECT',
           f'RULE-SET,Netflix-IP,{proxy}',
           f'RULE-SET,Spotify-IP,{proxy}',
           'RULE-SET,telegramcidr,Telegram',
           'RULE-SET,Apple-IP,DIRECT',
           'RULE-SET,Google-IP,Google',
           'RULE-SET,cncidr,DIRECT',
           'GEOIP,CN,DIRECT',
           f'MATCH,{match_group}']
    ), _defaults + load_overrides(owner))


DNS_IPS = ['223.5.5.5', '119.29.29.29', '114.114.114.114']


def header():
    return {
        'port': 7890, 'socks-port': 7891, 'mixed-port': 7892,
        'allow-lan': False, 'bind-address': '*', 'mode': 'rule', 'log-level': 'warning',
        'ipv6': False, 'find-process-mode': 'strict', 'external-controller': '127.0.0.1:9090',
        'profile': {'store-selected': True, 'store-fake-ip': True},
        'unified-delay': True, 'tcp-concurrent': True,
        # Geodata 自动更新（GEOIP,CN 与 DNS geosite:cn 用；客户端每 24h 拉取 DustinWin/ruleset_geodata 数据）
        'geo-auto-update': True, 'geo-update-interval': 24,
        'geox-url': dict(GEOX_URLS),
        'ntp': {'enable': True, 'write-to-system': False, 'server': 'ntp.aliyun.com', 'port': 123, 'interval': 30},
        'sniffer': {'enable': True, 'force-dns-mapping': True, 'parse-pure-ip': True},
        'dns': {
            'enable': True, 'listen': ':53', 'enhanced-mode': 'fake-ip',
            'fake-ip-range': '198.18.0.1/16', 'fake-ip-filter-mode': 'blacklist',
            'prefer-h3': False, 'respect-rules': True, 'use-hosts': False,
            'use-system-hosts': False, 'ipv6': False,
            'fake-ip-filter': ['*.lan', '*.local', '*.arpa', 'time.*.com', 'ntp.*.com',
                               '+.market.xiaomi.com', 'localhost.ptlogin2.qq.com',
                               '*.msftncsi.com', 'www.msftconnecttest.com'],
            # 防 DNS 泄露：境外域名经代理走加密 DoH(respect-rules)，国内/直连用纯 IP；不使用 fallback
            'default-nameserver': ['223.5.5.5', '119.29.29.29'],   # 仅用于解析 DoH 域名
            'proxy-server-nameserver': list(DNS_IPS),              # 仅用于解析节点域名
            'direct-nameserver': list(DNS_IPS),                    # 仅用于 DIRECT 流量
            'direct-nameserver-follow-policy': True,
            'nameserver': ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
            'nameserver-policy': {'geosite:cn,private': ['223.5.5.5', '119.29.29.29']},
        },
        'tun': {'enable': True, 'stack': 'system', 'auto-route': True, 'auto-detect-interface': True,
                'strict-route': True, 'dns-hijack': ['any:53'], 'device': 'SakuraiTunnel',
                'mtu': 1500, 'endpoint-independent-nat': True},
    }


def sanitize_rule_targets(rules, valid_groups, fallback):
    """规则目标指向不存在的组时改指向 fallback（组被改名/删除后不让订阅报错）。"""
    ok = set(valid_groups) | {'DIRECT', 'REJECT', 'REJECT-DROP'}
    out = []
    for r in rules:
        parts = r.split(',')
        if not parts:
            out.append(r)
            continue
        idx = len(parts) - 1
        if parts[idx] == 'no-resolve' and idx > 0:
            idx -= 1
        if parts[idx] not in ok:
            parts[idx] = fallback
            r = ','.join(parts)
        out.append(r)
    return out


def _google_first_node():
    try:
        return str(panel_db.load_config(ROOT).get('google_first_node', '') or '')
    except Exception:
        return ''


def build(selected, with_extra, owner, nodes):
    groups_meta = load_custom_groups(ROOT, owner)
    public_names = [g['name'] for g in groups_meta if g.get('visibility') == 'public']

    def _pg(n, g):
        pg = n.get('pgroups')
        return g in (pg if pg is not None else public_names)

    # proxies: 本分组的节点 + 其他地区的上游节点（宽池组需要引用它们）；未加入本分组的单节点不出现
    included = {n['proxy']['name'] for n in selected}
    proxy_nodes = list(selected)
    for n in nodes:
        if n['proxy']['name'] not in included and not n.get('single'):
            proxy_nodes.append(n)
    proxies = [n['proxy'] for n in proxy_nodes]

    def _region_ok(n, region):
        r = n.get('region')
        if region == 'NONE':
            return False
        if region == '':
            return True
        if region == 'NOT_HK':
            return r != 'HK'
        if region == 'ASIA':
            return r in ASIAN_REGIONS
        if region == 'OTHER':
            return r not in COUNTRY_GROUP_CODES
        return r == region

    def _members(g):
        pool = proxy_nodes  # 宽池已取消：成员只按 pgroups 选择 + 地区过滤判定，香港节点同样按选择加入
        names = [n['proxy']['name'] for n in pool
                 if _pg(n, g['name']) and _region_ok(n, g.get('region') or '')
                 and n.get('groups') != []]
        if g['name'] == 'Google':
            # Google 组排序：google_proxy 节点优先；config.google_first_node 指定的节点排第一（默认出口）
            gp = [n['proxy']['name'] for n in selected
                  if n.get('groups') != [] and n.get('google_proxy') and _pg(n, 'Google')]
            names = gp + [x for x in names if x not in gp]
            first_node = _google_first_node()
            if first_node and first_node in names:
                names.remove(first_node)
                names.insert(0, first_node)
        return names

    members = {g['name']: _members(g) for g in groups_meta}
    # 国家组（region 为国家代码/OTHER）：无成员时不输出（与旧逻辑一致）
    emitted_country = [g['name'] for g in groups_meta
                       if (g.get('region') or '') not in ('', 'NOT_HK', 'ASIA', 'NONE')
                       and members[g['name']]] if with_extra else []
    emitted = []
    for g in groups_meta:
        region = g.get('region') or ''
        is_country = region not in ('', 'NOT_HK', 'ASIA', 'NONE')
        if is_country and (not with_extra or not members[g['name']]):
            continue
        emitted.append(g['name'])
    emitted_set = set(emitted)

    def _refs(refs):
        return [r for r in (refs or []) if r in emitted_set or r in ('DIRECT', 'REJECT', 'REJECT-DROP')]

    def _country_refs(g):
        # 非国家组默认引用全部国家组（分组编辑里可关：include_country='none'）；国家组不引用（避免自引用）
        if (g.get('region') or '') not in ('', 'NOT_HK', 'ASIA', 'NONE'):
            return []
        if (g.get('include_country') or '') == 'none':
            return []
        return list(emitted_country)

    groups = []
    for g in groups_meta:
        if g['name'] not in emitted_set:
            continue
        plist = (_refs(g.get('prefix')) + members[g['name']]
                 + _country_refs(g) + _refs(g.get('suffix')))
        if not plist:
            plist = ['DIRECT']
        if g['type'] == 'url-test':
            groups.append({'name': g['name'], 'type': 'url-test', 'url': g.get('url') or TEST_URL,
                           'interval': int(g.get('interval') or 180),
                           'tolerance': int(g.get('tolerance') or 25),
                           'lazy': True, 'proxies': plist})
        elif g['type'] == 'fallback':
            groups.append({'name': g['name'], 'type': 'fallback', 'url': g.get('url') or TEST_URL,
                           'interval': int(g.get('interval') or 300), 'lazy': True, 'proxies': plist})
        else:
            groups.append({'name': g['name'], 'type': 'select', 'proxies': plist})
    exit_group = '漏网之鱼' if '漏网之鱼' in emitted_set else (emitted[0] if emitted else 'DIRECT')
    cfg = header()
    cfg['proxies'] = proxies
    cfg['proxy-groups'] = groups
    cfg['rule-providers'] = PROVIDERS
    _fb = '自动选择' if '自动选择' in emitted_set else exit_group
    cfg['rules'] = sanitize_rule_targets(common_rules(exit_group, owner), emitted_set, _fb)
    return cfg, len(selected), len(members.get('纯净专线', []))


def proxy_to_uri(p):
    """将 Clash 节点字典转换为 Shadowrocket 支持的标准节点分享链接 (ss/vless/hysteria2/anytls)。"""
    t = p['type']
    name = urllib.parse.quote(str(p['name']), safe='')
    srv = p['server']
    port = p['port']
    if t == 'ss':
        userinfo = f"{p['cipher']}:{p['password']}"
        b64 = base64.urlsafe_b64encode(userinfo.encode('utf-8')).decode('ascii')
        return f"ss://{b64}@{srv}:{port}#{name}"
    if t == 'socks5':
        user = urllib.parse.quote(str(p.get('username', '')), safe='')
        pwd = urllib.parse.quote(str(p.get('password', '')), safe='')
        auth = f"{user}:{pwd}@" if user or pwd else ''
        return f"socks5://{auth}{srv}:{port}#{name}"
    if t == 'vmess':
        j = {'v': '2', 'ps': str(p['name']), 'add': srv, 'port': str(port), 'id': p['uuid'],
             'aid': str(p.get('alterId', 0)), 'scy': p.get('cipher', 'auto'),
             'net': p.get('network', 'tcp'), 'type': 'none', 'host': '', 'path': '', 'tls': ''}
        if p.get('tls'):
            j['tls'] = 'tls'
        if p.get('servername'):
            j['sni'] = p['servername']
        if p.get('client-fingerprint'):
            j['fp'] = p['client-fingerprint']
        if p.get('alpn'):
            j['alpn'] = ','.join(p['alpn'])
        wo = p.get('ws-opts') or {}
        if wo.get('path'):
            j['path'] = wo['path']
        host = (wo.get('headers') or {}).get('Host')
        if host:
            j['host'] = host
        go = p.get('grpc-opts') or {}
        if go.get('grpc-service-name'):
            j['serviceName'] = go['grpc-service-name']
        b64 = base64.urlsafe_b64encode(_json.dumps(j, ensure_ascii=False).encode('utf-8')).decode('ascii').rstrip('=')
        return f"vmess://{b64}"
    if t == 'trojan':
        q = {}
        if p.get('sni'):
            q['sni'] = p['sni']
        elif p.get('servername'):
            q['sni'] = p['servername']
        if p.get('client-fingerprint'):
            q['fp'] = p['client-fingerprint']
        if p.get('alpn'):
            q['alpn'] = ','.join(p['alpn'])
        net = p.get('network', 'tcp')
        q['type'] = net
        if p.get('tls'):
            q['security'] = 'tls'
        if net == 'ws':
            wo = p.get('ws-opts') or {}
            if wo.get('path'):
                q['path'] = wo['path']
            host = (wo.get('headers') or {}).get('Host')
            if host:
                q['host'] = host
        if net == 'grpc':
            go = p.get('grpc-opts') or {}
            if go.get('grpc-service-name'):
                q['serviceName'] = go['grpc-service-name']
        if p.get('skip-cert-verify'):
            q['allowInsecure'] = '1'
        qs = urllib.parse.urlencode(q)
        pwd = urllib.parse.quote(str(p['password']), safe='')
        return f"trojan://{pwd}@{srv}:{port}?{qs}#{name}"
    if t == 'vless':
        q = {'encryption': 'none', 'type': p.get('network', 'tcp')}
        if p.get('flow'):
            q['flow'] = p['flow']
        if p.get('client-fingerprint'):
            q['fp'] = p['client-fingerprint']
        if p.get('servername'):
            q['sni'] = p['servername']
        if p.get('skip-cert-verify'):
            q['allowInsecure'] = '1'
        if 'reality-opts' in p:
            q['security'] = 'reality'
            ro = p['reality-opts']
            if ro.get('public-key'):
                q['pbk'] = ro['public-key']
            if ro.get('short-id'):
                q['sid'] = ro['short-id']
        elif p.get('tls'):
            q['security'] = 'tls'
        if 'ws-opts' in p:
            wo = p['ws-opts']
            if wo.get('path'):
                q['path'] = wo['path']
            host = (wo.get('headers') or {}).get('Host')
            if host:
                q['host'] = host
        if 'grpc-opts' in p:
            q['serviceName'] = p['grpc-opts'].get('grpc-service-name', '')
        if p.get('alpn'):
            q['alpn'] = ','.join(p['alpn'])
        qs = urllib.parse.urlencode(q)
        return f"vless://{p['uuid']}@{srv}:{port}?{qs}#{name}"
    if t == 'hysteria2':
        q = {}
        if p.get('sni'):
            q['sni'] = p['sni']
        q['insecure'] = '1' if p.get('skip-cert-verify') else '0'
        if p.get('obfs'):
            q['obfs'] = p['obfs']
        if p.get('obfs-password'):
            q['obfs-password'] = p['obfs-password']
        mport = p.get('ports') or p.get('mport')
        if mport:
            q['mport'] = str(mport)
        qs = urllib.parse.urlencode(q)
        pwd = urllib.parse.quote(str(p['password']), safe='')
        return f"hysteria2://{pwd}@{srv}:{port}/?{qs}#{name}"
    if t == 'anytls':
        q = {}
        if p.get('sni'):
            q['sni'] = p['sni']
        q['insecure'] = '1' if p.get('skip-cert-verify') else '0'
        qs = urllib.parse.urlencode(q)
        pwd = urllib.parse.quote(str(p['password']), safe='')
        return f"anytls://{pwd}@{srv}:{port}/?{qs}#{name}"
    if t == 'ssr':
        def b64u(s):
            return base64.urlsafe_b64encode(str(s).encode('utf-8')).decode('ascii').rstrip('=')
        core = f"{srv}:{port}:{p['protocol']}:{p['cipher']}:{p['obfs']}:{b64u(p['password'])}"
        params = [f"remarks={b64u(p['name'])}"]
        if p.get('obfs-param'):
            params.append(f"obfsparam={b64u(p['obfs-param'])}")
        if p.get('protocol-param'):
            params.append(f"protoparam={b64u(p['protocol-param'])}")
        return f"ssr://{b64u(core + '/?' + '&'.join(params))}"
    raise ValueError(f'未知协议: {t}')


def _sr_all_sources(owner=None):
    owner = owner or panel_db.get_admin_user(ROOT)
    try:
        items = panel_db.load_sources_list(ROOT, owner)
    except Exception:
        return []
    return items if isinstance(items, list) else []


def _sr_eff_pgroups(it, valid, public_names):
    pg = it.get('pgroups')
    if isinstance(pg, list):
        return [g for g in pg if g in valid]
    return list(public_names)


# SR 按节点名匹配地区（SR 无法按节点属性过滤，只能用名字正则）
SR_REGION_REGEX = {
    'US': r'policy-regex-filter=^\[.*(?:🇺🇸|美国|US(?![A-Za-z])).*',
    'JP': r'policy-regex-filter=^\[.*(?:🇯🇵|日本|JP-).*',
    'SG': r'policy-regex-filter=^\[.*(?:🇸🇬|新加坡|SG-).*',
    'TW': r'policy-regex-filter=^\[.*(?:🇹🇼|🇨🇳|台湾|TW-).*',
    'KR': r'policy-regex-filter=^\[.*(?:🇰🇷|韩国|KR-).*',
    'HK': r'policy-regex-filter=^\[.*(?:🇭🇰|香港|HK-).*',
    'GB': r'policy-regex-filter=^\[.*(?:🇬🇧|英国|GB-).*',
    'IN': r'policy-regex-filter=^\[.*(?:🇮🇳|印度(?![尼])|IN(?![A-Za-z])).*',
    'DE': r'policy-regex-filter=^\[.*(?:🇩🇪|德国|DE-).*',
    'ASIA': r'policy-regex-filter=^\[.*(?:日本|新加坡|台湾|韩国|香港|JP-|SG-|TW-|KR-|HK-).*',
    'OTHER': r'policy-regex-filter=^\[(?!.*(?:🇺🇸|🇯🇵|🇸🇬|🇹🇼|🇨🇳|🇰🇷|🇭🇰|🇬🇧|🇮🇳|🇩🇪|美国|日本|新加坡|台湾|韩国|香港|英国|印度(?![尼])|德国|加宽|US(?![A-Za-z])|JP-|SG-|TW-|KR-|HK-|GB-|IN(?![A-Za-z])|DE-)).*',
    'NOT_HK': r'policy-regex-filter=^\[(?!.*(?:香港|HK|加宽)).*',
}


def _sr_tags_for(group, owner, valid, public_names):
    """加入该组的订阅源标签 + 单节点标签（SR 按源名匹配节点）。"""
    tags = []
    for it in _sr_all_sources(owner):
        name = str(it.get('name', ''))
        if group in _sr_eff_pgroups(it, valid, public_names) and name and name not in tags:
            tags.append(name)
    try:
        singles = panel_db.load_single_nodes_list(ROOT, owner)
    except Exception:
        singles = []
    if any(isinstance(x, dict) and group in (x.get('pgroups') or []) for x in singles):
        tags.append('单节点')
    return tags


def _sr_group_lines(owner=None):
    """按用户的全部分组记录生成 SR [Proxy Group] 行（统一分组模型）。"""
    owner = owner or panel_db.get_admin_user(ROOT)
    groups_meta = load_custom_groups(ROOT, owner)
    names = {g['name'] for g in groups_meta}
    valid = set(valid_pgroups(ROOT, owner))
    public_names = [g['name'] for g in groups_meta if g.get('visibility') == 'public']
    lines = []
    for g in groups_meta:
        name = g['name']
        region = g.get('region') or ''
        if region in SR_REGION_REGEX:
            regex = SR_REGION_REGEX[region]
        elif region == 'NONE':
            regex = ''
        else:
            tags = _sr_tags_for(name, owner, valid, public_names)
            regex = ('policy-regex-filter=^\\[(?!.*(?:香港|HK))('
                     + '|'.join(re.escape(t) for t in tags) + ')\\]') if tags else ''
        prefix = [x for x in (g.get('prefix') or []) if x in names or x in ('DIRECT', 'REJECT')]
        if g['type'] == 'url-test':
            parts = [f"{name} = url-test"]
            if regex:
                parts.append(regex)
            parts.append(f"url={g.get('url') or TEST_URL}")
            parts.append(f"interval={int(g.get('interval') or 180)}")
            parts.append(f"tolerance={int(g.get('tolerance') or 25)}")
            lines.append(', '.join(parts))
        elif g['type'] == 'fallback':
            parts = [f"{name} = fallback"]
            if regex:
                parts.append(regex)
            parts.append('DIRECT')
            parts.append(f"url={g.get('url') or TEST_URL}")
            parts.append(f"interval={int(g.get('interval') or 300)}")
            lines.append(', '.join(parts))
        else:
            parts = [f"{name} = select"] + prefix
            if regex:
                parts.append(regex)
            if not prefix and not regex:
                parts.append('DIRECT')
            lines.append(', '.join(parts))
    return lines


def build_shadowrocket_conf(owner=None, proxy_groups=False):
    """生成 Shadowrocket 原生 .conf 配置文件（分流规则 + 远程 .list 规则集 + 策略组）。"""
    owner = owner or panel_db.get_admin_user(ROOT)
    lines = [
        '# Shadowrocket 原生配置文件 (配合 shadowrocket_nodes_*.txt 节点文件使用)',
        '[General]',
        'bypass-system = true',
        'skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com',
        'tun-excluded-routes = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32',
        'dns-server = 223.5.5.5, 119.29.29.29',
        'fallback-dns-server = https://1.1.1.1/dns-query, https://8.8.8.8/dns-query',
        'ipv6 = false',
        'prefer-ipv6 = false',
        'dns-direct-system = false',
        'icmp-auto-reply = true',
        'always-reject-url-rewrite = false',
        'private-ip-answer = true',
        'dns-direct-fallback-proxy = true',
        '',
        '[Proxy Group]',
        # 使用 policy-regex-filter 自动匹配已导入的节点，无需在 .conf 内硬编码复杂协议节点
        *_sr_group_lines(owner),
        '',
        '[Rule]',
    ]
    _sr_names = {g['name'] for g in load_custom_groups(ROOT, owner)}
    _sr_exit = '漏网之鱼' if '漏网之鱼' in _sr_names else (sorted(_sr_names)[0] if _sr_names else 'DIRECT')
    seen_rs = set()
    _sr_fb = '自动选择' if '自动选择' in _sr_names else _sr_exit
    for r in sanitize_rule_targets(common_rules(_sr_exit, owner), _sr_names, _sr_fb):
        if r.startswith('AND,'):
            continue
        parts = r.split(',')
        kind = parts[0]
        if kind == 'MATCH':
            lines.append(f'FINAL,{parts[1]}')
        elif kind == 'RULE-SET':
            rs_name, target = parts[1], parts[2]
            folder = rs_name[:-5] if rs_name.endswith('-Site') else rs_name[:-3] if rs_name.endswith('-IP') else rs_name
            for bm_name in SR_RULESET_MAP.get(folder, []):
                if bm_name not in seen_rs:
                    seen_rs.add(bm_name)
                    lines.append(f'RULE-SET,{SR_RULE_BASE}/{bm_name}/{bm_name}.list,{target}')
        else:
            lines.append(r)
    return '\n'.join(lines) + '\n'


ARCHIVE_DIR = ROOT / '_archive'


def archive_old(stamp):
    """把非当天生成的配置文件移入 _archive/MMDD/。"""
    for pattern in ('merged_*_*.yaml', 'shadowrocket_*'):
        for f in ROOT.glob(pattern):
            m = re.search(r'_(\d{4})\.(?:yaml|conf|txt)$', f.name)
            if m and m.group(1) != stamp:
                dest = ARCHIVE_DIR / m.group(1)
                dest.mkdir(parents=True, exist_ok=True)
                f.replace(dest / f.name)
                print(f'[存档] {f.name} -> _archive/{m.group(1)}/')


def current_full_proxies():
    """读取当前目录下现有的 merged_full_*.yaml 中的 proxies 列表（用于对比节点是否有更新）。"""
    fulls = sorted(ROOT.glob('merged_full_*.yaml'))
    if not fulls or not list(ROOT.glob('shadowrocket_rules_*.conf')):
        return None
    try:
        loader = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)
        data = yaml.load(fulls[-1].read_text(encoding='utf-8'), Loader=loader)
        return data.get('proxies') if isinstance(data, dict) else None
    except Exception:
        return None


def build_user(owner, force, stamp):
    """为单个用户构建订阅（Clash 全量包 + Shadowrocket 节点包 + SR 规则 conf）。

    管理员额外写旧版带日期戳的文件名到 ROOT（publish.py 沿用旧流程发布）；
    所有用户都写一份到 users_out/<owner>/（publish.py 同步到发布目录，
    面板按用户 token 提供订阅链接）。
    """
    is_admin = owner == panel_db.get_admin_user(ROOT)
    sources = load_sources(ROOT, owner)
    fetch_subs(owner, sources)
    nodes = load_user_nodes(owner)
    if is_admin and not force and current_full_proxies() == [n['proxy'] for n in nodes]:
        print('[无变化] 有效节点与当前配置文件一致，无需更新配置文件（加 --force 可强制重建）')
        return
    if is_admin:
        archive_old(stamp)

    def in_slice(n, key):
        if n.get('region') == 'HK' and not n.get('single'):
            return False  # 香港节点不进任何订阅包，只在挖矿专用里
        g = n.get('groups')
        if g is not None:
            return key in g
        return True if key == 'full' else n['region'] == key.upper()

    sel = [n for n in nodes if in_slice(n, 'full')]
    cfg, total, ai = build(sel, True, owner, nodes)
    fb = next((g['proxies'] for g in cfg['proxy-groups'] if g['name'] == '故障转移'), [])
    mn = next((g['proxies'] for g in cfg['proxy-groups'] if g['name'] == '挖矿专用'), [])

    # Shadowrocket 节点导入文件（每行一条明文 URI）；香港节点也放进 SR 节点包
    sel_names = {n['proxy']['name'] for n in sel}
    hk_nodes = [n for n in nodes if n.get('region') == 'HK' and n['proxy']['name'] not in sel_names]
    uris = '\n'.join(proxy_to_uri(n['proxy']) for n in sel + hk_nodes) + '\n'
    sr_conf = build_shadowrocket_conf(owner)

    outdir = ROOT / 'users_out' / owner
    outdir.mkdir(parents=True, exist_ok=True)
    with open(outdir / 'merged.yaml', 'w', encoding='utf-8', newline='\n') as f:
        yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False, width=1000)
    (outdir / 'shadowrocket_nodes.txt').write_text(uris, encoding='utf-8', newline='\n')
    (outdir / 'shadowrocket_rules.conf').write_text(sr_conf, encoding='utf-8', newline='\n')
    print(f'[用户 {owner}] merged.yaml: 节点 {total}, 纯净专线 节点 {ai}, '
          f'故障转移 {len(fb)}, 挖矿专用 {len(mn)}')

    if is_admin:
        fname = f'merged_full_{stamp}.yaml'
        with open(ROOT / fname, 'w', encoding='utf-8', newline='\n') as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False, width=1000)
        print(f'{fname}: 节点 {total}, 纯净专线 节点 {ai}, 故障转移 {len(fb)}, 挖矿专用 {len(mn)}')
        sr_node_file = f'shadowrocket_nodes_full_{stamp}.txt'
        (ROOT / sr_node_file).write_text(uris, encoding='utf-8', newline='\n')
        print(f'{sr_node_file}: Shadowrocket 节点包 ({len(sel)} 个节点 + {len(hk_nodes)} 个香港节点)')
        sr_conf_file = f'shadowrocket_rules_{stamp}.conf'
        (ROOT / sr_conf_file).write_text(sr_conf, encoding='utf-8', newline='\n')
        print(f'{sr_conf_file}: Shadowrocket 分流规则与策略组配置')


def save_user_log(owner, text):
    """把本次构建输出追加保存到 users_out/<owner>/build.log（每用户保留自己的构建日志）。"""
    outdir = ROOT / 'users_out' / owner
    outdir.mkdir(parents=True, exist_ok=True)
    logf = outdir / 'build.log'
    trigger = '手动' if os.environ.get('BUILD_TRIGGER') == 'manual' else '自动'
    header = f"===== {time.strftime('%Y-%m-%d %H:%M:%S')} 构建（用户 {owner} · {trigger}）=====\n"
    with open(logf, 'a', encoding='utf-8', newline='\n') as f:
        f.write(header)
        f.write(text)
        if text and not text.endswith('\n'):
            f.write('\n')
    try:
        if logf.stat().st_size > 256 * 1024:
            data = logf.read_text(encoding='utf-8', errors='replace')
            logf.write_text(data[-192 * 1024:], encoding='utf-8', newline='\n')
    except OSError:
        pass


def main():
    force = '--force' in sys.argv
    is_auto = (os.environ.get('BUILD_TRIGGER') != 'manual') and (not force)
    only_user = None
    if '--user' in sys.argv:
        _i = sys.argv.index('--user')
        if _i + 1 < len(sys.argv):
            only_user = sys.argv[_i + 1]
    stamp = date.today().strftime('%m%d')
    _admin = panel_db.get_admin_user(ROOT)
    if only_user:
        if only_user not in panel_db.list_usernames(ROOT):
            print(f'[构建] 用户不存在: {only_user}')
            return
        owners = [only_user]
    else:
        owners = [_admin] + [u for u in panel_db.list_usernames(ROOT) if u != _admin]
    if is_auto:
        active_owners = []
        for owner in owners:
            if load_sources(ROOT, owner):
                active_owners.append(owner)
            else:
                print(f'[跳过自动构建] 用户 {owner} 没有已启用的订阅地址')
        if not active_owners:
            print('[跳过自动构建] 所有用户均无已启用的订阅地址，跳过本次构建')
            return
        owners = active_owners
    gbuf = io.StringIO()
    with contextlib.redirect_stdout(gbuf):
        fetch_external_rules()
    global_out = gbuf.getvalue()
    print(global_out, end='')
    for owner in owners:
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                build_user(owner, force, stamp)
        finally:
            out = buf.getvalue()
            print(out, end='')
            save_user_log(owner, global_out + out)


if __name__ == '__main__':
    main()
