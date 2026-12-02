#!/usr/bin/env python3
"""按 README_CONFIG_RULES.md 生成 merged_jp_MMDD.yaml 等配置。

用法: python build_configs.py [--force]   (依赖 pyyaml)
每次运行先重新拉取全部订阅并覆盖 _subs/ 快照；某个订阅拉取失败时沿用其旧快照。
若有效节点与当前目录下的 merged_*_MMDD.yaml 完全一致，则跳过归档与重生成（传 --force 可强制重建）。
非当天的历史配置在生成新配置时会自动移入 _archive/MMDD/。
"""
import base64
import re
import ssl
import sys
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from rule_overrides import AI_DOMAIN_SUFFIX, APPLE_DOMAIN_SUFFIX, APPLE_IP_CIDRS, CLAUDE_DOMAIN_SUFFIX, CLAUDE_IP_CIDRS, GOOGLE_DOMAIN_SUFFIX, META_DOMAIN_SUFFIX, META_IP_CIDRS, MINING_DOMAIN_SUFFIX, MINING_IP_CIDRS, YOUTUBE_DOMAINS, apply_overrides
from node_loader import (ALL_PGROUPS, ASIAN_REGIONS, COUNTRY_GROUP_CODES, REGIONS, load_custom_groups,
                         load_sources, load_upstream_nodes, node_signature, region_of, valid_pgroups)

ROOT = Path(__file__).parent
sys.stdout.reconfigure(encoding='utf-8')

import json as _json
import panel_db
SOURCES = load_sources(ROOT)

def load_overrides():
    try:
        items = panel_db.load_rule_overrides_list(ROOT)
    except Exception as e:
        print(f'[规则覆盖] 读取失败: {e}')
        return []
    return items if isinstance(items, list) else []


def load_custom_rules():
    items = panel_db.load_custom_rules_list(ROOT)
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

USER_AGENT = 'clash-verge/v2.2.3'  # 让机场返回 Clash YAML 格式


def _record_fetch(sid, ok, count=None, error=None):
    """记录每个订阅源的最后拉取时间/节点数到 panel.db（面板表格显示用）。"""
    panel_db.record_fetch(ROOT, sid, ok, count, error)


def fetch_subs():
    """每次运行都重新拉取订阅；拉取或校验失败时保留并使用上次的快照。"""
    for fname, (tag, _, url, insecure, _pg) in SOURCES.items():
        path = ROOT / fname
        sid = fname.split('/')[-1][:-5]  # _subs/{sid}.yaml
        try:
            ctx = ssl.create_default_context()
            if insecure:  # 该机场使用 IP 直连 HTTPS，证书与地址不匹配
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
            with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
                text = r.read().decode('utf-8')
            data = yaml.safe_load(text)
            if not isinstance(data, dict) or not data.get('proxies'):
                raise ValueError('返回内容不是含 proxies 的 Clash 配置')
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix('.tmp')
            tmp.write_text(text, encoding='utf-8', newline='\n')
            tmp.replace(path)
            _record_fetch(sid, True, len(data['proxies']))
            print(f'[拉取成功] {tag}: {len(data["proxies"])} 个节点')
        except Exception as e:
            _record_fetch(sid, False, error=e)
            if path.exists():
                print(f'[拉取失败] {tag}: {e}，使用旧快照 {fname}')
            else:
                print(f'[拉取失败] {tag}: {e}，且无旧快照，跳过')


fetch_subs()

# ---------------- 外部规则集 (Shadowrocket-ADBlock-Rules-Forever@release) ----------------
SR_ADBLOCK_BASE = 'http://127.0.0.1:1/rules'
EXTERNAL_RULES = {
    '_rules/sr_ad_only.conf': f'{SR_ADBLOCK_BASE}/sr_ad_only.conf',
    '_rules/sr_top500_whitelist.conf': f'{SR_ADBLOCK_BASE}/sr_top500_whitelist.conf',
}


def fetch_external_rules():
    """拉取 Shadowrocket-ADBlock-Rules-Forever 最新规则；失败时沿用 _rules/ 本地快照。"""
    for fname, url in EXTERNAL_RULES.items():
        path = ROOT / fname
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=30) as r:
                text = r.read().decode('utf-8')
            if '[Rule]' not in text:
                raise ValueError('返回内容缺少 [Rule] 段')
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix('.tmp')
            tmp.write_text(text, encoding='utf-8', newline='\n')
            tmp.replace(path)
            print(f'[规则拉取成功] {fname}')
        except Exception as e:
            if path.exists():
                print(f'[规则拉取失败] {fname}: {e}，使用旧快照')
            else:
                print(f'[规则拉取失败] {fname}: {e}，且无旧快照，跳过')


fetch_external_rules()


TEST_URL = 'https://cp.cloudflare.com/generate_204'

# ---------------- 读取并清洗节点（全局剔除香港节点；停用/分组覆盖见 node_overrides.json） ----------------
_all_upstream, _node_stats = load_upstream_nodes(ROOT)
seen_sig = {node_signature(n['proxy']) for n in _all_upstream}
seen_name = {n['proxy']['name'] for n in _all_upstream}
nodes = [n for n in _all_upstream if n.get('enabled', True)]


# Widened SOCKS5 proxy removed 2026-11-25 (dead node, user request).
# 历史注释：曾用 SOCKS5 中继做 Google 组出口，现已移除。


# ---------------- 用户单节点（面板粘贴 V2Ray 链接自动转换而来，存 panel.db） ----------------
def load_single_nodes():
    try:
        items = panel_db.load_single_nodes_list(ROOT)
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
        pgroups = it.get('pgroups')
        if not isinstance(pgroups, list) or not pgroups:
            pgroups = list(ALL_PGROUPS)
        pgroups = [g for g in pgroups if g in ALL_PGROUPS] or list(ALL_PGROUPS)
        nodes.append({'proxy': new, 'region': reg, 'ai': False, 'groups': groups,
                      'pgroups': pgroups, 'single': True})
        print(f"[单节点] 已加载: {new_name} (地区 {reg or '全量'})")


load_single_nodes()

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

# ---------------- rule-providers ----------------
BASE_URL = 'https://cdn.jsdmirror.com/gh/HosheaPDNX/rule-set@V2.0.0/mihomo'


def provider(name, folder, behavior, fmt='mrs'):
    return {
        'type': 'http', 'behavior': behavior, 'format': fmt,
        'url': f'{BASE_URL}/{folder}/{name}.{fmt}',
        'path': f'./ruleset/{name}.{fmt}', 'proxy': 'DIRECT', 'interval': 86400,
    }


RULE_SETS = [
    ('AI', 'S I'), ('OpenAI', 'S I'), ('AD', 'S I'), ('Apple', 'S I'), ('Bahamut', 'S'), ('Bilibili', 'S I'),
    ('China', 'S I'), ('Discord', 'S'), ('GFWList', 'S'), ('Google', 'S I'), ('GoogleFCM', 'S'),
    ('Local', 'I'), ('Microsoft', 'S'), ('Netflix', 'S I'), ('Speedtest', 'S'), ('Spotify', 'S I'),
    ('Steam', 'S'), ('Telegram', 'S I'), ('TikTok', 'S'),
]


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
    'AD': ['AdvertisingLite'],
    'Apple': ['Apple'],
    'Bahamut': ['Bahamut'],
    'Bilibili': ['BiliBili'],
    'China': ['ChinaMax'],
    'Discord': ['Discord'],
    'GFWList': ['Global'],
    'Google': ['Google'],
    'GoogleFCM': ['GoogleFCM'],
    # Whatsapp 的 .list 在 jsdmirror 上返回 421，SR 侧暂不引；WhatsApp 域名与 IP 已由 META 域名规则和 IP 段覆盖
    'Meta': ['Facebook', 'Instagram'],
    'Local': ['Lan'],
    'Microsoft': ['Microsoft'],
    'Netflix': ['Netflix'],
    'Speedtest': ['Speedtest'],
    'Spotify': ['Spotify'],
    'Steam': ['Steam'],
    'Telegram': ['Telegram'],
    'TikTok': ['TikTok'],
}


PROTECTED_DOMAINS = set(AI_DOMAIN_SUFFIX) | set(GOOGLE_DOMAIN_SUFFIX) | set(META_DOMAIN_SUFFIX) | set(CLAUDE_DOMAIN_SUFFIX) | set(YOUTUBE_DOMAINS) | set(MINING_DOMAIN_SUFFIX) | {
    'cp.cloudflare.com', 'ntp.aliyun.com',
    'proxy.sakuraikaede.com', 'converter-mitce.sakuraikaede.com',
}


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
                 (parts[0] == 'RULE-SET' and parts[1].endswith('-IP')))
        if is_ip and 'no-resolve' not in parts:
            r += ',no-resolve'
        out.append(r)
    return out


def common_rules(match_group):
    """已识别的国外网站走自动选择；未匹配流量走 match_group。"""
    proxy = '自动选择'
    sr_proxy_sup, sr_direct_sup = load_sr_whitelist_supplements(proxy)
    return apply_overrides(add_no_resolve(
        ['DOMAIN,cp.cloudflare.com,DIRECT',
         # DoH 服务器 IP 必须走代理，防止 DNS 查询被直连泄露
         f'IP-CIDR,1.1.1.1/32,{proxy},no-resolve',
         f'IP-CIDR,1.0.0.1/32,{proxy},no-resolve',
         f'IP-CIDR,8.8.8.8/32,{proxy},no-resolve',
         f'IP-CIDR,8.8.4.4/32,{proxy},no-resolve',
         'AND,((DST-PORT,443),(NETWORK,UDP)),REJECT',
         'DOMAIN,ntp.aliyun.com,DIRECT',
         'DOMAIN,proxy.sakuraikaede.com,DIRECT',
         'DOMAIN,converter-mitce.sakuraikaede.com,DIRECT']
        + load_custom_rules()
        + GOOGLE_RULES
        + META_RULES
        + META_IP_RULES
        + CLAUDE_RULES
        + CLAUDE_IP_RULES
        + APPLE_RULES
        + APPLE_IP_RULES
        + AI_RULES
        + MINING_RULES
        + MINING_IP_RULES
        # 广告/追踪：AI 规则之后、其他分流之前，只用外部 AD-Site/AD-IP 交给 Rejected 组
        # （2026-11-21 起不再内联 sr_ad_only 的 5.3 万条：订阅文件 2.5MB 太大、加载太慢；如需恢复，把下面 SR_AD_RULES 加回）
        + ['RULE-SET,AD-Site,Rejected',
           'RULE-SET,AD-IP,Rejected']
        + [f'DOMAIN-KEYWORD,msftconnecttest.com,{proxy}',
           f'DOMAIN-KEYWORD,msftncsi.com,{proxy}']
        + ['RULE-SET,Telegram-Site,Telegram']
        + [f'RULE-SET,{n}-Site,{proxy}' for n in
           ['Bahamut', 'Discord', 'Netflix', 'Speedtest', 'Spotify', 'Steam', 'TikTok']]
        + sr_proxy_sup
        + ['RULE-SET,Bilibili-Site,DIRECT',
           'RULE-SET,Apple-Site,DIRECT',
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
           'RULE-SET,Google-Site,Google',
           'RULE-SET,GoogleFCM-Site,Google',
           'RULE-SET,Microsoft-Site,DIRECT',
           f'RULE-SET,GFWList-Site,{proxy}',
           'RULE-SET,China-Site,DIRECT']
        + sr_direct_sup
        + ['RULE-SET,Local-IP,DIRECT,no-resolve',
           'RULE-SET,Bilibili-IP,DIRECT',
           f'RULE-SET,Netflix-IP,{proxy}',
           f'RULE-SET,Spotify-IP,{proxy}',
           'RULE-SET,Telegram-IP,Telegram',
           'RULE-SET,Apple-IP,DIRECT',
           'RULE-SET,Google-IP,Google',
           'RULE-SET,China-IP,DIRECT',
           'GEOIP,CN,DIRECT',
           f'MATCH,{match_group}']
    ), load_overrides())


DNS_IPS = ['223.5.5.5', '119.29.29.29', '114.114.114.114']


def header():
    return {
        'port': 7890, 'socks-port': 7891, 'mixed-port': 7892,
        'allow-lan': False, 'bind-address': '*', 'mode': 'rule', 'log-level': 'warning',
        'ipv6': False, 'find-process-mode': 'strict', 'external-controller': '127.0.0.1:9090',
        'profile': {'store-selected': True, 'store-fake-ip': True},
        'unified-delay': True, 'tcp-concurrent': True,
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


def build(selected, with_extra):
    def _pg(n, g):
        pg = n.get('pgroups')
        return g in (pg if pg is not None else ALL_PGROUPS)
    auto_names = [n['proxy']['name'] for n in selected if _pg(n, '自动选择')]
    zx_names = [n['proxy']['name'] for n in selected if n['ai'] and _pg(n, '专线自动选择')]

    def _clean(n, g):
        # 干净组（纯净/Google/Meta/Claude/Apple）成员，按组勾选生效：
        # 机场节点需 ai 且选入该组（与 SR 的按组标签一致，弹窗里每个组的勾选对机场源生效）；
        # 单节点只需选入该组。默认 pgroups=全部内置组时与旧逻辑（专线自动选择门控）输出一致。
        return _pg(n, g) and (n['ai'] or n.get('single'))

    pure_names = [n['proxy']['name'] for n in selected if _clean(n, '纯净专线')]
    # Meta 组：干净的 ai 节点（选入 Meta）+ 选入 Meta 的单节点，加宽 IP 不进
    meta_names = [n['proxy']['name'] for n in selected if _clean(n, 'Meta')]
    # Claude 组：干净的 ai 节点（选入 Claude）+ 选入 Claude 的单节点，加宽 IP 不进
    claude_names = [n['proxy']['name'] for n in selected if _clean(n, 'Claude')]
    # Apple 组：干净的 ai 节点（选入 Apple）+ 选入 Apple 的单节点，加宽 IP 不进
    apple_names = [n['proxy']['name'] for n in selected if _clean(n, 'Apple')]
    yt_names = [n['proxy']['name'] for n in selected if _pg(n, 'YouTube')]
    tg_names = [n['proxy']['name'] for n in selected if _pg(n, 'Telegram')]
    left_names = [n['proxy']['name'] for n in selected if _pg(n, '漏网之鱼')]
    # proxies: 本分组的节点 + 其他地区的上游节点(故障转移需要引用它们)；未加入本分组的单节点不出现
    included = {n['proxy']['name'] for n in selected}
    proxy_nodes = list(selected)
    for n in nodes:
        if n['proxy']['name'] not in included and not n.get('single'):
            proxy_nodes.append(n)
    proxies = [n['proxy'] for n in proxy_nodes]
    # Google 组：AI 节点（含自建节点，已验证可用 Gemini）；
    # 取自本包切片（不含香港节点，与专线自动选择一致）
    # Single nodes have ai=False, so they cannot enter via the ai branch;
    # like Meta/Claude/Apple, a single node joins Google when its pgroup is checked.
    google_names = ([n['proxy']['name'] for n in selected
                     if n.get('groups') != [] and n.get('google_proxy')] +
                    [n['proxy']['name'] for n in selected
                     if n.get('groups') != [] and not n.get('google_proxy')
                     and _clean(n, 'Google')])
    # 默认出口：把首选节点排第一（在 panel.db 的 config 表里设置 google_first_node，留空则不调整）
    _first = panel_db.load_config(ROOT).get('google_first_node', '')
    if _first and _first in google_names:
        google_names.remove(_first)
        google_names.insert(0, _first)
    region_groups = []
    if with_extra:
        for code in COUNTRY_GROUP_CODES:
            if code == 'HK':
                # 香港节点不进订阅包切片，但要进 HK 自动选择组：成员取自
                # 本包已定义的全部节点（含跨区引用的香港节点）
                rn = [n['proxy']['name'] for n in proxy_nodes
                      if n.get('region') == 'HK' and _pg(n, '自动选择')
                      and n.get('groups') != []]
            else:
                rn = [n['proxy']['name'] for n in selected
                      if n.get('region') == code and _pg(n, '自动选择')
                      and n.get('groups') != []]
            if rn:
                region_groups.append({'name': f'{code}自动选择', 'type': 'url-test', 'url': TEST_URL,
                                      'interval': 180, 'tolerance': 25, 'lazy': True, 'proxies': rn})
        # 其他国家：有识别地区但节点数不足以单独建组，或未识别地区
        other_names = [n['proxy']['name'] for n in selected
                       if n.get('region') not in COUNTRY_GROUP_CODES
                       and _pg(n, '自动选择') and n.get('groups') != []]
        if other_names:
            region_groups.append({'name': '其他国家自动选择', 'type': 'url-test', 'url': TEST_URL,
                                  'interval': 180, 'tolerance': 25, 'lazy': True, 'proxies': other_names})
    fb_names = [n['proxy']['name'] for n in proxy_nodes
              if _pg(n, '故障转移') and n.get('groups') != [] and n.get('region') != 'HK']
    # 挖矿专用：只含亚洲节点（JP/SG/TW/KR/HK）且在 自动选择 里；取自本包已定义的全部节点
    # （含跨区引用），所以美国包里也能看到亚洲节点；不在任何分组的节点不加入
    mining_names = [n['proxy']['name'] for n in proxy_nodes
                    if n.get('region') in ASIAN_REGIONS and _pg(n, '自动选择') and n.get('groups') != []]
    # 国家组作为成员加入其他策略组（Google、纯净专线除外）：
    # 自动选择 / 故障转移加除香港外的全部国家组（香港节点按设计不进这两个组）；
    # 挖矿专用只加亚洲国家组，保持亚洲限定；
    # 专线自动选择不加：它是纯 ai 节点组，加国家组会混进非 ai 节点。
    country_names = [g['name'] for g in region_groups]
    country_no_hk = [n for n in country_names if n != 'HK自动选择']
    country_asian = [f'{c}自动选择' for c in ASIAN_REGIONS
                     if f'{c}自动选择' in country_names]
    groups = [
        {'name': '自动选择', 'type': 'url-test', 'url': TEST_URL, 'interval': 180, 'tolerance': 25, 'lazy': True,
         'proxies': country_no_hk + auto_names},
        {'name': '专线自动选择', 'type': 'url-test', 'url': TEST_URL, 'interval': 300, 'tolerance': 50, 'lazy': True,
         'proxies': zx_names},
        {'name': '纯净专线', 'type': 'select',
         'proxies': ['专线自动选择', '故障转移'] + pure_names},
        {'name': 'Meta', 'type': 'select',
         'proxies': ['专线自动选择', '故障转移'] + meta_names},
        {'name': 'Claude', 'type': 'select',
         'proxies': ['专线自动选择', '故障转移'] + claude_names},
        {'name': 'Apple', 'type': 'select',
         'proxies': ['专线自动选择', '故障转移'] + apple_names},
        {'name': 'Google', 'type': 'select',
         'proxies': google_names},
        {'name': 'YouTube', 'type': 'select',
         'proxies': ['自动选择', '漏网之鱼', '故障转移', 'DIRECT'] + [g['name'] for g in region_groups] + yt_names},
        {'name': 'Telegram', 'type': 'select',
         'proxies': ['自动选择', '漏网之鱼', '故障转移', 'DIRECT'] + [g['name'] for g in region_groups] + tg_names},
        {'name': '漏网之鱼', 'type': 'select',
         'proxies': ['自动选择', '故障转移', 'DIRECT'] + [g['name'] for g in region_groups] + left_names},
        {'name': '故障转移', 'type': 'fallback', 'url': TEST_URL, 'interval': 300, 'lazy': True,
         # 直连放最后：所有节点都不可用时才走直连兜底
         'proxies': country_no_hk + fb_names + ['DIRECT']},
        # 挖矿专用：只展示亚洲节点，url-test 自动选延迟最低的
        {'name': '挖矿专用', 'type': 'url-test', 'url': TEST_URL, 'interval': 180, 'tolerance': 25, 'lazy': True,
         'proxies': country_asian + mining_names},
        # 广告拦截：默认 REJECT；误杀时可在面板临时切到 DIRECT 或代理
        {'name': 'Rejected', 'type': 'select',
         'proxies': ['REJECT', 'REJECT-DROP', 'DIRECT', '自动选择']},
    ]
    # 自定义组（groups.json）：成员为 pgroups 明确选入该组的节点（订阅源批量或单节点）。
    # 无成员时用 DIRECT 兜底，保证组存在、规则指向它时不报错。
    for cg in load_custom_groups(ROOT):
        cname = cg['name']
        members = [n['proxy']['name'] for n in selected if _pg(n, cname)]
        proxies = members if members else ['DIRECT']
        if cg['type'] == 'url-test':
            groups.append({'name': cname, 'type': 'url-test', 'url': cg.get('url') or TEST_URL,
                           'interval': int(cg.get('interval') or 180), 'tolerance': int(cg.get('tolerance') or 25),
                           'lazy': True, 'proxies': proxies})
        elif cg['type'] == 'fallback':
            groups.append({'name': cname, 'type': 'fallback', 'url': cg.get('url') or TEST_URL,
                           'interval': int(cg.get('interval') or 300), 'lazy': True, 'proxies': proxies})
        else:
            groups.append({'name': cname, 'type': 'select', 'proxies': proxies})
    groups += region_groups
    exit_group = '漏网之鱼'
    cfg = header()
    cfg['proxies'] = proxies
    cfg['proxy-groups'] = groups
    cfg['rule-providers'] = PROVIDERS
    cfg['rules'] = common_rules(exit_group)
    return cfg, len(selected), len(pure_names)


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


def _sr_all_sources():
    try:
        items = panel_db.load_sources_list(ROOT)
    except Exception:
        return []
    return items if isinstance(items, list) else []


def _sr_eff_pgroups(it, valid):
    pg = it.get('pgroups')
    if isinstance(pg, list):
        return [g for g in pg if g in valid]
    return list(ALL_PGROUPS)


def _sr_ai_tags(group, extra=()):
    """SR 干净组（专线/纯净/Meta/Claude/Apple/Google）的标签交替串：
    ai 订阅源（加入该组的）源名 + extra。"""
    valid = set(valid_pgroups(ROOT))
    tags = []
    for it in _sr_all_sources():
        if not it.get('ai', False):
            continue
        name = str(it.get('name', ''))
        if group in _sr_eff_pgroups(it, valid) and name and name not in tags:
            tags.append(name)
    tags += [e for e in extra if e not in tags]
    return '|'.join(re.escape(t) for t in tags)


def _sr_custom_lines():
    """自定义组的 SR 行：按加入该组的订阅源标签生成 policy-regex-filter；
    单节点选入该组时带上 [单节点] 标签。无标签时退化为只含 DIRECT 的 select 组。"""
    valid = set(valid_pgroups(ROOT))
    try:
        singles = panel_db.load_single_nodes_list(ROOT)
    except Exception:
        singles = []
    lines = []
    for cg in load_custom_groups(ROOT):
        cname = cg['name']
        tags = []
        for it in _sr_all_sources():
            name = str(it.get('name', ''))
            if cname in _sr_eff_pgroups(it, valid) and name and name not in tags:
                tags.append(name)
        if any(isinstance(s, dict) and cname in (s.get('pgroups') or []) for s in singles):
            tags.append('单节点')
        if cg['type'] == 'url-test':
            head = f"{cname} = url-test"
            tail = f", url={cg.get('url') or TEST_URL}, interval={int(cg.get('interval') or 180)}, tolerance={int(cg.get('tolerance') or 25)}"
        elif cg['type'] == 'fallback':
            head = f"{cname} = fallback"
            tail = f", DIRECT, url={cg.get('url') or TEST_URL}, interval={int(cg.get('interval') or 300)}"
        else:
            head = f"{cname} = select, DIRECT"
            tail = ""
        if tags:
            alt = '|'.join(re.escape(t) for t in tags)
            lines.append(f"{head}, policy-regex-filter=^\\[(?!.*(?:香港|HK))({alt})\\]{tail}")
        else:
            lines.append(f"{head}{tail}")
    return lines


def build_shadowrocket_conf( proxy_groups=False):
    """生成 Shadowrocket 原生 .conf 配置文件（分流规则 + 远程 .list 规则集 + 策略组）。"""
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
        f'自动选择 = url-test, policy-regex-filter=^\\[(?!.*(?:香港|HK|加宽)).*, url={TEST_URL}, interval=180, tolerance=25',
        f'专线自动选择 = url-test, policy-regex-filter=^\\[(?!.*(?:香港|HK))({_sr_ai_tags("专线自动选择")})\\], url={TEST_URL}, interval=180, tolerance=25',
        f'纯净专线 = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK))({_sr_ai_tags("纯净专线", ("单节点",))})\\]',
        f'Meta = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK))({_sr_ai_tags("Meta", ("单节点",))})\\]',
        f'Claude = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK))({_sr_ai_tags("Claude", ("单节点",))})\\]',
        f'Apple = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK))({_sr_ai_tags("Apple", ("单节点",))})\\]',
        f'Google = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK))({_sr_ai_tags("Google", ("单节点", "加宽"))})\\]',
        'YouTube = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK|加宽)).*',
        'Telegram = select, 自动选择, 漏网之鱼, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK|加宽)).*',
        '漏网之鱼 = select, 自动选择, 故障转移, DIRECT, policy-regex-filter=^\\[(?!.*(?:香港|HK|加宽)).*',
        f'故障转移 = fallback, policy-regex-filter=^\\[(?!.*(?:香港|HK|加宽)).*, DIRECT, url={TEST_URL}, interval=300',
        f'挖矿专用 = url-test, policy-regex-filter=^\\[.*(?:日本|新加坡|台湾|韩国|香港|JP-|SG-|TW-|KR-|HK-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'US自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇺🇸|美国|US(?![A-Za-z])).*, url={TEST_URL}, interval=180, tolerance=25',
        f'JP自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇯🇵|日本|JP-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'SG自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇸🇬|新加坡|SG-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'TW自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇹🇼|🇨🇳|台湾|TW-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'KR自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇰🇷|韩国|KR-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'HK自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇭🇰|香港|HK-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'GB自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇬🇧|英国|GB-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'IN自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇮🇳|印度(?![尼])|IN(?![A-Za-z])).*, url={TEST_URL}, interval=180, tolerance=25',
        f'DE自动选择 = url-test, policy-regex-filter=^\\[.*(?:🇩🇪|德国|DE-).*, url={TEST_URL}, interval=180, tolerance=25',
        f'其他国家自动选择 = url-test, policy-regex-filter=^\\[(?!.*(?:🇺🇸|🇯🇵|🇸🇬|🇹🇼|🇨🇳|🇰🇷|🇭🇰|🇬🇧|🇮🇳|🇩🇪|美国|日本|新加坡|台湾|韩国|香港|英国|印度(?![尼])|德国|加宽|US(?![A-Za-z])|JP-|SG-|TW-|KR-|HK-|GB-|IN(?![A-Za-z])|DE-)).*, url={TEST_URL}, interval=180, tolerance=25',
        'Rejected = select, REJECT, DIRECT, 自动选择',
        *_sr_custom_lines(),
        '',
        '[Rule]',
    ]
    seen_rs = set()
    for r in common_rules('漏网之鱼'):
        if r.startswith('AND,'):
            continue
        parts = r.split(',')
        kind = parts[0]
        if kind == 'MATCH':
            lines.append(f'FINAL,{parts[1]}')
        elif kind == 'RULE-SET':
            rs_name, target = parts[1], parts[2]
            folder = rs_name.rsplit('-', 1)[0]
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


def main():
    force = '--force' in sys.argv
    new_proxies = [n['proxy'] for n in nodes]
    if not force and current_full_proxies() == new_proxies:
        print('[无变化] 有效节点与当前配置文件一致，无需更新配置文件（加 --force 可强制重建）')
        return
    stamp = date.today().strftime('%m%d')
    archive_old(stamp)
    def in_slice(n, key):
        if n.get('region') == 'HK' and not n.get('single'):
            return False  # 香港节点不进任何订阅包，只在挖矿专用里
        g = n.get('groups')
        if g is not None:
            return key in g
        return True if key == 'full' else n['region'] == key.upper()
    slices = {'full': [n for n in nodes if in_slice(n, 'full')]}
    for key, sel in slices.items():
        fname = f'merged_{key}_{stamp}.yaml'
        cfg, total, ai = build(sel, key == 'full')
        with open(ROOT / fname, 'w', encoding='utf-8', newline='\n') as f:
            yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False, width=1000)
        fb = next(g['proxies'] for g in cfg['proxy-groups'] if g['name'] == '故障转移')
        mn = next(g['proxies'] for g in cfg['proxy-groups'] if g['name'] == '挖矿专用')
        print(f'{fname}: 节点 {total}, 纯净专线 节点 {ai}, 故障转移 {len(fb)}, 挖矿专用 {len(mn)}')

        # 生成 Shadowrocket 节点导入文件 (每行一条明文 URI，支持剪贴板一键批量导入)
        # 香港节点不进任何订阅包，但要放进 SR 节点包（供挖矿专用使用；其他 SR 分组用正则排除它们）
        sel_names = {n['proxy']['name'] for n in sel}
        hk_nodes = [n for n in nodes if n.get('region') == 'HK' and n['proxy']['name'] not in sel_names]
        uris = '\n'.join(proxy_to_uri(n['proxy']) for n in sel + hk_nodes) + '\n'
        sr_node_file = f'shadowrocket_nodes_{key}_{stamp}.txt'
        (ROOT / sr_node_file).write_text(uris, encoding='utf-8', newline='\n')
        print(f'{sr_node_file}: Shadowrocket 节点包 ({len(sel)} 个节点 + {len(hk_nodes)} 个香港节点)')

    # 生成 Shadowrocket 原生 .conf 分流规则配置
    sr_conf_file = f'shadowrocket_rules_{stamp}.conf'
    (ROOT / sr_conf_file).write_text(build_shadowrocket_conf(), encoding='utf-8', newline='\n')
    print(f'{sr_conf_file}: Shadowrocket 分流规则与策略组配置')


if __name__ == '__main__':
    main()
