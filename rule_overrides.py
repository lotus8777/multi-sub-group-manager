#!/usr/bin/env python3
"""Built-in rule overrides for the airport panel.

Single source of truth for AI_DOMAIN_SUFFIX / YOUTUBE_DOMAINS (imported by
build_configs.py) and for the curated list of built-in rules the panel lets
the user retarget (e.g. Apple -> proxy). Pure stdlib, no side effects.
"""

# Google 生态（Gemini / AI Studio 等）：单独走 Google 策略组，不进纯净专线
GOOGLE_DOMAIN_SUFFIX = [
    'antigravity.google', 'antigravity.dev', 'deepmind.com', 'deepmind.google', 'gemini.google.com',
    'gemini.google', 'bard.google.com', 'aistudio.google.com', 'makersuite.google.com',
    'generativelanguage.googleapis.com', 'daily-cloudcode-pa.googleapis.com',
    'cloudcode-pa.googleapis.com', 'alkalimakersuite-pa.clients6.google.com',
    'ai.google.dev', 'notebooklm.google', 'notebooklm.google.com',
    'apis.google.com',
]

AI_DOMAIN_SUFFIX = [
    # AI 编程
    'cursor.sh', 'cursorapi.com', 'cursor.com', 'todesktop.com',
    'opencode.ai', 'opencode.com',
    'windsurf.com', 'codeium.com', 'windsurf.ai',
    'augmentcode.com',
    'githubcopilot.com', 'copilot.github.com', 'copilot-proxy.githubusercontent.com',
    # 大模型（openai.com/chatgpt.com/oaistatic.com/oaiusercontent.com 已由 OpenAI-Site 规则集覆盖，2026-12-03 移除内联）
    'sora.com',
    'perplexity.ai', 'groq.com', 'mistral.ai', 'cohere.com', 'cohere.ai', 'poe.com',
    'x.ai', 'grok.com', 'huggingface.co',
]

# Meta 服务域名（Facebook / Instagram / WhatsApp / Messenger / Threads / Quest / Meta AI）：
# 从 AI_DOMAIN_SUFFIX 拆出，单独走 Meta 策略组（与 Google 分组同构）
META_DOMAIN_SUFFIX = [
    # Meta AI（原在 AI_DOMAIN_SUFFIX）
    'meta.ai', 'muse.ai', 'llama.com',
    # Meta 旗下：仅保留 Meta-Site 规则集未覆盖、或 Shadowrocket 的 blackmatrix7 Facebook/Instagram
    # 列表未覆盖的域名（2026-12-03 比对后移除 21 条双覆盖的冗余内联，如 meta.com/facebook.net/whatsapp.com）
    'metamail.com', 'facebookmessenger.com', 'facebookgaming.com', 'fbwat.ch',
    'fbaddins.com', 'threads.com', 'instagr.am', 'cdninstagram.net', 'instagram.net',
    'linkoculus.com', 'fb.gg', 'fb.watch', 'mapillary.com',
]

# Claude 服务域名（Anthropic / Claude）：从 AI_DOMAIN_SUFFIX 拆出，单独走 Claude 策略组（与 Meta 分组同构）
CLAUDE_DOMAIN_SUFFIX = [
    # 原在 AI_DOMAIN_SUFFIX（2026-11-21 已验证：全部解析到 AS399358 同一 anycast IP 160.79.104.10）
    'claude.ai', 'anthropic.com', 'claude.com',
    # anthropic.com 官网静态资源 CDN（BunnyCDN 专属主机名）
    'servd-anthropic-website.b-cdn.net',
]

# Meta IP 段：AS32934 最小覆盖集（RIPEstat announced-prefixes，2026-11-19 拉取后聚合去重；
# HosheaPDNX 没有 Meta-IP .mrs 规则集，故内联；IP 段会变，刷新时重新拉取）
META_IP_CIDRS = [
    '31.13.24.0/21', '31.13.64.0/18', '45.64.40.0/22', '57.141.0.0/24', '57.141.2.0/24',
    '57.141.3.0/24', '57.141.4.0/24', '57.141.5.0/24', '57.141.6.0/24', '57.141.8.0/24',
    '57.141.10.0/24', '57.141.12.0/24', '57.141.13.0/24', '57.141.14.0/24', '57.141.16.0/24',
    '57.141.17.0/24', '57.141.18.0/24', '57.141.19.0/24', '57.141.20.0/24', '57.141.22.0/24',
    '57.141.24.0/24', '57.144.0.0/14', '66.220.144.0/20', '69.63.176.0/20', '69.171.224.0/19',
    '74.119.76.0/22', '102.132.96.0/20', '103.4.96.0/22', '129.134.0.0/17', '157.240.0.0/17',
    '157.240.192.0/18', '163.70.128.0/17', '163.77.132.0/23', '163.77.136.0/23', '163.77.160.0/20',
    '173.252.64.0/19', '173.252.96.0/19', '179.60.192.0/22', '185.60.216.0/22', '185.89.216.0/22',
    '204.15.20.0/22',
]

# Claude IP 段：AS399358 Anthropic, PBC 最小覆盖集（RIPEstat announced-prefixes，2026-11-21 拉取；
# 全网所有 Anthropic 域名均解析到 160.79.104.10；HosheaPDNX 没有 Claude-IP .mrs 规则集，故内联；
# IP 段会变，刷新时重新拉取）
CLAUDE_IP_CIDRS = [
    '160.79.104.0/23',
    '2607:6bc0::/48', '2607:6bc0:11::/48',
]

# Apple 服务域名：单独走 Apple 策略组（与 Meta/Claude 分组同构）。
# 注意 apple.com 等域名解析到 CDN IP（Akamai 等），不在 AS714/AS6185 内，
# 故仅靠 IP 段拦不住；域名规则放在白名单 DIRECT 规则之前，优先命中。
APPLE_DOMAIN_SUFFIX = [
    'apple.com',
    'icloud.com',
    'apple.com.cn',
    'cdn-apple.com',
    'mzstatic.com',
    'apple-cloudkit.com',
    'apple-dns.net',
    'itunes.com',
    'mac.com',
    'me.com',
    'apple.news',
]

# Apple IP 段：AS714 + AS6185 最小覆盖集（RIPEstat announced-prefixes，2026-11-21 拉取后聚合；
# Apple 拥有整个 17.0.0.0/8，故 1 条 /8 即覆盖全部 17.x；其余为 57/65/139/144 段与 IPv6；
# HosheaPDNX 的 Apple-IP .mrs 规则集仍保留（默认 DIRECT），此处内联 IP 走 Apple 组；IP 段会变，刷新时重新拉取）
APPLE_IP_CIDRS = [
    '17.0.0.0/8',
    '57.102.0.0/15',
    '65.199.22.0/23',
    '139.178.128.0/18',
    '144.178.0.0/18',
    '2403:300::/32',
    '2620:0:1b00::/48',
    '2620:149::/32',
    '2a01:b740::/32',
    '2a01:b747::/32',
]


YOUTUBE_DOMAINS = [
    'youtube.com', 'youtu.be', 'youtube-nocookie.com',
    'youtubei.googleapis.com', 'youtube.googleapis.com',
    'googlevideo.com', 'ytimg.com', 'yt.be',
]

# 挖矿矿池域名（已验证均可解析；pool.btc.com / flexpool.io 已失效，未列入）
MINING_DOMAIN_SUFFIX = [
    'f2pool.com', 'antpool.com', 'viabtc.com', 'poolin.com',
    'ethermine.org', '2miners.com', 'nanopool.org', 'nicehash.com',
    'braiins.com', 'slushpool.com', 'btc.com', 'emcd.io',
    'herominers.com', 'hiveon.net', 'miningpoolhub.com', 'zpool.ca',
    'litecoinpool.org', 'crazypool.org', 'k1pool.com', 'woolypooly.com',
    'pool.binance.com', 'srbminer.com',
]

# SRBMiner 抽水节点 IP（境外纯 IP 轮询；3360 / 1200 为特征端口，srbminer.com 走域名规则）
MINING_IP_CIDRS = [
    '77.91.95.253/32', '51.68.154.53/32', '82.26.136.177/32',
    '178.33.123.26/32', '193.70.33.43/32', '91.218.244.89/32',
    '37.27.63.70/32',
]

GROUP_PAIRS = {
    'GROUP:GOOGLE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in GOOGLE_DOMAIN_SUFFIX],
    'GROUP:AI-DOMAINS': [('DOMAIN-SUFFIX', d) for d in AI_DOMAIN_SUFFIX],
    'GROUP:YOUTUBE': [('DOMAIN-SUFFIX', d) for d in YOUTUBE_DOMAINS],
    'GROUP:MINING': [('DOMAIN-SUFFIX', d) for d in MINING_DOMAIN_SUFFIX],
    'GROUP:MINING-IPS': [('IP-CIDR', c) for c in MINING_IP_CIDRS],
    'GROUP:META-DOMAINS': [('DOMAIN-SUFFIX', d) for d in META_DOMAIN_SUFFIX],
    'GROUP:META-IPS': [('IP-CIDR', c) for c in META_IP_CIDRS],
    'GROUP:CLAUDE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in CLAUDE_DOMAIN_SUFFIX],
    'GROUP:CLAUDE-IPS': [('IP-CIDR', c) for c in CLAUDE_IP_CIDRS],
    'GROUP:APPLE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in APPLE_DOMAIN_SUFFIX],
    'GROUP:APPLE-IPS': [('IP-CIDR', c) for c in APPLE_IP_CIDRS],
}

OVERRIDABLE_RULES = [
    {'key': 'DOMAIN:cp.cloudflare.com', 'label': '测速连通性检测', 'match': 'DOMAIN · cp.cloudflare.com', 'default': 'DIRECT'},
    {'key': 'DOMAIN:ntp.aliyun.com', 'label': 'NTP 时间同步', 'match': 'DOMAIN · ntp.aliyun.com', 'default': 'DIRECT'},
    {'key': 'GROUP:GOOGLE-DOMAINS', 'label': 'Google 服务域名（Gemini / AI Studio / Google 生态）', 'match': 'DOMAIN-SUFFIX · Google 域名合集', 'default': 'Google'},
    {'key': 'GROUP:AI-DOMAINS', 'label': 'AI 服务域名（Cursor / ChatGPT / Muse 等）', 'match': 'DOMAIN-SUFFIX · AI 域名合集', 'default': '纯净专线'},
    {'key': 'RULE-SET:AI-Site', 'label': 'AI 规则集（域名，DustinWin .mrs）', 'match': 'RULE-SET · AI-Site', 'default': '纯净专线'},
    {'key': 'RULE-SET:OpenAI-Site', 'label': 'OpenAI 规则集（域名）', 'match': 'RULE-SET · OpenAI-Site', 'default': '纯净专线'},
    {'key': 'RULE-SET:AI-IP', 'label': 'AI 规则集（IP）', 'match': 'RULE-SET · AI-IP', 'default': '纯净专线'},
    {'key': 'RULE-SET:OpenAI-IP', 'label': 'OpenAI 规则集（IP）', 'match': 'RULE-SET · OpenAI-IP', 'default': '纯净专线'},
    {'key': 'GROUP:META-DOMAINS', 'label': 'Meta 服务域名（Facebook / Instagram / WhatsApp / Messenger / Meta AI 等）', 'match': 'DOMAIN-SUFFIX · Meta 域名合集', 'default': 'Meta'},
    {'key': 'RULE-SET:Meta-Site', 'label': 'Meta 规则集（域名）', 'match': 'RULE-SET · Meta-Site', 'default': 'Meta'},
    {'key': 'GROUP:META-IPS', 'label': 'Meta IP 段（AS32934）', 'match': 'IP-CIDR · Meta IP 合集', 'default': 'Meta'},
    {'key': 'GROUP:CLAUDE-DOMAINS', 'label': 'Claude 服务域名（claude.ai / anthropic.com / claude.com）', 'match': 'DOMAIN-SUFFIX · Claude 域名合集', 'default': 'Claude'},
    {'key': 'GROUP:CLAUDE-IPS', 'label': 'Claude IP 段（AS399358）', 'match': 'IP-CIDR · Claude IP 合集', 'default': 'Claude'},
    {'key': 'GROUP:APPLE-DOMAINS', 'label': 'Apple 服务域名（apple.com / icloud.com 等）', 'match': 'DOMAIN-SUFFIX · Apple 域名合集', 'default': 'Apple'},
    {'key': 'GROUP:APPLE-IPS', 'label': 'Apple IP 段（AS714 + AS6185）', 'match': 'IP-CIDR · Apple IP 合集', 'default': 'Apple'},
    {'key': 'GROUP:YOUTUBE', 'label': 'YouTube 相关域名', 'match': 'DOMAIN-SUFFIX · YouTube 域名合集', 'default': 'YouTube'},
    {'key': 'GROUP:MINING', 'label': '挖矿矿池域名', 'match': 'DOMAIN-SUFFIX · 矿池域名合集', 'default': '挖矿专用'},
    {'key': 'GROUP:MINING-IPS', 'label': 'SRBMiner 抽水节点 IP', 'match': 'IP-CIDR · SRBMiner 抽水 IP 合集', 'default': '挖矿专用'},
    {'key': 'RULE-SET:reject', 'label': '广告/追踪域名（DustinWin .mrs）', 'match': 'RULE-SET · reject', 'default': 'Rejected'},
    {'key': 'RULE-SET:applications', 'label': '应用进程直连（DustinWin .list）', 'match': 'RULE-SET · applications', 'default': 'DIRECT'},
    {'key': 'RULE-SET:Telegram-Site', 'label': 'Telegram 域名', 'match': 'RULE-SET · Telegram-Site', 'default': 'Telegram'},
    {'key': 'RULE-SET:telegramcidr', 'label': 'Telegram IP（DustinWin .mrs）', 'match': 'RULE-SET · telegramcidr', 'default': 'Telegram'},
    {'key': 'RULE-SET:Bahamut-Site', 'label': 'Bahamut 域名', 'match': 'RULE-SET · Bahamut-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Discord-Site', 'label': 'Discord 域名', 'match': 'RULE-SET · Discord-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Netflix-Site', 'label': 'Netflix 域名（DustinWin .mrs）', 'match': 'RULE-SET · Netflix-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Netflix-IP', 'label': 'Netflix IP（DustinWin .mrs）', 'match': 'RULE-SET · Netflix-IP', 'default': '自动选择'},
    {'key': 'RULE-SET:Speedtest-Site', 'label': '测速与网络测试域名（DustinWin .mrs）', 'match': 'RULE-SET · Speedtest-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Spotify-Site', 'label': 'Spotify 域名（DustinWin .mrs）', 'match': 'RULE-SET · Spotify-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Spotify-IP', 'label': 'Spotify IP', 'match': 'RULE-SET · Spotify-IP', 'default': '自动选择'},
    {'key': 'RULE-SET:Steam-Site', 'label': 'Steam 域名', 'match': 'RULE-SET · Steam-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:TikTok-Site', 'label': 'TikTok 域名（DustinWin .mrs）', 'match': 'RULE-SET · TikTok-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Bilibili-Site', 'label': 'Bilibili 域名（DustinWin .mrs）', 'match': 'RULE-SET · Bilibili-Site', 'default': 'DIRECT'},
    {'key': 'RULE-SET:Bilibili-IP', 'label': 'Bilibili IP', 'match': 'RULE-SET · Bilibili-IP', 'default': 'DIRECT'},
    {'key': 'RULE-SET:apple', 'label': 'Apple 大陆直连域名（DustinWin .mrs）', 'match': 'RULE-SET · apple', 'default': 'DIRECT'},
    {'key': 'RULE-SET:icloud', 'label': 'iCloud 域名（MetaCubeX .mrs）', 'match': 'RULE-SET · icloud', 'default': 'DIRECT'},
    {'key': 'RULE-SET:Apple-IP', 'label': 'Apple IP', 'match': 'RULE-SET · Apple-IP', 'default': 'DIRECT'},
    {'key': 'RULE-SET:google', 'label': 'Google 域名（MetaCubeX .mrs）', 'match': 'RULE-SET · google', 'default': 'Google'},
    {'key': 'RULE-SET:GoogleFCM-Site', 'label': 'Google 推送', 'match': 'RULE-SET · GoogleFCM-Site', 'default': 'Google'},
    {'key': 'RULE-SET:Google-IP', 'label': 'Google IP', 'match': 'RULE-SET · Google-IP', 'default': 'Google'},
    {'key': 'RULE-SET:Microsoft-Site', 'label': 'Microsoft 大陆直连域名（DustinWin .mrs）', 'match': 'RULE-SET · Microsoft-Site', 'default': 'DIRECT'},
    {'key': 'RULE-SET:gfw', 'label': 'GFW 域名名单（DustinWin .mrs）', 'match': 'RULE-SET · gfw', 'default': '自动选择'},
    {'key': 'RULE-SET:greatfire', 'label': 'GreatFire 域名（MetaCubeX .mrs）', 'match': 'RULE-SET · greatfire', 'default': '自动选择'},
    {'key': 'RULE-SET:proxy', 'label': '代理域名名单（DustinWin .mrs）', 'match': 'RULE-SET · proxy', 'default': '自动选择'},
    {'key': 'RULE-SET:tld-not-cn', 'label': '非 CN 顶级域名（DustinWin .mrs）', 'match': 'RULE-SET · tld-not-cn', 'default': '自动选择'},
    {'key': 'RULE-SET:direct', 'label': '直连域名名单（DustinWin .mrs）', 'match': 'RULE-SET · direct', 'default': 'DIRECT'},
    {'key': 'RULE-SET:private', 'label': '私有/本地域名（DustinWin .mrs）', 'match': 'RULE-SET · private', 'default': 'DIRECT'},
    {'key': 'RULE-SET:cncidr', 'label': '国内 IP 段（DustinWin .mrs）', 'match': 'RULE-SET · cncidr', 'default': 'DIRECT'},
    {'key': 'RULE-SET:lancidr', 'label': '局域网 IP 段（DustinWin .mrs）', 'match': 'RULE-SET · lancidr', 'default': 'DIRECT'},
    {'key': 'GEOIP:CN', 'label': '国内 IP（GEOIP）', 'match': 'GEOIP · CN', 'default': 'DIRECT'},
    {'key': 'MATCH:', 'label': '其他流量（最终规则）', 'match': 'MATCH', 'default': '漏网之鱼'},
]

OVERRIDABLE_KEYS = {e['key'] for e in OVERRIDABLE_RULES}


def key_pairs(key):
    """Expand an override key to the (kind, value) rule pairs it covers."""
    if key.startswith('GROUP:'):
        return list(GROUP_PAIRS.get(key, []))
    kind, _, value = key.partition(':')
    return [(kind, value)] if kind else []


def apply_overrides(rules, overrides):
    """Rewrite rule targets per enabled overrides. Returns a new list.
    Each rule is "KIND,VALUE,TARGET[,extras...]"; MATCH is "MATCH,TARGET".
    Rules that do not match any override pass through unchanged."""
    mapping = {}
    for o in overrides or []:
        if not isinstance(o, dict) or not o.get('enabled', True):
            continue
        target = str(o.get('target', '')).strip()
        if not target:
            continue
        for pair in key_pairs(str(o.get('key', ''))):
            mapping[pair] = target
    if not mapping:
        return rules
    out = []
    for r in rules:
        if r.startswith('MATCH,'):
            if ('MATCH', '') in mapping:
                r = 'MATCH,' + mapping[('MATCH', '')]
            out.append(r)
            continue
        parts = r.split(',')
        if len(parts) >= 3 and parts[0] != 'AND':
            hit = mapping.get((parts[0], parts[1]))
            if hit:
                parts[2] = hit
                r = ','.join(parts)
        out.append(r)
    return out

