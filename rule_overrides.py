#!/usr/bin/env python3
"""Built-in rule overrides for the airport panel.

Single source of truth for AI_DOMAIN_SUFFIX / YOUTUBE_DOMAINS (imported by
build_configs.py) and for the curated list of built-in rules the panel lets
the user retarget (e.g. Apple -> proxy). Pure stdlib, no side effects.
"""

# Google 生态（Gemini / AI Studio 等）：单独走 Google 策略组，不进 手动选择 AI 组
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

# X / Twitter 全部关联域名（v2fly domain-list-community/twitter + blackmatrix7 Twitter.list；
# x.ai / grok.com 保留在 AI_DOMAIN_SUFFIX 中优先匹配（默认走 手动选择）
TWITTER_DOMAIN_SUFFIX = [
    'x.com', 'twitter.com', 't.co', 'twimg.com', 'twimg.co', 'twimg.org',
    'twttr.com', 'twttr.net', 'tweetdeck.com', 'twtrdns.net',
    'cms-twdigitalassets.com', 'twitter.biz', 'twitter.jp',
    'twittercommunity.com', 'twitterflightschool.com', 'twitterinc.com',
    'twitteroauth.com', 'twitterstat.us', 'twitpic.com', 'twvid.com',
    'ads-twitter.com', 'periscope.tv', 'pscp.tv', 'tellapart.com',
    'vine.co', 'twitter.map.fastly.net',
]

# X / Twitter IP 段（AS13414 + AS35995 + AS63179 RIPEstat 宣告前缀与 MetaCubeX geoip/twitter 聚合去重）
TWITTER_IP_CIDRS = [
    '8.25.194.0/23', '8.25.196.0/23', '64.63.0.0/18', '69.12.56.0/21',
    '69.195.160.0/19', '103.252.112.0/22', '104.244.40.0/21',
    '185.45.4.0/22', '188.64.224.0/21', '192.48.236.0/23',
    '192.133.76.0/22', '199.16.156.0/22', '199.59.148.0/22',
    '199.96.56.0/21', '202.160.128.0/22', '209.237.192.0/19',
    '2400:6680:f000::/36', '2606:1f80:f000::/36', '2a04:9d40:f000::/36',
]

# GitHub 全部域名后缀（v2fly domain-list-community/github + blackmatrix7 GitHub.list + MetaCubeX geosite/github；
# githubcopilot.com / copilot.github.com / copilot-proxy.githubusercontent.com 在 AI_DOMAIN_SUFFIX 优先匹配（默认走 手动选择）
GITHUB_DOMAIN_SUFFIX = [
    'github.com', 'githubusercontent.com', 'githubassets.com', 'github.io',
    'ghcr.io', 'git.io', 'gh.io', 'github.dev', 'github.blog', 'github.ai',
    'github.career', 'github.community', 'githubapp.com', 'githubhackathon.com',
    'githubnext.com', 'githubpreview.dev', 'githubstatus.com',
    'githubsupport.com', 'githubuniverse.com', 'ghe.com', 'dependabot.com',
    'atom.io', 'myoctocat.com', 'octocaptcha.com', 'opensource.guide',
    'repo.new', 'thegithubshop.com', 'rawgit.com', 'rawgithub.com',
    'npmjs.com', 'npmjs.org', 'npm.community',
]

# GitHub 精确主机名（Release S3、Actions Azure Blob、头像 CDN、Arkose 验证）
GITHUB_DOMAINS_EXACT = [
    'github-api.arkoselabs.com',
    'github-cloud.s3.amazonaws.com',
    'github-production-release-asset-2e65be.s3.amazonaws.com',
    'github-production-repository-file-5c1aeb.s3.amazonaws.com',
    'github-production-repository-image-32fea6.s3.amazonaws.com',
    'github-production-upload-manifest-file-7fdce7.s3.amazonaws.com',
    'github-production-user-asset-6210df.s3.amazonaws.com',
    'github-avatars.oss-cn-hongkong.aliyuncs.com',
    'github-atom-io-herokuapp-com.freetls.fastly.net',
] + [f'productionresultssa{i}.blob.core.windows.net' for i in range(20)]

# GitHub IP 段（AS36459 RIPEstat 宣告前缀 + GitHub Pages 网段）
GITHUB_IP_CIDRS = [
    '140.82.112.0/20', '143.55.64.0/20', '185.199.108.0/22', '192.30.252.0/22',
    '2606:50c0:8000::/46', '2620:112:3000::/44', '2a0a:a440::/29',
]

# ---------------- 其他对 IP 频繁变更敏感的海外服务（各公司独立分组，默认走 手动选择） ----------------

# Reddit
REDDIT_DOMAIN_SUFFIX = [
    'reddit.com', 'redd.it', 'redditstatic.com', 'redditmedia.com',
    'redditinc.com', 'redditblog.com', 'reddithelp.com', 'redditmail.com',
    'redditspace.com', 'redditstatus.com', 'reddit.app.link', 'reddit.map.fastly.net',
]

# Discord（与 RULE-SET:Discord-Site 共同默认走 手动选择；未收集 Cloudflare/Fastly 共享 CDN IP）
DISCORD_DOMAIN_SUFFIX = [
    'discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media',
    'discord.co', 'dis.gd', 'discord.design', 'discord.dev', 'discord.gift',
    'discord.gifts', 'discord.new', 'discord.store', 'discord.tools',
    'discord-activities.com', 'discordactivities.com', 'discordmerch.com',
    'discordpartygames.com', 'discordsays.com', 'discordstatus.com', 'discordcdn.com',
]
DISCORD_DOMAINS_EXACT = [
    'discord-attachments-uploads-prd.storage.googleapis.com',
]

# LinkedIn（剔除 cn 域名；保留 AS14413 自有 IP 段）
LINKEDIN_DOMAIN_SUFFIX = [
    'linkedin.com', 'licdn.com', 'lnkd.in', 'linkedin.at', 'bizographics.com',
    'l-0005.dc-msedge.net', 'l-0005.l-msedge.net',
]
LINKEDIN_IP_CIDRS = [
    '103.20.92.0/22', '108.174.0.0/23', '108.174.8.0/24', '108.174.10.0/23',
    '108.174.13.0/24', '144.2.9.0/24', '144.2.12.0/22', '144.2.16.0/24',
    '144.2.23.0/24', '144.2.180.0/22', '144.2.185.0/24', '144.2.194.0/24',
    '2620:109:c001::/48', '2620:109:c002::/48', '2620:109:c00a::/48',
    '2620:119:50c0::/48', '2620:119:50c3::/48', '2620:119:50e5::/48',
    '2620:119:50e6::/47', '2620:119:50e8::/48', '2620:119:50ea::/48',
    '2a05:f500:30::/46', '2a05:f500:40::/46', '2a05:f506::/48',
]

# TikTok（海外全量域名，与 RULE-SET:TikTok-Site 共同默认走 手动选择）
TIKTOK_DOMAIN_SUFFIX = [
    'tiktok.com', 'tiktokv.com', 'tiktokv.us', 'tiktokv.eu',
    'tiktokcdn.com', 'tiktokcdn-us.com', 'tiktokcdn-eu.com',
    'tiktokeu-cdn.com', 'tiktokrow-cdn.com', 'tiktok-row.net',
    'tiktokw.us', 'tiktokw.eu', 'tiktokd.net', 'tiktokd.org',
    'tiktokshop.com', 'tiktokglobalshopv.com', 'tiktokstaticb.com', 'tiktokvapp.com',
    'tiktok-minis.com', 'tiktokminis.us', 'tik-tokapi.com',
    'ttcdn-us.com', 'ttlivecdn.com', 'ttoverseaus.net', 'ttwstatic.com',
    'muscdn.com', 'musical.ly',
]

# Cloudflare（仅控制面板/Workers/Pages/R2/Tunnel/Warp/DOH 域名，不收 Anycast CDN IP；cp.cloudflare.com 保持 DIRECT）
CLOUDFLARE_DOMAIN_SUFFIX = [
    'cloudflare.com', 'cloudflareaccess.com', 'cloudflareclient.com', 'cloudflare-dns.com',
    'cloudflareinsights.com', 'cloudflareportal.com', 'cloudflareregistrar.com', 'cloudflarestatus.com',
    'cloudflarestorage.com', 'cloudflarestream.com', 'cloudflaresupport.com', 'cloudflarewarp.com',
    'cloudflareworkers.com', 'cloudflare.dev', 'cloudflare.app',
    'pages.dev', 'workers.dev', 'r2.dev',
    'cfargotunnel.com', 'trycloudflare.com', 'argotunnel.com',
]

# Amazon / AWS 控制台与电商账号（避免收入 amazonaws.com / cloudfront.net 等共享云承载域名与公共 IP）
AMAZON_DOMAIN_SUFFIX = [
    'amazon.com', 'amazon.co.jp', 'amazon.co.uk', 'amazon.de', 'amazon.ca',
    'amazon.fr', 'amazon.it', 'amazon.es', 'amazon.com.au', 'amazon.sg',
    'amzn.to', 'amzn.eu', 'a.co',
    'media-amazon.com', 'images-amazon.com', 'ssl-images-amazon.com',
    'primevideo.com', 'amazonvideo.com', 'audible.com', 'kindle.com',
    'aws.dev', 'awsapps.com', 'awsstatic.com', 'awscloud.com',
]

# Microsoft 登录、Outlook / Live、Office 365、OneDrive、Azure 控制台（microsoft.com / windowsupdate 等留在 Microsoft-Site DIRECT）
MICROSOFT_DOMAIN_SUFFIX = [
    'microsoftonline.com', 'msauth.net', 'msftauth.net',
    'live.com', 'outlook.com', 'hotmail.com',
    'office.com', 'office365.com', 'onedrive.com', '1drv.com', '1drv.ms',
    'azure.com', 'azure.net', 'xboxlive.com',
]
MICROSOFT_DOMAINS_EXACT = [
    'account.microsoft.com',
]

# PayPal / Braintree / Venmo / Xoom（含 AS17012 自有 IP 段）
PAYPAL_DOMAIN_SUFFIX = [
    'paypal.com', 'paypalobjects.com', 'paypal.me', 'paypal-mktg.com',
    'paypal-communication.com', 'paypal-communications.com', 'paypalcorp.com',
    'braintreegateway.com', 'braintreepayments.com', 'braintree-api.com',
    'venmo.com', 'xoom.com',
]
PAYPAL_IP_CIDRS = [
    '64.4.240.0/21', '64.4.248.0/22', '66.211.168.0/22', '91.243.72.0/23',
    '173.0.80.0/20', '185.177.52.0/22', '192.160.215.0/24', '198.54.216.0/23',
    '198.199.247.0/24', '205.189.102.0/23', '2620:110:f000::/44',
]

# Stripe
STRIPE_DOMAIN_SUFFIX = [
    'stripe.com', 'stripe.network', 'stripecdn.com', 'stripe.dev',
    'stripe.events', 'stripe.global', 'stripe-terminal-local-reader.net', 'link.com',
]

# Wise
WISE_DOMAIN_SUFFIX = [
    'wise.com', 'transferwise.com',
]

# Binance
BINANCE_DOMAIN_SUFFIX = [
    'binance.com', 'binance.us', 'binance.org', 'binance.me', 'binance.cc',
    'binance.co', 'binance.info', 'binance.net', 'binance.cloud', 'binance.vision',
    'binanceapi.com', 'bnbstatic.com', 'bnbchain.org', 'bntrace.com',
    'bscdnweb.com', 'bnappweb.black', 'bsappapi.com', 'nftstatic.com',
]

# OKX
OKX_DOMAIN_SUFFIX = [
    'okx.com', 'okex.com', 'okx.ac', 'okx.cab',
    'okx-dns.com', 'okx-dns1.com', 'okx-dns2.com', 'xlayer.tech',
]

# Coinbase
COINBASE_DOMAIN_SUFFIX = [
    'coinbase.com', 'coinbase.pro', 'cbhq.net', 'coinbase-corp.com',
    'coinbasecloud.net', 'base.org',
]

# Bybit
BYBIT_DOMAIN_SUFFIX = [
    'bybit.com', 'bybitglobal.com', 'bybit-global.com', 'bybit.eu',
    'bybit.biz', 'bybit.org', 'bybit.cloud', 'byapis.com',
    'bytick.com', 'bycsi.com', 'byapps.net',
]

# Kraken
KRAKEN_DOMAIN_SUFFIX = [
    'kraken.com', 'kraken.onl', 'cryptowat.ch',
]


def _ip_pairs(cidrs):
    return [('IP-CIDR6' if ':' in c else 'IP-CIDR', c) for c in cidrs]


IP_SENSITIVE_GROUP_KEYS = (
    'GROUP:TWITTER-DOMAINS',
    'GROUP:TWITTER-IPS',
    'GROUP:REDDIT-DOMAINS',
    'GROUP:DISCORD-DOMAINS',
    'GROUP:LINKEDIN-DOMAINS',
    'GROUP:LINKEDIN-IPS',
    'GROUP:TIKTOK-DOMAINS',
    'GROUP:GITHUB-DOMAINS',
    'GROUP:GITHUB-IPS',
    'GROUP:CLOUDFLARE-DOMAINS',
    'GROUP:AMAZON-DOMAINS',
    'GROUP:MICROSOFT-DOMAINS',
    'GROUP:PAYPAL-DOMAINS',
    'GROUP:PAYPAL-IPS',
    'GROUP:STRIPE-DOMAINS',
    'GROUP:WISE-DOMAINS',
    'GROUP:BINANCE-DOMAINS',
    'GROUP:OKX-DOMAINS',
    'GROUP:COINBASE-DOMAINS',
    'GROUP:BYBIT-DOMAINS',
    'GROUP:KRAKEN-DOMAINS',
)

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
    'GROUP:TWITTER-DOMAINS': [('DOMAIN-SUFFIX', d) for d in TWITTER_DOMAIN_SUFFIX],
    'GROUP:TWITTER-IPS': _ip_pairs(TWITTER_IP_CIDRS),
    'GROUP:REDDIT-DOMAINS': [('DOMAIN-SUFFIX', d) for d in REDDIT_DOMAIN_SUFFIX],
    'GROUP:DISCORD-DOMAINS': (
        [('DOMAIN-SUFFIX', d) for d in DISCORD_DOMAIN_SUFFIX]
        + [('DOMAIN', d) for d in DISCORD_DOMAINS_EXACT]
    ),
    'GROUP:LINKEDIN-DOMAINS': [('DOMAIN-SUFFIX', d) for d in LINKEDIN_DOMAIN_SUFFIX],
    'GROUP:LINKEDIN-IPS': _ip_pairs(LINKEDIN_IP_CIDRS),
    'GROUP:TIKTOK-DOMAINS': [('DOMAIN-SUFFIX', d) for d in TIKTOK_DOMAIN_SUFFIX],
    'GROUP:GITHUB-DOMAINS': (
        [('DOMAIN-SUFFIX', d) for d in GITHUB_DOMAIN_SUFFIX]
        + [('DOMAIN', d) for d in GITHUB_DOMAINS_EXACT]
    ),
    'GROUP:GITHUB-IPS': _ip_pairs(GITHUB_IP_CIDRS),
    'GROUP:CLOUDFLARE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in CLOUDFLARE_DOMAIN_SUFFIX],
    'GROUP:AMAZON-DOMAINS': [('DOMAIN-SUFFIX', d) for d in AMAZON_DOMAIN_SUFFIX],
    'GROUP:MICROSOFT-DOMAINS': (
        [('DOMAIN-SUFFIX', d) for d in MICROSOFT_DOMAIN_SUFFIX]
        + [('DOMAIN', d) for d in MICROSOFT_DOMAINS_EXACT]
    ),
    'GROUP:PAYPAL-DOMAINS': [('DOMAIN-SUFFIX', d) for d in PAYPAL_DOMAIN_SUFFIX],
    'GROUP:PAYPAL-IPS': _ip_pairs(PAYPAL_IP_CIDRS),
    'GROUP:STRIPE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in STRIPE_DOMAIN_SUFFIX],
    'GROUP:WISE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in WISE_DOMAIN_SUFFIX],
    'GROUP:BINANCE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in BINANCE_DOMAIN_SUFFIX],
    'GROUP:OKX-DOMAINS': [('DOMAIN-SUFFIX', d) for d in OKX_DOMAIN_SUFFIX],
    'GROUP:COINBASE-DOMAINS': [('DOMAIN-SUFFIX', d) for d in COINBASE_DOMAIN_SUFFIX],
    'GROUP:BYBIT-DOMAINS': [('DOMAIN-SUFFIX', d) for d in BYBIT_DOMAIN_SUFFIX],
    'GROUP:KRAKEN-DOMAINS': [('DOMAIN-SUFFIX', d) for d in KRAKEN_DOMAIN_SUFFIX],
}

OVERRIDABLE_RULES = [
    {'key': 'DOMAIN:cp.cloudflare.com', 'label': '测速连通性检测', 'match': 'DOMAIN · cp.cloudflare.com', 'default': 'DIRECT'},
    {'key': 'DOMAIN:ntp.aliyun.com', 'label': 'NTP 时间同步', 'match': 'DOMAIN · ntp.aliyun.com', 'default': 'DIRECT'},
    {'key': 'GROUP:GOOGLE-DOMAINS', 'label': 'Google 服务域名（Gemini / AI Studio / Google 生态）', 'match': 'DOMAIN-SUFFIX · Google 域名合集', 'default': 'Google'},
    {'key': 'GROUP:AI-DOMAINS', 'label': 'AI 服务域名（Cursor / ChatGPT / Muse 等）', 'match': 'DOMAIN-SUFFIX · AI 域名合集', 'default': '手动选择'},
    {'key': 'RULE-SET:AI-Site', 'label': 'AI 规则集（域名，DustinWin .mrs）', 'match': 'RULE-SET · AI-Site', 'default': '手动选择'},
    {'key': 'RULE-SET:OpenAI-Site', 'label': 'OpenAI 规则集（域名）', 'match': 'RULE-SET · OpenAI-Site', 'default': '手动选择'},
    {'key': 'RULE-SET:AI-IP', 'label': 'AI 规则集（IP）', 'match': 'RULE-SET · AI-IP', 'default': '手动选择'},
    {'key': 'RULE-SET:OpenAI-IP', 'label': 'OpenAI 规则集（IP）', 'match': 'RULE-SET · OpenAI-IP', 'default': '手动选择'},
    {'key': 'GROUP:META-DOMAINS', 'label': 'Meta 服务域名（Facebook / Instagram / WhatsApp / Messenger / Meta AI 等）', 'match': 'DOMAIN-SUFFIX · Meta 域名合集', 'default': 'Meta'},
    {'key': 'RULE-SET:Meta-Site', 'label': 'Meta 规则集（域名）', 'match': 'RULE-SET · Meta-Site', 'default': 'Meta'},
    {'key': 'GROUP:META-IPS', 'label': 'Meta IP 段（AS32934）', 'match': 'IP-CIDR · Meta IP 合集', 'default': 'Meta'},
    {'key': 'GROUP:CLAUDE-DOMAINS', 'label': 'Claude 服务域名（claude.ai / anthropic.com / claude.com）', 'match': 'DOMAIN-SUFFIX · Claude 域名合集', 'default': 'Claude'},
    {'key': 'GROUP:CLAUDE-IPS', 'label': 'Claude IP 段（AS399358）', 'match': 'IP-CIDR · Claude IP 合集', 'default': 'Claude'},
    {'key': 'GROUP:APPLE-DOMAINS', 'label': 'Apple 服务域名（apple.com / icloud.com 等）', 'match': 'DOMAIN-SUFFIX · Apple 域名合集', 'default': 'Apple'},
    {'key': 'GROUP:APPLE-IPS', 'label': 'Apple IP 段（AS714 + AS6185）', 'match': 'IP-CIDR · Apple IP 合集', 'default': 'Apple'},
    {'key': 'GROUP:YOUTUBE', 'label': 'YouTube 相关域名', 'match': 'DOMAIN-SUFFIX · YouTube 域名合集', 'default': 'YouTube'},
    {'key': 'GROUP:TWITTER-DOMAINS', 'label': 'X / Twitter 域名（x.com / twitter.com / twimg / t.co 等）', 'match': 'DOMAIN-SUFFIX · X/Twitter 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:TWITTER-IPS', 'label': 'X / Twitter IP 段（AS13414 + AS35995 + AS63179）', 'match': 'IP-CIDR · X/Twitter IP 合集', 'default': '手动选择'},
    {'key': 'GROUP:REDDIT-DOMAINS', 'label': 'Reddit 域名（reddit.com / redd.it / redditmedia 等）', 'match': 'DOMAIN-SUFFIX · Reddit 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:DISCORD-DOMAINS', 'label': 'Discord 域名（discord.com / discord.gg / discordapp 等）', 'match': 'DOMAIN-SUFFIX · Discord 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:LINKEDIN-DOMAINS', 'label': 'LinkedIn 域名（linkedin.com / licdn.com / lnkd.in 等）', 'match': 'DOMAIN-SUFFIX · LinkedIn 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:LINKEDIN-IPS', 'label': 'LinkedIn IP 段（AS14413）', 'match': 'IP-CIDR · LinkedIn IP 合集', 'default': '手动选择'},
    {'key': 'GROUP:TIKTOK-DOMAINS', 'label': 'TikTok 域名（tiktok.com / tiktokv / tiktokcdn 等）', 'match': 'DOMAIN-SUFFIX · TikTok 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:GITHUB-DOMAINS', 'label': 'GitHub 域名（github.com / githubusercontent / ghcr.io / S3 等）', 'match': 'DOMAIN-SUFFIX · GitHub 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:GITHUB-IPS', 'label': 'GitHub IP 段（AS36459 + Pages）', 'match': 'IP-CIDR · GitHub IP 合集', 'default': '手动选择'},
    {'key': 'GROUP:CLOUDFLARE-DOMAINS', 'label': 'Cloudflare 控制台与服务（cloudflare.com / workers.dev / pages.dev 等）', 'match': 'DOMAIN-SUFFIX · Cloudflare 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:AMAZON-DOMAINS', 'label': 'Amazon / AWS 控制台与账号（amazon.* / primevideo / awsapps 等）', 'match': 'DOMAIN-SUFFIX · Amazon/AWS 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:MICROSOFT-DOMAINS', 'label': 'Microsoft 海外敏感账号与云（microsoftonline / live / outlook / onedrive / azure 等）', 'match': 'DOMAIN-SUFFIX · Microsoft 海外敏感域名合集', 'default': '手动选择'},
    {'key': 'GROUP:PAYPAL-DOMAINS', 'label': 'PayPal 域名（paypal.com / braintreegateway / venmo / xoom 等）', 'match': 'DOMAIN-SUFFIX · PayPal 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:PAYPAL-IPS', 'label': 'PayPal IP 段（AS17012）', 'match': 'IP-CIDR · PayPal IP 合集', 'default': '手动选择'},
    {'key': 'GROUP:STRIPE-DOMAINS', 'label': 'Stripe 域名（stripe.com / stripe.network / link.com 等）', 'match': 'DOMAIN-SUFFIX · Stripe 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:WISE-DOMAINS', 'label': 'Wise 域名（wise.com / transferwise.com）', 'match': 'DOMAIN-SUFFIX · Wise 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:BINANCE-DOMAINS', 'label': 'Binance 币安域名（binance.com / bnbstatic / binanceapi 等）', 'match': 'DOMAIN-SUFFIX · Binance 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:OKX-DOMAINS', 'label': 'OKX 欧易域名（okx.com / okex.com / xlayer.tech 等）', 'match': 'DOMAIN-SUFFIX · OKX 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:COINBASE-DOMAINS', 'label': 'Coinbase 域名（coinbase.com / cbhq.net / base.org 等）', 'match': 'DOMAIN-SUFFIX · Coinbase 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:BYBIT-DOMAINS', 'label': 'Bybit 域名（bybit.com / bybitglobal / byapis 等）', 'match': 'DOMAIN-SUFFIX · Bybit 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:KRAKEN-DOMAINS', 'label': 'Kraken 域名（kraken.com / kraken.onl / cryptowat.ch）', 'match': 'DOMAIN-SUFFIX · Kraken 域名合集', 'default': '手动选择'},
    {'key': 'GROUP:MINING', 'label': '挖矿矿池域名', 'match': 'DOMAIN-SUFFIX · 矿池域名合集', 'default': '挖矿专用'},
    {'key': 'GROUP:MINING-IPS', 'label': 'SRBMiner 抽水节点 IP', 'match': 'IP-CIDR · SRBMiner 抽水 IP 合集', 'default': '挖矿专用'},
    {'key': 'RULE-SET:reject', 'label': '广告/追踪域名（DustinWin .mrs）', 'match': 'RULE-SET · reject', 'default': 'Rejected'},
    {'key': 'RULE-SET:applications', 'label': '应用进程直连（DustinWin .list）', 'match': 'RULE-SET · applications', 'default': 'DIRECT'},
    {'key': 'RULE-SET:Telegram-Site', 'label': 'Telegram 域名', 'match': 'RULE-SET · Telegram-Site', 'default': 'Telegram'},
    {'key': 'RULE-SET:telegramcidr', 'label': 'Telegram IP（DustinWin .mrs）', 'match': 'RULE-SET · telegramcidr', 'default': 'Telegram'},
    {'key': 'RULE-SET:Bahamut-Site', 'label': 'Bahamut 域名', 'match': 'RULE-SET · Bahamut-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Discord-Site', 'label': 'Discord 域名', 'match': 'RULE-SET · Discord-Site', 'default': '手动选择'},
    {'key': 'RULE-SET:Netflix-Site', 'label': 'Netflix 域名（DustinWin .mrs）', 'match': 'RULE-SET · Netflix-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Netflix-IP', 'label': 'Netflix IP（DustinWin .mrs）', 'match': 'RULE-SET · Netflix-IP', 'default': '自动选择'},
    {'key': 'RULE-SET:Speedtest-Site', 'label': '测速与网络测试域名（DustinWin .mrs）', 'match': 'RULE-SET · Speedtest-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Spotify-Site', 'label': 'Spotify 域名（DustinWin .mrs）', 'match': 'RULE-SET · Spotify-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:Spotify-IP', 'label': 'Spotify IP', 'match': 'RULE-SET · Spotify-IP', 'default': '自动选择'},
    {'key': 'RULE-SET:Steam-Site', 'label': 'Steam 域名', 'match': 'RULE-SET · Steam-Site', 'default': '自动选择'},
    {'key': 'RULE-SET:TikTok-Site', 'label': 'TikTok 域名（DustinWin .mrs）', 'match': 'RULE-SET · TikTok-Site', 'default': '手动选择'},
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

