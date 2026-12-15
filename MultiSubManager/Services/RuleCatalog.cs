namespace MultiSubManager.Services;

public sealed record BuiltinRuleDefinition(string Key, string Label, string Match, string DefaultTarget);

public sealed record SeedGroupDefinition(
    string Name,
    string Type,
    int? Interval = null,
    int? Tolerance = null,
    string Region = "",
    string[]? Prefix = null,
    string IncludeCountry = "",
    string[]? Suffix = null,
    bool Wide = false,
    int SortOrder = 500);

public sealed record RuleProviderDef(string Name, string Type, string Behavior, string Format, string Url, string Path, string Proxy, int Interval);

public sealed record RuleOverrideInput(string Key, string Target, bool Enabled = true);

public static class RuleCatalog
{
    public static readonly string[] ValidRuleTypes =
        ["DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "DST-PORT"];

    public static readonly string[] BaseTargets =
        ["DIRECT", "REJECT", "REJECT-DROP"];

    public static readonly string[] CustomGroupTypes =
        ["select", "url-test", "fallback"];

    public static readonly string[] ValidRegions =
        ["", "US", "JP", "SG", "TW", "KR", "HK", "GB", "IN", "DE", "OTHER", "ASIA", "NOT_HK", "NONE"];

    public static readonly string[] ValidIncludeCountries =
        ["", "all", "no_hk", "asian", "none"];

    public static readonly string[] GoogleDomainSuffix =
    [
        "antigravity.google", "antigravity.dev", "deepmind.com", "deepmind.google", "gemini.google.com",
        "gemini.google", "bard.google.com", "aistudio.google.com", "makersuite.google.com",
        "generativelanguage.googleapis.com", "daily-cloudcode-pa.googleapis.com",
        "cloudcode-pa.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
        "ai.google.dev", "notebooklm.google", "notebooklm.google.com",
        "apis.google.com",
    ];

    public static readonly string[] AiDomainSuffix =
    [
        "cursor.sh", "cursorapi.com", "cursor.com", "todesktop.com",
        "opencode.ai", "opencode.com",
        "windsurf.com", "codeium.com", "windsurf.ai",
        "augmentcode.com",
        "githubcopilot.com", "copilot.github.com", "copilot-proxy.githubusercontent.com",
        "sora.com",
        "perplexity.ai", "groq.com", "mistral.ai", "cohere.com", "cohere.ai", "poe.com",
        "x.ai", "grok.com", "huggingface.co",
    ];

    public static readonly string[] MetaDomainSuffix =
    [
        "meta.ai", "muse.ai", "llama.com",
        "metamail.com", "facebookmessenger.com", "facebookgaming.com", "fbwat.ch",
        "fbaddins.com", "threads.com", "instagr.am", "cdninstagram.net", "instagram.net",
        "linkoculus.com", "fb.gg", "fb.watch", "mapillary.com",
    ];

    public static readonly string[] ClaudeDomainSuffix =
    [
        "claude.ai", "anthropic.com", "claude.com",
        "servd-anthropic-website.b-cdn.net",
    ];

    public static readonly string[] MetaIpCidrs =
    [
        "31.13.24.0/21", "31.13.64.0/18", "45.64.40.0/22", "57.141.0.0/24", "57.141.2.0/24",
        "57.141.3.0/24", "57.141.4.0/24", "57.141.5.0/24", "57.141.6.0/24", "57.141.8.0/24",
        "57.141.10.0/24", "57.141.12.0/24", "57.141.13.0/24", "57.141.14.0/24", "57.141.16.0/24",
        "57.141.17.0/24", "57.141.18.0/24", "57.141.19.0/24", "57.141.20.0/24", "57.141.22.0/24",
        "57.141.24.0/24", "57.144.0.0/14", "66.220.144.0/20", "69.63.176.0/20", "69.171.224.0/19",
        "74.119.76.0/22", "102.132.96.0/20", "103.4.96.0/22", "129.134.0.0/17", "157.240.0.0/17",
        "157.240.192.0/18", "163.70.128.0/17", "163.77.132.0/23", "163.77.136.0/23", "163.77.160.0/20",
        "173.252.64.0/19", "173.252.96.0/19", "179.60.192.0/22", "185.60.216.0/22", "185.89.216.0/22",
        "204.15.20.0/22",
    ];

    public static readonly string[] ClaudeIpCidrs =
    [
        "160.79.104.0/23",
        "2607:6bc0::/48", "2607:6bc0:11::/48",
    ];

    public static readonly string[] AppleDomainSuffix =
    [
        "apple.com", "icloud.com", "apple.com.cn", "cdn-apple.com", "mzstatic.com",
        "apple-cloudkit.com", "apple-dns.net", "itunes.com", "mac.com", "me.com", "apple.news",
    ];

    public static readonly string[] AppleIpCidrs =
    [
        "17.0.0.0/8", "57.102.0.0/15", "65.199.22.0/23", "139.178.128.0/18", "144.178.0.0/18",
        "2403:300::/32", "2620:0:1b00::/48", "2620:149::/32", "2a01:b740::/32", "2a01:b747::/32",
    ];

    public static readonly string[] YoutubeDomains =
    [
        "youtube.com", "youtu.be", "youtube-nocookie.com",
        "youtubei.googleapis.com", "youtube.googleapis.com",
        "googlevideo.com", "ytimg.com", "yt.be",
    ];

    public static readonly string[] MiningDomainSuffix =
    [
        "f2pool.com", "antpool.com", "viabtc.com", "poolin.com",
        "ethermine.org", "2miners.com", "nanopool.org", "nicehash.com",
        "braiins.com", "slushpool.com", "btc.com", "emcd.io",
        "herominers.com", "hiveon.net", "miningpoolhub.com", "zpool.ca",
        "litecoinpool.org", "crazypool.org", "k1pool.com", "woolypooly.com",
        "pool.binance.com", "srbminer.com",
    ];

    public static readonly string[] MiningIpCidrs =
    [
        "77.91.95.253/32", "51.68.154.53/32", "82.26.136.177/32",
        "178.33.123.26/32", "193.70.33.43/32", "91.218.244.89/32",
        "37.27.63.70/32",
    ];

    public static readonly string[] TwitterDomainSuffix =
    [
        "x.com", "twitter.com", "t.co", "twimg.com", "twimg.co", "twimg.org",
        "twttr.com", "twttr.net", "tweetdeck.com", "twtrdns.net",
        "cms-twdigitalassets.com", "twitter.biz", "twitter.jp",
        "twittercommunity.com", "twitterflightschool.com", "twitterinc.com",
        "twitteroauth.com", "twitterstat.us", "twitpic.com", "twvid.com",
        "ads-twitter.com", "periscope.tv", "pscp.tv", "tellapart.com",
        "vine.co", "twitter.map.fastly.net",
    ];

    public static readonly string[] TwitterIpCidrs =
    [
        "8.25.194.0/23", "8.25.196.0/23", "64.63.0.0/18", "69.12.56.0/21",
        "69.195.160.0/19", "103.252.112.0/22", "104.244.40.0/21",
        "185.45.4.0/22", "188.64.224.0/21", "192.48.236.0/23",
        "192.133.76.0/22", "199.16.156.0/22", "199.59.148.0/22",
        "199.96.56.0/21", "202.160.128.0/22", "209.237.192.0/19",
        "2400:6680:f000::/36", "2606:1f80:f000::/36", "2a04:9d40:f000::/36",
    ];

    public static readonly string[] GithubDomainSuffix =
    [
        "github.com", "githubusercontent.com", "githubassets.com", "github.io",
        "ghcr.io", "git.io", "gh.io", "github.dev", "github.blog", "github.ai",
        "github.career", "github.community", "githubapp.com", "githubhackathon.com",
        "githubnext.com", "githubpreview.dev", "githubstatus.com",
        "githubsupport.com", "githubuniverse.com", "ghe.com", "dependabot.com",
        "atom.io", "myoctocat.com", "octocaptcha.com", "opensource.guide",
        "repo.new", "thegithubshop.com", "rawgit.com", "rawgithub.com",
        "npmjs.com", "npmjs.org", "npm.community",
    ];

    public static readonly string[] GithubDomainsExact =
    [
        "github-api.arkoselabs.com",
        "github-cloud.s3.amazonaws.com",
        "github-production-release-asset-2e65be.s3.amazonaws.com",
        "github-production-repository-file-5c1aeb.s3.amazonaws.com",
        "github-production-repository-image-32fea6.s3.amazonaws.com",
        "github-production-upload-manifest-file-7fdce7.s3.amazonaws.com",
        "github-production-user-asset-6210df.s3.amazonaws.com",
        "github-avatars.oss-cn-hongkong.aliyuncs.com",
        "github-atom-io-herokuapp-com.freetls.fastly.net",
        .. Enumerable.Range(0, 20).Select(i => $"productionresultssa{i}.blob.core.windows.net"),
    ];

    public static readonly string[] GithubIpCidrs =
    [
        "140.82.112.0/20", "143.55.64.0/20", "185.199.108.0/22", "192.30.252.0/22",
        "2606:50c0:8000::/46", "2620:112:3000::/44", "2a0a:a440::/29",
    ];

    public static readonly string[] RedditDomainSuffix =
    [
        "reddit.com", "redd.it", "redditstatic.com", "redditmedia.com",
        "redditinc.com", "redditblog.com", "reddithelp.com", "redditmail.com",
        "redditspace.com", "redditstatus.com", "reddit.app.link", "reddit.map.fastly.net",
    ];

    public static readonly string[] DiscordDomainSuffix =
    [
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media",
        "discord.co", "dis.gd", "discord.design", "discord.dev", "discord.gift",
        "discord.gifts", "discord.new", "discord.store", "discord.tools",
        "discord-activities.com", "discordactivities.com", "discordmerch.com",
        "discordpartygames.com", "discordsays.com", "discordstatus.com", "discordcdn.com",
    ];

    public static readonly string[] DiscordDomainsExact =
        ["discord-attachments-uploads-prd.storage.googleapis.com"];

    public static readonly string[] LinkedinDomainSuffix =
    [
        "linkedin.com", "licdn.com", "lnkd.in", "linkedin.at", "bizographics.com",
        "l-0005.dc-msedge.net", "l-0005.l-msedge.net",
    ];

    public static readonly string[] LinkedinIpCidrs =
    [
        "103.20.92.0/22", "108.174.0.0/23", "108.174.8.0/24", "108.174.10.0/23",
        "108.174.13.0/24", "144.2.9.0/24", "144.2.12.0/22", "144.2.16.0/24",
        "144.2.23.0/24", "144.2.180.0/22", "144.2.185.0/24", "144.2.194.0/24",
        "2620:109:c001::/48", "2620:109:c002::/48", "2620:109:c00a::/48",
        "2620:119:50c0::/48", "2620:119:50c3::/48", "2620:119:50e5::/48",
        "2620:119:50e6::/47", "2620:119:50e8::/48", "2620:119:50ea::/48",
        "2a05:f500:30::/46", "2a05:f500:40::/46", "2a05:f506::/48",
    ];

    public static readonly string[] TiktokDomainSuffix =
    [
        "tiktok.com", "tiktokv.com", "tiktokv.us", "tiktokv.eu",
        "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com",
        "tiktokeu-cdn.com", "tiktokrow-cdn.com", "tiktok-row.net",
        "tiktokw.us", "tiktokw.eu", "tiktokd.net", "tiktokd.org",
        "tiktokshop.com", "tiktokglobalshopv.com", "tiktokstaticb.com", "tiktokvapp.com",
        "tiktok-minis.com", "tiktokminis.us", "tik-tokapi.com",
        "ttcdn-us.com", "ttlivecdn.com", "ttoverseaus.net", "ttwstatic.com",
        "muscdn.com", "musical.ly",
    ];

    public static readonly string[] CloudflareDomainSuffix =
    [
        "cloudflare.com", "cloudflareaccess.com", "cloudflareclient.com", "cloudflare-dns.com",
        "cloudflareinsights.com", "cloudflareportal.com", "cloudflareregistrar.com", "cloudflarestatus.com",
        "cloudflarestorage.com", "cloudflarestream.com", "cloudflaresupport.com", "cloudflarewarp.com",
        "cloudflareworkers.com", "cloudflare.dev", "cloudflare.app",
        "pages.dev", "workers.dev", "r2.dev",
        "cfargotunnel.com", "trycloudflare.com", "argotunnel.com",
    ];

    public static readonly string[] AmazonDomainSuffix =
    [
        "amazon.com", "amazon.co.jp", "amazon.co.uk", "amazon.de", "amazon.ca",
        "amazon.fr", "amazon.it", "amazon.es", "amazon.com.au", "amazon.sg",
        "amzn.to", "amzn.eu", "a.co",
        "media-amazon.com", "images-amazon.com", "ssl-images-amazon.com",
        "primevideo.com", "amazonvideo.com", "audible.com", "kindle.com",
        "aws.dev", "awsapps.com", "awsstatic.com", "awscloud.com",
    ];

    public static readonly string[] MicrosoftDomainSuffix =
    [
        "microsoftonline.com", "msauth.net", "msftauth.net",
        "live.com", "outlook.com", "hotmail.com",
        "office.com", "office365.com", "onedrive.com", "1drv.com", "1drv.ms",
        "azure.com", "azure.net", "xboxlive.com",
    ];

    public static readonly string[] MicrosoftDomainsExact = ["account.microsoft.com"];

    public static readonly string[] PaypalDomainSuffix =
    [
        "paypal.com", "paypalobjects.com", "paypal.me", "paypal-mktg.com",
        "paypal-communication.com", "paypal-communications.com", "paypalcorp.com",
        "braintreegateway.com", "braintreepayments.com", "braintree-api.com",
        "venmo.com", "xoom.com",
    ];

    public static readonly string[] PaypalIpCidrs =
    [
        "64.4.240.0/21", "64.4.248.0/22", "66.211.168.0/22", "91.243.72.0/23",
        "173.0.80.0/20", "185.177.52.0/22", "192.160.215.0/24", "198.54.216.0/23",
        "198.199.247.0/24", "205.189.102.0/23", "2620:110:f000::/44",
    ];

    public static readonly string[] StripeDomainSuffix =
    [
        "stripe.com", "stripe.network", "stripecdn.com", "stripe.dev",
        "stripe.events", "stripe.global", "stripe-terminal-local-reader.net", "link.com",
    ];

    public static readonly string[] WiseDomainSuffix = ["wise.com", "transferwise.com"];

    public static readonly string[] BinanceDomainSuffix =
    [
        "binance.com", "binance.us", "binance.org", "binance.me", "binance.cc",
        "binance.co", "binance.info", "binance.net", "binance.cloud", "binance.vision",
        "binanceapi.com", "bnbstatic.com", "bnbchain.org", "bntrace.com",
        "bscdnweb.com", "bnappweb.black", "bsappapi.com", "nftstatic.com",
    ];

    public static readonly string[] OkxDomainSuffix =
    [
        "okx.com", "okex.com", "okx.ac", "okx.cab",
        "okx-dns.com", "okx-dns1.com", "okx-dns2.com", "xlayer.tech",
    ];

    public static readonly string[] CoinbaseDomainSuffix =
    [
        "coinbase.com", "coinbase.pro", "cbhq.net", "coinbase-corp.com",
        "coinbasecloud.net", "base.org",
    ];

    public static readonly string[] BybitDomainSuffix =
    [
        "bybit.com", "bybitglobal.com", "bybit-global.com", "bybit.eu",
        "bybit.biz", "bybit.org", "bybit.cloud", "byapis.com",
        "bytick.com", "bycsi.com", "byapps.net",
    ];

    public static readonly string[] KrakenDomainSuffix =
        ["kraken.com", "kraken.onl", "cryptowat.ch"];

    public static readonly string[] IpSensitiveGroupKeys =
    [
        "GROUP:TWITTER-DOMAINS",
        "GROUP:TWITTER-IPS",
        "GROUP:REDDIT-DOMAINS",
        "GROUP:DISCORD-DOMAINS",
        "GROUP:LINKEDIN-DOMAINS",
        "GROUP:LINKEDIN-IPS",
        "GROUP:TIKTOK-DOMAINS",
        "GROUP:GITHUB-DOMAINS",
        "GROUP:GITHUB-IPS",
        "GROUP:CLOUDFLARE-DOMAINS",
        "GROUP:AMAZON-DOMAINS",
        "GROUP:MICROSOFT-DOMAINS",
        "GROUP:PAYPAL-DOMAINS",
        "GROUP:PAYPAL-IPS",
        "GROUP:STRIPE-DOMAINS",
        "GROUP:WISE-DOMAINS",
        "GROUP:BINANCE-DOMAINS",
        "GROUP:OKX-DOMAINS",
        "GROUP:COINBASE-DOMAINS",
        "GROUP:BYBIT-DOMAINS",
        "GROUP:KRAKEN-DOMAINS",
    ];

    private static (string Kind, string Value)[] IpPairs(string[] cidrs)
        => cidrs.Select(c => (c.Contains(':') ? "IP-CIDR6" : "IP-CIDR", c)).ToArray();

    private static (string Kind, string Value)[] SuffixPairs(string[] domains)
        => domains.Select(d => ("DOMAIN-SUFFIX", d)).ToArray();

    public static readonly Dictionary<string, (string Kind, string Value)[]> GroupPairs = new(StringComparer.Ordinal)
    {
        ["GROUP:GOOGLE-DOMAINS"] = SuffixPairs(GoogleDomainSuffix),
        ["GROUP:AI-DOMAINS"] = SuffixPairs(AiDomainSuffix),
        ["GROUP:YOUTUBE"] = SuffixPairs(YoutubeDomains),
        ["GROUP:MINING"] = SuffixPairs(MiningDomainSuffix),
        ["GROUP:MINING-IPS"] = MiningIpCidrs.Select(c => ("IP-CIDR", c)).ToArray(),
        ["GROUP:META-DOMAINS"] = SuffixPairs(MetaDomainSuffix),
        ["GROUP:META-IPS"] = MetaIpCidrs.Select(c => ("IP-CIDR", c)).ToArray(),
        ["GROUP:CLAUDE-DOMAINS"] = SuffixPairs(ClaudeDomainSuffix),
        ["GROUP:CLAUDE-IPS"] = ClaudeIpCidrs.Select(c => ("IP-CIDR", c)).ToArray(),
        ["GROUP:APPLE-DOMAINS"] = SuffixPairs(AppleDomainSuffix),
        ["GROUP:APPLE-IPS"] = AppleIpCidrs.Select(c => ("IP-CIDR", c)).ToArray(),
        ["GROUP:TWITTER-DOMAINS"] = SuffixPairs(TwitterDomainSuffix),
        ["GROUP:TWITTER-IPS"] = IpPairs(TwitterIpCidrs),
        ["GROUP:REDDIT-DOMAINS"] = SuffixPairs(RedditDomainSuffix),
        ["GROUP:DISCORD-DOMAINS"] = [.. SuffixPairs(DiscordDomainSuffix), .. DiscordDomainsExact.Select(d => ("DOMAIN", d))],
        ["GROUP:LINKEDIN-DOMAINS"] = SuffixPairs(LinkedinDomainSuffix),
        ["GROUP:LINKEDIN-IPS"] = IpPairs(LinkedinIpCidrs),
        ["GROUP:TIKTOK-DOMAINS"] = SuffixPairs(TiktokDomainSuffix),
        ["GROUP:GITHUB-DOMAINS"] = [.. SuffixPairs(GithubDomainSuffix), .. GithubDomainsExact.Select(d => ("DOMAIN", d))],
        ["GROUP:GITHUB-IPS"] = IpPairs(GithubIpCidrs),
        ["GROUP:CLOUDFLARE-DOMAINS"] = SuffixPairs(CloudflareDomainSuffix),
        ["GROUP:AMAZON-DOMAINS"] = SuffixPairs(AmazonDomainSuffix),
        ["GROUP:MICROSOFT-DOMAINS"] = [.. SuffixPairs(MicrosoftDomainSuffix), .. MicrosoftDomainsExact.Select(d => ("DOMAIN", d))],
        ["GROUP:PAYPAL-DOMAINS"] = SuffixPairs(PaypalDomainSuffix),
        ["GROUP:PAYPAL-IPS"] = IpPairs(PaypalIpCidrs),
        ["GROUP:STRIPE-DOMAINS"] = SuffixPairs(StripeDomainSuffix),
        ["GROUP:WISE-DOMAINS"] = SuffixPairs(WiseDomainSuffix),
        ["GROUP:BINANCE-DOMAINS"] = SuffixPairs(BinanceDomainSuffix),
        ["GROUP:OKX-DOMAINS"] = SuffixPairs(OkxDomainSuffix),
        ["GROUP:COINBASE-DOMAINS"] = SuffixPairs(CoinbaseDomainSuffix),
        ["GROUP:BYBIT-DOMAINS"] = SuffixPairs(BybitDomainSuffix),
        ["GROUP:KRAKEN-DOMAINS"] = SuffixPairs(KrakenDomainSuffix),
    };

    public static readonly BuiltinRuleDefinition[] OverridableRules =
    [
        new("DOMAIN:cp.cloudflare.com", "测速连通性检测", "DOMAIN · cp.cloudflare.com", "DIRECT"),
        new("DOMAIN:ntp.aliyun.com", "NTP 时间同步", "DOMAIN · ntp.aliyun.com", "DIRECT"),
        new("GROUP:GOOGLE-DOMAINS", "Google 服务域名（Gemini / AI Studio / Google 生态）", "DOMAIN-SUFFIX · Google 域名合集", "Google"),
        new("GROUP:AI-DOMAINS", "AI 服务域名（Cursor / ChatGPT / Muse 等）", "DOMAIN-SUFFIX · AI 域名合集", "手动选择"),
        new("RULE-SET:AI-Site", "AI 规则集（域名，DustinWin .mrs）", "RULE-SET · AI-Site", "手动选择"),
        new("RULE-SET:OpenAI-Site", "OpenAI 规则集（域名）", "RULE-SET · OpenAI-Site", "手动选择"),
        new("RULE-SET:AI-IP", "AI 规则集（IP）", "RULE-SET · AI-IP", "手动选择"),
        new("RULE-SET:OpenAI-IP", "OpenAI 规则集（IP）", "RULE-SET · OpenAI-IP", "手动选择"),
        new("GROUP:META-DOMAINS", "Meta 服务域名（Facebook / Instagram / WhatsApp / Messenger / Meta AI 等）", "DOMAIN-SUFFIX · Meta 域名合集", "Meta"),
        new("RULE-SET:Meta-Site", "Meta 规则集（域名）", "RULE-SET · Meta-Site", "Meta"),
        new("GROUP:META-IPS", "Meta IP 段（AS32934）", "IP-CIDR · Meta IP 合集", "Meta"),
        new("GROUP:CLAUDE-DOMAINS", "Claude 服务域名（claude.ai / anthropic.com / claude.com）", "DOMAIN-SUFFIX · Claude 域名合集", "Claude"),
        new("GROUP:CLAUDE-IPS", "Claude IP 段（AS399358）", "IP-CIDR · Claude IP 合集", "Claude"),
        new("GROUP:APPLE-DOMAINS", "Apple 服务域名（apple.com / icloud.com 等）", "DOMAIN-SUFFIX · Apple 域名合集", "Apple"),
        new("GROUP:APPLE-IPS", "Apple IP 段（AS714 + AS6185）", "IP-CIDR · Apple IP 合集", "Apple"),
        new("GROUP:YOUTUBE", "YouTube 相关域名", "DOMAIN-SUFFIX · YouTube 域名合集", "YouTube"),
        new("GROUP:TWITTER-DOMAINS", "X / Twitter 域名（x.com / twitter.com / twimg / t.co 等）", "DOMAIN-SUFFIX · X/Twitter 域名合集", "手动选择"),
        new("GROUP:TWITTER-IPS", "X / Twitter IP 段（AS13414 + AS35995 + AS63179）", "IP-CIDR · X/Twitter IP 合集", "手动选择"),
        new("GROUP:REDDIT-DOMAINS", "Reddit 域名（reddit.com / redd.it / redditmedia 等）", "DOMAIN-SUFFIX · Reddit 域名合集", "手动选择"),
        new("GROUP:DISCORD-DOMAINS", "Discord 域名（discord.com / discord.gg / discordapp 等）", "DOMAIN-SUFFIX · Discord 域名合集", "手动选择"),
        new("GROUP:LINKEDIN-DOMAINS", "LinkedIn 域名（linkedin.com / licdn.com / lnkd.in 等）", "DOMAIN-SUFFIX · LinkedIn 域名合集", "手动选择"),
        new("GROUP:LINKEDIN-IPS", "LinkedIn IP 段（AS14413）", "IP-CIDR · LinkedIn IP 合集", "手动选择"),
        new("GROUP:TIKTOK-DOMAINS", "TikTok 域名（tiktok.com / tiktokv / tiktokcdn 等）", "DOMAIN-SUFFIX · TikTok 域名合集", "手动选择"),
        new("GROUP:GITHUB-DOMAINS", "GitHub 域名（github.com / githubusercontent / ghcr.io / S3 等）", "DOMAIN-SUFFIX · GitHub 域名合集", "手动选择"),
        new("GROUP:GITHUB-IPS", "GitHub IP 段（AS36459 + Pages）", "IP-CIDR · GitHub IP 合集", "手动选择"),
        new("GROUP:CLOUDFLARE-DOMAINS", "Cloudflare 控制台与服务（cloudflare.com / workers.dev / pages.dev 等）", "DOMAIN-SUFFIX · Cloudflare 域名合集", "手动选择"),
        new("GROUP:AMAZON-DOMAINS", "Amazon / AWS 控制台与账号（amazon.* / primevideo / awsapps 等）", "DOMAIN-SUFFIX · Amazon/AWS 域名合集", "手动选择"),
        new("GROUP:MICROSOFT-DOMAINS", "Microsoft 海外敏感账号与云（microsoftonline / live / outlook / onedrive / azure 等）", "DOMAIN-SUFFIX · Microsoft 海外敏感域名合集", "手动选择"),
        new("GROUP:PAYPAL-DOMAINS", "PayPal 域名（paypal.com / braintreegateway / venmo / xoom 等）", "DOMAIN-SUFFIX · PayPal 域名合集", "手动选择"),
        new("GROUP:PAYPAL-IPS", "PayPal IP 段（AS17012）", "IP-CIDR · PayPal IP 合集", "手动选择"),
        new("GROUP:STRIPE-DOMAINS", "Stripe 域名（stripe.com / stripe.network / link.com 等）", "DOMAIN-SUFFIX · Stripe 域名合集", "手动选择"),
        new("GROUP:WISE-DOMAINS", "Wise 域名（wise.com / transferwise.com）", "DOMAIN-SUFFIX · Wise 域名合集", "手动选择"),
        new("GROUP:BINANCE-DOMAINS", "Binance 币安域名（binance.com / bnbstatic / binanceapi 等）", "DOMAIN-SUFFIX · Binance 域名合集", "手动选择"),
        new("GROUP:OKX-DOMAINS", "OKX 欧易域名（okx.com / okex.com / xlayer.tech 等）", "DOMAIN-SUFFIX · OKX 域名合集", "手动选择"),
        new("GROUP:COINBASE-DOMAINS", "Coinbase 域名（coinbase.com / cbhq.net / base.org 等）", "DOMAIN-SUFFIX · Coinbase 域名合集", "手动选择"),
        new("GROUP:BYBIT-DOMAINS", "Bybit 域名（bybit.com / bybitglobal / byapis 等）", "DOMAIN-SUFFIX · Bybit 域名合集", "手动选择"),
        new("GROUP:KRAKEN-DOMAINS", "Kraken 域名（kraken.com / kraken.onl / cryptowat.ch）", "DOMAIN-SUFFIX · Kraken 域名合集", "手动选择"),
        new("GROUP:MINING", "挖矿矿池域名", "DOMAIN-SUFFIX · 矿池域名合集", "挖矿专用"),
        new("GROUP:MINING-IPS", "SRBMiner 抽水节点 IP", "IP-CIDR · SRBMiner 抽水 IP 合集", "挖矿专用"),
        new("RULE-SET:reject", "广告/追踪域名（DustinWin .mrs）", "RULE-SET · reject", "Rejected"),
        new("RULE-SET:anti-ad", "去广告规则（anti-AD）", "RULE-SET · anti-ad", "Rejected"),
        new("RULE-SET:home-dns-adblock", "国内 App 去广告（home-dns-adblock）", "RULE-SET · home-dns-adblock", "Rejected"),
        new("RULE-SET:applications", "应用进程直连（DustinWin .list）", "RULE-SET · applications", "DIRECT"),
        new("RULE-SET:Telegram-Site", "Telegram 域名", "RULE-SET · Telegram-Site", "Telegram"),
        new("RULE-SET:telegramcidr", "Telegram IP（DustinWin .mrs）", "RULE-SET · telegramcidr", "Telegram"),
        new("RULE-SET:Bahamut-Site", "Bahamut 域名", "RULE-SET · Bahamut-Site", "自动选择"),
        new("RULE-SET:Discord-Site", "Discord 域名", "RULE-SET · Discord-Site", "手动选择"),
        new("RULE-SET:Netflix-Site", "Netflix 域名（DustinWin .mrs）", "RULE-SET · Netflix-Site", "自动选择"),
        new("RULE-SET:Netflix-IP", "Netflix IP（DustinWin .mrs）", "RULE-SET · Netflix-IP", "自动选择"),
        new("RULE-SET:Speedtest-Site", "测速与网络测试域名（DustinWin .mrs）", "RULE-SET · Speedtest-Site", "自动选择"),
        new("RULE-SET:Spotify-Site", "Spotify 域名（DustinWin .mrs）", "RULE-SET · Spotify-Site", "自动选择"),
        new("RULE-SET:Spotify-IP", "Spotify IP", "RULE-SET · Spotify-IP", "自动选择"),
        new("RULE-SET:Steam-Site", "Steam 域名", "RULE-SET · Steam-Site", "自动选择"),
        new("RULE-SET:TikTok-Site", "TikTok 域名（DustinWin .mrs）", "RULE-SET · TikTok-Site", "手动选择"),
        new("RULE-SET:Bilibili-Site", "Bilibili 域名（DustinWin .mrs）", "RULE-SET · Bilibili-Site", "DIRECT"),
        new("RULE-SET:Bilibili-IP", "Bilibili IP", "RULE-SET · Bilibili-IP", "DIRECT"),
        new("RULE-SET:apple", "Apple 大陆直连域名（DustinWin .mrs）", "RULE-SET · apple", "DIRECT"),
        new("RULE-SET:icloud", "iCloud 域名（MetaCubeX .mrs）", "RULE-SET · icloud", "DIRECT"),
        new("RULE-SET:Apple-IP", "Apple IP", "RULE-SET · Apple-IP", "DIRECT"),
        new("RULE-SET:google", "Google 域名（MetaCubeX .mrs）", "RULE-SET · google", "Google"),
        new("RULE-SET:GoogleFCM-Site", "Google 推送", "RULE-SET · GoogleFCM-Site", "Google"),
        new("RULE-SET:Google-IP", "Google IP", "RULE-SET · Google-IP", "Google"),
        new("RULE-SET:Microsoft-Site", "Microsoft 大陆直连域名（DustinWin .mrs）", "RULE-SET · Microsoft-Site", "DIRECT"),
        new("RULE-SET:gfw", "GFW 域名名单（DustinWin .mrs）", "RULE-SET · gfw", "自动选择"),
        new("RULE-SET:greatfire", "GreatFire 域名（MetaCubeX .mrs）", "RULE-SET · greatfire", "自动选择"),
        new("RULE-SET:proxy", "代理域名名单（DustinWin .mrs）", "RULE-SET · proxy", "自动选择"),
        new("RULE-SET:tld-not-cn", "非 CN 顶级域名（DustinWin .mrs）", "RULE-SET · tld-not-cn", "自动选择"),
        new("RULE-SET:direct", "直连域名名单（DustinWin .mrs）", "RULE-SET · direct", "DIRECT"),
        new("RULE-SET:private", "私有/本地域名（DustinWin .mrs）", "RULE-SET · private", "DIRECT"),
        new("RULE-SET:cncidr", "国内 IP 段（DustinWin .mrs）", "RULE-SET · cncidr", "DIRECT"),
        new("RULE-SET:lancidr", "局域网 IP 段（DustinWin .mrs）", "RULE-SET · lancidr", "DIRECT"),
        new("GEOIP:CN", "国内 IP（GEOIP）", "GEOIP · CN", "DIRECT"),
        new("MATCH:", "其他流量（最终规则）", "MATCH", "漏网之鱼"),
    ];

    public static readonly HashSet<string> OverridableKeys =
        OverridableRules.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);

    public static readonly SeedGroupDefinition[] SeedGroups =
    [
        new("自动选择", "url-test", Interval: 180, Tolerance: 25, IncludeCountry: "no_hk", SortOrder: 10),
        new("手动选择", "select", Prefix: ["自动选择", "故障转移", "DIRECT"], IncludeCountry: "all", SortOrder: 15),
        new("专线自动选择", "url-test", Interval: 300, Tolerance: 50, SortOrder: 20),
        new("纯净专线", "select", Prefix: ["专线自动选择", "故障转移"], SortOrder: 30),
        new("Meta", "select", Prefix: ["专线自动选择", "故障转移"], SortOrder: 40),
        new("Claude", "select", Prefix: ["专线自动选择", "故障转移"], SortOrder: 50),
        new("Apple", "select", Prefix: ["专线自动选择", "故障转移"], SortOrder: 60),
        new("Google", "select", SortOrder: 70),
        new("YouTube", "select", Prefix: ["自动选择", "漏网之鱼", "故障转移", "DIRECT"], IncludeCountry: "all", SortOrder: 80),
        new("Telegram", "select", Prefix: ["自动选择", "漏网之鱼", "故障转移", "DIRECT"], IncludeCountry: "all", SortOrder: 90),
        new("漏网之鱼", "select", Prefix: ["自动选择", "故障转移", "DIRECT"], IncludeCountry: "all", SortOrder: 100),
        new("故障转移", "fallback", Interval: 300, Suffix: ["DIRECT"], SortOrder: 110),
        new("挖矿专用", "url-test", Interval: 180, Tolerance: 25, SortOrder: 120),
        new("Rejected", "select", Region: "NONE", Prefix: ["REJECT", "REJECT-DROP", "DIRECT", "自动选择"], SortOrder: 130),
        .. RegionDetector.CountryGroupCodes.Select((c, i) =>
            new SeedGroupDefinition($"{c}自动选择", "url-test", Interval: 180, Tolerance: 25, Region: c, Wide: c == "HK", SortOrder: 200 + i)),
        new("其他国家自动选择", "url-test", Interval: 180, Tolerance: 25, Region: "OTHER", SortOrder: 290),
    ];

    public const string SrAdblockBase = "https://cdn.jsdmirror.com/gh/Johnshall/Shadowrocket-ADBlock-Rules-Forever@release";
    public static readonly Dictionary<string, string> ExternalRules = new(StringComparer.Ordinal)
    {
        ["sr_ad_only.conf"] = $"{SrAdblockBase}/sr_ad_only.conf",
        ["sr_top500_whitelist.conf"] = $"{SrAdblockBase}/sr_top500_whitelist.conf",
    };

    public const string DustinGeodataBase = "https://cdn.jsdmirror.com/gh/DustinWin/ruleset_geodata@mihomo-geodata";
    public static readonly Dictionary<string, string> GeoxUrls = new(StringComparer.Ordinal)
    {
        ["geoip"] = $"{DustinGeodataBase}/geoip.dat",
        ["geosite"] = $"{DustinGeodataBase}/geosite.dat",
        ["mmdb"] = $"{DustinGeodataBase}/Country.mmdb",
    };

    public const string BaseRuleSetUrl = "https://cdn.jsdmirror.com/gh/HosheaPDNX/rule-set@V2.0.0/mihomo";
    public const string DustinMrsBase = "https://cdn.jsdmirror.com/gh/DustinWin/ruleset_geodata@mihomo-ruleset";
    public const string MetaCubeXMrsBase = "https://cdn.jsdmirror.com/gh/MetaCubeX/meta-rules-dat@meta/geo";
    public const string SrRuleBase = "https://cdn.jsdmirror.com/gh/blackmatrix7/ios_rule_script@master/rule/Shadowrocket";
    public const string AntiAdClashUrl = "https://anti-ad.net/clash.yaml";
    public const string AntiAdSurgeUrl = "https://anti-ad.net/surge.txt";
    public const string HomeDnsAdblockUrl = "https://cdn.jsdmirror.com/gh/abclq/home-dns-adblock@main/dist/clash-surge-rules.txt";

    public static readonly (string Folder, string Kinds)[] RuleSets =
    [
        ("AI", "I"), ("OpenAI", "S I"), ("Apple", "I"), ("Bahamut", "S"), ("Bilibili", "I"),
        ("Discord", "S"), ("Google", "I"), ("GoogleFCM", "S"),
        ("Spotify", "I"), ("Steam", "S"), ("Telegram", "S"),
    ];

    public static readonly (string Name, string Behavior, string Rel)[] DustinMrsSets =
    [
        ("AI-Site", "domain", "ai.mrs"),
        ("Bilibili-Site", "domain", "bilibili.mrs"),
        ("Microsoft-Site", "domain", "microsoft-cn.mrs"),
        ("Netflix-Site", "domain", "netflix.mrs"),
        ("Netflix-IP", "ipcidr", "netflixip.mrs"),
        ("Speedtest-Site", "domain", "networktest.mrs"),
        ("Spotify-Site", "domain", "spotify.mrs"),
        ("TikTok-Site", "domain", "tiktok.mrs"),
        ("reject", "domain", "ads.mrs"),
        ("apple", "domain", "apple-cn.mrs"),
        ("proxy", "domain", "proxy.mrs"),
        ("direct", "domain", "cn.mrs"),
        ("private", "domain", "private.mrs"),
        ("gfw", "domain", "gfw.mrs"),
        ("tld-not-cn", "domain", "tld-proxy.mrs"),
        ("telegramcidr", "ipcidr", "telegramip.mrs"),
        ("cncidr", "ipcidr", "cnip.mrs"),
        ("lancidr", "ipcidr", "privateip.mrs"),
    ];

    public static readonly (string Name, string Behavior, string Rel)[] MetaCubeXMrsSets =
    [
        ("icloud", "domain", "geosite/icloud.mrs"),
        ("google", "domain", "geosite/google.mrs"),
        ("greatfire", "domain", "geosite/greatfire.mrs"),
    ];

    public static readonly Dictionary<string, RuleProviderDef> Providers = BuildProviders();

    private static Dictionary<string, RuleProviderDef> BuildProviders()
    {
        var dict = new Dictionary<string, RuleProviderDef>(StringComparer.Ordinal);
        foreach (var (folder, kinds) in RuleSets)
        {
            foreach (var k in kinds.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                var name = k == "S" ? $"{folder}-Site" : $"{folder}-IP";
                var behavior = k == "S" ? "domain" : "ipcidr";
                dict[name] = new RuleProviderDef(
                    name, "http", behavior, "mrs",
                    $"{BaseRuleSetUrl}/{folder}/{name}.mrs",
                    $"./ruleset/{name}.mrs", "DIRECT", 86400);
            }
        }
        foreach (var (name, behavior, rel) in DustinMrsSets)
        {
            dict[name] = new RuleProviderDef(
                name, "http", behavior, "mrs",
                $"{DustinMrsBase}/{rel}",
                $"./ruleset/{name}.mrs", "DIRECT", 86400);
        }
        foreach (var (name, behavior, rel) in MetaCubeXMrsSets)
        {
            dict[name] = new RuleProviderDef(
                name, "http", behavior, "mrs",
                $"{MetaCubeXMrsBase}/{rel}",
                $"./ruleset/{name}.mrs", "DIRECT", 86400);
        }
        dict["applications"] = new RuleProviderDef(
            "applications", "http", "classical", "text",
            $"{DustinMrsBase}/applications.list",
            "./ruleset/applications.list", "DIRECT", 86400);
        dict["Meta-Site"] = new RuleProviderDef(
            "Meta-Site", "http", "domain", "mrs",
            "https://cdn.jsdmirror.com/gh/HosheaPDNX/rule-set@64f73e99a899ff94bbc1e8eb1bee7052223fface/mihomo/Meta/Meta-Site.mrs",
            "./ruleset/Meta-Site.mrs", "DIRECT", 86400);
        dict["anti-ad"] = new RuleProviderDef(
            "anti-ad", "http", "domain", "yaml",
            AntiAdClashUrl,
            "./ruleset/anti-ad.yaml", "DIRECT", 86400);
        dict["home-dns-adblock"] = new RuleProviderDef(
            "home-dns-adblock", "http", "classical", "text",
            HomeDnsAdblockUrl,
            "./ruleset/home-dns-adblock.list", "DIRECT", 86400);
        return dict;
    }

    public static readonly Dictionary<string, string[]> SrRulesetMap = new(StringComparer.Ordinal)
    {
        ["AI"] = ["OpenAI", "Claude", "Gemini", "Copilot"],
        ["OpenAI"] = ["OpenAI"],
        ["Apple"] = ["Apple"],
        ["Bahamut"] = ["Bahamut"],
        ["Bilibili"] = ["BiliBili"],
        ["Discord"] = ["Discord"],
        ["Google"] = ["Google"],
        ["GoogleFCM"] = ["GoogleFCM"],
        ["Meta"] = ["Facebook", "Instagram"],
        ["Microsoft"] = ["Microsoft"],
        ["Netflix"] = ["Netflix"],
        ["Speedtest"] = ["Speedtest"],
        ["Spotify"] = ["Spotify"],
        ["Steam"] = ["Steam"],
        ["Telegram"] = ["Telegram"],
        ["TikTok"] = ["TikTok"],
        ["reject"] = ["AdvertisingLite"],
        ["anti-ad"] = [AntiAdSurgeUrl],
        ["home-dns-adblock"] = [HomeDnsAdblockUrl],
        ["apple"] = ["Apple"],
        ["icloud"] = ["Apple"],
        ["google"] = ["Google"],
        ["gfw"] = ["Global"],
        ["greatfire"] = ["Global"],
        ["proxy"] = ["Global"],
        ["tld-not-cn"] = ["Global"],
        ["direct"] = ["ChinaMax"],
        ["cncidr"] = ["ChinaMax"],
        ["private"] = ["Lan"],
        ["lancidr"] = ["Lan"],
        ["telegramcidr"] = ["Telegram"],
    };

    public static string ResolveSrRulesetUrl(string entry) =>
        entry.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
        || entry.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            ? entry
            : $"{SrRuleBase}/{entry}/{entry}.list";

    public static readonly HashSet<string> ProtectedDomains = BuildProtectedDomains();

    private static HashSet<string> BuildProtectedDomains()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in AiDomainSuffix) set.Add(d);
        foreach (var d in GoogleDomainSuffix) set.Add(d);
        foreach (var d in MetaDomainSuffix) set.Add(d);
        foreach (var d in ClaudeDomainSuffix) set.Add(d);
        foreach (var d in YoutubeDomains) set.Add(d);
        foreach (var d in MiningDomainSuffix) set.Add(d);
        foreach (var gk in IpSensitiveGroupKeys)
        {
            if (GroupPairs.TryGetValue(gk, out var pairs))
            {
                foreach (var (kind, val) in pairs)
                {
                    if (kind is "DOMAIN-SUFFIX" or "DOMAIN")
                        set.Add(val);
                }
            }
        }
        foreach (var d in new[]
        {
            "cp.cloudflare.com", "ntp.aliyun.com",
            "ai.meta.com", "llama.meta.com", "meta.com", "fb.com", "fb.me", "facebook.net",
            "fbcdn.com", "fbsbx.com", "facebookmail.com", "fbmessenger.com", "fbworkmail.com",
            "messenger.com", "m.me", "whatsapp.com", "whatsapp.net", "wa.me", "ig.me",
            "oculus.com", "workplace.com", "internet.org", "freebasics.com",
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
        })
        {
            set.Add(d);
        }
        return set;
    }

    public static List<(string Kind, string Value)> KeyPairs(string key)
    {
        if (string.IsNullOrEmpty(key)) return [];
        if (key.StartsWith("GROUP:", StringComparison.Ordinal))
            return GroupPairs.TryGetValue(key, out var pairs) ? [.. pairs] : [];
        var idx = key.IndexOf(':');
        if (idx < 0) return [(key, "")];
        var kind = key[..idx];
        var value = key[(idx + 1)..];
        return string.IsNullOrEmpty(kind) ? [] : [(kind, value)];
    }

    public static List<string> ApplyOverrides(IEnumerable<string> rules, IEnumerable<RuleOverrideInput>? overrides)
    {
        var mapping = new Dictionary<(string Kind, string Value), string>();
        if (overrides is not null)
        {
            foreach (var o in overrides)
            {
                if (!o.Enabled || string.IsNullOrWhiteSpace(o.Target)) continue;
                var target = o.Target.Trim();
                foreach (var pair in KeyPairs(o.Key))
                    mapping[pair] = target;
            }
        }

        var ruleList = rules.ToList();
        if (mapping.Count == 0) return ruleList;

        var result = new List<string>(ruleList.Count);
        foreach (var r in ruleList)
        {
            if (r.StartsWith("MATCH,", StringComparison.Ordinal))
            {
                if (mapping.TryGetValue(("MATCH", ""), out var mt))
                    result.Add("MATCH," + mt);
                else
                    result.Add(r);
                continue;
            }

            var parts = r.Split(',');
            if (parts.Length >= 3 && parts[0] != "AND")
            {
                if (mapping.TryGetValue((parts[0], parts[1]), out var hit))
                {
                    parts[2] = hit;
                    result.Add(string.Join(',', parts));
                    continue;
                }
            }
            result.Add(r);
        }
        return result;
    }

    public static List<string> AddNoResolve(IEnumerable<string> rules)
    {
        var result = new List<string>();
        foreach (var raw in rules)
        {
            var r = raw;
            var parts = r.Split(',');
            var isIp = parts[0] is "GEOIP" or "IP-CIDR" or "IP-CIDR6"
                       || (parts[0] == "RULE-SET" && parts.Length >= 2
                           && (parts[1].EndsWith("-IP", StringComparison.Ordinal)
                               || parts[1] is "telegramcidr" or "cncidr" or "lancidr"));
            if (isIp && !parts.Contains("no-resolve", StringComparer.Ordinal))
                r += ",no-resolve";
            result.Add(r);
        }
        return result;
    }

    public static List<string> SanitizeRuleTargets(IEnumerable<string> rules, IEnumerable<string> validGroups, string fallback)
    {
        var ok = new HashSet<string>(validGroups, StringComparer.Ordinal) { "DIRECT", "REJECT", "REJECT-DROP" };
        var result = new List<string>();
        foreach (var r in rules)
        {
            var parts = r.Split(',');
            if (parts.Length == 0)
            {
                result.Add(r);
                continue;
            }
            var idx = parts.Length - 1;
            if (parts[idx] == "no-resolve" && idx > 0)
                idx--;
            if (!ok.Contains(parts[idx]))
            {
                parts[idx] = fallback;
                result.Add(string.Join(',', parts));
            }
            else
            {
                result.Add(r);
            }
        }
        return result;
    }

    public static string ResolveTargetName(IReadOnlySet<string> valid, string? name)
    {
        if (!string.IsNullOrEmpty(name) && valid.Contains(name)) return name;
        foreach (var cand in new[] { "自动选择", "漏网之鱼" })
        {
            if (valid.Contains(cand)) return cand;
        }
        return "DIRECT";
    }
}
