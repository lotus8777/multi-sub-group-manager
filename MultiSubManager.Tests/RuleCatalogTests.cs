using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class RuleCatalogTests
{
    [Fact]
    public void BuiltinRulesAndSeedGroups_CountsMatchReference()
    {
        Assert.Equal(73, RuleCatalog.OverridableRules.Length);
        Assert.Equal(73, RuleCatalog.OverridableKeys.Count);
        Assert.Equal(24, RuleCatalog.SeedGroups.Length);
        Assert.Contains("RULE-SET:anti-ad", RuleCatalog.OverridableKeys);
        Assert.Contains("RULE-SET:home-dns-adblock", RuleCatalog.OverridableKeys);

        var antiAdProv = RuleCatalog.Providers["anti-ad"];
        Assert.Equal("domain", antiAdProv.Behavior);
        Assert.Equal("yaml", antiAdProv.Format);
        Assert.Equal(RuleCatalog.AntiAdClashUrl, antiAdProv.Url);
        Assert.Equal("./ruleset/anti-ad.yaml", antiAdProv.Path);

        var homeDnsProv = RuleCatalog.Providers["home-dns-adblock"];
        Assert.Equal("classical", homeDnsProv.Behavior);
        Assert.Equal("text", homeDnsProv.Format);
        Assert.Equal(RuleCatalog.HomeDnsAdblockUrl, homeDnsProv.Url);
        Assert.Equal("./ruleset/home-dns-adblock.list", homeDnsProv.Path);

        Assert.Equal(RuleCatalog.AntiAdSurgeUrl, RuleCatalog.ResolveSrRulesetUrl(RuleCatalog.SrRulesetMap["anti-ad"][0]));
        Assert.Equal(RuleCatalog.HomeDnsAdblockUrl, RuleCatalog.ResolveSrRulesetUrl(RuleCatalog.SrRulesetMap["home-dns-adblock"][0]));
        Assert.Equal($"{RuleCatalog.SrRuleBase}/AdvertisingLite/AdvertisingLite.list", RuleCatalog.ResolveSrRulesetUrl("AdvertisingLite"));
    }

    [Fact]
    public void KeyPairs_ExpandsGroupsAndSingles()
    {
        var googlePairs = RuleCatalog.KeyPairs("GROUP:GOOGLE-DOMAINS");
        Assert.Contains(("DOMAIN-SUFFIX", "gemini.google.com"), googlePairs);
        Assert.Contains(("DOMAIN-SUFFIX", "antigravity.google"), googlePairs);

        var githubPairs = RuleCatalog.KeyPairs("GROUP:GITHUB-DOMAINS");
        Assert.Contains(("DOMAIN", "productionresultssa0.blob.core.windows.net"), githubPairs);
        Assert.Contains(("DOMAIN", "productionresultssa19.blob.core.windows.net"), githubPairs);

        Assert.Equal([("RULE-SET", "reject")], RuleCatalog.KeyPairs("RULE-SET:reject"));
        Assert.Equal([("MATCH", "")], RuleCatalog.KeyPairs("MATCH:"));
    }

    [Fact]
    public void ApplyOverrides_AddNoResolve_SanitizeTargets_WorkCorrectly()
    {
        var rules = RuleCatalog.AddNoResolve([
            "DOMAIN-SUFFIX,apple.com,Apple",
            "IP-CIDR,17.0.0.0/8,Apple",
            "RULE-SET,cncidr,DIRECT",
            "GEOIP,CN,DIRECT",
            "MATCH,漏网之鱼",
        ]);

        Assert.Equal("IP-CIDR,17.0.0.0/8,Apple,no-resolve", rules[1]);
        Assert.Equal("RULE-SET,cncidr,DIRECT,no-resolve", rules[2]);
        Assert.Equal("GEOIP,CN,DIRECT,no-resolve", rules[3]);

        var overridden = RuleCatalog.ApplyOverrides(rules, [
            new RuleOverrideInput("GROUP:APPLE-DOMAINS", "自动选择"),
            new RuleOverrideInput("MATCH:", "手动选择"),
        ]);
        Assert.Equal("DOMAIN-SUFFIX,apple.com,自动选择", overridden[0]);
        Assert.Equal("MATCH,手动选择", overridden[4]);

        var sanitized = RuleCatalog.SanitizeRuleTargets(
            ["DOMAIN,a.com,DeletedGroup", "IP-CIDR,1.2.3.4/32,MissingGroup,no-resolve", "DOMAIN,b.com,DIRECT"],
            ["自动选择"],
            "自动选择");
        Assert.Equal("DOMAIN,a.com,自动选择", sanitized[0]);
        Assert.Equal("IP-CIDR,1.2.3.4/32,自动选择,no-resolve", sanitized[1]);
        Assert.Equal("DOMAIN,b.com,DIRECT", sanitized[2]);
    }
}
