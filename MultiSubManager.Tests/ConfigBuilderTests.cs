using System.Text;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class ConfigBuilderTests
{
    [Fact]
    public async Task BuildSingleUserCore_GeneratesClashYaml_V2RayB64_AndShadowrocketConf()
    {
        using var env = new TestEnv();
        await env.Initializer.InitializeAsync();

        var (okAdmin, _, admin) = await env.Auth.CreateFirstAdminAsync("admin", "AdminPass123!");
        Assert.True(okAdmin);
        Assert.NotNull(admin);

        // Add a source pointing to loopback (SSRF check fails cleanly in 0ms and falls back to snapshot)
        var (srcOk, srcErr) = await env.Data.SaveSourceAsync(
            admin.Id, true, null, "TestAir", "http://127.0.0.1:9/sub.yaml",
            enabled: true, insecure: false, selectedPgroups: ["自动选择", "手动选择", "漏网之鱼", "Google", "US自动选择", "JP自动选择", "HK自动选择", "挖矿专用"]);
        Assert.True(srcOk, srcErr);

        var sources = await env.Data.GetSourcesAsync(admin.Id);
        var sid = sources[0].SourceKey;

        // Write a sample Clash YAML snapshot with US, JP, HK, badword, and duplicate nodes
        var sampleYaml = """
            proxies:
              - name: "🇺🇸 美国 01"
                type: trojan
                server: us1.example.com
                port: 443
                password: pw1
                sni: us1.example.com
              - name: "🇯🇵 日本 01"
                type: vless
                server: jp1.example.com
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                network: tcp
                tls: true
                servername: jp1.example.com
              - name: "🇭🇰 香港 01"
                type: ss
                server: hk1.example.com
                port: 8388
                cipher: aes-256-gcm
                password: sspw
              - name: "剩余流量 99GB"
                type: ss
                server: info.example.com
                port: 8388
                cipher: aes-256-gcm
                password: pw
              - name: "🇺🇸 美国 01 重复"
                type: trojan
                server: us1.example.com
                port: 443
                password: pw1
                sni: us1.example.com
            """;
        var snapPath = env.Upstream.GetSnapshotPath(admin.Username, sid);
        Directory.CreateDirectory(Path.GetDirectoryName(snapPath)!);
        await File.WriteAllTextAsync(snapPath, sampleYaml);

        // Add personal node, custom rule, and builtin rule override
        var (pnOk, pnErr, _) = await env.Data.AddPersonalNodeAsync(
            admin.Id, "anytls://mypw@any.example.com:8443/?sni=any.example.com#MyAnyTLS", null, ["自动选择", "漏网之鱼"]);
        Assert.True(pnOk, pnErr);

        var (crOk, crErr) = await env.Data.SaveCustomRuleAsync(
            admin.Id, null, "DOMAIN-SUFFIX", "custom-test.example", "DIRECT", "unit test", enabled: true);
        Assert.True(crOk, crErr);

        var (ovOk, ovErr) = await env.Data.SetBuiltinOverrideAsync(admin.Id, "GROUP:YOUTUBE", "手动选择");
        Assert.True(ovOk, ovErr);

        // Build
        var (buildOk, buildLog) = await env.Builder.BuildSingleUserCoreAsync(admin.Id, force: true, trigger: "manual");
        Assert.True(buildOk, buildLog);
        Assert.Contains("merged.yaml: 节点", buildLog);

        // Verify output files
        var outDir = Path.Combine(env.Options.UsersOutDir, admin.Username);
        var mergedPath = Path.Combine(outDir, "merged.yaml");
        var v2Path = Path.Combine(outDir, "v2ray.txt");
        var srNodesPath = Path.Combine(outDir, "shadowrocket_nodes.txt");
        var srConfPath = Path.Combine(outDir, "shadowrocket_rules.conf");

        Assert.True(File.Exists(mergedPath));
        Assert.True(File.Exists(v2Path));
        Assert.True(File.Exists(srNodesPath));
        Assert.True(File.Exists(srConfPath));

        var clashText = await File.ReadAllTextAsync(mergedPath);
        var clashDict = YamlJsonHelper.DeserializeYamlDict(clashText);
        Assert.NotNull(clashDict);

        var proxies = Assert.IsType<List<object?>>(clashDict["proxies"]);
        // US + JP + HK (in proxies list) + MyAnyTLS = 4 (badword + dup excluded)
        Assert.Equal(4, proxies.Count);

        var providers = Assert.IsType<Dictionary<string, object?>>(clashDict["rule-providers"]);
        var antiAdProvider = Assert.IsType<Dictionary<string, object?>>(providers["anti-ad"]);
        Assert.Equal(RuleCatalog.AntiAdClashUrl, antiAdProvider["url"]?.ToString());
        Assert.Equal("domain", antiAdProvider["behavior"]?.ToString());
        Assert.Equal("yaml", antiAdProvider["format"]?.ToString());

        var homeDnsProvider = Assert.IsType<Dictionary<string, object?>>(providers["home-dns-adblock"]);
        Assert.Equal(RuleCatalog.HomeDnsAdblockUrl, homeDnsProvider["url"]?.ToString());
        Assert.Equal("classical", homeDnsProvider["behavior"]?.ToString());
        Assert.Equal("text", homeDnsProvider["format"]?.ToString());

        var rules = Assert.IsType<List<object?>>(clashDict["rules"]).Cast<string>().ToList();
        Assert.Contains("DOMAIN-SUFFIX,custom-test.example,DIRECT", rules);
        Assert.Contains("DOMAIN-SUFFIX,youtube.com,手动选择", rules);
        Assert.Contains("RULE-SET,anti-ad,Rejected", rules);
        Assert.Contains("RULE-SET,home-dns-adblock,Rejected", rules);

        // Verify V2Ray Base64 decodes cleanly
        var v2Raw = Encoding.UTF8.GetString(Convert.FromBase64String(await File.ReadAllTextAsync(v2Path)));
        Assert.Contains("trojan://pw1@us1.example.com:443", v2Raw);
        Assert.Contains("anytls://mypw@any.example.com:8443", v2Raw);
        Assert.Contains("ss://", v2Raw);

        // Verify Shadowrocket .conf structure
        var srConf = await File.ReadAllTextAsync(srConfPath);
        Assert.Contains("[General]", srConf);
        Assert.Contains("[Proxy Group]", srConf);
        Assert.Contains("[Rule]", srConf);
        Assert.Contains("DOMAIN-SUFFIX,custom-test.example,DIRECT", srConf);
        Assert.Contains("RULE-SET,https://anti-ad.net/surge.txt,Rejected", srConf);
        Assert.Contains($"RULE-SET,{RuleCatalog.HomeDnsAdblockUrl},Rejected", srConf);
        Assert.Contains("FINAL,漏网之鱼", srConf);

        // Verify BuildLogRecord saved
        await using var db = await env.DbFactory.CreateDbContextAsync();
        Assert.Equal(1, await db.BuildLogs.CountAsync(b => b.OwnerId == admin.Id));
    }
}
