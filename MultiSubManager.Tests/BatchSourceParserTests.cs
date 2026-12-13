using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class BatchSourceParserTests
{
    [Fact]
    public void Parse_HandlesNamedLinesDelimitersPunctuationAndDedup()
    {
        var input = """
            机场A: https://a.example.com/sub?token=1
            [https://b.example.com/sub], https://c.example.com/sub;
            https://a.example.com/sub?token=1
            not-a-url
            """;

        var res = BatchSourceParser.Parse(input);
        Assert.Equal(3, res.Items.Count);
        Assert.Equal("机场A", res.Items[0].Name);
        Assert.Equal("https://a.example.com/sub?token=1", res.Items[0].Url);
        Assert.Equal("https://b.example.com/sub", res.Items[1].Url);
        Assert.Equal("https://c.example.com/sub", res.Items[2].Url);
        Assert.Equal(1, res.DupInBatch);
        Assert.Equal(1, res.InvalidCount);
    }

    [Fact]
    public async Task BatchAddSourcesAsync_SupportsSingleAndMultiModalOptions()
    {
        using var env = new TestEnv();
        await env.Initializer.InitializeAsync();
        var (okAdmin, _, admin) = await env.Auth.CreateFirstAdminAsync("admin", "StrongPass!123");
        Assert.True(okAdmin);
        Assert.NotNull(admin);

        // Single URL with explicit defaultName, disabled, insecure, and custom policy group
        var (ok1, err1, added1, skipped1, _) = await env.Data.BatchAddSourcesAsync(
            admin!.Id,
            "https://single.example.com/sub",
            isAdmin: true,
            defaultName: "CustomSingle",
            enabled: false,
            insecure: true,
            selectedPgroups: ["Google"]);
        Assert.True(ok1, err1);
        Assert.Equal(1, added1);
        Assert.Equal(0, skipped1);

        // Multi URLs (one named, one unnamed, one duplicate of existing)
        var (ok2, err2, added2, skipped2, _) = await env.Data.BatchAddSourcesAsync(
            admin.Id,
            "NamedAirport: https://n1.example.com/sub\nhttps://n2.example.com/sub\nhttps://single.example.com/sub",
            isAdmin: true,
            defaultName: null,
            enabled: true,
            insecure: false,
            selectedPgroups: ["Claude"]);
        Assert.True(ok2, err2);
        Assert.Equal(2, added2);
        Assert.Equal(1, skipped2);

        var sources = await env.Data.GetSourcesAsync(admin.Id);
        Assert.Equal(3, sources.Count);

        var single = sources.Single(s => s.Url == "https://single.example.com/sub");
        Assert.Equal("CustomSingle", single.Name);
        Assert.False(single.Enabled);
        Assert.True(single.Insecure);
        Assert.Equal(["Google"], single.PolicyGroups);

        var n1 = sources.Single(s => s.Url == "https://n1.example.com/sub");
        Assert.Equal("NamedAirport", n1.Name);
        Assert.True(n1.Enabled);
        Assert.False(n1.Insecure);
        Assert.Equal(["Claude"], n1.PolicyGroups);

        var n2 = sources.Single(s => s.Url == "https://n2.example.com/sub");
        Assert.Equal("n2.example.com", n2.Name);
        Assert.Equal(["Claude"], n2.PolicyGroups);
    }
}
