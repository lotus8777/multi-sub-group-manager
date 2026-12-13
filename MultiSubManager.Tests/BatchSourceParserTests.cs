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
}
