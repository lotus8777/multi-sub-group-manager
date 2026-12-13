using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class RegionDetectorTests
{
    [Theory]
    [InlineData("香港1-JP1", "HK")]
    [InlineData("日本1-SG1", "JP")]
    [InlineData("US-01 Los Angeles", "US")]
    [InlineData("🇺🇸 美国专线", "US")]
    [InlineData("IN-Mumbai-01", "IN")]
    [InlineData("BONUS-Node", null)]
    [InlineData("MAIN-Server", null)]
    [InlineData("新加坡狮城02", "SG")]
    [InlineData("法兰克福节点", "DE")]
    public void DetectRegion_MatchesEarliestAndRespectsBoundaries(string name, string? expected)
    {
        Assert.Equal(expected, RegionDetector.DetectRegion(name));
    }

    [Theory]
    [InlineData("剩余流量：100GB", true)]
    [InlineData("官网地址 example.com", true)]
    [InlineData("🇯🇵 东京 01", false)]
    public void ContainsBadWord_DetectsInfoNodes(string name, bool expected)
    {
        Assert.Equal(expected, RegionDetector.ContainsBadWord(name));
    }
}
