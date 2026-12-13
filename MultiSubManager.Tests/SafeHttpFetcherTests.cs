using System.Net;
using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class SafeHttpFetcherTests
{
    [Theory]
    [InlineData("127.0.0.1", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("100.100.100.200", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("198.18.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("fc00::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("1.1.1.1", true)]
    [InlineData("8.8.8.8", true)]
    [InlineData("2606:4700:4700::1111", true)]
    public void IsPublicIp_BlocksPrivateAndSpecialRanges(string ipStr, bool expectedPublic)
    {
        var ip = IPAddress.Parse(ipStr);
        Assert.Equal(expectedPublic, SafeHttpFetcher.IsPublicIp(ip));
    }
}
