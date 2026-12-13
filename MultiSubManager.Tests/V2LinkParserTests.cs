using System.Text;
using MultiSubManager.Services;

namespace MultiSubManager.Tests;

public class V2LinkParserTests
{
    [Fact]
    public void ParseVlessReality_AndRoundTripUri()
    {
        var link = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=cdn.example.com&fp=chrome&pbk=PUBKEY123&sid=abcd&flow=xtls-rprx-vision&type=tcp#US-Reality";
        var (proxy, name) = V2LinkParser.ParseLink(link);

        Assert.Equal("US-Reality", name);
        Assert.Equal("vless", proxy["type"]);
        Assert.Equal("example.com", proxy["server"]);
        Assert.Equal(443, proxy["port"]);
        Assert.Equal(true, proxy["tls"]);
        Assert.Equal("cdn.example.com", proxy["servername"]);
        Assert.Equal("chrome", proxy["client-fingerprint"]);
        Assert.Equal("xtls-rprx-vision", proxy["flow"]);

        var ro = Assert.IsType<Dictionary<string, object?>>(proxy["reality-opts"]);
        Assert.Equal("PUBKEY123", ro["public-key"]);
        Assert.Equal("abcd", ro["short-id"]);

        var uri = V2LinkParser.ProxyToUri(proxy);
        Assert.StartsWith("vless://11111111-2222-3333-4444-555555555555@example.com:443?", uri);
        Assert.Contains("security=reality", uri);
        Assert.Contains("pbk=PUBKEY123", uri);

        var (reparsed, reparsedName) = V2LinkParser.ParseLink(uri);
        Assert.Equal("US-Reality", reparsedName);
        Assert.Equal(V2LinkParser.ComputeNodeId(proxy), V2LinkParser.ComputeNodeId(reparsed));
    }

    [Fact]
    public void ParseVmess_AndRoundTrip()
    {
        var json = """{"v":"2","ps":"JP-VMess","add":"jp.example.com","port":"8443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"ws","host":"ws.example.com","path":"/ws","tls":"tls","sni":"jp.example.com"}""";
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
        var (proxy, name) = V2LinkParser.ParseLink("vmess://" + b64);

        Assert.Equal("JP-VMess", name);
        Assert.Equal("vmess", proxy["type"]);
        Assert.Equal(8443, proxy["port"]);
        Assert.Equal(true, proxy["tls"]);

        var uri = V2LinkParser.ProxyToUri(proxy);
        Assert.StartsWith("vmess://", uri);
        var (reparsed, reparsedName) = V2LinkParser.ParseLink(uri);
        Assert.Equal("JP-VMess", reparsedName);
        Assert.Equal(V2LinkParser.ComputeNodeId(proxy), V2LinkParser.ComputeNodeId(reparsed));
    }

    [Fact]
    public void ParseTrojan_Ss_Hysteria2_AnyTls()
    {
        var (trojan, tName) = V2LinkParser.ParseLink("trojan://secret@tr.example.com:443?sni=tr.example.com&security=tls#TR1");
        Assert.Equal("TR1", tName);
        Assert.Equal("trojan", trojan["type"]);
        Assert.Contains("trojan://secret@tr.example.com:443", V2LinkParser.ProxyToUri(trojan));

        var ssUserInfo = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:pass123"));
        var (ss1, sName1) = V2LinkParser.ParseLink($"ss://{ssUserInfo}@ss.example.com:8388#SS1");
        Assert.Equal("SS1", sName1);
        Assert.Equal("aes-256-gcm", ss1["cipher"]);
        Assert.Equal("pass123", ss1["password"]);

        var ssFull = Convert.ToBase64String(Encoding.UTF8.GetBytes("chacha20-ietf-poly1305:pw2@ss2.example.com:9000"));
        var (ss2, sName2) = V2LinkParser.ParseLink($"ss://{ssFull}#SS2");
        Assert.Equal("SS2", sName2);
        Assert.Equal("ss2.example.com", ss2["server"]);
        Assert.Equal(9000, ss2["port"]);

        var (hy2, hName) = V2LinkParser.ParseLink("hysteria2://hypass@hy.example.com:443/?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=opw#HY2");
        Assert.Equal("HY2", hName);
        Assert.Equal("hysteria2", hy2["type"]);
        Assert.Equal(true, hy2["skip-cert-verify"]);
        Assert.Contains("hysteria2://hypass@hy.example.com:443", V2LinkParser.ProxyToUri(hy2));

        var (anytls, aName) = V2LinkParser.ParseLink("anytls://anypass@any.example.com:8443/?sni=any.example.com&insecure=1#Any1");
        Assert.Equal("Any1", aName);
        Assert.Equal("anytls", anytls["type"]);
        Assert.Equal(8443, anytls["port"]);
        Assert.Contains("anytls://anypass@any.example.com:8443", V2LinkParser.ProxyToUri(anytls));
    }

    [Fact]
    public void NodeSignature_IgnoresName_DetectsPortChange()
    {
        var (p1, _) = V2LinkParser.ParseLink("trojan://pw@host.example:443#NameA");
        var (p2, _) = V2LinkParser.ParseLink("trojan://pw@host.example:443#NameB");
        var (p3, _) = V2LinkParser.ParseLink("trojan://pw@host.example:8443#NameA");

        Assert.Equal(V2LinkParser.ComputeNodeId(p1), V2LinkParser.ComputeNodeId(p2));
        Assert.NotEqual(V2LinkParser.ComputeNodeId(p1), V2LinkParser.ComputeNodeId(p3));
    }

    [Fact]
    public void ParseLink_RejectsInvalidOrUnsupported()
    {
        Assert.Throws<FormatException>(() => V2LinkParser.ParseLink(""));
        Assert.Throws<FormatException>(() => V2LinkParser.ParseLink("http://example.com"));
        Assert.Throws<FormatException>(() => V2LinkParser.ParseLink("vless://not-a-uuid@host:443"));
    }
}
