using System.Net;
using System.Net.Sockets;
using System.Text;

namespace MultiSubManager.Services;

public sealed class SafeHttpFetcher
{
    public const int DefaultMaxBytes = 16 * 1024 * 1024;
    public const string DefaultUserAgent = "clash-verge/v2.2.3";

    private static readonly (byte[] Prefix, int PrefixLen)[] BlockedIpv4 =
    [
        (new byte[] { 0, 0, 0, 0 }, 8),
        (new byte[] { 10, 0, 0, 0 }, 8),
        (new byte[] { 100, 64, 0, 0 }, 10),
        (new byte[] { 127, 0, 0, 0 }, 8),
        (new byte[] { 169, 254, 0, 0 }, 16),
        (new byte[] { 172, 16, 0, 0 }, 12),
        (new byte[] { 192, 0, 0, 0 }, 24),
        (new byte[] { 192, 0, 2, 0 }, 24),
        (new byte[] { 192, 168, 0, 0 }, 16),
        (new byte[] { 198, 18, 0, 0 }, 15),
        (new byte[] { 198, 51, 100, 0 }, 24),
        (new byte[] { 203, 0, 113, 0 }, 24),
        (new byte[] { 224, 0, 0, 0 }, 4),
        (new byte[] { 240, 0, 0, 0 }, 4),
        (new byte[] { 255, 255, 255, 255 }, 32),
    ];

    private static readonly (byte[] Prefix, int PrefixLen)[] BlockedIpv6 =
    [
        (new byte[] { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 128),      // ::/128
        (new byte[] { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 }, 128),      // ::1/128
        (new byte[] { 0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 96), // 64:ff9b::/96
        (new byte[] { 0x01,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 64),   // 100::/64
        (new byte[] { 0x20,0x01,0x0d,0xb8, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 32), // 2001:db8::/32
        (new byte[] { 0xfc,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 7),    // fc00::/7
        (new byte[] { 0xfe,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 10), // fe80::/10
        (new byte[] { 0xff,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 }, 8),    // ff00::/8
    ];

    public static bool IsPublicIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();

        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return !BlockedIpv4.Any(n => MatchesCidr(bytes, n.Prefix, n.PrefixLen));
        }
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal || ip.IsIPv6Teredo || ip.IsIPv6UniqueLocal)
                return false;
            return !BlockedIpv6.Any(n => MatchesCidr(bytes, n.Prefix, n.PrefixLen));
        }
        return false;
    }

    private static bool MatchesCidr(byte[] addr, byte[] prefix, int bits)
    {
        var fullBytes = bits / 8;
        var remBits = bits % 8;
        for (var i = 0; i < fullBytes; i++)
        {
            if (addr[i] != prefix[i]) return false;
        }
        if (remBits > 0)
        {
            var mask = (byte)(0xFF << (8 - remBits));
            if ((addr[fullBytes] & mask) != (prefix[fullBytes] & mask)) return false;
        }
        return true;
    }

    public static async Task<IPAddress[]> ResolveAndValidatePublicIpsAsync(string host, CancellationToken ct = default)
    {
        if (IPAddress.TryParse(host, out var literal))
        {
            if (!IsPublicIp(literal))
                throw new InvalidOperationException("目标地址非公网，已拒绝");
            return [literal];
        }

        var ips = await Dns.GetHostAddressesAsync(host, ct);
        if (ips.Length == 0)
            throw new InvalidOperationException("无法解析主机");

        foreach (var ip in ips)
        {
            if (!IsPublicIp(ip))
                throw new InvalidOperationException("目标地址非公网，已拒绝");
        }
        return ips;
    }

    public static async Task<IPAddress> ResolveAndValidatePublicIpAsync(string host, CancellationToken ct = default)
        => (await ResolveAndValidatePublicIpsAsync(host, ct))[0];

    public async Task<byte[]> FetchBytesAsync(
        string url,
        bool insecure = false,
        int timeoutSeconds = 30,
        int maxBytes = DefaultMaxBytes,
        string? userAgent = null,
        CancellationToken ct = default)
    {
        var currentUrl = url;
        var ua = string.IsNullOrWhiteSpace(userAgent) ? DefaultUserAgent : userAgent;

        for (var hop = 0; hop < 6; hop++)
        {
            if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
                || string.IsNullOrWhiteSpace(uri.Host))
            {
                throw new InvalidOperationException("不支持的订阅地址");
            }

            var validatedIps = await ResolveAndValidatePublicIpsAsync(uri.IdnHost, ct);

            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseProxy = false,
                AutomaticDecompression = DecompressionMethods.None,
                ConnectCallback = async (ctx, token) =>
                {
                    Exception? lastEx = null;
                    foreach (var ip in validatedIps)
                    {
                        var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                        {
                            NoDelay = true,
                        };
                        try
                        {
                            await sock.ConnectAsync(new IPEndPoint(ip, ctx.DnsEndPoint.Port), token);
                            return new NetworkStream(sock, ownsSocket: true);
                        }
                        catch (Exception ex) when (ex is SocketException or OperationCanceledException && !token.IsCancellationRequested)
                        {
                            sock.Dispose();
                            lastEx = ex;
                        }
                        catch
                        {
                            sock.Dispose();
                            throw;
                        }
                    }
                    throw lastEx ?? new SocketException((int)SocketError.HostUnreachable);
                },
            };

            if (insecure)
            {
                handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            }

            using var client = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(timeoutSeconds),
            };

            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            req.Headers.TryAddWithoutValidation("User-Agent", ua);
            req.Headers.TryAddWithoutValidation("Accept-Encoding", "identity");

            using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308)
            {
                var loc = resp.Headers.Location?.ToString()
                          ?? (resp.Headers.TryGetValues("Location", out var vals) ? vals.FirstOrDefault() : null);
                if (string.IsNullOrWhiteSpace(loc))
                    throw new InvalidOperationException("重定向缺少 Location");
                currentUrl = new Uri(uri, loc).ToString();
                continue;
            }

            if (code != 200)
                throw new InvalidOperationException($"HTTP {code}");

            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            await using var ms = new MemoryStream();
            var buf = new byte[65536];
            var total = 0;
            while (true)
            {
                var read = await stream.ReadAsync(buf, ct);
                if (read <= 0) break;
                total += read;
                if (total > maxBytes)
                    throw new InvalidOperationException($"响应超过大小上限 {maxBytes / 1024 / 1024} MB，已中止");
                ms.Write(buf, 0, read);
            }
            return ms.ToArray();
        }

        throw new InvalidOperationException("重定向次数过多");
    }

    public async Task<string> FetchStringAsync(
        string url,
        bool insecure = false,
        int timeoutSeconds = 30,
        int maxBytes = DefaultMaxBytes,
        string? userAgent = null,
        CancellationToken ct = default)
    {
        var bytes = await FetchBytesAsync(url, insecure, timeoutSeconds, maxBytes, userAgent, ct);
        return Encoding.UTF8.GetString(bytes);
    }
}
