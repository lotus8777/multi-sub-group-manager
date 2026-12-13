using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;

namespace MultiSubManager.Services;

public static partial class V2LinkParser
{
    public static readonly string[] SupportedSchemes = ["vless", "vmess", "trojan", "ss", "hysteria2", "anytls"];

    [GeneratedRegex(@"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")]
    private static partial Regex UuidRegex();

    [GeneratedRegex(@"^\[([^\]]+)\](?::(\d+))?$")]
    private static partial Regex Ipv6HostPortRegex();

    [GeneratedRegex(@"[\r\n\t]")]
    private static partial Regex ControlWhitespaceRegex();

    private static byte[] Base64Decode(string s)
    {
        var clean = s.Trim().Replace('-', '+').Replace('_', '/');
        var mod = clean.Length % 4;
        if (mod != 0)
            clean += new string('=', 4 - mod);
        return Convert.FromBase64String(clean);
    }

    private static string Base64UrlEncodeNoPad(string text)
        => Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    private static string Base64UrlEncode(string text)
        => Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).Replace('+', '-').Replace('/', '_');

    private static Dictionary<string, string> SplitQuery(string? query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(query)) return result;
        var q = query.StartsWith('?') ? query[1..] : query;
        if (string.IsNullOrEmpty(q)) return result;
        foreach (var pair in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = pair.IndexOf('=');
            if (idx < 0)
            {
                result[Uri.UnescapeDataString(pair.Replace('+', ' ')).ToLowerInvariant()] = "";
            }
            else
            {
                var k = Uri.UnescapeDataString(pair[..idx].Replace('+', ' ')).ToLowerInvariant();
                var v = Uri.UnescapeDataString(pair[(idx + 1)..].Replace('+', ' '));
                result[k] = v;
            }
        }
        return result;
    }

    private static (string Server, int Port) ParseHostPort(string netloc, int? defaultPort = null)
    {
        string host;
        string? portStr;
        if (netloc.StartsWith('['))
        {
            var m = Ipv6HostPortRegex().Match(netloc);
            if (!m.Success) throw new FormatException("地址格式错误");
            host = m.Groups[1].Value;
            portStr = m.Groups[2].Success ? m.Groups[2].Value : null;
        }
        else
        {
            var idx = netloc.LastIndexOf(':');
            if (idx >= 0)
            {
                host = netloc[..idx];
                portStr = netloc[(idx + 1)..];
            }
            else
            {
                host = netloc;
                portStr = null;
            }
        }

        host = host.Trim();
        if (string.IsNullOrEmpty(host)) throw new FormatException("缺少服务器地址");

        int port;
        if (portStr is null)
        {
            if (defaultPort is null) throw new FormatException("缺少端口");
            port = defaultPort.Value;
        }
        else
        {
            if (!int.TryParse(portStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out port))
                throw new FormatException("端口不是数字");
        }
        if (port < 1 || port > 65535)
            throw new FormatException("端口超出范围 (1-65535)");

        return (host, port);
    }

    private static string CleanName(string? fragment, string fallback)
    {
        var raw = string.IsNullOrEmpty(fragment) ? "" : Uri.UnescapeDataString(fragment);
        raw = ControlWhitespaceRegex().Replace(raw.Trim(), "");
        return string.IsNullOrEmpty(raw) ? fallback : raw;
    }

    private static List<string>? ParseAlpn(Dictionary<string, string> q)
    {
        if (!q.TryGetValue("alpn", out var raw) || string.IsNullOrWhiteSpace(raw)) return null;
        var list = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(s => !string.IsNullOrEmpty(s))
            .ToList();
        return list.Count > 0 ? list : null;
    }

    private static void ApplyTransport(Dictionary<string, string> q, Dictionary<string, object?> proxy)
    {
        var net = (q.GetValueOrDefault("type") ?? q.GetValueOrDefault("net") ?? "tcp").ToLowerInvariant();
        if (string.IsNullOrEmpty(net)) net = "tcp";
        proxy["network"] = net;

        var sec = (q.GetValueOrDefault("security") ?? "").ToLowerInvariant();
        if (sec == "reality")
        {
            proxy["tls"] = true;
            var ro = new Dictionary<string, object?>(StringComparer.Ordinal);
            if (q.TryGetValue("pbk", out var pbk) && !string.IsNullOrEmpty(pbk))
                ro["public-key"] = pbk;
            if (q.TryGetValue("sid", out var sid) && !string.IsNullOrEmpty(sid))
                ro["short-id"] = sid;
            if (ro.Count > 0)
                proxy["reality-opts"] = ro;
        }
        else if (sec == "tls")
        {
            proxy["tls"] = true;
        }

        var sni = !string.IsNullOrEmpty(q.GetValueOrDefault("sni"))
            ? q["sni"]
            : q.GetValueOrDefault("servername");
        if (!string.IsNullOrEmpty(sni))
            proxy["servername"] = sni;

        if (q.TryGetValue("fp", out var fp) && !string.IsNullOrEmpty(fp))
            proxy["client-fingerprint"] = fp;

        var alpn = ParseAlpn(q);
        if (alpn is not null)
            proxy["alpn"] = alpn.Cast<object?>().ToList();

        if (q.GetValueOrDefault("allowinsecure") == "1")
            proxy["skip-cert-verify"] = true;

        if (net == "ws")
        {
            var path = q.GetValueOrDefault("path");
            var host = q.GetValueOrDefault("host");
            if (!string.IsNullOrEmpty(path) || !string.IsNullOrEmpty(host))
            {
                var wo = new Dictionary<string, object?>(StringComparer.Ordinal);
                if (!string.IsNullOrEmpty(path)) wo["path"] = path;
                if (!string.IsNullOrEmpty(host))
                    wo["headers"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["Host"] = host };
                proxy["ws-opts"] = wo;
            }
        }
        else if (net == "grpc")
        {
            var svc = q.GetValueOrDefault("servicename");
            if (!string.IsNullOrEmpty(svc))
                proxy["grpc-opts"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["grpc-service-name"] = svc };
        }
    }

    private static (string UserInfo, string HostPort, string Query, string Fragment) SplitUriParts(string linkWithoutScheme)
    {
        var fragIdx = linkWithoutScheme.IndexOf('#');
        var fragment = fragIdx >= 0 ? linkWithoutScheme[(fragIdx + 1)..] : "";
        var beforeFrag = fragIdx >= 0 ? linkWithoutScheme[..fragIdx] : linkWithoutScheme;

        var qIdx = beforeFrag.IndexOf('?');
        var query = qIdx >= 0 ? beforeFrag[(qIdx + 1)..] : "";
        var authorityAndPath = qIdx >= 0 ? beforeFrag[..qIdx] : beforeFrag;

        var slashIdx = authorityAndPath.IndexOf('/');
        var authority = slashIdx >= 0 ? authorityAndPath[..slashIdx] : authorityAndPath;

        var atIdx = authority.LastIndexOf('@');
        var userInfo = atIdx >= 0 ? authority[..atIdx] : "";
        var hostPort = atIdx >= 0 ? authority[(atIdx + 1)..] : authority;

        return (userInfo, hostPort, query, fragment);
    }

    private static (Dictionary<string, object?> Proxy, string Name) ParseVless(string link)
    {
        var (userInfo, hostPort, query, fragment) = SplitUriParts(link["vless://".Length..]);
        if (string.IsNullOrEmpty(userInfo)) throw new FormatException("VLESS 链接缺少 UUID");
        var uuid = Uri.UnescapeDataString(userInfo);
        if (!UuidRegex().IsMatch(uuid)) throw new FormatException("UUID 格式不正确");
        var (server, port) = ParseHostPort(hostPort);
        var q = SplitQuery(query);
        var proxy = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["type"] = "vless",
            ["server"] = server,
            ["port"] = port,
            ["uuid"] = uuid,
            ["udp"] = true,
        };
        if (q.TryGetValue("flow", out var flow) && !string.IsNullOrEmpty(flow))
            proxy["flow"] = flow;
        ApplyTransport(q, proxy);
        return (proxy, CleanName(fragment, $"VLESS-{server}"));
    }

    private static (Dictionary<string, object?> Proxy, string Name) ParseVmess(string link)
    {
        var body = link["vmess://".Length..];
        JsonDocument doc;
        try
        {
            var raw = Base64Decode(body);
            doc = JsonDocument.Parse(raw);
        }
        catch
        {
            throw new FormatException("VMess 链接不是有效的 Base64 JSON");
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                throw new FormatException("VMess 内容不是 JSON 对象");

            var data = YamlJsonHelper.ConvertJsonElement(doc.RootElement) as Dictionary<string, object?>
                       ?? throw new FormatException("VMess 内容不是 JSON 对象");

            var uuid = Convert.ToString(data.GetValueOrDefault("id"), CultureInfo.InvariantCulture)?.Trim() ?? "";
            if (!UuidRegex().IsMatch(uuid)) throw new FormatException("VMess 缺少有效的 UUID (id)");
            var server = Convert.ToString(data.GetValueOrDefault("add"), CultureInfo.InvariantCulture)?.Trim() ?? "";
            if (string.IsNullOrEmpty(server)) throw new FormatException("VMess 缺少服务器地址 (add)");

            var portRaw = Convert.ToString(data.GetValueOrDefault("port"), CultureInfo.InvariantCulture);
            if (!int.TryParse(portRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var port))
                throw new FormatException("VMess 端口不是数字");
            if (port < 1 || port > 65535)
                throw new FormatException("VMess 端口超出范围 (1-65535)");

            var aidRaw = Convert.ToString(data.GetValueOrDefault("aid"), CultureInfo.InvariantCulture);
            var aid = int.TryParse(aidRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedAid) ? parsedAid : 0;

            var scy = Convert.ToString(data.GetValueOrDefault("scy"), CultureInfo.InvariantCulture);
            var net = (Convert.ToString(data.GetValueOrDefault("net"), CultureInfo.InvariantCulture) ?? "tcp").ToLowerInvariant();
            if (string.IsNullOrEmpty(net)) net = "tcp";

            var tlsRaw = (Convert.ToString(data.GetValueOrDefault("tls"), CultureInfo.InvariantCulture) ?? "").ToLowerInvariant();
            var proxy = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["type"] = "vmess",
                ["server"] = server,
                ["port"] = port,
                ["uuid"] = uuid,
                ["udp"] = true,
                ["alterId"] = aid,
                ["cipher"] = string.IsNullOrEmpty(scy) ? "auto" : scy,
            };

            var q = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["type"] = net,
                ["security"] = tlsRaw is "tls" or "1" or "true" ? "tls" : "",
                ["host"] = Convert.ToString(data.GetValueOrDefault("host"), CultureInfo.InvariantCulture) ?? "",
                ["path"] = Convert.ToString(data.GetValueOrDefault("path"), CultureInfo.InvariantCulture) ?? "",
                ["sni"] = Convert.ToString(data.GetValueOrDefault("sni"), CultureInfo.InvariantCulture) ?? "",
                ["fp"] = Convert.ToString(data.GetValueOrDefault("fp"), CultureInfo.InvariantCulture) ?? "",
                ["alpn"] = Convert.ToString(data.GetValueOrDefault("alpn"), CultureInfo.InvariantCulture) ?? "",
                ["servicename"] = Convert.ToString(data.GetValueOrDefault("serviceName"), CultureInfo.InvariantCulture) ?? "",
            };
            ApplyTransport(q, proxy);
            var ps = Convert.ToString(data.GetValueOrDefault("ps"), CultureInfo.InvariantCulture) ?? "";
            var name = CleanName(null, string.IsNullOrWhiteSpace(ps) ? $"VMess-{server}" : ControlWhitespaceRegex().Replace(ps.Trim(), ""));
            return (proxy, name);
        }
    }

    private static (Dictionary<string, object?> Proxy, string Name) ParseTrojan(string link)
    {
        var (userInfo, hostPort, query, fragment) = SplitUriParts(link["trojan://".Length..]);
        if (string.IsNullOrEmpty(userInfo)) throw new FormatException("Trojan 链接缺少密码");
        var password = Uri.UnescapeDataString(userInfo);
        var (server, port) = ParseHostPort(hostPort);
        var q = SplitQuery(query);
        var proxy = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["type"] = "trojan",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true,
        };
        ApplyTransport(q, proxy);
        return (proxy, CleanName(fragment, $"Trojan-{server}"));
    }

    private static (Dictionary<string, object?> Proxy, string Name) ParseSs(string link)
    {
        var body = link["ss://".Length..];
        var fragIdx = body.IndexOf('#');
        var frag = fragIdx >= 0 ? body[(fragIdx + 1)..] : "";
        var mainPart = fragIdx >= 0 ? body[..fragIdx] : body;

        var qIdx = mainPart.IndexOf('?');
        var query = qIdx >= 0 ? mainPart[(qIdx + 1)..] : "";
        mainPart = qIdx >= 0 ? mainPart[..qIdx] : mainPart;

        var name = CleanName(frag, "");
        string userinfo;
        string server;
        int port;

        var atIdx = mainPart.LastIndexOf('@');
        if (atIdx >= 0)
        {
            var b64Part = mainPart[..atIdx];
            var hostPort = mainPart[(atIdx + 1)..];
            try
            {
                userinfo = Encoding.UTF8.GetString(Base64Decode(b64Part));
            }
            catch
            {
                throw new FormatException("SS 链接 Base64 部分无法解码");
            }
            (server, port) = ParseHostPort(hostPort);
        }
        else
        {
            string decoded;
            try
            {
                decoded = Encoding.UTF8.GetString(Base64Decode(mainPart));
            }
            catch
            {
                throw new FormatException("SS 链接 Base64 部分无法解码");
            }
            var decAt = decoded.LastIndexOf('@');
            if (decAt < 0) throw new FormatException("SS 链接缺少服务器地址");
            userinfo = decoded[..decAt];
            var hostPort = decoded[(decAt + 1)..];
            (server, port) = ParseHostPort(hostPort);
        }

        var colonIdx = userinfo.IndexOf(':');
        if (colonIdx < 0) throw new FormatException("SS 链接缺少加密方式或密码");
        var cipher = userinfo[..colonIdx];
        var password = userinfo[(colonIdx + 1)..];

        var proxy = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["type"] = "ss",
            ["server"] = server,
            ["port"] = port,
            ["cipher"] = cipher,
            ["password"] = password,
            ["udp"] = true,
        };

        var q = SplitQuery(query);
        if (q.TryGetValue("plugin", out var pluginRaw) && !string.IsNullOrEmpty(pluginRaw))
        {
            var plugin = Uri.UnescapeDataString(pluginRaw);
            var parts = plugin.Split(';');
            proxy["plugin"] = parts[0];
            if (parts.Length > 1)
            {
                var popts = new Dictionary<string, object?>(StringComparer.Ordinal);
                foreach (var kv in parts.Skip(1))
                {
                    var eq = kv.IndexOf('=');
                    if (eq >= 0)
                        popts[kv[..eq]] = kv[(eq + 1)..];
                }
                proxy["plugin-opts"] = popts;
            }
        }

        return (proxy, string.IsNullOrEmpty(name) ? $"SS-{server}" : name);
    }

    private static (Dictionary<string, object?> Proxy, string Name) ParseHysteria2(string link)
    {
        var (userInfo, hostPort, query, fragment) = SplitUriParts(link["hysteria2://".Length..]);
        if (string.IsNullOrEmpty(userInfo)) throw new FormatException("Hysteria2 链接缺少密码");
        var password = Uri.UnescapeDataString(userInfo);
        var (server, port) = ParseHostPort(hostPort);
        var q = SplitQuery(query);
        var proxy = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["type"] = "hysteria2",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true,
        };
        if (q.TryGetValue("sni", out var sni) && !string.IsNullOrEmpty(sni)) proxy["sni"] = sni;
        if (q.GetValueOrDefault("insecure") == "1") proxy["skip-cert-verify"] = true;
        if (q.TryGetValue("obfs", out var obfs) && !string.IsNullOrEmpty(obfs)) proxy["obfs"] = obfs;
        if (q.TryGetValue("obfs-password", out var obfsPwd) && !string.IsNullOrEmpty(obfsPwd)) proxy["obfs-password"] = obfsPwd;
        if (q.TryGetValue("mport", out var mport) && !string.IsNullOrEmpty(mport)) proxy["ports"] = mport;
        var alpn = ParseAlpn(q);
        if (alpn is not null) proxy["alpn"] = alpn.Cast<object?>().ToList();
        return (proxy, CleanName(fragment, $"Hy2-{server}"));
    }

    private static (Dictionary<string, object?> Proxy, string Name) ParseAnyTls(string link)
    {
        var (userInfo, hostPort, query, fragment) = SplitUriParts(link["anytls://".Length..]);
        if (string.IsNullOrEmpty(userInfo)) throw new FormatException("AnyTLS 链接缺少密码");
        var password = Uri.UnescapeDataString(userInfo);
        var (server, port) = ParseHostPort(hostPort, 443);
        var q = SplitQuery(query);
        var proxy = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["type"] = "anytls",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true,
        };
        if (q.TryGetValue("sni", out var sni) && !string.IsNullOrEmpty(sni)) proxy["sni"] = sni;
        if (q.GetValueOrDefault("insecure") == "1" || q.GetValueOrDefault("allowinsecure") == "1")
            proxy["skip-cert-verify"] = true;
        if (q.TryGetValue("fp", out var fp) && !string.IsNullOrEmpty(fp))
            proxy["client-fingerprint"] = fp;
        var alpn = ParseAlpn(q);
        if (alpn is not null) proxy["alpn"] = alpn.Cast<object?>().ToList();
        return (proxy, CleanName(fragment, $"AnyTLS-{server}"));
    }

    public static (Dictionary<string, object?> Proxy, string DisplayName) ParseLink(string? link)
    {
        if (string.IsNullOrWhiteSpace(link))
            throw new FormatException("链接为空");

        var trimmed = link.Trim();
        var sepIdx = trimmed.IndexOf("://", StringComparison.Ordinal);
        var scheme = sepIdx >= 0 ? trimmed[..sepIdx].ToLowerInvariant() : "";

        var (proxy, name) = scheme switch
        {
            "vless" => ParseVless(trimmed),
            "vmess" => ParseVmess(trimmed),
            "trojan" => ParseTrojan(trimmed),
            "ss" => ParseSs(trimmed),
            "hysteria2" => ParseHysteria2(trimmed),
            "anytls" => ParseAnyTls(trimmed),
            _ => throw new FormatException($"不支持的协议: {(string.IsNullOrEmpty(scheme) ? "未知" : scheme)}，支持 vless / vmess / trojan / ss / hysteria2 / anytls"),
        };

        proxy["name"] = name;
        return (proxy, name);
    }

    public static string ComputeNodeSignature(IReadOnlyDictionary<string, object?> proxy)
    {
        var sb = new StringBuilder();
        AppendCanonicalDict(sb, proxy, excludeName: true);
        return sb.ToString();
    }

    public static string ComputeNodeId(IReadOnlyDictionary<string, object?> proxy)
    {
        var sig = ComputeNodeSignature(proxy);
        var hash = SHA1.HashData(Encoding.UTF8.GetBytes(sig));
        return Convert.ToHexStringLower(hash);
    }

    private static void AppendCanonicalDict(StringBuilder sb, IReadOnlyDictionary<string, object?> dict, bool excludeName)
    {
        sb.Append('{');
        var first = true;
        foreach (var kv in dict.OrderBy(x => x.Key, StringComparer.Ordinal))
        {
            if (excludeName && kv.Key == "name") continue;
            if (!first) sb.Append(',');
            first = false;
            sb.Append(kv.Key).Append(':');
            AppendCanonicalValue(sb, kv.Value);
        }
        sb.Append('}');
    }

    private static void AppendCanonicalValue(StringBuilder sb, object? value)
    {
        switch (value)
        {
            case null:
                sb.Append("null");
                break;
            case bool b:
                sb.Append(b ? "true" : "false");
                break;
            case IReadOnlyDictionary<string, object?> roDict:
                AppendCanonicalDict(sb, roDict, excludeName: false);
                break;
            case IDictionary<string, object?> dict:
                AppendCanonicalDict(sb, new Dictionary<string, object?>(dict, StringComparer.Ordinal), excludeName: false);
                break;
            case IEnumerable<object?> seq when value is not string:
                sb.Append('[');
                var first = true;
                foreach (var item in seq)
                {
                    if (!first) sb.Append(',');
                    first = false;
                    AppendCanonicalValue(sb, item);
                }
                sb.Append(']');
                break;
            default:
                sb.Append('"').Append(Convert.ToString(value, CultureInfo.InvariantCulture)).Append('"');
                break;
        }
    }

    public static string ProxyToUri(IReadOnlyDictionary<string, object?> p)
    {
        var t = Str(p, "type");
        var name = Uri.EscapeDataString(Str(p, "name"));
        var srv = Str(p, "server");
        var port = Str(p, "port");

        switch (t)
        {
            case "ss":
            {
                var userinfo = $"{Str(p, "cipher")}:{Str(p, "password")}";
                var b64 = Base64UrlEncode(userinfo);
                return $"ss://{b64}@{srv}:{port}#{name}";
            }
            case "socks5":
            {
                var user = Uri.EscapeDataString(Str(p, "username"));
                var pwd = Uri.EscapeDataString(Str(p, "password"));
                var auth = !string.IsNullOrEmpty(user) || !string.IsNullOrEmpty(pwd) ? $"{user}:{pwd}@" : "";
                return $"socks5://{auth}{srv}:{port}#{name}";
            }
            case "vmess":
            {
                var j = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["v"] = "2",
                    ["ps"] = Str(p, "name"),
                    ["add"] = srv,
                    ["port"] = port,
                    ["id"] = Str(p, "uuid"),
                    ["aid"] = StrOrDefault(p, "alterId", "0"),
                    ["scy"] = StrOrDefault(p, "cipher", "auto"),
                    ["net"] = StrOrDefault(p, "network", "tcp"),
                    ["type"] = "none",
                    ["host"] = "",
                    ["path"] = "",
                    ["tls"] = "",
                };
                if (Bool(p, "tls")) j["tls"] = "tls";
                if (HasStr(p, "servername", out var sni)) j["sni"] = sni;
                if (HasStr(p, "client-fingerprint", out var fp)) j["fp"] = fp;
                if (TryStrList(p, "alpn", out var alpn)) j["alpn"] = string.Join(',', alpn);
                if (TryDict(p, "ws-opts", out var wo))
                {
                    if (HasStr(wo, "path", out var wp)) j["path"] = wp;
                    if (TryDict(wo, "headers", out var wh) && HasStr(wh, "Host", out var whHost)) j["host"] = whHost;
                }
                if (TryDict(p, "grpc-opts", out var go) && HasStr(go, "grpc-service-name", out var gsn))
                    j["serviceName"] = gsn;
                var b64 = Base64UrlEncodeNoPad(YamlJsonHelper.ToJson(j));
                return $"vmess://{b64}";
            }
            case "trojan":
            {
                var q = new List<(string K, string V)>();
                if (HasStr(p, "sni", out var sni)) q.Add(("sni", sni));
                else if (HasStr(p, "servername", out var sn)) q.Add(("sni", sn));
                if (HasStr(p, "client-fingerprint", out var fp)) q.Add(("fp", fp));
                if (TryStrList(p, "alpn", out var alpn)) q.Add(("alpn", string.Join(',', alpn)));
                var net = StrOrDefault(p, "network", "tcp");
                q.Add(("type", net));
                if (Bool(p, "tls")) q.Add(("security", "tls"));
                if (net == "ws" && TryDict(p, "ws-opts", out var wo))
                {
                    if (HasStr(wo, "path", out var wp)) q.Add(("path", wp));
                    if (TryDict(wo, "headers", out var wh) && HasStr(wh, "Host", out var whHost)) q.Add(("host", whHost));
                }
                if (net == "grpc" && TryDict(p, "grpc-opts", out var go) && HasStr(go, "grpc-service-name", out var gsn))
                    q.Add(("serviceName", gsn));
                if (Bool(p, "skip-cert-verify")) q.Add(("allowInsecure", "1"));
                var pwd = Uri.EscapeDataString(Str(p, "password"));
                return $"trojan://{pwd}@{srv}:{port}?{BuildQuery(q)}#{name}";
            }
            case "vless":
            {
                var q = new List<(string K, string V)>
                {
                    ("encryption", "none"),
                    ("type", StrOrDefault(p, "network", "tcp")),
                };
                if (HasStr(p, "flow", out var flow)) q.Add(("flow", flow));
                if (HasStr(p, "client-fingerprint", out var fp)) q.Add(("fp", fp));
                if (HasStr(p, "servername", out var sn)) q.Add(("sni", sn));
                if (Bool(p, "skip-cert-verify")) q.Add(("allowInsecure", "1"));
                if (TryDict(p, "reality-opts", out var ro))
                {
                    q.Add(("security", "reality"));
                    if (HasStr(ro, "public-key", out var pbk)) q.Add(("pbk", pbk));
                    if (HasStr(ro, "short-id", out var sid)) q.Add(("sid", sid));
                }
                else if (Bool(p, "tls"))
                {
                    q.Add(("security", "tls"));
                }
                if (TryDict(p, "ws-opts", out var wo))
                {
                    if (HasStr(wo, "path", out var wp)) q.Add(("path", wp));
                    if (TryDict(wo, "headers", out var wh) && HasStr(wh, "Host", out var whHost)) q.Add(("host", whHost));
                }
                if (TryDict(p, "grpc-opts", out var go))
                    q.Add(("serviceName", Str(go, "grpc-service-name")));
                if (TryStrList(p, "alpn", out var alpn)) q.Add(("alpn", string.Join(',', alpn)));
                return $"vless://{Str(p, "uuid")}@{srv}:{port}?{BuildQuery(q)}#{name}";
            }
            case "hysteria2":
            {
                var q = new List<(string K, string V)>();
                if (HasStr(p, "sni", out var sni)) q.Add(("sni", sni));
                q.Add(("insecure", Bool(p, "skip-cert-verify") ? "1" : "0"));
                if (HasStr(p, "obfs", out var obfs)) q.Add(("obfs", obfs));
                if (HasStr(p, "obfs-password", out var opwd)) q.Add(("obfs-password", opwd));
                var mport = p.GetValueOrDefault("ports") ?? p.GetValueOrDefault("mport");
                var mportStr = Convert.ToString(mport, CultureInfo.InvariantCulture);
                if (!string.IsNullOrEmpty(mportStr)) q.Add(("mport", mportStr));
                var pwd = Uri.EscapeDataString(Str(p, "password"));
                return $"hysteria2://{pwd}@{srv}:{port}/?{BuildQuery(q)}#{name}";
            }
            case "anytls":
            {
                var q = new List<(string K, string V)>();
                if (HasStr(p, "sni", out var sni)) q.Add(("sni", sni));
                q.Add(("insecure", Bool(p, "skip-cert-verify") ? "1" : "0"));
                var pwd = Uri.EscapeDataString(Str(p, "password"));
                return $"anytls://{pwd}@{srv}:{port}/?{BuildQuery(q)}#{name}";
            }
            case "ssr":
            {
                var core = $"{srv}:{port}:{Str(p, "protocol")}:{Str(p, "cipher")}:{Str(p, "obfs")}:{Base64UrlEncodeNoPad(Str(p, "password"))}";
                var parms = new List<string> { $"remarks={Base64UrlEncodeNoPad(Str(p, "name"))}" };
                if (HasStr(p, "obfs-param", out var op)) parms.Add($"obfsparam={Base64UrlEncodeNoPad(op)}");
                if (HasStr(p, "protocol-param", out var pp)) parms.Add($"protoparam={Base64UrlEncodeNoPad(pp)}");
                return $"ssr://{Base64UrlEncodeNoPad(core + "/?" + string.Join('&', parms))}";
            }
            default:
                throw new FormatException($"未知协议: {t}");
        }
    }

    private static string BuildQuery(IEnumerable<(string K, string V)> items)
        => string.Join('&', items.Select(kv => $"{HttpUtility.UrlEncode(kv.K)}={HttpUtility.UrlEncode(kv.V)}"));

    private static string Str(IReadOnlyDictionary<string, object?> d, string key)
        => d.TryGetValue(key, out var v) && v is not null ? Convert.ToString(v, CultureInfo.InvariantCulture) ?? "" : "";

    private static string StrOrDefault(IReadOnlyDictionary<string, object?> d, string key, string def)
    {
        var s = Str(d, key);
        return string.IsNullOrEmpty(s) ? def : s;
    }

    private static bool HasStr(IReadOnlyDictionary<string, object?> d, string key, out string val)
    {
        val = Str(d, key);
        return !string.IsNullOrEmpty(val);
    }

    private static bool Bool(IReadOnlyDictionary<string, object?> d, string key)
    {
        if (!d.TryGetValue(key, out var v) || v is null) return false;
        return v switch
        {
            bool b => b,
            string s => s.Equals("true", StringComparison.OrdinalIgnoreCase) || s == "1",
            int i => i != 0,
            long l => l != 0,
            _ => false,
        };
    }

    private static bool TryDict(IReadOnlyDictionary<string, object?> d, string key, out Dictionary<string, object?> dict)
    {
        if (d.TryGetValue(key, out var v) && v is Dictionary<string, object?> dd)
        {
            dict = dd;
            return true;
        }
        dict = [];
        return false;
    }

    private static bool TryStrList(IReadOnlyDictionary<string, object?> d, string key, out List<string> list)
    {
        if (d.TryGetValue(key, out var v) && v is System.Collections.IEnumerable seq and not string)
        {
            list = [];
            foreach (var item in seq)
            {
                var s = Convert.ToString(item, CultureInfo.InvariantCulture);
                if (!string.IsNullOrEmpty(s)) list.Add(s);
            }
            return list.Count > 0;
        }
        list = [];
        return false;
    }
}
