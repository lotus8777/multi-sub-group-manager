using System.Net;

namespace MultiSubManager.Services;

public sealed class PanelOptions
{
    public string DataDir { get; }
    public string PathPrefix { get; }
    public string AuthVerifyUrl { get; }
    public string AuthPublicUrl { get; }
    public string PublicOrigin { get; }
    public string SsoReturnOrigin { get; }
    public string SsoCookieDomain { get; }
    public string SsoCookieName { get; }
    public HashSet<string> EnvTrustedProxies { get; }

    public string DbPath => Path.Combine(DataDir, "multisub.db");
    public string SubsDir => Path.Combine(DataDir, "_subs");
    public string RulesDir => Path.Combine(DataDir, "_rules");
    public string UsersOutDir => Path.Combine(DataDir, "users_out");
    public string PublishedUsersDir { get; }

    public bool SsoEnabled => !string.IsNullOrWhiteSpace(AuthVerifyUrl) && !string.IsNullOrWhiteSpace(AuthPublicUrl);

    public PanelOptions(IConfiguration configuration, IWebHostEnvironment env)
    {
        var rawDataDir = Environment.GetEnvironmentVariable("PANEL_DATA_DIR")
                         ?? configuration["Panel:DataDir"]
                         ?? "data";
        DataDir = Path.IsPathRooted(rawDataDir)
            ? rawDataDir
            : Path.GetFullPath(Path.Combine(env.ContentRootPath, rawDataDir));

        var rawPubUsersDir = Environment.GetEnvironmentVariable("AIRPORT_USERS_PUB")
                             ?? configuration["Panel:PublishedUsersDir"]
                             ?? "";
        PublishedUsersDir = string.IsNullOrWhiteSpace(rawPubUsersDir)
            ? Path.Combine(DataDir, "published", "users")
            : (Path.IsPathRooted(rawPubUsersDir.Trim())
                ? rawPubUsersDir.Trim()
                : Path.GetFullPath(Path.Combine(env.ContentRootPath, rawPubUsersDir.Trim())));

        var rawPrefix = Environment.GetEnvironmentVariable("PANEL_PATH_PREFIX")
                        ?? configuration["Panel:PathPrefix"]
                        ?? "";
        PathPrefix = rawPrefix.Trim().TrimEnd('/');

        AuthVerifyUrl = (Environment.GetEnvironmentVariable("AUTH_VERIFY_URL") ?? "").Trim();
        AuthPublicUrl = (Environment.GetEnvironmentVariable("AUTH_PUBLIC_URL") ?? "").Trim().TrimEnd('/');
        PublicOrigin = (Environment.GetEnvironmentVariable("PANEL_PUBLIC_ORIGIN")
                        ?? configuration["Panel:PublicOrigin"]
                        ?? "").Trim().TrimEnd('/');
        SsoReturnOrigin = (Environment.GetEnvironmentVariable("SSO_RETURN_ORIGIN") ?? "").Trim().TrimEnd('/');
        SsoCookieDomain = (Environment.GetEnvironmentVariable("SSO_COOKIE_DOMAIN") ?? "").Trim();
        SsoCookieName = (Environment.GetEnvironmentVariable("SSO_COOKIE_NAME") ?? "orbital_sso").Trim();

        EnvTrustedProxies = (Environment.GetEnvironmentVariable("TRUSTED_PROXIES") ?? "")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public string Url(string path)
    {
        if (string.IsNullOrEmpty(path)) return string.IsNullOrEmpty(PathPrefix) ? "/" : PathPrefix + "/";
        if (!path.StartsWith('/')) path = "/" + path;
        return string.IsNullOrEmpty(PathPrefix) ? path : PathPrefix + path;
    }

    public static HashSet<IPAddress> ParseTrustedProxyIps(string? dbVal, IEnumerable<string>? extra = null)
    {
        var set = new HashSet<IPAddress>();
        void AddFrom(string? s)
        {
            if (string.IsNullOrWhiteSpace(s)) return;
            foreach (var part in s.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (IPAddress.TryParse(part, out var ip))
                    set.Add(ip);
            }
        }
        AddFrom(dbVal);
        if (extra is not null)
        {
            foreach (var item in extra)
            {
                if (IPAddress.TryParse(item, out var ip))
                    set.Add(ip);
            }
        }
        return set;
    }
}
