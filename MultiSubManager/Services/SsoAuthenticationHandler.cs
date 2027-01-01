using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace MultiSubManager.Services;

public static class SsoAuthDefaults
{
    public const string Scheme = "OrbitalSso";
}

public sealed class SsoAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IHttpClientFactory httpClientFactory,
    PanelOptions panelOptions,
    AuthService authService)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    private const string SsoLocalRejectItemKey = "__orbital_sso_local_reject";

    private static readonly string[] SkipPrefixes =
    [
        "/sub", "/static", "/css", "/js", "/_framework", "/guide", "/Error", "/not-found"
    ];

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!panelOptions.SsoEnabled)
            return AuthenticateResult.NoResult();

        var path = Request.Path.Value ?? "";
        foreach (var prefix in SkipPrefixes)
        {
            if (path.Equals(prefix, StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase))
            {
                return AuthenticateResult.NoResult();
            }
        }

        if (!Request.Cookies.TryGetValue(panelOptions.SsoCookieName, out var ssoCookieVal) || string.IsNullOrWhiteSpace(ssoCookieVal))
            return AuthenticateResult.NoResult();

        try
        {
            var client = httpClientFactory.CreateClient(SsoAuthDefaults.Scheme);
            using var req = new HttpRequestMessage(HttpMethod.Get, panelOptions.AuthVerifyUrl);
            req.Headers.TryAddWithoutValidation("Cookie", $"{panelOptions.SsoCookieName}={ssoCookieVal}");
            req.Headers.TryAddWithoutValidation("User-Agent", "sub-manager/1.0");

            using var resp = await client.SendAsync(req, Context.RequestAborted);
            if (!resp.IsSuccessStatusCode)
                return AuthenticateResult.NoResult();

            await using var stream = await resp.Content.ReadAsStreamAsync(Context.RequestAborted);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: Context.RequestAborted);
            var root = doc.RootElement;
            if (!root.TryGetProperty("authenticated", out var authProp) || authProp.ValueKind != JsonValueKind.True)
                return AuthenticateResult.NoResult();

            if (!root.TryGetProperty("user", out var userProp) || userProp.ValueKind != JsonValueKind.Object)
                return AuthenticateResult.NoResult();

            var ssoUsername = userProp.TryGetProperty("username", out var uProp) && uProp.ValueKind == JsonValueKind.String
                ? uProp.GetString()
                : null;
            var ssoEmail = userProp.TryGetProperty("email", out var eProp) && eProp.ValueKind == JsonValueKind.String
                ? eProp.GetString()
                : null;
            string? ssoId = null;
            if (userProp.TryGetProperty("id", out var idProp))
            {
                ssoId = idProp.ValueKind switch
                {
                    JsonValueKind.String => idProp.GetString(),
                    JsonValueKind.Number => idProp.GetRawText(),
                    _ => null,
                };
            }

            var user = await authService.ResolveSsoLocalUserAsync(ssoUsername, ssoEmail, ssoId, Context.RequestAborted);
            if (user is null)
            {
                Context.Items[SsoLocalRejectItemKey] = true;
                Logger.LogWarning("Orbital SSO user could not be resolved or is disabled (subject={Subject}).", ssoId);
                return AuthenticateResult.Fail("SSO user unavailable or disabled");
            }

            var claims = new List<Claim>
            {
                new(ClaimTypes.Name, user.Username),
                new(UserContextHelper.ClaimUserId, user.Id.ToString()),
                new(UserContextHelper.ClaimSessionVer, user.SessionVersion.ToString()),
            };
            if (user.IsAdmin)
                claims.Add(new Claim(ClaimTypes.Role, "Admin"));

            var identity = new ClaimsIdentity(claims, Scheme.Name);
            var principal = new ClaimsPrincipal(identity);
            return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Logger.LogWarning(ex, "Orbital SSO verification request failed.");
            return AuthenticateResult.NoResult();
        }
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (Context.Items.ContainsKey(SsoLocalRejectItemKey))
        {
            Response.StatusCode = StatusCodes.Status403Forbidden;
            Response.ContentType = "text/plain; charset=utf-8";
            await Response.WriteAsync(
                "当前 SSO 账号无法登录本面板：账号已被禁用，或尚未绑定本地管理员账号（请检查 SsoSubject / SSO_FIRST_ADMIN_SUBJECT 配置）。",
                Context.RequestAborted);
            return;
        }

        var returnPath = Request.PathBase.Value + Request.Path.Value + Request.QueryString.Value;
        if (string.IsNullOrEmpty(returnPath))
            returnPath = "/";

        ClearSsoCookieIfPresent(panelOptions, Context);
        var dest = BuildSsoRedirectUrl(panelOptions, Context, "/login", returnPath);
        Response.Redirect(dest);
    }

    public static string BuildSsoRedirectUrl(PanelOptions opts, HttpContext ctx, string route, string? returnPath = null)
    {
        if (route == "/reset")
            return $"{opts.AuthPublicUrl}/reset";

        var rp = returnPath ?? (ctx.Request.PathBase.Value + ctx.Request.Path.Value + ctx.Request.QueryString.Value);
        if (string.IsNullOrEmpty(rp))
            rp = "/";
        else if (!rp.StartsWith('/'))
            rp = "/" + rp;

        var retUrl = UserContextHelper.GetPublicOrigin(ctx, opts) + rp;
        return $"{opts.AuthPublicUrl}{route}?return_to={Uri.EscapeDataString(retUrl)}";
    }

    public static void ClearSsoCookieIfPresent(PanelOptions opts, HttpContext ctx, bool force = false)
    {
        if (!force && !ctx.Request.Cookies.ContainsKey(opts.SsoCookieName))
            return;

        ctx.Response.Cookies.Delete(opts.SsoCookieName, new CookieOptions
        {
            Path = "/",
            Domain = string.IsNullOrEmpty(opts.SsoCookieDomain) ? null : opts.SsoCookieDomain,
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Lax,
        });
    }
}
