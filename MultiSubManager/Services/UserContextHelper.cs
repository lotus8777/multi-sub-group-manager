using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using MultiSubManager.Data.Entities;

namespace MultiSubManager.Services;

public static class UserContextHelper
{
    public const string ClaimUserId = "uid";
    public const string ClaimSessionVer = "sver";
    public const string ClaimAbsExp = "abs_exp";

    public static int GetUserId(this ClaimsPrincipal? principal)
    {
        var raw = principal?.FindFirstValue(ClaimUserId);
        return int.TryParse(raw, out var id) ? id : 0;
    }

    public static string GetUsername(this ClaimsPrincipal? principal)
        => principal?.Identity?.Name ?? "";

    public static bool IsAdminUser(this ClaimsPrincipal? principal)
        => principal?.IsInRole("Admin") is true;

    public static async Task SignInUserAsync(HttpContext httpContext, AppUser user, bool remember)
    {
        var now = DateTimeOffset.UtcNow;
        var absExp = remember ? now.AddDays(7) : now.AddHours(12);

        var claims = new List<Claim>
        {
            new(ClaimTypes.Name, user.Username),
            new(ClaimUserId, user.Id.ToString()),
            new(ClaimSessionVer, user.SessionVersion.ToString()),
            new(ClaimAbsExp, absExp.ToUnixTimeSeconds().ToString()),
        };
        if (user.IsAdmin)
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        var props = new AuthenticationProperties
        {
            IsPersistent = remember,
            AllowRefresh = !remember,
            ExpiresUtc = absExp,
        };

        await httpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal, props);
    }

    public static string GetClientIp(HttpContext ctx)
        => ctx.Connection.RemoteIpAddress?.ToString() ?? "127.0.0.1";

    public static string GetPublicOrigin(HttpContext ctx, PanelOptions options)
    {
        if (!string.IsNullOrEmpty(options.PublicOrigin))
            return options.PublicOrigin;
        if (!string.IsNullOrEmpty(options.SsoReturnOrigin))
            return options.SsoReturnOrigin;
        return $"{ctx.Request.Scheme}://{ctx.Request.Host}";
    }
}
