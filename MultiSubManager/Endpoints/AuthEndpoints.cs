using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;
using MultiSubManager.Services;

namespace MultiSubManager.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/captcha", async (CaptchaService captcha, PanelOptions opts, HttpContext ctx) =>
        {
            var (code, cookieVal) = await captcha.GenerateAsync();
            var svg = captcha.RenderSvg(code);
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Cookies.Append("cap", cookieVal, new CookieOptions
            {
                Path = string.IsNullOrEmpty(opts.PathPrefix) ? "/" : opts.PathPrefix,
                HttpOnly = true,
                Secure = ctx.Request.IsHttps,
                SameSite = SameSiteMode.Strict,
                MaxAge = TimeSpan.FromMinutes(5),
            });
            return Results.Bytes(svg, "image/svg+xml");
        }).AllowAnonymous();

        app.MapPost("/auth/setup", async (HttpContext ctx, AuthService auth, PanelOptions opts, Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery) =>
        {
            if (!await auth.IsSetupRequiredAsync())
                return Results.Redirect(opts.Url("/login"));

            try { await antiforgery.ValidateRequestAsync(ctx); }
            catch (Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException)
            {
                return Results.Redirect(opts.Url("/setup") + "?err=" + Uri.EscapeDataString("请求已过期，请刷新页面重试"));
            }

            var form = await ctx.Request.ReadFormAsync();
            var username = form["username"].ToString().Trim();
            var password = form["password"].ToString();
            var password2 = form["password2"].ToString();
            var email = form["email"].ToString().Trim();

            if (password != password2)
                return Results.Redirect(opts.Url("/setup") + "?err=" + Uri.EscapeDataString("两次输入的密码不一致"));

            var (ok, err, admin) = await auth.CreateFirstAdminAsync(username, password, string.IsNullOrEmpty(email) ? null : email);
            if (!ok || admin is null)
                return Results.Redirect(opts.Url("/setup") + "?err=" + Uri.EscapeDataString(err));

            await UserContextHelper.SignInUserAsync(ctx, admin, remember: false);
            return Results.Redirect(opts.Url("/subs"));
        }).AllowAnonymous().DisableAntiforgery();

        app.MapPost("/auth/login", async (HttpContext ctx, AuthService auth, CaptchaService captcha, PanelOptions opts, Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery) =>
        {
            try { await antiforgery.ValidateRequestAsync(ctx); }
            catch (Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException)
            {
                return Results.Redirect(opts.Url("/login") + "?err=" + Uri.EscapeDataString("请求已过期，请刷新页面重试"));
            }

            var form = await ctx.Request.ReadFormAsync();
            var capCookie = ctx.Request.Cookies["cap"];
            var capAnswer = form["captcha"].ToString();
            var username = form["username"].ToString();
            var password = form["password"].ToString();
            var remember = form["remember"].ToString() is "1" or "on" or "true";
            var ip = UserContextHelper.GetClientIp(ctx);

            if (!await captcha.VerifyAndConsumeAsync(capCookie, capAnswer))
            {
                await auth.RecordRateFailAsync($"captcha:{ip}", limit: 15, lockSeconds: 900);
                return Results.Redirect(opts.Url("/login") + "?err=" + Uri.EscapeDataString("验证码不正确"));
            }

            var (ok, _, err, user) = await auth.LoginAsync(username, password, ip);
            if (!ok || user is null)
            {
                return Results.Redirect(opts.Url("/login") + "?err=" + Uri.EscapeDataString(err));
            }

            await UserContextHelper.SignInUserAsync(ctx, user, remember);
            return Results.Redirect(opts.Url("/subs"));
        }).AllowAnonymous().DisableAntiforgery();

        app.MapPost("/auth/register", async (HttpContext ctx, AuthService auth, CaptchaService captcha, EmailService emailSvc, PanelOptions opts) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var capCookie = ctx.Request.Cookies["cap"];
            var capAnswer = form["captcha"].ToString();
            var username = form["username"].ToString();
            var password = form["password"].ToString();
            var password2 = form["password2"].ToString();
            var email = form["email"].ToString();
            var regCode = form["reg_code"].ToString();
            var ip = UserContextHelper.GetClientIp(ctx);

            if (!await captcha.VerifyAndConsumeAsync(capCookie, capAnswer))
            {
                await auth.RecordRateFailAsync($"reg:{ip}");
                return Results.Redirect(opts.Url("/register") + "?err=" + Uri.EscapeDataString("验证码不正确"));
            }

            var mailConfigured = await emailSvc.IsConfiguredAsync();
            var (ok, _, err, user) = await auth.RegisterAsync(username, password, password2, email, regCode, ip, mailConfigured);
            if (!ok || user is null)
                return Results.Redirect(opts.Url("/register") + "?err=" + Uri.EscapeDataString(err));

            string msg;
            if (mailConfigured && !string.IsNullOrEmpty(user.Email))
            {
                await emailSvc.SendVerifyEmailAsync(user.Id, user.Username, user.Email, UserContextHelper.GetPublicOrigin(ctx, opts));
                msg = "注册成功，验证邮件已发送，请查收并点击链接完成验证";
            }
            else
            {
                msg = "注册成功，请登录";
            }

            return Results.Redirect(opts.Url("/login") + "?ok=" + Uri.EscapeDataString(msg));
        }).AllowAnonymous().DisableAntiforgery();

        app.MapPost("/auth/logout", async (HttpContext ctx, AuthService auth, PanelOptions opts, IHttpClientFactory httpClientFactory) =>
        {
            var uid = ctx.User.GetUserId();
            if (uid > 0)
                await auth.BumpSessionVersionAsync(uid);
            await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

            if (opts.SsoEnabled)
            {
                if (ctx.Request.Cookies.TryGetValue(opts.SsoCookieName, out var ssoCookieVal) && !string.IsNullOrWhiteSpace(ssoCookieVal))
                {
                    try
                    {
                        var logoutUrl = opts.AuthVerifyUrl.Replace("/api/internal/verify", "/api/logout", StringComparison.Ordinal);
                        var client = httpClientFactory.CreateClient(SsoAuthDefaults.Scheme);
                        using var req = new HttpRequestMessage(HttpMethod.Post, logoutUrl)
                        {
                            Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json"),
                        };
                        req.Headers.TryAddWithoutValidation("Cookie", $"{opts.SsoCookieName}={ssoCookieVal}");
                        req.Headers.TryAddWithoutValidation("User-Agent", "sub-manager/1.0");
                        using var _ = await client.SendAsync(req, ctx.RequestAborted);
                    }
                    catch { }
                }

                SsoAuthenticationHandler.ClearSsoCookieIfPresent(opts, ctx, force: true);
                return Results.Redirect(SsoAuthenticationHandler.BuildSsoRedirectUrl(opts, ctx, "/login", opts.Url("/")));
            }

            return Results.Redirect(opts.Url("/login"));
        }).DisableAntiforgery();

        app.MapPost("/auth/forgot", async (HttpContext ctx, IDbContextFactory<AppDbContext> dbFactory, CaptchaService captcha, EmailService emailSvc, PanelOptions opts) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var capCookie = ctx.Request.Cookies["cap"];
            var capAnswer = form["captcha"].ToString();
            var account = form["account"].ToString().Trim();
            var ip = UserContextHelper.GetClientIp(ctx);

            if (!await captcha.VerifyAndConsumeAsync(capCookie, capAnswer))
                return Results.Redirect(opts.Url("/forgot") + "?err=" + Uri.EscapeDataString("验证码不正确"));

            if (!emailSvc.CheckMailRate($"forgot-ip:{ip}", $"forgot-acct:{account.ToLowerInvariant()}"))
                return Results.Redirect(opts.Url("/forgot") + "?err=" + Uri.EscapeDataString("请求太频繁，请稍后再试"));

            await using var db = await dbFactory.CreateDbContextAsync();
            var user = account.Contains('@')
                ? await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Email == account)
                : await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == account);

            if (user is not null && !string.IsNullOrEmpty(user.Email) && user.EmailVerified && await emailSvc.IsConfiguredAsync())
                await emailSvc.SendResetEmailAsync(user.Id, user.Username, user.Email, UserContextHelper.GetPublicOrigin(ctx, opts));

            return Results.Redirect(opts.Url("/forgot") + "?ok=" + Uri.EscapeDataString("如果该账号存在且绑定了已验证的邮箱，重置链接已发送，请查收（30 分钟内有效）"));
        }).AllowAnonymous().DisableAntiforgery();

        app.MapPost("/auth/resend-verify", async (HttpContext ctx, IDbContextFactory<AppDbContext> dbFactory, CaptchaService captcha, EmailService emailSvc, PanelOptions opts) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var capCookie = ctx.Request.Cookies["cap"];
            var capAnswer = form["captcha"].ToString();
            var account = form["account"].ToString().Trim();
            var ip = UserContextHelper.GetClientIp(ctx);

            if (!await captcha.VerifyAndConsumeAsync(capCookie, capAnswer))
                return Results.Redirect(opts.Url("/resend-verify") + "?err=" + Uri.EscapeDataString("验证码不正确"));

            if (!emailSvc.CheckMailRate($"resend-ip:{ip}", $"resend-acct:{account.ToLowerInvariant()}"))
                return Results.Redirect(opts.Url("/resend-verify") + "?err=" + Uri.EscapeDataString("请求太频繁，请稍后再试"));

            await using var db = await dbFactory.CreateDbContextAsync();
            var user = account.Contains('@')
                ? await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Email == account)
                : await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == account);

            if (user is not null && !string.IsNullOrEmpty(user.Email) && !user.EmailVerified && await emailSvc.IsConfiguredAsync())
                await emailSvc.SendVerifyEmailAsync(user.Id, user.Username, user.Email, UserContextHelper.GetPublicOrigin(ctx, opts));

            return Results.Redirect(opts.Url("/resend-verify") + "?ok=" + Uri.EscapeDataString("如果该账号存在且邮箱未验证，验证邮件已发送，请查收"));
        }).AllowAnonymous().DisableAntiforgery();

        app.MapPost("/auth/verify-email", async (HttpContext ctx, IDbContextFactory<AppDbContext> dbFactory, EmailService emailSvc, PanelOptions opts) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var token = form["token"].ToString();
            var got = await emailSvc.ConsumeMailTokenAsync("verify", token);
            if (got is null)
                return Results.Redirect(opts.Url("/verify-email") + "?err=" + Uri.EscapeDataString("验证链接无效或已过期，请登录后重新绑定邮箱"));

            await using var db = await dbFactory.CreateDbContextAsync();
            var conflict = await db.Users.AsNoTracking()
                .AnyAsync(u => u.Email == got.Value.Email && u.Id != got.Value.UserId);
            if (conflict)
                return Results.Redirect(opts.Url("/verify-email") + "?err=" + Uri.EscapeDataString("该邮箱已被其他账号绑定"));

            await db.Users.Where(u => u.Id == got.Value.UserId).ExecuteUpdateAsync(s => s
                .SetProperty(u => u.Email, got.Value.Email)
                .SetProperty(u => u.EmailVerified, true));

            return Results.Redirect(opts.Url("/verify-email") + "?ok=" + Uri.EscapeDataString("邮箱验证成功，现在可以用邮箱找回密码了"));
        }).AllowAnonymous().DisableAntiforgery();

        app.MapPost("/auth/reset", async (HttpContext ctx, AuthService auth, EmailService emailSvc, PanelOptions opts) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var token = form["token"].ToString();
            var pw = form["password"].ToString();
            var pw2 = form["password2"].ToString();

            var peek = await emailSvc.PeekMailTokenAsync("reset", token);
            if (peek is null)
                return Results.Redirect(opts.Url("/reset") + "?err=" + Uri.EscapeDataString("链接无效或已过期，请重新申请"));
            if (pw.Length < 8)
                return Results.Redirect(opts.Url("/reset") + $"?token={Uri.EscapeDataString(token)}&err=" + Uri.EscapeDataString("新密码至少 8 位"));
            if (pw != pw2)
                return Results.Redirect(opts.Url("/reset") + $"?token={Uri.EscapeDataString(token)}&err=" + Uri.EscapeDataString("两次输入的新密码不一致"));

            var got = await emailSvc.ConsumeMailTokenAsync("reset", token);
            if (got is null)
                return Results.Redirect(opts.Url("/reset") + "?err=" + Uri.EscapeDataString("链接无效或已过期，请重新申请"));

            await auth.ResetPasswordByIdAsync(got.Value.UserId, pw);
            return Results.Redirect(opts.Url("/login") + "?ok=" + Uri.EscapeDataString("密码已重置，请登录"));
        }).AllowAnonymous().DisableAntiforgery();
    }
}
