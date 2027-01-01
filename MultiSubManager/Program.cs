using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Components;
using MultiSubManager.Data;
using MultiSubManager.Endpoints;
using MultiSubManager.Services;

var builder = WebApplication.CreateBuilder(args);

var panelOptions = new PanelOptions(builder.Configuration, builder.Environment);
builder.Services.AddSingleton(panelOptions);
builder.Services.AddSingleton<SqlitePragmaInterceptor>();

builder.Services.AddDbContextFactory<AppDbContext>((sp, opts) =>
{
    opts.UseSqlite($"Data Source={panelOptions.DbPath}")
        .AddInterceptors(sp.GetRequiredService<SqlitePragmaInterceptor>());
});

builder.Services.AddSingleton<QrCodeService>();
builder.Services.AddSingleton<CaptchaService>();
builder.Services.AddSingleton<SafeHttpFetcher>();
builder.Services.AddSingleton<EmailService>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<UpstreamNodeService>();
builder.Services.AddSingleton<ConfigBuilderService>();
builder.Services.AddSingleton<PanelDataService>();
builder.Services.AddSingleton<DatabaseInitializer>();
builder.Services.AddHostedService<AutoBuildBackgroundService>();

builder.Services.AddScoped<ThemeService>();
builder.Services.AddScoped<ToastService>();
builder.Services.AddScoped<I18nService>();

builder.Services.AddHttpClient(SsoAuthDefaults.Scheme, c => c.Timeout = TimeSpan.FromSeconds(2))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { UseCookies = false });

var authBuilder = builder.Services.AddAuthentication(opts =>
{
    var scheme = panelOptions.SsoEnabled
        ? SsoAuthDefaults.Scheme
        : CookieAuthenticationDefaults.AuthenticationScheme;
    opts.DefaultAuthenticateScheme = scheme;
    opts.DefaultChallengeScheme = scheme;
    opts.DefaultScheme = scheme;
});

if (panelOptions.SsoEnabled)
{
    authBuilder.AddScheme<AuthenticationSchemeOptions, SsoAuthenticationHandler>(SsoAuthDefaults.Scheme, null);
}

authBuilder.AddCookie(opts =>
    {
        opts.Cookie.Name = "adm_sess";
        opts.Cookie.HttpOnly = true;
        opts.Cookie.SameSite = SameSiteMode.Strict;
        opts.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
        opts.Cookie.Path = string.IsNullOrEmpty(panelOptions.PathPrefix) ? "/" : panelOptions.PathPrefix;
        opts.LoginPath = "/login";
        opts.AccessDeniedPath = "/subs";
        opts.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        opts.SlidingExpiration = true;
        opts.Events = new CookieAuthenticationEvents
        {
            OnValidatePrincipal = async ctx =>
            {
                var uid = ctx.Principal.GetUserId();
                var sverStr = ctx.Principal?.FindFirst(UserContextHelper.ClaimSessionVer)?.Value;
                var absExpStr = ctx.Principal?.FindFirst(UserContextHelper.ClaimAbsExp)?.Value;

                if (uid <= 0 || !int.TryParse(sverStr, out var sver) || !long.TryParse(absExpStr, out var absExp))
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    return;
                }

                if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() > absExp)
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                    return;
                }

                var dbFactory = ctx.HttpContext.RequestServices.GetRequiredService<IDbContextFactory<AppDbContext>>();
                await using var db = await dbFactory.CreateDbContextAsync();
                var user = await db.Users.AsNoTracking()
                    .Where(u => u.Id == uid)
                    .Select(u => new { u.IsDisabled, u.SessionVersion })
                    .FirstOrDefaultAsync();

                if (user?.IsDisabled is not false || user.SessionVersion != sver)
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                }
            },
        };
    });

builder.Services.AddAuthorizationBuilder().AddPolicy("AdminOnly", p => p.RequireRole("Admin"));

builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<Microsoft.AspNetCore.Components.Authorization.AuthenticationStateProvider, RevalidatingPanelAuthStateProvider>();
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

var app = builder.Build();

// Initialize SQLite database & seed data
using (var scope = app.Services.CreateScope())
{
    var init = scope.ServiceProvider.GetRequiredService<DatabaseInitializer>();
    await init.InitializeAsync();
}

// Optional CLI migration mode: --migrate-from <legacy-panel.db> [--source-root <dir>] [--force-overwrite]
var migrateIdx = Array.IndexOf(args, "--migrate-from");
if (migrateIdx >= 0)
{
    if (migrateIdx + 1 >= args.Length || string.IsNullOrWhiteSpace(args[migrateIdx + 1]))
    {
        Console.Error.WriteLine("Missing path after --migrate-from");
        Environment.ExitCode = 1;
        return;
    }

    var legacyPath = args[migrateIdx + 1];
    string? sourceRoot = null;
    var rootIdx = Array.IndexOf(args, "--source-root");
    if (rootIdx >= 0 && rootIdx + 1 < args.Length)
        sourceRoot = args[rootIdx + 1];
    var forceOverwrite = Array.IndexOf(args, "--force-overwrite") >= 0;

    try
    {
        var dbFactory = app.Services.GetRequiredService<IDbContextFactory<AppDbContext>>();
        var report = await LegacyDbMigrator.MigrateAsync(legacyPath, dbFactory, panelOptions, sourceRoot, forceOverwrite);
        Console.WriteLine($"Migration succeeded into {panelOptions.DbPath}:");
        Console.WriteLine($"  SystemConfigs={report.SystemConfigs}, Users={report.Users}, Sources={report.SubscriptionSources}, PersonalNodes={report.PersonalNodes}");
        Console.WriteLine($"  NodeOverrides={report.NodeOverrides}, PolicyGroups={report.PolicyGroups}, BuiltinRules={report.BuiltinRules}, RuleOverrides={report.RuleOverrides}");
        Console.WriteLine($"  CustomRules={report.CustomRules}, RegCodes={report.RegistrationCodes}, MailTokens={report.MailTokens}, AuditLogs={report.AuditLogs}, BuildLogs={report.BuildLogs}");
        return;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Migration failed: {ex.Message}");
        Environment.ExitCode = 1;
        return;
    }
}

// Configure ForwardedHeaders from DB + environment trusted_proxies
{
    var fwdOpts = new ForwardedHeadersOptions
    {
        ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
    };
    fwdOpts.KnownProxies.Clear();
    fwdOpts.KnownIPNetworks.Clear();
    var dbFactory = app.Services.GetRequiredService<IDbContextFactory<AppDbContext>>();
    await using var db = await dbFactory.CreateDbContextAsync();
    var dbTrusted = await db.SystemConfigs.AsNoTracking()
        .Where(c => c.Key == "trusted_proxies").Select(c => c.Value).FirstOrDefaultAsync();
    foreach (var ip in PanelOptions.ParseTrustedProxyIps(dbTrusted, panelOptions.EnvTrustedProxies))
        fwdOpts.KnownProxies.Add(ip);
    app.UseForwardedHeaders(fwdOpts);
}

if (!string.IsNullOrEmpty(panelOptions.PathPrefix))
{
    app.UsePathBase(panelOptions.PathPrefix);
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}

app.Use(async (ctx, next) =>
{
    ctx.Response.Headers.XContentTypeOptions = "nosniff";
    ctx.Response.Headers.XFrameOptions = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    await next();
});

app.UseStaticFiles();
app.UseAuthentication();

if (panelOptions.SsoEnabled)
{
    app.Use(async (ctx, next) =>
    {
        var p = ctx.Request.Path.Value ?? "";
        if (p.Equals("/login", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/setup", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/register", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/forgot", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/reset", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/resend-verify", StringComparison.OrdinalIgnoreCase))
        {
            var route = p.Equals("/register", StringComparison.OrdinalIgnoreCase)
                ? "/register"
                : (p.Equals("/forgot", StringComparison.OrdinalIgnoreCase) || p.Equals("/reset", StringComparison.OrdinalIgnoreCase)
                    ? "/reset"
                    : "/login");
            SsoAuthenticationHandler.ClearSsoCookieIfPresent(panelOptions, ctx);
            ctx.Response.Redirect(SsoAuthenticationHandler.BuildSsoRedirectUrl(panelOptions, ctx, route, panelOptions.Url("/")));
            return;
        }

        if (p.Equals("/users", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/regcodes", StringComparison.OrdinalIgnoreCase)
            || p.Equals("/account", StringComparison.OrdinalIgnoreCase))
        {
            if (ctx.User.Identity?.IsAuthenticated is not true)
            {
                await ctx.ChallengeAsync(SsoAuthDefaults.Scheme);
                return;
            }
            var dest = p.Equals("/users", StringComparison.OrdinalIgnoreCase)
                ? $"{panelOptions.AuthPublicUrl}/admin/users"
                : (p.Equals("/regcodes", StringComparison.OrdinalIgnoreCase)
                    ? $"{panelOptions.AuthPublicUrl}/admin/invites"
                    : $"{panelOptions.AuthPublicUrl}/");
            ctx.Response.Redirect(dest);
            return;
        }

        await next();
    });
}

app.UseAuthorization();
app.UseAntiforgery();

app.MapStaticAssets();
app.MapSubscriptionEndpoints();
app.MapAuthEndpoints();
app.MapRegCodeApiEndpoints();

app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();
