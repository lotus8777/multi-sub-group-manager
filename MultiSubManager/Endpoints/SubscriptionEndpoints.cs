using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;
using MultiSubManager.Services;

namespace MultiSubManager.Endpoints;

public static class SubscriptionEndpoints
{
    public static void MapSubscriptionEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/sub/{token}/clash", (string token, IDbContextFactory<AppDbContext> dbFactory, PanelOptions opts, HttpContext ctx)
            => ServeSubAsync(token, "clash", dbFactory, opts, ctx)).AllowAnonymous();

        app.MapGet("/sub/{token}/v2ray", (string token, IDbContextFactory<AppDbContext> dbFactory, PanelOptions opts, HttpContext ctx)
            => ServeSubAsync(token, "v2ray", dbFactory, opts, ctx)).AllowAnonymous();

        app.MapGet("/sub/{token}/sr/rules", (string token, IDbContextFactory<AppDbContext> dbFactory, PanelOptions opts, HttpContext ctx)
            => ServeSubAsync(token, "sr/rules", dbFactory, opts, ctx)).AllowAnonymous();
    }

    private static async Task<IResult> ServeSubAsync(
        string token,
        string kind,
        IDbContextFactory<AppDbContext> dbFactory,
        PanelOptions opts,
        HttpContext ctx)
    {
        if (string.IsNullOrWhiteSpace(token)) return Results.NotFound();

        await using var db = await dbFactory.CreateDbContextAsync();
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.SubToken == token);
        if (user is null || user.IsDisabled) return Results.NotFound();

        var (fname, contentType, ext) = kind switch
        {
            "clash" => ("merged.yaml", "text/yaml; charset=utf-8", "yaml"),
            "v2ray" => ("v2ray.txt", "text/plain; charset=utf-8", "txt"),
            "sr/rules" => ("shadowrocket_rules.conf", "text/plain; charset=utf-8", "conf"),
            _ => ("", "", ""),
        };
        if (string.IsNullOrEmpty(fname)) return Results.NotFound();

        var candidates = new[]
        {
            Path.Combine(opts.PublishedUsersDir, user.Username, fname),
            Path.Combine(opts.UsersOutDir, user.Username, fname),
        };

        foreach (var path in candidates)
        {
            if (!File.Exists(path)) continue;
            var data = await File.ReadAllBytesAsync(path);
            ctx.Response.Headers.CacheControl = "no-store, private";
            ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"{user.Username}.{ext}\"";
            ctx.Response.Headers["profile-update-interval"] = "6";
            return Results.Bytes(data, contentType);
        }

        return Results.NotFound();
    }
}
