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

        await using var db = await dbFactory.CreateDbContextAsync(ctx.RequestAborted);
        var user = await db.Users.AsNoTracking()
            .Where(u => u.SubToken == token)
            .Select(u => new { u.Username, u.IsDisabled })
            .FirstOrDefaultAsync(ctx.RequestAborted);
        if (user?.IsDisabled is not false) return Results.NotFound();

        var (fname, contentType, ext) = kind switch
        {
            "clash" => ("merged.yaml", "text/yaml; charset=utf-8", "yaml"),
            "v2ray" => ("v2ray.txt", "text/plain; charset=utf-8", "txt"),
            "sr/rules" => ("shadowrocket_rules.conf", "text/plain; charset=utf-8", "conf"),
            _ => ("", "", ""),
        };
        if (string.IsNullOrEmpty(fname)) return Results.NotFound();

        string[] candidates;
        try
        {
            candidates =
            [
                Path.Combine(AuthService.ResolveUserDir(opts.PublishedUsersDir, user.Username), fname),
                Path.Combine(AuthService.ResolveUserDir(opts.UsersOutDir, user.Username), fname),
            ];
        }
        catch (UnauthorizedAccessException)
        {
            return Results.NotFound();
        }

        foreach (var path in candidates)
        {
            var fi = new FileInfo(path);
            if (!fi.Exists) continue;

            var etag = $"\"{fi.Length:x}-{fi.LastWriteTimeUtc.Ticks:x}\"";
            if (ctx.Request.Headers.IfNoneMatch == etag)
                return Results.StatusCode(StatusCodes.Status304NotModified);

            ctx.Response.Headers.CacheControl = "no-store, private";
            ctx.Response.Headers.ETag = etag;
            ctx.Response.Headers["profile-update-interval"] = "6";
            return Results.File(path, contentType, fileDownloadName: $"{user.Username}.{ext}", enableRangeProcessing: true);
        }

        return Results.NotFound();
    }
}
