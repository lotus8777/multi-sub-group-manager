using MultiSubManager.Services;

namespace MultiSubManager.Endpoints;

public static class RegCodeApiEndpoints
{
    public sealed record AddRegCodeRequest(string? code, int? max_uses, string? note);
    public sealed record UpdateRegCodeRequest(string? code, int? max_uses, string? note);
    public sealed record ToggleRegCodeRequest(string? code, bool enabled);
    public sealed record DeleteRegCodeRequest(string? code);

    public static void MapRegCodeApiEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/reg_codes")
            .RequireAuthorization("AdminOnly");

        group.MapGet("", async (PanelDataService data) =>
        {
            var codes = await data.GetRegCodesAsync();
            return Results.Ok(new
            {
                codes = codes.Select(c => new
                {
                    code = c.Code,
                    max_uses = c.MaxUses,
                    used = c.UsedCount,
                    enabled = c.Enabled,
                    note = c.Note,
                    created = c.CreatedAt.ToString("O"),
                }),
            });
        });

        group.MapPost("/add", async (AddRegCodeRequest req, HttpContext ctx, PanelDataService data) =>
        {
            var (ok, err, code) = await data.AddRegCodeAsync(req.code, req.max_uses ?? 0, req.note, ctx.User.GetUsername());
            return ok ? Results.Ok(new { ok = true, code }) : Results.BadRequest(new { error = err });
        }).DisableAntiforgery();

        group.MapPost("/update", async (UpdateRegCodeRequest req, HttpContext ctx, PanelDataService data) =>
        {
            if (string.IsNullOrWhiteSpace(req.code))
                return Results.NotFound(new { error = "注册码不存在" });
            var (ok, err) = await data.UpdateRegCodeAsync(req.code.Trim(), req.max_uses ?? 0, req.note, ctx.User.GetUsername());
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = err });
        }).DisableAntiforgery();

        group.MapPost("/toggle", async (ToggleRegCodeRequest req, HttpContext ctx, PanelDataService data) =>
        {
            if (string.IsNullOrWhiteSpace(req.code))
                return Results.BadRequest(new { error = "缺少注册码" });
            var (ok, err) = await data.ToggleRegCodeAsync(req.code.Trim(), req.enabled, ctx.User.GetUsername());
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = err });
        }).DisableAntiforgery();

        group.MapPost("/delete", async (DeleteRegCodeRequest req, HttpContext ctx, PanelDataService data) =>
        {
            if (string.IsNullOrWhiteSpace(req.code))
                return Results.BadRequest(new { error = "缺少注册码" });
            var (ok, err) = await data.DeleteRegCodeAsync(req.code.Trim(), ctx.User.GetUsername());
            return ok ? Results.Ok(new { ok = true }) : Results.NotFound(new { error = err });
        }).DisableAntiforgery();
    }
}
