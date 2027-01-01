using System.Security.Claims;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;

namespace MultiSubManager.Services;

/// <summary>
/// Periodically revalidates active Blazor Server circuits against SQLite so disabled users
/// or users whose SessionVersion was bumped (logout / password change) are signed out promptly.
/// </summary>
public sealed class RevalidatingPanelAuthStateProvider(
    ILoggerFactory loggerFactory,
    IDbContextFactory<AppDbContext> dbFactory)
    : RevalidatingServerAuthenticationStateProvider(loggerFactory)
{
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(5);

    protected override async Task<bool> ValidateAuthenticationStateAsync(
        AuthenticationState authenticationState, CancellationToken cancellationToken)
    {
        var principal = authenticationState.User;
        if (principal.Identity?.IsAuthenticated is not true)
            return false;

        var uid = principal.GetUserId();
        var sverStr = principal.FindFirst(UserContextHelper.ClaimSessionVer)?.Value;
        var absExpStr = principal.FindFirst(UserContextHelper.ClaimAbsExp)?.Value;

        if (uid <= 0 || !int.TryParse(sverStr, out var sver))
            return false;

        if (long.TryParse(absExpStr, out var absExp) && DateTimeOffset.UtcNow.ToUnixTimeSeconds() > absExp)
            return false;

        await using var db = await dbFactory.CreateDbContextAsync(cancellationToken);
        var user = await db.Users.AsNoTracking()
            .Where(u => u.Id == uid)
            .Select(u => new { u.IsDisabled, u.SessionVersion })
            .FirstOrDefaultAsync(cancellationToken);

        return user?.IsDisabled is false && user.SessionVersion == sver;
    }
}
