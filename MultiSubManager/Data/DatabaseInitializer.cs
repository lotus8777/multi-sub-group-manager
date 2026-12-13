using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data.Entities;
using MultiSubManager.Services;

namespace MultiSubManager.Data;

public sealed class DatabaseInitializer(
    IDbContextFactory<AppDbContext> dbFactory,
    PanelOptions options,
    AuthService authService,
    ILogger<DatabaseInitializer> logger)
{
    public async Task InitializeAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(options.DataDir);
        Directory.CreateDirectory(options.SubsDir);
        Directory.CreateDirectory(options.RulesDir);
        Directory.CreateDirectory(options.UsersOutDir);
        Directory.CreateDirectory(options.PublishedUsersDir);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.Database.EnsureCreatedAsync(ct);

        await EnsureDefaultConfigAsync(db, ct);
        await SeedBuiltinRulesAsync(db, ct);

        if (!await db.Users.AnyAsync(ct))
        {
            var envPw = Environment.GetEnvironmentVariable("PANEL_PASSWORD");
            if (!string.IsNullOrEmpty(envPw) && envPw.Length >= 8)
            {
                var envUser = (Environment.GetEnvironmentVariable("PANEL_ADMIN_USER") ?? "admin").Trim();
                if (string.IsNullOrEmpty(envUser)) envUser = "admin";
                var envEmail = (Environment.GetEnvironmentVariable("PANEL_ADMIN_EMAIL") ?? "").Trim();
                var (ok, err, _) = await authService.CreateFirstAdminAsync(
                    envUser, envPw, string.IsNullOrEmpty(envEmail) ? null : envEmail, ct);
                if (ok)
                    logger.LogInformation("Created initial admin user '{Username}' from PANEL_PASSWORD.", envUser);
                else
                    logger.LogWarning("Failed to create initial admin user from PANEL_PASSWORD: {Error}", err);
            }
        }
        else
        {
            var admin = await db.Users.OrderByDescending(u => u.IsAdmin).ThenBy(u => u.Id).FirstOrDefaultAsync(ct);
            if (admin is not null)
                await AuthService.SeedPublicGroupsForAdminAsync(db, admin.Id, ct);
        }
    }

    private static async Task EnsureDefaultConfigAsync(AppDbContext db, CancellationToken ct)
    {
        var defaults = new Dictionary<string, string>
        {
            ["session_secret"] = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)),
            ["domain"] = "example.com",
            ["google_first_node"] = "",
            ["trusted_proxies"] = "",
        };

        var existing = await db.SystemConfigs.Select(c => c.Key).ToListAsync(ct);
        var existingSet = existing.ToHashSet(StringComparer.Ordinal);
        var added = false;
        foreach (var (k, v) in defaults)
        {
            if (!existingSet.Contains(k))
            {
                db.SystemConfigs.Add(new SystemConfig { Key = k, Value = v });
                added = true;
            }
        }
        if (added) await db.SaveChangesAsync(ct);
    }

    private static async Task SeedBuiltinRulesAsync(AppDbContext db, CancellationToken ct)
    {
        var existing = await db.BuiltinRules.ToDictionaryAsync(r => r.Key, StringComparer.Ordinal, ct);
        var validKeys = RuleCatalog.OverridableKeys;

        foreach (var (key, row) in existing)
        {
            if (!validKeys.Contains(key))
                db.BuiltinRules.Remove(row);
        }

        for (var i = 0; i < RuleCatalog.OverridableRules.Length; i++)
        {
            var def = RuleCatalog.OverridableRules[i];
            if (existing.TryGetValue(def.Key, out var row))
            {
                row.Label = def.Label;
                row.Match = def.Match;
                row.SortOrder = i;
                if (string.IsNullOrEmpty(row.DefaultTarget))
                    row.DefaultTarget = def.DefaultTarget;
            }
            else
            {
                db.BuiltinRules.Add(new BuiltinRule
                {
                    Key = def.Key,
                    Label = def.Label,
                    Match = def.Match,
                    DefaultTarget = def.DefaultTarget,
                    SortOrder = i,
                });
            }
        }
        await db.SaveChangesAsync(ct);
    }
}
