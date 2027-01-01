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
        await db.Database.ExecuteSqlRawAsync("PRAGMA journal_mode=WAL;", ct);
        await ApplyIdempotentSchemaPatchesAsync(db, ct);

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

    private static async Task ApplyIdempotentSchemaPatchesAsync(AppDbContext db, CancellationToken ct)
    {
        var conn = db.Database.GetDbConnection();
        if (conn.State != System.Data.ConnectionState.Open)
            await conn.OpenAsync(ct);

        var hasSsoSubject = false;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "PRAGMA table_info('Users');";
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                if (string.Equals(reader.GetString(1), "SsoSubject", StringComparison.OrdinalIgnoreCase))
                {
                    hasSsoSubject = true;
                    break;
                }
            }
        }

        if (!hasSsoSubject)
            await db.Database.ExecuteSqlRawAsync("ALTER TABLE Users ADD COLUMN SsoSubject TEXT NULL;", ct);

        await db.Database.ExecuteSqlRawAsync("CREATE UNIQUE INDEX IF NOT EXISTS IX_Users_SsoSubject ON Users (SsoSubject);", ct);
        await db.Database.ExecuteSqlRawAsync("CREATE INDEX IF NOT EXISTS IX_CustomRules_OwnerId_SortOrder ON CustomRules (OwnerId, SortOrder);", ct);
        await db.Database.ExecuteSqlRawAsync("CREATE INDEX IF NOT EXISTS IX_MailTokens_ExpiresAt ON MailTokens (ExpiresAt);", ct);
        await db.Database.ExecuteSqlRawAsync("CREATE INDEX IF NOT EXISTS IX_BuildLogs_OwnerId_Id ON BuildLogs (OwnerId, Id);", ct);
    }
}
