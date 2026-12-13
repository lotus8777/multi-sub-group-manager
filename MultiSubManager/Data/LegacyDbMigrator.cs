using System.Globalization;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data.Entities;
using MultiSubManager.Services;

namespace MultiSubManager.Data;

public sealed record MigrationReport(
    int SystemConfigs,
    int Users,
    int SubscriptionSources,
    int PersonalNodes,
    int NodeOverrides,
    int PolicyGroups,
    int BuiltinRules,
    int RuleOverrides,
    int CustomRules,
    int RegistrationCodes,
    int MailTokens,
    int AuditLogs,
    int BuildLogs);

public static class LegacyDbMigrator
{
    public static async Task<MigrationReport> MigrateAsync(
        string legacyDbPath,
        IDbContextFactory<AppDbContext> dbFactory,
        PanelOptions options,
        string? sourceRoot = null,
        bool forceOverwrite = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(legacyDbPath) || !File.Exists(legacyDbPath))
            throw new FileNotFoundException($"Legacy database not found: {legacyDbPath}", legacyDbPath);

        var connStr = new SqliteConnectionStringBuilder
        {
            DataSource = legacyDbPath,
            Mode = SqliteOpenMode.ReadOnly,
        }.ToString();

        await using var src = new SqliteConnection(connStr);
        await src.OpenAsync(ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.Users.AnyAsync(ct))
        {
            if (!forceOverwrite)
                throw new InvalidOperationException("Target database already contains users. Pass --force-overwrite to replace existing data.");

            await db.AuditLogs.ExecuteDeleteAsync(ct);
            await db.BuildLogs.ExecuteDeleteAsync(ct);
            await db.RateLimitEntries.ExecuteDeleteAsync(ct);
            await db.MailTokens.ExecuteDeleteAsync(ct);
            await db.RegistrationCodes.ExecuteDeleteAsync(ct);
            await db.CustomRules.ExecuteDeleteAsync(ct);
            await db.RuleOverrides.ExecuteDeleteAsync(ct);
            await db.BuiltinRules.ExecuteDeleteAsync(ct);
            await db.PolicyGroups.ExecuteDeleteAsync(ct);
            await db.NodeOverrides.ExecuteDeleteAsync(ct);
            await db.PersonalNodes.ExecuteDeleteAsync(ct);
            await db.SubscriptionSources.ExecuteDeleteAsync(ct);
            await db.Users.ExecuteDeleteAsync(ct);
            await db.SystemConfigs.ExecuteDeleteAsync(ct);
        }

        var tables = await GetTablesAsync(src, ct);
        await using var tx = await db.Database.BeginTransactionAsync(ct);

        // 1. config -> SystemConfigs
        var cfgCount = 0;
        if (tables.Contains("config"))
        {
            var existingCfgs = await db.SystemConfigs.ToDictionaryAsync(c => c.Key, StringComparer.Ordinal, ct);
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT key, value FROM config";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var key = GetString(r, 0);
                var val = GetString(r, 1);
                if (string.IsNullOrEmpty(key)) continue;
                if (existingCfgs.TryGetValue(key, out var entity))
                    entity.Value = val;
                else
                    db.SystemConfigs.Add(new SystemConfig { Key = key, Value = val });
                cfgCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 2. users -> Users
        var userMap = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var migratedUsers = new List<AppUser>();
        if (tables.Contains("users"))
        {
            var cols = await GetColumnsAsync(src, "users", ct);
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT username, pw_hash, created, sub_token, is_admin, email, email_verified, session_ver, disabled"
                + (cols.Contains("salt") ? ", salt" : ", NULL AS salt")
                + " FROM users ORDER BY is_admin DESC, username ASC";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var uname = GetString(r, 0).Trim();
                if (string.IsNullOrEmpty(uname)) continue;
                var emailRaw = GetNullableString(r, 5)?.Trim();
                var user = new AppUser
                {
                    Username = uname,
                    PasswordHash = GetString(r, 1),
                    CreatedAt = ParseDateTimeUtc(r, 2) ?? DateTime.UtcNow,
                    SubToken = GetString(r, 3),
                    IsAdmin = GetBool(r, 4),
                    Email = string.IsNullOrEmpty(emailRaw) ? null : emailRaw,
                    EmailVerified = GetBool(r, 6),
                    SessionVersion = Math.Max(1, GetInt(r, 7, 1)),
                    IsDisabled = GetBool(r, 8),
                    Salt = GetNullableString(r, 9),
                };
                db.Users.Add(user);
                migratedUsers.Add(user);
            }
            await db.SaveChangesAsync(ct);
            foreach (var u in migratedUsers)
                userMap[u.Username] = u.Id;
        }

        // 3. fetch_meta lookup -> merge into SubscriptionSources
        var fetchMeta = new Dictionary<(string Owner, string Sid), (DateTime? Time, int? Count, bool? Ok, string? Error, DateTime? LastOk, int? PrevCount)>();
        if (tables.Contains("fetch_meta"))
        {
            var cols = await GetColumnsAsync(src, "fetch_meta", ct);
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, sid, time, count, ok, error, last_ok_time"
                + (cols.Contains("prev_count") ? ", prev_count" : ", NULL AS prev_count")
                + " FROM fetch_meta";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                var sid = GetString(r, 1);
                fetchMeta[(owner, sid)] = (
                    ParseDateTimeUtc(r, 2),
                    GetNullableInt(r, 3),
                    GetNullableBool(r, 4),
                    GetNullableString(r, 5),
                    ParseDateTimeUtc(r, 6),
                    GetNullableInt(r, 7));
            }
        }

        // 4. sources -> SubscriptionSources
        var srcCount = 0;
        if (tables.Contains("sources"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, id, name, url, ai, insecure, enabled, pgroups, sort FROM sources ORDER BY sort, id";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                if (!userMap.TryGetValue(owner, out var ownerId)) continue;
                var sid = GetString(r, 1);
                fetchMeta.TryGetValue((owner, sid), out var meta);

                db.SubscriptionSources.Add(new SubscriptionSource
                {
                    OwnerId = ownerId,
                    SourceKey = sid,
                    Name = GetString(r, 2),
                    Url = GetString(r, 3),
                    Ai = GetBool(r, 4),
                    Insecure = GetBool(r, 5),
                    Enabled = GetBool(r, 6, true),
                    PolicyGroupsJson = GetNullableString(r, 7),
                    SortOrder = GetInt(r, 8),
                    LastFetchTime = meta.Time,
                    LastOkTime = meta.LastOk,
                    LastFetchOk = meta.Ok,
                    LastNodeCount = meta.Count,
                    PrevNodeCount = meta.PrevCount,
                    LastError = meta.Error,
                });
                srcCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 5. single_nodes -> PersonalNodes
        var pnodeCount = 0;
        if (tables.Contains("single_nodes"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, id, name, link, clash, enabled, groups_json, pgroups, region, created, sort FROM single_nodes ORDER BY sort, id";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                if (!userMap.TryGetValue(owner, out var ownerId)) continue;
                var clashJson = GetString(r, 4);
                var proxyDict = YamlJsonHelper.ParseJsonDict(clashJson);
                var proto = Convert.ToString(proxyDict.GetValueOrDefault("type"), CultureInfo.InvariantCulture) ?? "";
                var server = Convert.ToString(proxyDict.GetValueOrDefault("server"), CultureInfo.InvariantCulture) ?? "";
                _ = int.TryParse(Convert.ToString(proxyDict.GetValueOrDefault("port"), CultureInfo.InvariantCulture), out var port);

                db.PersonalNodes.Add(new PersonalNode
                {
                    OwnerId = ownerId,
                    NodeKey = GetString(r, 1),
                    Name = GetString(r, 2),
                    ShareLink = GetString(r, 3),
                    ClashProxyJson = string.IsNullOrWhiteSpace(clashJson) ? "{}" : clashJson,
                    Protocol = proto,
                    Server = server,
                    Port = port,
                    Region = GetString(r, 8),
                    Enabled = GetBool(r, 5, true),
                    PackGroupsJson = GetNullableString(r, 6),
                    PolicyGroupsJson = GetNullableString(r, 7),
                    CreatedAt = ParseDateTimeUtc(r, 9) ?? DateTime.UtcNow,
                    SortOrder = GetInt(r, 10),
                });
                pnodeCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 6. node_overrides -> NodeOverrides
        var overrideCount = 0;
        if (tables.Contains("node_overrides"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, id, enabled, groups_json, pgroups FROM node_overrides";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                if (!userMap.TryGetValue(owner, out var ownerId)) continue;
                db.NodeOverrides.Add(new NodeOverride
                {
                    OwnerId = ownerId,
                    NodeSignatureHash = GetString(r, 1),
                    Enabled = GetNullableBool(r, 2),
                    PackGroupsJson = GetNullableString(r, 3),
                    PolicyGroupsJson = GetNullableString(r, 4),
                });
                overrideCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 7. custom_groups -> PolicyGroups
        var groupCount = 0;
        if (tables.Contains("custom_groups"))
        {
            var cols = await GetColumnsAsync(src, "custom_groups", ct);
            var hasSortOrder = cols.Contains("sort_order");
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, name, type, interval, tolerance, url, sort, visibility, region, prefix, include_country, suffix, wide"
                + (hasSortOrder ? ", sort_order" : ", sort AS sort_order")
                + " FROM custom_groups";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                if (!userMap.TryGetValue(owner, out var ownerId)) continue;
                var sortLegacy = GetInt(r, 6);
                var sortOrder = GetInt(r, 13, sortLegacy);
                if (sortOrder == 0 && sortLegacy != 0) sortOrder = sortLegacy;

                db.PolicyGroups.Add(new PolicyGroup
                {
                    OwnerId = ownerId,
                    Name = GetString(r, 1),
                    Type = GetString(r, 2) is { Length: > 0 } t ? t : "select",
                    Interval = GetNullableInt(r, 3),
                    Tolerance = GetNullableInt(r, 4),
                    TestUrl = GetNullableString(r, 5),
                    Visibility = GetString(r, 7) is { Length: > 0 } v ? v : "private",
                    Region = GetString(r, 8),
                    PrefixJson = GetNullableString(r, 9),
                    IncludeCountry = GetString(r, 10),
                    SuffixJson = GetNullableString(r, 11),
                    Wide = GetBool(r, 12),
                    SortOrder = sortOrder,
                });
                groupCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 8. builtin_rules -> BuiltinRules
        var builtinCount = 0;
        if (tables.Contains("builtin_rules"))
        {
            var existingRules = await db.BuiltinRules.ToDictionaryAsync(x => x.Key, StringComparer.Ordinal, ct);
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT key, label, match, default_target, sort FROM builtin_rules ORDER BY sort";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var key = GetString(r, 0);
                if (string.IsNullOrEmpty(key)) continue;
                var label = GetString(r, 1);
                var match = GetString(r, 2);
                var defTarget = GetString(r, 3);
                var sort = GetInt(r, 4);

                if (existingRules.TryGetValue(key, out var row))
                {
                    row.Label = label;
                    row.Match = match;
                    row.DefaultTarget = defTarget;
                    row.SortOrder = sort;
                }
                else
                {
                    db.BuiltinRules.Add(new BuiltinRule
                    {
                        Key = key,
                        Label = label,
                        Match = match,
                        DefaultTarget = defTarget,
                        SortOrder = sort,
                    });
                }
                builtinCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 9. rule_overrides -> RuleOverrides
        var ruleOvCount = 0;
        if (tables.Contains("rule_overrides"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, key, target, enabled, sort FROM rule_overrides ORDER BY sort";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                if (!userMap.TryGetValue(owner, out var ownerId)) continue;
                db.RuleOverrides.Add(new RuleOverride
                {
                    OwnerId = ownerId,
                    RuleKey = GetString(r, 1),
                    Target = GetString(r, 2),
                    Enabled = GetBool(r, 3, true),
                    SortOrder = GetInt(r, 4),
                });
                ruleOvCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 10. custom_rules -> CustomRules
        var customRuleCount = 0;
        if (tables.Contains("custom_rules"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT owner, type, value, target, enabled, comment, sort FROM custom_rules ORDER BY sort, rowid";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var owner = GetString(r, 0);
                if (!userMap.TryGetValue(owner, out var ownerId)) continue;
                db.CustomRules.Add(new CustomRule
                {
                    OwnerId = ownerId,
                    RuleType = GetString(r, 1),
                    Value = GetString(r, 2),
                    Target = GetString(r, 3),
                    Enabled = GetBool(r, 4, true),
                    Comment = GetString(r, 5),
                    SortOrder = GetInt(r, 6),
                });
                customRuleCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 11. reg_codes -> RegistrationCodes
        var regCodeCount = 0;
        if (tables.Contains("reg_codes"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT code, max_uses, used, enabled, note, created FROM reg_codes";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var code = GetString(r, 0);
                if (string.IsNullOrEmpty(code)) continue;
                db.RegistrationCodes.Add(new RegistrationCode
                {
                    Code = code,
                    MaxUses = GetInt(r, 1),
                    UsedCount = GetInt(r, 2),
                    Enabled = GetBool(r, 3, true),
                    Note = GetString(r, 4),
                    CreatedAt = ParseDateTimeUtc(r, 5) ?? DateTime.UtcNow,
                });
                regCodeCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 12. mail_tokens -> MailTokens
        var mailTokenCount = 0;
        if (tables.Contains("mail_tokens"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT token_hash, kind, username, email, expires, used FROM mail_tokens";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                var uname = GetString(r, 2);
                if (!userMap.TryGetValue(uname, out var uid)) continue;
                var th = GetString(r, 0);
                if (string.IsNullOrEmpty(th)) continue;
                db.MailTokens.Add(new MailToken
                {
                    TokenHash = th,
                    Kind = GetString(r, 1),
                    UserId = uid,
                    Email = GetString(r, 3),
                    ExpiresAt = ParseDateTimeUtc(r, 4) ?? DateTime.UtcNow,
                    Used = GetBool(r, 5),
                });
                mailTokenCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 13. op_log -> AuditLogs
        var auditCount = 0;
        if (tables.Contains("op_log"))
        {
            await using var cmd = src.CreateCommand();
            cmd.CommandText = "SELECT time, actor, action, detail FROM op_log ORDER BY id";
            await using var r = await cmd.ExecuteReaderAsync(ct);
            while (await r.ReadAsync(ct))
            {
                db.AuditLogs.Add(new AuditLog
                {
                    CreatedAt = ParseDateTimeUtc(r, 0) ?? DateTime.UtcNow,
                    Actor = GetString(r, 1),
                    Action = GetString(r, 2),
                    Detail = GetString(r, 3),
                });
                auditCount++;
            }
            await db.SaveChangesAsync(ct);
        }

        // 14. Optional users_out/<username>/build.log -> BuildLogs
        var buildLogCount = 0;
        var rootToCheck = !string.IsNullOrWhiteSpace(sourceRoot) ? sourceRoot : Path.GetDirectoryName(legacyDbPath);
        if (!string.IsNullOrWhiteSpace(rootToCheck))
        {
            foreach (var u in migratedUsers)
            {
                var logPath = Path.Combine(rootToCheck, "users_out", u.Username, "build.log");
                if (!File.Exists(logPath)) continue;
                var text = await ReadTailTextAsync(logPath, 16 * 1024, ct);
                if (string.IsNullOrWhiteSpace(text)) continue;

                var mtime = File.GetLastWriteTimeUtc(logPath);
                db.BuildLogs.Add(new BuildLogRecord
                {
                    OwnerId = u.Id,
                    CreatedAt = mtime,
                    Trigger = "migrated",
                    Summary = "迁移自旧版日志",
                    DetailText = text.TrimEnd('\r', '\n'),
                    Succeeded = true,
                });
                buildLogCount++;
            }
            if (buildLogCount > 0)
                await db.SaveChangesAsync(ct);
        }

        await tx.CommitAsync(ct);

        // Ensure DatabaseInitializer has required directories ready
        Directory.CreateDirectory(options.SubsDir);
        Directory.CreateDirectory(options.RulesDir);
        Directory.CreateDirectory(options.UsersOutDir);
        Directory.CreateDirectory(options.PublishedUsersDir);

        return new MigrationReport(
            cfgCount,
            migratedUsers.Count,
            srcCount,
            pnodeCount,
            overrideCount,
            groupCount,
            builtinCount,
            ruleOvCount,
            customRuleCount,
            regCodeCount,
            mailTokenCount,
            auditCount,
            buildLogCount);
    }

    private static async Task<string> ReadTailTextAsync(string path, int maxBytes, CancellationToken ct)
    {
        var bytes = await File.ReadAllBytesAsync(path, ct);
        if (bytes.Length <= maxBytes)
            return System.Text.Encoding.UTF8.GetString(bytes);
        return System.Text.Encoding.UTF8.GetString(bytes, bytes.Length - maxBytes, maxBytes);
    }

    private static async Task<HashSet<string>> GetTablesAsync(SqliteConnection conn, CancellationToken ct)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table'";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            set.Add(r.GetString(0));
        return set;
    }

    private static async Task<HashSet<string>> GetColumnsAsync(SqliteConnection conn, string table, CancellationToken ct)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info(\"{table}\")";
        await using var r = await cmd.ExecuteReaderAsync(ct);
        while (await r.ReadAsync(ct))
            set.Add(r.GetString(1));
        return set;
    }

    private static string GetString(SqliteDataReader r, int idx)
        => r.IsDBNull(idx) ? "" : Convert.ToString(r.GetValue(idx), CultureInfo.InvariantCulture) ?? "";

    private static string? GetNullableString(SqliteDataReader r, int idx)
        => r.IsDBNull(idx) ? null : Convert.ToString(r.GetValue(idx), CultureInfo.InvariantCulture);

    private static int GetInt(SqliteDataReader r, int idx, int fallback = 0)
    {
        if (r.IsDBNull(idx)) return fallback;
        return int.TryParse(Convert.ToString(r.GetValue(idx), CultureInfo.InvariantCulture), out var v) ? v : fallback;
    }

    private static int? GetNullableInt(SqliteDataReader r, int idx)
    {
        if (r.IsDBNull(idx)) return null;
        return int.TryParse(Convert.ToString(r.GetValue(idx), CultureInfo.InvariantCulture), out var v) ? v : null;
    }

    private static bool GetBool(SqliteDataReader r, int idx, bool fallback = false)
    {
        if (r.IsDBNull(idx)) return fallback;
        var val = r.GetValue(idx);
        return val switch
        {
            bool b => b,
            long l => l != 0,
            int i => i != 0,
            string s when int.TryParse(s, out var n) => n != 0,
            string s => bool.TryParse(s, out var b) ? b : fallback,
            _ => fallback,
        };
    }

    private static bool? GetNullableBool(SqliteDataReader r, int idx)
        => r.IsDBNull(idx) ? null : GetBool(r, idx);

    private static DateTime? ParseDateTimeUtc(SqliteDataReader r, int idx)
    {
        if (r.IsDBNull(idx)) return null;
        var val = r.GetValue(idx);
        switch (val)
        {
            case long epochLong:
                return epochLong > 1_000_000_000_000
                    ? DateTimeOffset.FromUnixTimeMilliseconds(epochLong).UtcDateTime
                    : DateTimeOffset.FromUnixTimeSeconds(epochLong).UtcDateTime;
            case double epochDouble when epochDouble > 0:
                return DateTimeOffset.FromUnixTimeSeconds((long)epochDouble).UtcDateTime;
            case string s when !string.IsNullOrWhiteSpace(s):
                if (double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && d > 100_000_000)
                    return DateTimeOffset.FromUnixTimeSeconds((long)d).UtcDateTime;
                if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dto))
                    return dto.UtcDateTime;
                return null;
            default:
                return null;
        }
    }
}
