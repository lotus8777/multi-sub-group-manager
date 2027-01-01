using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;
using MultiSubManager.Data.Entities;

namespace MultiSubManager.Services;

public sealed record SourceViewModel(
    int Id,
    string SourceKey,
    string Name,
    string Url,
    bool Ai,
    bool Insecure,
    bool Enabled,
    List<string>? PolicyGroups,
    DateTime? LastFetchTime,
    DateTime? LastOkTime,
    bool? LastFetchOk,
    int? LastNodeCount,
    int? PrevNodeCount,
    string? LastError,
    SnapshotMetaInfo? SnapshotMeta);

public sealed record PersonalNodeViewModel(
    int Id,
    string NodeKey,
    string Name,
    string Protocol,
    string Server,
    int Port,
    bool Enabled,
    List<string> PolicyGroups,
    DateTime CreatedAt);

public sealed record PolicyGroupViewModel(
    int Id,
    string Name,
    string Type,
    int? Interval,
    int? Tolerance,
    string? TestUrl,
    string Visibility,
    string Region,
    List<string> Prefix,
    string IncludeCountry,
    List<string> Suffix,
    bool Wide,
    int SortOrder);

public sealed record CustomRuleViewModel(
    int Id,
    string RuleType,
    string Value,
    string Target,
    bool Enabled,
    string Comment,
    int SortOrder);

public sealed record AccountInfoViewModel(
    string Username,
    bool IsAdmin,
    DateTime CreatedAt,
    string Email,
    bool EmailVerified,
    string SubToken);

public sealed record AdminUserViewModel(
    int Id,
    string Username,
    DateTime CreatedAt,
    string Email,
    bool EmailVerified,
    bool IsAdmin,
    bool IsDisabled);

public sealed record RegCodeViewModel(
    string Code,
    int MaxUses,
    int UsedCount,
    bool Enabled,
    string Note,
    DateTime CreatedAt);

public sealed record SystemSettingsViewModel(
    string Domain,
    string GoogleFirstNode,
    string TrustedProxies,
    string SmtpHost,
    string SmtpPort,
    string SmtpTls,
    string SmtpUser,
    string SmtpFrom,
    string MailFromName,
    bool HasSmtpPass);

public sealed partial class PanelDataService(
    IDbContextFactory<AppDbContext> dbFactory,
    UpstreamNodeService upstreamService)
{
    [GeneratedRegex(@"[^a-zA-Z0-9_-]")]
    private static partial Regex SafeIdRegex();

    [GeneratedRegex(@"\s")]
    private static partial Regex AnySpaceRegex();

    public async Task<(List<string> ValidGroups, List<string> PublicGroups, List<string> CountryGroups, List<string> ValidTargets)> GetGroupLookupsAsync(
        int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groups = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .OrderBy(g => g.SortOrder).ThenBy(g => g.Id)
            .ToListAsync(ct);

        var valid = groups.ConvertAll(g => g.Name);
        var pub = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();
        var country = groups.Where(g => RegionDetector.CountryGroupCodes.Contains(g.Region) || g.Region == "OTHER")
            .Select(g => g.Name).ToList();
        var targets = RuleCatalog.BaseTargets.Concat(valid).ToList();
        return (valid, pub, country, targets);
    }

    // ---------------- Sources ----------------

    public async Task<List<SourceViewModel>> GetSourcesAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var username = await db.Users.AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => u.Username)
            .FirstOrDefaultAsync(ct);
        if (username is null) return [];

        var rows = await db.SubscriptionSources.AsNoTracking()
            .Where(s => s.OwnerId == userId)
            .OrderBy(s => s.SortOrder).ThenBy(s => s.Id)
            .ToListAsync(ct);

        return rows.ConvertAll(s =>
        {
            var sm = upstreamService.GetSnapshotMeta(username, s.SourceKey);
            return new SourceViewModel(
                s.Id, s.SourceKey, s.Name, s.Url, s.Ai, s.Insecure, s.Enabled,
                YamlJsonHelper.ParseNullableStringList(s.PolicyGroupsJson),
                s.LastFetchTime, s.LastOkTime ?? sm?.LastWriteUtc, s.LastFetchOk,
                s.LastNodeCount ?? sm?.Count, s.PrevNodeCount, s.LastError, sm);
        });
    }

    public async Task<(bool Ok, string Error)> SaveSourceAsync(
        int userId, bool isAdmin, string? existingKey, string name, string url,
        bool enabled, bool insecure, List<string> selectedPgroups, CancellationToken ct = default)
    {
        name = name.Replace("\r", "").Replace("\n", "").Trim();
        url = AnySpaceRegex().Replace(url.Trim(), "");
        if (string.IsNullOrEmpty(name) || (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) && !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
            return (false, "请填写有效的订阅名称和 http/https 链接");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groups = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .Select(g => new { g.Name, g.Visibility })
            .ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubSet = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToHashSet(StringComparer.Ordinal);

        var cleanedPgs = selectedPgroups.Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();
        string? pgJson = cleanedPgs.ToHashSet(StringComparer.Ordinal).SetEquals(pubSet)
            ? null
            : YamlJsonHelper.ToJson(cleanedPgs);

        if (string.IsNullOrEmpty(existingKey))
        {
            var baseKey = $"sub_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";
            var key = baseKey;
            var n = 1;
            while (await db.SubscriptionSources.AnyAsync(s => s.OwnerId == userId && s.SourceKey == key, ct))
            {
                key = $"{baseKey}_{n++}";
            }
            var maxSort = await db.SubscriptionSources.Where(s => s.OwnerId == userId)
                .Select(s => (int?)s.SortOrder).MaxAsync(ct) ?? 0;

            db.SubscriptionSources.Add(new SubscriptionSource
            {
                OwnerId = userId,
                SourceKey = key,
                Name = name,
                Url = url,
                Enabled = enabled,
                Insecure = isAdmin && insecure,
                PolicyGroupsJson = pgJson,
                SortOrder = maxSort + 1,
            });
        }
        else
        {
            var src = await db.SubscriptionSources.FirstOrDefaultAsync(s => s.OwnerId == userId && s.SourceKey == existingKey, ct);
            if (src is null) return (false, "订阅源不存在");
            src.Name = name;
            src.Url = url;
            src.Enabled = enabled;
            src.Insecure = isAdmin && insecure;
            src.PolicyGroupsJson = pgJson;
        }

        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<bool> ToggleSourceAsync(int userId, string sourceKey, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var src = await db.SubscriptionSources.FirstOrDefaultAsync(s => s.OwnerId == userId && s.SourceKey == sourceKey, ct);
        if (src is null) return false;
        src.Enabled = !src.Enabled;
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> DeleteSourceAsync(int userId, string sourceKey, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var username = await db.Users.AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => u.Username)
            .FirstOrDefaultAsync(ct);
        var deleted = await db.SubscriptionSources
            .Where(s => s.OwnerId == userId && s.SourceKey == sourceKey)
            .ExecuteDeleteAsync(ct);
        if (deleted > 0 && !string.IsNullOrEmpty(username))
        {
            try
            {
                var snapPath = upstreamService.GetSnapshotPath(username, sourceKey);
                if (File.Exists(snapPath)) File.Delete(snapPath);
            }
            catch { }
        }
        return deleted > 0;
    }

    public async Task<(bool Ok, string Error, int AddedCount, int SkippedDup, int InvalidCount)> BatchAddSourcesAsync(
        int userId,
        string rawText,
        bool isAdmin = false,
        string? defaultName = null,
        bool enabled = true,
        bool insecure = false,
        List<string>? selectedPgroups = null,
        CancellationToken ct = default)
    {
        if (rawText.Length > 200_000)
            return (false, "输入内容过长", 0, 0, 0);

        var parsed = BatchSourceParser.Parse(rawText);
        if (parsed.Items.Count == 0)
            return (false, "未识别到有效的 http:// 或 https:// 订阅链接", 0, 0, parsed.InvalidCount);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var existing = await db.SubscriptionSources.AsNoTracking()
            .Where(s => s.OwnerId == userId)
            .ToListAsync(ct);
        var existingUrls = existing.Select(s => s.Url.Trim()).ToHashSet(StringComparer.Ordinal);
        var usedNames = existing.Select(s => s.Name.Trim()).ToHashSet(StringComparer.Ordinal);
        var usedKeys = existing.Select(s => s.SourceKey).ToHashSet(StringComparer.Ordinal);

        var groups = await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId).ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubSet = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        string? pgJson;
        if (selectedPgroups is not null)
        {
            var cleanedPgs = selectedPgroups.Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();
            pgJson = cleanedPgs.ToHashSet(StringComparer.Ordinal).SetEquals(pubSet)
                ? null
                : YamlJsonHelper.ToJson(cleanedPgs);
        }
        else
        {
            var allPgs = groups.ConvertAll(g => g.Name);
            pgJson = !allPgs.ToHashSet(StringComparer.Ordinal).SetEquals(pubSet)
                ? YamlJsonHelper.ToJson(allPgs)
                : null;
        }

        var cleanDefaultName = (defaultName ?? "").Replace("\r", "").Replace("\n", "").Trim();
        if (cleanDefaultName.Length > 40) cleanDefaultName = cleanDefaultName[..40];

        var baseMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var maxSort = existing.Count > 0 ? existing.Max(s => s.SortOrder) : 0;
        var added = 0;
        var skippedDup = 0;
        var idx = 1;

        foreach (var item in parsed.Items)
        {
            if (existingUrls.Contains(item.Url))
            {
                skippedDup++;
                continue;
            }

            var baseName = item.Name;
            if (string.IsNullOrEmpty(baseName))
                baseName = cleanDefaultName;
            if (string.IsNullOrEmpty(baseName))
            {
                var host = Uri.TryCreate(item.Url, UriKind.Absolute, out var u) ? u.Host.ToLowerInvariant() : "机场";
                if (host.StartsWith("www.", StringComparison.Ordinal) && host.Length > 4)
                    host = host[4..];
                baseName = host.Length > 40 ? host[..40] : host;
            }

            var name = baseName;
            for (var suffix = 2; usedNames.Contains(name); suffix++)

            {
                var suf = $" {suffix}";
                var prefixLen = Math.Max(1, 40 - suf.Length);
                name = (baseName.Length > prefixLen ? baseName[..prefixLen] : baseName) + suf;
            }

            var sid = $"sub_{baseMs}_{idx}";
            while (usedKeys.Contains(sid))
            {
                idx++;
                sid = $"sub_{baseMs}_{idx}";
            }

            db.SubscriptionSources.Add(new SubscriptionSource
            {
                OwnerId = userId,
                SourceKey = sid,
                Name = name,
                Url = item.Url,
                Enabled = enabled,
                Insecure = isAdmin && insecure,
                PolicyGroupsJson = pgJson,
                SortOrder = ++maxSort,
            });
            existingUrls.Add(item.Url);
            usedNames.Add(name);
            usedKeys.Add(sid);
            added++;
            idx++;
        }

        if (added == 0)
            return (false, $"识别到的 {skippedDup} 个订阅链接均已存在，未重复添加", 0, skippedDup + parsed.DupInBatch, parsed.InvalidCount);

        await db.SaveChangesAsync(ct);
        return (true, "", added, skippedDup + parsed.DupInBatch, parsed.InvalidCount);
    }

    // ---------------- Personal Nodes ----------------

    public async Task<List<PersonalNodeViewModel>> GetPersonalNodesAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groups = await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId).ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubList = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();

        var rows = await db.PersonalNodes.AsNoTracking()
            .Where(n => n.OwnerId == userId)
            .OrderBy(n => n.SortOrder).ThenBy(n => n.Id)
            .ToListAsync(ct);

        return rows.ConvertAll(n =>
        {
            var pgs = YamlJsonHelper.ParseStringList(n.PolicyGroupsJson).Where(validSet.Contains).ToList();
            if (pgs.Count == 0) pgs = [.. pubList];
            return new PersonalNodeViewModel(
                n.Id, n.NodeKey, n.Name, n.Protocol, n.Server, n.Port, n.Enabled, pgs, n.CreatedAt);
        });
    }

    public async Task<(bool Ok, string Error, string? PreviewYaml)> AddPersonalNodeAsync(
        int userId, string link, string? customName, List<string> pgroups, CancellationToken ct = default)
    {
        link = link.Trim();
        if (string.IsNullOrEmpty(link) || link.Length > 4096)
            return (false, "链接为空或过长", null);

        Dictionary<string, object?> clash;
        string parsedName;
        try
        {
            (clash, parsedName) = V2LinkParser.ParseLink(link);
        }
        catch (FormatException ex)
        {
            return (false, $"链接解析失败: {ex.Message}", null);
        }

        var name = (customName ?? "").Replace("\r", "").Replace("\n", "").Trim();
        if (name.Length > 100) name = name[..100];
        if (string.IsNullOrEmpty(name)) name = parsedName;
        clash["name"] = name;

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var existing = await db.PersonalNodes.AsNoTracking().Where(n => n.OwnerId == userId).ToListAsync(ct);
        var newSig = V2LinkParser.ComputeNodeSignature(clash);
        foreach (var ex in existing)
        {
            var exDict = YamlJsonHelper.ParseJsonDict(ex.ClashProxyJson);
            if (V2LinkParser.ComputeNodeSignature(exDict) == newSig)
                return (false, $"该节点已存在: {ex.Name}", null);
        }

        var groups = await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId).ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubList = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();
        var cleanedPg = pgroups.Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();
        if (cleanedPg.Count == 0) cleanedPg = pubList;

        var maxSort = existing.Count > 0 ? existing.Max(n => n.SortOrder) : 0;
        var key = $"node_{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}";
        while (existing.Any(n => n.NodeKey == key))
            key += "_" + RandomNumberGenerator.GetInt32(10, 99);

        var protocol = Convert.ToString(clash.GetValueOrDefault("type")) ?? "";
        var server = Convert.ToString(clash.GetValueOrDefault("server")) ?? "";
        var port = clash.GetValueOrDefault("port") is int p ? p : 0;

        db.PersonalNodes.Add(new PersonalNode
        {
            OwnerId = userId,
            NodeKey = key,
            Name = name,
            ShareLink = link,
            ClashProxyJson = YamlJsonHelper.ToJson(clash),
            Protocol = protocol,
            Server = server,
            Port = port,
            Region = "",
            Enabled = true,
            PackGroupsJson = YamlJsonHelper.ToJson(new[] { "full" }),
            PolicyGroupsJson = YamlJsonHelper.ToJson(cleanedPg),
            SortOrder = maxSort + 1,
            CreatedAt = DateTime.UtcNow,
        });
        await db.SaveChangesAsync(ct);

        var preview = YamlJsonHelper.SerializeYaml(new List<object?> { clash });
        return (true, "", preview);
    }

    public async Task<(bool Ok, string Error)> UpdatePersonalNodePolicyGroupsAsync(
        int userId, string nodeKey, List<string> pgroups, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var validSet = (await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId)
            .Select(g => g.Name).ToListAsync(ct)).ToHashSet(StringComparer.Ordinal);
        var cleaned = pgroups.Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();
        if (cleaned.Count == 0) return (false, "至少要加入一个策略组");

        var node = await db.PersonalNodes.FirstOrDefaultAsync(n => n.OwnerId == userId && n.NodeKey == nodeKey, ct);
        if (node is null) return (false, "节点不存在");
        node.PolicyGroupsJson = YamlJsonHelper.ToJson(cleaned);
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<bool> TogglePersonalNodeAsync(int userId, string nodeKey, bool enabled, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var updated = await db.PersonalNodes
            .Where(n => n.OwnerId == userId && n.NodeKey == nodeKey)
            .ExecuteUpdateAsync(s => s.SetProperty(n => n.Enabled, enabled), ct);
        return updated > 0;
    }

    public async Task<bool> DeletePersonalNodeAsync(int userId, string nodeKey, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var deleted = await db.PersonalNodes
            .Where(n => n.OwnerId == userId && n.NodeKey == nodeKey)
            .ExecuteDeleteAsync(ct);
        return deleted > 0;
    }

    public async Task<int> BatchPersonalNodesAsync(
        int userId, IEnumerable<string> nodeKeys, string action, List<string>? reqPgroups = null, CancellationToken ct = default)
    {
        var keys = nodeKeys.Where(k => !string.IsNullOrEmpty(k)).ToHashSet(StringComparer.Ordinal);
        if (keys.Count == 0) return 0;

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groups = await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId).ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubList = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();
        var reqList = (reqPgroups ?? []).Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();

        var nodes = await db.PersonalNodes.Where(n => n.OwnerId == userId && keys.Contains(n.NodeKey)).ToListAsync(ct);
        var updated = 0;
        foreach (var n in nodes)
        {
            if (action is "enable" or "disable")
            {
                n.Enabled = action == "enable";
            }
            else
            {
                var cur = YamlJsonHelper.ParseStringList(n.PolicyGroupsJson);
                if (cur.Count == 0) cur = [.. pubList];
                List<string> next = action switch
                {
                    "set_pgroups" => [.. reqList],
                    "add_pgroups" => [.. cur.Concat(reqList).Distinct(StringComparer.Ordinal)],
                    "remove_pgroups" => [.. cur.Where(g => !reqList.Contains(g, StringComparer.Ordinal))],
                    _ => cur,
                };
                n.PolicyGroupsJson = YamlJsonHelper.ToJson(next);
            }
            updated++;
        }
        if (updated > 0) await db.SaveChangesAsync(ct);
        return updated;
    }

    // ---------------- Upstream Node Overrides ----------------

    public async Task<(bool Ok, string Error)> SetUpstreamOverrideAsync(
        int userId, string nodeId, bool? enabled, List<string>? pgroups, CancellationToken ct = default)
    {
        var (upNodes, _) = await upstreamService.LoadUpstreamNodesAsync(userId, ct);
        if (upNodes.All(n => n.Id != nodeId))
            return (false, "节点不存在");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groups = await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId).ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubSet = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToHashSet(StringComparer.Ordinal);

        var ov = await db.NodeOverrides.FirstOrDefaultAsync(o => o.OwnerId == userId && o.NodeSignatureHash == nodeId, ct);
        var curEnabled = ov?.Enabled ?? true;
        var curPgJson = ov?.PolicyGroupsJson;
        var curPackJson = ov?.PackGroupsJson;

        if (enabled.HasValue) curEnabled = enabled.Value;
        if (pgroups is not null)
        {
            var cleaned = pgroups.Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();
            curPgJson = cleaned.ToHashSet(StringComparer.Ordinal).SetEquals(pubSet)
                ? null
                : YamlJsonHelper.ToJson(cleaned);
        }

        if (curEnabled && curPackJson is null && curPgJson is null)
        {
            if (ov is not null) db.NodeOverrides.Remove(ov);
        }
        else
        {
            if (ov is null)
            {
                ov = new NodeOverride { OwnerId = userId, NodeSignatureHash = nodeId };
                db.NodeOverrides.Add(ov);
            }
            ov.Enabled = curEnabled;
            ov.PackGroupsJson = curPackJson;
            ov.PolicyGroupsJson = curPgJson;
        }
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<int> BatchUpstreamOverridesAsync(
        int userId, IEnumerable<string> nodeIds, string action, List<string>? reqPgroups = null, CancellationToken ct = default)
    {
        var ids = nodeIds.Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.Ordinal).ToList();
        if (ids.Count == 0) return 0;

        var (upNodes, _) = await upstreamService.LoadUpstreamNodesAsync(userId, ct);
        var byId = upNodes.ToDictionary(n => n.Id, StringComparer.Ordinal);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groups = await db.PolicyGroups.AsNoTracking().Where(g => g.OwnerId == userId).ToListAsync(ct);
        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var pubList = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();
        var pubSet = pubList.ToHashSet(StringComparer.Ordinal);
        var reqList = (reqPgroups ?? []).Where(validSet.Contains).Distinct(StringComparer.Ordinal).ToList();

        var existingOvs = await db.NodeOverrides.Where(o => o.OwnerId == userId && ids.Contains(o.NodeSignatureHash))
            .ToDictionaryAsync(o => o.NodeSignatureHash, StringComparer.Ordinal, ct);

        var updated = 0;
        foreach (var nid in ids)
        {
            if (!byId.TryGetValue(nid, out var target)) continue;

            existingOvs.TryGetValue(nid, out var ov);
            if (action == "reset")
            {
                if (ov is not null)
                {
                    db.NodeOverrides.Remove(ov);
                    updated++;
                }
                continue;
            }

            var curEnabled = ov?.Enabled ?? true;
            var curPgJson = ov?.PolicyGroupsJson;
            var curPackJson = ov?.PackGroupsJson;

            if (action is "enable" or "disable")
            {
                curEnabled = action == "enable";
            }
            else
            {
                var curPgs = target.PolicyGroups ?? pubList;
                var next = action switch
                {
                    "set_pgroups" => [.. reqList],
                    "add_pgroups" => [.. curPgs.Concat(reqList).Distinct(StringComparer.Ordinal)],
                    "remove_pgroups" => [.. curPgs.Where(g => !reqList.Contains(g, StringComparer.Ordinal))],
                    _ => curPgs,
                };
                curPgJson = next.ToHashSet(StringComparer.Ordinal).SetEquals(pubSet)
                    ? null
                    : YamlJsonHelper.ToJson(next);
            }

            if (curEnabled && curPackJson is null && curPgJson is null)
            {
                if (ov is not null) db.NodeOverrides.Remove(ov);
            }
            else
            {
                if (ov is null)
                {
                    ov = new NodeOverride { OwnerId = userId, NodeSignatureHash = nid };
                    db.NodeOverrides.Add(ov);
                }
                ov.Enabled = curEnabled;
                ov.PackGroupsJson = curPackJson;
                ov.PolicyGroupsJson = curPgJson;
            }
            updated++;
        }

        await db.SaveChangesAsync(ct);
        return updated;
    }

    // ---------------- Policy Groups ----------------

    public async Task<List<PolicyGroupViewModel>> GetPolicyGroupsAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var rows = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .OrderBy(g => g.SortOrder).ThenBy(g => g.Id)
            .ToListAsync(ct);

        return rows.ConvertAll(g => new PolicyGroupViewModel(
            g.Id, g.Name, g.Type, g.Interval, g.Tolerance, g.TestUrl,
            g.Visibility, g.Region,
            YamlJsonHelper.ParseStringList(g.PrefixJson),
            g.IncludeCountry,
            YamlJsonHelper.ParseStringList(g.SuffixJson),
            g.Wide, g.SortOrder));
    }

    private static List<string> CleanRefs(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return [];
        return [.. raw.Split(',')
            .Select(x => x.Replace("\r", "").Replace("\n", "").Trim())
            .Select(x => x.Length > 40 ? x[..40] : x)
            .Where(x => !string.IsNullOrEmpty(x))
            .Distinct(StringComparer.Ordinal)
            .Take(10)];
    }

    public async Task<(bool Ok, string Error)> SavePolicyGroupAsync(
        int userId, bool isAdmin, string? oldName, string name, string type, string visibility,
        string region, string includeCountry, string prefixCsv, string suffixCsv,
        int? interval, int? tolerance, int? sortOrder, CancellationToken ct = default)
    {
        name = name.Replace("\r", "").Replace("\n", "").Replace(",", "").Trim();
        if (name.Length > 40) name = name[..40];
        if (string.IsNullOrEmpty(name)) return (false, "组名不能为空");
        if (name.Any(c => c < 32 || c is '<' or '>')) return (false, "组名不能包含 < > 或控制字符");
        if (!RuleCatalog.CustomGroupTypes.Contains(type)) return (false, "组类型无效");
        if (!RuleCatalog.ValidRegions.Contains(region)) return (false, "地区过滤无效");
        if (!RuleCatalog.ValidIncludeCountries.Contains(includeCountry)) return (false, "国家组引用无效");
        if (sortOrder is < 1 or > 9999) return (false, "序号必须是 1–9999 的数字");

        int? cleanInterval = null;
        int? cleanTol = null;
        if (type is "url-test" or "fallback")
        {
            if (interval.HasValue) cleanInterval = Math.Clamp(interval.Value, 30, 3600);
            if (tolerance.HasValue) cleanTol = Math.Clamp(tolerance.Value, 0, 1000);
        }

        var effVis = isAdmin && visibility == "public" ? "public" : "private";
        var prefixes = CleanRefs(prefixCsv);
        var suffixes = CleanRefs(suffixCsv);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var allGroups = await db.PolicyGroups.Where(g => g.OwnerId == userId).ToListAsync(ct);

        if (string.IsNullOrEmpty(oldName))
        {
            if (allGroups.Any(g => g.Name == name)) return (false, $"组名已存在: {name}");
            var nextSort = sortOrder ?? ((allGroups.Count > 0 ? allGroups.Max(g => g.SortOrder) : 0) + 1);
            db.PolicyGroups.Add(new PolicyGroup
            {
                OwnerId = userId,
                Name = name,
                Type = type,
                Interval = cleanInterval,
                Tolerance = cleanTol,
                Visibility = effVis,
                Region = region,
                PrefixJson = prefixes.Count > 0 ? YamlJsonHelper.ToJson(prefixes) : null,
                IncludeCountry = includeCountry,
                SuffixJson = suffixes.Count > 0 ? YamlJsonHelper.ToJson(suffixes) : null,
                Wide = false,
                SortOrder = nextSort,
            });
            await db.SaveChangesAsync(ct);
            return (true, "");
        }

        var target = allGroups.FirstOrDefault(g => g.Name == oldName);
        if (target is null) return (false, "分组不存在");
        if (name != oldName && allGroups.Any(g => g.Name == name)) return (false, $"组名已存在: {name}");

        target.Name = name;
        target.Type = type;
        target.Interval = cleanInterval;
        target.Tolerance = cleanTol;
        target.Visibility = effVis;
        target.Region = region;
        target.PrefixJson = prefixes.Count > 0 ? YamlJsonHelper.ToJson(prefixes) : null;
        target.IncludeCountry = includeCountry;
        target.SuffixJson = suffixes.Count > 0 ? YamlJsonHelper.ToJson(suffixes) : null;
        if (sortOrder.HasValue) target.SortOrder = sortOrder.Value;

        if (name != oldName)
        {
            foreach (var g in allGroups)
            {
                var p = YamlJsonHelper.ParseStringList(g.PrefixJson);
                if (p.Contains(oldName, StringComparer.Ordinal))
                    g.PrefixJson = YamlJsonHelper.ToJson(p.ConvertAll(x => x == oldName ? name : x));
                var s = YamlJsonHelper.ParseStringList(g.SuffixJson);
                if (s.Contains(oldName, StringComparer.Ordinal))
                    g.SuffixJson = YamlJsonHelper.ToJson(s.ConvertAll(x => x == oldName ? name : x));
            }

            foreach (var src in await db.SubscriptionSources.Where(s => s.OwnerId == userId).ToListAsync(ct))
            {
                var pgs = YamlJsonHelper.ParseNullableStringList(src.PolicyGroupsJson);
                if (pgs?.Contains(oldName, StringComparer.Ordinal) is true)
                    src.PolicyGroupsJson = YamlJsonHelper.ToJson(pgs.ConvertAll(x => x == oldName ? name : x));
            }

            foreach (var pn in await db.PersonalNodes.Where(n => n.OwnerId == userId).ToListAsync(ct))
            {
                var pgs = YamlJsonHelper.ParseNullableStringList(pn.PolicyGroupsJson);
                if (pgs?.Contains(oldName, StringComparer.Ordinal) is true)
                    pn.PolicyGroupsJson = YamlJsonHelper.ToJson(pgs.ConvertAll(x => x == oldName ? name : x));
            }

            foreach (var ov in await db.NodeOverrides.Where(o => o.OwnerId == userId).ToListAsync(ct))
            {
                var pgs = YamlJsonHelper.ParseNullableStringList(ov.PolicyGroupsJson);
                if (pgs?.Contains(oldName, StringComparer.Ordinal) is true)
                    ov.PolicyGroupsJson = YamlJsonHelper.ToJson(pgs.ConvertAll(x => x == oldName ? name : x));
            }

            foreach (var cr in await db.CustomRules.Where(r => r.OwnerId == userId && r.Target == oldName).ToListAsync(ct))
                cr.Target = name;

            foreach (var ro in await db.RuleOverrides.Where(r => r.OwnerId == userId && r.Target == oldName).ToListAsync(ct))
                ro.Target = name;
        }

        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<(bool Ok, string Error)> UpdateCountryGroupsAsync(
        int userId, bool isAdmin, List<string> groupNames, string type, string? visibility,
        int? interval, int? tolerance, int? sortStart, CancellationToken ct = default)
    {
        if (!RuleCatalog.CustomGroupTypes.Contains(type)) return (false, "组类型无效");
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var rows = await db.PolicyGroups
            .Where(g => g.OwnerId == userId && groupNames.Contains(g.Name))
            .OrderBy(g => g.SortOrder).ThenBy(g => g.Id)
            .ToListAsync(ct);

        var idx = 0;
        foreach (var g in rows)
        {
            g.Type = type;
            if (isAdmin && visibility is "public" or "private")
                g.Visibility = visibility;
            g.Interval = type is "url-test" or "fallback" && interval.HasValue ? Math.Clamp(interval.Value, 30, 3600) : null;
            g.Tolerance = type == "url-test" && tolerance.HasValue ? Math.Clamp(tolerance.Value, 0, 1000) : null;
            if (sortStart is >= 1)
                g.SortOrder = Math.Min(9999, sortStart.Value + idx++);
        }
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<bool> DeletePolicyGroupsAsync(int userId, IEnumerable<string> names, CancellationToken ct = default)
    {
        var nameSet = names.Where(n => !string.IsNullOrWhiteSpace(n)).ToHashSet(StringComparer.Ordinal);
        if (nameSet.Count == 0) return false;

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var deleted = await db.PolicyGroups
            .Where(g => g.OwnerId == userId && nameSet.Contains(g.Name))
            .ExecuteDeleteAsync(ct);
        if (deleted == 0) return false;

        var pubNames = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId && g.Visibility == "public")
            .Select(g => g.Name).ToListAsync(ct);

        foreach (var src in await db.SubscriptionSources.Where(s => s.OwnerId == userId).ToListAsync(ct))
        {
            var pgs = YamlJsonHelper.ParseNullableStringList(src.PolicyGroupsJson);
            if (pgs?.Any(nameSet.Contains) is true)
                src.PolicyGroupsJson = YamlJsonHelper.ToJson(pgs.Where(g => !nameSet.Contains(g)).ToList());
        }

        foreach (var pn in await db.PersonalNodes.Where(n => n.OwnerId == userId).ToListAsync(ct))
        {
            var pgs = YamlJsonHelper.ParseNullableStringList(pn.PolicyGroupsJson);
            if (pgs?.Any(nameSet.Contains) is true)
            {
                var next = pgs.Where(g => !nameSet.Contains(g)).ToList();
                if (next.Count == 0) next = pubNames;
                pn.PolicyGroupsJson = YamlJsonHelper.ToJson(next);
            }
        }

        await db.SaveChangesAsync(ct);
        return true;
    }

    // ---------------- Built-in & Personal Rules ----------------

    public async Task<(bool Ok, string Error)> SetBuiltinOverrideAsync(
        int userId, string key, string target, CancellationToken ct = default)
    {
        if (!RuleCatalog.OverridableKeys.Contains(key)) return (false, "规则无效");
        var (_, _, _, validTargets) = await GetGroupLookupsAsync(userId, ct);
        var validSet = validTargets.ToHashSet(StringComparer.Ordinal);
        if (!validSet.Contains(target)) return (false, "目标策略组无效");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var b = await db.BuiltinRules.AsNoTracking().FirstOrDefaultAsync(r => r.Key == key, ct);
        var resolvedDefault = RuleCatalog.ResolveTargetName(validSet, b?.DefaultTarget ?? "");

        var existing = await db.RuleOverrides.FirstOrDefaultAsync(o => o.OwnerId == userId && o.RuleKey == key, ct);
        if (target == resolvedDefault)
        {
            if (existing is not null) db.RuleOverrides.Remove(existing);
        }
        else
        {
            if (existing is null)
            {
                db.RuleOverrides.Add(new RuleOverride
                {
                    OwnerId = userId,
                    RuleKey = key,
                    Target = target,
                    Enabled = true,
                    SortOrder = b?.SortOrder ?? 0,
                });
            }
            else
            {
                existing.Target = target;
                existing.Enabled = true;
            }
        }
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<(bool Ok, string Error)> SetAdminBuiltinDefaultAsync(
        int adminUserId, string key, string? target, CancellationToken ct = default)
    {
        if (!RuleCatalog.OverridableKeys.Contains(key)) return (false, "规则无效");
        if (!string.IsNullOrEmpty(target))
        {
            var (_, _, _, validTargets) = await GetGroupLookupsAsync(adminUserId, ct);
            if (!validTargets.Contains(target, StringComparer.Ordinal))
                return (false, "目标策略组无效");
        }
        else
        {
            target = RuleCatalog.OverridableRules.FirstOrDefault(r => r.Key == key)?.DefaultTarget ?? "";
        }

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.BuiltinRules.Where(r => r.Key == key)
            .ExecuteUpdateAsync(s => s.SetProperty(r => r.DefaultTarget, target), ct);
        return (true, "");
    }

    public async Task ResetBuiltinOverridesAsync(int userId, string? key = null, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (string.IsNullOrEmpty(key))
            await db.RuleOverrides.Where(o => o.OwnerId == userId).ExecuteDeleteAsync(ct);
        else
            await db.RuleOverrides.Where(o => o.OwnerId == userId && o.RuleKey == key).ExecuteDeleteAsync(ct);
    }

    public async Task<List<CustomRuleViewModel>> GetCustomRulesAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var rows = await db.CustomRules.AsNoTracking()
            .Where(r => r.OwnerId == userId)
            .OrderBy(r => r.SortOrder).ThenBy(r => r.Id)
            .ToListAsync(ct);
        return rows.ConvertAll(r => new CustomRuleViewModel(
            r.Id, r.RuleType, r.Value, r.Target, r.Enabled, r.Comment, r.SortOrder));
    }

    public async Task<(bool Ok, string Error)> SaveCustomRuleAsync(
        int userId, int? id, string ruleType, string value, string target, string comment, bool enabled, CancellationToken ct = default)
    {
        ruleType = ruleType.Trim();
        value = AnySpaceRegex().Replace(value.Replace(",", "").Replace("\r", "").Replace("\n", ""), "");
        target = target.Trim();
        comment = comment.Replace("\r", "").Replace("\n", "").Trim();

        var (_, _, _, validTargets) = await GetGroupLookupsAsync(userId, ct);
        if (!RuleCatalog.ValidRuleTypes.Contains(ruleType) || !validTargets.Contains(target, StringComparer.Ordinal) || string.IsNullOrEmpty(value))
            return (false, $"无效的规则: {ruleType},{value},{target}");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (id is null or <= 0)
        {
            var maxSort = await db.CustomRules.Where(r => r.OwnerId == userId)
                .Select(r => (int?)r.SortOrder).MaxAsync(ct) ?? 0;
            db.CustomRules.Add(new CustomRule
            {
                OwnerId = userId,
                RuleType = ruleType,
                Value = value,
                Target = target,
                Comment = comment,
                Enabled = enabled,
                SortOrder = maxSort + 1,
            });
        }
        else
        {
            var row = await db.CustomRules.FirstOrDefaultAsync(r => r.OwnerId == userId && r.Id == id.Value, ct);
            if (row is null) return (false, "规则不存在");
            row.RuleType = ruleType;
            row.Value = value;
            row.Target = target;
            row.Comment = comment;
            row.Enabled = enabled;
        }
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task ToggleCustomRuleAsync(int userId, int id, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.CustomRules.FirstOrDefaultAsync(r => r.OwnerId == userId && r.Id == id, ct);
        if (row is null) return;
        row.Enabled = !row.Enabled;
        await db.SaveChangesAsync(ct);
    }

    public async Task MoveCustomRuleAsync(int userId, int id, int delta, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var list = await db.CustomRules.Where(r => r.OwnerId == userId)
            .OrderBy(r => r.SortOrder).ThenBy(r => r.Id).ToListAsync(ct);
        var idx = list.FindIndex(r => r.Id == id);
        var targetIdx = idx + delta;
        if (idx < 0 || targetIdx < 0 || targetIdx >= list.Count) return;

        (list[idx], list[targetIdx]) = (list[targetIdx], list[idx]);
        for (var i = 0; i < list.Count; i++)
            list[i].SortOrder = i + 1;
        await db.SaveChangesAsync(ct);
    }

    public async Task DeleteCustomRuleAsync(int userId, int id, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.CustomRules.Where(r => r.OwnerId == userId && r.Id == id).ExecuteDeleteAsync(ct);
    }

    // ---------------- Build Logs ----------------

    public async Task<List<BuildLogRecord>> GetBuildLogsAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var cutoff = DateTime.UtcNow.AddDays(-30);
        return await db.BuildLogs.AsNoTracking()
            .Where(b => b.OwnerId == userId && b.CreatedAt >= cutoff)
            .OrderByDescending(b => b.Id)
            .Take(300)
            .ToListAsync(ct);
    }

    // ---------------- Account, Users, RegCodes, Settings ----------------

    public async Task<AccountInfoViewModel?> GetAccountInfoAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var u = await db.Users.AsNoTracking().FirstOrDefaultAsync(x => x.Id == userId, ct);
        return u is null
            ? null
            : new AccountInfoViewModel(u.Username, u.IsAdmin, u.CreatedAt, u.Email ?? "", u.EmailVerified, u.SubToken);
    }

    public async Task<string> ResetSubTokenAsync(int userId, CancellationToken ct = default)
    {
        var token = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.Users.Where(u => u.Id == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.SubToken, token), ct);
        return token;
    }

    public async Task<(bool Ok, bool NeedsEmailVerification, string Error)> UpdateUserEmailAsync(
        int userId, string email, bool verified, CancellationToken ct = default)
    {
        email = email.Trim();
        if (!EmailService.IsValidEmail(email))
            return (false, false, "邮箱格式不正确");

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var conflict = await db.Users.AnyAsync(u => u.Email == email && u.Id != userId, ct);
        if (conflict) return (false, false, "邮箱已被使用");

        await db.Users.Where(u => u.Id == userId).ExecuteUpdateAsync(s => s
            .SetProperty(u => u.Email, email)
            .SetProperty(u => u.EmailVerified, verified), ct);
        return (true, !verified, "");
    }

    public async Task<List<AdminUserViewModel>> GetAllUsersAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.Users.AsNoTracking()
            .OrderBy(u => u.Username)
            .Select(u => new AdminUserViewModel(
                u.Id, u.Username, u.CreatedAt, u.Email ?? "", u.EmailVerified, u.IsAdmin, u.IsDisabled))
            .ToListAsync(ct);
    }

    public async Task<(bool Ok, string Error)> ToggleUserDisabledAsync(int targetUserId, bool disabled, string actorUsername, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == targetUserId, ct);
        if (user is null) return (false, "账号不存在");
        if (user.IsAdmin) return (false, "管理员账号不能禁用");
        user.IsDisabled = disabled;
        if (disabled) user.SessionVersion++;
        db.AuditLogs.Add(new AuditLog
        {
            CreatedAt = DateTime.UtcNow,
            Actor = actorUsername,
            Action = disabled ? "disable_account" : "enable_account",
            Detail = user.Username,
        });
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<List<RegCodeViewModel>> GetRegCodesAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.RegistrationCodes.AsNoTracking()
            .OrderBy(r => r.CreatedAt).ThenBy(r => r.Code)
            .Select(r => new RegCodeViewModel(r.Code, r.MaxUses, r.UsedCount, r.Enabled, r.Note, r.CreatedAt))
            .ToListAsync(ct);
    }

    public async Task<(bool Ok, string Error, string Code)> AddRegCodeAsync(
        string? rawCode, int maxUses, string? note, string actorUsername, CancellationToken ct = default)
    {
        var code = AnySpaceRegex().Replace(rawCode ?? "", "");
        if (code.Length > 64) code = code[..64];
        if (string.IsNullOrEmpty(code))
        {
            code = Convert.ToBase64String(RandomNumberGenerator.GetBytes(12))
                .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }
        maxUses = Math.Clamp(maxUses, 0, 100000);
        var cleanNote = (note ?? "").Replace("\r", "").Replace("\n", "").Trim();
        if (cleanNote.Length > 100) cleanNote = cleanNote[..100];

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.RegistrationCodes.AnyAsync(c => c.Code == code, ct))
            return (false, "注册码已存在", "");

        db.RegistrationCodes.Add(new RegistrationCode
        {
            Code = code,
            MaxUses = maxUses,
            UsedCount = 0,
            Enabled = true,
            Note = cleanNote,
            CreatedAt = DateTime.UtcNow,
        });
        db.AuditLogs.Add(new AuditLog
        {
            CreatedAt = DateTime.UtcNow,
            Actor = actorUsername,
            Action = "reg_code_add",
            Detail = code,
        });
        await db.SaveChangesAsync(ct);
        return (true, "", code);
    }

    public async Task<(bool Ok, string Error)> UpdateRegCodeAsync(
        string code, int maxUses, string? note, string actorUsername, CancellationToken ct = default)
    {
        maxUses = Math.Clamp(maxUses, 0, 100000);
        var cleanNote = (note ?? "").Replace("\r", "").Replace("\n", "").Trim();
        if (cleanNote.Length > 100) cleanNote = cleanNote[..100];

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.RegistrationCodes.FirstOrDefaultAsync(c => c.Code == code, ct);
        if (row is null) return (false, "注册码不存在");
        row.MaxUses = maxUses;
        row.Note = cleanNote;
        db.AuditLogs.Add(new AuditLog
        {
            CreatedAt = DateTime.UtcNow,
            Actor = actorUsername,
            Action = "reg_code_update",
            Detail = code,
        });
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<(bool Ok, string Error)> ToggleRegCodeAsync(
        string code, bool enabled, string actorUsername, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.RegistrationCodes.FirstOrDefaultAsync(c => c.Code == code, ct);
        if (row is null) return (false, "注册码不存在");
        row.Enabled = enabled;
        db.AuditLogs.Add(new AuditLog
        {
            CreatedAt = DateTime.UtcNow,
            Actor = actorUsername,
            Action = enabled ? "reg_code_enable" : "reg_code_disable",
            Detail = code,
        });
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<(bool Ok, string Error)> DeleteRegCodeAsync(
        string code, string actorUsername, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var deleted = await db.RegistrationCodes.Where(c => c.Code == code).ExecuteDeleteAsync(ct);
        if (deleted == 0) return (false, "注册码不存在");
        db.AuditLogs.Add(new AuditLog
        {
            CreatedAt = DateTime.UtcNow,
            Actor = actorUsername,
            Action = "reg_code_delete",
            Detail = code,
        });
        await db.SaveChangesAsync(ct);
        return (true, "");
    }

    public async Task<SystemSettingsViewModel> GetSystemSettingsAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var cfg = await db.SystemConfigs.AsNoTracking().ToDictionaryAsync(c => c.Key, c => c.Value, ct);
        return new SystemSettingsViewModel(
            Domain: cfg.GetValueOrDefault("domain", "example.com"),
            GoogleFirstNode: cfg.GetValueOrDefault("google_first_node", ""),
            TrustedProxies: cfg.GetValueOrDefault("trusted_proxies", ""),
            SmtpHost: cfg.GetValueOrDefault("smtp_host", ""),
            SmtpPort: cfg.GetValueOrDefault("smtp_port", "587"),
            SmtpTls: cfg.GetValueOrDefault("smtp_tls", "starttls"),
            SmtpUser: cfg.GetValueOrDefault("smtp_user", ""),
            SmtpFrom: cfg.GetValueOrDefault("smtp_from", ""),
            MailFromName: cfg.GetValueOrDefault("mail_from_name", ""),
            HasSmtpPass: !string.IsNullOrEmpty(cfg.GetValueOrDefault("smtp_pass", "")));
    }

    public async Task<(bool Ok, string Error)> SaveSmtpSettingsAsync(
        string host, string portStr, string tls, string user, string? pass, string from, string fromName, CancellationToken ct = default)
    {
        if (!int.TryParse(string.IsNullOrWhiteSpace(portStr) ? "587" : portStr.Trim(), out var port) || port < 1 || port > 65535)
            return (false, "端口必须是 1-65535 的数字");

        var cleanTls = tls.Trim().ToLowerInvariant();
        if (cleanTls is not ("starttls" or "ssl" or "none")) cleanTls = "starttls";

        await UpsertConfigAsync("smtp_host", Trunc(host.Trim(), 200), ct);
        await UpsertConfigAsync("smtp_port", port.ToString(), ct);
        await UpsertConfigAsync("smtp_tls", cleanTls, ct);
        await UpsertConfigAsync("smtp_user", Trunc(user.Trim(), 200), ct);
        await UpsertConfigAsync("smtp_from", Trunc(from.Trim(), 200), ct);
        var fn = Trunc(fromName.Trim(), 100);
        await UpsertConfigAsync("mail_from_name", string.IsNullOrEmpty(fn) ? "多订阅分组分流系统" : fn, ct);
        if (!string.IsNullOrEmpty(pass))
            await UpsertConfigAsync("smtp_pass", pass, ct);
        return (true, "");
    }

    public async Task SaveGeneralSettingsAsync(string domain, string googleFirstNode, string trustedProxies, CancellationToken ct = default)
    {
        await UpsertConfigAsync("domain", Trunc(domain.Trim(), 200), ct);
        await UpsertConfigAsync("google_first_node", Trunc(googleFirstNode.Trim(), 200), ct);
        await UpsertConfigAsync("trusted_proxies", Trunc(trustedProxies.Trim(), 500), ct);
    }

    private async Task UpsertConfigAsync(string key, string value, CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.SystemConfigs.FirstOrDefaultAsync(c => c.Key == key, ct);
        if (row is null)
            db.SystemConfigs.Add(new SystemConfig { Key = key, Value = value });
        else
            row.Value = value;
        await db.SaveChangesAsync(ct);
    }

    private static string Trunc(string s, int max) => s.Length > max ? s[..max] : s;
}
