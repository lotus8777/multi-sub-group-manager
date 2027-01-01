using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;
using MultiSubManager.Data.Entities;

namespace MultiSubManager.Services;

public sealed record ExternalRuleFetchResult(string File, bool Ok, string Message);
public sealed record RuleLinkCheckResult(string Name, bool Ok, string Detail);

public sealed record BuiltinRuleViewModel(
    string Key,
    string Label,
    string Match,
    string DefaultTarget,
    string EffectiveTarget,
    string? LiveTarget,
    bool Modified,
    bool DefaultCustom,
    string Source,
    int? Count);

public sealed record FailedSourceInfo(
    string SourceKey,
    string Name,
    string Error,
    DateTime? TimeUtc,
    DateTime? LastOkTimeUtc,
    int? Count);

public sealed record OverviewStats(
    int AirportsTotal,
    int AirportsEnabled,
    int AirportsFailed,
    List<FailedSourceInfo> FailedSources,
    int UpTotal,
    int UpEnabled,
    int UpDisabled,
    int UpModified,
    int PersonalTotal,
    int PersonalEnabled,
    int NodesAvailable,
    int GroupsCount,
    DateTime? LastPublishTimeUtc,
    string LastPublishTrigger,
    string LastPublishSummary,
    bool PendingPublish);

public sealed partial class ConfigBuilderService(
    IDbContextFactory<AppDbContext> dbFactory,
    PanelOptions options,
    UpstreamNodeService upstreamService,
    SafeHttpFetcher httpFetcher,
    ILogger<ConfigBuilderService> logger)
{
    public const string TestUrl = "https://cp.cloudflare.com/generate_204";
    public const int CooldownSeconds = 600;

    private readonly SemaphoreSlim _buildSem = new(2, 2);
    private readonly ConcurrentDictionary<int, SemaphoreSlim> _userBuildGates = new();
    private readonly ConcurrentDictionary<int, bool> _buildingUsers = new();
    private readonly ConcurrentDictionary<int, DateTime> _lastBuildByUser = new();
    private readonly ConcurrentDictionary<int, DateTime> _lastFetchByUser = new();

    public event Action<int>? BuildStateChanged;

    public bool IsUserBuilding(int userId) => _buildingUsers.ContainsKey(userId);

    private static readonly Dictionary<string, string> SrRegionRegex = new(StringComparer.Ordinal)
    {
        ["US"] = @"policy-regex-filter=^\[.*(?:🇺🇸|美国|US(?![A-Za-z])).*",
        ["JP"] = @"policy-regex-filter=^\[.*(?:🇯🇵|日本|JP-).*",
        ["SG"] = @"policy-regex-filter=^\[.*(?:🇸🇬|新加坡|SG-).*",
        ["TW"] = @"policy-regex-filter=^\[.*(?:🇹🇼|🇨🇳|台湾|TW-).*",
        ["KR"] = @"policy-regex-filter=^\[.*(?:🇰🇷|韩国|KR-).*",
        ["HK"] = @"policy-regex-filter=^\[.*(?:🇭🇰|香港|HK-).*",
        ["GB"] = @"policy-regex-filter=^\[.*(?:🇬🇧|英国|GB-).*",
        ["IN"] = @"policy-regex-filter=^\[.*(?:🇮🇳|印度(?![尼])|IN(?![A-Za-z])).*",
        ["DE"] = @"policy-regex-filter=^\[.*(?:🇩🇪|德国|DE-).*",
        ["ASIA"] = @"policy-regex-filter=^\[.*(?:日本|新加坡|台湾|韩国|香港|JP-|SG-|TW-|KR-|HK-).*",
        ["OTHER"] = @"policy-regex-filter=^\[(?!.*(?:🇺🇸|🇯🇵|🇸🇬|🇹🇼|🇨🇳|🇰🇷|🇭🇰|🇬🇧|🇮🇳|🇩🇪|美国|日本|新加坡|台湾|韩国|香港|英国|印度(?![尼])|德国|加宽|US(?![A-Za-z])|JP-|SG-|TW-|KR-|HK-|GB-|IN(?![A-Za-z])|DE-)).*",
        ["NOT_HK"] = @"policy-regex-filter=^\[(?!.*(?:香港|HK|加宽)).*",
    };

    private static readonly string[] DnsIps = ["223.5.5.5", "119.29.29.29", "114.114.114.114"];
    private static readonly string[] WhitelistSkipSections =
        ["苹果", "APPLE NEWS", "OneDrive", "Bing", "New Bing", "防止 bing", "Google Voice", "Telegram", "Copilot"];

    [GeneratedRegex(@"merged\.yaml: 节点 (\d+)")]
    private static partial Regex MergedNodesSummaryRegex();

    public async Task<(bool Ok, int? Count, string Error)> FetchOneSourceAsync(
        int userId, string sourceKey, bool isAdmin, CancellationToken ct = default)
    {
        if (!isAdmin)
        {
            var now = DateTime.UtcNow;
            if (_lastFetchByUser.TryGetValue(userId, out var last))
            {
                var wait = CooldownSeconds - (now - last).TotalSeconds;
                if (wait > 0)
                    return (false, null, $"拉取太频繁，请 {(int)wait + 1} 秒后再试");
            }
            _lastFetchByUser[userId] = now;
        }

        var sid = UpstreamNodeService.SanitizeKey(sourceKey);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        var src = await db.SubscriptionSources.FirstOrDefaultAsync(s => s.OwnerId == userId && s.SourceKey == sid, ct);
        if (user is null || src is null)
            return (false, null, "订阅源不存在");

        var (ok, count, err) = await FetchSourceInternalAsync(user.Username, src, ct);
        await db.SaveChangesAsync(ct);
        return (ok, count, err);
    }

    private async Task<(bool Ok, int? Count, string Error)> FetchSourceInternalAsync(
        string username, SubscriptionSource src, CancellationToken ct)
    {
        var now = DateTime.UtcNow;
        var path = upstreamService.GetSnapshotPath(username, src.SourceKey);
        try
        {
            var text = await httpFetcher.FetchStringAsync(src.Url, insecure: src.Insecure, ct: ct);
            Dictionary<string, object?>? data;
            try
            {
                data = YamlJsonHelper.DeserializeYamlDict(text);
            }
            catch
            {
                throw new InvalidOperationException("返回内容不是有效的 Clash 配置");
            }

            if (data is null || data.GetValueOrDefault("proxies") is not List<object?> proxies || proxies.Count == 0)
                throw new InvalidOperationException("返回内容不是含 proxies 的 Clash 配置");

            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
            await File.WriteAllTextAsync(tmp, text.Replace("\r\n", "\n"), new UTF8Encoding(false), ct);
            File.Move(tmp, path, overwrite: true);

            src.PrevNodeCount = src.LastNodeCount ?? src.PrevNodeCount;
            src.LastFetchTime = now;
            src.LastOkTime = now;
            src.LastFetchOk = true;
            src.LastNodeCount = proxies.Count;
            src.LastError = null;
            return (true, proxies.Count, "");
        }
        catch (Exception ex)
        {
            var msg = ex.Message.Length > 200 ? ex.Message[..200] : ex.Message;
            src.LastFetchTime = now;
            src.LastFetchOk = false;
            src.LastError = msg;
            return (false, null, msg);
        }
    }

    public async Task<List<ExternalRuleFetchResult>> FetchExternalRulesAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(options.RulesDir);
        using var sem = new SemaphoreSlim(4, 4);
        var tasks = RuleCatalog.ExternalRules.Select(async pair =>
        {
            var (file, url) = pair;
            await sem.WaitAsync(ct);
            try
            {
                var path = Path.Combine(options.RulesDir, file);
                try
                {
                    var text = await httpFetcher.FetchStringAsync(url, userAgent: "Mozilla/5.0", ct: ct);
                    if (!text.Contains("[Rule]", StringComparison.Ordinal))
                        throw new InvalidOperationException("返回内容缺少 [Rule] 段");
                    var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
                    await File.WriteAllTextAsync(tmp, text.Replace("\r\n", "\n"), new UTF8Encoding(false), ct);
                    File.Move(tmp, path, overwrite: true);
                    return new ExternalRuleFetchResult($"_rules/{file}", true, $"{text.Length / 1024} KB");
                }
                catch (Exception ex)
                {
                    var msg = ex.Message.Length > 120 ? ex.Message[..120] : ex.Message;
                    if (!File.Exists(path))
                        msg = $"{msg}（无旧快照）";
                    if (msg.Length > 120) msg = msg[..120];
                    return new ExternalRuleFetchResult($"_rules/{file}", false, msg);
                }
            }
            finally
            {
                sem.Release();
            }
        });
        return [.. (await Task.WhenAll(tasks))];
    }

    public async Task<List<RuleLinkCheckResult>> CheckRuleLinksAsync(CancellationToken ct = default)
    {
        var targets = new List<(string Name, string Url)>();
        foreach (var (name, prov) in RuleCatalog.Providers)
            targets.Add(($"Clash · {name}", prov.Url));

        var seenSr = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (key, list) in RuleCatalog.SrRulesetMap)
        {
            foreach (var bm in list)
            {
                var url = RuleCatalog.ResolveSrRulesetUrl(bm);
                if (seenSr.Add(url))
                {
                    var label = bm.StartsWith("http://", StringComparison.OrdinalIgnoreCase)
                                || bm.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                        ? key
                        : bm;
                    targets.Add(($"SR · {label}", url));
                }
            }
        }

        targets.Add(("GEOIP · geoip.dat", RuleCatalog.GeoxUrls["geoip"]));
        targets.Add(("GEOIP · geosite.dat", RuleCatalog.GeoxUrls["geosite"]));
        targets.Add(("GEOIP · Country.mmdb", RuleCatalog.GeoxUrls["mmdb"]));

        using var sem = new SemaphoreSlim(6, 6);
        var tasks = targets.Select(async t =>
        {
            await sem.WaitAsync(ct);
            try
            {
                var data = await httpFetcher.FetchBytesAsync(
                    t.Url, timeoutSeconds: 20, maxBytes: 32 * 1024 * 1024, userAgent: "Mozilla/5.0", ct: ct);
                if (t.Url.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)
                    || t.Url.EndsWith(".list", StringComparison.OrdinalIgnoreCase))
                {
                    var text = Encoding.UTF8.GetString(data);
                    var count = 0;
                    foreach (var ln in text.AsSpan().EnumerateLines())
                    {
                        var s = ln.Trim();
                        if (s.Length > 0 && s[0] != '#' && !s.StartsWith("payload:", StringComparison.Ordinal))
                            count++;
                    }
                    return new RuleLinkCheckResult(t.Name, true, $"{count} 条");
                }
                var kb = data.Length / 1024.0;
                return new RuleLinkCheckResult(t.Name, true, kb < 1 ? $"{kb:F1} KB" : $"{kb:F0} KB");
            }
            catch (Exception ex)
            {
                var msg = $"{ex.GetType().Name}: {ex.Message}";
                if (msg.Length > 120) msg = msg[..120];
                return new RuleLinkCheckResult(t.Name, false, msg);
            }
            finally
            {
                sem.Release();
            }
        });

        return [.. (await Task.WhenAll(tasks))];
    }

    public async Task<(bool Ok, int Code, string Output)> TriggerManualBuildAsync(
        int userId, bool isAdmin, CancellationToken ct = default)
    {
        await using (var db = await dbFactory.CreateDbContextAsync(ct))
        {
            var hasSource = await db.SubscriptionSources.AnyAsync(s => s.OwnerId == userId, ct);
            var hasNode = await db.PersonalNodes.AnyAsync(n => n.OwnerId == userId, ct);
            if (!isAdmin && !hasSource && !hasNode)
            {
                const string msg = "还没有订阅链接或个人节点，请先添加后再构建";
                return (false, 400, msg);
            }
        }

        if (_buildingUsers.ContainsKey(userId))
            return (false, 429, "当前已有构建正在进行中，请稍候");

        if (!isAdmin && _lastBuildByUser.TryGetValue(userId, out var last))
        {
            var wait = CooldownSeconds - (DateTime.UtcNow - last).TotalSeconds;
            if (wait > 0)
            {
                var msg = $"构建太频繁，请 {(int)(wait / 60) + 1} 分钟后再试（系统每 6 小时自动构建）";
                return (false, 429, msg);
            }
        }

        if (!_buildingUsers.TryAdd(userId, true))
            return (false, 429, "当前已有构建正在进行中，请稍候");

        if (!isAdmin) _lastBuildByUser[userId] = DateTime.UtcNow;
        NotifyBuildStateChanged(userId);

        try
        {
            if (!await _buildSem.WaitAsync(TimeSpan.FromSeconds(5), ct))
                return (false, 429, "当前构建任务繁忙，请稍后再试");

            try
            {
                var logSb = new StringBuilder();
                var extResults = await FetchExternalRulesAsync(ct);
                foreach (var er in extResults)
                    logSb.AppendLine(er.Ok ? $"[规则拉取成功] {er.File}" : $"[规则拉取失败] {er.File}: {er.Message}");

                var userIds = isAdmin
                    ? await GetAllEnabledUserIdsAsync(ct)
                    : new List<int> { userId };

                string callerLog = "";
                foreach (var uid in userIds)
                {
                    try
                    {
                        var (_, outText) = await BuildSingleUserCoreAsync(uid, force: true, trigger: "manual", prefixLog: logSb.ToString(), ct: ct);
                        if (uid == userId) callerLog = outText;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                    catch (Exception ex)
                    {
                        logger.LogError(ex, "Manual batch build failed for user {UserId}", uid);
                        if (uid == userId) callerLog = ex.Message;
                    }
                }
                return (true, 0, callerLog);
            }
            finally
            {
                _buildSem.Release();
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Manual build failed for user {UserId}", userId);
            return (false, 1, ex.Message);
        }
        finally
        {
            _buildingUsers.TryRemove(userId, out _);
            NotifyBuildStateChanged(userId);
        }
    }

    public async Task<(List<ExternalRuleFetchResult> Files, List<RuleLinkCheckResult> Links, bool BuildOk, string Output)> RefreshRulesAndRebuildAllAsync(
        CancellationToken ct = default)
    {
        if (!await _buildSem.WaitAsync(TimeSpan.FromSeconds(5), ct))
            return ([], [], false, "当前构建任务繁忙，请稍后再试");

        try
        {
            var files = await FetchExternalRulesAsync(ct);
            var links = await CheckRuleLinksAsync(ct);

            var logSb = new StringBuilder();
            foreach (var er in files)
                logSb.AppendLine(er.Ok ? $"[规则拉取成功] {er.File}" : $"[规则拉取失败] {er.File}: {er.Message}");

            var userIds = await GetAllEnabledUserIdsAsync(ct);
            var allOk = true;
            var allOut = new StringBuilder();
            foreach (var uid in userIds)
            {
                try
                {
                    var (ok, outText) = await BuildSingleUserCoreAsync(uid, force: true, trigger: "manual", prefixLog: logSb.ToString(), ct: ct);
                    if (!ok) allOk = false;
                    allOut.Append(outText);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    allOk = false;
                    logger.LogError(ex, "Refresh rebuild failed for user {UserId}", uid);
                    allOut.AppendLine($"[用户 {uid}] 构建异常: {ex.Message}");
                }
            }
            return (files, links, allOk, allOut.ToString());
        }
        finally
        {
            _buildSem.Release();
        }
    }

    public async Task RunAutoBuildAllAsync(CancellationToken ct = default)
    {
        if (!await _buildSem.WaitAsync(TimeSpan.FromSeconds(10), ct))
        {
            logger.LogWarning("Auto-build skipped because build semaphore is busy.");
            return;
        }

        try
        {
            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var activeUsers = await db.Users.AsNoTracking()
                .Where(u => !u.IsDisabled && (u.Sources.Any(s => s.Enabled) || u.PersonalNodes.Any(n => n.Enabled)))
                .OrderByDescending(u => u.IsAdmin).ThenBy(u => u.Id)
                .Select(u => u.Id)
                .ToListAsync(ct);

            if (activeUsers.Count == 0)
            {
                logger.LogInformation("[跳过自动构建] 暂无已启用的订阅地址或个人节点，跳过本次 6 小时自动构建");
                return;
            }

            var files = await FetchExternalRulesAsync(ct);
            var prefixSb = new StringBuilder();
            foreach (var er in files)
                prefixSb.AppendLine(er.Ok ? $"[规则拉取成功] {er.File}" : $"[规则拉取失败] {er.File}: {er.Message}");

            foreach (var uid in activeUsers)
            {
                try
                {
                    await BuildSingleUserCoreAsync(uid, force: false, trigger: "auto", prefixLog: prefixSb.ToString(), ct: ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Auto-build failed for user {UserId}", uid);
                }
            }
        }
        finally
        {
            _buildSem.Release();
        }
    }

    private async Task<List<int>> GetAllEnabledUserIdsAsync(CancellationToken ct)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.Users.AsNoTracking()
            .Where(u => !u.IsDisabled)
            .OrderByDescending(u => u.IsAdmin).ThenBy(u => u.Id)
            .Select(u => u.Id)
            .ToListAsync(ct);
    }

    public async Task<(bool Ok, string Output)> BuildSingleUserCoreAsync(
        int userId, bool force, string trigger, string prefixLog = "", CancellationToken ct = default)
    {
        var gate = _userBuildGates.GetOrAdd(userId, _ => new SemaphoreSlim(1, 1));
        if (!await gate.WaitAsync(0, ct))
            return (false, "该用户的构建正在进行中，请稍候\n");

        try
        {
            return await BuildSingleUserCoreUnlockedAsync(userId, force, trigger, prefixLog, ct);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<(bool Ok, string Output)> BuildSingleUserCoreUnlockedAsync(
        int userId, bool force, string trigger, string prefixLog = "", CancellationToken ct = default)
    {
        var sb = new StringBuilder();
        if (!string.IsNullOrEmpty(prefixLog)) sb.Append(prefixLog);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null) return (false, "用户不存在");

        var sources = await db.SubscriptionSources
            .Where(s => s.OwnerId == userId && s.Enabled)
            .OrderBy(s => s.SortOrder).ThenBy(s => s.Id)
            .ToListAsync(ct);

        foreach (var src in sources)
        {
            var (fok, fcnt, ferr) = await FetchSourceInternalAsync(user.Username, src, ct);
            if (fok)
            {
                sb.AppendLine($"[拉取成功] {src.Name}: {fcnt} 个节点");
            }

            else
            {
                var hasSnap = File.Exists(upstreamService.GetSnapshotPath(user.Username, src.SourceKey));
                sb.AppendLine(hasSnap
                    ? $"[拉取失败] {src.Name}: {ferr}，使用旧快照"
                    : $"[拉取失败] {src.Name}: {ferr}，且无旧快照，跳过");
            }
        }
        await db.SaveChangesAsync(ct);

        var (upstream, _) = await upstreamService.LoadUpstreamNodesAsync(userId, ct);
        var seenSig = upstream.Select(n => V2LinkParser.ComputeNodeSignature(n.Proxy)).ToHashSet(StringComparer.Ordinal);
        var seenName = upstream.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var nodes = upstream.Where(n => n.Enabled).ToList();

        var groups = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .OrderBy(g => g.SortOrder).ThenBy(g => g.Id)
            .ToListAsync(ct);
        var validPgSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var publicPgNames = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();

        var personalRows = await db.PersonalNodes.AsNoTracking()
            .Where(n => n.OwnerId == userId && n.Enabled)
            .OrderBy(n => n.SortOrder).ThenBy(n => n.Id)
            .ToListAsync(ct);

        foreach (var pn in personalRows)
        {
            var proxy = YamlJsonHelper.ParseJsonDict(pn.ClashProxyJson);
            var ptype = Convert.ToString(proxy.GetValueOrDefault("type"), CultureInfo.InvariantCulture) ?? "";
            if (ptype is not ("vless" or "vmess" or "trojan" or "ss" or "hysteria2" or "anytls"))
            {
                sb.AppendLine($"[单节点] 跳过不支持的协议: {pn.Name}");
                continue;
            }
            var server = Convert.ToString(proxy.GetValueOrDefault("server"), CultureInfo.InvariantCulture) ?? "";
            if (string.IsNullOrEmpty(server) || !int.TryParse(Convert.ToString(proxy.GetValueOrDefault("port"), CultureInfo.InvariantCulture), out var port) || port <= 0)
            {
                sb.AppendLine($"[单节点] 跳过缺少服务器/端口的节点: {pn.Name}");
                continue;
            }

            var clone = new Dictionary<string, object?>(proxy, StringComparer.Ordinal);
            var baseName = $"[单节点] {(string.IsNullOrWhiteSpace(pn.Name) ? "single" : pn.Name)}";
            var newName = baseName;
            for (var idx = 2; !seenName.Add(newName); idx++)

            {
                newName = $"{baseName} #{idx}";
            }
            clone["name"] = newName;

            var sig = V2LinkParser.ComputeNodeSignature(clone);
            if (!seenSig.Add(sig))
            {
                sb.AppendLine($"[单节点] 与已有节点重复，跳过: {newName}");
                continue;
            }

            var reg = !string.IsNullOrEmpty(pn.Region) && RegionDetector.Regions.ContainsKey(pn.Region)
                ? pn.Region
                : RegionDetector.DetectRegion(newName);

            var pgroups = YamlJsonHelper.ParseNullableStringList(pn.PolicyGroupsJson)?
                .Where(validPgSet.Contains).ToList();
            if (pgroups is null || pgroups.Count == 0)
                pgroups = [.. publicPgNames];

            nodes.Add(new UpstreamNodeDto(
                Id: pn.NodeKey,
                Name: newName,
                Protocol: ptype,
                Server: server,
                Port: port,
                Tag: "单节点",
                Ai: false,
                Region: reg,
                AutoRegion: reg ?? "",
                Enabled: true,
                PackGroups: ["full"],
                PolicyGroups: pgroups,
                Overridden: false,
                Proxy: clone,
                IsSingle: true));
            sb.AppendLine($"[单节点] 已加载: {newName} (地区 {(string.IsNullOrEmpty(reg) ? "全量" : reg)})");
        }

        // Check unchanged on auto build
        var outDir = Path.Combine(options.UsersOutDir, user.Username);
        var pubDir = Path.Combine(options.PublishedUsersDir, user.Username);
        var mergedPath = Path.Combine(outDir, "merged.yaml");

        if (!force && File.Exists(mergedPath))
        {
            try
            {
                var existingDict = YamlJsonHelper.DeserializeYamlDict(await File.ReadAllTextAsync(mergedPath, ct));
                var existingProxies = existingDict?.GetValueOrDefault("proxies") as List<object?>;
                if (existingProxies is not null && existingProxies.Count == nodes.Count)
                {
                    var same = true;
                    for (var i = 0; i < nodes.Count; i++)
                    {
                        if (existingProxies[i] is not Dictionary<string, object?> ep
                            || V2LinkParser.ComputeNodeSignature(ep) != V2LinkParser.ComputeNodeSignature(nodes[i].Proxy)
                            || Convert.ToString(ep.GetValueOrDefault("name"), CultureInfo.InvariantCulture) != nodes[i].Name)
                        {
                            same = false;
                            break;
                        }
                    }
                    if (same)
                    {
                        sb.AppendLine("[无变化] 有效节点与当前配置文件一致，无需更新配置文件（加 --force 可强制重建）");
                        await SaveBuildLogAsync(db, userId, trigger, sb.ToString(), true, ct);
                        return (true, sb.ToString());
                    }
                }
            }
            catch { }
        }

        bool InSlice(UpstreamNodeDto n)
        {
            if (n.Region == "HK" && !n.IsSingle) return false;
            if (n.PackGroups is not null) return n.PackGroups.Contains("full");
            return true;
        }

        var selected = nodes.Where(InSlice).ToList();
        var (cfg, total, pureCount, fbCount, mineCount) = await BuildClashConfigAsync(db, userId, selected, true, nodes, groups, ct);

        var selectedNames = selected.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var hkNodes = nodes.Where(n => n.Region == "HK" && !selectedNames.Contains(n.Name)).ToList();
        var urisBuilder = new StringBuilder();
        foreach (var n in selected.Concat(hkNodes))
        {
            try
            {
                urisBuilder.Append(V2LinkParser.ProxyToUri(n.Proxy)).Append('\n');
            }
            catch (Exception ex)
            {
                sb.AppendLine($"[URI转换跳过] {n.Name}: {ex.Message}");
            }
        }
        var urisText = urisBuilder.ToString();
        var v2rayB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(urisText));
        var srConf = await BuildShadowrocketConfAsync(db, userId, groups, ct);
        var clashYaml = YamlJsonHelper.SerializeYaml(cfg);

        Directory.CreateDirectory(outDir);
        Directory.CreateDirectory(pubDir);

        var utf8NoBom = new UTF8Encoding(false);
        await AtomicWriteTextAsync(Path.Combine(outDir, "merged.yaml"), clashYaml, utf8NoBom, ct);
        await AtomicWriteTextAsync(Path.Combine(outDir, "shadowrocket_nodes.txt"), urisText, utf8NoBom, ct);
        await AtomicWriteTextAsync(Path.Combine(outDir, "v2ray.txt"), v2rayB64, utf8NoBom, ct);
        await AtomicWriteTextAsync(Path.Combine(outDir, "shadowrocket_rules.conf"), srConf, utf8NoBom, ct);

        await AtomicWriteTextAsync(Path.Combine(pubDir, "merged.yaml"), clashYaml, utf8NoBom, ct);
        await AtomicWriteTextAsync(Path.Combine(pubDir, "shadowrocket_nodes.txt"), urisText, utf8NoBom, ct);
        await AtomicWriteTextAsync(Path.Combine(pubDir, "v2ray.txt"), v2rayB64, utf8NoBom, ct);
        await AtomicWriteTextAsync(Path.Combine(pubDir, "shadowrocket_rules.conf"), srConf, utf8NoBom, ct);

        sb.AppendLine($"[用户 {user.Username}] merged.yaml: 节点 {total}, 纯净专线 节点 {pureCount}, 故障转移 {fbCount}, 挖矿专用 {mineCount}");
        await SaveBuildLogAsync(db, userId, trigger, sb.ToString(), true, ct);
        return (true, sb.ToString());
    }

    private static int CountOccurrences(ReadOnlySpan<char> text, ReadOnlySpan<char> value)
    {
        var count = 0;
        var pos = 0;
        while (pos < text.Length)
        {
            var idx = text[pos..].IndexOf(value, StringComparison.Ordinal);
            if (idx < 0) break;
            count++;
            pos += idx + value.Length;
        }
        return count;
    }

    private static async Task AtomicWriteTextAsync(string path, string content, Encoding enc, CancellationToken ct)
    {
        var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
        await File.WriteAllTextAsync(tmp, content.Replace("\r\n", "\n"), enc, ct);
        File.Move(tmp, path, overwrite: true);
    }

    private async Task SaveBuildLogAsync(
        AppDbContext db, int userId, string trigger, string detailText, bool succeeded, CancellationToken ct)
    {
        var summary = "";
        var m = MergedNodesSummaryRegex().Match(detailText);
        if (m.Success) summary = $"节点 {m.Groups[1].Value}";
        if (detailText.Contains("[无变化]", StringComparison.Ordinal)) summary = "无变化";
        var fails = CountOccurrences(detailText.AsSpan(), "[拉取失败]");
        if (fails > 0) summary = (string.IsNullOrEmpty(summary) ? "" : summary + " · ") + $"{fails} 个源拉取失败";

        db.BuildLogs.Add(new BuildLogRecord
        {
            OwnerId = userId,
            CreatedAt = DateTime.UtcNow,
            Trigger = trigger,
            Summary = summary,
            DetailText = detailText.TrimEnd('\n'),
            Succeeded = succeeded,
        });
        await db.SaveChangesAsync(ct);

        var cutoff = DateTime.UtcNow.AddDays(-30);
        await db.BuildLogs.Where(b => b.OwnerId == userId && b.CreatedAt < cutoff).ExecuteDeleteAsync(ct);

        var excessIds = await db.BuildLogs.AsNoTracking()
            .Where(b => b.OwnerId == userId)
            .OrderByDescending(b => b.Id)
            .Skip(300)
            .Select(b => b.Id)
            .ToListAsync(ct);
        if (excessIds.Count > 0)
            await db.BuildLogs.Where(b => excessIds.Contains(b.Id)).ExecuteDeleteAsync(ct);
    }

    private async Task<(Dictionary<string, object?> Config, int Total, int PureCount, int FbCount, int MineCount)> BuildClashConfigAsync(
        AppDbContext db,
        int userId,
        List<UpstreamNodeDto> selected,
        bool withExtra,
        List<UpstreamNodeDto> allNodes,
        List<PolicyGroup> groupsMeta,
        CancellationToken ct)
    {
        var publicNames = groupsMeta.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();
        var googleFirstNode = (await db.SystemConfigs.AsNoTracking()
            .Where(c => c.Key == "google_first_node")
            .Select(c => c.Value)
            .FirstOrDefaultAsync(ct)) ?? "";

        bool InGroup(UpstreamNodeDto n, string gName)
        {
            var pg = n.PolicyGroups ?? publicNames;
            return pg.Contains(gName, StringComparer.Ordinal);
        }

        var included = selected.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var proxyNodes = new List<UpstreamNodeDto>(selected);
        foreach (var n in allNodes)
        {
            if (!included.Contains(n.Name) && !n.IsSingle)
                proxyNodes.Add(n);
        }
        var proxies = proxyNodes.ConvertAll(n => n.Proxy);

        static bool RegionOk(UpstreamNodeDto n, string region)
        {
            var r = n.Region;
            return region switch
            {
                "NONE" => false,
                "" => true,
                "NOT_HK" => r != "HK",
                "ASIA" => r is not null && RegionDetector.AsianRegions.Contains(r),
                "OTHER" => r is null || !RegionDetector.CountryGroupCodes.Contains(r),
                _ => r == region,
            };
        }

        var members = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var g in groupsMeta)
        {
            var names = proxyNodes
                .Where(n => InGroup(n, g.Name) && RegionOk(n, g.Region) && !(n.PackGroups?.Count == 0))
                .Select(n => n.Name)
                .ToList();

            if (g.Name == "Google" && !string.IsNullOrEmpty(googleFirstNode) && names.Remove(googleFirstNode))
                names.Insert(0, googleFirstNode);

            members[g.Name] = names;
        }

        bool IsCountryGroup(PolicyGroup g) => g.Region is not ("" or "NOT_HK" or "ASIA" or "NONE");

        var emittedCountry = withExtra
            ? groupsMeta.Where(g => IsCountryGroup(g) && members[g.Name].Count > 0).Select(g => g.Name).ToList()
            : [];

        var emitted = new List<string>();
        foreach (var g in groupsMeta)
        {
            if (IsCountryGroup(g) && (!withExtra || members[g.Name].Count == 0))
                continue;
            emitted.Add(g.Name);
        }
        var emittedSet = emitted.ToHashSet(StringComparer.Ordinal);

        List<string> FilterRefs(string? json) => [.. YamlJsonHelper.ParseStringList(json).Where(r => emittedSet.Contains(r) || r is "DIRECT" or "REJECT" or "REJECT-DROP")];

        List<string> CountryRefs(PolicyGroup g)
        {
            if (IsCountryGroup(g)) return [];
            if (g.IncludeCountry == "none") return [];
            return [.. emittedCountry];
        }

        var proxyGroups = new List<Dictionary<string, object?>>();
        foreach (var g in groupsMeta)
        {
            if (!emittedSet.Contains(g.Name)) continue;

            var plist = new List<string>();
            plist.AddRange(FilterRefs(g.PrefixJson));
            plist.AddRange(members[g.Name]);
            plist.AddRange(CountryRefs(g));
            plist.AddRange(FilterRefs(g.SuffixJson));
            if (plist.Count == 0) plist.Add("DIRECT");

            var plistObj = plist.Cast<object?>().ToList();
            if (g.Type == "url-test")
            {
                proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = g.Name,
                    ["type"] = "url-test",
                    ["url"] = string.IsNullOrEmpty(g.TestUrl) ? TestUrl : g.TestUrl,
                    ["interval"] = g.Interval ?? 180,
                    ["tolerance"] = g.Tolerance ?? 25,
                    ["lazy"] = true,
                    ["proxies"] = plistObj,
                });
            }
            else if (g.Type == "fallback")
            {
                proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = g.Name,
                    ["type"] = "fallback",
                    ["url"] = string.IsNullOrEmpty(g.TestUrl) ? TestUrl : g.TestUrl,
                    ["interval"] = g.Interval ?? 300,
                    ["lazy"] = true,
                    ["proxies"] = plistObj,
                });
            }
            else
            {
                proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = g.Name,
                    ["type"] = "select",
                    ["proxies"] = plistObj,
                });
            }
        }

        var exitGroup = emittedSet.Contains("漏网之鱼") ? "漏网之鱼" : (emitted.FirstOrDefault() ?? "DIRECT");
        var fallback = emittedSet.Contains("自动选择") ? "自动选择" : exitGroup;

        var providersDict = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var (name, prov) in RuleCatalog.Providers)
        {
            providersDict[name] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["type"] = prov.Type,
                ["behavior"] = prov.Behavior,
                ["format"] = prov.Format,
                ["url"] = prov.Url,
                ["path"] = prov.Path,
                ["proxy"] = prov.Proxy,
                ["interval"] = prov.Interval,
            };
        }

        var rawRules = await BuildCommonRulesAsync(db, userId, exitGroup, ct);
        var sanitizedRules = RuleCatalog.SanitizeRuleTargets(rawRules, emittedSet, fallback);

        var cfg = BuildHeader();
        cfg["proxies"] = proxies.Cast<object?>().ToList();
        cfg["proxy-groups"] = proxyGroups.Cast<object?>().ToList();
        cfg["rule-providers"] = providersDict;
        cfg["rules"] = sanitizedRules.Cast<object?>().ToList();

        var pureCount = members.GetValueOrDefault("纯净专线")?.Count ?? 0;
        var fbCount = members.GetValueOrDefault("故障转移")?.Count ?? 0;
        var mineCount = members.GetValueOrDefault("挖矿专用")?.Count ?? 0;

        return (cfg, selected.Count, pureCount, fbCount, mineCount);
    }

    private async Task<List<string>> BuildCommonRulesAsync(AppDbContext db, int userId, string matchGroup, CancellationToken ct)
    {
        const string proxy = "自动选择";
        var (srProxySup, srDirectSup) = LoadSrWhitelistSupplements(proxy);

        var customRules = await db.CustomRules.AsNoTracking()
            .Where(r => r.OwnerId == userId && r.Enabled)
            .OrderBy(r => r.SortOrder).ThenBy(r => r.Id)
            .ToListAsync(ct);

        var builtinDefaults = await db.BuiltinRules.AsNoTracking()
            .Where(b => !string.IsNullOrEmpty(b.DefaultTarget))
            .OrderBy(b => b.SortOrder)
            .Select(b => new RuleOverrideInput(b.Key, b.DefaultTarget, true))
            .ToListAsync(ct);

        var userOverrides = await db.RuleOverrides.AsNoTracking()
            .Where(o => o.OwnerId == userId && o.Enabled)
            .OrderBy(o => o.SortOrder).ThenBy(o => o.Id)
            .Select(o => new RuleOverrideInput(o.RuleKey, o.Target, o.Enabled))
            .ToListAsync(ct);

        var rules = new List<string>
        {
            "DOMAIN,cp.cloudflare.com,DIRECT",
            $"IP-CIDR,1.1.1.1/32,{proxy},no-resolve",
            $"IP-CIDR,1.0.0.1/32,{proxy},no-resolve",
            $"IP-CIDR,8.8.8.8/32,{proxy},no-resolve",
            $"IP-CIDR,8.8.4.4/32,{proxy},no-resolve",
            "AND,((DST-PORT,443),(NETWORK,UDP)),REJECT",
            "DOMAIN,ntp.aliyun.com,DIRECT",
        };

        foreach (var cr in customRules)
        {
            if (!string.IsNullOrWhiteSpace(cr.RuleType) && !string.IsNullOrWhiteSpace(cr.Value) && !string.IsNullOrWhiteSpace(cr.Target))
                rules.Add($"{cr.RuleType.Trim()},{cr.Value.Trim()},{cr.Target.Trim()}");
        }

        rules.Add("RULE-SET,applications,DIRECT");
        rules.AddRange(RuleCatalog.GoogleDomainSuffix.Select(d => $"DOMAIN-SUFFIX,{d},Google"));
        rules.AddRange(RuleCatalog.MetaDomainSuffix.Select(d => $"DOMAIN-SUFFIX,{d},Meta"));
        rules.Add("RULE-SET,Meta-Site,Meta");
        rules.AddRange(RuleCatalog.MetaIpCidrs.Select(c => $"IP-CIDR,{c},Meta"));
        rules.AddRange(RuleCatalog.ClaudeDomainSuffix.Select(d => $"DOMAIN-SUFFIX,{d},Claude"));
        rules.AddRange(RuleCatalog.ClaudeIpCidrs.Select(c => $"IP-CIDR,{c},Claude"));
        rules.AddRange(RuleCatalog.AppleDomainSuffix.Select(d => $"DOMAIN-SUFFIX,{d},Apple"));
        rules.AddRange(RuleCatalog.AppleIpCidrs.Select(c => $"IP-CIDR,{c},Apple"));
        rules.AddRange(RuleCatalog.AiDomainSuffix.Select(d => $"DOMAIN-SUFFIX,{d},手动选择"));
        rules.Add("RULE-SET,AI-Site,手动选择");
        rules.Add("RULE-SET,OpenAI-Site,手动选择");
        rules.Add("RULE-SET,AI-IP,手动选择");
        rules.Add("RULE-SET,OpenAI-IP,手动选择");

        foreach (var gk in RuleCatalog.IpSensitiveGroupKeys)
        {
            if (RuleCatalog.GroupPairs.TryGetValue(gk, out var pairs))
            {
                foreach (var (kind, val) in pairs)
                    rules.Add($"{kind},{val},手动选择");
            }
        }

        rules.AddRange(RuleCatalog.MiningDomainSuffix.Select(d => $"DOMAIN-SUFFIX,{d},挖矿专用"));
        rules.AddRange(RuleCatalog.MiningIpCidrs.Select(c => $"IP-CIDR,{c},挖矿专用"));
        rules.Add("RULE-SET,reject,Rejected");
        rules.Add("RULE-SET,anti-ad,Rejected");
        rules.Add("RULE-SET,home-dns-adblock,Rejected");
        rules.Add($"DOMAIN-KEYWORD,msftconnecttest.com,{proxy}");
        rules.Add($"DOMAIN-KEYWORD,msftncsi.com,{proxy}");
        rules.Add("RULE-SET,Telegram-Site,Telegram");
        foreach (var n in new[] { "Bahamut", "Netflix", "Speedtest", "Spotify", "Steam" })
            rules.Add($"RULE-SET,{n}-Site,{proxy}");
        rules.Add("RULE-SET,Discord-Site,手动选择");
        rules.Add("RULE-SET,TikTok-Site,手动选择");
        rules.AddRange(srProxySup);
        rules.Add("RULE-SET,Bilibili-Site,DIRECT");
        rules.Add("RULE-SET,apple,DIRECT");
        rules.Add("RULE-SET,icloud,DIRECT");
        rules.AddRange(RuleCatalog.YoutubeDomains.Select(d => $"DOMAIN-SUFFIX,{d},YouTube"));
        rules.Add("RULE-SET,google,Google");
        rules.Add("RULE-SET,GoogleFCM-Site,Google");
        rules.Add("RULE-SET,Microsoft-Site,DIRECT");
        rules.Add($"RULE-SET,gfw,{proxy}");
        rules.Add($"RULE-SET,greatfire,{proxy}");
        rules.Add($"RULE-SET,proxy,{proxy}");
        rules.Add($"RULE-SET,tld-not-cn,{proxy}");
        rules.Add("RULE-SET,direct,DIRECT");
        rules.Add("RULE-SET,private,DIRECT");
        rules.AddRange(srDirectSup);
        rules.Add("RULE-SET,lancidr,DIRECT");
        rules.Add("RULE-SET,Bilibili-IP,DIRECT");
        rules.Add($"RULE-SET,Netflix-IP,{proxy}");
        rules.Add($"RULE-SET,Spotify-IP,{proxy}");
        rules.Add("RULE-SET,telegramcidr,Telegram");
        rules.Add("RULE-SET,Apple-IP,DIRECT");
        rules.Add("RULE-SET,Google-IP,Google");
        rules.Add("RULE-SET,cncidr,DIRECT");
        rules.Add("GEOIP,CN,DIRECT");
        rules.Add($"MATCH,{matchGroup}");

        return RuleCatalog.ApplyOverrides(
            RuleCatalog.AddNoResolve(rules),
            builtinDefaults.Concat(userOverrides));
    }

    private (List<string> ProxyRules, List<string> DirectRules) LoadSrWhitelistSupplements(string proxyGroup)
    {
        var proxyRules = new List<string>();
        var directRules = new List<string>();
        var path = Path.Combine(options.RulesDir, "sr_top500_whitelist.conf");
        if (!File.Exists(path)) return (proxyRules, directRules);

        var seen = new HashSet<(string, string)>();
        var inRule = false;
        var section = "";

        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (string.IsNullOrEmpty(line)) continue;
            if (line.StartsWith('['))
            {
                inRule = line == "[Rule]";
                continue;
            }
            if (!inRule) continue;
            if (line.StartsWith('#'))
            {
                section = line;
                continue;
            }

            var hashIdx = line.IndexOf('#');
            var clean = (hashIdx >= 0 ? line[..hashIdx] : line).Trim();
            var parts = clean.Split(',').Select(p => p.Trim()).ToArray();
            if (parts.Length < 3) continue;

            var kind = parts[0];
            var val = parts[1];
            var target = parts[2].ToUpperInvariant();
            if (kind is not ("DOMAIN-SUFFIX" or "DOMAIN" or "DOMAIN-KEYWORD" or "IP-CIDR")) continue;
            if (kind == "IP-CIDR" && val.Contains(':')) continue;
            if (kind == "DOMAIN-SUFFIX" && val == "cn") continue;
            if (kind == "IP-CIDR" && val is "192.168.0.0/16" or "10.0.0.0/8" or "172.16.0.0/12" or "127.0.0.0/8") continue;
            if (WhitelistSkipSections.Any(kw => section.Contains(kw, StringComparison.OrdinalIgnoreCase))) continue;
            if (kind is "DOMAIN-SUFFIX" or "DOMAIN" && RuleCatalog.ProtectedDomains.Contains(val)) continue;
            if (!seen.Add((kind, val))) continue;

            if (target == "PROXY")
            {
                var r = $"{kind},{val},{proxyGroup}";
                if (kind == "IP-CIDR") r += ",no-resolve";
                proxyRules.Add(r);
            }
            else if (target == "DIRECT")
            {
                var r = $"{kind},{val},DIRECT";
                if (kind == "IP-CIDR") r += ",no-resolve";
                directRules.Add(r);
            }
        }

        return (proxyRules, directRules);
    }

    private async Task<string> BuildShadowrocketConfAsync(
        AppDbContext db, int userId, List<PolicyGroup> groupsMeta, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# Shadowrocket 原生配置文件 (配合 shadowrocket_nodes_*.txt 节点文件使用)");
        sb.AppendLine("[General]");
        sb.AppendLine("bypass-system = true");
        sb.AppendLine("skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local, captive.apple.com");
        sb.AppendLine("tun-excluded-routes = 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32");
        sb.AppendLine("dns-server = 223.5.5.5, 119.29.29.29");
        sb.AppendLine("fallback-dns-server = https://1.1.1.1/dns-query, https://8.8.8.8/dns-query");
        sb.AppendLine("ipv6 = false");
        sb.AppendLine("prefer-ipv6 = false");
        sb.AppendLine("dns-direct-system = false");
        sb.AppendLine("icmp-auto-reply = true");
        sb.AppendLine("always-reject-url-rewrite = false");
        sb.AppendLine("private-ip-answer = true");
        sb.AppendLine("dns-direct-fallback-proxy = true");
        sb.AppendLine();
        sb.AppendLine("[Proxy Group]");
        sb.AppendLine("# 使用 policy-regex-filter 自动匹配已导入的节点，无需在 .conf 内硬编码复杂协议节点");

        var validSet = groupsMeta.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var publicNames = groupsMeta.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();
        var allSources = await db.SubscriptionSources.AsNoTracking()
            .Where(s => s.OwnerId == userId)
            .OrderBy(s => s.SortOrder).ThenBy(s => s.Id)
            .ToListAsync(ct);
        var singleNodes = await db.PersonalNodes.AsNoTracking()
            .Where(n => n.OwnerId == userId)
            .ToListAsync(ct);

        List<string> SrTagsFor(string groupName)
        {
            var tags = new List<string>();
            foreach (var s in allSources)
            {
                var eff = YamlJsonHelper.ParseNullableStringList(s.PolicyGroupsJson)?
                    .Where(validSet.Contains).ToList() ?? publicNames;
                if (eff.Contains(groupName, StringComparer.Ordinal) && !string.IsNullOrEmpty(s.Name) && !tags.Contains(s.Name, StringComparer.Ordinal))
                    tags.Add(s.Name);
            }
            if (singleNodes.Any(x => YamlJsonHelper.ParseStringList(x.PolicyGroupsJson).Contains(groupName, StringComparer.Ordinal)))
                tags.Add("单节点");
            return tags;
        }

        foreach (var g in groupsMeta)
        {
            string regex;
            if (SrRegionRegex.TryGetValue(g.Region, out var preset))
            {
                regex = preset;
            }
            else if (g.Region == "NONE")
            {
                regex = "";
            }

            else
            {
                var tags = SrTagsFor(g.Name);
                regex = tags.Count > 0
                    ? @"policy-regex-filter=^\[(?!.*(?:香港|HK))(" + string.Join('|', tags.Select(Regex.Escape)) + @")\]"
                    : "";
            }

            var prefix = YamlJsonHelper.ParseStringList(g.PrefixJson)
                .Where(x => validSet.Contains(x) || x is "DIRECT" or "REJECT")
                .ToList();

            if (g.Type == "url-test")
            {
                var parts = new List<string> { $"{g.Name} = url-test" };
                if (!string.IsNullOrEmpty(regex)) parts.Add(regex);
                parts.Add($"url={(string.IsNullOrEmpty(g.TestUrl) ? TestUrl : g.TestUrl)}");
                parts.Add($"interval={g.Interval ?? 180}");
                parts.Add($"tolerance={g.Tolerance ?? 25}");
                sb.AppendLine(string.Join(", ", parts));
            }
            else if (g.Type == "fallback")
            {
                var parts = new List<string> { $"{g.Name} = fallback" };
                if (!string.IsNullOrEmpty(regex)) parts.Add(regex);
                parts.Add("DIRECT");
                parts.Add($"url={(string.IsNullOrEmpty(g.TestUrl) ? TestUrl : g.TestUrl)}");
                parts.Add($"interval={g.Interval ?? 300}");
                sb.AppendLine(string.Join(", ", parts));
            }
            else
            {
                var parts = new List<string> { $"{g.Name} = select" };
                parts.AddRange(prefix);
                if (!string.IsNullOrEmpty(regex)) parts.Add(regex);
                if (prefix.Count == 0 && string.IsNullOrEmpty(regex)) parts.Add("DIRECT");
                sb.AppendLine(string.Join(", ", parts));
            }
        }

        sb.AppendLine();
        sb.AppendLine("[Rule]");
        var srExit = validSet.Contains("漏网之鱼") ? "漏网之鱼" : (validSet.OrderBy(x => x, StringComparer.Ordinal).FirstOrDefault() ?? "DIRECT");
        var srFb = validSet.Contains("自动选择") ? "自动选择" : srExit;
        var seenRs = new HashSet<string>(StringComparer.Ordinal);
        var rules = RuleCatalog.SanitizeRuleTargets(await BuildCommonRulesAsync(db, userId, srExit, ct), validSet, srFb);

        foreach (var r in rules)
        {
            if (r.StartsWith("AND,", StringComparison.Ordinal)) continue;
            var parts = r.Split(',');
            var kind = parts[0];
            if (kind == "MATCH" && parts.Length >= 2)
            {
                sb.AppendLine($"FINAL,{parts[1]}");
            }
            else if (kind == "RULE-SET" && parts.Length >= 3)
            {
                var rsName = parts[1];
                var target = parts[2];
                var folder = rsName.EndsWith("-Site", StringComparison.Ordinal) ? rsName[..^5]
                    : rsName.EndsWith("-IP", StringComparison.Ordinal) ? rsName[..^3]
                    : rsName;
                if (RuleCatalog.SrRulesetMap.TryGetValue(folder, out var list))
                {
                    foreach (var bm in list)
                    {
                        var srUrl = RuleCatalog.ResolveSrRulesetUrl(bm);
                        if (seenRs.Add(srUrl))
                            sb.AppendLine($"RULE-SET,{srUrl},{target}");
                    }
                }
            }
            else
            {
                sb.AppendLine(r);
            }
        }

        return sb.ToString().Replace("\r\n", "\n");
    }

    public static Dictionary<string, object?> BuildHeader()
    {
        return new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["port"] = 7890,
            ["socks-port"] = 7891,
            ["mixed-port"] = 7892,
            ["allow-lan"] = false,
            ["bind-address"] = "*",
            ["mode"] = "rule",
            ["log-level"] = "warning",
            ["ipv6"] = false,
            ["find-process-mode"] = "strict",
            ["external-controller"] = "127.0.0.1:9090",
            ["profile"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["store-selected"] = true,
                ["store-fake-ip"] = true,
            },
            ["unified-delay"] = true,
            ["tcp-concurrent"] = true,
            ["geo-auto-update"] = true,
            ["geo-update-interval"] = 24,
            ["geox-url"] = RuleCatalog.GeoxUrls.ToDictionary(kv => kv.Key, kv => (object?)kv.Value, StringComparer.Ordinal),
            ["ntp"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["enable"] = true,
                ["write-to-system"] = false,
                ["server"] = "ntp.aliyun.com",
                ["port"] = 123,
                ["interval"] = 30,
            },
            ["sniffer"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["enable"] = true,
                ["force-dns-mapping"] = true,
                ["parse-pure-ip"] = true,
            },
            ["dns"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["enable"] = true,
                ["listen"] = ":53",
                ["enhanced-mode"] = "fake-ip",
                ["fake-ip-range"] = "198.18.0.1/16",
                ["fake-ip-filter-mode"] = "blacklist",
                ["prefer-h3"] = false,
                ["respect-rules"] = true,
                ["use-hosts"] = false,
                ["use-system-hosts"] = false,
                ["ipv6"] = false,
                ["fake-ip-filter"] = new List<object?>
                {
                    "*.lan", "*.local", "*.arpa", "time.*.com", "ntp.*.com",
                    "+.market.xiaomi.com", "localhost.ptlogin2.qq.com",
                    "*.msftncsi.com", "www.msftconnecttest.com",
                },
                ["default-nameserver"] = new List<object?> { "223.5.5.5", "119.29.29.29" },
                ["proxy-server-nameserver"] = DnsIps.Cast<object?>().ToList(),
                ["direct-nameserver"] = DnsIps.Cast<object?>().ToList(),
                ["direct-nameserver-follow-policy"] = true,
                ["nameserver"] = new List<object?> { "https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query" },
                ["nameserver-policy"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["geosite:cn,private"] = new List<object?> { "223.5.5.5", "119.29.29.29" },
                },
            },
            ["tun"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["enable"] = true,
                ["stack"] = "system",
                ["auto-route"] = true,
                ["auto-detect-interface"] = true,
                ["strict-route"] = true,
                ["dns-hijack"] = new List<object?> { "any:53" },
                ["device"] = "SakuraiTunnel",
                ["mtu"] = 1500,
                ["endpoint-independent-nat"] = true,
            },
        };
    }

    public async Task<Dictionary<(string Kind, string Value), string>> GetLiveRuleTargetsAsync(int userId, CancellationToken ct = default)
    {
        var result = new Dictionary<(string Kind, string Value), string>();
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var username = await db.Users.AsNoTracking().Where(u => u.Id == userId).Select(u => u.Username).FirstOrDefaultAsync(ct);
        if (string.IsNullOrEmpty(username)) return result;

        var path = Path.Combine(options.UsersOutDir, username, "merged.yaml");
        if (!File.Exists(path)) return result;

        try
        {
            foreach (var rawLine in await File.ReadAllLinesAsync(path, ct))
            {
                var line = rawLine.Trim();
                if (!line.StartsWith("- ", StringComparison.Ordinal)) continue;
                var rule = line[2..].Trim();
                if (rule.Length >= 2 && ((rule[0] == '\'' && rule[^1] == '\'') || (rule[0] == '"' && rule[^1] == '"')))
                    rule = rule[1..^1];
                if (rule.StartsWith("MATCH,", StringComparison.Ordinal))
                {
                    result.TryAdd(("MATCH", ""), rule.Split(',', 2)[1].Trim());
                    continue;
                }
                var parts = rule.Split(',');
                if (parts.Length >= 3 && parts[0] != "AND")
                    result.TryAdd((parts[0], parts[1]), parts[2]);
            }
        }
        catch { }
        return result;
    }

    public async Task<List<BuiltinRuleViewModel>> GetBuiltinRulesViewAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var groupNames = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .Select(g => g.Name)
            .ToListAsync(ct);
        var validTargets = new HashSet<string>(RuleCatalog.BaseTargets, StringComparer.Ordinal);
        foreach (var gn in groupNames) validTargets.Add(gn);

        var overrides = await db.RuleOverrides.AsNoTracking()
            .Where(o => o.OwnerId == userId && o.Enabled)
            .ToDictionaryAsync(o => o.RuleKey, o => o.Target, StringComparer.Ordinal, ct);

        var builtinRows = await db.BuiltinRules.AsNoTracking()
            .OrderBy(b => b.SortOrder).ThenBy(b => b.Key)
            .ToListAsync(ct);

        var codeDefaults = RuleCatalog.OverridableRules.ToDictionary(r => r.Key, r => r.DefaultTarget, StringComparer.Ordinal);
        var live = await GetLiveRuleTargetsAsync(userId, ct);

        var result = new List<BuiltinRuleViewModel>(builtinRows.Count);
        foreach (var b in builtinRows)
        {
            var resolvedDef = RuleCatalog.ResolveTargetName(validTargets, b.DefaultTarget);
            var effRaw = overrides.TryGetValue(b.Key, out var ovTarget) ? ovTarget : resolvedDef;
            var eff = RuleCatalog.ResolveTargetName(validTargets, effRaw);

            var pairs = RuleCatalog.KeyPairs(b.Key);
            var lives = pairs.Select(p => live.GetValueOrDefault(p)).Where(x => !string.IsNullOrEmpty(x)).Distinct(StringComparer.Ordinal).ToList();
            string? liveTarget = lives.Count == 1 ? lives[0] : (lives.Count > 1 ? "混合" : null);

            var kind = b.Key.Split(':', 2)[0];
            var source = kind is "RULE-SET" or "GEOIP" ? "link" : (kind == "MATCH" ? "builtin" : "inline");
            int? count = kind == "GROUP" ? pairs.Count : null;
            var defaultCustom = codeDefaults.TryGetValue(b.Key, out var cd) && !string.Equals(cd, b.DefaultTarget, StringComparison.Ordinal);

            result.Add(new BuiltinRuleViewModel(
                b.Key, b.Label, b.Match, resolvedDef, eff, liveTarget,
                eff != resolvedDef, defaultCustom, source, count));
        }
        return result;
    }

    public async Task<OverviewStats> ComputeOverviewAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
            return new OverviewStats(0, 0, 0, [], 0, 0, 0, 0, 0, 0, 0, 0, null, "", "", false);

        var sources = await db.SubscriptionSources.AsNoTracking()
            .Where(s => s.OwnerId == userId)
            .OrderBy(s => s.SortOrder).ThenBy(s => s.Id)
            .ToListAsync(ct);

        var failedSources = new List<FailedSourceInfo>();
        var latestSnapUtc = DateTime.MinValue;
        foreach (var s in sources)
        {
            var sm = upstreamService.GetSnapshotMeta(user.Username, s.SourceKey);
            if (sm is not null && sm.LastWriteUtc > latestSnapUtc)
                latestSnapUtc = sm.LastWriteUtc;

            if (s.Enabled && s.LastFetchOk == false)
            {
                failedSources.Add(new FailedSourceInfo(
                    s.SourceKey,
                    string.IsNullOrEmpty(s.Name) ? s.SourceKey : s.Name,
                    string.IsNullOrEmpty(s.LastError) ? "拉取失败" : s.LastError,
                    s.LastFetchTime,
                    s.LastOkTime ?? sm?.LastWriteUtc,
                    s.LastNodeCount ?? sm?.Count));
            }
        }

        var (upNodes, _) = await upstreamService.LoadUpstreamNodesAsync(userId, ct);
        var upTotal = upNodes.Count;
        var upEnabled = upNodes.Count(n => n.Enabled);
        var upDisabled = upTotal - upEnabled;
        var upModified = upNodes.Count(n => n.Overridden);

        var personalNodes = await db.PersonalNodes.AsNoTracking().Where(n => n.OwnerId == userId).ToListAsync(ct);
        var personalTotal = personalNodes.Count;
        var personalEnabled = personalNodes.Count(n => n.Enabled);

        var groupsCount = await db.PolicyGroups.CountAsync(g => g.OwnerId == userId, ct);
        var latestBuild = await db.BuildLogs.AsNoTracking()
            .Where(b => b.OwnerId == userId)
            .OrderByDescending(b => b.Id)
            .FirstOrDefaultAsync(ct);

        var mergedPath = Path.Combine(options.UsersOutDir, user.Username, "merged.yaml");
        DateTime? mergedWriteUtc = File.Exists(mergedPath) ? File.GetLastWriteTimeUtc(mergedPath) : null;
        var lastPubUtc = latestBuild?.CreatedAt ?? mergedWriteUtc;
        var lastTrigger = latestBuild?.Trigger ?? "";
        var lastSummary = latestBuild?.Summary ?? "";

        var builtin = await GetBuiltinRulesViewAsync(userId, ct);
        var pending = builtin.Any(b => b.LiveTarget is not null && b.LiveTarget != b.EffectiveTarget);
        if (!pending)
        {
            if (mergedWriteUtc is not null)
            {
                if (latestSnapUtc > mergedWriteUtc.Value.AddSeconds(1))
                    pending = true;
            }
            else if (sources.Any(s => s.Enabled) || personalEnabled > 0)
            {
                pending = true;
            }
        }

        return new OverviewStats(
            AirportsTotal: sources.Count,
            AirportsEnabled: sources.Count(s => s.Enabled),
            AirportsFailed: failedSources.Count,
            FailedSources: failedSources,
            UpTotal: upTotal,
            UpEnabled: upEnabled,
            UpDisabled: upDisabled,
            UpModified: upModified,
            PersonalTotal: personalTotal,
            PersonalEnabled: personalEnabled,
            NodesAvailable: upEnabled + personalEnabled,
            GroupsCount: groupsCount,
            LastPublishTimeUtc: lastPubUtc,
            LastPublishTrigger: lastTrigger,
            LastPublishSummary: lastSummary,
            PendingPublish: pending);
    }

    private void NotifyBuildStateChanged(int userId)
    {
        try
        {
            BuildStateChanged?.Invoke(userId);
        }
        catch { }
    }
}
