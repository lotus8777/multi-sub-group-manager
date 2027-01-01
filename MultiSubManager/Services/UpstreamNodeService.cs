using System.Collections.Concurrent;
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;

namespace MultiSubManager.Services;

public sealed record UpstreamNodeDto(
    string Id,
    string Name,
    string Protocol,
    string Server,
    int Port,
    string Tag,
    bool Ai,
    string? Region,
    string AutoRegion,
    bool Enabled,
    List<string>? PackGroups,
    List<string> PolicyGroups,
    bool Overridden,
    Dictionary<string, object?> Proxy,
    bool IsSingle = false);

public sealed record UpstreamStats(
    int Snapshots,
    int Raw,
    int BadWord,
    int Hk,
    int Dup,
    int Shown);

public sealed record CountryCoverage(string Code, int Count);

public sealed record SnapshotMetaInfo(
    DateTime LastWriteUtc,
    int Count,
    List<CountryCoverage> Countries);

public sealed record AirportInspectorNode(
    int Index,
    string Name,
    string Type,
    string Region,
    string Server,
    string Port,
    List<string> Groups,
    string SummaryYaml);

public sealed record AirportInspectorGroup(
    string Name,
    string Type,
    List<string> Proxies,
    List<string> Use);

public sealed record AirportInspectorData(
    string SourceKey,
    string SourceName,
    bool NoSnapshot,
    string? ParseError,
    bool? FetchOk,
    DateTime? SnapshotTimeUtc,
    int ProxiesCount,
    int GroupsCount,
    int UngroupedCount,
    List<(string Protocol, int Count)> SortedProtocols,
    List<(string Region, int Count)> SortedRegions,
    int RegOnlyCount,
    List<AirportInspectorGroup> Groups,
    List<string> UngroupedNodes,
    Dictionary<string, AirportInspectorNode> NodeMeta,
    List<AirportInspectorNode> FlatNodes);

public sealed partial class UpstreamNodeService(
    IDbContextFactory<AppDbContext> dbFactory,
    PanelOptions options)
{
    private readonly ConcurrentDictionary<(string Path, long Ticks, long Length), (int Count, List<CountryCoverage> Countries)> _snapshotCache = new();
    private readonly ConcurrentDictionary<(string Path, long Ticks, long Length), List<Dictionary<string, object?>>> _parsedProxiesCache = new();

    private static readonly string[] SafeExtraKeys =
        ["network", "tls", "sni", "servername", "udp", "cipher", "alpn", "flow", "client-fingerprint", "skip-cert-verify"];

    [GeneratedRegex(@"[^a-zA-Z0-9_-]")]
    private static partial Regex SafeKeyRegex();

    public static string SanitizeKey(string? raw)
    {
        var s = SafeKeyRegex().Replace(raw ?? "", "");
        return string.IsNullOrEmpty(s) ? "sub" : s;
    }

    public string GetSnapshotPath(string username, string sourceKey)
        => Path.Combine(options.SubsDir, $"{username}__{SanitizeKey(sourceKey)}.yaml");

    public SnapshotMetaInfo? GetSnapshotMeta(string username, string sourceKey)
    {
        var path = GetSnapshotPath(username, sourceKey);
        var fi = new FileInfo(path);
        if (!fi.Exists) return null;

        try
        {
            var key = (path, fi.LastWriteTimeUtc.Ticks, fi.Length);
            if (!_snapshotCache.TryGetValue(key, out var cached))
            {
                var text = File.ReadAllText(path);
                var data = YamlJsonHelper.DeserializeYamlDict(text);
                var proxies = data?.GetValueOrDefault("proxies") as List<object?> ?? [];
                var cc = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (var item in proxies)
                {
                    if (item is not Dictionary<string, object?> pr) continue;
                    var pname = Convert.ToString(pr.GetValueOrDefault("name"), CultureInfo.InvariantCulture) ?? "";
                    var code = RegionDetector.DetectRegion(pname);
                    if (!string.IsNullOrEmpty(code))
                        cc[code] = cc.GetValueOrDefault(code) + 1;
                }
                var countries = cc
                    .OrderByDescending(kv => kv.Value)
                    .ThenBy(kv => kv.Key, StringComparer.Ordinal)
                    .Select(kv => new CountryCoverage(kv.Key, kv.Value))
                    .ToList();

                if (_snapshotCache.Count >= 200) _snapshotCache.Clear();
                cached = (proxies.Count, countries);
                _snapshotCache[key] = cached;
            }
            return new SnapshotMetaInfo(fi.LastWriteTimeUtc, cached.Count, cached.Countries);
        }
        catch
        {
            return null;
        }
    }

    public async Task<(List<UpstreamNodeDto> Nodes, UpstreamStats Stats)> LoadUpstreamNodesAsync(
        int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var username = await db.Users.AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => u.Username)
            .FirstOrDefaultAsync(ct);
        if (username is null)
            return ([], new UpstreamStats(0, 0, 0, 0, 0, 0));

        var groups = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .OrderBy(g => g.SortOrder).ThenBy(g => g.Id)
            .ToListAsync(ct);

        var validSet = groups.Select(g => g.Name).ToHashSet(StringComparer.Ordinal);
        var publicNames = groups.Where(g => g.Visibility == "public").Select(g => g.Name).ToList();

        var sources = await db.SubscriptionSources.AsNoTracking()
            .Where(s => s.OwnerId == userId && s.Enabled)
            .OrderBy(s => s.SortOrder).ThenBy(s => s.Id)
            .ToListAsync(ct);

        var overrides = await db.NodeOverrides.AsNoTracking()
            .Where(o => o.OwnerId == userId)
            .ToDictionaryAsync(o => o.NodeSignatureHash, StringComparer.Ordinal, ct);

        var nodes = new List<UpstreamNodeDto>();
        var seenSig = new HashSet<string>(StringComparer.Ordinal);
        var seenName = new HashSet<string>(StringComparer.Ordinal);

        int snapshots = 0, raw = 0, badword = 0, hk = 0, dup = 0;

        foreach (var src in sources)
        {
            var path = GetSnapshotPath(username, src.SourceKey);
            var fi = new FileInfo(path);
            if (!fi.Exists) continue;

            snapshots++;
            var cacheKey = (path, fi.LastWriteTimeUtc.Ticks, fi.Length);
            if (!_parsedProxiesCache.TryGetValue(cacheKey, out var cachedProxies))
            {
                Dictionary<string, object?>? data;
                try
                {
                    data = YamlJsonHelper.DeserializeYamlDict(await File.ReadAllTextAsync(path, ct));
                }
                catch
                {
                    continue;
                }

                if (data?.GetValueOrDefault("proxies") is not List<object?> rawList) continue;
                cachedProxies = [];
                foreach (var obj in rawList)
                {
                    if (obj is Dictionary<string, object?> dict) cachedProxies.Add(dict);
                }
                if (_parsedProxiesCache.Count >= 128) _parsedProxiesCache.Clear();
                _parsedProxiesCache[cacheKey] = cachedProxies;
            }
            var rawProxies = cachedProxies;

            var srcPg = YamlJsonHelper.ParseNullableStringList(src.PolicyGroupsJson);
            if (srcPg is not null)
                srcPg = [.. srcPg.Where(validSet.Contains)];
            var defaultPg = srcPg ?? publicNames;

            foreach (var item in rawProxies)
            {
                if (item is not Dictionary<string, object?> p) continue;
                raw++;
                var name = Convert.ToString(p.GetValueOrDefault("name"), CultureInfo.InvariantCulture) ?? "";
                if (RegionDetector.ContainsBadWord(name))
                {
                    badword++;
                    continue;
                }

                var reg = RegionDetector.DetectRegion(name);
                if (reg == "HK") hk++;

                var sig = V2LinkParser.ComputeNodeSignature(p);
                if (!seenSig.Add(sig))
                {
                    dup++;
                    continue;
                }

                var clone = new Dictionary<string, object?>(p, StringComparer.Ordinal);
                var baseName = $"[{src.Name}] {name}";
                var newName = baseName;
                for (var idx = 2; !seenName.Add(newName); idx++)

                {
                    newName = $"{baseName} #{idx}";
                }
                clone["name"] = newName;

                var nid = V2LinkParser.ComputeNodeId(p);
                overrides.TryGetValue(nid, out var ov);

                var packGroups = YamlJsonHelper.ParseNullableStringList(ov?.PackGroupsJson);
                if (packGroups is not null)
                    packGroups = [.. packGroups.Where(g => g == "full")];

                var pgOverride = YamlJsonHelper.ParseNullableStringList(ov?.PolicyGroupsJson);
                if (pgOverride is not null)
                    pgOverride = [.. pgOverride.Where(validSet.Contains)];

                var ptype = Convert.ToString(clone.GetValueOrDefault("type"), CultureInfo.InvariantCulture) ?? "";
                var server = Convert.ToString(clone.GetValueOrDefault("server"), CultureInfo.InvariantCulture) ?? "";
                var port = int.TryParse(Convert.ToString(clone.GetValueOrDefault("port"), CultureInfo.InvariantCulture), out var prt) ? prt : 0;

                nodes.Add(new UpstreamNodeDto(
                    Id: nid,
                    Name: newName,
                    Protocol: ptype,
                    Server: server,
                    Port: port,
                    Tag: src.Name,
                    Ai: src.Ai,
                    Region: reg,
                    AutoRegion: reg ?? "",
                    Enabled: ov?.Enabled ?? true,
                    PackGroups: packGroups,
                    PolicyGroups: pgOverride ?? [.. defaultPg],
                    Overridden: ov is not null,
                    Proxy: clone));
            }
        }

        return (nodes, new UpstreamStats(snapshots, raw, badword, hk, dup, nodes.Count));
    }

    public async Task<AirportInspectorData> InspectAirportSnapshotAsync(
        int userId, string sourceKey, CancellationToken ct = default)
    {
        var sid = SanitizeKey(sourceKey);
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
            return new AirportInspectorData(sid, sid, true, null, null, null, 0, 0, 0, [], [], 0, [], [], [], []);

        var src = await db.SubscriptionSources.AsNoTracking()
            .FirstOrDefaultAsync(s => s.OwnerId == userId && s.SourceKey == sid, ct);

        var name = src?.Name ?? sid;
        var path = GetSnapshotPath(user.Username, sid);
        if (!File.Exists(path))
        {
            return new AirportInspectorData(sid, name, true, null, src?.LastFetchOk, null, 0, 0, 0, [], [], 0, [], [], [], []);
        }

        Dictionary<string, object?>? data;
        try
        {
            var text = await File.ReadAllTextAsync(path, ct);
            data = YamlJsonHelper.DeserializeYamlDict(text);
        }
        catch (Exception ex)
        {
            return new AirportInspectorData(sid, name, false, ex.Message, src?.LastFetchOk, null, 0, 0, 0, [], [], 0, [], [], [], []);
        }

        var mtimeUtc = File.GetLastWriteTimeUtc(path);
        var proxies = (data?.GetValueOrDefault("proxies") as List<object?> ?? [])
            .OfType<Dictionary<string, object?>>()
            .ToList();
        var rawGroups = (data?.GetValueOrDefault("proxy-groups") as List<object?> ?? [])
            .OfType<Dictionary<string, object?>>()
            .ToList();

        var byName = new Dictionary<string, Dictionary<string, object?>>(StringComparer.Ordinal);
        var protoCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        var regCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        var nodeGroups = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        foreach (var p in proxies)
        {
            var pname = Convert.ToString(p.GetValueOrDefault("name"), CultureInfo.InvariantCulture) ?? "";
            if (!string.IsNullOrEmpty(pname))
                byName.TryAdd(pname, p);
            var ptype = Convert.ToString(p.GetValueOrDefault("type"), CultureInfo.InvariantCulture);
            if (string.IsNullOrEmpty(ptype)) ptype = "unknown";
            protoCounts[ptype] = protoCounts.GetValueOrDefault(ptype) + 1;

            var reg = RegionDetector.DetectRegion(pname) ?? "OTHER";
            regCounts[reg] = regCounts.GetValueOrDefault(reg) + 1;
            nodeGroups.TryAdd(pname, []);
        }

        var grouped = new HashSet<string>(StringComparer.Ordinal);
        var parsedGroups = new List<AirportInspectorGroup>();
        foreach (var g in rawGroups)
        {
            var gn = Convert.ToString(g.GetValueOrDefault("name"), CultureInfo.InvariantCulture) ?? "";
            var gt = Convert.ToString(g.GetValueOrDefault("type"), CultureInfo.InvariantCulture) ?? "";
            var members = (g.GetValueOrDefault("proxies") as List<object?> ?? [])
                .Select(x => Convert.ToString(x, CultureInfo.InvariantCulture) ?? "")
                .Where(x => !string.IsNullOrEmpty(x))
                .ToList();
            var use = (g.GetValueOrDefault("use") as List<object?> ?? [])
                .Select(x => Convert.ToString(x, CultureInfo.InvariantCulture) ?? "")
                .Where(x => !string.IsNullOrEmpty(x))
                .ToList();
            foreach (var ms in members)
            {
                if (byName.ContainsKey(ms))
                {
                    grouped.Add(ms);
                    if (!nodeGroups.TryGetValue(ms, out var gl))
                    {
                        gl = [];
                        nodeGroups[ms] = gl;
                    }
                    gl.Add(gn);
                }
            }
            parsedGroups.Add(new AirportInspectorGroup(gn, gt, members, use));
        }

        var ungrouped = proxies
            .Select(p => Convert.ToString(p.GetValueOrDefault("name"), CultureInfo.InvariantCulture) ?? "")
            .Where(pn => !string.IsNullOrEmpty(pn) && !grouped.Contains(pn))
            .ToList();

        var sortedProtos = protoCounts
            .OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => (kv.Key, kv.Value)).ToList();
        var sortedRegs = regCounts
            .OrderByDescending(kv => kv.Value).ThenBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => (kv.Key, kv.Value)).ToList();
        var regOnlyCount = sortedRegs.Count(x => x.Key != "OTHER");

        var nodeMeta = new Dictionary<string, AirportInspectorNode>(StringComparer.Ordinal);
        var flatNodes = new List<AirportInspectorNode>();

        for (var i = 0; i < proxies.Count; i++)
        {
            var p = proxies[i];
            var pname = Convert.ToString(p.GetValueOrDefault("name"), CultureInfo.InvariantCulture) ?? "";
            var ptype = Convert.ToString(p.GetValueOrDefault("type"), CultureInfo.InvariantCulture) ?? "";
            var preg = RegionDetector.DetectRegion(pname) ?? "OTHER";
            var srv = Convert.ToString(p.GetValueOrDefault("server"), CultureInfo.InvariantCulture) ?? "";
            var prt = Convert.ToString(p.GetValueOrDefault("port"), CultureInfo.InvariantCulture) ?? "";

            var summaryDict = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = pname,
                ["type"] = ptype,
                ["server"] = srv,
                ["port"] = p.GetValueOrDefault("port"),
            };
            foreach (var k in SafeExtraKeys)
            {
                if (p.TryGetValue(k, out var kv) && kv is not null)
                    summaryDict[k] = kv;
            }

            var rec = new AirportInspectorNode(
                i, pname, ptype, preg, srv, prt,
                nodeGroups.GetValueOrDefault(pname, []),
                YamlJsonHelper.SerializeYaml(summaryDict));
            nodeMeta[pname] = rec;
            flatNodes.Add(rec);
        }

        return new AirportInspectorData(
            sid, name, false, null, src?.LastFetchOk, mtimeUtc,
            proxies.Count, parsedGroups.Count, ungrouped.Count,
            sortedProtos, sortedRegs, regOnlyCount,
            parsedGroups, ungrouped, nodeMeta, flatNodes);
    }
}
