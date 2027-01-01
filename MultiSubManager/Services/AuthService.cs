using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;
using MultiSubManager.Data.Entities;

namespace MultiSubManager.Services;

public sealed partial class AuthService(
    IDbContextFactory<AppDbContext> dbFactory,
    PanelOptions options)
{
    public const int Pbkdf2Iterations = 600_000;
    public const int MaxPasswordLength = 128;
    public const int MaxPbkdf2Iterations = 10_000_000;
    public const int RegDailyLimit = 3;

    private static readonly string DummyPasswordHash = MakePasswordHash("dummy_timing_pad_never_matches").StoredHash;
    private static readonly HashSet<string> ReservedUsernames = new(StringComparer.OrdinalIgnoreCase)
    {
        "admin", "root", "administrator", "support", "operator",
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    };

    private readonly ConcurrentDictionary<string, (string DateStr, int Count)> _regDaily = new();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{3,32}$")]
    private static partial Regex UsernameRegex();

    public static bool IsValidUsername(string? username)
        => !string.IsNullOrWhiteSpace(username) && UsernameRegex().IsMatch(username.Trim());

    public static bool IsReservedUsername(string? username)
        => !string.IsNullOrWhiteSpace(username) && ReservedUsernames.Contains(username.Trim());

    public static string ResolveUserDir(string root, string username)
    {
        if (string.IsNullOrWhiteSpace(username) || username is "." or "..")
            throw new UnauthorizedAccessException("非法用户名");

        var rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var full = Path.GetFullPath(Path.Combine(rootFull, username));

        if (!full.StartsWith(rootFull + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("路径越界");
        if (!string.Equals(Path.GetDirectoryName(full), rootFull, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("非法用户目录");
        if (!string.Equals(Path.GetFileName(full), username, StringComparison.Ordinal))
            throw new UnauthorizedAccessException("用户名与规范化目录名不一致");

        return full;
    }

    public static (string StoredHash, string Salt) MakePasswordHash(string password)
    {
        var salt = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var digest = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            Encoding.UTF8.GetBytes(salt),
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            32);
        var hex = Convert.ToHexStringLower(digest);
        return ($"pbkdf2_sha256${Pbkdf2Iterations}${salt}${hex}", salt);
    }

    public static bool VerifyStoredHash(string password, string? storedHash)
    {
        if (string.IsNullOrEmpty(storedHash) || password.Length > MaxPasswordLength) return false;
        if (!storedHash.StartsWith("pbkdf2_sha256$", StringComparison.Ordinal)) return false;
        var parts = storedHash.Split('$', 4);
        if (parts.Length != 4 || !int.TryParse(parts[1], out var iters) || iters < 1 || iters > MaxPbkdf2Iterations) return false;
        var digest = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            Encoding.UTF8.GetBytes(parts[2]),
            iters,
            HashAlgorithmName.SHA256,
            32);
        var hex = Convert.ToHexStringLower(digest);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(hex),
            Encoding.UTF8.GetBytes(parts[3]));
    }

    public async Task<bool> IsSetupRequiredAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return !await db.Users.AnyAsync(ct);
    }

    public async Task<bool> AnyRegCodeOpenAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.RegistrationCodes.AnyAsync(
            c => c.Enabled && (c.MaxUses == 0 || c.UsedCount < c.MaxUses), ct);
    }

    public async Task<AppUser?> GetAdminUserAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        return await db.Users.AsNoTracking()
            .OrderByDescending(u => u.IsAdmin)
            .ThenBy(u => u.Id)
            .FirstOrDefaultAsync(ct);
    }

    public async Task<(bool Ok, string Error, AppUser? Admin)> CreateFirstAdminAsync(
        string username, string password, string? email = null, CancellationToken ct = default)
    {
        username = username.Trim();
        if (!IsValidUsername(username))
            return (false, "用户名不合法：3-32 位字母、数字、_ . -", null);
        if (string.IsNullOrEmpty(password) || password.Length is < 8 or > MaxPasswordLength)
            return (false, $"密码长度需为 8-{MaxPasswordLength} 位", null);
        if (!string.IsNullOrWhiteSpace(email) && !EmailService.IsValidEmail(email))
            return (false, "邮箱格式不正确", null);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        if (await db.Users.AnyAsync(ct))
            return (false, "系统已初始化，不能重复创建管理员", null);

        var (hash, salt) = MakePasswordHash(password);
        var admin = new AppUser
        {
            Username = username,
            PasswordHash = hash,
            Salt = salt,
            Email = string.IsNullOrWhiteSpace(email) ? null : email.Trim(),
            EmailVerified = !string.IsNullOrWhiteSpace(email),
            IsAdmin = true,
            IsDisabled = false,
            SubToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
            SessionVersion = RandomNumberGenerator.GetInt32(1, int.MaxValue),
            CreatedAt = DateTime.UtcNow,
        };
        db.Users.Add(admin);
        await db.SaveChangesAsync(ct);

        await SeedPublicGroupsForAdminAsync(db, admin.Id, ct);
        return (true, "", admin);
    }

    public static async Task SeedPublicGroupsForAdminAsync(AppDbContext db, int adminId, CancellationToken ct = default)
    {
        var existing = await db.PolicyGroups
            .Where(g => g.OwnerId == adminId && g.Visibility == "public")
            .Select(g => g.Name)
            .ToListAsync(ct);
        if (existing.Count > 0) return;

        foreach (var g in RuleCatalog.SeedGroups)
        {
            db.PolicyGroups.Add(new PolicyGroup
            {
                OwnerId = adminId,
                Name = g.Name,
                Type = g.Type,
                Interval = g.Interval,
                Tolerance = g.Tolerance,
                Visibility = "public",
                Region = g.Region,
                PrefixJson = g.Prefix is null ? null : YamlJsonHelper.ToJson(g.Prefix),
                IncludeCountry = g.IncludeCountry,
                SuffixJson = g.Suffix is null ? null : YamlJsonHelper.ToJson(g.Suffix),
                Wide = g.Wide,
                SortOrder = g.SortOrder,
            });
        }
        await db.SaveChangesAsync(ct);
    }

    public static async Task CopyPublicGroupsToUserAsync(AppDbContext db, int userId, CancellationToken ct = default)
    {
        var admin = await db.Users.AsNoTracking()
            .OrderByDescending(u => u.IsAdmin).ThenBy(u => u.Id)
            .FirstOrDefaultAsync(ct);
        if (admin is null) return;

        var existingNames = (await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == userId)
            .Select(g => g.Name)
            .ToListAsync(ct))
            .ToHashSet(StringComparer.Ordinal);

        var templates = await db.PolicyGroups.AsNoTracking()
            .Where(g => g.OwnerId == admin.Id && g.Visibility == "public")
            .OrderBy(g => g.SortOrder).ThenBy(g => g.Id)
            .ToListAsync(ct);

        foreach (var t in templates)
        {
            if (existingNames.Contains(t.Name)) continue;
            db.PolicyGroups.Add(new PolicyGroup
            {
                OwnerId = userId,
                Name = t.Name,
                Type = t.Type,
                Interval = t.Interval,
                Tolerance = t.Tolerance,
                TestUrl = t.TestUrl,
                Visibility = "public",
                Region = t.Region,
                PrefixJson = t.PrefixJson,
                IncludeCountry = t.IncludeCountry,
                SuffixJson = t.SuffixJson,
                Wide = t.Wide,
                SortOrder = t.SortOrder,
            });
        }
        await db.SaveChangesAsync(ct);
    }

    public async Task<(int FailCount, DateTime? LockUntilUtc)> GetRateStateAsync(string key, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var entry = await db.RateLimitEntries.AsNoTracking().FirstOrDefaultAsync(r => r.Key == key, ct);
        return entry is null ? (0, null) : (entry.FailCount, entry.LockUntilUtc);
    }

    public async Task RecordRateFailAsync(string key, int limit = 5, int lockSeconds = 900, CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.RateLimitEntries
            .Where(r => r.LockUntilUtc != null && r.LockUntilUtc <= now && r.FailCount == 0)
            .ExecuteDeleteAsync(ct);

        var entry = await db.RateLimitEntries.FirstOrDefaultAsync(r => r.Key == key, ct);
        if (entry is null)
        {
            db.RateLimitEntries.Add(new RateLimitEntry
            {
                Key = key,
                FailCount = limit <= 1 ? 0 : 1,
                LockUntilUtc = limit <= 1 ? now.AddSeconds(lockSeconds) : null,
            });
        }
        else
        {
            var curCount = (entry.LockUntilUtc is not null && entry.LockUntilUtc <= now) ? 0 : entry.FailCount;
            var nextCount = curCount + 1;
            if (nextCount >= limit)
            {
                entry.FailCount = 0;
                entry.LockUntilUtc = now.AddSeconds(lockSeconds);
            }
            else
            {
                entry.FailCount = nextCount;
                if (entry.LockUntilUtc is not null && entry.LockUntilUtc <= now)
                    entry.LockUntilUtc = null;
            }
        }
        await db.SaveChangesAsync(ct);
    }

    public async Task ClearRateStateAsync(string key, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.RateLimitEntries.Where(r => r.Key == key).ExecuteDeleteAsync(ct);
    }

    public async Task<(bool Ok, int StatusCode, string Error, AppUser? User)> LoginAsync(
        string? usernameOrEmail, string password, string clientIp, CancellationToken ct = default)
    {
        var typed = (usernameOrEmail ?? "").Trim();
        var ipRateKey = $"login:ip:{clientIp}";
        var (_, ipLockUntil) = await GetRateStateAsync(ipRateKey, ct);
        if (ipLockUntil is not null && ipLockUntil > DateTime.UtcNow)
            return (false, 429, "尝试次数过多，请 15 分钟后再试", null);

        if (string.IsNullOrEmpty(typed))
        {
            await RecordRateFailAsync(ipRateKey, limit: 30, lockSeconds: 900, ct: ct);
            return (false, 200, "用户名或密码错误", null);
        }

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var target = typed.Contains('@')
            ? await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Email == typed, ct)
            : await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Username == typed, ct);

        var normUser = (target?.Username ?? typed).ToLowerInvariant();
        if (normUser.Length > 32) normUser = normUser[..32];
        var rateKey = $"login:{clientIp}|{normUser}";
        var acctRateKey = $"login:acct:{normUser}";

        var (_, lockUntil) = await GetRateStateAsync(rateKey, ct);
        var (_, acctLockUntil) = await GetRateStateAsync(acctRateKey, ct);
        if ((lockUntil is not null && lockUntil > DateTime.UtcNow)
            || (acctLockUntil is not null && acctLockUntil > DateTime.UtcNow))
            return (false, 429, "尝试次数过多，请 15 分钟后再试", null);

        if (target is null)
        {
            VerifyStoredHash(password.Length > MaxPasswordLength ? password[..MaxPasswordLength] : password, DummyPasswordHash);
            await RecordRateFailAsync(rateKey, ct: ct);
            await RecordRateFailAsync(ipRateKey, limit: 30, lockSeconds: 900, ct: ct);
            return (false, 200, "用户名或密码错误", null);
        }

        if (!VerifyStoredHash(password, target.PasswordHash)
            || target.IsDisabled
            || (!string.IsNullOrEmpty(target.Email) && !target.EmailVerified))
        {
            await RecordRateFailAsync(rateKey, ct: ct);
            await RecordRateFailAsync(acctRateKey, limit: 15, lockSeconds: 900, ct: ct);
            await RecordRateFailAsync(ipRateKey, limit: 30, lockSeconds: 900, ct: ct);
            return (false, 200, "用户名或密码错误", null);
        }

        await ClearRateStateAsync(rateKey, ct);
        await ClearRateStateAsync(acctRateKey, ct);
        return (true, 200, "", target);
    }

    public async Task<(bool Ok, int StatusCode, string Error, AppUser? User)> RegisterAsync(
        string username, string password, string password2, string email, string regCode,
        string clientIp, bool mailConfigured, CancellationToken ct = default)
    {
        var rateKey = $"reg:{clientIp}";
        var (_, lockUntil) = await GetRateStateAsync(rateKey, ct);
        if (lockUntil is not null && lockUntil > DateTime.UtcNow)
            return (false, 429, "尝试次数过多，请 15 分钟后再试", null);

        var today = DateTime.UtcNow.ToString("yyyy-MM-dd");
        if (_regDaily.TryGetValue(clientIp, out var daily) && daily.DateStr == today && daily.Count >= RegDailyLimit)
            return (false, 429, "该 IP 今日注册次数已达上限，请明天再试", null);

        async Task<(bool, int, string, AppUser?)> FailAsync(string msg)
        {
            await RecordRateFailAsync(rateKey, ct: ct);
            return (false, 200, msg, null);
        }

        var cleanCode = Regex.Replace(regCode ?? "", @"\s", "");
        if (cleanCode.Length > 64) cleanCode = cleanCode[..64];

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var codeValid = await db.RegistrationCodes.AnyAsync(
            c => c.Code == cleanCode && c.Enabled && (c.MaxUses == 0 || c.UsedCount < c.MaxUses), ct);
        if (!codeValid)
            return await FailAsync("注册码无效或已用完");

        username = username.Trim();
        email = email.Trim();
        if (!IsValidUsername(username) || IsReservedUsername(username))
            return await FailAsync("用户名需为 3-32 位字母、数字或 _-，且不能为保留名称");
        if (password.Length is < 8 or > MaxPasswordLength)
            return await FailAsync($"密码长度需为 8-{MaxPasswordLength} 位");
        if (password != password2)
            return await FailAsync("两次输入的密码不一致");
        if (!EmailService.IsValidEmail(email))
            return await FailAsync("邮箱格式不正确");
        if (await db.Users.AnyAsync(u => u.Username == username || u.Email == email, ct))
            return await FailAsync("用户名或邮箱已被注册");

        var (hash, salt) = MakePasswordHash(password);
        var user = new AppUser
        {
            Username = username,
            PasswordHash = hash,
            Salt = salt,
            Email = email,
            EmailVerified = !mailConfigured,
            IsAdmin = false,
            IsDisabled = false,
            SubToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
            SessionVersion = RandomNumberGenerator.GetInt32(1, int.MaxValue),
            CreatedAt = DateTime.UtcNow,
        };

        await using var tx = await db.Database.BeginTransactionAsync(ct);
        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            await tx.RollbackAsync(ct);
            return await FailAsync("用户名或邮箱已被注册");
        }

        var consumed = await db.RegistrationCodes
            .Where(c => c.Code == cleanCode && c.Enabled && (c.MaxUses == 0 || c.UsedCount < c.MaxUses))
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedCount, c => c.UsedCount + 1), ct);
        if (consumed != 1)
        {
            await tx.RollbackAsync(ct);
            return await FailAsync("注册码无效或已用完");
        }

        await CopyPublicGroupsToUserAsync(db, user.Id, ct);
        await tx.CommitAsync(ct);

        if (_regDaily.Count >= 4096)
        {
            foreach (var kv in _regDaily)
            {
                if (kv.Value.DateStr != today) _regDaily.TryRemove(kv.Key, out _);
            }
        }
        _regDaily.AddOrUpdate(
            clientIp,
            _ => (today, 1),
            (_, cur) => cur.DateStr == today ? (today, cur.Count + 1) : (today, 1));

        await ClearRateStateAsync(rateKey, ct);
        return (true, 200, "", user);
    }

    public async Task<AppUser?> ResolveSsoLocalUserAsync(string? ssoUsername, string? ssoEmail, string? ssoId, CancellationToken ct = default)
    {
        var uname = (ssoUsername ?? "").Trim();
        var email = (ssoEmail ?? "").Trim().ToLowerInvariant();
        var sub = (ssoId ?? "").Trim();
        var firstAdminSub = (Environment.GetEnvironmentVariable("SSO_FIRST_ADMIN_SUBJECT") ?? "").Trim();
        var isDesignatedAdmin = !string.IsNullOrEmpty(firstAdminSub) && string.Equals(firstAdminSub, sub, StringComparison.Ordinal);

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        AppUser? user = null;

        if (!string.IsNullOrEmpty(sub))
            user = await db.Users.FirstOrDefaultAsync(u => u.SsoSubject == sub, ct);

        if (user is null && !string.IsNullOrEmpty(uname))
        {
            var matched = await db.Users.FirstOrDefaultAsync(u => u.Username == uname, ct);
            if (matched is not null && (!matched.IsAdmin || isDesignatedAdmin) && string.IsNullOrEmpty(matched.SsoSubject))
            {
                user = matched;
                if (!string.IsNullOrEmpty(sub))
                {
                    user.SsoSubject = sub;
                    await db.SaveChangesAsync(ct);
                }
            }
        }

        if (user is null && !string.IsNullOrEmpty(email))
        {
            var matched = await db.Users.FirstOrDefaultAsync(u => u.Email == email, ct);
            if (matched is not null && (!matched.IsAdmin || isDesignatedAdmin) && string.IsNullOrEmpty(matched.SsoSubject))
            {
                user = matched;
                if (!string.IsNullOrEmpty(sub))
                {
                    user.SsoSubject = sub;
                    await db.SaveChangesAsync(ct);
                }
            }
        }

        if (user is null)
        {
            var cand = Regex.Replace(uname, @"[^A-Za-z0-9_-]", "_");
            if (cand.Length > 32) cand = cand[..32];
            if (string.IsNullOrEmpty(cand) || cand.Length < 3 || IsReservedUsername(cand))
                cand = $"sso_{(string.IsNullOrEmpty(sub) ? Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4)) : sub)}";
            if (cand.Length > 32) cand = cand[..32];

            var (hash, salt) = MakePasswordHash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)));
            var isAdmin = isDesignatedAdmin;
            user = new AppUser
            {
                Username = cand,
                PasswordHash = hash,
                Salt = salt,
                Email = string.IsNullOrEmpty(email) ? null : email,
                EmailVerified = false,
                IsAdmin = isAdmin,
                IsDisabled = false,
                SsoSubject = string.IsNullOrEmpty(sub) ? null : sub,
                SubToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
                SessionVersion = RandomNumberGenerator.GetInt32(1, int.MaxValue),
                CreatedAt = DateTime.UtcNow,
            };
            db.Users.Add(user);
            try
            {
                await db.SaveChangesAsync(ct);
            }
            catch (DbUpdateException)
            {
                if (!string.IsNullOrEmpty(sub))
                    user = await db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.SsoSubject == sub, ct);
                if (user is null) return null;
                return user.IsDisabled ? null : user;
            }
            if (isAdmin)
                await SeedPublicGroupsForAdminAsync(db, user.Id, ct);
            else
                await CopyPublicGroupsToUserAsync(db, user.Id, ct);
        }

        return user.IsDisabled ? null : user;
    }

    public async Task<bool> ChangePasswordAsync(int userId, string oldPassword, string newPassword, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null || !VerifyStoredHash(oldPassword, user.PasswordHash)) return false;
        var (hash, salt) = MakePasswordHash(newPassword);
        user.PasswordHash = hash;
        user.Salt = salt;
        user.SessionVersion++;
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<bool> ResetPasswordByIdAsync(int userId, string newPassword, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null) return false;
        var (hash, salt) = MakePasswordHash(newPassword);
        user.PasswordHash = hash;
        user.Salt = salt;
        user.SessionVersion++;
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task BumpSessionVersionAsync(int userId, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.Users.Where(u => u.Id == userId)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.SessionVersion, u => u.SessionVersion + 1), ct);
    }

    public async Task<(bool Ok, string Error)> DeleteUserAsync(int targetUserId, string actorUsername, string auditAction, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var user = await db.Users.FirstOrDefaultAsync(u => u.Id == targetUserId, ct);
        if (user is null) return (false, "账号不存在");
        if (user.IsAdmin) return (false, "管理员账号不能删除");

        var uname = user.Username;
        db.Users.Remove(user);
        db.AuditLogs.Add(new AuditLog
        {
            CreatedAt = DateTime.UtcNow,
            Actor = actorUsername,
            Action = auditAction,
            Detail = uname,
        });
        await db.SaveChangesAsync(ct);

        PurgeUserFiles(uname);
        return (true, "");
    }

    public void PurgeUserFiles(string username)
    {
        try
        {
            if (Directory.Exists(options.SubsDir))
            {
                foreach (var file in Directory.GetFiles(options.SubsDir, $"{username}__*.yaml"))
                {
                    try { File.Delete(file); } catch { }
                }
            }
        }
        catch { }

        foreach (var root in new[] { options.UsersOutDir, options.PublishedUsersDir })
        {
            try
            {
                var dir = ResolveUserDir(root, username);
                if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
            }
            catch { }
        }
    }
}
