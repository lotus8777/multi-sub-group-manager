using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.EntityFrameworkCore;
using MimeKit;
using MultiSubManager.Data;
using MultiSubManager.Data.Entities;

namespace MultiSubManager.Services;

public sealed partial class EmailService(
    IDbContextFactory<AppDbContext> dbFactory,
    PanelOptions options)
{
    private readonly ConcurrentDictionary<string, (int Count, DateTime WindowStart)> _mailRate = new();

    [GeneratedRegex(@"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")]
    private static partial Regex EmailRegex();

    public static bool IsValidEmail(string? email)
        => !string.IsNullOrWhiteSpace(email) && EmailRegex().IsMatch(email.Trim());

    private readonly Lock _rateLock = new();

    public bool CheckMailRate(params string[] keys)
    {
        var now = DateTime.UtcNow;
        lock (_rateLock)
        {
            if (_mailRate.Count >= 4096)
            {
                foreach (var kv in _mailRate)
                {
                    if ((now - kv.Value.WindowStart).TotalSeconds >= 3600)
                        _mailRate.TryRemove(kv.Key, out _);
                }
            }
            foreach (var k in keys)
            {
                if (_mailRate.TryGetValue(k, out var rec)
                    && (now - rec.WindowStart).TotalSeconds < 3600
                    && rec.Count >= 3)
                {
                    return false;
                }
            }
            foreach (var k in keys)
            {
                _mailRate.AddOrUpdate(
                    k,
                    _ => (1, now),
                    (_, cur) => (now - cur.WindowStart).TotalSeconds >= 3600 ? (1, now) : (cur.Count + 1, cur.WindowStart));
            }
            return true;
        }
    }

    public async Task<bool> IsConfiguredAsync(CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var vals = await db.SystemConfigs.AsNoTracking()
            .Where(c => c.Key == "smtp_host" || c.Key == "smtp_from")
            .ToDictionaryAsync(c => c.Key, c => c.Value, ct);
        return !string.IsNullOrWhiteSpace(vals.GetValueOrDefault("smtp_host"))
               && !string.IsNullOrWhiteSpace(vals.GetValueOrDefault("smtp_from"));
    }

    public async Task<(bool Ok, string Error)> SendMailAsync(string toAddress, string subject, string body, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var cfg = await db.SystemConfigs.AsNoTracking().ToDictionaryAsync(c => c.Key, c => c.Value, ct);

        var host = cfg.GetValueOrDefault("smtp_host", "").Trim();
        var fromAddr = cfg.GetValueOrDefault("smtp_from", "").Trim();
        if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(fromAddr))
            return (false, "邮件发送未配置");

        var port = int.TryParse(cfg.GetValueOrDefault("smtp_port"), out var p) ? p : 587;
        var tls = cfg.GetValueOrDefault("smtp_tls", "starttls").Trim().ToLowerInvariant();
        var user = cfg.GetValueOrDefault("smtp_user", "").Trim();
        var pass = cfg.GetValueOrDefault("smtp_pass", "");
        var fromName = cfg.GetValueOrDefault("mail_from_name", "").Trim();
        if (string.IsNullOrEmpty(fromName)) fromName = "多订阅分组分流系统";

        try
        {
            var msg = new MimeMessage();
            msg.From.Add(new MailboxAddress(fromName, fromAddr));
            msg.To.Add(MailboxAddress.Parse(toAddress));
            msg.Subject = subject;
            msg.Body = new TextPart("plain") { Text = body };

            var socketOption = tls switch
            {
                "ssl" => SecureSocketOptions.SslOnConnect,
                "none" => SecureSocketOptions.None,
                _ => SecureSocketOptions.StartTls,
            };

            using var client = new SmtpClient { Timeout = 15000 };
            await client.ConnectAsync(host, port, socketOption, ct);
            if (!string.IsNullOrEmpty(user))
                await client.AuthenticateAsync(user, pass, ct);
            await client.SendAsync(msg, ct);
            await client.DisconnectAsync(true, ct);
            return (true, "");
        }
        catch (Exception ex)
        {
            var err = $"{ex.GetType().Name}: {ex.Message}";
            return (false, err.Length > 200 ? err[..200] : err);
        }
    }

    public async Task<string> CreateMailTokenAsync(string kind, int userId, string email, TimeSpan ttl, CancellationToken ct = default)
    {
        var rawBytes = RandomNumberGenerator.GetBytes(32);
        var raw = Convert.ToBase64String(rawBytes).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var hash = HashToken(raw);
        var now = DateTime.UtcNow;

        await using var db = await dbFactory.CreateDbContextAsync(ct);
        await db.MailTokens.Where(t => t.ExpiresAt < now).ExecuteDeleteAsync(ct);
        db.MailTokens.Add(new MailToken
        {
            TokenHash = hash,
            Kind = kind,
            UserId = userId,
            Email = email,
            ExpiresAt = now.Add(ttl),
            Used = false,
        });
        await db.SaveChangesAsync(ct);
        return raw;
    }

    public async Task<(int UserId, string Username, string Email)?> PeekMailTokenAsync(string kind, string? rawToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(rawToken)) return null;
        var hash = HashToken(rawToken);
        var now = DateTime.UtcNow;
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.MailTokens.AsNoTracking()
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.Kind == kind && !t.Used && t.ExpiresAt >= now, ct);
        if (row?.User is null) return null;
        return (row.UserId, row.User.Username, row.Email);
    }

    public async Task<(int UserId, string Username, string Email)?> ConsumeMailTokenAsync(string kind, string? rawToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(rawToken)) return null;
        var hash = HashToken(rawToken);
        var now = DateTime.UtcNow;
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var affected = await db.MailTokens
            .Where(t => t.TokenHash == hash && t.Kind == kind && !t.Used && t.ExpiresAt >= now)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.Used, true), ct);
        if (affected != 1) return null;

        var row = await db.MailTokens.AsNoTracking()
            .Include(t => t.User)
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.Kind == kind, ct);
        if (row?.User is null) return null;

        await db.MailTokens
            .Where(t => t.Kind == kind && t.UserId == row.UserId && !t.Used)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.Used, true), ct);

        return (row.UserId, row.User.Username, row.Email);
    }

    public async Task<(bool Ok, string Error)> SendVerifyEmailAsync(int userId, string username, string email, string? requestOrigin = null, CancellationToken ct = default)
    {
        var token = await CreateMailTokenAsync("verify", userId, email, TimeSpan.FromHours(24), ct);
        var origin = await ResolveOriginAsync(requestOrigin, ct);
        var link = $"{origin}{options.Url("/verify-email")}?token={Uri.EscapeDataString(token)}";
        var body =
            $"你好，{username}：\n\n" +
            $"请点击下面的链接验证你的邮箱（24 小时内有效）：\n{link}\n\n" +
            "验证后即可用邮箱找回密码。如果这不是你本人的操作，请忽略这封邮件。\n\n多订阅分组分流系统";
        return await SendMailAsync(email, "验证你的邮箱 - 多订阅分组分流系统", body, ct);
    }

    public async Task<(bool Ok, string Error)> SendResetEmailAsync(int userId, string username, string email, string? requestOrigin = null, CancellationToken ct = default)
    {
        var token = await CreateMailTokenAsync("reset", userId, email, TimeSpan.FromMinutes(30), ct);
        var origin = await ResolveOriginAsync(requestOrigin, ct);
        var link = $"{origin}{options.Url("/reset")}?token={Uri.EscapeDataString(token)}";
        var body =
            $"你好，{username}：\n\n" +
            $"你申请了重置密码，请点击下面的链接设置新密码（30 分钟内有效，只能用一次）：\n{link}\n\n" +
            "如果这不是你本人的操作，请忽略这封邮件，你的密码不会被修改。\n\n多订阅分组分流系统";
        return await SendMailAsync(email, "重置密码 - 多订阅分组分流系统", body, ct);
    }

    private async Task<string> ResolveOriginAsync(string? requestOrigin, CancellationToken ct)
    {
        if (!string.IsNullOrEmpty(options.PublicOrigin))
            return options.PublicOrigin;
        if (!string.IsNullOrEmpty(options.SsoReturnOrigin))
            return options.SsoReturnOrigin;
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var domain = await db.SystemConfigs.AsNoTracking()
            .Where(c => c.Key == "domain").Select(c => c.Value).FirstOrDefaultAsync(ct);
        if (!string.IsNullOrWhiteSpace(domain) && !domain.Trim().Equals("example.com", StringComparison.OrdinalIgnoreCase))
            return $"https://{domain.Trim()}";
        if (!string.IsNullOrWhiteSpace(requestOrigin))
            return requestOrigin.TrimEnd('/');
        return "https://example.com";
    }

    private static string HashToken(string raw)
        => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
}
