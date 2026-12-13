using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data;

namespace MultiSubManager.Services;

public sealed class CaptchaService(IDbContextFactory<AppDbContext> dbFactory)
{
    private const string Alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    private static readonly string[] Colors = ["#D81B60", "#2563eb", "#dc2626", "#059669", "#7c3aed", "#334155"];

    private readonly ConcurrentDictionary<string, long> _usedSignatures = new();
    private string? _cachedSecret;

    private async Task<string> GetSecretAsync(CancellationToken ct = default)
    {
        if (!string.IsNullOrEmpty(_cachedSecret)) return _cachedSecret;
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        var row = await db.SystemConfigs.AsNoTracking().FirstOrDefaultAsync(c => c.Key == "session_secret", ct);
        if (row is not null && !string.IsNullOrEmpty(row.Value))
        {
            _cachedSecret = row.Value;
            return _cachedSecret;
        }
        var fresh = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        db.SystemConfigs.Add(new Data.Entities.SystemConfig { Key = "session_secret", Value = fresh });
        await db.SaveChangesAsync(ct);
        _cachedSecret = fresh;
        return fresh;
    }

    public async Task<(string Code, string CookieValue)> GenerateAsync(CancellationToken ct = default)
    {
        var chars = new char[4];
        for (var i = 0; i < 4; i++)
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        var code = new string(chars);
        var exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 300;
        var secret = await GetSecretAsync(ct);
        var sig = ComputeHmac(secret, $"{code.ToLowerInvariant()}|{exp}");
        return (code, $"{exp}.{sig}");
    }

    public async Task<bool> VerifyAndConsumeAsync(string? cookieVal, string? answer, CancellationToken ct = default)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(cookieVal) || string.IsNullOrWhiteSpace(answer))
                return false;
            var dotIdx = cookieVal.IndexOf('.');
            if (dotIdx <= 0) return false;
            var expStr = cookieVal[..dotIdx];
            var sig = cookieVal[(dotIdx + 1)..];
            if (!long.TryParse(expStr, out var exp)) return false;

            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (exp < now) return false;

            var secret = await GetSecretAsync(ct);
            var expected = ComputeHmac(secret, $"{answer.Trim().ToLowerInvariant()}|{expStr}");
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(expected),
                    Encoding.UTF8.GetBytes(sig)))
            {
                return false;
            }

            if (!_usedSignatures.TryAdd(sig, exp))
                return false;

            if (_usedSignatures.Count > 4096)
            {
                foreach (var kv in _usedSignatures)
                {
                    if (kv.Value < now)
                        _usedSignatures.TryRemove(kv.Key, out _);
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public byte[] RenderSvg(string code)
    {
        var sb = new StringBuilder();
        sb.Append("""<svg xmlns="http://www.w3.org/2000/svg" width="120" height="44" viewBox="0 0 120 44">""");
        sb.Append("""<rect width="120" height="44" fill="#f4f6fa"/>""");
        for (var i = 0; i < 4; i++)
        {
            var x1 = RandomNumberGenerator.GetInt32(120);
            var y1 = RandomNumberGenerator.GetInt32(44);
            var x2 = RandomNumberGenerator.GetInt32(120);
            var y2 = RandomNumberGenerator.GetInt32(44);
            var col = Colors[RandomNumberGenerator.GetInt32(Colors.Length)];
            sb.Append($"""<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="1" opacity="0.45"/>""");
        }
        for (var i = 0; i < code.Length; i++)
        {
            var x = 14 + i * 26;
            var y = 30 + RandomNumberGenerator.GetInt32(7) - 3;
            var rot = RandomNumberGenerator.GetInt32(41) - 20;
            var col = Colors[RandomNumberGenerator.GetInt32(Colors.Length)];
            sb.Append($"""<text x="{x}" y="{y}" font-family="monospace" font-size="24" font-weight="bold" fill="{col}" transform="rotate({rot} {x} {y})">{WebUtility.HtmlEncode(code[i].ToString())}</text>""");
        }
        for (var i = 0; i < 24; i++)
        {
            var cx = RandomNumberGenerator.GetInt32(120);
            var cy = RandomNumberGenerator.GetInt32(44);
            var col = Colors[RandomNumberGenerator.GetInt32(Colors.Length)];
            sb.Append($"""<circle cx="{cx}" cy="{cy}" r="1" fill="{col}" opacity="0.5"/>""");
        }
        sb.Append("</svg>");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static string ComputeHmac(string secret, string payload)
    {
        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var dataBytes = Encoding.UTF8.GetBytes(payload);
        var hash = HMACSHA256.HashData(keyBytes, dataBytes);
        return Convert.ToHexStringLower(hash);
    }
}
