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
    private readonly SemaphoreSlim _secretLock = new(1, 1);
    private string? _cachedSecret;

    private async Task<string> GetSecretAsync(CancellationToken ct = default)
    {
        var cached = Volatile.Read(ref _cachedSecret);
        if (!string.IsNullOrEmpty(cached)) return cached;

        await _secretLock.WaitAsync(ct);
        try
        {
            cached = _cachedSecret;
            if (!string.IsNullOrEmpty(cached)) return cached;

            await using var db = await dbFactory.CreateDbContextAsync(ct);
            var row = await db.SystemConfigs.AsNoTracking().FirstOrDefaultAsync(c => c.Key == "session_secret", ct);
            if (row is not null && !string.IsNullOrEmpty(row.Value))
            {
                Volatile.Write(ref _cachedSecret, row.Value);
                return row.Value;
            }
            var fresh = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
            db.SystemConfigs.Add(new Data.Entities.SystemConfig { Key = "session_secret", Value = fresh });
            await db.SaveChangesAsync(ct);
            Volatile.Write(ref _cachedSecret, fresh);
            return fresh;
        }
        finally
        {
            _secretLock.Release();
        }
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

    // Vector stroke glyphs (0..10 x 0..16 coordinate box) so no plaintext <text> nodes appear in SVG output.
    private static readonly Dictionary<char, string> GlyphPaths = new()
    {
        ['A'] = "M0,16 L5,0 L10,16 M2,10 L8,10",
        ['B'] = "M1,0 L1,16 M1,0 L7,0 Q10,0 10,4 Q10,8 6,8 L1,8 M6,8 Q10,8 10,12 Q10,16 7,16 L1,16",
        ['C'] = "M10,3 Q7,0 4,0 Q0,0 0,8 Q0,16 4,16 Q7,16 10,13",
        ['D'] = "M1,0 L1,16 M1,0 L5,0 Q10,0 10,8 Q10,16 5,16 L1,16",
        ['E'] = "M9,0 L1,0 L1,16 L9,16 M1,8 L8,8",
        ['F'] = "M9,0 L1,0 L1,16 M1,8 L7,8",
        ['G'] = "M10,3 Q7,0 4,0 Q0,0 0,8 Q0,16 5,16 Q10,16 10,11 L10,9 L6,9",
        ['H'] = "M1,0 L1,16 M9,0 L9,16 M1,8 L9,8",
        ['J'] = "M8,0 L8,12 Q8,16 4,16 Q0,16 0,12",
        ['K'] = "M1,0 L1,16 M9,0 L1,9 M4,6 L9,16",
        ['M'] = "M0,16 L0,0 L5,9 L10,0 L10,16",
        ['N'] = "M1,16 L1,0 L9,16 L9,0",
        ['P'] = "M1,16 L1,0 L6,0 Q10,0 10,4 Q10,8 6,8 L1,8",
        ['Q'] = "M5,0 Q0,0 0,8 Q0,16 5,16 Q10,16 10,8 Q10,0 5,0 M6,12 L10,16",
        ['R'] = "M1,16 L1,0 L6,0 Q10,0 10,4 Q10,8 6,8 L1,8 M5,8 L10,16",
        ['S'] = "M9,3 Q7,0 4,0 Q0,0 0,4 Q0,7 5,8 Q10,9 10,12 Q10,16 5,16 Q1,16 0,13",
        ['T'] = "M0,0 L10,0 M5,0 L5,16",
        ['U'] = "M1,0 L1,11 Q1,16 5,16 Q9,16 9,11 L9,0",
        ['V'] = "M0,0 L5,16 L10,0",
        ['W'] = "M0,0 L2,16 L5,7 L8,16 L10,0",
        ['X'] = "M0,0 L10,16 M10,0 L0,16",
        ['Y'] = "M0,0 L5,8 L10,0 M5,8 L5,16",
        ['Z'] = "M0,0 L10,0 L0,16 L10,16",
        ['2'] = "M0,4 Q0,0 5,0 Q10,0 10,4 Q10,7 6,10 L0,16 L10,16",
        ['3'] = "M1,2 Q4,0 7,0 Q10,0 10,4 Q10,7 5,8 Q10,9 10,12 Q10,16 5,16 Q2,16 0,14",
        ['4'] = "M8,16 L8,0 L0,11 L10,11",
        ['5'] = "M9,0 L1,0 L1,7 Q4,6 6,6 Q10,6 10,11 Q10,16 5,16 Q1,16 0,13",
        ['6'] = "M9,2 Q6,0 4,0 Q0,2 0,9 Q0,16 5,16 Q10,16 10,11 Q10,7 5,7 Q1,7 0,10",
        ['7'] = "M0,0 L10,0 L3,16",
        ['8'] = "M5,8 Q0,8 0,4 Q0,0 5,0 Q10,0 10,4 Q10,8 5,8 Q0,8 0,12 Q0,16 5,16 Q10,16 10,12 Q10,8 5,8",
        ['9'] = "M1,14 Q4,16 6,16 Q10,14 10,7 Q10,0 5,0 Q0,0 0,5 Q0,9 5,9 Q9,9 10,6",
    };

    public byte[] RenderSvg(string code)
    {
        var sb = new StringBuilder();
        sb.Append("""<svg xmlns="http://www.w3.org/2000/svg" width="128" height="44" viewBox="0 0 128 44">""");
        sb.Append("""<rect width="128" height="44" fill="#f4f6fa"/>""");
        for (var i = 0; i < 5; i++)
        {
            var x1 = RandomNumberGenerator.GetInt32(128);
            var y1 = RandomNumberGenerator.GetInt32(44);
            var cx = RandomNumberGenerator.GetInt32(128);
            var cy = RandomNumberGenerator.GetInt32(44);
            var x2 = RandomNumberGenerator.GetInt32(128);
            var y2 = RandomNumberGenerator.GetInt32(44);
            var col = Colors[RandomNumberGenerator.GetInt32(Colors.Length)];
            sb.Append($"""<path d="M{x1},{y1} Q{cx},{cy} {x2},{y2}" fill="none" stroke="{col}" stroke-width="1.2" opacity="0.45"/>""");
        }
        for (var i = 0; i < code.Length; i++)
        {
            var ch = char.ToUpperInvariant(code[i]);
            if (!GlyphPaths.TryGetValue(ch, out var pathData)) continue;
            var tx = 14 + i * 27 + RandomNumberGenerator.GetInt32(5) - 2;
            var ty = 12 + RandomNumberGenerator.GetInt32(7) - 3;
            var rot = RandomNumberGenerator.GetInt32(37) - 18;
            var sx = (1.15 + RandomNumberGenerator.GetInt32(30) / 100.0).ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
            var sy = (1.15 + RandomNumberGenerator.GetInt32(30) / 100.0).ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
            var col = Colors[RandomNumberGenerator.GetInt32(Colors.Length)];
            sb.Append($"""<path d="{pathData}" fill="none" stroke="{col}" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" transform="translate({tx} {ty}) rotate({rot} 6 8) scale({sx} {sy})"/>""");
        }
        for (var i = 0; i < 28; i++)
        {
            var cx = RandomNumberGenerator.GetInt32(128);
            var cy = RandomNumberGenerator.GetInt32(44);
            var col = Colors[RandomNumberGenerator.GetInt32(Colors.Length)];
            sb.Append($"""<circle cx="{cx}" cy="{cy}" r="1.1" fill="{col}" opacity="0.5"/>""");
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
