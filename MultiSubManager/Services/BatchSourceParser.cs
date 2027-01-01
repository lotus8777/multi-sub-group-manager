using System.Text.RegularExpressions;

namespace MultiSubManager.Services;

public sealed record ParsedBatchSourceItem(string Name, string Url);

public sealed record BatchSourceParseResult(List<ParsedBatchSourceItem> Items, int InvalidCount, int DupInBatch);

public static partial class BatchSourceParser
{
    [GeneratedRegex(@"[:;,。]+$")]
    private static partial Regex TrailingPunctRegex();

    [GeneratedRegex(@"^([^,，;；|\s][^,，;；|]{0,40}?)\s*[:：]\s*(https?://\S+)$", RegexOptions.IgnoreCase)]
    private static partial Regex NamedLineRegex();

    [GeneratedRegex(@"https?://", RegexOptions.IgnoreCase)]
    private static partial Regex HttpSchemeRegex();

    [GeneratedRegex(@"[,，;；：、|\s]|:(?=https?://)", RegexOptions.IgnoreCase)]
    private static partial Regex RightDelimRegex();

    [GeneratedRegex(@":+(?=https?://)", RegexOptions.IgnoreCase)]
    private static partial Regex ColonBeforeSchemeRegex();

    [GeneratedRegex(@"[\s,，;；：、|""'<>（）【】\[\]]+")]
    private static partial Regex TokenSplitRegex();

    private static readonly (char Open, char Close)[] BracketPairs = [('(', ')'), ('[', ']'), ('{', '}')];

    public static string? CleanBatchUrl(string? raw)
    {
        var u = (raw ?? "").Trim();
        while (u.Length > 0 && u[0] is '(' or '[' or '{')
            u = u[1..];
        u = TrailingPunctRegex().Replace(u, "");
        foreach (var (op, cl) in BracketPairs)
        {
            while (u.EndsWith(cl))
            {
                var balance = 0;
                foreach (var ch in u)
                {
                    if (ch == op) balance++;
                    else if (ch == cl) balance--;
                }
                if (balance < 0) u = u[..^1];
                else break;
            }
        }
        u = TrailingPunctRegex().Replace(u, "");
        if (string.IsNullOrEmpty(u)) return null;
        if (u.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            u = "http://" + u[7..];
        else if (u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            u = "https://" + u[8..];
        else
            return null;

        if (u.Any(char.IsWhiteSpace)) return null;
        if (!Uri.TryCreate(u, UriKind.Absolute, out var uri)) return null;
        if (uri.Scheme is not ("http" or "https") || string.IsNullOrWhiteSpace(uri.Host)) return null;
        return u;
    }

    public static BatchSourceParseResult Parse(string? raw)
    {
        var text = (raw ?? "").Replace("\r\n", "\n").Replace('\r', '\n');
        var items = new List<ParsedBatchSourceItem>();
        var seenUrls = new HashSet<string>(StringComparer.Ordinal);
        var invalidCount = 0;
        var dupInBatch = 0;

        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (string.IsNullOrEmpty(line)) continue;

            var m = NamedLineRegex().Match(line);
            if (m.Success)
            {
                var left = m.Groups[1].Value.Trim();
                var right = m.Groups[2].Value.Trim();
                if (!HttpSchemeRegex().IsMatch(left) && !RightDelimRegex().IsMatch(right))
                {
                    var cleaned = CleanBatchUrl(right);
                    if (cleaned is not null)
                    {
                        if (!seenUrls.Add(cleaned))
                        {
                            dupInBatch++;
                        }

                        else
                        {
                            var cleanName = left.Replace("\r", "").Replace("\n", "").Trim();
                            if (cleanName.Length > 40) cleanName = cleanName[..40];
                            items.Add(new ParsedBatchSourceItem(cleanName, cleaned));
                        }
                        continue;
                    }
                }
            }

            var norm = ColonBeforeSchemeRegex().Replace(line, "\n");
            foreach (var rawTok in TokenSplitRegex().Split(norm))
            {
                var tok = rawTok.Trim();
                if (string.IsNullOrEmpty(tok)) continue;
                var cleaned = CleanBatchUrl(tok);
                if (cleaned is null)
                {
                    invalidCount++;
                    continue;
                }
                if (!seenUrls.Add(cleaned))
                {
                    dupInBatch++;
                    continue;
                }
                items.Add(new ParsedBatchSourceItem("", cleaned));
            }
        }

        return new BatchSourceParseResult(items, invalidCount, dupInBatch);
    }
}
