using System.Text.RegularExpressions;

namespace MultiSubManager.Services;

public static partial class RegionDetector
{
    public static readonly string[] BadWords =
        ["连不上", "更新订阅", "剩余", "重置", "距离", "套餐", "官网", "续费"];

    public static readonly string[] CountryGroupCodes =
        ["US", "JP", "SG", "TW", "KR", "HK", "GB", "IN", "DE"];

    public static readonly string[] AsianRegions =
        ["JP", "SG", "TW", "KR", "HK"];

    public static readonly Dictionary<string, string[]> Regions = new(StringComparer.Ordinal)
    {
        ["JP"] = ["日本", "Japan", "JP", "🇯🇵", "东京", "大阪"],
        ["SG"] = ["新加坡", "Singapore", "SG", "🇸🇬", "狮城"],
        ["US"] = ["美国", "United States", "USA", "US", "🇺🇸", "洛杉矶", "圣何塞", "西雅图", "芝加哥", "纽约", "波特兰"],
        ["HK"] = ["香港", "Hong Kong", "HK", "🇭🇰"],
        ["TW"] = ["台湾", "Taiwan", "TW", "🇹🇼"],
        ["KR"] = ["韩国", "Korea", "KR", "🇰🇷", "首尔"],
        ["GB"] = ["英国", "United Kingdom", "UK", "GB", "🇬🇧", "伦敦"],
        ["IN"] = ["印度", "India", "IN", "🇮🇳", "孟买", "新德里"],
        ["DE"] = ["德国", "Germany", "DE", "🇩🇪", "柏林", "法兰克福"],
        ["FR"] = ["法国", "France", "FR", "🇫🇷", "巴黎"],
        ["BR"] = ["巴西", "Brazil", "BR", "🇧🇷", "圣保罗"],
        ["MX"] = ["墨西哥", "Mexico", "MX", "🇲🇽"],
        ["AE"] = ["阿联酋", "United Arab Emirates", "UAE", "AE", "🇦🇪", "迪拜"],
        ["CA"] = ["加拿大", "Canada", "CA", "🇨🇦", "多伦多"],
        ["AU"] = ["澳大利亚", "Australia", "AU", "🇦🇺", "悉尼"],
        ["SA"] = ["沙特", "Saudi Arabia", "SA", "🇸🇦", "利雅得"],
        ["IL"] = ["以色列", "Israel", "IL", "🇮🇱"],
        ["IT"] = ["意大利", "Italy", "IT", "🇮🇹", "罗马", "米兰"],
        ["ES"] = ["西班牙", "Spain", "ES", "🇪🇸", "马德里"],
        ["SE"] = ["瑞典", "Sweden", "SE", "🇸🇪"],
        ["ZA"] = ["南非", "South Africa", "ZA", "🇿🇦"],
        ["VN"] = ["越南", "Vietnam", "VN", "🇻🇳"],
        ["TH"] = ["泰国", "Thailand", "TH", "🇹🇭", "曼谷"],
        ["MY"] = ["马来西亚", "Malaysia", "MY", "🇲🇾"],
        ["RU"] = ["俄罗斯", "Russia", "RU", "🇷🇺", "莫斯科"],
        ["PH"] = ["菲律宾", "Philippines", "PH", "🇵🇭"],
        ["NG"] = ["尼日利亚", "Nigeria", "NG", "🇳🇬"],
        ["TR"] = ["土耳其", "Turkey", "Türkiye", "TR", "🇹🇷", "伊斯坦布尔"],
        ["AR"] = ["阿根廷", "Argentina", "AR", "🇦🇷"],
        ["NL"] = ["荷兰", "Netherlands", "NL", "🇳🇱", "阿姆斯特丹"],
        ["CL"] = ["智利", "Chile", "CL", "🇨🇱"],
        ["CH"] = ["瑞士", "Switzerland", "CH", "🇨🇭"],
        ["CO"] = ["哥伦比亚", "Colombia", "CO", "🇨🇴"],
        ["ID"] = ["印度尼西亚", "Indonesia", "ID", "🇮🇩"],
        ["GR"] = ["希腊", "Greece", "GR", "🇬🇷"],
    };

    public static readonly Dictionary<string, string> CountryChineseNames = new(StringComparer.Ordinal)
    {
        ["JP"] = "日本", ["SG"] = "新加坡", ["US"] = "美国", ["HK"] = "香港",
        ["TW"] = "台湾", ["KR"] = "韩国", ["GB"] = "英国", ["IN"] = "印度",
        ["DE"] = "德国", ["FR"] = "法国", ["BR"] = "巴西", ["MX"] = "墨西哥",
        ["AE"] = "阿联酋", ["CA"] = "加拿大", ["AU"] = "澳大利亚", ["SA"] = "沙特",
        ["IL"] = "以色列", ["IT"] = "意大利", ["ES"] = "西班牙", ["SE"] = "瑞典",
        ["ZA"] = "南非", ["VN"] = "越南", ["TH"] = "泰国", ["MY"] = "马来西亚",
        ["RU"] = "俄罗斯", ["PH"] = "菲律宾", ["NG"] = "尼日利亚", ["TR"] = "土耳其",
        ["AR"] = "阿根廷", ["NL"] = "荷兰", ["CL"] = "智利", ["CH"] = "瑞士",
        ["CO"] = "哥伦比亚", ["ID"] = "印度尼西亚", ["GR"] = "希腊",
    };

    private static readonly (string Code, Regex Pattern)[] CompiledPatterns = BuildPatterns();

    [GeneratedRegex(@"^[A-Za-z]{2,3}$")]
    private static partial Regex AsciiCodeRegex();

    private static (string Code, Regex Pattern)[] BuildPatterns()
    {
        var list = new List<(string, Regex)>();
        foreach (var (code, kws) in Regions)
        {
            foreach (var kw in kws)
            {
                if (AsciiCodeRegex().IsMatch(kw))
                {
                    // Match Python: re.search(r'(?<![A-Za-z])' + kw + r'(?![A-Za-z])', name) (case-sensitive)
                    list.Add((code, new Regex($@"(?<![A-Za-z]){Regex.Escape(kw)}(?![A-Za-z])", RegexOptions.Compiled)));
                }
                else
                {
                    list.Add((code, new Regex(Regex.Escape(kw), RegexOptions.Compiled | RegexOptions.IgnoreCase)));
                }
            }
        }
        return [.. list];
    }

    public static bool ContainsBadWord(string name)
        => BadWords.Any(w => name.Contains(w, StringComparison.Ordinal));

    /// <summary>
    /// Detects the landing region from the earliest matching region keyword in the node name.
    /// </summary>
    public static string? DetectRegion(string? name)
    {
        if (string.IsNullOrEmpty(name)) return null;
        var bestPos = name.Length + 1;
        string? bestCode = null;
        foreach (var (code, rx) in CompiledPatterns)
        {
            var m = rx.Match(name);
            if (m.Success && m.Index < bestPos)
            {
                bestPos = m.Index;
                bestCode = code;
            }
        }
        return bestCode;
    }

    public static string CountryLabel(string? code)
    {
        if (string.IsNullOrEmpty(code) || code == "NONE") return "全量";
        return CountryChineseNames.TryGetValue(code, out var zh) ? code + zh : code;
    }
}
