using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using YamlDotNet.Serialization;

namespace MultiSubManager.Services;

public static class YamlJsonHelper
{
    public static readonly JsonSerializerOptions JsonOpts = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private static readonly IDeserializer YamlDeserializer = new DeserializerBuilder()
        .WithAttemptingUnquotedStringTypeDeserialization()
        .Build();

    private static readonly ISerializer YamlSerializer = new SerializerBuilder()
        .DisableAliases()
        .Build();

    public static object? DeserializeYaml(string yamlText)
    {
        var raw = YamlDeserializer.Deserialize<object?>(yamlText);
        return NormalizeYamlValue(raw);
    }

    public static Dictionary<string, object?>? DeserializeYamlDict(string yamlText)
        => DeserializeYaml(yamlText) as Dictionary<string, object?>;

    public static string SerializeYaml(object value)
        => YamlSerializer.Serialize(value);

    public static object? NormalizeYamlValue(object? val)
    {
        return val switch
        {
            null => null,
            Dictionary<string, object?> d => d.ToDictionary(kv => kv.Key, kv => NormalizeYamlValue(kv.Value)),
            System.Collections.IDictionary dict => NormalizeDict(dict),
            System.Collections.IEnumerable seq when val is not string => NormalizeList(seq),
            bool or int or long or double or float or decimal or string => val,
            _ => val.ToString(),
        };
    }

    private static Dictionary<string, object?> NormalizeDict(System.Collections.IDictionary dict)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (System.Collections.DictionaryEntry entry in dict)
        {
            var key = Convert.ToString(entry.Key, CultureInfo.InvariantCulture) ?? string.Empty;
            result[key] = NormalizeYamlValue(entry.Value);
        }
        return result;
    }

    private static List<object?> NormalizeList(System.Collections.IEnumerable seq)
    {
        var list = new List<object?>();
        foreach (var item in seq)
            list.Add(NormalizeYamlValue(item));
        return list;
    }

    public static string ToJson(object? value)
        => JsonSerializer.Serialize(value, JsonOpts);

    public static List<string> ParseStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json, JsonOpts) ?? [];
        }
        catch
        {
            return [];
        }
    }

    public static List<string>? ParseNullableStringList(string? json)
    {
        if (json is null) return null;
        try
        {
            return JsonSerializer.Deserialize<List<string>>(json, JsonOpts) ?? [];
        }
        catch
        {
            return [];
        }
    }

    public static Dictionary<string, object?> ParseJsonDict(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new(StringComparer.Ordinal);
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return new(StringComparer.Ordinal);
            return ConvertJsonObject(doc.RootElement);
        }
        catch
        {
            return new(StringComparer.Ordinal);
        }
    }

    public static object? ConvertJsonElement(JsonElement el)
    {
        return el.ValueKind switch
        {
            JsonValueKind.Object => ConvertJsonObject(el),
            JsonValueKind.Array => el.EnumerateArray().Select(ConvertJsonElement).ToList(),
            JsonValueKind.String => el.GetString(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Null or JsonValueKind.Undefined => null,
            JsonValueKind.Number => el.TryGetInt64(out var l)
                ? (l is >= int.MinValue and <= int.MaxValue ? (object)(int)l : l)
                : el.GetDouble(),
            _ => el.ToString(),
        };
    }

    private static Dictionary<string, object?> ConvertJsonObject(JsonElement obj)
    {
        var dict = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var prop in obj.EnumerateObject())
            dict[prop.Name] = ConvertJsonElement(prop.Value);
        return dict;
    }
}
