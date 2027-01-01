using System.ComponentModel.DataAnnotations;

namespace MultiSubManager.Data.Entities;

public sealed class SystemConfig
{
    [Key]
    [MaxLength(128)]
    public string Key { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;
}

public sealed class AppUser
{
    public int Id { get; set; }

    [MaxLength(64)]
    public string Username { get; set; } = string.Empty;

    [MaxLength(256)]
    public string PasswordHash { get; set; } = string.Empty;

    [MaxLength(64)]
    public string? Salt { get; set; }

    [MaxLength(256)]
    public string? Email { get; set; }

    public bool EmailVerified { get; set; }

    public bool IsAdmin { get; set; }

    public bool IsDisabled { get; set; }

    [MaxLength(64)]
    public string SubToken { get; set; } = string.Empty;

    public int SessionVersion { get; set; }

    [MaxLength(128)]
    public string? SsoSubject { get; set; }

    public DateTime CreatedAt { get; set; }

    public List<SubscriptionSource> Sources { get; set; } = [];
    public List<PersonalNode> PersonalNodes { get; set; } = [];
    public List<NodeOverride> NodeOverrides { get; set; } = [];
    public List<PolicyGroup> PolicyGroups { get; set; } = [];
    public List<RuleOverride> RuleOverrides { get; set; } = [];
    public List<CustomRule> CustomRules { get; set; } = [];
    public List<MailToken> MailTokens { get; set; } = [];
    public List<BuildLogRecord> BuildLogs { get; set; } = [];
}

public sealed class SubscriptionSource
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    [MaxLength(64)]
    public string SourceKey { get; set; } = string.Empty;

    [MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(2048)]
    public string Url { get; set; } = string.Empty;

    public bool Ai { get; set; }
    public bool Insecure { get; set; }
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Null means default (all public groups); "[]" means explicitly joined to no groups.
    /// </summary>
    public string? PolicyGroupsJson { get; set; }

    public int SortOrder { get; set; }

    public DateTime? LastFetchTime { get; set; }
    public DateTime? LastOkTime { get; set; }
    public bool? LastFetchOk { get; set; }
    public int? LastNodeCount { get; set; }
    public int? PrevNodeCount { get; set; }
    public string? LastError { get; set; }
}

public sealed class PersonalNode
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    [MaxLength(64)]
    public string NodeKey { get; set; } = string.Empty;

    [MaxLength(128)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(4096)]
    public string ShareLink { get; set; } = string.Empty;

    public string ClashProxyJson { get; set; } = "{}";

    [MaxLength(32)]
    public string Protocol { get; set; } = string.Empty;

    [MaxLength(256)]
    public string Server { get; set; } = string.Empty;

    public int Port { get; set; }

    [MaxLength(16)]
    public string Region { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    public string? PackGroupsJson { get; set; }
    public string? PolicyGroupsJson { get; set; }

    public int SortOrder { get; set; }
    public DateTime CreatedAt { get; set; }
}

public sealed class NodeOverride
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    [MaxLength(64)]
    public string NodeSignatureHash { get; set; } = string.Empty;

    public bool? Enabled { get; set; }
    public string? PackGroupsJson { get; set; }
    public string? PolicyGroupsJson { get; set; }
}

public sealed class PolicyGroup
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    [MaxLength(64)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(16)]
    public string Type { get; set; } = "select";

    public int? Interval { get; set; }
    public int? Tolerance { get; set; }
    public string? TestUrl { get; set; }

    [MaxLength(16)]
    public string Visibility { get; set; } = "private";

    [MaxLength(16)]
    public string Region { get; set; } = string.Empty;

    public string? PrefixJson { get; set; }

    [MaxLength(16)]
    public string IncludeCountry { get; set; } = string.Empty;

    public string? SuffixJson { get; set; }
    public bool Wide { get; set; }
    public int SortOrder { get; set; }
}

public sealed class BuiltinRule
{
    [Key]
    [MaxLength(128)]
    public string Key { get; set; } = string.Empty;

    public string Label { get; set; } = string.Empty;
    public string Match { get; set; } = string.Empty;
    public string DefaultTarget { get; set; } = string.Empty;
    public int SortOrder { get; set; }
}

public sealed class RuleOverride
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    [MaxLength(128)]
    public string RuleKey { get; set; } = string.Empty;

    [MaxLength(128)]
    public string Target { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;
    public int SortOrder { get; set; }
}

public sealed class CustomRule
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    [MaxLength(32)]
    public string RuleType { get; set; } = string.Empty;

    [MaxLength(512)]
    public string Value { get; set; } = string.Empty;

    [MaxLength(128)]
    public string Target { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;
    public string Comment { get; set; } = string.Empty;
    public int SortOrder { get; set; }
}

public sealed class RegistrationCode
{
    [Key]
    [MaxLength(64)]
    public string Code { get; set; } = string.Empty;

    public int MaxUses { get; set; }
    public int UsedCount { get; set; }
    public bool Enabled { get; set; } = true;
    public string Note { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }
}

public sealed class MailToken
{
    [Key]
    [MaxLength(64)]
    public string TokenHash { get; set; } = string.Empty;

    [MaxLength(16)]
    public string Kind { get; set; } = string.Empty;

    public int UserId { get; set; }
    public AppUser? User { get; set; }

    [MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    public DateTime ExpiresAt { get; set; }
    public bool Used { get; set; }
}

public sealed class RateLimitEntry
{
    [Key]
    [MaxLength(256)]
    public string Key { get; set; } = string.Empty;

    public int FailCount { get; set; }
    public DateTime? LockUntilUtc { get; set; }
}

public sealed class BuildLogRecord
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public AppUser? Owner { get; set; }

    public DateTime CreatedAt { get; set; }

    [MaxLength(16)]
    public string Trigger { get; set; } = "manual";

    public string Summary { get; set; } = string.Empty;
    public string DetailText { get; set; } = string.Empty;
    public bool Succeeded { get; set; }
}

public sealed class AuditLog
{
    public int Id { get; set; }
    public DateTime CreatedAt { get; set; }

    [MaxLength(64)]
    public string Actor { get; set; } = string.Empty;

    [MaxLength(64)]
    public string Action { get; set; } = string.Empty;

    public string Detail { get; set; } = string.Empty;
}
