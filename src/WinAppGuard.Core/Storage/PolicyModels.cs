namespace WinAppGuard.Core.Storage;

/// <summary>6.7.0：一条用户自定义策略的持久化记录。</summary>
internal sealed class PolicyRecord
{
    public string Id { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    public DateTime CreatedUtc { get; set; }

    public DateTime UpdatedUtc { get; set; }

    public List<string> RuleNames { get; set; } = new();
}

/// <summary>6.7.0：策略启用时用于恢复的规则快照。</summary>
internal sealed class PolicyRuleSnapshot
{
    public string Name { get; set; } = string.Empty;

    public string Kind { get; set; } = "program";

    public string Value { get; set; } = string.Empty;

    public string Action { get; set; } = "block";

    public string Expiry { get; set; } = string.Empty;

    public string Scope { get; set; } = string.Empty;

    public string Group { get; set; } = string.Empty;
}
