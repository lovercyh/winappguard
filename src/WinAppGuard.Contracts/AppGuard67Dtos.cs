namespace WinAppGuard.Contracts;

/// <summary>6.7.0：单条规则的命中统计（仅统计 WFP 实际拦截事件）。</summary>
public sealed class RuleHitStatDto
{
    public string RuleName { get; set; } = string.Empty;

    public string Action { get; set; } = "block";

    public long HitCount { get; set; }

    public DateTime? FirstHitUtc { get; set; }

    public DateTime? LastHitUtc { get; set; }

    public string LastProgram { get; set; } = string.Empty;

    public string LastRemote { get; set; } = string.Empty;
}

/// <summary>6.7.0：最近拦截记录。</summary>
public sealed class RecentBlockDto
{
    public DateTime TimeUtc { get; set; }

    public string ProcessPath { get; set; } = string.Empty;

    public string RemoteAddress { get; set; } = string.Empty;

    public int RemotePort { get; set; }

    public int Protocol { get; set; }

    /// <summary>6.7.1：inbound / outbound；旧记录可能为空。</summary>
    public string Direction { get; set; } = string.Empty;

    public string RuleName { get; set; } = string.Empty;
}

public sealed class DiagnosisCheckDto
{
    public string Id { get; set; } = string.Empty;

    public string Status { get; set; } = "ok";

    public string Detail { get; set; } = string.Empty;
}

public sealed class DiagnosisEvidenceDto
{
    public string Kind { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Action { get; set; } = string.Empty;

    public string Scope { get; set; } = string.Empty;

    public string Expiry { get; set; } = string.Empty;

    public string Detail { get; set; } = string.Empty;
}

public sealed class DiagnosisReportDto
{
    public int SchemaVersion { get; set; } = 1;

    public DateTime GeneratedUtc { get; set; } = DateTime.UtcNow;

    public string ProgramPath { get; set; } = string.Empty;

    public int Pid { get; set; }

    public string Verdict { get; set; } = "unknown";

    public string Summary { get; set; } = string.Empty;

    public List<DiagnosisCheckDto> Checks { get; set; } = new();

    public List<DiagnosisEvidenceDto> Evidence { get; set; } = new();

    public List<string> SuggestedActions { get; set; } = new();

    public string? ActivePolicyId { get; set; }

    public string? ActivePolicyName { get; set; }

    public bool StrictModeActive { get; set; }
}

/// <summary>6.7.0：用户自定义网络策略。</summary>
public sealed class PolicyDto
{
    public string Id { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    public List<string> RuleNames { get; set; } = new();

    public DateTime CreatedUtc { get; set; }

    public DateTime UpdatedUtc { get; set; }
}

public sealed class PolicyActivationPreviewDto
{
    public string PolicyId { get; set; } = string.Empty;

    public string PolicyName { get; set; } = string.Empty;

    public List<string> ActiveRuleNames { get; set; } = new();

    public List<string> InactiveRuleNames { get; set; } = new();

    public List<string> MissingRuleNames { get; set; } = new();

    public bool StrictModeActive { get; set; }

    public string? BlockedReason { get; set; }
}
