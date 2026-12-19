namespace WinAppGuard.Contracts.Protocol;

/// <summary>6.7.0：诊断请求。</summary>
public sealed class DiagnoseRequest : RequestPayload
{
    public string? DiagnoseProgramPath { get; set; }

    public int DiagnoseProcessId { get; set; }

    public string? DiagnoseRemoteAddress { get; set; }

    public int DiagnoseRemotePort { get; set; }
}

/// <summary>6.7.0：规则命中统计查询。</summary>
public sealed class RuleStatsQuery : RequestPayload
{
    public int QueryLimit { get; set; } = 500;
}

/// <summary>6.7.0：最近拦截查询。</summary>
public sealed class RecentBlocksQuery : RequestPayload
{
    public int QueryLimit { get; set; } = 200;

    public string? RecentBlocksProgramPath { get; set; }
}

/// <summary>6.7.0：策略保存 / 删除 / 启用 / 停用。</summary>
public sealed class PolicyCommand : RequestPayload
{
    public string? PolicyId { get; set; }

    public string? PolicyName { get; set; }

    public string? PolicyDescription { get; set; }

    public List<string>? PolicyRuleNames { get; set; }

    public bool PolicyConfirm { get; set; }
}
