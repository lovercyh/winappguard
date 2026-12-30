namespace WinAppGuard.Core.Diagnostics.Incidents;

/// <summary>6.6.0：事件链使用的最小进程身份。PID 会复用，必须同时带启动时间。</summary>
internal readonly record struct IncidentProcessIdentity(int Pid, DateTime StartUtc)
{
    internal bool IsKnown => Pid > 0 && StartUtc != default;

    internal static IncidentProcessIdentity Unknown(int pid) => new(pid, default);

    public override string ToString()
        => StartUtc == default ? $"PID {Pid}" : $"PID {Pid}@{StartUtc:O}";
}

/// <summary>6.6.0：统一事件信封。所有 Host 只往 TelemetryBus 发这个基类。</summary>
internal abstract class TelemetryEvent
{
    internal long Seq { get; init; }

    internal DateTime ObservedUtc { get; init; }

    /// <summary>数据源自带的时间；没有就保持 null，不要伪造。</summary>
    internal DateTime? SourceTimeUtc { get; init; }

    internal string Source { get; init; } = string.Empty;

    internal DateTime TimelineUtc => SourceTimeUtc ?? ObservedUtc;
}

internal sealed class ProcessStartEvent : TelemetryEvent
{
    internal IncidentProcessIdentity Identity { get; init; }

    internal IncidentProcessIdentity? Parent { get; init; }

    internal string ImagePath { get; init; } = string.Empty;

    /// <summary>只在内存中使用，不落库。</summary>
    internal string CommandLine { get; init; } = string.Empty;

    internal string? LolbinRule { get; init; }

    internal bool IsSeeded { get; init; }
}

internal sealed class ProcessStopEvent : TelemetryEvent
{
    internal IncidentProcessIdentity Identity { get; init; }

    internal DateTime StopUtc { get; init; }
}

internal sealed class FlowEvent : TelemetryEvent
{
    internal IncidentProcessIdentity Identity { get; init; }

    internal string Remote { get; init; } = string.Empty;

    internal int RemotePort { get; init; }

    internal string Protocol { get; init; } = string.Empty;

    internal bool Outbound { get; init; } = true;
}

internal sealed class DnsEvent : TelemetryEvent
{
    internal IncidentProcessIdentity Identity { get; init; }

    internal string Domain { get; init; } = string.Empty;

    internal string? ResolvedIp { get; init; }

    internal int? Ttl { get; init; }
}

internal sealed class AlertEvent : TelemetryEvent
{
    internal int Pid { get; init; }

    internal IncidentProcessIdentity? Identity { get; init; }

    internal string SignatureId { get; init; } = string.Empty;

    internal string? Category { get; init; }

    internal string Severity { get; init; } = "medium";

    internal int Score { get; init; }

    internal string? Remote { get; init; }

    internal int? RemotePort { get; init; }

    internal string? Domain { get; init; }
}

internal sealed class BlockEvent : TelemetryEvent
{
    /// <summary>程序级阻断时填路径；端点级阻断可以为空。</summary>
    internal string? TargetPath { get; init; }

    internal string? TargetRemote { get; init; }

    internal int? RemotePort { get; init; }

    internal string Reason { get; init; } = string.Empty;

    internal DateTime? ExpiresUtc { get; init; }

    /// <summary>为 true 表示该程序级阻断已解除。</summary>
    internal bool Removed { get; init; }
}

internal sealed class VerdictEvent : TelemetryEvent
{
    internal long IncidentId { get; init; }

    internal VerdictKind Verdict { get; init; }

    internal string? Reason { get; init; }

    /// <summary>6.7.2：经由 TelemetryBus 投递时的完成通知（异常在引擎之外处理）。</summary>
    internal TaskCompletionSource<bool>? Completion { get; init; }
}
