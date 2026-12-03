namespace WinAppGuard.Core.Diagnostics.Traffic;

/// <summary>6.4.6：单张网卡的抓包状态。</summary>
public enum TrafficAdapterState
{
    Opening,
    Running,
    Failed,
    Removed,
    Retrying,
    Stopped,
}

/// <summary>6.4.6：单张网卡的抓包状态与最近一个统计区间的丢包数据。</summary>
public sealed record TrafficAdapterHealth(
    string DeviceName,
    string DisplayName,
    TrafficAdapterState State,
    string? LastError,
    long ReceivedDelta,
    long DroppedDelta,
    long InterfaceDroppedDelta,
    double DropPercent)
{
    public bool Running => State == TrafficAdapterState.Running;
}

/// <summary>6.4.6：流量采集整体健康度。</summary>
public sealed record TrafficCaptureHealth(
    bool AnyRunning,
    bool AllRunning,
    int Total,
    int Failed,
    IReadOnlyList<TrafficAdapterHealth> Adapters);
