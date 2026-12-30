namespace WinAppGuard.Core.Diagnostics.Incidents;

internal enum EvidenceKind
{
    Process,
    Connection,
    Dns,
    Alert,
    Block,
    Verdict,
}

internal enum StoryKind
{
    ScriptDelivery,
    LolbinC2,
    BlockEvasion,
}

internal enum IncidentStatus
{
    Active,
    Resolved,
    Dismissed,
}

internal enum VerdictKind
{
    None,
    UserAllowed,
    UserBlocked,
    FalsePositive,
}

/// <summary>6.6.0：链上的一个证据节点。命令行原文不落库。</summary>
internal sealed class EvidenceNode
{
    internal long Id { get; init; }

    internal EvidenceKind Kind { get; init; }

    internal DateTime ObservedUtc { get; init; }

    internal DateTime? SourceTimeUtc { get; init; }

    internal string Source { get; init; } = string.Empty;

    internal string? ExePath { get; init; }

    internal int Pid { get; init; }

    internal DateTime ProcessStartUtc { get; init; }

    internal int ParentPid { get; init; }

    internal DateTime? ParentStartUtc { get; init; }

    internal bool AttributionExact { get; init; }

    internal string? LolbinRule { get; init; }

    internal string? Remote { get; init; }

    internal int RemotePort { get; init; }

    internal string? Protocol { get; init; }

    internal string? Domain { get; init; }

    internal string? SignatureId { get; init; }

    internal string? Category { get; init; }

    internal int Confidence { get; init; }

    internal string? BlockRef { get; init; }

    internal VerdictKind Verdict { get; init; }

    internal bool Uncertain { get; init; }
}

internal sealed class IncidentEdge
{
    internal long FromNodeId { get; init; }

    internal long ToNodeId { get; init; }

    internal string Relation { get; init; } = string.Empty;

    internal string EvidenceText { get; init; } = string.Empty;

    internal int Weight { get; init; }

    internal bool Uncertain { get; init; }

    internal DateTime EdgeTimeUtc { get; init; }
}

/// <summary>6.6.0：一次事件链。节点和边都有硬上限，避免单链无限增长。</summary>
internal sealed class Incident
{
    internal long Id { get; init; }

    internal int Version { get; init; } = 1;

    internal StoryKind Story { get; init; }

    internal string Title { get; init; } = string.Empty;

    internal IncidentStatus Status { get; set; } = IncidentStatus.Active;

    internal int Confidence { get; set; }

    internal IncidentProcessIdentity Root { get; init; }

    internal DateTime FirstUtc { get; set; }

    internal DateTime LastUtc { get; set; }

    internal List<EvidenceNode> Nodes { get; } = new();

    internal List<IncidentEdge> Edges { get; } = new();

    internal bool Truncated { get; set; }

    internal string? DismissReason { get; set; }

    internal EvidenceNode? AddNode(EvidenceNode node, int maxNodes)
    {
        if (Nodes.Count >= maxNodes)
        {
            Truncated = true;
            return null;
        }

        Nodes.Add(node);
        return node;
    }

    internal void AddEdge(IncidentEdge edge, int maxEdges)
    {
        if (Edges.Count >= maxEdges)
        {
            Truncated = true;
            return;
        }

        Edges.Add(edge);
    }

    internal void Touch(DateTime utc)
    {
        if (utc < FirstUtc)
        {
            FirstUtc = utc;
        }

        if (utc > LastUtc)
        {
            LastUtc = utc;
        }
    }

    /// <summary>6.7.2：跨线程/持久化队列使用的深拷贝快照。</summary>
    internal Incident Clone()
    {
        var copy = new Incident
        {
            Id = Id,
            Version = Version,
            Story = Story,
            Title = Title,
            Status = Status,
            Confidence = Confidence,
            Root = Root,
            FirstUtc = FirstUtc,
            LastUtc = LastUtc,
            Truncated = Truncated,
            DismissReason = DismissReason,
        };

        copy.Nodes.AddRange(Nodes);
        copy.Edges.AddRange(Edges);
        return copy;
    }
}

internal sealed record IncidentEngineStats(
    int ActiveIncidents,
    int Processes,
    int Pending,
    long Candidates,
    long Unattributed,
    long PendingDropped,
    long StoryFires,
    long TruncatedIncidents);

internal sealed class IncidentEngineOptions
{
    internal bool ScriptDeliveryEnabled { get; set; } = true;

    internal bool LolbinC2Enabled { get; set; } = true;

    internal bool BlockEvasionEnabled { get; set; } = true;

    internal int MaxActiveIncidents { get; init; } = 200;

    internal int MaxProcesses { get; init; } = 4096;

    internal int MaxNodesPerIncident { get; init; } = 200;

    internal int MaxEdgesPerIncident { get; init; } = 500;

    internal int MaxRecentEvidence { get; init; } = 32;

    internal int MaxPending { get; init; } = 1024;

    internal TimeSpan DuplicateWindow { get; init; } = TimeSpan.FromMinutes(10);

    internal TimeSpan ProcessRetention { get; init; } = TimeSpan.FromHours(2);

    internal TimeSpan PendingRetention { get; init; } = TimeSpan.FromSeconds(90);

    /// <summary>6.7.2：pending 事件回填时允许早于进程启动时间的乱序容差。</summary>
    internal TimeSpan PendingStartTolerance { get; init; } = TimeSpan.FromSeconds(10);

    internal TimeSpan ScriptDeliveryWindow { get; init; } = TimeSpan.FromMinutes(10);
}
