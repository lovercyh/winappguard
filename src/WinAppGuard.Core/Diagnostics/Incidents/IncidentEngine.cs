using WinAppGuard.Core;
using WinAppGuard.Core.Time;

namespace WinAppGuard.Core.Diagnostics.Incidents;

/// <summary>
/// 6.6.0：事件链关联引擎。单消费者、内存有界、纯逻辑可回放。
/// Host 只通过 <see cref="TelemetryBus"/> 投递事件，不直接在这里跑 Story。
/// </summary>
internal sealed class IncidentEngine
{
    private static readonly string[] DocumentProcesses =
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
        "acrord32.exe", "acrobat.exe", "foxitreader.exe", "wps.exe", "et.exe", "wpp.exe",
    };

    private readonly object _sync = new();
    private readonly IClock _clock;
    private readonly IncidentEngineOptions _options;
    private readonly Dictionary<IncidentProcessIdentity, ProcessContext> _processes = new();
    private readonly HashSet<string> _blockedPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Incident> _active = new();
    private readonly List<PendingEvent> _pending = new();
    private readonly Dictionary<StoryFireKey, DateTime> _lastFired = new();
    private long _nextIncidentId;
    private long _nextNodeId;
    private long _candidates;
    private long _unattributed;
    private long _pendingDropped;
    private long _storyFires;
    private long _truncatedIncidents;
    private DateTime _nextPruneUtc = DateTime.MinValue;

    internal IncidentEngine(
        IClock? clock = null,
        IncidentEngineOptions? options = null,
        long initialIncidentId = 0,
        long initialNodeId = 0)
    {
        _clock = clock ?? SystemClock.Instance;
        _options = options ?? new IncidentEngineOptions();
        _nextIncidentId = Math.Max(0, initialIncidentId);
        _nextNodeId = Math.Max(0, initialNodeId);
    }

    internal IReadOnlyList<Incident> Active
    {
        get
        {
            lock (_sync)
            {
                return _active.Select(item => item.Clone()).ToList();
            }
        }
    }

    internal Action<Incident>? IncidentChanged { get; set; }

    internal IncidentEngineStats Stats
    {
        get
        {
            lock (_sync)
            {
                return new IncidentEngineStats(
                    _active.Count,
                    _processes.Count,
                    _pending.Count,
                    Interlocked.Read(ref _candidates),
                    Interlocked.Read(ref _unattributed),
                    Interlocked.Read(ref _pendingDropped),
                    Interlocked.Read(ref _storyFires),
                    Interlocked.Read(ref _truncatedIncidents));
            }
        }
    }

    internal Incident? Find(long id)
    {
        lock (_sync)
        {
            return _active.FirstOrDefault(item => item.Id == id)?.Clone();
        }
    }

    /// <summary>6.7.2：统一分配节点 ID，供宿主写回历史裁决节点时也避开旧 ID。</summary>
    internal long NextNodeId() => Interlocked.Increment(ref _nextNodeId);

    internal void ConfigureStories(bool scriptDelivery, bool lolbinC2, bool blockEvasion)
    {
        lock (_sync)
        {
            _options.ScriptDeliveryEnabled = scriptDelivery;
            _options.LolbinC2Enabled = lolbinC2;
            _options.BlockEvasionEnabled = blockEvasion;
        }
    }

    internal void Observe(TelemetryEvent telemetry)
    {
        lock (_sync)
        {
            if (telemetry.ObservedUtc >= _nextPruneUtc)
            {
                _nextPruneUtc = telemetry.ObservedUtc.AddSeconds(30);
                Prune(telemetry.ObservedUtc);
            }

            switch (telemetry)
            {
                case ProcessStartEvent start:
                    OnProcessStart(start);
                    break;
                case ProcessStopEvent stop:
                    OnProcessStop(stop);
                    break;
                case FlowEvent flow:
                    OnFlow(flow);
                    break;
                case DnsEvent dns:
                    OnDns(dns);
                    break;
                case AlertEvent alert:
                    OnAlert(alert);
                    break;
                case BlockEvent block:
                    OnBlock(block);
                    break;
                case VerdictEvent verdict:
                    OnVerdict(verdict);
                    break;
            }
        }
    }

    internal bool ApplyVerdict(long incidentId, VerdictKind verdict, string? reason)
    {
        lock (_sync)
        {
            return ApplyVerdictLocked(incidentId, verdict, reason);
        }
    }

    private bool ApplyVerdictLocked(long incidentId, VerdictKind verdict, string? reason)
    {
        var incident = _active.FirstOrDefault(item => item.Id == incidentId);

        if (incident is null)
        {
            return false;
        }

        incident.Status = verdict == VerdictKind.FalsePositive
            ? IncidentStatus.Dismissed
            : IncidentStatus.Resolved;
        incident.DismissReason = reason;
        incident.LastUtc = _clock.UtcNow;

        var node = NewNode(
            EvidenceKind.Verdict,
            _clock.UtcNow,
            null,
            source: "user",
            verdict: verdict,
            confidence: 100);

        if (node is not null && incident.AddNode(node, _options.MaxNodesPerIncident) is { } added)
        {
            var root = incident.Nodes.FirstOrDefault(item =>
                item.Kind == EvidenceKind.Process && item.Pid == incident.Root.Pid);

            if (root is not null)
            {
                incident.AddEdge(
                    new IncidentEdge
                    {
                        FromNodeId = root.Id,
                        ToNodeId = added.Id,
                        Relation = "verdict",
                        EvidenceText = reason ?? verdict.ToString(),
                        Weight = 100,
                        EdgeTimeUtc = _clock.UtcNow,
                    },
                    _options.MaxEdgesPerIncident);
            }
        }

        NotifyChanged(incident);
        return true;
    }

    private void OnProcessStart(ProcessStartEvent evt)
    {
        var identity = Normalize(evt.Identity);
        var context = GetOrCreateContext(identity, evt.TimelineUtc);

        context.ImagePath = evt.ImagePath;
        context.Parent = evt.Parent;
        context.LolbinRule = evt.LolbinRule;
        context.IsSeeded = evt.IsSeeded;
        context.LastSeenUtc = evt.TimelineUtc;

        if (!string.IsNullOrWhiteSpace(evt.ImagePath) && _blockedPaths.Contains(evt.ImagePath))
        {
            context.Blocked = true;
        }

        if (evt.Parent is { } parent
            && _processes.TryGetValue(parent, out var parentContext)
            && parentContext.Blocked)
        {
            context.BlockedParent = true;
        }

        if (context.IsCandidate)
        {
            Interlocked.Increment(ref _candidates);
        }

        DrainPending(identity);
    }

    private void OnProcessStop(ProcessStopEvent evt)
    {
        var identity = Normalize(evt.Identity);

        if (_processes.TryGetValue(identity, out var context))
        {
            context.LastSeenUtc = evt.StopUtc;
        }
    }

    private void OnFlow(FlowEvent evt)
    {
        var identity = Normalize(evt.Identity);
        var context = GetOrCreateContext(identity, evt.TimelineUtc);

        if (context.ImagePath.Length == 0 && !identity.IsKnown)
        {
            AddPending(evt, evt.Identity.Pid);
            return;
        }

        context.LastSeenUtc = evt.TimelineUtc;
        AddRecent(context.RecentFlows, evt, _options.MaxRecentEvidence);

        if (!context.IsCandidate)
        {
            return;
        }

        TryFireScriptDelivery(context, evt, null);
        TryFireLolbinC2(context, evt, null);
        TryFireBlockEvasion(context, evt);
    }

    private void OnDns(DnsEvent evt)
    {
        var identity = Normalize(evt.Identity);
        var context = GetOrCreateContext(identity, evt.TimelineUtc);
        context.LastSeenUtc = evt.TimelineUtc;
        AddRecent(context.RecentDns, evt, _options.MaxRecentEvidence);

        if (context.IsCandidate)
        {
            // DNS 只作为证据，不单独触发 Story；触发仍需要外联或告警。
            TryFireScriptDelivery(context, null, null);
        }
    }

    private void OnAlert(AlertEvent evt)
    {
        var identity = evt.Identity is { IsKnown: true } known
            ? known
            : FindByPid(evt.Pid);

        if (!identity.IsKnown)
        {
            AddPending(evt, evt.Pid);
            return;
        }

        var context = GetOrCreateContext(identity, evt.TimelineUtc);
        context.LastSeenUtc = evt.TimelineUtc;
        context.AlertCount++;
        context.LastAlertScore = Math.Max(context.LastAlertScore, evt.Score);
        AddRecent(context.RecentAlerts, evt, _options.MaxRecentEvidence);

        if (context.IsCandidate)
        {
            Interlocked.Increment(ref _candidates);
        }

        TryFireScriptDelivery(context, null, evt);
        TryFireLolbinC2(context, null, evt);
    }

    private void OnBlock(BlockEvent evt)
    {
        if (string.IsNullOrWhiteSpace(evt.TargetPath))
        {
            return;
        }

        var path = evt.TargetPath!.Trim();

        if (evt.Removed)
        {
            _blockedPaths.Remove(path);

            foreach (var context in _processes.Values)
            {
                if (string.Equals(context.ImagePath, path, StringComparison.OrdinalIgnoreCase))
                {
                    context.Blocked = false;
                }
            }

            return;
        }

        if (_blockedPaths.Count > 4096)
        {
            _blockedPaths.Clear();
        }

        _blockedPaths.Add(path);

        foreach (var context in _processes.Values)
        {
            if (string.Equals(context.ImagePath, path, StringComparison.OrdinalIgnoreCase))
            {
                context.Blocked = true;

                if (context.Identity.IsKnown)
                {
                    foreach (var child in _processes.Values)
                    {
                        if (child.Parent == context.Identity)
                        {
                            child.BlockedParent = true;
                        }
                    }
                }
            }
        }
    }

    private void OnVerdict(VerdictEvent evt)
    {
        var applied = ApplyVerdictLocked(evt.IncidentId, evt.Verdict, evt.Reason);
        evt.Completion?.TrySetResult(applied);
    }

    private void TryFireScriptDelivery(ProcessContext child, FlowEvent? flow, AlertEvent? alert)
    {
        if (!_options.ScriptDeliveryEnabled || string.IsNullOrWhiteSpace(child.LolbinRule))
        {
            return;
        }

        if (child.Parent is not { IsKnown: true } parent
            || !_processes.TryGetValue(parent, out var parentContext)
            || !IsDocumentProcess(parentContext.ImagePath))
        {
            return;
        }

        if (child.FirstSeenUtc - parentContext.FirstSeenUtc > _options.ScriptDeliveryWindow)
        {
            return;
        }

        var evidenceAlert = alert ?? PickRecentAlert(child);
        var evidenceFlow = flow ?? PickRecentFlow(child);
        var connection = evidenceFlow is not null
            ? ToConnectionNode(evidenceFlow)
            : evidenceAlert?.Remote is { Length: > 0 } remote
                ? ToConnectionNode(
                    remote,
                    evidenceAlert.RemotePort ?? 0,
                    "alert",
                    evidenceAlert.TimelineUtc)
                : null;

        if (connection is null)
        {
            return;
        }

        var confidence = 55;
        confidence += parent.IsKnown ? 15 : 0;
        confidence += 10;
        confidence += evidenceAlert is not null ? 10 : 0;
        confidence += parentContext.Blocked ? 5 : 0;
        confidence = Math.Clamp(confidence, 0, 95);

        if (confidence < 75)
        {
            return;
        }

        Fire(
            StoryKind.ScriptDelivery,
            child,
            "疑似脚本/宏投递并建立外联",
            confidence,
            incident =>
            {
                var parentNode = GetOrAddProcessNode(incident, parentContext);
                var childNode = GetOrAddProcessNode(incident, child);
                var flowNode = AddNode(incident, connection);

                if (parentNode is not null && childNode is not null)
                {
                    AddEdge(incident, parentNode, childNode, "spawned",
                        $"父进程 {parentContext.ImagePath} 启动 {child.ImagePath}",
                        confidence, parentContext.Identity.StartUtc == default);
                }

                if (childNode is not null && flowNode is not null)
                {
                    AddEdge(incident, childNode, flowNode, "connected",
                        $"子进程首次外联 {connection.Remote}:{connection.RemotePort}",
                        20, !child.Identity.IsKnown);
                }

                AddDnsEvidence(incident, child, childNode);

                if (evidenceAlert is not null && childNode is not null)
                {
                    var alertNode = AddNode(incident, ToAlertNode(evidenceAlert, child.Identity));
                    if (alertNode is not null)
                    {
                        AddEdge(incident, childNode, alertNode, "alerted",
                            $"命中告警 {evidenceAlert.SignatureId}", 10, evidenceAlert.Identity is null);
                    }
                }
            });
    }

    private void TryFireLolbinC2(ProcessContext child, FlowEvent? flow, AlertEvent? alert)
    {
        if (!_options.LolbinC2Enabled || string.IsNullOrWhiteSpace(child.LolbinRule))
        {
            return;
        }

        var evidenceAlert = alert ?? PickRecentAlert(child);
        var evidenceFlow = flow ?? PickRecentFlow(child);

        if (evidenceAlert is null && child.AlertCount == 0)
        {
            return;
        }

        if (evidenceFlow is null && evidenceAlert?.Remote is not { Length: > 0 })
        {
            return;
        }

        var confidence = 50;
        confidence += evidenceAlert is not null ? 20 : 15;
        confidence += evidenceFlow is not null ? 10 : 5;
        confidence += child.AlertCount > 0 ? 5 : 0;
        confidence = Math.Clamp(confidence, 0, 95);

        if (confidence < 65)
        {
            return;
        }

        Fire(
            StoryKind.LolbinC2,
            child,
            "疑似 LOLBin 外联/C2",
            confidence,
            incident =>
            {
                var processNode = GetOrAddProcessNode(incident, child);
                var connection = evidenceFlow is not null
                    ? AddNode(incident, ToConnectionNode(evidenceFlow))
                    : AddNode(incident, ToConnectionNode(
                        evidenceAlert!.Remote!,
                        evidenceAlert.RemotePort ?? 0,
                        "alert",
                        evidenceAlert.TimelineUtc));

                if (processNode is not null && connection is not null)
                {
                    AddEdge(incident, processNode, connection, "connected",
                        $"LOLBin {child.LolbinRule} 建立外联", confidence, !child.Identity.IsKnown);
                }

                AddDnsEvidence(incident, child, processNode);

                if (evidenceAlert is not null && processNode is not null)
                {
                    var alertNode = AddNode(incident, ToAlertNode(evidenceAlert, child.Identity));
                    if (alertNode is not null)
                    {
                        AddEdge(incident, processNode, alertNode, "alerted",
                            $"命中告警 {evidenceAlert.SignatureId}", 10, evidenceAlert.Identity is null);
                    }
                }
            });
    }

    private void TryFireBlockEvasion(ProcessContext child, FlowEvent flow)
    {
        if (!_options.BlockEvasionEnabled || !child.BlockedParent)
        {
            return;
        }

        if (child.Identity == flow.Identity && !flow.Outbound)
        {
            return;
        }

        if (child.Parent is not { IsKnown: true } parent
            || !_processes.TryGetValue(parent, out var parentContext)
            || !parentContext.Blocked)
        {
            return;
        }

        // 6.7.2：父进程已被阻止、子进程发起外联即记录 BlockEvasion。
        // 子进程是否也被阻止只影响置信度与文案，不再一票否决。
        var confidence = 65;
        confidence += flow.Outbound ? 5 : 0;
        confidence += child.Blocked ? 0 : 5;
        confidence = Math.Clamp(confidence, 0, 95);

        var childBlocked = child.Blocked;

        Fire(
            StoryKind.BlockEvasion,
            child,
            childBlocked
                ? "已阻断程序通过子进程尝试外联（子进程也被阻止）"
                : "已阻断程序通过子进程继续外联",
            confidence,
            incident =>
            {
                var parentNode = GetOrAddProcessNode(incident, parentContext);
                var childNode = GetOrAddProcessNode(incident, child);
                var flowNode = AddNode(incident, ToConnectionNode(flow));

                if (parentNode is not null && childNode is not null)
                {
                    AddEdge(incident, parentNode, childNode, "spawned",
                        $"已阻断程序 {parentContext.ImagePath} 启动子进程 {child.ImagePath}",
                        25, false);
                }

                if (childNode is not null && flowNode is not null)
                {
                    AddEdge(incident, childNode, flowNode, "connected",
                        childBlocked
                            ? $"子进程也被阻止，观察到外联尝试 {flow.Remote}:{flow.RemotePort}"
                            : $"子进程未被阻止，观察到外联 {flow.Remote}:{flow.RemotePort}",
                        childBlocked ? 15 : 20, true);
                }
            });
    }

    private void Fire(
        StoryKind story,
        ProcessContext root,
        string title,
        int confidence,
        Action<Incident> fill)
    {
        var now = _clock.UtcNow;
        var key = new StoryFireKey(root.Identity, story);

        if (_lastFired.TryGetValue(key, out var last) && now - last < _options.DuplicateWindow)
        {
            var existing = FindActive(root.Identity, story);

            if (existing is not null)
            {
                fill(existing);
                existing.Confidence = Math.Max(existing.Confidence, confidence);
                existing.Touch(now);
                NotifyChanged(existing);
                return;
            }
        }

        var incident = new Incident
        {
            Id = Interlocked.Increment(ref _nextIncidentId),
            Story = story,
            Title = title,
            Confidence = confidence,
            Root = root.Identity,
            FirstUtc = now,
            LastUtc = now,
        };

        fill(incident);

        if (incident.Nodes.Count == 0)
        {
            return;
        }

        _active.Add(incident);
        _lastFired[key] = now;
        Interlocked.Increment(ref _storyFires);

        if (incident.Truncated)
        {
            Interlocked.Increment(ref _truncatedIncidents);
        }

        NotifyChanged(incident);
        TrimActive();
    }

    private void NotifyChanged(Incident incident)
    {
        try
        {
            IncidentChanged?.Invoke(incident);
        }
        catch (Exception ex)
        {
            LocalLog.Warning("[WAG-INC-001] Incident change callback failed.", ex);
        }
    }

    private Incident? FindActive(IncidentProcessIdentity root, StoryKind story)
        => _active.FirstOrDefault(item =>
            item.Status == IncidentStatus.Active
            && item.Root == root
            && item.Story == story);

    private EvidenceNode? GetOrAddProcessNode(Incident incident, ProcessContext context)
    {
        var existing = incident.Nodes.FirstOrDefault(item =>
            item.Kind == EvidenceKind.Process
            && item.Pid == context.Identity.Pid
            && item.ProcessStartUtc == context.Identity.StartUtc);

        if (existing is not null)
        {
            return existing;
        }

        var node = NewNode(
            EvidenceKind.Process,
            context.FirstSeenUtc,
            context.LastSeenUtc,
            source: "process",
            exePath: context.ImagePath,
            pid: context.Identity.Pid,
            processStartUtc: context.Identity.StartUtc,
            parentPid: context.Parent?.Pid ?? 0,
            parentStartUtc: context.Parent?.StartUtc,
            attributionExact: context.Identity.IsKnown && !context.IsSeeded,
            lolbinRule: context.LolbinRule,
            confidence: context.LolbinRule is null ? 40 : 70,
            uncertain: !context.Identity.IsKnown);

        if (node is null)
        {
            return null;
        }

        return incident.AddNode(node, _options.MaxNodesPerIncident);
    }

    private EvidenceNode? ToConnectionNode(FlowEvent flow)
        => NewNode(
            EvidenceKind.Connection,
            flow.TimelineUtc,
            flow.SourceTimeUtc,
            source: flow.Source,
            pid: flow.Identity.Pid,
            processStartUtc: flow.Identity.StartUtc,
            remote: flow.Remote,
            remotePort: flow.RemotePort,
            protocol: flow.Protocol,
            confidence: 50,
            uncertain: !flow.Identity.IsKnown);

    private EvidenceNode? ToConnectionNode(
        string remote,
        int remotePort,
        string source,
        DateTime timeUtc)
        => NewNode(
            EvidenceKind.Connection,
            timeUtc,
            null,
            source: source,
            remote: remote,
            remotePort: remotePort,
            confidence: 45,
            uncertain: true);

    private EvidenceNode? ToAlertNode(AlertEvent alert, IncidentProcessIdentity identity)
        => NewNode(
            EvidenceKind.Alert,
            alert.TimelineUtc,
            alert.SourceTimeUtc,
            source: alert.Source,
            pid: identity.Pid,
            processStartUtc: identity.StartUtc,
            signatureId: alert.SignatureId,
            category: alert.Category,
            remote: alert.Remote,
            remotePort: alert.RemotePort ?? 0,
            domain: alert.Domain,
            confidence: alert.Score,
            uncertain: alert.Identity is null);

    private EvidenceNode? ToDnsNode(DnsEvent dns)
        => NewNode(
            EvidenceKind.Dns,
            dns.TimelineUtc,
            dns.SourceTimeUtc,
            source: dns.Source,
            pid: dns.Identity.Pid,
            processStartUtc: dns.Identity.StartUtc,
            domain: dns.Domain,
            confidence: 40,
            uncertain: !dns.Identity.IsKnown);

    private void AddDnsEvidence(
        Incident incident,
        ProcessContext context,
        EvidenceNode? processNode)
    {
        if (processNode is null || context.RecentDns.Count == 0)
        {
            return;
        }

        var dns = context.RecentDns
            .Where(item => !string.IsNullOrWhiteSpace(item.Domain))
            .OrderByDescending(item => item.TimelineUtc)
            .FirstOrDefault();

        if (dns is null)
        {
            return;
        }

        var node = AddNode(incident, ToDnsNode(dns));

        if (node is not null)
        {
            AddEdge(incident, processNode, node, "resolved",
                $"DNS 查询 {dns.Domain}", 10, !dns.Identity.IsKnown);
        }
    }

    private EvidenceNode? AddNode(Incident incident, EvidenceNode? node)
        => node is null ? null : incident.AddNode(node, _options.MaxNodesPerIncident);

    private void AddEdge(
        Incident incident,
        EvidenceNode from,
        EvidenceNode to,
        string relation,
        string evidence,
        int weight,
        bool uncertain)
        => incident.AddEdge(
            new IncidentEdge
            {
                FromNodeId = from.Id,
                ToNodeId = to.Id,
                Relation = relation,
                EvidenceText = evidence,
                Weight = weight,
                Uncertain = uncertain,
                EdgeTimeUtc = to.ObservedUtc,
            },
            _options.MaxEdgesPerIncident);

    private EvidenceNode? NewNode(
        EvidenceKind kind,
        DateTime observedUtc,
        DateTime? sourceTimeUtc,
        string source,
        string? exePath = null,
        int pid = 0,
        DateTime processStartUtc = default,
        int parentPid = 0,
        DateTime? parentStartUtc = null,
        bool attributionExact = false,
        string? lolbinRule = null,
        string? remote = null,
        int remotePort = 0,
        string? protocol = null,
        string? domain = null,
        string? signatureId = null,
        string? category = null,
        int confidence = 0,
        VerdictKind verdict = VerdictKind.None,
        bool uncertain = false)
        => new()
        {
            Id = NextNodeId(),
            Kind = kind,
            ObservedUtc = observedUtc,
            SourceTimeUtc = sourceTimeUtc,
            Source = source,
            ExePath = exePath,
            Pid = pid,
            ProcessStartUtc = processStartUtc,
            ParentPid = parentPid,
            ParentStartUtc = parentStartUtc,
            AttributionExact = attributionExact,
            LolbinRule = lolbinRule,
            Remote = remote,
            RemotePort = remotePort,
            Protocol = protocol,
            Domain = domain,
            SignatureId = signatureId,
            Category = category,
            Confidence = confidence,
            Verdict = verdict,
            Uncertain = uncertain,
        };

    private ProcessContext GetOrCreateContext(IncidentProcessIdentity identity, DateTime now)
    {
        if (_processes.TryGetValue(identity, out var context))
        {
            return context;
        }

        context = new ProcessContext
        {
            Identity = identity,
            FirstSeenUtc = now,
            LastSeenUtc = now,
        };

        _processes[identity] = context;
        TrimProcesses();
        return context;
    }

    private IncidentProcessIdentity Normalize(IncidentProcessIdentity identity)
        => identity.IsKnown ? identity : IncidentProcessIdentity.Unknown(identity.Pid);

    private IncidentProcessIdentity FindByPid(int pid)
    {
        IncidentProcessIdentity best = default;
        DateTime bestSeen = DateTime.MinValue;

        foreach (var context in _processes.Values)
        {
            if (context.Identity.Pid == pid && context.LastSeenUtc >= bestSeen)
            {
                best = context.Identity;
                bestSeen = context.LastSeenUtc;
            }
        }

        return best;
    }

    private FlowEvent? PickRecentFlow(ProcessContext context)
    {
        if (context.RecentFlows.Count == 0)
        {
            return null;
        }

        return context.RecentFlows
            .Where(item => item.Outbound)
            .OrderByDescending(item => item.TimelineUtc)
            .FirstOrDefault();
    }

    private AlertEvent? PickRecentAlert(ProcessContext context)
        => context.RecentAlerts
            .OrderByDescending(item => item.TimelineUtc)
            .FirstOrDefault();

    private static bool IsDocumentProcess(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var name = Path.GetFileName(path);
        return DocumentProcesses.Contains(name, StringComparer.OrdinalIgnoreCase);
    }

    private static void AddRecent<T>(List<T> list, T item, int max)
    {
        list.Add(item);

        if (list.Count > max)
        {
            list.RemoveRange(0, list.Count - max);
        }
    }

    private void AddPending(TelemetryEvent evt, int pid)
    {
        if (pid <= 0)
        {
            Interlocked.Increment(ref _unattributed);
            return;
        }

        if (_pending.Count >= _options.MaxPending)
        {
            _pending.RemoveAt(0);
            Interlocked.Increment(ref _pendingDropped);
        }

        _pending.Add(new PendingEvent(evt, pid, evt.ObservedUtc + _options.PendingRetention));
    }

    private void DrainPending(IncidentProcessIdentity identity)
    {
        if (_pending.Count == 0 || identity.Pid <= 0)
        {
            return;
        }

        for (var i = _pending.Count - 1; i >= 0; i--)
        {
            var pending = _pending[i];

            if (pending.Pid != identity.Pid)
            {
                continue;
            }

            // 6.7.2：PID 可能被复用。事件时间明显早于新进程启动时间时，
            // 属于旧进程残留，不能挂到新进程上。
            if (identity.IsKnown
                && pending.Event.TimelineUtc
                    < identity.StartUtc - _options.PendingStartTolerance)
            {
                _pending.RemoveAt(i);
                Interlocked.Increment(ref _pendingDropped);
                continue;
            }

            _pending.RemoveAt(i);

            switch (pending.Event)
            {
                case AlertEvent alert:
                    OnAlert(new AlertEvent
                    {
                        Seq = alert.Seq,
                        ObservedUtc = alert.ObservedUtc,
                        SourceTimeUtc = alert.SourceTimeUtc,
                        Source = alert.Source,
                        Pid = alert.Pid,
                        Identity = identity,
                        SignatureId = alert.SignatureId,
                        Category = alert.Category,
                        Severity = alert.Severity,
                        Score = alert.Score,
                        Remote = alert.Remote,
                        RemotePort = alert.RemotePort,
                        Domain = alert.Domain,
                    });
                    break;
                case FlowEvent flow:
                    OnFlow(new FlowEvent
                    {
                        Seq = flow.Seq,
                        ObservedUtc = flow.ObservedUtc,
                        SourceTimeUtc = flow.SourceTimeUtc,
                        Source = flow.Source,
                        Identity = identity,
                        Remote = flow.Remote,
                        RemotePort = flow.RemotePort,
                        Protocol = flow.Protocol,
                        Outbound = flow.Outbound,
                    });
                    break;
            }
        }
    }

    private void Prune(DateTime now)
    {
        for (var i = _pending.Count - 1; i >= 0; i--)
        {
            if (_pending[i].DueUtc <= now)
            {
                _pending.RemoveAt(i);
                Interlocked.Increment(ref _pendingDropped);
            }
        }

        var processCutoff = now - _options.ProcessRetention;

        foreach (var identity in _processes
            .Where(pair => pair.Value.LastSeenUtc < processCutoff)
            .Select(pair => pair.Key)
            .ToList())
        {
            _processes.Remove(identity);
        }

        var fireCutoff = now - _options.DuplicateWindow - _options.DuplicateWindow;

        foreach (var key in _lastFired
            .Where(pair => pair.Value < fireCutoff)
            .Select(pair => pair.Key)
            .ToList())
        {
            _lastFired.Remove(key);
        }

        TrimActive();
    }

    private void TrimProcesses()
    {
        if (_processes.Count <= _options.MaxProcesses)
        {
            return;
        }

        foreach (var identity in _processes
            .OrderBy(pair => pair.Value.LastSeenUtc)
            .Take(_processes.Count - _options.MaxProcesses)
            .Select(pair => pair.Key)
            .ToList())
        {
            _processes.Remove(identity);
        }
    }

    private void TrimActive()
    {
        if (_active.Count <= _options.MaxActiveIncidents)
        {
            return;
        }

        var removable = _active
            .Where(item => item.Status != IncidentStatus.Active)
            .OrderBy(item => item.LastUtc)
            .Take(_active.Count - _options.MaxActiveIncidents)
            .ToList();

        foreach (var incident in removable)
        {
            _active.Remove(incident);
        }

        var overflow = _active.Count - _options.MaxActiveIncidents;

        if (overflow <= 0)
        {
            return;
        }

        foreach (var incident in _active
            .OrderBy(item => item.LastUtc)
            .Take(overflow)
            .ToList())
        {
            _active.Remove(incident);
        }
    }

    private sealed class ProcessContext
    {
        internal IncidentProcessIdentity Identity;
        internal IncidentProcessIdentity? Parent;
        internal string ImagePath = string.Empty;
        internal string? LolbinRule;
        internal bool IsSeeded;
        internal bool Blocked;
        internal bool BlockedParent;
        internal int AlertCount;
        internal int LastAlertScore;
        internal DateTime FirstSeenUtc;
        internal DateTime LastSeenUtc;
        internal List<FlowEvent> RecentFlows = new();
        internal List<DnsEvent> RecentDns = new();
        internal List<AlertEvent> RecentAlerts = new();

        internal bool IsCandidate =>
            !string.IsNullOrWhiteSpace(LolbinRule)
            || Blocked
            || BlockedParent
            || AlertCount > 0;
    }

    private sealed record PendingEvent(TelemetryEvent Event, int Pid, DateTime DueUtc);

    private readonly record struct StoryFireKey(IncidentProcessIdentity Root, StoryKind Story);
}
