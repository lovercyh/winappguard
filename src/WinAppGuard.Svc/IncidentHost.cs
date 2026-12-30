using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.Ids;
using WinAppGuard.Core.Diagnostics.Incidents;
using WinAppGuard.Core.Diagnostics.NetworkDetection;
using WinAppGuard.Core.Diagnostics.Processes;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Service;

/// <summary>
/// 6.6.0：事件链宿主。负责把各采集 Host 的事件投递到 TelemetryBus，
/// 由单消费者 IncidentEngine 关联，再批量落到 HistoryDatabase。
/// </summary>
internal static class IncidentHost
{
    private static readonly object Gate = new();
    private static readonly TimeSpan PruneInterval = TimeSpan.FromHours(6);
    private const int RetentionDays = 30;
    private const int MaxPersistedIncidents = 5000;

    private static volatile TelemetryBus? _bus;
    private static volatile IncidentEngine? _engine;
    private static volatile IncidentPersistenceQueue? _persistence;
    private static JsonStateFile<IncidentStorySettingsState>? _settingsFile;
    private static IncidentStorySettingsState _settings = new();
    private static CancellationTokenSource? _cts;
    private static Task? _consumer;
    private static System.Threading.Timer? _pruneTimer;
    private static bool _started;
    private static DateTime _nextPruneUtc = DateTime.MinValue;

    internal static bool Started
    {
        get { lock (Gate) { return _started; } }
    }

    internal static IncidentEngine? Engine
    {
        get { lock (Gate) { return _engine; } }
    }

    internal static TelemetryBusStats BusStats => _bus?.Snapshot() ?? new TelemetryBusStats(0, 0, 0, 0);

    internal static IncidentEngineStats EngineStats
        => _engine?.Stats ?? new IncidentEngineStats(0, 0, 0, 0, 0, 0, 0, 0);

    internal static void Start()
    {
        lock (Gate)
        {
            if (_started)
            {
                return;
            }

            _bus = new TelemetryBus();

            var (initialIncidentId, initialNodeId) = LoadIncidentIdFloor();
            _persistence = new IncidentPersistenceQueue(
                WriteIncident,
                ex => ServiceLog.Warning("WAG-INC-013", "Incident persistence queue write failed; will retry.", ex));
            _engine = new IncidentEngine(
                initialIncidentId: initialIncidentId,
                initialNodeId: initialNodeId);
            _engine.IncidentChanged = PersistIncident;

            _settingsFile ??= new JsonStateFile<IncidentStorySettingsState>(
                ServicePaths.IncidentSettingsFile,
                schemaVersion: 1);
            _settings = _settingsFile.Load(out var settingsError) ?? new IncidentStorySettingsState();

            if (settingsError is not null)
            {
                ServiceLog.Warning(
                    "WAG-INC-010",
                    $"Failed to load incident settings; defaults are used: {settingsError}");
            }

            _engine.ConfigureStories(
                _settings.ScriptDeliveryEnabled,
                _settings.LolbinC2Enabled,
                _settings.BlockEvasionEnabled);

            _cts = new CancellationTokenSource();
            _started = true;

            ProcessEtwHost.ProcessStarted = OnProcessStarted;
            ProcessEtwHost.ProcessStopped = OnProcessStopped;
            TrafficHost.FlowObserved = OnFlow;
            DnsHost.QueryObserved = OnDns;
            NetworkDetectionHost.AlertObserved = OnNetworkAlert;
            IdsHost.AlertObserved = OnIdsAlert;

            var bus = _bus;
            var engine = _engine;
            var token = _cts.Token;

            _consumer = Task.Run(async () =>
            {
                try
                {
                    await foreach (var item in bus.ReadAllAsync(token).ConfigureAwait(false))
                    {
                        engine.Observe(item);
                    }
                }
                catch (OperationCanceledException)
                {
                    // 服务停止。
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning("WAG-INC-002", "Incident engine consumer stopped unexpectedly.", ex);
                }
            }, token);

            _pruneTimer ??= new System.Threading.Timer(
                _ => Prune(),
                state: null,
                dueTime: TimeSpan.FromSeconds(30),
                period: TimeSpan.FromMinutes(10));

            ServiceLog.Info("WAG-INC-003", "Incident engine started.");
        }

        SeedFromProcessTable();
    }

    internal static void Stop()
    {
        TelemetryBus? bus;
        CancellationTokenSource? cts;
        Task? consumer;
        IncidentPersistenceQueue? persistence;

        lock (Gate)
        {
            if (!_started)
            {
                return;
            }

            _started = false;
            ProcessEtwHost.ProcessStarted = null;
            ProcessEtwHost.ProcessStopped = null;
            TrafficHost.FlowObserved = null;
            DnsHost.QueryObserved = null;
            NetworkDetectionHost.AlertObserved = null;
            IdsHost.AlertObserved = null;

            _pruneTimer?.Dispose();
            _pruneTimer = null;

            bus = _bus;
            cts = _cts;
            consumer = _consumer;
            persistence = _persistence;

            _bus = null;
            _engine = null;
            _cts = null;
            _consumer = null;
        }

        bus?.Complete();

        try
        {
            consumer?.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
            // 停止时不阻塞服务退出。
        }

        try
        {
            persistence?.Stop(TimeSpan.FromSeconds(3));
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-014", "Failed to flush the incident persistence queue.", ex);
        }

        lock (Gate)
        {
            if (ReferenceEquals(_persistence, persistence))
            {
                _persistence = null;
            }
        }

        cts?.Cancel();
        cts?.Dispose();
        ServiceLog.Info("WAG-INC-004", "Incident engine stopped.");
    }

    internal static IReadOnlyList<Incident> Snapshot(int max, bool includeDetails = true)
    {
        try
        {
            return HistoryDatabase.Shared.ReadIncidents(max, includeDetails: includeDetails);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-005", "Failed to read incidents from SQLite.", ex);
            return Array.Empty<Incident>();
        }
    }

    internal static Incident? FindIncident(long id)
    {
        try
        {
            return HistoryDatabase.Shared.ReadIncident(id);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-009", $"Failed to read incident {id} from SQLite.", ex);
            return null;
        }
    }

    internal static bool ApplyVerdict(long incidentId, VerdictKind verdict, string? reason)
    {
        var engine = _engine;
        var bus = _bus;

        if (engine is null)
        {
            return false;
        }

        if (engine.Find(incidentId) is null)
        {
            // 服务重启后 Active 里没有旧链，但数据库里仍然有。
            return ApplyStoredVerdict(engine, incidentId, verdict, reason);
        }

        var applied = false;

        if (bus is not null)
        {
            var completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var queued = bus.TryPublish(new VerdictEvent
            {
                Seq = bus.NextSequence(),
                ObservedUtc = DateTime.UtcNow,
                Source = "ipc",
                IncidentId = incidentId,
                Verdict = verdict,
                Reason = reason,
                Completion = completion,
            });

            if (queued)
            {
                try
                {
                    applied = completion.Task.Wait(TimeSpan.FromSeconds(3))
                              && completion.Task.Result;
                }
                catch (Exception)
                {
                    applied = false;
                }
            }
        }

        if (!applied)
        {
            // 总线未启动/已满/等待超时：引擎内部有锁，协议线程可直接完成裁决。
            applied = engine.ApplyVerdict(incidentId, verdict, reason);
        }

        if (!applied)
        {
            return false;
        }

        var incident = engine.Find(incidentId);
        if (incident is not null)
        {
            // 立即落库，避免服务重启后丢失用户裁决；WriteNow 会压过旧队列快照。
            var persistence = _persistence;
            if (persistence is not null)
            {
                persistence.WriteNow(incident);
            }
            else
            {
                WriteIncident(incident);
            }
        }

        return true;
    }

    private static bool ApplyStoredVerdict(
        IncidentEngine engine,
        long incidentId,
        VerdictKind verdict,
        string? reason)
    {
        var incident = FindIncident(incidentId);

        if (incident is null)
        {
            return false;
        }

        var now = DateTime.UtcNow;
        incident.Status = verdict == VerdictKind.FalsePositive
            ? IncidentStatus.Dismissed
            : IncidentStatus.Resolved;
        incident.DismissReason = reason;
        incident.LastUtc = now;

        var root = incident.Nodes.FirstOrDefault(node =>
            node.Kind == EvidenceKind.Process
            && node.Pid == incident.Root.Pid
            && node.ProcessStartUtc == incident.Root.StartUtc);
        var node = new EvidenceNode
        {
            Id = engine.NextNodeId(),
            Kind = EvidenceKind.Verdict,
            ObservedUtc = now,
            Source = "user",
            Pid = incident.Root.Pid,
            ProcessStartUtc = incident.Root.StartUtc,
            Verdict = verdict,
            Confidence = 100,
        };

        if (incident.AddNode(node, 200) is not null && root is not null)
        {
            incident.AddEdge(
                new IncidentEdge
                {
                    FromNodeId = root.Id,
                    ToNodeId = node.Id,
                    Relation = "verdict",
                    EvidenceText = reason ?? verdict.ToString(),
                    Weight = 100,
                    EdgeTimeUtc = now,
                },
                500);
        }

        var persistence = _persistence;
        if (persistence is not null)
        {
            persistence.WriteNow(incident);
        }
        else
        {
            WriteIncident(incident);
        }

        return true;
    }

    internal static QueryView Query(ServiceRequest request)
    {
        var incidents = Snapshot(200, includeDetails: false);
        var status = BuildStatus(incidents);

        return new QueryView
        {
            Ok = true,
            Incidents = incidents.Select(item => ToDto(item, includeDetails: false)).ToList(),
            IncidentStatus = status,
            IncidentSettings = ToDto(SettingsSnapshot()),
        };
    }

    internal static QueryView Configure(ServiceRequest request)
    {
        if (request.IncidentSettings is not { } dto)
        {
            return Error("缺少事件链设置。");
        }

        var next = new IncidentStorySettingsState
        {
            ScriptDeliveryEnabled = dto.ScriptDeliveryEnabled,
            LolbinC2Enabled = dto.LolbinC2Enabled,
            BlockEvasionEnabled = dto.BlockEvasionEnabled,
        };

        try
        {
            lock (Gate)
            {
                _settings = next;
                _settingsFile?.Save(_settings);
                _engine?.ConfigureStories(
                    next.ScriptDeliveryEnabled,
                    next.LolbinC2Enabled,
                    next.BlockEvasionEnabled);
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-011", "Failed to save incident settings.", ex);
            return Error("保存事件链设置失败。");
        }

        return Query(request);
    }

    private static IncidentStorySettingsState SettingsSnapshot()
    {
        lock (Gate)
        {
            return new IncidentStorySettingsState
            {
                ScriptDeliveryEnabled = _settings.ScriptDeliveryEnabled,
                LolbinC2Enabled = _settings.LolbinC2Enabled,
                BlockEvasionEnabled = _settings.BlockEvasionEnabled,
            };
        }
    }

    private static IncidentSettingsDto ToDto(IncidentStorySettingsState settings)
        => new()
        {
            ScriptDeliveryEnabled = settings.ScriptDeliveryEnabled,
            LolbinC2Enabled = settings.LolbinC2Enabled,
            BlockEvasionEnabled = settings.BlockEvasionEnabled,
        };

    internal static IncidentStatusDto Status()
        => BuildStatus(Engine?.Active ?? Array.Empty<Incident>());

    internal static QueryView QueryDetail(ServiceRequest request)
    {
        if (request.IncidentId <= 0)
        {
            return Error("缺少事件链 id。");
        }

        var incident = FindIncident(request.IncidentId);

        if (incident is null)
        {
            return Error("事件链不存在或已过期。");
        }

        return new QueryView
        {
            Ok = true,
            Incident = ToDto(incident),
        };
    }

    internal static QueryView Verdict(ServiceRequest request)
    {
        if (request.IncidentId <= 0)
        {
            return Error("缺少事件链 id。");
        }

        var verdict = ParseVerdict(request.IncidentVerdict);

        if (verdict is null)
        {
            return Error("不支持的事件链裁决。");
        }

        if (!ApplyVerdict(request.IncidentId, verdict.Value, request.IncidentVerdictReason))
        {
            return Error("事件链不存在或引擎未启动。");
        }

        return QueryDetail(request);
    }

    private static VerdictKind? ParseVerdict(string? value)
        => value?.Trim().ToLowerInvariant() switch
        {
            "false_positive" => VerdictKind.FalsePositive,
            "allowed" => VerdictKind.UserAllowed,
            "blocked" => VerdictKind.UserBlocked,
            "resolved" => VerdictKind.None,
            _ => null,
        };

    private static QueryView Error(string message) => new() { Ok = false, Error = message };

    private static IncidentStatusDto BuildStatus(IReadOnlyList<Incident> incidents)
    {
        var engine = EngineStats;
        var bus = BusStats;

        return new IncidentStatusDto
        {
            Started = Started,
            ActiveIncidents = engine.ActiveIncidents,
            Processes = engine.Processes,
            Pending = engine.Pending,
            Candidates = engine.Candidates,
            Unattributed = engine.Unattributed,
            PendingDropped = engine.PendingDropped,
            StoryFires = engine.StoryFires,
            TruncatedIncidents = engine.TruncatedIncidents,
            BusPublished = bus.Published,
            BusDropped = bus.Dropped,
            BusQueueDepth = bus.QueueDepth,
            LastIncidentUtc = incidents.Count == 0 ? null : incidents.Max(item => item.LastUtc),
        };
    }

    private static IncidentDto ToDto(Incident incident, bool includeDetails = true)
        => new()
        {
            Id = incident.Id,
            Story = StoryName(incident.Story),
            Title = incident.Title,
            Status = StatusName(incident.Status),
            Confidence = incident.Confidence,
            RootPid = incident.Root.Pid,
            RootStartUtc = incident.Root.StartUtc,
            FirstUtc = incident.FirstUtc,
            LastUtc = incident.LastUtc,
            Truncated = incident.Truncated,
            DismissReason = incident.DismissReason,
            Nodes = includeDetails ? incident.Nodes.Select(ToDto).ToList() : new List<IncidentNodeDto>(),
            Edges = includeDetails ? incident.Edges.Select(ToDto).ToList() : new List<IncidentEdgeDto>(),
        };

    private static IncidentNodeDto ToDto(EvidenceNode node)
        => new()
        {
            Id = node.Id,
            Kind = KindName(node.Kind),
            ObservedUtc = node.ObservedUtc,
            SourceTimeUtc = node.SourceTimeUtc,
            Source = node.Source,
            ExePath = node.ExePath,
            Pid = node.Pid,
            ProcessStartUtc = node.ProcessStartUtc,
            ParentPid = node.ParentPid,
            ParentStartUtc = node.ParentStartUtc,
            AttributionExact = node.AttributionExact,
            LolbinRule = node.LolbinRule,
            Remote = node.Remote,
            RemotePort = node.RemotePort,
            Protocol = node.Protocol,
            Domain = node.Domain,
            SignatureId = node.SignatureId,
            Category = node.Category,
            Confidence = node.Confidence,
            BlockRef = node.BlockRef,
            Verdict = VerdictName(node.Verdict),
            Uncertain = node.Uncertain,
        };

    private static IncidentEdgeDto ToDto(IncidentEdge edge)
        => new()
        {
            FromNodeId = edge.FromNodeId,
            ToNodeId = edge.ToNodeId,
            Relation = edge.Relation,
            EvidenceText = edge.EvidenceText,
            Weight = edge.Weight,
            Uncertain = edge.Uncertain,
            EdgeTimeUtc = edge.EdgeTimeUtc,
        };

    private static string StoryName(StoryKind story) => story switch
    {
        StoryKind.ScriptDelivery => "script_delivery",
        StoryKind.LolbinC2 => "lolbin_c2",
        StoryKind.BlockEvasion => "block_evasion",
        _ => "unknown",
    };

    private static string StatusName(IncidentStatus status) => status switch
    {
        IncidentStatus.Active => "active",
        IncidentStatus.Resolved => "resolved",
        IncidentStatus.Dismissed => "dismissed",
        _ => "unknown",
    };

    private static string KindName(EvidenceKind kind) => kind switch
    {
        EvidenceKind.Process => "process",
        EvidenceKind.Connection => "connection",
        EvidenceKind.Dns => "dns",
        EvidenceKind.Alert => "alert",
        EvidenceKind.Block => "block",
        EvidenceKind.Verdict => "verdict",
        _ => "unknown",
    };

    private static string VerdictName(VerdictKind verdict) => verdict switch
    {
        VerdictKind.UserAllowed => "allowed",
        VerdictKind.UserBlocked => "blocked",
        VerdictKind.FalsePositive => "false_positive",
        _ => "none",
    };

    /// <summary>规则层新增程序级阻断时调用；用于“阻止规避”Story。</summary>
    internal static void PublishProgramBlock(string? path, string reason, bool removed = false)    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var bus = _bus;

        if (bus is null)
        {
            return;
        }

        bus.TryPublish(new BlockEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = DateTime.UtcNow,
            Source = "rules",
            TargetPath = path,
            Reason = reason,
            Removed = removed,
        });
    }

    private static void SeedFromProcessTable()
    {
        try
        {
            foreach (var entry in ProcessEtwHost.SnapshotProcesses())
            {
                PublishProcessStart(entry, seeded: true);
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-006", "Failed to seed incident processes.", ex);
        }
    }

    private static void OnProcessStarted(ProcessTraceEntry entry, DateTime utc)
        => PublishProcessStart(entry, seeded: false);

    private static void PublishProcessStart(ProcessTraceEntry entry, bool seeded)
    {
        var bus = _bus;

        if (bus is null || entry.Pid <= 0)
        {
            return;
        }

        var identity = new IncidentProcessIdentity(entry.Pid, entry.StartUtc);
        IncidentProcessIdentity? parent = null;

        if (entry.ParentPid > 0)
        {
            var attribution = ProcessAttribution.Resolve(entry.ParentPid, entry.StartUtc);
            var parentIdentity = ResolveIdentity(entry.ParentPid, entry.StartUtc, attribution);

            if (parentIdentity.IsKnown)
            {
                parent = parentIdentity;
            }
        }

        bus.TryPublish(new ProcessStartEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = DateTime.UtcNow,
            SourceTimeUtc = seeded ? null : entry.StartUtc,
            Source = "process-etw",
            Identity = identity,
            Parent = parent,
            ImagePath = entry.ImagePath,
            CommandLine = entry.CommandLine,
            LolbinRule = entry.LolbinRule,
            IsSeeded = seeded,
        });
    }

    private static void OnProcessStopped(int pid, DateTime utc)
    {
        var bus = _bus;

        if (bus is null || pid <= 0)
        {
            return;
        }

        var attribution = ProcessAttribution.Resolve(pid, utc);
        var identity = ResolveIdentity(pid, utc, attribution);

        bus.TryPublish(new ProcessStopEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = utc,
            Source = "process-etw",
            Identity = identity,
            StopUtc = utc,
        });
    }

    private static void OnFlow(NetworkFlowObservation observation)
    {
        var bus = _bus;

        if (bus is null || observation.Pid <= 0)
        {
            return;
        }

        var attribution = ProcessAttribution.Resolve(observation.Pid, observation.TimeUtc);

        bus.TryPublish(new FlowEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = observation.TimeUtc,
            Source = "network-etw",
            Identity = ResolveIdentity(observation.Pid, observation.TimeUtc, attribution),
            Remote = observation.RemoteAddress,
            RemotePort = observation.RemotePort,
            Protocol = observation.Protocol,
            Outbound = observation.IsOutbound,
        });
    }

    private static void OnDns(DnsQueryRecord record)
    {
        var bus = _bus;

        if (bus is null || record.Pid <= 0)
        {
            return;
        }

        var attribution = ProcessAttribution.Resolve(record.Pid, record.TimeUtc);

        bus.TryPublish(new DnsEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = record.TimeUtc,
            Source = "dns-etw",
            Identity = ResolveIdentity(record.Pid, record.TimeUtc, attribution),
            Domain = record.QueryName,
        });
    }

    private static void OnNetworkAlert(NetworkAlert alert)
    {
        var bus = _bus;

        if (bus is null)
        {
            return;
        }

        var attribution = ProcessAttribution.Resolve(alert.Pid, alert.TimeUtc);
        var identity = ResolveIdentity(alert.Pid, alert.TimeUtc, attribution);

        bus.TryPublish(new AlertEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = DateTime.UtcNow,
            SourceTimeUtc = alert.TimeUtc,
            Source = "suricata",
            Pid = alert.Pid,
            Identity = identity.IsKnown ? identity : null,
            SignatureId = alert.SignatureId.ToString(),
            Category = alert.Category,
            Severity = alert.Severity,
            Score = ScoreNetworkAlert(alert, attribution),
            Remote = alert.RemoteAddress,
            RemotePort = alert.RemotePort,
        });
    }

    private static void OnIdsAlert(IdsAlert alert)
    {
        var bus = _bus;

        if (bus is null)
        {
            return;
        }

        var attribution = ProcessAttribution.Resolve(alert.Pid, alert.TimeUtc);
        var identity = ResolveIdentity(alert.Pid, alert.TimeUtc, attribution);

        bus.TryPublish(new AlertEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = DateTime.UtcNow,
            SourceTimeUtc = alert.TimeUtc,
            Source = "ids",
            Pid = alert.Pid,
            Identity = identity.IsKnown ? identity : null,
            SignatureId = alert.RuleId,
            Category = alert.RuleName,
            Severity = alert.Severity,
            Score = ScoreIdsAlert(alert, attribution),
            Remote = alert.RemoteAddress,
            RemotePort = alert.RemotePort,
        });
    }

    private static IncidentProcessIdentity ResolveIdentity(
        int pid,
        DateTime atUtc,
        ProcessAttributionResult attribution)
        => attribution.ProcessStartUtc is { } start
            ? new IncidentProcessIdentity(pid, start)
            : IncidentProcessIdentity.Unknown(pid);

    private static int ScoreNetworkAlert(NetworkAlert alert, ProcessAttributionResult attribution)
    {
        var score = alert.Severity switch
        {
            "high" => 70,
            "medium" => 50,
            _ => 30,
        };

        score += alert.Category switch
        {
            "malware" or "exploit" => 10,
            "dns" or "phishing" => 5,
            _ => 0,
        };

        score += attribution.Exact ? 15 : string.IsNullOrEmpty(attribution.Path) ? -10 : 5;
        return Math.Clamp(score, 0, 100);
    }

    private static int ScoreIdsAlert(IdsAlert alert, ProcessAttributionResult attribution)
    {
        var score = alert.Severity switch
        {
            "high" => 70,
            "medium" => 50,
            _ => 30,
        };

        score += string.IsNullOrWhiteSpace(alert.RemoteAddress) ? 0 : 10;
        score += attribution.Exact ? 15 : string.IsNullOrEmpty(attribution.Path) ? -10 : 5;
        return Math.Clamp(score, 0, 100);
    }

    private static void PersistIncident(Incident incident)
    {
        var queue = _persistence;

        if (queue is not null)
        {
            // 引擎线程只复制 + 入队，绝不直接写 SQLite。
            queue.Enqueue(incident);
            return;
        }

        if (_started)
        {
            ServiceLog.Warning("WAG-INC-015", $"Incident persistence queue unavailable; dropping update for {incident.Id}.");
        }
    }

    private static (long IncidentId, long NodeId) LoadIncidentIdFloor()
    {
        try
        {
            return HistoryDatabase.Shared.GetIncidentIdFloor();
        }
        catch (Exception ex)
        {
            // 查询失败时用时间纪元作为下界，仍能保证新 ID 不会与旧数据冲突。
            ServiceLog.Warning(
                "WAG-INC-016",
                "Failed to read incident ID floor from SQLite; using a time-based floor.",
                ex);
            var fallback = DateTime.UtcNow.Ticks;
            return (fallback, fallback);
        }
    }

    private static void WriteIncident(Incident incident)
    {
        try
        {
            HistoryDatabase.Shared.AppendIncident(incident);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-007", $"Failed to persist incident {incident.Id}.", ex);
        }
    }

    private static void Prune()
    {
        var now = DateTime.UtcNow;

        if (now < _nextPruneUtc)
        {
            return;
        }

        _nextPruneUtc = now.Add(PruneInterval);

        try
        {
            HistoryDatabase.Shared.PruneIncidents(
                now.AddDays(-RetentionDays),
                MaxPersistedIncidents);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-INC-008", "Failed to prune incidents.", ex);
        }
    }
}

internal sealed class IncidentStorySettingsState
{
    public bool ScriptDeliveryEnabled { get; set; } = true;

    public bool LolbinC2Enabled { get; set; } = true;

    public bool BlockEvasionEnabled { get; set; } = true;
}
