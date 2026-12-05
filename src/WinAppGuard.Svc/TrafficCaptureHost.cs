using System.Threading.Channels;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.AntiScan;
using WinAppGuard.Core.Diagnostics.Traffic;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Service;

/// <summary>
/// 4.1：精确流量宿主（服务端）。
///
/// 数据来自 Npcap 的独立采集会话（与 4.0 反扫描的会话互不影响）：
///   - 采集线程只做「每包事实」；
///   - 本宿主每秒刷新端点表、聚合一次、更新速率曲线；
///   - 6.4.8：累计值和统计起始时间写入 SQLite，服务重启/覆盖升级后继续累加；
///     5 分钟速率曲线仍只在内存里，重启后重新开始。
/// </summary>
internal static class TrafficCaptureHost
{
    private static readonly object Gate = new();
    private static readonly object PersistGate = new();

    private static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan StatsInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan PersistInterval = TimeSpan.FromSeconds(5);

    /// <summary>超过这个包速率才开始采样（默认关闭采样）。</summary>
    private const long SampleThresholdPps = 200_000;

    private static readonly TrafficAggregator Aggregator = new();

    private static NpcapTrafficCapture? _capture;
    private static System.Threading.Timer? _timer;
    private static bool _started;
    private static bool _paused;
    private static DateTime _startedUtc = DateTime.UtcNow;
    private static DateTime _nextRetryUtc = DateTime.MinValue;
    private static DateTime _nextStatsUtc = DateTime.MinValue;
    private static DateTime _nextPersistUtc = DateTime.MinValue;
    private static string? _lastPersistSignature;
    private static DateTime _lastPpsUtc = DateTime.UtcNow;
    private static long _lastPackets;
    private static long _pps;
    private static int _sampleFactor = 1;
    private static string? _lastError;
    private static bool _defaultRouteOnly;
    private static string? _manualDeviceName;
    private static Channel<TrafficObservation>? _queue;
    private static CancellationTokenSource? _queueCts;
    private static Task? _queueTask;
    private static long _queueDropped;

    private readonly record struct TrafficObservation(
        TrafficPacket Packet,
        bool IsFragment,
        TrafficDirection Direction,
        int Bytes);

    internal static bool Collecting
    {
        get { lock (Gate) { return _capture?.IsRunning == true; } }
    }

    internal static bool Paused
    {
        get { lock (Gate) { return _paused; } }
    }

    internal static void Start()
    {
        lock (Gate)
        {
            _started = true;
            _paused = false;
            _startedUtc = DateTime.UtcNow;
            _lastPpsUtc = DateTime.UtcNow;
            _lastPackets = 0;
            _pps = 0;
            _sampleFactor = 1;
            _lastError = null;
            _nextRetryUtc = DateTime.MinValue;
            _nextStatsUtc = DateTime.MinValue;
            _nextPersistUtc = DateTime.UtcNow.Add(PersistInterval);
            _lastPersistSignature = null;
        }

        Aggregator.Clear();
        LoadPersistedTraffic();
        StartQueue();
        EnsureCapture();

        lock (Gate)
        {
            _timer ??= new System.Threading.Timer(
                _ => Tick(),
                state: null,
                dueTime: TickInterval,
                period: TickInterval);
        }

        ServiceLog.Info(
            "WAG-TRAFFIC-010",
            $"Precise traffic collection started (npcap={NpcapLocator.FindWpcapPath() ?? "missing"}).");
    }

    internal static void Stop()
    {
        NpcapTrafficCapture? capture;

        lock (Gate)
        {
            _started = false;
            _timer?.Dispose();
            _timer = null;
            capture = _capture;
            _capture = null;
        }

        capture?.Stop();
        capture?.Dispose();
        StopQueue();

        // 停止采集后把最后的累计值写一次，再清内存。
        SavePersistedTraffic(force: true);
        Aggregator.Clear();

        ServiceLog.Info("WAG-TRAFFIC-011", "Precise traffic collection stopped.");
    }

    private static void StartQueue()
    {
        lock (Gate)
        {
            if (_queue is not null)
            {
                return;
            }

            var channel = Channel.CreateBounded<TrafficObservation>(
                new BoundedChannelOptions(65536)
                {
                    SingleReader = true,
                    SingleWriter = false,
                    FullMode = BoundedChannelFullMode.Wait,
                });

            var cts = new CancellationTokenSource();
            _queue = channel;
            _queueCts = cts;
            Interlocked.Exchange(ref _queueDropped, 0);
            _queueTask = Task.Run(() => ConsumeQueueAsync(channel.Reader, cts.Token));
        }
    }

    private static void StopQueue()
    {
        Channel<TrafficObservation>? queue;
        CancellationTokenSource? cts;
        Task? task;

        lock (Gate)
        {
            queue = _queue;
            cts = _queueCts;
            task = _queueTask;
            _queue = null;
            _queueCts = null;
            _queueTask = null;
        }

        try
        {
            queue?.Writer.TryComplete();
            cts?.Cancel();
            task?.Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception)
        {
            // 队列停止失败不影响服务停止。
        }
        finally
        {
            cts?.Dispose();
        }
    }

    private static async Task ConsumeQueueAsync(
        ChannelReader<TrafficObservation> reader,
        CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var observation in reader.ReadAllAsync(cancellationToken))
            {
                try
                {
                    if (observation.IsFragment)
                    {
                        Aggregator.ObserveUnattributed(
                            observation.Direction, observation.Bytes, DateTime.UtcNow);
                    }
                    else
                    {
                        Aggregator.Observe(observation.Packet, DateTime.UtcNow);
                    }
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning(
                        "WAG-TRAFFIC-016",
                        "Traffic aggregation failed for one observation.",
                        ex);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // 正常停止。
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-TRAFFIC-016", "Traffic aggregation queue failed.", ex);
        }
    }

    private static void EnqueueObservation(TrafficObservation observation)
    {
        var queue = Volatile.Read(ref _queue);

        if (queue is null || !queue.Writer.TryWrite(observation))
        {
            Interlocked.Increment(ref _queueDropped);
        }
    }

    /// <summary>暂停 / 继续、网卡选择（本次服务运行有效，不落盘）。</summary>
    internal static TrafficView Configure(ServiceRequest request)
    {
        var paused = request.TrafficPaused ?? _paused;
        var selectionChanged = false;

        lock (Gate)
        {
            if (request.TrafficDefaultRouteOnly is { } defaultRouteOnly
                && defaultRouteOnly != _defaultRouteOnly)
            {
                _defaultRouteOnly = defaultRouteOnly;
                selectionChanged = true;
            }

            if (request.TrafficDeviceName is not null)
            {
                var deviceName = string.IsNullOrWhiteSpace(request.TrafficDeviceName)
                    ? null
                    : request.TrafficDeviceName.Trim();

                if (!string.Equals(deviceName, _manualDeviceName, StringComparison.OrdinalIgnoreCase))
                {
                    _manualDeviceName = deviceName;
                    selectionChanged = true;
                }
            }

            _paused = paused;

            // 重试/恢复时清掉退避：装完 Npcap 或点「点击重试」后应当立刻再试一次。
            if (!paused)
            {
                _nextRetryUtc = DateTime.MinValue;
            }
        }

        if (paused || selectionChanged)
        {
            NpcapTrafficCapture? capture;

            lock (Gate)
            {
                capture = _capture;
                _capture = null;
            }

            capture?.Stop();
            capture?.Dispose();
        }

        if (!paused)
        {
            EnsureCapture();
        }

        ServiceLog.Operation(
            "WAG-TRAFFIC-012",
            paused ? "Precise traffic collection paused." : "Precise traffic collection resumed.");

        return Query(request);
    }

    internal static TrafficView Query(ServiceRequest request)
    {
        TrafficSnapshot snapshot;
        bool sampled;

        lock (Gate)
        {
            sampled = _sampleFactor > 1;
        }

        snapshot = Aggregator.Snapshot(sampled);

        return new TrafficView
        {
            Ok = true,
            Programs = snapshot.Programs.Select(program => ToDto(program, sampled)).ToList(),
            TrafficStartedUtc = StartedUtc,
            Series = new TrafficSeriesDto
            {
                StartUtc = snapshot.SeriesStartUtc,
                IntervalMs = snapshot.IntervalMs,
                BytesIn = snapshot.BytesIn,
                BytesOut = snapshot.BytesOut,
                Sampled = sampled,
            },
            Status = GetStatus(),
        };
    }

    internal static TrafficView Clear(ServiceRequest request)
    {
        int affected;
        DateTime startedUtc;
        NpcapTrafficCapture? capture;

        lock (Gate)
        {
            affected = Aggregator.Snapshot(sampled: false).Programs.Count;
            _startedUtc = DateTime.UtcNow;
            startedUtc = _startedUtc;
            capture = _capture;
        }

        lock (PersistGate)
        {
            Aggregator.Clear();
            DnsTtlTracker.Clear();
            capture?.ResetStatistics();

            try
            {
                HistoryDatabase.Shared.ClearTraffic();
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-TRAFFIC-019", "Failed to clear persisted traffic counters.", ex);
            }

            lock (Gate)
            {
                _lastPersistSignature = null;
                _nextPersistUtc = DateTime.UtcNow.Add(PersistInterval);
            }
        }

        ServiceLog.Operation(
            "WAG-TRAFFIC-013",
            $"Precise traffic counters cleared ({affected} programs); start time reset.");

        return new TrafficView
        {
            Ok = true,
            Affected = affected,
            TrafficStartedUtc = startedUtc,
            Programs = new List<TrafficDto>(),
            Series = new TrafficSeriesDto
            {
                StartUtc = startedUtc,
                BytesIn = new List<long>(),
                BytesOut = new List<long>(),
            },
            Status = GetStatus(),
        };
    }

    internal static TrafficStatusDto GetStatus()
    {
        lock (Gate)
        {
            var health = _capture?.GetHealth();
            var adapters = health?.Adapters
                .Select(adapter => new TrafficAdapterStatusDto
                {
                    DeviceName = adapter.DeviceName,
                    DisplayName = adapter.DisplayName,
                    State = adapter.State.ToString().ToLowerInvariant(),
                    LastError = adapter.LastError,
                    Received = adapter.ReceivedDelta,
                    Dropped = adapter.DroppedDelta,
                    InterfaceDropped = adapter.InterfaceDroppedDelta,
                    DropPercent = adapter.DropPercent,
                })
                .ToList();

            var received = adapters?.Sum(adapter => adapter.Received) ?? 0;
            var dropped = adapters?.Sum(adapter => adapter.Dropped + adapter.InterfaceDropped) ?? 0;
            var total = received + dropped;

            return new TrafficStatusDto
            {
                Collecting = health?.AnyRunning == true && !_paused,
                Paused = _paused,
                Pps = _pps,
                Dropped = dropped,
                Received = received,
                InterfaceDropped = adapters?.Sum(adapter => adapter.InterfaceDropped) ?? 0,
                DropPercent = total > 0 ? dropped * 100.0 / total : 0,
                Degraded = health is { AnyRunning: true, AllRunning: false }
                           || health is { Failed: > 0, AnyRunning: true },
                AdapterCount = health?.Total ?? 0,
                FailedAdapterCount = health?.Failed ?? 0,
                Adapters = adapters,
                Sampled = _sampleFactor > 1,
                NpcapVersion = NpcapLocator.GetVersion(),
                LastError = _lastError,
            };
        }
    }

    internal static DateTime StartedUtc
    {
        get { lock (Gate) { return _startedUtc; } }
    }

    private static void Tick()
    {
        try
        {
            EnsureCapture();

            NpcapTrafficCapture? supervisor;
            lock (Gate)
            {
                supervisor = _capture;
            }

            supervisor?.Maintain();
            UpdateSampling();

            // 暂停 / 未启动时不做后面这些（建端点表不便宜，别白跑）。
            lock (Gate)
            {
                if (_capture is null)
                {
                    _pps = 0;
                    return;
                }
            }

            Aggregator.SetOwnerLookup(EndpointOwnerTable.Capture());
            Aggregator.Tick(DateTime.UtcNow);

            var persist = false;

            lock (Gate)
            {
                var capture = _capture;

                if (capture is null)
                {
                    _pps = 0;
                    return;
                }

                var now = DateTime.UtcNow;
                var packets = capture.PacketsSeen;

                if (now >= _nextStatsUtc)
                {
                    capture.RefreshStatistics();
                    _nextStatsUtc = now.Add(StatsInterval);
                }

                if (now >= _nextPersistUtc)
                {
                    _nextPersistUtc = now.Add(PersistInterval);
                    persist = true;
                }

                var elapsed = Math.Max(0.001, (now - _lastPpsUtc).TotalSeconds);
                _pps = (long)Math.Max(0, (packets - _lastPackets) / elapsed);
                _lastPackets = packets;
                _lastPpsUtc = now;
            }

            if (persist)
            {
                SavePersistedTraffic(force: false);
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-TRAFFIC-014", "Precise traffic tick failed.", ex);
        }
    }

    /// <summary>
    /// 包速率过高时才启用采样（默认永远不采样）。
    /// 4.1 不做性能优化，但必须让页面知道“数值是估算”。
    /// </summary>
    private static void UpdateSampling()
    {
        long pps;
        NpcapTrafficCapture? capture;

        lock (Gate)
        {
            pps = _pps;
            capture = _capture;
        }

        if (capture is null)
        {
            return;
        }

        var factor = 1;

        if (pps > SampleThresholdPps)
        {
            factor = pps > SampleThresholdPps * 8 ? 16
                : pps > SampleThresholdPps * 4 ? 8
                : pps > SampleThresholdPps * 2 ? 4
                : 2;
        }

        if (factor != capture.SampleFactor)
        {
            capture.SampleFactor = factor;

            lock (Gate)
            {
                _sampleFactor = factor;
            }

            if (factor > 1)
            {
                ServiceLog.Operation(
                    "WAG-TRAFFIC-015",
                    $"Traffic sampling enabled at 1/{factor} (pps={pps}); numbers are estimates.");
            }
            else
            {
                ServiceLog.Operation("WAG-TRAFFIC-016", "Traffic sampling disabled; numbers are exact again.");
            }
        }
    }

    private static void EnsureCapture()
    {
        lock (Gate)
        {
            if (!_started || _paused)
            {
                return;
            }

            if (_capture is { IsRunning: true })
            {
                return;
            }

            if (DateTime.UtcNow < _nextRetryUtc)
            {
                return;
            }
        }

        if (!NpcapLocator.IsAvailable)
        {
            lock (Gate)
            {
                _lastError = NpcapLocator.GetUnavailableReason();
                _nextRetryUtc = DateTime.UtcNow.AddSeconds(30);
            }

            return;
        }

        var capture = new NpcapTrafficCapture
        {
            PacketObserved = packet => EnqueueObservation(
                new TrafficObservation(packet, IsFragment: false, default, 0)),
            FragmentObserved = (direction, bytes) => EnqueueObservation(
                new TrafficObservation(default, IsFragment: true, direction, bytes)),
            DnsResponseObserved = observation => DnsTtlTracker.Observe(observation),
            Log = message => ServiceLog.Info("WAG-TRAFFIC-017", message),
            DefaultRouteOnly = _defaultRouteOnly,
            ManualDeviceName = _manualDeviceName,
        };

        if (!capture.Start())
        {
            lock (Gate)
            {
                _lastError = capture.LastError ?? "Npcap 启动失败。";
                _nextRetryUtc = DateTime.UtcNow.AddSeconds(30);
            }

            capture.Dispose();
            ServiceLog.Warning(
                "WAG-TRAFFIC-018",
                $"Precise traffic capture failed to start: {capture.LastError}");
            return;
        }

        NpcapTrafficCapture? previous;

        lock (Gate)
        {
            previous = _capture;
            _capture = capture;
            _lastError = null;
            _nextRetryUtc = DateTime.MinValue;
            _lastPackets = capture.PacketsSeen;
            _lastPpsUtc = DateTime.UtcNow;
        }

        previous?.Stop();
        previous?.Dispose();
    }

    private static void LoadPersistedTraffic()
    {
        try
        {
            var (programs, startedUtc) = HistoryDatabase.Shared.LoadTraffic();

            if (programs.Count > 0)
            {
                Aggregator.Import(programs);
            }

            if (startedUtc is { } started)
            {
                lock (Gate)
                {
                    _startedUtc = started;
                }
            }

            if (programs.Count > 0 || startedUtc is not null)
            {
                ServiceLog.Operation(
                    "WAG-TRAFFIC-020",
                    $"Restored {programs.Count} persisted traffic counters (started {_startedUtc:O}).");
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-TRAFFIC-021", "Failed to restore persisted traffic counters.", ex);
        }
    }

    private static void SavePersistedTraffic(bool force)
    {
        lock (PersistGate)
        {
            try
            {
                lock (Gate)
                {
                    // 停止后再进来的定时器回调不要用空/旧快照覆盖已经保存的数据；
                    // Stop() 自己的 force 保存除外。
                    if (!force && !_started)
                    {
                        return;
                    }
                }

                var snapshot = Aggregator.Snapshot(sampled: false);
                var signature = BuildPersistSignature(snapshot.Programs);
                DateTime startedUtc;

                lock (Gate)
                {
                    if (!force && string.Equals(signature, _lastPersistSignature, StringComparison.Ordinal))
                    {
                        return;
                    }

                    _lastPersistSignature = signature;
                    startedUtc = _startedUtc;
                }

                HistoryDatabase.Shared.SaveTraffic(snapshot.Programs, startedUtc);
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-TRAFFIC-022", "Failed to persist traffic counters.", ex);
            }
        }
    }

    private static string BuildPersistSignature(IReadOnlyList<TrafficProgramSnapshot> programs)
    {
        long bytes = 0;
        long packets = 0;
        long lastSeen = 0;

        foreach (var program in programs)
        {
            bytes += program.TcpBytesIn + program.TcpBytesOut
                     + program.UdpBytesIn + program.UdpBytesOut
                     + program.OtherBytesIn + program.OtherBytesOut;
            packets += program.PacketsIn + program.PacketsOut;
            lastSeen = Math.Max(lastSeen, program.LastSeenUtc.Ticks);
        }

        return $"{programs.Count}|{bytes}|{packets}|{lastSeen}";
    }

    private static TrafficDto ToDto(TrafficProgramSnapshot program, bool sampled)
    {
        var isUnattributed = string.Equals(
            program.Key, TrafficAggregator.UnattributedKey, StringComparison.OrdinalIgnoreCase);

        var bytesIn = program.TcpBytesIn + program.UdpBytesIn + program.OtherBytesIn;
        var bytesOut = program.TcpBytesOut + program.UdpBytesOut + program.OtherBytesOut;

        return new TrafficDto
        {
            Key = program.Key,
            Path = program.Path,
            Name = isUnattributed ? program.Key : program.Name,
            IsPathKnown = program.IsPathKnown,
            Pids = program.Pid > 0 && !program.IsPathKnown ? new List<int> { program.Pid } : null,
            BytesIn = bytesIn,
            BytesOut = bytesOut,
            TcpBytesIn = program.TcpBytesIn,
            TcpBytesOut = program.TcpBytesOut,
            UdpBytesIn = program.UdpBytesIn,
            UdpBytesOut = program.UdpBytesOut,
            PacketsIn = program.PacketsIn,
            PacketsOut = program.PacketsOut,
            RateIn = program.RateIn,
            RateOut = program.RateOut,
            Sampled = sampled,
            LastSeenUtc = program.LastSeenUtc,
        };
    }
}
