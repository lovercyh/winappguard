using WinAppGuard.Contracts;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Service;

/// <summary>
/// 3.5：DNS 采集宿主（服务端）。
///
/// 真正抓事件的是 <see cref="DnsEtwMonitor"/>（Core）；这里只负责：
///   - 随服务启动 / 停止；
///   - 会话挂掉后自动重启（30 秒看门狗）；
///   - 把内存记录转换成 IPC DTO；
///   - 6.4.8：把记录批量写入 SQLite，重启后从数据库恢复。
///
/// 进程路径在**事件发生的那一刻**解析（见 <see cref="DnsEtwMonitor"/>），
/// 不在这里事后补：PID 会复用，事后解析可能把域名算到另一个程序头上。
/// </summary>
internal static class DnsHost
{
    /// <summary>6.4.8：DNS 页最多保留 / 显示 5000 条。</summary>
    internal const int MaxPersistedRecords = AppConstants.DnsHistoryLimit;

    private static readonly object Gate = new();
    private static readonly object PersistGate = new();

    private static DnsEtwMonitor? _monitor;
    private static System.Threading.Timer? _watchdog;
    private static System.Threading.Timer? _flushTimer;
    private static int _startFailures;
    private static bool _stopping;
    private static Action<DnsQueryRecord>? _querySink;
    private static Action<DnsQueryRecord>? _queryObserver;

    private static readonly List<DnsQueryRecord> PendingWrites = new();
    private static DateTime _nextPruneUtc = DateTime.MinValue;

    internal static bool Collecting
    {
        get { lock (Gate) { return _monitor?.IsRunning == true; } }
    }

    /// <summary>3.7：把 IDS 的 DNS 回调挂到当前/后续的 ETW 会话上。</summary>
    internal static void SetQuerySink(Action<DnsQueryRecord>? sink)
    {
        lock (Gate)
        {
            _querySink = sink;

            if (_monitor is not null)
            {
                _monitor.QueryObserved = OnQueryObserved;
            }
        }
    }

    /// <summary>6.6.0：事件链的 DNS 订阅；与 IDS 的单 sink 解耦。</summary>
    internal static Action<DnsQueryRecord>? QueryObserved
    {
        get { lock (Gate) { return _queryObserver; } }
        set { lock (Gate) { _queryObserver = value; } }
    }

    internal static void Start()
    {
        lock (Gate)
        {
            _stopping = false;
        }

        EnsureRunning();

        lock (Gate)
        {
            // 采集挂了要能自己回来；不要因为一次 StartTrace 失败就永久沉默。
            _watchdog ??= new System.Threading.Timer(
                _ => EnsureRunning(),
                state: null,
                dueTime: TimeSpan.FromSeconds(30),
                period: TimeSpan.FromSeconds(30));

            // 6.4.8：DNS 事件在 ETW 线程里先入队，最多 1 秒落盘一次。
            _flushTimer ??= new System.Threading.Timer(
                _ => FlushPending(),
                state: null,
                dueTime: TimeSpan.FromSeconds(1),
                period: TimeSpan.FromSeconds(1));
        }
    }

    internal static void Stop()
    {
        DnsEtwMonitor? monitor;

        lock (Gate)
        {
            _stopping = true;
            _watchdog?.Dispose();
            _watchdog = null;
            _flushTimer?.Dispose();
            _flushTimer = null;

            monitor = _monitor;
            _monitor = null;
            _querySink = null;
            _queryObserver = null;
        }

        monitor?.Dispose();

        // 停止后再写一次，尽量把最后几秒的查询也落盘。
        FlushPending();
        ServiceLog.Info("WAG-DNS-003", "DNS ETW collection stopped.");
    }

    internal static List<DnsDto> Snapshot(int max)
    {
        try
        {
            return HistoryDatabase.Shared.ReadDns(max)
                .Select(record => new DnsDto
                {
                    TimeUtc = record.TimeUtc,
                    Pid = record.Pid,
                    ProcessPath = record.ProcessPath,
                    ProcessName = record.ProcessName,
                    QueryName = record.QueryName,
                    Status = record.Status,
                    EventId = record.EventId,
                })
                .ToList();
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-DNS-007", "Failed to read DNS history from SQLite; using memory snapshot.", ex);
        }

        DnsEtwMonitor? monitor;

        lock (Gate)
        {
            monitor = _monitor;
        }

        if (monitor is null)
        {
            return new List<DnsDto>();
        }

        var records = monitor.Snapshot(max);
        var result = new List<DnsDto>(records.Count);

        foreach (var record in records)
        {
            result.Add(new DnsDto
            {
                TimeUtc = record.TimeUtc,
                Pid = record.Pid,
                ProcessPath = record.ProcessPath,
                ProcessName = record.ProcessName,
                QueryName = record.QueryName,
                Status = record.Status,
                EventId = record.EventId,
            });
        }

        return result;
    }

    /// <summary>清空内存记录和数据库，返回清掉的条数。</summary>
    internal static int Clear()
    {
        DnsEtwMonitor? monitor;
        var count = 0;

        // 先拿 PersistGate，确保“正在落盘的那一批”要么在清空前写完，要么看不到清空。
        lock (PersistGate)
        {
            lock (Gate)
            {
                monitor = _monitor;
                PendingWrites.Clear();
            }

            try
            {
                count = HistoryDatabase.Shared.ClearDns();
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-DNS-008", "Failed to clear DNS history in SQLite.", ex);
            }
        }

        if (monitor is not null)
        {
            if (count == 0)
            {
                count = monitor.Snapshot(MaxPersistedRecords).Count;
            }

            monitor.Clear();
        }

        ServiceLog.Operation("WAG-DNS-005", $"DNS records cleared ({count} removed).");
        return count;
    }

    /// <summary>保留设置变化时立即按新天数清理一次（由 AuditHost 调用）。</summary>
    internal static void ApplyRetentionPolicy() => TryPrune(force: true);

    private static void EnsureRunning()
    {
        lock (Gate)
        {
            if (_stopping)
            {
                return;
            }

            if (_monitor is { IsRunning: true })
            {
                return;
            }

            if (_monitor is not null)
            {
                var stopped = _monitor;
                _monitor = null;

                try
                {
                    stopped.Dispose();
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning("WAG-DNS-006", "Failed to dispose a stopped DNS ETW session.", ex);
                }

                ServiceLog.Warning("WAG-DNS-004", "DNS ETW session was not running; restarting it.");
            }

            var monitor = new DnsEtwMonitor(MaxPersistedRecords);

            // 先把历史装回内存：同一查询的后续事件仍然更新同一行。
            TryImportHistory(monitor);

            if (!monitor.Start())
            {
                _startFailures++;

                // 坏环境（例如系统禁用 ETW）下 30 秒重试一次，日志按 1/10 节流。
                if (_startFailures == 1 || _startFailures % 10 == 0)
                {
                    ServiceLog.Warning(
                        "WAG-DNS-001",
                        $"DNS ETW collection failed to start ({_startFailures} consecutive attempts): {monitor.LastError}.");
                }

                monitor.Dispose();
                return;
            }

            _startFailures = 0;
            monitor.QueryObserved = OnQueryObserved;
            _monitor = monitor;
            ServiceLog.Info(
                "WAG-DNS-002",
                "DNS ETW collection started (Microsoft-Windows-DNS-Client).");
        }
    }

    private static void TryImportHistory(DnsEtwMonitor monitor)
    {
        try
        {
            TryPrune(force: true);
            var records = HistoryDatabase.Shared.ReadDns(MaxPersistedRecords);
            monitor.Import(records);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning(
                "WAG-DNS-009",
                "Failed to load DNS history from SQLite; starting with an empty memory buffer.",
                ex);
        }
    }

    private static void OnQueryObserved(DnsQueryRecord record)
    {
        Action<DnsQueryRecord>? sink;
        Action<DnsQueryRecord>? observer;
        var flush = false;

        lock (Gate)
        {
            sink = _querySink;
            observer = _queryObserver;
            PendingWrites.Add(record);
            flush = PendingWrites.Count >= 200;
        }

        if (flush)
        {
            FlushPending();
        }

        // IDS 回调放在最后：即使写库失败，也不能影响其它订阅者。
        try
        {
            sink?.Invoke(record);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-DNS-010", "IDS DNS sink failed.", ex);
        }

        try
        {
            observer?.Invoke(record);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-DNS-011", "Incident DNS observer failed.", ex);
        }
    }

    private static void FlushPending()
    {
        lock (PersistGate)
        {
            List<DnsQueryRecord>? batch = null;

            lock (Gate)
            {
                if (PendingWrites.Count > 0)
                {
                    batch = new List<DnsQueryRecord>(PendingWrites);
                    PendingWrites.Clear();
                }
            }

            if (batch is null)
            {
                TryPrune(force: false);
                return;
            }

            try
            {
                HistoryDatabase.Shared.AppendDns(batch, MaxPersistedRecords);
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-DNS-010", $"Failed to persist {batch.Count} DNS records to SQLite.", ex);
            }
        }

        TryPrune(force: false);
    }

    /// <summary>按 DNS 自己的保留天数清理；最多保留 <see cref="MaxPersistedRecords"/> 条。</summary>
    private static void TryPrune(bool force)
    {
        try
        {
            var now = DateTime.UtcNow;

            lock (Gate)
            {
                if (!force && now < _nextPruneUtc)
                {
                    return;
                }

                _nextPruneUtc = now.AddHours(1);
            }

            var settings = AuditSettingsFile.Read(ServicePaths.AuditSettingsFile);

            if (settings.DnsRetentionDays <= 0)
            {
                // “直到 5000 条上限”：只按条数删除最旧的，不按时间删。
                HistoryDatabase.Shared.PruneDnsToLimit(MaxPersistedRecords);
            }
            else
            {
                HistoryDatabase.Shared.PruneDns(
                    now.AddDays(-settings.DnsRetentionDays),
                    MaxPersistedRecords);
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-DNS-011", "Failed to prune expired DNS history.", ex);
        }
    }
}
