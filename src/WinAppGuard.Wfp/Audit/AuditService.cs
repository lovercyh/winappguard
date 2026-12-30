using WinAppGuard.Core.Storage;
using WinAppGuard.Models;

namespace WinAppGuard.Core.Audit;

/// <summary>
/// 审计服务：把三个数据源串起来，统一写进 <see cref="HistoryDatabase"/>（SQLite）。
///
/// <code>
///   DNS 缓存快照（每 3 秒）──→ DomainIndex ─┐
///   连接表轮询（每 3 秒）──→ 差集 ──────────┼─→ AuditEvent → SQLite
///   WFP 拦截事件（实时）──────────────────┘
/// </code>
///
/// 设计取舍（都写进文档，不藏着）：
///   - **正常连接靠轮询**：WFP 不给"被放行"的事件（实测），所以 3 秒窗口内的短连接会漏；
///   - **拦截事件实时**：轮询根本看不到被拦的连接，这部分反而是最准的；
///   - **域名是推测**：来自本机 DNS 缓存，加密 DNS（DoH）下为空；
///   - **任何一环失败都不影响其它环**：比如订阅失败只影响拦截事件，轮询照常。
/// </summary>
internal sealed class AuditService : IDisposable
{
    private readonly HistoryDatabase _history;
    private readonly DomainIndex _domains = new();
    private readonly ConnectionTracker _connections = new();
    private readonly object _writeGate = new();
    private readonly object _filterIdGate = new();

    /// <summary>本工具自己的过滤器 ID。null 表示还没成功加载过（此时不记录任何拦截事件）。</summary>
    private HashSet<ulong>? _ourFilterIds;

    /// <summary>6.7.0：过滤器 ID → 规则名 / 方向，用于拦截事件归因。</summary>
    private Dictionary<ulong, RuleEngine.FilterAttribution>? _filterAttribution;

    private CancellationTokenSource? _cancellation;
    private Thread? _thread;
    private WfpDropCollector? _drops;
    private DateTime _nextPurge;
    private readonly int _retentionDays;

    internal AuditService(
        string? directory = null,
        int pollSeconds = 3,
        int retentionDays = AuditStore.DefaultRetentionDays,
        bool allowDomainLookup = true,
        HistoryDatabase? history = null)
    {
        // directory 参数保留是为了兼容旧调用点；6.4.8 起审计记录写入 SQLite。
        _ = directory;
        _history = history ?? HistoryDatabase.Shared;
        _retentionDays = retentionDays;
        PollSeconds = Math.Max(1, pollSeconds);
        AllowDomainLookup = allowDomainLookup;
        _nextPurge = DateTime.Now.Date.AddDays(1);
    }

    /// <summary>
    /// 是否允许"缓存优先、必要时回源"的 DNS 读取（对应设置里的「域名推测」）。
    /// false 时只用 NO_WIRE_QUERY：绝不发 DNS 包，覆盖率会明显下降。
    /// </summary>
    internal bool AllowDomainLookup { get; }

    /// <summary>连接/DNS 快照的间隔（秒）。</summary>
    internal int PollSeconds { get; }

    /// <summary>是否正在运行。</summary>
    internal bool IsRunning { get; private set; }

    /// <summary>已写入的事件条数。</summary>
    internal int EventsWritten => Volatile.Read(ref _eventsWritten);

    /// <summary>收到的拦截事件条数。</summary>
    internal int DropsSeen => Volatile.Read(ref _dropCounter);

    /// <summary>拦截事件订阅是否成功（失败时仍会继续轮询）。</summary>
    internal bool DropSubscriptionActive => _drops is not null;

    /// <summary>最近一次错误（供界面如实显示，不影响其它功能）。</summary>
    internal string? LastError { get; private set; }

    /// <summary>当前识别到的"本工具过滤器"数量（0 表示拦截事件不会被记录）。</summary>
    internal int OurFilterIdCount
    {
        get
        {
            lock (_filterIdGate)
            {
                return _ourFilterIds?.Count ?? 0;
            }
        }
    }

    internal int RetentionDays => _retentionDays;

    /// <summary>启动。会尝试订阅 WFP 拦截事件；失败只记错误，不阻止轮询。</summary>
    internal void Start()
    {
        if (IsRunning)
        {
            return;
        }

        // 保留期在**启动时**先执行一次：用户把 7 天改成 1 天之后，
        // 不能等到下一个零点才生效（那期间旧记录还在，用户会以为没生效）。
        // 单独 try：清理失败不应该连累下面的拦截事件订阅。
        try
        {
            var purged = PruneAuditHistory();
            if (purged > 0)
            {
                LocalLog.Operation($"[WAG-AUDIT-040] Purged {purged} audit rows (retention {DescribeRetention()}).");
            }
        }
        catch (Exception ex)
        {
            LocalLog.Warning("[WAG-AUDIT-041] Failed to purge expired audit rows (recording continues).", ex);
        }

        try
        {
            // 先把这个"是不是我们拦的"的判据准备好，否则早期事件会被全部丢掉。
            RefreshOurFilterIds();

            _drops = WfpDropCollector.Start();
            _drops.DropDetected += OnDrop;
        }
        catch (Exception ex)
        {
            _drops = null;
            LastError = $"拦截事件订阅失败：{ex.Message}";
            LocalLog.Warning("[WAG-AUDIT-042] Failed to subscribe to block events (connection polling continues).", ex);
        }

        _cancellation = new CancellationTokenSource();
        _thread = new Thread(() => Loop(_cancellation.Token))
        {
            IsBackground = true,
            Name = "audit",
        };

        IsRunning = true;
        _thread.Start();

        LocalLog.Info($"[WAG-AUDIT-043] Audit capture started: poll {PollSeconds}s, block events={(DropSubscriptionActive ? "subscribed" : "not subscribed")}.");
    }

    public void Dispose()
    {
        if (!IsRunning)
        {
            return;
        }

        IsRunning = false;

        try
        {
            _cancellation?.Cancel();
            _thread?.Join(5000);
        }
        catch (Exception)
        {
            // 退出阶段忽略。
        }

        if (_drops is not null)
        {
            _drops.DropDetected -= OnDrop;
            _drops.Dispose();
            _drops = null;
        }

        _cancellation?.Dispose();
        _cancellation = null;

        LocalLog.Info($"[WAG-AUDIT-044] Audit capture stopped: {EventsWritten} events written, {DropsSeen} blocked.");
    }

    // ==================================================================
    // 后台循环
    // ==================================================================

    private void Loop(CancellationToken token)
    {
        var nextDns = DateTime.MinValue;

        while (!token.IsCancellationRequested)
        {
            try
            {
                var nowUtc = DateTime.UtcNow;

                // 规则可能刚被增删/重建（ID 会变）：每轮刷新一次"我们自己的过滤器 ID"。
                RefreshOurFilterIds();

                // ---- DNS 快照（决定"域名"这一列）----
                if (nowUtc >= nextDns)
                {
                    _domains.Update(DnsCacheReader.ReadSnapshot(AllowDomainLookup), nowUtc);
                    nextDns = nowUtc.AddSeconds(PollSeconds);
                }

                // ---- 连接轮询（决定"正常连接"）----
                var snapshot = ConnectionScanner.Scan();
                var added = _connections.Update(ConnectionTracker.FromSnapshot(snapshot));

                // 有新连接时**立刻再刷一次 DNS**：应用通常是"刚解析完就连"，
                // 定期快照可能刚好错过；这里补一次，避免把本可识别的域名记成"未知"。
                if (added.Count > 0)
                {
                    _domains.Update(DnsCacheReader.ReadSnapshot(AllowDomainLookup), DateTime.UtcNow);
                }

                foreach (var connection in added)
                {
                    var (domain, _) = _domains.Resolve(connection.Address, nowUtc);

                    Write(new AuditEvent
                    {
                        TimeUtc = nowUtc,
                        Kind = AuditEventKind.Connect,
                        ProcessPath = connection.ProcessPath,
                        ProcessId = connection.ProcessId,
                        RemoteAddress = connection.Address,
                        RemotePort = connection.Port,
                        Protocol = connection.Protocol,
                        Domain = domain,
                    });
                }

                // ---- 每天清理一次过期记录 ----
                if (DateTime.Now >= _nextPurge)
                {
                    var deleted = PruneAuditHistory();
                    if (deleted > 0)
                    {
                        LocalLog.Info($"[WAG-AUDIT-045] Purged {deleted} audit rows ({DescribeRetention()}).");
                    }

                    _nextPurge = DateTime.Now.Date.AddDays(1);
                }
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                LocalLog.Warning("[WAG-AUDIT-046] Audit loop error; this round was skipped.", ex);
            }

            try
            {
                token.WaitHandle.WaitOne(TimeSpan.FromSeconds(PollSeconds));
            }
            catch (ObjectDisposedException)
            {
                return;
            }
        }
    }

    /// <summary>WFP 的线程会调到这里 —— 必须自己保证线程安全。</summary>
    private void OnDrop(WfpDropEvent drop)
    {
        try
        {
            // ★ 只记录**我们自己**的过滤器拦下的连接。
            //   CLASSIFY_DROP 是全局事件，Windows 防火墙和其它安全软件触发的也会进来；
            //   不过滤的话，就会出现"规则页一条都没有，审计里却一堆拦截"。
            string ruleName;
            string direction;

            lock (_filterIdGate)
            {
                if (_ourFilterIds is null || !_ourFilterIds.Contains(drop.FilterId))
                {
                    return;
                }

                if (_filterAttribution is not null
                    && _filterAttribution.TryGetValue(drop.FilterId, out var mapped))
                {
                    ruleName = mapped.RuleName;
                    direction = mapped.Direction;
                }
                else
                {
                    ruleName = string.Empty;
                    direction = string.Empty;
                }
            }

            var (domain, _) = _domains.Resolve(drop.RemoteAddress, DateTime.UtcNow);
            Interlocked.Increment(ref _dropCounter);

            Write(new AuditEvent
            {
                TimeUtc = drop.TimeUtc,
                Kind = AuditEventKind.Blocked,

                // 拦截事件里没有 PID（WFP 只给程序身份），这里如实留 0。
                ProcessId = 0,
                ProcessPath = drop.ProcessPath,
                RemoteAddress = drop.RemoteAddress,
                RemotePort = drop.RemotePort,
                Protocol = drop.Protocol,
                FilterId = drop.FilterId,
                RuleName = ruleName,
                Direction = direction,
                Domain = domain,
            });
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
    }

    /// <summary>
    /// 刷新"本工具自己的过滤器 ID"。
    /// 失败时保留上一次的结果 —— 不要因为一次读取失败就永久停止记录拦截事件。
    /// </summary>
    private void RefreshOurFilterIds()
    {
        try
        {
            // 6.7.1：必须是“所有自有过滤器”与“有规则名的过滤器”的并集。
            // 严格模式 stop-all、反扫描临时封禁没有规则名，但也必须记录拦截事件。
            var attribution = RuleEngine.GetFilterAttribution();
            var namedIds = attribution
                .Where(pair => !string.IsNullOrWhiteSpace(pair.Value.RuleName))
                .Select(pair => pair.Key);
            var ids = AuditFilterSet.Union(RuleEngine.GetOurFilterIds(), namedIds);

            lock (_filterIdGate)
            {
                _ourFilterIds = ids;
                _filterAttribution = attribution;
            }
        }
        catch (Exception ex)
        {
            // 从没成功过时 _ourFilterIds 为 null → 拦截事件一律不记（宁可少记，也不要不准）。
            LocalLog.Warning("[WAG-AUDIT-047] Failed to refresh filter IDs; block events may not be recorded this round.", ex);
        }
    }

    /// <summary>
    /// 按当前设置清理审计记录：
    ///   - 1/3/7/30 天：删除早于截止时间的记录；
    ///   - 0（直到 5000 条上限）：不按时间删除，只保留最近 5000 条。
    /// </summary>
    private int PruneAuditHistory()
    {
        if (_retentionDays <= 0)
        {
            return _history.PruneAuditToLimit(AppConstants.AuditDisplayLimit);
        }

        return _history.PruneAudit(DateTime.UtcNow.AddDays(-_retentionDays));
    }

    private string DescribeRetention()
        => _retentionDays <= 0
            ? $"keep latest {AppConstants.AuditDisplayLimit} rows"
            : $"retention {_retentionDays} days";

    private void Write(AuditEvent auditEvent)
    {
        lock (_writeGate)
        {
            _history.AppendAudit(auditEvent);
            Interlocked.Increment(ref _eventsWritten);
        }
    }

    private int _eventsWritten;
    private int _dropCounter;
}
