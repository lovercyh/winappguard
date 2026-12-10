using System.Net;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.Ids;
using WinAppGuard.Core.Diagnostics.Ioc;

namespace WinAppGuard.Service;

/// <summary>
/// 3.7：用户态 Flow IDS 宿主（服务端）。
///
/// 只消费两个已有 ETW 会话的回调：
///   - <see cref="TrafficHost"/> 的流观察（连接 + 字节，只有元数据）；
///   - <see cref="DnsHost"/> 的 DNS 观察。
/// 不新开 ETW 会话；IDS 关闭时把回调摘掉，保持 3.6 的开销。
///
/// 规则分析在 <see cref="IdsAnalyzer"/>（纯内存、可离线测试）；这里负责：
///   - 启停与设置持久化；
///   - 每 5 秒评估一次；
///   - 告警落盘、确认状态、抑制表；
///   - 给 IPC 提供快照。
///
/// 边界：只检测、不阻断；告警和抑制都在本地，不上传。
/// </summary>
internal static class IdsHost
{
    private static readonly object Gate = new();

    /// <summary>内存里保留的告警条数（顺序：新 → 旧）。</summary>
    private const int MaxAlerts = 1000;

    private static IdsAnalyzer _analyzer = new();
    private static IdsAlertStore? _store;
    private static IdsState _state = new();
    private static List<IdsAlert> _alerts = new();
    private static System.Threading.Timer? _timer;
    private static bool _started;
    private static int _evaluating;
    private static int _generation;
    private static DateTime? _lastAlertUtc;
    private static Action<IdsAlert>? _alertObserver;

    /// <summary>6.6.0：事件链的 IDS 告警订阅。</summary>
    internal static Action<IdsAlert>? AlertObserved
    {
        get { lock (Gate) { return _alertObserver; } }
        set { lock (Gate) { _alertObserver = value; } }
    }

    internal static bool Enabled
    {
        get { lock (Gate) { return _state.Settings.Enabled; } }
    }

    internal static bool Collecting
    {
        get
        {
            lock (Gate)
            {
                return _started && _state.Settings.Enabled && TrafficHost.Collecting;
            }
        }
    }

    internal static void Start()
    {
        lock (Gate)
        {
            _state = IdsStateFile.Load(
                ServicePaths.IdsStateFile, out var stateError, out var stateMigrated);

            if (stateError is not null)
            {
                ServiceLog.Warning(
                    "WAG-IDS-004",
                    $"Failed to load IDS state; defaults are used: {stateError}");
            }

            _store = new IdsAlertStore(
                ServicePaths.IdsDirectory, _state.Settings.RetentionDays);
            _analyzer.Clear();

            if (stateMigrated)
            {
                try
                {
                    IdsStateFile.Save(ServicePaths.IdsStateFile, _state);
                    ServiceLog.Operation(
                        "WAG-IDS-011",
                        "IDS state migrated to the schema envelope.");
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning(
                        "WAG-IDS-004",
                        "IDS state was read from the legacy format but could not be rewritten.",
                        ex);
                }
            }

            try
            {
                _alerts = _store.LoadRecent(_state.Settings.RetentionDays, MaxAlerts);
            }
            catch (Exception ex)
            {
                // 告警文件读不了不能让服务起不来；先空着，后续写入会重试。
                _alerts = new List<IdsAlert>();
                ServiceLog.Warning("WAG-IDS-004", "Failed to load IDS alerts.", ex);
            }

            _started = true;
            _lastAlertUtc = _alerts.Count > 0 ? _alerts[0].TimeUtc : null;

            var removed = _store.Prune(_state.Settings.RetentionDays);

            if (removed > 0)
            {
                ServiceLog.Operation(
                    "WAG-IDS-009",
                    $"IDS alert retention pruned {removed} record(s) (retention={_state.Settings.RetentionDays}d).");
            }

            // 把上次运行遗留、已经不存在于告警里的确认状态清掉，避免状态文件无限增长。
            var ids = _alerts.Select(alert => alert.Id).ToHashSet(StringComparer.Ordinal);

            foreach (var key in _state.AlertStatuses.Keys.Where(key => !ids.Contains(key)).ToList())
            {
                _state.AlertStatuses.Remove(key);
            }
        }

        ApplyCapture();
        LoadIocLibrary();

        lock (Gate)
        {
            _timer ??= new System.Threading.Timer(
                _ => Tick(),
                state: null,
                dueTime: TimeSpan.FromSeconds(5),
                period: TimeSpan.FromSeconds(5));
        }

        ServiceLog.Info(
            "WAG-IDS-001",
            $"IDS started (enabled={Enabled}, sensitivity={GetSettings().Sensitivity}, " +
            $"retention={GetSettings().RetentionDays}d, alerts={AlertsCount()}).");
    }

    internal static void Stop()
    {
        bool wasEnabled;

        lock (Gate)
        {
            wasEnabled = _started && _state.Settings.Enabled;
            _started = false;
            _generation++;

            _timer?.Dispose();
            _timer = null;
        }

        // 先摘回调再停 ETW：避免停机时还有事件进入分析器。
        DetachCapture();

        lock (Gate)
        {
            _alerts = new List<IdsAlert>();
            _store = null;
            _analyzer.Clear();
            ThreatFoxIocStore.Unload();
        }

        ServiceLog.Info("WAG-IDS-002", $"IDS stopped (wasEnabled={wasEnabled}).");
    }

    // ---------------- 采集回调 ----------------

    private static void OnFlow(NetworkFlowObservation observation)
    {
        _analyzer.ObserveFlow(observation);
        DnsBypassDetector.Observe(observation);
        ThreatFoxIocStore.ObserveFlow(observation);
    }

    private static void OnDns(DnsQueryRecord record)
    {
        var observation = new NetworkDnsObservation(
            record.TimeUtc,
            record.Pid,
            record.QueryName,
            record.Status ?? string.Empty,
            record.ProcessName,
            record.ProcessPath);

        _analyzer.ObserveDns(observation);
        ThreatFoxIocStore.ObserveDns(observation);
    }

    /// <summary>按当前设置挂/摘回调；只对已有 ETW 会话做 fan-out。</summary>
    private static void ApplyCapture()
    {
        bool enabled;

        lock (Gate)
        {
            enabled = _started && _state.Settings.Enabled;
        }

        if (enabled)
        {
            TrafficHost.SetFlowSink(OnFlow, capture: true);
            DnsHost.SetQuerySink(OnDns);
        }
        else
        {
            DetachCapture();
        }
    }

    private static void DetachCapture()
    {
        TrafficHost.SetFlowSink(null, capture: false);
        DnsHost.SetQuerySink(null);
    }

    // ---------------- 规则评估 ----------------

    private static void Tick()
    {
        // 评估可能超过 5 秒（进程路径解析、抑制匹配）；重叠时直接跳过这一轮。
        if (Interlocked.CompareExchange(ref _evaluating, 1, 0) != 0)
        {
            return;
        }

        try
        {
            TickCore();
        }
        finally
        {
            Interlocked.Exchange(ref _evaluating, 0);
        }
    }

    private static void TickCore()
    {
        IdsSettings settings;
        List<IdsSuppression> suppressions;
        int generation;

        lock (Gate)
        {
            if (!_started || !_state.Settings.Enabled)
            {
                return;
            }

            settings = CloneSettings(_state.Settings);
            suppressions = _state.Suppressions
                .Select(CloneSuppression)
                .ToList();
            generation = _generation;
        }

        List<IdsAlert> raised;

        try
        {
            raised = _analyzer.Evaluate(DateTime.UtcNow, settings, suppressions);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-IDS-005", "IDS rule evaluation failed.", ex);
            raised = new List<IdsAlert>();
        }

        if (settings.IocRule)
        {
            foreach (var hit in ThreatFoxIocStore.Drain())
            {
                var alert = ToIocAlert(hit);

                if (IsSuppressed(alert, suppressions, DateTime.UtcNow))
                {
                    continue;
                }

                raised.Add(alert);
            }
        }

        // 6.0.4：已信任的局域网设备不进入 IDS。
        raised.RemoveAll(IsTrustedAlert);

        if (raised.Count == 0)
        {
            return;
        }

        lock (Gate)
        {
            if (!_started || !_state.Settings.Enabled || generation != _generation)
            {
                return;
            }

            foreach (var alert in raised)
            {
                try
                {
                    _store?.Append(alert);
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning(
                        "WAG-IDS-003",
                        $"Failed to append IDS alert {alert.RuleId}/{alert.Id} to disk.",
                        ex);
                }

                _alerts.Insert(0, alert);
                _state.AlertStatuses[alert.Id] = "new";
                _lastAlertUtc = alert.TimeUtc;

                ServiceLog.Operation(
                    "WAG-IDS-010",
                    $"IDS alert: rule={alert.RuleId}, severity={alert.Severity}, " +
                    $"pid={alert.Pid}, process={alert.ProcessName}, target={alert.Target}, " +
                    $"evidence={alert.Evidence}.");
            }

            if (_alerts.Count > MaxAlerts)
            {
                var excess = _alerts.Count - MaxAlerts;

                for (var i = MaxAlerts; i < _alerts.Count; i++)
                {
                    _state.AlertStatuses.Remove(_alerts[i].Id);
                }

                _alerts.RemoveRange(MaxAlerts, excess);
            }
        }

        Action<IdsAlert>? observer;

        lock (Gate)
        {
            observer = _alertObserver;
        }

        if (observer is not null)
        {
            foreach (var alert in raised)
            {
                try
                {
                    observer(alert);
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning("WAG-IDS-012", "Incident IDS observer failed.", ex);
                }
            }
        }

        PersistState();
    }

    // ---------------- IPC ----------------

    internal static QueryView QueryAlerts(ServiceRequest request)
    {
        List<IdsAlertDto> alerts;
        List<IdsSuppressionDto> suppressions;
        IdsSettingsDto settings;
        IdsStatusDto status;

        lock (Gate)
        {
            alerts = _alerts
                .Where(alert => !IsTrustedAlert(alert))
                .Select(ToDto)
                .ToList();

            suppressions = _state.Suppressions
                .Select(ToDto)
                .ToList();

            settings = ToDto(_state.Settings);
            status = BuildStatusLocked();
        }

        return new QueryView
        {
            Ok = true,
            IdsAlerts = alerts,
            IdsSuppressions = suppressions,
            IdsSettings = settings,
            IdsStatus = status,
        };
    }

    internal static QueryView Configure(ServiceRequest request)
    {
        var dto = request.IdsSettings;

        if (dto is null)
        {
            return Error(request, "缺少 IDS 设置。");
        }

        int retentionDays;
        bool iocReload;
        bool iocEnabled;

        lock (Gate)
        {
            var settings = _state.Settings;
            settings.Enabled = dto.Enabled;
            settings.Sensitivity = string.Equals(
                dto.Sensitivity, "conservative", StringComparison.OrdinalIgnoreCase)
                ? "conservative"
                : "standard";
            settings.RetentionDays = Math.Clamp(dto.RetentionDays, 1, 365);
            settings.BeaconingRule = dto.BeaconingRule;
            settings.ScanRule = dto.ScanRule;
            settings.LateralRule = dto.LateralRule;
            settings.DnsRule = dto.DnsRule;

            var iocConfidence = ThreatFoxIocStore.NormalizeConfidence(dto.IocMinConfidence);
            iocReload = settings.IocRule != dto.IocRule
                || settings.IocMinConfidence != iocConfidence;

            settings.IocRule = dto.IocRule;
            settings.IocMinConfidence = iocConfidence;
            iocEnabled = dto.IocRule;
            retentionDays = settings.RetentionDays;

            if (request.IdsRemoveSuppressionIds is { Count: > 0 } removeIds)
            {
                var set = removeIds.ToHashSet(StringComparer.Ordinal);
                _state.Suppressions.RemoveAll(item => set.Contains(item.Id));
            }

            _generation++;

            if (!settings.Enabled)
            {
                _analyzer.Clear();
            }
        }

        PersistState();
        ApplyCapture();
        PruneToRetention(retentionDays);

        if (iocReload || (iocEnabled && !ThreatFoxIocStore.Snapshot().Loaded))
        {
            LoadIocLibrary();
        }

        ServiceLog.Operation(
            "WAG-IDS-007",
            $"IDS configured: enabled={Enabled}, sensitivity={GetSettings().Sensitivity}, " +
            $"retention={GetSettings().RetentionDays}d, " +
            $"rules=beacon:{GetSettings().BeaconingRule}/scan:{GetSettings().ScanRule}/" +
            $"lateral:{GetSettings().LateralRule}/dns:{GetSettings().DnsRule}/" +
            $"ioc:{GetSettings().IocRule}@{GetSettings().IocMinConfidence}.");

        return new QueryView
        {
            Ok = true,
            IdsSettings = GetSettings(),
            IdsSuppressions = GetSuppressions(),
            IdsStatus = GetStatus(),
        };
    }

    internal static QueryView Ack(ServiceRequest request)
    {
        var id = request.IdsAlertId;

        if (string.IsNullOrWhiteSpace(id))
        {
            return Error(request, "缺少告警 id。");
        }

        lock (Gate)
        {
            var alert = _alerts.FirstOrDefault(item => string.Equals(item.Id, id, StringComparison.Ordinal));

            if (alert is null)
            {
                return Error(request, "告警不存在或已被清空。");
            }

            _state.AlertStatuses[id] = "ack";
            alert.Status = "ack";
        }

        PersistState();

        return new QueryView
        {
            Ok = true,
            IdsStatus = GetStatus(),
        };
    }

    /// <summary>5.8：把当前所有未读 IDS 告警一次性标记为已读。</summary>
    internal static QueryView Block(ServiceRequest request)
    {
        var id = request.IdsAlertId;

        if (string.IsNullOrWhiteSpace(id))
        {
            return Error(request, "缺少告警 id。");
        }

        IdsAlert? alert;

        lock (Gate)
        {
            alert = _alerts.FirstOrDefault(item => string.Equals(item.Id, id, StringComparison.Ordinal));
        }

        if (alert is null)
        {
            return Error(request, "告警不存在或已被清空。");
        }

        var minutes = Math.Clamp(request.IdsBlockMinutes, 1, 60);
        var targets = new List<(string Kind, string Target)>();
        var failure = string.Empty;
        var endpoint = ResolveEndpoint(alert);

        switch (endpoint.Kind)
        {
            case "ip-port" when !string.IsNullOrWhiteSpace(endpoint.Address) && endpoint.Port > 0:
                targets.Add((
                    "ip-port",
                    string.IsNullOrWhiteSpace(alert.Protocol)
                        ? $"{endpoint.Address}|{endpoint.Port}"
                        : $"{endpoint.Address}|{endpoint.Port}|{alert.Protocol}"));
                break;

            case "ip" when !string.IsNullOrWhiteSpace(endpoint.Address):
                targets.Add(("ip", endpoint.Address!));
                break;

            case "domain":
            {
                var domain = string.IsNullOrWhiteSpace(endpoint.Address)
                    ? alert.Target
                    : endpoint.Address!;

                try
                {
                    // DNS 查询可能被坏 DNS / 断网拖住。放到线程池并限时，
                    // 超时后明确告诉用户“仅拦截已解析 IP”。
                    var lookup = Task.Run(() => Dns.GetHostAddresses(domain));
                    var addresses = lookup.WaitAsync(TimeSpan.FromSeconds(3))
                        .GetAwaiter()
                        .GetResult();

                    foreach (var address in addresses
                                 .Where(address => !IPAddress.IsLoopback(address))
                                 .Take(8))
                    {
                        targets.Add(("ip", address.ToString()));
                    }
                }
                catch (TimeoutException)
                {
                    failure = "域名解析超时：仅拦截已解析 IP，或改用「拦截此程序」。";
                }
                catch (Exception ex)
                {
                    failure = $"域名解析失败：{ex.Message}";
                }

                break;
            }
        }

        if (targets.Count == 0)
        {
            return Error(
                request,
                failure.Length > 0
                    ? failure
                    : "这条告警没有可拦截的远端目标，请选择「拦截此程序」。");
        }

        var affected = 0;

        foreach (var target in targets)
        {
            var response = NetworkBlockHost.Add(
                request,
                target.Kind,
                target.Target,
                minutes,
                alert.Id,
                alert.RuleName);

            if (response.Ok)
            {
                affected++;
            }
            else
            {
                failure = response.Error ?? failure;
            }
        }

        if (affected == 0)
        {
            return Error(request, failure.Length > 0 ? failure : "拦截失败。");
        }

        lock (Gate)
        {
            _state.AlertStatuses[alert.Id] = "blocked";
            alert.Status = "blocked";
        }

        PersistState();

        ServiceLog.Operation(
            "WAG-IDS-013",
            $"IDS remote block: alert={alert.Id}, targets={affected}, minutes={minutes}.");

        return new QueryView
        {
            Ok = true,
            Affected = affected,
            IdsStatus = GetStatus(),
        };
    }

    internal static QueryView AckAll(ServiceRequest request)
    {
        var changed = 0;

        lock (Gate)
        {
            foreach (var alert in _alerts)
            {
                if (!string.Equals(alert.Status, "new", StringComparison.Ordinal))
                {
                    continue;
                }

                alert.Status = "ack";
                _state.AlertStatuses[alert.Id] = "ack";
                changed++;
            }
        }

        PersistState();

        return new QueryView
        {
            Ok = true,
            Affected = changed,
            IdsStatus = GetStatus(),
        };
    }

    internal static QueryView Suppress(ServiceRequest request)
    {
        var dto = request.IdsSuppression;

        if (dto is null)
        {
            return Error(request, "缺少抑制内容。");
        }

        if (request.IdsRemoveSuppression)
        {
            if (string.IsNullOrWhiteSpace(dto.Id))
            {
                return Error(request, "缺少抑制 id。");
            }

            int removed;

            lock (Gate)
            {
                removed = _state.Suppressions.RemoveAll(
                    item => string.Equals(item.Id, dto.Id, StringComparison.Ordinal));
            }

            if (removed == 0)
            {
                return Error(request, "抑制不存在。");
            }

            PersistState();

            ServiceLog.Operation(
                "WAG-IDS-008",
                $"IDS suppression removed: {dto.Id}.");

            return new QueryView
            {
                Ok = true,
                Affected = removed,
                IdsSuppressions = GetSuppressions(),
            };
        }

        var suppression = new IdsSuppression
        {
            Id = string.IsNullOrWhiteSpace(dto.Id) ? Guid.NewGuid().ToString("N") : dto.Id,
            RuleId = string.IsNullOrWhiteSpace(dto.RuleId) ? "*" : dto.RuleId.Trim(),
            ProcessPath = string.IsNullOrWhiteSpace(dto.ProcessPath) ? null : dto.ProcessPath.Trim(),
            ProcessName = string.IsNullOrWhiteSpace(dto.ProcessName) ? null : dto.ProcessName.Trim(),
            Target = string.IsNullOrWhiteSpace(dto.Target) ? null : dto.Target.Trim(),
            UntilUtc = dto.UntilUtc,
        };

        lock (Gate)
        {
            _state.Suppressions.Add(suppression);
        }

        PersistState();

        ServiceLog.Operation(
            "WAG-IDS-008",
            $"IDS suppression added: id={suppression.Id}, rule={suppression.RuleId}, " +
            $"process={suppression.ProcessPath ?? suppression.ProcessName ?? "*"}, " +
            $"target={suppression.Target ?? "*"}, until={suppression.UntilUtc?.ToString("O") ?? "never"}.");

        return new QueryView
        {
            Ok = true,
            Affected = 1,
            IdsSuppressions = GetSuppressions(),
        };
    }

    internal static QueryView Clear(ServiceRequest request)
    {
        int cleared;

        lock (Gate)
        {
            cleared = _alerts.Count;
            _generation++;
            _store?.Clear();
            _alerts = new List<IdsAlert>();
            _state.AlertStatuses.Clear();
            _lastAlertUtc = null;
        }

        PersistState();

        ServiceLog.Operation("WAG-IDS-006", $"IDS alerts cleared ({cleared} in memory).");

        return new QueryView
        {
            Ok = true,
            Affected = cleared,
            IdsStatus = GetStatus(),
        };
    }

    private static void PruneToRetention(int retentionDays)
    {
        IdsAlertStore? store;

        lock (Gate)
        {
            store = _store;
        }

        if (store is null)
        {
            return;
        }

        int removed;

        try
        {
            removed = store.Prune(retentionDays);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-IDS-004", "Failed to prune IDS alerts.", ex);
            return;
        }

        if (removed <= 0)
        {
            return;
        }

        lock (Gate)
        {
            _alerts = store.LoadRecent(retentionDays, MaxAlerts);
            _lastAlertUtc = _alerts.Count > 0 ? _alerts[0].TimeUtc : null;

            var ids = _alerts.Select(alert => alert.Id).ToHashSet(StringComparer.Ordinal);

            foreach (var key in _state.AlertStatuses.Keys.Where(key => !ids.Contains(key)).ToList())
            {
                _state.AlertStatuses.Remove(key);
            }
        }

        PersistState();

        ServiceLog.Operation(
            "WAG-IDS-009",
            $"IDS alert retention applied on configure ({removed} removed, retention={retentionDays}d).");
    }

    // ---------------- 状态 / DTO ----------------

    internal static IdsStatusDto GetStatus()
    {
        lock (Gate)
        {
            return BuildStatusLocked();
        }
    }

    private static void LoadIocLibrary()
    {
        bool enabled;
        int minConfidence;

        lock (Gate)
        {
            enabled = _state.Settings.IocRule;
            minConfidence = _state.Settings.IocMinConfidence;
        }

        if (!enabled)
        {
            ThreatFoxIocStore.Unload();
            return;
        }

        var path = ServicePaths.ThreatFoxCsvFile;

        _ = Task.Run(() =>
        {
            try
            {
                if (!ThreatFoxIocStore.Load(path, minConfidence))
                {
                    ServiceLog.Warning(
                        "WAG-IDS-012",
                        $"ThreatFox IOC data was not loaded: {ThreatFoxIocStore.Snapshot().LastError}");
                }
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-IDS-012", "Failed to load ThreatFox IOC data.", ex);
            }
        });
    }

    private static IdsAlert ToIocAlert(IocHit hit)
    {
        var identity = ProcessResolver.Resolve(hit.Pid);
        var isIp = hit.Kind == "ip";
        string? remoteAddress = null;
        var remotePort = 0;

        if (isIp)
        {
            var colon = hit.Target.LastIndexOf(':');

            if (colon > 0)
            {
                remoteAddress = hit.Target[..colon];

                if (int.TryParse(hit.Target[(colon + 1)..], out var parsedPort))
                {
                    remotePort = parsedPort;
                }
            }
            else
            {
                remoteAddress = hit.Target;
            }
        }

        return new IdsAlert
        {
            TimeUtc = hit.TimeUtc,
            Severity = hit.Confidence >= 90
                ? IdsSeverity.High
                : hit.Confidence >= 75
                    ? IdsSeverity.Medium
                    : IdsSeverity.Low,
            RuleId = isIp ? "ioc-ip" : "ioc-domain",
            RuleName = string.IsNullOrWhiteSpace(hit.Malware) ? "ThreatFox IOC" : hit.Malware,
            Pid = hit.Pid,
            ProcessName = identity.Name,
            ProcessPath = string.IsNullOrEmpty(identity.Path) ? null : identity.Path,
            Target = hit.Target,
            Evidence = $"ThreatFox: {hit.Malware} / {hit.ThreatType} / " +
                       $"confidence {hit.Confidence}% / {hit.Reference}",
            DedupKey = $"ioc|{hit.Kind}|{hit.Target}|{hit.Pid}",
            RemoteAddress = remoteAddress,
            RemotePort = remotePort,
            EndpointKind = isIp
                ? (remotePort > 0 ? "ip-port" : "ip")
                : "domain",
        };
    }

    private static bool IsTrustedAlert(IdsAlert alert)
    {
        if (LanHost.IsTrustedAddress(alert.RemoteAddress))
        {
            return true;
        }

        var target = alert.Target?.Trim() ?? string.Empty;

        if (target.Length == 0)
        {
            return false;
        }

        var colon = target.LastIndexOf(':');

        if (colon > 0 && IPAddress.TryParse(target[..colon], out var address))
        {
            return LanHost.IsTrustedAddress(address.ToString());
        }

        return IPAddress.TryParse(target, out var plain)
               && LanHost.IsTrustedAddress(plain.ToString());
    }

    private static bool IsSuppressed(
        IdsAlert alert,
        IReadOnlyList<IdsSuppression> suppressions,
        DateTime now)
    {
        foreach (var suppression in suppressions)
        {
            if (suppression.UntilUtc is { } until && until <= now)
            {
                continue;
            }

            if (!string.Equals(suppression.RuleId, "*", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(suppression.RuleId, alert.RuleId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(suppression.ProcessPath)
                && !string.Equals(suppression.ProcessPath, alert.ProcessPath, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(suppression.ProcessName)
                && !string.Equals(suppression.ProcessName, alert.ProcessName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(suppression.Target)
                && !string.Equals(suppression.Target, alert.Target, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            return true;
        }

        return false;
    }

    private static IdsStatusDto BuildStatusLocked()
    {
        var ioc = ThreatFoxIocStore.Snapshot();
        var visible = _alerts.Where(alert => !IsTrustedAlert(alert)).ToList();

        return new IdsStatusDto
        {
            Enabled = _state.Settings.Enabled,
            Collecting = _started && _state.Settings.Enabled && TrafficHost.Collecting,
            Sensitivity = _state.Settings.Sensitivity,
            FlowCount = _analyzer.FlowCount,
            EventsSeen = _analyzer.EventsSeen,
            EventsLost = _analyzer.EventsLost + TrafficHost.FlowParseFailures,
            AlertsNew = visible.Count(alert => AlertStatus(alert.Id) == "new"),
            AlertsTotal = visible.Count,
            LastAlertUtc = _lastAlertUtc,
            SuppressionCount = _state.Suppressions.Count,
            IocEnabled = _state.Settings.IocRule,
            IocLoaded = ioc.Loaded,
            IocCount = ioc.TotalCount,
            IocMinConfidence = ioc.MinConfidence,
            IocSourceUtc = ioc.SourceUtc,
            IocMatches = ioc.MatchCount,
            IocLastError = ioc.LastError,
        };
    }

    private static IdsSettingsDto GetSettings()
    {
        lock (Gate)
        {
            return ToDto(_state.Settings);
        }
    }

    private static List<IdsSuppressionDto> GetSuppressions()
    {
        lock (Gate)
        {
            return _state.Suppressions.Select(ToDto).ToList();
        }
    }

    private static int AlertsCount()
    {
        lock (Gate)
        {
            return _alerts.Count;
        }
    }

    private static string AlertStatus(string id)
        => _state.AlertStatuses.TryGetValue(id, out var status) ? status : "new";

    private static IdsAlertDto ToDto(IdsAlert alert)
    {
        var endpoint = ResolveEndpoint(alert);

        return new IdsAlertDto
        {
            Id = alert.Id,
            TimeUtc = alert.TimeUtc,
            Severity = alert.Severity,
            RuleId = alert.RuleId,
            RuleName = alert.RuleName,
            Pid = alert.Pid,
            ProcessName = alert.ProcessName,
            ProcessPath = alert.ProcessPath,
            Target = alert.Target,
            Evidence = alert.Evidence,
            Status = AlertStatus(alert.Id),
            RemoteAddress = endpoint.Address,
            RemotePort = endpoint.Port,
            LocalAddress = alert.LocalAddress,
            LocalPort = alert.LocalPort,
            Protocol = alert.Protocol,
            EndpointKind = endpoint.Kind,
        };
    }

    private static (string Kind, string? Address, int Port) ResolveEndpoint(IdsAlert alert)
    {
        var address = alert.RemoteAddress ?? string.Empty;
        var port = alert.RemotePort;

        if (alert.EndpointKind is "ip-port" or "ip" or "domain"
            && (address.Length > 0 || alert.EndpointKind == "domain"))
        {
            return (alert.EndpointKind, address, port);
        }

        var target = alert.Target?.Trim() ?? string.Empty;

        if (target.Length == 0
            || target.StartsWith("host:", StringComparison.OrdinalIgnoreCase)
            || target.StartsWith("port:", StringComparison.OrdinalIgnoreCase))
        {
            return ("none", null, 0);
        }

        var colon = target.LastIndexOf(':');

        if (colon > 0
            && int.TryParse(target[(colon + 1)..], out var parsedPort)
            && IPAddress.TryParse(target[..colon], out var parsedAddress))
        {
            return ("ip-port", parsedAddress.ToString(), parsedPort);
        }

        if (IPAddress.TryParse(target, out var plainAddress))
        {
            return ("ip", plainAddress.ToString(), 0);
        }

        if (target.Contains('.') && !target.Contains(' ') && !target.Contains(':'))
        {
            return ("domain", target, 0);
        }

        return ("none", null, 0);
    }

    private static IdsSuppressionDto ToDto(IdsSuppression suppression) => new()
    {
        Id = suppression.Id,
        RuleId = suppression.RuleId,
        ProcessPath = suppression.ProcessPath,
        ProcessName = suppression.ProcessName,
        Target = suppression.Target,
        UntilUtc = suppression.UntilUtc,
    };

    private static IdsSettingsDto ToDto(IdsSettings settings) => new()
    {
        Enabled = settings.Enabled,
        Sensitivity = settings.Sensitivity,
        RetentionDays = settings.RetentionDays,
        BeaconingRule = settings.BeaconingRule,
        ScanRule = settings.ScanRule,
        LateralRule = settings.LateralRule,
        DnsRule = settings.DnsRule,
        IocRule = settings.IocRule,
        IocMinConfidence = settings.IocMinConfidence,
    };

    private static IdsSettings CloneSettings(IdsSettings settings) => new()
    {
        Enabled = settings.Enabled,
        Sensitivity = settings.Sensitivity,
        RetentionDays = settings.RetentionDays,
        BeaconingRule = settings.BeaconingRule,
        ScanRule = settings.ScanRule,
        LateralRule = settings.LateralRule,
        DnsRule = settings.DnsRule,
        IocRule = settings.IocRule,
        IocMinConfidence = settings.IocMinConfidence,
    };

    private static IdsSuppression CloneSuppression(IdsSuppression suppression) => new()
    {
        Id = suppression.Id,
        RuleId = suppression.RuleId,
        ProcessPath = suppression.ProcessPath,
        ProcessName = suppression.ProcessName,
        Target = suppression.Target,
        UntilUtc = suppression.UntilUtc,
    };

    private static void PersistState()
    {
        IdsState snapshot;

        lock (Gate)
        {
            snapshot = new IdsState
            {
                Settings = CloneSettings(_state.Settings),
                Suppressions = _state.Suppressions.Select(CloneSuppression).ToList(),
                AlertStatuses = new Dictionary<string, string>(
                    _state.AlertStatuses, StringComparer.Ordinal),
            };
        }

        try
        {
            IdsStateFile.Save(ServicePaths.IdsStateFile, snapshot);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-IDS-004", "Failed to save IDS state.", ex);
        }
    }

    private static QueryView Error(ServiceRequest request, string message) => new()
    {
        Ok = false,
        Error = message,
    };
}
