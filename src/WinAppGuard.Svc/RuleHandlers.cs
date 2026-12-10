using System.Diagnostics;
using System.Text.Json;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Wfp;
using WinAppGuard.Models;

namespace WinAppGuard.Service;

/// <summary>
/// 规则命令的处理（3.0-b）。
///
/// 所有写操作都走 <see cref="RuleEngine"/>，因此受保护进程、路径校验等安全闸
/// 一条都不会被绕过 —— 与 2.x 界面直接调用时是**同一套**校验。
/// </summary>
internal sealed class RuleHandlers
{
    private readonly RuleGroupStore _groups = new(ServicePaths.RuleGroupsFile);
    private readonly RuleSnapshotCache _cache = new();

    // 5.12：权威规则副本常驻内存，巡检不再每 10 秒读磁盘。
    private IReadOnlyList<RuleDto>? _authoritativeRules;
    private readonly object _authoritativeGate = new();

    /// <summary>本次服务运行以来自动重建的规则条数。</summary>
    private int _tamperRebuilt;

    /// <summary>最近一次检测到外部删除的时间（UTC）。</summary>
    private DateTime? _lastTamperUtc;

    /// <summary>服务启动以来自动解除的到期规则总数。</summary>
    private int _expiredPurged;

    /// <summary>最近一次自动解除的程序路径。</summary>
    private List<string> _lastPurgedPrograms = new();

    internal int TamperRebuiltCount
    {
        get { lock (Gate) { return _tamperRebuilt; } }
    }

    internal DateTime? LastTamperUtc
    {
        get { lock (Gate) { return _lastTamperUtc; } }
    }

    internal int ExpiredPurgedCount
    {
        get { lock (Gate) { return _expiredPurged; } }
    }

    internal List<string> LastPurgedPrograms
    {
        get { lock (Gate) { return _lastPurgedPrograms.ToList(); } }
    }

    /// <summary>5.10：规则快照 revision；任何规则变化后单调递增。</summary>
    internal long RuleRevision => _cache.Revision;

    internal string RuleRevisionEpoch => _cache.Epoch;

    internal IReadOnlyList<FirewallRuleItem> GetRuleSnapshot()
        => _cache.Get(RuleEngine.GetRules);

    /// <summary>
    /// WFP / 规则文件都不是线程安全的：管道每个连接一个线程，必须串行化。
    /// 规则操作本身只有几毫秒，串行不会影响体验。
    /// </summary>
    internal static readonly object Gate = new();

    internal ResponsePayload Handle(ServiceRequest request)
    {
        lock (Gate)
        {
            var isWrite = request.Command.StartsWith("write.", StringComparison.OrdinalIgnoreCase);

            // 5.12：先清掉旧缓存（不推进 revision），让 SaveSnapshotNow 能从 WFP 读到本次写入后的结果；
            // 成功后再只推进 revision，避免丢掉刚刷新过的快照。
            if (isWrite)
            {
                _cache.Invalidate(bumpRevision: false);
            }

            var response = HandleCore(request);

            if (isWrite && response.Ok)
            {
                _cache.BumpRevision();
            }

            return response;
        }
    }

    private ResponsePayload HandleCore(ServiceRequest request)
    {
        try
        {
            return request.Command switch
            {
                ServiceProtocol.Commands.ListRules => List(request),
                ServiceProtocol.Commands.FilterMap => FilterMap(request),
                ServiceProtocol.Commands.AllowTargets => AllowTargets(request),

                ServiceProtocol.Commands.AddProgramRule => AddProgram(request),
                ServiceProtocol.Commands.AddIpRule => AddIp(request),
                ServiceProtocol.Commands.DeleteRule => Delete(request),
                ServiceProtocol.Commands.DeleteRulesForProgram => DeleteForProgram(request),
                ServiceProtocol.Commands.DeleteRulesForGroup => DeleteForGroup(request),
                ServiceProtocol.Commands.ClearBlocklist => Clear(request, FirewallAction.Block),
                ServiceProtocol.Commands.ClearWhitelist => Clear(request, FirewallAction.Allow),
                ServiceProtocol.Commands.ClearAllRules => ClearAll(request),
                ServiceProtocol.Commands.SetGroup => SetGroup(request),
                ServiceProtocol.Commands.ImportRules => Import(request),
                ServiceProtocol.Commands.PurgeExpiredRules => PurgeExpired(request),
                ServiceProtocol.Commands.ImportGroups => ImportGroups(request),

                ServiceProtocol.Commands.StrictEnable => Strict(request, enable: true),
                ServiceProtocol.Commands.StrictDisable => Strict(request, enable: false),
                ServiceProtocol.Commands.StrictRefresh => StrictRefresh(request),
                ServiceProtocol.Commands.StrictRecoverLegacy => StrictRecoverLegacy(request),
                ServiceProtocol.Commands.StrictLockdown => StrictLockdown(request),

                ServiceProtocol.Commands.AuditConfigure => AuditConfigure(request),
                ServiceProtocol.Commands.AuditClear => AuditClear(request),

                _ => Fail(request, $"不支持的命令：{request.Command}"),
            };
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-RULE-900", $"Rule command {request.Command} failed.", ex);
            return Fail(request, ex.Message);
        }
    }

    private AllowTargetsView AllowTargets(ServiceRequest request)
    {
        // 界面不再自己枚举防火墙规则：这里把两类信息一次读齐。
        var ours = RuleEngine.GetAllowRulePrograms();
        var targets = FirewallManager.GetOutboundAllowTargets();

        return new AllowTargetsView
        {
            Ok = true,
            Programs = ours.ToList(),
            OtherPrograms = targets.OtherSoftwareAllowRulePrograms.ToList(),
            ProgramlessRuleCount = targets.ProgramlessAllowRuleCount,
        };
    }

    private StatusView Strict(ServiceRequest request, bool enable)
    {
        if (!enable)
        {
            // 手动关闭严格模式 = 提前结束临时锁网；不清掉到期时间，
            // 到点还会再执行一次撤销，日志会误导排障的人。
            LockdownHost.Cancel(
                "WAG-STRICT-007",
                "Timed lockdown cancelled by an explicit strict-mode disable.");
        }

        var result = enable ? StrictModeHost.Enable() : StrictModeHost.Disable();

        return new StatusView
        {
            Ok = result.Success,
            Error = result.Success ? null : result.Message,
            Message = result.Message,
            Status = ControlServer.BuildStatus(),
        };
    }

    private StatusView StrictRefresh(ServiceRequest request)
    {
        var result = StrictModeHost.RefreshIfEnabled();

        return new StatusView
        {
            Ok = result?.Success ?? true,
            Error = result is { Success: false } ? result.Message : null,
            Message = result?.Message,
            Status = ControlServer.BuildStatus(),
        };
    }

    private StatusView StrictLockdown(ServiceRequest request)
    {
        var result = LockdownHost.Enable(request.LockdownSeconds ?? 0);

        return new StatusView
        {
            Ok = result.Success,
            Error = result.Success ? null : result.Message,
            Message = result.Message,
            Status = ControlServer.BuildStatus(),
        };
    }

    /// <summary>
    /// 3.5：临时锁网到期检查。由 <see cref="ControlServer"/> 的定时器调用。
    ///
    /// 必须拿规则锁再动 WFP：到期撤销和用户的规则写入不能同时发生。
    /// 撤销失败时重新挂 5 秒 —— 宁可晚一点恢复，也不能留下永久断网。
    /// </summary>
    internal void ExpireLockdownIfDue()
    {
        lock (Gate)
        {
            if (!LockdownHost.TryExpireIfDue(out var expiresUtc))
            {
                return;
            }

            if (!StrictModeHost.IsEnabled)
            {
                // 会话已经不在了（例如被外部/其它路径撤销）：网络本来就恢复了，
                // 不能再 RetryLater，否则倒计时会永远续命。
                ServiceLog.Info(
                    "WAG-STRICT-008",
                    $"Timed lockdown expired at {expiresUtc:O}; the session was already inactive.");
                return;
            }

            var result = StrictModeHost.Disable();

            if (result.Success)
            {
                _cache.Invalidate();
                ServiceLog.Operation(
                    "WAG-STRICT-008",
                    $"Timed lockdown expired at {expiresUtc:O}; network access restored.");
            }
            else
            {
                LockdownHost.RetryLater(TimeSpan.FromSeconds(5));
            }
        }
    }

    private WriteResult StrictRecoverLegacy(ServiceRequest request)
    {
        var settingsPath = request.Value?.Trim() ?? string.Empty;

        if (settingsPath.Length == 0)
        {
            return Fail(request, "没有提供设置文件路径。");
        }

        var result = StrictModeHost.RecoverLegacy(settingsPath);

        return new WriteResult
        {
            Ok = true,
            Message = result.Message,
            Affected = result.WasLeftOn ? 1 : 0,
        };
    }

    private StatusView AuditConfigure(ServiceRequest request)
    {
        var settings = AuditHost.Snapshot();

        if (request.AuditEnabled is { } enabled)
        {
            settings.Enabled = enabled;
        }

        if (request.AuditDomainLookup is { } lookup)
        {
            settings.DomainLookup = lookup;
        }

        if (request.AuditRetentionDays is { } days)
        {
            settings.RetentionDays = days;
        }

        if (request.DnsRetentionDays is { } dnsDays)
        {
            settings.DnsRetentionDays = dnsDays;
        }

        var applied = AuditHost.Apply(settings);
        var retentionText = applied.RetentionDays <= 0
            ? $"latest {AppConstants.AuditDisplayLimit} rows"
            : $"{applied.RetentionDays} days";
        var dnsRetentionText = applied.DnsRetentionDays <= 0
            ? $"latest {AppConstants.DnsHistoryLimit} rows"
            : $"{applied.DnsRetentionDays} days";

        ServiceLog.Operation(
            "WAG-AUDIT-011",
            $"Settings updated (audit enabled={applied.Enabled}, record retention={retentionText}, dns retention={dnsRetentionText}, domainLookup={applied.DomainLookup}).");

        return new StatusView
        {
            Ok = true,
            Message = "记录设置已更新。",
            Status = ControlServer.BuildStatus(),
        };
    }

    private StatusView AuditClear(ServiceRequest request)
    {
        var deleted = AuditHost.Clear();

        return new StatusView
        {
            Ok = true,
            Affected = deleted,
            Status = ControlServer.BuildStatus(),
        };
    }

    private void RecordPurged(IReadOnlyList<(string RuleName, string ProgramPath)> removed)
    {
        if (removed.Count == 0)
        {
            return;
        }

        _expiredPurged += removed.Count;
        _lastPurgedPrograms = removed
            .Select(item => item.ProgramPath)
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(20)
            .ToList();
    }

    /// <summary>
    /// 篡改防护（3.0-c）：拿权威副本（rules.json）和实际过滤器比对。
    ///
    /// 规则被外部删除（刮掉过滤器、重建子层、第三方工具清理等）时：
    ///   - 子层缺失 → 先重建子层；
    ///   - 快照里有、实际没有的规则 → 按快照重建（跳过已到期的）；
    ///   - 记录次数与时间，界面探测到后弹托盘提示。
    ///
    /// 服务自己的删除会先更新快照（在同一个锁里），不会误报。
    /// </summary>
    internal void CheckTamper()
    {
        var watch = Stopwatch.StartNew();

        try
        {
            var expected = GetAuthoritativeRules();

            if (expected.Count == 0)
            {
                return;
            }

            // 5.12：读 WFP 与 diff 都在锁外完成；只有真正需要重建时才进锁。
            var sublayerPresent = true;

            try
            {
                using var probe = WfpEngine.Open();
                probe.ReadSublayer();
            }
            catch (Exception)
            {
                sublayerPresent = false;
            }

            // 捕获读 WFP 之前的规则 revision：如果期间服务自己写过规则，
            // 本次结果就作废，下一轮再看，避免误删刚加上的规则。
            var revision = RuleRevision;
            List<FirewallRuleItem> actual;

            try
            {
                actual = RuleEngine.GetRules();
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-RULE-911", "Tamper protection: failed to read the actual rules.", ex);
                return;
            }

            var names = new HashSet<string>(
                actual.Select(rule => rule.Name), StringComparer.OrdinalIgnoreCase);

            var missing = expected
                .Where(rule => !names.Contains(rule.Name))
                .ToList();

            if (missing.Count == 0 && sublayerPresent)
            {
                return;
            }

            lock (Gate)
            {
                if (RuleRevision != revision)
                {
                    return;
                }

                if (!sublayerPresent)
                {
                    try
                    {
                        using var probe = WfpEngine.Open();
                        probe.EnsureSublayer(persistent: true);
                        ServiceLog.Warning(
                            "WAG-RULE-910",
                            "Tamper protection: sublayer was missing and has been recreated.");
                    }
                    catch (Exception ex)
                    {
                        ServiceLog.Warning("WAG-RULE-915", "Tamper protection: failed to recreate the sublayer.", ex);
                        return;
                    }
                }

                var rebuilt = 0;

                foreach (var item in missing)
                {
                    if (TryCreateFromSnapshot(item))
                    {
                        rebuilt++;
                    }
                }

                if (rebuilt > 0)
                {
                    _cache.Invalidate();
                    _groups.Save();
                    _tamperRebuilt += rebuilt;
                    _lastTamperUtc = DateTime.UtcNow;

                    // 白名单可能被重建过：严格模式会话要跟着更新。
                    var strictResult = StrictModeHost.RefreshIfEnabled();

                    if (strictResult is { Success: false })
                    {
                        ServiceLog.Warning(
                            "WAG-STRICT-019",
                            $"Strict mode refresh failed after tamper rebuild; old session kept: {strictResult.Message}");
                    }

                    SaveSnapshotNow();
                    ServiceLog.Warning(
                        "WAG-RULE-913",
                        $"Tamper protection: {missing.Count} rules were deleted externally; {rebuilt} rebuilt.");
                }
                else if (!sublayerPresent)
                {
                    _cache.Invalidate();
                    _lastTamperUtc = DateTime.UtcNow;
                }
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-RULE-914", "Tamper protection check failed.", ex);
        }
        finally
        {
            watch.Stop();

            if (watch.ElapsedMilliseconds > 50)
            {
                ServiceLog.Warning(
                    "WAG-PERF-TAMPER",
                    $"Tamper check took {watch.ElapsedMilliseconds} ms.");
            }
        }
    }

    /// <summary>
    /// 5.12：权威规则副本。优先使用内存缓存；首次从磁盘快照加载，
    /// 之后每次规则写入都由 <see cref="SaveSnapshotNow"/> 更新。
    /// </summary>
    private IReadOnlyList<RuleDto> GetAuthoritativeRules()
    {
        var cached = Volatile.Read(ref _authoritativeRules);

        if (cached is not null)
        {
            return cached;
        }

        lock (_authoritativeGate)
        {
            cached = Volatile.Read(ref _authoritativeRules);

            if (cached is not null)
            {
                return cached;
            }

            IReadOnlyList<RuleDto> rules;

            try
            {
                var snapshot = RuleSnapshotFile.TryRead(ServicePaths.RulesSnapshotFile);
                rules = snapshot is { Rules.Count: > 0 }
                    ? snapshot.Rules
                    : BuildRuleDtos();
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-RULE-916", "Failed to load the authoritative rule snapshot.", ex);
                rules = BuildRuleDtos();
            }

            Volatile.Write(ref _authoritativeRules, rules);
            return rules;
        }
    }

    /// <summary>
    /// 到期清理（服务自己的定时器用）：失败只记日志，不打扰任何客户端。
    /// 与 IPC 命令共用同一把锁，避免和规则写入交叉。
    /// </summary>
    internal void PurgeExpiredQuietly()
    {
        lock (Gate)
        {
            try
            {
                var removed = RuleEngine.PurgeExpiredRules(
                    DateTime.UtcNow, SystemUptime.BootTimeUtc, freshLogonSession: false);

                if (removed.Count == 0)
                {
                    return;
                }

                _cache.Invalidate();
                _groups.Prune(_cache.Get(RuleEngine.GetRules).Select(rule => rule.Name));
                _groups.Save();
                SaveSnapshotNow();
                RecordPurged(removed);

                ServiceLog.Operation("WAG-RULE-920", $"Rules: expired rules purged by the service timer: {removed.Count}.");
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-RULE-921", "Failed to purge expired rules on the service timer.", ex);
            }
        }
    }

    /// <summary>
    /// 按快照创建一条规则。已到期或创建失败返回 false。
    /// 篡改防护与 DACL 迁移共用，避免两套“从快照重建”的逻辑走偏。
    /// </summary>
    private bool TryCreateFromSnapshot(RuleDto item)
    {
        try
        {
            var expiry = RuleExpiry.Parse(item.Expiry);

            if (expiry.IsExpired(
                    DateTime.UtcNow, SystemUptime.BootTimeUtc, freshLogonSession: false))
            {
                // 本来就该到期了：不重建，让正常清理逻辑处理。
                return false;
            }

            string name;

            if (string.Equals(item.Kind, "ip", StringComparison.OrdinalIgnoreCase))
            {
                name = RuleEngine.CreateIpBlockRule(item.Value);
            }
            else
            {
                var scope = RuleScope.TryParse(item.Scope, out var parsed)
                    ? parsed
                    : RuleScope.Any;

                name = string.Equals(item.Action, "allow", StringComparison.OrdinalIgnoreCase)
                    ? RuleEngine.CreateAllowRule(item.Value, expiry, scope)
                    : RuleEngine.CreateBlockRule(item.Value, expiry, scope);
            }

            if (!string.IsNullOrWhiteSpace(item.Group))
            {
                _groups.SetGroup(name, item.Group);
            }

            return true;
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-RULE-912", $"Failed to rebuild rule {item.Name} from the snapshot.", ex);
            return false;
        }
    }

    /// <summary>
    /// 3.4：把旧版本创建的 WFP 对象迁移到 owner-only DACL。
    ///
    /// 判定依据是标记文件里的所有者 SID：
    ///   - 一致 → 已迁移；
    ///   - 缺失/不同（首次升级、--reset-owner）→ 删除并按快照重建。
    ///
    /// 迁移失败时**不写标记**，并立刻让篡改防护按快照补回规则；
    /// 下次服务启动会重试。
    /// </summary>
    internal void MigrateDaclIfNeeded(string? ownerSid)
    {
        lock (Gate)
        {
            if (string.IsNullOrWhiteSpace(ownerSid))
            {
                ServiceLog.Warning(
                    "WAG-WFP-010",
                    "Owner SID is unavailable; WFP DACL migration is skipped.");
                return;
            }

            if (IsDaclMarkerCurrent(ownerSid))
            {
                return;
            }

            var snapshot = RuleSnapshotFile.TryRead(ServicePaths.RulesSnapshotFile);

            try
            {
                int deleted;

                using (var engine = WfpEngine.Open())
                {
                    // 没有权威副本时**绝不删已有规则**：删了就再也重建不回来。
                    if (snapshot is null && engine.ListOurFilters().Count > 0)
                    {
                        ServiceLog.Warning(
                            "WAG-WFP-014",
                            "No rule snapshot; WFP DACL migration skipped to avoid losing rules.");
                        return;
                    }

                    deleted = engine.DeleteAllOurFilters();
                    engine.DeleteSublayer();
                    engine.EnsureSublayer(persistent: true);
                }

                var rebuilt = 0;

                if (snapshot is not null)
                {
                    foreach (var item in snapshot.Rules)
                    {
                        if (TryCreateFromSnapshot(item))
                        {
                            rebuilt++;
                        }
                    }
                }

                _groups.Save();

                File.WriteAllText(
                    ServicePaths.WfpDaclMarkerFile,
                    DaclMarkerValue(ownerSid),
                    new System.Text.UTF8Encoding(false));

                ServiceLog.Operation(
                    "WAG-WFP-011",
                    $"WFP DACL migrated to owner-only (filters deleted {deleted}, rebuilt {rebuilt}).");
            }
            catch (Exception ex)
            {
                ServiceLog.Warning(
                    "WAG-WFP-012",
                    "WFP DACL migration failed; the next service start will retry.", ex);

                // 已经删掉的过滤器立刻按快照补回，绝不把用户留在“规则消失”的状态。
                try
                {
                    CheckTamper();
                }
                catch (Exception inner)
                {
                    ServiceLog.Warning("WAG-WFP-013", "Failed to restore rules after the DACL migration error.", inner);
                }
            }
        }
    }

    /// <summary>标记内容的版本前缀：换 SDDL 时改版本，旧标记自动触发重新迁移。</summary>
    private const string DaclMarkerVersion = "v3:";

    private static string DaclMarkerValue(string ownerSid) => DaclMarkerVersion + ownerSid;

    private static bool IsDaclMarkerCurrent(string ownerSid)
    {
        try
        {
            if (!File.Exists(ServicePaths.WfpDaclMarkerFile))
            {
                return false;
            }

            var saved = File.ReadAllText(ServicePaths.WfpDaclMarkerFile).Trim();
            return string.Equals(saved, DaclMarkerValue(ownerSid), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            return false;
        }
    }
    private RulesView List(ServiceRequest request)
    {
        var list = BuildRuleDtos();

        return new RulesView { Ok = true, Rules = list };
    }

    /// <summary>把当前规则 + 分组映射成 IPC 用的 DTO（列表与快照共用）。</summary>
    private List<RuleDto> BuildRuleDtos()
        => BuildRuleDtos(_cache.Get(RuleEngine.GetRules));

    private List<RuleDto> BuildRuleDtos(IReadOnlyList<FirewallRuleItem> rules)
    {
        return rules.Select(rule => new RuleDto
        {
            Name = rule.Name,
            Kind = string.IsNullOrEmpty(rule.IpAddress) ? "program" : "ip",
            Value = string.IsNullOrEmpty(rule.IpAddress) ? rule.ApplicationPath : rule.IpAddress,
            Action = rule.Action == FirewallAction.Block ? "block" : "allow",
            Expiry = rule.Expiry.Encode(),
            Scope = rule.Scope.Encode(),
            Group = _groups.GetGroup(rule.Name),
            Enabled = rule.Enabled,
        }).ToList();
    }

    /// <summary>
    /// 3.4：启动时只在快照**不存在**时写一份。
    ///
    /// 不能在每次启动都用“实际过滤器”覆盖快照：如果管理员在服务停止期间删掉了
    /// 过滤器，实际列表是空的，覆盖会把权威副本也清空，篡改防护就再也补不回来了。
    /// </summary>
    internal void SaveSnapshotIfMissing()
    {
        lock (Gate)
        {
            if (RuleSnapshotFile.TryRead(ServicePaths.RulesSnapshotFile) is not null)
            {
                return;
            }

            SaveSnapshotNow();
        }
    }

    /// <summary>
    /// 更新权威副本（%ProgramData%\WinAppGuard\rules.json）。
    /// 写失败只记日志：它是"离线时给用户看"的辅助数据，不能反过来让规则操作失败。
    /// </summary>
    internal void SaveSnapshotNow()
    {
        lock (Gate)
        {
            try
            {
                // 5.12：强制从 WFP 重新读取（写命令开始前缓存已被清空），
                // 同时更新内存权威副本，巡检不再依赖每 10 秒读磁盘。
                var rules = _cache.Reload(RuleEngine.GetRules);
                var dtos = BuildRuleDtos(rules);
                Volatile.Write(ref _authoritativeRules, dtos);

                RuleSnapshotFile.Write(
                    ServicePaths.RulesSnapshotFile,
                    new RuleSnapshot { Rules = dtos });
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-RULE-922", "Failed to write the rule snapshot.", ex);
            }
        }
    }

    private FilterMapView FilterMap(ServiceRequest request)
    {
        var map = RuleEngine.GetFilterIdToRuleName()
            .ToDictionary(pair => pair.Key.ToString(), pair => pair.Value);

        return new FilterMapView { Ok = true, FilterMap = map };
    }

    private WriteResult AddProgram(ServiceRequest request)
    {
        var path = request.Value?.Trim() ?? string.Empty;

        if (path.Length == 0)
        {
            return Fail(request, "没有提供程序路径。");
        }

        var action = ParseAction(request.Action, out var actionError);

        if (action is null)
        {
            return Fail(request, actionError);
        }

        var expiry = RuleExpiry.Parse(request.Expiry);

        if (!RuleScope.TryParse(request.Scope, out var scope))
        {
            return Fail(request, "作用范围格式不对。");
        }

        var name = action.Value == FirewallAction.Block
            ? RuleEngine.CreateBlockRule(path, expiry, scope)
            : RuleEngine.CreateAllowRule(path, expiry, scope);

        ApplyGroup(name, request.Group);

        // 严格模式开着时，白名单变化必须重建会话，否则新加的程序仍然上不了网。
        StrictModeChangeResult? strictResult = null;

        if (action.Value == FirewallAction.Allow)
        {
            strictResult = StrictModeHost.RefreshIfEnabled();
        }

        SaveSnapshotNow();
        IncidentHost.PublishProgramBlock(path, "user rule", removed: action.Value != FirewallAction.Block);
        ServiceLog.Operation("WAG-RULE-001", $"Rule {(action.Value == FirewallAction.Block ? "block" : "allow")}: {path} ({name}).");

        var result = new WriteResult { Ok = true, Affected = 1 };
        ApplyStrictWarning(result, strictResult);
        return result;
    }

    private WriteResult AddIp(ServiceRequest request)
    {
        var address = request.Value?.Trim() ?? string.Empty;

        if (address.Length == 0)
        {
            return Fail(request, "没有提供 IP。");
        }

        var name = RuleEngine.CreateIpBlockRule(address);
        ApplyGroup(name, request.Group);

        SaveSnapshotNow();
        ServiceLog.Operation("WAG-RULE-002", $"Rule block IP: {address} ({name}).");

        return new WriteResult { Ok = true, Affected = 1 };
    }

    private WriteResult Delete(ServiceRequest request)
    {
        var name = request.RuleName?.Trim() ?? string.Empty;

        if (name.Length == 0)
        {
            return Fail(request, "没有提供规则名。");
        }

        if (!RuleEngine.DeleteRule(name))
        {
            return Fail(request, $"没有找到规则：{name}");
        }

        _groups.SetGroup(name, string.Empty);
        _groups.Save();

        var strictResult = StrictModeHost.RefreshIfEnabled();
        SaveSnapshotNow();

        ServiceLog.Operation("WAG-RULE-003", $"Rule deleted: {name}.");

        var result = new WriteResult { Ok = true, Affected = 1 };
        ApplyStrictWarning(result, strictResult);
        return result;
    }

    private WriteResult DeleteForProgram(ServiceRequest request)
    {
        var path = request.Value?.Trim() ?? string.Empty;

        if (path.Length == 0)
        {
            return Fail(request, "没有提供程序路径。");
        }

        // 5.15：默认只删阻止规则；白名单页显式传 Action=allow 时才删允许规则。
        var action = string.IsNullOrWhiteSpace(request.Action)
                     || string.Equals(request.Action, "block", StringComparison.OrdinalIgnoreCase)
            ? FirewallAction.Block
            : string.Equals(request.Action, "allow", StringComparison.OrdinalIgnoreCase)
                ? FirewallAction.Allow
                : (FirewallAction?)null;

        if (action is null)
        {
            return Fail(request, "动作只能是 block 或 allow。");
        }

        var names = RuleDeletionPlanner.SelectRulesForProgram(
            RuleEngine.GetRules(), path, action.Value);

        if (names.Count == 0)
        {
            return Fail(
                request,
                action.Value == FirewallAction.Block
                    ? "该程序当前没有被本工具阻止。"
                    : "该程序当前不在白名单里。");
        }

        var deleted = 0;

        foreach (var name in names)
        {
            if (RuleEngine.DeleteRule(name))
            {
                deleted++;
            }
        }

        if (deleted == 0)
        {
            return Fail(request, "规则删除失败。");
        }

        _groups.Prune(RuleEngine.GetRules().Select(rule => rule.Name));
        _groups.Save();
        SaveSnapshotNow();

        StrictModeChangeResult? strictResult = null;

        if (action.Value == FirewallAction.Allow)
        {
            strictResult = StrictModeHost.RefreshIfEnabled();
        }

        ServiceLog.Operation(
            "WAG-RULE-004",
            $"Rule unblock by program: {path} ({action.Value}, {deleted} rules deleted).");

        var result = new WriteResult { Ok = true, Affected = deleted };
        ApplyStrictWarning(result, strictResult);
        return result;
    }

    private WriteResult DeleteForGroup(ServiceRequest request)
    {
        var group = request.Value?.Trim() ?? string.Empty;

        if (group.Length == 0)
        {
            return Fail(request, "没有提供分组名。");
        }

        var action = string.IsNullOrWhiteSpace(request.Action)
                     || string.Equals(request.Action, "block", StringComparison.OrdinalIgnoreCase)
            ? FirewallAction.Block
            : string.Equals(request.Action, "allow", StringComparison.OrdinalIgnoreCase)
                ? FirewallAction.Allow
                : (FirewallAction?)null;

        if (action is null)
        {
            return Fail(request, "动作只能是 block 或 allow。");
        }

        var names = RuleDeletionPlanner.SelectRulesForGroup(
            RuleEngine.GetRules(), action.Value, _groups.GetGroup, group);

        if (names.Count == 0)
        {
            return Fail(request, $"分组「{group}」下没有规则。");
        }

        var deleted = 0;

        foreach (var name in names)
        {
            if (RuleEngine.DeleteRule(name))
            {
                deleted++;
            }
        }

        if (deleted == 0)
        {
            return Fail(request, "规则删除失败。");
        }

        _groups.Prune(RuleEngine.GetRules().Select(rule => rule.Name));
        _groups.Save();
        SaveSnapshotNow();

        StrictModeChangeResult? strictResult = null;

        if (action.Value == FirewallAction.Allow)
        {
            strictResult = StrictModeHost.RefreshIfEnabled();
        }

        ServiceLog.Operation(
            "WAG-RULE-014",
            $"Rule group deleted: {group} ({action.Value}, {deleted} rules deleted).");

        var result = new WriteResult { Ok = true, Affected = deleted };
        ApplyStrictWarning(result, strictResult);
        return result;
    }

    private WriteResult Clear(ServiceRequest request, FirewallAction action)
    {
        var deleted = RuleEngine.DeleteRulesByAction(action);

        // 删掉对应规则的孤儿分组记录。
        _groups.Prune(RuleEngine.GetRules().Select(rule => rule.Name));
        _groups.Save();

        StrictModeChangeResult? strictResult = null;

        if (action == FirewallAction.Allow)
        {
            strictResult = StrictModeHost.RefreshIfEnabled();
        }

        SaveSnapshotNow();
        ServiceLog.Operation("WAG-RULE-005", $"Rules cleared ({(action == FirewallAction.Block ? "blocklist" : "allowlist")}): {deleted}.");

        var result = new WriteResult { Ok = true, Affected = deleted };
        ApplyStrictWarning(result, strictResult);
        return result;
    }

    /// <summary>CLI --unblock-all：删除本工具创建的全部规则（阻止 + 允许 + IP）。</summary>
    private WriteResult ClearAll(ServiceRequest request)
    {
        var deleted = RuleEngine.DeleteAllRules();

        _groups.Prune(RuleEngine.GetRules().Select(rule => rule.Name));
        _groups.Save();

        // 白名单可能被一起删掉；严格模式会话要重建。
        var strictResult = StrictModeHost.RefreshIfEnabled();

        SaveSnapshotNow();
        ServiceLog.Operation("WAG-RULE-006", $"Rules cleared by CLI: {deleted}.");

        var result = new WriteResult { Ok = true, Affected = deleted };
        ApplyStrictWarning(result, strictResult);
        return result;
    }

    private WriteResult SetGroup(ServiceRequest request)
    {
        var name = request.RuleName?.Trim() ?? string.Empty;

        if (name.Length == 0)
        {
            return Fail(request, "没有提供规则名。");
        }

        _groups.SetGroup(name, request.Group);
        _groups.Save();
        SaveSnapshotNow();

        ServiceLog.Operation("WAG-RULE-007", $"Rule group: {name} -> {(string.IsNullOrWhiteSpace(request.Group) ? "(none)" : request.Group)}.");

        return new WriteResult { Ok = true };
    }

    private RulesView PurgeExpired(ServiceRequest request)
    {
        var removed = RuleEngine.PurgeExpiredRules(
            DateTime.UtcNow, SystemUptime.BootTimeUtc, request.FreshLogonSession);

        if (removed.Count > 0)
        {
            _groups.Prune(RuleEngine.GetRules().Select(rule => rule.Name));
            _groups.Save();
            SaveSnapshotNow();
            RecordPurged(removed);

            ServiceLog.Operation("WAG-RULE-008", $"Expired temporary rules purged: {removed.Count}.");
        }

        return new RulesView
        {
            Ok = true,
            Affected = removed.Count,
            Rules = removed
                .Select(item => new RuleDto { Name = item.RuleName, Value = item.ProgramPath })
                .ToList(),
        };
    }

    private WriteResult Import(ServiceRequest request)
    {
        var watch = Stopwatch.StartNew();
        var expected = ParseAction(request.Action, out var actionError);

        if (expected is null)
        {
            return Fail(request, actionError);
        }

        if (!RuleExport.TryParse(request.Json, out var document, out var parseError) || document is null)
        {
            return Fail(request, parseError);
        }

        if (!RuleExport.TryMatchScope(document, expected.Value, out var scopeError))
        {
            return Fail(request, scopeError);
        }

        // 5.12：整个导入复用一个 WFP 引擎，避免每条规则一次 BFE 会话。
        using var engine = RuleEngine.OpenBatchEngine();

        // 5.15：身份 = 动作 + 路径 + 范围；同名不同范围的规则不会再互相吃掉。
        var plan = RuleImportPlanner.Plan(
            document.Rules,
            expected.Value,
            RuleEngine.GetRules(engine),
            path => ProtectedProcesses.IsProtected(path, out _));

        var created = 0;
        var skipped = plan.Skipped;
        var failed = plan.Invalid;

        foreach (var item in plan.ToCreate)
        {
            var entry = item.Entry;

            try
            {
                string ruleName;

                if (string.Equals(entry.Kind, "ip", StringComparison.OrdinalIgnoreCase))
                {
                    ruleName = RuleEngine.CreateIpBlockRule(engine, entry.Value);
                }
                else
                {
                    var expiry = RuleExpiry.Parse(entry.Expiry);

                    ruleName = expected.Value == FirewallAction.Block
                        ? RuleEngine.CreateBlockRule(engine, entry.Value, expiry, item.Scope)
                        : RuleEngine.CreateAllowRule(engine, entry.Value, expiry, item.Scope);
                }

                if (entry.Group.Length > 0)
                {
                    // 必须用真实规则名（带范围后缀），否则分组会绑到不存在的名字上。
                    _groups.SetGroup(ruleName, entry.Group);
                }

                created++;
            }
            catch (Exception ex)
            {
                failed++;
                ServiceLog.Warning("WAG-RULE-030", $"Import of one entry failed: {entry.Value}.", ex);
            }
        }

        _groups.Save();

        StrictModeChangeResult? strictResult = null;

        if (expected.Value == FirewallAction.Allow)
        {
            strictResult = StrictModeHost.RefreshIfEnabled();
        }

        SaveSnapshotNow();
        watch.Stop();
        ServiceLog.Operation(
            "WAG-RULE-031",
            $"Rules imported: created {created}, skipped {skipped}, failed {failed}, "
            + $"engineOpens=1, elapsed={watch.ElapsedMilliseconds}ms.");

        var result = new WriteResult
        {
            Ok = true,
            Affected = created,
            Skipped = skipped,
            Failed = failed,
            Error = failed > 0 ? $"有 {failed} 条失败（详见服务日志）。" : null,
        };

        ApplyStrictWarning(result, strictResult);
        return result;
    }

    private WriteResult ImportGroups(ServiceRequest request)
    {
        var imported = _groups.ImportJson(request.Json);
        _groups.Save();
        SaveSnapshotNow();

        ServiceLog.Operation("WAG-RULE-032", $"Legacy rule groups imported: {imported}.");

        return new WriteResult { Ok = true, Affected = imported };
    }

    private void ApplyGroup(string ruleName, string? group)
    {
        if (!string.IsNullOrWhiteSpace(group))
        {
            _groups.SetGroup(ruleName, group);
            _groups.Save();
        }
    }

    /// <summary>5.15：规则已写入，但严格模式会话刷新失败时给出非致命提醒。</summary>
    private static void ApplyStrictWarning(
        ResponsePayload response, StrictModeChangeResult? result)
    {
        if (result is { Success: false })
        {
            response.Warning =
                $"规则已保存，但严格模式刷新失败（旧白名单仍然生效）：{result.Message}";
        }
    }

    private static FirewallAction? ParseAction(string? action, out string error)
    {
        error = string.Empty;

        if (string.Equals(action, "block", StringComparison.OrdinalIgnoreCase))
        {
            return FirewallAction.Block;
        }

        if (string.Equals(action, "allow", StringComparison.OrdinalIgnoreCase))
        {
            return FirewallAction.Allow;
        }

        error = "动作必须是 block 或 allow。";
        return null;
    }

    private static WriteResult Fail(ServiceRequest request, string error)
        => new() { Ok = false, Error = error };
}
