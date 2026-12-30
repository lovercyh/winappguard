using System.Diagnostics;
using System.Text.Json;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Storage;
using WinAppGuard.Core.Wfp;
using WinAppGuard.Localization;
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
            if (IsRuleMutationBlockedByPolicy(request.Command))
            {
                return Fail(request, "当前已启用网络策略，请先停用策略后再修改规则。");
            }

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

                ServiceProtocol.Commands.QueryDiagnose => Diagnose(request),
                ServiceProtocol.Commands.QueryRuleStats => RuleStats(request),
                ServiceProtocol.Commands.QueryRecentBlocks => RecentBlocks(request),
                ServiceProtocol.Commands.QueryPolicies => Policies(request),
                ServiceProtocol.Commands.PolicySave => PolicySave(request),
                ServiceProtocol.Commands.PolicyDelete => PolicyDelete(request),
                ServiceProtocol.Commands.PolicyActivate => PolicyActivate(request),
                ServiceProtocol.Commands.PolicyDeactivate => PolicyDeactivate(request),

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
        if (enable && !string.IsNullOrEmpty(HistoryDatabase.Shared.GetActivePolicyId()))
        {
            var message = "当前已启用网络策略，请先停用策略后再开启严格模式。";
            return new StatusView
            {
                Ok = false,
                Error = message,
                Message = message,
                Status = ControlServer.BuildStatus(),
            };
        }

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
        if (!string.IsNullOrEmpty(HistoryDatabase.Shared.GetActivePolicyId()))
        {
            var message = "当前已启用网络策略，请先停用策略后再使用临时锁网。";
            return new StatusView
            {
                Ok = false,
                Error = message,
                Message = message,
                Status = ControlServer.BuildStatus(),
            };
        }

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
                var activeId = HistoryDatabase.Shared.GetActivePolicyId();
                var baseRules = string.IsNullOrEmpty(activeId) ? null : LoadBaseRuleSnapshot();
                var baseKept = baseRules;
                var expiredBaseNames = new List<string>();

                if (baseRules is not null)
                {
                    var (kept, expired) = PolicyRulePlanner.PartitionExpired(
                        baseRules, DateTime.UtcNow, SystemUptime.BootTimeUtc, false);

                    if (expired.Count > 0)
                    {
                        baseKept = kept;
                        expiredBaseNames = expired.Select(rule => rule.Name).ToList();
                        PersistPolicyState(activeId, kept);
                    }
                }

                if (removed.Count == 0 && expiredBaseNames.Count == 0)
                {
                    return;
                }

                _cache.Invalidate();

                if (baseKept is not null)
                {
                    _groups.Prune(baseKept.Select(rule => rule.Name));
                    _groups.Save();
                }
                else if (string.IsNullOrEmpty(activeId))
                {
                    _groups.Prune(_cache.Get(RuleEngine.GetRules).Select(rule => rule.Name));
                    _groups.Save();
                }
                else
                {
                    // 活动策略的基线不可用：不能用当前 WFP 子集裁剪分组，否则会丢掉被策略停用规则的分组。
                    ServiceLog.Warning(
                        "WAG-POLICY-041",
                        "Skipping rule-group pruning while the active policy baseline is unavailable.");
                }

                HistoryDatabase.Shared.RemoveRuleHitStats(
                    removed.Select(item => item.RuleName).Concat(expiredBaseNames));
                SaveSnapshotNow();
                RecordPurged(removed);

                ServiceLog.Operation(
                    "WAG-RULE-920",
                    $"Rules: expired rules purged by the service timer: WFP {removed.Count}, policy baseline {expiredBaseNames.Count}.");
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
    // ==================================================================
    // 6.7.0：诊断 / 命中统计 / 最近拦截 / 用户自定义策略
    // ==================================================================

    private static readonly JsonSerializerOptions PolicyJsonOptions = new()
    {
        WriteIndented = false,
    };

    private static bool IsRuleMutationBlockedByPolicy(string command)
    {
        if (string.IsNullOrEmpty(HistoryDatabase.Shared.GetActivePolicyId()))
        {
            return false;
        }

        if (command.StartsWith("write.policies.", StringComparison.OrdinalIgnoreCase)
            || command.StartsWith("query.", StringComparison.OrdinalIgnoreCase)
            || command.StartsWith("alert.", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return command is ServiceProtocol.Commands.AddProgramRule
            or ServiceProtocol.Commands.AddIpRule
            or ServiceProtocol.Commands.DeleteRule
            or ServiceProtocol.Commands.DeleteRulesForProgram
            or ServiceProtocol.Commands.DeleteRulesForGroup
            or ServiceProtocol.Commands.ClearBlocklist
            or ServiceProtocol.Commands.ClearWhitelist
            or ServiceProtocol.Commands.ClearAllRules
            or ServiceProtocol.Commands.SetGroup
            or ServiceProtocol.Commands.ImportRules
            or ServiceProtocol.Commands.ImportGroups
            or ServiceProtocol.Commands.PurgeExpiredRules;
    }

    private QueryView RuleStats(ServiceRequest request)
    {
        var limit = request.QueryLimit > 0 ? Math.Min(request.QueryLimit, 5000) : 0;
        return new QueryView
        {
            Ok = true,
            RuleHitStats = HistoryDatabase.Shared.ReadRuleHitStats(limit).ToList(),
            Meta = new QueryMeta
            {
                Revision = _cache.Revision,
                RevisionEpoch = _cache.Epoch,
            },
        };
    }

    private QueryView RecentBlocks(ServiceRequest request)
    {
        var limit = request.QueryLimit > 0 ? Math.Min(request.QueryLimit, 2000) : 200;
        var blocks = HistoryDatabase.Shared.ReadRecentBlocks(
            limit,
            request.RecentBlocksProgramPath);

        return new QueryView
        {
            Ok = true,
            RecentBlocks = blocks.ToList(),
            Meta = new QueryMeta
            {
                Revision = _cache.Revision,
                RevisionEpoch = _cache.Epoch,
            },
        };
    }

    private QueryView Policies(ServiceRequest request)
    {
        var policies = HistoryDatabase.Shared.ReadPolicies();
        return new QueryView
        {
            Ok = true,
            Policies = policies.Select(ToPolicyDto).ToList(),
            ActivePolicyId = HistoryDatabase.Shared.GetActivePolicyId(),
        };
    }

    private static PolicyDto ToPolicyDto(PolicyRecord record)
        => new()
        {
            Id = record.Id,
            Name = record.Name,
            Description = record.Description,
            RuleNames = record.RuleNames.ToList(),
            CreatedUtc = record.CreatedUtc,
            UpdatedUtc = record.UpdatedUtc,
        };

    private static List<PolicyRuleSnapshot>? TryParsePolicySnapshot(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<List<PolicyRuleSnapshot>>(json, PolicyJsonOptions);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-POLICY-001", "Failed to parse the policy base rule snapshot.", ex);
            return null;
        }
    }

    /// <summary>
    /// 6.7.1：读取策略基线。history.db 为主、旁路文件为备份；
    /// 两者都损坏/丢失时返回 null，调用方必须拒绝可能丢规则的操作。
    /// </summary>
    private List<PolicyRuleSnapshot>? LoadBaseRuleSnapshot()
    {
        var dbJson = HistoryDatabase.Shared.GetPolicyBaseRulesJson();
        var dbRules = TryParsePolicySnapshot(dbJson);
        var fileOk = PolicyBaselineStore.TryLoadBaseline(ServicePaths.PolicyBaselineFile, out var file);

        if (dbRules is not null)
        {
            return dbRules;
        }

        if (fileOk && file is not null)
        {
            var activeId = HistoryDatabase.Shared.GetActivePolicyId();
            if (!string.IsNullOrEmpty(activeId)
                && !string.IsNullOrEmpty(file.ActivePolicyId)
                && !string.Equals(activeId, file.ActivePolicyId, StringComparison.OrdinalIgnoreCase))
            {
                ServiceLog.Warning(
                    "WAG-POLICY-023",
                    "Policy backup baseline belongs to a different active policy; refusing to use it.");
                return null;
            }

            ServiceLog.Warning(
                "WAG-POLICY-019",
                "Policy baseline in history.db is missing or corrupt; using the verified backup file.");
            return file.Rules;
        }

        if (!string.IsNullOrWhiteSpace(dbJson) || File.Exists(ServicePaths.PolicyBaselineFile))
        {
            ServiceLog.Warning(
                "WAG-POLICY-020",
                "Policy baseline is missing or corrupt in both history.db and the backup file.");
        }

        return null;
    }

    private List<PolicyRuleSnapshot> CaptureRuleSnapshot()
        => BuildRuleDtos().Select(PolicyRulePlanner.ToSnapshot).ToList();

    private bool PersistPolicyState(string? activePolicyId, List<PolicyRuleSnapshot>? baseRules)
    {
        if (string.IsNullOrEmpty(activePolicyId))
        {
            HistoryDatabase.Shared.SetActivePolicyState(null, null);
            PolicyBaselineStore.Clear(ServicePaths.PolicyBaselineFile);
            return true;
        }

        var rules = baseRules ?? new List<PolicyRuleSnapshot>();
        HistoryDatabase.Shared.SetActivePolicyState(activePolicyId, SerializePolicySnapshot(rules));

        if (!PolicyBaselineStore.SaveBaseline(ServicePaths.PolicyBaselineFile, activePolicyId, rules))
        {
            ServiceLog.Warning(
                "WAG-POLICY-021",
                "Failed to write the policy baseline backup file; history.db remains authoritative.");
            return false;
        }

        return true;
    }

    private static void BeginPolicyPending(string operation, string? previousId, string? targetId)
    {
        var saved = PolicyBaselineStore.SavePending(
            ServicePaths.PolicyPendingFile,
            new PolicyPendingJournal
            {
                Operation = operation,
                PreviousPolicyId = previousId,
                TargetPolicyId = targetId,
            });

        if (!saved)
        {
            ServiceLog.Warning("WAG-POLICY-022", $"Failed to write pending policy journal ({operation}).");
        }
    }

    private static void ClearPolicyPending()
        => PolicyBaselineStore.Clear(ServicePaths.PolicyPendingFile);

    private static List<PolicyRuleSnapshot> DesiredForPolicy(
        IReadOnlyList<PolicyRuleSnapshot> baseRules,
        IReadOnlyList<PolicyRecord> policies,
        string? activePolicyId)
    {
        if (string.IsNullOrEmpty(activePolicyId))
        {
            return baseRules.ToList();
        }

        var policy = policies.FirstOrDefault(p =>
            string.Equals(p.Id, activePolicyId, StringComparison.OrdinalIgnoreCase));

        if (policy is null)
        {
            return baseRules.ToList();
        }

        var selection = PolicyRulePlanner.ResolveSelection(baseRules, policy);
        var selected = selection.ActiveRuleNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return baseRules.Where(rule => selected.Contains(rule.Name)).ToList();
    }

    private (int Created, int Failed, string? Error) ApplyPolicySnapshot(
        IReadOnlyList<PolicyRuleSnapshot> entries)
    {
        // 6.7.1：只做增量 diff，并只删除/创建规则库的过滤器。
        // 绝不调用 DeleteAllRules()/DeleteAllOurFilters()，避免误删反扫描封禁与严格模式过滤器。
        var (desired, _) = PolicyRulePlanner.PartitionExpired(
            entries, DateTime.UtcNow, SystemUptime.BootTimeUtc, freshLogonSession: false);
        var currentNames = RuleEngine.GetRules().Select(rule => rule.Name).ToList();
        var plan = PolicyRulePlanner.PlanApply(currentNames, desired);

        var created = 0;
        var failed = 0;
        var createdNames = new List<string>();

        using (var engine = RuleEngine.OpenBatchEngine())
        {
            foreach (var entry in plan.ToCreate)
            {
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
                        RuleScope.TryParse(entry.Scope, out var scope);
                        ruleName = string.Equals(entry.Action, "allow", StringComparison.OrdinalIgnoreCase)
                            ? RuleEngine.CreateAllowRule(engine, entry.Value, expiry, scope)
                            : RuleEngine.CreateBlockRule(engine, entry.Value, expiry, scope);
                    }

                    createdNames.Add(ruleName);
                    created++;
                }
                catch (Exception ex)
                {
                    failed++;
                    ServiceLog.Warning("WAG-POLICY-002", $"Failed to create rule in policy: {entry.Name}.", ex);
                }
            }
        }

        if (failed == 0)
        {
            foreach (var name in plan.ToRemove)
            {
                try
                {
                    RuleEngine.DeleteRule(name);
                }
                catch (Exception ex)
                {
                    failed++;
                    ServiceLog.Warning("WAG-POLICY-003", $"Failed to remove rule for policy: {name}.", ex);
                    break;
                }
            }
        }

        if (failed > 0)
        {
            // 回滚本次新建的过滤器；被删掉的旧规则由调用方按原快照恢复。
            foreach (var name in createdNames)
            {
                try
                {
                    RuleEngine.DeleteRule(name);
                }
                catch (Exception ex)
                {
                    ServiceLog.Warning("WAG-POLICY-004", $"Failed to roll back created rule: {name}.", ex);
                }
            }

            // 不按当前 WFP 子集裁剪分组：活动策略的基线可能包含暂时未安装的规则。
            _groups.Save();
            _cache.Invalidate();
            return (created, failed, "策略规则应用失败。");
        }

        foreach (var entry in desired)
        {
            if (!string.IsNullOrWhiteSpace(entry.Group))
            {
                _groups.SetGroup(entry.Name, entry.Group);
            }
        }

        _groups.Save();
        _cache.Invalidate();
        return (created, 0, null);
    }

    private bool TryRestorePolicyDesired(IReadOnlyList<PolicyRuleSnapshot> desired, string context)
    {
        try
        {
            var result = ApplyPolicySnapshot(desired);
            if (result.Failed == 0)
            {
                return true;
            }

            ServiceLog.Warning(
                "WAG-POLICY-005",
                $"Policy rollback ({context}) reported {result.Failed} failed rule(s).");
            return false;
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-POLICY-006", $"Policy rollback ({context}) threw.", ex);
            return false;
        }
    }

    private QueryView PolicySave(ServiceRequest request)
    {
        var name = request.PolicyName?.Trim() ?? string.Empty;
        if (name.Length == 0)
        {
            return FailQuery(request, "策略名称不能为空。");
        }

        var existing = HistoryDatabase.Shared.ReadPolicies();
        var id = string.IsNullOrWhiteSpace(request.PolicyId) ? Guid.NewGuid().ToString("N") : request.PolicyId!;
        var current = existing.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase));
        var activeId = HistoryDatabase.Shared.GetActivePolicyId();

        // 6.7.1：活动策略在“不重应用 WFP”的模型下必须只读，避免 DB 与 WFP 漂移。
        if (current is not null
            && !string.IsNullOrEmpty(activeId)
            && string.Equals(current.Id, activeId, StringComparison.OrdinalIgnoreCase))
        {
            return FailQuery(request, "当前生效的策略不能修改，请先停用策略后再编辑。");
        }

        if (existing.Any(p => !string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase)
                              && string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)))
        {
            return FailQuery(request, "已存在同名策略。");
        }

        HashSet<string> library;
        if (!string.IsNullOrEmpty(activeId))
        {
            var baseRules = LoadBaseRuleSnapshot();
            if (baseRules is null)
            {
                return FailQuery(request, "策略基线丢失或损坏，无法校验策略规则。");
            }

            library = baseRules.Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        else
        {
            library = BuildRuleDtos().Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        var requestedRules = (request.PolicyRuleNames ?? new List<string>())
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var missing = requestedRules.Where(r => !library.Contains(r)).ToList();
        if (missing.Count > 0)
        {
            return FailQuery(request, "策略引用了不存在的规则：" + string.Join("、", missing.Take(5)));
        }

        var now = DateTime.UtcNow;
        var record = new PolicyRecord
        {
            Id = id,
            Name = name,
            Description = request.PolicyDescription?.Trim() ?? string.Empty,
            CreatedUtc = current?.CreatedUtc ?? now,
            UpdatedUtc = now,
            RuleNames = requestedRules,
        };
        HistoryDatabase.Shared.SavePolicy(record);
        ServiceLog.Operation("WAG-POLICY-010", $"Policy saved: {name} ({requestedRules.Count} rules).");
        return Policies(request);
    }

    private QueryView PolicyDelete(ServiceRequest request)
    {
        var id = request.PolicyId?.Trim();
        if (string.IsNullOrEmpty(id))
        {
            return FailQuery(request, "缺少策略 ID。");
        }

        var active = HistoryDatabase.Shared.GetActivePolicyId();
        if (string.Equals(active, id, StringComparison.OrdinalIgnoreCase))
        {
            return FailQuery(request, "正在使用的策略不能删除，请先停用或切换到其它策略。");
        }

        HistoryDatabase.Shared.DeletePolicy(id);
        ServiceLog.Operation("WAG-POLICY-011", $"Policy deleted: {id}.");
        return Policies(request);
    }

    private static PolicyActivationPreviewDto BuildPolicyPreview(
        PolicyRecord policy,
        IReadOnlyList<PolicyRuleSnapshot> baseRules,
        bool strictActive,
        string? baselineError)
    {
        var selection = PolicyRulePlanner.ResolveSelection(baseRules, policy);
        return new PolicyActivationPreviewDto
        {
            PolicyId = policy.Id,
            PolicyName = policy.Name,
            ActiveRuleNames = selection.ActiveRuleNames.ToList(),
            InactiveRuleNames = selection.InactiveRuleNames.ToList(),
            MissingRuleNames = selection.MissingRuleNames.ToList(),
            StrictModeActive = strictActive,
            BlockedReason = strictActive
                ? "严格模式开启时不能切换网络策略，请先关闭严格模式。"
                : baselineError,
        };
    }

    private QueryView PolicyActivate(ServiceRequest request)
    {
        var policies = HistoryDatabase.Shared.ReadPolicies();
        var wanted = request.PolicyId?.Trim();
        var wantedName = request.PolicyName?.Trim();
        var policy = policies.FirstOrDefault(p =>
            (!string.IsNullOrEmpty(wanted) && string.Equals(p.Id, wanted, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrEmpty(wantedName) && string.Equals(p.Name, wantedName, StringComparison.OrdinalIgnoreCase)));

        if (policy is null)
        {
            return FailQuery(request, "找不到指定策略。");
        }

        var strictActive = StrictModeHost.IsEnabled;
        var previousActive = HistoryDatabase.Shared.GetActivePolicyId();
        string? baselineError = null;
        List<PolicyRuleSnapshot> rawBase;

        if (string.IsNullOrEmpty(previousActive))
        {
            rawBase = CaptureRuleSnapshot();
        }
        else
        {
            var loaded = LoadBaseRuleSnapshot();
            if (loaded is null)
            {
                baselineError = "策略基线丢失或损坏，已拒绝切换策略；当前规则未被修改。";
                rawBase = new List<PolicyRuleSnapshot>();
            }
            else
            {
                rawBase = loaded;
            }
        }

        var (cleanBase, expiredBase) = PolicyRulePlanner.PartitionExpired(
            rawBase, DateTime.UtcNow, SystemUptime.BootTimeUtc, freshLogonSession: false);
        var preview = BuildPolicyPreview(policy, cleanBase, strictActive, baselineError);

        if (!request.PolicyConfirm)
        {
            return new QueryView
            {
                Ok = true,
                PolicyPreview = preview,
                Policies = policies.Select(ToPolicyDto).ToList(),
                ActivePolicyId = previousActive,
            };
        }

        if (strictActive)
        {
            return FailQuery(request, preview.BlockedReason!);
        }

        if (baselineError is not null)
        {
            return FailQuery(request, baselineError);
        }

        var selected = preview.ActiveRuleNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var selectedSnapshots = cleanBase
            .Where(rule => selected.Contains(rule.Name))
            .ToList();
        var previousDesired = DesiredForPolicy(cleanBase, policies, previousActive);

        BeginPolicyPending("activate", previousActive, policy.Id);

        try
        {
            var (created, failed, error) = ApplyPolicySnapshot(selectedSnapshots);

            if (failed > 0)
            {
                var rolledBack = TryRestorePolicyDesired(previousDesired, "activate-failed");
                if (rolledBack)
                {
                    ClearPolicyPending();
                }

                return FailQuery(
                    request,
                    $"策略应用失败：{failed} 条规则未能应用，{(rolledBack ? "已恢复原规则" : "原规则恢复失败，服务重启时会重试")}。");
            }

            PersistPolicyState(policy.Id, cleanBase);
            SaveSnapshotNow();
            ClearPolicyPending();

            if (expiredBase.Count > 0)
            {
                ServiceLog.Operation(
                    "WAG-POLICY-018",
                    $"Policy activation pruned {expiredBase.Count} expired rule(s) from the baseline.");
            }

            ServiceLog.Operation(
                "WAG-POLICY-012",
                $"Policy activated: {policy.Name} ({created} rules created, base {cleanBase.Count}).");
            return new QueryView
            {
                Ok = true,
                PolicyPreview = preview,
                Policies = policies.Select(ToPolicyDto).ToList(),
                ActivePolicyId = policy.Id,
            };
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-POLICY-007", "Policy activation failed; attempting rollback.", ex);
            var rolledBack = TryRestorePolicyDesired(previousDesired, "activate-exception");
            if (rolledBack)
            {
                ClearPolicyPending();
            }

            return FailQuery(
                request,
                "策略应用失败：" + ex.Message
                + (rolledBack ? "（已恢复原规则）" : "（原规则恢复失败，服务重启时会重试）"));
        }
    }

    private QueryView PolicyDeactivate(ServiceRequest request)
    {
        var active = HistoryDatabase.Shared.GetActivePolicyId();
        if (string.IsNullOrEmpty(active))
        {
            return Policies(request);
        }

        var policies = HistoryDatabase.Shared.ReadPolicies();
        var activePolicy = policies.FirstOrDefault(p =>
            string.Equals(p.Id, active, StringComparison.OrdinalIgnoreCase));
        var loaded = LoadBaseRuleSnapshot();

        if (!request.PolicyConfirm)
        {
            var previewBase = loaded ?? new List<PolicyRuleSnapshot>();
            var selection = PolicyRulePlanner.ResolveSelection(previewBase, activePolicy);
            var preview = new PolicyActivationPreviewDto
            {
                PolicyId = active,
                PolicyName = activePolicy?.Name ?? active,
                ActiveRuleNames = selection.ActiveRuleNames.ToList(),
                InactiveRuleNames = selection.InactiveRuleNames.ToList(),
                MissingRuleNames = selection.MissingRuleNames.ToList(),
                StrictModeActive = StrictModeHost.IsEnabled,
                BlockedReason = loaded is null
                    ? "策略基线丢失或损坏，无法停用策略并恢复全部规则。"
                    : null,
            };

            return new QueryView
            {
                Ok = true,
                PolicyPreview = preview,
                Policies = policies.Select(ToPolicyDto).ToList(),
                ActivePolicyId = active,
            };
        }

        if (loaded is null)
        {
            return FailQuery(request, "策略基线丢失或损坏，无法恢复全部规则；已保持当前策略状态，未修改规则。");
        }

        var (cleanBase, expiredBase) = PolicyRulePlanner.PartitionExpired(
            loaded, DateTime.UtcNow, SystemUptime.BootTimeUtc, freshLogonSession: false);
        var previousDesired = DesiredForPolicy(cleanBase, policies, active);

        BeginPolicyPending("deactivate", active, null);

        try
        {
            var (_, failed, _) = ApplyPolicySnapshot(cleanBase);
            if (failed > 0)
            {
                var rolledBack = TryRestorePolicyDesired(previousDesired, "deactivate-failed");
                if (rolledBack)
                {
                    ClearPolicyPending();
                    SaveSnapshotNow();
                }

                return FailQuery(
                    request,
                    $"停用策略时恢复规则失败：{failed} 条未恢复，{(rolledBack ? "当前策略保持生效" : "恢复失败，服务重启时会重试")}。");
            }

            SaveSnapshotNow();
            PersistPolicyState(null, null);
            ClearPolicyPending();

            if (expiredBase.Count > 0)
            {
                ServiceLog.Operation(
                    "WAG-POLICY-017",
                    $"Policy deactivation skipped {expiredBase.Count} expired rule(s).");
            }

            ServiceLog.Operation("WAG-POLICY-013", "Policy deactivated; all rules restored.");
            return Policies(request);
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-POLICY-008", "Policy deactivation failed; attempting rollback.", ex);
            var rolledBack = TryRestorePolicyDesired(previousDesired, "deactivate-exception");
            if (rolledBack)
            {
                ClearPolicyPending();
                SaveSnapshotNow();
            }

            return FailQuery(
                request,
                "停用策略失败：" + ex.Message
                + (rolledBack ? "（当前策略保持生效）" : "（恢复失败，服务重启时会重试）"));
        }
    }

    /// <summary>
    /// 6.7.1：服务启动时对账策略状态与 WFP；处理上次未完成的激活/停用，
    /// 或修复运行期间意外漂移的规则集合。
    /// </summary>
    internal void ReconcilePolicyState()
    {
        lock (Gate)
        {
            try
            {
                var pendingExists = PolicyBaselineStore.TryLoadPending(
                    ServicePaths.PolicyPendingFile, out var pending);
                var activeId = HistoryDatabase.Shared.GetActivePolicyId();
                var policies = HistoryDatabase.Shared.ReadPolicies();
                var baseRules = LoadBaseRuleSnapshot();

                if (pendingExists && pending is not null)
                {
                    if (string.Equals(pending.Operation, "deactivate", StringComparison.OrdinalIgnoreCase))
                    {
                        if (string.IsNullOrEmpty(activeId))
                        {
                            // 状态已经清空：停用流程大概率已经提交完；只清理日志和可能残留的基线文件。
                            SaveSnapshotNow();
                            PersistPolicyState(null, null);
                            ClearPolicyPending();
                            return;
                        }

                        if (baseRules is not null)
                        {
                            var (cleanBase, _) = PolicyRulePlanner.PartitionExpired(
                                baseRules, DateTime.UtcNow, SystemUptime.BootTimeUtc, false);
                            var result = ApplyPolicySnapshot(cleanBase);
                            if (result.Failed == 0)
                            {
                                SaveSnapshotNow();
                                PersistPolicyState(null, null);
                                ClearPolicyPending();
                                ServiceLog.Operation(
                                    "WAG-POLICY-030",
                                    "Recovered an interrupted policy deactivation at startup.");
                            }
                            else
                            {
                                ServiceLog.Warning(
                                    "WAG-POLICY-031",
                                    "Interrupted policy deactivation recovery failed; will retry.");
                            }
                        }
                        else
                        {
                            ServiceLog.Warning(
                                "WAG-POLICY-032",
                                "Interrupted policy deactivation has no usable baseline; state kept.");
                        }

                        return;
                    }

                    if (string.Equals(pending.Operation, "activate", StringComparison.OrdinalIgnoreCase))
                    {
                        if (string.IsNullOrEmpty(activeId))
                        {
                            // 激活尚未提交状态：恢复到完整基线（未启用策略）。
                            if (baseRules is not null)
                            {
                                var (cleanBase, _) = PolicyRulePlanner.PartitionExpired(
                                    baseRules, DateTime.UtcNow, SystemUptime.BootTimeUtc, false);
                                var result = ApplyPolicySnapshot(cleanBase);
                                if (result.Failed == 0)
                                {
                                    SaveSnapshotNow();
                                    PersistPolicyState(null, null);
                                    ClearPolicyPending();
                                    ServiceLog.Operation(
                                        "WAG-POLICY-033",
                                        "Rolled back an interrupted policy activation at startup.");
                                }
                            }

                            return;
                        }

                        if (!string.IsNullOrEmpty(pending.TargetPolicyId)
                            && string.Equals(activeId, pending.TargetPolicyId, StringComparison.OrdinalIgnoreCase)
                            && baseRules is not null)
                        {
                            // 状态已提交为目标策略：补完有效规则子集并刷新快照。
                            var (cleanBase, _) = PolicyRulePlanner.PartitionExpired(
                                baseRules, DateTime.UtcNow, SystemUptime.BootTimeUtc, false);
                            var desired = DesiredForPolicy(cleanBase, policies, activeId);
                            var result = ApplyPolicySnapshot(desired);
                            if (result.Failed == 0)
                            {
                                PersistPolicyState(activeId, cleanBase);
                                SaveSnapshotNow();
                                ClearPolicyPending();
                                ServiceLog.Operation(
                                    "WAG-POLICY-034",
                                    "Completed an interrupted policy activation at startup.");
                            }

                            return;
                        }
                    }
                }

                var rollbackPendingActivation = pendingExists
                    && pending is not null
                    && string.Equals(pending.Operation, "activate", StringComparison.OrdinalIgnoreCase);

                if (string.IsNullOrEmpty(activeId))
                {
                    if (rollbackPendingActivation)
                    {
                        ClearPolicyPending();
                    }

                    return;
                }

                if (baseRules is null)
                {
                    ServiceLog.Warning(
                        "WAG-POLICY-035",
                        "Active policy has no usable baseline; refusing automatic recovery and keeping WFP untouched.");
                    return;
                }

                var (keptBase, expiredBase) = PolicyRulePlanner.PartitionExpired(
                    baseRules, DateTime.UtcNow, SystemUptime.BootTimeUtc, false);
                var activePolicy = policies.FirstOrDefault(p =>
                    string.Equals(p.Id, activeId, StringComparison.OrdinalIgnoreCase));

                if (activePolicy is null)
                {
                    ServiceLog.Warning(
                        "WAG-POLICY-036",
                        $"Active policy {activeId} no longer exists; restoring the full rule baseline.");
                    var restore = ApplyPolicySnapshot(keptBase);
                    if (restore.Failed == 0)
                    {
                        SaveSnapshotNow();
                        PersistPolicyState(null, null);
                        ClearPolicyPending();
                    }

                    return;
                }

                var desiredRules = DesiredForPolicy(keptBase, policies, activeId);
                var plan = PolicyRulePlanner.PlanApply(
                    RuleEngine.GetRules().Select(rule => rule.Name),
                    desiredRules);

                if (plan.ToCreate.Count == 0 && plan.ToRemove.Count == 0)
                {
                    if (expiredBase.Count > 0)
                    {
                        PersistPolicyState(activeId, keptBase);
                    }

                    if (rollbackPendingActivation)
                    {
                        ClearPolicyPending();
                        SaveSnapshotNow();
                        ServiceLog.Operation(
                            "WAG-POLICY-033",
                            "Rolled back an interrupted policy activation at startup.");
                    }

                    return;
                }

                var reconciled = ApplyPolicySnapshot(desiredRules);
                if (reconciled.Failed == 0)
                {
                    PersistPolicyState(activeId, keptBase);
                    SaveSnapshotNow();
                    if (rollbackPendingActivation)
                    {
                        ClearPolicyPending();
                    }

                    ServiceLog.Operation(
                        "WAG-POLICY-037",
                        $"Policy state reconciled at startup (created {reconciled.Created}, removed {plan.ToRemove.Count}).");
                }
                else
                {
                    ServiceLog.Warning("WAG-POLICY-038", "Policy state reconciliation failed at startup.");
                }
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-POLICY-039", "Policy state reconciliation threw.", ex);
            }
        }
    }

    private static string SerializePolicySnapshot(List<PolicyRuleSnapshot> rules)
        => JsonSerializer.Serialize(rules, PolicyJsonOptions);

    private static QueryView FailQuery(ServiceRequest request, string error)
        => new() { Ok = false, Error = error };

    private QueryView Diagnose(ServiceRequest request)
    {
        var english = string.Equals(request.Language, "en", StringComparison.OrdinalIgnoreCase)
            || (string.IsNullOrWhiteSpace(request.Language) && Localizer.IsEnglish);

        string T(string zh, string en) => english ? en : zh;
        string F(string zh, string en, params object[] args)
            => string.Format(System.Globalization.CultureInfo.CurrentCulture, T(zh, en), args);

        var activePolicyId = HistoryDatabase.Shared.GetActivePolicyId();
        PolicyRecord? activePolicy = null;
        if (!string.IsNullOrEmpty(activePolicyId))
        {
            activePolicy = HistoryDatabase.Shared.ReadPolicies()
                .FirstOrDefault(p => string.Equals(p.Id, activePolicyId, StringComparison.OrdinalIgnoreCase));
        }

        var strictActive = StrictModeHost.IsEnabled;

        QueryView MakeReport(
            string verdict,
            string summary,
            string path,
            List<DiagnosisCheckDto> checks,
            List<DiagnosisEvidenceDto> evidence,
            List<string> actions)
            => new()
            {
                Ok = true,
                Diagnosis = new DiagnosisReportDto
                {
                    ProgramPath = path,
                    Pid = request.DiagnoseProcessId,
                    Verdict = verdict,
                    Summary = summary,
                    Checks = checks,
                    Evidence = evidence,
                    SuggestedActions = actions,
                    ActivePolicyId = activePolicyId,
                    ActivePolicyName = activePolicy?.Name,
                    StrictModeActive = strictActive,
                },
            };

        var path = request.DiagnoseProgramPath?.Trim() ?? string.Empty;
        if (path.Length == 0 && request.DiagnoseProcessId > 0)
        {
            try
            {
                using var process = Process.GetProcessById(request.DiagnoseProcessId);
                path = process.MainModule?.FileName ?? string.Empty;
            }
            catch (Exception)
            {
                // 进程已退出或无权限；后面按未知路径处理。
            }
        }

        if (path.Length > 0)
        {
            try
            {
                path = Path.GetFullPath(path);
            }
            catch (Exception)
            {
                // 保持原样。
            }
        }

        if (path.Length == 0)
        {
            var pathError = T("无法解析目标程序路径。", "Cannot resolve the target program path.");
            return MakeReport(
                "unknown",
                pathError,
                path,
                new List<DiagnosisCheckDto>
                {
                    new() { Id = "program", Status = "error", Detail = pathError },
                },
                new List<DiagnosisEvidenceDto>(),
                new List<string>());
        }

        var checks = new List<DiagnosisCheckDto>
        {
            new() { Id = "path", Status = "ok", Detail = path },
        };
        var evidence = new List<DiagnosisEvidenceDto>();
        var actions = new List<string>();

        if (ProtectedProcesses.IsProtected(path, out var protectedReason))
        {
            checks.Add(new DiagnosisCheckDto { Id = "protected", Status = "ok", Detail = protectedReason });
            return MakeReport(
                "protected_process",
                T("这是系统关键/受保护进程，本工具不会阻止它。", "This is a critical/protected system process; the tool never blocks it."),
                path,
                checks,
                evidence,
                actions);
        }

        var baseSnapshots = activePolicy is not null ? LoadBaseRuleSnapshot() : null;
        var input = new DiagnosisInput
        {
            ProgramPath = path,
            InstalledRules = _cache.Get(RuleEngine.GetRules),
            BaseRules = baseSnapshots,
            StrictModeActive = strictActive,
            StrictPermittedPrograms = StrictModeManager.PermittedPrograms.ToList(),
            TemporaryBlocked = NewProgramGuardHost.GuardedPaths.Any(p =>
                string.Equals(p, path, StringComparison.OrdinalIgnoreCase)),
            RemoteAddress = request.DiagnoseRemoteAddress,
            RemotePort = request.DiagnoseRemotePort,
            NowUtc = DateTime.UtcNow,
            BootTimeUtc = SystemUptime.BootTimeUtc,
            FreshLogonSession = false,
        };

        var outcome = DiagnosisPlanner.Evaluate(input);

        foreach (var match in outcome.DisabledBlockingRules)
        {
            checks.Add(new DiagnosisCheckDto
            {
                Id = "policy_rule",
                Status = "info",
                Detail = F("规则「{0}」被当前策略停用。", "Rule '{0}' is disabled by the active policy.", match.Name),
            });
            evidence.Add(new DiagnosisEvidenceDto
            {
                Kind = "rule",
                Name = match.Name,
                Action = match.Action,
                Scope = match.Scope,
                Expiry = match.Expiry,
                Detail = T("被当前策略停用", "disabled by the active policy"),
            });
        }

        foreach (var match in outcome.BlockingRules)
        {
            evidence.Add(new DiagnosisEvidenceDto
            {
                Kind = "rule",
                Name = match.Name,
                Action = "block",
                Scope = match.Scope,
                Expiry = match.Expiry,
                Detail = T("命中的阻止规则", "matching block rule"),
            });
        }

        foreach (var match in outcome.MatchedIpRules)
        {
            evidence.Add(new DiagnosisEvidenceDto
            {
                Kind = "ip_rule",
                Name = match.Name,
                Action = "block",
                Scope = string.Empty,
                Expiry = match.Expiry,
                Detail = T("命中的 IP 封禁规则", "matching IP block rule"),
            });
        }

        foreach (var match in outcome.UncertainBlockingRules)
        {
            checks.Add(new DiagnosisCheckDto
            {
                Id = "scope_unknown",
                Status = "info",
                Detail = F(
                    "阻止规则「{0}」限定了协议/端口或仅指定了协议；需要远端地址和端口才能确认是否命中。",
                    "Block rule '{0}' is restricted by protocol/port; a remote address and port are needed to confirm whether it matches.",
                    match.Name),
            });
            evidence.Add(new DiagnosisEvidenceDto
            {
                Kind = "rule",
                Name = match.Name,
                Action = "block",
                Scope = match.Scope,
                Expiry = match.Expiry,
                Detail = T("作用范围受限，尚不能确认命中", "scope restricted; match not yet confirmed"),
            });
        }

        foreach (var match in outcome.AllowingRules)
        {
            evidence.Add(new DiagnosisEvidenceDto
            {
                Kind = "rule",
                Name = match.Name,
                Action = "allow",
                Scope = match.Scope,
                Expiry = match.Expiry,
                Detail = T("匹配的允许规则", "matching allow rule"),
            });
        }

        if (outcome.IpRulesWithoutRemote)
        {
            checks.Add(new DiagnosisCheckDto
            {
                Id = "ip_rule_remote",
                Status = "info",
                Detail = F(
                    "存在 {0} 条 IP 封禁规则；本次未提供远端地址，无法判断是否命中。",
                    "{0} IP block rule(s) exist; no remote address was supplied, so a match cannot be ruled out.",
                    outcome.TotalIpBlockRules),
            });
        }

        if (strictActive)
        {
            var permitted = input.StrictPermittedPrograms;
            var inWhitelist = permitted.Any(p =>
                string.Equals(p, path, StringComparison.OrdinalIgnoreCase));

            if (outcome.Verdict == DiagnosisVerdictKind.BlockedByStrictMode || !inWhitelist)
            {
                checks.Add(new DiagnosisCheckDto
                {
                    Id = "strict_mode",
                    Status = "blocked",
                    Detail = T("严格模式正在生效，且该程序不在放行名单中。",
                        "Strict mode is active and this program is not in the allow list."),
                });
            }
            else
            {
                checks.Add(new DiagnosisCheckDto
                {
                    Id = "strict_mode",
                    Status = "ok",
                    Detail = F("严格模式放行名单包含该程序（当前放行 {0} 个程序）。",
                        "The strict-mode allow list contains this program ({0} permitted).",
                        permitted.Count),
                });
            }
        }
        else
        {
            checks.Add(new DiagnosisCheckDto
            {
                Id = "strict_mode",
                Status = "ok",
                Detail = T("严格模式未开启。", "Strict mode is off."),
            });
        }

        string verdict;
        string summary;

        switch (outcome.Verdict)
        {
            case DiagnosisVerdictKind.BlockedByRule:
                verdict = "blocked_by_rule";
                if (outcome.BlockingRules.Count > 0)
                {
                    var name = outcome.BlockingRules[0].Name;
                    summary = F("被阻止规则「{0}」拦截。", "Blocked by rule '{0}'.", name);
                    checks.Add(new DiagnosisCheckDto
                    {
                        Id = "rules",
                        Status = "blocked",
                        Detail = F("命中阻止规则「{0}」。", "Matched block rule '{0}'.", name),
                    });
                }
                else
                {
                    var name = outcome.MatchedIpRules[0].Name;
                    summary = F("被 IP 封禁规则「{0}」拦截。", "Blocked by IP rule '{0}'.", name);
                    checks.Add(new DiagnosisCheckDto
                    {
                        Id = "rules",
                        Status = "blocked",
                        Detail = F("命中 IP 封禁规则「{0}」。", "Matched IP block rule '{0}'.", name),
                    });
                }

                if (outcome.AllowingRules.Count > 0)
                {
                    checks.Add(new DiagnosisCheckDto
                    {
                        Id = "allow_rule",
                        Status = "info",
                        Detail = T("也存在允许规则，但普通阻止规则权重更高，仍会拦截。",
                            "An allow rule also exists, but a normal block rule has higher weight and still blocks."),
                    });
                }

                actions.Add("open_rule");
                if (activePolicy is not null)
                {
                    actions.Add("open_policy");
                }

                break;

            case DiagnosisVerdictKind.BlockedByStrictMode:
                verdict = "blocked_by_strict_mode";
                summary = T("严格模式正在生效，且该程序不在放行名单中。",
                    "Strict mode is active and this program is not in the allow list.");
                actions.Add("open_whitelist");
                actions.Add("open_strict_mode");
                break;

            case DiagnosisVerdictKind.BlockedByTemporaryBlock:
                verdict = "blocked_by_temporary_block";
                summary = T("该程序正被新程序提醒的临时阻止拦截。",
                    "This program is currently blocked by the new-program temporary block.");
                checks.Add(new DiagnosisCheckDto
                {
                    Id = "temporary_block",
                    Status = "blocked",
                    Detail = T("新程序临时阻止生效中。", "The new-program temporary block is active."),
                });
                actions.Add("release_temp_block");
                break;

            case DiagnosisVerdictKind.RuleDisabledByPolicy:
                verdict = "rule_disabled_by_policy";
                summary = T("匹配的阻止规则被当前网络策略停用。",
                    "The matching block rule is disabled by the active network policy.");
                actions.Add("open_policy");
                actions.Add("open_rule");
                break;

            case DiagnosisVerdictKind.Unknown:
                verdict = "unknown";
                if (outcome.UncertainBlockingRules.Count > 0)
                {
                    summary = T("匹配的阻止规则限定了协议/端口；请提供远端地址和端口后再诊断，当前无法确认。",
                        "A matching block rule is restricted by protocol/port; provide the remote address and port to confirm.");
                    actions.Add("open_rule");
                }
                else if (outcome.IpRulesWithoutRemote)
                {
                    summary = T("程序规则未阻止，但存在 IP 封禁规则；请补充远端地址后再诊断。",
                        "No program rule blocks this process, but IP block rules exist; provide a remote address to confirm.");
                    actions.Add("open_rule");
                }
                else
                {
                    summary = T("无法确定阻止原因。", "Unable to determine the blocking cause.");
                }

                break;

            default:
                verdict = "ok";
                summary = outcome.AllowingRules.Count > 0
                    ? T("未发现阻止规则；存在允许规则，普通阻止规则仍会优先。",
                        "No blocking rule found; allow rules exist, and normal block rules still take precedence.")
                    : T("未发现防火墙规则阻止该程序。", "No blocking firewall rule was found for this program.");
                checks.Add(new DiagnosisCheckDto
                {
                    Id = "rules",
                    Status = "ok",
                    Detail = T("没有匹配的阻止规则。", "No matching block rule."),
                });
                actions.Add("open_events");
                break;
        }

        return MakeReport(verdict, summary, path, checks, evidence, actions);
    }
    private RulesView List(ServiceRequest request)
    {
        var list = BuildRuleDtos();

        // 6.7.1：策略生效时，被策略停用（基线有、WFP 没有）的规则也必须返回，
        // 否则策略编辑对话框看不到它们，保存时会被静默删除。
        var activePolicyId = HistoryDatabase.Shared.GetActivePolicyId();
        if (!string.IsNullOrEmpty(activePolicyId))
        {
            var baseSnapshots = LoadBaseRuleSnapshot();
            if (baseSnapshots is not null)
            {
                list = PolicyRulePlanner.MergeRuleList(list, baseSnapshots, _groups.GetGroup);
            }
            else
            {
                ServiceLog.Warning(
                    "WAG-POLICY-040",
                    "Active policy list requested but the baseline is unavailable; returning installed rules only.");
            }
        }

        return new RulesView
        {
            Ok = true,
            Rules = list,
            ActivePolicyId = string.IsNullOrEmpty(activePolicyId) ? null : activePolicyId,
        };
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

        HistoryDatabase.Shared.RemoveRuleHitStat(name);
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
        var deletedNames = new List<string>();

        foreach (var name in names)
        {
            if (RuleEngine.DeleteRule(name))
            {
                deleted++;
                deletedNames.Add(name);
            }
        }

        if (deleted == 0)
        {
            return Fail(request, "规则删除失败。");
        }

        HistoryDatabase.Shared.RemoveRuleHitStats(deletedNames);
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
        var deletedNames = new List<string>();

        foreach (var name in names)
        {
            if (RuleEngine.DeleteRule(name))
            {
                deleted++;
                deletedNames.Add(name);
            }
        }

        if (deleted == 0)
        {
            return Fail(request, "规则删除失败。");
        }

        HistoryDatabase.Shared.RemoveRuleHitStats(deletedNames);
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
        var before = RuleEngine.GetRules()
            .Where(rule => rule.Action == action)
            .Select(rule => rule.Name)
            .ToList();
        var deleted = RuleEngine.DeleteRulesByAction(action);
        var after = RuleEngine.GetRules()
            .Select(rule => rule.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        HistoryDatabase.Shared.RemoveRuleHitStats(before.Where(name => !after.Contains(name)));

        // 删掉对应规则的孤儿分组记录。
        _groups.Prune(after);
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

    /// <summary>CLI --unblock-all：删除本工具创建的全部规则（阻止 + 允许 + IP），不动反扫描/严格模式过滤器。</summary>
    private WriteResult ClearAll(ServiceRequest request)
    {
        var before = RuleEngine.GetRules().Select(rule => rule.Name).ToList();
        var deleted = RuleEngine.DeleteAllManagedRules();
        var after = RuleEngine.GetRules().Select(rule => rule.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        HistoryDatabase.Shared.RemoveRuleHitStats(before.Where(name => !after.Contains(name)));

        _groups.Prune(after);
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
            HistoryDatabase.Shared.RemoveRuleHitStats(removed.Select(item => item.RuleName));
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
