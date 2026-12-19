using System.Diagnostics;
using System.Text.Json;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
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
        return new QueryView
        {
            Ok = true,
            RuleHitStats = HistoryDatabase.Shared.ReadRuleHitStats().ToList(),
            Meta = new QueryMeta
            {
                Revision = _cache.Revision,
                RevisionEpoch = _cache.Epoch,
            },
        };
    }

    private QueryView RecentBlocks(ServiceRequest request)
    {
        var limit = request.QueryLimit > 0 ? request.QueryLimit : 200;
        var blocks = HistoryDatabase.Shared.ReadRecentBlocks(limit);
        if (!string.IsNullOrWhiteSpace(request.RecentBlocksProgramPath))
        {
            blocks = blocks
                .Where(item => string.Equals(
                    item.ProcessPath, request.RecentBlocksProgramPath, StringComparison.OrdinalIgnoreCase))
                .ToList();
        }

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

    private List<PolicyRuleSnapshot>? LoadBaseRuleSnapshot()
    {
        var json = HistoryDatabase.Shared.GetPolicyBaseRulesJson();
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

    private List<PolicyRuleSnapshot> CaptureRuleSnapshot()
    {
        return BuildRuleDtos().Select(dto => new PolicyRuleSnapshot
        {
            Name = dto.Name,
            Kind = dto.Kind,
            Value = dto.Value,
            Action = dto.Action,
            Expiry = dto.Expiry,
            Scope = dto.Scope,
            Group = dto.Group,
        }).ToList();
    }

    private HashSet<string> LibraryRuleNames()
    {
        if (!string.IsNullOrEmpty(HistoryDatabase.Shared.GetActivePolicyId()))
        {
            var baseRules = LoadBaseRuleSnapshot();
            if (baseRules is not null)
            {
                return baseRules.Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
        }

        return BuildRuleDtos().Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private (int Created, int Failed) ApplyPolicySnapshot(IReadOnlyList<PolicyRuleSnapshot> entries)
    {
        RuleEngine.DeleteAllRules();
        using var engine = RuleEngine.OpenBatchEngine();
        var created = 0;
        var failed = 0;

        foreach (var entry in entries)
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

                if (!string.IsNullOrWhiteSpace(entry.Group))
                {
                    _groups.SetGroup(ruleName, entry.Group);
                }

                created++;
            }
            catch (Exception ex)
            {
                failed++;
                ServiceLog.Warning("WAG-POLICY-002", $"Failed to restore rule in policy: {entry.Name}.", ex);
            }
        }

        _groups.Save();
        _cache.Invalidate();
        return (created, failed);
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

        if (existing.Any(p => !string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase)
                              && string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)))
        {
            return FailQuery(request, "已存在同名策略。");
        }

        var requestedRules = (request.PolicyRuleNames ?? new List<string>())
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var library = LibraryRuleNames();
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
        var baseRules = LoadBaseRuleSnapshot() ?? CaptureRuleSnapshot();
        var libraryNames = baseRules.Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var activeNames = policy.RuleNames.Where(libraryNames.Contains).ToList();
        var missing = policy.RuleNames.Where(n => !libraryNames.Contains(n)).ToList();
        var preview = new PolicyActivationPreviewDto
        {
            PolicyId = policy.Id,
            PolicyName = policy.Name,
            ActiveRuleNames = activeNames.ToList(),
            InactiveRuleNames = libraryNames.Where(n => !activeNames.Contains(n, StringComparer.OrdinalIgnoreCase)).ToList(),
            MissingRuleNames = missing.ToList(),
            StrictModeActive = strictActive,
            BlockedReason = strictActive ? "严格模式开启时不能切换网络策略，请先关闭严格模式。" : null,
        };

        if (!request.PolicyConfirm)
        {
            return new QueryView
            {
                Ok = true,
                PolicyPreview = preview,
                Policies = policies.Select(ToPolicyDto).ToList(),
                ActivePolicyId = HistoryDatabase.Shared.GetActivePolicyId(),
            };
        }

        if (strictActive)
        {
            return FailQuery(request, preview.BlockedReason!);
        }

        var previousActive = HistoryDatabase.Shared.GetActivePolicyId();
        var previousPolicy = policies.FirstOrDefault(p =>
            string.Equals(p.Id, previousActive, StringComparison.OrdinalIgnoreCase));
        var selectedSnapshots = baseRules
            .Where(r => activeNames.Contains(r.Name, StringComparer.OrdinalIgnoreCase))
            .ToList();

        try
        {
            var (created, failed) = ApplyPolicySnapshot(selectedSnapshots);
            if (failed > 0)
            {
                ApplyPolicySnapshot(baseRules);
                HistoryDatabase.Shared.SetActivePolicyState(previousActive, SerializePolicySnapshot(baseRules));
                return FailQuery(request, $"策略应用失败：{failed} 条规则未能创建，已恢复原规则。");
            }

            var baseJson = SerializePolicySnapshot(baseRules);
            HistoryDatabase.Shared.SetActivePolicyState(policy.Id, baseJson);
            SaveSnapshotNow();
            ServiceLog.Operation("WAG-POLICY-012", $"Policy activated: {policy.Name} ({created} rules).");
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
            ServiceLog.Warning("WAG-POLICY-003", "Policy activation failed; attempting rollback.", ex);
            try
            {
                ApplyPolicySnapshot(baseRules);
                HistoryDatabase.Shared.SetActivePolicyState(previousActive, SerializePolicySnapshot(baseRules));
            }
            catch (Exception rollbackEx)
            {
                ServiceLog.Warning("WAG-POLICY-004", "Policy rollback failed.", rollbackEx);
            }
            return FailQuery(request, "策略应用失败：" + ex.Message);
        }
    }

    private QueryView PolicyDeactivate(ServiceRequest request)
    {
        var active = HistoryDatabase.Shared.GetActivePolicyId();
        if (string.IsNullOrEmpty(active))
        {
            return Policies(request);
        }

        var baseRules = LoadBaseRuleSnapshot();
        if (baseRules is not null)
        {
            var (created, failed) = ApplyPolicySnapshot(baseRules);
            if (failed > 0)
            {
                return FailQuery(request, $"停用策略时恢复规则失败：{failed} 条未恢复。");
            }
        }

        HistoryDatabase.Shared.SetActivePolicyState(null, null);
        SaveSnapshotNow();
        ServiceLog.Operation("WAG-POLICY-013", "Policy deactivated; all rules restored.");
        return Policies(request);
    }

    private static string SerializePolicySnapshot(List<PolicyRuleSnapshot> rules)
        => JsonSerializer.Serialize(rules, PolicyJsonOptions);

    private static QueryView FailQuery(ServiceRequest request, string error)
        => new() { Ok = false, Error = error };

    private QueryView Diagnose(ServiceRequest request)
    {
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

        var checks = new List<DiagnosisCheckDto>();
        var evidence = new List<DiagnosisEvidenceDto>();
        var actions = new List<string>();
        var verdict = "unknown";
        var summary = string.Empty;

        if (path.Length == 0)
        {
            checks.Add(new DiagnosisCheckDto { Id = "program", Status = "error", Detail = Localizer.T("无法解析目标程序路径。") });
            return new QueryView
            {
                Ok = true,
                Diagnosis = new DiagnosisReportDto
                {
                    ProgramPath = path,
                    Pid = request.DiagnoseProcessId,
                    Verdict = "unknown",
                    Summary = Localizer.T("无法解析目标程序路径。"),
                    Checks = checks,
                    Evidence = evidence,
                    SuggestedActions = actions,
                },
            };
        }

        checks.Add(new DiagnosisCheckDto { Id = "path", Status = "ok", Detail = path });

        if (ProtectedProcesses.IsProtected(path, out var protectedReason))
        {
            verdict = "protected_process";
            summary = Localizer.T("这是系统关键/受保护进程，本工具不会阻止它。");
            checks.Add(new DiagnosisCheckDto { Id = "protected", Status = "ok", Detail = protectedReason });
            return new QueryView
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
                },
            };
        }

        var activePolicyId = HistoryDatabase.Shared.GetActivePolicyId();
        PolicyRecord? activePolicy = null;
        if (!string.IsNullOrEmpty(activePolicyId))
        {
            activePolicy = HistoryDatabase.Shared.ReadPolicies()
                .FirstOrDefault(p => string.Equals(p.Id, activePolicyId, StringComparison.OrdinalIgnoreCase));
        }

        var activePolicyNames = activePolicy?.RuleNames.ToHashSet(StringComparer.OrdinalIgnoreCase)
                                ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var baseSnapshots = activePolicy is not null ? LoadBaseRuleSnapshot() : null;
        var currentRules = _cache.Get(RuleEngine.GetRules);
        var rulesByName = currentRules.ToDictionary(r => r.Name, StringComparer.OrdinalIgnoreCase);

        var matchingBlock = currentRules
            .Where(r => r.Action == FirewallAction.Block
                        && !string.IsNullOrEmpty(r.ApplicationPath)
                        && string.Equals(r.ApplicationPath, path, StringComparison.OrdinalIgnoreCase))
            .ToList();

        // 策略生效时，把被策略停用但存在于基线里的阻止规则也纳入诊断。
        var policyDisabledBlock = false;
        if (baseSnapshots is not null)
        {
            foreach (var snapshot in baseSnapshots)
            {
                if (!string.Equals(snapshot.Action, "block", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(snapshot.Kind, "ip", StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(snapshot.Value, path, StringComparison.OrdinalIgnoreCase)
                    || rulesByName.ContainsKey(snapshot.Name))
                {
                    continue;
                }

                policyDisabledBlock = true;
                checks.Add(new DiagnosisCheckDto
                {
                    Id = "policy_rule",
                    Status = "info",
                    Detail = Localizer.F("规则「{0}」被当前策略停用。", snapshot.Name),
                });

                evidence.Add(new DiagnosisEvidenceDto
                {
                    Kind = "rule",
                    Name = snapshot.Name,
                    Action = snapshot.Action,
                    Scope = snapshot.Scope,
                    Expiry = snapshot.Expiry,
                    Detail = Localizer.T("被当前策略停用"),
                });
            }
        }

        if (matchingBlock.Count > 0)
        {
            verdict = "blocked_by_rule";
            var rule = matchingBlock[0];
            summary = Localizer.F("被阻止规则「{0}」拦截。", rule.Name);
            foreach (var item in matchingBlock)
            {
                evidence.Add(new DiagnosisEvidenceDto
                {
                    Kind = "rule",
                    Name = item.Name,
                    Action = "block",
                    Scope = item.Scope.Encode(),
                    Expiry = item.Expiry.Encode(),
                    Detail = Localizer.T("命中的阻止规则"),
                });
            }
            actions.Add("open_rule");
            if (activePolicy is not null)
            {
                actions.Add("open_policy");
            }
        }
        else if (StrictModeHost.IsEnabled)
        {
            var permitted = StrictModeManager.PermittedPrograms;
            if (!permitted.Any(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase)))
            {
                verdict = "blocked_by_strict_mode";
                summary = Localizer.T("严格模式正在生效，且该程序不在放行名单中。");
                checks.Add(new DiagnosisCheckDto
                {
                    Id = "strict_mode",
                    Status = "blocked",
                    Detail = Localizer.F("当前严格模式放行 {0} 个程序。", permitted.Count),
                });
                actions.Add("open_whitelist");
                actions.Add("open_strict_mode");
            }
            else
            {
                checks.Add(new DiagnosisCheckDto { Id = "strict_mode", Status = "ok", Detail = Localizer.T("严格模式放行名单包含该程序。") });
            }
        }
        else
        {
            checks.Add(new DiagnosisCheckDto { Id = "strict_mode", Status = "ok", Detail = Localizer.T("严格模式未开启。") });
        }

        if ((verdict == "unknown" || verdict == "ok") && policyDisabledBlock)
        {
            verdict = "rule_disabled_by_policy";
            summary = Localizer.T("匹配的阻止规则被当前网络策略停用。");
            actions.Add("open_policy");
            actions.Add("open_rule");
        }

        if (verdict == "unknown" || verdict == "ok")
        {
            if (NewProgramGuardHost.GuardedPaths.Any(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase)))
            {
                verdict = "blocked_by_temporary_block";
                summary = Localizer.T("该程序正被新程序提醒的临时阻止拦截。");
                checks.Add(new DiagnosisCheckDto { Id = "temporary_block", Status = "blocked", Detail = Localizer.T("新程序临时阻止生效中。") });
                actions.Add("release_temp_block");
            }
            else
            {
                verdict = "ok";
                summary = Localizer.T("未发现防火墙规则阻止该程序。");
                checks.Add(new DiagnosisCheckDto { Id = "rules", Status = "ok", Detail = Localizer.T("没有匹配的阻止规则。") });
                actions.Add("open_events");
            }
        }

        if (matchingBlock.Count == 0 && verdict != "blocked_by_rule" && activePolicy is not null)
        {
            // 只有命中基线里被策略停用的规则时才给出策略提示。
        }

        return new QueryView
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
                StrictModeActive = StrictModeHost.IsEnabled,
            },
        };
    }

    private RulesView List(ServiceRequest request)
    {
        var list = BuildRuleDtos();

        // 策略生效时，被策略停用的规则仍保留在规则库里，只是不安装到 WFP。
        var activePolicyId = HistoryDatabase.Shared.GetActivePolicyId();
        if (!string.IsNullOrEmpty(activePolicyId))
        {
            var baseSnapshots = LoadBaseRuleSnapshot();
            var policy = HistoryDatabase.Shared.ReadPolicies()
                .FirstOrDefault(p => string.Equals(p.Id, activePolicyId, StringComparison.OrdinalIgnoreCase));
            if (baseSnapshots is not null && policy is not null)
            {
                var present = list.Select(r => r.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var snapshot in baseSnapshots)
                {
                    if (present.Contains(snapshot.Name)
                        || !policy.RuleNames.Contains(snapshot.Name, StringComparer.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var group = _groups.GetGroup(snapshot.Name);
                    list.Add(new RuleDto
                    {
                        Name = snapshot.Name,
                        Kind = snapshot.Kind,
                        Value = snapshot.Value,
                        Action = snapshot.Action,
                        Expiry = snapshot.Expiry,
                        Scope = snapshot.Scope,
                        Group = string.IsNullOrWhiteSpace(group) ? snapshot.Group : group,
                        Enabled = false,
                    });
                }
            }
        }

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
