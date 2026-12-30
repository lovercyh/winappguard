using System.Text;
using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Diagnostics.AntiScan;
using WinAppGuard.Core.Diagnostics.NetworkDetection;
using WinAppGuard.Core.Diagnostics.Traffic;
using WinAppGuard.Core.ProtectedMode;
using WinAppGuard.Core.Storage;
using WinAppGuard.Core.Wfp;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Core;

/// <summary>
/// 命令行模式（无人值守）的实现。
///
/// ==================== 为什么这里不弹确认框 ====================
/// 项目的硬性约定是「所有会改系统状态的操作必须弹确认框」，而命令行模式的全部意义
/// 就是**无人值守** —— 弹一个框就把自动化废了。
///
/// 所以这里的约定是：「**命令行参数本身就是明确指令**」，和 netsh / iptables
/// 那类工具的习惯一致。补偿措施有三道：
///   1. 写命令要求管理员权限（未提权时直接返回 3，不静默）；
///   2. 批量 / 不可逆操作额外要求 <c>--yes</c>，并支持 <c>--dry-run</c>；
///   3. 每条命令都逐条打印它做了什么，并给出明确的退出码。
///
/// **图形界面里的操作一条都没放宽** —— 那边照旧每条都要确认。
/// ==========================================================
/// </summary>
internal static class CliRunner
{
    internal const int ExitOk = 0;
    internal const int ExitUsage = 1;
    internal const int ExitFailed = 2;
    internal const int ExitNotAdmin = 3;
    internal const int ExitNotFound = 4;

    /// <summary>6.7.1：--diagnose 专用退出码：诊断确认被规则/严格模式/临时阻止/策略停用拦截。</summary>
    internal const int ExitDiagnoseBlocked = 10;

    /// <summary>当前程序版本（不带 +commit）。</summary>
    internal static string VersionText => BuildVersionText();

    /// <summary>执行一条命令行指令，返回进程退出码。</summary>
    internal static int Run(CommandLineOptions options)
    {
        switch (options.Kind)
        {
            case CommandKind.Help:
                Console.Write(CliText.Usage);
                return ExitOk;

            case CommandKind.Invalid:
                return Fail(options, "BAD_ARGUMENT",
                    Localizer.IsEnglish
                        ? $"Bad argument: {options.Error}"
                        : $"参数错误：{options.Error}",
                    ExitUsage, showUsage: true);

            case CommandKind.Version:
                return RunVersion(options);

            case CommandKind.LogPath:
                return RunLogPath(options);

            case CommandKind.AuditTail:
                return RunAuditTail(options);
        }

        var needsElevation = options.Kind is CommandKind.Block
            or CommandKind.Unblock
            or CommandKind.UnblockAll
            or CommandKind.Migrate
            or CommandKind.Recover
            or CommandKind.ImportRules
            or CommandKind.NetworkBlock
            or CommandKind.NetworkUnblock
            or CommandKind.NetworkUnblockAll
            or CommandKind.NetworkSetAdapter
            or CommandKind.NetworkSetCategories
            or CommandKind.PolicyActivate
            or CommandKind.PolicyDeactivate;

        if (options.Kind is (CommandKind.PolicyActivate or CommandKind.PolicyDeactivate)
            && !options.Confirmed)
        {
            needsElevation = false;
        }

        // 预览不写系统，不应因为没提权就直接拒绝。
        if (options.DryRun
            && options.Kind is (CommandKind.Block or CommandKind.Unblock or CommandKind.ImportRules))
        {
            needsElevation = false;
        }

        // 批量阻止未带 --yes 时只做预览，也不写系统。
        if (options.Kind == CommandKind.Block
            && !options.Confirmed
            && options.ProgramPath?.StartsWith('@') == true)
        {
            needsElevation = false;
        }

        if (needsElevation && !AdminHelper.IsRunningAsAdmin())
        {
            return Fail(options, "NOT_ELEVATED",
                Localizer.IsEnglish
                    ? "Administrator rights required: run this from an elevated terminal."
                    : "需要管理员权限：请从「以管理员身份运行」的终端里执行本命令。",
                ExitNotAdmin);
        }

        if (options.Kind is not (CommandKind.Migrate or CommandKind.Recover)
            && !ProtectedModeClient.TryConfigureSigner(out _, out var authError))
        {
            return Fail(options, "OWNER_KEY_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"This account is not the owner, or the key is unavailable: {authError}"
                    : $"当前账户不是所有者，或密钥不可用：{authError}",
                ExitFailed);
        }

        try
        {
            return options.Kind switch
            {
                CommandKind.Block => RunBlock(options),
                CommandKind.ListBlocked => RunListBlocked(options),
                CommandKind.UnblockAll => RunUnblockAll(options),
                CommandKind.Migrate => RunMigrate(options),
                CommandKind.Recover => RunRecover(options),
                CommandKind.Status => RunStatus(options),
                CommandKind.ServiceStatus => RunStatus(options),
                CommandKind.ListRules => RunListRules(options),
                CommandKind.Unblock => RunUnblock(options),
                CommandKind.ExportRules => RunExportRules(options),
                CommandKind.ImportRules => RunImportRules(options),
                CommandKind.NetworkStatus => RunNetworkStatus(options),
                CommandKind.NetworkAlerts => RunNetworkAlerts(options),
                CommandKind.NetworkAck => RunNetworkAck(options),
                CommandKind.NetworkClear => RunNetworkClear(options),
                CommandKind.NetworkBlock => RunNetworkBlock(options),
                CommandKind.NetworkUnblock => RunNetworkUnblock(options),
                CommandKind.NetworkUnblockAll => RunNetworkUnblockAll(options),
                CommandKind.NetworkSetAdapter => RunNetworkSetAdapter(options),
                CommandKind.NetworkSetCategories => RunNetworkSetCategories(options),
                CommandKind.Doctor => RunDoctor(options),
                CommandKind.Connections => RunConnections(options),
                CommandKind.Dns => RunDns(options),
                CommandKind.Diagnose => RunDiagnose(options),
                CommandKind.RuleStats => RunRuleStats(options),
                CommandKind.RecentBlocks => RunRecentBlocks(options),
                CommandKind.PolicyList => RunPolicyList(options),
                CommandKind.PolicyShow => RunPolicyShow(options),
                CommandKind.PolicyActivate => RunPolicyActivate(options),
                CommandKind.PolicyDeactivate => RunPolicyDeactivate(options),
                _ => ExitOk,
            };
        }
        catch (Exception ex)
        {
            // 命令行模式绝不能把异常抛给 Windows 的崩溃框 —— 无人值守时会卡住。
            return Fail(options, "EXECUTION_FAILED",
                Localizer.IsEnglish
                    ? $"Execution failed: {ex.Message}"
                    : $"执行失败：{ex.Message}",
                ExitFailed);
        }
    }

    // ==================================================================
    // 只读命令
    // ==================================================================

    private static int RunVersion(CommandLineOptions options)
    {
        var data = new
        {
            version = VersionText,
            protocolVersion = ServiceProtocol.Version,
        };

        if (IsJson(options))
        {
            CliJson.WriteSuccess(data, VersionText);
        }
        else
        {
            Console.WriteLine($"WinAppGuard {VersionText}");
        }

        return ExitOk;
    }

    private static int RunLogPath(CommandLineOptions options)
    {
        var serviceLog = Path.Combine(ServicePaths.DataDirectory, "logs");
        var data = new
        {
            localLog = LocalLog.LogDirectory,
            serviceLog,
        };

        if (IsJson(options))
        {
            CliJson.WriteSuccess(data, VersionText);
        }
        else
        {
            Console.WriteLine($"# {T("本地日志", "Local log")}\t{LocalLog.LogDirectory}");
            Console.WriteLine($"# {T("服务日志", "Service log")}\t{serviceLog}");
        }

        return ExitOk;
    }

    private static int RunStatus(CommandLineOptions options)
    {
        var status = ServiceClient.TryGetStatus(TimeSpan.FromSeconds(5));

        if (status is null)
        {
            return Fail(options, "SERVICE_UNAVAILABLE",
                Localizer.IsEnglish
                    ? "The guard service is not responding."
                    : "防护服务没有响应。",
                ExitFailed);
        }

        var network = QueryNetwork(out var networkError);
        var ids = QueryIds(out var idsError);

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                service = BuildStatusSummary(status),
                network = network?.Status,
                networkError,
                ids = ids?.IdsStatus,
                idsError,
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.WriteLine($"# WinAppGuard {VersionText} · {T("协议", "protocol")} {status.ProtocolVersion}");
            Console.WriteLine($"{T("服务版本", "Service version")}\t{status.ServiceVersion}");
            Console.WriteLine($"{T("WFP 子层", "WFP sublayer")}\t{(status.SublayerPresent ? T("存在", "present") : T("缺失", "missing"))}");
            Console.WriteLine($"{T("规则", "Rules")}\t{T("阻止", "block")} {status.BlockRuleCount} · {T("允许", "allow")} {status.AllowRuleCount} · IP {status.IpRuleCount}");
            Console.WriteLine($"{T("严格模式", "Strict mode")}\t{(status.StrictModeActive ? T("开启", "on") : T("关闭", "off"))}");
            Console.WriteLine($"{T("临时锁网", "Timed lockdown")}\t{(status.StrictModeLockdownActive ? $"{status.StrictModeLockdownRemainingSeconds} {T("秒", "s")}" : T("无", "none"))}");
            Console.WriteLine($"{T("审计", "Audit")}\t{(status.AuditCollecting ? T("采集中", "collecting") : T("关闭", "off"))}");
            Console.WriteLine($"{T("流量", "Traffic")}\t{(status.TrafficCollecting ? T("采集中", "collecting") : T("关闭", "off"))} · {T("事件", "events")} {status.TrafficEventsSeen}");
            Console.WriteLine($"{T("IDS", "IDS")}\t{(status.IdsEnabled ? T("开启", "on") : T("关闭", "off"))} · {T("未读", "unread")} {status.IdsAlertsNew} · flow {status.IdsFlowCount}");
            Console.WriteLine($"{T("网络检测", "Network detection")}\t{(network?.Status is { Running: true } ? T("运行中", "running") : T("未运行", "not running"))}" +
                              (network?.Status?.CaptureDeviceName is { Length: > 0 } name
                                  ? $" · {T("监听", "capturing on")} {name}"
                                  : string.Empty));
            Console.WriteLine($"{T("告警", "Alerts")}\t{network?.Alerts.Count ?? 0} · {T("活动拦截", "active blocks")} {network?.Blocks.Count ?? 0}");
            Console.WriteLine($"{T("Npcap", "Npcap")}\t{(NpcapLocator.IsAvailable ? T("可用", "available") : T("不可用", "unavailable"))}");
            Console.WriteLine($"{T("所有者", "Owner")}\t{status.ProtectedModeOwner ?? T("未知", "unknown")}");
            Console.WriteLine($"{T("服务日志", "Service log")}\t{Path.Combine(ServicePaths.DataDirectory, "logs")}");
        }

        return ExitOk;
    }

    private static int RunListBlocked(CommandLineOptions options)
    {
        var all = QueryRules(out var error);

        if (all is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {error}"
                    : $"读取规则失败：{error}",
                ExitFailed);
        }

        var blocked = all
            .Where(rule => string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase))
            .ToList();
        var allowCount = all.Count - blocked.Count;

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                blocked = blocked.Count,
                allow = allowCount,
                rules = blocked,
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.Write(CliText.BuildListBlockedOutput(blocked, allowCount, VersionText));
        }

        return ExitOk;
    }

    private static int RunListRules(CommandLineOptions options)
    {
        var all = QueryRules(out var error);

        if (all is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {error}"
                    : $"读取规则失败：{error}",
                ExitFailed);
        }

        var action = options.Action ?? "all";
        var rules = action == "all"
            ? all
            : all.Where(rule => string.Equals(
                    rule.Action, action, StringComparison.OrdinalIgnoreCase))
                .ToList();

        if (options.LimitSpecified)
        {
            rules = rules.Take(options.Limit).ToList();
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                action,
                count = rules.Count,
                rules,
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.WriteLine($"# WinAppGuard {VersionText} — {T("规则", "rules")}：{rules.Count} {T("条", "entry/entries")}（{action}）");
            Console.WriteLine(T(
                "# 规则名\t程序路径 / IP\t动作\t自动解除\t分组\t范围",
                "# name\tprogram / IP\taction\texpiry\tgroup\tscope"));

            foreach (var rule in rules)
            {
                Console.WriteLine(
                    $"{rule.Name}\t{rule.Value}\t{rule.Action}\t{DescribeExpiry(rule.Expiry)}\t{rule.Group}\t{rule.Scope}");
            }
        }

        return ExitOk;
    }

    // ==================================================================
    // 写命令
    // ==================================================================

    private static int RunBlock(CommandLineOptions options)
    {
        var expiry = options.Minutes is { } minutes
            ? RuleExpiry.At(DateTime.UtcNow.AddMinutes(minutes)).Encode()
            : options.UntilReboot
                ? RuleExpiry.OnNextBoot(SystemUptime.BootTimeUtc).Encode()
                : null;

        if (options.ProgramPath!.StartsWith('@'))
        {
            return RunBlockBatch(options, options.ProgramPath[1..], expiry);
        }

        // 路径校验仍在客户端做一次（服务端会再做一次，安全闸没有放宽）。
        var fullPath = FirewallManager.ValidateProgramPath(options.ProgramPath!, forBlocking: true);

        if (options.DryRun)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new
                {
                    changed = false,
                    dryRun = true,
                    path = fullPath,
                    expiry,
                }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine($"# 预览：将阻止 {fullPath}" +
                                  (string.IsNullOrEmpty(expiry) ? "（永久）" : $"（{DescribeExpiry(expiry)}）"));
            }

            return ExitOk;
        }

        var before = QueryRules(out var queryError);

        if (before is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {queryError}"
                    : $"读取规则失败：{queryError}",
                ExitFailed);
        }

        var alreadyBlocked = before.Any(rule =>
            string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase)
            && string.Equals(rule.Value, fullPath, StringComparison.OrdinalIgnoreCase));

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.AddProgramRule,
                Value = fullPath,
                Action = "block",
                Expiry = expiry,
            },
            TimeSpan.FromSeconds(15),
            out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "BLOCK_FAILED",
                Localizer.IsEnglish
                    ? $"Block failed: {response?.Error ?? error}"
                    : $"阻止失败：{response?.Error ?? error}",
                ExitFailed);
        }

        var after = QueryRules(out _);
        var ruleName = after?
            .FirstOrDefault(rule =>
                string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase)
                && string.Equals(rule.Value, fullPath, StringComparison.OrdinalIgnoreCase))?
            .Name ?? "(服务未返回规则名)";

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = !alreadyBlocked,
                path = fullPath,
                ruleName,
                expiry,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(alreadyBlocked
                ? $"该程序已经在阻止列表中：{fullPath}"
                : $"已阻止：{fullPath}");

            Console.WriteLine(Localizer.IsEnglish
                ? $"  Rule name: {ruleName}"
                : $"  规则名：{ruleName}");

            if (!string.IsNullOrEmpty(expiry))
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? $"  Expiry: {DescribeExpiry(expiry)}"
                    : $"  自动解除：{DescribeExpiry(expiry)}");
            }
        }

        LocalLog.Operation($"命令行：阻止联网 {fullPath}（规则 {ruleName}）");
        return ExitOk;
    }

    private static int RunBlockBatch(
        CommandLineOptions options, string listPath, string? expiry)
    {
        string[] lines;

        try
        {
            lines = File.ReadAllLines(Path.GetFullPath(listPath), Encoding.UTF8);
        }
        catch (Exception ex)
        {
            return Fail(options, "BATCH_READ_FAILED",
                Localizer.IsEnglish
                    ? $"Cannot read the list: {ex.Message}"
                    : $"读取列表失败：{ex.Message}",
                ExitFailed);
        }

        var paths = lines
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .ToList();

        if (paths.Count == 0)
        {
            return Fail(options, "BATCH_EMPTY",
                Localizer.IsEnglish
                    ? "The list contains no program paths."
                    : "列表里没有程序路径。",
                ExitUsage);
        }

        var valid = new List<string>();
        var invalid = new List<string>();

        foreach (var path in paths)
        {
            try
            {
                valid.Add(FirewallManager.ValidateProgramPath(path, forBlocking: true));
            }
            catch (Exception ex)
            {
                invalid.Add($"{path}: {ex.Message}");
            }
        }

        if (options.DryRun)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new
                {
                    dryRun = true,
                    valid,
                    invalid,
                    expiry,
                }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine($"# 预览：将阻止 {valid.Count} 个程序" +
                                  (string.IsNullOrEmpty(expiry) ? "（永久）" : $"（{DescribeExpiry(expiry)}）"));

                foreach (var path in valid)
                {
                    Console.WriteLine($"  {path}");
                }

                foreach (var error in invalid)
                {
                    Console.WriteLine($"  ! {error}");
                }
            }

            return invalid.Count == 0 ? ExitOk : ExitFailed;
        }

        if (!options.Confirmed)
        {
            if (IsJson(options))
            {
                CliJson.WriteError(
                    "CONFIRMATION_REQUIRED",
                    Localizer.IsEnglish
                        ? "Add --yes to block all programs in the list."
                        : "确认批量阻止请加 --yes。");
            }
            else
            {
                Console.WriteLine($"# 将阻止 {valid.Count} 个程序" +
                                  (string.IsNullOrEmpty(expiry) ? "（永久）" : $"（{DescribeExpiry(expiry)}）"));

                foreach (var path in valid)
                {
                    Console.WriteLine($"  {path}");
                }

                foreach (var error in invalid)
                {
                    Console.WriteLine($"  ! {error}");
                }

                Console.WriteLine(Localizer.IsEnglish
                    ? "Nothing was changed. Add --yes to confirm:"
                    : "没有改动任何东西。确认要批量阻止就再加一个 --yes：");
                Console.WriteLine(
                    $"  WinAppGuard.exe --block \"@{listPath}\" --yes");
            }

            return ExitUsage;
        }

        var created = 0;
        var failures = new List<string>(invalid);

        foreach (var path in valid)
        {
            var response = ServiceClient.TryRequest(
                new ServiceRequest
                {
                    Command = ServiceProtocol.Commands.AddProgramRule,
                    Value = path,
                    Action = "block",
                    Expiry = expiry,
                },
                TimeSpan.FromSeconds(15),
                out var error);

            if (response is { Ok: true })
            {
                created++;
            }
            else
            {
                failures.Add($"{path}: {response?.Error ?? error}");
            }
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = created > 0,
                created,
                failed = failures.Count,
                failures,
                expiry,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Blocked {created} program(s)."
                : $"已阻止 {created} 个程序。");

            foreach (var failure in failures)
            {
                Console.Error.WriteLine($"  ! {failure}");
            }
        }

        LocalLog.Operation($"命令行：批量阻止 {created} 个程序（失败 {failures.Count}）");
        return failures.Count == 0 ? ExitOk : ExitFailed;
    }

    private static int RunUnblock(CommandLineOptions options)
    {
        if (options.ProgramPath?.StartsWith('@') == true
            && string.IsNullOrWhiteSpace(options.RuleName))
        {
            return RunUnblockBatch(options, options.ProgramPath[1..]);
        }

        var all = QueryRules(out var error);

        if (all is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {error}"
                    : $"读取规则失败：{error}",
                ExitFailed);
        }

        List<RuleDto> matched;

        if (!string.IsNullOrWhiteSpace(options.RuleName))
        {
            matched = all.Where(rule =>
                    string.Equals(rule.Name, options.RuleName, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase))
                .ToList();
        }
        else
        {
            var path = TryResolvePath(options.ProgramPath!);

            matched = all.Where(rule =>
                    string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase)
                    && (string.Equals(rule.Value, path, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(rule.Value, options.ProgramPath, StringComparison.OrdinalIgnoreCase)))
                .ToList();
        }

        if (matched.Count == 0)
        {
            if (options.RequireMatch)
            {
                return Fail(options, "NOT_FOUND",
                    Localizer.IsEnglish
                        ? "No matching block rule was found."
                        : "没有找到匹配的阻止规则。",
                    ExitNotFound);
            }

            if (IsJson(options))
            {
                CliJson.WriteSuccess(new { changed = false, deleted = 0 }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? "No matching block rule was found; nothing changed."
                    : "没有找到匹配的阻止规则；没有改动任何东西。");
            }

            return ExitOk;
        }

        if (options.DryRun)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new
                {
                    changed = false,
                    dryRun = true,
                    wouldDelete = matched,
                }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine($"# 预览：将删除 {matched.Count} 条阻止规则");
                foreach (var rule in matched)
                {
                    Console.WriteLine(CliText.FormatRuleLine(rule));
                }
            }

            return ExitOk;
        }

        var deleted = 0;
        var failures = new List<string>();

        foreach (var rule in matched)
        {
            var response = ServiceClient.TryRequest(
                new ServiceRequest
                {
                    Command = ServiceProtocol.Commands.DeleteRule,
                    RuleName = rule.Name,
                },
                TimeSpan.FromSeconds(15),
                out var deleteError);

            if (response is { Ok: true })
            {
                deleted++;
            }
            else
            {
                failures.Add($"{rule.Name}: {response?.Error ?? deleteError}");
            }
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = deleted > 0,
                deleted,
                failed = failures.Count,
                failures,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Deleted {deleted} block rule(s)."
                : $"已删除 {deleted} 条阻止规则。");

            foreach (var failure in failures)
            {
                Console.Error.WriteLine($"  ! {failure}");
            }
        }

        if (deleted > 0)
        {
            LocalLog.Operation($"命令行：解除阻止 {deleted} 条");
        }

        return failures.Count == 0 ? ExitOk : ExitFailed;
    }

    private static int RunUnblockBatch(CommandLineOptions options, string listPath)
    {
        string[] lines;

        try
        {
            lines = File.ReadAllLines(Path.GetFullPath(listPath), Encoding.UTF8);
        }
        catch (Exception ex)
        {
            return Fail(options, "BATCH_READ_FAILED",
                Localizer.IsEnglish
                    ? $"Cannot read the list: {ex.Message}"
                    : $"读取列表失败：{ex.Message}",
                ExitFailed);
        }

        var paths = lines
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .Select(TryResolvePath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (paths.Count == 0)
        {
            return Fail(options, "BATCH_EMPTY",
                Localizer.IsEnglish
                    ? "The list contains no program paths."
                    : "列表里没有程序路径。",
                ExitUsage);
        }

        var all = QueryRules(out var error);

        if (all is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {error}"
                    : $"读取规则失败：{error}",
                ExitFailed);
        }

        var matched = all
            .Where(rule => string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase)
                           && paths.Contains(rule.Value, StringComparer.OrdinalIgnoreCase))
            .GroupBy(rule => rule.Name, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();

        if (matched.Count == 0)
        {
            if (options.RequireMatch)
            {
                return Fail(options, "NOT_FOUND",
                    Localizer.IsEnglish
                        ? "No matching block rule was found."
                        : "没有找到匹配的阻止规则。",
                    ExitNotFound);
            }

            if (IsJson(options))
            {
                CliJson.WriteSuccess(new { changed = false, deleted = 0 }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? "No matching block rule was found; nothing changed."
                    : "没有找到匹配的阻止规则；没有改动任何东西。");
            }

            return ExitOk;
        }

        if (options.DryRun)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new
                {
                    changed = false,
                    dryRun = true,
                    wouldDelete = matched,
                }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine($"# 预览：将删除 {matched.Count} 条阻止规则");
                foreach (var rule in matched)
                {
                    Console.WriteLine(CliText.FormatRuleLine(rule));
                }
            }

            return ExitOk;
        }

        var deleted = 0;
        var failures = new List<string>();

        foreach (var rule in matched)
        {
            var response = ServiceClient.TryRequest(
                new ServiceRequest
                {
                    Command = ServiceProtocol.Commands.DeleteRule,
                    RuleName = rule.Name,
                },
                TimeSpan.FromSeconds(15),
                out var deleteError);

            if (response is { Ok: true })
            {
                deleted++;
            }
            else
            {
                failures.Add($"{rule.Name}: {response?.Error ?? deleteError}");
            }
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = deleted > 0,
                deleted,
                failed = failures.Count,
                failures,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Deleted {deleted} block rule(s)."
                : $"已删除 {deleted} 条阻止规则。");

            foreach (var failure in failures)
            {
                Console.Error.WriteLine($"  ! {failure}");
            }
        }

        if (deleted > 0)
        {
            LocalLog.Operation($"命令行：批量解除阻止 {deleted} 条");
        }

        return failures.Count == 0 ? ExitOk : ExitFailed;
    }

    private static int RunExportRules(CommandLineOptions options)
    {
        var all = QueryRules(out var error);

        if (all is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {error}"
                    : $"读取规则失败：{error}",
                ExitFailed);
        }

        var action = options.Action ?? "block";
        var document = new RuleExportDocument
        {
            Scope = action,
            ExportedUtc = DateTime.UtcNow,
        };

        foreach (var rule in all.Where(rule => string.Equals(
                     rule.Action, action, StringComparison.OrdinalIgnoreCase)))
        {
            document.Rules.Add(new RuleExportEntry
            {
                Kind = rule.Kind,
                Value = rule.Value,
                Action = rule.Action,
                Expiry = rule.Expiry,
                Group = rule.Group,
                Scope = rule.Scope,
            });
        }

        var path = Path.GetFullPath(options.ProgramPath!);

        if (File.Exists(path) && !options.Confirmed)
        {
            return Fail(options, "FILE_EXISTS",
                Localizer.IsEnglish
                    ? $"The file already exists: {path}. Add --yes to overwrite."
                    : $"文件已存在：{path}。确认覆盖请加 --yes。",
                ExitUsage);
        }

        try
        {
            File.WriteAllText(path, RuleExport.Serialize(document), new UTF8Encoding(false));
        }
        catch (Exception ex)
        {
            return Fail(options, "EXPORT_FAILED",
                Localizer.IsEnglish
                    ? $"Export failed: {ex.Message}"
                    : $"导出失败：{ex.Message}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                path,
                action,
                count = document.Rules.Count,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Exported {document.Rules.Count} {action} rule(s) to {path}."
                : $"已导出 {document.Rules.Count} 条{action}规则到 {path}。");
        }

        return ExitOk;
    }

    private static int RunImportRules(CommandLineOptions options)
    {
        var path = Path.GetFullPath(options.ProgramPath!);
        string json;

        try
        {
            json = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex)
        {
            return Fail(options, "IMPORT_FAILED",
                Localizer.IsEnglish
                    ? $"Cannot read the file: {ex.Message}"
                    : $"读取文件失败：{ex.Message}",
                ExitFailed);
        }

        if (!RuleExport.TryParse(json, out var document, out var parseError)
            || document is null)
        {
            return Fail(options, "IMPORT_INVALID",
                Localizer.IsEnglish
                    ? $"Invalid rule file: {parseError}"
                    : $"规则文件不合法：{parseError}",
                ExitFailed);
        }

        var action = options.Action ?? "block";
        var expected = action == "allow" ? FirewallAction.Allow : FirewallAction.Block;

        if (!RuleExport.TryMatchScope(document, expected, out var scopeError))
        {
            return Fail(options, "IMPORT_SCOPE_MISMATCH", scopeError, ExitFailed);
        }

        if (options.DryRun)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new
                {
                    dryRun = true,
                    action,
                    count = document.Rules.Count,
                    summary = RuleExport.Summarize(document),
                }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine($"# 预览：将导入 {document.Rules.Count} 条{action}规则");
                Console.WriteLine(RuleExport.Summarize(document));
            }

            return ExitOk;
        }

        if (!options.Confirmed)
        {
            if (IsJson(options))
            {
                CliJson.WriteError(
                    "CONFIRMATION_REQUIRED",
                    Localizer.IsEnglish
                        ? "Add --yes to import rules."
                        : "确认导入请加 --yes。");
            }
            else
            {
                Console.WriteLine($"# 将导入 {document.Rules.Count} 条{action}规则");
                Console.WriteLine(RuleExport.Summarize(document));
                Console.WriteLine(Localizer.IsEnglish
                    ? "Nothing was imported. Add --yes to confirm:"
                    : "没有导入任何东西。确认要导入就再加一个 --yes：");
                Console.WriteLine($"  WinAppGuard.exe --import-rules \"{path}\" --action {action} --yes");
            }

            return ExitUsage;
        }

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.ImportRules,
                Json = json,
                Action = action,
            },
            TimeSpan.FromSeconds(30),
            out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "IMPORT_FAILED",
                Localizer.IsEnglish
                    ? $"Import failed: {response?.Error ?? error}"
                    : $"导入失败：{response?.Error ?? error}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = response.Affected > 0,
                action,
                created = response.Affected,
                warning = response.Error,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Imported {response.Affected} rule(s)."
                : $"已导入 {response.Affected} 条规则。");

            if (!string.IsNullOrEmpty(response.Error))
            {
                Console.Error.WriteLine($"  ! {response.Error}");
            }
        }

        return ExitOk;
    }

    // ==================================================================
    // 反网络攻击
    // ==================================================================

    private static int RunNetworkStatus(CommandLineOptions options)
    {
        var snapshot = QueryNetwork(out var error);

        if (snapshot is null)
        {
            return Fail(options, "NETWORK_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read network detection status: {error}"
                    : $"读取反网络攻击状态失败：{error}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                status = snapshot.Status,
                settings = snapshot.Settings,
                alerts = snapshot.Alerts.Count,
                activeBlocks = snapshot.Blocks.Count,
            }, VersionText);

            return ExitOk;
        }

        var status = snapshot.Status;

        if (!options.Quiet)
        {
            Console.WriteLine($"# WinAppGuard {VersionText} — {T("反网络攻击", "anti-network attack")}");
            Console.WriteLine($"{T("开关", "Enabled")}\t{(status?.Enabled == true ? T("开启", "on") : T("关闭", "off"))}");
            Console.WriteLine($"Suricata\t{(status?.Running == true ? T("运行中", "running") : T("未运行", "not running"))} · {status?.SuricataVersion ?? T("未知", "unknown")}");
            Console.WriteLine($"{T("规则", "Rules")}\t{status?.RuleCount ?? 0}（{status?.RuleProfile ?? "standard"}）");
            Console.WriteLine($"{T("监听", "Capture")}\t{status?.CaptureDeviceName ?? T("自动", "auto")}");
            Console.WriteLine($"{T("告警", "Alerts")}\t{snapshot.Alerts.Count} · {T("未读", "unread")} {snapshot.Alerts.Count(alert => alert.Status == "new")}");
            Console.WriteLine($"{T("活动拦截", "Active blocks")}\t{snapshot.Blocks.Count}");

            if (!string.IsNullOrWhiteSpace(status?.LastError))
            {
                Console.WriteLine($"{T("最近错误", "Last error")}\t{status.LastError}");
            }
        }

        return ExitOk;
    }

    private static int RunNetworkAlerts(CommandLineOptions options)
    {
        var snapshot = QueryNetwork(out var error);

        if (snapshot is null)
        {
            return Fail(options, "NETWORK_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read network alerts: {error}"
                    : $"读取网络告警失败：{error}",
                ExitFailed);
        }

        var alerts = snapshot.Alerts
            .Where(alert => !options.UnreadOnly || alert.Status == "new")
            .Take(options.Limit)
            .ToList();

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                count = alerts.Count,
                unreadOnly = options.UnreadOnly,
                alerts,
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.WriteLine($"# WinAppGuard {VersionText} — {T("网络告警", "network alerts")}：{alerts.Count} {T("条", "entry/entries")}");
            Console.WriteLine(T(
                "# 时间\t级别\t分类\t状态\t规则\t远端\t进程\t证据",
                "# time\tseverity\tcategory\tstatus\trule\tremote\tprocess\tevidence"));

            foreach (var alert in alerts)
            {
                var statusText = alert.Status switch
                {
                    "new" => T("未读", "unread"),
                    "ack" => T("已读", "read"),
                    _ => alert.Status,
                };

                Console.WriteLine(
                    $"{alert.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\t" +
                    $"{alert.Severity}\t{AlertCategoryText(alert.RuleCategory)}\t{statusText}\t{alert.Signature}\t" +
                    $"{alert.RemoteAddress}:{alert.RemotePort}\t" +
                    $"{alert.ProcessName}\t{alert.Evidence}");
            }
        }

        return ExitOk;
    }

    private static string AlertCategoryText(string? category)
        => NetworkRuleCategories.IsKnown(category)
            ? Localizer.T(NetworkRuleCategories.DisplayName(category!))
            : Localizer.T("未分类");

    private static int RunNetworkAck(CommandLineOptions options)
    {
        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.AlertNetworkAck,
                NetworkAlertId = options.ProgramPath,
            },
            TimeSpan.FromSeconds(10),
            out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "ACK_FAILED",
                Localizer.IsEnglish
                    ? $"Acknowledge failed: {response?.Error ?? error}"
                    : $"标记已读失败：{response?.Error ?? error}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { changed = true, id = options.ProgramPath }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Marked alert {options.ProgramPath} as read."
                : $"已标记告警 {options.ProgramPath} 为已读。");
        }

        return ExitOk;
    }

    private static int RunNetworkClear(CommandLineOptions options)
    {
        if (!options.Confirmed)
        {
            if (IsJson(options))
            {
                CliJson.WriteError(
                    "CONFIRMATION_REQUIRED",
                    Localizer.IsEnglish
                        ? "Add --yes to clear all anti-network attack alerts."
                        : "确认清空反网络攻击告警请加 --yes。");
            }
            else
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? "No alerts were cleared. Add --yes to confirm:"
                    : "没有清空任何告警。确认要清空就再加一个 --yes：");
                Console.WriteLine("  WinAppGuard.exe --network-clear --yes");
            }

            return ExitUsage;
        }

        var response = ServiceClient.TryRequest(
            new ServiceRequest { Command = ServiceProtocol.Commands.AlertNetworkClear },
            TimeSpan.FromSeconds(15),
            out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "CLEAR_FAILED",
                Localizer.IsEnglish
                    ? $"Clear failed: {response?.Error ?? error}"
                    : $"清空失败：{response?.Error ?? error}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { changed = response.Affected > 0, cleared = response.Affected }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Cleared {response.Affected} alert(s)."
                : $"已清空 {response.Affected} 条告警。");
        }

        return ExitOk;
    }

    private static int RunNetworkBlock(CommandLineOptions options)
    {
        if (!options.Confirmed)
        {
            if (IsJson(options))
            {
                CliJson.WriteError(
                    "CONFIRMATION_REQUIRED",
                    Localizer.IsEnglish
                        ? "Add --yes to create a WFP block."
                        : "确认创建 WFP 拦截请加 --yes。");
            }
            else
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? "No block was created. Add --yes to confirm:"
                    : "没有创建拦截。确认要拦截就再加一个 --yes：");
                Console.WriteLine(
                    $"  WinAppGuard.exe --network-block {options.ProgramPath} " +
                    $"--scope {options.Scope} --minutes {options.Minutes ?? 10} --yes");
            }

            return ExitUsage;
        }

        var snapshot = QueryNetwork(out var error);
        var alert = snapshot?.Alerts.FirstOrDefault(item =>
            string.Equals(item.Id, options.ProgramPath, StringComparison.Ordinal));

        if (alert is null)
        {
            return Fail(options, "ALERT_NOT_FOUND",
                Localizer.IsEnglish
                    ? $"Alert {options.ProgramPath} was not found."
                    : $"找不到告警 {options.ProgramPath}。",
                ExitNotFound);
        }

        var kind = options.Scope!;
        var target = kind switch
        {
            "connection" => string.Join('|',
                alert.Protocol,
                alert.LocalAddress,
                alert.LocalPort,
                alert.RemoteAddress,
                alert.RemotePort),
            "ip" => alert.RemoteAddress,
            _ => string.Join('|', alert.RemoteAddress, alert.RemotePort, alert.Protocol),
        };

        var minutes = options.Minutes ?? 10;

        if (minutes is < 1 or > 60)
        {
            return Fail(options, "BAD_MINUTES",
                Localizer.IsEnglish
                    ? "--network-block minutes must be between 1 and 60."
                    : "--network-block 的 --minutes 必须在 1–60 之间。",
                ExitUsage);
        }

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.NetworkDetectionBlock,
                NetworkAlertId = alert.Id,
                NetworkBlockKind = kind,
                NetworkBlockTarget = target,
                NetworkBlockMinutes = minutes,
            },
            TimeSpan.FromSeconds(15),
            out var blockError);

        if (response is not { Ok: true })
        {
            return Fail(options, "BLOCK_FAILED",
                Localizer.IsEnglish
                    ? $"Block failed: {response?.Error ?? blockError}"
                    : $"拦截失败：{response?.Error ?? blockError}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = true,
                kind,
                target,
                minutes,
                alertId = alert.Id,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Blocked {kind} {target} for {minutes} minute(s)."
                : $"已拦截 {kind} {target}，{minutes} 分钟。");
        }

        return ExitOk;
    }

    private static int RunNetworkUnblock(CommandLineOptions options)
    {
        var snapshot = QueryNetwork(out var error);
        var block = snapshot?.Blocks.FirstOrDefault(item =>
            string.Equals(item.Id, options.ProgramPath, StringComparison.Ordinal));

        if (block is null)
        {
            return Fail(options, "BLOCK_NOT_FOUND",
                Localizer.IsEnglish
                    ? $"Block {options.ProgramPath} was not found."
                    : $"找不到拦截 {options.ProgramPath}。",
                ExitNotFound);
        }

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.NetworkDetectionRelease,
                NetworkBlockId = block.Id,
                NetworkAlertId = block.AlertId,
            },
            TimeSpan.FromSeconds(15),
            out var releaseError);

        if (response is not { Ok: true })
        {
            return Fail(options, "RELEASE_FAILED",
                Localizer.IsEnglish
                    ? $"Release failed: {response?.Error ?? releaseError}"
                    : $"释放失败：{response?.Error ?? releaseError}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { changed = true, id = block.Id }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Released block {block.Id}."
                : $"已释放拦截 {block.Id}。");
        }

        return ExitOk;
    }

    private static int RunNetworkUnblockAll(CommandLineOptions options)
    {
        if (!options.Confirmed)
        {
            if (IsJson(options))
            {
                CliJson.WriteError(
                    "CONFIRMATION_REQUIRED",
                    Localizer.IsEnglish
                        ? "Add --yes to release all blocks."
                        : "确认释放全部拦截请加 --yes。");
            }
            else
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? "Nothing was released. Add --yes to confirm:"
                    : "没有释放任何拦截。确认要释放就再加一个 --yes：");
                Console.WriteLine("  WinAppGuard.exe --network-unblock-all --yes");
            }

            return ExitUsage;
        }

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.NetworkDetectionReleaseAll,
                NetworkBlockReleaseAll = true,
            },
            TimeSpan.FromSeconds(15),
            out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "RELEASE_FAILED",
                Localizer.IsEnglish
                    ? $"Release failed: {response?.Error ?? error}"
                    : $"释放失败：{response?.Error ?? error}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { changed = true, released = response.Affected }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Released {response.Affected} block(s)."
                : $"已释放 {response.Affected} 个拦截。");
        }

        return ExitOk;
    }

    private static int RunNetworkSetAdapter(CommandLineOptions options)
    {
        var value = options.ProgramPath!.Trim();
        var auto = string.Equals(value, "auto", StringComparison.OrdinalIgnoreCase);

        if (!auto)
        {
            var adapters = NetworkCaptureDevices.Enumerate();
            var adapter = adapters.FirstOrDefault(item =>
                string.Equals(item.Id, value, StringComparison.OrdinalIgnoreCase));

            if (adapter is null)
            {
                return Fail(options, "ADAPTER_NOT_FOUND",
                    Localizer.IsEnglish
                        ? $"Capture adapter {value} was not found."
                        : $"找不到监听网卡 {value}。",
                    ExitNotFound);
            }
        }

        var snapshot = QueryNetwork(out var error);

        if (snapshot?.Settings is null)
        {
            return Fail(options, "NETWORK_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read network detection settings: {error}"
                    : $"读取反网络攻击设置失败：{error}",
                ExitFailed);
        }

        var settings = snapshot.Settings;
        settings.CaptureDeviceId = auto ? string.Empty : value;

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.NetworkDetectionConfigure,
                NetworkDetectionSettings = settings,
            },
            TimeSpan.FromSeconds(20),
            out var configureError);

        if (response is not { Ok: true })
        {
            return Fail(options, "CONFIGURE_FAILED",
                Localizer.IsEnglish
                    ? $"Failed to set adapter: {response?.Error ?? configureError}"
                    : $"设置监听网卡失败：{response?.Error ?? configureError}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { adapter = auto ? "auto" : value }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Capture adapter set to {(auto ? "auto" : value)}."
                : $"监听网卡已设置为 {(auto ? "自动" : value)}。");
        }

        return ExitOk;
    }

    private static int RunNetworkSetCategories(CommandLineOptions options)
    {
        var requested = (options.ProgramPath ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var unknown = requested.Where(id => !NetworkRuleCategories.IsKnown(id)).ToList();

        if (unknown.Count > 0 || requested.Count == 0)
        {
            return Fail(options, "BAD_CATEGORIES",
                Localizer.IsEnglish
                    ? "Unknown or empty rule category list."
                    : "规则分类为空或包含未知分类。",
                ExitUsage);
        }

        var snapshot = QueryNetwork(out var error);

        if (snapshot?.Settings is null)
        {
            return Fail(options, "NETWORK_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read network detection settings: {error}"
                    : $"读取反网络攻击设置失败：{error}",
                ExitFailed);
        }

        var settings = snapshot.Settings;
        settings.EnabledRuleCategories = requested;

        var response = ServiceClient.TryRequest(
            new ServiceRequest
            {
                Command = ServiceProtocol.Commands.NetworkDetectionConfigure,
                NetworkDetectionSettings = settings,
            },
            TimeSpan.FromSeconds(20),
            out var configureError);

        if (response is not { Ok: true })
        {
            return Fail(options, "CONFIGURE_FAILED",
                Localizer.IsEnglish
                    ? $"Failed to set categories: {response?.Error ?? configureError}"
                    : $"设置规则分类失败：{response?.Error ?? configureError}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { categories = requested }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Rule categories set to: {string.Join(", ", requested)}"
                : $"规则分类已设置为：{string.Join(", ", requested)}");
        }

        return ExitOk;
    }

    // ==================================================================
    // 诊断
    // ==================================================================

    private static int RunDoctor(CommandLineOptions options)
    {
        var checks = new List<DoctorCheck>();
        var status = ServiceClient.TryGetStatus(TimeSpan.FromSeconds(5), out var statusError);

        checks.Add(new DoctorCheck(
            "service",
            status is null ? "FAIL" : "OK",
            status is null
                ? statusError
                  ?? (Localizer.IsEnglish ? "Service is not responding." : "服务没有响应。")
                : (Localizer.IsEnglish ? "Service is running." : "服务正在运行。")));

        // 离线契约校验：每条命令都必须有明确的 v4 请求/响应载荷。
        var contractErrors = new List<string>();

        foreach (var command in CommandPolicyTable.DeclaredCommands())
        {
            try
            {
                _ = PayloadCatalog.RequestTypeFor(command);
                _ = PayloadCatalog.ResponseTypeFor(command);
            }
            catch (Exception ex)
            {
                contractErrors.Add($"{command}: {ex.Message}");
            }
        }

        checks.Add(new DoctorCheck(
            "payload-contract",
            contractErrors.Count == 0 ? "OK" : "FAIL",
            contractErrors.Count == 0
                ? (Localizer.IsEnglish
                    ? $"{CommandPolicyTable.DeclaredCommands().Count} commands have typed v4 payloads."
                    : $"{CommandPolicyTable.DeclaredCommands().Count} 条命令都有 v4 强类型载荷。")
                : string.Join("; ", contractErrors.Take(3))));

        var pipes = ListWinAppGuardPipes();
        checks.Add(new DoctorCheck(
            "control-pipe",
            pipes.Contains(ServiceProtocol.PipeName, StringComparer.OrdinalIgnoreCase)
                ? "OK"
                : pipes.Count > 0 ? "FAIL" : "WARN",
            pipes.Count == 0
                ? (Localizer.IsEnglish
                    ? "No WinAppGuard control pipe is listening."
                    : "没有 WinAppGuard 控制管道在监听。")
                : string.Join(", ", pipes)));

        var logHint = TryReadServiceLogHint(out var logPath);
        checks.Add(new DoctorCheck(
            "service-log",
            logHint is null ? "OK" : "WARN",
            logHint ?? (Localizer.IsEnglish
                ? $"No recent service warnings. ({logPath ?? "log not found"})"
                : $"没有最近的服务警告。（{logPath ?? "未找到日志"}）")));

        var (installedUi, installedService) = GetInstalledVersions();
        var versionsMatch = installedUi is not null
                            && installedService is not null
                            && string.Equals(
                                installedUi, installedService,
                                StringComparison.OrdinalIgnoreCase);

        checks.Add(new DoctorCheck(
            "installed-versions",
            installedService is null ? "WARN" : versionsMatch ? "OK" : "FAIL",
            Localizer.IsEnglish
                ? $"UI {installedUi ?? "not installed"} / service {installedService ?? "not installed"}"
                : $"界面 {installedUi ?? "未安装"} / 服务 {installedService ?? "未安装"}"));

        if (status is not null)
        {
            checks.Add(new DoctorCheck(
                "protocol",
                status.ProtocolVersion == ServiceProtocol.Version ? "OK" : "FAIL",
                Localizer.IsEnglish
                    ? $"client v{ServiceProtocol.Version} / service v{status.ProtocolVersion}, pipe {ServiceProtocol.PipeName}"
                    : $"客户端 v{ServiceProtocol.Version} / 服务 v{status.ProtocolVersion}，管道 {ServiceProtocol.PipeName}"));

            checks.Add(new DoctorCheck(
                "protected-mode",
                status.ProtectedMode ? "OK" : "FAIL",
                status.ProtectedMode
                    ? (Localizer.IsEnglish ? "Owner key loaded." : "所有者密钥已加载。")
                    : (Localizer.IsEnglish ? "Owner key is not loaded." : "所有者密钥未加载。")));

            checks.Add(new DoctorCheck(
                "wfp-sublayer",
                status.SublayerPresent ? "OK" : "FAIL",
                status.SublayerPresent
                    ? (Localizer.IsEnglish ? "WFP sublayer is present." : "WFP 子层存在。")
                    : (Localizer.IsEnglish ? "WFP sublayer is missing." : "WFP 子层缺失。")));

            checks.Add(new DoctorCheck(
                "rules",
                "OK",
                Localizer.IsEnglish
                    ? $"block {status.BlockRuleCount}, allow {status.AllowRuleCount}, ip {status.IpRuleCount}"
                    : $"阻止 {status.BlockRuleCount}，允许 {status.AllowRuleCount}，IP {status.IpRuleCount}"));

            checks.Add(new DoctorCheck(
                "traffic",
                status.TrafficCollecting ? "OK" : "WARN",
                status.TrafficCollecting
                    ? (Localizer.IsEnglish ? "Traffic collection is running." : "流量采集运行中。")
                    : (Localizer.IsEnglish ? "Traffic collection is not running." : "流量采集未运行。")));

            checks.Add(new DoctorCheck(
                "ids",
                status.IdsCollecting ? "OK" : "WARN",
                status.IdsCollecting
                    ? (Localizer.IsEnglish ? "IDS is collecting." : "IDS 采集中。")
                    : (Localizer.IsEnglish ? "IDS is not collecting." : "IDS 未采集。")));

            var network = QueryNetwork(out var networkError);

            checks.Add(new DoctorCheck(
                "network-detection",
                network?.Status is { Running: true } ? "OK" : "WARN",
                network?.Status is { Running: true }
                    ? (Localizer.IsEnglish
                        ? $"Suricata running; capture adapter: {network.Status.CaptureDeviceName ?? "auto"}."
                        : $"Suricata 运行中；监听网卡：{network.Status.CaptureDeviceName ?? "自动"}。")
                    : (networkError ?? (Localizer.IsEnglish ? "Suricata is not running." : "Suricata 未运行。"))));
        }

        var state = NpcapLocator.GetState(out var npcapVersion);
        var npcapUsable = state is NpcapState.Ok or NpcapState.Unknown;
        checks.Add(new DoctorCheck(
            "npcap",
            state == NpcapState.Ok ? "OK" : npcapUsable ? "WARN" : "FAIL",
            npcapUsable
                ? (Localizer.IsEnglish
                    ? $"Npcap {npcapVersion ?? "installed"}."
                    : $"Npcap {npcapVersion ?? "已安装"}。")
                : NpcapLocator.GetUnavailableReason()));

        if (npcapUsable)
        {
            if (!AdminHelper.IsRunningAsAdmin())
            {
                // 非管理员打开 Npcap 设备会触发权限问题（某些环境还会弹 UAC）；
                // doctor 是只读诊断，不应该为了一个附加检查去提权。
                checks.Add(new DoctorCheck(
                    "npcap-open",
                    "WARN",
                    T("未检查（需要管理员权限）", "not checked (requires administrator rights)")));
            }
            else
            {
                var opened = false;
                string? openError = null;

                try
                {
                    opened = NpcapProbe.TryOpen(out openError);
                }
                catch (Exception ex)
                {
                    openError = ex.Message;
                }

                checks.Add(new DoctorCheck(
                    "npcap-open",
                    opened ? "OK" : "WARN",
                    opened
                        ? (Localizer.IsEnglish
                            ? "Npcap can open a capture device."
                            : "Npcap 能打开抓包设备。")
                        : (openError ?? (Localizer.IsEnglish
                            ? "Npcap could not open a capture device."
                            : "Npcap 打不开抓包设备。"))));
            }
        }

        var logDirectory = LocalLog.LogDirectory;
        checks.Add(new DoctorCheck(
            "local-log",
            Directory.Exists(logDirectory) ? "OK" : "WARN",
            logDirectory));

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { checks }, VersionText);
        }
        else
        {
            foreach (var check in checks)
            {
                Console.WriteLine($"[{check.Status}] {check.Name}\t{check.Detail}");
            }
        }

        return checks.Any(check => check.Status == "FAIL") ? ExitFailed : ExitOk;
    }

    private static int RunAuditTail(CommandLineOptions options)
    {
        IReadOnlyList<AuditEvent> events;

        if (File.Exists(ServicePaths.HistoryDatabaseFile))
        {
            using var history = new HistoryDatabase(readOnly: true);
            events = history.ReadAudit(options.Limit);
        }
        else
        {
            using var store = new AuditStore(ServicePaths.AuditDirectory);
            events = store.ReadRecent(options.Limit);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                count = events.Count,
                events = events.Select(item => new
                {
                    timeUtc = item.TimeUtc,
                    kind = item.Kind == AuditEventKind.Blocked ? "blocked" : "connect",
                    processPath = item.ProcessPath,
                    pid = item.ProcessId,
                    remoteAddress = item.RemoteAddress,
                    remotePort = item.RemotePort,
                    protocol = item.Protocol,
                    domain = item.Domain,
                    domainIsGuess = item.DomainIsGuess,
                }),
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.WriteLine($"# {T("最近审计记录", "recent audit events")}：{events.Count} {T("条", "entry/entries")}");

            foreach (var item in events)
            {
                if (Localizer.IsEnglish)
                {
                    var action = item.Kind == AuditEventKind.Blocked ? "blocked" : "connect";
                    var process = string.IsNullOrEmpty(item.ProcessPath)
                        ? "(unknown)"
                        : Path.GetFileName(item.ProcessPath);
                    var domain = string.IsNullOrEmpty(item.Domain) ? "unknown domain" : item.Domain;

                    Console.WriteLine(
                        $"{item.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} {action} {process} -> " +
                        $"{item.RemoteAddress}:{item.RemotePort} ({domain})");
                }
                else
                {
                    Console.WriteLine(item.Describe());
                }
            }
        }

        return ExitOk;
    }

    /// <summary>5.7：列出当前 TCP 连接（只读、不联网）。</summary>
    private static int RunConnections(CommandLineOptions options)
    {
        List<TcpConnectionItem> connections;

        try
        {
            // 和界面默认不同：CLI 为了排障更愿意看到监听端点和无归属连接；
            // 仍然隐藏本机回环，避免把内部 IPC 噪声当成“联网”。
            connections = ConnectionScanner.Scan(new ConnectionScanOptions
                {
                    IncludeListening = true,
                    IncludeClosed = false,
                    IncludeOwnerless = true,
                    HideLoopback = true,
                })
                .OrderBy(item => item.ProcessName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(item => item.RemoteAddressText, StringComparer.OrdinalIgnoreCase)
                .Take(options.Limit)
                .ToList();
        }
        catch (Exception ex)
        {
            return Fail(options, "CONNECTION_SCAN_FAILED",
                Localizer.IsEnglish
                    ? $"Failed to scan connections: {ex.Message}"
                    : $"扫描连接失败：{ex.Message}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                count = connections.Count,
                connections = connections.Select(item => new
                {
                    processName = item.ProcessName,
                    processPath = item.ProcessPath,
                    pid = item.Pid,
                    protocol = item.Protocol,
                    localPort = item.LocalPort,
                    remoteAddress = item.RemoteAddressText,
                    remotePort = item.RemotePort,
                    state = item.State.ToString(),
                }),
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.WriteLine($"# {T("当前 TCP 连接", "current TCP connections")}：{connections.Count} {T("条", "entry/entries")}");

            foreach (var item in connections)
            {
                Console.WriteLine(
                    $"{item.ProcessName}\tPID {item.Pid}\t{item.LocalPortText}\t" +
                    $"{item.RemoteAddressText}:{item.RemotePortText}\t{item.StateText}\t{item.Protocol}");
            }
        }

        return ExitOk;
    }

    /// <summary>5.7：列出服务采集到的最近 DNS 查询（只读）。</summary>
    private static int RunDns(CommandLineOptions options)
    {
        QueryView? dnsView = null;

        try
        {
            var response = ServiceClient.TryRequest(
                new ServiceRequest { Command = ServiceProtocol.Commands.QueryDns },
                TimeSpan.FromSeconds(5),
                out var error);

            if (response is QueryView { Ok: true, DnsRecords: not null } typed)
            {
                dnsView = typed;
            }
            else
            {
                return Fail(options, "DNS_UNAVAILABLE",
                    Localizer.IsEnglish
                        ? $"Failed to read DNS records: {error ?? response?.Error}"
                        : $"读取 DNS 记录失败：{error ?? response?.Error}",
                    ExitFailed);
            }
        }
        catch (Exception ex)
        {
            return Fail(options, "DNS_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read DNS records: {ex.Message}"
                    : $"读取 DNS 记录失败：{ex.Message}",
                ExitFailed);
        }

        var records = dnsView!.DnsRecords
            .OrderByDescending(item => item.TimeUtc)
            .Take(options.Limit)
            .ToList();

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                count = records.Count,
                records = records.Select(item => new
                {
                    timeUtc = item.TimeUtc,
                    pid = item.Pid,
                    processPath = item.ProcessPath,
                    processName = item.ProcessName,
                    queryName = item.QueryName,
                    status = item.Status,
                    eventId = item.EventId,
                }),
            }, VersionText);

            return ExitOk;
        }

        if (!options.Quiet)
        {
            Console.WriteLine($"# {T("最近 DNS 查询", "recent DNS queries")}：{records.Count} {T("条", "entry/entries")}");

            foreach (var item in records)
            {
                Console.WriteLine(
                    $"{item.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\t{item.ProcessName}\tPID {item.Pid}\t" +
                    $"{item.QueryName}\t{item.Status ?? "—"}");
            }
        }

        return ExitOk;
    }


    private static int RunUnblockAll(CommandLineOptions options)
    {
        // 1.x 的兜底：如果上次（1.x 时代）没正常退出，先把「默认阻止出站」还原成「允许」。
        // 2.0 自己不再写这个标志，所以新机器上这一步永远什么都不做。
        // 否则紧接着把白名单删光，等于让整台机器断网。
        var recovery = StrictModeManager.RecoverIfLeftOn();

        var rules = QueryRules(out var error);

        if (rules is null)
        {
            return Fail(options, "RULES_UNAVAILABLE",
                Localizer.IsEnglish
                    ? $"Failed to read rules: {error}"
                    : $"读取规则失败：{error}",
                ExitFailed);
        }

        if (rules.Count == 0)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new { changed = false, deleted = 0 }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine(Localizer.IsEnglish
                    ? "There are no AppGuard rules to clean up."
                    : "当前没有任何 AppGuard 规则，无需清理。");

                if (recovery.WasLeftOn)
                {
                    Console.WriteLine($"已顺带还原严格模式：{recovery.Message}");
                }
            }

            return ExitOk;
        }

        if (IsJson(options) && !options.Confirmed)
        {
            CliJson.WriteError(
                "CONFIRMATION_REQUIRED",
                Localizer.IsEnglish
                    ? "Add --yes to delete all rules."
                    : "确认删除全部规则请加 --yes。");
            return ExitUsage;
        }

        if (!options.Quiet && !options.Confirmed)
        {
            Console.Write(CliText.BuildUnblockPreview(rules));
            Console.WriteLine();
            Console.WriteLine(Localizer.IsEnglish
                ? "Nothing was deleted. Add --yes to confirm:"
                : "没有删除任何东西。确认要删就再加一个 --yes：");
            Console.WriteLine("  WinAppGuard.exe --unblock-all --yes");
            return ExitUsage;
        }

        var response = ServiceClient.TryRequest(
            new ServiceRequest { Command = ServiceProtocol.Commands.ClearAllRules },
            TimeSpan.FromSeconds(30),
            out var deleteError);

        if (response is not { Ok: true })
        {
            return Fail(options, "DELETE_FAILED",
                Localizer.IsEnglish
                    ? $"Delete failed: {response?.Error ?? deleteError}"
                    : $"删除失败：{response?.Error ?? deleteError}",
                ExitFailed);
        }

        var deleted = response.Affected;

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { changed = deleted > 0, deleted }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine();
            Console.WriteLine(Localizer.IsEnglish
                ? $"Deleted {deleted} rules."
                : $"已删除 {deleted} 条规则。");
            Console.WriteLine("# 其他软件的规则、以及本工具在 WFP 里创建的过滤器之外的东西都没有受到影响。");

            if (recovery.WasLeftOn)
            {
                Console.WriteLine("1.x 遗留的「默认阻止出站」已还原成「允许」（上次没有正常退出）。");
            }
        }

        LocalLog.Operation($"命令行：删除全部 AppGuard 规则，实际删除 {deleted} 条");
        return ExitOk;
    }

    private static int RunMigrate(CommandLineOptions options)
    {
        var report = StartupMigration.RunIfNeeded(out var error);

        if (error is not null)
        {
            return Fail(options, "MIGRATE_FAILED",
                Localizer.IsEnglish
                    ? $"Migration failed: {error}"
                    : $"迁移失败：{error}",
                ExitFailed);
        }

        if (report is null)
        {
            if (IsJson(options))
            {
                CliJson.WriteSuccess(new { changed = false, migrated = 0 }, VersionText);
            }
            else if (!options.Quiet)
            {
                Console.WriteLine("没有需要迁移的 1.x 规则（Windows 防火墙里没有 AppGuard_ 规则）。");
            }

            return ExitOk;
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = report.Migrated > 0,
                migrated = report.Migrated,
                skipped = report.Skipped,
                failed = report.Failed,
                firewallRulesDeleted = report.FirewallRulesDeleted,
                succeeded = report.Succeeded,
                details = report.Details,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(
                $"迁移完成：成功 {report.Migrated} 条，跳过 {report.Skipped} 条，" +
                $"失败 {report.Failed} 条，删除旧规则 {report.FirewallRulesDeleted} 条。");

            foreach (var line in report.Details)
            {
                Console.WriteLine("  " + line);
            }
        }

        if (!report.Succeeded)
        {
            if (!IsJson(options))
            {
                Console.Error.WriteLine("有一次迁移失败：失败的规则保留在 Windows 防火墙里，可以再执行一次。");
            }

            return ExitFailed;
        }

        return ExitOk;
    }

    private static int RunRecover(CommandLineOptions options)
    {
        // 3.4：WFP 对象只允许所有者删除；非所有者先拒绝，避免只清了一半。
        if (WfpRecovery.HasOurObjects() && !ProtectedModeClient.IsCurrentUserOwner())
        {
            return Fail(options, "NOT_OWNER",
                Localizer.IsEnglish
                    ? "This account is not the owner. WFP rules created by WinAppGuard 3.4+ can only be deleted by the owner; sign in as the owner and run --recover again."
                    : "当前账户不是所有者。3.4 起本工具的 WFP 规则只允许所有者删除；请用所有者账户登录后重新运行 --recover。",
                ExitFailed);
        }

        var report = WfpRecovery.Recover();
        var strict = StrictModeManager.RecoverIfLeftOn();
        var legacy = FirewallManager.GetAppGuardRules();
        var deleted = 0;

        foreach (var rule in legacy)
        {
            if (FirewallManager.DeleteRule(rule.Name))
            {
                deleted++;
            }
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                changed = deleted > 0 || strict.WasLeftOn,
                wfp = report.Describe(),
                legacyStrictRecovered = strict.WasLeftOn,
                legacyStrictMessage = strict.Message,
                legacyFirewallRulesDeleted = deleted,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(report.Describe());
            Console.WriteLine(strict.WasLeftOn
                ? $"已还原 1.x 遗留的全局出站策略：{strict.Message}"
                : "1.x 的全局出站策略正常（没有遗留的「默认阻止」）。");

            Console.WriteLine(deleted > 0
                ? $"另外删除了 {deleted} 条 1.x 遗留的 Windows 防火墙规则。"
                : "没有 1.x 遗留的 Windows 防火墙规则。");

            Console.WriteLine();
            Console.WriteLine("# 其他软件和系统自带的规则 / WFP 对象没有受到影响。");
        }

        LocalLog.Operation($"命令行：恢复（WFP：{report.Describe()}；1.x 规则删除 {deleted} 条）");
        return ExitOk;
    }

    // ==================================================================
    // 辅助
    // ==================================================================

    private static bool IsJson(CommandLineOptions options)
        => options.Json || string.Equals(options.Format, "json", StringComparison.OrdinalIgnoreCase);

    private static QueryView? QuerySmart(ServiceRequest request, out string? error)
    {
        var response = ServiceClient.TryRequest(request, TimeSpan.FromSeconds(15), out error);
        if (response is not { Ok: true })
        {
            error = response?.Error ?? error ?? (Localizer.IsEnglish
                ? "Service did not return a result."
                : "服务没有返回结果。");
            return null;
        }

        return response as QueryView;
    }

    private static int RunDiagnose(CommandLineOptions options)
    {
        var request = new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryDiagnose,
            DiagnoseProgramPath = options.ProgramPath,
            DiagnoseProcessId = options.Pid ?? 0,
            Language = Localizer.IsEnglish ? "en" : "zh",
        };

        var view = QuerySmart(request, out var error);
        if (view?.Diagnosis is null)
        {
            return Fail(options, "DIAGNOSE_FAILED",
                Localizer.IsEnglish ? $"Diagnosis failed: {error}" : $"诊断失败：{error}",
                ExitFailed);
        }

        var report = view.Diagnosis;

        if (IsJson(options))
        {
            CliJson.WriteSuccess(report, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Verdict: {VerdictText(report.Verdict)}"
                : $"结论：{VerdictText(report.Verdict)}");
            Console.WriteLine(report.Summary);
            foreach (var check in report.Checks)
            {
                Console.WriteLine($"  [{check.Status}] {check.Detail}");
            }
            foreach (var item in report.Evidence)
            {
                Console.WriteLine($"  rule: {item.Name} action={item.Action} scope={item.Scope} expiry={item.Expiry}");
            }
        }

        return report.Verdict is "blocked_by_rule" or "blocked_by_strict_mode"
            or "blocked_by_temporary_block" or "rule_disabled_by_policy"
            ? ExitDiagnoseBlocked
            : ExitOk;
    }

    private static string VerdictText(string verdict)
        => verdict switch
        {
            "ok" => Localizer.IsEnglish ? "no blocking rule found" : "未发现阻止",
            "blocked_by_rule" => Localizer.IsEnglish ? "blocked by rule" : "被阻止规则拦截",
            "blocked_by_strict_mode" => Localizer.IsEnglish ? "blocked by strict mode" : "被严格模式拦截",
            "blocked_by_temporary_block" => Localizer.IsEnglish ? "blocked temporarily" : "被临时阻止",
            "rule_disabled_by_policy" => Localizer.IsEnglish ? "disabled by policy" : "被当前策略停用",
            "protected_process" => Localizer.IsEnglish ? "protected process" : "受保护进程",
            _ => verdict,
        };

    private static int RunRuleStats(CommandLineOptions options)
    {
        var view = QuerySmart(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryRuleStats,
            QueryLimit = options.LimitSpecified ? options.Limit : 0,
        }, out var error);

        if (view is null)
        {
            return Fail(options, "RULE_STATS_FAILED",
                Localizer.IsEnglish ? $"Failed to read rule stats: {error}" : $"读取规则命中统计失败：{error}",
                ExitFailed);
        }

        var stats = view.RuleHitStats ?? new List<RuleHitStatDto>();
        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { stats }, VersionText);
        }
        else if (!options.Quiet)
        {
            if (stats.Count == 0)
            {
                Console.WriteLine(Localizer.IsEnglish ? "No rule hits recorded." : "暂无规则命中记录。");
            }
            foreach (var item in stats)
            {
                Console.WriteLine($"{item.HitCount}\t{item.LastHitUtc?.ToLocalTime():yyyy-MM-dd HH:mm:ss}\t{item.RuleName}\t{item.LastProgram}\t{item.LastRemote}");
            }
        }

        return ExitOk;
    }

    private static int RunRecentBlocks(CommandLineOptions options)
    {
        var view = QuerySmart(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryRecentBlocks,
            QueryLimit = options.LimitSpecified ? options.Limit : 0,
        }, out var error);

        if (view is null)
        {
            return Fail(options, "RECENT_BLOCKS_FAILED",
                Localizer.IsEnglish ? $"Failed to read recent blocks: {error}" : $"读取最近拦截失败：{error}",
                ExitFailed);
        }

        var blocks = view.RecentBlocks ?? new List<RecentBlockDto>();
        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { blocks }, VersionText);
        }
        else if (!options.Quiet)
        {
            if (blocks.Count == 0)
            {
                Console.WriteLine(Localizer.IsEnglish ? "No recent blocks." : "暂无最近拦截记录。");
            }
            foreach (var item in blocks)
            {
                Console.WriteLine($"{item.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\t{item.ProcessPath}\t{item.RemoteAddress}:{item.RemotePort}\t{item.RuleName}");
            }
        }

        return ExitOk;
    }

    private static int RunPolicyList(CommandLineOptions options)
    {
        var view = QuerySmart(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryPolicies,
        }, out var error);

        if (view is null)
        {
            return Fail(options, "POLICY_LIST_FAILED",
                Localizer.IsEnglish ? $"Failed to read policies: {error}" : $"读取策略失败：{error}",
                ExitFailed);
        }

        var policies = view.Policies ?? new List<PolicyDto>();
        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { activePolicyId = view.ActivePolicyId, policies }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Active policy: {view.ActivePolicyId ?? "(none)"}"
                : $"当前策略：{view.ActivePolicyId ?? "（未启用）"}");
            foreach (var policy in policies)
            {
                var active = string.Equals(policy.Id, view.ActivePolicyId, StringComparison.OrdinalIgnoreCase)
                    ? "* "
                    : "  ";
                Console.WriteLine($"{active}{policy.Name}\t{policy.Id}\t{policy.RuleNames.Count} rules");
            }
        }

        return ExitOk;
    }

    private static int RunPolicyShow(CommandLineOptions options)
    {
        var view = QuerySmart(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryPolicies,
        }, out var error);

        if (view is null)
        {
            return Fail(options, "POLICY_SHOW_FAILED",
                Localizer.IsEnglish ? $"Failed to read policies: {error}" : $"读取策略失败：{error}",
                ExitFailed);
        }

        var wanted = options.ProgramPath ?? string.Empty;
        var policy = (view.Policies ?? new List<PolicyDto>()).FirstOrDefault(p =>
            string.Equals(p.Id, wanted, StringComparison.OrdinalIgnoreCase)
            || string.Equals(p.Name, wanted, StringComparison.OrdinalIgnoreCase));

        if (policy is null)
        {
            return Fail(options, "POLICY_NOT_FOUND",
                Localizer.IsEnglish ? $"Policy not found: {wanted}" : $"找不到策略：{wanted}",
                ExitNotFound);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { activePolicyId = view.ActivePolicyId, policy }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine($"{policy.Name} ({policy.Id})");
            foreach (var rule in policy.RuleNames)
            {
                Console.WriteLine($"  {rule}");
            }
        }

        return ExitOk;
    }

    private static int RunPolicyActivate(CommandLineOptions options)
    {
        var wanted = options.ProgramPath ?? string.Empty;

        if (!options.Confirmed)
        {
            var list = QuerySmart(new ServiceRequest { Command = ServiceProtocol.Commands.QueryPolicies }, out var listError);
            if (list is null)
            {
                return Fail(options, "POLICY_LIST_FAILED",
                    Localizer.IsEnglish ? $"Failed to read policies: {listError}" : $"读取策略失败：{listError}",
                    ExitFailed);
            }

            var policy = (list.Policies ?? new List<PolicyDto>()).FirstOrDefault(p =>
                string.Equals(p.Id, wanted, StringComparison.OrdinalIgnoreCase)
                || string.Equals(p.Name, wanted, StringComparison.OrdinalIgnoreCase));
            if (policy is null)
            {
                return Fail(options, "POLICY_NOT_FOUND",
                    Localizer.IsEnglish ? $"Policy not found: {wanted}" : $"找不到策略：{wanted}",
                    ExitNotFound);
            }

            // 6.7.1：预览必须走服务端，才能看到严格模式 / 基线损坏等阻塞原因。
            var previewResponse = ServiceClient.TryRequest(new ServiceRequest
            {
                Command = ServiceProtocol.Commands.PolicyActivate,
                PolicyName = policy.Id,
                PolicyConfirm = false,
            }, TimeSpan.FromSeconds(15), out var previewError);

            if (previewResponse is not { Ok: true } || previewResponse is not QueryView previewView)
            {
                return Fail(options, "POLICY_PREVIEW_FAILED",
                    Localizer.IsEnglish
                        ? $"Failed to preview policy activation: {previewResponse?.Error ?? previewError}"
                        : $"预览策略切换失败：{previewResponse?.Error ?? previewError}",
                    ExitFailed);
            }

            var preview = previewView.PolicyPreview;

            if (IsJson(options))
            {
                CliJson.WriteSuccess(new { policy = policy.Name, confirmed = false, preview }, VersionText);
            }
            else
            {
                var active = preview?.ActiveRuleNames.Count ?? policy.RuleNames.Count;
                Console.WriteLine(Localizer.IsEnglish
                    ? $"Policy '{policy.Name}': {active} active rule(s), {preview?.InactiveRuleNames.Count ?? 0} inactive, {preview?.MissingRuleNames.Count ?? 0} missing. Add --yes to activate."
                    : $"策略「{policy.Name}」：生效规则 {active} 条，停用 {preview?.InactiveRuleNames.Count ?? 0} 条，缺失 {preview?.MissingRuleNames.Count ?? 0} 条。确认切换请加 --yes。");

                if (!string.IsNullOrWhiteSpace(preview?.BlockedReason))
                {
                    Console.WriteLine(Localizer.IsEnglish
                        ? $"Blocked: {preview.BlockedReason}"
                        : $"当前不能启用：{preview.BlockedReason}");
                }
            }
            return ExitOk;
        }

        var response = ServiceClient.TryRequest(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.PolicyActivate,
            PolicyName = wanted,
            PolicyConfirm = true,
        }, TimeSpan.FromSeconds(30), out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "POLICY_ACTIVATE_FAILED",
                Localizer.IsEnglish ? $"Failed to activate policy: {response?.Error ?? error}" : $"启用策略失败：{response?.Error ?? error}",
                ExitFailed);
        }

        var view = response as QueryView;
        if (IsJson(options))
        {
            CliJson.WriteSuccess(new
            {
                activePolicyId = view?.ActivePolicyId,
                preview = view?.PolicyPreview,
            }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish
                ? $"Policy activated: {view?.PolicyPreview?.PolicyName ?? wanted}"
                : $"已启用策略：{view?.PolicyPreview?.PolicyName ?? wanted}");
        }

        return ExitOk;
    }

    private static int RunPolicyDeactivate(CommandLineOptions options)
    {
        if (!options.Confirmed)
        {
            // 与 --policy-activate 对齐：预览走服务端且返回 0，只有真正失败才非 0。
            var previewResponse = ServiceClient.TryRequest(new ServiceRequest
            {
                Command = ServiceProtocol.Commands.PolicyDeactivate,
                PolicyConfirm = false,
            }, TimeSpan.FromSeconds(15), out var previewError);

            if (previewResponse is not { Ok: true } || previewResponse is not QueryView previewView)
            {
                return Fail(options, "POLICY_PREVIEW_FAILED",
                    Localizer.IsEnglish
                        ? $"Failed to preview policy deactivation: {previewResponse?.Error ?? previewError}"
                        : $"预览停用策略失败：{previewResponse?.Error ?? previewError}",
                    ExitFailed);
            }

            if (IsJson(options))
            {
                CliJson.WriteSuccess(new
                {
                    activePolicyId = previewView.ActivePolicyId,
                    confirmed = false,
                    preview = previewView.PolicyPreview,
                }, VersionText);
            }
            else
            {
                if (string.IsNullOrEmpty(previewView.ActivePolicyId))
                {
                    Console.WriteLine(Localizer.IsEnglish
                        ? "No policy is active. Nothing to deactivate."
                        : "当前未启用策略，无需停用。");
                }
                else
                {
                    var name = previewView.PolicyPreview?.PolicyName ?? previewView.ActivePolicyId;
                    Console.WriteLine(Localizer.IsEnglish
                        ? $"Current policy: '{name}'. Add --yes to deactivate and restore all rules."
                        : $"当前策略：「{name}」。确认停用并恢复全部规则请加 --yes。");
                }

                if (!string.IsNullOrWhiteSpace(previewView.PolicyPreview?.BlockedReason))
                {
                    Console.WriteLine(Localizer.IsEnglish
                        ? $"Blocked: {previewView.PolicyPreview.BlockedReason}"
                        : $"当前不能停用：{previewView.PolicyPreview.BlockedReason}");
                }
            }
            return ExitOk;
        }

        var response = ServiceClient.TryRequest(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.PolicyDeactivate,
            PolicyConfirm = true,
        }, TimeSpan.FromSeconds(30), out var error);

        if (response is not { Ok: true })
        {
            return Fail(options, "POLICY_DEACTIVATE_FAILED",
                Localizer.IsEnglish ? $"Failed to deactivate policy: {response?.Error ?? error}" : $"停用策略失败：{response?.Error ?? error}",
                ExitFailed);
        }

        if (IsJson(options))
        {
            CliJson.WriteSuccess(new { activePolicyId = (response as QueryView)?.ActivePolicyId }, VersionText);
        }
        else if (!options.Quiet)
        {
            Console.WriteLine(Localizer.IsEnglish ? "Policy deactivated; all rules are active again." : "已停用策略，全部规则恢复生效。");
        }

        return ExitOk;
    }

    private static string T(string chinese, string english)
        => Localizer.IsEnglish ? english : chinese;

    private static int Fail(
        CommandLineOptions options,
        string code,
        string message,
        int exitCode,
        bool showUsage = false)
    {
        if (IsJson(options))
        {
            CliJson.WriteError(code, message);
        }
        else
        {
            Console.Error.WriteLine(Localizer.IsEnglish
                ? $"Error: {message}"
                : $"错误：{message}");

            if (showUsage)
            {
                Console.Error.WriteLine();
                Console.Error.Write(CliText.Usage);
            }
        }

        return exitCode;
    }

    private static object BuildStatusSummary(ServiceStatus status)
        => new
        {
            serviceVersion = status.ServiceVersion,
            protocolVersion = status.ProtocolVersion,
            running = true,
            sublayerPresent = status.SublayerPresent,
            blockRuleCount = status.BlockRuleCount,
            allowRuleCount = status.AllowRuleCount,
            ipRuleCount = status.IpRuleCount,
            strictModeActive = status.StrictModeActive,
            strictModePermittedCount = status.StrictModePermittedCount,
            strictModeLockdownActive = status.StrictModeLockdownActive,
            strictModeLockdownRemainingSeconds = status.StrictModeLockdownRemainingSeconds,
            auditCollecting = status.AuditCollecting,
            trafficCollecting = status.TrafficCollecting,
            dnsCollecting = status.DnsCollecting,
            idsEnabled = status.IdsEnabled,
            idsCollecting = status.IdsCollecting,
            idsAlertsNew = status.IdsAlertsNew,
            idsFlowCount = status.IdsFlowCount,
            antiScanCollecting = status.AntiScanCollecting,
            antiScanNpcapAvailable = status.AntiScanNpcapAvailable,
            lanCollecting = status.LanCollecting,
            lanEventCount = status.LanEventCount,
            dnsSecurityCollecting = status.DnsSecurityCollecting,
            ipv6SecurityCollecting = status.Ipv6SecurityCollecting,
            owner = status.ProtectedModeOwner,
            fingerprintPrefix = status.ProtectedModeFingerprint is { Length: >= 16 } fingerprint
                ? fingerprint[..16]
                : status.ProtectedModeFingerprint,
            tamperRebuiltCount = status.TamperRebuiltCount,
            expiredPurgedCount = status.ExpiredPurgedCount,
            authRejectedCount = status.AuthRejectedCount,
        };

    private static List<RuleDto>? QueryRules(out string? error)
    {
        var response = ServiceClient.TryRequest(
            new ServiceRequest { Command = ServiceProtocol.Commands.ListRules },
            TimeSpan.FromSeconds(15),
            out error);

        if (response is not { Ok: true })
        {
            error = response?.Error ?? error ?? "服务没有返回规则。";
            return null;
        }

        return (response as RulesView)?.Rules ?? new List<RuleDto>();
    }

    private static NetworkSnapshot? QueryNetwork(out string? error)
    {
        var response = ServiceClient.TryRequest(
            new ServiceRequest { Command = ServiceProtocol.Commands.QueryNetworkDetection },
            TimeSpan.FromSeconds(10),
            out error);

        if (response is not { Ok: true })
        {
            error = response?.Error ?? error ?? "服务没有返回反网络攻击数据。";
            return null;
        }

        var view = (QueryView)response;

        return new NetworkSnapshot(
            view.NetworkAlerts ?? new List<NetworkAlertDto>(),
            view.NetworkBlocks ?? new List<NetworkBlockDto>(),
            view.NetworkDetectionSettings,
            view.NetworkDetectionStatus);
    }

    private static QueryView? QueryIds(out string? error)
    {
        var response = ServiceClient.TryRequest(
            new ServiceRequest { Command = ServiceProtocol.Commands.QueryIdsAlerts },
            TimeSpan.FromSeconds(10),
            out error);

        if (response is not QueryView { Ok: true } view)
        {
            error = response?.Error ?? error;
            return null;
        }

        return view;
    }

    private static string DescribeExpiry(string encoded)
    {
        var expiry = RuleExpiry.Parse(encoded);
        return expiry.Kind switch
        {
            RuleExpiryKind.Never => Localizer.IsEnglish ? "Permanent" : "永久",
            RuleExpiryKind.OnNextBoot => Localizer.IsEnglish ? "Until next restart" : "到下次重启",
            _ => expiry.ExpiresAtUtc is { } at
                ? at.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                : (Localizer.IsEnglish ? "Timed" : "限时"),
        };
    }

    /// <summary>把用户给的路径转成完整路径，仅用于回显（合法性仍由 FirewallManager 判定）。</summary>
    private static string TryResolvePath(string programPath)
    {
        try
        {
            return Path.GetFullPath(programPath);
        }
        catch (Exception)
        {
            return programPath;
        }
    }

    /// <summary>版本号（<c>1.4.0+&lt;commit&gt;</c> 里只取前面那段）。</summary>
    private static string BuildVersionText()
    {
        var entry = System.Reflection.Assembly.GetEntryAssembly();
        var informational = entry?
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .FirstOrDefault()?
            .InformationalVersion;

        if (string.IsNullOrEmpty(informational))
        {
            return entry?.GetName().Version?.ToString(3) ?? "0.0.0";
        }

        var plus = informational.IndexOf('+');
        return plus > 0 ? informational[..plus] : informational;
    }

    private sealed record NetworkSnapshot(
        List<NetworkAlertDto> Alerts,
        List<NetworkBlockDto> Blocks,
        NetworkDetectionSettingsDto? Settings,
        NetworkDetectionStatusDto? Status);

    private static (string? Ui, string? Service) GetInstalledVersions()
    {
        var directory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "WinAppGuard");

        return (
            ProductVersionOf(Path.Combine(directory, "WinAppGuard.exe")),
            ProductVersionOf(Path.Combine(directory, "WinAppGuardSvc.exe")));
    }

    private static string? ProductVersionOf(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var version = System.Diagnostics.FileVersionInfo
                .GetVersionInfo(path).ProductVersion;

            if (string.IsNullOrWhiteSpace(version))
            {
                return null;
            }

            var plus = version.IndexOf('+', StringComparison.Ordinal);
            return plus > 0 ? version[..plus] : version;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static List<string> ListWinAppGuardPipes()
    {
        try
        {
            return Directory
                .GetFiles(@"\\.\pipe\")
                .Select(Path.GetFileName)
                .Where(name => name is not null
                               && name.StartsWith("WinAppGuard", StringComparison.OrdinalIgnoreCase))
                .Select(name => name!)
                .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch (Exception)
        {
            return new List<string>();
        }
    }

    /// <summary>读服务日志的最后一条 WAG-IPC/WAG-AUTH 警告，帮用户定位“服务在跑但连不上”。</summary>
    private static string? TryReadServiceLogHint(out string? logPath)
    {
        logPath = null;

        try
        {
            var directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "WinAppGuard",
                "logs");

            var file = new DirectoryInfo(directory)
                .GetFiles("winappguard-*.log")
                .OrderByDescending(item => item.LastWriteTimeUtc)
                .FirstOrDefault();

            if (file is null)
            {
                return null;
            }

            logPath = file.FullName;

            var hint = File.ReadLines(file.FullName)
                .Where(line => (line.Contains("[WARN]", StringComparison.Ordinal)
                                || line.Contains("[ERR]", StringComparison.Ordinal))
                               && (line.Contains("WAG-IPC-", StringComparison.Ordinal)
                                   || line.Contains("WAG-AUTH-", StringComparison.Ordinal)
                                   || line.Contains("WAG-SVC-", StringComparison.Ordinal)))
                .LastOrDefault();

            if (hint is null)
            {
                return null;
            }

            return hint.Length > 240 ? hint[..240] + "…" : hint;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private sealed record DoctorCheck(string Name, string Status, string Detail);
}
