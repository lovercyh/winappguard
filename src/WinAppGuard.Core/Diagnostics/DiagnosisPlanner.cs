using System.Net;
using WinAppGuard.Core.Storage;
using WinAppGuard.Models;

namespace WinAppGuard.Core.Diagnostics;

internal enum DiagnosisVerdictKind
{
    Unknown,
    Ok,
    BlockedByRule,
    BlockedByStrictMode,
    BlockedByTemporaryBlock,
    RuleDisabledByPolicy,
}

internal sealed record DiagnosisRuleMatch(
    string Name,
    string Action,
    string Scope,
    string Expiry,
    string Kind,
    bool IsIp,
    bool ScopeUncertain = false);

internal sealed class DiagnosisOutcome
{
    internal DiagnosisVerdictKind Verdict { get; set; } = DiagnosisVerdictKind.Unknown;

    internal List<DiagnosisRuleMatch> BlockingRules { get; } = new();

    internal List<DiagnosisRuleMatch> UncertainBlockingRules { get; } = new();

    internal List<DiagnosisRuleMatch> AllowingRules { get; } = new();

    internal List<DiagnosisRuleMatch> DisabledBlockingRules { get; } = new();

    internal List<DiagnosisRuleMatch> MatchedIpRules { get; } = new();

    internal bool IpRulesWithoutRemote { get; set; }

    internal int TotalIpBlockRules { get; set; }
}

internal sealed class DiagnosisInput
{
    internal string ProgramPath { get; init; } = string.Empty;

    internal IReadOnlyList<FirewallRuleItem> InstalledRules { get; init; } = Array.Empty<FirewallRuleItem>();

    internal IReadOnlyList<PolicyRuleSnapshot>? BaseRules { get; init; }

    internal bool StrictModeActive { get; init; }

    internal IReadOnlyList<string> StrictPermittedPrograms { get; init; } = Array.Empty<string>();

    internal bool TemporaryBlocked { get; init; }

    internal string? RemoteAddress { get; init; }

    internal int RemotePort { get; init; }

    internal DateTime NowUtc { get; init; } = DateTime.UtcNow;

    internal DateTime BootTimeUtc { get; init; }

    internal bool FreshLogonSession { get; init; }
}

/// <summary>
/// 6.7.1：诊断的规则匹配纯逻辑。
/// 评估顺序与 WFP 权重一致：普通阻止(0x2000) &gt; 允许(0x1000) &gt; 严格模式阻止全部(0)。
/// 同时考虑作用范围、IP 封禁规则，以及被当前策略停用的基线阻止规则。
/// </summary>
internal static class DiagnosisPlanner
{
    internal static DiagnosisOutcome Evaluate(DiagnosisInput input)
    {
        var outcome = new DiagnosisOutcome();
        var path = input.ProgramPath;

        if (string.IsNullOrWhiteSpace(path))
        {
            return outcome;
        }

        foreach (var rule in input.InstalledRules)
        {
            if (rule.Expiry.IsExpired(input.NowUtc, input.BootTimeUtc, input.FreshLogonSession))
            {
                continue;
            }

            if (!string.IsNullOrEmpty(rule.IpAddress))
            {
                if (rule.Action == FirewallAction.Block)
                {
                    outcome.TotalIpBlockRules++;
                    if (string.IsNullOrWhiteSpace(input.RemoteAddress))
                    {
                        outcome.IpRulesWithoutRemote = true;
                        continue;
                    }

                    if (AddressMatches(rule.IpAddress, input.RemoteAddress))
                    {
                        outcome.MatchedIpRules.Add(new DiagnosisRuleMatch(
                            rule.Name,
                            "block",
                            string.Empty,
                            rule.Expiry.Encode(),
                            "ip",
                            IsIp: true));
                    }
                }

                continue;
            }

            if (!string.Equals(rule.ApplicationPath, path, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var match = new DiagnosisRuleMatch(
                rule.Name,
                rule.Action == FirewallAction.Block ? "block" : "allow",
                rule.Scope.Encode(),
                rule.Expiry.Encode(),
                "rule",
                IsIp: false);

            if (rule.Action == FirewallAction.Block)
            {
                var scope = EvaluateScope(rule.Scope, input.RemotePort);
                if (scope == ScopeResult.Match)
                {
                    outcome.BlockingRules.Add(match);
                }
                else if (scope == ScopeResult.Uncertain)
                {
                    outcome.UncertainBlockingRules.Add(match with { ScopeUncertain = true });
                }
            }
            else
            {
                var scope = EvaluateScope(rule.Scope, input.RemotePort);
                if (scope != ScopeResult.NoMatch)
                {
                    outcome.AllowingRules.Add(match with { ScopeUncertain = scope == ScopeResult.Uncertain });
                }
            }
        }

        if (input.BaseRules is not null)
        {
            foreach (var snapshot in input.BaseRules)
            {
                if (!string.Equals(snapshot.Action, "block", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(snapshot.Kind, "ip", StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(snapshot.Value, path, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var expiry = RuleExpiry.Parse(snapshot.Expiry);
                if (expiry.IsExpired(input.NowUtc, input.BootTimeUtc, input.FreshLogonSession))
                {
                    continue;
                }

                RuleScope.TryParse(snapshot.Scope, out var scopeRule);
                if (EvaluateScope(scopeRule, input.RemotePort) == ScopeResult.NoMatch)
                {
                    continue;
                }

                // 只记录“被策略停用”的规则：如果 WFP 里已经安装，上面已经处理。
                var installed = input.InstalledRules.Any(rule =>
                    string.Equals(rule.Name, snapshot.Name, StringComparison.OrdinalIgnoreCase));
                if (!installed)
                {
                    outcome.DisabledBlockingRules.Add(new DiagnosisRuleMatch(
                        snapshot.Name,
                        "block",
                        snapshot.Scope,
                        snapshot.Expiry,
                        "rule",
                        IsIp: false));
                }
            }
        }

        if (outcome.BlockingRules.Count > 0 || outcome.MatchedIpRules.Count > 0)
        {
            outcome.Verdict = DiagnosisVerdictKind.BlockedByRule;
            return outcome;
        }

        if (outcome.UncertainBlockingRules.Count > 0 || outcome.IpRulesWithoutRemote)
        {
            outcome.Verdict = DiagnosisVerdictKind.Unknown;
            return outcome;
        }

        if (input.StrictModeActive
            && !input.StrictPermittedPrograms.Any(p =>
                string.Equals(p, path, StringComparison.OrdinalIgnoreCase)))
        {
            outcome.Verdict = DiagnosisVerdictKind.BlockedByStrictMode;
            return outcome;
        }

        if (input.TemporaryBlocked)
        {
            outcome.Verdict = DiagnosisVerdictKind.BlockedByTemporaryBlock;
            return outcome;
        }

        if (outcome.DisabledBlockingRules.Count > 0)
        {
            outcome.Verdict = DiagnosisVerdictKind.RuleDisabledByPolicy;
            return outcome;
        }

        outcome.Verdict = DiagnosisVerdictKind.Ok;
        return outcome;
    }

    private enum ScopeResult
    {
        NoMatch,
        Match,
        Uncertain,
    }

    private static ScopeResult EvaluateScope(RuleScope scope, int remotePort)
    {
        if (scope.IsAny)
        {
            return ScopeResult.Match;
        }

        if (scope.HasPort)
        {
            if (remotePort <= 0)
            {
                return ScopeResult.Uncertain;
            }

            return remotePort >= scope.PortFrom && remotePort <= scope.PortTo
                ? ScopeResult.Match
                : ScopeResult.NoMatch;
        }

        // 只限定了协议、没有端口：没有连接协议信息时无法下结论。
        return ScopeResult.Uncertain;
    }

    private static bool AddressMatches(string ruleAddress, string candidate)
    {
        if (string.IsNullOrWhiteSpace(ruleAddress) || string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        return IPAddress.TryParse(ruleAddress.Trim(), out var left)
               && IPAddress.TryParse(candidate.Trim(), out var right)
               && left.Equals(right);
    }
}
