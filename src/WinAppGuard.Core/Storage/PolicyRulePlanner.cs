using WinAppGuard.Contracts;
using WinAppGuard.Models;

namespace WinAppGuard.Core.Storage;

internal sealed record PolicySelection(
    List<string> ActiveRuleNames,
    List<string> InactiveRuleNames,
    List<string> MissingRuleNames);

internal sealed record PolicyApplyPlan(
    List<string> ToRemove,
    List<PolicyRuleSnapshot> ToCreate);

/// <summary>
/// 6.7.1：策略相关的纯逻辑，方便单元测试。
/// 这里不碰 WFP / 文件 / 数据库，输入输出都是值。
/// </summary>
internal static class PolicyRulePlanner
{
    internal static PolicySelection ResolveSelection(
        IReadOnlyList<PolicyRuleSnapshot> baseRules,
        PolicyRecord? policy)
    {
        var baseNames = baseRules
            .Select(rule => rule.Name)
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var requested = policy?.RuleNames ?? new List<string>();

        var active = requested
            .Where(name => baseNames.Contains(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var activeSet = active.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var inactive = baseRules
            .Select(rule => rule.Name)
            .Where(name => baseNames.Contains(name) && !activeSet.Contains(name))
            .ToList();

        var missing = requested
            .Where(name => !baseNames.Contains(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new PolicySelection(active, inactive, missing);
    }

    internal static (List<PolicyRuleSnapshot> Kept, List<PolicyRuleSnapshot> Expired) PartitionExpired(
        IReadOnlyList<PolicyRuleSnapshot> rules,
        DateTime nowUtc,
        DateTime currentBootTimeUtc,
        bool freshLogonSession = false)
    {
        var kept = new List<PolicyRuleSnapshot>();
        var expired = new List<PolicyRuleSnapshot>();

        foreach (var rule in rules)
        {
            var expiry = RuleExpiry.Parse(rule.Expiry);

            if (!expiry.IsPermanent
                && expiry.IsExpired(nowUtc, currentBootTimeUtc, freshLogonSession))
            {
                expired.Add(rule);
            }
            else
            {
                kept.Add(rule);
            }
        }

        return (kept, expired);
    }

    internal static PolicyApplyPlan PlanApply(
        IEnumerable<string> currentRuleNames,
        IReadOnlyList<PolicyRuleSnapshot> desiredRules)
    {
        var current = currentRuleNames
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var desired = desiredRules
            .Where(rule => !string.IsNullOrWhiteSpace(rule.Name))
            .GroupBy(rule => rule.Name, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();

        var desiredNames = desired
            .Select(rule => rule.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var toCreate = desired
            .Where(rule => !current.Contains(rule.Name))
            .ToList();

        var toRemove = current
            .Where(name => !desiredNames.Contains(name))
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new PolicyApplyPlan(toRemove, toCreate);
    }

    /// <summary>
    /// 6.7.1：把当前 WFP 已安装的规则与完整基线合并成规则列表。
    /// 被策略停用、不在 WFP 里的基线规则仍会返回，且 Enabled=false。
    /// </summary>
    internal static List<RuleDto> MergeRuleList(
        IReadOnlyList<RuleDto> installed,
        IReadOnlyList<PolicyRuleSnapshot> baseRules,
        Func<string, string?>? groupLookup = null)
    {
        var result = new List<RuleDto>();
        var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in installed)
        {
            if (!present.Add(rule.Name))
            {
                continue;
            }

            result.Add(Clone(rule));
        }

        foreach (var snapshot in baseRules)
        {
            if (string.IsNullOrWhiteSpace(snapshot.Name) || present.Contains(snapshot.Name))
            {
                continue;
            }

            var group = groupLookup?.Invoke(snapshot.Name);

            result.Add(new RuleDto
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

        return result;
    }

    internal static RuleDto Clone(RuleDto rule)
        => new()
        {
            Name = rule.Name,
            Kind = rule.Kind,
            Value = rule.Value,
            Action = rule.Action,
            Expiry = rule.Expiry,
            Scope = rule.Scope,
            Group = rule.Group,
            Enabled = rule.Enabled,
        };

    internal static PolicyRuleSnapshot ToSnapshot(RuleDto rule)
        => new()
        {
            Name = rule.Name,
            Kind = rule.Kind,
            Value = rule.Value,
            Action = rule.Action,
            Expiry = rule.Expiry,
            Scope = rule.Scope,
            Group = rule.Group,
        };
}
