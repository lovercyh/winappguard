using WinAppGuard.Contracts;
using WinAppGuard.Core.Storage;
using WinAppGuard.Models;

namespace WinAppGuard.Architecture.Tests;

public sealed class PolicyRulePlannerTests
{
    [Fact]
    public void ResolveSelectionSplitsActiveInactiveAndMissingRules()
    {
        var baseRules = new[]
        {
            Snapshot("block-a", "C:\\a.exe", "block"),
            Snapshot("block-b", "C:\\b.exe", "block"),
            Snapshot("allow-c", "C:\\c.exe", "allow"),
        };
        var policy = new PolicyRecord
        {
            Id = "p1",
            Name = "Work",
            RuleNames = new List<string> { "BLOCK-A", "gone-rule" },
        };

        var selection = PolicyRulePlanner.ResolveSelection(baseRules, policy);

        Assert.Equal(new[] { "BLOCK-A" }, selection.ActiveRuleNames);
        Assert.Equal(new[] { "block-b", "allow-c" }, selection.InactiveRuleNames);
        Assert.Equal(new[] { "gone-rule" }, selection.MissingRuleNames);
    }

    [Fact]
    public void MergeRuleListReturnsPolicyDisabledBaseRulesAsDisabled()
    {
        var installed = new[]
        {
            new RuleDto
            {
                Name = "block-a",
                Kind = "program",
                Value = "C:\\a.exe",
                Action = "block",
                Enabled = true,
                Group = "g1",
            },
        };
        var baseRules = new[]
        {
            Snapshot("block-a", "C:\\a.exe", "block", group: "g1"),
            Snapshot("block-b", "C:\\b.exe", "block", group: "g2"),
        };

        var merged = PolicyRulePlanner.MergeRuleList(installed, baseRules, _ => null);

        Assert.Equal(2, merged.Count);
        var active = merged.Single(rule => rule.Name == "block-a");
        Assert.True(active.Enabled);
        var disabled = merged.Single(rule => rule.Name == "block-b");
        Assert.False(disabled.Enabled);
        Assert.Equal("g2", disabled.Group);
    }

    [Fact]
    public void PartitionExpiredRemovesOnlyExpiredRules()
    {
        var now = new DateTime(2026, 12, 30, 12, 0, 0, DateTimeKind.Utc);
        var rules = new[]
        {
            Snapshot("permanent", "C:\\a.exe", "block"),
            Snapshot("expired", "C:\\b.exe", "block", RuleExpiry.At(now.AddMinutes(-1)).Encode()),
            Snapshot("future", "C:\\c.exe", "block", RuleExpiry.At(now.AddMinutes(5)).Encode()),
        };

        var (kept, expired) = PolicyRulePlanner.PartitionExpired(rules, now, now, false);

        Assert.Equal(2, kept.Count);
        Assert.Equal("expired", Assert.Single(expired).Name);
    }

    [Fact]
    public void PlanApplyCreatesMissingAndRemovesOnlyExtraManagedRules()
    {
        var current = new[] { "keep", "remove-me", "other-remove" };
        var desired = new[]
        {
            Snapshot("keep", "C:\\keep.exe", "block"),
            Snapshot("new-rule", "C:\\new.exe", "block"),
        };

        var plan = PolicyRulePlanner.PlanApply(current, desired);

        Assert.Equal(new[] { "other-remove", "remove-me" }, plan.ToRemove);
        Assert.Equal("new-rule", Assert.Single(plan.ToCreate).Name);
    }

    [Fact]
    public void PlanApplyIsCaseInsensitive()
    {
        var plan = PolicyRulePlanner.PlanApply(
            new[] { "Block-A" },
            new[] { Snapshot("block-a", "C:\\a.exe", "block") });

        Assert.Empty(plan.ToRemove);
        Assert.Empty(plan.ToCreate);
    }

    [Fact]
    public void BaselineStoreRoundTripsAndRejectsCorruptChecksum()
    {
        var directory = TempDirectory();
        var path = Path.Combine(directory, "policy-base.json");
        var rules = new[]
        {
            Snapshot("rule-a", "C:\\a.exe", "block"),
            new PolicyRuleSnapshot
            {
                Name = "rule-b",
                Kind = "program",
                Value = "C:\\b.exe",
                Action = "allow",
                Scope = "tcp-443-443",
                Group = "g1",
            },
        };

        try
        {
            Assert.True(PolicyBaselineStore.SaveBaseline(path, "policy-1", rules));
            Assert.True(PolicyBaselineStore.TryLoadBaseline(path, out var loaded));
            Assert.NotNull(loaded);
            Assert.Equal("policy-1", loaded!.ActivePolicyId);
            Assert.Equal(2, loaded.Rules.Count);
            Assert.Equal("rule-b", loaded.Rules[1].Name);
            Assert.Equal("tcp-443-443", loaded.Rules[1].Scope);

            var json = File.ReadAllText(path);
            File.WriteAllText(path, json.Replace("rule-a", "tampered", StringComparison.Ordinal));
            Assert.False(PolicyBaselineStore.TryLoadBaseline(path, out _));
        }
        finally
        {
            Cleanup(directory);
        }
    }

    [Fact]
    public void PendingJournalRoundTripsAndClears()
    {
        var directory = TempDirectory();
        var path = Path.Combine(directory, "policy-pending.json");

        try
        {
            Assert.True(PolicyBaselineStore.SavePending(path, new PolicyPendingJournal
            {
                Operation = "activate",
                PreviousPolicyId = "old",
                TargetPolicyId = "new",
            }));

            Assert.True(PolicyBaselineStore.TryLoadPending(path, out var journal));
            Assert.Equal("activate", journal!.Operation);
            Assert.Equal("old", journal.PreviousPolicyId);
            Assert.Equal("new", journal.TargetPolicyId);

            PolicyBaselineStore.Clear(path);
            Assert.False(File.Exists(path));
            Assert.False(PolicyBaselineStore.TryLoadPending(path, out _));
        }
        finally
        {
            Cleanup(directory);
        }
    }

    private static PolicyRuleSnapshot Snapshot(
        string name,
        string value,
        string action,
        string expiry = "",
        string group = "")
        => new()
        {
            Name = name,
            Kind = "program",
            Value = value,
            Action = action,
            Expiry = expiry,
            Scope = string.Empty,
            Group = group,
        };

    private static string TempDirectory()
        => Path.Combine(
            Path.GetTempPath(),
            "wag-policy-tests",
            Guid.NewGuid().ToString("N"));

    private static void Cleanup(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception)
        {
            // 清理失败不影响测试结果。
        }
    }
}
