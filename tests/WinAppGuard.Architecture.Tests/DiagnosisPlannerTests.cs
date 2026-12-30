using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Storage;
using WinAppGuard.Models;

namespace WinAppGuard.Architecture.Tests;

public sealed class DiagnosisPlannerTests
{
    private static readonly DateTime Now = new(2026, 12, 30, 12, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void PortScopedBlockRuleDoesNotMatchOtherPort()
    {
        var outcome = DiagnosisPlanner.Evaluate(Input(
            rules: new[]
            {
                Rule("block-443", FirewallAction.Block, "C:\\app.exe", new RuleScope(RuleProtocol.Tcp, 443, 443)),
            },
            remotePort: 80));

        Assert.Equal(DiagnosisVerdictKind.Ok, outcome.Verdict);
        Assert.Empty(outcome.BlockingRules);
        Assert.Empty(outcome.UncertainBlockingRules);
    }

    [Fact]
    public void PortScopedBlockRuleMatchesSamePort()
    {
        var outcome = DiagnosisPlanner.Evaluate(Input(
            rules: new[]
            {
                Rule("block-443", FirewallAction.Block, "C:\\app.exe", new RuleScope(RuleProtocol.Tcp, 443, 443)),
            },
            remotePort: 443));

        Assert.Equal(DiagnosisVerdictKind.BlockedByRule, outcome.Verdict);
        Assert.Equal("block-443", Assert.Single(outcome.BlockingRules).Name);
    }

    [Fact]
    public void PortScopedBlockRuleWithoutRemotePortIsUncertainNotOkOrBlocked()
    {
        var outcome = DiagnosisPlanner.Evaluate(Input(
            rules: new[]
            {
                Rule("block-443", FirewallAction.Block, "C:\\app.exe", new RuleScope(RuleProtocol.Tcp, 443, 443)),
            }));

        Assert.Equal(DiagnosisVerdictKind.Unknown, outcome.Verdict);
        Assert.Equal("block-443", Assert.Single(outcome.UncertainBlockingRules).Name);
    }

    [Fact]
    public void NormalBlockRuleWinsOverAllowRule()
    {
        var outcome = DiagnosisPlanner.Evaluate(Input(
            rules: new[]
            {
                Rule("allow-app", FirewallAction.Allow, "C:\\app.exe"),
                Rule("block-app", FirewallAction.Block, "C:\\app.exe"),
            }));

        Assert.Equal(DiagnosisVerdictKind.BlockedByRule, outcome.Verdict);
        Assert.Equal("block-app", Assert.Single(outcome.BlockingRules).Name);
        Assert.Equal("allow-app", Assert.Single(outcome.AllowingRules).Name);
    }

    [Fact]
    public void IpBlockRuleMatchesRemoteAddress()
    {
        var outcome = DiagnosisPlanner.Evaluate(Input(
            rules: new[]
            {
                Rule("block-ip", FirewallAction.Block, "C:\\app.exe", ip: "203.0.113.9"),
            },
            remoteAddress: "203.0.113.9",
            remotePort: 443));

        Assert.Equal(DiagnosisVerdictKind.BlockedByRule, outcome.Verdict);
        Assert.Equal("block-ip", Assert.Single(outcome.MatchedIpRules).Name);
    }

    [Fact]
    public void IpBlockRuleWithoutRemoteIsNotReportedAsOk()
    {
        var outcome = DiagnosisPlanner.Evaluate(Input(
            rules: new[]
            {
                Rule("block-ip", FirewallAction.Block, "C:\\app.exe", ip: "203.0.113.9"),
            }));

        Assert.Equal(DiagnosisVerdictKind.Unknown, outcome.Verdict);
        Assert.True(outcome.IpRulesWithoutRemote);
    }

    [Fact]
    public void PolicyDisabledBlockRuleIsReported()
    {
        var outcome = DiagnosisPlanner.Evaluate(new DiagnosisInput
        {
            ProgramPath = "C:\\app.exe",
            InstalledRules = Array.Empty<FirewallRuleItem>(),
            BaseRules = new[]
            {
                new PolicyRuleSnapshot
                {
                    Name = "block-app",
                    Kind = "program",
                    Value = "C:\\app.exe",
                    Action = "block",
                },
            },
            NowUtc = Now,
            BootTimeUtc = Now,
        });

        Assert.Equal(DiagnosisVerdictKind.RuleDisabledByPolicy, outcome.Verdict);
        Assert.Equal("block-app", Assert.Single(outcome.DisabledBlockingRules).Name);
    }

    [Fact]
    public void StrictModeBlocksUnlistedProgramAfterRuleChecks()
    {
        var outcome = DiagnosisPlanner.Evaluate(new DiagnosisInput
        {
            ProgramPath = "C:\\app.exe",
            InstalledRules = Array.Empty<FirewallRuleItem>(),
            StrictModeActive = true,
            StrictPermittedPrograms = new[] { "C:\\other.exe" },
            NowUtc = Now,
            BootTimeUtc = Now,
        });

        Assert.Equal(DiagnosisVerdictKind.BlockedByStrictMode, outcome.Verdict);
    }

    [Fact]
    public void ExpiredBlockRuleIsIgnored()
    {
        var expired = Rule("old-block", FirewallAction.Block, "C:\\app.exe");
        expired = new FirewallRuleItem
        {
            Name = expired.Name,
            ApplicationPath = expired.ApplicationPath,
            IpAddress = expired.IpAddress,
            Description = expired.Description,
            Grouping = expired.Grouping,
            Enabled = expired.Enabled,
            Action = expired.Action,
            Direction = expired.Direction,
            Protocol = expired.Protocol,
            Expiry = RuleExpiry.At(Now.AddMinutes(-1)),
            Scope = expired.Scope,
        };

        var outcome = DiagnosisPlanner.Evaluate(Input(rules: new[] { expired }));

        Assert.Equal(DiagnosisVerdictKind.Ok, outcome.Verdict);
    }

    private static DiagnosisInput Input(
        IReadOnlyList<FirewallRuleItem> rules,
        string? remoteAddress = null,
        int remotePort = 0)
        => new()
        {
            ProgramPath = "C:\\app.exe",
            InstalledRules = rules,
            RemoteAddress = remoteAddress,
            RemotePort = remotePort,
            NowUtc = Now,
            BootTimeUtc = Now,
        };

    private static FirewallRuleItem Rule(
        string name,
        FirewallAction action,
        string path,
        RuleScope? scope = null,
        string? ip = null)
        => new()
        {
            Name = name,
            ApplicationPath = ip is null ? path : string.Empty,
            IpAddress = ip,
            Description = name,
            Grouping = "test",
            Enabled = true,
            Action = action,
            Direction = FirewallDirection.Outbound,
            Protocol = 256,
            Expiry = RuleExpiry.Never,
            Scope = scope ?? RuleScope.Any,
        };
}
