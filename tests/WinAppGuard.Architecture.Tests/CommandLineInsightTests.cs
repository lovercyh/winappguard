using WinAppGuard.Core;

namespace WinAppGuard.Architecture.Tests;

public sealed class CommandLineInsightTests
{
    [Fact]
    public void RuleStatsLimitMarksLimitSpecified()
    {
        var parsed = CommandLine.Parse(new[] { "--rule-stats", "--limit", "7" });

        Assert.Null(parsed.Error);
        Assert.Equal(CommandKind.RuleStats, parsed.Kind);
        Assert.Equal(7, parsed.Limit);
        Assert.True(parsed.LimitSpecified);
    }

    [Fact]
    public void PolicyDeactivateWithoutYesIsNotConfirmed()
    {
        var parsed = CommandLine.Parse(new[] { "--policy-deactivate" });

        Assert.Null(parsed.Error);
        Assert.Equal(CommandKind.PolicyDeactivate, parsed.Kind);
        Assert.False(parsed.Confirmed);
    }

    [Fact]
    public void DiagnoseAcceptsPid()
    {
        var parsed = CommandLine.Parse(new[] { "--diagnose", "C:\\Tools\\a.exe", "--pid", "1234" });

        Assert.Null(parsed.Error);
        Assert.Equal(CommandKind.Diagnose, parsed.Kind);
        Assert.Equal("C:\\Tools\\a.exe", parsed.ProgramPath);
        Assert.Equal(1234, parsed.Pid);
    }

    [Fact]
    public void DiagnoseBlockedExitCodeIsDocumentedConstant()
    {
        Assert.Equal(10, CliRunner.ExitDiagnoseBlocked);
        Assert.Equal(0, CliRunner.ExitOk);
    }
}
