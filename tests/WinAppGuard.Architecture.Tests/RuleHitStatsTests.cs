using WinAppGuard.Contracts;
using WinAppGuard.Core;
using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Architecture.Tests;

public sealed class RuleHitStatsTests
{
    [Fact]
    public void AppendBlockedAuditUpdatesStatsAndClearAuditClearsBoth()
    {
        var path = TempDatabasePath();

        try
        {
            using var database = new HistoryDatabase(path);
            database.AppendAudit(Blocked("C:\\a.exe", "1.1.1.1", 443, "block-a"));
            database.AppendAudit(Blocked("C:\\b.exe", "2.2.2.2", 80, "block-a"));
            database.AppendAudit(Blocked("C:\\c.exe", "3.3.3.3", 443, "block-b"));

            var stats = database.ReadRuleHitStats();
            Assert.Equal(2, stats.Count);
            var first = stats.Single(s => s.RuleName == "block-a");
            Assert.Equal(2, first.HitCount);
            Assert.Equal("C:\\b.exe", first.LastProgram);
            Assert.Equal("2.2.2.2:80", first.LastRemote);

            var limited = database.ReadRuleHitStats(1);
            Assert.Single(limited);
            Assert.Equal("block-a", limited[0].RuleName);

            database.RemoveRuleHitStat("block-a");
            var afterRemove = database.ReadRuleHitStats();
            Assert.Single(afterRemove);
            Assert.Equal("block-b", afterRemove[0].RuleName);

            Assert.Equal(3, database.ClearAudit());
            Assert.Equal(0, database.AuditCount);
            Assert.Empty(database.ReadRuleHitStats());
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void ReadRuleHitStatsReadsSixtyFourBitCounts()
    {
        var path = TempDatabasePath();

        try
        {
            using (var database = new HistoryDatabase(path))
            {
                database.AppendAudit(Blocked("C:\\a.exe", "1.1.1.1", 443, "block-a"));
            }

            using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path}"))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText =
                    "UPDATE rule_hit_stats SET hit_count = 5000000000 WHERE rule_name = 'block-a';";
                command.ExecuteNonQuery();
            }

            using var reopened = new HistoryDatabase(path);
            var stat = Assert.Single(reopened.ReadRuleHitStats());
            Assert.Equal(5_000_000_000L, stat.HitCount);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void RecentBlocksFiltersByProgramBeforeApplyingLimit()
    {
        var path = TempDatabasePath();

        try
        {
            using var database = new HistoryDatabase(path);
            database.AppendAudit(Blocked("C:\\wanted.exe", "1.1.1.1", 443, "r1"));
            database.AppendAudit(Blocked("C:\\other.exe", "2.2.2.2", 443, "r2"));
            database.AppendAudit(Blocked("C:\\other.exe", "3.3.3.3", 443, "r3"));

            var filtered = database.ReadRecentBlocks(1, "c:\\wanted.exe");
            var block = Assert.Single(filtered);
            Assert.Equal("C:\\wanted.exe", block.ProcessPath);
            Assert.Equal("outbound", block.Direction);
            Assert.Equal("r1", block.RuleName);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void PolicyStateRoundTripsActiveIdAndBaselineJson()
    {
        var path = TempDatabasePath();

        try
        {
            using var database = new HistoryDatabase(path);
            Assert.Null(database.GetActivePolicyId());
            Assert.Null(database.GetPolicyBaseRulesJson());

            database.SetActivePolicyState("policy-1", "[{\"Name\":\"rule-a\"}]");
            Assert.Equal("policy-1", database.GetActivePolicyId());
            Assert.Contains("rule-a", database.GetPolicyBaseRulesJson());

            database.SetActivePolicyState(null, null);
            Assert.Null(database.GetActivePolicyId());
            Assert.Null(database.GetPolicyBaseRulesJson());
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void AuditFilterSetKeepsOwnFiltersThatHaveNoRuleName()
    {
        var ids = AuditFilterSet.Union(
            new ulong[] { 10, 20, 30 },
            new ulong[] { 10 });

        Assert.Equal(new HashSet<ulong> { 10, 20, 30 }, ids);
    }

    private static AuditEvent Blocked(
        string path,
        string remote,
        int port,
        string ruleName)
        => new()
        {
            TimeUtc = new DateTime(2026, 12, 30, 12, 0, 0, DateTimeKind.Utc),
            Kind = AuditEventKind.Blocked,
            ProcessPath = path,
            RemoteAddress = remote,
            RemotePort = (ushort)port,
            Protocol = 6,
            FilterId = 99,
            RuleName = ruleName,
            Direction = "outbound",
        };

    private static string TempDatabasePath()
        => Path.Combine(
            Path.GetTempPath(),
            "wag-hit-tests",
            Guid.NewGuid().ToString("N"),
            "winappguard.db");

    private static void Cleanup(string path)
    {
        var directory = Path.GetDirectoryName(path);
        if (string.IsNullOrEmpty(directory)) return;

        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception)
        {
            // 清理失败不影响测试。
        }
    }
}
