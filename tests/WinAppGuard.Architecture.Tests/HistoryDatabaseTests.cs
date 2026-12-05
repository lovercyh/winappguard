using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.Traffic;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Architecture.Tests;

public sealed class HistoryDatabaseTests
{
    [Fact]
    public void AuditAppendReadAndClear()
    {
        var path = TempDatabasePath();

        try
        {
            using var database = new HistoryDatabase(path);

            database.AppendAudit(NewAuditEvent("a.exe", "1.1.1.1", AuditEventKind.Connect));
            database.AppendAudit(NewAuditEvent("b.exe", "2.2.2.2", AuditEventKind.Blocked));

            Assert.Equal(2, database.AuditCount);

            var events = database.ReadAudit(10);

            Assert.Equal(2, events.Count);
            Assert.Equal("a.exe", events[0].ProcessPath);
            Assert.Equal("b.exe", events[1].ProcessPath);

            var single = database.ReadAudit(1);

            Assert.Single(single);
            Assert.Equal("b.exe", single[0].ProcessPath);

            Assert.Equal(2, database.ClearAudit());
            Assert.Equal(0, database.AuditCount);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void DnsUpsertUsesStableEntryId()
    {
        var path = TempDatabasePath();

        try
        {
            using var database = new HistoryDatabase(path);
            var time = new DateTime(2026, 12, 3, 10, 0, 0, DateTimeKind.Utc);

            database.AppendDns(new[]
            {
                new DnsQueryRecord(time, 100, "C:\\a.exe", "a.exe", "example.com", "", 3006)
                {
                    EntryId = 7,
                },
            });

            database.AppendDns(new[]
            {
                new DnsQueryRecord(time.AddMilliseconds(200), 100, "C:\\a.exe", "a.exe", "example.com", "OK", 3008)
                {
                    EntryId = 7,
                },
            });

            var records = database.ReadDns(10);

            Assert.Single(records);
            Assert.Equal("OK", records[0].Status);
            Assert.Equal(7, records[0].EntryId);

            Assert.Equal(1, database.ClearDns());
            Assert.Equal(0, database.DnsCount);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void TrafficSaveLoadAndClear()
    {
        var path = TempDatabasePath();
        var started = new DateTime(2026, 12, 3, 9, 0, 0, DateTimeKind.Utc);

        try
        {
            using (var database = new HistoryDatabase(path))
            {
                database.SaveTraffic(new[]
                {
                    new TrafficProgramSnapshot
                    {
                        Key = "c:\\a.exe",
                        Name = "a.exe",
                        Path = "C:\\a.exe",
                        IsPathKnown = true,
                        TcpBytesIn = 10,
                        TcpBytesOut = 20,
                        UdpBytesIn = 30,
                        UdpBytesOut = 40,
                        PacketsIn = 5,
                        PacketsOut = 6,
                        LastSeenUtc = started.AddMinutes(1),
                    },
                }, started);

                var (programs, loadedStarted) = database.LoadTraffic();

                Assert.Single(programs);
                Assert.Equal(10, programs[0].TcpBytesIn);
                Assert.Equal(6, programs[0].PacketsOut);
                Assert.Equal(started, loadedStarted);

                Assert.Equal(1, database.ClearTraffic());

                var (afterClear, afterStarted) = database.LoadTraffic();

                Assert.Empty(afterClear);
                Assert.Null(afterStarted);
            }
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void ReadOnlyInstanceSeesWriterChanges()
    {
        var path = TempDatabasePath();

        try
        {
            using var writer = new HistoryDatabase(path);
            writer.AppendAudit(NewAuditEvent("a.exe", "1.1.1.1", AuditEventKind.Connect));

            using var reader = new HistoryDatabase(path, readOnly: true);

            Assert.Equal(1, reader.AuditCount);

            writer.AppendAudit(NewAuditEvent("b.exe", "2.2.2.2", AuditEventKind.Blocked));

            Assert.Equal(2, reader.AuditCount);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void AuditRetentionCanKeepLatestRowsOnly()
    {
        var path = TempDatabasePath();

        try
        {
            using var database = new HistoryDatabase(path);

            for (var i = 0; i < 7; i++)
            {
                database.AppendAudit(NewAuditEvent($"p{i}.exe", $"10.0.0.{i}", AuditEventKind.Connect));
            }

            Assert.Equal(2, database.PruneAuditToLimit(5));
            Assert.Equal(5, database.AuditCount);

            var events = database.ReadAudit(10);

            Assert.Equal(new[] { "p2.exe", "p3.exe", "p4.exe", "p5.exe", "p6.exe" },
                events.Select(item => item.ProcessPath));
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void DnsCapDeletesOldestRows()
    {
        var path = TempDatabasePath();
        var time = new DateTime(2026, 12, 3, 10, 0, 0, DateTimeKind.Utc);

        try
        {
            using var database = new HistoryDatabase(path);

            database.AppendDns(
                Enumerable.Range(1, 7)
                    .Select(i => new DnsQueryRecord(
                        time.AddSeconds(i), i, "C:\\a.exe", "a.exe", $"q{i}.example", "OK", 3006)
                    {
                        EntryId = i,
                    })
                    .ToList(),
                maxRows: 5);

            var records = database.ReadDns(10);

            Assert.Equal(5, records.Count);
            Assert.Equal(new long[] { 7, 6, 5, 4, 3 }, records.Select(item => item.EntryId));
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void AuditSettingsAllowKeepUntilLimit()
    {
        var settings = new WinAppGuard.Contracts.AuditSettings
        {
            RetentionDays = WinAppGuard.Contracts.AuditSettings.KeepUntilLimit,
        };

        settings.Normalize();

        Assert.Equal(WinAppGuard.Contracts.AuditSettings.KeepUntilLimit, settings.RetentionDays);

        settings.RetentionDays = 31;
        settings.Normalize();

        Assert.Equal(WinAppGuard.Contracts.AuditSettings.DefaultRetentionDays, settings.RetentionDays);
    }

    [Fact]
    public void AuditAndDnsRetentionAreIndependent()
    {
        var settings = new WinAppGuard.Contracts.AuditSettings
        {
            RetentionDays = WinAppGuard.Contracts.AuditSettings.KeepUntilLimit,
            DnsRetentionDays = 30,
        };

        settings.Normalize();

        Assert.Equal(WinAppGuard.Contracts.AuditSettings.KeepUntilLimit, settings.RetentionDays);
        Assert.Equal(30, settings.DnsRetentionDays);

        var clone = settings.Clone();

        Assert.Equal(settings.RetentionDays, clone.RetentionDays);
        Assert.Equal(settings.DnsRetentionDays, clone.DnsRetentionDays);
    }

    [Fact]
    public void TrafficUpsertKeepsProgramsMissingFromLaterSnapshot()
    {
        var path = TempDatabasePath();
        var started = new DateTime(2026, 12, 3, 9, 0, 0, DateTimeKind.Utc);

        try
        {
            using var database = new HistoryDatabase(path);

            database.SaveTraffic(new[]
            {
                new TrafficProgramSnapshot
                {
                    Key = "c:\\a.exe",
                    Name = "a.exe",
                    TcpBytesIn = 10,
                    LastSeenUtc = started,
                },
            }, started);

            database.SaveTraffic(new[]
            {
                new TrafficProgramSnapshot
                {
                    Key = "c:\\b.exe",
                    Name = "b.exe",
                    TcpBytesIn = 20,
                    LastSeenUtc = started.AddMinutes(1),
                },
            }, started);

            var (programs, _) = database.LoadTraffic();

            Assert.Equal(2, programs.Count);
            Assert.Contains(programs, program => program.Key == "c:\\a.exe" && program.TcpBytesIn == 10);
            Assert.Contains(programs, program => program.Key == "c:\\b.exe" && program.TcpBytesIn == 20);
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void LegacyJsonlIsMigratedOnce()
    {
        var directory = Path.Combine(
            Path.GetTempPath(),
            "wag-history-tests",
            Guid.NewGuid().ToString("N"));
        var auditDirectory = Path.Combine(directory, "audit");
        var backupDirectory = Path.Combine(auditDirectory, "migrated-6.4.8");
        var databasePath = Path.Combine(directory, "winappguard.db");

        Directory.CreateDirectory(auditDirectory);

        try
        {
            File.WriteAllLines(
                Path.Combine(auditDirectory, "audit-20261203-00.jsonl"),
                new[]
                {
                    NewAuditEvent("a.exe", "1.1.1.1", AuditEventKind.Connect).ToJsonLine(),
                    "not json",
                    NewAuditEvent("b.exe", "2.2.2.2", AuditEventKind.Blocked).ToJsonLine(),
                });

            using (var database = new HistoryDatabase(databasePath))
            {
                var first = database.MigrateAuditJsonl(auditDirectory, backupDirectory);
                Assert.Equal(2, first.Imported);
                Assert.Equal(1, first.BadRows);
                Assert.Equal(0, first.BackupFailures);
                Assert.Equal(2, database.AuditCount);

                var second = database.MigrateAuditJsonl(auditDirectory, backupDirectory);
                Assert.Equal(0, second.Imported);
                Assert.Equal(2, database.AuditCount);
            }

            Assert.True(File.Exists(Path.Combine(backupDirectory, "audit-20261203-00.jsonl")));
        }
        finally
        {
            Cleanup(directory);
        }
    }

    private static AuditEvent NewAuditEvent(
        string processPath, string remoteAddress, AuditEventKind kind)
        => new()
        {
            TimeUtc = new DateTime(2026, 12, 3, 10, 0, 0, DateTimeKind.Utc),
            Kind = kind,
            ProcessPath = processPath,
            RemoteAddress = remoteAddress,
            RemotePort = 443,
            Protocol = 6,
        };

    private static string TempDatabasePath()
        => Path.Combine(
            Path.GetTempPath(),
            "wag-history-tests",
            Guid.NewGuid().ToString("N"),
            "winappguard.db");

    private static void Cleanup(string path)
    {
        var directory = Path.GetDirectoryName(path);

        if (string.IsNullOrEmpty(directory))
        {
            return;
        }

        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception)
        {
            // 测试清理失败不影响断言。
        }
    }
}
