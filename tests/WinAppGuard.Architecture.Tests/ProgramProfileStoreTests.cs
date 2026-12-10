using WinAppGuard.Core.Features.ProgramProfile;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.0：程序画像只保存进程×网络元数据。</summary>
public sealed class ProgramProfileStoreTests
{
    [Fact]
    public void ObserveStoresBoundedMetadataAndReloads()
    {
        var path = Path.Combine(
            Path.GetTempPath(), "wag-profile-" + Guid.NewGuid().ToString("N"), "profiles.json");

        try
        {
            using (var store = new ProgramProfileStore(path))
            {
                store.Observe(
                    @"C:\Tools\a.exe",
                    "203.0.113.9",
                    443,
                    "malware",
                    "svc-a",
                    "LOLBIN-TEST");

                store.Observe(
                    @"C:\Tools\a.exe",
                    "203.0.113.10",
                    8443,
                    "malware",
                    null,
                    null);

                Assert.Equal(1, store.Count);

                var summary = Assert.Single(store.Snapshot());
                Assert.Equal(2, summary.AlertCount);
                Assert.Contains("203.0.113.9", summary.RemoteAddresses);
                Assert.Contains(8443, summary.RemotePorts);
                Assert.Equal("svc-a", summary.LastServiceInstance);
            }

            using var reloaded = new ProgramProfileStore(path);
            Assert.Equal(1, reloaded.Count);
            Assert.Equal(@"C:\Tools\a.exe", reloaded.Snapshot()[0].Path);
        }
        finally
        {
            try
            {
                var directory = Path.GetDirectoryName(path);
                if (directory is not null && Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
            }
            catch (Exception)
            {
                // 清理失败不影响测试结论。
            }
        }
    }

    [Fact]
    public void EwmaUsesCurrentWindowNotLifetimeAverage()
    {
        var path = Path.Combine(
            Path.GetTempPath(), "wag-profile-ewma-" + Guid.NewGuid().ToString("N"), "profiles.json");
        var clock = new FakeClock(new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc));

        try
        {
            using var store = new ProgramProfileStore(path, clock);

            store.Observe(@"C:\Tools\a.exe", "203.0.113.9", 443, "malware", null, null);
            clock.Advance(TimeSpan.FromMinutes(30));
            store.Observe(@"C:\Tools\a.exe", "203.0.113.9", 443, "malware", null, null);

            var beforeWindow = Assert.Single(store.Snapshot());
            Assert.Equal(2, beforeWindow.AlertWindowCount);
            Assert.Equal(0, beforeWindow.EwmaAlertsPerHour);

            clock.Advance(TimeSpan.FromMinutes(31));
            store.Observe(@"C:\Tools\a.exe", "203.0.113.9", 443, "malware", null, null);

            var afterWindow = Assert.Single(store.Snapshot());
            Assert.Equal(1, afterWindow.AlertWindowCount);
            Assert.True(afterWindow.EwmaAlertsPerHour > 0);
        }
        finally
        {
            try
            {
                var directory = Path.GetDirectoryName(path);
                if (directory is not null && Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
            }
            catch (Exception)
            {
                // 清理失败不影响测试结论。
            }
        }
    }

    [Fact]
    public void ObserveDoesNotPersistUntilSaveOrDispose()
    {
        var path = Path.Combine(
            Path.GetTempPath(), "wag-profile-save-" + Guid.NewGuid().ToString("N"), "profiles.json");

        try
        {
            using var store = new ProgramProfileStore(path);

            store.Observe(@"C:\Tools\a.exe", "203.0.113.9", 443, "malware", null, null);

            using (var beforeSave = new ProgramProfileStore(path))
            {
                Assert.Equal(0, beforeSave.Count);
            }

            store.Save();

            using var afterSave = new ProgramProfileStore(path);
            Assert.Equal(1, afterSave.Count);
        }
        finally
        {
            try
            {
                var directory = Path.GetDirectoryName(path);
                if (directory is not null && Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
            }
            catch (Exception)
            {
                // 清理失败不影响测试结论。
            }
        }
    }

    private sealed class FakeClock : WinAppGuard.Core.Time.IClock
    {
        public FakeClock(DateTime utcNow)
        {
            UtcNow = utcNow;
        }

        public DateTime UtcNow { get; private set; }

        public void Advance(TimeSpan delta) => UtcNow += delta;
    }
}
