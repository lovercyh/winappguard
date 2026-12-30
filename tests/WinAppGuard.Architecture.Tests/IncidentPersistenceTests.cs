using System.Diagnostics;
using WinAppGuard.Core.Diagnostics.Incidents;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Architecture.Tests;

public sealed class IncidentPersistenceTests
{
    [Fact]
    public void IdFloorAndUpsertKeepOldIncidentsIntact()
    {
        var path = TempDatabasePath();
        var now = new DateTime(2026, 12, 10, 10, 0, 0, DateTimeKind.Utc);

        try
        {
            using var database = new HistoryDatabase(path);
            var old = new Incident
            {
                Id = 1,
                Story = StoryKind.ScriptDelivery,
                Title = "old-chain",
                Root = new IncidentProcessIdentity(10, now),
                FirstUtc = now,
                LastUtc = now,
            };
            old.Nodes.Add(new EvidenceNode
            {
                Id = 10,
                Kind = EvidenceKind.Process,
                ObservedUtc = now,
                Source = "test",
                Pid = 10,
            });
            database.AppendIncident(old);

            // Title 是 init-only，重建一个同 ID 的更新快照。
            var updated = new Incident
            {
                Id = old.Id,
                Story = old.Story,
                Title = "old-chain-updated",
                Root = old.Root,
                FirstUtc = old.FirstUtc,
                LastUtc = old.LastUtc,
            };
            updated.Nodes.AddRange(old.Nodes);
            database.AppendIncident(updated);
            Assert.Equal(1, database.IncidentCount);

            var floor = database.GetIncidentIdFloor();
            Assert.Equal(1, floor.IncidentId);
            Assert.Equal(10, floor.NodeId);

            var engine = new IncidentEngine(
                initialIncidentId: floor.IncidentId,
                initialNodeId: floor.NodeId);
            var identity = new IncidentProcessIdentity(20, now.AddSeconds(1));
            engine.Observe(new ProcessStartEvent
            {
                ObservedUtc = now.AddSeconds(1),
                Source = "test",
                Identity = identity,
                ImagePath = @"C:\Office\WINWORD.EXE",
            });
            var child = new IncidentProcessIdentity(21, now.AddSeconds(2));
            engine.Observe(new ProcessStartEvent
            {
                ObservedUtc = now.AddSeconds(2),
                Source = "test",
                Identity = child,
                Parent = identity,
                ImagePath = @"C:\Windows\System32\wscript.exe",
                LolbinRule = "LOLBIN-WSCRIPT",
            });
            engine.Observe(new FlowEvent
            {
                ObservedUtc = now.AddSeconds(3),
                Source = "test",
                Identity = child,
                Remote = "203.0.113.5",
                RemotePort = 443,
                Protocol = "TCP",
                Outbound = true,
            });

            var fresh = Assert.Single(engine.Active);
            Assert.True(fresh.Id > 1);
            Assert.All(fresh.Nodes, node => Assert.True(node.Id > 10));
            database.AppendIncident(fresh);

            Assert.Equal(2, database.IncidentCount);
            var storedOld = database.ReadIncident(1);
            Assert.NotNull(storedOld);
            Assert.Equal("old-chain-updated", storedOld!.Title);
            Assert.NotNull(database.ReadIncident(fresh.Id));
        }
        finally
        {
            Cleanup(path);
        }
    }

    [Fact]
    public void PersistenceQueueDoesNotBlockEnqueueAndCoalescesToLatest()
    {
        var release = new ManualResetEventSlim(false);
        var firstWriteStarted = new ManualResetEventSlim(false);
        var writeLock = new object();
        var written = new List<Incident>();

        var queue = new IncidentPersistenceQueue(incident =>
        {
            firstWriteStarted.Set();
            release.Wait(TimeSpan.FromSeconds(5));
            lock (writeLock)
            {
                written.Add(incident.Clone());
            }
        });

        queue.Enqueue(NewIncident(5, "v1"));
        Assert.True(firstWriteStarted.Wait(TimeSpan.FromSeconds(2)));

        var watch = Stopwatch.StartNew();
        for (var i = 2; i <= 100; i++)
        {
            queue.Enqueue(NewIncident(5, $"v{i}"));
        }
        watch.Stop();

        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(1));
        release.Set();
        queue.Stop(TimeSpan.FromSeconds(5));

        lock (writeLock)
        {
            Assert.NotEmpty(written);
            Assert.Equal("v100", written[^1].Title);
        }

        Assert.True(queue.Stats.Coalesced > 0);
    }

    [Fact]
    public async Task WriteNowIsNotOverwrittenByOlderQueuedSnapshot()
    {
        var release = new ManualResetEventSlim(false);
        var firstWriteStarted = new ManualResetEventSlim(false);
        var writeLock = new object();
        var written = new List<Incident>();

        var queue = new IncidentPersistenceQueue(incident =>
        {
            firstWriteStarted.Set();
            release.Wait(TimeSpan.FromSeconds(5));
            lock (writeLock)
            {
                written.Add(incident.Clone());
            }
        });

        queue.Enqueue(NewIncident(7, "v1"));
        Assert.True(firstWriteStarted.Wait(TimeSpan.FromSeconds(2)));
        queue.Enqueue(NewIncident(7, "v2"));

        var writeNow = Task.Run(() => queue.WriteNow(NewIncident(7, "v3")));
        release.Set();

        Assert.True(await writeNow.WaitAsync(TimeSpan.FromSeconds(5)));
        queue.Stop(TimeSpan.FromSeconds(5));

        lock (writeLock)
        {
            Assert.Equal("v3", written[^1].Title);
        }
    }

    private static Incident NewIncident(long id, string title)
        => new()
        {
            Id = id,
            Story = StoryKind.BlockEvasion,
            Title = title,
            Root = new IncidentProcessIdentity(1, DateTime.UtcNow),
            FirstUtc = DateTime.UtcNow,
            LastUtc = DateTime.UtcNow,
        };

    private static string TempDatabasePath()
        => Path.Combine(
            Path.GetTempPath(),
            "wag-incident-tests",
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
