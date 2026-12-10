using WinAppGuard.Core.Diagnostics.Incidents;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.6.0：批量流量不能挤掉进程启动事件。</summary>
public sealed class TelemetryBusTests
{
    [Fact]
    public async Task PriorityEventSurvivesBulkFlood()
    {
        var bus = new TelemetryBus(priorityCapacity: 64, bulkCapacity: 32);
        var time = new DateTime(2026, 12, 10, 10, 0, 0, DateTimeKind.Utc);
        var identity = new IncidentProcessIdentity(100, time);

        for (var i = 0; i < 500; i++)
        {
            bus.TryPublish(new FlowEvent
            {
                Seq = bus.NextSequence(),
                ObservedUtc = time,
                Source = "test",
                Identity = identity,
                Remote = "203.0.113.9",
                RemotePort = 443,
                Protocol = "TCP",
                Outbound = true,
            });
        }

        Assert.True(bus.TryPublish(new ProcessStartEvent
        {
            Seq = bus.NextSequence(),
            ObservedUtc = time,
            Source = "test",
            Identity = identity,
            ImagePath = @"C:\Tools\a.exe",
        }));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        ProcessStartEvent? seen = null;

        await foreach (var item in bus.ReadAllAsync(cts.Token))
        {
            if (item is ProcessStartEvent start)
            {
                seen = start;
                break;
            }
        }

        Assert.NotNull(seen);
        Assert.Equal(100, seen!.Identity.Pid);
    }
}
