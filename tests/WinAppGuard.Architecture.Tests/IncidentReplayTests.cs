using WinAppGuard.Core.Diagnostics.Incidents;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.6.0：回放负样本。普通流量和不确定归因不应生成事件链。</summary>
public sealed class IncidentReplayTests
{
    [Fact]
    public void NormalBrowserAlertDoesNotCreateIncident()
    {
        var clock = new FakeClock(new DateTime(2026, 12, 10, 10, 0, 0, DateTimeKind.Utc));
        var engine = new IncidentEngine(clock);
        var identity = new IncidentProcessIdentity(2001, clock.UtcNow);

        engine.Observe(new ProcessStartEvent
        {
            ObservedUtc = clock.UtcNow,
            Source = "test",
            Identity = identity,
            ImagePath = @"C:\Program Files\Browser\browser.exe",
        });
        engine.Observe(new FlowEvent
        {
            ObservedUtc = clock.UtcNow.AddSeconds(5),
            Source = "test",
            Identity = identity,
            Remote = "203.0.113.80",
            RemotePort = 443,
            Protocol = "TCP",
            Outbound = true,
        });
        engine.Observe(new AlertEvent
        {
            ObservedUtc = clock.UtcNow.AddSeconds(6),
            Source = "test",
            Pid = identity.Pid,
            Identity = identity,
            SignatureId = "ET-INFO",
            Severity = "low",
            Score = 40,
            Remote = "203.0.113.80",
            RemotePort = 443,
        });

        Assert.Empty(engine.Active);
    }

    [Fact]
    public void LolbinWithoutAlertOrFlowDoesNotCreateC2Incident()
    {
        var clock = new FakeClock(new DateTime(2026, 12, 10, 10, 0, 0, DateTimeKind.Utc));
        var engine = new IncidentEngine(clock);
        var identity = new IncidentProcessIdentity(2002, clock.UtcNow);

        engine.Observe(new ProcessStartEvent
        {
            ObservedUtc = clock.UtcNow,
            Source = "test",
            Identity = identity,
            ImagePath = @"C:\Windows\System32\powershell.exe",
            LolbinRule = "LOLBIN-POWERSHELL-ENCODED",
        });

        Assert.Empty(engine.Active);
    }

    [Fact]
    public void UnknownParentDoesNotCreateScriptDelivery()
    {
        var clock = new FakeClock(new DateTime(2026, 12, 10, 10, 0, 0, DateTimeKind.Utc));
        var engine = new IncidentEngine(clock);
        var unknownParent = new IncidentProcessIdentity(2003, default);
        var child = new IncidentProcessIdentity(2004, clock.UtcNow);

        engine.Observe(new ProcessStartEvent
        {
            ObservedUtc = clock.UtcNow,
            Source = "test",
            Identity = child,
            Parent = unknownParent,
            ImagePath = @"C:\Windows\System32\wscript.exe",
            LolbinRule = "LOLBIN-WSCRIPT",
        });
        engine.Observe(new FlowEvent
        {
            ObservedUtc = clock.UtcNow.AddSeconds(5),
            Source = "test",
            Identity = child,
            Remote = "203.0.113.81",
            RemotePort = 443,
            Protocol = "TCP",
            Outbound = true,
        });

        Assert.Empty(engine.Active);
    }

    private sealed class FakeClock : WinAppGuard.Core.Time.IClock
    {
        internal FakeClock(DateTime utcNow)
        {
            UtcNow = utcNow;
        }

        public DateTime UtcNow { get; }
    }
}
