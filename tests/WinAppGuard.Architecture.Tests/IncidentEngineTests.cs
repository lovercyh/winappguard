using WinAppGuard.Core.Diagnostics.Incidents;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.6.0：事件链引擎的纯逻辑回放。</summary>
public sealed class IncidentEngineTests
{
    [Fact]
    public void ScriptDeliveryCreatesIncidentFromDocumentToLolbinFlow()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(100, clock.UtcNow);
        var child = new IncidentProcessIdentity(200, clock.UtcNow.AddSeconds(30));

        engine.Observe(Start(parent, null, @"C:\Office\WINWORD.EXE", null, clock.UtcNow));
        engine.Observe(Start(child, parent, @"C:\Windows\System32\wscript.exe", "LOLBIN-WSCRIPT", clock.UtcNow.AddSeconds(30)));
        engine.Observe(Dns(child, "delivery.example", clock.UtcNow.AddSeconds(35)));
        engine.Observe(Flow(child, "203.0.113.9", 443, clock.UtcNow.AddSeconds(40)));

        var incident = Assert.Single(engine.Active);
        Assert.Equal(StoryKind.ScriptDelivery, incident.Story);
        Assert.True(incident.Confidence >= 75);
        Assert.Contains(incident.Nodes, node => node.Kind == EvidenceKind.Process && node.Pid == 200);
        Assert.Contains(incident.Nodes, node => node.Kind == EvidenceKind.Connection);
        Assert.Contains(incident.Nodes, node => node.Kind == EvidenceKind.Dns && node.Domain == "delivery.example");
        Assert.Contains(incident.Edges, edge => edge.Relation == "spawned");
        Assert.Contains(incident.Edges, edge => edge.Relation == "connected");
        Assert.Contains(incident.Edges, edge => edge.Relation == "resolved");
    }

    [Fact]
    public void NormalOfficeChildWithoutLolbinDoesNotCreateIncident()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(100, clock.UtcNow);
        var child = new IncidentProcessIdentity(200, clock.UtcNow.AddSeconds(10));

        engine.Observe(Start(parent, null, @"C:\Office\WINWORD.EXE", null, clock.UtcNow));
        engine.Observe(Start(child, parent, @"C:\Tools\notepad.exe", null, clock.UtcNow.AddSeconds(10)));
        engine.Observe(Flow(child, "203.0.113.10", 443, clock.UtcNow.AddSeconds(20)));

        Assert.Empty(engine.Active);
    }

    [Fact]
    public void LolbinC2RequiresAlertAndFlow()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var identity = new IncidentProcessIdentity(300, clock.UtcNow);

        engine.Observe(Start(identity, null, @"C:\Windows\System32\powershell.exe", "LOLBIN-POWERSHELL-ENCODED", clock.UtcNow));
        engine.Observe(Flow(identity, "198.51.100.7", 8443, clock.UtcNow.AddSeconds(5)));
        Assert.Empty(engine.Active);

        engine.Observe(Alert(identity, "ET-TROJAN", 80, "198.51.100.7", 8443, clock.UtcNow.AddSeconds(6)));

        var incident = Assert.Single(engine.Active);
        Assert.Equal(StoryKind.LolbinC2, incident.Story);
        Assert.True(incident.Confidence >= 65);
        Assert.Contains(incident.Nodes, node => node.Kind == EvidenceKind.Alert);
    }

    [Fact]
    public void BlockedParentChildFlowCreatesBlockEvasionIncident()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(400, clock.UtcNow.AddSeconds(1));
        var child = new IncidentProcessIdentity(401, clock.UtcNow.AddSeconds(5));

        engine.Observe(new BlockEvent
        {
            ObservedUtc = clock.UtcNow,
            Source = "test",
            TargetPath = @"C:\Tools\blocked.exe",
            Reason = "user block",
        });

        engine.Observe(Start(parent, null, @"C:\Tools\blocked.exe", null, clock.UtcNow.AddSeconds(1)));
        engine.Observe(Start(child, parent, @"C:\Tools\child.exe", null, clock.UtcNow.AddSeconds(5)));
        engine.Observe(Flow(child, "203.0.113.20", 443, clock.UtcNow.AddSeconds(8)));

        var incident = Assert.Single(engine.Active);
        Assert.Equal(StoryKind.BlockEvasion, incident.Story);
        Assert.Contains(incident.Edges, edge => edge.Relation == "spawned");
        Assert.Contains(incident.Edges, edge => edge.Relation == "connected");
    }

    [Fact]
    public void PendingAlertIsAttachedWhenProcessStartsLater()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var identity = new IncidentProcessIdentity(500, clock.UtcNow.AddSeconds(2));

        engine.Observe(new AlertEvent
        {
            ObservedUtc = clock.UtcNow,
            Source = "test",
            Pid = 500,
            SignatureId = "ET-LOLBIN-C2",
            Score = 80,
            Remote = "198.51.100.9",
            RemotePort = 443,
        });

        engine.Observe(Start(identity, null, @"C:\Windows\System32\mshta.exe", "LOLBIN-MSHTA-REMOTE", clock.UtcNow.AddSeconds(2)));

        var incident = Assert.Single(engine.Active);
        Assert.Equal(StoryKind.LolbinC2, incident.Story);
        Assert.Contains(incident.Nodes, node => node.Kind == EvidenceKind.Alert);
    }

    [Fact]
    public void DuplicateFlowsDoNotCreateMultipleIncidents()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(600, clock.UtcNow);
        var child = new IncidentProcessIdentity(601, clock.UtcNow.AddSeconds(10));

        engine.Observe(Start(parent, null, @"C:\Office\WINWORD.EXE", null, clock.UtcNow));
        engine.Observe(Start(child, parent, @"C:\Windows\System32\wscript.exe", "LOLBIN-WSCRIPT", clock.UtcNow.AddSeconds(10)));
        engine.Observe(Flow(child, "203.0.113.30", 443, clock.UtcNow.AddSeconds(20)));
        engine.Observe(Flow(child, "203.0.113.31", 443, clock.UtcNow.AddSeconds(30)));

        Assert.Single(engine.Active);
    }

    [Fact]
    public void MarkFalsePositiveDismissesIncident()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(700, clock.UtcNow);
        var child = new IncidentProcessIdentity(701, clock.UtcNow.AddSeconds(10));

        engine.Observe(Start(parent, null, @"C:\Office\WINWORD.EXE", null, clock.UtcNow));
        engine.Observe(Start(child, parent, @"C:\Windows\System32\wscript.exe", "LOLBIN-WSCRIPT", clock.UtcNow.AddSeconds(10)));
        engine.Observe(Flow(child, "203.0.113.40", 443, clock.UtcNow.AddSeconds(20)));

        var incident = Assert.Single(engine.Active);
        Assert.True(engine.ApplyVerdict(incident.Id, VerdictKind.FalsePositive, "normal macro"));

        Assert.Equal(IncidentStatus.Dismissed, incident.Status);
        Assert.Equal("normal macro", incident.DismissReason);
    }

    [Fact]
    public void PidReuseKeepsSeparateRoots()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(800, clock.UtcNow);
        var first = new IncidentProcessIdentity(901, clock.UtcNow.AddSeconds(10));
        var second = new IncidentProcessIdentity(901, clock.UtcNow.AddMinutes(5));

        engine.Observe(Start(parent, null, @"C:\Office\WINWORD.EXE", null, clock.UtcNow));
        engine.Observe(Start(first, parent, @"C:\Windows\System32\wscript.exe", "LOLBIN-WSCRIPT", clock.UtcNow.AddSeconds(10)));
        engine.Observe(Flow(first, "203.0.113.50", 443, clock.UtcNow.AddSeconds(20)));

        clock.UtcNow = clock.UtcNow.AddMinutes(5);
        engine.Observe(Start(second, parent, @"C:\Windows\System32\wscript.exe", "LOLBIN-WSCRIPT", clock.UtcNow));
        engine.Observe(Flow(second, "203.0.113.51", 443, clock.UtcNow.AddSeconds(10)));

        Assert.Equal(2, engine.Active.Count);
        Assert.Equal(2, engine.Active.Select(item => item.Root).Distinct().Count());
    }

    [Fact]
    public void RemovingProgramBlockStopsBlockEvasion()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        var parent = new IncidentProcessIdentity(1000, clock.UtcNow.AddSeconds(1));
        var child = new IncidentProcessIdentity(1001, clock.UtcNow.AddSeconds(5));

        engine.Observe(new BlockEvent
        {
            ObservedUtc = clock.UtcNow,
            Source = "test",
            TargetPath = @"C:\Tools\blocked.exe",
            Reason = "user block",
        });

        engine.Observe(Start(parent, null, @"C:\Tools\blocked.exe", null, clock.UtcNow.AddSeconds(1)));
        engine.Observe(Start(child, parent, @"C:\Tools\child.exe", null, clock.UtcNow.AddSeconds(5)));

        engine.Observe(new BlockEvent
        {
            ObservedUtc = clock.UtcNow.AddSeconds(6),
            Source = "test",
            TargetPath = @"C:\Tools\blocked.exe",
            Reason = "user allow",
            Removed = true,
        });

        engine.Observe(Flow(child, "203.0.113.60", 443, clock.UtcNow.AddSeconds(8)));

        Assert.Empty(engine.Active);
    }

    [Fact]
    public void StorySwitchesCanDisableScriptDelivery()
    {
        var clock = new FakeClock(Utc(2026, 12, 10, 10, 0, 0));
        var engine = new IncidentEngine(clock);
        engine.ConfigureStories(scriptDelivery: false, lolbinC2: true, blockEvasion: true);

        var parent = new IncidentProcessIdentity(1100, clock.UtcNow);
        var child = new IncidentProcessIdentity(1101, clock.UtcNow.AddSeconds(10));

        engine.Observe(Start(parent, null, @"C:\Office\WINWORD.EXE", null, clock.UtcNow));
        engine.Observe(Start(child, parent, @"C:\Windows\System32\wscript.exe", "LOLBIN-WSCRIPT", clock.UtcNow.AddSeconds(10)));
        engine.Observe(Flow(child, "203.0.113.70", 443, clock.UtcNow.AddSeconds(20)));

        Assert.Empty(engine.Active);
    }

    private static ProcessStartEvent Start(
        IncidentProcessIdentity identity,
        IncidentProcessIdentity? parent,
        string path,
        string? lolbin,
        DateTime utc)
        => new()
        {
            ObservedUtc = utc,
            Source = "test",
            Identity = identity,
            Parent = parent,
            ImagePath = path,
            LolbinRule = lolbin,
        };

    private static DnsEvent Dns(IncidentProcessIdentity identity, string domain, DateTime utc)
        => new()
        {
            ObservedUtc = utc,
            Source = "test",
            Identity = identity,
            Domain = domain,
        };

    private static FlowEvent Flow(IncidentProcessIdentity identity, string remote, int port, DateTime utc)        => new()
        {
            ObservedUtc = utc,
            Source = "test",
            Identity = identity,
            Remote = remote,
            RemotePort = port,
            Protocol = "TCP",
            Outbound = true,
        };

    private static AlertEvent Alert(
        IncidentProcessIdentity identity,
        string signature,
        int score,
        string remote,
        int port,
        DateTime utc)
        => new()
        {
            ObservedUtc = utc,
            Source = "test",
            Pid = identity.Pid,
            Identity = identity,
            SignatureId = signature,
            Score = score,
            Remote = remote,
            RemotePort = port,
        };

    private static DateTime Utc(int year, int month, int day, int hour, int minute, int second)
        => new(year, month, day, hour, minute, second, DateTimeKind.Utc);

    private sealed class FakeClock : WinAppGuard.Core.Time.IClock
    {
        internal FakeClock(DateTime utcNow)
        {
            UtcNow = utcNow;
        }

        public DateTime UtcNow { get; set; }
    }
}
