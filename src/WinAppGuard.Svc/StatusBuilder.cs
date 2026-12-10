using System.Diagnostics;
using System.Text.Json;
using WinAppGuard.Contracts;
using WinAppGuard.Core;
using WinAppGuard.Core.Diagnostics;
using WinAppGuard.Core.Diagnostics.Ioc;
using WinAppGuard.Core.Diagnostics.Processes;
using WinAppGuard.Core.Features.ProgramProfile;
using WinAppGuard.Core.Wfp;
using WinAppGuard.Models;

namespace WinAppGuard.Service;

/// <summary>
/// 5.11：服务状态快照。ControlServer 只保留生命周期和分发，
/// 状态字段从各个 Host 汇总到这里，避免 ControlServer 继续膨胀。
/// </summary>
internal static class StatusBuilder
{
    private static readonly TimeSpan CacheLifetime = TimeSpan.FromSeconds(1);
    private static readonly object CacheGate = new();

    private static DateTime _sublayerCheckedUtc = DateTime.MinValue;
    private static bool _sublayerPresent;
    private static DateTime _modulesCheckedUtc = DateTime.MinValue;
    private static IReadOnlyList<ModuleHealth>? _modules;

    internal static ServiceStatus Build()
    {
        var watch = Stopwatch.StartNew();
        var protectedMode = ControlServer.CurrentProtectedMode;
        var rules = ControlServer.RuleHandler;

        var status = new ServiceStatus
        {
            ServiceVersion = ControlServer.RuntimeVersion,
            ProtocolVersion = ServiceProtocol.Version,
            ProtectedMode = protectedMode is not null,
            ProtectedModeOwner = protectedMode?.OwnerName,
            ProtectedModeOwnerSid = protectedMode?.OwnerSid,
            ProtectedModeFingerprint = protectedMode?.Fingerprint,
            AuthRejectedCount = ControlServer.AuthRejectedCount,
            Revision = rules.RuleRevision,
            RevisionEpoch = rules.RuleRevisionEpoch,
            Modules = GetModules(),
        };

        var etw = ProcessEtwHost.Snapshot();
        status.ProcessEtw = new ProcessEtwStatusDto
        {
            Enabled = etw.Enabled,
            Running = etw.Running,
            Fallback = etw.Fallback,
            TableEntries = etw.TableEntries,
            TableEvictions = etw.TableEvictions,
            EventsSeen = etw.EventsSeen,
            ParseFailures = etw.ParseFailures,
            LolbinMatches = etw.LolbinMatches,
            LastError = etw.LastError,
            LastEventUtc = etw.LastEventUtc,
            RestartAttempts = etw.RestartAttempts,
            NextRetryUtc = etw.NextRetryUtc,
        };

        status.Incidents = IncidentHost.Status();

        status.ProgramProfiles = ProgramProfileHost.Snapshot(50)            .Select(profile => new ProgramProfileDto
            {
                Path = profile.Path,
                FirstSeenUtc = profile.FirstSeenUtc,
                LastSeenUtc = profile.LastSeenUtc,
                AlertCount = profile.AlertCount,
                EwmaAlertsPerHour = profile.EwmaAlertsPerHour,
                ColdStart = profile.ColdStart,
                ServiceInstance = profile.LastServiceInstance,
                LolbinRule = profile.LastLolbinRule,
            })
            .ToList();

        var dnsBypass = DnsBypassDetector.Snapshot();
        status.DnsBypass = new DnsBypassStatusDto
        {
            Count = dnsBypass.Count,
            LastRemote = dnsBypass.LastRemote,
            LastUtc = dnsBypass.LastUtc,
        };

        var dnsTtl = DnsTtlTracker.Snapshot();
        status.DnsTtlDomains = dnsTtl.Domains;
        status.DnsTtlShortDomains = dnsTtl.ShortTtlDomains;
        status.DnsTtlSuspiciousDomains = dnsTtl.SuspiciousDomains;

        var ioc = ThreatFoxIocStore.Snapshot();
        status.Ioc = new IocStatusDto
        {
            Enabled = IdsHost.Enabled && ioc.Loaded,
            Loaded = ioc.Loaded,
            Count = ioc.TotalCount,
            MinConfidence = ioc.MinConfidence,
            SourceUtc = ioc.SourceUtc,
            Matches = ioc.MatchCount,
            BadLines = ioc.BadLines,
            LastAttemptUtc = ioc.LastAttemptUtc,
            LastError = ioc.LastError,
        };

        var dataset = ReadDatasetManifest();

        if (dataset is { } info && status.Ioc is { } iocStatus)
        {
            iocStatus.DatasetGeneratedUtc = info.GeneratedUtc;
            iocStatus.DatasetIpCount = info.Ips;
            iocStatus.DatasetDomainCount = info.Domains;
            iocStatus.DatasetMinConfidence = info.MinConfidence;
        }

        // 5.12：规则计数来自 RuleSnapshotCache（缓存命中时不开 WFP），
        // 子层存在性单独缓存 1 秒，避免每个 status 都打开 BFE 会话。
        status.SublayerPresent = GetSublayerPresent();

        try
        {
            var snapshot = rules.GetRuleSnapshot();
            status.BlockRuleCount = snapshot.Count(rule => rule.Action == FirewallAction.Block);
            status.AllowRuleCount = snapshot.Count(rule => rule.Action == FirewallAction.Allow);
            status.IpRuleCount = snapshot.Count(rule => !string.IsNullOrEmpty(rule.IpAddress));
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-SVC-010", "Failed to read service status.", ex);
        }

        status.StrictModeActive = StrictModeHost.IsEnabled;
        status.StrictModePermittedCount = StrictModeHost.PermittedCount;
        status.StrictModeLockdownActive = LockdownHost.IsActive;
        status.StrictModeLockdownExpiresUtc = LockdownHost.ExpiresUtc;
        status.StrictModeLockdownRemainingSeconds = LockdownHost.RemainingSeconds;

        var audit = AuditHost.Snapshot();
        status.AuditEnabled = audit.Enabled;
        status.AuditDomainLookup = audit.DomainLookup;
        status.AuditRetentionDays = audit.RetentionDays;
        status.DnsRetentionDays = audit.DnsRetentionDays;
        status.AuditCollecting = AuditHost.Collecting;
        status.AuditEventsWritten = AuditHost.EventsWritten;

        var auditMigration = AuditHost.MigrationState;
        status.AuditMigrationDone = auditMigration.Migrated;
        status.AuditMigrationBadRows = auditMigration.BadRows;
        status.AuditBackupPending = auditMigration.BackupPending;
        status.AuditMigratedUtc = auditMigration.MigratedUtc;

        var traffic = TrafficCaptureHost.GetStatus();
        status.TrafficCollecting = traffic.Collecting;
        status.TrafficEventsSeen = TrafficHost.EventsSeen;
        status.TrafficPps = traffic.Pps;
        status.TrafficDropped = traffic.Dropped;
        status.TrafficSampled = traffic.Sampled;
        status.DnsCollecting = DnsHost.Collecting;

        var ids = IdsHost.GetStatus();
        status.IdsEnabled = ids.Enabled;
        status.IdsCollecting = ids.Collecting;
        status.IdsAlertsNew = ids.AlertsNew;
        status.IdsFlowCount = ids.FlowCount;
        status.IdsEventsSeen = ids.EventsSeen;

        var antiScan = AntiScanHost.GetStatus();
        status.AntiScanEnabled = antiScan.Enabled;
        status.AntiScanCollecting = antiScan.Collecting;
        status.AntiScanNpcapAvailable = antiScan.NpcapAvailable;
        status.AntiScanBlockedCount = antiScan.BlockedCount;

        var lan = LanHost.GetStatus();
        status.LanCollecting = lan.Collecting;
        status.LanEventCount = lan.EventCount;
        status.LanBlockedCount = lan.BlockedCount;
        status.LanBaselineReady = lan.BaselineReady;

        status.DnsSecurityCollecting = lan.DnsSecurityCollecting;
        status.DnsSecurityEventCount = lan.DnsSecurityEventCount;
        status.Ipv6SecurityCollecting = lan.Ipv6SecurityCollecting;
        status.Ipv6SecurityEventCount = lan.Ipv6SecurityEventCount;

        status.TamperRebuiltCount = rules.TamperRebuiltCount;
        status.LastTamperUtc = rules.LastTamperUtc;
        status.ExpiredPurgedCount = rules.ExpiredPurgedCount;
        status.LastPurgedPrograms = rules.LastPurgedPrograms;

        watch.Stop();

        if (watch.ElapsedMilliseconds > 40)
        {
            ServiceLog.Warning("WAG-PERF-STATUS", $"Status build took {watch.ElapsedMilliseconds} ms.");
        }

        return status;
    }

    private static bool GetSublayerPresent()
    {
        lock (CacheGate)
        {
            if (DateTime.UtcNow - _sublayerCheckedUtc < CacheLifetime)
            {
                return _sublayerPresent;
            }

            _sublayerCheckedUtc = DateTime.UtcNow;

            try
            {
                using var engine = WfpEngine.Open();
                _ = engine.ReadSublayer();
                _sublayerPresent = true;
            }
            catch (Exception)
            {
                _sublayerPresent = false;
            }

            return _sublayerPresent;
        }
    }

    private static List<ModuleStatusDto>? GetModules()
    {
        lock (CacheGate)
        {
            if (DateTime.UtcNow - _modulesCheckedUtc >= CacheLifetime)
            {
                _modulesCheckedUtc = DateTime.UtcNow;
                _modules = ControlServer.CurrentModules?.Snapshot();
            }

            return _modules?.Select(ToDto).ToList();
        }
    }

    private static DatasetManifestInfo? ReadDatasetManifest()
    {
        try
        {
            var path = Path.Combine(ServicePaths.ThreatFoxDirectory, "datasets.json");

            if (!File.Exists(path))
            {
                return null;
            }

            using var document = JsonDocument.Parse(File.ReadAllText(path));
            var root = document.RootElement;

            int ReadInt(string name)
                => root.TryGetProperty(name, out var value) && value.TryGetInt32(out var parsed)
                    ? parsed
                    : 0;

            DateTime? generatedUtc = null;

            if (root.TryGetProperty("generatedUtc", out var generated)
                && generated.ValueKind == JsonValueKind.String
                && DateTime.TryParse(
                    generated.GetString(),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal,
                    out var parsedTime))
            {
                generatedUtc = parsedTime.ToUniversalTime();
            }

            return new DatasetManifestInfo(
                generatedUtc,
                ReadInt("ips"),
                ReadInt("domains"),
                ReadInt("minConfidence"));
        }
        catch (Exception)
        {
            return null;
        }
    }

    private sealed record DatasetManifestInfo(
        DateTime? GeneratedUtc,
        int Ips,
        int Domains,
        int MinConfidence);

    private static ModuleStatusDto ToDto(ModuleHealth item) => new()
    {
        Name = item.Name,
        Order = item.Order,
        State = item.State.ToString(),
        Detail = item.Detail,
        LastError = item.LastError,
        Restarts = item.RestartCount,
    };
}
