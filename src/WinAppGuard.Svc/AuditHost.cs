using WinAppGuard.Contracts;
using WinAppGuard.Core.Audit;
using WinAppGuard.Core.Storage;

namespace WinAppGuard.Service;

/// <summary>
/// 审计宿主（3.0-c）：采集与落盘都在服务里。
///
/// 为什么搬进来：
///   - 关掉界面后记录还必须继续（这是"记录"这个功能的全部意义）；
///   - 采集要读 WFP 拦截事件、连接表，服务本来就有 SYSTEM 权限；
///   - 6.4.8 起记录写入 %ProgramData%\WinAppGuard\winappguard.db（SQLite），
///     界面以只读方式打开，服务停止时也能离线查看。
/// </summary>
internal static class AuditHost
{
    private static readonly object Gate = new();
    private static readonly string SettingsPath = ServicePaths.AuditSettingsFile;

    private static AuditSettings _settings = AuditSettingsFile.Read(SettingsPath);
    private static AuditService? _service;

    /// <summary>旧版 JSONL 迁移后的备份目录；用户清空记录时一并删除。</summary>
    internal static string MigrationBackupDirectory =>
        Path.Combine(ServicePaths.AuditDirectory, "migrated-6.4.8");

    internal static bool Collecting
    {
        get
        {
            lock (Gate)
            {
                return _service is not null;
            }
        }
    }

    internal static int EventsWritten
    {
        get
        {
            lock (Gate)
            {
                return _service?.EventsWritten ?? 0;
            }
        }
    }

    /// <summary>6.5.0：迁移坏行/备份状态，供健康度页显示。</summary>
    internal static (bool Migrated, int BadRows, bool BackupPending, DateTime? MigratedUtc) MigrationState
    {
        get
        {
            try
            {
                return HistoryDatabase.Shared.GetAuditMigrationState();
            }
            catch (Exception)
            {
                return (false, 0, false, null);
            }
        }
    }

    internal static AuditSettings Snapshot()
    {
        lock (Gate)
        {
            return _settings.Clone();
        }
    }

    /// <summary>服务启动时调用（设置里开着就开采集）。</summary>
    internal static void StartIfEnabled()
    {
        lock (Gate)
        {
            MigrateLegacyAudit();
            StartCore();
        }
    }

    /// <summary>服务停止时调用。</summary>
    internal static void Stop()
    {
        lock (Gate)
        {
            StopCore();
        }
    }

    /// <summary>修改设置：落盘；只有记录相关的项变化时才重启采集。</summary>
    internal static AuditSettings Apply(AuditSettings updated)
    {
        lock (Gate)
        {
            var previous = _settings;

            updated.Normalize();

            var auditChanged = updated.Enabled != previous.Enabled
                               || updated.DomainLookup != previous.DomainLookup
                               || updated.RetentionDays != previous.RetentionDays;

            var dnsChanged = updated.DnsRetentionDays != previous.DnsRetentionDays;

            _settings = updated;

            try
            {
                AuditSettingsFile.Write(SettingsPath, _settings);
            }
            catch (Exception ex)
            {
                ServiceLog.Warning("WAG-AUDIT-020", "Failed to save audit settings.", ex);
            }

            if (auditChanged)
            {
                StopCore();
                StartCore();
            }

            if (dnsChanged)
            {
                // DNS 有自己的保留期，改 DNS 不会重启记录采集。
                DnsHost.ApplyRetentionPolicy();
            }

            return _settings.Clone();
        }
    }

    /// <summary>清空记录：先停采集，清数据库和旧版备份，再恢复。</summary>
    internal static int Clear()
    {
        lock (Gate)
        {
            StopCore();

            try
            {
                var deleted = HistoryDatabase.Shared.ClearAudit();

                // 旧版 JSONL（已迁移的备份 + 迁移失败的残留）也一起清掉。
                using (var store = new AuditStore(ServicePaths.AuditDirectory))
                {
                    deleted += store.Clear();
                }

                try
                {
                    if (Directory.Exists(MigrationBackupDirectory))
                    {
                        Directory.Delete(MigrationBackupDirectory, recursive: true);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    ServiceLog.Warning("WAG-AUDIT-011", "Failed to delete migrated audit backup files.", ex);
                }

                ServiceLog.Operation("WAG-AUDIT-010", $"Audit records cleared by user: {deleted} rows/files deleted.");
                return deleted;
            }
            finally
            {
                StartCore();
            }
        }
    }

    /// <summary>
    /// 6.4.8：把旧版 JSONL 审计记录导入 SQLite。只做一次（数据库里有标记）。
    /// 迁移失败只记日志，不阻止服务启动；下次启动会重试。
    /// </summary>
    private static void MigrateLegacyAudit()
    {
        try
        {
            var result = HistoryDatabase.Shared.MigrateAuditJsonl(
                ServicePaths.AuditDirectory,
                MigrationBackupDirectory);

            if (result.Imported > 0 || result.BadRows > 0)
            {
                ServiceLog.Operation(
                    "WAG-AUDIT-012",
                    $"Migrated {result.Imported} legacy JSONL audit events into SQLite " +
                    $"(bad rows {result.BadRows}, backup failures {result.BackupFailures}).");
            }

            if (result.BackupFailures > 0)
            {
                ServiceLog.Warning(
                    "WAG-AUDIT-014",
                    $"{result.BackupFailures} legacy audit files remain in place because the backup move failed; " +
                    "the database records are safe and can still be cleared.");
            }

            // 审计关闭时 AuditService 不会启动，这里也按当前保留期清一次。
            if (_settings.RetentionDays <= 0)
            {
                HistoryDatabase.Shared.PruneAuditToLimit(AppConstants.AuditDisplayLimit);
            }
            else
            {
                HistoryDatabase.Shared.PruneAudit(
                    DateTime.UtcNow.AddDays(-_settings.RetentionDays));
            }
        }
        catch (Exception ex)
        {
            ServiceLog.Warning(
                "WAG-AUDIT-013",
                "Failed to migrate legacy JSONL audit records; the original files are kept.",
                ex);
        }
    }

    private static void StartCore()
    {
        if (_service is not null || !_settings.Enabled)
        {
            return;
        }

        try
        {
            var service = new AuditService(
                ServicePaths.AuditDirectory,
                pollSeconds: 3,
                retentionDays: _settings.RetentionDays,
                allowDomainLookup: _settings.DomainLookup,
                history: HistoryDatabase.Shared);

            service.Start();
            _service = service;

            var retentionText = _settings.RetentionDays <= 0
                ? $"keep latest {AppConstants.AuditDisplayLimit} rows"
                : $"retention {_settings.RetentionDays} days";

            ServiceLog.Info("WAG-AUDIT-001", $"Audit capture started ({retentionText}, domain lookup {(_settings.DomainLookup ? "on" : "off")}).");
        }
        catch (Exception ex)
        {
            _service = null;
            ServiceLog.Warning("WAG-AUDIT-030", "Failed to start audit capture.", ex);
        }
    }

    private static void StopCore()
    {
        if (_service is null)
        {
            return;
        }

        try
        {
            _service.Dispose();
        }
        catch (Exception ex)
        {
            ServiceLog.Warning("WAG-AUDIT-031", "Error while stopping audit capture.", ex);
        }

        _service = null;
        ServiceLog.Info("WAG-AUDIT-032", "Audit capture stopped.");
    }
}
