using WinAppGuard.Contracts;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>6.0：检测健康度页（进程 ETW + 服务模块）。</summary>
public sealed partial class MainForm
{
    private TabPage _tabDetectionHealth = null!;
    private Label _etwHealthLabel = null!;
    private Label _moduleHealthLabel = null!;

    private void InitializeHealthPage()
    {
        _tabDetectionHealth = new TabPage
        {
            Name = "_tabDetectionHealth",
            Text = Localizer.T("检测健康度"),
            Padding = new Padding(12),
            UseVisualStyleBackColor = true,
        };

        _etwHealthLabel = new Label
        {
            AutoSize = false,
            Dock = DockStyle.Top,
            Height = 250,
            Font = new Font(Font, FontStyle.Regular),
            Text = Localizer.T("进程 ETW：状态未知"),
        };

        _moduleHealthLabel = new Label
        {
            AutoSize = false,
            Dock = DockStyle.Fill,
            Text = string.Empty,
        };

        _tabDetectionHealth.Controls.Add(_moduleHealthLabel);
        _tabDetectionHealth.Controls.Add(_etwHealthLabel);
        _tabControl.Controls.Add(_tabDetectionHealth);
    }

    private void UpdateHealthPage(ServiceStatus? status)
    {
        if (_etwHealthLabel is null || _etwHealthLabel.IsDisposed)
        {
            return;
        }

        if (status is null)
        {
            _etwHealthLabel.Text = Localizer.T("检测健康度：服务未连接");
            _moduleHealthLabel.Text = string.Empty;
            return;
        }

        var etw = status.ProcessEtw;
        var etwText = etw is null
            ? Localizer.T("进程 ETW：服务未返回状态")
            : Localizer.IsEnglish
                ? $"Process ETW: {(etw.Running ? "running" : "fallback polling")}\n"
                  + $"table={etw.TableEntries}, evictions={etw.TableEvictions}, events={etw.EventsSeen}, parseFailures={etw.ParseFailures}\n"
                  + $"lastEvent={etw.LastEventUtc?.ToLocalTime():yyyy-MM-dd HH:mm:ss}"
                  + (string.IsNullOrWhiteSpace(etw.LastError) ? string.Empty : $"\nlastError={etw.LastError}")
                : $"进程 ETW：{(etw.Running ? "运行中" : "已降级为轮询归因")}\n"
                  + $"进程表 {etw.TableEntries} 条，强制淘汰 {etw.TableEvictions}，事件 {etw.EventsSeen}，解析失败 {etw.ParseFailures}，LOLBin {etw.LolbinMatches}，重启尝试 {etw.RestartAttempts}\n"
                  + $"最近事件：{etw.LastEventUtc?.ToLocalTime():yyyy-MM-dd HH:mm:ss}"
                  + (etw.NextRetryUtc is { } next ? $"；下次重试：{next.ToLocalTime():HH:mm:ss}" : string.Empty)
                  + (string.IsNullOrWhiteSpace(etw.LastError) ? string.Empty : $"\n最近错误：{etw.LastError}");
        _etwHealthLabel.Text = etwText;

        if (status.Incidents is { } incidents)
        {
            _etwHealthLabel.Text += "\n" + (Localizer.IsEnglish
                ? $"Incidents: active={incidents.ActiveIncidents}, processes={incidents.Processes}, "
                  + $"pending={incidents.Pending}, fired={incidents.StoryFires}, "
                  + $"busQueue={incidents.BusQueueDepth}, busDropped={incidents.BusDropped}"
                : $"事件链：活跃 {incidents.ActiveIncidents}，进程上下文 {incidents.Processes}，"
                  + $"Pending {incidents.Pending}，触发 {incidents.StoryFires}，"
                  + $"队列 {incidents.BusQueueDepth}，总线丢弃 {incidents.BusDropped}");
        }

        var dnsBypass = status.DnsBypass;
        if (dnsBypass is not null)
        {            _etwHealthLabel.Text += "\n" + (Localizer.IsEnglish
                ? $"DNS bypass: {dnsBypass.Count} event(s)" +
                  (string.IsNullOrWhiteSpace(dnsBypass.LastRemote)
                      ? string.Empty
                      : $"; last={dnsBypass.LastRemote} {dnsBypass.LastUtc?.ToLocalTime():HH:mm:ss}")
                : $"DNS 绕过：{dnsBypass.Count} 次" +
                  (string.IsNullOrWhiteSpace(dnsBypass.LastRemote)
                      ? string.Empty
                      : $"；最近 {dnsBypass.LastRemote} {dnsBypass.LastUtc?.ToLocalTime():HH:mm:ss}"));
        }

        if (status.DnsTtlDomains > 0)
        {
            _etwHealthLabel.Text += "\n" + (Localizer.IsEnglish
                ? $"DNS TTL: {status.DnsTtlDomains} domains, {status.DnsTtlShortDomains} short, {status.DnsTtlSuspiciousDomains} suspicious"
                : $"DNS TTL：{status.DnsTtlDomains} 个域名，短 TTL {status.DnsTtlShortDomains}，可疑 {status.DnsTtlSuspiciousDomains}");
        }

        var ioc = status.Ioc;
        if (ioc is not null)
        {
            var iocText = Localizer.IsEnglish
                ? $"ThreatFox IOC: {(ioc.Loaded ? $"{ioc.Count} entries" : "not loaded")} " +
                  $"(>= {ioc.MinConfidence}%), matches={ioc.Matches}, badLines={ioc.BadLines}"
                : $"ThreatFox IOC：{(ioc.Loaded ? $"{ioc.Count} 条" : "未加载")}" +
                  $"（≥ {ioc.MinConfidence}%），命中 {ioc.Matches} 次，坏行 {ioc.BadLines}";

            if (!string.IsNullOrWhiteSpace(ioc.LastError))
            {
                iocText += Localizer.IsEnglish
                    ? $"\nlastError={ioc.LastError}"
                    : $"\n最近错误：{ioc.LastError}";
            }

            if (ioc.DatasetIpCount > 0 || ioc.DatasetDomainCount > 0)
            {
                iocText += Localizer.IsEnglish
                    ? $"\ndataset: {ioc.DatasetIpCount} IPs / {ioc.DatasetDomainCount} domains, min {ioc.DatasetMinConfidence}%"
                    : $"\ndataset：{ioc.DatasetIpCount} IP / {ioc.DatasetDomainCount} 域名，最低 {ioc.DatasetMinConfidence}%";
            }

            _etwHealthLabel.Text += "\n" + iocText;
        }

        if (status.AuditMigrationDone || status.AuditMigrationBadRows > 0 || status.AuditBackupPending)
        {
            var auditText = Localizer.IsEnglish
                ? $"Audit migration: done={status.AuditMigrationDone}, badRows={status.AuditMigrationBadRows}, backupPending={status.AuditBackupPending}"
                : $"审计迁移：完成={status.AuditMigrationDone}，坏行={status.AuditMigrationBadRows}，备份待处理={status.AuditBackupPending}";

            _etwHealthLabel.Text += "\n" + auditText;
        }

        var modules = status.Modules;
        if (modules is null || modules.Count == 0)
        {
            _moduleHealthLabel.Text = Localizer.T("模块健康度：暂无数据");
            return;
        }

        _moduleHealthLabel.Text = string.Join(
            Environment.NewLine,
            modules.OrderBy(item => item.Order).Select(item =>
                ModuleHealthText.FormatLine(item.Name, item.State, item.Detail, item.LastError)));
    }
}
