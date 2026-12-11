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
            // 6.6.1：模块健康度行数会随字体大小变化；内容超出时滚动，而不是被底部裁掉。
            AutoScroll = true,
        };

        _etwHealthLabel = new Label
        {
            // 高度在 LayoutHealthPage 里按实际换行结果设置；
            // 固定 250px 或单纯 AutoSize+Dock 在大字体下都可能被父容器可视高度截断。
            AutoSize = false,
            Location = new Point(0, 0),
            Font = new Font(Font, FontStyle.Regular),
            Text = Localizer.T("进程 ETW：状态未知"),
        };

        _moduleHealthLabel = new Label
        {
            AutoSize = false,
            Location = new Point(0, 0),
            Text = string.Empty,
        };

        _etwHealthLabel.TextChanged += (_, _) => LayoutHealthPage();
        _moduleHealthLabel.TextChanged += (_, _) => LayoutHealthPage();
        _tabDetectionHealth.Resize += (_, _) => LayoutHealthPage();

        _tabDetectionHealth.Controls.Add(_moduleHealthLabel);
        _tabDetectionHealth.Controls.Add(_etwHealthLabel);
        _tabControl.Controls.Add(_tabDetectionHealth);

        LayoutHealthPage();
    }

    private bool _layingOutHealthPage;

    /// <summary>
    /// 6.6.1：按实际文字高度给健康度页的两个区块定高，并设置滚动范围。
    ///
    /// 模块行数会随字体大小变化，直接 Dock=Fill 会把最后几行裁掉；
    /// 单纯 AutoSize + Dock 也可能被父容器的可视高度限制住。
    /// </summary>
    private void LayoutHealthPage()
    {
        if (_layingOutHealthPage
            || _tabDetectionHealth is null
            || _etwHealthLabel is null
            || _moduleHealthLabel is null)
        {
            return;
        }

        _layingOutHealthPage = true;

        try
        {
            // 始终预留纵向滚动条的宽度，避免「滚动条出现 → 变窄 → 换行更多」来回抖动。
            var width = Math.Max(
                120,
                _tabDetectionHealth.ClientSize.Width
                - _tabDetectionHealth.Padding.Horizontal
                - SystemInformation.VerticalScrollBarWidth);

            _etwHealthLabel.Width = width;
            _etwHealthLabel.Height = MeasureLabelHeight(_etwHealthLabel, width);

            _moduleHealthLabel.Width = width;
            _moduleHealthLabel.Height = MeasureLabelHeight(_moduleHealthLabel, width);

            _etwHealthLabel.Location = new Point(0, 0);
            _moduleHealthLabel.Location = new Point(0, _etwHealthLabel.Bottom + 10);

            _tabDetectionHealth.AutoScrollMinSize = new Size(
                0,
                _moduleHealthLabel.Bottom + _tabDetectionHealth.Padding.Bottom);
        }
        finally
        {
            _layingOutHealthPage = false;
        }
    }

    private static int MeasureLabelHeight(Label label, int width)
    {
        var textWidth = Math.Max(40, width - label.Padding.Horizontal);
        var measured = TextRenderer.MeasureText(
            label.Text,
            label.Font,
            new Size(textWidth, int.MaxValue),
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix);

        return measured.Height + label.Padding.Vertical + 2;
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
