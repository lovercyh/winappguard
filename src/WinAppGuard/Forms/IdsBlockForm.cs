using System.Net;
using WinAppGuard.Contracts;
using WinAppGuard.Core;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>
/// 6.0.4：IDS 告警的手动处置方式。
///
/// 两种都做，由用户选择：
///   - 拦截远端：按 IP:端口 / 域名建立临时 WFP 拦截；
///   - 拦截程序：走黑名单流程（作用范围 + 阻断时长），规则出现在黑名单页。
/// 不适用的选项会置灰并写明原因。
/// </summary>
internal sealed class IdsBlockForm : Form
{
    private readonly RadioButton _remoteRadio;
    private readonly RadioButton _programRadio;
    private readonly NumericUpDown _minutes;

    private IdsBlockForm(IdsAlertDto alert)
    {
        Text = Localizer.T("拦截 IDS 告警");
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        AutoScaleMode = AutoScaleMode.Font;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        MinimumSize = new Size(640, 360);
        ClientSize = new Size(640, 360);

        var endpointKind = ResolveEndpoint(alert, out var remoteAddress, out var remotePort);
        var remoteAvailable = endpointKind is "ip-port" or "ip" or "domain";

        var programAvailable = !string.IsNullOrWhiteSpace(alert.ProcessPath)
                               && !ProtectedProcesses.IsProtected(alert.ProcessPath, out _);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Padding = new Padding(16),
            RowCount = 4,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        layout.Controls.Add(new Label
        {
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            Text = Localizer.F(
                "规则：{0}\n程序：{1}\n目标：{2}",
                alert.RuleName,
                string.IsNullOrWhiteSpace(alert.ProcessName) ? "未知进程" : alert.ProcessName,
                alert.Target),
        }, 0, 0);

        _remoteRadio = new RadioButton
        {
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            Enabled = remoteAvailable,
            Checked = remoteAvailable,
            Text = DescribeRemote(endpointKind, remoteAddress, remotePort),
        };

        _programRadio = new RadioButton
        {
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            Enabled = programAvailable,
            Checked = !remoteAvailable && programAvailable,
            Text = programAvailable
                ? Localizer.T("拦截此程序（加入黑名单）")
                : Localizer.T("拦截此程序（不可用：没有程序路径或属于系统关键进程）"),
        };

        var programPathLabel = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(560, 0),
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(20, 0, 0, 0),
            Text = programAvailable
                ? (alert.ProcessPath ?? alert.ProcessName)
                : Localizer.T("—"),
        };

        var choicePanel = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.TopDown,
            AutoSize = true,
            WrapContents = false,
            Margin = new Padding(0, 12, 0, 0),
        };
        choicePanel.Controls.Add(_remoteRadio);
        choicePanel.Controls.Add(_programRadio);
        choicePanel.Controls.Add(programPathLabel);
        layout.Controls.Add(choicePanel, 0, 1);

        var durationPanel = new FlowLayoutPanel
        {
            AutoSize = true,
            Margin = new Padding(0, 12, 0, 0),
        };
        durationPanel.Controls.Add(new Label
        {
            AutoSize = true,
            Text = Localizer.T("远端拦截时长（分钟）："),
            Margin = new Padding(0, 6, 6, 0),
        });

        _minutes = new NumericUpDown
        {
            Minimum = 1,
            Maximum = 60,
            Value = 10,
            Width = 70,
        };
        durationPanel.Controls.Add(_minutes);
        layout.Controls.Add(durationPanel, 0, 2);

        layout.Controls.Add(new Label
        {
            AutoSize = true,
            ForeColor = Color.FromArgb(150, 90, 0),
            MaximumSize = new Size(590, 0),
            Margin = new Padding(0, 10, 0, 0),
            Text = Localizer.T(
                "远端拦截是临时 WFP 过滤器，服务重启后自动解除；" +
                "程序拦截会进入黑名单页，按你选择的时长自动解除或一直保留。" +
                "域名的“远端拦截”会先解析为 IP，CDN 可能换 IP，优先按程序拦截更彻底。"),
        }, 0, 3);

        var buttons = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.RightToLeft,
            Dock = DockStyle.Fill,
            AutoSize = true,
            Margin = new Padding(0, 16, 0, 0),
        };
        var cancel = new Button { Text = Localizer.T("取消"), DialogResult = DialogResult.Cancel, Width = 88 };
        var ok = new Button { Text = Localizer.T("下一步"), DialogResult = DialogResult.OK, Width = 88 };
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(ok);
        layout.Controls.Add(buttons, 0, 4);

        _remoteRadio.CheckedChanged += (_, _) => UpdateState();
        _programRadio.CheckedChanged += (_, _) => UpdateState();
        UpdateState();

        Controls.Add(layout);
        AcceptButton = ok;
        CancelButton = cancel;

        RemoteAvailable = remoteAvailable;
        ProgramAvailable = programAvailable;
    }

    internal bool RemoteAvailable { get; }

    internal bool ProgramAvailable { get; }

    private static string DescribeRemote(string kind, string address, int port)
    {
        if (kind == "none")
        {
            return Localizer.T("拦截远端（不可用：这条告警没有单一远端目标）");
        }

        return kind == "domain"
            ? Localizer.F("拦截远端域名 {0}（解析后按 IP 拦截）", address)
            : Localizer.F(
                "拦截远端 {0}{1}",
                address,
                port > 0 ? $":{port}" : string.Empty);
    }

    /// <summary>
    /// 6.0.4：旧告警没有 EndpointKind 字段，从 Target 反推。
    /// 兼容 "IP:端口"、"纯 IP"、"域名"；"host:x"/"port:y" 视为无单一远端。
    /// </summary>
    private static string ResolveEndpoint(IdsAlertDto alert, out string address, out int port)
    {
        address = alert.RemoteAddress ?? string.Empty;
        port = alert.RemotePort;

        if (alert.EndpointKind is "ip-port" or "ip" or "domain"
            && (address.Length > 0 || alert.EndpointKind == "domain"))
        {
            return alert.EndpointKind;
        }

        var target = alert.Target?.Trim() ?? string.Empty;

        if (target.Length == 0
            || target.StartsWith("host:", StringComparison.OrdinalIgnoreCase)
            || target.StartsWith("port:", StringComparison.OrdinalIgnoreCase))
        {
            return "none";
        }

        var colon = target.LastIndexOf(':');

        if (colon > 0
            && int.TryParse(target[(colon + 1)..], out var parsedPort)
            && IPAddress.TryParse(target[..colon], out var parsedAddress))
        {
            address = parsedAddress.ToString();
            port = parsedPort;
            return "ip-port";
        }

        if (IPAddress.TryParse(target, out var plainAddress))
        {
            address = plainAddress.ToString();
            port = 0;
            return "ip";
        }

        if (target.Contains('.') && !target.Contains(' ') && !target.Contains(':'))
        {
            address = target;
            port = 0;
            return "domain";
        }

        return "none";
    }

    private void UpdateState()
    {
        _minutes.Enabled = _remoteRadio.Checked;
    }

    internal static Result? Ask(IWin32Window? owner, IdsAlertDto alert)
    {
        using var form = new IdsBlockForm(alert);

        if (!form.RemoteAvailable && !form.ProgramAvailable)
        {
            UiMessageBox.Show(
                owner,
                Localizer.T("这条告警既没有可拦截的远端，也没有可拦截的程序。"),
                Localizer.T("无法拦截"),
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return null;
        }

        if (form.ShowDialog(owner) != DialogResult.OK)
        {
            return null;
        }

        return new Result(
            form._remoteRadio.Checked ? "remote" : "program",
            (int)form._minutes.Value);
    }

    internal readonly record struct Result(string Mode, int Minutes);
}
