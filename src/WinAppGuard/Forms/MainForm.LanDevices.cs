using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>6.0.4：局域网设备清单（扫描结果 + ARP/DHCP 事件回退）。</summary>
public sealed partial class MainForm
{
    private TabPage _tabLanDevices = null!;
    private DataGridView _lanDeviceGrid = null!;
    private Button _lanDeviceTrustButton = null!;
    private Button _lanDeviceScanButton = null!;
    private Button _lanDeviceScanStopButton = null!;
    private Label _lanDeviceScanStatus = null!;
    private System.Windows.Forms.Timer? _lanScanTimer;

    private List<LanDeviceDto> _lanDevices = new();
    private List<LanTrustedDeviceDto> _lanTrustedDevices = new();
    private DataGridView _lanTrustedGrid = null!;
    private Button _lanUntrustButton = null!;
    private Label _lanTrustedLabel = null!;

    private void InitializeLanDevicePage()
    {
        _tabLanDevices = new TabPage
        {
            Name = "_tabLanDevices",
            Text = Localizer.T("局域网设备"),
            Padding = new Padding(9),
            UseVisualStyleBackColor = true,
        };

        var top = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 38,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
        };

        _lanDeviceScanButton = new Button
        {
            Text = Localizer.T("扫描局域网…"),
            AutoSize = true,
        };
        _lanDeviceScanButton.Click += OnLanDeviceScanClick;
        top.Controls.Add(_lanDeviceScanButton);

        _lanDeviceScanStopButton = new Button
        {
            Text = Localizer.T("停止扫描"),
            AutoSize = true,
            Enabled = false,
        };
        _lanDeviceScanStopButton.Click += OnLanDeviceScanStopClick;
        top.Controls.Add(_lanDeviceScanStopButton);

        _lanDeviceTrustButton = new Button
        {
            Text = Localizer.T("信任选中设备"),
            AutoSize = true,
        };
        _lanDeviceTrustButton.Click += OnLanDeviceTrustClick;
        top.Controls.Add(_lanDeviceTrustButton);

        _lanDeviceScanStatus = new Label
        {
            AutoSize = true,
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(12, 8, 0, 0),
            Text = Localizer.T("尚未扫描"),
        };
        top.Controls.Add(_lanDeviceScanStatus);

        _lanDeviceGrid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AutoGenerateColumns = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            BackgroundColor = SystemColors.Window,
        };

        AddLanDeviceColumn(Localizer.T("设备名"), nameof(LanDeviceRow.Name), 170);
        AddLanDeviceColumn("IP", nameof(LanDeviceRow.Ip), 120);
        AddLanDeviceColumn("MAC", nameof(LanDeviceRow.Mac), 150);
        AddLanDeviceColumn(Localizer.T("厂商"), nameof(LanDeviceRow.Vendor), 200);
        AddLanDeviceColumn(Localizer.T("来源"), nameof(LanDeviceRow.Source), 70);
        AddLanDeviceColumn(Localizer.T("最近发现"), nameof(LanDeviceRow.LastSeen), 150);
        AddLanDeviceColumn(Localizer.T("信任"), nameof(LanDeviceRow.TrustedText), 70);

        var trustedPanel = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 190,
            Padding = new Padding(0, 6, 0, 0),
        };

        var trustedHeader = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 32,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
        };

        _lanTrustedLabel = new Label
        {
            AutoSize = true,
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(0, 6, 12, 0),
            Text = Localizer.T("已信任设备（不会在反网络攻击 / IDS 中显示）"),
        };
        trustedHeader.Controls.Add(_lanTrustedLabel);

        _lanUntrustButton = new Button
        {
            Text = Localizer.T("取消信任选中设备"),
            AutoSize = true,
            Enabled = false,
        };
        _lanUntrustButton.Click += OnLanUntrustClick;
        trustedHeader.Controls.Add(_lanUntrustButton);

        _lanTrustedGrid = new DataGridView
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AutoGenerateColumns = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            BackgroundColor = SystemColors.Window,
        };

        AddLanTrustedColumn("MAC", nameof(LanTrustedRow.Mac), 150);
        AddLanTrustedColumn("IP", nameof(LanTrustedRow.Ip), 120);
        AddLanTrustedColumn(Localizer.T("设备名"), nameof(LanTrustedRow.Name), 160);
        AddLanTrustedColumn(Localizer.T("厂商"), nameof(LanTrustedRow.Vendor), 180);
        AddLanTrustedColumn(Localizer.T("最近发现"), nameof(LanTrustedRow.LastSeen), 150);

        trustedPanel.Controls.Add(_lanTrustedGrid);
        trustedPanel.Controls.Add(trustedHeader);

        _tabLanDevices.Controls.Add(_lanDeviceGrid);
        _tabLanDevices.Controls.Add(trustedPanel);
        _tabLanDevices.Controls.Add(top);
        _protectionTabs.Controls.Add(_tabLanDevices);

        _lanScanTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _lanScanTimer.Tick += OnLanScanTimerTick;
    }

    private void AddLanDeviceColumn(string header, string property, int width)
    {
        _lanDeviceGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = header,
            DataPropertyName = property,
            Width = width,
        });
    }

    private void AddLanTrustedColumn(string header, string property, int width)
    {
        _lanTrustedGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = header,
            DataPropertyName = property,
            Width = width,
        });
    }

    private void RebuildLanDevicesView()
    {
        if (_lanDeviceGrid is null || _lanDeviceGrid.IsDisposed)
        {
            return;
        }

        List<LanDeviceRow> devices;

        if (_lanDevices.Count > 0)
        {
            devices = _lanDevices
                .Select(device => new LanDeviceRow(
                    string.IsNullOrWhiteSpace(device.Name) ? Localizer.T("未知设备") : device.Name,
                    device.Ip,
                    device.Mac,
                    device.Vendor,
                    string.IsNullOrWhiteSpace(device.Source) ? "scan" : device.Source,
                    device.LastSeenUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    device.Trusted ? Localizer.T("已信任") : string.Empty))
                .OrderByDescending(item => item.LastSeen)
                .ToList();
        }
        else
        {
            // 还没有扫描结果时，回退到 ARP/DHCP 事件里的 MAC。
            devices = _lanEvents
                .Where(item => !string.IsNullOrWhiteSpace(item.SourceMac))
                .GroupBy(item => item.SourceMac!, StringComparer.OrdinalIgnoreCase)
                .Select(group =>
                {
                    var latest = group.OrderByDescending(item => item.TimeUtc).First();
                    return new LanDeviceRow(
                        Localizer.T("未知设备"),
                        latest.TargetIp ?? string.Empty,
                        group.Key,
                        string.Empty,
                        "traffic",
                        latest.TimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                        string.Empty);
                })
                .OrderByDescending(item => item.LastSeen)
                .ToList();
        }

        _lanDeviceGrid.DataSource = devices;
        _lanDeviceTrustButton.Enabled = devices.Count > 0;

        var status = _lanStatus;

        if (status is not null && !string.IsNullOrWhiteSpace(status.ScanMessage))
        {
            _lanDeviceScanStatus.Text = status.ScanMessage;
        }
        else
        {
            _lanDeviceScanStatus.Text = devices.Count > 0
                ? Localizer.F("共 {0} 台设备", devices.Count)
                : Localizer.T("尚未扫描");
        }

        SetScanBusy(status?.Scanning == true);
        _lanScanTimer ??= null;

        RebuildTrustedDevicesView();
    }

    private void RebuildTrustedDevicesView()
    {
        if (_lanTrustedGrid is null || _lanTrustedGrid.IsDisposed)
        {
            return;
        }

        var rows = _lanTrustedDevices
            .Select(device => new LanTrustedRow(
                device.Mac,
                device.Ip,
                string.IsNullOrWhiteSpace(device.Name) ? Localizer.T("未知设备") : device.Name,
                device.Vendor,
                device.LastSeenUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                ?? string.Empty))
            .ToList();

        _lanTrustedGrid.DataSource = rows;
        _lanUntrustButton.Enabled = rows.Count > 0;
        _lanTrustedLabel.Text = Localizer.F(
            "已信任设备（{0}）—— 不会在反网络攻击 / IDS 中显示",
            rows.Count);
    }

    private async void OnLanUntrustClick(object? sender, EventArgs e)
    {
        if (_lanTrustedGrid.CurrentRow?.DataBoundItem is not LanTrustedRow row)
        {
            return;
        }

        var confirmed = ConfirmForm.Show(
            owner: DialogOwner,
            title: Localizer.T("取消信任设备"),
            question: Localizer.F("确定取消信任「{0}」吗？", row.Mac),
            details: new[]
            {
                new KeyValuePair<string, string>("MAC", row.Mac),
                new KeyValuePair<string, string>("IP", row.Ip),
            },
            warnings: new[]
            {
                "取消后该设备重新参与局域网检测，并可能再次出现在反网络攻击 / IDS 中。",
            },
            confirmText: Localizer.T("取消信任"));

        if (!confirmed)
        {
            return;
        }

        try
        {
            var response = await CallServiceAsync<QueryView>(
                ServiceProtocol.Commands.UntrustLan,
                new ServiceRequest
                {
                    LanTrustKind = "device",
                    LanTrustValue = row.Mac,
                },
                Localizer.T("取消信任设备"));

            if (response is null)
            {
                return;
            }

            await RefreshLanAsync();
        }
        catch (Exception ex)
        {
            ShowError(Localizer.T("取消信任失败"), ex, "Failed to untrust the LAN device");
        }
    }

    private async void OnLanDeviceScanClick(object? sender, EventArgs e)
    {
        if (!_lanServiceAvailable)
        {
            UiMessageBox.Show(
                this,
                Localizer.T("服务未运行，无法扫描局域网。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        SetScanBusy(true);
        _lanDeviceScanStatus.Text = Localizer.T("正在扫描局域网…");

        try
        {
            var response = await CallServiceAsync<QueryView>(
                ServiceProtocol.Commands.ScanLan,
                new ServiceRequest(),
                Localizer.T("扫描局域网"));

            if (response is null)
            {
                SetScanBusy(false);
                _lanDeviceScanStatus.Text = Localizer.T("扫描失败");
                return;
            }

            if (response.LanStatus is { } status && !string.IsNullOrWhiteSpace(status.ScanMessage))
            {
                _lanDeviceScanStatus.Text = status.ScanMessage;
            }

            _lanScanTimer?.Start();
        }
        catch (Exception ex)
        {
            SetScanBusy(false);
            _lanDeviceScanStatus.Text = Localizer.T("扫描失败");
            ShowError(Localizer.T("扫描局域网失败"), ex, "LAN scan failed");
        }
    }

    private async void OnLanDeviceScanStopClick(object? sender, EventArgs e)
    {
        _lanDeviceScanStopButton.Enabled = false;
        _lanDeviceScanStatus.Text = Localizer.T("正在停止扫描…");

        try
        {
            var response = await CallServiceAsync<QueryView>(
                ServiceProtocol.Commands.StopLanScan,
                new ServiceRequest(),
                Localizer.T("停止扫描"));

            if (response?.LanStatus is { } status && !string.IsNullOrWhiteSpace(status.ScanMessage))
            {
                _lanDeviceScanStatus.Text = status.ScanMessage;
            }

            _lanScanTimer?.Stop();
            SetScanBusy(false);
        }
        catch (Exception ex)
        {
            _lanScanTimer?.Stop();
            SetScanBusy(false);
            ShowError(Localizer.T("停止扫描失败"), ex, "Failed to stop the LAN scan");
        }
    }

    private void SetScanBusy(bool busy)
    {
        _lanDeviceScanButton.Enabled = !busy;
        _lanDeviceScanStopButton.Enabled = busy;
    }

    private async void OnLanScanTimerTick(object? sender, EventArgs e)
    {
        await RefreshLanAsync();

        var scanning = _lanStatus?.Scanning == true;

        if (scanning)
        {
            return;
        }

        _lanScanTimer?.Stop();
        SetScanBusy(false);
    }

    private void OnLanDeviceTrustClick(object? sender, EventArgs e)
    {
        if (_lanDeviceGrid.CurrentRow?.DataBoundItem is not LanDeviceRow row)
        {
            return;
        }

        TrustLan("device", row.Mac, Localizer.T("信任局域网设备"));
    }

    private sealed record LanTrustedRow(
        string Mac,
        string Ip,
        string Name,
        string Vendor,
        string LastSeen);

    private sealed record LanDeviceRow(
        string Name,
        string Ip,
        string Mac,
        string Vendor,
        string Source,
        string LastSeen,
        string TrustedText);
}
