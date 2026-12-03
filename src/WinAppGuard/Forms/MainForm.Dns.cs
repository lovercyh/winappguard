using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>
/// 主窗体的「DNS」页（3.5）。
///
/// 数据来自服务（ETW 实时采集），界面只读 + 本地过滤；清空走服务命令，
/// 避免「界面清掉、下次刷新又回来」的假动作。
///
/// 边界写死在这一页上：只记录系统 DNS 客户端看到的查询，DoH/DoT 可能完全看不到；
/// 6.4.8 起记录写入 SQLite，服务重启/覆盖升级后仍保留，最多 5000 条。
/// </summary>
public sealed partial class MainForm
{
    private const int DnsRefreshIntervalMs = 3000;

    /// <summary>6.4.8：DNS 页最多显示 / 保留 5000 条。</summary>
    private const int DnsMaxDisplayedRecords = AppConstants.DnsHistoryLimit;

    private TextBox _dnsSearchBox = null!;
    private Label _dnsStatusLabel = null!;
    private Label _dnsHintLabel = null!;
    private Button _dnsRefreshButton = null!;
    private Button _dnsClearButton = null!;
    private CheckBox _dnsAutoRefreshCheckBox = null!;
    private DataGridViewBuffered _dnsGrid = null!;

    private List<DnsDto> _dnsRecords = new();
    private bool _dnsCollecting;
    private bool _dnsLoading;
    private string? _dnsSignature;

    /// <summary>6.4.8：DNS 页自己的保留期；和记录页分开保存。</summary>
    private ComboBox _dnsRetentionCombo = null!;
    private int _dnsRetentionDays = 7;
    private bool _loadingDnsSettings;

    private void InitializeDnsPage()
    {
        var top = new Panel
        {
            Dock = DockStyle.Top,
            Height = 72,
            Padding = new Padding(0, 4, 0, 0),
        };

        _dnsSearchBox = new TextBox
        {
            Location = new Point(0, 8),
            Width = 280,
            PlaceholderText = "搜索：程序 / 域名",
        };
        _dnsSearchBox.TextChanged += (_, _) => RebindDnsGrid();

        _dnsRefreshButton = new Button
        {
            Location = new Point(292, 6),
            Width = 76,
            Text = "刷新",
        };
        _dnsRefreshButton.Click += (_, _) => _ = RefreshDnsAsync();

        _dnsClearButton = new Button
        {
            Location = new Point(376, 6),
            Width = 96,
            Text = "清空…",
        };
        _dnsClearButton.Click += OnDnsClearClick;

        var exportButton = new Button
        {
            Location = new Point(480, 34),
            Width = 90,
            Height = 27,
            Text = Localizer.T("导出…"),
        };
        exportButton.Click += (_, _) => ExportDnsView();

        _dnsStatusLabel = new Label
        {
            Location = new Point(486, 10),
            Width = 540,
            Text = "DNS 采集：检测中…",
            ForeColor = SystemColors.GrayText,
        };

        // 6.4.8：这一页不再显示常驻说明小字；保留字段只为兼容旧自检。
        _dnsHintLabel = new Label
        {
            Visible = false,
            Text = string.Empty,
        };

        // 6.4.8：DNS 自己的保留期，和记录页互不影响。
        var retentionLabel = new Label
        {
            Location = new Point(590, 38),
            Width = 92,
            Text = Localizer.T("DNS 记录保留"),
            ForeColor = SystemColors.GrayText,
        };

        try
        {
            _dnsRetentionDays = AuditSettingsFile.Read(ServicePaths.AuditSettingsFile).DnsRetentionDays;
        }
        catch (Exception)
        {
            _dnsRetentionDays = WinAppGuard.Contracts.AuditSettings.DefaultRetentionDays;
        }

        _dnsRetentionCombo = new ComboBox
        {
            Location = new Point(684, 34),
            Width = 132,
            DropDownStyle = ComboBoxStyle.DropDownList,
            Name = "_dnsRetentionCombo",
        };
        _dnsRetentionCombo.Items.AddRange(new object[]
        {
            Localizer.T("1 天"), Localizer.T("3 天"),
            Localizer.T("7 天"), Localizer.T("30 天"),
            Localizer.T("直到 5000 条上限"),
        });
        _dnsRetentionCombo.SelectedIndex = RetentionDaysToIndex(_dnsRetentionDays);
        _dnsRetentionCombo.SelectedIndexChanged += OnDnsRetentionChanged;

        _dnsAutoRefreshCheckBox = new CheckBox
        {
            Location = new Point(0, 40),
            AutoSize = true,
            Text = Localizer.T("每 3 秒自动刷新"),
            Checked = true,
        };
        _dnsAutoRefreshCheckBox.CheckedChanged += OnDnsAutoRefreshChanged;

        top.Controls.AddRange(new Control[]
        {
            _dnsSearchBox,
            _dnsRefreshButton,
            _dnsClearButton,
            _dnsStatusLabel,
            _dnsAutoRefreshCheckBox,
            exportButton,
            retentionLabel,
            _dnsRetentionCombo,
        });

        _dnsGrid = new DataGridViewBuffered
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoGenerateColumns = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window,
        };

        AddDnsColumn("时间", nameof(DnsRow.TimeText), 100);
        AddDnsColumn("程序", nameof(DnsRow.ProcessText), 160);
        AddDnsColumn("PID", nameof(DnsRow.Pid), 55);
        AddDnsColumn("域名", nameof(DnsRow.QueryName), 300);
        AddDnsColumn("结果", nameof(DnsRow.StatusText), 100);

        _dnsGrid.EmptyText =
            "还没有 DNS 记录。\r\n打开网站或程序联网后，这里会出现最近的域名查询。";

        // 停靠顺序：先加 Fill，再加 Top（后加的优先占边）。
        _tabDns.Controls.Add(_dnsGrid);
        _tabDns.Controls.Add(top);

        _tabControl.SelectedIndexChanged += (_, _) =>
        {
            if (_tabControl.SelectedTab == _tabDns)
            {
                _ = RefreshDnsAsync();
            }
        };
    }

    private void OnDnsAutoRefreshChanged(object? sender, EventArgs e)
    {
        // 5.9：调度器读取复选框状态；这里只负责勾选后立刻刷新一次。
        if (_dnsAutoRefreshCheckBox.Checked)
        {
            _ = RefreshDnsAsync();
        }
    }

    /// <summary>6.4.8：服务状态里带回 DNS 自己的保留期。</summary>
    private void ApplyDnsStatus(ServiceStatus status)
    {
        _dnsCollecting = status.DnsCollecting;
        _dnsRetentionDays = status.DnsRetentionDays;
        SetDnsRetentionCombo(_dnsRetentionDays, enabled: _serviceAvailable);
    }

    private void ApplyDnsServiceUnavailable()
    {
        _dnsCollecting = false;
        SetDnsRetentionCombo(_dnsRetentionDays, enabled: false);
    }

    private void SetDnsRetentionCombo(int days, bool enabled)
    {
        _loadingDnsSettings = true;

        try
        {
            _dnsRetentionCombo.SelectedIndex = RetentionDaysToIndex(days);
            _dnsRetentionCombo.Enabled = enabled;
        }
        finally
        {
            _loadingDnsSettings = false;
        }
    }

    private async void OnDnsRetentionChanged(object? sender, EventArgs e)
    {
        if (_loadingDnsSettings)
        {
            return;
        }

        var days = RetentionIndexToDays(_dnsRetentionCombo.SelectedIndex);

        if (SuppressBackgroundServices)
        {
            _dnsRetentionDays = days;
            return;
        }

        if (_dnsRetentionDays == days)
        {
            return;
        }

        if (!_serviceAvailable)
        {
            SetDnsRetentionCombo(_dnsRetentionDays, enabled: false);
            return;
        }

        var response = await CallServiceAsync<StatusView>(
            ServiceProtocol.Commands.AuditConfigure,
            new ServiceRequest { DnsRetentionDays = days },
            "修改 DNS 记录保留期");

        if (response is null)
        {
            SetDnsRetentionCombo(_dnsRetentionDays, enabled: _serviceAvailable);
            return;
        }

        _dnsRetentionDays = days;

        var retentionText = days <= 0
            ? $"直到 {AppConstants.DnsHistoryLimit} 条上限"
            : $"{days} 天";

        LocalLog.Operation(LocalLog.Pick(
            $"DNS 记录保留期：改为{retentionText}",
            days <= 0
                ? $"DNS retention changed to latest {AppConstants.DnsHistoryLimit} rows."
                : $"DNS retention changed to {days} days."));

        if (response.Status is not null)
        {
            ApplyDnsStatus(response.Status);
        }
        else
        {
            SetDnsRetentionCombo(_dnsRetentionDays, enabled: true);
        }
    }

    private void AddDnsColumn(string title, string property, int fillWeight)
    {
        _dnsGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = title,
            DataPropertyName = property,
            Name = property,
            ReadOnly = true,
            SortMode = DataGridViewColumnSortMode.NotSortable,
            FillWeight = fillWeight,
        });
    }

    private async Task RefreshDnsAsync()
    {
        if (SuppressBackgroundServices || _dnsLoading || IsDisposed || Disposing)
        {
            return;
        }

        _dnsLoading = true;
        _dnsRefreshButton.Enabled = false;

        try
        {
            var records = await Task.Run(QueryDnsSnapshot);

            if (IsDisposed || Disposing)
            {
                return;
            }

            if (records is not null)
            {
                _dnsRecords = records;
                RebindDnsGrid();
            }
            else
            {
                UpdateDnsStatus(_dnsGrid.Rows.Count);
            }
        }
        catch (Exception ex)
        {
            LocalLog.Error(
                LocalLog.Pick("读取 DNS 记录失败", "Failed to read DNS records."), ex);
            UpdateDnsStatus(_dnsGrid.Rows.Count);
        }
        finally
        {
            _dnsLoading = false;

            if (!IsDisposed && !Disposing)
            {
                _dnsRefreshButton.Enabled = true;
            }
        }
    }

    private List<DnsDto>? QueryDnsSnapshot()
    {
        // 6.4.8：优先读 SQLite。服务停止时也能离线查看。
        if (_history.Exists)
        {
            try
            {
                return _history.ReadDns(DnsMaxDisplayedRecords)
                    .Select(record => new DnsDto
                    {
                        TimeUtc = record.TimeUtc,
                        Pid = record.Pid,
                        ProcessPath = record.ProcessPath,
                        ProcessName = record.ProcessName,
                        QueryName = record.QueryName,
                        Status = record.Status,
                        EventId = record.EventId,
                    })
                    .ToList();
            }
            catch (Exception)
            {
                // 数据库正在写入/损坏时退回服务 IPC。
            }
        }

        try
        {
            var view = Gateway.TryQuery(
                new ServiceRequest { Command = ServiceProtocol.Commands.QueryDns },
                TimeSpan.FromSeconds(2),
                out _);

            return view?.DnsRecords;
        }
        catch (Exception)
        {
            return null;
        }
    }

    private void RebindDnsGrid()
    {
        var keyword = _dnsSearchBox.Text.Trim();

        var view = _dnsRecords
            .Where(record => DnsMatches(record, keyword))
            .Select(record => new DnsRow
            {
                TimeText = record.TimeUtc.ToLocalTime().ToString("MM-dd HH:mm:ss"),
                ProcessText = record.ProcessName,
                ProcessPath = record.ProcessPath ?? string.Empty,
                Pid = record.Pid,
                QueryName = record.QueryName,
                StatusText = string.IsNullOrEmpty(record.Status)
                    ? "—"
                    : record.Status,
            })
            .ToList();

        // 数据没变就不重绑：每 5 秒重绑会把用户的滚动位置和选中行冲掉。
        var signature = string.Join(
            "|",
            view.Take(80).Select(row => $"{row.TimeText}/{row.Pid}/{row.QueryName}/{row.StatusText}"));

        if (!string.Equals(signature, _dnsSignature, StringComparison.Ordinal))
        {
            // 5.6：先记住滚动位置和选中行，重绑后放回去。
            var firstDisplayedRow = CaptureFirstDisplayedRow(_dnsGrid);

            var selectedKey = _dnsGrid.SelectedRows.Count > 0
                              && _dnsGrid.SelectedRows[0].DataBoundItem is DnsRow selectedRow
                ? $"{selectedRow.TimeText}|{selectedRow.Pid}|{selectedRow.QueryName}"
                : null;

            _dnsSignature = signature;
            _dnsGrid.DataSource = view;

            if (selectedKey is not null)
            {
                foreach (DataGridViewRow gridRow in _dnsGrid.Rows)
                {
                    if (gridRow.DataBoundItem is DnsRow row
                        && $"{row.TimeText}|{row.Pid}|{row.QueryName}" == selectedKey)
                    {
                        gridRow.Selected = true;
                        break;
                    }
                }
            }

            RestoreFirstDisplayedRow(_dnsGrid, firstDisplayedRow);
        }

        UpdateDnsStatus(view.Count);
    }

    private static bool DnsMatches(DnsDto record, string keyword)
    {
        if (keyword.Length == 0)
        {
            return true;
        }

        return record.QueryName.Contains(keyword, StringComparison.OrdinalIgnoreCase)
               || record.ProcessName.Contains(keyword, StringComparison.OrdinalIgnoreCase)
               || (record.ProcessPath?.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false)
               || record.Pid.ToString().Contains(keyword, StringComparison.Ordinal);
    }

    private void UpdateDnsStatus(int shown)
    {
        _dnsStatusLabel.Text = !_serviceAvailable
            ? Localizer.F("DNS 采集：服务未运行 · 离线显示 {0} 条", shown)
            : !_dnsCollecting
                ? Localizer.T("DNS 采集：未运行（详见服务日志 WAG-DNS-*）")
                : Localizer.F("DNS 采集：运行中 · 显示 {0} / 共 {1} 条", shown, _dnsRecords.Count);
    }

    private async void OnDnsClearClick(object? sender, EventArgs e)
    {
        var confirmed = ConfirmForm.Show(
            owner: DialogOwner,
            title: "清空 DNS 记录",
            question: "确定要清空当前的 DNS 记录吗？",
            details: new[]
            {
                new KeyValuePair<string, string>("将要做的", "清空本机 SQLite 里的全部 DNS 查询记录"),
                new KeyValuePair<string, string>("影响", "之后的新查询会继续记录；不会影响系统 DNS 设置"),
            },
            warnings: new[]
            {
                "不会修改任何系统 DNS 设置。",
                "清空后无法恢复。",
            },
            confirmText: "清空记录");

        if (!confirmed)
        {
            return;
        }

        try
        {
            var response = await CallServiceAsync<WriteResult>(
                ServiceProtocol.Commands.ClearDns,
                new ServiceRequest(),
                "清空 DNS 记录");

            if (response is null)
            {
                return;
            }

            _dnsRecords = new List<DnsDto>();
            _dnsSignature = null;
            _dnsGrid.DataSource = null;
            UpdateDnsStatus(0);

            LocalLog.Operation(LocalLog.Pick(
                $"DNS 记录已清空：{response.Affected} 条",
                $"DNS records cleared ({response.Affected})."));
        }
        catch (Exception ex)
        {
            ShowError("清空 DNS 记录失败", ex, "Failed to clear DNS records");
        }
    }

    private sealed class DnsRow
    {
        public string TimeText { get; init; } = string.Empty;

        public string ProcessText { get; init; } = string.Empty;

        public string ProcessPath { get; init; } = string.Empty;

        public int Pid { get; init; }

        public string QueryName { get; init; } = string.Empty;

        public string StatusText { get; init; } = string.Empty;
    }
}
