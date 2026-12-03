using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Storage;
using WinAppGuard.Localization;
using WinAppGuard.Core.Audit;

namespace WinAppGuard.Forms;

/// <summary>
/// 主窗体的「审计」页 —— 所有控件在代码里构建，不放进 Designer。
///
/// 为什么这么做：这一页是一整块自包含的表格 + 工具条，
/// 代码构建比在 1000 多行的 Designer 文件里手工插控件更容易审查、也更不容易碰坏别的页。
/// </summary>
public sealed partial class MainForm
{
    private const int AuditRefreshIntervalMs = 3000;

    /// <summary>6.4.8：默认一次显示最近的 5000 条（数据库里仍可保留更多）。</summary>
    private const int AuditMaxDisplayedRows = AppConstants.AuditDisplayLimit;

    private readonly AuditStore _auditStore = new(ServicePaths.AuditDirectory);

    /// <summary>6.4.8：只读打开历史数据库；服务停止时也能离线查看。</summary>
    private readonly HistoryDatabase _history = new(readOnly: true);

    private TextBox _auditSearchBox = null!;
    private CheckBox _auditBlockedOnlyCheck = null!;
    private CheckBox _auditAutoRefreshCheckBox = null!;
    private Label _auditRetentionLabel = null!;
    private ComboBox _auditRetentionCombo = null!;
    private CheckBox _auditEnabledCheck = null!;
    private CheckBox _auditDomainCheck = null!;
    private Label _auditStatusLabel = null!;
    private Label _auditDetailLabel = null!;
    private Button _auditClearButton = null!;
    private DataGridViewBuffered _auditGrid = null!;
    private ContextMenuStrip? _auditMenu;
    private bool _auditCollecting;
    private bool _loadingAuditSettings;

    /// <summary>上一次重建表格时的"数据签名"。相同就不再重建（避免每 3 秒打断用户选中/滚动）。</summary>
    private string? _auditLastSignature;

    /// <summary>5.6：状态栏里显示的数量，单独存下来，服务状态变化时可以只更新文字而不重建表格。</summary>
    private int _auditShownCount;
    private int _auditBlockedCount;
    private int _auditTotalCount;
    private int _auditDomainCount;

    /// <summary>
    /// 自检工具构造窗体时置 true：不启动后台服务、不写真实审计目录。
    /// （ui-check 只是量布局，不应该产生副作用。）
    /// </summary>
    internal static bool SuppressBackgroundServices { get; set; }

    private void InitializeAuditPage()
    {
        var top = new Panel
        {
            Dock = DockStyle.Top,
            Height = 100,
            Padding = new Padding(0, 4, 0, 0),
        };

        _auditSearchBox = new TextBox
        {
            Location = new Point(0, 8),
            Width = 240,
            PlaceholderText = "搜索：程序 / IP / 域名",
        };
        _auditSearchBox.TextChanged += (_, _) => RefreshAudit();

        _auditBlockedOnlyCheck = new CheckBox
        {
            Location = new Point(252, 9),
            Width = 96,
            Text = "只看拦截",
        };
        _auditBlockedOnlyCheck.CheckedChanged += (_, _) => RefreshAudit();

        var refreshButton = new Button
        {
            Location = new Point(356, 6),
            Width = 76,
            Text = "刷新",
        };
        refreshButton.Click += (_, _) => RefreshAudit();

        _auditClearButton = new Button
        {
            Location = new Point(440, 6),
            Width = 76,
            Text = "清空…",
        };
        _auditClearButton.Click += OnAuditClearClick;

        var openFolderButton = new Button
        {
            Location = new Point(524, 6),
            Width = 108,
            Text = "打开目录",
        };
        openFolderButton.Click += OnAuditOpenFolderClick;

        var blockIpButton = new Button
        {
            Location = new Point(640, 6),
            Width = 104,
            Text = "拦截此 IP…",
        };
        blockIpButton.Click += OnBlockSelectedIpClick;

        var addIpButton = new Button
        {
            Location = new Point(752, 6),
            Width = 92,
            Text = "添加 IP…",
        };
        addIpButton.Click += OnAddIpRuleClick;

        var exportButton = new Button
        {
            Location = new Point(170, 66),
            Width = 90,
            Height = 27,
            Text = "导出…",
        };
        exportButton.Click += (_, _) => ExportAuditView();

        // 记录保留期：1 / 3 / 7 / 30 天，或“直到 5000 条上限”。
        // 放第一行最右侧，和"清理"相关的按钮在同一行。
        _auditRetentionLabel = new Label
        {
            Location = new Point(852, 10),
            Width = 62,
            Text = "记录保留",
            ForeColor = SystemColors.GrayText,
        };

        _auditRetentionCombo = new ComboBox
        {
            Location = new Point(916, 8),
            Width = 132,
            DropDownStyle = ComboBoxStyle.DropDownList,
            Name = "_auditRetentionCombo",
        };
        _auditRetentionCombo.Items.AddRange(new object[]
        {
            Localizer.T("1 天"), Localizer.T("3 天"),
            Localizer.T("7 天"), Localizer.T("30 天"),
            Localizer.T("直到 5000 条上限"),
        });
        _auditRetentionCombo.SelectedIndex = 2;
        _auditRetentionCombo.SelectedIndexChanged += OnAuditRetentionChanged;

        _auditEnabledCheck = new CheckBox
        {
            Location = new Point(0, 42),
            Width = 110,
            Text = "记录连接",
        };
        _auditEnabledCheck.CheckedChanged += OnAuditEnabledChanged;

        _auditDomainCheck = new CheckBox
        {
            Location = new Point(118, 42),
            Width = 330,
            Text = "域名推测（会向本机 DNS 服务器发查询）",
        };
        _auditDomainCheck.CheckedChanged += OnAuditDomainChanged;

        _auditStatusLabel = new Label
        {
            Location = new Point(456, 44),
            Width = 520,
            Text = string.Empty,
            ForeColor = SystemColors.GrayText,
        };

        _auditAutoRefreshCheckBox = new CheckBox
        {
            Location = new Point(0, 70),
            AutoSize = true,
            Text = Localizer.T("每 3 秒自动刷新"),
            Checked = true,
        };
        _auditAutoRefreshCheckBox.CheckedChanged += OnAuditAutoRefreshChanged;

        top.Controls.AddRange(new Control[]
        {
            _auditSearchBox,
            _auditBlockedOnlyCheck,
            refreshButton,
            _auditClearButton,
            openFolderButton,
            blockIpButton,
            addIpButton,
            _auditRetentionLabel,
            _auditRetentionCombo,
            _auditEnabledCheck,
            _auditDomainCheck,
            _auditStatusLabel,
            _auditAutoRefreshCheckBox,
            exportButton,
        });

        _auditGrid = new DataGridViewBuffered
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            RowHeadersVisible = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window,
        };

        _auditGrid.Columns.Add(NewAuditColumn("时间", 90, 0));
        _auditGrid.Columns.Add(NewAuditColumn("类型", 60, 0));
        _auditGrid.Columns.Add(NewAuditColumn("程序", 150, 0));
        var remoteColumn = NewAuditColumn("远端", 160, 0);
        remoteColumn.Name = "remote";
        _auditGrid.Columns.Add(remoteColumn);
        _auditGrid.Columns.Add(NewAuditColumn("域名（推测）", 220, 0));
        _auditGrid.Columns.Add(NewAuditColumn("命中规则", 200, 0));

        _auditGrid.SelectionChanged += (_, _) => UpdateAuditDetail();
        _auditGrid.CellFormatting += OnAuditCellFormatting;
        _auditGrid.CellMouseDown += OnAuditGridCellMouseDown;
        _auditGrid.EmptyText =
            Localizer.T("还没有记录。\r\n打开「记录连接」后，新的连接会出现在这里。");

        // 右键复制：记录页里最常想拿走的两个值（远端地址、程序路径），
        // 以前只能手抄 —— 尤其是 IPv6，手抄基本不现实。
        _auditMenu = new ContextMenuStrip();
        var copyRemoteItem = new ToolStripMenuItem(Localizer.T("复制远端地址"));
        copyRemoteItem.Click += (_, _) => CopyFromSelectedAuditRow(
            row => row.Remote, "这一行没有远端地址。");

        var copyPathItem = new ToolStripMenuItem(Localizer.T("复制程序路径"));
        copyPathItem.Click += (_, _) => CopyFromSelectedAuditRow(
            row => row.ProcessPath, "这一行没有程序路径（可能是无归属进程）。");

        var copyDomainItem = new ToolStripMenuItem(Localizer.T("复制域名"));
        copyDomainItem.Click += (_, _) => CopyFromSelectedAuditRow(
            row => row.Domain, "这一行没有推测出域名。");

        _auditMenu.Items.Add(copyRemoteItem);
        _auditMenu.Items.Add(copyPathItem);
        _auditMenu.Items.Add(copyDomainItem);
        _auditMenu.Opening += (_, _) =>
        {
            var hasRow = GetSelectedAuditRow() is not null;
            foreach (ToolStripItem item in _auditMenu.Items)
            {
                item.Enabled = hasRow;
            }
        };

        _auditGrid.ContextMenuStrip = _auditMenu;

        var bottom = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 40,
            Padding = new Padding(0, 4, 0, 0),
        };

        _auditDetailLabel = new Label
        {
            Dock = DockStyle.Fill,
            Text = Localizer.T("选中一行查看完整路径与命中规则。"),
            ForeColor = SystemColors.GrayText,
        };
        bottom.Controls.Add(_auditDetailLabel);

        // 停靠顺序：先加 Fill，再加 Top/Bottom（后加的优先占边）。
        _tabAudit.Controls.Add(_auditGrid);
        _tabAudit.Controls.Add(bottom);
        _tabAudit.Controls.Add(top);

        _tabControl.SelectedIndexChanged += (_, _) =>
        {
            if (_tabControl.SelectedTab == _tabAudit)
            {
                RefreshAudit();
            }
        };

        _loadingAuditSettings = true;
        _auditEnabledCheck.Checked = _settings.AuditEnabled;
        _auditDomainCheck.Checked = _settings.AuditDomainLookupEnabled;
        _auditDomainCheck.Enabled = _settings.AuditEnabled;
        _auditRetentionCombo.SelectedIndex = RetentionDaysToIndex(_settings.AuditRetentionDays);
        _auditRetentionCombo.Enabled = _settings.AuditEnabled;
        _loadingAuditSettings = false;

        RefreshAudit();
        UpdateAuditControlsEnabled();
    }

    private void OnAuditAutoRefreshChanged(object? sender, EventArgs e)
    {
        // 5.9：调度器读取复选框状态；这里只负责勾选后立刻刷新一次。
        if (_auditAutoRefreshCheckBox.Checked)
        {
            RefreshAudit();
        }
    }

    private static DataGridViewTextBoxColumn NewAuditColumn(string title, int width, int fillWeight)
        => new()
        {
            HeaderText = title,
            Width = width,
            SortMode = DataGridViewColumnSortMode.NotSortable,
        };

    // ==================================================================
    // 服务与设置
    // ==================================================================

    /// <summary>
    /// 把服务返回的审计状态同步到界面控件。
    ///
    /// 只改内存里的 <c>_settings</c>（作为离线时的显示镜像），**不回写文件**：
    /// 3.0-c 起机器级设置存在 ProgramData，由服务负责持久化。
    /// </summary>
    private void ApplyAuditStatus(ServiceStatus status)
    {
        _auditCollecting = status.AuditCollecting;

        _settings.AuditEnabled = status.AuditEnabled;
        _settings.AuditDomainLookupEnabled = status.AuditDomainLookup;
        _settings.AuditRetentionDays = status.AuditRetentionDays;

        _loadingAuditSettings = true;

        try
        {
            _auditEnabledCheck.Checked = status.AuditEnabled;
            _auditDomainCheck.Checked = status.AuditDomainLookup;
            _auditRetentionCombo.SelectedIndex = RetentionDaysToIndex(status.AuditRetentionDays);
        }
        finally
        {
            _loadingAuditSettings = false;
        }

        UpdateAuditControlsEnabled();

        // 5.6：这里原来无条件 RefreshAudit()，服务状态每 5 秒探测一次，
        // 于是关掉「自动刷新」后表格仍会按新记录重建、滚动位置被顶回第一行。
        // 状态文字和行数据分开更新：行只在用户手动刷新或自动刷新开启时重建。
        UpdateAuditStatusLabel();
    }

    /// <summary>服务不可用 / 记录关闭时，把不能用的控件灰掉（别让用户点了才发现失败）。</summary>
    private void UpdateAuditControlsEnabled()
    {
        _auditEnabledCheck.Enabled = _serviceAvailable;
        _auditDomainCheck.Enabled = _serviceAvailable && _settings.AuditEnabled;
        _auditRetentionCombo.Enabled = _serviceAvailable && _settings.AuditEnabled;
        _auditRetentionLabel.Enabled = _serviceAvailable;
        _auditClearButton.Enabled = _serviceAvailable;
    }

    private async void OnAuditEnabledChanged(object? sender, EventArgs e)
    {
        if (_loadingAuditSettings)
        {
            return;
        }

        var desired = _auditEnabledCheck.Checked;

        if (SuppressBackgroundServices)
        {
            // 自检只验证控件状态，不碰服务（否则没有服务时会弹窗卡住）。
            _settings.AuditEnabled = desired;
            UpdateAuditControlsEnabled();
            return;
        }

        if (!_serviceAvailable)
        {
            RevertAuditControls();
            return;
        }

        var response = await CallServiceAsync<StatusView>(
            ServiceProtocol.Commands.AuditConfigure,
            new ServiceRequest { AuditEnabled = desired },
            "修改记录设置");

        if (response is null)
        {
            RevertAuditControls();
            return;
        }

        _settings.AuditEnabled = desired;
        _settings.Save();

        if (response.Status is not null)
        {
            ApplyAuditStatus(response.Status);
        }
        else
        {
            UpdateAuditControlsEnabled();
            RefreshAudit();
        }
    }

    /// <summary>操作失败：把控件退回服务/内存里的真实值，不留一个"看起来改了"的假开关。</summary>
    private void RevertAuditControls()
    {
        _loadingAuditSettings = true;

        try
        {
            _auditEnabledCheck.Checked = _settings.AuditEnabled;
            _auditDomainCheck.Checked = _settings.AuditDomainLookupEnabled;
            _auditRetentionCombo.SelectedIndex = RetentionDaysToIndex(_settings.AuditRetentionDays);
        }
        finally
        {
            _loadingAuditSettings = false;
        }

        UpdateAuditControlsEnabled();
        RefreshAudit();
    }

    // ==================================================================
    // 记录保留期（1 / 3 / 7 / 30 天，或“直到 5000 条上限”）
    // ==================================================================

    /// <summary>下拉框索引 → 天数（0 = 直到 5000 条上限）。</summary>
    private static int RetentionIndexToDays(int index) => index switch
    {
        0 => 1,
        1 => 3,
        3 => 30,
        4 => WinAppGuard.Contracts.AuditSettings.KeepUntilLimit,
        _ => AppSettings.DefaultAuditRetentionDays,
    };

    /// <summary>下拉框 → 天数（0 = 直到 5000 条上限）。</summary>
    private int SelectedAuditRetentionDays()
        => RetentionIndexToDays(_auditRetentionCombo.SelectedIndex);

    /// <summary>天数 → 下拉框索引（设置里是 7 天时就选「7 天」；0 选「直到 5000 条上限」）。</summary>
    private static int RetentionDaysToIndex(int days) => days switch
    {
        WinAppGuard.Contracts.AuditSettings.KeepUntilLimit => 4,
        <= 1 => 0,
        <= 3 => 1,
        <= 7 => 2,
        _ => 3,
    };

    /// <summary>
    /// 保留期改了：交给服务重建采集。
    ///
    /// 为什么必须让服务重建：保留期是 <c>AuditService</c> 的构造参数；
    /// 不重建的话，界面显示"保留 1 天"、实际仍按 7 天清理 —— 那就是**假开关**。
    /// </summary>
    private async void OnAuditRetentionChanged(object? sender, EventArgs e)
    {
        if (_loadingAuditSettings)
        {
            return;
        }

        var days = SelectedAuditRetentionDays();

        if (SuppressBackgroundServices)
        {
            _settings.AuditRetentionDays = days;
            return;
        }

        if (_settings.AuditRetentionDays == days)
        {
            return;
        }

        if (!_serviceAvailable)
        {
            RevertAuditControls();
            return;
        }

        var response = await CallServiceAsync<StatusView>(
            ServiceProtocol.Commands.AuditConfigure,
            new ServiceRequest { AuditRetentionDays = days },
            "修改记录保留期");

        if (response is null)
        {
            RevertAuditControls();
            return;
        }

        _settings.AuditRetentionDays = days;
        _settings.Save();

        var retentionText = days <= 0
            ? $"直到 {AppConstants.AuditDisplayLimit} 条上限"
            : $"{days} 天";

        LocalLog.Operation(LocalLog.Pick(
            $"记录保留期：改为{retentionText}",
            days <= 0
                ? $"Audit retention changed to latest {AppConstants.AuditDisplayLimit} rows."
                : $"Audit retention changed to {days} days."));

        if (response.Status is not null)
        {
            ApplyAuditStatus(response.Status);
        }
        else
        {
            UpdateAuditControlsEnabled();
            RefreshAudit();
        }
    }

    private async void OnAuditDomainChanged(object? sender, EventArgs e)
    {
        if (_loadingAuditSettings)
        {
            return;
        }

        var desired = _auditDomainCheck.Checked;

        if (SuppressBackgroundServices)
        {
            _settings.AuditDomainLookupEnabled = desired;
            return;
        }

        if (!_serviceAvailable)
        {
            RevertAuditControls();
            return;
        }

        var response = await CallServiceAsync<StatusView>(
            ServiceProtocol.Commands.AuditConfigure,
            new ServiceRequest { AuditDomainLookup = desired },
            "修改域名推测设置");

        if (response is null)
        {
            RevertAuditControls();
            return;
        }

        _settings.AuditDomainLookupEnabled = desired;
        _settings.Save();

        if (response.Status is not null)
        {
            ApplyAuditStatus(response.Status);
        }
        else
        {
            UpdateAuditControlsEnabled();
        }
    }

    // ==================================================================
    // 表格
    // ==================================================================

    private sealed record AuditRow(
        DateTime TimeUtc,
        string Kind,
        string ProcessName,
        string ProcessPath,
        string Remote,
        string RemoteAddress,
        string Domain,
        string Rule,
        string Detail);

    /// <summary>5.5：把记录页里的远程 IP 交给后台归属查询。</summary>
    private void RequestAuditOwnership()
    {
        if (_auditGrid is null || _auditGrid.IsDisposed)
        {
            return;
        }

        RequestIpOwnership(
            _auditGrid.Rows
                .Cast<DataGridViewRow>()
                .Select(row => row.Tag)
                .OfType<AuditRow>()
                .Select(row => row.RemoteAddress));
    }

    /// <summary>5.5：把归属提示挂到记录页的「远端」列。</summary>
    private void RefreshAuditOwnershipTooltips()
    {
        if (_auditGrid is null || _auditGrid.IsDisposed)
        {
            return;
        }

        var column = _auditGrid.Columns["remote"];

        if (column is null)
        {
            return;
        }

        foreach (DataGridViewRow row in _auditGrid.Rows)
        {
            if (row.Tag is not AuditRow item)
            {
                continue;
            }

            row.Cells[column.Index].ToolTipText =
                ResolveIpOwnership(item.RemoteAddress).TooltipText;
        }
    }

    private IReadOnlyList<AuditEvent> ReadAuditEvents(int max)
    {
        if (_history.Exists)
        {
            try
            {
                return _history.ReadAudit(max);
            }
            catch (Exception ex)
            {
                // 服务正好在写、或数据库还没建好：退回旧版 JSONL（迁移前/异常时）。
                LocalLog.Warning(
                    LocalLog.Pick("读取 SQLite 审计记录失败，尝试旧版文件", "Failed to read audit rows from SQLite; trying legacy files."),
                    ex);
            }
        }

        return _auditStore.ReadRecent(max);
    }

    private void RefreshAudit()
    {
        try
        {
            var events = ReadAuditEvents(AuditMaxDisplayedRows);
            var idMap = TryGetFilterIdMap();

            var keyword = _auditSearchBox.Text.Trim();
            var blockedOnly = _auditBlockedOnlyCheck.Checked;

            // 数据没变就不重建：每 3 秒重建一次会把用户的选中和滚动位置打断。
            // 5.6：签名只包含会影响行的内容。服务状态 / 采集状态只影响状态栏文字，
            // 由 UpdateAuditStatusLabel 单独更新，不再触发整表重建。
            var lastTicks = events.Count > 0 ? events[^1].TimeUtc.Ticks : 0;
            var signature = $"{events.Count}|{lastTicks}|{keyword}|{blockedOnly}";

            if (string.Equals(signature, _auditLastSignature, StringComparison.Ordinal))
            {
                UpdateAuditStatusLabel();
                return;
            }

            // 5.6：重建前记下滚动位置；只恢复选中行的话，选中项滚出屏幕后就回不到原处。
            var firstDisplayedRow = CaptureFirstDisplayedRow(_auditGrid);

            // 重建前记下当前选中的是哪一条（用内容做 key，行号会变）。
            var selectedKey = _auditGrid.SelectedRows.Count > 0
                              && _auditGrid.SelectedRows[0].Tag is AuditRow selectedRow
                ? selectedRow.Detail
                : null;

            var rows = new List<AuditRow>();

            // ReadRecent 返回时间正序，这里倒过来显示最新的在上面。
            for (var i = events.Count - 1; i >= 0; i--)
            {
                var item = events[i];

                if (blockedOnly && item.Kind != AuditEventKind.Blocked)
                {
                    continue;
                }

                var processName = string.IsNullOrEmpty(item.ProcessPath)
                    ? Localizer.T("（未知程序）")
                    : Path.GetFileName(item.ProcessPath);

                var rule = item.FilterId != 0 && idMap.TryGetValue(item.FilterId, out var name)
                    ? name
                    : item.FilterId != 0 ? $"（ID {item.FilterId}）" : string.Empty;

                var domain = string.IsNullOrEmpty(item.Domain) ? Localizer.T("未知") : item.Domain;

                if (keyword.Length > 0
                    && !Contains(item.ProcessPath, keyword)
                    && !Contains(processName, keyword)
                    && !Contains(item.RemoteAddress, keyword)
                    && !Contains(item.Domain, keyword))
                {
                    continue;
                }

                var detail = Localizer.IsEnglish
                    ? $"{item.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  " +
                      $"{(item.Kind == AuditEventKind.Blocked ? "Blocked" : "Connection")}  " +
                      $"{item.ProcessPath} → {item.RemoteAddress}:{item.RemotePort}" +
                      (string.IsNullOrEmpty(item.Domain) ? " (domain unknown)" : $" ({item.Domain}, guessed)") +
                      (rule.Length > 0 ? $"  matched: {rule}" : string.Empty)
                    : $"{item.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  " +
                      $"{(item.Kind == AuditEventKind.Blocked ? "拦截" : "连接")}  " +
                      $"{item.ProcessPath} → {item.RemoteAddress}:{item.RemotePort}" +
                      (string.IsNullOrEmpty(item.Domain) ? "（域名未知）" : $"（{item.Domain}，推测）") +
                      (rule.Length > 0 ? $"  命中：{rule}" : string.Empty);

                rows.Add(new AuditRow(
                    item.TimeUtc,
                    item.Kind == AuditEventKind.Blocked ? "拦截" : "连接",
                    processName,
                    item.ProcessPath,
                    $"{item.RemoteAddress}:{item.RemotePort}",
                    item.RemoteAddress,
                    domain,
                    rule,
                    detail));
            }

            _auditGrid.SuspendLayout();
            try
            {
                _auditGrid.Rows.Clear();

                foreach (var row in rows)
                {
                    var index = _auditGrid.Rows.Add(
                        row.TimeUtc.ToLocalTime().ToString("MM-dd HH:mm:ss"),
                        Localizer.T(row.Kind),
                        row.ProcessName,
                        row.Remote,
                        row.Domain,
                        row.Rule);

                    _auditGrid.Rows[index].Tag = row;
                }

                // 恢复之前的选中（按内容匹配）；找不到就不选，避免自动跳到第一行。
                _auditGrid.ClearSelection();

                if (selectedKey is not null)
                {
                    foreach (DataGridViewRow gridRow in _auditGrid.Rows)
                    {
                        if (gridRow.Tag is AuditRow candidate && candidate.Detail == selectedKey)
                        {
                            gridRow.Selected = true;
                            break;
                        }
                    }
                }
            }
            finally
            {
                _auditGrid.ResumeLayout();
            }

            RequestAuditOwnership();
            RefreshAuditOwnershipTooltips();

            _auditShownCount = rows.Count;
            _auditBlockedCount = rows.Count(row => row.Kind == "拦截");
            _auditTotalCount = events.Count;
            _auditDomainCount = events.Count(item => !string.IsNullOrEmpty(item.Domain));

            UpdateAuditStatusLabel();

            _auditLastSignature = signature;
            UpdateAuditDetail();

            // 5.6：把用户原来的滚动位置放回去。
            RestoreFirstDisplayedRow(_auditGrid, firstDisplayedRow);
        }
        catch (Exception ex)
        {
            LocalLog.Error(LocalLog.Pick("刷新审计列表失败", "Failed to refresh the audit list."), ex);
            _auditStatusLabel.Text = Localizer.T("读取审计记录失败（详见日志）");
        }
    }

    /// <summary>
    /// 5.6：只更新记录页的状态文字，不重建表格。
    ///
    /// 服务状态每 5 秒探测一次；把它和行数据分开，关掉自动刷新后就不会
    /// 因为一次状态探测把用户的滚动位置顶回第一行。
    /// </summary>
    private void UpdateAuditStatusLabel()
    {
        if (Localizer.IsEnglish)
        {
            var state = !_serviceAvailable
                ? "service is not running; showing saved records offline"
                : _auditCollecting
                    ? "recording"
                    : _settings.AuditEnabled
                        ? "recording is not running (see logs)"
                        : "recording is off";

            var retentionText = _settings.AuditRetentionDays <= 0
                ? $"keeping latest {AppConstants.AuditDisplayLimit} rows"
                : $"retention {_settings.AuditRetentionDays} days";

            _auditStatusLabel.Text =
                $"Showing {_auditShownCount} entries ({_auditBlockedCount} blocked) · " +
                $"{_auditDomainCount} of the latest {_auditTotalCount} have a domain · " +
                $"{retentionText} · {state}";
        }
        else
        {
            var retentionText = _settings.AuditRetentionDays <= 0
                ? $"保留最近 {AppConstants.AuditDisplayLimit} 条"
                : $"保留 {_settings.AuditRetentionDays} 天";

            _auditStatusLabel.Text =
                $"显示 {_auditShownCount} 条（拦截 {_auditBlockedCount}）· 最近 {_auditTotalCount} 条里有 {_auditDomainCount} 条带域名" +
                $" · {retentionText} · " +
                (!_serviceAvailable
                    ? "服务未运行，可离线查看"
                    : _auditCollecting
                        ? "记录中"
                        : _settings.AuditEnabled
                            ? "记录未启动（详见日志）"
                            : "记录未开启");
        }
    }

    /// <summary>右键点在哪个行上就操作哪个行（右键默认不会改变选中）。</summary>
    private void OnAuditGridCellMouseDown(object? sender, DataGridViewCellMouseEventArgs e)
    {
        if (e.Button == MouseButtons.Right && e.RowIndex >= 0 && e.RowIndex < _auditGrid.Rows.Count)
        {
            _auditGrid.CurrentCell = _auditGrid.Rows[e.RowIndex].Cells[0];
        }
    }

    /// <summary>当前选中的记录（没有选中返回 null）。</summary>
    private AuditRow? GetSelectedAuditRow()
        => _auditGrid.SelectedRows.Count > 0 && _auditGrid.SelectedRows[0].Tag is AuditRow row
            ? row
            : null;

    /// <summary>把选中行的某个字段复制到剪贴板；空值给一句明确提示，不静默失败。</summary>
    private void CopyFromSelectedAuditRow(Func<AuditRow, string> selector, string emptyMessage)
    {
        var row = GetSelectedAuditRow();

        if (row is null)
        {
            return;
        }

        var value = selector(row);

        if (string.IsNullOrWhiteSpace(value))
        {
            UiMessageBox.Show(
                this,
                emptyMessage,
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        try
        {
            Clipboard.SetText(value);
        }
        catch (Exception ex)
        {
            // 剪贴板被别的程序占用时 SetText 会抛异常，不能让它把程序带崩。
            ShowError("复制失败", ex, "Copy failed");
        }
    }

    private void UpdateAuditDetail()
    {
        if (_auditGrid.SelectedRows.Count == 0
            || _auditGrid.SelectedRows[0].Tag is not AuditRow row)
        {
            _auditDetailLabel.Text = Localizer.T("选中一行查看完整路径与命中规则。");
            return;
        }

        _auditDetailLabel.Text = row.Detail;
    }

    private void OnAuditCellFormatting(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (e.RowIndex < 0 || _auditGrid.Rows[e.RowIndex].Tag is not AuditRow row)
        {
            return;
        }

        if (row.Kind == "拦截")
        {
            e.CellStyle.ForeColor = Color.FromArgb(180, 30, 30);
        }
    }

    private async void OnAuditClearClick(object? sender, EventArgs e)
    {
        var confirmed = ConfirmForm.Show(
            owner: DialogOwner,
            title: "清空记录",
            question: "确定要删除全部记录吗？",
            details: new[]
            {
                new KeyValuePair<string, string>("将要做的", "删除本机 SQLite 里的全部记录和旧版迁移备份"),
                new KeyValuePair<string, string>("不可恢复", "删除后无法找回"),
            },
            warnings: new[]
            {
                "只删除记录，不影响任何防火墙规则。",
                "以后的新连接会继续被记录（如果你没关闭「记录连接」）。",
            },
            confirmText: "清空");

        if (!confirmed)
        {
            return;
        }

        // 3.0-c：采集在服务里，删除也必须由服务做 ——
        // 它开着写入端时 Windows 不允许删除这些文件。
        var response = await CallServiceAsync<StatusView>(
            ServiceProtocol.Commands.AuditClear,
            new ServiceRequest(),
            "清空记录");

        if (response is null)
        {
            RefreshAudit();
            return;
        }

        LocalLog.Operation(LocalLog.Pick($"记录：用户清空了记录，删除 {response.Affected} 条/个", $"Audit records cleared by user: {response.Affected} rows/files deleted."));

        RefreshAudit();

        var remaining = 0;

        try
        {
            remaining = _history.Exists ? _history.AuditCount : _auditStore.GetFiles().Count;
        }
        catch (Exception ex)
        {
            LocalLog.Warning(
                LocalLog.Pick("清空后无法确认剩余记录数", "Failed to verify remaining audit rows after clearing."),
                ex);
        }

        if (remaining > 0)
        {
            LocalLog.Warning(LocalLog.Pick($"记录：清空后仍有 {remaining} 条记录删不掉", $"After clearing, {remaining} audit rows still could not be deleted."));
            UiMessageBox.Show(
                this,
                $"清空后仍有 {remaining} 条记录没有删掉（可能正被服务占用）。\n\n" +
                $"可以稍后再试，或查看数据库：\n{ServicePaths.HistoryDatabaseFile}",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
    }

    private void OnAuditOpenFolderClick(object? sender, EventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_auditStore.DirectoryPath);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = _auditStore.DirectoryPath,
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            ShowError("打开审计目录失败", ex, "Failed to open the audit folder");
        }
    }

    /// <summary>「拦截此 IP…」：取当前选中行的远端 IP。</summary>
    private void OnBlockSelectedIpClick(object? sender, EventArgs e)
    {
        if (_auditGrid.SelectedRows.Count == 0 || _auditGrid.SelectedRows[0].Tag is not AuditRow row)
        {
            UiMessageBox.Show(
                this,
                "先在上面选中一行记录，再点「拦截此 IP…」。",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        if (string.IsNullOrWhiteSpace(row.RemoteAddress))
        {
            UiMessageBox.Show(
                this,
                "这条记录没有可用的远端 IP。",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        BlockIpWithConfirmation(row.RemoteAddress);
    }

    /// <summary>「添加 IP…」：手动输入一个 IP。</summary>
    private void OnAddIpRuleClick(object? sender, EventArgs e)
    {
        var input = Microsoft.VisualBasic.Interaction.InputBox(
            "输入要封禁的 IP（IPv4 或 IPv6）：",
            "封禁 IP",
            string.Empty);

        if (string.IsNullOrWhiteSpace(input))
        {
            return;
        }

        BlockIpWithConfirmation(input.Trim());
    }

    /// <summary>
    /// 确认并创建一条「封禁 IP」规则。
    ///
    /// 必须在确认框里写清"拦的是 IP，不是网站"：同一个 IP 上的其它服务会一起被拦。
    /// </summary>
    private async void BlockIpWithConfirmation(string ipText)
    {
        if (!System.Net.IPAddress.TryParse(ipText, out var address))
        {
            UiMessageBox.Show(
                this,
                $"不是合法的 IP 地址：{ipText}",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        var normalized = address.ToString();

        var confirmed = ConfirmForm.Show(
            owner: DialogOwner,
            title: "封禁 IP",
            question: $"确定要封禁 IP「{normalized}」吗？",
            details: new[]
            {
                new KeyValuePair<string, string>("目标 IP", normalized),
                new KeyValuePair<string, string>("影响", "所有程序发往这个 IP 的新连接都会被拦"),
            },
            warnings: new[]
            {
                "拦的是 IP，不是网站：同一个 IP 上的其它服务可能一起被拦。",
                "大网站（CDN）会经常更换 IP，封禁某个 IP 不一定能封住整个网站。",
                "「记录」页里能看到它拦下了哪些连接，随时可以删除这条规则。",
            },
            confirmText: "封禁");

        if (!confirmed)
        {
            return;
        }

        try
        {
            var response = await CallServiceAsync<WriteResult>(
                ServiceProtocol.Commands.AddIpRule,
                new ServiceRequest { Value = normalized },
                "封禁 IP");

            if (response is null)
            {
                return;
            }

            LocalLog.Operation(LocalLog.Pick($"封禁 IP：{normalized}", $"Block IP: {normalized}."));

            AfterRulesChanged();
            RefreshAudit();
        }
        catch (Exception ex)
        {
            ShowError("封禁 IP 失败", ex, "Failed to block the IP");
        }
    }

    private static bool Contains(string? text, string keyword)
        => !string.IsNullOrEmpty(text) && text.Contains(keyword, StringComparison.OrdinalIgnoreCase);
    /// <summary>
    /// 过滤器 ID → 规则名。3.0-b 起由服务提供（服务持有 WFP 访问权）；
    /// 服务不可用时返回空表，记录页照常显示，只是不显示规则名。
    /// </summary>
    private static Dictionary<ulong, string> TryGetFilterIdMap()
    {
        try
        {
            var response = Gateway.TryFilterMap(
                new ServiceRequest { Command = ServiceProtocol.Commands.FilterMap },
                TimeSpan.FromSeconds(2),
                out _);

            if (response is not { Ok: true, FilterMap: not null })
            {
                return new Dictionary<ulong, string>();
            }

            var map = new Dictionary<ulong, string>();

            foreach (var pair in response.FilterMap)
            {
                if (ulong.TryParse(pair.Key, out var id))
                {
                    map[id] = pair.Value;
                }
            }

            return map;
        }
        catch (Exception)
        {
            return new Dictionary<ulong, string>();
        }
    }
}
