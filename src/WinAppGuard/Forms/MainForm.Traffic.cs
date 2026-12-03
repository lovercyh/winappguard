using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Core.Diagnostics.NetworkDetection;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Forms;

/// <summary>
/// 4.1：「流量」页 —— 按程序展示 **Npcap 按包精确统计** 的入站/出站与实时速率。
///
/// 4.1 起这里只有一个数据源：Npcap。ETW 不再提供任何流量数字（它只服务 IDS）。
/// 字节口径是 IP 载荷（TCP/UDP 头 + 数据），含重传、不含回环；
/// 归属不到的流量单独显示为「未归属」。
/// </summary>
public sealed partial class MainForm
{
    private const int TrafficRefreshIntervalMs = 3000;

    private TextBox _trafficSearchBox = null!;
    private Label _trafficSummaryLabel = null!;
    private Button _trafficRefreshButton = null!;
    private Button _trafficPauseButton = null!;
    private Button _trafficClearButton = null!;
    private CheckBox _trafficAutoRefreshCheckBox = null!;
    private TrafficChart _trafficChart = null!;
    private DataGridViewBuffered _trafficGrid = null!;
    private Label _trafficSpeedLabel = null!;
    private ComboBox _trafficAdapterCombo = null!;
    private bool _trafficUpdatingAdapterCombo;
    private bool _trafficAdapterSynced;

    private List<TrafficDto> _trafficRecords = new();
    private TrafficSeriesDto? _trafficSeries;
    private TrafficStatusDto? _trafficStatus;
    private DateTime? _trafficStartedUtc;
    private bool _trafficLoading;
    private bool _trafficServiceAvailable = true;
    private EventTable<TrafficRow>? _trafficTable;

    private TrafficSortColumn _trafficSort = TrafficSortColumn.Total;
    private bool _trafficSortAscending;

    private enum TrafficSortColumn
    {
        None,
        Name,
        Path,
        Download,
        Upload,
        DownRate,
        UpRate,
        Total,
        LastSeen,
    }

    private void InitializeTrafficPage()
    {
        var top = new Panel
        {
            Dock = DockStyle.Top,
            Height = 124,
            Padding = new Padding(0, 4, 0, 0),
        };

        var notice = new Label
        {
            Location = new Point(0, 0),
            Width = 1000,
            Height = 20,
            Visible = false,
            ForeColor = Color.FromArgb(191, 87, 0),
            Text = Localizer.T(
                "精确统计（Npcap）：按网卡上真实出现的字节计数，含重传与被拒绝的入站包，不含回环。"),
            AutoEllipsis = true,
        };

        _trafficSearchBox = new TextBox
        {
            Location = new Point(0, 26),
            Width = 200,
            PlaceholderText = Localizer.T("搜索：程序 / 路径"),
        };
        _trafficSearchBox.TextChanged += (_, _) => RebuildTrafficView();

        _trafficRefreshButton = new Button
        {
            Text = Localizer.T("刷新"),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(68, 27),
            Margin = new Padding(0, 0, 8, 0),
        };
        _trafficRefreshButton.Click += (_, _) => _ = RefreshTrafficAsync();

        _trafficPauseButton = new Button
        {
            Text = Localizer.T("暂停统计"),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(88, 27),
            Margin = new Padding(0, 0, 8, 0),
        };
        _trafficPauseButton.Click += OnTrafficPauseClick;

        _trafficClearButton = new Button
        {
            Text = Localizer.T("清空…"),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(76, 27),
        };
        _trafficClearButton.Click += OnTrafficClearClick;

        _trafficAutoRefreshCheckBox = new CheckBox
        {
            Text = Localizer.T("每 3 秒自动刷新"),
            AutoSize = true,
            Checked = true,
            Margin = new Padding(4, 6, 0, 0),
        };
        _trafficAutoRefreshCheckBox.CheckedChanged += OnTrafficAutoRefreshChanged;

        _trafficAdapterCombo = new ComboBox
        {
            Width = 190,
            DropDownWidth = 320,
            DropDownStyle = ComboBoxStyle.DropDownList,
            Margin = new Padding(12, 2, 0, 0),
        };
        _trafficAdapterCombo.SelectedIndexChanged += OnTrafficAdapterChanged;
        _toolTip.SetToolTip(
            _trafficAdapterCombo,
            "全部活动网卡：统计所有活动网卡（当前行为）。\n" +
            "自动（默认路由）：只统计当前默认上网网卡，背景噪声和丢包更少。\n" +
            "手动：只统计选中的网卡；本次运行有效。");
        PopulateTrafficAdapterChoices();

        var exportButton = new Button
        {
            Text = Localizer.T("导出…"),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            MinimumSize = new Size(76, 27),
            Margin = new Padding(0, 0, 8, 0),
        };
        exportButton.Click += (_, _) => ExportTrafficView();

        var actions = new FlowLayoutPanel
        {
            Location = new Point(210, 22),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
        };
        actions.Controls.AddRange(new Control[]
        {
            _trafficRefreshButton, _trafficPauseButton, _trafficClearButton,
            exportButton, _trafficAutoRefreshCheckBox, _trafficAdapterCombo,
        });

        _trafficSummaryLabel = new Label
        {
            Location = new Point(0, 60),
            Width = 1000,
            Height = 32,
            ForeColor = SystemColors.GrayText,
            AutoEllipsis = true,
        };

        _trafficSpeedLabel = new Label
        {
            Location = new Point(0, 92),
            Width = 1000,
            Height = 26,
            Font = new Font(Font.FontFamily, 10.5F, FontStyle.Bold),
            ForeColor = Color.FromArgb(0, 90, 160),
            AutoEllipsis = true,
            Text = Localizer.T("下行 0 B/s · 上行 0 B/s · 总计 0 B/s"),
        };

        top.Resize += (_, _) =>
        {
            var width = Math.Max(200, top.ClientSize.Width - 8);
            notice.Width = width;
            _trafficSummaryLabel.Width = width;
            _trafficSpeedLabel.Width = width;
        };

        top.Controls.AddRange(new Control[]
        {
            _trafficSearchBox,
            actions,
            _trafficSummaryLabel,
            _trafficSpeedLabel,
        });

        _trafficChart = new TrafficChart
        {
            Dock = DockStyle.Top,
            Height = 150,
            Margin = new Padding(0),
        };

        _trafficGrid = new DataGridViewBuffered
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
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None,
            BackgroundColor = SystemColors.Window,
        };

        AddTrafficColumn("程序", nameof(TrafficRow.Name), 120, TrafficSortColumn.Name);
        AddTrafficColumn("路径", nameof(TrafficRow.PathText), 160, TrafficSortColumn.Path);
        AddTrafficColumn("入站", nameof(TrafficRow.InText), 76, TrafficSortColumn.Download);
        AddTrafficColumn("出站", nameof(TrafficRow.OutText), 76, TrafficSortColumn.Upload);
        AddTrafficColumn("总计", nameof(TrafficRow.TotalText), 78, TrafficSortColumn.Total);
        AddTrafficColumn("最后活动", nameof(TrafficRow.LastSeenText), 100, TrafficSortColumn.LastSeen);
        AddTrafficColumn("备注", nameof(TrafficRow.Note), 100, TrafficSortColumn.None, fill: true);

        _trafficGrid.ColumnHeaderMouseClick += OnTrafficColumnHeaderClick;
        _trafficGrid.SelectionChanged += (_, _) => UpdateTrafficSummary(_trafficGrid.Rows.Count);
        _trafficGrid.EmptyText =
            "还没有流量记录。\r\nNpcap 采集还没有看到 TCP / UDP 流量。";

        // 停靠顺序：先加 Fill，再加 Top（后加的优先占边）。
        _tabTraffic.Controls.Add(_trafficGrid);
        _tabTraffic.Controls.Add(_trafficChart);
        _tabTraffic.Controls.Add(top);

        _tabControl.SelectedIndexChanged += (_, _) =>
        {
            if (_tabControl.SelectedTab == _tabTraffic)
            {
                _ = RefreshTrafficAsync();
            }
        };


        UpdateTrafficSortGlyphs();
        UpdateTrafficButtons();
        UpdateTrafficSummary(0);
    }

    private void AddTrafficColumn(
        string header, string property, int width, TrafficSortColumn sort, bool fill = false)
    {
        var column = new DataGridViewTextBoxColumn
        {
            HeaderText = header,
            DataPropertyName = property,
            Name = property,
            ReadOnly = true,
            SortMode = sort == TrafficSortColumn.None
                ? DataGridViewColumnSortMode.NotSortable
                : DataGridViewColumnSortMode.Programmatic,
        };

        if (fill)
        {
            column.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            column.MinimumWidth = width;
        }
        else
        {
            column.Width = width;
        }

        _trafficGrid.Columns.Add(column);
    }

    private async Task RefreshTrafficAsync()
    {
        if (SuppressBackgroundServices || _trafficLoading || IsDisposed || Disposing)
        {
            return;
        }

        _trafficLoading = true;
        UpdateTrafficButtons();

        try
        {
            var result = await Task.Run(QueryTrafficRecordsSnapshot);

            if (IsDisposed || Disposing)
            {
                return;
            }

            if (result is not null)
            {
                _trafficServiceAvailable = result.Value.FromService;
                _trafficRecords = result.Value.Records;
                _trafficStartedUtc = result.Value.StartedUtc;
                _trafficSeries = result.Value.Series;
                _trafficStatus = result.Value.Status;

                if (_trafficServiceAvailable && !_trafficAdapterSynced)
                {
                    _trafficAdapterSynced = true;

                    if (_settings.TrafficCaptureDefaultRouteOnly)
                    {
                        var synced = await CallServiceAsync<TrafficView>(
                            ServiceProtocol.Commands.ConfigureTraffic,
                            new ServiceRequest
                            {
                                TrafficPaused = _trafficStatus?.Paused ?? false,
                                TrafficDefaultRouteOnly = true,
                                TrafficDeviceName = string.Empty,
                            },
                            Localizer.T("同步流量统计网卡"));

                        if (synced is not null)
                        {
                            _trafficStatus = synced.Status ?? _trafficStatus;
                        }
                    }
                }

                _trafficChart.SetSeries(
                    _trafficSeries?.BytesIn ?? new List<long>(),
                    _trafficSeries?.BytesOut ?? new List<long>());

                RebuildTrafficView();
            }
            else
            {
                _trafficServiceAvailable = false;
                _trafficChart.SetSeries(Array.Empty<long>(), Array.Empty<long>());
                UpdateTrafficSummary(_trafficGrid.Rows.Count);
            }
        }
        catch (Exception ex)
        {
            _trafficServiceAvailable = false;
            LocalLog.Error(
                LocalLog.Pick("读取流量记录失败", "Failed to read traffic records."), ex);
            UpdateTrafficSummary(_trafficGrid.Rows.Count);
        }
        finally
        {
            _trafficLoading = false;

            if (!IsDisposed && !Disposing)
            {
                UpdateTrafficButtons();
            }
        }
    }

    private TrafficRecordsResult? QueryTrafficRecordsSnapshot()
    {
        try
        {
            var view = Gateway.TryTraffic(
                new ServiceRequest { Command = ServiceProtocol.Commands.QueryTraffic },
                TimeSpan.FromSeconds(2),
                out _);

            if (view is not null)
            {
                return new TrafficRecordsResult(
                    view.Programs ?? new List<TrafficDto>(),
                    view.TrafficStartedUtc,
                    view.Series,
                    view.Status,
                    FromService: true);
            }
        }
        catch (Exception)
        {
            // 服务不可用时继续尝试离线读取。
        }

        // 6.4.8：服务停止时从 SQLite 读累计值（速率为 0，曲线为空）。
        try
        {
            if (!_history.Exists)
            {
                return null;
            }

            var (programs, startedUtc) = _history.LoadTraffic();
            var records = programs.Select(program => new TrafficDto
            {
                Key = program.Key,
                Path = program.Path,
                Name = program.Name,
                IsPathKnown = program.IsPathKnown,
                BytesIn = program.TcpBytesIn + program.UdpBytesIn + program.OtherBytesIn,
                BytesOut = program.TcpBytesOut + program.UdpBytesOut + program.OtherBytesOut,
                TcpBytesIn = program.TcpBytesIn,
                TcpBytesOut = program.TcpBytesOut,
                UdpBytesIn = program.UdpBytesIn,
                UdpBytesOut = program.UdpBytesOut,
                PacketsIn = program.PacketsIn,
                PacketsOut = program.PacketsOut,
                RateIn = 0,
                RateOut = 0,
                Sampled = false,
                LastSeenUtc = program.LastSeenUtc,
            }).ToList();

            return new TrafficRecordsResult(
                records, startedUtc, Series: null, Status: null, FromService: false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private readonly record struct TrafficRecordsResult(
        List<TrafficDto> Records,
        DateTime? StartedUtc,
        TrafficSeriesDto? Series,
        TrafficStatusDto? Status,
        bool FromService);

    private void RebuildTrafficView()
    {
        var keyword = _trafficSearchBox.Text.Trim();

        var filtered = _trafficRecords
            .Where(record => TrafficMatches(record, keyword))
            .ToList();

        var rows = filtered
            .Select(ToTrafficRow)
            .ToList();

        IOrderedEnumerable<TrafficRow> ordered = _trafficSort switch
        {
            TrafficSortColumn.Name => Order(rows, row => row.Name, StringComparer.OrdinalIgnoreCase),
            TrafficSortColumn.Path => Order(rows, row => row.PathText, StringComparer.OrdinalIgnoreCase),
            TrafficSortColumn.Download => Order(rows, row => row.BytesIn),
            TrafficSortColumn.Upload => Order(rows, row => row.BytesOut),
            TrafficSortColumn.DownRate => Order(rows, row => row.RateIn),
            TrafficSortColumn.UpRate => Order(rows, row => row.RateOut),
            TrafficSortColumn.LastSeen => Order(rows, row => row.LastSeenUtc),
            _ => Order(rows, row => row.Total),
        };

        var list = ordered
            .ThenBy(row => row.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        // 数据没变就不重绑，避免每秒把选中/滚动冲掉。
        _trafficTable ??= new EventTable<TrafficRow>(
            _trafficGrid,
            row => $"{row.Key}/{row.BytesIn}/{row.BytesOut}/{row.RateIn}/{row.RateOut}/{row.LastSeenUtc.Ticks}",
            row => row.Key);

        _trafficTable.Bind(list);

        UpdateTrafficSortGlyphs();
        UpdateTrafficSummary(list.Count);
        UpdateTrafficButtons();
    }

    /// <summary>
    /// 按当前方向排序。数值/时间默认降序（大的、新的在前），名称/路径默认升序。
    /// </summary>
    private IOrderedEnumerable<TrafficRow> Order<TKey>(
        List<TrafficRow> rows, Func<TrafficRow, TKey> selector, IComparer<TKey>? comparer = null)
        => _trafficSortAscending
            ? rows.OrderBy(selector, comparer)
            : rows.OrderByDescending(selector, comparer);

    private TrafficRow ToTrafficRow(TrafficDto record)
    {
        var pathKnown = record.IsPathKnown && !string.IsNullOrEmpty(record.Path);
        var total = record.BytesOut > long.MaxValue - record.BytesIn
            ? long.MaxValue
            : record.BytesOut + record.BytesIn;

        var unattributed = string.Equals(
            record.Key, "unattributed", StringComparison.OrdinalIgnoreCase);

        return new TrafficRow
        {
            Key = record.Key,
            Name = unattributed
                ? Localizer.T("未归属（PID 未知）")
                : string.IsNullOrEmpty(record.Name)
                    ? Localizer.T("（未知程序）")
                    : record.Name,
            PathText = pathKnown ? record.Path! : Localizer.T("（无法获取）"),
            BytesOut = record.BytesOut,
            BytesIn = record.BytesIn,
            RateIn = record.RateIn,
            RateOut = record.RateOut,
            TcpBytesIn = record.TcpBytesIn,
            TcpBytesOut = record.TcpBytesOut,
            UdpBytesIn = record.UdpBytesIn,
            UdpBytesOut = record.UdpBytesOut,
            Total = total,
            LastSeenUtc = record.LastSeenUtc,
            Note = unattributed
                ? Localizer.T("未归属")
                : pathKnown ? string.Empty : Localizer.T("路径未知"),
        };
    }

    private static bool TrafficMatches(TrafficDto record, string keyword)
    {
        if (keyword.Length == 0)
        {
            return true;
        }

        return record.Name.Contains(keyword, StringComparison.OrdinalIgnoreCase)
               || (record.Path?.Contains(keyword, StringComparison.OrdinalIgnoreCase) ?? false);
    }

    private void OnTrafficColumnHeaderClick(object? sender, DataGridViewCellMouseEventArgs e)
    {
        if (e.ColumnIndex < 0 || e.ColumnIndex >= _trafficGrid.Columns.Count)
        {
            return;
        }

        var target = ColumnToTrafficSort(_trafficGrid.Columns[e.ColumnIndex].Name);

        if (target == TrafficSortColumn.None)
        {
            return;
        }

        if (_trafficSort == target)
        {
            _trafficSortAscending = !_trafficSortAscending;
        }
        else
        {
            _trafficSort = target;
            _trafficSortAscending = target is TrafficSortColumn.Name or TrafficSortColumn.Path;
        }

        RebuildTrafficView();
    }

    private static TrafficSortColumn ColumnToTrafficSort(string? columnName) => columnName switch
    {
        nameof(TrafficRow.Name) => TrafficSortColumn.Name,
        nameof(TrafficRow.PathText) => TrafficSortColumn.Path,
        nameof(TrafficRow.InText) => TrafficSortColumn.Download,
        nameof(TrafficRow.OutText) => TrafficSortColumn.Upload,
        nameof(TrafficRow.InRateText) => TrafficSortColumn.DownRate,
        nameof(TrafficRow.OutRateText) => TrafficSortColumn.UpRate,
        nameof(TrafficRow.TotalText) => TrafficSortColumn.Total,
        nameof(TrafficRow.LastSeenText) => TrafficSortColumn.LastSeen,
        _ => TrafficSortColumn.None,
    };

    private void UpdateTrafficSortGlyphs()
    {
        foreach (DataGridViewColumn column in _trafficGrid.Columns)
        {
            column.HeaderCell.SortGlyphDirection = SortOrder.None;
        }

        var target = _trafficSort switch
        {
            TrafficSortColumn.Name => nameof(TrafficRow.Name),
            TrafficSortColumn.Path => nameof(TrafficRow.PathText),
            TrafficSortColumn.Download => nameof(TrafficRow.InText),
            TrafficSortColumn.Upload => nameof(TrafficRow.OutText),
            TrafficSortColumn.DownRate => nameof(TrafficRow.InRateText),
            TrafficSortColumn.UpRate => nameof(TrafficRow.OutRateText),
            TrafficSortColumn.Total => nameof(TrafficRow.TotalText),
            TrafficSortColumn.LastSeen => nameof(TrafficRow.LastSeenText),
            _ => null,
        };

        if (target is not null && _trafficGrid.Columns[target] is { } targetColumn)
        {
            targetColumn.HeaderCell.SortGlyphDirection = _trafficSortAscending
                ? SortOrder.Ascending
                : SortOrder.Descending;
        }
    }

    private void UpdateTrafficSummary(int shown)
    {
        var total = _trafficRecords.Count;
        var outBytes = SumTraffic(_trafficRecords, upload: true);
        var inBytes = SumTraffic(_trafficRecords, upload: false);

        var countText = shown < total
            ? Localizer.F("显示 {0} / 共 {1} 个程序", shown, total)
            : Localizer.F("共 {0} 个程序", total);

        var parts = new List<string>
        {
            Localizer.T("精确统计（Npcap）"),
        };

        if (_trafficStatus is { } status)
        {
            parts.Add(status.Paused
                ? Localizer.T("已暂停")
                : status.Collecting
                    ? Localizer.T("采集中")
                    : Localizer.T("采集未运行"));

            if (!string.IsNullOrWhiteSpace(status.NpcapVersion))
            {
                parts.Add(Localizer.F("Npcap {0}", status.NpcapVersion!));
            }

            if (status.Pps > 0)
            {
                parts.Add(Localizer.F("{0} 包/秒", status.Pps));
            }

            if (status.Sampled)
            {
                parts.Add(Localizer.T("采样估算"));
            }

            if (!string.IsNullOrWhiteSpace(status.LastError))
            {
                parts.Add(status.LastError!);
            }

            if (status.Degraded)
            {
                parts.Add(Localizer.F(
                    "部分采集中断 {0}/{1}",
                    status.FailedAdapterCount,
                    status.AdapterCount));
            }
            else if (status.Collecting && status.AdapterCount > 0)
            {
                parts.Add(Localizer.F("网卡 {0} 张", status.AdapterCount));
            }

            if (status.Dropped > 0 || status.DropPercent > 0)
            {
                parts.Add(Localizer.F("丢包 {0:0.0}%（抓包侧）", status.DropPercent));
            }

            _toolTip.SetToolTip(_trafficSummaryLabel, BuildTrafficAdapterTooltip(status));
        }

        if (_trafficStartedUtc is { } startedUtc)
        {
            parts.Add(Localizer.F("统计自 {0}", startedUtc.ToLocalTime().ToString("HH:mm:ss")));
        }

        parts.Add(countText);
        parts.Add(Localizer.F(
            "合计 入站 {0} / 出站 {1}",
            TcpConnectionItem.FormatTrafficBytes(inBytes),
            TcpConnectionItem.FormatTrafficBytes(outBytes)));

        var text = string.Join(" · ", parts);

        if (!_trafficServiceAvailable && total > 0)
        {
            text += Localizer.T(" · 服务不可用，显示已保存数据");
        }

        _trafficSummaryLabel.Text = text;
        UpdateTrafficSpeed();
    }

    private void UpdateTrafficSpeed()
    {
        if (!_trafficServiceAvailable)
        {
            _trafficSpeedLabel.Text = "—";
            return;
        }

        if (_trafficStatus?.Paused == true)
        {
            _trafficSpeedLabel.Text = Localizer.T("已暂停");
            return;
        }

        var down = AverageRate(_trafficSeries?.BytesIn);
        var up = AverageRate(_trafficSeries?.BytesOut);
        var total = down + up;

        var text =
            $"{Localizer.T("下行")} {FormatTrafficRate(down)} · " +
            $"{Localizer.T("上行")} {FormatTrafficRate(up)} · " +
            $"{Localizer.T("总计")} {FormatTrafficRate(total)}";

        if (_trafficSeries?.Sampled == true)
        {
            text += Localizer.T("（估算）");
        }

        _trafficSpeedLabel.Text = text;
    }

    private static double AverageRate(List<long>? points)
    {
        if (points is not { Count: > 0 })
        {
            return 0;
        }

        var count = Math.Min(3, points.Count);
        long sum = 0;

        for (var i = points.Count - count; i < points.Count; i++)
        {
            sum += Math.Max(0, points[i]);
        }

        return (double)sum / count;
    }

    private static string FormatTrafficRate(double bytesPerSecond)
    {
        if (bytesPerSecond < 0)
        {
            bytesPerSecond = 0;
        }

        if (bytesPerSecond < 1024)
        {
            return $"{bytesPerSecond:0} B/s";
        }

        if (bytesPerSecond < 1024 * 1024)
        {
            return $"{bytesPerSecond / 1024:0.0} KB/s";
        }

        if (bytesPerSecond < 1024 * 1024 * 1024)
        {
            return $"{bytesPerSecond / (1024 * 1024):0.0} MB/s";
        }

        return $"{bytesPerSecond / (1024 * 1024 * 1024):0.00} GB/s";
    }

    private static string BuildTrafficAdapterTooltip(TrafficStatusDto status)
    {
        if (status.Adapters is not { Count: > 0 } adapters)
        {
            return string.Empty;
        }

        var lines = new List<string>
        {
            Localizer.T("网卡状态（每 5 秒区间）"),
        };

        foreach (var adapter in adapters)
        {
            var state = adapter.State switch
            {
                "running" => Localizer.T("采集中"),
                "failed" => Localizer.T("失败"),
                "removed" => Localizer.T("已移除"),
                "retrying" => Localizer.T("重试中"),
                "opening" => Localizer.T("打开中"),
                _ => adapter.State,
            };

            lines.Add(
                $"{adapter.DisplayName}: {state}" +
                (string.IsNullOrWhiteSpace(adapter.LastError) ? string.Empty : $"（{adapter.LastError}）") +
                $"\n  收到 {adapter.Received:N0} 包 · 丢 {adapter.Dropped:N0}" +
                $" / 网卡侧 {adapter.InterfaceDropped:N0} · {adapter.DropPercent:0.0}%");
        }

        return string.Join("\n", lines);
    }

    private static long SumTraffic(IEnumerable<TrafficDto> records, bool upload)
    {
        Int128 sum = 0;

        foreach (var record in records)
        {
            sum += upload ? record.BytesOut : record.BytesIn;
        }

        return sum > long.MaxValue ? long.MaxValue : (long)sum;
    }

    private void UpdateTrafficButtons()
    {
        var available = _trafficServiceAvailable;
        var paused = _trafficStatus?.Paused == true;

        _trafficRefreshButton.Enabled = !_trafficLoading;
        _trafficPauseButton.Enabled = available && !_trafficLoading;
        _trafficPauseButton.Text = paused
            ? Localizer.T("继续统计")
            : Localizer.T("暂停统计");
        _trafficClearButton.Enabled = !_trafficLoading
                                      && available
                                      && _trafficRecords.Count > 0;
        _trafficAdapterCombo.Enabled = available && !_trafficLoading;
    }

    private void OnTrafficAutoRefreshChanged(object? sender, EventArgs e)
    {
        // 5.9：调度器读取复选框状态；这里只负责勾选后立刻刷新一次。
        if (_trafficAutoRefreshCheckBox.Checked)
        {
            _ = RefreshTrafficAsync();
        }
    }

    private async void OnTrafficPauseClick(object? sender, EventArgs e)
    {
        var paused = _trafficStatus?.Paused != true;

        try
        {
            var response = await CallServiceAsync<TrafficView>(
                ServiceProtocol.Commands.ConfigureTraffic,
                new ServiceRequest { TrafficPaused = paused },
                Localizer.T(paused ? "暂停精确流量统计" : "继续精确流量统计"));

            if (response is null)
            {
                return;
            }

            _trafficStatus = response.Status ?? _trafficStatus;
            _trafficSeries = response.Series ?? _trafficSeries;
            _trafficRecords = response.Programs ?? _trafficRecords;
            _trafficTable?.Invalidate();

            _trafficChart.SetSeries(
                _trafficSeries?.BytesIn ?? new List<long>(),
                _trafficSeries?.BytesOut ?? new List<long>());

            RebuildTrafficView();
            UpdateTrafficSummary(_trafficGrid.Rows.Count);
        }
        catch (Exception ex)
        {
            ShowError(
                Localizer.T(paused ? "暂停精确流量统计失败" : "继续精确流量统计失败"),
                ex,
                "Failed to change precise traffic state");
        }
    }

    private sealed record TrafficAdapterChoice(
        string Label,
        bool DefaultRouteOnly,
        string? DeviceName)
    {
        public override string ToString() => Label;
    }

    private void PopulateTrafficAdapterChoices()
    {
        _trafficUpdatingAdapterCombo = true;

        try
        {
            _trafficAdapterCombo.Items.Clear();
            _trafficAdapterCombo.Items.Add(new TrafficAdapterChoice(
                Localizer.T("全部活动网卡"), DefaultRouteOnly: false, DeviceName: null));
            _trafficAdapterCombo.Items.Add(new TrafficAdapterChoice(
                Localizer.T("自动（默认路由）"), DefaultRouteOnly: true, DeviceName: null));

            try
            {
                foreach (var adapter in NetworkCaptureDevices.Enumerate()
                             .Where(adapter => !adapter.IsLoopback && adapter.IsUp)
                             .OrderBy(adapter => adapter.DisplayName))
                {
                    _trafficAdapterCombo.Items.Add(new TrafficAdapterChoice(
                        adapter.DisplayName,
                        DefaultRouteOnly: false,
                        DeviceName: NetworkCaptureDevices.DevicePath(adapter.Id)));
                }
            }
            catch (Exception)
            {
                // 枚举网卡失败时保留“全部 / 自动”两个选项。
            }

            _trafficAdapterCombo.SelectedIndex =
                _settings.TrafficCaptureDefaultRouteOnly ? 1 : 0;
        }
        finally
        {
            _trafficUpdatingAdapterCombo = false;
        }
    }

    private async void OnTrafficAdapterChanged(object? sender, EventArgs e)
    {
        if (_trafficUpdatingAdapterCombo
            || _trafficAdapterCombo.SelectedItem is not TrafficAdapterChoice choice)
        {
            return;
        }

        _settings.TrafficCaptureDefaultRouteOnly = choice.DefaultRouteOnly;
        _settings.Save();

        var response = await CallServiceAsync<TrafficView>(
            ServiceProtocol.Commands.ConfigureTraffic,
            new ServiceRequest
            {
                TrafficPaused = _trafficStatus?.Paused ?? false,
                TrafficDefaultRouteOnly = choice.DefaultRouteOnly,
                TrafficDeviceName = choice.DeviceName ?? string.Empty,
            },
            Localizer.T("切换流量统计网卡"));

        if (response is null)
        {
            PopulateTrafficAdapterChoices();
            return;
        }

        await RefreshTrafficAsync();
    }

    private async void OnTrafficClearClick(object? sender, EventArgs e)
    {
        var confirmed = ConfirmForm.Show(
            owner: DialogOwner,
            title: "清空流量统计",
            question: "确定要清空全部流量统计吗？",
            details: new[]
            {
                new KeyValuePair<string, string>(
                    "将要做的", "把所有程序的入站 / 出站累计值和速率曲线归零"),
                new KeyValuePair<string, string>(
                    "影响", "会同时删除本机保存的流量累计；规则、白名单和临时锁网都不变"),
            },
            warnings: new[]
            {
                "清空后无法恢复。",
                "不会修改任何规则或 Windows 防火墙设置。",
            },
            confirmText: "清空统计");

        if (!confirmed)
        {
            return;
        }

        try
        {
            var response = await CallServiceAsync<TrafficView>(
                ServiceProtocol.Commands.ClearTraffic,
                new ServiceRequest(),
                "清空流量统计");

            if (response is null)
            {
                return;
            }

            _trafficRecords = new List<TrafficDto>();
            _trafficSeries = response.Series;
            _trafficStatus = response.Status ?? _trafficStatus;
            _trafficStartedUtc = response.TrafficStartedUtc ?? DateTime.UtcNow;
            _trafficTable?.Invalidate();
            _trafficGrid.DataSource = new List<TrafficRow>();
            _trafficChart.SetSeries(Array.Empty<long>(), Array.Empty<long>());
            RebuildTrafficView();

            LocalLog.Operation(LocalLog.Pick(
                $"流量统计已清空：{response.Affected} 个程序",
                $"Traffic counters cleared ({response.Affected} programs)."));

            ShowTrayBalloon("流量统计已清空", "所有程序的入站 / 出站计数已归零。");
        }
        catch (Exception ex)
        {
            ShowError("清空流量统计失败", ex, "Failed to clear traffic counters");
        }
    }

    private sealed class TrafficRow
    {
        public string Key { get; init; } = string.Empty;

        public string Name { get; init; } = string.Empty;

        public string PathText { get; init; } = string.Empty;

        public long BytesOut { get; init; }

        public long BytesIn { get; init; }

        public long RateIn { get; init; }

        public long RateOut { get; init; }

        public long TcpBytesIn { get; init; }

        public long TcpBytesOut { get; init; }

        public long UdpBytesIn { get; init; }

        public long UdpBytesOut { get; init; }

        public long Total { get; init; }

        public DateTime LastSeenUtc { get; init; }

        public string Note { get; init; } = string.Empty;

        public string OutText => TcpConnectionItem.FormatTrafficBytes(BytesOut);

        public string InText => TcpConnectionItem.FormatTrafficBytes(BytesIn);

        public string InRateText => FormatRate(RateIn);

        public string OutRateText => FormatRate(RateOut);

        public string TotalText => TcpConnectionItem.FormatTrafficBytes(Total);

        public string LastSeenText => LastSeenUtc.ToLocalTime().ToString("MM-dd HH:mm:ss");

        private static string FormatRate(long bytesPerSecond)
            => bytesPerSecond <= 0
                ? "—"
                : TcpConnectionItem.FormatTrafficBytes(bytesPerSecond) + "/s";
    }
}
