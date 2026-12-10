using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Localization;
using System.Text;
using System.Text.Json;

namespace WinAppGuard.Forms;

/// <summary>
/// 6.6.0：事件链页。只展示本机证据链；节点、边和处置都走服务协议。
/// </summary>
public sealed partial class MainForm
{
    private const int IncidentRefreshIntervalMs = 3000;

    private static string Pick(string zh, string en)
        => Localizer.IsEnglish ? en : zh;

    private TabPage _tabIncidents = null!;
    private Label _incidentStatusLabel = null!;
    private CheckBox _incidentAutoRefreshCheckBox = null!;
    private CheckBox _incidentScriptCheckBox = null!;
    private CheckBox _incidentLolbinCheckBox = null!;
    private CheckBox _incidentBlockCheckBox = null!;
    private ComboBox _incidentStatusFilter = null!;
    private ComboBox _incidentStoryFilter = null!;
    private ComboBox _incidentConfidenceFilter = null!;
    private DataGridViewBuffered _incidentGrid = null!;
    private DataGridViewBuffered _incidentNodeGrid = null!;
    private TreeView _incidentTree = null!;
    private TextBox _incidentNodeDetail = null!;
    private Button _incidentRefreshButton = null!;
    private Button _incidentFalsePositiveButton = null!;
    private Button _incidentBlockButton = null!;
    private Button _incidentAllowButton = null!;
    private Button _incidentTempBlockButton = null!;
    private Button _incidentExportButton = null!;
    private bool _incidentLoading;
    private bool _incidentDetailLoading;
    private bool _incidentUpdatingSettings;
    private bool _incidentNotifyInitialized;
    private long _lastIncidentNotifyId;
    private IncidentDto? _incidentDetail;
    private List<IncidentDto> _incidentAll = new();
    private System.Windows.Forms.Timer? _incidentNotifyTimer;
    private bool _incidentNotifyChecking;

    private void InitializeIncidentsPage()
    {
        _tabIncidents = new TabPage
        {
            Name = "_tabIncidents",
            Text = Localizer.T("事件链"),
            Padding = new Padding(9),
            UseVisualStyleBackColor = true,
        };

        var top = new Panel
        {
            Dock = DockStyle.Top,
            Height = 210,
            Padding = new Padding(0, 4, 0, 0),
        };

        _incidentStatusLabel = new Label
        {
            Dock = DockStyle.Top,
            Height = 34,
            AutoEllipsis = true,
            Text = Localizer.T("事件链：正在读取服务状态…"),
        };

        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 164,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            Padding = new Padding(0, 4, 0, 0),
        };

        _incidentRefreshButton = new Button { Text = Localizer.T("刷新"), Width = 78 };
        _incidentRefreshButton.Click += (_, _) => _ = RefreshIncidentsAsync();

        _incidentAutoRefreshCheckBox = new CheckBox
        {
            AutoSize = true,
            Text = Localizer.T("每 3 秒自动刷新"),
            Checked = true,
            Margin = new Padding(8, 8, 18, 0),
        };

        _incidentScriptCheckBox = new CheckBox
        {
            AutoSize = true,
            Text = Localizer.T("脚本投递"),
            Checked = true,
            Margin = new Padding(0, 8, 12, 0),
        };
        _incidentScriptCheckBox.CheckedChanged += OnIncidentStorySettingChanged;

        _incidentLolbinCheckBox = new CheckBox
        {
            AutoSize = true,
            Text = Localizer.T("LOLBin C2"),
            Checked = true,
            Margin = new Padding(0, 8, 12, 0),
        };
        _incidentLolbinCheckBox.CheckedChanged += OnIncidentStorySettingChanged;

        _incidentBlockCheckBox = new CheckBox
        {
            AutoSize = true,
            Text = Localizer.T("阻止规避"),
            Checked = true,
            Margin = new Padding(0, 8, 18, 0),
        };
        _incidentBlockCheckBox.CheckedChanged += OnIncidentStorySettingChanged;

        _incidentStatusFilter = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 100,
            Margin = new Padding(0, 6, 8, 0),
        };
        _incidentStatusFilter.Items.AddRange(new object[]
        {
            Pick("全部状态", "All status"),
            "Active",
            "Resolved",
            "Dismissed",
        });
        _incidentStatusFilter.SelectedIndex = 0;
        _incidentStatusFilter.SelectedIndexChanged += (_, _) => ApplyIncidentFilter(GetSelectedIncidentId());

        _incidentStoryFilter = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 118,
            Margin = new Padding(0, 6, 8, 0),
        };
        _incidentStoryFilter.Items.AddRange(new object[]
        {
            Pick("全部类型", "All stories"),
            "script_delivery",
            "lolbin_c2",
            "block_evasion",
        });
        _incidentStoryFilter.SelectedIndex = 0;
        _incidentStoryFilter.SelectedIndexChanged += (_, _) => ApplyIncidentFilter(GetSelectedIncidentId());

        _incidentConfidenceFilter = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 100,
            Margin = new Padding(0, 6, 14, 0),
        };
        _incidentConfidenceFilter.Items.AddRange(new object[]
        {
            Pick("全部置信度", "All confidence"),
            "≥60",
            "≥80",
        });
        _incidentConfidenceFilter.SelectedIndex = 0;
        _incidentConfidenceFilter.SelectedIndexChanged += (_, _) => ApplyIncidentFilter(GetSelectedIncidentId());

        _incidentFalsePositiveButton = new Button
        {
            Text = Localizer.T("标记误报"),
            Width = 96,
            Enabled = false,
        };
        _incidentFalsePositiveButton.Click += OnIncidentFalsePositiveClick;

        _incidentBlockButton = new Button
        {
            Text = Localizer.T("拦截程序…"),
            Width = 102,
            Enabled = false,
        };
        _incidentBlockButton.Click += OnIncidentBlockClick;

        _incidentAllowButton = new Button
        {
            Text = Localizer.T("加入信任"),
            Width = 92,
            Enabled = false,
        };
        _incidentAllowButton.Click += OnIncidentAllowClick;

        _incidentTempBlockButton = new Button
        {
            Text = Localizer.T("临时阻断连接"),
            Width = 112,
            Enabled = false,
        };
        _incidentTempBlockButton.Click += OnIncidentTempBlockClick;

        _incidentExportButton = new Button
        {
            Text = Localizer.T("导出证据…"),
            Width = 100,
            Enabled = false,
        };
        _incidentExportButton.Click += OnIncidentExportClick;

        actions.Controls.Add(_incidentRefreshButton);
        actions.Controls.Add(_incidentAutoRefreshCheckBox);
        actions.Controls.Add(_incidentScriptCheckBox);
        actions.Controls.Add(_incidentLolbinCheckBox);
        actions.Controls.Add(_incidentBlockCheckBox);
        actions.Controls.Add(_incidentStatusFilter);
        actions.Controls.Add(_incidentStoryFilter);
        actions.Controls.Add(_incidentConfidenceFilter);
        actions.Controls.Add(_incidentFalsePositiveButton);
        actions.Controls.Add(_incidentBlockButton);
        actions.Controls.Add(_incidentAllowButton);
        actions.Controls.Add(_incidentTempBlockButton);
        actions.Controls.Add(_incidentExportButton);

        top.Controls.Add(actions);
        top.Controls.Add(_incidentStatusLabel);

        var outer = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Vertical,
        };

        _incidentGrid = new DataGridViewBuffered
        {
            Dock = DockStyle.Fill,
            AutoGenerateColumns = false,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            ReadOnly = true,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            RowHeadersVisible = false,
            BackgroundColor = SystemColors.Window,
            BorderStyle = BorderStyle.FixedSingle,
        };
        _incidentGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = "ID",
            DataPropertyName = nameof(IncidentDto.Id),
            Width = 52,
        });
        _incidentGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("时间"),
            DataPropertyName = nameof(IncidentDto.LastUtc),
            Width = 128,
            DefaultCellStyle = new DataGridViewCellStyle { Format = "MM-dd HH:mm:ss" },
        });
        _incidentGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("类型"),
            DataPropertyName = nameof(IncidentDto.Story),
            Width = 104,
        });
        _incidentGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("置信度"),
            DataPropertyName = nameof(IncidentDto.Confidence),
            Width = 66,
        });
        _incidentGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("状态"),
            DataPropertyName = nameof(IncidentDto.Status),
            Width = 76,
        });
        _incidentGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("标题"),
            DataPropertyName = nameof(IncidentDto.Title),
            AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill,
        });
        _incidentGrid.SelectionChanged += OnIncidentSelectionChanged;
        _incidentGrid.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex == 1 && e.Value is DateTime utc)
            {
                e.Value = utc.ToLocalTime();
                e.FormattingApplied = true;
            }
        };

        var right = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal,
        };

        _incidentNodeGrid = new DataGridViewBuffered
        {
            Dock = DockStyle.Fill,
            AutoGenerateColumns = false,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            ReadOnly = true,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            RowHeadersVisible = false,
            BackgroundColor = SystemColors.Window,
            BorderStyle = BorderStyle.FixedSingle,
        };
        _incidentNodeGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("类型"),
            DataPropertyName = nameof(IncidentNodeDto.Kind),
            Width = 86,
        });
        _incidentNodeGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("时间"),
            DataPropertyName = nameof(IncidentNodeDto.ObservedUtc),
            Width = 136,
            DefaultCellStyle = new DataGridViewCellStyle { Format = "HH:mm:ss.fff" },
        });
        _incidentNodeGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("程序 / 路径"),
            DataPropertyName = nameof(IncidentNodeDto.ExePath),
            Width = 230,
        });
        _incidentNodeGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.T("远端"),
            DataPropertyName = nameof(IncidentNodeDto.Remote),
            Width = 150,
        });
        _incidentNodeGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = "PID",
            DataPropertyName = nameof(IncidentNodeDto.Pid),
            Width = 58,
        });
        _incidentNodeGrid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = "置信度",
            DataPropertyName = nameof(IncidentNodeDto.Confidence),
            Width = 66,
        });
        _incidentNodeGrid.SelectionChanged += (_, _) => UpdateIncidentNodeDetail();
        _incidentNodeGrid.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex == 1 && e.Value is DateTime utc)
            {
                e.Value = utc.ToLocalTime();
                e.FormattingApplied = true;
            }
        };

        _incidentNodeDetail = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            WordWrap = true,
            BackColor = SystemColors.Window,
            Font = new Font(FontFamily.GenericMonospace, 9f),
        };

        _incidentTree = new TreeView
        {
            Dock = DockStyle.Fill,
            HideSelection = false,
            FullRowSelect = true,
            ShowLines = true,
            ShowNodeToolTips = true,
            BorderStyle = BorderStyle.FixedSingle,
        };
        _incidentTree.AfterSelect += (_, e) =>
        {
            if (e.Node?.Tag is IncidentNodeDto node)
            {
                _incidentNodeDetail.Text = FormatNodeDetail(node);
                _incidentTempBlockButton.Enabled =
                    !string.IsNullOrWhiteSpace(node.Remote) && node.RemotePort > 0;
            }
        };

        var rightTabs = new TabControl
        {
            Dock = DockStyle.Fill,
        };
        var timelineTab = new TabPage(Pick("时间线", "Timeline"));
        timelineTab.Controls.Add(_incidentNodeGrid);
        var treeTab = new TabPage(Pick("进程树", "Process tree"));
        treeTab.Controls.Add(_incidentTree);
        rightTabs.TabPages.Add(timelineTab);
        rightTabs.TabPages.Add(treeTab);

        right.Panel1.Controls.Add(rightTabs);
        right.Panel2.Controls.Add(_incidentNodeDetail);

        outer.Panel1.Controls.Add(_incidentGrid);
        outer.Panel2.Controls.Add(right);

        _tabIncidents.Controls.Add(outer);
        _tabIncidents.Controls.Add(top);
        _tabControl.TabPages.Add(_tabIncidents);
        _tabControl.SelectedIndexChanged += (_, _) =>
        {
            if (_tabControl.SelectedTab == _tabIncidents && !_incidentLoading)
            {
                _ = RefreshIncidentsAsync();
            }
        };

        _incidentNotifyTimer = new System.Windows.Forms.Timer
        {
            Interval = 10_000,
        };
        _incidentNotifyTimer.Tick += OnIncidentNotifyTick;
        _incidentNotifyTimer.Start();
        Disposed += (_, _) =>
        {
            _incidentNotifyTimer?.Stop();
            _incidentNotifyTimer?.Dispose();
            _incidentNotifyTimer = null;
            ToastService.Activated -= OnToastActivated;
        };
    }

    private async void OnIncidentNotifyTick(object? sender, EventArgs e)
    {
        if (_incidentNotifyChecking
            || SuppressBackgroundServices
            || IsDisposed
            || Disposing
            || _tabControl.SelectedTab == _tabIncidents)
        {
            return;
        }

        _incidentNotifyChecking = true;

        try
        {
            var view = await Task.Run(() =>
            {
                try
                {
                    return Gateway.TryQuery(
                        new ServiceRequest { Command = ServiceProtocol.Commands.QueryIncidents },
                        TimeSpan.FromSeconds(2),
                        out _);
                }
                catch (Exception)
                {
                    return null;
                }
            });

            if (view?.Incidents is { } incidents && !IsDisposed && !Disposing)
            {
                MaybeNotifyIncident(incidents);
            }
        }
        finally
        {
            _incidentNotifyChecking = false;
        }
    }

    private void ApplyIncidentFilter(long? selectedId = null)
    {
        var status = _incidentStatusFilter.SelectedIndex switch
        {
            1 => "active",
            2 => "resolved",
            3 => "dismissed",
            _ => null,
        };

        var story = _incidentStoryFilter.SelectedIndex switch
        {
            1 => "script_delivery",
            2 => "lolbin_c2",
            3 => "block_evasion",
            _ => null,
        };

        var minConfidence = _incidentConfidenceFilter.SelectedIndex switch
        {
            1 => 60,
            2 => 80,
            _ => 0,
        };

        var filtered = _incidentAll
            .Where(item => status is null || string.Equals(item.Status, status, StringComparison.OrdinalIgnoreCase))
            .Where(item => story is null || string.Equals(item.Story, story, StringComparison.OrdinalIgnoreCase))
            .Where(item => item.Confidence >= minConfidence)
            .ToList();

        _incidentGrid.DataSource = filtered;

        if (filtered.Count == 0)
        {
            _incidentDetail = null;
            _incidentNodeGrid.DataSource = null;
            _incidentNodeDetail.Text = string.Empty;
            UpdateIncidentButtons();
            return;
        }

        if (selectedId is { } id)
        {
            SelectIncidentRow(id);
        }

        if (_incidentGrid.Rows.Count > 0 && GetSelectedIncidentId() is null)
        {
            _incidentGrid.Rows[0].Selected = true;

            if (_incidentGrid.Rows[0].Cells.Count > 0)
            {
                _incidentGrid.CurrentCell = _incidentGrid.Rows[0].Cells[0];
            }
        }
    }

    private async Task RefreshIncidentsAsync()
    {
        if (_incidentLoading || SuppressBackgroundServices || IsDisposed || Disposing)
        {
            return;
        }

        _incidentLoading = true;

        try
        {
            var view = await Task.Run(() =>
            {
                try
                {
                    return Gateway.TryQuery(
                        new ServiceRequest { Command = ServiceProtocol.Commands.QueryIncidents },
                        TimeSpan.FromSeconds(2),
                        out _);
                }
                catch (Exception ex)
                {
                    LocalLog.Warning(Pick(
                        "读取事件链失败。",
                        "Failed to query incidents."), ex);
                    return null;
                }
            });

            if (IsDisposed || Disposing)
            {
                return;
            }

            if (view is null)
            {
                _incidentStatusLabel.Text = Localizer.T("事件链：防护服务未连接。");
                return;
            }

            var incidents = view.Incidents ?? new List<IncidentDto>();
            var selectedId = GetSelectedIncidentId();
            _incidentAll = incidents;
            ApplyIncidentFilter(selectedId);

            _incidentStatusLabel.Text = FormatIncidentStatus(view.IncidentStatus, incidents.Count);
            ApplyIncidentSettings(view.IncidentSettings);
            MaybeNotifyIncident(incidents);
            UpdateIncidentButtons();
        }
        finally
        {
            _incidentLoading = false;
        }

        var selected = GetSelectedIncident();

        if (selected is not null)
        {
            ApplyIncidentDetail(selected);
            _ = RefreshIncidentDetailAsync(selected.Id);
        }
    }

    private void MaybeNotifyIncident(IReadOnlyList<IncidentDto> incidents)
    {
        if (SuppressBackgroundServices || incidents.Count == 0)
        {
            return;
        }

        var newest = incidents
            .Where(item => item.Status == "active" && item.Confidence >= 80)
            .OrderByDescending(item => item.Id)
            .FirstOrDefault();

        if (newest is null)
        {
            return;
        }

        if (!_incidentNotifyInitialized)
        {
            _lastIncidentNotifyId = incidents.Max(item => item.Id);
            _incidentNotifyInitialized = true;
            return;
        }

        if (newest.Id <= _lastIncidentNotifyId)
        {
            return;
        }

        _lastIncidentNotifyId = newest.Id;

        var body = $"{newest.Story} · 置信度 {newest.Confidence} · {newest.Title}";

        if (!ToastService.TryShowIncident(newest.Id, newest.Title, body) && _trayIcon.Visible)
        {
            _trayIcon.ShowBalloonTip(
                5000,
                Pick("新事件链", "New incident"),
                body,
                ToolTipIcon.Warning);
        }
    }

    private void OnToastActivated(ToastActivation activation)
    {
        if (IsDisposed || Disposing)
        {
            return;
        }

        if (InvokeRequired)
        {
            ToastService.TakePending();
            BeginInvoke(new Action(() => HandleToastActivation(activation)));
            return;
        }

        ToastService.TakePending();
        HandleToastActivation(activation);
    }

    private void HandleToastActivation(ToastActivation activation)
    {
        if (IsDisposed || Disposing)
        {
            return;
        }

        if (activation.Action is "incident_view" or "incident_false_positive")
        {
            ShowMainWindow();
            _ = OpenIncidentFromToastAsync(
                activation.IncidentId,
                activation.Action == "incident_false_positive");
        }
    }

    private async Task OpenIncidentFromToastAsync(long? incidentId, bool markFalsePositive)
    {
        _tabControl.SelectedTab = _tabIncidents;
        await RefreshIncidentsAsync();

        if (incidentId is not { } id || IsDisposed || Disposing)
        {
            return;
        }

        SelectIncidentRow(id);
        OnIncidentSelectionChanged(null, EventArgs.Empty);

        if (markFalsePositive)
        {
            await MarkIncidentFalsePositiveAsync(id);
        }
    }

    private async Task MarkIncidentFalsePositiveAsync(long incidentId)
    {
        var incident = _incidentAll.FirstOrDefault(item => item.Id == incidentId);

        if (incident is null)
        {
            return;
        }

        if (MessageBox.Show(
                this,
                Pick(
                    $"把事件链 #{incident.Id} 标记为误报？\n\n同一根进程 10 分钟内的同类链不再生成。",
                    $"Mark incident #{incident.Id} as a false positive?\n\nThe same story for this root process will be suppressed for 10 minutes."),
                AppConstants.AppName,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        var response = await CallServiceAsync<QueryView>(
            ServiceProtocol.Commands.IncidentVerdict,
            new ServiceRequest
            {
                IncidentId = incident.Id,
                IncidentVerdict = "false_positive",
                IncidentVerdictReason = "user marked false positive from toast",
            },
            Pick("标记误报", "Mark false positive"));

        if (response is not null)
        {
            await RefreshIncidentsAsync();
        }
    }

    private static string FormatIncidentStatus(IncidentStatusDto? status, int total)    {
        if (status is null)
        {
            return Pick(
                $"事件链：共 {total} 条，服务未返回引擎状态。",
                $"Incidents: {total}, engine status unavailable.");
        }

        return Pick(
            $"事件链：活跃 {status.ActiveIncidents}，共 {total}；" +
            $"候选进程 {status.Candidates}，未归因 {status.Unattributed}，" +
            $"Pending {status.Pending}（丢弃 {status.PendingDropped}），" +
            $"触发 {status.StoryFires}，队列 {status.BusQueueDepth}，总线丢弃 {status.BusDropped}",
            $"Incidents: active {status.ActiveIncidents}, total {total}; " +
            $"candidates {status.Candidates}, unattributed {status.Unattributed}, " +
            $"pending {status.Pending} (dropped {status.PendingDropped}), " +
            $"fired {status.StoryFires}, queue {status.BusQueueDepth}, bus dropped {status.BusDropped}");
    }

    private void OnIncidentSelectionChanged(object? sender, EventArgs e)
    {
        if (_incidentDetailLoading || _incidentLoading)
        {
            return;
        }

        var incident = GetSelectedIncident();

        if (incident is null)
        {
            _incidentDetail = null;
            _incidentNodeGrid.DataSource = null;
            _incidentNodeDetail.Text = string.Empty;
            UpdateIncidentButtons();
            return;
        }

        ApplyIncidentDetail(incident);
        _ = RefreshIncidentDetailAsync(incident.Id);
    }

    private async Task RefreshIncidentDetailAsync(long incidentId)
    {
        if (_incidentDetailLoading || IsDisposed || Disposing)
        {
            return;
        }

        _incidentDetailLoading = true;

        try
        {
            var view = await Task.Run(() =>
            {
                try
                {
                    return Gateway.TryQuery(
                        new ServiceRequest
                        {
                            Command = ServiceProtocol.Commands.QueryIncident,
                            IncidentId = incidentId,
                        },
                        TimeSpan.FromSeconds(2),
                        out _);
                }
                catch (Exception)
                {
                    return null;
                }
            });

            if (IsDisposed || Disposing || view?.Incident is not { } detail)
            {
                return;
            }

            if (GetSelectedIncidentId() == incidentId)
            {
                ApplyIncidentDetail(detail);
            }
        }
        finally
        {
            _incidentDetailLoading = false;
        }
    }

    private void ApplyIncidentDetail(IncidentDto incident)
    {
        _incidentDetail = incident;
        _incidentNodeGrid.DataSource = incident.Nodes
            .OrderBy(node => node.ObservedUtc)
            .ToList();
        BuildIncidentTree(incident);
        _incidentNodeDetail.Text = FormatIncidentDetail(incident);
        UpdateIncidentButtons();
    }

    private void BuildIncidentTree(IncidentDto incident)
    {
        _incidentTree.BeginUpdate();

        try
        {
            _incidentTree.Nodes.Clear();

            if (incident.Nodes.Count == 0)
            {
                return;
            }

            var byId = incident.Nodes.ToDictionary(node => node.Id);
            var children = new Dictionary<long, List<long>>();

            foreach (var edge in incident.Edges)
            {
                if (!children.TryGetValue(edge.FromNodeId, out var list))
                {
                    list = new List<long>();
                    children[edge.FromNodeId] = list;
                }

                list.Add(edge.ToNodeId);
            }

            var root = incident.Nodes.FirstOrDefault(node =>
                node.Id == incident.Nodes
                    .Where(item => item.Kind == "process")
                    .OrderBy(item => item.ObservedUtc)
                    .Select(item => item.Id)
                    .FirstOrDefault())
                ?? incident.Nodes.OrderBy(node => node.ObservedUtc).First();

            var visited = new HashSet<long>();
            AddTreeNode(_incidentTree.Nodes, root, byId, children, visited, incident);

            var remaining = incident.Nodes.Where(node => !visited.Contains(node.Id)).ToList();

            if (remaining.Count > 0)
            {
                var other = _incidentTree.Nodes.Add(Pick("其他证据", "Other evidence"));

                foreach (var node in remaining)
                {
                    AddTreeNode(other.Nodes, node, byId, children, visited, incident);
                }
            }

            if (_incidentTree.Nodes.Count > 0)
            {
                _incidentTree.SelectedNode = _incidentTree.Nodes[0];
            }
        }
        finally
        {
            _incidentTree.EndUpdate();
        }
    }

    private static void AddTreeNode(
        TreeNodeCollection target,
        IncidentNodeDto node,
        IReadOnlyDictionary<long, IncidentNodeDto> byId,
        IReadOnlyDictionary<long, List<long>> children,
        HashSet<long> visited,
        IncidentDto incident)
    {
        if (!visited.Add(node.Id))
        {
            return;
        }

        var treeNode = target.Add(NodeLabel(node));
        treeNode.Tag = node;
        treeNode.ToolTipText = NodeLabel(node) + "\n" + (node.ExePath ?? node.Remote ?? node.Domain ?? string.Empty);

        if (!children.TryGetValue(node.Id, out var childIds))
        {
            return;
        }

        foreach (var childId in childIds)
        {
            if (byId.TryGetValue(childId, out var child))
            {
                AddTreeNode(treeNode.Nodes, child, byId, children, visited, incident);
            }
        }
    }

    private static string NodeLabel(IncidentNodeDto node)
    {
        var subject = node.Kind switch
        {
            "process" => Path.GetFileName(node.ExePath ?? string.Empty),
            "connection" => $"{node.Remote}:{node.RemotePort}",
            "dns" => node.Domain ?? "dns",
            "alert" => node.SignatureId ?? "alert",
            _ => node.Kind,
        };

        return $"{node.Kind}: {subject}  ({node.Confidence})";
    }

    private static string FormatNodeDetail(IncidentNodeDto node)
        =>
            $"Kind: {node.Kind}\n" +
            $"Observed: {node.ObservedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss.fff}\n" +
            $"Source: {node.Source}\n" +
            $"Exe: {node.ExePath ?? "(none)"}\n" +
            $"PID: {node.Pid} @ {node.ProcessStartUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n" +
            $"Parent: {node.ParentPid} @ {node.ParentStartUtc?.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n" +
            $"Remote: {node.Remote ?? "(none)"}:{node.RemotePort}\n" +
            $"Protocol: {node.Protocol ?? "(none)"}\n" +
            $"Domain: {node.Domain ?? "(none)"}\n" +
            $"Signature: {node.SignatureId ?? "(none)"}\n" +
            $"Category: {node.Category ?? "(none)"}\n" +
            $"Lolbin: {node.LolbinRule ?? "(none)"}\n" +
            $"Attribution: {(node.AttributionExact ? "exact" : "uncertain")}\n" +
            $"Confidence: {node.Confidence}\n" +
            $"Verdict: {node.Verdict}\n";

    private static string FormatIncidentDetail(IncidentDto incident)
    {
        var root = incident.Nodes.FirstOrDefault(node => node.Kind == "process");

        return
            $"ID: {incident.Id}\n" +
            $"Story: {incident.Story}\n" +
            $"Status: {incident.Status}\n" +
            $"Confidence: {incident.Confidence}\n" +
            $"Root: PID {incident.RootPid} @ {incident.RootStartUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n" +
            $"First: {incident.FirstUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n" +
            $"Last: {incident.LastUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n" +
            $"Root path: {root?.ExePath ?? "(unknown)"}\n" +
            (string.IsNullOrWhiteSpace(incident.DismissReason)
                ? string.Empty
                : $"Reason: {incident.DismissReason}\n") +
            (incident.Truncated ? "Truncated: true\n" : string.Empty);
    }

    private void UpdateIncidentNodeDetail()
    {
        if (_incidentNodeGrid.CurrentRow?.DataBoundItem is not IncidentNodeDto node)
        {
            return;
        }

        _incidentNodeDetail.Text = FormatNodeDetail(node);
        _incidentTempBlockButton.Enabled =
            !string.IsNullOrWhiteSpace(node.Remote) && node.RemotePort > 0;
    }

    private void UpdateIncidentButtons()
    {
        var incident = GetSelectedIncident();
        var root = GetRootNode(incident);

        _incidentFalsePositiveButton.Enabled = incident is not null;
        _incidentBlockButton.Enabled = root is not null;
        _incidentAllowButton.Enabled = root is not null;
        _incidentExportButton.Enabled = incident is not null;
        _incidentTempBlockButton.Enabled = _incidentNodeGrid.CurrentRow?.DataBoundItem
            is IncidentNodeDto { Remote: { Length: > 0 }, RemotePort: > 0 };
    }

    private static IncidentNodeDto? GetRootNode(IncidentDto? incident)
        => incident?.Nodes.FirstOrDefault(node =>
            node.Kind == "process"
            && node.Pid == incident.RootPid
            && node.ProcessStartUtc == incident.RootStartUtc
            && !string.IsNullOrWhiteSpace(node.ExePath));

    private IncidentDto? GetSelectedIncident()
        => _incidentGrid.CurrentRow?.DataBoundItem as IncidentDto;

    private long? GetSelectedIncidentId() => GetSelectedIncident()?.Id;

    private void SelectIncidentRow(long id)
    {
        foreach (DataGridViewRow row in _incidentGrid.Rows)
        {
            if (row.DataBoundItem is IncidentDto incident && incident.Id == id)
            {
                row.Selected = true;

                if (row.Cells.Count > 0)
                {
                    _incidentGrid.CurrentCell = row.Cells[0];
                }

                return;
            }
        }
    }

    private IncidentNodeDto? GetSelectedRootNode() => GetRootNode(GetSelectedIncident());

    private void ApplyIncidentSettings(IncidentSettingsDto? settings)
    {
        if (settings is null)
        {
            return;
        }

        _incidentUpdatingSettings = true;

        try
        {
            _incidentScriptCheckBox.Checked = settings.ScriptDeliveryEnabled;
            _incidentLolbinCheckBox.Checked = settings.LolbinC2Enabled;
            _incidentBlockCheckBox.Checked = settings.BlockEvasionEnabled;
        }
        finally
        {
            _incidentUpdatingSettings = false;
        }
    }

    private async void OnIncidentStorySettingChanged(object? sender, EventArgs e)
    {
        if (_incidentUpdatingSettings)
        {
            return;
        }

        var settings = new IncidentSettingsDto
        {
            ScriptDeliveryEnabled = _incidentScriptCheckBox.Checked,
            LolbinC2Enabled = _incidentLolbinCheckBox.Checked,
            BlockEvasionEnabled = _incidentBlockCheckBox.Checked,
        };

        var response = await CallServiceAsync<QueryView>(
            ServiceProtocol.Commands.IncidentConfigure,
            new ServiceRequest { IncidentSettings = settings },
            Pick("保存事件链设置", "Save incident settings"));

        if (response is null)
        {
            await RefreshIncidentsAsync();
            return;
        }

        ApplyIncidentSettings(response.IncidentSettings);
    }

    private async void OnIncidentFalsePositiveClick(object? sender, EventArgs e)
    {
        var incident = GetSelectedIncident();

        if (incident is null)
        {
            return;
        }

        if (MessageBox.Show(
                this,
                Pick(
                    $"把事件链 #{incident.Id} 标记为误报？\n\n同一根进程 10 分钟内的同类链不再生成。",
                    $"Mark incident #{incident.Id} as a false positive?\n\nThe same story for this root process will be suppressed for 10 minutes."),
                AppConstants.AppName,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        var response = await CallServiceAsync<QueryView>(
            ServiceProtocol.Commands.IncidentVerdict,
            new ServiceRequest
            {
                IncidentId = incident.Id,
                IncidentVerdict = "false_positive",
                IncidentVerdictReason = "user marked false positive",
            },
            Pick("标记误报", "Mark false positive"));

        if (response is not null)
        {
            await RefreshIncidentsAsync();
        }
    }

    private void OnIncidentBlockClick(object? sender, EventArgs e)
    {
        var root = GetSelectedRootNode();

        if (root?.ExePath is not { Length: > 0 } path)
        {
            return;
        }

        BlockProgramWithConfirmation(path, Path.GetFileName(path), 1);
    }

    private async void OnIncidentAllowClick(object? sender, EventArgs e)
    {
        var root = GetSelectedRootNode();

        if (root?.ExePath is not { Length: > 0 } path)
        {
            return;
        }

        if (await ConfirmAndAllowProgram(path, Path.GetFileName(path)))
        {
            await RefreshIncidentsAsync();
        }
    }

    private async void OnIncidentTempBlockClick(object? sender, EventArgs e)
    {
        if (_incidentNodeGrid.CurrentRow?.DataBoundItem is not IncidentNodeDto node
            || string.IsNullOrWhiteSpace(node.Remote)
            || node.RemotePort <= 0)
        {
            return;
        }

        var target = $"{node.Remote}:{node.RemotePort}";

        if (MessageBox.Show(
                this,
                Pick(
                    $"临时阻断 {target} 30 分钟？",
                    $"Temporarily block {target} for 30 minutes?"),
                AppConstants.AppName,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        var response = await CallServiceAsync<QueryView>(
            ServiceProtocol.Commands.NetworkDetectionBlock,
            new ServiceRequest
            {
                NetworkBlockKind = "ip-port",
                NetworkBlockTarget = target,
                NetworkBlockMinutes = 30,
            },
            Pick("临时阻断", "Temporary block"));

        if (response is not null)
        {
            await RefreshIncidentsAsync();
        }
    }

    private void OnIncidentExportClick(object? sender, EventArgs e)
    {
        var incident = _incidentDetail ?? GetSelectedIncident();

        if (incident is null)
        {
            return;
        }

        using var dialog = new SaveFileDialog
        {
            Title = Pick("导出事件链证据", "Export incident evidence"),
            Filter = Pick(
                "JSON 文件 (*.json)|*.json|Markdown 文件 (*.md)|*.md",
                "JSON file (*.json)|*.json|Markdown file (*.md)|*.md"),
            FileName = $"incident-{incident.Id}.json",
            AddExtension = true,
            OverwritePrompt = true,
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            var markdown = dialog.FileName.EndsWith(".md", StringComparison.OrdinalIgnoreCase);
            var content = markdown
                ? BuildIncidentMarkdown(incident)
                : JsonSerializer.Serialize(incident, new JsonSerializerOptions
                {
                    WriteIndented = true,
                });

            File.WriteAllText(
                dialog.FileName,
                content,
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            LocalLog.Operation(Pick(
                $"事件链证据已导出：{dialog.FileName}",
                $"Incident evidence exported: {dialog.FileName}"));
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                Pick($"导出失败：{ex.Message}", $"Export failed: {ex.Message}"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
    }

    private static string BuildIncidentMarkdown(IncidentDto incident)
    {
        var builder = new StringBuilder();
        builder.AppendLine($"# Incident {incident.Id}");
        builder.AppendLine();
        builder.AppendLine($"- Story: `{incident.Story}`");
        builder.AppendLine($"- Status: `{incident.Status}`");
        builder.AppendLine($"- Confidence: {incident.Confidence}");
        builder.AppendLine($"- Root PID: {incident.RootPid}");
        builder.AppendLine($"- Root start: {incident.RootStartUtc:O}");
        builder.AppendLine($"- First: {incident.FirstUtc:O}");
        builder.AppendLine($"- Last: {incident.LastUtc:O}");
        builder.AppendLine($"- Truncated: {incident.Truncated}");
        builder.AppendLine();
        builder.AppendLine("## Nodes");
        builder.AppendLine();
        builder.AppendLine("| Id | Kind | Time (UTC) | PID | Process | Remote | Domain | Confidence | Uncertain |");
        builder.AppendLine("|---:|---|---|---:|---|---|---|---:|---|");

        foreach (var node in incident.Nodes)
        {
            builder.AppendLine(
                $"| {node.Id} | {node.Kind} | {node.ObservedUtc:O} | {node.Pid} | " +
                $"{Escape(node.ExePath)} | {Escape(node.Remote)}:{node.RemotePort} | " +
                $"{Escape(node.Domain)} | {node.Confidence} | {node.Uncertain} |");
        }

        builder.AppendLine();
        builder.AppendLine("## Edges");
        builder.AppendLine();
        builder.AppendLine("| From | To | Relation | Evidence | Weight | Uncertain |");
        builder.AppendLine("|---:|---:|---|---|---:|---|");

        foreach (var edge in incident.Edges)
        {
            builder.AppendLine(
                $"| {edge.FromNodeId} | {edge.ToNodeId} | {edge.Relation} | " +
                $"{Escape(edge.EvidenceText)} | {edge.Weight} | {edge.Uncertain} |");
        }

        return builder.ToString();
    }

    private static string Escape(string? value)
        => (value ?? string.Empty).Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
}
