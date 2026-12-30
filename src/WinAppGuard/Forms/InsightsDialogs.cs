using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

internal sealed class DiagnosisDialog : Form
{
    public DiagnosisDialog(DiagnosisReportDto report)
    {
        var title = Localizer.IsEnglish ? "Connectivity diagnosis" : "联网诊断";
        Text = $"{AppConstants.AppName} — {title}";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(760, 540);
        MinimumSize = new Size(600, 420);
        ShowInTaskbar = false;
        MinimizeBox = false;
        AutoScaleMode = AutoScaleMode.Font;

        var body = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BorderStyle = BorderStyle.None,
            BackColor = ThemePalette.IsDark ? ThemePalette.PageBackground : SystemColors.Window,
            ForeColor = ThemePalette.IsDark ? Color.WhiteSmoke : SystemColors.WindowText,
            Font = new Font("Microsoft YaHei UI", 9.5F),
            WordWrap = true,
            Text = BuildReportText(report),
        };

        var content = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14, 12, 14, 8) };
        content.Controls.Add(body);

        var footer = new Panel { Dock = DockStyle.Bottom, Height = 52, Padding = new Padding(14, 8, 14, 8) };
        var close = new Button { Text = Localizer.T("关闭"), Dock = DockStyle.Right, Width = 100, DialogResult = DialogResult.OK };
        var copy = new Button { Text = Localizer.IsEnglish ? "Copy report" : "复制报告", Dock = DockStyle.Right, Width = 110 };
        copy.Click += (_, _) =>
        {
            try { Clipboard.SetText(body.Text); } catch (Exception) { }
        };
        footer.Controls.Add(close);
        footer.Controls.Add(copy);

        Controls.Add(content);
        Controls.Add(footer);
        AcceptButton = close;
        CancelButton = close;
        ThemePalette.Apply(this);
    }

    private static string BuildReportText(DiagnosisReportDto report)
    {
        static string T(string zh, string en) => Localizer.IsEnglish ? en : zh;

        var lines = new List<string>
        {
            T("结论：", "Verdict: ") + VerdictText(report.Verdict),
            report.Summary,
            string.Empty,
            T("目标程序：", "Program: ") + report.ProgramPath,
            T("当前策略：", "Active policy: ") + (report.ActivePolicyName ?? T("未启用", "none")),
            T("严格模式：", "Strict mode: ") + (report.StrictModeActive ? T("开启", "on") : T("关闭", "off")),
            string.Empty,
            T("检查项：", "Checks:"),
        };

        foreach (var check in report.Checks)
        {
            lines.Add($"  [{check.Status}] {check.Detail}");
        }

        if (report.Evidence.Count > 0)
        {
            lines.Add(string.Empty);
            lines.Add(T("证据：", "Evidence:"));
            foreach (var item in report.Evidence)
            {
                lines.Add($"  {item.Name}  {item.Action}  {item.Scope}  {item.Expiry}  {item.Detail}");
            }
        }

        if (report.SuggestedActions.Count > 0)
        {
            lines.Add(string.Empty);
            lines.Add(T("建议操作：", "Suggested actions:"));
            foreach (var action in report.SuggestedActions)
            {
                lines.Add("  · " + ActionText(action));
            }
        }

        lines.Add(string.Empty);
        lines.Add(T("说明：诊断只读，不会自动修改规则。", "Note: diagnosis is read-only and does not modify rules."));
        return string.Join(Environment.NewLine, lines);
    }

    private static string VerdictText(string verdict)
    {
        static string T(string zh, string en) => Localizer.IsEnglish ? en : zh;
        return verdict switch
        {
            "ok" => T("未发现防火墙规则阻止", "no blocking firewall rule found"),
            "blocked_by_rule" => T("被阻止规则拦截", "blocked by a block rule"),
            "blocked_by_strict_mode" => T("被严格模式拦截", "blocked by strict mode"),
            "blocked_by_temporary_block" => T("被临时阻止", "blocked temporarily"),
            "rule_disabled_by_policy" => T("规则被当前策略停用", "rule disabled by the active policy"),
            "protected_process" => T("受保护进程，不会被阻止", "protected process, never blocked"),
            "service_unavailable" => T("防护服务不可用", "protection service unavailable"),
            _ => T("无法确定", "unknown"),
        };
    }

    private static string ActionText(string action)
    {
        static string T(string zh, string en) => Localizer.IsEnglish ? en : zh;
        return action switch
        {
            "open_rule" => T("到黑名单页查看对应规则", "Open the matching rule in Blacklist"),
            "open_policy" => T("检查当前网络策略是否停用了该规则", "Check whether the active policy disabled the rule"),
            "open_whitelist" => T("检查严格模式白名单", "Check the strict-mode whitelist"),
            "open_strict_mode" => T("到设置页检查严格模式", "Check strict mode in Settings"),
            "release_temp_block" => T("释放新程序临时阻止", "Release the temporary new-program block"),
            "open_events" => T("查看事件链 / 最近拦截记录", "Check incident chains / recent blocks"),
            _ => action,
        };
    }
}

internal sealed class RecentBlocksDialog : Form
{
    private readonly MainForm _owner;
    private readonly DataGridView _grid;
    private readonly Button _refreshButton;
    private readonly Button _diagnoseButton;
    private List<RecentBlockDto> _items;
    private bool _busy;

    public RecentBlocksDialog(MainForm owner, List<RecentBlockDto> items)
    {
        _owner = owner;
        _items = items;

        Text = $"{AppConstants.AppName} — {(Localizer.IsEnglish ? "Recent blocks" : "最近拦截")}";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(980, 520);
        MinimumSize = new Size(720, 400);
        ShowInTaskbar = false;
        MinimizeBox = false;
        AutoScaleMode = AutoScaleMode.Font;

        _grid = new DataGridViewBuffered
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
        };
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.IsEnglish ? "Time" : "时间",
            DataPropertyName = nameof(RecentBlockRow.TimeText),
            Width = 140,
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.IsEnglish ? "Direction" : "方向",
            DataPropertyName = nameof(RecentBlockRow.Direction),
            Width = 80,
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.IsEnglish ? "Program" : "程序",
            DataPropertyName = nameof(RecentBlockRow.Program),
            Width = 180,
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.IsEnglish ? "Remote" : "远端",
            DataPropertyName = nameof(RecentBlockRow.Remote),
            Width = 190,
        });
        _grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            HeaderText = Localizer.IsEnglish ? "Rule" : "命中规则",
            DataPropertyName = nameof(RecentBlockRow.RuleName),
            AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill,
        });

        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 52,
            Padding = new Padding(12, 8, 12, 8),
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
        };
        _diagnoseButton = new Button
        {
            Text = Localizer.IsEnglish ? "Diagnose selected program" : "诊断选中程序",
            AutoSize = true,
            MinimumSize = new Size(150, 28),
            Margin = new Padding(0, 0, 8, 0),
        };
        _refreshButton = new Button
        {
            Text = Localizer.T("刷新"),
            AutoSize = true,
            MinimumSize = new Size(80, 28),
            Margin = new Padding(0, 0, 8, 0),
        };
        var close = new Button
        {
            Text = Localizer.T("关闭"),
            AutoSize = true,
            MinimumSize = new Size(80, 28),
            DialogResult = DialogResult.OK,
        };
        _refreshButton.Click += async (_, _) => await RunBusyAsync(RefreshAsync);
        _diagnoseButton.Click += async (_, _) =>
        {
            if (_grid.CurrentRow?.DataBoundItem is RecentBlockRow row && !string.IsNullOrWhiteSpace(row.ProcessPath))
            {
                await _owner.ShowDiagnosisForPathAsync(row.ProcessPath);
            }
        };
        footer.Controls.Add(close);
        footer.Controls.Add(_refreshButton);
        footer.Controls.Add(_diagnoseButton);

        var content = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10, 10, 10, 6) };
        content.Controls.Add(_grid);

        Controls.Add(content);
        Controls.Add(footer);
        AcceptButton = close;
        CancelButton = close;

        ThemePalette.Apply(this);
        Bind();
    }

    private void Bind()
    {
        _grid.DataSource = null;
        _grid.DataSource = _items.Select(item => new RecentBlockRow
        {
            TimeText = item.TimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
            Direction = string.Equals(item.Direction, "inbound", StringComparison.OrdinalIgnoreCase)
                ? (Localizer.IsEnglish ? "Inbound" : "入站")
                : string.Equals(item.Direction, "outbound", StringComparison.OrdinalIgnoreCase)
                    ? (Localizer.IsEnglish ? "Outbound" : "出站")
                    : "—",
            ProcessPath = item.ProcessPath,
            Program = string.IsNullOrEmpty(item.ProcessPath) ? "" : Path.GetFileName(item.ProcessPath),
            Remote = $"{item.RemoteAddress}:{item.RemotePort}",
            RuleName = string.IsNullOrEmpty(item.RuleName)
                ? (Localizer.IsEnglish ? "(unknown rule)" : "（未知规则）")
                : item.RuleName,
        }).ToList();
    }

    private async Task RunBusyAsync(Func<Task> action)
    {
        if (_busy)
        {
            return;
        }

        _busy = true;
        _refreshButton.Enabled = false;
        _diagnoseButton.Enabled = false;
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            UiMessageBox.Show(this,
                (Localizer.IsEnglish ? "Operation failed: " : "操作失败：") + ex.Message,
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
        finally
        {
            _busy = false;
            if (!IsDisposed)
            {
                _refreshButton.Enabled = true;
                _diagnoseButton.Enabled = true;
            }
        }
    }

    private async Task RefreshAsync()
    {
        var view = await _owner.QueryInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryRecentBlocks,
            QueryLimit = 200,
        });
        _items = view?.RecentBlocks ?? new List<RecentBlockDto>();
        Bind();
    }

    private sealed class RecentBlockRow
    {
        public string TimeText { get; set; } = string.Empty;
        public string Direction { get; set; } = string.Empty;
        public string ProcessPath { get; set; } = string.Empty;
        public string Program { get; set; } = string.Empty;
        public string Remote { get; set; } = string.Empty;
        public string RuleName { get; set; } = string.Empty;
    }
}

internal sealed class PoliciesDialog : Form
{
    private readonly MainForm _owner;
    private readonly ListBox _policyList;
    private readonly TextBox _nameBox;
    private readonly TextBox _descriptionBox;
    private readonly CheckedListBox _ruleList;
    private readonly Label _statusLabel;
    private readonly Button _refreshButton;
    private readonly Button _newButton;
    private readonly Button _saveButton;
    private readonly Button _deleteButton;
    private readonly Button _activateButton;
    private readonly Button _deactivateButton;

    private List<PolicyDto> _policies = new();
    private List<RuleDto> _rules = new();
    private string? _activePolicyId;
    private bool _busy;

    public PoliciesDialog(MainForm owner)
    {
        _owner = owner;
        Text = $"{AppConstants.AppName} — {(Localizer.IsEnglish ? "Network policies" : "网络策略")}";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(920, 580);
        MinimumSize = new Size(720, 440);
        ShowInTaskbar = false;
        MinimizeBox = false;
        AutoScaleMode = AutoScaleMode.Font;

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 1,
            Padding = new Padding(10),
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 230));
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));

        var leftPanel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 0, 8, 0) };
        _policyList = new ListBox { Dock = DockStyle.Fill };
        _policyList.SelectedIndexChanged += (_, _) => LoadSelectedPolicy();
        leftPanel.Controls.Add(_policyList);

        var rightPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4,
            Padding = new Padding(8, 0, 0, 0),
        };
        rightPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        rightPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rightPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        rightPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        rightPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var formPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 2,
            Margin = new Padding(0, 0, 0, 8),
        };
        formPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        formPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var nameLabel = new Label
        {
            Text = Localizer.IsEnglish ? "Name" : "策略名称",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 8, 6),
        };
        _nameBox = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 4, 0, 4) };
        var descriptionLabel = new Label
        {
            Text = Localizer.IsEnglish ? "Description" : "说明",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 8, 6),
        };
        _descriptionBox = new TextBox { Dock = DockStyle.Fill, Margin = new Padding(0, 4, 0, 4) };

        formPanel.Controls.Add(nameLabel, 0, 0);
        formPanel.Controls.Add(_nameBox, 1, 0);
        formPanel.Controls.Add(descriptionLabel, 0, 1);
        formPanel.Controls.Add(_descriptionBox, 1, 1);

        _ruleList = new CheckedListBox
        {
            Dock = DockStyle.Fill,
            CheckOnClick = true,
            IntegralHeight = false,
        };

        _statusLabel = new Label
        {
            Dock = DockStyle.Fill,
            Height = 26,
            Text = string.Empty,
            AutoEllipsis = true,
            TextAlign = ContentAlignment.MiddleLeft,
        };

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            Padding = new Padding(0, 6, 0, 0),
        };

        Button MakeButton(string zh, string en)
        {
            var button = new Button
            {
                Text = Localizer.IsEnglish ? en : zh,
                AutoSize = true,
                MinimumSize = new Size(82, 28),
                Margin = new Padding(0, 0, 6, 6),
                UseVisualStyleBackColor = true,
            };
            buttons.Controls.Add(button);
            return button;
        }

        _refreshButton = MakeButton("刷新", "Refresh");
        _newButton = MakeButton("新建", "New");
        _saveButton = MakeButton("保存", "Save");
        _deleteButton = MakeButton("删除", "Delete");
        _activateButton = MakeButton("启用", "Activate");
        _deactivateButton = MakeButton("停用", "Deactivate");
        var closeButton = MakeButton("关闭", "Close");

        _refreshButton.Click += async (_, _) => await RunBusyAsync(ReloadAsync);
        _newButton.Click += (_, _) => BeginNewPolicy();
        _saveButton.Click += async (_, _) => await RunBusyAsync(SaveAsync);
        _deleteButton.Click += async (_, _) => await RunBusyAsync(DeleteAsync);
        _activateButton.Click += async (_, _) => await RunBusyAsync(ActivateAsync);
        _deactivateButton.Click += async (_, _) => await RunBusyAsync(DeactivateAsync);
        closeButton.Click += (_, _) => Close();

        rightPanel.Controls.Add(formPanel, 0, 0);
        rightPanel.Controls.Add(_ruleList, 0, 1);
        rightPanel.Controls.Add(_statusLabel, 0, 2);
        rightPanel.Controls.Add(buttons, 0, 3);

        root.Controls.Add(leftPanel, 0, 0);
        root.Controls.Add(rightPanel, 1, 0);
        Controls.Add(root);

        ThemePalette.Apply(this);

        Shown += async (_, _) => await RunBusyAsync(ReloadAsync);
    }

    private async Task RunBusyAsync(Func<Task> action)
    {
        if (_busy)
        {
            return;
        }

        _busy = true;
        UpdateEditability();
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            UiMessageBox.Show(this,
                (Localizer.IsEnglish ? "Operation failed: " : "操作失败：") + ex.Message,
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
        finally
        {
            _busy = false;
            if (!IsDisposed)
            {
                UpdateEditability();
            }
        }
    }

    private void UpdateEditability()
    {
        var policy = SelectedPolicy();
        var isActive = policy is not null
            && string.Equals(policy.Id, _activePolicyId, StringComparison.OrdinalIgnoreCase);

        _policyList.Enabled = !_busy;
        _nameBox.Enabled = !_busy && !isActive;
        _descriptionBox.Enabled = !_busy && !isActive;
        _ruleList.Enabled = !_busy && !isActive;
        _refreshButton.Enabled = !_busy;
        _newButton.Enabled = !_busy;
        _saveButton.Enabled = !_busy && !isActive;
        _deleteButton.Enabled = !_busy && policy is not null && !isActive;
        _activateButton.Enabled = !_busy && policy is not null && !isActive;
        _deactivateButton.Enabled = !_busy && !string.IsNullOrEmpty(_activePolicyId);
    }

    private async Task ReloadAsync()
    {
        var policiesView = await _owner.QueryInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryPolicies,
        });
        var rulesView = await _owner.QueryRulesForInsightsAsync();

        _policies = policiesView?.Policies ?? new List<PolicyDto>();
        _activePolicyId = policiesView?.ActivePolicyId;
        _rules = rulesView?.Rules ?? new List<RuleDto>();

        var selectedId = SelectedPolicy()?.Id;
        _policyList.Items.Clear();
        foreach (var policy in _policies)
        {
            var marker = string.Equals(policy.Id, _activePolicyId, StringComparison.OrdinalIgnoreCase)
                ? (Localizer.IsEnglish ? " [active]" : "【当前】")
                : string.Empty;
            _policyList.Items.Add($"{policy.Name}{marker}");
        }

        _ruleList.Items.Clear();
        foreach (var rule in _rules)
        {
            _ruleList.Items.Add(new RuleCheckItem(rule));
        }

        if (selectedId is not null)
        {
            var index = _policies.FindIndex(p => string.Equals(p.Id, selectedId, StringComparison.OrdinalIgnoreCase));
            if (index >= 0)
            {
                _policyList.SelectedIndex = index;
                return;
            }
        }

        if (_policies.Count > 0)
        {
            _policyList.SelectedIndex = 0;
        }
        else
        {
            LoadSelectedPolicy();
        }
    }

    private PolicyDto? SelectedPolicy()
    {
        var index = _policyList.SelectedIndex;
        return index >= 0 && index < _policies.Count ? _policies[index] : null;
    }

    private void LoadSelectedPolicy()
    {
        var policy = SelectedPolicy();
        if (policy is null)
        {
            _nameBox.Text = string.Empty;
            _descriptionBox.Text = string.Empty;
            for (var i = 0; i < _ruleList.Items.Count; i++) _ruleList.SetItemChecked(i, false);
            _statusLabel.Text = _activePolicyId is null
                ? (Localizer.IsEnglish ? "No policy active: all rules are in effect." : "当前未启用策略：全部规则生效。")
                : (Localizer.IsEnglish ? "Policy active." : "当前已启用策略。");
            UpdateEditability();
            return;
        }

        _nameBox.Text = policy.Name;
        _descriptionBox.Text = policy.Description;
        var selected = policy.RuleNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < _ruleList.Items.Count; i++)
        {
            _ruleList.SetItemChecked(i, _ruleList.Items[i] is RuleCheckItem item
                                          && selected.Contains(item.Rule.Name));
        }

        _statusLabel.Text = string.Equals(policy.Id, _activePolicyId, StringComparison.OrdinalIgnoreCase)
            ? (Localizer.IsEnglish ? "This policy is active and read-only. Deactivate it to edit." : "这是当前生效的策略，只读；停用后方可编辑。")
            : (Localizer.IsEnglish ? "Not active." : "未启用。");
        UpdateEditability();
    }

    private void BeginNewPolicy()
    {
        _policyList.ClearSelected();
        _nameBox.Text = string.Empty;
        _descriptionBox.Text = string.Empty;
        for (var i = 0; i < _ruleList.Items.Count; i++) _ruleList.SetItemChecked(i, false);
        _statusLabel.Text = Localizer.IsEnglish ? "New policy." : "新建策略。";
        UpdateEditability();
        _nameBox.Focus();
    }

    private async Task SaveAsync()
    {
        var name = _nameBox.Text.Trim();
        if (name.Length == 0)
        {
            UiMessageBox.Show(this, Localizer.IsEnglish ? "Policy name is required." : "请填写策略名称。",
                AppConstants.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var current = SelectedPolicy();
        var ruleNames = _ruleList.CheckedItems
            .OfType<RuleCheckItem>()
            .Select(item => item.Rule.Name)
            .ToList();

        var view = await _owner.WriteInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.PolicySave,
            PolicyId = current?.Id,
            PolicyName = name,
            PolicyDescription = _descriptionBox.Text.Trim(),
            PolicyRuleNames = ruleNames,
        }, Localizer.IsEnglish ? "Save policy" : "保存策略");

        if (view is not null)
        {
            await ReloadAsync();
        }
    }

    private async Task DeleteAsync()
    {
        var policy = SelectedPolicy();
        if (policy is null) return;
        if (string.Equals(policy.Id, _activePolicyId, StringComparison.OrdinalIgnoreCase))
        {
            UiMessageBox.Show(this, Localizer.IsEnglish ? "Deactivate the policy before deleting it." : "正在使用的策略不能删除，请先停用。",
                AppConstants.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (UiMessageBox.Show(this, Localizer.IsEnglish ? $"Delete policy '{policy.Name}'?" : $"确定删除策略「{policy.Name}」？",
                AppConstants.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        var view = await _owner.WriteInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.PolicyDelete,
            PolicyId = policy.Id,
        }, Localizer.IsEnglish ? "Delete policy" : "删除策略");
        if (view is not null)
        {
            await ReloadAsync();
        }
    }

    private async Task ActivateAsync()
    {
        var policy = SelectedPolicy();
        if (policy is null) return;

        var count = policy.RuleNames.Count;
        var message = Localizer.IsEnglish
            ? $"Activate policy '{policy.Name}'?\n\nSelected rules: {count}\nUnselected permanent rules will stop taking effect.\nTemporary rules and strict mode are not managed by policies.\nStrict mode must be off to switch policies."
            : $"确定启用策略「{policy.Name}」？\n\n已选规则：{count} 条\n未被选中的永久规则将停止生效。\n临时规则和严格模式不受策略管理；严格模式开启时不能切换策略。";

        if (UiMessageBox.Show(this, message, AppConstants.AppName,
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            return;
        }

        var view = await _owner.WriteInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.PolicyActivate,
            PolicyId = policy.Id,
            PolicyConfirm = true,
        }, Localizer.IsEnglish ? "Activate policy" : "启用策略");

        if (view is not null)
        {
            _owner.RefreshAfterPolicyChange();
            await ReloadAsync();
        }
    }

    private async Task DeactivateAsync()
    {
        if (_activePolicyId is null) return;
        if (UiMessageBox.Show(this, Localizer.IsEnglish ? "Deactivate the current policy and restore all rules?" : "确定停用当前策略并恢复全部规则？",
                AppConstants.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return;
        }

        var view = await _owner.WriteInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.PolicyDeactivate,
            PolicyConfirm = true,
        }, Localizer.IsEnglish ? "Deactivate policy" : "停用策略");

        if (view is not null)
        {
            _owner.RefreshAfterPolicyChange();
            await ReloadAsync();
        }
    }

    private sealed class RuleCheckItem
    {
        public RuleCheckItem(RuleDto rule) => Rule = rule;

        public RuleDto Rule { get; }

        public override string ToString()
        {
            var action = string.Equals(Rule.Action, "allow", StringComparison.OrdinalIgnoreCase)
                ? (Localizer.IsEnglish ? "allow" : "允许")
                : (Localizer.IsEnglish ? "block" : "阻止");
            var disabled = Rule.Enabled
                ? string.Empty
                : (Localizer.IsEnglish ? " [inactive]" : " [未生效]");
            return $"[{action}] {Rule.Name}{disabled}  —  {Rule.Value}";
        }
    }
}
