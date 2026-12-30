using WinAppGuard.Contracts;
using WinAppGuard.Contracts.Protocol;
using WinAppGuard.Core;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Forms;

/// <summary>6.7.0：故障诊断、最近拦截、规则命中统计与用户自定义策略的入口。</summary>
public sealed partial class MainForm
{
    private Button _insightRecentButton = null!;
    private Button _insightPoliciesButton = null!;
    private Button _insightDiagnoseButton = null!;
    private readonly Dictionary<string, RuleHitStatDto> _ruleHitStats = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _ruleHitStatsFetchedUtc = DateTime.MinValue;
    private bool _ruleHitStatsInFlight;
    private string? _activePolicyId;

    internal void ApplyPolicyReadOnlyUi()
    {
        if (string.IsNullOrEmpty(_activePolicyId))
        {
            return;
        }

        _rulesNoticeLabel.Text = Localizer.IsEnglish
            ? "⚠ A network policy is active. Rules are read-only; deactivate the policy in Network policies to edit them."
            : "⚠ 当前已启用网络策略，规则页面只读；在「网络策略」中停用策略后即可恢复编辑。";

        _rulesAddButton.Enabled = false;
        _rulesAddFolderButton.Enabled = false;
        _rulesAddIpButton.Enabled = false;
        _rulesGroupButton.Enabled = false;
        _rulesImportButton.Enabled = false;
        _rulesDeleteButton.Enabled = false;
        _rulesDeleteAllButton.Enabled = false;

        _whitelistAddButton.Enabled = false;
        _whitelistAddFolderButton.Enabled = false;
        _whitelistGroupButton.Enabled = false;
        _whitelistRemoveButton.Enabled = false;
        _whitelistClearButton.Enabled = false;

        _rulesHintLabel.Text = Localizer.T("当前已启用网络策略：规则只读");
        _whitelistHintLabel.Text = Localizer.T("当前已启用网络策略：规则只读");
    }

    private void InitializeInsightsUi()
    {
        // 规则页工具栏是按设计器坐标缩放的；运行期新增的按钮也要按同一比例缩放，
        // 否则 150% 字体下会和原有按钮重叠。
        var scale = _rulesDeleteAllButton.Left / 900f;
        if (float.IsNaN(scale) || scale <= 0) scale = 1f;
        int S(int logical) => (int)Math.Round(logical * scale);

        _insightRecentButton = new Button
        {
            Text = Localizer.T("最近拦截"),
            Location = new Point(S(460), S(76)),
            Size = new Size(S(120), S(28)),
            UseVisualStyleBackColor = true,
        };
        _insightRecentButton.Click += async (_, _) => await ShowRecentBlocksAsync();

        _insightPoliciesButton = new Button
        {
            Text = Localizer.T("网络策略"),
            Location = new Point(S(590), S(76)),
            Size = new Size(S(120), S(28)),
            UseVisualStyleBackColor = true,
        };
        _insightPoliciesButton.Click += (_, _) => ShowPolicies();

        _insightDiagnoseButton = new Button
        {
            Text = Localizer.T("诊断选中程序"),
            Location = new Point(S(720), S(76)),
            Size = new Size(S(140), S(28)),
            UseVisualStyleBackColor = true,
        };
        _insightDiagnoseButton.Click += (_, _) => DiagnoseSelectedRule();

        _rulesToolPanel.Controls.Add(_insightRecentButton);
        _rulesToolPanel.Controls.Add(_insightPoliciesButton);
        _rulesToolPanel.Controls.Add(_insightDiagnoseButton);

        var diagnoseConnectionItem = new ToolStripMenuItem(Localizer.T("联网诊断")) { Name = "_menuDiagnose" };
        diagnoseConnectionItem.Click += (_, _) => DiagnoseSelectedConnection();
        _gridContextMenu.Items.Add(new ToolStripSeparator());
        _gridContextMenu.Items.Add(diagnoseConnectionItem);

        var diagnoseFirstSeenItem = new ToolStripMenuItem(Localizer.T("联网诊断")) { Name = "_menuFirstSeenDiagnose" };
        diagnoseFirstSeenItem.Click += (_, _) => DiagnoseSelectedFirstSeen();
        _firstSeenMenu.Items.Add(new ToolStripSeparator());
        _firstSeenMenu.Items.Add(diagnoseFirstSeenItem);
    }

    /// <summary>
    /// 6.7.1：命中统计在后台加载并节流缓存，绝不在 UI 线程同步等待 IPC。
    /// </summary>
    private void ApplyRuleHitStats(List<FirewallRuleItem> rules)
    {
        ApplyRuleHitStatsFromCache(rules);

        if (_ruleHitStatsInFlight)
        {
            return;
        }

        if (DateTime.UtcNow - _ruleHitStatsFetchedUtc < TimeSpan.FromSeconds(10)
            && _ruleHitStats.Count > 0)
        {
            return;
        }

        _ruleHitStatsInFlight = true;
        _ = FetchRuleHitStatsAsync();
    }

    private void ApplyRuleHitStatsFromCache(List<FirewallRuleItem> rules)
    {
        foreach (var rule in rules)
        {
            if (_ruleHitStats.TryGetValue(rule.Name, out var stat))
            {
                rule.HitCount = stat.HitCount;
                rule.LastHitText = stat.LastHitUtc is { } last
                    ? last.ToLocalTime().ToString("MM-dd HH:mm:ss")
                    : "—";
            }
            else
            {
                rule.HitCount = 0;
                rule.LastHitText = "—";
            }
        }
    }

    private async Task FetchRuleHitStatsAsync()
    {
        try
        {
            var result = await Gateway.TryRequestAsync(
                new ServiceRequest { Command = ServiceProtocol.Commands.QueryRuleStats },
                TimeSpan.FromSeconds(2),
                _uiCancellation.Token);

            if (IsDisposed || Disposing || result.Cancelled || result.Payload is not QueryView { Ok: true } view)
            {
                return;
            }

            _ruleHitStats.Clear();
            foreach (var stat in view.RuleHitStats ?? new List<RuleHitStatDto>())
            {
                if (!string.IsNullOrWhiteSpace(stat.RuleName))
                {
                    _ruleHitStats[stat.RuleName] = stat;
                }
            }

            _ruleHitStatsFetchedUtc = DateTime.UtcNow;

            ApplyRuleHitStatsFromCache(_appGuardRules);
            if (_rulesGrid is not null && !_rulesGrid.IsDisposed)
            {
                _rulesGrid.Refresh();
            }

            if (_whitelistGrid is not null && !_whitelistGrid.IsDisposed)
            {
                _whitelistGrid.Refresh();
            }
        }
        catch (Exception)
        {
            // 命中统计失败不影响规则列表；10 秒后再试。
            _ruleHitStatsFetchedUtc = DateTime.UtcNow;
        }
        finally
        {
            _ruleHitStatsInFlight = false;
        }
    }

    private void DiagnoseSelectedConnection()
    {
        string? path = null;
        string? remoteAddress = null;
        var remotePort = 0;

        if (_connectionGrid.CurrentRow?.DataBoundItem is TcpConnectionItem connection)
        {
            path = connection.ProcessPath;
            remoteAddress = connection.RemoteAddress.ToString();
            remotePort = connection.RemotePort;
        }
        else if (_connectionSummaryGrid.CurrentRow?.DataBoundItem is ConnectionSummaryItem summary)
        {
            path = summary.ProcessPath;
        }

        if (string.IsNullOrWhiteSpace(path))
        {
            UiMessageBox.Show(this, Localizer.T("请先选中一条有程序路径的连接。"), AppConstants.AppName,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _ = ShowDiagnosisAsync(path, remoteAddress, remotePort);
    }

    private void DiagnoseSelectedFirstSeen()
    {
        var record = SelectedFirstSeenRecord();
        if (record is null || string.IsNullOrWhiteSpace(record.Path))
        {
            UiMessageBox.Show(this, Localizer.T("请先选中一条记录。"), AppConstants.AppName,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _ = ShowDiagnosisAsync(record.Path);
    }

    private void DiagnoseSelectedRule()
    {
        var rule = _rulesGrid.CurrentRow?.DataBoundItem as FirewallRuleItem;
        if (rule is null || string.IsNullOrWhiteSpace(rule.ApplicationPath))
        {
            UiMessageBox.Show(this, Localizer.T("请先选中一条程序规则（IP 规则没有程序路径）。"), AppConstants.AppName,
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _ = ShowDiagnosisAsync(rule.ApplicationPath);
    }

    private async Task ShowDiagnosisAsync(string path, string? remoteAddress = null, int remotePort = 0)
    {
        var view = await QueryInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryDiagnose,
            DiagnoseProgramPath = path,
            DiagnoseRemoteAddress = remoteAddress,
            DiagnoseRemotePort = remotePort,
            Language = Localizer.IsEnglish ? "en" : "zh",
        });

        if (view?.Diagnosis is null)
        {
            UiMessageBox.Show(this, Localizer.T("诊断失败：服务不可用或未返回结果。"), AppConstants.AppName,
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var dialog = new DiagnosisDialog(view.Diagnosis);
        dialog.ShowDialog(this);
    }

    private async Task ShowRecentBlocksAsync()
    {
        var view = await QueryInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryRecentBlocks,
            QueryLimit = 200,
        });

        using var dialog = new RecentBlocksDialog(this, view?.RecentBlocks ?? new List<RecentBlockDto>());
        dialog.ShowDialog(this);
    }

    private void ShowPolicies()
    {
        using var dialog = new PoliciesDialog(this);
        dialog.ShowDialog(this);
    }

    internal async Task<QueryView?> QueryInsightAsync(ServiceRequest request)
    {
        var result = await Gateway.TryRequestAsync(
            request, TimeSpan.FromSeconds(10), _uiCancellation.Token);

        if (result.Cancelled || result.Payload is not { Ok: true } || result.Payload is not QueryView view)
        {
            return null;
        }

        return view;
    }

    internal async Task<QueryView?> WriteInsightAsync(ServiceRequest request, string actionName)
        => await CallServiceAsync<QueryView>(request.Command, request, actionName);

    internal async Task<RulesView?> QueryRulesForInsightsAsync()
    {
        var result = await Gateway.TryRequestAsync(
            new ServiceRequest { Command = ServiceProtocol.Commands.ListRules },
            TimeSpan.FromSeconds(10),
            _uiCancellation.Token);

        if (result.Cancelled || result.Payload is not { Ok: true } || result.Payload is not RulesView view)
        {
            return null;
        }

        return view;
    }

    internal void RefreshAfterPolicyChange()
    {
        RefreshRulesFromFirewall();
    }

    internal Task ShowDiagnosisForPathAsync(string path) => ShowDiagnosisAsync(path);
}
