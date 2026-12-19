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
        _insightPoliciesButton.Click += async (_, _) => await ShowPoliciesAsync();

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

    private void ApplyRuleHitStats(List<FirewallRuleItem> rules)
    {
        try
        {
            var view = Gateway.TryQuery(
                new ServiceRequest { Command = ServiceProtocol.Commands.QueryRuleStats },
                TimeSpan.FromSeconds(2),
                out _);

            var stats = view?.RuleHitStats;
            if (stats is null || stats.Count == 0)
            {
                return;
            }

            var map = stats
                .GroupBy(item => item.RuleName, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(group => group.Key, group => group.First(), StringComparer.OrdinalIgnoreCase);

            foreach (var rule in rules)
            {
                if (map.TryGetValue(rule.Name, out var stat))
                {
                    rule.HitCount = stat.HitCount;
                    rule.LastHitText = stat.LastHitUtc is { } last
                        ? last.ToLocalTime().ToString("MM-dd HH:mm:ss")
                        : "—";
                }
            }
        }
        catch (Exception)
        {
            // 命中统计失败不影响规则列表。
        }
    }

    private void DiagnoseSelectedConnection()
    {
        string? path = null;

        if (_connectionGrid.CurrentRow?.DataBoundItem is TcpConnectionItem connection)
        {
            path = connection.ProcessPath;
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

        _ = ShowDiagnosisAsync(path);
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

    private async Task ShowDiagnosisAsync(string path)
    {
        var view = await QueryInsightAsync(new ServiceRequest
        {
            Command = ServiceProtocol.Commands.QueryDiagnose,
            DiagnoseProgramPath = path,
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

    private async Task ShowPoliciesAsync()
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
