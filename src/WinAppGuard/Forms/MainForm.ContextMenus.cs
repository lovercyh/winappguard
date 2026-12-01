using System.Diagnostics;
using System.Net;
using WinAppGuard.Core;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Forms;

/// <summary>
/// 6.4.4：黑名单 / 严格模式白名单页的右键菜单，以及「在文件夹打开」。
/// </summary>
public sealed partial class MainForm
{
    private ContextMenuStrip? _rulesContextMenu;
    private ContextMenuStrip? _whitelistContextMenu;

    private void InitializeRuleContextMenus()
    {
        _rulesContextMenu = BuildRuleContextMenu(_rulesGrid, includeDelete: true);
        _whitelistContextMenu = BuildRuleContextMenu(_whitelistGrid, includeDelete: false);

        _rulesGrid.ContextMenuStrip = _rulesContextMenu;
        _whitelistGrid.ContextMenuStrip = _whitelistContextMenu;
    }

    private ContextMenuStrip BuildRuleContextMenu(DataGridView grid, bool includeDelete)
    {
        var menu = new ContextMenuStrip();

        var check = new ToolStripMenuItem(Localizer.T("检查文件信誉…"));
        var block = new ToolStripMenuItem(Localizer.T("阻止该程序联网"));
        var allow = new ToolStripMenuItem(Localizer.T("允许该程序联网"));
        var add = new ToolStripMenuItem(Localizer.T("加入白名单"));
        var remove = new ToolStripMenuItem(Localizer.T("移出白名单"));
        var copyPath = new ToolStripMenuItem(Localizer.T("复制程序路径"));
        var openFolder = new ToolStripMenuItem(Localizer.T("在文件夹打开"));
        var copyRow = new ToolStripMenuItem(Localizer.T("复制选中行"));
        var delete = includeDelete
            ? new ToolStripMenuItem(Localizer.T("删除选中规则"))
            : null;

        menu.Items.Add(check);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(block);
        menu.Items.Add(allow);
        menu.Items.Add(add);
        menu.Items.Add(remove);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(copyPath);
        menu.Items.Add(openFolder);
        menu.Items.Add(copyRow);

        if (delete is not null)
        {
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(delete);
        }

        check.Click += (_, _) => OpenFileReputationForRule(GetSelectedRule(grid));
        block.Click += (_, _) => BlockRuleProgram(GetSelectedRule(grid));
        allow.Click += async (_, _) => await AllowRuleProgramAsync(GetSelectedRule(grid));
        add.Click += (_, _) => AddRuleToWhitelist(GetSelectedRule(grid));
        remove.Click += (_, _) => RemoveRuleFromWhitelist(GetSelectedRule(grid));
        copyPath.Click += (_, _) => CopyTextToClipboard(GetSelectedRule(grid)?.ApplicationPath);
        openFolder.Click += (_, _) => OpenContainingFolder(GetSelectedRule(grid)?.ApplicationPath);
        copyRow.Click += (_, _) => CopyGridRowToClipboard(grid);

        if (delete is not null)
        {
            delete.Click += (_, _) => OnRulesDeleteButtonClick(this, EventArgs.Empty);
        }

        menu.Opening += (_, _) => UpdateRuleContextMenu(
            GetSelectedRule(grid),
            check,
            block,
            allow,
            add,
            remove,
            copyPath,
            openFolder,
            copyRow,
            delete);

        return menu;
    }

    private static FirewallRuleItem? GetSelectedRule(DataGridView grid)
        => grid.CurrentRow?.DataBoundItem as FirewallRuleItem;

    private void OpenFileReputationForRule(FirewallRuleItem? rule)
    {
        if (rule is null || !string.IsNullOrEmpty(rule.IpAddress))
        {
            return;
        }

        var path = rule.ApplicationPath;

        if (string.IsNullOrWhiteSpace(path)
            || !string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // 规则页没有活动连接；给对话框一个只带路径的最小连接对象。
        var item = new TcpConnectionItem
        {
            Pid = 0,
            ProcessName = rule.ApplicationNameText,
            ProcessPath = path,
            Protocol = "IPv4",
            LocalPort = 0,
            RemoteAddress = IPAddress.Loopback,
            RemotePort = 0,
            State = TcpState.Established,
        };

        OpenFileReputationDialog(item);
    }

    private void BlockRuleProgram(FirewallRuleItem? rule)
    {
        if (rule is null
            || !string.IsNullOrEmpty(rule.IpAddress)
            || string.IsNullOrEmpty(rule.ApplicationPath))
        {
            return;
        }

        var path = rule.ApplicationPath;
        var count = _connections.Count(item => PathsEqual(item.ProcessPath, path));

        BlockProgramWithConfirmation(path, rule.ApplicationNameText, count);
    }

    private async Task AllowRuleProgramAsync(FirewallRuleItem? rule)
    {
        if (rule is null
            || !string.IsNullOrEmpty(rule.IpAddress)
            || string.IsNullOrEmpty(rule.ApplicationPath))
        {
            return;
        }

        await ConfirmAndAllowProgram(rule.ApplicationPath, rule.ApplicationNameText);
    }

    private void AddRuleToWhitelist(FirewallRuleItem? rule)
    {
        if (rule is null
            || !string.IsNullOrEmpty(rule.IpAddress)
            || string.IsNullOrEmpty(rule.ApplicationPath))
        {
            return;
        }

        AddToWhitelist(rule.ApplicationPath, rule.ApplicationNameText);
    }

    private void RemoveRuleFromWhitelist(FirewallRuleItem? rule)
    {
        if (rule is null
            || !string.IsNullOrEmpty(rule.IpAddress)
            || string.IsNullOrEmpty(rule.ApplicationPath))
        {
            return;
        }

        RemoveFromWhitelist(rule.ApplicationPath, rule.ApplicationNameText);
    }

    private void UpdateRuleContextMenu(
        FirewallRuleItem? rule,
        ToolStripMenuItem check,
        ToolStripMenuItem block,
        ToolStripMenuItem allow,
        ToolStripMenuItem add,
        ToolStripMenuItem remove,
        ToolStripMenuItem copyPath,
        ToolStripMenuItem openFolder,
        ToolStripMenuItem copyRow,
        ToolStripMenuItem? delete)
    {
        var hasRule = rule is not null;
        var path = rule?.ApplicationPath;
        var isIp = !string.IsNullOrEmpty(rule?.IpAddress);
        var isProgram = !isIp && !string.IsNullOrWhiteSpace(path);
        var isExe = isProgram
            && string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase);
        var blocked = isExe
            && _appGuardRules.Any(candidate =>
                candidate.Action == FirewallAction.Block
                && PathsEqual(candidate.ApplicationPath, path));
        var whitelisted = isExe
            && path is not null
            && _whitelistedPaths.Contains(path);

        check.Enabled = isExe;
        block.Enabled = _serviceAvailable && isExe && !blocked;
        allow.Enabled = _serviceAvailable && isExe && blocked;
        add.Enabled = _serviceAvailable && isExe && !whitelisted;
        remove.Enabled = _serviceAvailable && isExe && whitelisted;
        copyPath.Enabled = isProgram;
        openFolder.Enabled = isProgram && CanOpenContainingFolder(path);
        copyRow.Enabled = hasRule;

        if (delete is not null)
        {
            delete.Enabled = _serviceAvailable && hasRule;
        }
    }

    private static bool CanOpenContainingFolder(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        try
        {
            return File.Exists(path)
                   || Directory.Exists(path)
                   || Directory.Exists(Path.GetDirectoryName(path));
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void OnOpenContainingFolderClick(object? sender, EventArgs e)
    {
        var item = GetConfirmedConnection();

        if (item is not null)
        {
            OpenContainingFolder(item.ProcessPath);
        }
    }

    private void OpenContainingFolder(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            var explorer = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "explorer.exe");

            if (File.Exists(path) || Directory.Exists(path))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = explorer,
                    Arguments = $"/select,\"{path}\"",
                    UseShellExecute = true,
                });
                return;
            }

            // 文件已删除时，如果父目录还在，至少把父目录打开。
            var directory = Path.GetDirectoryName(path);

            if (!string.IsNullOrEmpty(directory) && Directory.Exists(directory))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = explorer,
                    Arguments = $"\"{directory}\"",
                    UseShellExecute = true,
                });
                return;
            }

            UiMessageBox.Show(
                this,
                $"路径不存在，无法打开所在文件夹：\n{path}",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            UiMessageBox.Show(
                this,
                $"打开文件夹失败：{ex.GetType().Name}。",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
    }

    private static void CopyTextToClipboard(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
        }
        catch (Exception)
        {
            // 剪贴板被其它程序占用时静默失败，不值得打断用户。
        }
    }

    private static void CopyGridRowToClipboard(DataGridView grid)
    {
        if (grid.CurrentRow is null)
        {
            return;
        }

        var text = string.Join(
            "\t",
            grid.CurrentRow.Cells
                .Cast<DataGridViewCell>()
                .Select(cell => cell.FormattedValue?.ToString() ?? string.Empty));

        CopyTextToClipboard(text);
    }
}
