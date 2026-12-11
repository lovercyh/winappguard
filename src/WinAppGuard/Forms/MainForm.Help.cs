using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>
/// 6.4.8：页级帮助按钮。按钮固定在窗口右上角，会随当前标签页切换说明内容，
/// 不占用页面内容，也不会挡住页面工具栏。
/// </summary>
public sealed partial class MainForm
{
    private Button _pageHelpButton = null!;
    private Button _headerLanguageButton = null!;

    private void InitializePageHelpButton()
    {
        _pageHelpButton = new Button
        {
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(_tabControl.Right - 104, 16),
            Size = new Size(104, 28),
            Text = Localizer.T("本页说明"),
            FlatStyle = FlatStyle.System,
            TabStop = false,
        };

        _pageHelpButton.Click += (_, _) =>
        {
            using var help = new HelpForm(CurrentHelpTopic());
            help.ShowDialog(this);
        };

        // 6.6.1：语言入口不再只依赖状态栏，右上角也固定一个，避免窗口较窄或
        // 鼠标停在版本号上（悬浮提示会盖住右下角）时找不到切换入口。
        _headerLanguageButton = new Button
        {
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(_pageHelpButton.Left - 158, 16),
            Size = new Size(150, 28),
            // 用英文单词做入口，其他语言的用户也能找到；当前语言放到悬浮提示里。
            Text = "Language",
            FlatStyle = FlatStyle.System,
            TabStop = false,
        };
        _toolTip.SetToolTip(
            _headerLanguageButton,
            Localizer.IsEnglish
                ? "Current language: English (restart after switching)"
                : "当前语言：简体中文（切换后需要重启）");

        _headerLanguageButton.Click += (_, _) => ShowLanguageMenu(_headerLanguageButton);

        Controls.Add(_pageHelpButton);
        Controls.Add(_headerLanguageButton);
        _pageHelpButton.BringToFront();
        _headerLanguageButton.BringToFront();
    }

    private HelpTopic CurrentHelpTopic()
    {
        if (_tabControl.SelectedTab == _tabAntiScan)
        {
            if (_protectionTabs.SelectedTab == _tabScan) return HelpTopic.AntiScan;
            if (_protectionTabs.SelectedTab == _tabDnsSecurity) return HelpTopic.DnsSecurity;
            if (_protectionTabs.SelectedTab == _tabConfig) return HelpTopic.ConfigIntegrity;
            if (_protectionTabs.SelectedTab == _tabIds) return HelpTopic.Ids;
            if (_protectionTabs.SelectedTab == _tabLanDevices) return HelpTopic.LanDevices;

            if (_protectionTabs.SelectedTab == _tabLan)
            {
                if (_lanTabs.SelectedTab == _lanIpv6Page) return HelpTopic.Ipv6;
                if (_lanTabs.SelectedTab == _lanNamePage) return HelpTopic.NameResolution;
                return HelpTopic.Lan;
            }

            return HelpTopic.Protection;
        }

        var page = _tabControl.SelectedTab;

        if (page == _tabConnections) return HelpTopic.Connections;
        if (page == _tabTraffic) return HelpTopic.Traffic;
        if (page == _tabRules) return HelpTopic.Rules;
        if (page == _tabWhitelist) return HelpTopic.Whitelist;
        if (page == _tabAudit) return HelpTopic.Audit;
        if (page == _tabDns) return HelpTopic.Dns;
        if (page == _tabFirstSeenPrograms) return HelpTopic.FirstSeen;
        if (page == _tabSettings) return HelpTopic.Settings;
        if (page == _tabIncidents) return HelpTopic.Incidents;
        if (page == _tabNetworkDetection) return HelpTopic.NetworkDetection;
        if (page == _tabDetectionHealth) return HelpTopic.Health;
        if (page == _tabProgramProfiles) return HelpTopic.Profiles;

        return HelpTopic.Connections;
    }
}
