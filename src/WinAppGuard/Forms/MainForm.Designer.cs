// 该文件被编译器视为「自动生成的代码」，必须显式声明可空引用类型上下文，
// 否则 IContainer? 这类批注会产生 CS8669 警告。
#nullable enable

namespace WinAppGuard.Forms;

/// <summary>
/// MainForm 的界面布局代码。
///
/// 这里没有使用可视化设计器生成，而是全部手写，
/// 好处是布局逻辑可以直接在代码评审里看明白，不依赖 .resx 里的隐藏信息。
///
/// 例外：两个表格的「列」不在这里定义，而在 MainForm.cs 的 SetupConnectionGrid /
/// SetupRulesGrid 里。原因是列和数据字段是一一对应的，
/// 放在一起看更清楚，改起来也不容易漏。
/// </summary>
partial class MainForm
{
    /// <summary>设计器要求的组件容器。</summary>
    private System.ComponentModel.IContainer? components = null;

    private Label _titleLabel = null!;
    private LinkLabel _openSourceLink = null!;
    private LinkLabel _npcapBanner = null!;
    private Label _safetyNoticeLabel = null!;

    // ================= 标签页 =================
    private TabControl _tabControl = null!;

    // ---------- 页一：联网连接 ----------
    private TabPage _tabConnections = null!;

    private Panel _toolPanel = null!;
    private FlowLayoutPanel _toolRowFilters = null!;
    private FlowLayoutPanel _toolRowActions = null!;
    private FlowLayoutPanel _toolRowSearch = null!;
    private Label _searchLabel = null!;
    private TextBox _searchBox = null!;
    private Button _clearSearchButton = null!;
    private Button _refreshButton = null!;
    private CheckBox _autoRefreshCheckBox = null!;
    private CheckBox _showListenCheckBox = null!;
    private CheckBox _showClosedCheckBox = null!;
    private CheckBox _showOwnerlessCheckBox = null!;
    private CheckBox _hideLoopbackCheckBox = null!;
    private Button _blockButton = null!;
    private Button _allowButton = null!;
    private Button _whitelistButton = null!;
    private Button _refreshRulesButton = null!;
    private Label _selectionHintLabel = null!;

    private DataGridViewBuffered _connectionGrid = null!;

    private ContextMenuStrip _gridContextMenu = null!;
    private ToolStripMenuItem _menuBlock = null!;
    private ToolStripMenuItem _menuAllow = null!;
    private ToolStripSeparator _menuSeparator = null!;
    private ToolStripMenuItem _menuCopyPath = null!;
    private ToolStripMenuItem _menuOpenFolder = null!;
    private ToolStripMenuItem _menuWhitelistAdd = null!;
    private ToolStripMenuItem _menuWhitelistRemove = null!;

    // ---------- 页二：规则（本工具建的防火墙规则）----------
    private TabPage _tabRules = null!;

    private Label _rulesNoticeLabel = null!;
    private Panel _rulesToolPanel = null!;
    private Button _rulesRefreshButton = null!;
    private Label _rulesSummaryLabel = null!;
    private Button _rulesDeleteButton = null!;
    private Button _rulesAddButton = null!;
    private Button _rulesAddFolderButton = null!;
    private Button _rulesAddIpButton = null!;
    private ComboBox _rulesGroupCombo = null!;
    private Button _rulesGroupButton = null!;
    private Button _rulesDeleteGroupButton = null!;
    private Button _rulesExportButton = null!;
    private Button _rulesImportButton = null!;
    private Button _rulesDeleteAllButton = null!;
    private Label _rulesHintLabel = null!;
    private TextBox _rulesSearchBox = null!;

    private DataGridViewBuffered _rulesGrid = null!;

    // ---------- 页三：严格模式下白名单 ----------
    private TabPage _tabWhitelist = null!;

    private Label _whitelistNoticeLabel = null!;
    private Panel _whitelistToolPanel = null!;
    private Button _whitelistRefreshButton = null!;
    private Label _whitelistSummaryLabel = null!;
    private TextBox _whitelistSearchBox = null!;
    private ComboBox _whitelistGroupCombo = null!;
    private Button _whitelistGroupButton = null!;
    private Button _whitelistDeleteGroupButton = null!;
    private Button _whitelistExportButton = null!;
    private Button _whitelistImportButton = null!;
    private Button _whitelistRemoveButton = null!;
    private Button _whitelistAddButton = null!;
    private Button _whitelistAddFolderButton = null!;
    private Label _whitelistHintLabel = null!;
    private Button _whitelistClearButton = null!;

    private DataGridViewBuffered _whitelistGrid = null!;

    // ---------- 页三：设置 ----------
    private TabPage _tabSettings = null!;
    private TabPage _tabAudit = null!;
    private TabPage _tabDns = null!;
    private TabPage _tabTraffic = null!;
    private TabPage _tabIds = null!;
    private TabPage _tabAntiScan = null!;

    private Label _settingsNoticeLabel = null!;
    private GroupBox _autostartPanel = null!;
    private Label _autostartStatusLabel = null!;
    private Panel _autostartDetailHost = null!;
    private Label _autostartDetailLabel = null!;
    private Panel _autostartButtons = null!;
    private Button _enableAutostartButton = null!;
    private Button _disableAutostartButton = null!;
    private Button _refreshAutostartButton = null!;

    private GroupBox _taskXmlPanel = null!;
    private TextBox _taskXmlBox = null!;
    private Button _toggleTaskXmlButton = null!;
    private GroupBox _privacyPanel = null!;
    private Label _privacyLabel = null!;
    private Label _logPathLabel = null!;
    private Button _openLogFolderButton = null!;
    private Button _diagnosticBundleButton = null!;
    private Button _fileReputationSettingsButton = null!;
    private CheckBox _checkRevocationCheckBox = null!;
    private CheckBox _checkIpOwnershipCheckBox = null!;
    private Panel _privacyScrollHost = null!;
    private Panel _privacyBottomPanel = null!;

    // ---------- 严格模式（高级）----------
    private GroupBox _strictModePanel = null!;
    private Label _strictModeStatusLabel = null!;
    private Label _strictModeDetailLabel = null!;
    private Panel _strictModeButtons = null!;
    private Button _strictModeToggleButton = null!;
    private Button _refreshStrictModeButton = null!;
    private Button _lockdown30Button = null!;
    private Button _lockdown2hButton = null!;

    // ---------- 其它 ----------
    private Button _exitButton = null!;

    private StatusStrip _statusStrip = null!;
    private ToolStripStatusLabel _serviceStatusLabel = null!;
    private ToolStripStatusLabel _npcapStatusLabel = null!;
    private ToolStripStatusLabel _springLabel = null!;
    private ToolStripStatusLabel _startModeLabel = null!;
    private ToolStripStatusLabel _statusRulesLabel = null!;
    private ToolStripStatusLabel _summaryLabel = null!;
    private ToolStripStatusLabel _versionLabel = null!;

    /// <summary>
    /// 检查「临时阻断」是否到期的独立定时器。
    ///
    /// 刻意不复用页面刷新调度器：页面刷新可以关掉，临时阻断到期不能依赖它。
    /// </summary>
    private System.Windows.Forms.Timer _expiryTimer = null!;
    private ToolTip _toolTip = null!;

    // ---------- 系统托盘 ----------
    private NotifyIcon _trayIcon = null!;
    private ContextMenuStrip _trayMenu = null!;
    private ToolStripMenuItem _trayShowItem = null!;
    private ToolStripMenuItem _trayDeleteAllItem = null!;
    private ToolStripMenuItem _trayLockdownItem = null!;
    private ToolStripMenuItem _trayLockdown30Item = null!;
    private ToolStripMenuItem _trayLockdown2hItem = null!;
    private ToolStripSeparator _traySeparator = null!;
    private ToolStripMenuItem _trayExitItem = null!;

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            // 5.9：先停统一页面刷新调度器，避免窗体释放后仍有 Tick 引用控件。
            _uiScheduler?.Dispose();

            // 先停掉归属查询的后台调度，再释放控件。
            // Dispose 不等待正在飞的查询 —— 那会让退出卡住；
            // 后台线程是线程池线程，不会阻止进程退出。
            _ipOwnershipService.Dispose();
            _vtQueryService?.Dispose();
            _abuseChQueryService?.Dispose();

            components?.Dispose();
        }

        base.Dispose(disposing);
    }

    private void InitializeComponent()
    {
        components = new System.ComponentModel.Container();

        _titleLabel = new Label();
        _openSourceLink = new LinkLabel();
        _npcapBanner = new LinkLabel();
        _safetyNoticeLabel = new Label();
        _tabControl = new ThemedTabControl();
        _tabConnections = new TabPage();
        _tabRules = new TabPage();
        _tabWhitelist = new TabPage();
        _toolPanel = new Panel();
        _toolRowFilters = new FlowLayoutPanel();
        _toolRowActions = new FlowLayoutPanel();
        _toolRowSearch = new FlowLayoutPanel();
        _searchLabel = new Label();
        _searchBox = new TextBox();
        _clearSearchButton = new Button();
        _refreshButton = new Button();
        _autoRefreshCheckBox = new CheckBox();
        _showListenCheckBox = new CheckBox();
        _showClosedCheckBox = new CheckBox();
        _showOwnerlessCheckBox = new CheckBox();
        _hideLoopbackCheckBox = new CheckBox();
        _blockButton = new Button();
        _allowButton = new Button();
        _whitelistButton = new Button();
        _refreshRulesButton = new Button();
        _selectionHintLabel = new Label();
        _connectionGrid = new DataGridViewBuffered();
        _gridContextMenu = new ContextMenuStrip(components);
        _menuBlock = new ToolStripMenuItem();
        _menuAllow = new ToolStripMenuItem();
        _menuSeparator = new ToolStripSeparator();
        _menuCopyPath = new ToolStripMenuItem();
        _menuOpenFolder = new ToolStripMenuItem();
        _menuWhitelistAdd = new ToolStripMenuItem();
        _menuWhitelistRemove = new ToolStripMenuItem();
        _rulesNoticeLabel = new Label();
        _rulesToolPanel = new Panel();
        _rulesRefreshButton = new Button();
        _rulesSummaryLabel = new Label();
        _rulesDeleteButton = new Button();
        _rulesAddButton = new Button();
        _rulesAddFolderButton = new Button();
        _rulesAddIpButton = new Button();
        _rulesGroupCombo = new ComboBox();
        _rulesGroupButton = new Button();
        _rulesDeleteGroupButton = new Button();
        _rulesExportButton = new Button();
        _rulesImportButton = new Button();
        _rulesDeleteAllButton = new Button();
        _rulesHintLabel = new Label();
        _rulesSearchBox = new TextBox();
        _rulesGrid = new DataGridViewBuffered();
        _whitelistNoticeLabel = new Label();
        _whitelistToolPanel = new Panel();
        _whitelistRefreshButton = new Button();
        _whitelistSummaryLabel = new Label();
        _whitelistSearchBox = new TextBox();
        _whitelistGroupCombo = new ComboBox();
        _whitelistGroupButton = new Button();
        _whitelistDeleteGroupButton = new Button();
        _whitelistExportButton = new Button();
        _whitelistImportButton = new Button();
        _whitelistRemoveButton = new Button();
        _whitelistAddButton = new Button();
        _whitelistAddFolderButton = new Button();
        _whitelistHintLabel = new Label();
        _whitelistClearButton = new Button();
        _whitelistGrid = new DataGridViewBuffered();
        _tabAudit = new TabPage();
        _tabDns = new TabPage();
        _tabTraffic = new TabPage();
        _tabIds = new TabPage();
        _tabAntiScan = new TabPage();
        _tabSettings = new TabPage();
        _settingsNoticeLabel = new Label();
        _autostartPanel = new GroupBox();
        _autostartStatusLabel = new Label();
        _autostartDetailHost = new Panel();
        _autostartDetailLabel = new Label();
        _autostartButtons = new Panel();
        _enableAutostartButton = new Button();
        _disableAutostartButton = new Button();
        _refreshAutostartButton = new Button();
        _taskXmlPanel = new GroupBox();
        _taskXmlBox = new TextBox();
        _toggleTaskXmlButton = new Button();
        _privacyPanel = new GroupBox();
        _privacyLabel = new Label();
        _logPathLabel = new Label();
        _openLogFolderButton = new Button();
        _diagnosticBundleButton = new Button();
        _fileReputationSettingsButton = new Button();
        _checkRevocationCheckBox = new CheckBox();
        _checkIpOwnershipCheckBox = new CheckBox();
        _privacyScrollHost = new Panel();
        _privacyBottomPanel = new Panel();
        _strictModePanel = new GroupBox();
        _strictModeStatusLabel = new Label();
        _strictModeDetailLabel = new Label();
        _strictModeButtons = new Panel();
        _strictModeToggleButton = new Button();
        _refreshStrictModeButton = new Button();
        _lockdown30Button = new Button();
        _lockdown2hButton = new Button();
        _exitButton = new Button();
        _statusStrip = new StatusStrip();
        _serviceStatusLabel = new ToolStripStatusLabel();
        _npcapStatusLabel = new ToolStripStatusLabel();
        _springLabel = new ToolStripStatusLabel();
        _startModeLabel = new ToolStripStatusLabel();
        _statusRulesLabel = new ToolStripStatusLabel();
        _summaryLabel = new ToolStripStatusLabel();
        _versionLabel = new ToolStripStatusLabel();
        _expiryTimer = new System.Windows.Forms.Timer(components);
        _toolTip = new ToolTip(components);
        _trayIcon = new NotifyIcon(components);
        _trayMenu = new ContextMenuStrip(components);
        _trayShowItem = new ToolStripMenuItem();
        _trayDeleteAllItem = new ToolStripMenuItem();
        _trayLockdownItem = new ToolStripMenuItem();
        _trayLockdown30Item = new ToolStripMenuItem();
        _trayLockdown2hItem = new ToolStripMenuItem();
        _traySeparator = new ToolStripSeparator();
        _trayExitItem = new ToolStripMenuItem();

        _trayMenu.SuspendLayout();

        _tabControl.SuspendLayout();
        _tabConnections.SuspendLayout();
        _tabRules.SuspendLayout();
        _tabSettings.SuspendLayout();
        _autostartPanel.SuspendLayout();
        _autostartDetailHost.SuspendLayout();
        _autostartButtons.SuspendLayout();
        _taskXmlPanel.SuspendLayout();
        _privacyPanel.SuspendLayout();
        _privacyScrollHost.SuspendLayout();
        _privacyBottomPanel.SuspendLayout();
        _strictModePanel.SuspendLayout();
        _strictModeButtons.SuspendLayout();
        _toolPanel.SuspendLayout();
        _toolRowFilters.SuspendLayout();
        _toolRowActions.SuspendLayout();
        _toolRowSearch.SuspendLayout();
        _rulesToolPanel.SuspendLayout();
        _gridContextMenu.SuspendLayout();
        _statusStrip.SuspendLayout();
        SuspendLayout();

        // ---------- 标题 ----------
        _titleLabel.AutoSize = true;
        _titleLabel.Font = new Font("Microsoft YaHei UI", 15.75F, FontStyle.Bold, GraphicsUnit.Point);
        _titleLabel.Location = new Point(24, 16);
        _titleLabel.Name = "_titleLabel";
        _titleLabel.Size = new Size(213, 28);
        _titleLabel.TabIndex = 0;
        _titleLabel.Text = "WinAppGuard";

        // 开源标识：标题右边一行小字，点一下打开仓库。
        // 为什么放这儿而不是设置页：用户第一眼就该知道这是开源软件、源码可审计 ——
        // 这类工具需要管理员权限，"信任从哪来"必须一眼可见。
        _openSourceLink.AutoSize = true;
        _openSourceLink.Font = new Font("Microsoft YaHei UI", 9.75F, FontStyle.Bold, GraphicsUnit.Point);
        _openSourceLink.LinkBehavior = LinkBehavior.HoverUnderline;
        _openSourceLink.LinkColor = ThemePalette.Link;
        _openSourceLink.ActiveLinkColor = ThemePalette.LinkVisited;
        _openSourceLink.VisitedLinkColor = ThemePalette.Link;
        _openSourceLink.Location = new Point(252, 24);
        _openSourceLink.Name = "_openSourceLink";
        _openSourceLink.Size = new Size(260, 21);
        _openSourceLink.TabIndex = 4;
        _openSourceLink.TabStop = true;
        _openSourceLink.Text = "开源防火墙 · 基于 WFP · 源码公开";
        _openSourceLink.LinkClicked += OnOpenSourceLinkClicked;

        // ---------- Npcap 缺失横幅（条件显示）----------
        _npcapBanner.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        _npcapBanner.AutoEllipsis = true;
        _npcapBanner.Location = new Point(24, 48);
        _npcapBanner.Name = "_npcapBanner";
        _npcapBanner.Size = new Size(1120, 20);
        _npcapBanner.TabIndex = 6;
        _npcapBanner.Visible = false;
        _npcapBanner.ForeColor = ThemePalette.Warning;
        _npcapBanner.LinkBehavior = LinkBehavior.HoverUnderline;
        _npcapBanner.LinkClicked += (_, _) => OnNpcapStatusLabelClick(this, EventArgs.Empty);

        // ---------- 说明（常驻）----------
        //
        // 刻意关掉 AutoSize 并写死高度：这段文字是固定长度的常驻说明，
        // 万一以后有人把它改长了、换行了，也只会被裁掉一点，绝不会往下长出去压住标签页。
        _safetyNoticeLabel.AutoSize = false;
        _safetyNoticeLabel.ForeColor = ThemePalette.Warning;
        _safetyNoticeLabel.Location = new Point(27, 52);
        _safetyNoticeLabel.Name = "_safetyNoticeLabel";
        _safetyNoticeLabel.Size = new Size(1120, 20);
        _safetyNoticeLabel.TabIndex = 1;
        _safetyNoticeLabel.Visible = false;
        // ⚠️ 这里的措辞必须和实际行为一致。
        // 有五处会联网：IP 归属查询（本程序自己的代码）、证书吊销检查
        // （Windows 证书服务代表程序发起）、域名推测（读 DNS 缓存，必要时向本机 DNS 补查询）、
        // VirusTotal 文件信誉与 abuse.ch 文件信誉（默认关闭，用户自备 key，只发 SHA256）。
        // 不能写「本程序不访问网络」，那是在骗用户。
        //
        // 2.0 起工具不再使用 Windows 防火墙，规则全部落在 WFP 的专属子层里；
        // 严格模式也只是在自己的动态会话里生效，**不修改任何系统设置**。
        // 所以这里既不能说「Windows 防火墙规则」，也不能再留「除严格模式外」的例外。
        //
        // ⚠️ 这个标签是**固定宽高、不换行**的（AutoSize=false, 1120×20），
        // 所以文案**必须放得下** —— 加长之后后半句会被直接裁掉，而且不报错。
        // 自检里有一条断言专门量它（--ui-check 的「顶部安全横幅放得下」）。
        _safetyNoticeLabel.Text =
            "说明：只在专属子层里创建和删除本工具的过滤器，不修改 Windows 防火墙的任何设置" +
            "（严格模式只在本进程内生效）；默认会联网查 IP 归属、证书吊销、域名推测，都能关掉。";

        _tabAudit.Name = "_tabAudit";
        _tabAudit.Padding = new Padding(3);
        _tabAudit.Text = "记录";
        _tabAudit.UseVisualStyleBackColor = true;

        _tabDns.Name = "_tabDns";
        _tabDns.Padding = new Padding(3);
        _tabDns.Text = "DNS";
        _tabDns.UseVisualStyleBackColor = true;

        _tabTraffic.Name = "_tabTraffic";
        _tabTraffic.Padding = new Padding(3);
        _tabTraffic.Text = "流量";
        _tabTraffic.UseVisualStyleBackColor = true;

        _tabIds.Name = "_tabIds";
        _tabIds.Padding = new Padding(3);
        _tabIds.Text = "IDS";
        _tabIds.UseVisualStyleBackColor = true;

        _tabAntiScan.Name = "_tabAntiScan";
        _tabAntiScan.Padding = new Padding(3);
        _tabAntiScan.Text = "防护";
        _tabAntiScan.UseVisualStyleBackColor = true;

        // ==================================================================
        // 标签页容器
        // ==================================================================
        _tabControl.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
        _tabControl.Controls.Add(_tabConnections);
        _tabControl.Controls.Add(_tabTraffic);
        _tabControl.Controls.Add(_tabAntiScan);
        _tabControl.Controls.Add(_tabRules);
        _tabControl.Controls.Add(_tabWhitelist);
        _tabControl.Controls.Add(_tabAudit);
        _tabControl.Controls.Add(_tabDns);
        _tabControl.Controls.Add(_tabSettings);
        _tabControl.Location = new Point(24, 72);
        _tabControl.Name = "_tabControl";
        _tabControl.SelectedIndex = 0;
        _tabControl.Size = new Size(1132, 554);
        _tabControl.TabIndex = 3;
        _tabControl.SelectedIndexChanged += OnTabControlSelectedIndexChanged;

        // ==================================================================
        // 页一：联网连接
        // ==================================================================
        _tabConnections.Padding = new Padding(9);
        _tabConnections.Name = "_tabConnections";
        _tabConnections.Text = "联网连接";
        _tabConnections.UseVisualStyleBackColor = true;

        // 工具条第一行：过滤
        // ---------- 工具栏 ----------
        //
        // 排版原则（踩过坑，见 docs 里的「界面布局铁律」）：
        //   这里以前是「绝对坐标 + 固定高度 76」，每个控件写死 Location。
        //   结果窗口一缩到最小尺寸，第一行最右边的「隐藏本机回环连接」就被裁掉 ——
        //   实测该开关右边界 902 > 工具栏宽度 890，被 SelfCheck --ui-check 抓了出来。
        //
        //   现在改成「三层流式布局」：控件从左往右排，装不下自动换行，
        //   整块工具栏的高度跟着内容长。结构上不可能被裁掉。
        _toolPanel.AutoSize = true;
        _toolPanel.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _toolPanel.Dock = DockStyle.Top;
        _toolPanel.Name = "_toolPanel";

        // 停靠顺序是从后往前解析的：最后加的排最上面。
        // 所以按「搜索行 → 操作行 → 筛选行」加入，显示出来就是「筛选 / 操作 / 搜索」三行。
        _toolPanel.Controls.Add(_toolRowSearch);
        _toolPanel.Controls.Add(_toolRowActions);
        _toolPanel.Controls.Add(_toolRowFilters);

        // 每一行都是一个流式布局：从左往右排，装不下自动换行。
        _toolRowFilters.AutoSize = true;
        _toolRowFilters.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _toolRowFilters.Dock = DockStyle.Top;
        _toolRowFilters.FlowDirection = FlowDirection.LeftToRight;
        _toolRowFilters.Name = "_toolRowFilters";
        _toolRowFilters.Padding = new Padding(0, 2, 0, 2);

        _toolRowActions.AutoSize = true;
        _toolRowActions.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _toolRowActions.Dock = DockStyle.Top;
        _toolRowActions.FlowDirection = FlowDirection.LeftToRight;
        _toolRowActions.Name = "_toolRowActions";
        _toolRowActions.Padding = new Padding(0, 2, 0, 2);

        _toolRowSearch.AutoSize = true;
        _toolRowSearch.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _toolRowSearch.Dock = DockStyle.Top;
        _toolRowSearch.FlowDirection = FlowDirection.LeftToRight;
        _toolRowSearch.Name = "_toolRowSearch";
        _toolRowSearch.Padding = new Padding(0, 2, 0, 4);

        _toolRowFilters.Controls.Add(_refreshButton);
        _toolRowFilters.Controls.Add(_autoRefreshCheckBox);
        _toolRowFilters.Controls.Add(_showListenCheckBox);
        _toolRowFilters.Controls.Add(_showClosedCheckBox);
        _toolRowFilters.Controls.Add(_showOwnerlessCheckBox);
        _toolRowFilters.Controls.Add(_hideLoopbackCheckBox);

        _toolRowActions.Controls.Add(_blockButton);
        _toolRowActions.Controls.Add(_allowButton);
        _toolRowActions.Controls.Add(_whitelistButton);
        _toolRowActions.Controls.Add(_refreshRulesButton);
        _toolRowActions.Controls.Add(_selectionHintLabel);

        _toolRowSearch.Controls.Add(_searchLabel);
        _toolRowSearch.Controls.Add(_searchBox);
        _toolRowSearch.Controls.Add(_clearSearchButton);

        _refreshButton.Name = "_refreshButton";
        _refreshButton.Size = new Size(90, 28);
        _refreshButton.TabIndex = 0;
        _refreshButton.Text = "刷新";
        _refreshButton.UseVisualStyleBackColor = true;
        _refreshButton.Click += OnRefreshButtonClick;

        // 注意：下面这些控件都开了 AutoSize，所以**不再写死 Size** ——
        // 写了也会被忽略（原来的代码里写了 Size，实际宽度却由文字决定，很容易误判）。
        _autoRefreshCheckBox.AutoSize = true;
        _autoRefreshCheckBox.Name = "_autoRefreshCheckBox";
        _autoRefreshCheckBox.TabIndex = 1;
        _autoRefreshCheckBox.Text = "每 3 秒自动刷新";
        _autoRefreshCheckBox.UseVisualStyleBackColor = true;
        _autoRefreshCheckBox.Checked = true;
        _autoRefreshCheckBox.CheckedChanged += OnAutoRefreshCheckedChanged;

        _showListenCheckBox.AutoSize = true;
        _showListenCheckBox.Name = "_showListenCheckBox";
        _showListenCheckBox.TabIndex = 2;
        _showListenCheckBox.Text = "显示监听中(LISTEN)";
        _showListenCheckBox.UseVisualStyleBackColor = true;
        _showListenCheckBox.CheckedChanged += OnScanOptionChanged;

        _showClosedCheckBox.AutoSize = true;
        _showClosedCheckBox.Name = "_showClosedCheckBox";
        _showClosedCheckBox.TabIndex = 3;
        _showClosedCheckBox.Text = "显示已结束(TIME_WAIT 等)";
        _showClosedCheckBox.UseVisualStyleBackColor = true;
        _showClosedCheckBox.CheckedChanged += OnScanOptionChanged;

        _showOwnerlessCheckBox.AutoSize = true;
        _showOwnerlessCheckBox.Name = "_showOwnerlessCheckBox";
        _showOwnerlessCheckBox.TabIndex = 4;
        _showOwnerlessCheckBox.Text = "显示无进程归属的连接";
        _showOwnerlessCheckBox.UseVisualStyleBackColor = true;
        _showOwnerlessCheckBox.CheckedChanged += OnScanOptionChanged;

        _hideLoopbackCheckBox.AutoSize = true;
        _hideLoopbackCheckBox.Checked = true;
        _hideLoopbackCheckBox.CheckState = CheckState.Checked;
        _hideLoopbackCheckBox.Name = "_hideLoopbackCheckBox";
        _hideLoopbackCheckBox.TabIndex = 5;
        _hideLoopbackCheckBox.Text = "隐藏本机回环连接";
        _hideLoopbackCheckBox.UseVisualStyleBackColor = true;
        _hideLoopbackCheckBox.CheckedChanged += OnScanOptionChanged;

        _blockButton.Enabled = false;
        _blockButton.Name = "_blockButton";
        _blockButton.Size = new Size(160, 28);
        _blockButton.TabIndex = 10;
        _blockButton.Text = "阻止选中程序联网";
        _blockButton.UseVisualStyleBackColor = true;
        _blockButton.Click += OnBlockButtonClick;

        _allowButton.Enabled = false;
        _allowButton.Name = "_allowButton";
        _allowButton.Size = new Size(160, 28);
        _allowButton.TabIndex = 11;
        // 2.0 起「允许」的实质是**删掉我们自己建的阻止规则**，不是新建一条允许规则。
        // 旧名字「允许选中程序联网」听起来像后者，会让用户以为我们往防火墙里塞了放行规则。
        _allowButton.Text = "解除阻止（允许联网）";
        _allowButton.UseVisualStyleBackColor = true;
        _allowButton.Click += OnAllowButtonClick;

        // 白名单按钮的文字会**跟着选中行变化**（加入 / 移出），所以这里只给个初值。
        _whitelistButton.Enabled = false;
        _whitelistButton.Name = "_whitelistButton";
        _whitelistButton.Size = new Size(120, 28);
        _whitelistButton.TabIndex = 12;
        _whitelistButton.Text = "加入白名单";
        _whitelistButton.UseVisualStyleBackColor = true;
        _whitelistButton.Click += OnWhitelistButtonClick;

        _refreshRulesButton.Name = "_refreshRulesButton";
        _refreshRulesButton.Size = new Size(130, 28);
        _refreshRulesButton.TabIndex = 12;
        _refreshRulesButton.Text = "同步规则状态";
        _refreshRulesButton.UseVisualStyleBackColor = true;
        _refreshRulesButton.Click += OnRefreshRulesButtonClick;

        _selectionHintLabel.AutoSize = true;
        _selectionHintLabel.ForeColor = SystemColors.GrayText;
        _selectionHintLabel.Name = "_selectionHintLabel";
        _selectionHintLabel.TabIndex = 13;
        _selectionHintLabel.Text = "未选中任何连接";

        // 搜索框。
        //
        // 刻意**不做 placeholder**：那要调 user32 的 EM_SETCUEBANNER，
        // 会新增一个 P/Invoke，把「16 个原生调用」变成 17 个，还要改审计和文档。
        // 不值当 —— 用左边这个标签把用途写清楚就够了。
        _searchLabel.AutoSize = true;
        _searchLabel.ForeColor = SystemColors.GrayText;
        _searchLabel.Margin = new Padding(0, 7, 4, 0);
        _searchLabel.Name = "_searchLabel";
        _searchLabel.Text = "搜索（程序名 / PID / 远程 IP / 远程端口）：";

        _searchBox.Name = "_searchBox";
        _searchBox.Size = new Size(220, 23);
        _searchBox.TabIndex = 20;
        _searchBox.TextChanged += OnSearchTextChanged;
        _searchBox.KeyDown += OnSearchBoxKeyDown;

        _clearSearchButton.Name = "_clearSearchButton";
        _clearSearchButton.Size = new Size(70, 26);
        _clearSearchButton.TabIndex = 21;
        _clearSearchButton.Text = "清除";
        _clearSearchButton.UseVisualStyleBackColor = true;
        _clearSearchButton.Click += OnClearSearchClick;

        _connectionGrid.Dock = DockStyle.Fill;
        _connectionGrid.AllowUserToAddRows = false;
        _connectionGrid.AllowUserToDeleteRows = false;
        // 关掉自带的「实时改列宽」：它每移动一次鼠标就把整表重画一遍，慢机器上明显卡。
        // 改用 GridColumnResizer 的「预览线」方式（见那个类的说明）。
        _connectionGrid.AllowUserToResizeColumns = false;
        _connectionGrid.AllowUserToResizeRows = false;
        _connectionGrid.AlternatingRowsDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = ThemePalette.GridAlternatingRow,
        };
        _connectionGrid.AutoGenerateColumns = false;
        _connectionGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        _connectionGrid.BackgroundColor = SystemColors.Window;
        _connectionGrid.BorderStyle = BorderStyle.Fixed3D;
        _connectionGrid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        _connectionGrid.ContextMenuStrip = _gridContextMenu;
        _connectionGrid.EditMode = DataGridViewEditMode.EditProgrammatically;
        _connectionGrid.MultiSelect = false;
        _connectionGrid.Name = "_connectionGrid";
        _connectionGrid.ReadOnly = true;
        _connectionGrid.RowHeadersVisible = false;
        _connectionGrid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _connectionGrid.TabIndex = 1;
        _connectionGrid.CellMouseDown += OnGridCellMouseDown;
        _connectionGrid.ColumnHeaderMouseClick += OnConnectionGridColumnHeaderMouseClick;
        _connectionGrid.KeyDown += OnGridKeyDown;
        _connectionGrid.SelectionChanged += OnGridSelectionChanged;

        // 先加 Fill 的控件，再加 Dock=Top 的控件，这样 Top 的占上面一条、Fill 的占剩下的。
        _tabConnections.Controls.Add(_connectionGrid);
        _tabConnections.Controls.Add(_toolPanel);

        // ---------- 右键菜单 ----------
        _gridContextMenu.Items.AddRange(new ToolStripItem[] { _menuBlock, _menuAllow, _menuWhitelistAdd, _menuWhitelistRemove, _menuSeparator, _menuCopyPath, _menuOpenFolder });
        _gridContextMenu.Name = "_gridContextMenu";
        _gridContextMenu.Size = new Size(220, 120);

        _menuBlock.Name = "_menuBlock";
        _menuBlock.Size = new Size(219, 22);
        _menuBlock.Text = "阻止该程序联网";
        _menuBlock.Click += OnBlockButtonClick;

        _menuAllow.Name = "_menuAllow";
        _menuAllow.Size = new Size(219, 22);
        _menuAllow.Text = "允许该程序联网";
        _menuAllow.Click += OnAllowButtonClick;

        _menuSeparator.Name = "_menuSeparator";
        _menuSeparator.Size = new Size(216, 6);

        _menuWhitelistAdd.Name = "_menuWhitelistAdd";
        _menuWhitelistAdd.Size = new Size(219, 22);
        _menuWhitelistAdd.Text = "加入白名单";
        _menuWhitelistAdd.Click += OnWhitelistAddClick;

        _menuWhitelistRemove.Name = "_menuWhitelistRemove";
        _menuWhitelistRemove.Size = new Size(219, 22);
        _menuWhitelistRemove.Text = "移出白名单";
        _menuWhitelistRemove.Click += OnWhitelistRemoveClick;

        _menuCopyPath.Name = "_menuCopyPath";
        _menuCopyPath.Size = new Size(219, 22);
        _menuCopyPath.Text = "复制程序路径";
        _menuCopyPath.Click += OnCopyPathClick;

        _menuOpenFolder.Name = "_menuOpenFolder";
        _menuOpenFolder.Size = new Size(219, 22);
        _menuOpenFolder.Text = "在文件夹打开";
        _menuOpenFolder.Click += OnOpenContainingFolderClick;

        // ==================================================================
        // 页二：规则（本工具建的防火墙规则 —— 阻止规则和允许规则都在这里）
        // ==================================================================
        _tabRules.Padding = new Padding(9);
        _tabRules.Name = "_tabRules";
        _tabRules.Text = "黑名单";
        _tabRules.UseVisualStyleBackColor = true;

        // 这一段说明是专门为了回答「我阻止了 chrome，为什么列表里找不到它了」。
        _rulesNoticeLabel.Visible = false;
        _rulesNoticeLabel.Dock = DockStyle.Top;
        _rulesNoticeLabel.ForeColor = ThemePalette.Warning;
        _rulesNoticeLabel.Height = 46;
        _rulesNoticeLabel.Name = "_rulesNoticeLabel";
        _rulesNoticeLabel.Padding = new Padding(0, 2, 0, 0);
        _rulesNoticeLabel.Text = "被阻止的程序不会出现在「联网连接」页里 —— 它连不上网，自然也就没有连接。\r\n" +
                                 "要恢复联网：在这里删除对应的规则（封禁 IP 的规则也在这里，类型列会标出来）。";
        _rulesNoticeLabel.TextAlign = ContentAlignment.TopLeft;

        _rulesToolPanel.Dock = DockStyle.Top;
        _rulesToolPanel.Height = 110;
        _rulesToolPanel.Name = "_rulesToolPanel";
        _rulesToolPanel.Controls.Add(_rulesAddFolderButton);
        _rulesToolPanel.Controls.Add(_rulesAddIpButton);
        _rulesToolPanel.Controls.Add(_rulesRefreshButton);
        _rulesToolPanel.Controls.Add(_rulesSummaryLabel);
        _rulesToolPanel.Controls.Add(_rulesDeleteButton);
        _rulesToolPanel.Controls.Add(_rulesAddButton);
        _rulesToolPanel.Controls.Add(_rulesGroupButton);
        _rulesToolPanel.Controls.Add(_rulesDeleteGroupButton);
        _rulesToolPanel.Controls.Add(_rulesExportButton);
        _rulesToolPanel.Controls.Add(_rulesImportButton);
        _rulesToolPanel.Controls.Add(_rulesDeleteAllButton);
        _rulesToolPanel.Controls.Add(_rulesHintLabel);
        _rulesToolPanel.Controls.Add(_rulesSearchBox);
        _rulesToolPanel.Controls.Add(_rulesGroupCombo);

        _rulesRefreshButton.Location = new Point(0, 4);
        _rulesRefreshButton.Name = "_rulesRefreshButton";
        _rulesRefreshButton.Size = new Size(110, 28);
        _rulesRefreshButton.TabIndex = 0;
        _rulesRefreshButton.Text = "重新读取规则";
        _rulesRefreshButton.UseVisualStyleBackColor = true;
        _rulesRefreshButton.Click += OnRefreshRulesButtonClick;

        _rulesSummaryLabel.AutoSize = true;
        _rulesSummaryLabel.ForeColor = SystemColors.GrayText;
        _rulesSummaryLabel.Location = new Point(124, 10);
        _rulesSummaryLabel.Name = "_rulesSummaryLabel";
        _rulesSummaryLabel.Size = new Size(300, 17);
        _rulesSummaryLabel.TabIndex = 1;
        _rulesSummaryLabel.Text = "规则共 0 条";

        _rulesDeleteButton.Enabled = false;
        _rulesDeleteButton.Location = new Point(0, 42);
        _rulesDeleteButton.Name = "_rulesDeleteButton";
        _rulesDeleteButton.Size = new Size(160, 28);
        _rulesDeleteButton.TabIndex = 3;
        _rulesDeleteButton.Text = "删除选中规则";
        _rulesDeleteButton.UseVisualStyleBackColor = true;
        _rulesDeleteButton.Click += OnRulesDeleteButtonClick;

        // 黑名单也支持按路径添加（白名单有"添加程序…"，两边对称；
        // 有些程序只在后台悄悄联网，连接页里未必抓得到它）。
        _rulesAddButton.Location = new Point(168, 42);
        _rulesAddButton.Name = "_rulesAddButton";
        _rulesAddButton.Size = new Size(140, 28);
        _rulesAddButton.TabIndex = 7;
        _rulesAddButton.Text = "添加程序…";
        _rulesAddButton.UseVisualStyleBackColor = true;
        _rulesAddButton.Click += OnRulesAddButtonClick;

        _rulesAddFolderButton.Location = new Point(0, 76);
        _rulesAddFolderButton.Name = "_rulesAddFolderButton";
        _rulesAddFolderButton.Size = new Size(160, 28);
        _rulesAddFolderButton.TabIndex = 12;
        _rulesAddFolderButton.Text = "添加文件夹…";
        _rulesAddFolderButton.UseVisualStyleBackColor = true;
        _rulesAddFolderButton.Click += OnRulesAddFolderButtonClick;

        // 6.4.3：黑名单页直接添加 IP。这里封的是单个 IP，
        // 同一 IP 上的其它服务也会一起被拦；确认框里会写清楚。
        _rulesAddIpButton.Location = new Point(336, 76);
        _rulesAddIpButton.Name = "_rulesAddIpButton";
        _rulesAddIpButton.Size = new Size(110, 28);
        _rulesAddIpButton.TabIndex = 14;
        _rulesAddIpButton.Text = "添加 IP…";
        _rulesAddIpButton.UseVisualStyleBackColor = true;
        _rulesAddIpButton.Click += OnAddIpRuleClick;

        // 6.0：按分组批量删除。只有在下拉框选中具体分组时才可用，
        // 「全部分组 / 未分组」不允许，避免一键误删。
        _rulesDeleteGroupButton.Enabled = false;
        _rulesDeleteGroupButton.ForeColor = ThemePalette.Danger;
        _rulesDeleteGroupButton.Location = new Point(168, 76);
        _rulesDeleteGroupButton.Name = "_rulesDeleteGroupButton";
        _rulesDeleteGroupButton.Size = new Size(160, 28);
        _rulesDeleteGroupButton.TabIndex = 13;
        _rulesDeleteGroupButton.Text = "删除本组规则…";
        _rulesDeleteGroupButton.UseVisualStyleBackColor = true;
        _rulesDeleteGroupButton.Click += OnRulesDeleteGroupClick;

        _rulesGroupButton.Enabled = false;
        _rulesGroupButton.Location = new Point(316, 42);
        _rulesGroupButton.Name = "_rulesGroupButton";
        _rulesGroupButton.Size = new Size(110, 28);
        _rulesGroupButton.TabIndex = 8;
        _rulesGroupButton.Text = "分组…";
        _rulesGroupButton.UseVisualStyleBackColor = true;
        _rulesGroupButton.Click += OnRulesGroupButtonClick;

        _rulesExportButton.Location = new Point(436, 42);
        _rulesExportButton.Name = "_rulesExportButton";
        _rulesExportButton.Size = new Size(100, 28);
        _rulesExportButton.TabIndex = 9;
        _rulesExportButton.Text = "导出…";
        _rulesExportButton.UseVisualStyleBackColor = true;
        _rulesExportButton.Click += OnExportBlocklistButtonClick;

        _rulesImportButton.Location = new Point(544, 42);
        _rulesImportButton.Name = "_rulesImportButton";
        _rulesImportButton.Size = new Size(100, 28);
        _rulesImportButton.TabIndex = 10;
        _rulesImportButton.Text = "导入…";
        _rulesImportButton.UseVisualStyleBackColor = true;
        _rulesImportButton.Click += OnImportBlocklistButtonClick;

        _rulesGroupCombo.DropDownStyle = ComboBoxStyle.DropDownList;
        _rulesGroupCombo.Location = new Point(340, 8);
        _rulesGroupCombo.Name = "_rulesGroupCombo";
        _rulesGroupCombo.Size = new Size(130, 23);
        _rulesGroupCombo.TabIndex = 11;
        _rulesGroupCombo.SelectedIndexChanged += OnBlockGroupFilterChanged;

        // ⚠️ 这是不可撤销的批量操作：和普通按钮分开摆（挪到第一行最右）、用红色文字，
        //    避免手一滑就把所有规则删光。确认框里仍会列出条数并要求两次确认。
        _rulesDeleteAllButton.ForeColor = ThemePalette.Danger;
        _rulesDeleteAllButton.Location = new Point(900, 4);
        _rulesDeleteAllButton.Name = "_rulesDeleteAllButton";
        _rulesDeleteAllButton.Size = new Size(200, 28);
        _rulesDeleteAllButton.TabIndex = 4;
        _rulesDeleteAllButton.Text = "清空黑名单";
        _rulesDeleteAllButton.UseVisualStyleBackColor = true;
        _rulesDeleteAllButton.Click += OnRulesDeleteAllButtonClick;

        _rulesHintLabel.AutoSize = true;
        _rulesHintLabel.ForeColor = SystemColors.GrayText;
        _rulesHintLabel.Location = new Point(652, 47);
        _rulesHintLabel.Name = "_rulesHintLabel";
        _rulesHintLabel.Size = new Size(300, 17);
        _rulesHintLabel.TabIndex = 5;
        _rulesHintLabel.Text = "未选中任何规则";

        // 规则页搜索：规则一多就只能靠眼睛找，这里按 程序名 / 路径 / 规则名 / 到期 过滤。
        _rulesSearchBox.Location = new Point(480, 8);
        _rulesSearchBox.Name = "_rulesSearchBox";
        _rulesSearchBox.PlaceholderText = "搜索：程序名 / 路径 / 规则名";
        _rulesSearchBox.Size = new Size(280, 23);
        _rulesSearchBox.TabIndex = 6;
        _rulesSearchBox.TextChanged += OnRulesSearchTextChanged;

        _rulesGrid.Dock = DockStyle.Fill;
        _rulesGrid.AllowUserToAddRows = false;
        _rulesGrid.AllowUserToDeleteRows = false;
        _rulesGrid.AllowUserToResizeRows = false;
        _rulesGrid.AlternatingRowsDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = ThemePalette.GridAlternatingRow,
        };
        _rulesGrid.AutoGenerateColumns = false;
        _rulesGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        _rulesGrid.BackgroundColor = SystemColors.Window;
        _rulesGrid.BorderStyle = BorderStyle.Fixed3D;
        _rulesGrid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        _rulesGrid.EditMode = DataGridViewEditMode.EditProgrammatically;
        _rulesGrid.MultiSelect = false;
        _rulesGrid.Name = "_rulesGrid";
        _rulesGrid.ReadOnly = true;
        _rulesGrid.RowHeadersVisible = false;
        _rulesGrid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _rulesGrid.TabIndex = 1;
        _rulesGrid.CellMouseDown += OnRulesGridCellMouseDown;
        _rulesGrid.KeyDown += OnRulesGridKeyDown;
        _rulesGrid.SelectionChanged += OnRulesGridSelectionChanged;

        // 先加 Fill，再加 Dock=Top 的，顺序决定谁占外面一条：最后加的最靠外。
        _tabRules.Controls.Add(_rulesGrid);
        _tabRules.Controls.Add(_rulesToolPanel);

        // ==================================================================
        // 页三：严格模式下白名单
        //
        // 为什么单独一页（而不是和黑名单挤在「规则」页里）：
        //   黑名单 = "谁不许上网"，随时生效；白名单 = "严格模式下谁可以上网"，
        //   只有在严格模式开着的时候才有意义。混在一张表里，用户根本分不清
        //   "删除这条规则"到底是解除了阻止，还是把它踢出了白名单。
        // ==================================================================
        _tabWhitelist.Padding = new Padding(9);
        _tabWhitelist.Name = "_tabWhitelist";
        _tabWhitelist.Text = "严格模式下白名单";
        _tabWhitelist.UseVisualStyleBackColor = true;

        _whitelistNoticeLabel.Visible = false;
        _whitelistNoticeLabel.Dock = DockStyle.Top;
        _whitelistNoticeLabel.ForeColor = ThemePalette.Warning;
        _whitelistNoticeLabel.Height = 80;
        _whitelistNoticeLabel.Name = "_whitelistNoticeLabel";
        _whitelistNoticeLabel.Padding = new Padding(0, 2, 0, 0);
        _whitelistNoticeLabel.Text = "白名单只在「严格模式」下起作用：严格模式开着时，只有这里列出的程序" +
                                     "（以及系统必需程序）能上网。\r\n" +
                                     "规则里的「范围」会一起生效：例如 TCP 443 只放行 443，不会放行整个程序。\r\n" +
                                     "严格模式没开时，这些规则不会限制任何东西。";
        _whitelistNoticeLabel.TextAlign = ContentAlignment.TopLeft;

        _whitelistToolPanel.Dock = DockStyle.Top;
        _whitelistToolPanel.Height = 110;
        _whitelistToolPanel.Name = "_whitelistToolPanel";
        _whitelistToolPanel.Controls.Add(_whitelistAddFolderButton);
        _whitelistToolPanel.Controls.Add(_whitelistRefreshButton);
        _whitelistToolPanel.Controls.Add(_whitelistSummaryLabel);
        _whitelistToolPanel.Controls.Add(_whitelistSearchBox);
        _whitelistToolPanel.Controls.Add(_whitelistRemoveButton);
        _whitelistToolPanel.Controls.Add(_whitelistAddButton);
        _whitelistToolPanel.Controls.Add(_whitelistGroupButton);
        _whitelistToolPanel.Controls.Add(_whitelistDeleteGroupButton);
        _whitelistToolPanel.Controls.Add(_whitelistExportButton);
        _whitelistToolPanel.Controls.Add(_whitelistImportButton);
        _whitelistToolPanel.Controls.Add(_whitelistHintLabel);
        _whitelistToolPanel.Controls.Add(_whitelistClearButton);
        _whitelistToolPanel.Controls.Add(_whitelistGroupCombo);

        _whitelistRefreshButton.Location = new Point(0, 4);
        _whitelistRefreshButton.Name = "_whitelistRefreshButton";
        _whitelistRefreshButton.Size = new Size(110, 28);
        _whitelistRefreshButton.TabIndex = 0;
        _whitelistRefreshButton.Text = "重新读取";
        _whitelistRefreshButton.UseVisualStyleBackColor = true;
        _whitelistRefreshButton.Click += OnRefreshRulesButtonClick;

        _whitelistSummaryLabel.AutoSize = true;
        _whitelistSummaryLabel.ForeColor = SystemColors.GrayText;
        _whitelistSummaryLabel.Location = new Point(124, 10);
        _whitelistSummaryLabel.Name = "_whitelistSummaryLabel";
        _whitelistSummaryLabel.Size = new Size(300, 17);
        _whitelistSummaryLabel.TabIndex = 1;
        _whitelistSummaryLabel.Text = "白名单共 0 个程序";

        _whitelistSearchBox.Location = new Point(480, 8);
        _whitelistSearchBox.Name = "_whitelistSearchBox";
        _whitelistSearchBox.PlaceholderText = "搜索：程序名 / 路径 / 规则名";
        _whitelistSearchBox.Size = new Size(280, 23);
        _whitelistSearchBox.TabIndex = 2;
        _whitelistSearchBox.TextChanged += OnWhitelistSearchTextChanged;

        _whitelistGroupCombo.DropDownStyle = ComboBoxStyle.DropDownList;
        _whitelistGroupCombo.Location = new Point(340, 8);
        _whitelistGroupCombo.Name = "_whitelistGroupCombo";
        _whitelistGroupCombo.Size = new Size(130, 23);
        _whitelistGroupCombo.TabIndex = 6;
        _whitelistGroupCombo.SelectedIndexChanged += OnAllowGroupFilterChanged;

        _whitelistRemoveButton.Enabled = false;
        _whitelistRemoveButton.Location = new Point(0, 42);
        _whitelistRemoveButton.Name = "_whitelistRemoveButton";
        _whitelistRemoveButton.Size = new Size(160, 28);
        _whitelistRemoveButton.TabIndex = 3;
        _whitelistRemoveButton.Text = "移出白名单";
        _whitelistRemoveButton.UseVisualStyleBackColor = true;
        _whitelistRemoveButton.Click += OnWhitelistRemoveButtonClick;

        _whitelistGroupButton.Enabled = false;
        _whitelistGroupButton.Location = new Point(320, 42);
        _whitelistGroupButton.Name = "_whitelistGroupButton";
        _whitelistGroupButton.Size = new Size(110, 28);
        _whitelistGroupButton.TabIndex = 7;
        _whitelistGroupButton.Text = "分组…";
        _whitelistGroupButton.UseVisualStyleBackColor = true;
        _whitelistGroupButton.Click += OnWhitelistGroupButtonClick;

        _whitelistExportButton.Location = new Point(440, 42);
        _whitelistExportButton.Name = "_whitelistExportButton";
        _whitelistExportButton.Size = new Size(100, 28);
        _whitelistExportButton.TabIndex = 8;
        _whitelistExportButton.Text = "导出…";
        _whitelistExportButton.UseVisualStyleBackColor = true;
        _whitelistExportButton.Click += OnExportWhitelistButtonClick;

        _whitelistImportButton.Location = new Point(548, 42);
        _whitelistImportButton.Name = "_whitelistImportButton";
        _whitelistImportButton.Size = new Size(100, 28);
        _whitelistImportButton.TabIndex = 9;
        _whitelistImportButton.Text = "导入…";
        _whitelistImportButton.UseVisualStyleBackColor = true;
        _whitelistImportButton.Click += OnImportWhitelistButtonClick;

        // 严格模式下，没进白名单的程序**连不上网**，因此也不会出现在「联网连接」页里 ——
        // 那种情况下只能按路径添加，否则用户会被"想加却找不到它"卡死。
        _whitelistAddButton.Location = new Point(168, 42);
        _whitelistAddButton.Name = "_whitelistAddButton";
        _whitelistAddButton.Size = new Size(140, 28);
        _whitelistAddButton.TabIndex = 3;
        _whitelistAddButton.Text = "添加程序…";
        _whitelistAddButton.UseVisualStyleBackColor = true;
        _whitelistAddButton.Click += OnWhitelistAddButtonClick;

        _whitelistAddFolderButton.Location = new Point(0, 76);
        _whitelistAddFolderButton.Name = "_whitelistAddFolderButton";
        _whitelistAddFolderButton.Size = new Size(160, 28);
        _whitelistAddFolderButton.TabIndex = 10;
        _whitelistAddFolderButton.Text = "添加文件夹…";
        _whitelistAddFolderButton.UseVisualStyleBackColor = true;
        _whitelistAddFolderButton.Click += OnWhitelistAddFolderButtonClick;

        _whitelistDeleteGroupButton.Enabled = false;
        _whitelistDeleteGroupButton.ForeColor = ThemePalette.Danger;
        _whitelistDeleteGroupButton.Location = new Point(168, 76);
        _whitelistDeleteGroupButton.Name = "_whitelistDeleteGroupButton";
        _whitelistDeleteGroupButton.Size = new Size(160, 28);
        _whitelistDeleteGroupButton.TabIndex = 11;
        _whitelistDeleteGroupButton.Text = "删除本组规则…";
        _whitelistDeleteGroupButton.UseVisualStyleBackColor = true;
        _whitelistDeleteGroupButton.Click += OnWhitelistDeleteGroupClick;

        _whitelistHintLabel.AutoSize = true;
        _whitelistHintLabel.ForeColor = SystemColors.GrayText;
        _whitelistHintLabel.Location = new Point(656, 47);
        _whitelistHintLabel.Name = "_whitelistHintLabel";
        _whitelistHintLabel.Size = new Size(300, 17);
        _whitelistHintLabel.TabIndex = 4;
        _whitelistHintLabel.Text = "未选中任何程序";

        _whitelistClearButton.ForeColor = ThemePalette.Danger;
        _whitelistClearButton.Location = new Point(900, 4);
        _whitelistClearButton.Name = "_whitelistClearButton";
        _whitelistClearButton.Size = new Size(200, 28);
        _whitelistClearButton.TabIndex = 5;
        _whitelistClearButton.Text = "清空白名单";
        _whitelistClearButton.UseVisualStyleBackColor = true;
        _whitelistClearButton.Click += OnWhitelistClearButtonClick;

        _whitelistGrid.Dock = DockStyle.Fill;
        _whitelistGrid.AllowUserToAddRows = false;
        _whitelistGrid.AllowUserToDeleteRows = false;
        _whitelistGrid.AllowUserToResizeRows = false;
        _whitelistGrid.AlternatingRowsDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = ThemePalette.GridAlternatingRow,
        };
        _whitelistGrid.AutoGenerateColumns = false;
        _whitelistGrid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        _whitelistGrid.BackgroundColor = SystemColors.Window;
        _whitelistGrid.BorderStyle = BorderStyle.Fixed3D;
        _whitelistGrid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        _whitelistGrid.EditMode = DataGridViewEditMode.EditProgrammatically;
        _whitelistGrid.MultiSelect = false;
        _whitelistGrid.Name = "_whitelistGrid";
        _whitelistGrid.ReadOnly = true;
        _whitelistGrid.RowHeadersVisible = false;
        _whitelistGrid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _whitelistGrid.TabIndex = 1;
        _whitelistGrid.CellMouseDown += OnWhitelistGridCellMouseDown;
        _whitelistGrid.KeyDown += OnWhitelistGridKeyDown;
        _whitelistGrid.SelectionChanged += OnWhitelistGridSelectionChanged;

        _tabWhitelist.Controls.Add(_whitelistGrid);
        _tabWhitelist.Controls.Add(_whitelistToolPanel);

        // ==================================================================
        // 页三：设置
        // ==================================================================
        _tabSettings.AutoScroll = true;
        _tabSettings.Padding = new Padding(9);
        _tabSettings.Name = "_tabSettings";
        _tabSettings.Text = "设置";
        _tabSettings.UseVisualStyleBackColor = true;
        _tabSettings.Resize += OnSettingsTabResize;

        // 这一页有四个分区，竖向放不下，所以标签页开了 AutoScroll。
        //
        // 这里用绝对坐标是可以的，因为**每个分区的高度都是写死的**，
        // 不存在「内容把容器撑大」的情况 —— 那正是之前压住按钮的 bug 根因。
        // 分区内部仍然全部用 Dock 布局（见下面「开机自启」面板的说明）。
        _settingsNoticeLabel.AutoSize = true;
        _settingsNoticeLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left;
        _settingsNoticeLabel.ForeColor = ThemePalette.Warning;
        _settingsNoticeLabel.Location = new Point(6, 6);
        _settingsNoticeLabel.MaximumSize = new Size(1060, 0);
        _settingsNoticeLabel.Name = "_settingsNoticeLabel";
        _settingsNoticeLabel.Size = new Size(900, 60);
        _settingsNoticeLabel.TabIndex = 0;
        _settingsNoticeLabel.Visible = false;
        _settingsNoticeLabel.Text =
            "开机自启的原理：在 Windows「任务计划程序」里创建一条名为 WinAppGuard 的任务，" +
            "让你每次登录 Windows 时自动启动本程序并最小化到托盘。" +
            "它使用「最高权限运行」，所以开机启动时不会弹出 UAC 确认框。\r\n" +
            "这是本程序唯一一处会写入系统持久化配置的地方 —— 你可以随时在下面关掉，" +
            "也可以自己打开 taskschd.msc 手动删除。";

        _autostartPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left;
        _autostartPanel.Location = new Point(6, 6);
        _autostartPanel.Name = "_autostartPanel";
        _autostartPanel.Size = new Size(1060, 248);
        _autostartPanel.TabIndex = 1;
        _autostartPanel.Text = "开机自启";

        // 面板内一律用 Dock 排版，不用绝对坐标。
        //
        // 为什么：这里的「任务详情」字数随状态变化很大（未开启 1 行 / 已开启 6 行 / 配置不符 8 行）。
        // 之前用「AutoSize 标签 + 绝对坐标 + 固定高度的容器」，内容一长就往下长出去盖住了下面的按钮 ——
        // 这是真实发生过的 bug。停靠布局从结构上就不可能重叠：
        // 按钮钉死在底部，状态钉死在顶部，详情占中间剩下的地方，装不下就自己出滚动条。
        _autostartPanel.Controls.Add(_autostartDetailHost);
        _autostartPanel.Controls.Add(_autostartStatusLabel);
        _autostartPanel.Controls.Add(_autostartButtons);

        _autostartStatusLabel.Dock = DockStyle.Top;
        _autostartStatusLabel.Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold, GraphicsUnit.Point);
        _autostartStatusLabel.Height = 32;
        _autostartStatusLabel.Name = "_autostartStatusLabel";
        _autostartStatusLabel.Padding = new Padding(12, 0, 0, 0);
        _autostartStatusLabel.TabIndex = 0;
        _autostartStatusLabel.Text = "当前状态：检测中…";
        _autostartStatusLabel.TextAlign = ContentAlignment.MiddleLeft;

        // 详情区开了 AutoScroll：内容装不下时出滚动条，而不是溢出去压住别的控件。
        _autostartDetailHost.AutoScroll = true;
        _autostartDetailHost.Dock = DockStyle.Fill;
        _autostartDetailHost.Name = "_autostartDetailHost";
        _autostartDetailHost.TabIndex = 1;
        _autostartDetailHost.Controls.Add(_autostartDetailLabel);

        _autostartDetailLabel.AutoSize = true;
        _autostartDetailLabel.ForeColor = SystemColors.GrayText;
        _autostartDetailLabel.Location = new Point(14, 0);
        _autostartDetailLabel.MaximumSize = new Size(1040, 0);
        _autostartDetailLabel.Name = "_autostartDetailLabel";
        _autostartDetailLabel.Size = new Size(400, 60);
        _autostartDetailLabel.TabIndex = 0;
        _autostartDetailLabel.Text = "";

        _autostartButtons.Dock = DockStyle.Bottom;
        _autostartButtons.Height = 48;
        _autostartButtons.Name = "_autostartButtons";
        _autostartButtons.TabIndex = 2;
        _autostartButtons.Controls.Add(_enableAutostartButton);
        _autostartButtons.Controls.Add(_disableAutostartButton);
        _autostartButtons.Controls.Add(_refreshAutostartButton);

        _enableAutostartButton.Location = new Point(14, 8);
        _enableAutostartButton.Name = "_enableAutostartButton";
        _enableAutostartButton.Size = new Size(180, 32);
        _enableAutostartButton.TabIndex = 0;
        _enableAutostartButton.Text = "开启开机自启";
        _enableAutostartButton.UseVisualStyleBackColor = true;
        _enableAutostartButton.Click += OnEnableAutoStartClick;

        _disableAutostartButton.Location = new Point(204, 8);
        _disableAutostartButton.Name = "_disableAutostartButton";
        _disableAutostartButton.Size = new Size(180, 32);
        _disableAutostartButton.TabIndex = 1;
        _disableAutostartButton.Text = "关闭开机自启";
        _disableAutostartButton.UseVisualStyleBackColor = true;
        _disableAutostartButton.Click += OnDisableAutoStartClick;

        _refreshAutostartButton.Location = new Point(394, 8);
        _refreshAutostartButton.Name = "_refreshAutostartButton";
        _refreshAutostartButton.Size = new Size(150, 32);
        _refreshAutostartButton.TabIndex = 2;
        _refreshAutostartButton.Text = "重新读取状态";
        _refreshAutostartButton.UseVisualStyleBackColor = true;
        _refreshAutostartButton.Click += OnRefreshAutoStartClick;

        // 直接把任务计划程序里的原始定义摆出来给用户看，这是最彻底的透明。
        _taskXmlPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left;
        // ---------- 严格模式（高级）----------
        //
        // 刻意**不用复选框**当开关：复选框一点就生效，而这个开关会把「默认出站动作」
        // 改成「阻止」—— 误触的代价是整台机器上不了网。按钮点击天然会走到确认框。
        _strictModePanel.Location = new Point(6, 552);
        _strictModePanel.Name = "_strictModePanel";
        _strictModePanel.Size = new Size(1060, 230);
        _strictModePanel.TabIndex = 4;
        _strictModePanel.TabStop = false;
        _strictModePanel.Text = "严格模式（高级）";
        _strictModePanel.Controls.Add(_strictModeDetailLabel);
        _strictModePanel.Controls.Add(_strictModeStatusLabel);
        _strictModePanel.Controls.Add(_strictModeButtons);

        _strictModeStatusLabel.Dock = DockStyle.Top;
        _strictModeStatusLabel.Name = "_strictModeStatusLabel";
        _strictModeStatusLabel.Size = new Size(1054, 22);
        _strictModeStatusLabel.TabIndex = 0;
        _strictModeStatusLabel.Text = "当前状态：检测中…";

        _strictModeDetailLabel.Dock = DockStyle.Fill;
        _strictModeDetailLabel.Name = "_strictModeDetailLabel";
        _strictModeDetailLabel.Padding = new Padding(8, 4, 8, 0);
        _strictModeDetailLabel.Size = new Size(1054, 160);
        _strictModeDetailLabel.TabIndex = 1;

        _strictModeButtons.Dock = DockStyle.Bottom;
        _strictModeButtons.Name = "_strictModeButtons";
        _strictModeButtons.Size = new Size(1054, 44);
        _strictModeButtons.TabIndex = 2;
        _strictModeButtons.Controls.Add(_strictModeToggleButton);
        _strictModeButtons.Controls.Add(_refreshStrictModeButton);
        _strictModeButtons.Controls.Add(_lockdown30Button);
        _strictModeButtons.Controls.Add(_lockdown2hButton);

        _strictModeToggleButton.Location = new Point(14, 8);
        _strictModeToggleButton.Name = "_strictModeToggleButton";
        _strictModeToggleButton.Size = new Size(200, 32);
        _strictModeToggleButton.TabIndex = 0;
        _strictModeToggleButton.Text = "开启严格模式…";
        _strictModeToggleButton.UseVisualStyleBackColor = true;
        _strictModeToggleButton.Click += OnStrictModeToggleClick;

        _refreshStrictModeButton.Location = new Point(224, 8);
        _refreshStrictModeButton.Name = "_refreshStrictModeButton";
        _refreshStrictModeButton.Size = new Size(150, 32);
        _refreshStrictModeButton.TabIndex = 1;
        _refreshStrictModeButton.Text = "重新读取状态";
        _refreshStrictModeButton.UseVisualStyleBackColor = true;
        _refreshStrictModeButton.Click += OnRefreshStrictModeClick;

        // 3.5：临时锁网。复用严格模式的会话，到点自动撤销。
        _lockdown30Button.Location = new Point(390, 8);
        _lockdown30Button.Name = "_lockdown30Button";
        _lockdown30Button.Size = new Size(200, 32);
        _lockdown30Button.TabIndex = 2;
        _lockdown30Button.Text = "临时锁网 30 分钟";
        _lockdown30Button.UseVisualStyleBackColor = true;
        _lockdown30Button.Click += OnLockdown30Click;

        _lockdown2hButton.Location = new Point(600, 8);
        _lockdown2hButton.Name = "_lockdown2hButton";
        _lockdown2hButton.Size = new Size(200, 32);
        _lockdown2hButton.TabIndex = 3;
        _lockdown2hButton.Text = "临时锁网 2 小时";
        _lockdown2hButton.UseVisualStyleBackColor = true;
        _lockdown2hButton.Click += OnLockdown2hClick;

        // 因为上面插了一整块，任务定义面板整体往下挪。
        // 默认折叠：这块 XML 只有极少数场景要看，常驻会白占 220px，把设置页拉得很长。
        // 想看的人点上面的「查看任务计划原始定义…」展开。
        _taskXmlPanel.Location = new Point(6, 828);
        _taskXmlPanel.Name = "_taskXmlPanel";
        _taskXmlPanel.Size = new Size(1060, 220);
        _taskXmlPanel.TabIndex = 3;
        _taskXmlPanel.Text = "任务计划程序里的原始定义（只读，实时读取）";
        _taskXmlPanel.Visible = false;
        _taskXmlPanel.Controls.Add(_taskXmlBox);

        _taskXmlBox.Dock = DockStyle.Fill;
        _taskXmlBox.Font = new Font("Consolas", 9F, FontStyle.Regular, GraphicsUnit.Point);
        _taskXmlBox.Location = new Point(3, 19);
        _taskXmlBox.Multiline = true;
        _taskXmlBox.Name = "_taskXmlBox";
        _taskXmlBox.ReadOnly = true;
        _taskXmlBox.ScrollBars = ScrollBars.Both;
        _taskXmlBox.TabIndex = 0;
        _taskXmlBox.WordWrap = false;

        // XML 面板默认折叠，用这个按钮展开/收起。
        _toggleTaskXmlButton.Location = new Point(6, 794);
        _toggleTaskXmlButton.Name = "_toggleTaskXmlButton";
        _toggleTaskXmlButton.Size = new Size(240, 28);
        _toggleTaskXmlButton.TabIndex = 4;
        _toggleTaskXmlButton.Text = "查看任务计划原始定义…";
        _toggleTaskXmlButton.UseVisualStyleBackColor = true;
        _toggleTaskXmlButton.Click += OnToggleTaskXmlClick;

        // ---------- 数据与隐私 ----------
        // 单独做一块，是为了正面回答「这工具会不会偷偷把我的数据传出去」。
        //
        // 排版说明（踩过坑的，见 docs 里的「界面布局铁律」）：
        //   这块上面的说明文字比较长，而下面那两行开关是固定高度。
        //   以前用「AutoSize 标签 + 绝对坐标 + 固定高度容器」，文字一长就会压住下面的控件。
        //   现在改成停靠布局：文字区 Dock=Fill 且开 AutoScroll（装不下就出滚动条，不会溢出去），
        //   日志和开关一起钉在底部（Dock=Bottom）。从结构上不可能重叠。
        _privacyPanel.Anchor = AnchorStyles.Top | AnchorStyles.Left;
        _privacyPanel.Location = new Point(6, 264);
        _privacyPanel.Name = "_privacyPanel";
        _privacyPanel.Size = new Size(1060, 280);
        _privacyPanel.TabIndex = 2;
        _privacyPanel.Text = "数据与隐私";

        // 先加 Fill 的、再加 Bottom 的：停靠顺序是从后往前解析，
        // 所以后加的 Bottom 先拿走底部，先加的 Fill 拿剩下中间的区域。
        _privacyPanel.Controls.Add(_privacyScrollHost);
        _privacyPanel.Controls.Add(_privacyBottomPanel);

        _privacyScrollHost.AutoScroll = true;
        _privacyScrollHost.Dock = DockStyle.Fill;
        _privacyScrollHost.Name = "_privacyScrollHost";
        _privacyScrollHost.TabIndex = 0;
        _privacyScrollHost.Controls.Add(_privacyLabel);

        // ⚠️ 措辞必须和实际行为一致：现在有**三处**会联网，不能再写「本程序不含网络代码」。
        // 一处是本程序自己的代码（IP 归属查询），一处是 Windows 证书服务代表程序发起的
        // （证书吊销检查），第三处是 2.1 的域名推测（读本机 DNS 缓存，条目过期时可能补发查询）。
        // 写含糊了就是在骗用户。
        _privacyLabel.AutoSize = true;
        _privacyLabel.Location = new Point(14, 8);
        _privacyLabel.MaximumSize = new Size(1010, 0);
        _privacyLabel.Name = "_privacyLabel";
        _privacyLabel.Size = new Size(600, 60);
        _privacyLabel.TabIndex = 0;
        _privacyLabel.Text =
            "本程序有五处会联网，都可以关掉：\r\n" +
            "· IP 归属查询（默认开启，本页可关）：把远程 IP 发到 whois.cymru.com 查归属；" +
            "只发远程 IP，不发进程名、路径、端口等本机信息，局域网和本机地址不会发出。\r\n" +
            "· 证书吊销检查（默认开启，本页可关）：Windows 证书服务代表本程序查询 CA 服务器。\r\n" +
            "· 域名推测（默认开启，「记录」页可关）：读本机 DNS 缓存标注域名；" +
            "缓存缺失且条目过期时可能补发一次查询，关掉后完全不发包。\r\n" +
            "· VirusTotal 文件信誉（默认关闭，「文件信誉…」里可开）：只把文件 SHA256 发到 virustotal.com，" +
            "不上传文件；只有你点击「查询 VirusTotal」时才发。\r\n" +
            "· abuse.ch 文件信誉（默认开启，「文件信誉…」里可关）：只把文件 SHA256 发到 yaraify-api.abuse.ch / " +
            "mb-api.abuse.ch，不上传文件；联网连接页当前可见、本地库未命中的 exe 会自动查询（最多 10 次/分钟），也可在对话框手动查询。\r\n" +
            "五处都关掉之后不再产生任何网络流量；日志只写在本机下面这个目录里，不会发送到任何地方：";

        _privacyBottomPanel.Dock = DockStyle.Bottom;
        _privacyBottomPanel.Height = 138;
        _privacyBottomPanel.Name = "_privacyBottomPanel";
        _privacyBottomPanel.TabIndex = 1;
        _privacyBottomPanel.Controls.Add(_logPathLabel);
        _privacyBottomPanel.Controls.Add(_openLogFolderButton);
        _privacyBottomPanel.Controls.Add(_diagnosticBundleButton);
        _privacyBottomPanel.Controls.Add(_fileReputationSettingsButton);
        _privacyBottomPanel.Controls.Add(_checkRevocationCheckBox);
        _privacyBottomPanel.Controls.Add(_checkIpOwnershipCheckBox);

        _logPathLabel.AutoSize = true;
        _logPathLabel.ForeColor = SystemColors.GrayText;
        _logPathLabel.Location = new Point(14, 4);
        _logPathLabel.Name = "_logPathLabel";
        _logPathLabel.Size = new Size(600, 17);
        _logPathLabel.TabIndex = 0;
        _logPathLabel.Text = "";

        _openLogFolderButton.Location = new Point(14, 26);
        _openLogFolderButton.Name = "_openLogFolderButton";
        _openLogFolderButton.Size = new Size(160, 30);
        _openLogFolderButton.TabIndex = 1;
        _openLogFolderButton.Text = "打开日志目录";
        _openLogFolderButton.UseVisualStyleBackColor = true;
        _openLogFolderButton.Click += OnOpenLogFolderClick;

        _diagnosticBundleButton.Location = new Point(182, 26);
        _diagnosticBundleButton.Name = "_diagnosticBundleButton";
        _diagnosticBundleButton.Size = new Size(180, 30);
        _diagnosticBundleButton.TabIndex = 2;
        _diagnosticBundleButton.Text = "生成诊断包…";
        _diagnosticBundleButton.UseVisualStyleBackColor = true;
        _diagnosticBundleButton.Click += OnDiagnosticBundleClick;

        _fileReputationSettingsButton.Location = new Point(370, 26);
        _fileReputationSettingsButton.Name = "_fileReputationSettingsButton";
        _fileReputationSettingsButton.Size = new Size(170, 30);
        _fileReputationSettingsButton.TabIndex = 3;
        _fileReputationSettingsButton.Text = "文件信誉…";
        _fileReputationSettingsButton.UseVisualStyleBackColor = true;
        _fileReputationSettingsButton.Click += OnFileReputationSettingsClick;

        // 默认勾选：吊销状态查得准。代价是会有网络流量，界面上已经说清楚了。
        _checkRevocationCheckBox.AutoSize = true;
        _checkRevocationCheckBox.Checked = true;
        _checkRevocationCheckBox.CheckState = CheckState.Checked;
        _checkRevocationCheckBox.Location = new Point(16, 66);
        _checkRevocationCheckBox.Name = "_checkRevocationCheckBox";
        _checkRevocationCheckBox.Size = new Size(400, 21);
        _checkRevocationCheckBox.TabIndex = 2;
        _checkRevocationCheckBox.Text = "检查证书吊销状态（会联网查询 CA 服务器，取消勾选则完全零网络）";
        _checkRevocationCheckBox.UseVisualStyleBackColor = true;
        _checkRevocationCheckBox.CheckedChanged += OnRevocationModeChanged;

        // IP 归属查询开关。
        // 这里先把默认值摆上（默认开启），真实值随后由 settings.json 覆盖（见 MainForm.cs）。
        // 文案必须写清楚「会把远程 IP 发到哪里」，只写「查询归属」是不够的。
        _checkIpOwnershipCheckBox.AutoSize = true;
        _checkIpOwnershipCheckBox.Checked = true;
        _checkIpOwnershipCheckBox.CheckState = CheckState.Checked;
        _checkIpOwnershipCheckBox.Location = new Point(16, 96);
        _checkIpOwnershipCheckBox.Name = "_checkIpOwnershipCheckBox";
        _checkIpOwnershipCheckBox.Size = new Size(400, 21);
        _checkIpOwnershipCheckBox.TabIndex = 3;
        _checkIpOwnershipCheckBox.Text =
            "查询 IP 归属（会把远程 IP 发送到 whois.cymru.com，取消勾选则完全不发）";
        _checkIpOwnershipCheckBox.UseVisualStyleBackColor = true;
        _checkIpOwnershipCheckBox.CheckedChanged += OnIpOwnershipChanged;

        _tabSettings.Controls.Add(_taskXmlPanel);
        _tabSettings.Controls.Add(_toggleTaskXmlButton);
        _tabSettings.Controls.Add(_strictModePanel);
        _tabSettings.Controls.Add(_privacyPanel);
        _tabSettings.Controls.Add(_autostartPanel);

        // ---------- 退出按钮 ----------
        _exitButton.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
        _exitButton.Location = new Point(24, 638);
        _exitButton.Name = "_exitButton";
        _exitButton.Size = new Size(120, 34);
        _exitButton.TabIndex = 4;
        _exitButton.Text = "最小化到托盘";
        _exitButton.UseVisualStyleBackColor = true;
        _exitButton.Click += OnExitButtonClick;

        // ---------- 底部状态栏 ----------
        _statusStrip.Items.AddRange(new ToolStripItem[]
        {
            _serviceStatusLabel, _npcapStatusLabel, _springLabel, _startModeLabel, _statusRulesLabel, _summaryLabel, _versionLabel,
        });
        _statusStrip.Location = new Point(0, 678);
        _statusStrip.Name = "_statusStrip";
        _statusStrip.Size = new Size(1180, 22);
        _statusStrip.TabIndex = 5;
        _statusStrip.ShowItemToolTips = true;

        _serviceStatusLabel.AutoSize = true;
        _serviceStatusLabel.Name = "_serviceStatusLabel";
        _serviceStatusLabel.Size = new Size(190, 17);
        _serviceStatusLabel.Text = "服务：检测中…";
        _serviceStatusLabel.ToolTipText = "WinAppGuard 防护服务的运行状态。";

        // 4.0：Npcap 连接状态。未连接时可点击：没装就拉起随包官方安装程序，
        // 装了但没采到就通知服务立刻重连。
        _npcapStatusLabel.AutoSize = true;
        _npcapStatusLabel.Name = "_npcapStatusLabel";
        _npcapStatusLabel.Size = new Size(150, 17);
        _npcapStatusLabel.Text = "Npcap：检测中…";
        _npcapStatusLabel.ToolTipText = "反端口扫描使用的 Npcap 采集状态。";

        // 中间弹簧，把后面的信息挤到最右侧
        _springLabel.Name = "_springLabel";
        _springLabel.Size = new Size(0, 17);
        _springLabel.Spring = true;

        _startModeLabel.AutoSize = true;
        _startModeLabel.ForeColor = SystemColors.GrayText;
        _startModeLabel.Name = "_startModeLabel";
        _startModeLabel.Size = new Size(160, 17);
        _startModeLabel.Text = "启动模式：手动启动";

        _statusRulesLabel.AutoSize = true;
        _statusRulesLabel.Name = "_statusRulesLabel";
        _statusRulesLabel.Size = new Size(180, 17);
        _statusRulesLabel.Text = "已阻止程序：0 个";

        _summaryLabel.AutoSize = true;
        _summaryLabel.Name = "_summaryLabel";
        _summaryLabel.Size = new Size(200, 17);
        _summaryLabel.Text = "最后刷新：--:--:--    共 0 条";

        _versionLabel.AutoSize = true;
        _versionLabel.Name = "_versionLabel";
        _versionLabel.Size = new Size(60, 17);
        _versionLabel.Text = "版本 v0.0.0";

        // ---------- 临时阻断到期定时器 ----------
        // 间隔在 MainForm 构造函数中统一设置，避免同一个数值出现在两个文件里。
        _expiryTimer.Tick += OnExpiryTimerTick;

        // ---------- 系统托盘 ----------
        // 托盘是本工具「一直可用」的保障：用户点 X 只是收起来，规则仍在生效，
        // 想恢复被拦的程序随时能找到入口。
        _trayMenu.Items.AddRange(new ToolStripItem[] { _trayShowItem, _trayLockdownItem, _trayDeleteAllItem, _traySeparator, _trayExitItem });
        _trayMenu.Name = "_trayMenu";
        _trayMenu.Size = new Size(260, 92);

        _trayShowItem.Name = "_trayShowItem";
        _trayShowItem.Size = new Size(259, 22);
        _trayShowItem.Text = "显示主界面";
        _trayShowItem.Font = new Font(_trayShowItem.Font, FontStyle.Bold);
        _trayShowItem.Click += OnTrayShowClick;

        // 3.5：临时锁网（托盘入口）。子项单独建，避免和「开启严格模式」两步确认混淆。
        _trayLockdownItem.Name = "_trayLockdownItem";
        _trayLockdownItem.Size = new Size(259, 22);
        _trayLockdownItem.Text = "临时锁网";
        _trayLockdownItem.DropDownItems.AddRange(new ToolStripItem[]
        {
            _trayLockdown30Item,
            _trayLockdown2hItem,
        });

        _trayLockdown30Item.Name = "_trayLockdown30Item";
        _trayLockdown30Item.Size = new Size(200, 22);
        _trayLockdown30Item.Text = "锁网 30 分钟";
        _trayLockdown30Item.Click += OnLockdown30Click;

        _trayLockdown2hItem.Name = "_trayLockdown2hItem";
        _trayLockdown2hItem.Size = new Size(200, 22);
        _trayLockdown2hItem.Text = "锁网 2 小时";
        _trayLockdown2hItem.Click += OnLockdown2hClick;

        _trayDeleteAllItem.Name = "_trayDeleteAllItem";
        _trayDeleteAllItem.Size = new Size(259, 22);
        _trayDeleteAllItem.Text = "清空全部规则（黑名单+白名单）…";
        _trayDeleteAllItem.Click += OnRulesDeleteAllButtonClick;

        _traySeparator.Name = "_traySeparator";
        _traySeparator.Size = new Size(256, 6);

        _trayExitItem.Name = "_trayExitItem";
        _trayExitItem.Size = new Size(259, 22);
        _trayExitItem.Text = "退出";
        _trayExitItem.Click += OnTrayExitClick;

        // NotifyIcon.Text 有 63 个字符的上限，别写太长。
        // 这里用 Core.AppIcon 全限定名，是因为 Designer 文件不写 using，保持和自动生成代码一致的风格。
        _trayIcon.ContextMenuStrip = _trayMenu;
        _trayIcon.Icon = Core.AppIcon.Load(SystemInformation.SmallIconSize);
        _trayIcon.Text = "WinAppGuard — 开源防火墙";
        _trayIcon.Visible = true;
        _trayIcon.DoubleClick += OnTrayShowClick;

        // ---------- 鼠标悬停说明 ----------
        // 默认会隐藏掉一部分连接，必须在界面上说清楚隐藏了什么，不能静默过滤。
        _toolTip.SetToolTip(_showListenCheckBox,
            "监听状态表示程序开着端口等待别人来连，并不代表它正在联网。\n默认不显示。");
        _toolTip.SetToolTip(_showClosedCheckBox,
            "TIME_WAIT / CLOSED 表示连接已经结束，只是还没被系统回收。\n" +
            "这类记录的归属进程通常已经退出，既看不出是哪个程序，也没法用来创建防火墙规则。\n默认不显示。");
        _toolTip.SetToolTip(_showOwnerlessCheckBox,
            "没有归属进程（PID 为 0）的连接无法显示程序名，也无法为它创建防火墙规则。\n默认不显示。");
        _toolTip.SetToolTip(_safetyNoticeLabel,
            "本程序会主动联网的五处，以及各自的开关位置：\n" +
            "1) IP 归属查询 —— 「设置」页 → 数据与隐私；\n" +
            "2) 证书吊销检查 —— 「设置」页 → 数据与隐私；\n" +
            "3) 域名推测 —— 「记录」页 → 「域名推测（会向本机 DNS 服务器发查询）」；\n" +
            "4) VirusTotal 文件信誉 —— 「设置」页 → 数据与隐私 → 文件信誉…（默认关闭，只发 SHA256，不上传文件）；\n" +
            "5) abuse.ch 文件信誉（YARAify / MalwareBazaar） —— 同上（默认开启，只发 SHA256，不上传文件；只在点击时联网）。\n" +
            "五处都关掉之后，本程序不再产生任何网络流量。");
        _toolTip.SetToolTip(_openSourceLink,
            "WinAppGuard 是开源软件（GPL-2.0 许可证）。\n" +
            "源码公开，可以自行审计、自行构建；点这里打开 GitHub 仓库。\n" +
            "程序不会因为这一行文字而联网 —— 只有你点击时才会打开浏览器。");
        _toolTip.SetToolTip(_autoRefreshCheckBox,
            "每 3 秒自动重新扫描一次。勾选后会立刻先刷新一次。");
        _toolTip.SetToolTip(_connectionGrid,
            "默认只显示「有归属进程、还活着、且不是本机回环」的连接。\n" +
            "在行上点右键可以直接阻止或允许该程序联网。\n" +
            "注意：被阻止的程序连不上网，所以不会出现在这里 —— 去「规则」页恢复它。\n" +
            "\n" +
            "行底色的含义（按优先级）：\n" +
            "  淡红 = 签名被篡改 / 证书异常 / 证书链不受信任（真有问题）\n" +
            "  淡黄 = 该程序没有数字签名（需要留意，但不代表一定有问题，\n" +
            "         很多正经的免费和开源工具都没买签名证书）\n" +
            "  淡蓝 = 已被本工具阻止（这是你自己的操作，不是风险）\n" +
            "\n" +
            "把鼠标停在「数字签名」那一格上可以看到完整结论。");
        _toolTip.SetToolTip(_refreshRulesButton,
            "重新从 Windows 防火墙读取本工具创建的规则。\n" +
            "如果你在 wf.msc 里手动改过规则，点这里同步。");
        _toolTip.SetToolTip(_rulesAddIpButton,
            "添加一条“封禁 IP”规则。\n" +
            "拦的是单个 IP，不是网站；同一 IP 上的其它服务可能一起被拦。\n" +
            "大网站/CDN 会经常更换 IP，封一个 IP 不一定能封住整个网站。");
        _toolTip.SetToolTip(_rulesDeleteAllButton,
            "删除本工具创建的全部规则，相当于一次「全部放行」。\n" +
            "只会删除 AppGuard 开头的规则，其他软件和系统自带的规则一律不动。\n" +
            "需要连续确认两次。");
        // 注意：ToolTip 只接受 Control，托盘图标不能设，它自带 Text 悬停提示。

        // ---------- 窗体 ----------
        AutoScaleDimensions = new SizeF(7F, 17F);
        AutoScaleMode = AutoScaleMode.Font;
        ClientSize = new Size(1180, 700);
        Controls.Add(_tabControl);
        Controls.Add(_npcapBanner);
        Controls.Add(_titleLabel);
        Controls.Add(_openSourceLink);
        Controls.Add(_exitButton);
        Controls.Add(_statusStrip);
        MinimumSize = new Size(980, 640);
        Name = "MainForm";
        KeyPreview = true;
        StartPosition = FormStartPosition.CenterScreen;
        Text = "WinAppGuard — Windows 开源防火墙";

        _tabControl.ResumeLayout(false);
        _tabConnections.ResumeLayout(false);
        _tabRules.ResumeLayout(false);
        _tabSettings.ResumeLayout(false);
        _autostartPanel.ResumeLayout(false);
        _autostartDetailHost.ResumeLayout(false);
        _autostartDetailHost.PerformLayout();
        _autostartButtons.ResumeLayout(false);
        _autostartButtons.PerformLayout();
        _taskXmlPanel.ResumeLayout(false);
        _taskXmlPanel.PerformLayout();
        _privacyPanel.ResumeLayout(false);
        _privacyPanel.PerformLayout();
        _privacyScrollHost.ResumeLayout(false);
        _privacyScrollHost.PerformLayout();
        _privacyBottomPanel.ResumeLayout(false);
        _strictModePanel.ResumeLayout(false);
        _strictModeButtons.ResumeLayout(false);
        _privacyBottomPanel.PerformLayout();
        _toolPanel.ResumeLayout(false);
        _toolPanel.PerformLayout();
        _toolRowFilters.ResumeLayout(false);
        _toolRowFilters.PerformLayout();
        _toolRowActions.ResumeLayout(false);
        _toolRowActions.PerformLayout();
        _toolRowSearch.ResumeLayout(false);
        _toolRowSearch.PerformLayout();
        _rulesToolPanel.ResumeLayout(false);
        _rulesToolPanel.PerformLayout();
        _gridContextMenu.ResumeLayout(false);
        _trayMenu.ResumeLayout(false);
        _statusStrip.ResumeLayout(false);
        _statusStrip.PerformLayout();
        ResumeLayout(false);
        PerformLayout();
    }
}
