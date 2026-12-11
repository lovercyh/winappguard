using WinAppGuard.Core;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>每一页对应的帮助主题。</summary>
internal enum HelpTopic
{
    Connections,
    Traffic,
    Protection,
    AntiScan,
    Lan,
    DnsSecurity,
    ConfigIntegrity,
    Ids,
    LanDevices,
    NameResolution,
    Ipv6,
    Rules,
    Whitelist,
    Audit,
    Dns,
    FirstSeen,
    Settings,
    NetworkDetection,
    Health,
    Profiles,
    Incidents,
}

/// <summary>
/// 6.4.8：页面级「说明」窗口。只显示当前页面的功能和用法，不再把所有页面混在一起。
/// </summary>
internal sealed class HelpForm : Form
{
    public HelpForm(HelpTopic topic)
    {
        var title = TopicTitle(topic);

        Text = $"{AppConstants.AppName} — {title}";
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(780, 600);
        MinimumSize = new Size(600, 420);
        ShowInTaskbar = false;
        MinimizeBox = false;

        var body = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BorderStyle = BorderStyle.None,
            BackColor = SystemColors.Window,
            ForeColor = SystemColors.WindowText,
            Font = new Font("Microsoft YaHei UI", 10F, FontStyle.Regular, GraphicsUnit.Point),
            WordWrap = true,
            DetectUrls = true,
            HideSelection = false,
            ScrollBars = RichTextBoxScrollBars.Vertical,
            Text = BuildText(topic, title),
        };

        body.LinkClicked += (_, e) => OpenLink(e.LinkText);

        var content = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(18, 14, 18, 8),
        };
        content.Controls.Add(body);

        var footer = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 54,
            Padding = new Padding(18, 8, 18, 8),
        };

        var close = new Button
        {
            Dock = DockStyle.Right,
            Width = 104,
            Text = Localizer.T("关闭"),
            DialogResult = DialogResult.OK,
        };
        footer.Controls.Add(close);

        Controls.Add(content);
        Controls.Add(footer);
        AcceptButton = close;
        CancelButton = close;
    }

    private static void OpenLink(string? link)
    {
        if (string.IsNullOrWhiteSpace(link))
        {
            return;
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = link,
                UseShellExecute = true,
            });
        }
        catch (Exception)
        {
            // 打不开浏览器不影响说明窗口本身。
        }
    }

    private static string TopicTitle(HelpTopic topic)
        => Localizer.IsEnglish
            ? topic switch
            {
                HelpTopic.Connections => "Connections",
                HelpTopic.Traffic => "Traffic",
                HelpTopic.Protection => "Protection",
                HelpTopic.AntiScan => "Port scan",
                HelpTopic.Lan => "LAN",
                HelpTopic.DnsSecurity => "DNS security",
                HelpTopic.ConfigIntegrity => "Local configuration",
                HelpTopic.Ids => "IDS",
                HelpTopic.LanDevices => "LAN devices",
                HelpTopic.NameResolution => "Name resolution",
                HelpTopic.Ipv6 => "IPv6",
                HelpTopic.Rules => "Blacklist",
                HelpTopic.Whitelist => "Strict-mode whitelist",
                HelpTopic.Audit => "Audit",
                HelpTopic.Dns => "DNS",
                HelpTopic.FirstSeen => "New program alerts",
                HelpTopic.Settings => "Settings",
                HelpTopic.NetworkDetection => "Network attack detection",
                HelpTopic.Health => "Health",
                HelpTopic.Incidents => "Incident chains",
                _ => "Program profiles",
            }
            : topic switch
            {
                HelpTopic.Connections => "联网连接",
                HelpTopic.Traffic => "流量",
                HelpTopic.Protection => "防护",
                HelpTopic.AntiScan => "端口扫描",
                HelpTopic.Lan => "局域网",
                HelpTopic.DnsSecurity => "DNS 安全",
                HelpTopic.ConfigIntegrity => "本机配置",
                HelpTopic.Ids => "IDS",
                HelpTopic.LanDevices => "局域网设备",
                HelpTopic.NameResolution => "名称解析",
                HelpTopic.Ipv6 => "IPv6",
                HelpTopic.Rules => "黑名单",
                HelpTopic.Whitelist => "严格模式下白名单",
                HelpTopic.Audit => "记录",
                HelpTopic.Dns => "DNS",
                HelpTopic.FirstSeen => "新程序联网提醒",
                HelpTopic.Settings => "设置",
                HelpTopic.NetworkDetection => "反网络攻击",
                HelpTopic.Health => "检测健康度",
                HelpTopic.Incidents => "事件链",
                _ => "程序画像",
            };

    private static string BuildText(HelpTopic topic, string title)
        => Localizer.IsEnglish
            ? $"{title}\r\n{new string('=', title.Length)}\r\n\r\n{English(topic)}\r\n"
            : $"{title}\r\n{new string('=', title.Length)}\r\n\r\n{Chinese(topic)}\r\n";

    private static string Chinese(HelpTopic topic) => topic switch
    {
        HelpTopic.Connections =>
            "显示当前正在联网的程序和连接，包含本地/远端地址、端口、协议、上传/下载字节、状态和程序归属。\r\n\r\n" +
            "用法：\r\n" +
            "· 选中一条连接后，点「阻止」按程序创建阻止规则；点「允许」创建允许规则。\r\n" +
            "· 右键可以复制路径、打开所在目录、加入黑名单/白名单、查看 IP 归属。\r\n" +
            "· 搜索框支持程序名、PID、远端 IP、远端端口。\r\n" +
            "· 「按程序汇总」会把同一程序的连接合并成一行。\r\n\r\n" +
            "注意：程序被阻止后不会继续出现在这里，因为它已经连不上网。要恢复联网，到「黑名单」页删除对应规则。",

        HelpTopic.Traffic =>
            "通过 Npcap 按网卡统计真实出现的 IP 字节数，包含 TCP/UDP 拆分、包数、实时速率和 5 分钟曲线。\r\n\r\n" +
            "用法：\r\n" +
            "· 「暂停统计」只暂停计数，不删除已有数据；「清空」会把累计值和曲线归零。\r\n" +
            "· 顶部下拉框可以选择全部活动网卡、默认路由网卡或手动指定网卡。\r\n" +
            "· 表格支持按程序搜索、排序，底部显示合计入站/出站。\r\n\r\n" +
            "持久化：按程序累计和「统计自」时间保存在本机 SQLite，服务重启、关机、覆盖升级后继续累加；" +
            "5 分钟曲线只在内存中，重启后重新开始。只有点「清空」才会删除已保存的累计值。",

        HelpTopic.Protection =>
            "防护页汇总本程序的采集与防护模块：端口扫描、局域网、DNS 安全、本机配置、IDS 和局域网设备。\r\n\r\n" +
            "所有模块默认只告警，不自动修改系统设置；只有你明确点击按钮时才会创建临时阻断或信任项。" +
            "各子页面的具体说明请看对应子页的「说明」按钮。",

        HelpTopic.AntiScan =>
            "用 Npcap 只读取入站 TCP SYN 头部，检测端口扫描，不读取载荷，也不阻断已有连接。\r\n\r\n" +
            "用法：\r\n" +
            "· 事件列表会显示来源 IP、端口数、主机数、窗口、级别和处置状态。\r\n" +
            "· 可以选中事件后手动封禁，或解除封禁。\r\n" +
            "· 「设置」里可调整灵敏度、自动封禁、UDP/ICMP 等选项；自动封禁默认关闭。\r\n\r\n" +
            "封禁使用 WFP 入站 accept 层，只拦新流量，不会影响已经建立的连接。",

        HelpTopic.Lan =>
            "检测局域网网关、DHCP 服务器和 ARP 变化，帮助发现冒充网关、恶意 DHCP 等风险。\r\n\r\n" +
            "用法：\r\n" +
            "· 首次运行会学习基线；之后出现新网关或 DHCP 服务器会告警。\r\n" +
            "· 可以信任网关或 DHCP 服务器，也可以临时阻断 DHCP 服务器。\r\n" +
            "· 「事件保留」控制事件保存天数。\r\n\r\n" +
            "只告警，不会自动修改路由、DNS 或 DHCP 设置；阻断是临时 WFP 规则。",

        HelpTopic.DnsSecurity =>
            "检查本机配置和观察到的 DNS 服务器，提示可疑的 DNS 设置或服务器变化。\r\n\r\n" +
            "用法：\r\n" +
            "· 列表显示 DNS 服务器地址、网卡、来源和信任状态。\r\n" +
            "· 可以信任已知 DNS 服务器，或清空信任列表。\r\n" +
            "· 只告警、不阻断；DNS 与正常上网共用链路，拦截会打断上网。",

        HelpTopic.ConfigIntegrity =>
            "对本机 hosts、代理、PAC、WinHTTP 和 DNS 设置建立基线，之后发生非预期变化时告警。\r\n\r\n" +
            "用法：\r\n" +
            "· 首次采集后显示当前值和基线值。\r\n" +
            "· 确认变化是正常的，可以「重建基线」。\r\n" +
            "· 服务端每 30 秒采集一次；只告警，不会自动修改 hosts 或代理设置。",

        HelpTopic.Ids =>
            "基于连接行为做入侵检测：周期性外联、端口/主机扫描、内网横向、DNS 异常等。\r\n\r\n" +
            "用法：\r\n" +
            "· 按级别和规则筛选，支持搜索、标记已读、全部已读。\r\n" +
            "· 选中告警后可以拦截远端 IP:端口，或拦截对应程序。\r\n" +
            "· 「同类告警不再提醒」用于抑制重复告警。\r\n\r\n" +
            "加密流量（DoH/HTTPS）只能看到元数据，看不到正文；检测结果只告警，不自动拦截。",

        HelpTopic.LanDevices =>
            "通过 ARP 扫描、NetBIOS、mDNS、SSDP 和离线 OUI 库识别局域网设备。\r\n\r\n" +
            "用法：\r\n" +
            "· 点「扫描局域网」开始发现设备，可随时停止。\r\n" +
            "· 已信任设备不会在反网络攻击 / IDS 中显示；可以取消信任。\r\n" +
            "· 列表显示 IP、MAC、厂商、主机名和首次发现时间。",

        HelpTopic.NameResolution =>
            "观察局域网名称解析来源和事件，帮助判断设备身份和异常名称查询。\r\n\r\n" +
            "用法：\r\n" +
            "· 上方列表显示名称来源，下方显示解析事件。\r\n" +
            "· 可以临时阻断可疑来源（10 分钟）。\r\n" +
            "· 只观察和临时阻断，不修改系统 DNS 或 hosts。",

        HelpTopic.Ipv6 =>
            "检测 IPv6 路由器通告、DHCPv6 服务器和邻居变化，发现冒充路由器或异常 DHCPv6 风险。\r\n\r\n" +
            "用法：\r\n" +
            "· 首次运行学习基线；之后新路由器/新 DHCPv6 会告警。\r\n" +
            "· 可以信任路由器或 DHCPv6 服务器，也可以临时阻断。\r\n" +
            "· 只告警和临时阻断，不修改系统 IPv6 配置。",

        HelpTopic.Rules =>
            "管理本工具创建的黑名单规则，包括程序和 IP。\r\n\r\n" +
            "用法：\r\n" +
            "· 「添加程序」「添加文件夹」「添加 IP」创建阻止规则。\r\n" +
            "· 选中规则可以删除、分组、设置端口/协议范围和到期时间。\r\n" +
            "· 支持导入/导出、按组删除和清空黑名单。\r\n\r\n" +
            "被阻止的程序不会出现在「联网连接」页；要恢复联网，在这里删除对应规则。" +
            "规则只写入本工具自己的 WFP 子层，不修改 Windows 防火墙的其他规则。",

        HelpTopic.Whitelist =>
            "严格模式下的允许名单。只在「严格模式」开启时生效。\r\n\r\n" +
            "用法：\r\n" +
            "· 严格模式开启后，只有这里列出的程序（以及系统必需程序）可以上网。\r\n" +
            "· 规则里的「范围」会一起生效，例如只放行 TCP 443。\r\n" +
            "· 严格模式没开时，这些规则不会限制任何东西。\r\n\r\n" +
            "严格模式是会话级限制：关闭严格模式、停止服务或程序退出后，网络会自动恢复。",

        HelpTopic.Audit =>
            "记录正常连接和本工具拦下的连接，包含程序、远端地址、端口、命中规则和推测域名。\r\n\r\n" +
            "用法：\r\n" +
            "· 支持搜索、只看拦截、导出、右键复制和针对远端 IP 创建阻止规则。\r\n" +
            "· 域名来自本机 DNS 缓存，可能为空，也可能标有「推测」。\r\n" +
            "· 「记录保留」可选 1/3/7/30 天，或「直到 5000 条上限」；选后者时不按天数删除，只保留最近 5000 条。\r\n" +
            "· 「清空」会删除数据库记录和旧版迁移备份。\r\n\r\n" +
            "记录保存在本机 SQLite，服务停止时仍可离线查看。",

        HelpTopic.Dns =>
            "通过 ETW 读取 Windows DNS 客户端看到的域名查询，不记录响应内容。\r\n\r\n" +
            "用法：\r\n" +
            "· 支持搜索程序和域名；「清空」删除全部 DNS 记录。\r\n" +
            "· 「DNS 记录保留」和记录页互相独立，可选 1/3/7/30 天，或「直到 5000 条上限」。\r\n" +
            "· 最多保留 5000 条，超过时自动删除最旧的。\r\n\r\n" +
            "DoH/DoT 和应用自己实现的加密 DNS 可能看不到；部分系统会把查询记到 svchost 名下。",

        HelpTopic.FirstSeen =>
            "记录开启本模式后第一次联网的程序、时间和路径。\r\n\r\n" +
            "用法：\r\n" +
            "· 可以只看新程序、标记已读、全部已读、删除记录或清空。\r\n" +
            "· 选中程序可以加入黑名单或白名单。\r\n" +
            "· 「发现新程序后自动阻止」是高风险管理项：检测发生在连接建立之后，第一条连接可能已经完成，" +
            "只能阻止该程序后续的连接。\r\n\r\n" +
            "只记录程序路径和联网时间，不记录 IP、域名或连接内容，不会上传。",

        HelpTopic.Settings =>
            "设置页包含开机自启、严格模式、隐私和日志/诊断选项。\r\n\r\n" +
            "开机自启：在 Windows 任务计划程序里创建 WinAppGuard 任务，登录后自动启动并最小化到托盘；" +
            "这是程序唯一会写入系统持久化配置的地方，可随时关闭或手动删除。\r\n" +
            "严格模式：把默认出站动作改为阻止，只允许白名单程序；开启前会要求确认。\r\n" +
            "隐私：IP 归属、证书吊销、域名推测、文件信誉查询均可关闭；关闭后不会发出对应请求。\r\n" +
            "日志/诊断：可打开日志目录或生成诊断包，诊断包只在你主动点击时生成，不会自动上传。",

        HelpTopic.NetworkDetection =>
            "使用 Suricata、ET Open 和 ThreatFox 做被动网络检测。\r\n\r\n" +
            "用法：\r\n" +
            "· 告警按严重级别、规则分类和已读状态筛选。\r\n" +
            "· 可以手动选择 WFP 临时阻断远端或程序。\r\n" +
            "· 设置里可以调整监听网卡、规则分类、保留天数和通知。\r\n\r\n" +
            "只告警，不自动拦截；HTTPS 正文不可见。",

        HelpTopic.Health =>
            "显示各采集模块是否运行、最近错误和事件计数。\r\n\r\n" +
            "用这里可以快速判断问题出在服务、Npcap、ETW 还是某个具体采集器；" +
            "如果某一项显示失败，先看对应页面的状态和日志。",

        HelpTopic.Incidents =>
            "把进程、网络、DNS、告警和阻断串成一条可解释的事件链，用来回答「发生了什么、涉及哪个程序、下一步做了什么」。\r\n\r\n" +
            "用法：\r\n" +
            "· 上方三个开关分别控制「脚本投递」「LOLBin C2」「阻止规避」三类 Story；关闭后不再生成对应链。\r\n" +
            "· 可按状态、类型和最低置信度（≥60 / ≥80）筛选；每 3 秒自动刷新可以关闭。\r\n" +
            "· 选中链后，右侧可在「时间线」和「进程树」之间切换；下方显示选中节点的详情。\r\n" +
            "· 可以标记误报、拦截程序、加入信任、临时阻断节点里的远端连接，或导出 JSON/Markdown 证据。\r\n\r\n" +
            "边界：证据只保存在本机，命令行原文不落库；HTTPS 正文不可见；高置信度只代表关联更强，不是已经证明攻击成功；" +
            "本页只告警并按你的操作处置，不会自动拦截。",

        HelpTopic.Profiles =>
            "按程序汇总运行期元数据：告警数、冷启动、服务实例、LOLBin 等。\r\n\r\n" +
            "用于发现行为异常或长期未见的程序；不保存命令正文、HTTPS 内容或文件内容。",

        _ => "这一页没有单独说明。",
    };

    private static string English(HelpTopic topic) => topic switch
    {
        HelpTopic.Connections =>
            "Shows current connections with local/remote endpoints, protocol, bytes, state and owning process.\r\n\r\n" +
            "Usage:\r\n" +
            "· Select a row and click Block to create a program block rule, or Allow to create an allow rule.\r\n" +
            "· Right-click to copy the path, open its folder, add to blacklist/whitelist or inspect IP ownership.\r\n" +
            "· Search supports process name, PID, remote IP and remote port.\r\n" +
            "· \"Summary by program\" merges connections from the same program.\r\n\r\n" +
            "A blocked program disappears from this page because it can no longer connect. Remove its rule on Blacklist to restore access.",

        HelpTopic.Traffic =>
            "Uses Npcap to count real IP bytes per adapter, with TCP/UDP breakdown, packet counts, live rate and a 5-minute chart.\r\n\r\n" +
            "Usage:\r\n" +
            "· Pause stops counting without deleting data; Clear resets totals and the chart.\r\n" +
            "· Choose all active adapters, the default-route adapter, or a specific adapter.\r\n" +
            "· Search and sort by program; the footer shows total inbound/outbound.\r\n\r\n" +
            "Per-program totals and the start time are stored in local SQLite and survive service restarts, shutdowns and upgrades. " +
            "The 5-minute chart is memory-only and restarts after a service restart. Only Clear deletes saved totals.",

        HelpTopic.Protection =>
            "The Protection page groups port scan, LAN, DNS security, local configuration, IDS and LAN devices.\r\n\r\n" +
            "All modules alert only by default and do not change system settings automatically. " +
            "Temporary blocks or trust entries are created only when you click the corresponding button. " +
            "See the Help button on each sub-page for details.",

        HelpTopic.AntiScan =>
            "Uses Npcap to read inbound TCP SYN headers only, detecting port scans without reading payloads or blocking existing connections.\r\n\r\n" +
            "Usage:\r\n" +
            "· The event list shows source IP, port count, host count, window, severity and action.\r\n" +
            "· Select an event to block manually, or release a block.\r\n" +
            "· Settings control sensitivity, auto-block, UDP/ICMP and more; auto-block is off by default.\r\n\r\n" +
            "Blocking uses the WFP inbound accept layer and only affects new traffic.",

        HelpTopic.Lan =>
            "Watches LAN gateways, DHCP servers and ARP changes to expose gateway spoofing and rogue DHCP risks.\r\n\r\n" +
            "Usage:\r\n" +
            "· The first run learns a baseline; new gateways or DHCP servers trigger alerts.\r\n" +
            "· Trust a gateway/DHCP server or temporarily block a DHCP server.\r\n" +
            "· Event retention controls how many days events are kept.\r\n\r\n" +
            "Alerts only; routing, DNS and DHCP settings are not changed. Blocking is a temporary WFP rule.",

        HelpTopic.DnsSecurity =>
            "Checks local configuration and observed DNS servers for suspicious DNS settings or server changes.\r\n\r\n" +
            "Usage:\r\n" +
            "· The list shows server address, adapter, source and trust state.\r\n" +
            "· Trust known DNS servers or clear the trust list.\r\n" +
            "· Alerts only, no blocking: DNS shares the normal network path and blocking it would break connectivity.",

        HelpTopic.ConfigIntegrity =>
            "Builds a baseline for hosts, proxy, PAC, WinHTTP and DNS settings, then alerts on unexpected changes.\r\n\r\n" +
            "Usage:\r\n" +
            "· After the first collection, current and baseline values are shown side by side.\r\n" +
            "· Rebaseline after confirming a change is expected.\r\n" +
            "· The service samples every 30 seconds; it never edits hosts or proxy settings automatically.",

        HelpTopic.Ids =>
            "Behavior-based intrusion detection: periodic callbacks, port/host scans, lateral movement, DNS anomalies and more.\r\n\r\n" +
            "Usage:\r\n" +
            "· Filter by severity/rule, search, mark read or mark all read.\r\n" +
            "· Block a remote IP:port or block the owning program from a selected alert.\r\n" +
            "· Suppress repeated alerts of the same kind.\r\n\r\n" +
            "Encrypted traffic (DoH/HTTPS) exposes metadata only. Detection alerts only; nothing is blocked automatically.",

        HelpTopic.LanDevices =>
            "Discovers LAN devices via ARP scanning, NetBIOS, mDNS, SSDP and an offline OUI database.\r\n\r\n" +
            "Usage:\r\n" +
            "· Start a scan and stop it at any time.\r\n" +
            "· Trusted devices are hidden from network attack detection / IDS; you can untrust them.\r\n" +
            "· The list shows IP, MAC, vendor, host name and first-seen time.",

        HelpTopic.NameResolution =>
            "Observes LAN name-resolution sources and events to help identify devices and unusual name queries.\r\n\r\n" +
            "Usage:\r\n" +
            "· The upper list shows sources; the lower list shows events.\r\n" +
            "· Temporarily block a suspicious source for 10 minutes.\r\n" +
            "· Observation and temporary blocking only; system DNS/hosts are not modified.",

        HelpTopic.Ipv6 =>
            "Detects IPv6 router advertisements, DHCPv6 servers and neighbor changes to expose rogue routers or DHCPv6 risks.\r\n\r\n" +
            "Usage:\r\n" +
            "· The first run learns a baseline; new routers/DHCPv6 servers trigger alerts.\r\n" +
            "· Trust a router or DHCPv6 server, or block it temporarily.\r\n" +
            "· Alerts and temporary blocks only; system IPv6 settings are not modified.",

        HelpTopic.Rules =>
            "Manages blacklist rules created by WinAppGuard, for programs and IPs.\r\n\r\n" +
            "Usage:\r\n" +
            "· Add program, folder or IP block rules.\r\n" +
            "· Delete, group, set port/protocol scope and expiry on selected rules.\r\n" +
            "· Import/export, delete by group or clear the blacklist.\r\n\r\n" +
            "Blocked programs disappear from Connections; delete the rule here to restore access. " +
            "Rules live only in WinAppGuard's WFP sublayer and do not modify other Windows Firewall rules.",

        HelpTopic.Whitelist =>
            "Allow list for Strict mode. It is effective only while Strict mode is on.\r\n\r\n" +
            "Usage:\r\n" +
            "· With Strict mode on, only listed programs (plus system essentials) can connect.\r\n" +
            "· Port/protocol scopes apply, for example TCP 443 only.\r\n" +
            "· When Strict mode is off, these rules do not restrict anything.\r\n\r\n" +
            "Strict mode is session-scoped: turning it off, stopping the service or exiting restores networking.",

        HelpTopic.Audit =>
            "Records normal and blocked connections with process, remote endpoint, matched rule and guessed domain.\r\n\r\n" +
            "Usage:\r\n" +
            "· Search, show blocked only, export, copy or create a block rule for the remote IP.\r\n" +
            "· Domains come from the local DNS cache and may be empty or marked as guessed.\r\n" +
            "· Retention can be 1/3/7/30 days or \"up to 5000 rows\"; the latter keeps only the newest 5000 without age-based deletion.\r\n" +
            "· Clear deletes database rows and the legacy migration backup.\r\n\r\n" +
            "Stored in local SQLite and readable offline when the service is stopped.",

        HelpTopic.Dns =>
            "Reads domain queries observed by Windows DNS Client via ETW; response contents are not recorded.\r\n\r\n" +
            "Usage:\r\n" +
            "· Search by process or domain; Clear deletes all DNS records.\r\n" +
            "· DNS retention is independent of Audit retention: 1/3/7/30 days or \"up to 5000 rows\".\r\n" +
            "· At most 5000 records are kept; oldest rows are removed first.\r\n\r\n" +
            "DoH/DoT and app-level encrypted DNS may be invisible; some systems attribute queries to svchost.",

        HelpTopic.FirstSeen =>
            "Records programs first seen after the mode is enabled, with time and path.\r\n\r\n" +
            "Usage:\r\n" +
            "· Show only new programs, mark read/all read, delete records or clear all.\r\n" +
            "· Add a selected program to the blacklist or whitelist.\r\n" +
            "· Default-block is high risk: detection happens after the connection is established, so the first connection may already " +
            "have completed; only later connections can be blocked.\r\n\r\n" +
            "Only program paths and connection times are recorded; no IP, domain or content is uploaded.",

        HelpTopic.Settings =>
            "Settings covers autostart, Strict mode, privacy and logs/diagnostics.\r\n\r\n" +
            "Autostart creates a Windows Task Scheduler task named WinAppGuard; it starts the app at logon and minimizes it to the tray. " +
            "This is the only persistent system configuration the app writes; you can disable it or delete the task manually.\r\n" +
            "Strict mode changes the default outbound action to block and allows only whitelisted programs; confirmation is required.\r\n" +
            "Privacy: IP ownership, certificate revocation, domain guessing and file reputation lookups can all be disabled.\r\n" +
            "Logs/diagnostics: open the log folder or create a diagnostic bundle on demand; nothing is uploaded automatically.",

        HelpTopic.NetworkDetection =>
            "Passive network detection using Suricata, ET Open and ThreatFox.\r\n\r\n" +
            "Usage:\r\n" +
            "· Filter alerts by severity, rule category and read state.\r\n" +
            "· Manually create a temporary WFP block for a remote endpoint or program.\r\n" +
            "· Settings control adapters, rule categories, retention and notifications.\r\n\r\n" +
            "Alerts only, no automatic blocking; HTTPS payloads are not visible.",

        HelpTopic.Health =>
            "Shows whether collection modules are running, recent errors and event counters.\r\n\r\n" +
            "Use this page to tell whether a problem is in the service, Npcap, ETW or a specific collector. " +
            "If a module fails, check its page and the logs.",

        HelpTopic.Incidents =>
            "Links processes, network flows, DNS, alerts and blocks into an explainable incident chain: what happened, which program was involved, and what was done next.\r\n\r\n" +
            "Usage:\r\n" +
            "· The three switches control the script delivery, LOLBin C2 and block evasion stories; turn one off to stop producing that chain type.\r\n" +
            "· Filter by status, story type and minimum confidence (≥60 / ≥80); 3-second auto refresh can be turned off.\r\n" +
            "· Select a chain, then switch the right pane between Timeline and Process tree; the bottom shows the selected node.\r\n" +
            "· Mark a false positive, block the program, add it to trust, temporarily block a node's remote connection, or export JSON/Markdown evidence.\r\n\r\n" +
            "Limits: evidence stays on this machine and raw command lines are not stored; HTTPS payloads are not visible; high confidence means stronger correlation, not proof of a successful attack. " +
            "This page alerts and acts only when you click; nothing is blocked automatically.",

        HelpTopic.Profiles =>
            "Per-program runtime metadata: alert counts, cold starts, service instances, LOLBins and more.\r\n\r\n" +
            "Useful for spotting abnormal or long-unseen programs. Command lines, HTTPS contents and file contents are not stored.",

        _ => "No separate help is available for this page.",
    };
}
