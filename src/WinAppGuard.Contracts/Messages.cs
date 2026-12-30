namespace WinAppGuard.Contracts;

/// <summary>一条 IPC 请求。</summary>
public sealed class ServiceRequest
{
    /// <summary>请求 id（服务原样回传，便于客户端匹配）。</summary>
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    /// <summary>命令名，见 <see cref="ServiceProtocol.Commands"/>。</summary>
    public string Command { get; set; } = string.Empty;

    /// <summary>客户端协议版本。</summary>
    public int ProtocolVersion { get; set; } = ServiceProtocol.Version;

    // ---- 3.0-b：规则命令的参数 ----

    /// <summary>程序完整路径，或 IP 地址。</summary>
    public string? Value { get; set; }

    /// <summary>block / allow。</summary>
    public string? Action { get; set; }

    /// <summary>到期标记（与规则说明里的格式一致；空 = 永久）。</summary>
    public string? Expiry { get; set; }

    /// <summary>作用范围标记（协议/端口；空 = 不限）。</summary>
    public string? Scope { get; set; }

    /// <summary>分组名（空 = 未分组）。</summary>
    public string? Group { get; set; }

    /// <summary>规则名（删除时用）。</summary>
    public string? RuleName { get; set; }

    /// <summary>导入文件内容 / 分组文件内容。</summary>
    public string? Json { get; set; }

    /// <summary>清理到期规则时：本次是否是"刚登录"（决定「直到下次重启」类规则是否到期）。</summary>
    public bool FreshLogonSession { get; set; }

    // ---- 3.0-c：审计设置（null = 不改这一项）----

    public bool? AuditEnabled { get; set; }

    public bool? AuditDomainLookup { get; set; }

    public int? AuditRetentionDays { get; set; }

    /// <summary>6.4.8：DNS 页自己的保留期（null = 不改这一项）。0 = 直到 5000 条上限。</summary>
    public int? DnsRetentionDays { get; set; }

    /// <summary>3.5：批量查询路径的 PID 列表（最多 64 个）。</summary>
    public List<int>? Pids { get; set; }

    /// <summary>3.5：临时锁网的持续时间（秒）。由服务端再做一次范围校验。</summary>
    public int? LockdownSeconds { get; set; }

    // ---- 3.7：IDS ----

    /// <summary>修改 IDS 设置（null = 不改）。</summary>
    public IdsSettingsDto? IdsSettings { get; set; }

    /// <summary>要确认的告警 id。</summary>
    public string? IdsAlertId { get; set; }

    /// <summary>6.0.4: temporary block duration for an IDS alert (minutes).</summary>
    public int IdsBlockMinutes { get; set; } = 10;

    /// <summary>要新增的抑制；<see cref="IdsRemoveSuppression"/> 为 true 时按 <see cref="IdsSuppressionDto.Id"/> 删除。</summary>
    public IdsSuppressionDto? IdsSuppression { get; set; }

    /// <summary>true = 取消抑制，false = 新增抑制。</summary>
    public bool IdsRemoveSuppression { get; set; }

    /// <summary>3.7：随设置一起批量取消的抑制 id（界面保存设置时用，避免多次 UAC）。</summary>
    public List<string>? IdsRemoveSuppressionIds { get; set; }

    // ---- 4.0：反扫描 ----

    /// <summary>修改反扫描设置（null = 不改）。</summary>
    public AntiScanSettingsDto? AntiScanSettings { get; set; }

    /// <summary>要解除封禁的来源 IP；<see cref="AntiScanReleaseAll"/> 为 true 时忽略。</summary>
    public string? AntiScanAddress { get; set; }

    /// <summary>true = 解除全部临时封禁。</summary>
    public bool AntiScanReleaseAll { get; set; }

    // ---- 4.1：精确流量 ----

    /// <summary>暂停 / 继续精确流量统计（null = 不改）。只对本次服务运行有效。</summary>
    public bool? TrafficPaused { get; set; }

    /// <summary>6.4.6：只抓默认路由网卡（true）或全部活动网卡（false）；null = 不改。</summary>
    public bool? TrafficDefaultRouteOnly { get; set; }

    /// <summary>6.4.6：手动指定的 Npcap 设备名（\Device\NPF_{GUID}）；null = 自动/全部。</summary>
    public string? TrafficDeviceName { get; set; }

    // ---- 4.2：局域网 ----

    /// <summary>修改局域网设置（null = 不改）。</summary>
    public LanSettingsDto? LanSettings { get; set; }

    /// <summary>信任类型：gateway / dhcp。</summary>
    public string? LanTrustKind { get; set; }

    /// <summary>信任的目标：网关 IP 或 DHCP 服务器 IP。</summary>
    public string? LanTrustValue { get; set; }

    /// <summary>要临时阻断 / 解除的 DHCP 服务器 IP。</summary>
    public string? LanBlockServerIp { get; set; }

    /// <summary>true = 阻断，false = 解除。</summary>
    public bool LanBlockEnabled { get; set; }

    /// <summary>true = 清空基线并重新学习。</summary>
    public bool LanResetBaseline { get; set; }

    // ---- 4.3：DNS 安全 ----

    /// <summary>要信任 / 取消信任的 DNS 服务器地址。</summary>
    public string? DnsTrustAddress { get; set; }

    /// <summary>true = 信任，false = 取消信任。</summary>
    public bool DnsTrustEnabled { get; set; }

    // ---- 4.4：IPv6 邻接安全 ----

    /// <summary>router / dhcpv6。</summary>
    public string? Ipv6TrustKind { get; set; }

    /// <summary>路由器链路本地地址，或 DHCPv6 Server ID。</summary>
    public string? Ipv6TrustValue { get; set; }

    /// <summary>路由器 / DHCPv6 服务器的 MAC。</summary>
    public string? Ipv6TrustMac { get; set; }

    /// <summary>true = 信任，false = 取消信任。</summary>
    public bool Ipv6TrustEnabled { get; set; }

    /// <summary>dhcpv6（RA 在 POC 通过前不支持阻断）。</summary>
    public string? Ipv6BlockKind { get; set; }

    /// <summary>要临时阻断 / 解除的 IPv6 服务器链路本地地址。</summary>
    public string? Ipv6BlockAddress { get; set; }

    /// <summary>阻断分钟数，服务端会再钳到 1–10 分钟。</summary>
    public int Ipv6BlockMinutes { get; set; } = 10;

    /// <summary>true = 阻断，false = 解除。</summary>
    public bool Ipv6BlockEnabled { get; set; }

    /// <summary>4.5：要临时阻断 / 解除的名称解析来源地址。</summary>
    public string? NameBlockAddress { get; set; }

    /// <summary>4.5：阻断分钟数，服务端钳到 1–10。</summary>
    public int NameBlockMinutes { get; set; } = 10;

    /// <summary>4.5：true = 阻断，false = 解除。</summary>
    public bool NameBlockEnabled { get; set; }

    // ---- 5.0 网络被动检测 ----

    /// <summary>网络检测配置；null = 不修改。</summary>
    public NetworkDetectionSettingsDto? NetworkDetectionSettings { get; set; }

    /// <summary>要确认的告警 id。</summary>
    public string? NetworkAlertId { get; set; }

    /// <summary>手动拦截范围：connection / ip-port / ip / process。</summary>
    public string? NetworkBlockKind { get; set; }

    /// <summary>手动拦截目标：五元组、IP、IP:端口或程序路径。</summary>
    public string? NetworkBlockTarget { get; set; }

    /// <summary>拦截时长（分钟），服务端限制 1–60。</summary>
    public int NetworkBlockMinutes { get; set; } = 10;

    /// <summary>要释放的拦截 id；空且 ReleaseAll 时为全部。</summary>
    public string? NetworkBlockId { get; set; }

    /// <summary>true = 释放全部手动拦截。</summary>
    public bool NetworkBlockReleaseAll { get; set; }

    // ---- 6.6.0 事件链 ----

    /// <summary>要查询 / 裁决的事件链 id。</summary>
    public long IncidentId { get; set; }

    /// <summary>false_positive / resolved / allowed / blocked。</summary>
    public string? IncidentVerdict { get; set; }

    public string? IncidentVerdictReason { get; set; }

    /// <summary>6.6.0：事件链 Story 开关；null = 不修改。</summary>
    public IncidentSettingsDto? IncidentSettings { get; set; }

    // ---- 6.7.0 诊断 / 命中统计 / 最近拦截 / 策略 ----

    public string? DiagnoseProgramPath { get; set; }

    public int DiagnoseProcessId { get; set; }

    public string? DiagnoseRemoteAddress { get; set; }

    public int DiagnoseRemotePort { get; set; }

    /// <summary>6.7.1：诊断输出语言（zh / en）；空 = 服务端默认。</summary>
    public string? Language { get; set; }

    public int QueryLimit { get; set; }

    public string? RecentBlocksProgramPath { get; set; }

    public string? PolicyId { get; set; }

    public string? PolicyName { get; set; }

    public string? PolicyDescription { get; set; }

    public List<string>? PolicyRuleNames { get; set; }

    public bool PolicyConfirm { get; set; }
}

/// <summary>
/// 3.5：一条 DNS 查询记录。
///
/// 只有域名、PID、时间和结果码；**不记录**查询响应里的 IP 列表之外的任何内容，
/// 更不记录 URL/HTTPS 路径。DoH/DoT 不经过系统 DNS 客户端，采不到。
/// </summary>
public sealed class DnsDto
{
    /// <summary>查询时间（UTC）。</summary>
    public DateTime TimeUtc { get; set; }

    /// <summary>发起查询的进程 PID。</summary>
    public int Pid { get; set; }

    /// <summary>进程完整路径；服务拿不到时为 null。</summary>
    public string? ProcessPath { get; set; }

    /// <summary>显示名（文件名，或「PID 123」）。</summary>
    public string ProcessName { get; set; } = string.Empty;

    /// <summary>查询的域名。</summary>
    public string QueryName { get; set; } = string.Empty;

    /// <summary>结果码（OK / NXDOMAIN / 0x...）；未完成时为空。</summary>
    public string? Status { get; set; }

    /// <summary>ETW 事件 ID（诊断用；3006 = 发起，3008 = 完成）。</summary>
    public int EventId { get; set; }
}

/// <summary>
/// 3.7：一条 IDS 告警。
///
/// 只有连接元数据与统计证据；**不含**载荷、URL、HTTPS 内容。
/// 级别和状态都是稳定英文标记，界面负责翻译。
/// </summary>
public sealed class IdsAlertDto
{
    public string Id { get; set; } = string.Empty;

    public DateTime TimeUtc { get; set; }

    /// <summary>low / medium / high。</summary>
    public string Severity { get; set; } = "medium";

    /// <summary>beaconing / scan / lateral / dns。</summary>
    public string RuleId { get; set; } = string.Empty;

    public string RuleName { get; set; } = string.Empty;

    public int Pid { get; set; }

    public string ProcessName { get; set; } = string.Empty;

    public string? ProcessPath { get; set; }

    /// <summary>远端 IP:端口、主机、端口或父域。</summary>
    public string Target { get; set; } = string.Empty;

    /// <summary>数值型证据摘要（英文/数字，不写中文）。</summary>
    public string Evidence { get; set; } = string.Empty;

    /// <summary>new / ack / ignored / blocked。</summary>
    public string Status { get; set; } = "new";

    /// <summary>6.0.4：远端地址（可用于拦截）。</summary>
    public string? RemoteAddress { get; set; }

    public int RemotePort { get; set; }

    /// <summary>6.0.4：本机地址（连接级拦截用，当前多为空）。</summary>
    public string? LocalAddress { get; set; }

    public int LocalPort { get; set; }

    /// <summary>6.0.4：TCP / UDP。</summary>
    public string? Protocol { get; set; }

    /// <summary>6.0.4：ip-port / ip / domain / none。</summary>
    public string EndpointKind { get; set; } = "none";
}

/// <summary>3.7：IDS 设置。</summary>
public sealed class IdsSettingsDto
{
    public bool Enabled { get; set; } = true;

    /// <summary>standard / conservative。</summary>
    public string Sensitivity { get; set; } = "standard";

    /// <summary>告警保留天数。</summary>
    public int RetentionDays { get; set; } = 30;

    public bool BeaconingRule { get; set; } = true;

    public bool ScanRule { get; set; } = true;

    public bool LateralRule { get; set; } = true;

    public bool DnsRule { get; set; } = true;

    /// <summary>6.0：ThreatFox 本地 IOC 匹配（默认开启）。</summary>
    public bool IocRule { get; set; } = true;

    /// <summary>6.0：IOC 最低置信度；低于该值的条目在加载时直接丢弃。</summary>
    public int IocMinConfidence { get; set; } = 75;
}

/// <summary>3.7：一条抑制。</summary>
public sealed class IdsSuppressionDto
{
    public string Id { get; set; } = string.Empty;

    /// <summary>规则 id，或 * 表示全部规则。</summary>
    public string RuleId { get; set; } = "*";

    public string? ProcessPath { get; set; }

    public string? ProcessName { get; set; }

    public string? Target { get; set; }

    /// <summary>到期时间（UTC）；null = 永久。</summary>
    public DateTime? UntilUtc { get; set; }
}

/// <summary>3.7：IDS 运行状态（诊断与验收用）。</summary>
public sealed class IdsStatusDto
{
    public bool Enabled { get; set; }

    public bool Collecting { get; set; }

    public string Sensitivity { get; set; } = "standard";

    public int FlowCount { get; set; }

    public long EventsSeen { get; set; }

    /// <summary>被淘汰/解析失败的事件数；0 表示没观察到丢失。</summary>
    public long EventsLost { get; set; }

    public int AlertsNew { get; set; }

    public int AlertsTotal { get; set; }

    public DateTime? LastAlertUtc { get; set; }

    public int SuppressionCount { get; set; }

    /// <summary>6.0：ThreatFox 本地 IOC 库是否启用。</summary>
    public bool IocEnabled { get; set; }

    /// <summary>6.0：IOC 库是否已加载成功。</summary>
    public bool IocLoaded { get; set; }

    /// <summary>6.0：已加载的 IOC 条目数（按当前置信度过滤后）。</summary>
    public int IocCount { get; set; }

    /// <summary>6.0：当前生效的最低置信度。</summary>
    public int IocMinConfidence { get; set; }

    /// <summary>6.0：IOC 快照的生成时间（来自文件头）。</summary>
    public DateTime? IocSourceUtc { get; set; }

    /// <summary>6.0：累计命中次数。</summary>
    public long IocMatches { get; set; }

    /// <summary>6.0：IOC 库加载错误。</summary>
    public string? IocLastError { get; set; }
}

/// <summary>5.0：网络被动检测配置。</summary>
public sealed class NetworkDetectionSettingsDto
{
    public bool Enabled { get; set; } = true;

    /// <summary>standard / full。</summary>
    public string RuleProfile { get; set; } = "curated";

    public bool Notify { get; set; } = true;

    public int RetentionDays { get; set; } = 30;

    /// <summary>5.1：标准档启用的规则分类；全量档忽略。</summary>
    public List<string> EnabledRuleCategories { get; set; } = new();

    /// <summary>5.2：监听网卡 GUID；空字符串表示自动。</summary>
    public string CaptureDeviceId { get; set; } = string.Empty;
}

/// <summary>5.0：一条 Suricata/ET Open 网络告警。</summary>
public sealed class NetworkAlertDto
{
    public string Id { get; set; } = string.Empty;

    public DateTime TimeUtc { get; set; }

    public long SignatureId { get; set; }

    public string Signature { get; set; } = string.Empty;

    public string Severity { get; set; } = "medium";

    public string Category { get; set; } = string.Empty;

    /// <summary>
    /// 5.14：设置里的规则分类 id（malware / exploit / dns / ja3 / coinminer /
    /// phishing / web_client / other）；空字符串表示无法归类（如全量档额外规则）。
    /// </summary>
    public string RuleCategory { get; set; } = string.Empty;

    /// <summary>6.0：0–100 的置信度；规则严重度 + 归因确定度。</summary>
    public int Confidence { get; set; }

    public string Protocol { get; set; } = string.Empty;

    public string AppProto { get; set; } = string.Empty;

    public string LocalAddress { get; set; } = string.Empty;

    public int LocalPort { get; set; }

    public string RemoteAddress { get; set; } = string.Empty;

    public int RemotePort { get; set; }

    public int Pid { get; set; }

    public string ProcessName { get; set; } = string.Empty;

    public string? ProcessPath { get; set; }

    public long FlowId { get; set; }

    /// <summary>证据摘要，默认只保留协议元数据。</summary>
    public string Evidence { get; set; } = string.Empty;

    /// <summary>new / ack / ignored。</summary>
    public string Status { get; set; } = "new";

    /// <summary>none / blocked。</summary>
    public string BlockState { get; set; } = "none";
}

/// <summary>5.0：网络检测运行状态。</summary>
public sealed class NetworkDetectionStatusDto
{
    public bool Enabled { get; set; }

    public bool Running { get; set; }

    /// <summary>6.0：正在拼接规则或执行 Suricata -T 校验。</summary>
    public bool Preparing { get; set; }

    public bool Collecting { get; set; }

    public string? SuricataVersion { get; set; }

    public string? RulesVersion { get; set; }

    public int RuleCount { get; set; }

    public string RuleProfile { get; set; } = "curated";

    public string? LastError { get; set; }

    public long EventsSeen { get; set; }

    public long EventsLost { get; set; }

    public int AlertsNew { get; set; }

    public int AlertsTotal { get; set; }

    public DateTime? LastAlertUtc { get; set; }

    public int ActiveBlocks { get; set; }

    public string? EvePath { get; set; }

    /// <summary>5.2：实际监听的网卡名。</summary>
    public string? CaptureDeviceName { get; set; }

    /// <summary>5.2：所选网卡不可用、已回退到自动时为 true。</summary>
    public bool CaptureDeviceFallback { get; set; }

    /// <summary>5.2：回退原因或网卡状态说明。</summary>
    public string? CaptureDeviceNote { get; set; }
}

/// <summary>5.0：一个用户手动 WFP 拦截。</summary>
public sealed class NetworkBlockDto
{
    public string Id { get; set; } = string.Empty;

    /// <summary>connection / ip-port / ip / process。</summary>
    public string Kind { get; set; } = string.Empty;

    public string Target { get; set; } = string.Empty;

    public string? RuleName { get; set; }

    public string? AlertId { get; set; }

    public DateTime CreatedUtc { get; set; }

    public DateTime ExpiresUtc { get; set; }
}

/// <summary>4.0：反扫描设置。</summary>
public sealed class AntiScanSettingsDto
{
    public bool Enabled { get; set; } = true;

    /// <summary>standard / conservative。</summary>
    public string Sensitivity { get; set; } = "standard";

    /// <summary>4.5：检测 UDP 扫描（目标端口无人监听）；默认开启。</summary>
    public bool DetectUdp { get; set; } = true;

    /// <summary>4.5：检测 ICMP / ICMPv6 Echo 扫描；默认开启。</summary>
    public bool DetectIcmp { get; set; } = true;

    /// <summary>检测到高危扫描时是否自动临时封禁来源 IP；默认关闭。</summary>
    public bool AutoBlock { get; set; }

    /// <summary>临时封禁分钟数；5–60。</summary>
    public int BlockMinutes { get; set; } = 10;

    /// <summary>永不自动封禁的地址（IPv4/IPv6）。</summary>
    public List<string>? Allowlist { get; set; }
}

/// <summary>4.0：一次入站扫描事件。</summary>
public sealed class AntiScanEventDto
{
    public string Id { get; set; } = string.Empty;

    public DateTime TimeUtc { get; set; }

    public string SourceAddress { get; set; } = string.Empty;

    /// <summary>4.5：tcp / udp / icmp。</summary>
    public string Protocol { get; set; } = "tcp";

    public int DistinctPorts { get; set; }

    public int DistinctHosts { get; set; }

    /// <summary>4.5：窗口内的探测包数（原字段是 SYN 数）。</summary>
    public int ProbeCount { get; set; }

    public int WindowSeconds { get; set; }

    /// <summary>medium / high。</summary>
    public string Severity { get; set; } = "medium";

    /// <summary>alert / blocked。</summary>
    public string Action { get; set; } = "alert";

    public DateTime? BlockedUntilUtc { get; set; }
}

/// <summary>4.0：一条临时入站封禁。</summary>
public sealed class AntiScanBlockDto
{
    public string Address { get; set; } = string.Empty;

    public DateTime BlockedUntilUtc { get; set; }

    public string Reason { get; set; } = string.Empty;

    public string? EventId { get; set; }
}

/// <summary>4.0：反扫描运行状态。</summary>
public sealed class AntiScanStatusDto
{
    public bool Enabled { get; set; }

    public bool NpcapAvailable { get; set; }

    public string? NpcapVersion { get; set; }

    public string? NpcapPath { get; set; }

    public bool Collecting { get; set; }

    public long EventsSeen { get; set; }

    public int EventCount { get; set; }

    public int BlockedCount { get; set; }

    public bool AutoBlock { get; set; }

    public string Sensitivity { get; set; } = "standard";

    public int BlockMinutes { get; set; }

    /// <summary>4.5：UDP 扫描检测是否开启。</summary>
    public bool DetectUdp { get; set; } = true;

    /// <summary>4.5：ICMP 扫描检测是否开启。</summary>
    public bool DetectIcmp { get; set; } = true;

    /// <summary>4.5：UDP 检测是否因丢包过高被自动暂停。</summary>
    public bool UdpPaused { get; set; }

    /// <summary>4.5：Npcap 丢包数（所有网卡合计）。</summary>
    public long DroppedPackets { get; set; }

    public DateTime? LastEventUtc { get; set; }

    public string? LastError { get; set; }
}

// ---- 4.2：局域网欺骗检测 ----

/// <summary>4.2：局域网检测设置。</summary>
public sealed class LanSettingsDto
{
    /// <summary>事件保留天数：7 / 15 / 30，默认 7。</summary>
    public int RetentionDays { get; set; } = 7;

    /// <summary>是否允许“临时阻断 DHCP 服务器”（默认关闭）。</summary>
    public bool DhcpBlockEnabled { get; set; }
}

/// <summary>4.2：一条局域网事件（ARP / DHCP）。</summary>
public sealed class LanEventDto
{
    public string Id { get; set; } = string.Empty;

    public DateTime TimeUtc { get; set; }

    /// <summary>规则 id，例如 <c>arp_gateway_mac_changed</c>。</summary>
    public string Kind { get; set; } = string.Empty;

    /// <summary>high / medium / low。</summary>
    public string Severity { get; set; } = "medium";

    public string Adapter { get; set; } = string.Empty;

    public string Detail { get; set; } = string.Empty;

    public string? SourceMac { get; set; }

    public string? TargetIp { get; set; }

    public string? TargetMac { get; set; }

    public bool Blocked { get; set; }
}

/// <summary>4.2：已学习的网关基线。</summary>
public sealed class LanGatewayDto
{
    public string Adapter { get; set; } = string.Empty;

    public string Ip { get; set; } = string.Empty;

    public string Mac { get; set; } = string.Empty;

    public DateTime LearnedUtc { get; set; }

    public bool Trusted { get; set; }
}

/// <summary>4.2：观察到的 DHCP 服务器。</summary>
public sealed class LanDhcpServerDto
{
    public string ServerIp { get; set; } = string.Empty;

    public string? Mac { get; set; }

    public string Adapter { get; set; } = string.Empty;

    public string? Gateway { get; set; }

    public string? Dns { get; set; }

    public int LeaseSeconds { get; set; }

    public DateTime FirstSeenUtc { get; set; }

    public bool Trusted { get; set; }
}

/// <summary>4.2：一条临时 DHCP 阻断。</summary>
public sealed class LanBlockDto
{
    public string ServerIp { get; set; } = string.Empty;

    public DateTime UntilUtc { get; set; }

    public string Reason { get; set; } = string.Empty;

    public string? EventId { get; set; }
}

/// <summary>6.0.4: a trusted LAN device.</summary>
public sealed class LanTrustedDeviceDto
{
    public string Mac { get; set; } = string.Empty;

    public string Ip { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Vendor { get; set; } = string.Empty;

    public DateTime? LastSeenUtc { get; set; }
}

/// <summary>6.0.4: a device discovered by a LAN scan.</summary>
public sealed class LanDeviceDto
{
    public string Mac { get; set; } = string.Empty;

    public string Ip { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    public string Vendor { get; set; } = string.Empty;

    public string Source { get; set; } = string.Empty;

    public string Adapter { get; set; } = string.Empty;

    public DateTime FirstSeenUtc { get; set; }

    public DateTime LastSeenUtc { get; set; }

    public bool Trusted { get; set; }
}

/// <summary>4.2：局域网检测状态。</summary>
public sealed class LanStatusDto
{
    public bool Collecting { get; set; }

    public List<string>? Adapters { get; set; }

    public bool BaselineReady { get; set; }

    public DateTime? BaselineUtc { get; set; }

    public int GatewayCount { get; set; }

    public int DhcpServerCount { get; set; }

    public int EventCount { get; set; }

    public int BlockedCount { get; set; }

    /// <summary>6.0.4: a LAN scan is running in the service.</summary>
    public bool Scanning { get; set; }

    public DateTime? ScanStartedUtc { get; set; }

    public DateTime? ScanFinishedUtc { get; set; }

    public string? ScanMessage { get; set; }

    // ---- 4.3：DNS 安全 ----

    public bool DnsSecurityCollecting { get; set; }

    public int DnsSecurityEventCount { get; set; }

    // ---- 4.4：IPv6 邻接安全 ----

    public bool Ipv6SecurityCollecting { get; set; }

    public int Ipv6SecurityEventCount { get; set; }

    public string? NpcapVersion { get; set; }

    public string? LastError { get; set; }
}

// ---- 4.3：DNS 安全 ----

/// <summary>4.3：一个 DNS 服务器（系统配置 / 观察到）。</summary>
public sealed class DnsSecurityServerDto
{
    public string Address { get; set; } = string.Empty;

    public string Adapter { get; set; } = string.Empty;

    /// <summary>configured / observed / trusted。</summary>
    public string Source { get; set; } = "observed";

    public string? Mac { get; set; }

    public bool Trusted { get; set; }
}

/// <summary>4.3：DNS 安全运行状态。</summary>
public sealed class DnsSecurityStatusDto
{
    public bool Collecting { get; set; }

    public bool BaselineReady { get; set; }

    public DateTime? BaselineUtc { get; set; }

    public int ConfiguredCount { get; set; }

    public int EventCount { get; set; }

    public string? NpcapVersion { get; set; }

    public string? LastError { get; set; }
}

// ---- 4.4：IPv6 邻接安全 ----

/// <summary>4.4：IPv6 邻接安全运行状态。</summary>
public sealed class Ipv6SecurityStatusDto
{
    public bool Collecting { get; set; }

    public bool BaselineReady { get; set; }

    public DateTime? BaselineUtc { get; set; }

    public int EventCount { get; set; }

    public int RouterCount { get; set; }

    public int DhcpServerCount { get; set; }

    public int NeighborCount { get; set; }

    /// <summary>当前临时阻断中的 IPv6 目标数。</summary>
    public int BlockedCount { get; set; }

    public string? NpcapVersion { get; set; }

    public string? LastError { get; set; }
}

/// <summary>4.4：一个 IPv6 路由器。</summary>
public sealed class Ipv6RouterDto
{
    public string LinkLocal { get; set; } = string.Empty;

    public string Mac { get; set; } = string.Empty;

    public string Prefixes { get; set; } = string.Empty;

    public string Flags { get; set; } = string.Empty;

    public int Lifetime { get; set; }

    public bool Baseline { get; set; }

    public bool Trusted { get; set; }

    /// <summary>4.4：当前是否被临时阻断（拦该地址的全部 ICMPv6）。</summary>
    public bool Blocked { get; set; }

    /// <summary>4.4：临时阻断的到期时间（UTC）。</summary>
    public DateTime? BlockExpiresUtc { get; set; }

    public DateTime FirstSeenUtc { get; set; }

    public DateTime LastSeenUtc { get; set; }
}

/// <summary>4.4：一个 DHCPv6 服务器。</summary>
public sealed class Ipv6DhcpServerDto
{
    public string ServerId { get; set; } = string.Empty;

    public string Address { get; set; } = string.Empty;

    public string? Mac { get; set; }

    public string Dns { get; set; } = string.Empty;

    public string Domains { get; set; } = string.Empty;

    public int MinLeaseSeconds { get; set; }

    public bool Baseline { get; set; }

    public bool Trusted { get; set; }

    /// <summary>4.4：当前是否被临时阻断。</summary>
    public bool Blocked { get; set; }

    /// <summary>4.4：临时阻断的到期时间（UTC）。</summary>
    public DateTime? BlockExpiresUtc { get; set; }

    public DateTime FirstSeenUtc { get; set; }

    public DateTime LastSeenUtc { get; set; }
}

/// <summary>4.4：一个 IPv6 邻居。</summary>
public sealed class Ipv6NeighborDto
{
    public string Address { get; set; } = string.Empty;

    public string Mac { get; set; } = string.Empty;

    public bool IsRouter { get; set; }

    public DateTime FirstSeenUtc { get; set; }

    public DateTime LastSeenUtc { get; set; }
}

/// <summary>
/// 一个程序（或一个拿不到路径的 PID）本次服务运行以来的流量。
///
/// 4.1 起数据来自 Npcap 的按包精确计数（不再使用 ETW 的近似值）：
///   - 字节口径是 **IP 载荷**（TCP/UDP 头 + 数据），与 iperf3 报告值可对齐；
///   - 含重传、含被本程序拒绝的入站包（包确实到了网卡）；
///   - 不含回环流量；IP 分片的后续分片归「未归属」。
/// </summary>
public sealed class TrafficDto
{
    /// <summary>聚合键：程序完整路径（小写）、<c>pid:123</c>，或 <c>unattributed</c>。</summary>
    public string Key { get; set; } = string.Empty;

    /// <summary>程序完整路径；拿不到时为 null。</summary>
    public string? Path { get; set; }

    /// <summary>显示名（文件名或「PID 123」）。</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>路径是否真的解析到了（false 表示这是 PID 兜底项）。</summary>
    public bool IsPathKnown { get; set; }

    /// <summary>这些字节属于哪些 PID（界面按 PID 匹配当前连接）。</summary>
    public List<int>? Pids { get; set; }

    /// <summary>下载字节数（入站总量）。</summary>
    public long BytesIn { get; set; }

    /// <summary>上传字节数（出站总量）。</summary>
    public long BytesOut { get; set; }

    /// <summary>4.1：TCP 入站字节。</summary>
    public long TcpBytesIn { get; set; }

    /// <summary>4.1：TCP 出站字节。</summary>
    public long TcpBytesOut { get; set; }

    /// <summary>4.1：UDP 入站字节。</summary>
    public long UdpBytesIn { get; set; }

    /// <summary>4.1：UDP 出站字节。</summary>
    public long UdpBytesOut { get; set; }

    /// <summary>4.1：入站包数。</summary>
    public long PacketsIn { get; set; }

    /// <summary>4.1：出站包数。</summary>
    public long PacketsOut { get; set; }

    /// <summary>4.1：最近 3 秒的入站速率（字节/秒）。</summary>
    public long RateIn { get; set; }

    /// <summary>4.1：最近 3 秒的出站速率（字节/秒）。</summary>
    public long RateOut { get; set; }

    /// <summary>4.1：本次统计是否启用过采样放大（精度下降）。</summary>
    public bool Sampled { get; set; }

    /// <summary>4.1：数据来源，固定 <c>npcap</c>。</summary>
    public string Source { get; set; } = "npcap";

    /// <summary>最后一次统计到流量的时间（UTC）。</summary>
    public DateTime LastSeenUtc { get; set; }
}

/// <summary>4.1：精确流量采集的运行状态。</summary>
public sealed class TrafficStatusDto
{
    /// <summary>采集是否在跑。</summary>
    public bool Collecting { get; set; }

    /// <summary>用户是否按下了「暂停统计」。</summary>
    public bool Paused { get; set; }

    /// <summary>最近一次测得的包速率（包/秒）。</summary>
    public long Pps { get; set; }

    /// <summary>最近一个统计区间的 pcap 丢包数（0 = 数据完整）。</summary>
    public long Dropped { get; set; }

    /// <summary>6.4.6：最近一个区间的抓包丢包比例（0–100）。</summary>
    public double DropPercent { get; set; }

    /// <summary>6.4.6：最近一个区间收到的包数。</summary>
    public long Received { get; set; }

    /// <summary>6.4.6：最近一个区间的网卡/驱动丢包数（ps_ifdrop）。</summary>
    public long InterfaceDropped { get; set; }

    /// <summary>6.4.6：部分网卡采集失败，整体仍在采集。</summary>
    public bool Degraded { get; set; }

    /// <summary>6.4.6：参与采集的网卡数。</summary>
    public int AdapterCount { get; set; }

    /// <summary>6.4.6：失败/已移除的网卡数。</summary>
    public int FailedAdapterCount { get; set; }

    /// <summary>6.4.6：每张网卡的状态和区间丢包。</summary>
    public List<TrafficAdapterStatusDto>? Adapters { get; set; }

    /// <summary>是否因速率过高启用了采样（此时数值是估算）。</summary>
    public bool Sampled { get; set; }

    /// <summary>Npcap 版本；未安装为 null。4.1 起安装器已强制安装。</summary>
    public string? NpcapVersion { get; set; }

    /// <summary>不可用时给界面看的原因。</summary>
    public string? LastError { get; set; }
}

/// <summary>6.4.6：单张网卡的抓包状态。</summary>
public sealed class TrafficAdapterStatusDto
{
    public string DeviceName { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    /// <summary>running / failed / removed / opening / retrying / stopped。</summary>
    public string State { get; set; } = string.Empty;

    public string? LastError { get; set; }

    public long Received { get; set; }

    public long Dropped { get; set; }

    public long InterfaceDropped { get; set; }

    public double DropPercent { get; set; }
}

/// <summary>4.1：最近 5 分钟的全局速率序列（每秒一个点，旧的在前）。</summary>
public sealed class TrafficSeriesDto
{
    public DateTime StartUtc { get; set; }

    public int IntervalMs { get; set; } = 1000;

    public List<long>? BytesIn { get; set; }

    public List<long>? BytesOut { get; set; }

    public bool Sampled { get; set; }
}

/// <summary>一条规则的 IPC 表示（与界面表格字段对应）。</summary>
public sealed class RuleDto
{
    public string Name { get; set; } = string.Empty;

    /// <summary>program / ip。</summary>
    public string Kind { get; set; } = "program";

    /// <summary>程序路径，或 IP。</summary>
    public string Value { get; set; } = string.Empty;

    /// <summary>block / allow。</summary>
    public string Action { get; set; } = "block";

    /// <summary>到期标记（空 = 永久）。</summary>
    public string Expiry { get; set; } = string.Empty;

    /// <summary>作用范围标记（空 = 不限）。</summary>
    public string Scope { get; set; } = string.Empty;

    public string Group { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;
}

/// <summary>3.5：一个 PID 的路径解析结果。路径为 null 表示进程已退出或无法读取。</summary>
public sealed class ProcessPathDto
{
    public int Pid { get; set; }

    public string? Path { get; set; }

    /// <summary>英文错误码（not_found / access_denied / invalid_pid），界面负责翻译。</summary>
    public string? Error { get; set; }
}

/// <summary>服务状态快照（v1）。</summary>
public sealed class ServiceStatus
{
    public string ServiceVersion { get; set; } = "0.0.0";

    public int ProtocolVersion { get; set; } = ServiceProtocol.Version;

    /// <summary>本工具的子层是否还在。</summary>
    public bool SublayerPresent { get; set; }

    /// <summary>阻止类规则数量（程序 + IP）。</summary>
    public int BlockRuleCount { get; set; }

    /// <summary>允许类规则数量（白名单）。</summary>
    public int AllowRuleCount { get; set; }

    /// <summary>封禁 IP 规则数量。</summary>
    public int IpRuleCount { get; set; }

    /// <summary>严格模式是否正在生效（3.0-c 起由服务持有；3.0-a 恒为 false）。</summary>
    public bool StrictModeActive { get; set; }

    /// <summary>严格模式当前放行的程序数量（3.0-c）。</summary>
    public int StrictModePermittedCount { get; set; }

    // ---- 3.5：临时锁网 ----

    /// <summary>
    /// 当前严格模式是否由「临时锁网」建立。
    /// 手动开启严格模式时为 false —— 两种状态不能混在一起，否则界面会显示错的倒计时。
    /// </summary>
    public bool StrictModeLockdownActive { get; set; }

    /// <summary>临时锁网到期时间（UTC）；未锁网为 null。</summary>
    public DateTime? StrictModeLockdownExpiresUtc { get; set; }

    /// <summary>临时锁网剩余秒数（0 = 未锁网）。服务端算，界面不要自己猜。</summary>
    public int StrictModeLockdownRemainingSeconds { get; set; }

    /// <summary>审计开关（机器级设置）。</summary>
    public bool AuditEnabled { get; set; }

    /// <summary>审计采集是否真的在跑（服务实际状态）。</summary>
    public bool AuditCollecting { get; set; }

    /// <summary>3.5：流量采集是否在跑（ETW 会话不可用时为 false）。</summary>
    public bool TrafficCollecting { get; set; }

    /// <summary>3.5：本次服务运行解析到的网络数据事件数（诊断/验收用）。</summary>
    public long TrafficEventsSeen { get; set; }

    /// <summary>4.1：精确流量采集的包速率（包/秒）。</summary>
    public long TrafficPps { get; set; }

    /// <summary>4.1：pcap 累计丢包数（0 = 数据完整）。</summary>
    public long TrafficDropped { get; set; }

    /// <summary>4.1：是否因速率过高启用了采样（数值为估算）。</summary>
    public bool TrafficSampled { get; set; }

    /// <summary>3.5：DNS ETW 采集是否在跑（启动失败/被系统停止时为 false）。</summary>
    public bool DnsCollecting { get; set; }

    // ---- 3.7：IDS ----

    /// <summary>IDS 是否在设置里开启。</summary>
    public bool IdsEnabled { get; set; }

    /// <summary>IDS 实际是否在采集（ETW 回调已挂上）。</summary>
    public bool IdsCollecting { get; set; }

    /// <summary>未确认的告警数。</summary>
    public int IdsAlertsNew { get; set; }

    /// <summary>当前内存里的 flow 数。</summary>
    public int IdsFlowCount { get; set; }

    /// <summary>IDS 观察到的网络事件数。</summary>
    public long IdsEventsSeen { get; set; }

    // ---- 4.0：反扫描 ----

    public bool AntiScanEnabled { get; set; }

    public bool AntiScanCollecting { get; set; }

    public bool AntiScanNpcapAvailable { get; set; }

    public int AntiScanBlockedCount { get; set; }

    // ---- 4.2：局域网 ----

    public bool LanCollecting { get; set; }

    public int LanEventCount { get; set; }

    public int LanBlockedCount { get; set; }

    public bool LanBaselineReady { get; set; }

    // ---- 4.3：DNS 安全 ----

    public bool DnsSecurityCollecting { get; set; }

    public int DnsSecurityEventCount { get; set; }

    // ---- 4.4：IPv6 邻接安全 ----

    public bool Ipv6SecurityCollecting { get; set; }

    public int Ipv6SecurityEventCount { get; set; }

    /// <summary>审计设置：域名推测。</summary>
    public bool AuditDomainLookup { get; set; }

    /// <summary>审计设置：保留天数。</summary>
    public int AuditRetentionDays { get; set; }

    /// <summary>6.4.8：DNS 页自己的保留天数（0 = 直到 5000 条上限）。</summary>
    public int DnsRetentionDays { get; set; }

    /// <summary>本次服务运行以来写入的记录条数。</summary>
    public int AuditEventsWritten { get; set; }

    /// <summary>6.5.0：旧 JSONL 迁移是否完成。</summary>
    public bool AuditMigrationDone { get; set; }

    /// <summary>6.5.0：迁移时跳过的坏行数。</summary>
    public int AuditMigrationBadRows { get; set; }

    /// <summary>6.5.0：旧 JSONL 备份目录仍有文件未移动。</summary>
    public bool AuditBackupPending { get; set; }

    /// <summary>6.5.0：迁移完成时间（UTC）。</summary>
    public DateTime? AuditMigratedUtc { get; set; }

    // ---- 3.0-c：篡改防护 ----

    /// <summary>本次服务运行以来自动重建的规则条数（外部删除导致）。</summary>
    public int TamperRebuiltCount { get; set; }

    /// <summary>最近一次检测到规则被外部删除的时间（UTC）。</summary>
    public DateTime? LastTamperUtc { get; set; }

    /// <summary>服务启动以来自动解除的到期规则总数。</summary>
    public int ExpiredPurgedCount { get; set; }

    /// <summary>最近一次自动解除的程序路径（最多 20 条）。</summary>
    public List<string>? LastPurgedPrograms { get; set; }

    // ---- 3.1：受保护模式 ----

    /// <summary>服务是否成功加载了受保护模式配置（失败关闭时为 false）。</summary>
    public bool ProtectedMode { get; set; }

    /// <summary>所有者显示名（只读展示）。</summary>
    public string? ProtectedModeOwner { get; set; }

    /// <summary>所有者 SID。</summary>
    public string? ProtectedModeOwnerSid { get; set; }

    /// <summary>服务正在使用的公钥指纹（完整 64 位十六进制）。</summary>
    public string? ProtectedModeFingerprint { get; set; }

    /// <summary>本次服务运行以来签名验证失败的次数。</summary>
    public int AuthRejectedCount { get; set; }

    // ---- 5.10：协议 v3 状态分层 ----

    /// <summary>规则快照 revision；写操作/定时清理后递增。</summary>
    public long Revision { get; set; }

    /// <summary>服务启动生成的 revision epoch；重启后变化。</summary>
    public string? RevisionEpoch { get; set; }

    /// <summary>12 个服务模块的健康快照。</summary>
    public List<ModuleStatusDto>? Modules { get; set; }

    /// <summary>6.0：Kernel-Process ETW 健康快照。</summary>
    public ProcessEtwStatusDto? ProcessEtw { get; set; }

    /// <summary>6.6.0：事件链引擎健康快照。</summary>
    public IncidentStatusDto? Incidents { get; set; }

    /// <summary>6.0：画像摘要（最多 50 条）。</summary>
    public List<ProgramProfileDto>? ProgramProfiles { get; set; }

    /// <summary>6.0：DNS 绕过检测。</summary>
    public DnsBypassStatusDto? DnsBypass { get; set; }

    /// <summary>6.5.0：最近观察到的 DNS TTL 聚合。</summary>
    public int DnsTtlDomains { get; set; }

    public int DnsTtlShortDomains { get; set; }

    public int DnsTtlSuspiciousDomains { get; set; }

    /// <summary>6.0：ThreatFox 本地 IOC 库状态。</summary>
    public IocStatusDto? Ioc { get; set; }
}

/// <summary>6.0：本地 IOC 库状态。</summary>
public sealed class IocStatusDto
{
    public bool Enabled { get; set; }

    public bool Loaded { get; set; }

    public int Count { get; set; }

    public int MinConfidence { get; set; }

    public DateTime? SourceUtc { get; set; }

    public long Matches { get; set; }

    public int BadLines { get; set; }

    public DateTime? LastAttemptUtc { get; set; }

    public DateTime? DatasetGeneratedUtc { get; set; }

    public int DatasetIpCount { get; set; }

    public int DatasetDomainCount { get; set; }

    public int DatasetMinConfidence { get; set; }

    public string? LastError { get; set; }
}

/// <summary>6.0：DNS 绕过状态。</summary>
public sealed class DnsBypassStatusDto
{
    public long Count { get; set; }

    public string LastRemote { get; set; } = string.Empty;

    public DateTime? LastUtc { get; set; }
}

/// <summary>6.0：程序画像摘要。</summary>
public sealed class ProgramProfileDto
{
    public string Path { get; set; } = string.Empty;

    public DateTime FirstSeenUtc { get; set; }

    public DateTime LastSeenUtc { get; set; }

    public int AlertCount { get; set; }

    public double EwmaAlertsPerHour { get; set; }

    public bool ColdStart { get; set; }

    public string? ServiceInstance { get; set; }

    public string? LolbinRule { get; set; }
}

/// <summary>6.6.0：事件链节点。</summary>
public sealed class IncidentNodeDto
{
    public long Id { get; set; }

    public string Kind { get; set; } = string.Empty;

    public DateTime ObservedUtc { get; set; }

    public DateTime? SourceTimeUtc { get; set; }

    public string Source { get; set; } = string.Empty;

    public string? ExePath { get; set; }

    public int Pid { get; set; }

    public DateTime ProcessStartUtc { get; set; }

    public int ParentPid { get; set; }

    public DateTime? ParentStartUtc { get; set; }

    public bool AttributionExact { get; set; }

    public string? LolbinRule { get; set; }

    public string? Remote { get; set; }

    public int RemotePort { get; set; }

    public string? Protocol { get; set; }

    public string? Domain { get; set; }

    public string? SignatureId { get; set; }

    public string? Category { get; set; }

    public int Confidence { get; set; }

    public string? BlockRef { get; set; }

    public string Verdict { get; set; } = "none";

    public bool Uncertain { get; set; }
}

/// <summary>6.6.0：事件链边。</summary>
public sealed class IncidentEdgeDto
{
    public long FromNodeId { get; set; }

    public long ToNodeId { get; set; }

    public string Relation { get; set; } = string.Empty;

    public string EvidenceText { get; set; } = string.Empty;

    public int Weight { get; set; }

    public bool Uncertain { get; set; }

    public DateTime EdgeTimeUtc { get; set; }
}

/// <summary>6.6.0：事件链摘要/详情。</summary>
public sealed class IncidentDto
{
    public long Id { get; set; }

    public string Story { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;

    public string Status { get; set; } = "active";

    public int Confidence { get; set; }

    public int RootPid { get; set; }

    public DateTime RootStartUtc { get; set; }

    public DateTime FirstUtc { get; set; }

    public DateTime LastUtc { get; set; }

    public bool Truncated { get; set; }

    public string? DismissReason { get; set; }

    public List<IncidentNodeDto> Nodes { get; set; } = new();

    public List<IncidentEdgeDto> Edges { get; set; } = new();
}

/// <summary>6.6.0：事件链 Story 开关。</summary>
public sealed class IncidentSettingsDto
{
    public bool ScriptDeliveryEnabled { get; set; } = true;

    public bool LolbinC2Enabled { get; set; } = true;

    public bool BlockEvasionEnabled { get; set; } = true;
}

/// <summary>6.6.0：事件链引擎状态。</summary>
public sealed class IncidentStatusDto
{
    public bool Started { get; set; }

    public int ActiveIncidents { get; set; }

    public int Processes { get; set; }

    public int Pending { get; set; }

    public long Candidates { get; set; }

    public long Unattributed { get; set; }

    public long PendingDropped { get; set; }

    public long StoryFires { get; set; }

    public long TruncatedIncidents { get; set; }

    public long BusPublished { get; set; }

    public long BusDropped { get; set; }

    public int BusQueueDepth { get; set; }

    public DateTime? LastIncidentUtc { get; set; }
}

/// <summary>6.0：Kernel-Process ETW 状态。</summary>
public sealed class ProcessEtwStatusDto
{
    public bool Enabled { get; set; }

    public bool Running { get; set; }

    public bool Fallback { get; set; }

    public int TableEntries { get; set; }

    public long TableEvictions { get; set; }

    public long EventsSeen { get; set; }

    public long ParseFailures { get; set; }

    public long LolbinMatches { get; set; }

    public string? LastError { get; set; }

    public DateTime? LastEventUtc { get; set; }

    public int RestartAttempts { get; set; }

    public DateTime? NextRetryUtc { get; set; }
}

/// <summary>5.10：一个服务模块的健康状态。</summary>
public sealed class ModuleStatusDto
{
    public string Name { get; set; } = string.Empty;

    public int Order { get; set; }

    /// <summary>NotStarted / Starting / Running / Stopped / Failed。</summary>
    public string State { get; set; } = string.Empty;

    public string? Detail { get; set; }

    public string? LastError { get; set; }

    public int Restarts { get; set; }
}

/// <summary>4.5：本机配置监控状态。</summary>
public sealed class ConfigIntegrityStatusDto
{
    public bool BaselineReady { get; set; }

    public DateTime? BaselineUtc { get; set; }

    public int ItemCount { get; set; }

    /// <summary>与基线不一致的项数（持续显示，直到重新采基线）。</summary>
    public int ChangedCount { get; set; }

    public int EventCount { get; set; }

    public string? LastError { get; set; }
}

/// <summary>4.5：一个配置监控项。</summary>
public sealed class ConfigItemDto
{
    /// <summary>hosts / proxy / pac / winhttp / policy / dns。</summary>
    public string Kind { get; set; } = string.Empty;

    /// <summary>空 = 系统级；代理/PAC 为用户 SID。</summary>
    public string Scope { get; set; } = string.Empty;

    public string Current { get; set; } = string.Empty;

    public string Baseline { get; set; } = string.Empty;

    /// <summary>基线里是否存在这一项（值为空也算存在）。</summary>
    public bool BaselineExists { get; set; }

    public bool Changed { get; set; }

    /// <summary>high / medium。</summary>
    public string Severity { get; set; } = "high";
}

/// <summary>4.5：名称解析监控状态。</summary>
public sealed class NameResolutionStatusDto
{
    public bool Collecting { get; set; }

    public int SourceCount { get; set; }

    public int EventCount { get; set; }

    public int BlockedCount { get; set; }

    public string? LastError { get; set; }
}

/// <summary>4.5：一个名称解析来源。</summary>
public sealed class NameSourceDto
{
    public string Address { get; set; } = string.Empty;

    public string Mac { get; set; } = string.Empty;

    /// <summary>LLMNR/NBNS/mDNS（逗号分隔）。</summary>
    public string Protocols { get; set; } = string.Empty;

    public string AnswerSummary { get; set; } = string.Empty;

    public int ResponseCount { get; set; }

    public DateTime LastSeenUtc { get; set; }

    public bool Blocked { get; set; }

    public DateTime? BlockExpiresUtc { get; set; }
}
