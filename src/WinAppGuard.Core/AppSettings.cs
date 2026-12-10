using System.Text;
using System.Text.Json;

namespace WinAppGuard.Core;

/// <summary>
/// 程序设置。保存在 %LOCALAPPDATA%\WinAppGuard\settings.json。
///
/// 为什么必须有它：
///   IP 归属查询默认**开启**。如果设置不落盘，用户把它关掉、重启程序后又会被打开 ——
///   他对隐私做出的选择被静默回滚。这不是取舍问题，是缺陷。
///
/// 隐私约定：
///   **这个文件里只存布尔值**（开关状态与少量状态标志），绝不存任何 IP、进程名、路径或时间戳。
///   它是设置，不是历史记录。自检工具会用 JSON 解析断言这一点。
///
/// 健壮性：
///   1. 文件缺失、读不出、JSON 非法 —— 一律回落到默认值，绝不因此报错；
///   2. 写入采用「先写临时文件再改名」，避免写入过程被打断留下半个文件，
///      那会导致下次启动读不出来、用户的「关闭」选择又悄悄丢掉。
///
/// 可测试性：
///   Load/Save 都可以传入路径。产品用默认路径；自检工具传临时文件，
///   这样验证「关闭能持久生效」时不会碰到用户真正的设置文件。
/// </summary>
public sealed class AppSettings
{
    /// <summary>
    /// IP 归属查询是否开启。
    /// 默认**开启**（产品负责人明确选择：与证书吊销检查一致的取舍）。
    /// </summary>
    public bool IpOwnershipEnabled { get; set; } = true;

    /// <summary>
    /// 是否已经向用户显示过「IP 归属查询会联网」的一次性告知。
    /// 只负责「不再重复弹」；回落到默认值 false 只会多弹一次，不会漏提示。
    /// </summary>
    public bool IpOwnershipNoticeShown { get; set; }

    /// <summary>
    /// 审计的「域名推测」是否开启，默认**开启**（产品负责人确认过）。
    ///
    /// 开启时：读本机 DNS 缓存用「缓存优先」模式 —— 缓存里有就直接用；
    /// 条目刚好过期时，Windows 可能向**本机配置的 DNS 服务器**补发一次查询。
    /// 关闭时：只用 `DNS_QUERY_NO_WIRE_QUERY`，**绝不发包**，
    /// 代价是域名覆盖率会明显下降（实测约 8%）。
    ///
    /// 为什么单独做成开关：这是本项目第二个会"发网络请求"的路径，
    /// 用户必须能自己关掉，并且知道它和 whois 查询是两回事。
    /// </summary>
    public bool AuditDomainLookupEnabled { get; set; } = true;

    /// <summary>
    /// 6.4.6：流量统计只抓默认路由网卡（true）或全部活动网卡（false）。
    /// 默认 false，保持原有“全部网卡”行为；只存布尔值，符合 settings.json 的隐私约定。
    /// </summary>
    public bool TrafficCaptureDefaultRouteOnly { get; set; }

    /// <summary>
    /// 6.3：是否在连接列表里检查文件信誉（本地 SHA256 哈希库）。
    /// 默认开启；只读文件、不联网。
    /// </summary>
    public bool FileReputationEnabled { get; set; } = true;

    /// <summary>
    /// 6.3：是否允许用用户自己的 API key 查询 VirusTotal 哈希信誉。
    /// 默认关闭；key 不存在 settings.json，而是 DPAPI 加密的独立文件。
    /// </summary>
    public bool VirusTotalEnabled { get; set; }

    /// <summary>
    /// 6.3：是否已经向用户说明过“VT 查询只发 SHA256、不上传文件”。
    /// </summary>
    public bool VirusTotalNoticeShown { get; set; }

    /// <summary>
    /// 6.3：是否启用 abuse.ch YARAify 哈希查询（默认开启，但仍只在用户点击查询时联网）。
    /// </summary>
    public bool YaraifyEnabled { get; set; } = true;

    /// <summary>
    /// 6.3：是否启用 abuse.ch MalwareBazaar 哈希查询（默认开启，但仍只在用户点击查询时联网）。
    /// </summary>
    public bool MalwareBazaarEnabled { get; set; } = true;

    /// <summary>
    /// 6.3：abuse.ch 两个开关是否已经应用过“默认开启”的一次性迁移。
    /// 旧设置文件没有这个字段时，会在启动时把两个开关设为 true 并写回。
    /// </summary>
    public bool AbuseChDefaultsApplied { get; set; }

    /// <summary>
    /// 6.3：是否已经向用户说明过 abuse.ch 查询只发 SHA256。
    /// </summary>
    public bool AbuseChNoticeShown { get; set; }

    /// <summary>
    /// 审计记录是否开启。默认**开启**；关闭后不再产生任何审计记录。
    /// （已存在的记录不受影响，由「立即清空」单独处理。）
    /// </summary>
    public bool AuditEnabled { get; set; } = true;

    /// <summary>
    /// 审计记录保留多少天（2.1.3 起可调：1 / 3 / 7 / 30；6.4.8 起可用 0 表示“直到 5000 条上限”）。
    ///
    /// 它是 **settings.json 里唯一的数字**：其余字段仍然是布尔值。
    /// 允许它存在的前提是"它不携带任何隐私信息"—— 只是一个天数。
    /// 自检会断言：除了这个字段，设置文件里不许出现字符串 / 路径 / IP。
    /// </summary>
    public int AuditRetentionDays { get; set; } = DefaultAuditRetentionDays;

    /// <summary>
    /// 5.8：是否开启「新程序联网提醒」。默认关闭，用户必须在独立页面手动开启。
    /// 开启后才会在本地记录程序路径和联网时间。
    /// </summary>
    public bool NewProgramAlertsEnabled { get; set; }

    /// <summary>
    /// 5.8：发现新程序时是否显示托盘气泡。主开关关闭时无效；默认开启。
    /// </summary>
    public bool NewProgramBalloonEnabled { get; set; } = true;

    /// <summary>
    /// 6.6.0：深色模式。需要重启后生效；Windows 11 原生深色，Windows 10 退回浅色。
    /// </summary>
    public bool DarkModeEnabled { get; set; }

    /// <summary>
    /// 5.8：新程序默认阻止（高风险）。开启后新程序会被服务临时阻止，
    /// 并弹出居中确认框询问是否允许联网。默认关闭。
    /// </summary>
    public bool NewProgramDefaultBlockEnabled { get; set; }

    /// <summary>保留期下限（0 = “直到 5000 条上限”）。</summary>
    public const int MinAuditRetentionDays = 0;

    /// <summary>保留期上限（30 天）。</summary>
    public const int MaxAuditRetentionDays = 30;

    /// <summary>默认保留 7 天（与 2.1 的行为一致）。</summary>
    public const int DefaultAuditRetentionDays = 7;

    /// <summary>
    /// 「严格模式」上一次开启之后**没有正常还原**（程序崩溃 / 被强杀 / 机器断电）。
    ///
    /// 它的唯一用途：下次启动时据此把「默认出站动作」还原成「允许」。
    /// 正常开启严格模式期间它也是 true —— 正常关闭（或启动兜底）时会写回 false。
    ///
    /// 为什么必须落盘：默认动作**不随本程序退出而恢复**。一旦漏掉还原，
    /// 用户开机后直接上不了网 —— 而他很可能正是不敢碰 `wf.msc` 的那类人。
    /// </summary>
    public bool StrictModeLeftOn { get; set; }

    /// <summary>
    /// 严格模式下那条「放行本程序自己」的允许规则，**是不是本程序建的**。
    ///
    /// 是的话，还原时把它删掉；不是（用户自己加的）就留着不动。
    /// 之所以要记：光看规则名分不出「我们建的」和「用户建的」，
    /// 而删掉用户自己加的白名单是不可接受的。
    /// </summary>
    public bool StrictModeSelfAllowCreated { get; set; }

    /// <summary>设置文件的默认路径。界面上会显示它，让用户知道文件在哪、能不能删。</summary>
    public static string SettingsFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        AppConstants.AppDataFolderName,
        AppConstants.SettingsFileName);

    /// <summary>
    /// 读取设置。不传路径时用默认路径。
    /// 任何异常都回落到默认值 —— 一个设置文件绝不能让程序起不来。
    /// </summary>
    public static AppSettings Load(string? path = null)
    {
        try
        {
            var file = path ?? SettingsFilePath;
            if (!File.Exists(file))
            {
                return new AppSettings();
            }

            var json = File.ReadAllText(file, Encoding.UTF8);
            var settings = JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();

            // 保留天数来自文件，可能是手改出来的 0 / 999 / 负数 —— 一律钳回默认，
            // 否则清理逻辑会算出一个荒唐的截止日期（比如把所有记录立刻删光）。
            if (settings.AuditRetentionDays < MinAuditRetentionDays
                || settings.AuditRetentionDays > MaxAuditRetentionDays)
            {
                settings.AuditRetentionDays = DefaultAuditRetentionDays;
            }

            return settings;
        }
        catch (Exception)
        {
            return new AppSettings();
        }
    }

    /// <summary>
    /// 保存设置。不传路径时用默认路径。
    /// 同样地，任何异常都吞掉，不让设置文件影响程序运行。
    /// </summary>
    public void Save(string? path = null)
    {
        try
        {
            var file = path ?? SettingsFilePath;

            var directory = Path.GetDirectoryName(file);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });

            // 先写临时文件再原子改名：中途崩溃也不会留下半个文件。
            var temporary = file + ".tmp";
            File.WriteAllText(temporary, json, Encoding.UTF8);
            File.Move(temporary, file, overwrite: true);
        }
        catch (Exception)
        {
            // 存不下就算了，不能因为设置文件影响程序运行。
        }
    }
}
