using System.Text.RegularExpressions;

namespace WinAppGuard.Localization;

/// <summary>
/// 6.2.2：把服务端返回的模块健康快照转成界面显示文本。
///
/// 服务端仍返回稳定的英文标识（便于日志和诊断），这里只负责中文显示；
/// 未知模块、状态或详情原样返回，后续新增模块不会显示成空白。
/// </summary>
public static class ModuleHealthText
{
    private static readonly Regex ProfilesPattern = new(
        @"^(\d+)\s+profiles$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex RulesPattern = new(
        @"^tamperRebuilt=(\d+),\s*expiredPurged=(\d+)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static string ModuleName(string name, bool? english = null)
    {
        if (english ?? Localizer.IsEnglish)
        {
            return name;
        }

        return name switch
        {
            "process-etw" => "进程 ETW",
            "program-profile" => "程序画像",
            "rules" => "规则",
            "audit" => "审计",
            "traffic" => "流量",
            "traffic-capture" => "流量采集",
            "dns" => "DNS",
            "ids" => "IDS",
            "antiscan" => "端口扫描",
            "lan" => "局域网",
            "config-integrity" => "配置完整性",
            "network-detection" => "反网络攻击",
            "new-program-guard" => "新程序防护",
            "control-plane" => "控制通道",
            _ => name,
        };
    }

    public static string ModuleState(string state, bool? english = null)
    {
        if (english ?? Localizer.IsEnglish)
        {
            return state;
        }

        return state switch
        {
            "NotStarted" => "未启动",
            "Starting" => "启动中",
            "Running" => "运行中",
            "Stopped" => "已停止",
            "Failed" => "失败",
            _ => state,
        };
    }

    public static string ModuleDetail(string? detail, bool? english = null)
    {
        if (string.IsNullOrWhiteSpace(detail))
        {
            return string.Empty;
        }

        if (english ?? Localizer.IsEnglish)
        {
            return detail;
        }

        var profiles = ProfilesPattern.Match(detail);

        if (profiles.Success)
        {
            return $"{profiles.Groups[1].Value} 个画像";
        }

        var rules = RulesPattern.Match(detail);

        if (rules.Success)
        {
            return $"防篡改重建 {rules.Groups[1].Value}，过期清理 {rules.Groups[2].Value}";
        }

        return detail switch
        {
            "etw" => "ETW 事件",
            "fallback" => "轮询回退",
            "collecting" => "采集中",
            "enabled" => "已启用",
            "disabled" => "已关闭",
            "idle" => "空闲",
            "monitoring" => "监控中",
            "ready" => "就绪",
            "listening" => "监听中",
            "not listening" => "未监听",
            _ => detail,
        };
    }

    /// <summary>一行模块健康信息；英文模式保持原来的定宽列。</summary>
    public static string FormatLine(
        string name,
        string state,
        string? detail,
        string? error,
        bool? english = null)
    {
        var suffix = string.IsNullOrWhiteSpace(error) ? string.Empty : $"  [{error}]";
        var useEnglish = english ?? Localizer.IsEnglish;

        if (useEnglish)
        {
            return $"{name,-24} {state,-10} {detail}{suffix}";
        }

        return $"{PadDisplay(ModuleName(name, false), 14)} "
               + $"{PadDisplay(ModuleState(state, false), 8)} "
               + $"{ModuleDetail(detail, false)}{suffix}";
    }

    /// <summary>终端/等宽字体里的显示宽度；中文和全角字符按 2 列计算。</summary>
    public static int DisplayWidth(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return 0;
        }

        var width = 0;

        foreach (var c in text)
        {
            width += IsWide(c) ? 2 : 1;
        }

        return width;
    }

    public static string PadDisplay(string? text, int width)
    {
        var value = text ?? string.Empty;
        var current = DisplayWidth(value);

        return current >= width ? value : value + new string(' ', width - current);
    }

    private static bool IsWide(char c)
        => c is >= '\u1100' and <= '\u115F'
           || c is '\u2329' or '\u232A'
           || c is >= '\u2E80' and <= '\uA4CF' and not '\u303F'
           || c is >= '\uAC00' and <= '\uD7A3'
           || c is >= '\uF900' and <= '\uFAFF'
           || c is >= '\uFE30' and <= '\uFE6F'
           || c is >= '\uFF00' and <= '\uFF60'
           || c is >= '\uFFE0' and <= '\uFFE6';
}
