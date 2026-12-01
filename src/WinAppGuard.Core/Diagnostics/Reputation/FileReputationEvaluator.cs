namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：把本地命中和 VirusTotal 结果合并成一个可解释的结论。
///
/// 这里不把签名算进结论：签名是独立事实，不能因为“已签名”就判安全。
/// </summary>
public static class FileReputationEvaluator
{
    public static (FileReputationVerdict Verdict, string Summary) Evaluate(
        HashMatch? localMatch,
        VirusTotalLookupStatus virusTotalStatus,
        VirusTotalSummary? virusTotal,
        YaraifySummary? yaraify = null,
        MalwareBazaarSummary? malwareBazaar = null,
        bool fileReadable = true)
    {
        if (!fileReadable)
        {
            return (
                FileReputationVerdict.Unavailable,
                "无法读取文件：可能是受保护进程、权限不足或文件已删除。");
        }

        var parts = new List<string>();
        var strong = false;
        var suspicious = false;
        var low = false;
        var noDetection = false;

        if (localMatch is not null)
        {
            if (localMatch.Source == "gen")
            {
                parts.Add(
                    $"Gen Threat Labs：{localMatch.Family} " +
                    $"（{localMatch.ThreatType}，来源建议置信度 {localMatch.Confidence}%）");
                suspicious = true;
            }
            else
            {
                parts.Add(
                    $"ThreatFox：{localMatch.Family} " +
                    $"（{localMatch.ThreatType}，置信度 {localMatch.Confidence}%）");
                strong = true;
            }
        }

        if (malwareBazaar is not null)
        {
            var name = string.IsNullOrWhiteSpace(malwareBazaar.Signature)
                ? "已知样本"
                : malwareBazaar.Signature;

            parts.Add($"MalwareBazaar：{name}");
            strong = true;
        }

        if (yaraify is not null)
        {
            if (yaraify.ClamAvMatchCount > 0)
            {
                // ClamAV 是杀毒引擎签名，命中比 YARA 启发式强。
                parts.Add(
                    $"YARAify：{yaraify.YaraMatchCount} 条 YARA / " +
                    $"{yaraify.ClamAvMatchCount} 条 ClamAV 命中");
                suspicious = true;
            }
            else if (yaraify.YaraMatchCount > 0)
            {
                // 只有 YARA、没有 ClamAV：YARAify 里大量规则是反调试、
                // Go 二进制、TLS 回调、证书检测等通用启发式，正常系统文件也会命中。
                // 不能等同于“报毒”，只作为低置信情报提示。
                parts.Add(
                    $"YARAify：{yaraify.YaraMatchCount} 条 YARA 命中，无 ClamAV 命中；" +
                    "YARA 规则可能是通用启发式，不等于恶意");
                low = true;
            }
            else
            {
                parts.Add("YARAify：有样本记录，但无 YARA/ClamAV 命中");
                noDetection = true;
            }
        }

        if (virusTotal is not null)
        {
            parts.Add(
                $"VirusTotal：{virusTotal.Malicious}/{virusTotal.Total} 个引擎报毒");

            if (virusTotal.Malicious >= 10)
            {
                strong = true;
            }
            else if (virusTotal.Malicious >= 3)
            {
                suspicious = true;
            }
            else if (virusTotal.Malicious > 0)
            {
                low = true;
            }
            else
            {
                noDetection = true;
            }
        }

        var verdict = strong
            ? FileReputationVerdict.KnownMalicious
            : suspicious
                ? FileReputationVerdict.Suspicious
                : low
                    ? FileReputationVerdict.LowConfidence
                    : noDetection
                        ? FileReputationVerdict.NoDetection
                        : virusTotalStatus == VirusTotalLookupStatus.NoRecord
                            ? FileReputationVerdict.NoRecord
                            : FileReputationVerdict.Unknown;

        if (parts.Count == 0)
        {
            parts.Add(virusTotalStatus == VirusTotalLookupStatus.NoRecord
                ? "VirusTotal 没有这个文件的记录。"
                : "本地库没有记录；未查询外部情报源（未知不等于安全）。");
        }
        else if (verdict is FileReputationVerdict.Unknown or FileReputationVerdict.NoRecord)
        {
            parts.Add("未知不等于安全。");
        }
        else if (verdict is FileReputationVerdict.NoDetection)
        {
            parts.Add("未发现恶意不代表安全。");
        }

        return (verdict, string.Join("\n", parts));
    }
}
