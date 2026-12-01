using WinAppGuard.Models;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>文件信誉的结论档位。Unknown 永远不等于安全。</summary>
public enum FileReputationVerdict
{
    Unknown,
    KnownMalicious,
    Suspicious,
    LowConfidence,
    NoDetection,
    NoRecord,
    Unavailable,
}

/// <summary>本地哈希库的一条命中。</summary>
public sealed record HashMatch(
    string Sha256,
    string Source,
    string Family,
    string ThreatType,
    int Confidence,
    string Reference);

/// <summary>VirusTotal 文件报告的最小摘要。</summary>
public sealed record VirusTotalSummary(
    int Malicious,
    int Suspicious,
    int Undetected,
    int Harmless,
    DateTime? FirstSubmissionUtc,
    DateTime? LastAnalysisUtc,
    int Reputation,
    string Permalink)
{
    public int Total => Malicious + Suspicious + Undetected + Harmless;
}

/// <summary>一次文件信誉检查的完整结果。</summary>
public sealed record FileReputation(
    string Path,
    string Sha256,
    long Size,
    DateTime? LastWriteUtc,
    SignatureInfo Signature,
    HashMatch? LocalMatch,
    DateTime? FirstSeenUtc,
    VirusTotalSummary? VirusTotal,
    FileReputationVerdict Verdict,
    string Summary,
    DateTime CheckedUtc,
    bool FromCache);

public enum VirusTotalLookupStatus
{
    NotConfigured,
    Disabled,
    Ok,
    NoRecord,
    InvalidKey,
    RateLimited,
    Unavailable,
}

public sealed record VirusTotalLookupResult(
    VirusTotalLookupStatus Status,
    VirusTotalSummary? Summary,
    string? Error,
    DateTime? RetryAfterUtc)
{
    public bool IsSuccess => Status == VirusTotalLookupStatus.Ok;
}

public enum AbuseChLookupStatus
{
    NotConfigured,
    Disabled,
    Skipped,
    Ok,
    NoRecord,
    InvalidKey,
    RateLimited,
    Unavailable,
}

public sealed record YaraifySummary(
    int YaraMatchCount,
    int ClamAvMatchCount,
    IReadOnlyList<string> YaraRules,
    IReadOnlyList<string> ClamAvLabels,
    string? FileType,
    DateTime? FirstSeenUtc,
    DateTime? LastSeenUtc,
    int Sightings);

public sealed record MalwareBazaarSummary(
    string? Signature,
    IReadOnlyList<string> Tags,
    string? FileName,
    string? FileType,
    DateTime? FirstSeenUtc,
    DateTime? LastSeenUtc,
    string? Reporter,
    string? DeliveryMethod);

public sealed record YaraifyLookupResult(
    AbuseChLookupStatus Status,
    YaraifySummary? Summary,
    string? Error);

public sealed record MalwareBazaarLookupResult(
    AbuseChLookupStatus Status,
    MalwareBazaarSummary? Summary,
    string? Error);

public sealed record AbuseChQueryResult(
    YaraifyLookupResult? Yaraify,
    MalwareBazaarLookupResult? MalwareBazaar);
