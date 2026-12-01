namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.4：文件信誉缓存的最小接口。
///
/// provider 取值：yaraify / malwarebazaar / virustotal。
/// payload 是 provider 结果的 JSON；缓存层不解析业务字段。
/// </summary>
public interface IReputationCache
{
    bool TryGet(string sha256, string provider, DateTime nowUtc, out string payload);

    void Set(
        string sha256,
        string provider,
        string payload,
        DateTime checkedUtc,
        DateTime expiresUtc);

    void Clear(string? provider = null);

    int Prune(DateTime nowUtc);

    int Count { get; }
}
