using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.4：VirusTotal 查询的缓存与限流。
///
/// 只查哈希，不上传文件；缓存由 IReputationCache（生产为 SQLite）负责。
/// 6.4.3：每分钟上限改为 10 次（与 abuse.ch 一致）；每日 500 次不变。
/// </summary>
public sealed class VirusTotalQueryService : IDisposable
{
    private const int MaxPerMinute = 10;
    private const int MaxPerDay = 500;
    private static readonly TimeSpan OkTtl = TimeSpan.FromDays(7);
    private static readonly TimeSpan NoRecordTtl = TimeSpan.FromHours(24);
    private static readonly JsonSerializerOptions CacheJsonOptions = new()
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly VirusTotalClient _client;
    private readonly bool _ownsClient;
    private readonly Func<DateTime> _now;
    private readonly IReputationCache _cache;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Queue<DateTime> _requests = new();

    private DateTime _day;
    private int _dailyCount;

    public VirusTotalQueryService(
        VirusTotalClient? client = null,
        Func<DateTime>? now = null,
        IReputationCache? cache = null)
    {
        _client = client ?? new VirusTotalClient();
        _ownsClient = client is null;
        _now = now ?? (() => DateTime.UtcNow);
        _cache = cache ?? new MemoryReputationCache();
        _day = _now().Date;
    }

    public int CacheCount => _cache.Count;

    public async Task<VirusTotalLookupResult> QueryAsync(
        string sha256,
        string? apiKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return new VirusTotalLookupResult(
                VirusTotalLookupStatus.NotConfigured,
                null,
                "未配置 VirusTotal API key。",
                null);
        }

        var key = sha256.Trim().ToLowerInvariant();

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            var now = _now();

            if (TryReadCache(key, now, out var cached))
            {
                return cached!;
            }

            if (now.Date != _day)
            {
                _day = now.Date;
                _dailyCount = 0;
            }

            while (_requests.Count > 0 && now - _requests.Peek() >= TimeSpan.FromMinutes(1))
            {
                _requests.Dequeue();
            }

            if (_dailyCount >= MaxPerDay)
            {
                return new VirusTotalLookupResult(
                    VirusTotalLookupStatus.RateLimited,
                    null,
                    "VirusTotal 今日配额已用尽。",
                    _day.AddDays(1));
            }

            if (_requests.Count >= MaxPerMinute)
            {
                return new VirusTotalLookupResult(
                    VirusTotalLookupStatus.RateLimited,
                    null,
                    "VirusTotal 请求过快，请稍后再试。",
                    _requests.Peek().AddMinutes(1));
            }

            var result = await _client
                .LookupAsync(key, apiKey, cancellationToken)
                .ConfigureAwait(false);

            _dailyCount++;
            _requests.Enqueue(now);

            if (result.Status is VirusTotalLookupStatus.Ok or VirusTotalLookupStatus.NoRecord)
            {
                var ttl = result.Status == VirusTotalLookupStatus.Ok ? OkTtl : NoRecordTtl;

                try
                {
                    _cache.Set(
                        key,
                        "virustotal",
                        JsonSerializer.Serialize(result, CacheJsonOptions),
                        now,
                        now.Add(ttl));
                }
                catch (Exception)
                {
                    // 缓存失败不影响本次结果。
                }
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool TryReadCache(
        string hash,
        DateTime now,
        out VirusTotalLookupResult? result)
    {
        result = null;

        if (!_cache.TryGet(hash, "virustotal", now, out var payload))
        {
            return false;
        }

        try
        {
            result = JsonSerializer.Deserialize<VirusTotalLookupResult>(
                payload, CacheJsonOptions);
            return result is not null;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public void ClearCache()
    {
        _cache.Clear("virustotal");
    }

    public void Dispose()
    {
        _gate.Dispose();

        if (_ownsClient)
        {
            _client.Dispose();
        }
    }
}
