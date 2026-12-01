using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：VirusTotal 查询的缓存与限流。
///
/// 公开 API 限制：4 请求/分钟、500 请求/天。这里用串行化 + 内存/磁盘缓存，
/// 保证同一进程不会因为用户连续点击而超限。磁盘缓存只保存 SHA256 和 VT 摘要，
/// 不保存路径或进程信息。
/// </summary>
public sealed class VirusTotalQueryService : IDisposable
{
    private const int MaxPerMinute = 4;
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
    private readonly string? _cacheDirectory;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Queue<DateTime> _requests = new();

    private DateTime _day;
    private int _dailyCount;

    public VirusTotalQueryService(
        VirusTotalClient? client = null,
        Func<DateTime>? now = null,
        string? cacheDirectory = null)
    {
        _client = client ?? new VirusTotalClient();
        _ownsClient = client is null;
        _now = now ?? (() => DateTime.UtcNow);
        _cacheDirectory = cacheDirectory;
        _day = _now().Date;
    }

    public int CacheCount
    {
        get
        {
            lock (_cache)
            {
                return _cache.Count;
            }
        }
    }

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

            if (now.Date != _day)
            {
                _day = now.Date;
                _dailyCount = 0;
            }

            lock (_cache)
            {
                if (_cache.TryGetValue(key, out var cached) && cached.ExpiresUtc > now)
                {
                    return cached.Result;
                }
            }

            var disk = TryReadDiskCache(key, now);

            if (disk is not null)
            {
                lock (_cache)
                {
                    var ttl = disk.Status == VirusTotalLookupStatus.NoRecord
                        ? NoRecordTtl
                        : OkTtl;
                    _cache[key] = new CacheEntry(disk, now.Add(ttl));
                }

                return disk;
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

                lock (_cache)
                {
                    _cache[key] = new CacheEntry(result, now.Add(ttl));
                }

                WriteDiskCache(key, result, now.Add(ttl));
            }

            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void ClearCache()
    {
        lock (_cache)
        {
            _cache.Clear();
        }

        if (string.IsNullOrEmpty(_cacheDirectory) || !Directory.Exists(_cacheDirectory))
        {
            return;
        }

        try
        {
            foreach (var file in Directory.EnumerateFiles(_cacheDirectory, "*.json"))
            {
                File.Delete(file);
            }
        }
        catch (Exception)
        {
            // 清缓存失败不影响功能。
        }
    }

    private VirusTotalLookupResult? TryReadDiskCache(string key, DateTime now)
    {
        if (string.IsNullOrEmpty(_cacheDirectory))
        {
            return null;
        }

        var path = Path.Combine(_cacheDirectory, key + ".json");

        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var entry = JsonSerializer.Deserialize<DiskCacheEntry>(File.ReadAllText(path), CacheJsonOptions);

            if (entry is null
                || !string.Equals(entry.Sha256, key, StringComparison.OrdinalIgnoreCase)
                || entry.ExpiresUtc <= now)
            {
                File.Delete(path);
                return null;
            }

            return entry.Result;
        }
        catch (Exception)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception)
            {
                // 坏缓存删不掉就下次再试。
            }

            return null;
        }
    }

    private void WriteDiskCache(string key, VirusTotalLookupResult result, DateTime expiresUtc)
    {
        if (string.IsNullOrEmpty(_cacheDirectory))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(_cacheDirectory);
            var path = Path.Combine(_cacheDirectory, key + ".json");
            var temporary = path + ".tmp";
            var json = JsonSerializer.Serialize(
                new DiskCacheEntry(key, expiresUtc, result),
                CacheJsonOptions);
            File.WriteAllText(temporary, json);
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception)
        {
            // 缓存写不进去不影响查询结果。
        }
    }

    public void Dispose()
    {
        _gate.Dispose();

        if (_ownsClient)
        {
            _client.Dispose();
        }
    }

    private sealed record CacheEntry(VirusTotalLookupResult Result, DateTime ExpiresUtc);

    private sealed record DiskCacheEntry(
        string Sha256,
        DateTime ExpiresUtc,
        VirusTotalLookupResult Result);
}
