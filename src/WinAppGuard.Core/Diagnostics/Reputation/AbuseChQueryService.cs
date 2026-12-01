using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.4：abuse.ch YARAify + MalwareBazaar。
///
/// - YARAify 优先；YARAify 有记录时跳过 MalwareBazaar。
/// - 只按 SHA256 查询，不上传文件。
/// - 缓存由 IReputationCache（生产为 SQLite）负责。
/// - 每次实际 HTTP 请求前经过 RequestRateLimiter（默认 10 次/分钟）。
/// </summary>
public sealed class AbuseChQueryService : IDisposable
{
    private static readonly TimeSpan OkTtl = TimeSpan.FromDays(7);
    private static readonly TimeSpan NoRecordTtl = TimeSpan.FromHours(24);
    private static readonly JsonSerializerOptions CacheJsonOptions = new()
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly YaraifyClient _yaraify;
    private readonly MalwareBazaarClient _malwareBazaar;
    private readonly bool _ownsYaraify;
    private readonly bool _ownsMalwareBazaar;
    private readonly Func<DateTime> _now;
    private readonly IReputationCache _cache;
    private readonly RequestRateLimiter _limiter;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public AbuseChQueryService(
        YaraifyClient? yaraify = null,
        MalwareBazaarClient? malwareBazaar = null,
        Func<DateTime>? now = null,
        IReputationCache? cache = null,
        RequestRateLimiter? limiter = null)
    {
        _yaraify = yaraify ?? new YaraifyClient();
        _malwareBazaar = malwareBazaar ?? new MalwareBazaarClient();
        _ownsYaraify = yaraify is null;
        _ownsMalwareBazaar = malwareBazaar is null;
        _now = now ?? (() => DateTime.UtcNow);
        _cache = cache ?? new MemoryReputationCache();
        _limiter = limiter ?? new RequestRateLimiter();
    }

    public int CacheCount => _cache.Count;

    public async Task<AbuseChQueryResult> QueryAsync(
        string sha256,
        string? authKey,
        bool yaraifyEnabled,
        bool malwareBazaarEnabled,
        CancellationToken cancellationToken = default)
    {
        var key = sha256.Trim().ToLowerInvariant();

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            var now = _now();

            var yaraify = yaraifyEnabled
                ? await QueryYaraifyAsync(key, authKey, now, cancellationToken).ConfigureAwait(false)
                : new YaraifyLookupResult(
                    AbuseChLookupStatus.Disabled,
                    null,
                    "YARAify 未启用。");

            MalwareBazaarLookupResult malwareBazaar;

            if (!malwareBazaarEnabled)
            {
                malwareBazaar = new MalwareBazaarLookupResult(
                    AbuseChLookupStatus.Disabled,
                    null,
                    "MalwareBazaar 未启用。");
            }
            else if (yaraifyEnabled
                     && yaraify.Status == AbuseChLookupStatus.Ok)
            {
                malwareBazaar = new MalwareBazaarLookupResult(
                    AbuseChLookupStatus.Skipped,
                    null,
                    "YARAify 已有记录，未查询 MalwareBazaar。");
            }
            else if (yaraifyEnabled
                     && yaraify.Status is AbuseChLookupStatus.RateLimited
                         or AbuseChLookupStatus.InvalidKey)
            {
                malwareBazaar = new MalwareBazaarLookupResult(
                    AbuseChLookupStatus.Skipped,
                    null,
                    "YARAify 未完成，暂不查询 MalwareBazaar。");
            }
            else
            {
                malwareBazaar = await QueryMalwareBazaarAsync(
                    key, authKey, now, cancellationToken).ConfigureAwait(false);
            }

            return new AbuseChQueryResult(yaraify, malwareBazaar);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<YaraifyLookupResult> QueryYaraifyAsync(
        string hash,
        string? authKey,
        DateTime now,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(authKey))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.NotConfigured,
                null,
                "未配置 abuse.ch Auth-Key。");
        }

        if (TryReadCache<YaraifyLookupResult>("yaraify", hash, now, out var cached))
        {
            return cached!;
        }

        await _limiter.WaitAsync(cancellationToken).ConfigureAwait(false);

        var result = await _yaraify
            .LookupAsync(hash, authKey, cancellationToken)
            .ConfigureAwait(false);

        CacheIfStable("yaraify", hash, result.Status, result, now);
        return result;
    }

    private async Task<MalwareBazaarLookupResult> QueryMalwareBazaarAsync(
        string hash,
        string? authKey,
        DateTime now,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(authKey))
        {
            return new MalwareBazaarLookupResult(
                AbuseChLookupStatus.NotConfigured,
                null,
                "未配置 abuse.ch Auth-Key。");
        }

        if (TryReadCache<MalwareBazaarLookupResult>("malwarebazaar", hash, now, out var cached))
        {
            return cached!;
        }

        await _limiter.WaitAsync(cancellationToken).ConfigureAwait(false);

        var result = await _malwareBazaar
            .LookupAsync(hash, authKey, cancellationToken)
            .ConfigureAwait(false);

        CacheIfStable("malwarebazaar", hash, result.Status, result, now);
        return result;
    }

    private bool TryReadCache<T>(
        string provider,
        string hash,
        DateTime now,
        out T? result) where T : class
    {
        result = null;

        if (!_cache.TryGet(hash, provider, now, out var payload))
        {
            return false;
        }

        try
        {
            result = JsonSerializer.Deserialize<T>(payload, CacheJsonOptions);
            return result is not null;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void CacheIfStable(
        string provider,
        string hash,
        AbuseChLookupStatus status,
        object result,
        DateTime now)
    {
        if (status is not (AbuseChLookupStatus.Ok or AbuseChLookupStatus.NoRecord))
        {
            return;
        }

        var ttl = status == AbuseChLookupStatus.Ok ? OkTtl : NoRecordTtl;

        try
        {
            _cache.Set(
                hash,
                provider,
                JsonSerializer.Serialize(result, CacheJsonOptions),
                now,
                now.Add(ttl));
        }
        catch (Exception)
        {
            // 缓存失败不影响本次结果。
        }
    }

    public void ClearCache()
    {
        _cache.Clear("yaraify");
        _cache.Clear("malwarebazaar");
    }

    public void Dispose()
    {
        _gate.Dispose();

        if (_ownsYaraify)
        {
            _yaraify.Dispose();
        }

        if (_ownsMalwareBazaar)
        {
            _malwareBazaar.Dispose();
        }
    }
}
