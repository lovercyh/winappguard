using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：abuse.ch YARAify + MalwareBazaar 查询的缓存与轻量限流。
///
/// abuse.ch 没有公布固定配额，执行 fair-use；这里按 provider 至少间隔 1 秒，
/// 并做 7 天正缓存 / 24 小时负缓存，避免用户连续点击造成高频请求。
/// 只缓存 SHA256 + 结果，不缓存路径或进程信息。
/// </summary>
public sealed class AbuseChQueryService : IDisposable
{
    private static readonly TimeSpan OkTtl = TimeSpan.FromDays(7);
    private static readonly TimeSpan NoRecordTtl = TimeSpan.FromHours(24);
    private static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(1);
    private static readonly JsonSerializerOptions CacheJsonOptions = new()
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly YaraifyClient _yaraify;
    private readonly MalwareBazaarClient _malwareBazaar;
    private readonly bool _ownsYaraify;
    private readonly bool _ownsMalwareBazaar;
    private readonly Func<DateTime> _now;
    private readonly string? _cacheDirectory;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    private DateTime _yaraifyLastRequestUtc = DateTime.MinValue;
    private DateTime _malwareBazaarLastRequestUtc = DateTime.MinValue;

    public AbuseChQueryService(
        YaraifyClient? yaraify = null,
        MalwareBazaarClient? malwareBazaar = null,
        Func<DateTime>? now = null,
        string? cacheDirectory = null)
    {
        _yaraify = yaraify ?? new YaraifyClient();
        _malwareBazaar = malwareBazaar ?? new MalwareBazaarClient();
        _ownsYaraify = yaraify is null;
        _ownsMalwareBazaar = malwareBazaar is null;
        _now = now ?? (() => DateTime.UtcNow);
        _cacheDirectory = cacheDirectory;
    }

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

            var malwareBazaar = malwareBazaarEnabled
                ? await QueryMalwareBazaarAsync(key, authKey, now, cancellationToken).ConfigureAwait(false)
                : new MalwareBazaarLookupResult(
                    AbuseChLookupStatus.Disabled,
                    null,
                    "MalwareBazaar 未启用。");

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

        var cacheKey = "yaraify|" + hash;

        if (TryGetMemory(cacheKey, now, out var cached))
        {
            return (YaraifyLookupResult)cached!;
        }

        if (TryReadYaraifyDisk(hash, now) is { } disk)
        {
            SetMemory(cacheKey, disk, now.Add(
                disk.Status == AbuseChLookupStatus.NoRecord ? NoRecordTtl : OkTtl));
            return disk;
        }

        await WaitAsync(
            () => _yaraifyLastRequestUtc,
            value => _yaraifyLastRequestUtc = value,
            cancellationToken).ConfigureAwait(false);

        var result = await _yaraify
            .LookupAsync(hash, authKey, cancellationToken)
            .ConfigureAwait(false);

        if (result.Status is AbuseChLookupStatus.Ok or AbuseChLookupStatus.NoRecord)
        {
            var ttl = result.Status == AbuseChLookupStatus.Ok ? OkTtl : NoRecordTtl;
            SetMemory(cacheKey, result, now.Add(ttl));
            WriteYaraifyDisk(hash, result, now.Add(ttl));
        }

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

        var cacheKey = "malwarebazaar|" + hash;

        if (TryGetMemory(cacheKey, now, out var cached))
        {
            return (MalwareBazaarLookupResult)cached!;
        }

        if (TryReadMalwareBazaarDisk(hash, now) is { } disk)
        {
            SetMemory(cacheKey, disk, now.Add(
                disk.Status == AbuseChLookupStatus.NoRecord ? NoRecordTtl : OkTtl));
            return disk;
        }

        await WaitAsync(
            () => _malwareBazaarLastRequestUtc,
            value => _malwareBazaarLastRequestUtc = value,
            cancellationToken).ConfigureAwait(false);

        var result = await _malwareBazaar
            .LookupAsync(hash, authKey, cancellationToken)
            .ConfigureAwait(false);

        if (result.Status is AbuseChLookupStatus.Ok or AbuseChLookupStatus.NoRecord)
        {
            var ttl = result.Status == AbuseChLookupStatus.Ok ? OkTtl : NoRecordTtl;
            SetMemory(cacheKey, result, now.Add(ttl));
            WriteMalwareBazaarDisk(hash, result, now.Add(ttl));
        }

        return result;
    }

    private async Task WaitAsync(
        Func<DateTime> getLast,
        Action<DateTime> setLast,
        CancellationToken cancellationToken)
    {
        var now = _now();
        var elapsed = now - getLast();

        if (elapsed < MinInterval)
        {
            await Task.Delay(MinInterval - elapsed, cancellationToken).ConfigureAwait(false);
        }

        setLast(_now());
    }

    private bool TryGetMemory(string key, DateTime now, out object? result)
    {
        lock (_cache)
        {
            if (_cache.TryGetValue(key, out var cached) && cached.ExpiresUtc > now)
            {
                result = cached.Result;
                return true;
            }
        }

        result = null;
        return false;
    }

    private void SetMemory(string key, object result, DateTime expiresUtc)
    {
        lock (_cache)
        {
            _cache[key] = new CacheEntry(result, expiresUtc);
        }
    }

    private YaraifyLookupResult? TryReadYaraifyDisk(string hash, DateTime now)
    {
        var path = CachePath("yaraify", hash);
        if (path is null || !File.Exists(path))
        {
            return null;
        }

        try
        {
            var entry = JsonSerializer.Deserialize<YaraifyDiskEntry>(
                File.ReadAllText(path), CacheJsonOptions);

            if (entry is null
                || !string.Equals(entry.Sha256, hash, StringComparison.OrdinalIgnoreCase)
                || entry.ExpiresUtc <= now)
            {
                File.Delete(path);
                return null;
            }

            return entry.Result;
        }
        catch (Exception)
        {
            TryDelete(path);
            return null;
        }
    }

    private void WriteYaraifyDisk(string hash, YaraifyLookupResult result, DateTime expiresUtc)
    {
        try
        {
            var path = EnsureCachePath("yaraify", hash);
            if (path is null)
            {
                return;
            }

            var temporary = path + ".tmp";
            File.WriteAllText(
                temporary,
                JsonSerializer.Serialize(
                    new YaraifyDiskEntry(hash, expiresUtc, result),
                    CacheJsonOptions));
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception)
        {
            // 缓存写失败不影响查询。
        }
    }

    private MalwareBazaarLookupResult? TryReadMalwareBazaarDisk(string hash, DateTime now)
    {
        var path = CachePath("malwarebazaar", hash);
        if (path is null || !File.Exists(path))
        {
            return null;
        }

        try
        {
            var entry = JsonSerializer.Deserialize<MalwareBazaarDiskEntry>(
                File.ReadAllText(path), CacheJsonOptions);

            if (entry is null
                || !string.Equals(entry.Sha256, hash, StringComparison.OrdinalIgnoreCase)
                || entry.ExpiresUtc <= now)
            {
                File.Delete(path);
                return null;
            }

            return entry.Result;
        }
        catch (Exception)
        {
            TryDelete(path);
            return null;
        }
    }

    private void WriteMalwareBazaarDisk(
        string hash,
        MalwareBazaarLookupResult result,
        DateTime expiresUtc)
    {
        try
        {
            var path = EnsureCachePath("malwarebazaar", hash);
            if (path is null)
            {
                return;
            }

            var temporary = path + ".tmp";
            File.WriteAllText(
                temporary,
                JsonSerializer.Serialize(
                    new MalwareBazaarDiskEntry(hash, expiresUtc, result),
                    CacheJsonOptions));
            File.Move(temporary, path, overwrite: true);
        }
        catch (Exception)
        {
            // 缓存写失败不影响查询。
        }
    }

    private string? CachePath(string provider, string hash)
        => string.IsNullOrEmpty(_cacheDirectory)
            ? null
            : Path.Combine(_cacheDirectory, provider, hash + ".json");

    private string? EnsureCachePath(string provider, string hash)
    {
        if (string.IsNullOrEmpty(_cacheDirectory))
        {
            return null;
        }

        var directory = Path.Combine(_cacheDirectory, provider);
        Directory.CreateDirectory(directory);
        return Path.Combine(directory, hash + ".json");
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception)
        {
            // 坏缓存删不掉就下次再试。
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
            foreach (var file in Directory.EnumerateFiles(
                         _cacheDirectory, "*.json", SearchOption.AllDirectories))
            {
                File.Delete(file);
            }
        }
        catch (Exception)
        {
            // 清缓存失败不影响功能。
        }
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

    private sealed record CacheEntry(object Result, DateTime ExpiresUtc);

    private sealed record YaraifyDiskEntry(
        string Sha256,
        DateTime ExpiresUtc,
        YaraifyLookupResult Result);

    private sealed record MalwareBazaarDiskEntry(
        string Sha256,
        DateTime ExpiresUtc,
        MalwareBazaarLookupResult Result);
}
