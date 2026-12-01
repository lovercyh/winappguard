using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：VirusTotal v3 文件哈希查询。
///
/// 只发 GET /files/{sha256}，不上传文件；API key 由调用方传入，客户端不保存。
/// 6.4.3：本程序按 10 请求/分钟、500 请求/天限流；VT 官方公共 API 配额可能更低，
/// 遇到 429 由调用方暂停并提示。
/// </summary>
public sealed class VirusTotalClient : IDisposable
{
    private static readonly Uri BaseUri = new("https://www.virustotal.com/api/v3/");

    private readonly HttpClient _http;
    private readonly bool _ownsClient;

    public VirusTotalClient()
        : this(
            new HttpClient
            {
                BaseAddress = BaseUri,
                Timeout = TimeSpan.FromSeconds(15),
            },
            ownsClient: true)
    {
    }

    internal VirusTotalClient(HttpMessageHandler handler)
        : this(
            new HttpClient(handler)
            {
                BaseAddress = BaseUri,
                Timeout = TimeSpan.FromSeconds(15),
            },
            ownsClient: true)
    {
    }

    private VirusTotalClient(HttpClient http, bool ownsClient)
    {
        _http = http;
        _ownsClient = ownsClient;
    }

    public async Task<VirusTotalLookupResult> LookupAsync(
        string sha256,
        string apiKey,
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

        if (!IsSha256(sha256))
        {
            return new VirusTotalLookupResult(
                VirusTotalLookupStatus.Unavailable,
                null,
                "SHA256 格式无效。",
                null);
        }

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"files/{sha256.Trim().ToLowerInvariant()}");

        request.Headers.Add("x-apikey", apiKey.Trim());
        request.Headers.UserAgent.ParseAdd("WinAppGuard/6.4");

        try
        {
            using var response = await _http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new VirusTotalLookupResult(
                    VirusTotalLookupStatus.NoRecord,
                    null,
                    "VirusTotal 没有这个文件的记录。",
                    null);
            }

            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                return new VirusTotalLookupResult(
                    VirusTotalLookupStatus.InvalidKey,
                    null,
                    "VirusTotal API key 无效或无权限。",
                    null);
            }

            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                return new VirusTotalLookupResult(
                    VirusTotalLookupStatus.RateLimited,
                    null,
                    "VirusTotal 配额已用尽。",
                    GetRetryAfterUtc(response));
            }

            if (!response.IsSuccessStatusCode)
            {
                return new VirusTotalLookupResult(
                    VirusTotalLookupStatus.Unavailable,
                    null,
                    $"VirusTotal 返回 HTTP {(int)response.StatusCode}。",
                    null);
            }

            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

            return Parse(json, sha256);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new VirusTotalLookupResult(
                VirusTotalLookupStatus.Unavailable,
                null,
                "查询已取消。",
                null);
        }
        catch (TaskCanceledException)
        {
            return new VirusTotalLookupResult(
                VirusTotalLookupStatus.Unavailable,
                null,
                "VirusTotal 查询超时。",
                null);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException)
        {
            return new VirusTotalLookupResult(
                VirusTotalLookupStatus.Unavailable,
                null,
                "VirusTotal 暂时不可用。",
                null);
        }
    }

    private static VirusTotalLookupResult Parse(string json, string sha256)
    {
        using var document = JsonDocument.Parse(json);

        if (!document.RootElement.TryGetProperty("data", out var data)
            || data.ValueKind != JsonValueKind.Object
            || !data.TryGetProperty("attributes", out var attributes)
            || attributes.ValueKind != JsonValueKind.Object)
        {
            return new VirusTotalLookupResult(
                VirusTotalLookupStatus.Unavailable,
                null,
                "VirusTotal 返回了无法识别的结果。",
                null);
        }

        var malicious = 0;
        var suspicious = 0;
        var undetected = 0;
        var harmless = 0;

        if (attributes.TryGetProperty("last_analysis_stats", out var stats)
            && stats.ValueKind == JsonValueKind.Object)
        {
            malicious = GetInt(stats, "malicious");
            suspicious = GetInt(stats, "suspicious");
            undetected = GetInt(stats, "undetected");
            harmless = GetInt(stats, "harmless");
        }

        var reputation = GetInt(attributes, "reputation");

        var summary = new VirusTotalSummary(
            malicious,
            suspicious,
            undetected,
            harmless,
            GetUnixDate(attributes, "first_submission_date"),
            GetUnixDate(attributes, "last_analysis_date"),
            reputation,
            $"https://www.virustotal.com/gui/file/{sha256.Trim().ToLowerInvariant()}");

        return new VirusTotalLookupResult(
            VirusTotalLookupStatus.Ok,
            summary,
            null,
            null);
    }

    private static int GetInt(JsonElement element, string name)
        => element.TryGetProperty(name, out var value)
           && value.ValueKind == JsonValueKind.Number
           && value.TryGetInt32(out var parsed)
            ? parsed
            : 0;

    private static DateTime? GetUnixDate(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value)
            || value.ValueKind != JsonValueKind.Number
            || !value.TryGetInt64(out var seconds)
            || seconds <= 0)
        {
            return null;
        }

        try
        {
            return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    private static DateTime? GetRetryAfterUtc(HttpResponseMessage response)
    {
        var retryAfter = response.Headers.RetryAfter;
        if (retryAfter?.Delta is { } delta)
        {
            return DateTime.UtcNow.Add(delta);
        }

        return retryAfter?.Date?.UtcDateTime;
    }

    private static bool IsSha256(string value)
    {
        if (value.Length != 64)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    public void Dispose()
    {
        if (_ownsClient)
        {
            _http.Dispose();
        }
    }
}
