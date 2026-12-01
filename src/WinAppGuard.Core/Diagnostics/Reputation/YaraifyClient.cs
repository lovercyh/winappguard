using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：abuse.ch YARAify lookup_hash。
///
/// 只按哈希查询，不上传文件；返回 YARA / ClamAV 命中与样本元数据。
/// Auth-Key 由调用方传入，客户端不保存。
/// </summary>
public sealed class YaraifyClient : IDisposable
{
    private static readonly Uri BaseUri = new("https://yaraify-api.abuse.ch/api/v1/");

    private readonly HttpClient _http;
    private readonly bool _ownsClient;

    public YaraifyClient()
        : this(
            new HttpClient
            {
                BaseAddress = BaseUri,
                Timeout = TimeSpan.FromSeconds(15),
            },
            ownsClient: true)
    {
    }

    internal YaraifyClient(HttpMessageHandler handler)
        : this(
            new HttpClient(handler)
            {
                BaseAddress = BaseUri,
                Timeout = TimeSpan.FromSeconds(15),
            },
            ownsClient: true)
    {
    }

    private YaraifyClient(HttpClient http, bool ownsClient)
    {
        _http = http;
        _ownsClient = ownsClient;
    }

    public async Task<YaraifyLookupResult> LookupAsync(
        string sha256,
        string authKey,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(authKey))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.NotConfigured,
                null,
                "未配置 abuse.ch Auth-Key。");
        }

        if (!IsSha256(sha256))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.Unavailable,
                null,
                "SHA256 格式无效。");
        }

        var payload = JsonSerializer.Serialize(new
        {
            query = "lookup_hash",
            search_term = sha256.Trim().ToLowerInvariant(),
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, string.Empty)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json"),
        };
        request.Headers.Add("Auth-Key", authKey.Trim());
        request.Headers.UserAgent.ParseAdd("WinAppGuard/6.4");

        try
        {
            using var response = await _http.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);

            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                return new YaraifyLookupResult(
                    AbuseChLookupStatus.InvalidKey,
                    null,
                    "YARAify Auth-Key 无效或无权限。");
            }

            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                return new YaraifyLookupResult(
                    AbuseChLookupStatus.RateLimited,
                    null,
                    "YARAify 请求过快或超出 fair-use 限制。");
            }

            if (!response.IsSuccessStatusCode)
            {
                return new YaraifyLookupResult(
                    AbuseChLookupStatus.Unavailable,
                    null,
                    $"YARAify 返回 HTTP {(int)response.StatusCode}。");
            }

            var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return Parse(json);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.Unavailable,
                null,
                "查询已取消。");
        }
        catch (TaskCanceledException)
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.Unavailable,
                null,
                "YARAify 查询超时。");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException)
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.Unavailable,
                null,
                "YARAify 暂时不可用。");
        }
    }

    private static YaraifyLookupResult Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;

        var status = GetString(root, "query_status");

        if (status is not null
            && (status.Contains("not_found", StringComparison.OrdinalIgnoreCase)
                || status.Contains("no_result", StringComparison.OrdinalIgnoreCase)))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.NoRecord,
                null,
                "YARAify 没有这个文件的记录。");
        }

        if (status is not null
            && (status.Contains("unauthorized", StringComparison.OrdinalIgnoreCase)
                || status.Contains("invalid", StringComparison.OrdinalIgnoreCase)))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.InvalidKey,
                null,
                "YARAify Auth-Key 无效。");
        }

        if (status is not null
            && status.Contains("rate", StringComparison.OrdinalIgnoreCase))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.RateLimited,
                null,
                "YARAify 请求过快。");
        }

        if (status is not null
            && !string.Equals(status, "ok", StringComparison.OrdinalIgnoreCase))
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.Unavailable,
                null,
                $"YARAify 返回状态：{status}。");
        }

        if (!root.TryGetProperty("data", out var data)
            || data.ValueKind != JsonValueKind.Object)
        {
            return new YaraifyLookupResult(
                AbuseChLookupStatus.NoRecord,
                null,
                "YARAify 没有这个文件的记录。");
        }

        var metadata = data.TryGetProperty("metadata", out var m)
                       && m.ValueKind == JsonValueKind.Object
            ? m
            : default;

        var rules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var clamav = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (data.TryGetProperty("tasks", out var tasks)
            && tasks.ValueKind == JsonValueKind.Array)
        {
            foreach (var task in tasks.EnumerateArray())
            {
                if (task.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                if (task.TryGetProperty("static_results", out var staticResults)
                    && staticResults.ValueKind == JsonValueKind.Array)
                {
                    foreach (var rule in staticResults.EnumerateArray())
                    {
                        var name = GetString(rule, "rule_name");
                        if (!string.IsNullOrWhiteSpace(name))
                        {
                            rules.Add(name);
                        }
                    }
                }

                if (task.TryGetProperty("clamav_results", out var clamavResults)
                    && clamavResults.ValueKind == JsonValueKind.Array)
                {
                    foreach (var label in clamavResults.EnumerateArray())
                    {
                        if (label.ValueKind == JsonValueKind.String
                            && !string.IsNullOrWhiteSpace(label.GetString()))
                        {
                            clamav.Add(label.GetString()!);
                        }
                    }
                }
            }
        }

        var summary = new YaraifySummary(
            rules.Count,
            clamav.Count,
            rules.Take(20).ToList(),
            clamav.Take(20).ToList(),
            metadata.ValueKind == JsonValueKind.Object ? GetString(metadata, "file_type_mime") : null,
            metadata.ValueKind == JsonValueKind.Object ? ParseUtc(GetString(metadata, "first_seen")) : null,
            metadata.ValueKind == JsonValueKind.Object ? ParseUtc(GetString(metadata, "last_seen")) : null,
            metadata.ValueKind == JsonValueKind.Object ? GetInt(metadata, "sightings") : 0);

        return new YaraifyLookupResult(
            AbuseChLookupStatus.Ok,
            summary,
            null);
    }

    private static string? GetString(JsonElement element, string name)
        => element.ValueKind == JsonValueKind.Object
           && element.TryGetProperty(name, out var value)
           && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static int GetInt(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Object
            || !element.TryGetProperty(name, out var value))
        {
            return 0;
        }

        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var parsed))
        {
            return parsed;
        }

        return value.ValueKind == JsonValueKind.String
               && int.TryParse(value.GetString(), out parsed)
            ? parsed
            : 0;
    }

    private static DateTime? ParseUtc(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var text = value.Trim();
        if (text.EndsWith(" UTC", StringComparison.OrdinalIgnoreCase))
        {
            text = text[..^4].Trim();
        }

        return DateTime.TryParse(
            text,
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal
            | System.Globalization.DateTimeStyles.AdjustToUniversal,
            out var parsed)
            ? parsed
            : null;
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
