using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using WinAppGuard.Diagnostics.Reputation;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Architecture.Tests;

public sealed class FileReputationTests
{
    [Fact]
    public async Task YaraifyParsesReport()
    {
        var hash = new string('a', 64);
        var handler = new FakeHandler((request, _) =>
        {
            Assert.Equal("/api/v1/", request.RequestUri!.AbsolutePath);
            Assert.Equal("test-key", request.Headers.GetValues("Auth-Key").Single());
            Assert.Equal(HttpMethod.Post, request.Method);

            return Json(HttpStatusCode.OK,
                """
                {"query_status":"ok","data":{
                  "metadata":{"file_type_mime":"application/x-dosexec","first_seen":"2026-01-01 00:00:00 UTC","last_seen":"2026-01-02 00:00:00 UTC","sightings":3},
                  "tasks":[{"static_results":[{"rule_name":"MALW_Test"}],"clamav_results":["Win.Trojan.Test"]}]
                }}
                """);
        });

        using var client = new YaraifyClient(handler);
        var result = await client.LookupAsync(hash, "test-key");

        Assert.Equal(AbuseChLookupStatus.Ok, result.Status);
        Assert.NotNull(result.Summary);
        Assert.Equal(1, result.Summary!.YaraMatchCount);
        Assert.Equal(1, result.Summary.ClamAvMatchCount);
        Assert.Contains("MALW_Test", result.Summary.YaraRules);
        Assert.Equal(3, result.Summary.Sightings);
        Assert.Equal(2026, result.Summary.FirstSeenUtc!.Value.Year);
    }

    [Fact]
    public async Task YaraifyMapsNotFound()
    {
        using var client = new YaraifyClient(new FakeHandler((_, _) => Json(
            HttpStatusCode.OK,
            """{"query_status":"hash_not_found"}""")));

        var result = await client.LookupAsync(new string('b', 64), "key");

        Assert.Equal(AbuseChLookupStatus.NoRecord, result.Status);
    }

    [Fact]
    public async Task YaraifyMapsNoResultsToNoRecord()
    {
        // YARAify 对未知哈希实际返回 no_results（不是文档里的 hash_not_found）。
        // 这必须视为“无记录”，否则会被误报成“查询暂时不可用”。
        using var client = new YaraifyClient(new FakeHandler((_, _) => Json(
            HttpStatusCode.OK,
            """{"query_status":"no_results"}""")));

        var result = await client.LookupAsync(new string('b', 64), "key");

        Assert.Equal(AbuseChLookupStatus.NoRecord, result.Status);
    }

    [Fact]
    public async Task MalwareBazaarParsesReport()
    {
        var hash = new string('c', 64);
        var handler = new FakeHandler((request, _) =>
        {
            Assert.Equal("/api/v1/", request.RequestUri!.AbsolutePath);
            Assert.Equal("test-key", request.Headers.GetValues("Auth-Key").Single());

            return Json(HttpStatusCode.OK,
                """
                {"query_status":"ok","data":[{
                  "signature":"Vidar",
                  "tags":["stealer","exe"],
                  "file_name":"sample.exe",
                  "file_type_mime":"application/x-dosexec",
                  "first_seen":"2026-01-01 00:00:00 UTC",
                  "reporter":"tester",
                  "delivery_method":"web"
                }]}
                """);
        });

        using var client = new MalwareBazaarClient(handler);
        var result = await client.LookupAsync(hash, "test-key");

        Assert.Equal(AbuseChLookupStatus.Ok, result.Status);
        Assert.NotNull(result.Summary);
        Assert.Equal("Vidar", result.Summary!.Signature);
        Assert.Contains("stealer", result.Summary.Tags);
        Assert.Equal("sample.exe", result.Summary.FileName);
    }

    [Fact]
    public async Task MalwareBazaarMapsNotFound()
    {
        using var client = new MalwareBazaarClient(new FakeHandler((_, _) => Json(
            HttpStatusCode.OK,
            """{"query_status":"hash_not_found"}""")));

        var result = await client.LookupAsync(new string('d', 64), "key");

        Assert.Equal(AbuseChLookupStatus.NoRecord, result.Status);
    }

    [Fact]
    public async Task AbuseChQueryServiceCachesAcrossInstances()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var yaraifyCalls = 0;
        var malwareBazaarCalls = 0;
        var cache = new MemoryReputationCache();

        var yaraifyHandler = new FakeHandler((_, _) =>
        {
            yaraifyCalls++;
            return Json(HttpStatusCode.OK,
                """{"query_status":"hash_not_found"}""");
        });
        var malwareBazaarHandler = new FakeHandler((_, _) =>
        {
            malwareBazaarCalls++;
            return Json(HttpStatusCode.OK,
                """{"query_status":"ok","data":[{"signature":"Test","tags":["exe"]}]}""");
        });

        var hash = new string('9', 64);

        using (var yaraify = new YaraifyClient(yaraifyHandler))
        using (var malwareBazaar = new MalwareBazaarClient(malwareBazaarHandler))
        using (var service = new AbuseChQueryService(
                   yaraify, malwareBazaar, () => now, cache))
        {
            var result = await service.QueryAsync(hash, "key", true, true);
            Assert.Equal(AbuseChLookupStatus.NoRecord, result.Yaraify!.Status);
            Assert.Equal(AbuseChLookupStatus.Ok, result.MalwareBazaar!.Status);
        }

        using (var yaraify = new YaraifyClient(yaraifyHandler))
        using (var malwareBazaar = new MalwareBazaarClient(malwareBazaarHandler))
        using (var service = new AbuseChQueryService(
                   yaraify, malwareBazaar, () => now, cache))
        {
            var result = await service.QueryAsync(hash, "key", true, true);
            Assert.Equal(AbuseChLookupStatus.NoRecord, result.Yaraify!.Status);
            Assert.Equal(AbuseChLookupStatus.Ok, result.MalwareBazaar!.Status);
            service.ClearCache();
        }

        Assert.Equal(1, yaraifyCalls);
        Assert.Equal(1, malwareBazaarCalls);
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public async Task AbuseChYaraifyHitSkipsMalwareBazaar()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var malwareBazaarCalls = 0;

        var yaraifyHandler = new FakeHandler((_, _) =>
            Json(HttpStatusCode.OK,
                """{"query_status":"ok","data":{"metadata":{"sightings":1},"tasks":[]}}"""));
        var malwareBazaarHandler = new FakeHandler((_, _) =>
        {
            malwareBazaarCalls++;
            return Json(HttpStatusCode.OK,
                """{"query_status":"ok","data":[{"signature":"Test"}]}""");
        });

        using var yaraify = new YaraifyClient(yaraifyHandler);
        using var malwareBazaar = new MalwareBazaarClient(malwareBazaarHandler);
        using var service = new AbuseChQueryService(
            yaraify, malwareBazaar, () => now, new MemoryReputationCache());

        var result = await service.QueryAsync(new string('8', 64), "key", true, true);

        Assert.Equal(AbuseChLookupStatus.Ok, result.Yaraify!.Status);
        Assert.Equal(AbuseChLookupStatus.Skipped, result.MalwareBazaar!.Status);
        Assert.Equal(0, malwareBazaarCalls);
    }

    [Fact]
    public void ReputationTextShowsNotCheckedForResolvedPathWithoutHash()
    {
        var item = new TcpConnectionItem
        {
            Pid = 1,
            ProcessName = "a.exe",
            ProcessPath = @"C:\a.exe",
            Protocol = "IPv4",
            LocalPort = 1234,
            RemoteAddress = IPAddress.Loopback,
            RemotePort = 443,
            State = TcpState.Established,
        };

        Assert.Equal(Localizer.T("未检查"), item.ReputationText);

        item.Sha256 = new string('a', 64);
        Assert.Equal(Localizer.T("未记录"), item.ReputationText);

        item.RemoteVerdict = FileReputationVerdict.LowConfidence;
        Assert.Equal(Localizer.T("低置信"), item.ReputationText);
        Assert.False(item.HasMaliciousReputation);

        item.RemoteVerdict = FileReputationVerdict.Suspicious;
        Assert.Equal(Localizer.T("可疑"), item.ReputationText);
        Assert.True(item.HasMaliciousReputation);
    }

    [Fact]
    public void BundledHashDatabaseLoads()
    {
        var path = FindRepoFile(Path.Combine("third_party", "ioc-hashes", "hashes.tsv.gz"));

        if (path is null)
        {
            return;
        }

        var store = HashReputationStore.LoadFile(path);

        Assert.True(store.Count > 50_000, $"count={store.Count}");
        Assert.True(store.ThreatFoxCount > 50_000, $"threatfox={store.ThreatFoxCount}");
        Assert.True(store.GenCount > 3_000, $"gen={store.GenCount}");

        Assert.True(store.TryLookup(
            "512aaec696e205d2b3b478504c3463387e4d53e50141544b915d700251bc833f",
            out var match));
        Assert.Equal("threatfox", match!.Source);
    }

    [Fact]
    public void HashStoreLoadsAndPrefersThreatFox()
    {
        var a = new string('a', 64);
        var b = new string('b', 64);
        var c = new string('c', 64);

        using var stream = BuildGzip(
            "sha256\tsource\tfamily\tthreat_type\tconfidence\treference",
            $"{a}\tthreatfox\tVidar\tbotnet_cc\t100\thttps://threatfox.abuse.ch/ioc/1/",
            $"{a}\tgen\tGenVidar\tother\t60\thttps://github.com/gendigitalinc/ioc",
            $"{b}\tgen\tGenFamily\tother\t60\thttps://github.com/gendigitalinc/ioc",
            $"{c}\tgen\tOld\tother\t60\thttps://github.com/gendigitalinc/ioc",
            $"{c}\tthreatfox\tCobalt Strike\tbotnet_cc\t90\thttps://threatfox.abuse.ch/ioc/2/");

        var store = HashReputationStore.Load(stream);

        Assert.Equal(3, store.Count);
        Assert.Equal(2, store.ThreatFoxCount);
        Assert.Equal(1, store.GenCount);

        Assert.True(store.TryLookup(a.ToUpperInvariant(), out var match));
        Assert.Equal("threatfox", match!.Source);
        Assert.Equal("Vidar", match.Family);

        Assert.True(store.TryLookup(c, out var replaced));
        Assert.Equal("threatfox", replaced!.Source);
        Assert.Equal("Cobalt Strike", replaced.Family);

        Assert.False(store.TryLookup("not-a-hash", out _));
        Assert.False(store.TryLookup(new string('z', 64), out _));
    }

    [Fact]
    public void FileHasherComputesAndRejectsLargeFiles()
    {
        var path = Path.Combine(Path.GetTempPath(), $"wag-hash-{Guid.NewGuid():N}.bin");

        try
        {
            File.WriteAllText(path, "hello", new UTF8Encoding(false));

            var expected = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes("hello"))).ToLowerInvariant();

            Assert.Equal(expected, FileHasher.ComputeSha256(path));
            Assert.Throws<InvalidOperationException>(
                () => FileHasher.ComputeSha256(path, maxBytes: 2));
        }
        finally
        {
            File.Delete(path);
        }

        Assert.Throws<FileNotFoundException>(
            () => FileHasher.ComputeSha256(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"))));
    }

    [Fact]
    public async Task VirusTotalParsesReport()
    {
        var hash = new string('a', 64);
        var handler = new FakeHandler((request, _) =>
        {
            Assert.Equal($"/api/v3/files/{hash}", request.RequestUri!.AbsolutePath);
            Assert.Equal("test-key", request.Headers.GetValues("x-apikey").Single());

            return Json(HttpStatusCode.OK,
                """
                {"data":{"attributes":{
                  "last_analysis_stats":{"malicious":12,"suspicious":1,"undetected":50,"harmless":7},
                  "first_submission_date":1700000000,
                  "last_analysis_date":1700003600,
                  "reputation":-10
                }}}
                """);
        });

        using var client = new VirusTotalClient(handler);
        var result = await client.LookupAsync(hash, "test-key");

        Assert.Equal(VirusTotalLookupStatus.Ok, result.Status);
        Assert.NotNull(result.Summary);
        Assert.Equal(12, result.Summary!.Malicious);
        Assert.Equal(70, result.Summary.Total);
        Assert.Equal(-10, result.Summary.Reputation);
        Assert.Contains(hash, result.Summary.Permalink);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, VirusTotalLookupStatus.NoRecord)]
    [InlineData(HttpStatusCode.Unauthorized, VirusTotalLookupStatus.InvalidKey)]
    [InlineData(HttpStatusCode.Forbidden, VirusTotalLookupStatus.InvalidKey)]
    [InlineData(HttpStatusCode.InternalServerError, VirusTotalLookupStatus.Unavailable)]
    public async Task VirusTotalMapsHttpStatus(HttpStatusCode code, VirusTotalLookupStatus expected)
    {
        using var client = new VirusTotalClient(new FakeHandler((_, _) => new HttpResponseMessage(code)));
        var result = await client.LookupAsync(new string('b', 64), "key");

        Assert.Equal(expected, result.Status);
    }

    [Fact]
    public async Task VirusTotalMapsRateLimitRetryAfter()
    {
        var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(
            TimeSpan.FromSeconds(30));

        using var client = new VirusTotalClient(new FakeHandler((_, _) => response));
        var result = await client.LookupAsync(new string('c', 64), "key");

        Assert.Equal(VirusTotalLookupStatus.RateLimited, result.Status);
        Assert.NotNull(result.RetryAfterUtc);
    }

    [Fact]
    public async Task QueryServiceCachesAndLimits()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var calls = 0;
        var handler = new FakeHandler((_, _) =>
        {
            calls++;
            return Json(HttpStatusCode.OK,
                """{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"undetected":10,"harmless":0}}}}""");
        });

        using var client = new VirusTotalClient(handler);
        using var service = new VirusTotalQueryService(client, () => now);

        var hash = new string('d', 64);
        Assert.Equal(VirusTotalLookupStatus.Ok, (await service.QueryAsync(hash, "key")).Status);
        Assert.Equal(VirusTotalLookupStatus.Ok, (await service.QueryAsync(hash, "key")).Status);
        Assert.Equal(1, calls);

        for (var i = 0; i < 9; i++)
        {
            var next = new string((char)('0' + i), 64);
            var result = await service.QueryAsync(next, "key");
            Assert.True(result.Status == VirusTotalLookupStatus.Ok, result.Error);
        }

        var limited = await service.QueryAsync(new string('f', 64), "key");
        Assert.Equal(VirusTotalLookupStatus.RateLimited, limited.Status);
        Assert.Equal(10, calls);

        now = now.AddMinutes(2);
        Assert.Equal(
            VirusTotalLookupStatus.Ok,
            (await service.QueryAsync(new string('f', 64), "key")).Status);
    }

    [Fact]
    public async Task QueryServiceUsesCacheAcrossInstances()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var calls = 0;
        var cache = new MemoryReputationCache();

        var handler = new FakeHandler((_, _) =>
        {
            calls++;
            return Json(HttpStatusCode.OK,
                """{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"undetected":10,"harmless":0}}}}""");
        });

        var hash = new string('9', 64);

        using (var client = new VirusTotalClient(handler))
        using (var service = new VirusTotalQueryService(client, () => now, cache))
        {
            Assert.Equal(VirusTotalLookupStatus.Ok, (await service.QueryAsync(hash, "key")).Status);
        }

        using (var client = new VirusTotalClient(handler))
        using (var service = new VirusTotalQueryService(client, () => now, cache))
        {
            Assert.Equal(VirusTotalLookupStatus.Ok, (await service.QueryAsync(hash, "key")).Status);
            service.ClearCache();
        }

        Assert.Equal(1, calls);
        Assert.Equal(0, cache.Count);
    }

    [Fact]
    public void BuiltInKeyMetadataMatchesEnvironment()
    {
        var expected = Environment.GetEnvironmentVariable("ABUSE_CH_AUTH_KEY");

        if (string.IsNullOrWhiteSpace(expected))
        {
            return;
        }

        Assert.Equal(expected.Trim(), BuiltInKeys.AbuseChAuthKey);
    }

    [Fact]
    public void KeyStoreRoundTripsAndDoesNotStorePlaintext()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"wag-vt-{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "virustotal.dpapi");

        try
        {
            var store = new SecretKeyStore(path, "test-entropy");
            store.Save("test-api-key-123");

            Assert.True(store.HasKey);
            Assert.Equal("test-api-key-123", store.Load());

            var bytes = File.ReadAllBytes(path);
            Assert.DoesNotContain("test-api-key-123", Encoding.UTF8.GetString(bytes));

            store.Clear();
            Assert.False(store.HasKey);
            Assert.Null(store.Load());
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }

    [Fact]
    public void EvaluatorCombinesLocalAndVirusTotal()
    {
        var local = new HashMatch(
            new string('a', 64), "threatfox", "Vidar", "botnet_cc", 100, "ref");

        Assert.Equal(
            FileReputationVerdict.KnownMalicious,
            FileReputationEvaluator.Evaluate(local, VirusTotalLookupStatus.Ok, null).Verdict);

        var gen = new HashMatch(
            new string('b', 64), "gen", "GenFamily", "other", 60, "ref");

        var vt12 = new VirusTotalSummary(12, 0, 50, 8, null, null, 0, "p");

        Assert.Equal(
            FileReputationVerdict.Suspicious,
            FileReputationEvaluator.Evaluate(gen, VirusTotalLookupStatus.Ok, null).Verdict);
        Assert.Equal(
            FileReputationVerdict.KnownMalicious,
            FileReputationEvaluator.Evaluate(gen, VirusTotalLookupStatus.Ok, vt12).Verdict);

        Assert.Equal(
            FileReputationVerdict.KnownMalicious,
            FileReputationEvaluator.Evaluate(null, VirusTotalLookupStatus.Ok, vt12).Verdict);

        var vt5 = new VirusTotalSummary(5, 0, 50, 8, null, null, 0, "p");
        Assert.Equal(
            FileReputationVerdict.Suspicious,
            FileReputationEvaluator.Evaluate(null, VirusTotalLookupStatus.Ok, vt5).Verdict);

        var vt1 = new VirusTotalSummary(1, 0, 50, 8, null, null, 0, "p");
        Assert.Equal(
            FileReputationVerdict.LowConfidence,
            FileReputationEvaluator.Evaluate(null, VirusTotalLookupStatus.Ok, vt1).Verdict);

        var vt0 = new VirusTotalSummary(0, 0, 50, 8, null, null, 0, "p");
        var clean = FileReputationEvaluator.Evaluate(null, VirusTotalLookupStatus.Ok, vt0);
        Assert.Equal(FileReputationVerdict.NoDetection, clean.Verdict);
        Assert.Contains("不代表安全", clean.Summary);

        var malwareBazaar = new MalwareBazaarSummary(
            "Vidar", new[] { "stealer" }, "sample.exe", "application/x-dosexec",
            null, null, "reporter", "web");
        Assert.Equal(
            FileReputationVerdict.KnownMalicious,
            FileReputationEvaluator.Evaluate(
                null, VirusTotalLookupStatus.Disabled, null,
                malwareBazaar: malwareBazaar).Verdict);

        var yaraify = new YaraifySummary(
            1, 0, new[] { "MALW_Test" }, Array.Empty<string>(), "PE", null, null, 1);
        Assert.Equal(
            FileReputationVerdict.LowConfidence,
            FileReputationEvaluator.Evaluate(
                null, VirusTotalLookupStatus.Disabled, null,
                yaraify: yaraify).Verdict);

        var yaraifyWithClamAv = new YaraifySummary(
            1, 1, new[] { "MALW_Test" }, new[] { "Win.Trojan.Test" }, "PE", null, null, 1);
        Assert.Equal(
            FileReputationVerdict.Suspicious,
            FileReputationEvaluator.Evaluate(
                null, VirusTotalLookupStatus.Disabled, null,
                yaraify: yaraifyWithClamAv).Verdict);

        var yaraifyClean = new YaraifySummary(
            0, 0, Array.Empty<string>(), Array.Empty<string>(), "PE", null, null, 1);
        Assert.Equal(
            FileReputationVerdict.NoDetection,
            FileReputationEvaluator.Evaluate(
                null, VirusTotalLookupStatus.Disabled, null,
                yaraify: yaraifyClean).Verdict);

        Assert.Equal(
            FileReputationVerdict.NoRecord,
            FileReputationEvaluator.Evaluate(null, VirusTotalLookupStatus.NoRecord, null).Verdict);

        Assert.Equal(
            FileReputationVerdict.Unavailable,
            FileReputationEvaluator.Evaluate(null, VirusTotalLookupStatus.Ok, null, fileReadable: false).Verdict);
    }

    private static MemoryStream BuildGzip(params string[] lines)
    {
        var stream = new MemoryStream();

        using (var gzip = new GZipStream(stream, CompressionLevel.Optimal, leaveOpen: true))
        using (var writer = new StreamWriter(gzip, new UTF8Encoding(false)))
        {
            foreach (var line in lines)
            {
                writer.WriteLine(line);
            }
        }

        stream.Position = 0;
        return stream;
    }

    [Fact]
    public void SqliteCacheRoundTripsExpiresAndPrunes()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"wag-repdb-{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "reputation-cache.db");
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var hash = new string('a', 64);

        try
        {
            var cache = new SqliteReputationCache(path);
            Assert.True(cache.IsAvailable);

            cache.Set(hash, "yaraify", """{"query_status":"hash_not_found"}""", now, now.AddDays(1));

            Assert.True(cache.TryGet(hash, "yaraify", now, out var payload));
            Assert.Contains("hash_not_found", payload);
            Assert.Equal(1, cache.Count);

            // 过期后读取应失败，并把过期行删掉。
            Assert.False(cache.TryGet(hash, "yaraify", now.AddDays(2), out _));
            Assert.Equal(0, cache.Count);

            // Prune 清掉所有过期行。
            cache.Set(hash, "malwarebazaar", "{}", now, now.AddSeconds(-1));
            Assert.Equal(1, cache.Prune(now));
            Assert.Equal(0, cache.Count);

            cache.Set(hash, "yaraify", "{}", now, now.AddDays(1));
            cache.Clear("yaraify");
            Assert.Equal(0, cache.Count);
        }
        finally
        {
            try
            {
                if (Directory.Exists(dir))
                {
                    Directory.Delete(dir, recursive: true);
                }
            }
            catch (IOException)
            {
                // 临时目录清理失败不影响测试结论。
            }
        }
    }

    [Fact]
    public async Task RequestRateLimiterAllowsTenPerWindow()
    {
        var now = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var waits = new List<TimeSpan>();
        var limiter = new RequestRateLimiter(
            maxRequests: 10,
            window: TimeSpan.FromMinutes(1),
            now: () => now,
            delay: (duration, _) =>
            {
                waits.Add(duration);
                now = now.Add(duration);
                return Task.CompletedTask;
            });

        for (var i = 0; i < 10; i++)
        {
            await limiter.WaitAsync();
        }

        Assert.Empty(waits);
        Assert.Equal(10, limiter.CurrentCount);

        await limiter.WaitAsync();

        Assert.Single(waits);
        Assert.Equal(TimeSpan.FromMinutes(1), waits[0]);
        Assert.Equal(1, limiter.CurrentCount);
    }

    private static HttpResponseMessage Json(HttpStatusCode code, string json)
        => new(code)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };

    private static string? FindRepoFile(string relativePath)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        for (var i = 0; i < 8 && directory is not null; i++)
        {
            var candidate = Path.Combine(directory.FullName, relativePath);

            if (File.Exists(candidate))
            {
                return candidate;
            }

            directory = directory.Parent;
        }

        return null;
    }

    private sealed class FakeHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, HttpResponseMessage> _handler;

        public FakeHandler(Func<HttpRequestMessage, CancellationToken, HttpResponseMessage> handler)
        {
            _handler = handler;
        }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
            => Task.FromResult(_handler(request, cancellationToken));
    }
}
