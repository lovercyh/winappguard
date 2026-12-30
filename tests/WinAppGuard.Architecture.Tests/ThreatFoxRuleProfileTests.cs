using System.Text;
using System.Text.Json;
using WinAppGuard.Service;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.2：ThreatFox 规则改为 Suricata dataset，不再逐条加载规则。</summary>
public sealed class ThreatFoxDatasetTests
{
    [Fact]
    public void BundledDatasetsMatchManifest()
    {
        var root = FindRepoRoot();

        if (root is null)
        {
            return;
        }

        var directory = Path.Combine(root, "third_party", "threatfox");
        var manifestPath = Path.Combine(directory, "datasets.json");

        if (!File.Exists(manifestPath))
        {
            return;
        }

        using var document = JsonDocument.Parse(File.ReadAllText(manifestPath));
        var ips = document.RootElement.GetProperty("ips").GetInt32();
        var domains = document.RootElement.GetProperty("domains").GetInt32();

        var ipsPath = Path.Combine(directory, "threatfox-ips.txt");
        var domainsPath = Path.Combine(directory, "threatfox-domains.b64");

        Assert.True(File.Exists(ipsPath));
        Assert.True(File.Exists(domainsPath));

        Assert.Equal(ips, File.ReadLines(ipsPath).Count(line => line.Length > 0));
        Assert.Equal(domains, File.ReadLines(domainsPath).Count(line => line.Length > 0));

        foreach (var line in File.ReadLines(domainsPath).Take(50))
        {
            var decoded = Encoding.ASCII.GetString(Convert.FromBase64String(line));
            Assert.False(string.IsNullOrWhiteSpace(decoded));
            Assert.DoesNotContain("/", decoded);
        }
    }

    [Fact]
    public void DatasetRulesUseSupportedKeywords()
    {
        var rules = SuricataHost.BuildThreatFoxDatasetRules(
            @"C:\ProgramData\WinAppGuard\threatfox\threatfox-ips.txt",
            @"C:\ProgramData\WinAppGuard\threatfox\threatfox-domains.b64");

        Assert.Equal(2, rules.Count);
        Assert.DoesNotContain(rules, rule => rule.Contains("ip.dst", StringComparison.Ordinal)
                                             || rule.Contains("9300001", StringComparison.Ordinal));
        Assert.Contains(rules, rule => rule.Contains("dns.query", StringComparison.Ordinal)
                                       && rule.Contains("type string", StringComparison.Ordinal));
        Assert.Contains(rules, rule => rule.Contains("tls.sni", StringComparison.Ordinal));
        Assert.All(rules, rule => Assert.Contains("load C:/ProgramData/", rule, StringComparison.Ordinal));
    }

    private static string? FindRepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        for (var i = 0; i < 8 && directory is not null; i++)
        {
            if (File.Exists(Path.Combine(directory.FullName, "third_party", "threatfox", "datasets.json")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        return null;
    }
}
