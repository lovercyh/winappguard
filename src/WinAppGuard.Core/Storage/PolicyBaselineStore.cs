using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WinAppGuard.Core.Storage;

/// <summary>6.7.1：策略基线在旁路文件里的双写副本（带版本和校验和）。</summary>
internal sealed class PolicyBaselineFile
{
    public int Version { get; set; } = 1;

    public string ActivePolicyId { get; set; } = string.Empty;

    public string Checksum { get; set; } = string.Empty;

    public List<PolicyRuleSnapshot> Rules { get; set; } = new();
}

/// <summary>6.7.1：策略操作的进行中日志，服务启动时用于对账。</summary>
internal sealed class PolicyPendingJournal
{
    public int Version { get; set; } = 1;

    /// <summary>activate / deactivate。</summary>
    public string Operation { get; set; } = string.Empty;

    public string? PreviousPolicyId { get; set; }

    public string? TargetPolicyId { get; set; }
}

internal static class PolicyBaselineStore
{
    internal const int CurrentVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
    };

    internal static string ComputeChecksum(IReadOnlyList<PolicyRuleSnapshot> rules)
    {
        var json = JsonSerializer.Serialize(rules, JsonOptions);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(json));
        return Convert.ToHexString(bytes);
    }

    internal static bool SaveBaseline(
        string path,
        string activePolicyId,
        IReadOnlyList<PolicyRuleSnapshot> rules)
    {
        try
        {
            var envelope = new PolicyBaselineFile
            {
                Version = CurrentVersion,
                ActivePolicyId = activePolicyId,
                Checksum = ComputeChecksum(rules),
                Rules = rules.ToList(),
            };

            var json = JsonSerializer.Serialize(envelope, JsonOptions);
            WriteAtomic(path, json);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static bool TryLoadBaseline(string path, out PolicyBaselineFile? baseline)
    {
        baseline = null;

        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            var json = File.ReadAllText(path, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<PolicyBaselineFile>(json, JsonOptions);

            if (parsed is null
                || parsed.Version <= 0
                || parsed.Version > CurrentVersion
                || parsed.Rules is null
                || parsed.Rules.Any(rule => rule is null || string.IsNullOrWhiteSpace(rule.Name)))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(parsed.Checksum)
                || !string.Equals(
                    parsed.Checksum,
                    ComputeChecksum(parsed.Rules),
                    StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            baseline = parsed;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static bool SavePending(string path, PolicyPendingJournal journal)
    {
        try
        {
            WriteAtomic(path, JsonSerializer.Serialize(journal, JsonOptions));
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static bool TryLoadPending(string path, out PolicyPendingJournal? journal)
    {
        journal = null;

        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            var parsed = JsonSerializer.Deserialize<PolicyPendingJournal>(
                File.ReadAllText(path, Encoding.UTF8),
                JsonOptions);

            if (parsed is null || parsed.Version > CurrentVersion)
            {
                return false;
            }

            journal = parsed;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static void Clear(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception)
        {
            // 清理失败只影响下次启动的告警，不影响主流程。
        }
    }

    private static void WriteAtomic(string path, string content)
    {
        var directory = Path.GetDirectoryName(path);

        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temporary = path + ".tmp";
        File.WriteAllText(temporary, content, new UTF8Encoding(false));
        File.Move(temporary, path, overwrite: true);
    }
}
