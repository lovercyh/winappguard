using System.IO.Compression;
using System.Text;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：本地 SHA256 信誉库。
///
/// 数据来自构建期生成的 gzip TSV（ThreatFox + 可选 Gen Threat Labs），
/// 运行时只读、不联网。查询是 O(1) 的精确哈希匹配。
/// </summary>
public sealed class HashReputationStore
{
    private const string Header = "sha256\tsource\tfamily\tthreat_type\tconfidence\treference";

    private readonly Dictionary<string, HashMatch> _matches;

    private HashReputationStore(
        Dictionary<string, HashMatch> matches,
        int threatFoxCount,
        int genCount)
    {
        _matches = matches;
        ThreatFoxCount = threatFoxCount;
        GenCount = genCount;
    }

    public int Count => _matches.Count;

    public int ThreatFoxCount { get; }

    public int GenCount { get; }

    public static HashReputationStore LoadFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Load(stream);
    }

    public static HashReputationStore Load(Stream stream)
    {
        using var gzip = new GZipStream(stream, CompressionMode.Decompress, leaveOpen: true);
        using var reader = new StreamReader(gzip, Encoding.UTF8);

        var matches = new Dictionary<string, HashMatch>(StringComparer.OrdinalIgnoreCase);
        var threatFox = 0;
        var gen = 0;
        var first = true;

        while (reader.ReadLine() is { } line)
        {
            if (first)
            {
                first = false;
                if (line.StartsWith("sha256\t", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }

            if (line.Length == 0)
            {
                continue;
            }

            var fields = line.Split('\t');
            if (fields.Length < 6)
            {
                continue;
            }

            var sha256 = fields[0].Trim().ToLowerInvariant();
            if (!IsSha256(sha256))
            {
                continue;
            }

            var source = fields[1].Trim().ToLowerInvariant();
            if (source is not ("threatfox" or "gen"))
            {
                continue;
            }

            var confidence = 100;
            _ = int.TryParse(fields[4], out confidence);

            var match = new HashMatch(
                sha256,
                source,
                fields[2].Trim(),
                fields[3].Trim(),
                Math.Clamp(confidence, 0, 100),
                fields[5].Trim());

            // ThreatFox 优先；同一来源重复时保留第一条。
            if (matches.TryGetValue(sha256, out var existing))
            {
                if (existing.Source == "threatfox" || source != "threatfox")
                {
                    continue;
                }

                gen--;
                threatFox++;
            }
            else if (source == "threatfox")
            {
                threatFox++;
            }
            else
            {
                gen++;
            }

            matches[sha256] = match;
        }

        return new HashReputationStore(matches, threatFox, gen);
    }

    public bool TryLookup(string? sha256, out HashMatch? match)
    {
        match = null;
        if (string.IsNullOrWhiteSpace(sha256))
        {
            return false;
        }

        var value = sha256.Trim().ToLowerInvariant();
        return IsSha256(value) && _matches.TryGetValue(value, out match);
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
}
