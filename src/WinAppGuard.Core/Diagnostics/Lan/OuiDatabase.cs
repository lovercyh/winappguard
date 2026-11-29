using System.Text;

namespace WinAppGuard.Core.Diagnostics.Lan;

/// <summary>
/// 6.0.4：离线 OUI 厂商查询。
///
/// 数据来自 IEEE 公开的 MA-L 注册表（随包快照），只按 MAC 前 3 字节匹配。
/// 找不到文件时静默返回空字符串，不影响扫描本身。
/// </summary>
public static class OuiDatabase
{
    private static readonly object Gate = new();

    private static Dictionary<string, string>? _vendors;
    private static string? _loadedPath;

    /// <summary>显式加载（服务启动时调用一次）。失败时按空表处理。</summary>
    public static void Load(string? path)
    {
        lock (Gate)
        {
            _loadedPath = path;
            _vendors = TryParse(path);
        }
    }

    public static string Lookup(string? mac)
    {
        var prefix = NormalizePrefix(mac);

        if (prefix.Length == 0)
        {
            return string.Empty;
        }

        lock (Gate)
        {
            if (_vendors is null)
            {
                _vendors = TryParse(_loadedPath);
            }

            return _vendors!.TryGetValue(prefix, out var vendor)
                ? vendor
                : string.Empty;
        }
    }

    private static string NormalizePrefix(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(6);

        foreach (var ch in mac)
        {
            if (char.IsAsciiHexDigit(ch))
            {
                builder.Append(char.ToUpperInvariant(ch));

                if (builder.Length == 6)
                {
                    break;
                }
            }
        }

        return builder.Length == 6 ? builder.ToString() : string.Empty;
    }

    private static Dictionary<string, string> TryParse(string? path)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return map;
        }

        try
        {
            foreach (var line in File.ReadLines(path, Encoding.UTF8))
            {
                if (line.Length == 0 || line.StartsWith("Registry", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var fields = SplitCsv(line);

                if (fields.Count < 3 || fields[1].Length < 6)
                {
                    continue;
                }

                var prefix = fields[1].Trim().ToUpperInvariant();
                var vendor = fields[2].Trim();

                if (prefix.Length == 6 && vendor.Length > 0)
                {
                    map[prefix] = vendor;
                }
            }
        }
        catch (Exception)
        {
            // 读不到就当空表。
        }

        return map;
    }

    private static List<string> SplitCsv(string line)
    {
        var fields = new List<string>(4);
        var builder = new StringBuilder();
        var quoted = false;

        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];

            if (quoted)
            {
                if (ch == '"')
                {
                    if (i + 1 < line.Length && line[i + 1] == '"')
                    {
                        builder.Append('"');
                        i++;
                    }
                    else
                    {
                        quoted = false;
                    }
                }
                else
                {
                    builder.Append(ch);
                }

                continue;
            }

            switch (ch)
            {
                case '"':
                    quoted = true;
                    break;
                case ',':
                    fields.Add(builder.ToString());
                    builder.Clear();
                    break;
                default:
                    builder.Append(ch);
                    break;
            }
        }

        fields.Add(builder.ToString());
        return fields;
    }
}
