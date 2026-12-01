using System.Reflection;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：构建期注入的默认 API key。
///
/// key 来自 MSBuild 属性 ABUSE_CH_AUTH_KEY（本地 secrets/abusech.key 或 CI secret），
/// 以 AssemblyMetadata 形式写入程序集。用户自己的 key 优先。
/// 注意：公开二进制里的 key 可以被提取；建议使用专用、可轮换的 key。
/// </summary>
public static class BuiltInKeys
{
    public static string? AbuseChAuthKey => Read("AbuseChAuthKey");

    private static string? Read(string name)
    {
        foreach (var attribute in typeof(BuiltInKeys).Assembly
                     .GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attribute.Key, name, StringComparison.Ordinal)
                && !string.IsNullOrWhiteSpace(attribute.Value))
            {
                return attribute.Value.Trim();
            }
        }

        return null;
    }
}
