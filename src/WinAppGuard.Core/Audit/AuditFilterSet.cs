namespace WinAppGuard.Core.Audit;

/// <summary>
/// 6.7.1：审计过滤器的“本工具过滤器”集合。
/// 必须包含所有自有过滤器（严格模式、反扫描等没有规则名的过滤器也要算），
/// 不能只用“能解析出规则名”的子集。
/// </summary>
internal static class AuditFilterSet
{
    internal static HashSet<ulong> Union(
        IEnumerable<ulong> allOwnIds,
        IEnumerable<ulong> namedIds)
    {
        var result = new HashSet<ulong>();

        foreach (var id in allOwnIds)
        {
            if (id != 0)
            {
                result.Add(id);
            }
        }

        foreach (var id in namedIds)
        {
            if (id != 0)
            {
                result.Add(id);
            }
        }

        return result;
    }
}
