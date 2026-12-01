namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>6.4：内存缓存（测试/无 SQLite 时的回退）。</summary>
public sealed class MemoryReputationCache : IReputationCache
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    public int Count
    {
        get { lock (_gate) { return _entries.Count; } }
    }

    public bool TryGet(string sha256, string provider, DateTime nowUtc, out string payload)
    {
        var key = Key(sha256, provider);

        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var entry) && entry.ExpiresUtc > nowUtc)
            {
                payload = entry.Payload;
                return true;
            }

            _entries.Remove(key);
        }

        payload = string.Empty;
        return false;
    }

    public void Set(
        string sha256,
        string provider,
        string payload,
        DateTime checkedUtc,
        DateTime expiresUtc)
    {
        lock (_gate)
        {
            _entries[Key(sha256, provider)] = new Entry(payload, checkedUtc, expiresUtc);
        }
    }

    public void Clear(string? provider = null)
    {
        lock (_gate)
        {
            if (string.IsNullOrWhiteSpace(provider))
            {
                _entries.Clear();
                return;
            }

            var prefix = provider.Trim() + "|";
            foreach (var key in _entries.Keys.Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).ToList())
            {
                _entries.Remove(key);
            }
        }
    }

    public int Prune(DateTime nowUtc)
    {
        lock (_gate)
        {
            var expired = _entries
                .Where(pair => pair.Value.ExpiresUtc <= nowUtc)
                .Select(pair => pair.Key)
                .ToList();

            foreach (var key in expired)
            {
                _entries.Remove(key);
            }

            return expired.Count;
        }
    }

    private static string Key(string sha256, string provider)
        => $"{provider.Trim().ToLowerInvariant()}|{sha256.Trim().ToLowerInvariant()}";

    private sealed record Entry(string Payload, DateTime CheckedUtc, DateTime ExpiresUtc);
}
