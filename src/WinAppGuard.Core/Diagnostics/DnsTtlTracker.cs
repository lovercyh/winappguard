using System.Buffers.Binary;
using System.Text;

namespace WinAppGuard.Core.Diagnostics;

/// <summary>6.5.0：从 Npcap DNS 响应里提取的 TTL / 应答地址。</summary>
public sealed record DnsResponseObservation(
    DateTime TimeUtc,
    string QueryName,
    int QueryType,
    int Ttl,
    IReadOnlyList<string> Addresses);

/// <summary>
/// 6.5.0：极简 DNS 响应解析器。只处理 UDP 53 的响应，提取 A/AAAA 的 TTL 和地址。
/// 不解析 CNAME 链、不解析 TCP DNS，也不保存报文。
/// </summary>
internal static class DnsResponseParser
{
    internal static bool TryParse(
        ReadOnlySpan<byte> payload,
        DateTime timeUtc,
        out DnsResponseObservation observation)
    {
        observation = null!;

        if (payload.Length < 12)
        {
            return false;
        }

        // QR=1 才是响应。
        if ((payload[2] & 0x80) == 0)
        {
            return false;
        }

        var questionCount = BinaryPrimitives.ReadUInt16BigEndian(payload[4..]);
        var answerCount = BinaryPrimitives.ReadUInt16BigEndian(payload[6..]);

        if (questionCount == 0 || answerCount == 0)
        {
            return false;
        }

        var offset = 12;
        string? queryName = null;
        var queryType = 0;

        for (var i = 0; i < questionCount; i++)
        {
            if (!TryReadName(payload, ref offset, out var name)
                || offset + 4 > payload.Length)
            {
                return false;
            }

            queryName ??= name;
            queryType = BinaryPrimitives.ReadUInt16BigEndian(payload[offset..]);
            offset += 4;
        }

        if (string.IsNullOrWhiteSpace(queryName))
        {
            return false;
        }

        var minTtl = int.MaxValue;
        var addresses = new List<string>();

        for (var i = 0; i < answerCount; i++)
        {
            if (!TryReadName(payload, ref offset, out _)
                || offset + 10 > payload.Length)
            {
                break;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(payload[offset..]);
            var ttl = (int)BinaryPrimitives.ReadUInt32BigEndian(payload[(offset + 4)..]);
            var length = BinaryPrimitives.ReadUInt16BigEndian(payload[(offset + 8)..]);
            offset += 10;

            if (length > payload.Length - offset)
            {
                break;
            }

            if (type == 1 && length == 4)
            {
                addresses.Add(
                    $"{payload[offset]}.{payload[offset + 1]}.{payload[offset + 2]}.{payload[offset + 3]}");
                minTtl = Math.Min(minTtl, ttl);
            }
            else if (type == 28 && length == 16)
            {
                addresses.Add(new System.Net.IPAddress(payload.Slice(offset, 16).ToArray()).ToString());
                minTtl = Math.Min(minTtl, ttl);
            }

            offset += length;
        }

        if (addresses.Count == 0 || minTtl == int.MaxValue)
        {
            return false;
        }

        observation = new DnsResponseObservation(
            timeUtc,
            queryName.TrimEnd('.'),
            queryType,
            minTtl,
            addresses.Distinct(StringComparer.OrdinalIgnoreCase).ToArray());

        return true;
    }

    private static bool TryReadName(
        ReadOnlySpan<byte> payload,
        ref int offset,
        out string name)
    {
        name = string.Empty;
        var builder = new StringBuilder(64);
        var current = offset;
        var jumped = false;
        var jumps = 0;

        while (jumps++ < 16)
        {
            if (current >= payload.Length)
            {
                return false;
            }

            var length = payload[current];

            if (length == 0)
            {
                current++;
                break;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (current + 1 >= payload.Length)
                {
                    return false;
                }

                var pointer = ((length & 0x3F) << 8) | payload[current + 1];

                if (!jumped)
                {
                    offset = current + 2;
                    jumped = true;
                }

                current = pointer;
                continue;
            }

            if ((length & 0xC0) != 0 || current + 1 + length > payload.Length)
            {
                return false;
            }

            if (builder.Length > 0)
            {
                builder.Append('.');
            }

            builder.Append(Encoding.ASCII.GetString(payload.Slice(current + 1, length)));
            current += 1 + length;
        }

        if (!jumped)
        {
            offset = current;
        }

        name = builder.ToString();
        return name.Length > 0;
    }
}

/// <summary>
/// 6.5.0：最近 DNS TTL / 应答地址的轻量聚合。
/// 只保留内存窗口，不落盘；用于健康度和“TTL 抖动 + IP 跳变”提示。
/// </summary>
public sealed record DnsTtlSnapshot(
    int Domains,
    int ShortTtlDomains,
    int SuspiciousDomains)
{
    public static readonly DnsTtlSnapshot Empty = new(0, 0, 0);
}

internal static class DnsTtlTracker
{
    private static readonly object Gate = new();
    private static readonly Dictionary<string, DomainState> Domains =
        new(StringComparer.OrdinalIgnoreCase);

    private const int MaxDomains = 512;
    private const int ShortTtlSeconds = 60;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(30);

    public static void Observe(DnsResponseObservation observation)
    {
        if (string.IsNullOrWhiteSpace(observation.QueryName))
        {
            return;
        }

        lock (Gate)
        {
            var now = observation.TimeUtc;

            if (Domains.Count >= MaxDomains
                && !Domains.ContainsKey(observation.QueryName))
            {
                var oldest = Domains
                    .OrderBy(pair => pair.Value.LastSeenUtc)
                    .FirstOrDefault();

                if (!string.IsNullOrEmpty(oldest.Key))
                {
                    Domains.Remove(oldest.Key);
                }
            }

            if (!Domains.TryGetValue(observation.QueryName, out var state)
                || now - state.LastSeenUtc > Window)
            {
                state = new DomainState
                {
                    LastSeenUtc = now,
                    LastTtl = observation.Ttl,
                    MinTtl = observation.Ttl,
                    MaxTtl = observation.Ttl,
                    Addresses = new HashSet<string>(observation.Addresses, StringComparer.OrdinalIgnoreCase),
                };

                Domains[observation.QueryName] = state;
                return;
            }

            if (observation.Ttl < state.MinTtl)
            {
                state.MinTtl = observation.Ttl;
            }

            if (observation.Ttl > state.MaxTtl)
            {
                state.MaxTtl = observation.Ttl;
            }

            if (state.Addresses.Count > 0
                && !state.Addresses.SetEquals(observation.Addresses))
            {
                state.IpChanged = true;
            }

            state.Addresses = new HashSet<string>(
                observation.Addresses, StringComparer.OrdinalIgnoreCase);
            state.LastTtl = observation.Ttl;
            state.LastSeenUtc = now;
        }
    }

    public static DnsTtlSnapshot Snapshot()
    {
        lock (Gate)
        {
            var domains = Domains.Count;
            var shortTtl = 0;
            var suspicious = 0;

            foreach (var state in Domains.Values)
            {
                if (state.MinTtl <= ShortTtlSeconds)
                {
                    shortTtl++;
                }

                if (state.MinTtl <= ShortTtlSeconds
                    && (state.IpChanged || state.MaxTtl - state.MinTtl >= ShortTtlSeconds))
                {
                    suspicious++;
                }
            }

            return new DnsTtlSnapshot(domains, shortTtl, suspicious);
        }
    }

    public static void Clear()
    {
        lock (Gate)
        {
            Domains.Clear();
        }
    }

    public static bool IsKnown(string domain)
    {
        lock (Gate)
        {
            return Domains.ContainsKey(domain);
        }
    }

    public static bool IsSuspicious(string domain)
    {
        lock (Gate)
        {
            if (!Domains.TryGetValue(domain, out var state))
            {
                return false;
            }

            return state.MinTtl <= ShortTtlSeconds
                   && (state.IpChanged || state.MaxTtl - state.MinTtl >= ShortTtlSeconds);
        }
    }

    private sealed class DomainState
    {
        public DateTime LastSeenUtc;
        public int LastTtl;
        public int MinTtl;
        public int MaxTtl;
        public bool IpChanged;
        public HashSet<string> Addresses = new(StringComparer.OrdinalIgnoreCase);
    }
}
