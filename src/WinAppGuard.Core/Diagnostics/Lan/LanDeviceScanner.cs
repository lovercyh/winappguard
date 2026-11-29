using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace WinAppGuard.Core.Diagnostics.Lan;

/// <summary>6.0.4：扫描用的一块本机网卡。</summary>
public sealed record LanScanAdapter(string Name, IPAddress Address, IPAddress Mask);

/// <summary>6.0.4：扫描到的一台设备。</summary>
public sealed record LanScanDevice(
    string Mac,
    string Ip,
    string Name,
    string Vendor,
    string Adapter);

/// <summary>
/// 6.0.4：局域网设备扫描。
///
/// 只做用户主动触发的一次性探测：
///   - 用 SendARP 扫本机所在 /24（不跨网段、不扫公网）；
///   - 名字来源依次为 SSDP/UPnP、NetBIOS、mDNS、反向 DNS；
///   - 厂商来自随包 OUI 表，不联网查询。
/// 不抓包、不落库，结果由调用方决定是否持久化。
/// </summary>
public static class LanDeviceScanner
{
    private const int MaxHosts = 254;

    public static async Task<List<LanScanDevice>> ScanAsync(
        IReadOnlyList<LanScanAdapter> adapters,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var targets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hosts = new System.Collections.Concurrent.ConcurrentBag<(string Mac, string Ip, string Adapter)>();

        foreach (var adapter in adapters)
        {
            foreach (var ip in EnumerateHosts(adapter.Address, adapter.Mask))
            {
                targets[ip.ToString()] = adapter.Name;
            }
        }

        // SendARP 在部分 Windows / Wi-Fi 驱动上会返回 ERROR_BAD_NET_NAME；
        // 这里用 ping 触发 ARP 解析，再读系统 ARP 表，兼容性更好。
        await Parallel.ForEachAsync(
            targets.Keys,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 32,
                CancellationToken = cancellationToken,
            },
            async (ip, _) =>
            {
                try
                {
                    using var ping = new System.Net.NetworkInformation.Ping();
                    await ping.SendPingAsync(ip, 250);
                }
                catch (Exception)
                {
                    // 目标不回 ICMP 也没关系，ARP 表里可能已经有它。
                }
            });

        foreach (var entry in ReadArpTable())
        {
            if (!targets.TryGetValue(entry.Key, out var adapterName))
            {
                continue;
            }

            hosts.Add((entry.Value, entry.Key, adapterName));
        }

        if (hosts.IsEmpty)
        {
            return new List<LanScanDevice>();
        }

        var ssdp = await DiscoverSsdpAsync(timeout, cancellationToken);

        var results = new System.Collections.Concurrent.ConcurrentBag<LanScanDevice>();

        await Parallel.ForEachAsync(
            hosts,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 8,
                CancellationToken = cancellationToken,
            },
            async (host, _) =>
            {
                var name = await ResolveNameAsync(host.Ip, ssdp, timeout, cancellationToken);
                var vendor = OuiDatabase.Lookup(host.Mac);

                results.Add(new LanScanDevice(
                    host.Mac,
                    host.Ip,
                    name,
                    vendor,
                    host.Adapter));
            });

        return results
            .OrderBy(item => ParseIp(item.Ip))
            .ToList();
    }

    private static IPAddress ParseIp(string value)
        => IPAddress.TryParse(value, out var address) ? address : IPAddress.None;

    private static IEnumerable<IPAddress> EnumerateHosts(IPAddress address, IPAddress mask)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            yield break;
        }

        // 最多扫本机所在的 /24：企业 /16 也不会一次扫 6 万台。
        var ip = ToUInt(address);
        var network = ip & 0xFFFFFF00;
        var start = network + 1;
        var end = network + MaxHosts;

        for (var value = start; value <= end; value++)
        {
            if (value == ip)
            {
                continue;
            }

            yield return FromUInt(value);
        }
    }

    private static uint ToUInt(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    private static IPAddress FromUInt(uint value)
        => new(new[]
        {
            (byte)(value >> 24),
            (byte)(value >> 16),
            (byte)(value >> 8),
            (byte)value,
        });

    private static Dictionary<string, string> ReadArpTable()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var size = 0;
        var status = GetIpNetTable(IntPtr.Zero, ref size, false);

        if (status != 122 || size <= 0)
        {
            return result;
        }

        var buffer = Marshal.AllocHGlobal(size);

        try
        {
            if (GetIpNetTable(buffer, ref size, false) != 0)
            {
                return result;
            }

            var count = Marshal.ReadInt32(buffer);
            var rowPointer = IntPtr.Add(buffer, 4);

            for (var i = 0; i < count; i++, rowPointer = IntPtr.Add(rowPointer, 24))
            {
                var row = Marshal.PtrToStructure<MibIpNetRow>(rowPointer);

                if (row.PhysAddrLen != 6 || row.PhysAddr is null)
                {
                    continue;
                }

                var mac = string.Join(":", row.PhysAddr.Take(6).Select(value => value.ToString("x2")));

                if (mac is "00:00:00:00:00:00" or "ff:ff:ff:ff:ff:ff")
                {
                    continue;
                }

                var bytes = BitConverter.GetBytes(row.Address);
                var ip = new IPAddress(bytes).ToString();
                result[ip] = mac;
            }
        }
        catch (Exception)
        {
            // ARP 表读失败按空表处理。
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibIpNetRow
    {
        public uint Index;

        public uint PhysAddrLen;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] PhysAddr;

        public uint Address;

        public uint Type;
    }

    [DllImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

    private static async Task<string> ResolveNameAsync(
        string ip,
        IReadOnlyDictionary<string, string> ssdp,
        TimeSpan timeout,
        CancellationToken token)
    {
        if (ssdp.TryGetValue(ip, out var ssdpName) && !string.IsNullOrWhiteSpace(ssdpName))
        {
            return ssdpName.Trim();
        }

        var netbios = await TryNetbiosAsync(ip, timeout, token);

        if (!string.IsNullOrWhiteSpace(netbios))
        {
            return netbios.Trim();
        }

        var mdns = await TryMdnsAsync(ip, timeout, token);

        if (!string.IsNullOrWhiteSpace(mdns))
        {
            return mdns.Trim();
        }

        try
        {
            var entry = await Dns.GetHostEntryAsync(ip).WaitAsync(timeout, token);

            if (!string.IsNullOrWhiteSpace(entry.HostName))
            {
                return entry.HostName.TrimEnd('.');
            }
        }
        catch (Exception)
        {
            // 解析不到就留空。
        }

        return string.Empty;
    }

    private static async Task<string?> TryNetbiosAsync(
        string ip,
        TimeSpan timeout,
        CancellationToken token)
    {
        try
        {
            using var client = new UdpClient(AddressFamily.InterNetwork)
            {
                Client =
                {
                    ReceiveTimeout = (int)timeout.TotalMilliseconds,
                },
            };

            var query = BuildNetbiosQuery();
            await client.SendAsync(query, query.Length, ip, 137)
                .WaitAsync(timeout, token);

            var receive = client.ReceiveAsync().WaitAsync(timeout, token);
            var result = await receive;

            return ParseNetbios(result.Buffer);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static byte[] BuildNetbiosQuery()
    {
        var packet = new List<byte>
        {
            0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x20,
        };

        // "*" 的 NetBIOS 编码：CK + 30 个 A。
        packet.AddRange(Encoding.ASCII.GetBytes("CK"));
        packet.AddRange(Enumerable.Repeat((byte)'A', 30));
        packet.Add(0x00);
        packet.AddRange(new byte[] { 0x00, 0x21, 0x00, 0x01 });

        return packet.ToArray();
    }

    private static string? ParseNetbios(byte[] data)
    {
        try
        {
            // 跳过 12 字节头 + 34 字节名字 + 4 字节类型/类 + 4 字节 TTL + 2 字节长度。
            var index = 12 + 34 + 4 + 4 + 2;

            if (index >= data.Length)
            {
                return null;
            }

            var count = data[index];
            index++;

            for (var i = 0; i < count && index + 18 <= data.Length; i++, index += 18)
            {
                var name = Encoding.ASCII.GetString(data, index, 15).TrimEnd(' ', '\0');
                var type = data[index + 15];
                var flags = (data[index + 16] << 8) | data[index + 17];
                var isGroup = (flags & 0x8000) != 0;

                if (type == 0x00 && !isGroup && name.Length > 0 && name != "*")
                {
                    return name;
                }
            }
        }
        catch (Exception)
        {
            // 解析失败按没有名字处理。
        }

        return null;
    }

    private static async Task<string?> TryMdnsAsync(
        string ip,
        TimeSpan timeout,
        CancellationToken token)
    {
        try
        {
            if (!IPAddress.TryParse(ip, out var address))
            {
                return null;
            }

            using var client = new UdpClient(AddressFamily.InterNetwork);
            client.Client.ReceiveTimeout = (int)timeout.TotalMilliseconds;

            var query = BuildPtrQuery(address);
            await client.SendAsync(query, query.Length, ip, 5353)
                .WaitAsync(timeout, token);

            var result = await client.ReceiveAsync().WaitAsync(timeout, token);
            return ParsePtr(result.Buffer);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static byte[] BuildPtrQuery(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        var labels = new List<string>();
        labels.Add("in-addr.arpa");

        var name = string.Join(
            ".",
            bytes[3], bytes[2], bytes[1], bytes[0],
            "in-addr.arpa");

        var packet = new List<byte> { 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

        foreach (var label in name.Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }

        packet.Add(0x00);
        packet.AddRange(new byte[] { 0x00, 0x0c, 0x80, 0x01 });

        return packet.ToArray();
    }

    private static string? ParsePtr(byte[] data)
    {
        try
        {
            // 跳过 12 字节头，按标签读到 0，再跳过 type/class/ttl/len。
            var index = 12;

            while (index < data.Length)
            {
                if ((data[index] & 0xC0) == 0xC0)
                {
                    index += 2;
                    break;
                }

                if (data[index] == 0)
                {
                    index++;
                    break;
                }

                index += data[index] + 1;
            }

            index += 8;

            if (index >= data.Length)
            {
                return null;
            }

            var length = (data[index] << 8) | data[index + 1];
            index += 2;

            if (length == 0 || index + length > data.Length)
            {
                return null;
            }

            // PTR 目标通常是压缩指针（0xC0），这里只处理未压缩的名字。
            if (data[index] == 0xC0)
            {
                return null;
            }

            var builder = new StringBuilder();
            var cursor = index;

            while (cursor < data.Length && data[cursor] != 0)
            {
                var labelLength = data[cursor];
                cursor++;

                if (labelLength == 0 || cursor + labelLength > data.Length)
                {
                    break;
                }

                if (builder.Length > 0)
                {
                    builder.Append('.');
                }

                builder.Append(Encoding.ASCII.GetString(data, cursor, labelLength));
                cursor += labelLength;
            }

            return builder.ToString();
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static async Task<Dictionary<string, string>> DiscoverSsdpAsync(
        TimeSpan timeout,
        CancellationToken token)
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var client = new UdpClient(AddressFamily.InterNetwork);
            client.Client.ReceiveTimeout = (int)timeout.TotalMilliseconds;

            var request = Encoding.ASCII.GetBytes(
                "M-SEARCH * HTTP/1.1\r\n" +
                "HOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\n" +
                "MX: 1\r\n" +
                "ST: ssdp:all\r\n\r\n");

            await client.SendAsync(request, request.Length, "239.255.255.250", 1900)
                .WaitAsync(timeout, token);

            var deadline = DateTime.UtcNow + timeout;

            while (DateTime.UtcNow < deadline)
            {
                var receive = client.ReceiveAsync().WaitAsync(deadline - DateTime.UtcNow, token);

                UdpReceiveResult result;
                try
                {
                    result = await receive;
                }
                catch (Exception)
                {
                    break;
                }

                var text = Encoding.ASCII.GetString(result.Buffer);
                var ip = result.RemoteEndPoint.Address.ToString();
                var server = ExtractHeader(text, "SERVER")
                             ?? ExtractHeader(text, "USN")
                             ?? "SSDP device";

                names[ip] = server;

                var location = ExtractHeader(text, "LOCATION");

                if (!string.IsNullOrWhiteSpace(location))
                {
                    var friendly = await TryFetchFriendlyNameAsync(location!, ip, timeout, token);

                    if (!string.IsNullOrWhiteSpace(friendly))
                    {
                        names[ip] = friendly!;
                    }
                }
            }
        }
        catch (Exception)
        {
            // SSDP 不可用时静默降级。
        }

        return names;
    }

    private static string? ExtractHeader(string response, string header)
    {
        foreach (var line in response.Split('\n'))
        {
            var trimmed = line.Trim();

            if (trimmed.StartsWith(header + ":", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed[(header.Length + 1)..].Trim();
            }
        }

        return null;
    }

    private static async Task<string?> TryFetchFriendlyNameAsync(
        string location,
        string responderIp,
        TimeSpan timeout,
        CancellationToken token)
    {
        try
        {
            // 只允许访问响应方自己的地址，避免恶意 SSDP 响应把请求引到公网。
            if (!Uri.TryCreate(location, UriKind.Absolute, out var uri)
                || !string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase)
                || !IPAddress.TryParse(uri.Host, out var host)
                || !IPAddress.TryParse(responderIp, out var responder)
                || !host.Equals(responder))
            {
                return null;
            }

            using var http = new HttpClient { Timeout = timeout };
            var xml = await http.GetStringAsync(uri)
                .WaitAsync(timeout, token);

            var match = System.Text.RegularExpressions.Regex.Match(
                xml, "<friendlyName>(.*?)</friendlyName>",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase
                | System.Text.RegularExpressions.RegexOptions.Singleline);

            return match.Success
                ? System.Net.WebUtility.HtmlDecode(match.Groups[1].Value).Trim()
                : null;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
