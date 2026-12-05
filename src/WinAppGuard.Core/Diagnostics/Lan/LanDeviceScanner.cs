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
///   - 用 SendARP 扫本机所在网段（按实际掩码，单次最多 1024 台，不扫公网）；
///   - 名字来源依次为 SSDP/UPnP、NetBIOS、mDNS、反向 DNS；
///   - 厂商来自随包 OUI 表，不联网查询。
/// 不抓包、不落库，结果由调用方决定是否持久化。
/// </summary>
public static class LanDeviceScanner
{
    private const int MaxHosts = 1024;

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
        var mdns = await DiscoverMdnsNamesAsync(hosts.Select(host => host.Ip), timeout, cancellationToken);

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
                var name = await ResolveNameAsync(host.Ip, ssdp, mdns, timeout, cancellationToken);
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

    private static uint ParseIp(string value)
        => IPAddress.TryParse(value, out var address)
           && address.AddressFamily == AddressFamily.InterNetwork
            ? ToUInt(address)
            : uint.MaxValue;

    private static IEnumerable<IPAddress> EnumerateHosts(IPAddress address, IPAddress mask)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork
            || mask.AddressFamily != AddressFamily.InterNetwork)
        {
            yield break;
        }

        var ip = ToUInt(address);
        var maskValue = ToUInt(mask);
        var network = ip & maskValue;

        // /24 及更小的网段按实际主机数扫；大于 /24 的网段最多扫 1024 台，
        // 避免企业 /16 或误配掩码导致一次扫描 6 万台主机。
        var broadcast = network | ~maskValue;
        var hostCount = broadcast > network ? broadcast - network - 1 : 0;
        var limit = Math.Min(hostCount, (uint)MaxHosts);

        if (limit == 0)
        {
            yield break;
        }

        var start = network + 1;
        var end = start + limit - 1;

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
        IReadOnlyDictionary<string, string> mdns,
        TimeSpan timeout,
        CancellationToken token)
    {
        if (ssdp.TryGetValue(ip, out var ssdpName) && !string.IsNullOrWhiteSpace(ssdpName))
        {
            return ssdpName.Trim();
        }

        if (mdns.TryGetValue(ip, out var mdnsName) && !string.IsNullOrWhiteSpace(mdnsName))
        {
            return mdnsName.Trim();
        }

        var netbios = await TryNetbiosAsync(ip, timeout, token);

        if (!string.IsNullOrWhiteSpace(netbios))
        {
            return netbios.Trim();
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

    private static byte[] BuildPtrQuery(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        var name = string.Join(
            ".",
            bytes[3], bytes[2], bytes[1], bytes[0],
            "in-addr.arpa");

        var packet = new List<byte>
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };

        foreach (var label in name.Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }

        packet.Add(0x00);
        packet.AddRange(new byte[] { 0x00, 0x0c, 0x00, 0x01 });

        return packet.ToArray();
    }

    private static async Task<Dictionary<string, string>> DiscoverMdnsNamesAsync(
        IEnumerable<string> ips,
        TimeSpan timeout,
        CancellationToken token)
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hostToIp = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var instanceToTarget = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var reverse = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var client = new UdpClient(AddressFamily.InterNetwork);
            client.Client.SetSocketOption(
                SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            client.Client.Bind(new IPEndPoint(IPAddress.Any, 5353));
            client.JoinMulticastGroup(IPAddress.Parse("224.0.0.251"));

            var group = new IPEndPoint(IPAddress.Parse("224.0.0.251"), 5353);

            foreach (var ip in ips.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!IPAddress.TryParse(ip, out var address))
                {
                    continue;
                }

                var bytes = address.GetAddressBytes();
                var reverseName = string.Join(
                    ".",
                    bytes[3], bytes[2], bytes[1], bytes[0],
                    "in-addr.arpa");

                var query = BuildDnsQuery(reverseName, 12);
                await client.SendAsync(query, query.Length, group)
                    .WaitAsync(timeout, token);
            }

            foreach (var service in new[]
                     {
                         "_services._dns-sd._udp.local",
                         "_http._tcp.local",
                         "_https._tcp.local",
                         "_workstation._tcp.local",
                         "_smb._tcp.local",
                         "_airplay._tcp.local",
                         "_googlecast._tcp.local",
                         "_ipp._tcp.local",
                         "_device-info._tcp.local",
                         "_miio._udp.local",
                     })
            {
                var query = BuildDnsQuery(service, 12);
                await client.SendAsync(query, query.Length, group)
                    .WaitAsync(timeout, token);
            }

            var deadline = DateTime.UtcNow + timeout;

            while (DateTime.UtcNow < deadline)
            {
                UdpReceiveResult result;

                try
                {
                    result = await client.ReceiveAsync()
                        .WaitAsync(deadline - DateTime.UtcNow, token);
                }
                catch (Exception)
                {
                    break;
                }

                ParseMdnsResponse(result.Buffer, hostToIp, instanceToTarget, reverse);
            }
        }
        catch (Exception)
        {
            // mDNS 不可用时静默降级。
        }

        foreach (var pair in instanceToTarget)
        {
            if (!hostToIp.TryGetValue(pair.Value, out var ip))
            {
                continue;
            }

            var name = pair.Key.Split("._")[0];

            if (!string.IsNullOrWhiteSpace(name))
            {
                names[ip] = name.Trim();
            }
        }

        foreach (var pair in hostToIp)
        {
            var name = pair.Key.Split('.')[0];

            if (!names.ContainsKey(pair.Value) && !string.IsNullOrWhiteSpace(name))
            {
                names[pair.Value] = name.Trim();
            }
        }

        foreach (var pair in reverse)
        {
            if (!names.ContainsKey(pair.Key) && !string.IsNullOrWhiteSpace(pair.Value))
            {
                names[pair.Key] = pair.Value.Trim();
            }
        }

        return names;
    }

    private static void ParseMdnsResponse(
        byte[] data,
        Dictionary<string, string> hostToIp,
        Dictionary<string, string> instanceToTarget,
        Dictionary<string, string> reverse)
    {
        try
        {
            if (data.Length < 12)
            {
                return;
            }

            var offset = 12;
            var questions = (data[4] << 8) | data[5];
            var answers = (data[6] << 8) | data[7];
            var authority = (data[8] << 8) | data[9];
            var additional = (data[10] << 8) | data[11];

            for (var i = 0; i < questions; i++)
            {
                ReadDnsName(data, ref offset);
                offset += 4;
            }

            var records = answers + authority + additional;

            for (var i = 0; i < records && offset + 10 <= data.Length; i++)
            {
                var owner = ReadDnsName(data, ref offset);

                if (offset + 10 > data.Length)
                {
                    break;
                }

                var type = (data[offset] << 8) | data[offset + 1];
                var length = (data[offset + 8] << 8) | data[offset + 9];
                var rdata = offset + 10;

                if (rdata + length > data.Length)
                {
                    break;
                }

                if (type == 1 && length == 4)
                {
                    var ip = new IPAddress(new[]
                    {
                        data[rdata], data[rdata + 1], data[rdata + 2], data[rdata + 3],
                    });

                    hostToIp[owner.TrimEnd('.')] = ip.ToString();
                }
                else if (type == 33 && length > 6)
                {
                    var targetOffset = rdata + 6;
                    var target = ReadDnsName(data, ref targetOffset);

                    if (!string.IsNullOrWhiteSpace(target))
                    {
                        instanceToTarget[owner.TrimEnd('.')] = target.TrimEnd('.');
                    }
                }
                else if (type == 12)
                {
                    var targetOffset = rdata;
                    var target = ReadDnsName(data, ref targetOffset);

                    if (owner.EndsWith(".in-addr.arpa", StringComparison.OrdinalIgnoreCase))
                    {
                        var ip = TryParseReverseName(owner);

                        if (ip is not null && !string.IsNullOrWhiteSpace(target))
                        {
                            reverse[ip] = target.TrimEnd('.');
                        }
                    }
                }

                offset = rdata + length;
            }
        }
        catch (Exception)
        {
            // 单条报文解析失败不影响其它设备。
        }
    }

    private static byte[] BuildDnsQuery(string name, ushort queryType)
    {
        var packet = new List<byte>
        {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        };

        foreach (var label in name.TrimEnd('.').Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }

        packet.Add(0x00);
        packet.Add((byte)(queryType >> 8));
        packet.Add((byte)queryType);
        packet.AddRange(new byte[] { 0x00, 0x01 });

        return packet.ToArray();
    }

    private static string? TryParseReverseName(string name)
    {
        const string suffix = ".in-addr.arpa";

        if (!name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var parts = name[..^suffix.Length].Split('.');

        if (parts.Length != 4)
        {
            return null;
        }

        Array.Reverse(parts);
        var ip = string.Join(".", parts);

        return IPAddress.TryParse(ip, out _) ? ip : null;
    }

    private static string ReadDnsName(byte[] data, ref int offset)
    {
        var labels = new List<string>();
        var position = offset;
        var jumped = false;
        var jumps = 0;

        while (position < data.Length)
        {
            var length = data[position];

            if (length == 0)
            {
                position++;

                if (!jumped)
                {
                    offset = position;
                }

                break;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (position + 1 >= data.Length)
                {
                    break;
                }

                var pointer = ((length & 0x3F) << 8) | data[position + 1];

                if (!jumped)
                {
                    offset = position + 2;
                }

                position = pointer;
                jumped = true;

                if (++jumps > 8)
                {
                    break;
                }

                continue;
            }

            position++;

            if (position + length > data.Length)
            {
                break;
            }

            labels.Add(Encoding.ASCII.GetString(data, position, length));
            position += length;
        }

        return string.Join(".", labels);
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
