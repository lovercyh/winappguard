using System.Buffers.Binary;
using WinAppGuard.Core.Diagnostics;

namespace WinAppGuard.Architecture.Tests;

public sealed class DnsTtlTests
{
    [Fact]
    public void ParsesUdpDnsResponseTtlAndAddress()
    {
        var payload = BuildResponse("example.test", ttl: 30, "203.0.113.9");

        Assert.True(DnsResponseParser.TryParse(
            payload, new DateTime(2026, 12, 5, 0, 0, 0, DateTimeKind.Utc), out var observation));

        Assert.Equal("example.test", observation.QueryName);
        Assert.Equal(30, observation.Ttl);
        Assert.Contains("203.0.113.9", observation.Addresses);
    }

    [Fact]
    public void ShortTtlAndIpChangeAreSuspicious()
    {
        DnsTtlTracker.Clear();
        var now = new DateTime(2026, 12, 5, 0, 0, 0, DateTimeKind.Utc);

        DnsTtlTracker.Observe(new DnsResponseObservation(
            now, "fast.example", 1, 20, new[] { "203.0.113.10" }));
        DnsTtlTracker.Observe(new DnsResponseObservation(
            now.AddSeconds(1), "fast.example", 1, 20, new[] { "203.0.113.11" }));

        var snapshot = DnsTtlTracker.Snapshot();

        Assert.Equal(1, snapshot.Domains);
        Assert.Equal(1, snapshot.ShortTtlDomains);
        Assert.Equal(1, snapshot.SuspiciousDomains);

        DnsTtlTracker.Clear();
        Assert.Equal(0, DnsTtlTracker.Snapshot().Domains);
    }

    [Fact]
    public void LightweightPreParseSeesDnsBeforeSampling()
    {
        var payload = BuildResponse("sampled.example", ttl: 45, "203.0.113.77");
        var packet = BuildIpv4UdpPacket(payload, sourcePort: 53, destinationPort: 50000);
        var now = new DateTime(2026, 12, 5, 0, 0, 0, DateTimeKind.Utc);

        Assert.True(WinAppGuard.Core.Diagnostics.Traffic.NpcapTrafficCapture.TryParseDnsResponse(
            packet,
            packet.Length,
            linkType: 1,
            now,
            out var observation,
            out var hash));

        Assert.Equal("sampled.example", observation.QueryName);
        Assert.Equal(45, observation.Ttl);
        Assert.Contains("203.0.113.77", observation.Addresses);
        Assert.NotEqual(0UL, hash);
    }

    private static byte[] BuildIpv4UdpPacket(byte[] payload, ushort sourcePort, ushort destinationPort)
    {
        var totalLength = 20 + 8 + payload.Length;
        var packet = new byte[14 + totalLength];

        // Ethernet
        packet[12] = 0x08;
        packet[13] = 0x00;

        var ip = 14;

        // IPv4
        packet[ip] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(ip + 2), (ushort)totalLength);
        packet[ip + 8] = 64;
        packet[ip + 9] = 17;
        packet[ip + 12] = 192;
        packet[ip + 13] = 168;
        packet[ip + 14] = 1;
        packet[ip + 15] = 2;
        packet[ip + 16] = 192;
        packet[ip + 17] = 168;
        packet[ip + 18] = 1;
        packet[ip + 19] = 1;

        var udp = ip + 20;

        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udp), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udp + 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(udp + 4), (ushort)(8 + payload.Length));

        payload.CopyTo(packet, udp + 8);

        return packet;
    }

    private static byte[] BuildResponse(string name, int ttl, string address)
    {
        var bytes = new List<byte>();
        bytes.AddRange(new byte[] { 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 });

        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }

        bytes.Add(0);
        bytes.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // A, IN
        bytes.AddRange(new byte[] { 0xC0, 0x0C });             // pointer to question name
        bytes.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // A, IN
        bytes.AddRange(BitConverter.GetBytes(ttl).Reverse());
        var ip = System.Net.IPAddress.Parse(address).GetAddressBytes();
        bytes.AddRange(new byte[] { 0x00, 0x04 });
        bytes.AddRange(ip);

        return bytes.ToArray();
    }
}
