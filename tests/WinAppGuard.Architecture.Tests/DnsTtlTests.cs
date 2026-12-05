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
