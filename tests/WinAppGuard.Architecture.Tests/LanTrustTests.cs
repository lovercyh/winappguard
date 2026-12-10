using WinAppGuard.Core.Diagnostics.Lan;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.0.5：局域网设备信任 / 取消信任与地址过滤。</summary>
public sealed class LanTrustTests
{
    [Fact]
    public void TrustedDeviceAddressIsFilteredUntilUntrusted()
    {
        var now = DateTime.UtcNow;
        var analyzer = new LanAnalyzer(new LanState(), now);

        analyzer.UpsertDevices(
            new[]
            {
                new LanDevice
                {
                    Mac = "aa:bb:cc:dd:ee:ff",
                    Ip = "192.168.1.50",
                    Name = "test-device",
                    Source = "scan",
                },
            },
            now);

        Assert.False(analyzer.IsTrustedAddress("192.168.1.50"));

        Assert.True(analyzer.Trust("device", "aa:bb:cc:dd:ee:ff", now));
        Assert.True(analyzer.IsTrustedAddress("192.168.1.50"));

        Assert.True(analyzer.Untrust("device", "aa:bb:cc:dd:ee:ff"));
        Assert.False(analyzer.IsTrustedAddress("192.168.1.50"));
    }

    [Fact]
    public void SameIpFromTwoAdaptersKeepsBothMacsForTrust()
    {
        var now = DateTime.UtcNow;
        var analyzer = new LanAnalyzer(new LanState(), now);

        analyzer.ObserveArp(
            new ArpFrame(now, "adapter-a", "aa:aa:aa:aa:aa:aa", "aa:aa:aa:aa:aa:aa", "192.168.1.60", "192.168.1.1", false, false),
            now);
        analyzer.ObserveArp(
            new ArpFrame(now, "adapter-b", "bb:bb:bb:bb:bb:bb", "bb:bb:bb:bb:bb:bb", "192.168.1.60", "192.168.1.1", false, false),
            now);

        Assert.True(analyzer.Trust("device", "aa:aa:aa:aa:aa:aa", now));
        Assert.True(analyzer.IsTrustedAddress("192.168.1.60"));
    }

    [Fact]
    public void UntrustUnknownDeviceReturnsFalse()
    {
        var analyzer = new LanAnalyzer(new LanState(), DateTime.UtcNow);

        Assert.False(analyzer.Untrust("device", "aa:bb:cc:dd:ee:ff"));
    }
}
