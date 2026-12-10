using WinAppGuard.Core.Diagnostics.Lan;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.5.4：ARP/DHCP 运行时字典必须有上限且能按时清理。</summary>
public sealed class LanRuntimeStateTests
{
    [Fact]
    public void RuntimeDictionariesAreBoundedAndPruned()
    {
        var now = new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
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

        for (var i = 0; i < 10000; i++)
        {
            var mac = $"aa:bb:{i >> 16 & 0xFF:x2}:{i >> 8 & 0xFF:x2}:{i & 0xFF:x2}:01";
            var ip = $"10.{i >> 16 & 0xFF}.{i >> 8 & 0xFF}.{i & 0xFF}";

            analyzer.ObserveArp(
                new ArpFrame(
                    now,
                    "adapter",
                    mac,
                    mac,
                    ip,
                    "10.0.0.1",
                    IsReply: true,
                    IsGratuitous: false),
                now);
        }

        // 三个主要运行时字典各自最多 4096 条，不能随伪造帧无限增长。
        Assert.True(
            analyzer.RuntimeStateEntryCount <= 4096 * 3,
            $"entries={analyzer.RuntimeStateEntryCount}");

        analyzer.PruneRuntimeState(now.AddMinutes(31));

        Assert.Equal(0, analyzer.RuntimeStateEntryCount);

        // 已落盘的设备清单不受运行时清理影响。
        Assert.Single(analyzer.Devices);
    }
}
