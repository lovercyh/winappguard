using System.Net.NetworkInformation;
using WinAppGuard.Core.Diagnostics.NetworkDetection;

namespace WinAppGuard.Architecture.Tests;

/// <summary>
/// 6.0.2：自动选择监听网卡时，物理以太网 / Wi-Fi 必须优先于 Radmin VPN 等虚拟网卡。
/// </summary>
public sealed class NetworkCaptureDevicesTests
{
    [Fact]
    public void AutoPrefersPhysicalEthernetOverRadminVpn()
    {
        var resolution = NetworkCaptureDevices.Resolve(null, new[]
        {
            Adapter("radmin", "Radmin VPN", "Radmin VPN", NetworkInterfaceType.Ethernet, isVirtual: true),
            Adapter("wifi", "WLAN", "RZ616 Wi-Fi 6E", NetworkInterfaceType.Wireless80211, isVirtual: false),
            Adapter("eth", "以太网", "Killer E2600", NetworkInterfaceType.Ethernet, isVirtual: false),
        });

        Assert.Equal(NetworkCaptureDevices.DevicePath("eth"), resolution.DevicePath);
        Assert.Equal("以太网", resolution.AdapterName);
    }

    [Fact]
    public void AutoFallsBackToWifiWhenEthernetIsDown()
    {
        var resolution = NetworkCaptureDevices.Resolve(null, new[]
        {
            Adapter("radmin", "Radmin VPN", "Radmin VPN", NetworkInterfaceType.Ethernet, isVirtual: true),
            Adapter("eth", "以太网", "Killer E2600", NetworkInterfaceType.Ethernet, isVirtual: false, isUp: false),
            Adapter("wifi", "WLAN", "RZ616 Wi-Fi 6E", NetworkInterfaceType.Wireless80211, isVirtual: false),
        });

        Assert.Equal(NetworkCaptureDevices.DevicePath("wifi"), resolution.DevicePath);
    }

    [Fact]
    public void AutoUsesVirtualAdapterWhenItIsTheOnlyOnlineOne()
    {
        var resolution = NetworkCaptureDevices.Resolve(null, new[]
        {
            Adapter("eth", "以太网", "Killer E2600", NetworkInterfaceType.Ethernet, isVirtual: false, isUp: false),
            Adapter("radmin", "Radmin VPN", "Radmin VPN", NetworkInterfaceType.Ethernet, isVirtual: true),
        });

        Assert.Equal(NetworkCaptureDevices.DevicePath("radmin"), resolution.DevicePath);
    }

    [Fact]
    public void ExplicitSelectionStillHonorsRadmin()
    {
        var resolution = NetworkCaptureDevices.Resolve("radmin", new[]
        {
            Adapter("radmin", "Radmin VPN", "Radmin VPN", NetworkInterfaceType.Ethernet, isVirtual: true),
            Adapter("eth", "以太网", "Killer E2600", NetworkInterfaceType.Ethernet, isVirtual: false),
        });

        Assert.Equal(NetworkCaptureDevices.DevicePath("radmin"), resolution.DevicePath);
        Assert.False(resolution.Fallback);
    }

    private static NetworkCaptureAdapter Adapter(
        string id,
        string name,
        string description,
        NetworkInterfaceType type,
        bool isVirtual,
        bool isUp = true)
        => new()
        {
            Id = id,
            Name = name,
            Description = description,
            Type = type,
            IsUp = isUp,
            HasGateway = isUp,
            HasUsableAddress = isUp,
            IsVirtual = isVirtual,
        };
}
