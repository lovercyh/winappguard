using WinAppGuard.Localization;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.2.2：健康度页的模块列表本地化（只影响显示，协议值不变）。</summary>
public sealed class ModuleHealthTextTests
{
    [Fact]
    public void TranslatesKnownModulesToChinese()
    {
        Assert.Equal("进程 ETW", ModuleHealthText.ModuleName("process-etw", english: false));
        Assert.Equal("程序画像", ModuleHealthText.ModuleName("program-profile", english: false));
        Assert.Equal("反网络攻击", ModuleHealthText.ModuleName("network-detection", english: false));
        Assert.Equal("运行中", ModuleHealthText.ModuleState("Running", english: false));
        Assert.Equal("失败", ModuleHealthText.ModuleState("Failed", english: false));
        Assert.Equal("采集中", ModuleHealthText.ModuleDetail("collecting", english: false));
        Assert.Equal("5 个画像", ModuleHealthText.ModuleDetail("5 profiles", english: false));
        Assert.Equal(
            "防篡改重建 12，过期清理 3",
            ModuleHealthText.ModuleDetail("tamperRebuilt=12, expiredPurged=3", english: false));
    }

    [Fact]
    public void KeepsProtocolValuesInEnglishMode()
    {
        Assert.Equal("process-etw", ModuleHealthText.ModuleName("process-etw", english: true));
        Assert.Equal("Running", ModuleHealthText.ModuleState("Running", english: true));
        Assert.Equal("5 profiles", ModuleHealthText.ModuleDetail("5 profiles", english: true));

        var line = ModuleHealthText.FormatLine(
            "process-etw", "Running", "etw", null, english: true);

        Assert.StartsWith("process-etw ", line);
        Assert.EndsWith("etw", line);
    }

    [Fact]
    public void UnknownValuesFallBackToProtocolText()
    {
        Assert.Equal("future-module", ModuleHealthText.ModuleName("future-module", english: false));
        Assert.Equal("Queued", ModuleHealthText.ModuleState("Queued", english: false));
        Assert.Equal("custom detail", ModuleHealthText.ModuleDetail("custom detail", english: false));
    }

    [Fact]
    public void ChineseColumnsUseDisplayWidth()
    {
        Assert.Equal(10, ModuleHealthText.DisplayWidth("反网络攻击"));

        var padded = ModuleHealthText.PadDisplay("反网络攻击", 14);

        Assert.Equal(14, ModuleHealthText.DisplayWidth(padded));
        Assert.StartsWith("反网络攻击", padded);

        var line = ModuleHealthText.FormatLine(
            "network-detection", "Running", "enabled", null, english: false);

        Assert.Contains("反网络攻击", line);
        Assert.Contains("运行中", line);
        Assert.Contains("已启用", line);
    }
}
