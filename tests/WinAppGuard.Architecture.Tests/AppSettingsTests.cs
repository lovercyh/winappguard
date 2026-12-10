using WinAppGuard.Core;

namespace WinAppGuard.Architecture.Tests;

public sealed class AppSettingsTests
{
    [Fact]
    public void DarkModeSettingRoundTrips()
    {
        var directory = Path.Combine(
            Path.GetTempPath(), "wag-settings-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(directory, "settings.json");

        try
        {
            new AppSettings { DarkModeEnabled = true }.Save(path);

            var loaded = AppSettings.Load(path);

            Assert.True(loaded.DarkModeEnabled);
        }
        finally
        {
            try
            {
                if (Directory.Exists(directory))
                {
                    Directory.Delete(directory, recursive: true);
                }
            }
            catch (Exception)
            {
                // 清理失败不影响测试结论。
            }
        }
    }
}
