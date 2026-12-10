using WinAppGuard.Core.Storage;
using WinAppGuard.Service;

namespace WinAppGuard.Architecture.Tests;

/// <summary>6.6.0：事件链 Story 开关必须可持久化。</summary>
public sealed class IncidentSettingsTests
{
    [Fact]
    public void StorySettingsRoundTrip()
    {
        var directory = Path.Combine(
            Path.GetTempPath(), "wag-incident-settings-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(directory, "incident-settings.json");

        try
        {
            var file = new JsonStateFile<IncidentStorySettingsState>(path, schemaVersion: 1);
            file.Save(new IncidentStorySettingsState
            {
                ScriptDeliveryEnabled = false,
                LolbinC2Enabled = true,
                BlockEvasionEnabled = false,
            });

            var loaded = file.Load(out var error);

            Assert.Null(error);
            Assert.NotNull(loaded);
            Assert.False(loaded!.ScriptDeliveryEnabled);
            Assert.True(loaded.LolbinC2Enabled);
            Assert.False(loaded.BlockEvasionEnabled);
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
