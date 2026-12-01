using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using WinAppGuard.Core.Wfp;
using WinAppGuard.Interop;

namespace WinAppGuard.Architecture.Tests;

public sealed class AppIdFallbackTests
{
    [Fact]
    public void BuildsLowercaseDevicePathBlobWithNullTerminator()
    {
        var path = Path.Combine(Environment.SystemDirectory, "cmd.exe");

        if (!File.Exists(path))
        {
            return;
        }

        var blob = AppIdBlobBuilder.TryBuild(path);

        Assert.NotNull(blob);

        var text = Encoding.Unicode.GetString(blob!).TrimEnd('\0');

        Assert.StartsWith(@"\device\", text, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(@"\cmd.exe", text, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(text.ToLowerInvariant(), text);

        // UTF-16 的结尾 NUL 必须是两个 0 字节，大小也要包含它。
        Assert.True(blob!.Length >= 4);
        Assert.Equal(0, blob[^1]);
        Assert.Equal(0, blob[^2]);
        Assert.Equal((text.Length + 1) * 2, blob.Length);
    }

    [Fact]
    public void ManualBlobMatchesWfpApi()
    {
        var path = Path.Combine(Environment.SystemDirectory, "cmd.exe");

        if (!File.Exists(path))
        {
            return;
        }

        var manual = AppIdBlobBuilder.TryBuild(path);
        Assert.NotNull(manual);

        var rc = WfpNativeMethods.FwpmGetAppIdFromFileName0(path, out var appIdPtr);
        Assert.Equal(WfpNativeMethods.ERROR_SUCCESS, rc);
        Assert.NotEqual(IntPtr.Zero, appIdPtr);

        try
        {
            var blob = Marshal.PtrToStructure<WfpNativeMethods.FwpByteBlob>(appIdPtr);
            var api = new byte[(int)blob.Size];
            Marshal.Copy(blob.Data, api, 0, api.Length);

            Assert.Equal(api, manual);
        }
        finally
        {
            WfpNativeMethods.FwpmFreeMemory0(ref appIdPtr);
        }
    }

    [Fact]
    public void RejectsUnsupportedPaths()
    {
        Assert.Null(AppIdBlobBuilder.TryBuild(null));
        Assert.Null(AppIdBlobBuilder.TryBuild(string.Empty));
        Assert.Null(AppIdBlobBuilder.TryBuild(@"\\server\share\a.exe"));
        Assert.Null(AppIdBlobBuilder.TryBuild(@"\\?\UNC\server\share\a.exe"));
    }

    [Fact]
    public void RuntimeFallbackValidationPassesOnThisSystem()
    {
        if (!File.Exists(Path.Combine(Environment.SystemDirectory, "cmd.exe")))
        {
            return;
        }

        Assert.True(AppIdBlobBuilder.IsFallbackTrusted);
    }

    [Fact]
    public void DenyDeleteAclBlocksWfpApiButManualBlobStillBuilds()
    {
        var path = Path.Combine(
            Path.GetTempPath(),
            $"wag-appid-{Guid.NewGuid():N}.exe");

        var identity = WindowsIdentity.GetCurrent().Name;

        try
        {
            File.WriteAllBytes(path, [0x4D, 0x5A]);

            Assert.True(RunIcacls(path, "/deny", $"{identity}:(D)"));

            // 这正是恶意样本的 ACL：文件可读，但 DENY DELETE 会让 WFP API 返回拒绝访问。
            var rc = WfpNativeMethods.FwpmGetAppIdFromFileName0(path, out var appIdPtr);

            if (appIdPtr != IntPtr.Zero)
            {
                WfpNativeMethods.FwpmFreeMemory0(ref appIdPtr);
            }

            Assert.Equal(WfpNativeMethods.ERROR_ACCESS_DENIED, rc);

            // 手动 blob 不打开文件，所以仍然能构造出来。
            var manual = AppIdBlobBuilder.TryBuild(path);

            Assert.NotNull(manual);

            var text = Encoding.Unicode.GetString(manual!).TrimEnd('\0');
            Assert.StartsWith(@"\device\", text, StringComparison.OrdinalIgnoreCase);
            Assert.EndsWith($@"\{Path.GetFileName(path)}", text, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            RunIcacls(path, "/remove:d", identity);
            File.Delete(path);
        }
    }

    private static bool RunIcacls(string path, string operation, string identity)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "icacls.exe"),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        startInfo.ArgumentList.Add(path);
        startInfo.ArgumentList.Add(operation);
        startInfo.ArgumentList.Add(identity);

        using var process = Process.Start(startInfo);

        if (process is null)
        {
            return false;
        }

        process.WaitForExit(10_000);
        return process.HasExited && process.ExitCode == 0;
    }
}
