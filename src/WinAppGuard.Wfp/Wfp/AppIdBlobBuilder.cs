using System.Runtime.InteropServices;
using System.Text;
using WinAppGuard.Core;
using WinAppGuard.Core.Audit;
using WinAppGuard.Interop;

namespace WinAppGuard.Core.Wfp;

/// <summary>
/// 6.4.2：手动构造 WFP 的 AppID blob。
///
/// 背景：<c>FwpmGetAppIdFromFileName0</c> 会用包含 DELETE 的访问权限打开 exe。
/// 恶意程序只要给自己的文件加一条 <c>DENY DELETE</c> ACE，这个 API 就会返回
/// <c>ERROR_ACCESS_DENIED (5)</c>，按程序阻止规则就建不出来。
///
/// 实测（Windows 10/11）该 API 返回的 blob 就是：
///   <c>\device\harddiskvolume8\windows\system32\notepad.exe\0</c>
/// 即 **小写设备路径 + UTF-16LE + NUL**。
///
/// 因此可以从 DOS 路径直接构造同样的 blob，不打开文件，不受 ACL 影响。
/// 仅在 API 因访问/共享/锁冲突失败时作为回退使用。
/// </summary>
internal static class AppIdBlobBuilder
{
    private static readonly Lazy<bool> FallbackTrusted = new(ValidateFallback, isThreadSafe: true);

    /// <summary>
    /// 当前系统上手动 blob 是否与 API 逐字节一致。
    /// 启动后第一次需要回退时验证一次；不一致就禁用回退，避免静默失效的规则。
    /// </summary>
    internal static bool IsFallbackTrusted => FallbackTrusted.Value;

    /// <summary>
    /// 尝试把 DOS 路径构造成 <c>FWP_BYTE_BLOB</c> 的内容。
    /// 无法可靠映射（UNC、卷 GUID、SUBST 等）时返回 <c>null</c>。
    /// </summary>
    internal static byte[]? TryBuild(string? dosPath)
    {
        var devicePath = TryBuildDevicePath(dosPath);

        if (devicePath is null)
        {
            return null;
        }

        var normalized = devicePath.ToLowerInvariant();

        // UTF-16LE + 结尾 NUL。Encoding.Unicode 在 Windows 上是 UTF-16LE。
        var bytes = new byte[(normalized.Length + 1) * 2];
        Encoding.Unicode.GetBytes(normalized, 0, normalized.Length, bytes, 0);
        return bytes;
    }

    /// <summary>
    /// 尝试把 DOS 路径转换成 WFP 使用的设备路径（保留原始大小写）。
    /// </summary>
    internal static string? TryBuildDevicePath(string? dosPath)
    {
        if (string.IsNullOrWhiteSpace(dosPath))
        {
            return null;
        }

        var path = dosPath.Trim();

        // \\?\UNC\... 是网络路径，本程序不支持；\\?\C:\... 去掉前缀后按普通盘符处理。
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            path = path[4..];
        }

        // 普通 UNC 路径（\\server\share）不支持。
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return null;
        }

        string full;

        try
        {
            full = Path.GetFullPath(path);
        }
        catch (Exception)
        {
            return null;
        }

        var root = Path.GetPathRoot(full);

        if (string.IsNullOrEmpty(root)
            || root.Length < 2
            || root[1] != ':'
            || !char.IsAsciiLetter(root[0]))
        {
            return null;
        }

        var device = DevicePathMapper.TryGetDeviceForDrive(root[..2]);

        if (device is null)
        {
            return null;
        }

        var relative = full[root.Length..];

        if (relative.Length == 0)
        {
            return null;
        }

        return device.TrimEnd('\\') + "\\" + relative.TrimStart('\\');
    }

    private static bool ValidateFallback()
    {
        try
        {
            var path = Path.Combine(Environment.SystemDirectory, "cmd.exe");

            if (!File.Exists(path))
            {
                return false;
            }

            var manual = TryBuild(path);

            if (manual is null)
            {
                return false;
            }

            var rc = WfpNativeMethods.FwpmGetAppIdFromFileName0(path, out var appIdPtr);

            if (rc != WfpNativeMethods.ERROR_SUCCESS || appIdPtr == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                var blob = Marshal.PtrToStructure<WfpNativeMethods.FwpByteBlob>(appIdPtr);

                if (blob.Size != manual.Length)
                {
                    return false;
                }

                var api = new byte[manual.Length];
                Marshal.Copy(blob.Data, api, 0, api.Length);

                var matches = api.AsSpan().SequenceEqual(manual);

                if (!matches)
                {
                    LocalLog.Warning(
                        "[WAG-WFP-011] AppID device-path fallback does not match the WFP API; fallback disabled.");
                }

                return matches;
            }
            finally
            {
                WfpNativeMethods.FwpmFreeMemory0(ref appIdPtr);
            }
        }
        catch (Exception ex)
        {
            LocalLog.Warning(
                "[WAG-WFP-011] AppID device-path fallback validation failed; fallback disabled.",
                ex);
            return false;
        }
    }
}
