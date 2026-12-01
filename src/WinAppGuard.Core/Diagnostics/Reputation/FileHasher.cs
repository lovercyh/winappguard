using System.Security.Cryptography;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：只读计算文件 SHA256。
///
/// 运行中的 exe 会被其他进程以读写/删除共享方式打开，所以必须带
/// FileShare.ReadWrite | FileShare.Delete，否则大量正常程序会报“拒绝访问”。
/// </summary>
public static class FileHasher
{
    public const long DefaultMaxBytes = 512L * 1024 * 1024;

    public static string ComputeSha256(string path, long maxBytes = DefaultMaxBytes)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Path is empty.", nameof(path));
        }

        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new FileNotFoundException("File not found.", path);
        }

        if (info.Length > maxBytes)
        {
            throw new InvalidOperationException(
                $"File is larger than the {maxBytes} byte limit.");
        }

        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 128 * 1024,
            FileOptions.SequentialScan);

        using var sha256 = SHA256.Create();
        var hash = sha256.ComputeHash(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
