using System.Security.Cryptography;
using System.Text;
using WinAppGuard.Core.ProtectedMode;

namespace WinAppGuard.Diagnostics.Reputation;

/// <summary>
/// 6.3：API key 的本地存储（用户级 DPAPI）。
///
/// 每个服务一个独立密文文件；密文只能由当前 Windows 用户解密。
/// 不写 settings.json，不写日志，不进诊断包。
/// </summary>
public sealed class SecretKeyStore
{
    private readonly string _path;
    private readonly byte[] _entropy;

    public SecretKeyStore(string path, string entropySeed)
    {
        _path = path;
        _entropy = Encoding.UTF8.GetBytes(entropySeed);
    }

    public static SecretKeyStore ForVirusTotal()
        => new(DefaultPath("virustotal.dpapi"), "WinAppGuard.VirusTotal.Key.v1");

    public static SecretKeyStore ForAbuseCh()
        => new(DefaultPath("abusech.dpapi"), "WinAppGuard.AbuseCh.Key.v1");

    private static string DefaultPath(string fileName)
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinAppGuard",
            "secrets",
            fileName);

    public string KeyPath => _path;

    public bool HasKey => File.Exists(_path);

    public string? Load()
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        try
        {
            var encrypted = File.ReadAllBytes(_path);
            var plain = Dpapi.Unprotect(encrypted, _entropy);

            try
            {
                return Encoding.UTF8.GetString(plain).Trim();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        catch (Exception)
        {
            return null;
        }
    }

    public void Save(string key)
    {
        var value = key.Trim();
        if (value.Length == 0)
        {
            throw new ArgumentException("Key is empty.", nameof(key));
        }

        var plain = Encoding.UTF8.GetBytes(value);
        byte[] encrypted;

        try
        {
            encrypted = Dpapi.Protect(plain, _entropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }

        var directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var temp = _path + ".tmp";
        File.WriteAllBytes(temp, encrypted);
        File.Move(temp, _path, overwrite: true);
    }

    public void Clear()
    {
        try
        {
            if (File.Exists(_path))
            {
                File.Delete(_path);
            }

            var temp = _path + ".tmp";
            if (File.Exists(temp))
            {
                File.Delete(temp);
            }
        }
        catch (Exception)
        {
            // 删不掉不影响关闭功能；下次 Save 会覆盖。
        }
    }
}
