using WinAppGuard.Contracts;
using WinAppGuard.Core;
using WinAppGuard.Diagnostics.Reputation;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Forms;

/// <summary>
/// 6.3：文件信誉（本地 SHA256 + 可选 VirusTotal API 内联查询）。
/// </summary>
public sealed partial class MainForm
{
    private readonly SecretKeyStore _vtKeyStore = SecretKeyStore.ForVirusTotal();
    private readonly SecretKeyStore _abuseChKeyStore = SecretKeyStore.ForAbuseCh();
    private readonly Dictionary<string, CachedReputation> _reputationCache =
        new(StringComparer.OrdinalIgnoreCase);

    private HashReputationStore? _hashReputationStore;
    private bool _hashReputationLoadFailed;
    private bool _isCheckingReputations;
    private VirusTotalQueryService? _vtQueryService;
    private AbuseChQueryService? _abuseChQueryService;
    private List<ProgramProfileDto>? _lastProgramProfiles;

    private sealed record CachedReputation(
        long Size,
        DateTime LastWriteUtc,
        string? Sha256,
        HashMatch? Match,
        string? Error);

    private sealed record ReputationResult(
        string Path,
        long Size,
        DateTime LastWriteUtc,
        string? Sha256,
        HashMatch? Match,
        string? Error);

    private void EnsureHashReputationStore()
    {
        if (_hashReputationStore is not null || _hashReputationLoadFailed)
        {
            return;
        }

        try
        {
            using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(
                "WinAppGuard.IocHashes.hashes.tsv.gz");

            if (stream is null)
            {
                _hashReputationLoadFailed = true;
                LocalLog.Warning("本地哈希库资源缺失，文件信誉列将显示未知。");
                return;
            }

            _hashReputationStore = HashReputationStore.Load(stream);

            LocalLog.Info(
                $"本地哈希库已加载：{_hashReputationStore.Count} 条" +
                $"（ThreatFox {_hashReputationStore.ThreatFoxCount}，" +
                $"Gen {_hashReputationStore.GenCount}）。");
        }
        catch (Exception ex)
        {
            _hashReputationLoadFailed = true;
            LocalLog.Warning("加载本地哈希库失败，文件信誉列将显示未知。", ex);
        }
    }

    /// <summary>扫描出新列表后，先把缓存里的信誉结论贴上；没缓存的标成“检查中…”。</summary>
    private void ApplyCachedReputations(IEnumerable<TcpConnectionItem> connections)
    {
        if (!_settings.FileReputationEnabled)
        {
            foreach (var item in connections)
            {
                item.Sha256 = null;
                item.LocalReputation = null;
                item.ReputationError = null;
                item.IsReputationChecking = false;
            }

            return;
        }

        EnsureHashReputationStore();

        foreach (var item in connections)
        {
            item.IsReputationChecking = false;

            if (string.IsNullOrEmpty(item.ProcessPath))
            {
                item.Sha256 = null;
                item.LocalReputation = null;
                item.ReputationError = null;
                continue;
            }

            try
            {
                var info = new FileInfo(item.ProcessPath);

                if (!info.Exists)
                {
                    item.ReputationError = Localizer.T("文件不存在或已删除。");
                    continue;
                }

                if (_reputationCache.TryGetValue(item.ProcessPath, out var cached)
                    && cached.Size == info.Length
                    && cached.LastWriteUtc == info.LastWriteTimeUtc)
                {
                    item.Sha256 = cached.Sha256;
                    item.LocalReputation = cached.Match;
                    item.ReputationError = cached.Error;
                    continue;
                }

                item.Sha256 = null;
                item.LocalReputation = null;
                item.ReputationError = null;
                item.IsReputationChecking = true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                item.ReputationError = Localizer.T("无法读取文件（权限不足或文件已删除）。");
            }
        }
    }

    /// <summary>
    /// 后台计算可见连接的 SHA256 并查本地哈希库。
    /// 与签名检查一样：一个文件失败不影响其它行，表格按 250ms 节流刷新。
    /// </summary>
    private async Task CheckReputationsAsync()
    {
        if (_isCheckingReputations || !_settings.FileReputationEnabled)
        {
            return;
        }

        _isCheckingReputations = true;

        try
        {
            EnsureHashReputationStore();

            if (_hashReputationStore is null)
            {
                return;
            }

            var selectedKey = CaptureSelection();
            var items = _scannedConnections
                .Where(item => !string.IsNullOrEmpty(item.ProcessPath))
                .ToArray();

            if (items.Length == 0)
            {
                return;
            }

            var pending = new Dictionary<string, List<TcpConnectionItem>>(
                StringComparer.OrdinalIgnoreCase);

            foreach (var item in items)
            {
                try
                {
                    var info = new FileInfo(item.ProcessPath!);

                    if (!info.Exists)
                    {
                        item.ReputationError = Localizer.T("文件不存在或已删除。");
                        item.IsReputationChecking = false;
                        continue;
                    }

                    if (_reputationCache.TryGetValue(item.ProcessPath!, out var cached)
                        && cached.Size == info.Length
                        && cached.LastWriteUtc == info.LastWriteTimeUtc)
                    {
                        item.Sha256 = cached.Sha256;
                        item.LocalReputation = cached.Match;
                        item.ReputationError = cached.Error;
                        item.IsReputationChecking = false;
                        continue;
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    item.ReputationError = Localizer.T("无法读取文件（权限不足或文件已删除）。");
                    item.IsReputationChecking = false;
                    continue;
                }

                item.IsReputationChecking = true;

                if (!pending.TryGetValue(item.ProcessPath!, out var list))
                {
                    list = new List<TcpConnectionItem>();
                    pending[item.ProcessPath!] = list;
                }

                list.Add(item);
            }

            if (pending.Count == 0)
            {
                RebindGrid(selectedKey);
                UpdateSummary();
                return;
            }

            var tasks = pending.Keys
                .Select(path => CheckReputationAsync(path, _hashReputationStore))
                .ToList();

            var lastRebindUtc = DateTime.MinValue;

            while (tasks.Count > 0)
            {
                var done = await Task.WhenAny(tasks);
                tasks.Remove(done);

                var result = await done;

                _reputationCache[result.Path] = new CachedReputation(
                    result.Size,
                    result.LastWriteUtc,
                    result.Sha256,
                    result.Match,
                    result.Error);

                if (pending.TryGetValue(result.Path, out var list))
                {
                    foreach (var item in list)
                    {
                        item.Sha256 = result.Sha256;
                        item.LocalReputation = result.Match;
                        item.ReputationError = result.Error;
                        item.IsReputationChecking = false;
                    }
                }

                if (IsDisposed || Disposing)
                {
                    return;
                }

                var now = DateTime.UtcNow;

                if (tasks.Count == 0 || (now - lastRebindUtc).TotalMilliseconds >= 250)
                {
                    lastRebindUtc = now;
                    RebindGrid(CaptureSelection());
                }
            }

            UpdateSummary();
        }
        catch (Exception ex)
        {
            LocalLog.Warning("检查文件信誉失败。", ex);
        }
        finally
        {
            _isCheckingReputations = false;
        }
    }

    private static async Task<ReputationResult> CheckReputationAsync(
        string path,
        HashReputationStore store)
    {
        long size = 0;
        var lastWriteUtc = DateTime.MinValue;

        try
        {
            var info = new FileInfo(path);
            size = info.Length;
            lastWriteUtc = info.LastWriteTimeUtc;
        }
        catch (Exception)
        {
            // 文件元数据读不到时仍尝试哈希；失败会在下面返回可读错误。
        }

        string? sha256 = null;
        HashMatch? match = null;
        string? error = null;

        try
        {
            sha256 = await Task.Run(() => FileHasher.ComputeSha256(path))
                .WaitAsync(TimeSpan.FromSeconds(5));

            _ = store.TryLookup(sha256, out match);

            var after = new FileInfo(path);

            if (after.Exists
                && (after.Length != size || after.LastWriteTimeUtc != lastWriteUtc))
            {
                error = "文件在检查期间发生变化，结果可能不可靠。";
            }
        }
        catch (TimeoutException)
        {
            error = "读取超时（5 秒）。";
        }
        catch (UnauthorizedAccessException)
        {
            error = "无法读取文件（权限不足）。";
        }
        catch (Exception ex) when (ex is IOException or FileNotFoundException)
        {
            error = "无法读取文件（文件被占用或已删除）。";
        }
        catch (Exception ex)
        {
            error = $"检查失败：{ex.GetType().Name}。";
        }

        return new ReputationResult(path, size, lastWriteUtc, sha256, match, error);
    }

    private void OnCheckFileReputationClick(object? sender, EventArgs e)
    {
        var item = GetConfirmedConnection();

        if (item is null || string.IsNullOrEmpty(item.ProcessPath))
        {
            UiMessageBox.Show(
                DialogOwner,
                Localizer.T("请先选择一个能读取到程序路径的连接。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        OpenFileReputationDialog(item);
    }

    private void OpenFileReputationDialog(TcpConnectionItem item)
    {
        EnsureHashReputationStore();

        var cacheDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinAppGuard",
            "cache",
            "vt");

        _vtQueryService ??= new VirusTotalQueryService(cacheDirectory: cacheDirectory);

        var abuseCacheDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinAppGuard",
            "cache",
            "abusech");

        _abuseChQueryService ??= new AbuseChQueryService(cacheDirectory: abuseCacheDirectory);

        var abuseChKey = _abuseChKeyStore.Load();
        var usingBuiltInAbuseChKey = string.IsNullOrWhiteSpace(abuseChKey)
                                     && !string.IsNullOrWhiteSpace(BuiltInKeys.AbuseChAuthKey);

        if (string.IsNullOrWhiteSpace(abuseChKey))
        {
            abuseChKey = BuiltInKeys.AbuseChAuthKey;
        }

        var firstSeen = GetFirstSeenUtc(item.ProcessPath);

        using var form = new FileReputationForm(
            item,
            _hashReputationStore,
            _settings,
            _vtKeyStore,
            _vtQueryService,
            _abuseChQueryService,
            abuseChKey,
            usingBuiltInAbuseChKey,
            firstSeen);

        form.ShowDialog(this);

        if (!string.IsNullOrEmpty(form.Sha256))
        {
            item.Sha256 = form.Sha256;
            item.LocalReputation = form.LocalMatch;
            item.ReputationError = form.Error;
            item.IsReputationChecking = false;

            try
            {
                var info = new FileInfo(item.ProcessPath);

                if (info.Exists)
                {
                    _reputationCache[item.ProcessPath] = new CachedReputation(
                        info.Length,
                        info.LastWriteTimeUtc,
                        form.Sha256,
                        form.LocalMatch,
                        form.Error);
                }
            }
            catch (Exception)
            {
                // 对话框结果已经显示，缓存失败不影响本次使用。
            }
        }

        RebindGrid(CaptureSelection());
    }

    private void OnFileReputationSettingsClick(object? sender, EventArgs e)
    {
        using var form = new FileReputationSettingsForm(
            _settings,
            _vtKeyStore,
            _abuseChKeyStore,
            BuiltInKeys.AbuseChAuthKey);

        if (form.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        _reputationCache.Clear();

        if (!_settings.VirusTotalEnabled || !_vtKeyStore.HasKey)
        {
            _vtQueryService?.ClearCache();
        }

        var abuseChKey = _abuseChKeyStore.Load();
        if (string.IsNullOrWhiteSpace(abuseChKey))
        {
            abuseChKey = BuiltInKeys.AbuseChAuthKey;
        }

        if ((!_settings.YaraifyEnabled && !_settings.MalwareBazaarEnabled)
            || string.IsNullOrWhiteSpace(abuseChKey))
        {
            _abuseChQueryService?.ClearCache();
        }

        ApplyCachedReputations(_scannedConnections);
        RebindGrid(CaptureSelection());
        _ = CheckReputationsAsync();
    }

    private DateTime? GetFirstSeenUtc(string path)
    {
        var profile = _lastProgramProfiles?
            .FirstOrDefault(item => string.Equals(
                item.Path, path, StringComparison.OrdinalIgnoreCase));

        return profile is null || profile.FirstSeenUtc == default
            ? null
            : profile.FirstSeenUtc;
    }
}
