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
    private bool _reputationRetryPending;
    private IReputationCache? _reputationCacheStore;
    private RequestRateLimiter? _reputationRateLimiter;
    private VirusTotalQueryService? _vtQueryService;
    private AbuseChQueryService? _abuseChQueryService;
    private List<ProgramProfileDto>? _lastProgramProfiles;
    private bool _abuseChKeyCacheValid;
    private string? _abuseChKeyCache;

    private readonly Queue<string> _remoteQueryQueue = new();
    private readonly HashSet<string> _remoteQueued = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RemoteReputation> _remoteResults =
        new(StringComparer.OrdinalIgnoreCase);
    private bool _remoteQueueRunning;
    private DateTime _remoteQueueLastRebindUtc = DateTime.MinValue;

    private sealed record RemoteReputation(
        FileReputationVerdict Verdict,
        string Summary,
        YaraifySummary? Yaraify,
        MalwareBazaarSummary? MalwareBazaar);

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

    private string? GetEffectiveAbuseChKey()
    {
        if (_abuseChKeyCacheValid)
        {
            return _abuseChKeyCache;
        }

        var key = _abuseChKeyStore.Load();
        _abuseChKeyCache = string.IsNullOrWhiteSpace(key) ? BuiltInKeys.AbuseChAuthKey : key;
        _abuseChKeyCacheValid = true;
        return _abuseChKeyCache;
    }

    private bool RemoteQueryEnabled
        => (_settings.YaraifyEnabled || _settings.MalwareBazaarEnabled)
           && !string.IsNullOrWhiteSpace(GetEffectiveAbuseChKey());

    private static void ApplyRemote(TcpConnectionItem item, RemoteReputation remote)
    {
        item.RemoteVerdict = remote.Verdict;
        item.RemoteSummary = remote.Summary;
        item.RemoteYaraify = remote.Yaraify;
        item.RemoteMalwareBazaar = remote.MalwareBazaar;
        item.IsReputationChecking = false;
    }

    private bool TryApplyRemoteOrEnqueue(TcpConnectionItem item)
    {
        if (string.IsNullOrEmpty(item.Sha256))
        {
            return false;
        }

        if (_remoteResults.TryGetValue(item.Sha256, out var remote))
        {
            ApplyRemote(item, remote);
            return true;
        }

        if (!RemoteQueryEnabled)
        {
            return false;
        }

        item.IsReputationChecking = true;
        EnqueueRemoteQuery(item.Sha256);
        return true;
    }

    private void EnqueueRemoteQuery(string sha256)
    {
        if (string.IsNullOrWhiteSpace(sha256) || !RemoteQueryEnabled)
        {
            return;
        }

        if (_remoteResults.ContainsKey(sha256) || !_remoteQueued.Add(sha256))
        {
            return;
        }

        _remoteQueryQueue.Enqueue(sha256);
        StartRemoteQueueWorker();
    }

    /// <summary>
    /// 6.4：为「当前可见连接」里本地未命中的 exe 排队。
    /// 返回 true 表示至少有一行的状态被更新，需要重绑表格。
    /// </summary>
    private bool QueueReputationsForVisibleConnections()
    {
        if (!_settings.FileReputationEnabled || !RemoteQueryEnabled)
        {
            return false;
        }

        var changed = false;

        foreach (var item in _connections)
        {
            if (item.LocalReputation is not null
                || string.IsNullOrEmpty(item.Sha256)
                || item.IsReputationChecking
                || item.RemoteVerdict is not null
                || !string.IsNullOrEmpty(item.ReputationError))
            {
                continue;
            }

            if (TryApplyRemoteOrEnqueue(item))
            {
                changed = true;
            }
        }

        return changed;
    }

    private bool IsRemoteHashVisible(string sha256)
        => _connections.Any(item => string.Equals(
            item.Sha256, sha256, StringComparison.OrdinalIgnoreCase));

    private AbuseChQueryService EnsureAbuseChQueryService()
    {
        if (_abuseChQueryService is not null)
        {
            return _abuseChQueryService;
        }

        _reputationRateLimiter ??= new RequestRateLimiter(maxRequests: 10);
        _abuseChQueryService = new AbuseChQueryService(
            cache: GetReputationCache(),
            limiter: _reputationRateLimiter);
        return _abuseChQueryService;
    }

    /// <summary>6.4：文件信誉对话框轮询自动查询状态（按 SHA256）。</summary>
    private AutoReputationSnapshot? GetAutoReputationSnapshot(string sha256)
    {
        if (_remoteResults.TryGetValue(sha256, out var remote))
        {
            return new AutoReputationSnapshot(
                false,
                remote.Verdict,
                remote.Yaraify,
                remote.MalwareBazaar);
        }

        if (_remoteQueued.Contains(sha256) || _remoteQueryQueue.Contains(sha256))
        {
            return new AutoReputationSnapshot(
                true,
                FileReputationVerdict.Unknown,
                null,
                null);
        }

        return null;
    }

    private void StartRemoteQueueWorker()
    {
        if (_remoteQueueRunning || IsDisposed || Disposing)
        {
            return;
        }

        _remoteQueueRunning = true;
        _ = ProcessRemoteQueueAsync();
    }

    private async Task ProcessRemoteQueueAsync()
    {
        try
        {
            while (!IsDisposed && !Disposing && _remoteQueryQueue.Count > 0)
            {
                var hash = _remoteQueryQueue.Dequeue();

                if (!RemoteQueryEnabled)
                {
                    _remoteQueued.Remove(hash);
                    continue;
                }

                // 方案 A：只为「当前可见连接」查询；过滤后已经隐藏、且尚未开始的任务
                // 直接取消，不浪费 abuse.ch 配额。结果到达时仍会写回所有同哈希行。
                if (!IsRemoteHashVisible(hash))
                {
                    _remoteQueued.Remove(hash);
                    continue;
                }

                var key = GetEffectiveAbuseChKey();

                if (string.IsNullOrWhiteSpace(key))
                {
                    _remoteQueued.Remove(hash);
                    FailRemote(hash, "未配置 abuse.ch Auth-Key。");
                    continue;
                }

                var querying = _scannedConnections
                    .Where(item => string.Equals(
                        item.Sha256, hash, StringComparison.OrdinalIgnoreCase))
                    .ToList();

                foreach (var item in querying)
                {
                    item.IsReputationChecking = true;
                }

                RebindRemoteRowsThrottled();

                AbuseChQueryResult result;

                try
                {
                    result = await EnsureAbuseChQueryService().QueryAsync(
                        hash,
                        key,
                        _settings.YaraifyEnabled,
                        _settings.MalwareBazaarEnabled);
                }
                catch (Exception ex)
                {
                    _remoteQueued.Remove(hash);
                    FailRemote(hash, $"查询失败：{ex.GetType().Name}。");
                    continue;
                }

                if (result.Yaraify?.Status == AbuseChLookupStatus.RateLimited
                    || result.MalwareBazaar?.Status == AbuseChLookupStatus.RateLimited)
                {
                    // 公平使用被限速：等一分钟再把这个哈希放回队列。
                    await Task.Delay(TimeSpan.FromMinutes(1));
                    _remoteQueryQueue.Enqueue(hash);
                    continue;
                }

                if (result.Yaraify?.Status == AbuseChLookupStatus.InvalidKey
                    || result.MalwareBazaar?.Status == AbuseChLookupStatus.InvalidKey)
                {
                    _remoteQueued.Remove(hash);

                    var usingBuiltIn = string.IsNullOrWhiteSpace(_abuseChKeyStore.Load())
                                       && !string.IsNullOrWhiteSpace(BuiltInKeys.AbuseChAuthKey);

                    FailRemote(hash, usingBuiltIn
                        ? "内置 abuse.ch 配额可能已耗尽或失效，请在「文件信誉…」中填入自己的 Auth-Key。"
                        : "你的 abuse.ch Auth-Key 无效或无权限。");
                    continue;
                }

                var (verdict, summary) = FileReputationEvaluator.Evaluate(
                    null,
                    VirusTotalLookupStatus.Disabled,
                    null,
                    result.Yaraify?.Summary,
                    result.MalwareBazaar?.Summary);

                // 两边都“无记录”或都不可用时，给用户一句准确的说明，
                // 不要让默认文案看起来像“根本没查外部情报”。
                if (verdict == FileReputationVerdict.Unknown
                    && result.Yaraify?.Status == AbuseChLookupStatus.NoRecord
                    && (result.MalwareBazaar is null
                        || result.MalwareBazaar.Status == AbuseChLookupStatus.NoRecord))
                {
                    summary = "abuse.ch 没有这个文件的记录（未知不等于安全）。\n" +
                              "abuse.ch 收录的是恶意软件；\n" +
                              "不在 abuse.ch 的恶意软件库里，并不代表是安全的。";
                }
                else if (verdict == FileReputationVerdict.Unknown
                         && (result.Yaraify?.Status == AbuseChLookupStatus.Unavailable
                             || result.MalwareBazaar?.Status == AbuseChLookupStatus.Unavailable))
                {
                    var errors = new List<string>();

                    if (result.Yaraify?.Status == AbuseChLookupStatus.Unavailable)
                    {
                        errors.Add(result.Yaraify.Error ?? "YARAify 暂时不可用。");
                    }

                    if (result.MalwareBazaar?.Status == AbuseChLookupStatus.Unavailable)
                    {
                        errors.Add(result.MalwareBazaar.Error ?? "MalwareBazaar 暂时不可用。");
                    }

                    summary = "abuse.ch " + string.Join("；", errors) + "（未知不等于安全）。";

                    // 只记录状态/异常文本，不记录哈希或路径，避免把“文件与网络”关联落盘。
                    LocalLog.Warning("abuse.ch 查询不可用：" + string.Join("；", errors));
                }

                var remote = new RemoteReputation(
                    verdict,
                    summary,
                    result.Yaraify?.Summary,
                    result.MalwareBazaar?.Summary);

                _remoteResults[hash] = remote;
                _remoteQueued.Remove(hash);

                foreach (var item in _scannedConnections.Where(item =>
                             string.Equals(item.Sha256, hash, StringComparison.OrdinalIgnoreCase)))
                {
                    ApplyRemote(item, remote);
                }

                RebindRemoteRowsThrottled();
            }
        }
        catch (Exception ex)
        {
            LocalLog.Warning("abuse.ch 自动查询队列异常结束。", ex);
        }
        finally
        {
            _remoteQueueRunning = false;

            if (!IsDisposed && !Disposing && _remoteQueryQueue.Count > 0)
            {
                StartRemoteQueueWorker();
            }
        }
    }

    private void FailRemote(string hash, string error)
    {
        _remoteQueued.Remove(hash);

        foreach (var item in _scannedConnections.Where(item =>
                     string.Equals(item.Sha256, hash, StringComparison.OrdinalIgnoreCase)))
        {
            item.IsReputationChecking = false;
            item.ReputationError = error;
            item.RemoteVerdict = FileReputationVerdict.Unknown;
            item.RemoteSummary = error;
        }

        RebindRemoteRowsThrottled();
    }

    private void RebindRemoteRowsThrottled()
    {
        if (IsDisposed || Disposing)
        {
            return;
        }

        var now = DateTime.UtcNow;

        if ((now - _remoteQueueLastRebindUtc).TotalMilliseconds >= 250)
        {
            _remoteQueueLastRebindUtc = now;
            RebindGrid(CaptureSelection());
        }
    }

    /// <summary>扫描出新列表后，先把缓存里的信誉结论贴上；没缓存的标成“正在查询”。</summary>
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
                item.RemoteVerdict = null;
                item.RemoteSummary = null;
                item.RemoteYaraify = null;
                item.RemoteMalwareBazaar = null;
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
        _reputationRetryPending = false;

        try
        {
            EnsureHashReputationStore();

            if (_hashReputationStore is null)
            {
                // 本地库加载失败时不联网、也不要把行永远停在「正在查询」。
                foreach (var item in _scannedConnections)
                {
                    item.IsReputationChecking = false;
                }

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
                QueueReputationsForVisibleConnections();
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

            if (QueueReputationsForVisibleConnections())
            {
                RebindGrid(CaptureSelection());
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

            // 6.4.3：路径回填发生在本轮检查进行中时，结束后再补一轮。
            if (_reputationRetryPending && !IsDisposed && !Disposing)
            {
                _reputationRetryPending = false;
                _ = CheckReputationsAsync();
            }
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

    private IReputationCache GetReputationCache()
    {
        if (_reputationCacheStore is not null)
        {
            return _reputationCacheStore;
        }

        var sqlite = new SqliteReputationCache();
        _reputationCacheStore = sqlite.IsAvailable ? sqlite : new MemoryReputationCache();
        _reputationRateLimiter ??= new RequestRateLimiter(maxRequests: 10);
        return _reputationCacheStore;
    }

    private void OpenFileReputationDialog(TcpConnectionItem item)
    {
        EnsureHashReputationStore();

        var cache = GetReputationCache();

        _vtQueryService ??= new VirusTotalQueryService(cache: cache);
        var abuseChService = EnsureAbuseChQueryService();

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
            abuseChService,
            abuseChKey,
            usingBuiltInAbuseChKey,
            firstSeen,
            GetAutoReputationSnapshot);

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
        _abuseChKeyCacheValid = false;

        if (!_settings.FileReputationEnabled || !RemoteQueryEnabled)
        {
            // 关闭自动查询时，立刻停止尚未开始的任务；已查到的结果保留显示。
            _remoteQueryQueue.Clear();
            _remoteQueued.Clear();
        }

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
