using WinAppGuard.Core;
using WinAppGuard.Diagnostics.Reputation;
using WinAppGuard.Localization;
using WinAppGuard.Models;

namespace WinAppGuard.Forms;

/// <summary>6.4：联网连接页自动查询的当前状态快照（供文件信誉对话框轮询）。</summary>
internal sealed record AutoReputationSnapshot(
    bool Checking,
    FileReputationVerdict Verdict,
    YaraifySummary? Yaraify,
    MalwareBazaarSummary? MalwareBazaar);

/// <summary>
/// 6.3：文件信誉对话框。
///
/// 本地哈希完全离线；VirusTotal 只在用户点击按钮时查询，结果内联显示，
/// 不打开浏览器、不上传文件。
/// </summary>
internal sealed class FileReputationForm : Form
{
    private readonly TcpConnectionItem _item;
    private readonly HashReputationStore? _store;
    private readonly AppSettings _settings;
    private readonly SecretKeyStore _keyStore;
    private readonly VirusTotalQueryService _vtService;
    private readonly AbuseChQueryService _abuseChService;
    private readonly string? _abuseChKey;
    private readonly bool _usingBuiltInAbuseChKey;
    private readonly DateTime? _firstSeen;
    private readonly Func<string, AutoReputationSnapshot?>? _autoStatusProvider;

    private readonly Label _hashLabel;
    private readonly Label _metaLabel;
    private readonly Label _signatureLabel;
    private readonly Label _firstSeenLabel;
    private readonly Label _localLabel;
    private readonly Label _verdictLabel;
    private readonly Label _virusTotalLabel;
    private readonly Label _virusTotalDateLabel;
    private readonly Label _yaraifyLabel;
    private readonly Label _malwareBazaarLabel;
    private readonly Button _queryButton;
    private readonly Button _queryAbuseChButton;
    private readonly Button _copyLinkButton;
    private readonly System.Windows.Forms.Timer _autoRefresh;
    private bool _autoStatusApplied;

    private VirusTotalSummary? _virusTotal;
    private VirusTotalLookupStatus _virusTotalStatus = VirusTotalLookupStatus.Disabled;
    private YaraifySummary? _yaraify;
    private MalwareBazaarSummary? _malwareBazaar;

    public FileReputationForm(
        TcpConnectionItem item,
        HashReputationStore? store,
        AppSettings settings,
        SecretKeyStore keyStore,
        VirusTotalQueryService vtService,
        AbuseChQueryService abuseChService,
        string? abuseChKey,
        bool usingBuiltInAbuseChKey,
        DateTime? firstSeen,
        Func<string, AutoReputationSnapshot?>? autoStatusProvider = null)
    {
        _item = item;
        _store = store;
        _settings = settings;
        _keyStore = keyStore;
        _vtService = vtService;
        _abuseChService = abuseChService;
        _abuseChKey = abuseChKey;
        _usingBuiltInAbuseChKey = usingBuiltInAbuseChKey;
        _firstSeen = firstSeen;
        _autoStatusProvider = autoStatusProvider;

        _autoRefresh = new System.Windows.Forms.Timer { Interval = 750 };
        _autoRefresh.Tick += (_, _) => RefreshAutoStatus();

        Text = Localizer.T("文件信誉");
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        ClientSize = new Size(720, 620);
        Font = SystemFonts.MessageBoxFont;

        var table = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            Padding = new Padding(14),
            AutoSize = false,
        };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        AddRow(table, "程序", CreateWrappedLabel(item.ProcessPathText));
        _hashLabel = CreateWrappedLabel("—");
        _hashLabel.Font = new Font("Consolas", 8.5F);
        _hashLabel.MaximumSize = new Size(600, 0);
        AddRow(table, "SHA256", _hashLabel);
        _metaLabel = CreateWrappedLabel("—");
        AddRow(table, "大小 / 修改", _metaLabel);
        _signatureLabel = CreateWrappedLabel("—");
        AddRow(table, "数字签名", _signatureLabel);
        _firstSeenLabel = CreateWrappedLabel("—");
        AddRow(table, "首次出现", _firstSeenLabel);
        _localLabel = CreateWrappedLabel("—");
        AddRow(table, "本地情报", _localLabel);
        _verdictLabel = CreateWrappedLabel("—");
        _verdictLabel.Font = new Font(Font, FontStyle.Bold);
        AddRow(table, "结论", _verdictLabel);
        _virusTotalLabel = CreateWrappedLabel("—");
        AddRow(table, "VirusTotal", _virusTotalLabel);
        _virusTotalDateLabel = CreateWrappedLabel("—");
        AddRow(table, "VT 时间", _virusTotalDateLabel);
        _yaraifyLabel = CreateWrappedLabel("—");
        AddRow(table, "YARAify", _yaraifyLabel);
        _malwareBazaarLabel = CreateWrappedLabel("—");
        AddRow(table, "MalwareBazaar", _malwareBazaarLabel);

        var disclaimer = CreateWrappedLabel(
            Localizer.T("未知不等于安全；外部情报可能误报；签名有效也可能被滥用。本功能不是杀毒软件。"));
        disclaimer.ForeColor = SystemColors.GrayText;
        table.Controls.Add(new Label { Text = string.Empty, AutoSize = true }, 0, table.RowCount);
        table.Controls.Add(disclaimer, 1, table.RowCount);
        table.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        Controls.Add(table);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            FlowDirection = FlowDirection.RightToLeft,
            Height = 46,
            Padding = new Padding(8, 8, 8, 8),
            WrapContents = false,
        };

        var closeButton = new Button
        {
            Text = Localizer.T("关闭"),
            AutoSize = true,
            MinimumSize = new Size(84, 28),
        };
        closeButton.Click += (_, _) => Close();

        _copyLinkButton = new Button
        {
            Text = Localizer.T("复制 VT 链接"),
            AutoSize = true,
            MinimumSize = new Size(110, 28),
            Enabled = false,
        };
        _copyLinkButton.Click += OnCopyLinkClick;

        var copyHashButton = new Button
        {
            Text = Localizer.T("复制 SHA256"),
            AutoSize = true,
            MinimumSize = new Size(110, 28),
        };
        copyHashButton.Click += OnCopyHashClick;

        _queryButton = new Button
        {
            Text = Localizer.T("查询 VirusTotal"),
            AutoSize = true,
            MinimumSize = new Size(130, 28),
        };
        _queryButton.Click += OnQueryVirusTotalClick;

        _queryAbuseChButton = new Button
        {
            Text = Localizer.T("查询 abuse.ch"),
            AutoSize = true,
            MinimumSize = new Size(130, 28),
        };
        _queryAbuseChButton.Click += OnQueryAbuseChClick;

        buttons.Controls.Add(closeButton);
        buttons.Controls.Add(_copyLinkButton);
        buttons.Controls.Add(copyHashButton);
        buttons.Controls.Add(_queryButton);
        buttons.Controls.Add(_queryAbuseChButton);
        Controls.Add(buttons);

        Shown += async (_, _) =>
        {
            await LoadLocalAsync();

            if (!IsDisposed && !Disposing)
            {
                _autoRefresh.Start();
            }
        };
        FormClosed += (_, _) =>
        {
            _autoRefresh.Stop();
            _autoRefresh.Dispose();
        };
    }

    public string? Sha256 { get; private set; }

    public HashMatch? LocalMatch { get; private set; }

    public string? Error { get; private set; }

    private static Label CreateWrappedLabel(string text)
        => new()
        {
            Text = text,
            AutoSize = true,
            MaximumSize = new Size(560, 0),
            Margin = new Padding(0, 3, 0, 3),
        };

    private static void AddRow(TableLayoutPanel table, string label, Control value)
    {
        var row = table.RowCount++;
        table.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        table.Controls.Add(
            new Label
            {
                Text = label,
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Margin = new Padding(0, 3, 8, 3),
            },
            0,
            row);
        table.Controls.Add(value, 1, row);
    }

    private async Task LoadLocalAsync()
    {
        try
        {
            Sha256 = _item.Sha256;

            if (string.IsNullOrEmpty(Sha256))
            {
                _hashLabel.Text = Localizer.T("计算中…");
                _queryButton.Enabled = false;

                Sha256 = await Task.Run(() => FileHasher.ComputeSha256(_item.ProcessPath))
                    .WaitAsync(TimeSpan.FromSeconds(5));

                if (IsDisposed || Disposing)
                {
                    return;
                }
            }

            _hashLabel.Text = Sha256;

            if (_store is not null && _store.TryLookup(Sha256, out var match))
            {
                LocalMatch = match;
            }

            var info = new FileInfo(_item.ProcessPath);

            _metaLabel.Text = Localizer.IsEnglish
                ? $"{FormatSize(info.Length)}    {info.LastWriteTime:yyyy-MM-dd HH:mm:ss}"
                : $"{FormatSize(info.Length)}    {info.LastWriteTime:yyyy-MM-dd HH:mm:ss}";

            _signatureLabel.Text = string.IsNullOrEmpty(_item.Signature.Detail)
                ? _item.SignatureText
                : $"{_item.SignatureText}\n{_item.Signature.Detail}";

            _firstSeenLabel.Text = _firstSeen is { } firstSeen
                ? firstSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                : "—";

            UpdateLocalAndVerdict();

            _queryButton.Enabled = _settings.VirusTotalEnabled
                                   && _keyStore.HasKey
                                   && !string.IsNullOrEmpty(Sha256);
            _queryAbuseChButton.Enabled = (_settings.YaraifyEnabled || _settings.MalwareBazaarEnabled)
                                          && !string.IsNullOrWhiteSpace(_abuseChKey)
                                          && !string.IsNullOrEmpty(Sha256);
            _copyLinkButton.Enabled = !string.IsNullOrEmpty(Sha256);

            if (!_settings.VirusTotalEnabled)
            {
                _virusTotalLabel.Text = Localizer.T("未启用（可在「设置 → 数据与隐私 → 文件信誉」开启）");
            }
            else if (!_keyStore.HasKey)
            {
                _virusTotalLabel.Text = Localizer.T("未配置 VirusTotal API key。");
            }
            else
            {
                _virusTotalLabel.Text = Localizer.T("未查询（点击「查询 VirusTotal」）");
            }

            if (!_settings.YaraifyEnabled && !_settings.MalwareBazaarEnabled)
            {
                _yaraifyLabel.Text = Localizer.T("未启用（设置 → 文件信誉）");
                _malwareBazaarLabel.Text = Localizer.T("未启用（设置 → 文件信誉）");
            }
            else if (string.IsNullOrWhiteSpace(_abuseChKey))
            {
                _yaraifyLabel.Text = Localizer.T("未配置 abuse.ch Auth-Key。");
                _malwareBazaarLabel.Text = Localizer.T("未配置 abuse.ch Auth-Key。");
            }
            else
            {
                RefreshAutoStatus(force: true);
            }
        }
        catch (TimeoutException)
        {
            Error = "读取超时（5 秒）。";
            _hashLabel.Text = "—";
            _verdictLabel.Text = Error;
        }
        catch (Exception ex)
        {
            Error = $"无法读取文件：{ex.GetType().Name}。";
            _hashLabel.Text = "—";
            _verdictLabel.Text = Error;
        }
    }

    /// <summary>
    /// 6.4：把联网连接页自动查询的进度/结果带进对话框。
    /// 手动查询过的结果优先，不会被自动结果覆盖。
    /// </summary>
    private void RefreshAutoStatus(bool force = false)
    {
        if (IsDisposed || Disposing || _autoStatusApplied)
        {
            return;
        }

        if (!_settings.YaraifyEnabled && !_settings.MalwareBazaarEnabled)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(_abuseChKey))
        {
            return;
        }

        // 手动点过查询后，以手动结果为准。
        if (_yaraify is not null || _malwareBazaar is not null)
        {
            _autoStatusApplied = true;
            return;
        }

        AutoReputationSnapshot? auto = null;

        if (!string.IsNullOrEmpty(Sha256) && _autoStatusProvider is not null)
        {
            auto = _autoStatusProvider(Sha256);
        }

        // 兼容：结果可能已经贴在打开对话框时的那条连接对象上。
        if (auto is null && _item.RemoteVerdict is { } itemVerdict)
        {
            auto = new AutoReputationSnapshot(
                false,
                itemVerdict,
                _item.RemoteYaraify,
                _item.RemoteMalwareBazaar);
        }

        if (auto is null && _item.IsReputationChecking)
        {
            auto = new AutoReputationSnapshot(
                true,
                FileReputationVerdict.Unknown,
                null,
                null);
        }

        if (auto is null)
        {
            if (!force)
            {
                return;
            }

            var keyNote = _usingBuiltInAbuseChKey
                ? Localizer.T("（内置 key）")
                : string.Empty;

            _yaraifyLabel.Text = _settings.YaraifyEnabled
                ? Localizer.T("未查询（点击「查询 abuse.ch」）") + keyNote
                : Localizer.T("未启用");
            _malwareBazaarLabel.Text = _settings.MalwareBazaarEnabled
                ? Localizer.T("未查询（点击「查询 abuse.ch」）") + keyNote
                : Localizer.T("未启用");
            return;
        }

        if (auto.Checking)
        {
            if (_settings.YaraifyEnabled)
            {
                _yaraifyLabel.Text = Localizer.T("正在查询");
            }

            if (_settings.MalwareBazaarEnabled)
            {
                _malwareBazaarLabel.Text = Localizer.T("正在查询");
            }

            return;
        }

        _autoStatusApplied = true;
        _yaraify = auto.Yaraify;
        _malwareBazaar = auto.MalwareBazaar;

        if (_yaraify is not null)
        {
            ApplyYaraify(new YaraifyLookupResult(
                AbuseChLookupStatus.Ok, _yaraify, null));
        }
        else
        {
            _yaraifyLabel.Text = _settings.YaraifyEnabled
                ? Localizer.T("无记录。")
                : Localizer.T("未启用");
        }

        if (_malwareBazaar is not null)
        {
            ApplyMalwareBazaar(new MalwareBazaarLookupResult(
                AbuseChLookupStatus.Ok, _malwareBazaar, null));
        }
        else
        {
            _malwareBazaarLabel.Text = !_settings.MalwareBazaarEnabled
                ? Localizer.T("未启用")
                : _yaraify is not null
                    ? Localizer.T("未查询（YARAify 已有记录）")
                    : Localizer.T("无记录。");
        }

        UpdateLocalAndVerdict();
    }

    private void UpdateLocalAndVerdict()
    {
        if (LocalMatch is { } match)
        {
            var source = match.Source == "gen" ? "Gen Threat Labs" : "ThreatFox";

            _localLabel.Text = Localizer.IsEnglish
                ? $"{source} / {match.Family} / {match.ThreatType} / {match.Confidence}%"
                : $"{source} / {match.Family} / {match.ThreatType} / 置信度 {match.Confidence}%";
        }
        else
        {
            _localLabel.Text = Localizer.T("本地库没有记录（未知不等于安全）。");
        }

        var (verdict, summary) = FileReputationEvaluator.Evaluate(
            LocalMatch,
            _virusTotalStatus,
            _virusTotal,
            _yaraify,
            _malwareBazaar,
            fileReadable: string.IsNullOrEmpty(Error));

        _verdictLabel.Text = summary;
        _verdictLabel.ForeColor = verdict switch
        {
            FileReputationVerdict.KnownMalicious => ThemePalette.Danger,
            FileReputationVerdict.Suspicious => Color.DarkOrange,
            FileReputationVerdict.LowConfidence => Color.DarkGoldenrod,
            _ => SystemColors.ControlText,
        };
    }

    private async void OnQueryVirusTotalClick(object? sender, EventArgs e)
    {
        if (string.IsNullOrEmpty(Sha256))
        {
            return;
        }

        if (!_settings.VirusTotalEnabled)
        {
            UiMessageBox.Show(
                this,
                Localizer.T("请先在「设置 → 数据与隐私 → 文件信誉」启用 VirusTotal 查询。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        var key = _keyStore.Load();

        if (string.IsNullOrEmpty(key))
        {
            UiMessageBox.Show(
                this,
                Localizer.T("未配置 VirusTotal API key。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        _queryButton.Enabled = false;
        _virusTotalLabel.Text = Localizer.T("查询中…");

        try
        {
            var result = await _vtService.QueryAsync(Sha256, key);

            if (IsDisposed || Disposing)
            {
                return;
            }

            _virusTotalStatus = result.Status;

            if (result.Status == VirusTotalLookupStatus.Ok && result.Summary is { } summary)
            {
                _virusTotal = summary;
                _virusTotalLabel.Text = Localizer.IsEnglish
                    ? $"{summary.Malicious}/{summary.Total} engines flagged this file."
                    : $"{summary.Malicious}/{summary.Total} 个引擎报毒。";
                _virusTotalDateLabel.Text = Localizer.IsEnglish
                    ? $"First seen: {FormatDate(summary.FirstSubmissionUtc)}    Last analysis: {FormatDate(summary.LastAnalysisUtc)}"
                    : $"首次提交：{FormatDate(summary.FirstSubmissionUtc)}    最后分析：{FormatDate(summary.LastAnalysisUtc)}";
            }
            else
            {
                _virusTotal = null;
                _virusTotalLabel.Text = result.Error ?? Localizer.T("VirusTotal 查询失败。");
                _virusTotalDateLabel.Text = "—";

                if (result.Status == VirusTotalLookupStatus.RateLimited && result.RetryAfterUtc is { } retry)
                {
                    _virusTotalLabel.Text += " " + (Localizer.IsEnglish
                        ? $"Retry after {retry.ToLocalTime():HH:mm:ss}."
                        : $"请在 {retry.ToLocalTime():HH:mm:ss} 后重试。");
                }
            }

            UpdateLocalAndVerdict();
        }
        catch (Exception ex)
        {
            _virusTotalStatus = VirusTotalLookupStatus.Unavailable;
            _virusTotalLabel.Text = $"VirusTotal 查询失败：{ex.GetType().Name}。";
            UpdateLocalAndVerdict();
        }
        finally
        {
            if (!IsDisposed && !Disposing)
            {
                _queryButton.Enabled = _settings.VirusTotalEnabled
                                       && _keyStore.HasKey
                                       && !string.IsNullOrEmpty(Sha256);
            }
        }
    }

    private async void OnQueryAbuseChClick(object? sender, EventArgs e)
    {
        if (string.IsNullOrEmpty(Sha256))
        {
            return;
        }

        if (!_settings.YaraifyEnabled && !_settings.MalwareBazaarEnabled)
        {
            UiMessageBox.Show(
                this,
                Localizer.T("请先在「设置 → 数据与隐私 → 文件信誉」启用 YARAify 或 MalwareBazaar。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        if (string.IsNullOrWhiteSpace(_abuseChKey))
        {
            UiMessageBox.Show(
                this,
                Localizer.T("未配置 abuse.ch Auth-Key。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        _queryAbuseChButton.Enabled = false;
        _yaraifyLabel.Text = _settings.YaraifyEnabled
            ? Localizer.T("查询中…")
            : Localizer.T("未启用");
        _malwareBazaarLabel.Text = _settings.MalwareBazaarEnabled
            ? Localizer.T("查询中…")
            : Localizer.T("未启用");

        try
        {
            var result = await _abuseChService.QueryAsync(
                Sha256,
                _abuseChKey,
                _settings.YaraifyEnabled,
                _settings.MalwareBazaarEnabled);

            if (IsDisposed || Disposing)
            {
                return;
            }

            ApplyYaraify(result.Yaraify);
            ApplyMalwareBazaar(result.MalwareBazaar);
            UpdateLocalAndVerdict();
        }
        catch (Exception ex)
        {
            _yaraifyLabel.Text = $"YARAify 查询失败：{ex.GetType().Name}。";
            _malwareBazaarLabel.Text = $"MalwareBazaar 查询失败：{ex.GetType().Name}。";
            UpdateLocalAndVerdict();
        }
        finally
        {
            if (!IsDisposed && !Disposing)
            {
                _queryAbuseChButton.Enabled =
                    (_settings.YaraifyEnabled || _settings.MalwareBazaarEnabled)
                    && !string.IsNullOrWhiteSpace(_abuseChKey)
                    && !string.IsNullOrEmpty(Sha256);
            }
        }
    }

    private void ApplyYaraify(YaraifyLookupResult? result)
    {
        if (result is null)
        {
            _yaraify = null;
            _yaraifyLabel.Text = Localizer.T("未启用");
            return;
        }

        switch (result.Status)
        {
            case AbuseChLookupStatus.Ok when result.Summary is { } summary:
                _yaraify = summary;

                if (summary.YaraMatchCount == 0 && summary.ClamAvMatchCount == 0)
                {
                    _yaraifyLabel.Text = Localizer.T("有样本记录，无 YARA/ClamAV 命中。");
                }
                else
                {
                    var rules = summary.YaraRules.Count > 0
                        ? string.Join(", ", summary.YaraRules.Take(3))
                        : string.Empty;
                    var clamav = summary.ClamAvLabels.Count > 0
                        ? string.Join(", ", summary.ClamAvLabels.Take(3))
                        : string.Empty;

                    if (summary.ClamAvMatchCount == 0)
                    {
                        // 6.4.3：只有 YARA、没有 ClamAV。YARAify 里很多规则是
                        // 反调试/Go/TLS 回调/证书检测等通用启发式，正常文件也会命中，
                        // 不能直接当“报毒”展示。
                        _yaraifyLabel.Text = Localizer.IsEnglish
                            ? $"YARA {summary.YaraMatchCount}, no ClamAV hits. "
                              + "These may be generic heuristic rules and do not prove malware."
                              + (rules.Length > 0 ? $"\n{rules}" : string.Empty)
                            : $"YARA {summary.YaraMatchCount} 条，无 ClamAV 命中。"
                              + "这些可能是一般启发式规则，不等于恶意。"
                              + (rules.Length > 0 ? $"\n{rules}" : string.Empty);
                    }
                    else
                    {
                        _yaraifyLabel.Text = Localizer.IsEnglish
                            ? $"YARA {summary.YaraMatchCount} / ClamAV {summary.ClamAvMatchCount}"
                              + (rules.Length > 0 ? $"\n{rules}" : string.Empty)
                              + (clamav.Length > 0 ? $"\n{clamav}" : string.Empty)
                            : $"YARA {summary.YaraMatchCount} 条 / ClamAV {summary.ClamAvMatchCount} 条"
                              + (rules.Length > 0 ? $"\n{rules}" : string.Empty)
                              + (clamav.Length > 0 ? $"\n{clamav}" : string.Empty);
                    }
                }

                break;

            case AbuseChLookupStatus.NoRecord:
                _yaraify = null;
                _yaraifyLabel.Text = Localizer.T("无记录。");
                break;

            case AbuseChLookupStatus.NotConfigured:
                _yaraify = null;
                _yaraifyLabel.Text = Localizer.T("未配置 abuse.ch Auth-Key。");
                break;

            case AbuseChLookupStatus.InvalidKey:
                _yaraify = null;
                _yaraifyLabel.Text = Localizer.T("Auth-Key 无效。");
                break;

            case AbuseChLookupStatus.RateLimited:
                _yaraify = null;
                _yaraifyLabel.Text = Localizer.T("请求过快或超出 fair-use 限制。");
                break;

            case AbuseChLookupStatus.Disabled:
                _yaraify = null;
                _yaraifyLabel.Text = Localizer.T("未启用");
                break;

            default:
                _yaraify = null;
                _yaraifyLabel.Text = result.Error ?? Localizer.T("YARAify 暂时不可用。");
                break;
        }
    }

    private void ApplyMalwareBazaar(MalwareBazaarLookupResult? result)
    {
        if (result is null)
        {
            _malwareBazaar = null;
            _malwareBazaarLabel.Text = Localizer.T("未启用");
            return;
        }

        switch (result.Status)
        {
            case AbuseChLookupStatus.Ok when result.Summary is { } summary:
                _malwareBazaar = summary;

                var signature = string.IsNullOrWhiteSpace(summary.Signature)
                    ? Localizer.T("已知样本")
                    : summary.Signature;
                var tags = summary.Tags.Count > 0
                    ? " | " + string.Join(", ", summary.Tags.Take(5))
                    : string.Empty;

                _malwareBazaarLabel.Text = signature + tags;

                if (summary.FirstSeenUtc is { } firstSeen)
                {
                    _malwareBazaarLabel.Text += Localizer.IsEnglish
                        ? $"\nFirst seen: {FormatDate(firstSeen)}"
                        : $"\n首次出现：{FormatDate(firstSeen)}";
                }

                break;

            case AbuseChLookupStatus.NoRecord:
                _malwareBazaar = null;
                _malwareBazaarLabel.Text = Localizer.T("无记录。");
                break;

            case AbuseChLookupStatus.NotConfigured:
                _malwareBazaar = null;
                _malwareBazaarLabel.Text = Localizer.T("未配置 abuse.ch Auth-Key。");
                break;

            case AbuseChLookupStatus.InvalidKey:
                _malwareBazaar = null;
                _malwareBazaarLabel.Text = Localizer.T("Auth-Key 无效。");
                break;

            case AbuseChLookupStatus.RateLimited:
                _malwareBazaar = null;
                _malwareBazaarLabel.Text = Localizer.T("请求过快或超出 fair-use 限制。");
                break;

            case AbuseChLookupStatus.Disabled:
                _malwareBazaar = null;
                _malwareBazaarLabel.Text = Localizer.T("未启用");
                break;

            default:
                _malwareBazaar = null;
                _malwareBazaarLabel.Text = result.Error ?? Localizer.T("MalwareBazaar 暂时不可用。");
                break;
        }
    }

    private void OnCopyHashClick(object? sender, EventArgs e)
    {
        if (!string.IsNullOrEmpty(Sha256))
        {
            CopyToClipboard(Sha256);
        }
    }

    private void OnCopyLinkClick(object? sender, EventArgs e)
    {
        if (string.IsNullOrEmpty(Sha256))
        {
            return;
        }

        var link = _virusTotal?.Permalink
                   ?? $"https://www.virustotal.com/gui/file/{Sha256}";
        CopyToClipboard(link);
    }

    private void CopyToClipboard(string text)
    {
        try
        {
            Clipboard.SetText(text);
        }
        catch (Exception ex)
        {
            UiMessageBox.Show(
                this,
                $"复制失败：{ex.GetType().Name}。",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }
    }

    private static string FormatSize(long bytes)
    {
        string[] units = { "B", "KB", "MB", "GB" };
        var value = (double)bytes;
        var unit = 0;

        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return unit == 0 ? $"{bytes} B" : $"{value:0.#} {units[unit]}";
    }

    private static string FormatDate(DateTime? value)
        => value is { } date ? date.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "—";
}
