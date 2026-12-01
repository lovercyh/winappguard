using WinAppGuard.Core;
using WinAppGuard.Diagnostics.Reputation;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>6.3：文件信誉设置（本地哈希 + 可选 VirusTotal key）。</summary>
internal sealed class FileReputationSettingsForm : Form
{
    private const string EicarSha256 =
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private readonly AppSettings _settings;
    private readonly SecretKeyStore _keyStore;
    private readonly SecretKeyStore _abuseChKeyStore;
    private readonly string? _builtInAbuseChKey;
    private readonly CheckBox _localCheck;
    private readonly CheckBox _virusTotalCheck;
    private readonly CheckBox _yaraifyCheck;
    private readonly CheckBox _malwareBazaarCheck;
    private readonly TextBox _keyBox;
    private readonly TextBox _abuseChKeyBox;
    private readonly Label _statusLabel;
    private readonly Label _abuseChStatusLabel;
    private readonly Button _testButton;
    private readonly Button _clearButton;
    private readonly Button _testAbuseChButton;
    private readonly Button _clearAbuseChButton;

    public FileReputationSettingsForm(
        AppSettings settings,
        SecretKeyStore keyStore,
        SecretKeyStore abuseChKeyStore,
        string? builtInAbuseChKey)
    {
        _settings = settings;
        _keyStore = keyStore;
        _abuseChKeyStore = abuseChKeyStore;
        _builtInAbuseChKey = builtInAbuseChKey;

        Text = Localizer.T("文件信誉设置");
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ShowInTaskbar = false;
        ClientSize = new Size(680, 760);
        AutoScroll = true;
        Font = SystemFonts.MessageBoxFont;

        var table = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            ColumnCount = 1,
            Padding = new Padding(16),
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
        };

        var intro = new Label
        {
            Text = Localizer.T(
                "本地哈希库完全离线，只读文件、不联网。\n" +
                "VirusTotal 查询只发送 SHA256，不上传文件；默认关闭，必须使用你自己的 API key。"),
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            Margin = new Padding(0, 0, 0, 12),
        };
        table.Controls.Add(intro);

        _localCheck = new CheckBox
        {
            Text = Localizer.T("启用本地哈希信誉（离线，只读文件）"),
            Checked = settings.FileReputationEnabled,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        table.Controls.Add(_localCheck);

        _virusTotalCheck = new CheckBox
        {
            Text = Localizer.T("启用 VirusTotal API 查询（只发 SHA256，不上传文件）"),
            Checked = settings.VirusTotalEnabled,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        _virusTotalCheck.CheckedChanged += (_, _) => UpdateEnabledState();
        table.Controls.Add(_virusTotalCheck);

        var keyRow = new TableLayoutPanel
        {
            ColumnCount = 2,
            AutoSize = true,
            Dock = DockStyle.Top,
            Margin = new Padding(0, 0, 0, 8),
        };
        keyRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110));
        keyRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        keyRow.Controls.Add(new Label
        {
            Text = Localizer.T("API key"),
            AutoSize = true,
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(0, 6, 8, 0),
        }, 0, 0);

        _keyBox = new TextBox
        {
            UseSystemPasswordChar = true,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 3, 0, 3),
        };
        keyRow.Controls.Add(_keyBox, 1, 0);
        table.Controls.Add(keyRow);

        var buttons = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.LeftToRight,
            AutoSize = true,
            WrapContents = false,
            Margin = new Padding(0, 0, 0, 8),
        };

        _testButton = new Button
        {
            Text = Localizer.T("测试 key"),
            AutoSize = true,
            MinimumSize = new Size(90, 28),
        };
        _testButton.Click += OnTestKeyClick;

        _clearButton = new Button
        {
            Text = Localizer.T("清除 key"),
            AutoSize = true,
            MinimumSize = new Size(90, 28),
        };
        _clearButton.Click += OnClearKeyClick;

        buttons.Controls.Add(_testButton);
        buttons.Controls.Add(_clearButton);
        table.Controls.Add(buttons);

        _statusLabel = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(0, 0, 0, 8),
        };
        table.Controls.Add(_statusLabel);

        var notes = new Label
        {
            Text = Localizer.T(
                "VirusTotal 查询限流：10 请求/分钟、500 请求/天；VT 官方公共 API 配额可能更低，遇到 429 会暂停并提示。\n" +
                "不得用于商业产品或作为杀毒软件替代品；WinAppGuard 不会内置或共用 API key；key 使用当前 Windows 用户的 DPAPI 加密保存。"),
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            ForeColor = SystemColors.GrayText,
        };
        table.Controls.Add(notes);

        var abuseHeader = new Label
        {
            Text = Localizer.T("abuse.ch（YARAify / MalwareBazaar）"),
            AutoSize = true,
            Font = new Font(Font, FontStyle.Bold),
            Margin = new Padding(0, 12, 0, 8),
        };
        table.Controls.Add(abuseHeader);

        _yaraifyCheck = new CheckBox
        {
            Text = Localizer.T("启用 YARAify 哈希查询（YARA / ClamAV，只发 SHA256）"),
            Checked = settings.YaraifyEnabled,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        _yaraifyCheck.CheckedChanged += (_, _) => UpdateEnabledState();
        table.Controls.Add(_yaraifyCheck);

        _malwareBazaarCheck = new CheckBox
        {
            Text = Localizer.T("启用 MalwareBazaar 哈希查询（样本元数据，只发 SHA256）"),
            Checked = settings.MalwareBazaarEnabled,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 8),
        };
        _malwareBazaarCheck.CheckedChanged += (_, _) => UpdateEnabledState();
        table.Controls.Add(_malwareBazaarCheck);

        var abuseKeyRow = new TableLayoutPanel
        {
            ColumnCount = 2,
            AutoSize = true,
            Dock = DockStyle.Top,
            Margin = new Padding(0, 0, 0, 8),
        };
        abuseKeyRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110));
        abuseKeyRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        abuseKeyRow.Controls.Add(new Label
        {
            Text = Localizer.T("Auth-Key"),
            AutoSize = true,
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(0, 6, 8, 0),
        }, 0, 0);

        _abuseChKeyBox = new TextBox
        {
            UseSystemPasswordChar = true,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 3, 0, 3),
        };
        abuseKeyRow.Controls.Add(_abuseChKeyBox, 1, 0);
        table.Controls.Add(abuseKeyRow);

        var abuseButtons = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.LeftToRight,
            AutoSize = true,
            WrapContents = false,
            Margin = new Padding(0, 0, 0, 8),
        };

        _testAbuseChButton = new Button
        {
            Text = Localizer.T("测试 abuse.ch key"),
            AutoSize = true,
            MinimumSize = new Size(120, 28),
        };
        _testAbuseChButton.Click += OnTestAbuseChKeyClick;

        _clearAbuseChButton = new Button
        {
            Text = Localizer.T("清除 abuse.ch key"),
            AutoSize = true,
            MinimumSize = new Size(120, 28),
        };
        _clearAbuseChButton.Click += OnClearAbuseChKeyClick;

        abuseButtons.Controls.Add(_testAbuseChButton);
        abuseButtons.Controls.Add(_clearAbuseChButton);
        table.Controls.Add(abuseButtons);

        _abuseChStatusLabel = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            ForeColor = SystemColors.GrayText,
            Margin = new Padding(0, 0, 0, 8),
        };
        table.Controls.Add(_abuseChStatusLabel);

        var abuseNotes = new Label
        {
            Text = Localizer.T(
                "abuse.ch 社区 API 按 fair use 使用：没有固定配额，但高频请求可能被限制。\n" +
                "只发送 SHA256，不上传文件；默认只自动查询「联网连接」页当前可见、本地库未命中的 exe，最多 10 次/分钟。\n" +
                "Auth-Key 使用当前 Windows 用户的 DPAPI 加密保存；如果构建内置了 key，用户自己的 key 会覆盖它；内置 key 可以从二进制中提取，建议自备 key。"),
            AutoSize = true,
            MaximumSize = new Size(590, 0),
            ForeColor = SystemColors.GrayText,
        };
        table.Controls.Add(abuseNotes);

        Controls.Add(table);

        var bottom = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            FlowDirection = FlowDirection.RightToLeft,
            Height = 46,
            Padding = new Padding(8),
            WrapContents = false,
        };

        var saveButton = new Button
        {
            Text = Localizer.T("保存"),
            AutoSize = true,
            MinimumSize = new Size(84, 28),
        };
        saveButton.Click += OnSaveClick;

        var cancelButton = new Button
        {
            Text = Localizer.T("取消"),
            AutoSize = true,
            MinimumSize = new Size(84, 28),
        };
        cancelButton.Click += (_, _) =>
        {
            DialogResult = DialogResult.Cancel;
            Close();
        };

        bottom.Controls.Add(saveButton);
        bottom.Controls.Add(cancelButton);
        Controls.Add(bottom);

        var existing = _keyStore.Load();
        if (!string.IsNullOrEmpty(existing))
        {
            _keyBox.Text = existing;
        }

        var abuseExisting = _abuseChKeyStore.Load();
        if (!string.IsNullOrEmpty(abuseExisting))
        {
            _abuseChKeyBox.Text = abuseExisting;
            _abuseChStatusLabel.Text = Localizer.T("当前使用你自己保存的 Auth-Key。");
        }
        else if (!string.IsNullOrWhiteSpace(_builtInAbuseChKey))
        {
            _abuseChKeyBox.PlaceholderText = Localizer.T("使用内置 key（可留空）");
            _abuseChStatusLabel.Text = Localizer.T("当前使用构建内置的 Auth-Key；可填入自己的 key 覆盖。");
        }
        else
        {
            _abuseChStatusLabel.Text = Localizer.T("未配置 abuse.ch Auth-Key。");
        }

        UpdateEnabledState();
    }

    private void UpdateEnabledState()
    {
        var enabled = _virusTotalCheck.Checked;
        _keyBox.Enabled = enabled;
        _testButton.Enabled = enabled;
        _clearButton.Enabled = enabled;

        var abuseEnabled = _yaraifyCheck.Checked || _malwareBazaarCheck.Checked;
        _abuseChKeyBox.Enabled = abuseEnabled;
        _testAbuseChButton.Enabled = abuseEnabled;
        _clearAbuseChButton.Enabled = abuseEnabled && _abuseChKeyStore.HasKey;
    }

    private async void OnTestKeyClick(object? sender, EventArgs e)
    {
        var key = _keyBox.Text.Trim();

        if (key.Length == 0)
        {
            _statusLabel.Text = Localizer.T("请先填入 API key。");
            return;
        }

        _testButton.Enabled = false;
        _statusLabel.Text = Localizer.T("测试中…");

        try
        {
            using var client = new VirusTotalClient();
            var result = await client.LookupAsync(EicarSha256, key);

            if (IsDisposed || Disposing)
            {
                return;
            }

            _statusLabel.Text = result.Status switch
            {
                VirusTotalLookupStatus.InvalidKey => Localizer.T("key 无效或无权限。"),
                VirusTotalLookupStatus.Ok or VirusTotalLookupStatus.NoRecord =>
                    Localizer.T("key 可用。"),
                VirusTotalLookupStatus.RateLimited =>
                    Localizer.T("key 可用，但当前配额已用尽。"),
                _ => Localizer.T("暂时无法验证 key（网络或服务不可用）。"),
            };
        }
        catch (Exception ex)
        {
            _statusLabel.Text = $"测试失败：{ex.GetType().Name}。";
        }
        finally
        {
            if (!IsDisposed && !Disposing)
            {
                _testButton.Enabled = _virusTotalCheck.Checked;
            }
        }
    }

    private void OnClearKeyClick(object? sender, EventArgs e)
    {
        _keyStore.Clear();
        _keyBox.Clear();
        _statusLabel.Text = Localizer.T("已清除本机保存的 API key。");
    }

    private async void OnTestAbuseChKeyClick(object? sender, EventArgs e)
    {
        var key = _abuseChKeyBox.Text.Trim();

        if (key.Length == 0)
        {
            key = _builtInAbuseChKey ?? string.Empty;
        }

        if (key.Length == 0)
        {
            _abuseChStatusLabel.Text = Localizer.T("请先填入 abuse.ch Auth-Key。");
            return;
        }

        _testAbuseChButton.Enabled = false;
        _abuseChStatusLabel.Text = Localizer.T("测试中…");

        try
        {
            using var client = new YaraifyClient();
            var result = await client.LookupAsync(EicarSha256, key);

            if (IsDisposed || Disposing)
            {
                return;
            }

            _abuseChStatusLabel.Text = result.Status switch
            {
                AbuseChLookupStatus.InvalidKey => Localizer.T("Auth-Key 无效或无权限。"),
                AbuseChLookupStatus.Ok or AbuseChLookupStatus.NoRecord =>
                    Localizer.T("Auth-Key 可用。"),
                AbuseChLookupStatus.RateLimited =>
                    Localizer.T("Auth-Key 可用，但当前请求被 fair-use 限制。"),
                _ => Localizer.T("暂时无法验证 Auth-Key（网络或服务不可用）。"),
            };
        }
        catch (Exception ex)
        {
            _abuseChStatusLabel.Text = $"测试失败：{ex.GetType().Name}。";
        }
        finally
        {
            if (!IsDisposed && !Disposing)
            {
                UpdateEnabledState();
            }
        }
    }

    private void OnClearAbuseChKeyClick(object? sender, EventArgs e)
    {
        _abuseChKeyStore.Clear();
        _abuseChKeyBox.Clear();
        _abuseChStatusLabel.Text = string.IsNullOrWhiteSpace(_builtInAbuseChKey)
            ? Localizer.T("已清除本机保存的 abuse.ch Auth-Key。")
            : Localizer.T("已清除个人 Auth-Key，继续使用内置 key。");
        UpdateEnabledState();
    }

    private void OnSaveClick(object? sender, EventArgs e)
    {
        var enabled = _virusTotalCheck.Checked;
        var key = _keyBox.Text.Trim();

        if (enabled && key.Length == 0)
        {
            UiMessageBox.Show(
                this,
                Localizer.T("启用 VirusTotal 查询前，请先填入你自己的 API key。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        var abuseEnabled = _yaraifyCheck.Checked || _malwareBazaarCheck.Checked;
        var abuseKey = _abuseChKeyBox.Text.Trim();

        if (abuseEnabled
            && abuseKey.Length == 0
            && string.IsNullOrWhiteSpace(_builtInAbuseChKey))
        {
            UiMessageBox.Show(
                this,
                Localizer.T("启用 YARAify / MalwareBazaar 前，请填入 abuse.ch Auth-Key。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        if (enabled && !_settings.VirusTotalNoticeShown)
        {
            UiMessageBox.Show(
                this,
                Localizer.T(
                    "VirusTotal 查询会把你选中的文件 SHA256 发送到 virustotal.com。\n\n" +
                    "不会上传文件，不会发送路径、进程名或用户名；只有你点击「查询 VirusTotal」时才会联网。\n\n" +
                    "本程序限流 10 请求/分钟、500 请求/天；VT 官方公共 API 配额可能更低，遇到 429 会暂停并提示。结果是参考信息，不能替代杀毒软件。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            _settings.VirusTotalNoticeShown = true;
        }

        if (abuseEnabled && !_settings.AbuseChNoticeShown)
        {
            UiMessageBox.Show(
                this,
                Localizer.T(
                    "abuse.ch 查询会把文件 SHA256 发送到 YARAify / MalwareBazaar。\n\n" +
                    "不会上传文件，不会发送路径、进程名或用户名。开启后，联网连接页当前可见、本地库未命中的 exe 会自动查询（最多 10 次/分钟），也可以在对话框里手动点击「查询 abuse.ch」。\n\n" +
                    "abuse.ch 社区 API 按 fair use 使用，没有固定配额；高频请求可能被限制。\n" +
                    "如果使用构建内置的 key，该 key 可以从二进制中提取，建议填入自己的 Auth-Key。"),
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            _settings.AbuseChNoticeShown = true;
        }

        try
        {
            if (key.Length > 0)
            {
                _keyStore.Save(key);
            }

            if (abuseKey.Length > 0)
            {
                _abuseChKeyStore.Save(abuseKey);
            }
        }
        catch (Exception ex)
        {
            UiMessageBox.Show(
                this,
                $"保存 API key 失败：{ex.GetType().Name}。",
                AppConstants.AppName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        _settings.FileReputationEnabled = _localCheck.Checked;
        _settings.VirusTotalEnabled = enabled;
        _settings.YaraifyEnabled = _yaraifyCheck.Checked;
        _settings.MalwareBazaarEnabled = _malwareBazaarCheck.Checked;
        _settings.Save();

        DialogResult = DialogResult.OK;
        Close();
    }
}
