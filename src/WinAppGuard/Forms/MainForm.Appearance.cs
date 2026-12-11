using WinAppGuard.Core;
using WinAppGuard.Localization;

namespace WinAppGuard.Forms;

/// <summary>6.6.0：设置页的外观分组。</summary>
public sealed partial class MainForm
{
    private GroupBox _appearancePanel = null!;
    private CheckBox _darkModeCheckBox = null!;

    private void InitializeAppearanceSettings()
    {
        // 6.6.1：InitializeComponent 里的设计器坐标已经按 DPI/字体缩放过了，
        // 构造函数里再写死像素不会跟着缩放 —— 在高 DPI 下「外观」分组会压住
        // 「开机自启」，后面的分区也会互相重叠。这里从已经缩放的现有面板高度
        // 反推出缩放比，新增控件和间距都按同一比例放大。
        var scale = _autostartPanel.Height / 248f;

        if (float.IsNaN(scale) || scale <= 0)
        {
            scale = 1f;
        }

        int S(int logical) => (int)Math.Round(logical * scale);

        _appearancePanel = new GroupBox
        {
            Anchor = AnchorStyles.Top | AnchorStyles.Left,
            Name = "_appearancePanel",
            Size = new Size(S(1060), S(76)),
            TabIndex = 4,
            Text = Localizer.T("外观"),
        };

        _darkModeCheckBox = new CheckBox
        {
            AutoSize = true,
            Checked = _settings.DarkModeEnabled,
            Location = new Point(S(16), S(30)),
            Name = "_darkModeCheckBox",
            TabIndex = 0,
            Text = Localizer.T("深色模式（重启后生效；Windows 11 原生深色）"),
            UseVisualStyleBackColor = true,
        };
        _darkModeCheckBox.CheckedChanged += OnDarkModeChanged;

        _appearancePanel.Controls.Add(_darkModeCheckBox);

        // 分组高度跟着复选框实际高度走，避免高 DPI 或大字号时文字贴边。
        _appearancePanel.Height = S(30) + _darkModeCheckBox.PreferredSize.Height + S(14);

        // 设置页用绝对坐标堆叠。只从现有控件的 Bottom 往下排，
        // 不再写死 Y 坐标，这样 100% / 125% / 150% 缩放都不会重叠。
        var gap = S(10);
        var left = _autostartPanel.Left;

        _appearancePanel.Location = new Point(left, _autostartPanel.Bottom + gap);

        _privacyPanel.Location = new Point(left, _appearancePanel.Bottom + gap);
        _strictModePanel.Location = new Point(left, _privacyPanel.Bottom + gap);
        _toggleTaskXmlButton.Location = new Point(left, _strictModePanel.Bottom + gap);
        _taskXmlPanel.Location = new Point(left, _toggleTaskXmlButton.Bottom + S(6));

        _tabSettings.Controls.Add(_appearancePanel);
        _tabSettings.Controls.SetChildIndex(_appearancePanel, 0);
    }

    private void OnDarkModeChanged(object? sender, EventArgs e)
    {
        if (_loadingSettings)
        {
            return;
        }

        _settings.DarkModeEnabled = _darkModeCheckBox.Checked;
        _settings.Save();

        var prompt = Localizer.IsEnglish
            ? "Dark mode will take effect after WinAppGuard restarts.\n\nRestart now?"
            : "深色模式将在重启 WinAppGuard 后生效。\n\n现在重启吗？";

        if (UiMessageBox.Show(
                prompt,
                AppConstants.AppName,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question) == DialogResult.Yes)
        {
            RestartForLanguage();
        }
    }
}
