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
        _appearancePanel = new GroupBox
        {
            Anchor = AnchorStyles.Top | AnchorStyles.Left,
            Location = new Point(6, 264),
            Name = "_appearancePanel",
            Size = new Size(1060, 72),
            TabIndex = 4,
            Text = Localizer.T("外观"),
        };

        _darkModeCheckBox = new CheckBox
        {
            AutoSize = true,
            Checked = _settings.DarkModeEnabled,
            Location = new Point(16, 28),
            Name = "_darkModeCheckBox",
            TabIndex = 0,
            Text = Localizer.T("深色模式（重启后生效；Windows 11 原生深色）"),
            UseVisualStyleBackColor = true,
        };
        _darkModeCheckBox.CheckedChanged += OnDarkModeChanged;

        _appearancePanel.Controls.Add(_darkModeCheckBox);

        // 外观分组插在「开机自启」和「数据与隐私」之间，后面的分组整体下移。
        _privacyPanel.Location = new Point(6, 344);
        _strictModePanel.Location = new Point(6, 632);
        _toggleTaskXmlButton.Location = new Point(6, 874);
        _taskXmlPanel.Location = new Point(6, 908);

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
