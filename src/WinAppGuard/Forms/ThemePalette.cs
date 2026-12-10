namespace WinAppGuard.Forms;

/// <summary>
/// 6.6.0：WinForms 深色模式的少量自定义颜色。
/// 标准控件交给 Application.SetColorMode；这里只处理自绘和硬编码颜色。
/// </summary>
internal static class ThemePalette
{
    private static bool _isDark;

    internal static bool IsDark => _isDark;

    internal static void SetDarkMode(bool enabled) => _isDark = enabled;

    internal static Color SignatureProblemRow => IsDark
        ? Color.FromArgb(90, 38, 38)
        : Color.FromArgb(255, 212, 212);

    internal static Color UnsignedRow => IsDark
        ? Color.FromArgb(78, 64, 30)
        : Color.FromArgb(255, 240, 184);

    internal static Color BlockedRow => IsDark
        ? Color.FromArgb(35, 55, 82)
        : Color.FromArgb(221, 234, 251);

    internal static Color MaliciousReputationRow => IsDark
        ? Color.FromArgb(120, 36, 36)
        : Color.FromArgb(255, 128, 128);

    internal static Color LowConfidenceReputationRow => IsDark
        ? Color.FromArgb(88, 70, 28)
        : Color.FromArgb(255, 236, 179);

    internal static Color GridAlternatingRow => IsDark
        ? Color.FromArgb(48, 48, 48)
        : Color.FromArgb(245, 247, 250);

    internal static Color ChartInbound => IsDark
        ? Color.FromArgb(96, 165, 250)
        : Color.FromArgb(31, 119, 180);

    internal static Color ChartOutbound => IsDark
        ? Color.FromArgb(251, 146, 60)
        : Color.FromArgb(217, 119, 24);

    internal static Color ChartGrid => IsDark
        ? Color.FromArgb(70, 70, 70)
        : Color.FromArgb(230, 230, 230);

    internal static Color ChartBackground => IsDark
        ? Color.FromArgb(32, 32, 32)
        : SystemColors.Window;

    internal static Color Link => IsDark
        ? Color.FromArgb(110, 190, 255)
        : Color.FromArgb(0, 100, 160);

    internal static Color LinkVisited => IsDark
        ? Color.FromArgb(160, 150, 255)
        : Color.FromArgb(0, 70, 120);

    internal static Color Warning => IsDark
        ? Color.FromArgb(255, 184, 90)
        : Color.FromArgb(191, 87, 0);

    internal static Color Danger => IsDark
        ? Color.FromArgb(255, 120, 120)
        : Color.FromArgb(180, 30, 30);

    internal static Color Success => IsDark
        ? Color.FromArgb(110, 220, 130)
        : Color.FromArgb(0, 120, 0);

    internal static Color PageBackground => IsDark
        ? Color.FromArgb(32, 32, 32)
        : SystemColors.Control;

    internal static void Apply(Control root)
    {
        if (!IsDark)
        {
            return;
        }

        ApplyRecursive(root);
    }

    private static void ApplyRecursive(Control control)
    {
        switch (control)
        {
            case DataGridView grid:
                grid.BorderStyle = BorderStyle.None;
                grid.BackgroundColor = PageBackground;
                break;

            case TabControl tabs:
                tabs.BackColor = PageBackground;
                break;

            case TabPage page:
                page.UseVisualStyleBackColor = false;
                page.BackColor = PageBackground;
                break;

            case SplitContainer split:
                split.BorderStyle = BorderStyle.None;
                split.BackColor = PageBackground;
                split.Panel1.BackColor = PageBackground;
                split.Panel2.BackColor = PageBackground;
                break;

            case Panel panel:
                panel.BorderStyle = BorderStyle.None;
                panel.BackColor = PageBackground;
                break;

            case GroupBox group:
                group.BackColor = PageBackground;
                group.Paint += PaintGroupBorder;
                break;
        }

        foreach (Control child in control.Controls)
        {
            ApplyRecursive(child);
        }
    }

    private static void PaintGroupBorder(object? sender, PaintEventArgs e)
    {
        if (sender is not GroupBox group)
        {
            return;
        }

        using var pen = new Pen(PageBackground, 2);
        e.Graphics.DrawRectangle(
            pen,
            0,
            0,
            Math.Max(0, group.Width - 1),
            Math.Max(0, group.Height - 1));
    }
}
