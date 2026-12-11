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

            case CheckBox checkBox:
                checkBox.BackColor = PageBackground;

                // 只改「没指定过颜色」的复选框；带语义色的（例如高风险红色）
                // 是刻意设的，覆盖掉会让警示消失。
                if (checkBox.ForeColor == SystemColors.ControlText)
                {
                    checkBox.ForeColor = Color.WhiteSmoke;
                }

                // WinForms 在禁用状态会用系统禁用色画文字，深色背景上几乎是黑的；
                // 无论 Standard 还是 Flat 都一样。所以这里在原生绘制之后把文字区重画一遍。
                checkBox.Paint += PaintDisabledCheckBoxText;
                break;

            case RadioButton radio:
                radio.BackColor = PageBackground;

                if (radio.ForeColor == SystemColors.ControlText)
                {
                    radio.ForeColor = Color.WhiteSmoke;
                }

                break;
        }

        foreach (Control child in control.Controls)
        {
            ApplyRecursive(child);
        }
    }

    /// <summary>
    /// 深色模式下重新绘制「禁用状态」复选框的文字。
    ///
    /// 用户反馈「新程序提醒页的黑色字还是看不见」：模式关闭时两个复选框被禁用，
    /// WinForms 用系统禁用色画文字，在深色背景上几乎和背景同色；
    /// 实测 Standard / Flat / System 三种样式都一样，且 ForeColor 不生效。
    /// 原生绘制之后用控件自己的 ForeColor 重写文字区，既保留禁用语义又能看清。
    /// </summary>
    private static void PaintDisabledCheckBoxText(object? sender, PaintEventArgs e)
    {
        if (sender is not CheckBox checkBox || checkBox.Enabled || !IsDark)
        {
            return;
        }

        // 文字区从「控件右边缘 - 实测文字宽度 - 右侧留白」开始算。
        // 不用固定像素：100% / 125% / 150% 下字体与复选框方块的比例不同，固定值会切字或压住方块。
        const TextFormatFlags measureFlags =
            TextFormatFlags.NoPadding | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;

        var textSize = TextRenderer.MeasureText(
            checkBox.Text,
            checkBox.Font,
            new Size(int.MaxValue, int.MaxValue),
            measureFlags);

        var textLeft = checkBox.Width - textSize.Width - 2;

        // 极窄 / 文字被裁掉的控件分不清方块和文字，交回原生绘制，避免把方块擦掉。
        if (textLeft < 12)
        {
            return;
        }

        // 多清 4px，把原生绘制的深色文字起点也盖住；这个位置仍在复选框方块右侧。
        var clearLeft = Math.Max(0, textLeft - 4);
        var backgroundBounds = new Rectangle(
            clearLeft,
            0,
            checkBox.Width - clearLeft,
            checkBox.Height);

        using var background = new SolidBrush(checkBox.BackColor);
        e.Graphics.FillRectangle(background, backgroundBounds);

        var textBounds = new Rectangle(
            textLeft,
            0,
            checkBox.Width - textLeft,
            checkBox.Height);

        TextRenderer.DrawText(
            e.Graphics,
            checkBox.Text,
            checkBox.Font,
            textBounds,
            checkBox.ForeColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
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
