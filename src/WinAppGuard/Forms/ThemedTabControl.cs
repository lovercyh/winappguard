namespace WinAppGuard.Forms;

/// <summary>
/// 6.6.0：深色模式下自绘 TabControl，避免原生白色内容边框。
/// 标题栏和内容边框都由本类绘制，TabPage 子控件仍由 WinForms 管理。
/// </summary>
internal sealed class ThemedTabControl : TabControl
{
    public ThemedTabControl()
    {
        SetStyle(
            ControlStyles.UserPaint
            | ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.ResizeRedraw,
            true);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var dark = ThemePalette.IsDark;
        var background = dark ? ThemePalette.PageBackground : SystemColors.Control;
        e.Graphics.Clear(background);

        if (TabCount == 0)
        {
            return;
        }

        for (var index = 0; index < TabCount; index++)
        {
            var bounds = GetTabRect(index);

            if (bounds.Width <= 0 || bounds.Height <= 0)
            {
                continue;
            }

            var selected = index == SelectedIndex;
            var fill = dark
                ? selected ? Color.FromArgb(52, 52, 52) : Color.FromArgb(38, 38, 38)
                : selected ? SystemColors.Window : SystemColors.Control;
            var text = dark
                ? selected ? Color.White : Color.Gainsboro
                : SystemColors.ControlText;

            using var brush = new SolidBrush(fill);
            e.Graphics.FillRectangle(brush, bounds);

            TextRenderer.DrawText(
                e.Graphics,
                TabPages[index].Text,
                Font,
                bounds,
                text,
                TextFormatFlags.HorizontalCenter
                | TextFormatFlags.VerticalCenter
                | TextFormatFlags.EndEllipsis
                | TextFormatFlags.NoPrefix);
        }

        var display = DisplayRectangle;

        if (display.Width > 0 && display.Height > 0)
        {
            using var pen = new Pen(dark
                ? Color.FromArgb(72, 72, 72)
                : SystemColors.ControlDark);
            e.Graphics.DrawRectangle(
                pen,
                display.X - 1,
                display.Y - 1,
                Math.Max(0, display.Width + 1),
                Math.Max(0, display.Height + 1));
        }
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        for (var index = 0; index < TabCount; index++)
        {
            if (GetTabRect(index).Contains(e.Location))
            {
                SelectedIndex = index;
                return;
            }
        }

        base.OnMouseDown(e);
    }

    protected override void OnSelectedIndexChanged(EventArgs e)
    {
        base.OnSelectedIndexChanged(e);
        Invalidate();
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        Invalidate();
    }
}
