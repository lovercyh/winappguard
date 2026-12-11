using System.Drawing;

namespace WinAppGuard.Forms;

/// <summary>
/// 6.6.1：应用统一 UI 字体。
///
/// 之前依赖 <see cref="Control.DefaultFont"/>（系统 MessageBoxFont）：
/// 中文 Win10/Win11 通常是 Microsoft YaHei UI 9pt，但英文系统、精简系统
/// 或其他版本可能是 Segoe UI / 宋体，字高不同，导致同一套设计器坐标在不同机器上
/// 比例不一致。启动时固定成设计器基准（YaHei UI 9pt），逻辑字号就统一了。
///
/// 注意：这**不会**取消 Windows 的 DPI 缩放。125% / 150% 屏幕上 UI 仍会按比例变大，
/// 这是系统无障碍缩放，应该保留。
/// </summary>
internal static class UiFont
{
    /// <summary>设计器 AutoScaleDimensions = 7×17，对应 YaHei UI 9pt @96 DPI。</summary>
    internal const float DefaultSizePoints = 9F;

    private static readonly string ResolvedFamily = ResolveFamily();

    internal static string FamilyName => ResolvedFamily;

    /// <summary>
    /// 必须在创建任何窗口 / 控件之前调用（Application.SetDefaultFont 的限制）。
    /// </summary>
    internal static void ApplyDefault()
    {
        Application.SetDefaultFont(
            new Font(ResolvedFamily, DefaultSizePoints, FontStyle.Regular, GraphicsUnit.Point));
    }

    private static string ResolveFamily()
    {
        // 优先使用设计器里已经在用的字体；缺失时逐级回退，保证老系统也能启动。
        var candidates = new[]
        {
            "Microsoft YaHei UI",
            "Microsoft YaHei",
            "Segoe UI",
        };

        try
        {
            var installed = new HashSet<string>(
                FontFamily.Families.Select(family => family.Name),
                StringComparer.OrdinalIgnoreCase);

            foreach (var candidate in candidates)
            {
                if (installed.Contains(candidate))
                {
                    return candidate;
                }
            }
        }
        catch (Exception)
        {
            // 枚举字体失败时继续用系统默认字体。
        }

        return SystemFonts.MessageBoxFont?.FontFamily.Name ?? Control.DefaultFont.FontFamily.Name;
    }
}
