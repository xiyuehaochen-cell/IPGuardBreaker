using System.ComponentModel;
using System.Drawing.Drawing2D;

namespace IPGuardBreaker.UI;

public sealed class ThemePalette
{
    public bool IsDark { get; init; }
    public Color CanvasBg { get; init; }
    public Color SidebarBg { get; init; }
    public Color CardBg { get; init; }
    public Color CardBorder { get; init; }
    public Color InputBg { get; init; }
    public Color SubtleBg { get; init; }
    public Color HoverBg { get; init; }
    public Color ActiveNavBg { get; init; }
    public Color TextPrimary { get; init; }
    public Color TextSecondary { get; init; }
    public Color TextMuted { get; init; }
    public Color Accent { get; init; }
    public Color AccentSoft { get; init; }
    public Color Success { get; init; }
    public Color SuccessSoft { get; init; }
    public Color Warning { get; init; }
    public Color WarningSoft { get; init; }
    public Color Danger { get; init; }
    public Color DangerSoft { get; init; }
    public Color Purple { get; init; }
    public Color PurpleSoft { get; init; }
    public Color SplitterBg { get; init; }
    public Color SplitterGrip { get; init; }

    public static ThemePalette Light => new()
    {
        IsDark = false,
        CanvasBg = Color.FromArgb(243, 245, 249),
        SidebarBg = Color.FromArgb(255, 255, 255),
        CardBg = Color.FromArgb(255, 255, 255),
        CardBorder = Color.FromArgb(226, 232, 240),
        InputBg = Color.FromArgb(248, 250, 252),
        SubtleBg = Color.FromArgb(241, 245, 249),
        HoverBg = Color.FromArgb(241, 245, 249),
        ActiveNavBg = Color.FromArgb(238, 242, 255),
        TextPrimary = Color.FromArgb(15, 23, 42),
        TextSecondary = Color.FromArgb(51, 65, 85),
        TextMuted = Color.FromArgb(100, 116, 139),
        Accent = Color.FromArgb(37, 99, 235),
        AccentSoft = Color.FromArgb(239, 246, 255),
        Success = Color.FromArgb(22, 163, 74),
        SuccessSoft = Color.FromArgb(240, 253, 244),
        Warning = Color.FromArgb(217, 119, 6),
        WarningSoft = Color.FromArgb(255, 251, 235),
        Danger = Color.FromArgb(220, 38, 38),
        DangerSoft = Color.FromArgb(254, 242, 242),
        Purple = Color.FromArgb(109, 40, 217),
        PurpleSoft = Color.FromArgb(245, 243, 255),
        SplitterBg = Color.FromArgb(243, 245, 249),
        SplitterGrip = Color.FromArgb(203, 213, 225)
    };

    public static ThemePalette Dark => new()
    {
        IsDark = true,
        CanvasBg = Color.FromArgb(15, 23, 42),
        SidebarBg = Color.FromArgb(17, 24, 39),
        CardBg = Color.FromArgb(30, 41, 59),
        CardBorder = Color.FromArgb(51, 65, 85),
        InputBg = Color.FromArgb(15, 23, 42),
        SubtleBg = Color.FromArgb(38, 50, 68),
        HoverBg = Color.FromArgb(38, 50, 68),
        ActiveNavBg = Color.FromArgb(30, 58, 138),
        TextPrimary = Color.FromArgb(241, 245, 249),
        TextSecondary = Color.FromArgb(203, 213, 225),
        TextMuted = Color.FromArgb(148, 163, 184),
        Accent = Color.FromArgb(96, 165, 250),
        AccentSoft = Color.FromArgb(23, 37, 84),
        Success = Color.FromArgb(34, 197, 94),
        SuccessSoft = Color.FromArgb(20, 83, 45),
        Warning = Color.FromArgb(245, 158, 11),
        WarningSoft = Color.FromArgb(69, 26, 3),
        Danger = Color.FromArgb(239, 68, 68),
        DangerSoft = Color.FromArgb(69, 10, 10),
        Purple = Color.FromArgb(167, 139, 250),
        PurpleSoft = Color.FromArgb(46, 16, 101),
        SplitterBg = Color.FromArgb(15, 23, 42),
        SplitterGrip = Color.FromArgb(71, 85, 105)
    };
}

public static class GraphicsEx
{
    public static GraphicsPath CreateRoundedRect(Rectangle bounds, int radius)
    {
        int d = Math.Max(1, radius * 2);
        var path = new GraphicsPath();
        if (radius <= 0)
        {
            path.AddRectangle(bounds);
            return path;
        }
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
    public static Color FindOpaqueBackground(Control? ctrl, Color fallback)
    {
        var cur = ctrl;
        while (cur != null)
        {
            if (cur is RoundedCard rc)
                return rc.FillColor;
            if (cur.BackColor != Color.Transparent && cur.BackColor.A == 255)
                return cur.BackColor;
            cur = cur.Parent;
        }
        return fallback;
    }

    public static Color BlendOpaque(Color fg, Color bg, float alpha)
    {
        int r = (int)(fg.R * alpha + bg.R * (1f - alpha));
        int g = (int)(fg.G * alpha + bg.G * (1f - alpha));
        int b = (int)(fg.B * alpha + bg.B * (1f - alpha));
        return Color.FromArgb(255, Math.Clamp(r, 0, 255), Math.Clamp(g, 0, 255), Math.Clamp(b, 0, 255));
    }
}

/// <summary>
/// Clean rounded card container with anti-aliased 1px border (no clunky Win95 BorderStyle.FixedSingle).
/// </summary>
public sealed class RoundedCard : Panel
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public int CornerRadius { get; set; } = 10;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color FillColor { get; set; } = Color.White;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color BorderColor { get; set; } = Color.FromArgb(226, 232, 240);

    public RoundedCard()
    {
        DoubleBuffered = true;
        BackColor = Color.White;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        var parentBg = GraphicsEx.FindOpaqueBackground(Parent, Color.FromArgb(243, 245, 249));
        using var bg = new SolidBrush(parentBg);
        e.Graphics.FillRectangle(bg, ClientRectangle);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        var rect = new Rectangle(1, 1, Math.Max(1, Width - 3), Math.Max(1, Height - 3));
        using var path = GraphicsEx.CreateRoundedRect(rect, CornerRadius);
        using var fill = new SolidBrush(FillColor);
        using var pen = new Pen(BorderColor, 1f);
        e.Graphics.FillPath(fill, path);
        e.Graphics.DrawPath(pen, path);
    }
}

public enum ButtonVariant { Secondary, Primary, Success, Danger, Purple }

/// <summary>
/// Crisp modern rounded button with smooth hover/disabled states and clean padding.
/// </summary>
public sealed class ModernButton : Button
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public ButtonVariant Variant { get; set; } = ButtonVariant.Secondary;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public int CornerRadius { get; set; } = 8;

    private bool _hovered;
    private bool _pressed;
    private Color _bgNormal = Color.White;
    private Color _bgHover = Color.FromArgb(241, 245, 249);
    private Color _borderCol = Color.FromArgb(203, 213, 225);
    private Color _fgNormal = Color.FromArgb(15, 23, 42);

    public ModernButton()
    {
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        Cursor = Cursors.Hand;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(14, 7, 14, 7);
        Margin = new Padding(0, 0, 8, 6);
        Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    public void ApplyPalette(ThemePalette p)
    {
        switch (Variant)
        {
            case ButtonVariant.Primary:
                _bgNormal = p.IsDark ? Color.FromArgb(37, 99, 235) : Color.FromArgb(37, 99, 235);
                _bgHover = Color.FromArgb(29, 78, 216);
                _borderCol = _bgNormal;
                _fgNormal = Color.White;
                break;
            case ButtonVariant.Success:
                _bgNormal = Color.FromArgb(22, 163, 74);
                _bgHover = Color.FromArgb(21, 128, 61);
                _borderCol = _bgNormal;
                _fgNormal = Color.White;
                break;
            case ButtonVariant.Danger:
                _bgNormal = Color.FromArgb(220, 38, 38);
                _bgHover = Color.FromArgb(185, 28, 28);
                _borderCol = _bgNormal;
                _fgNormal = Color.White;
                break;
            case ButtonVariant.Purple:
                _bgNormal = Color.FromArgb(109, 40, 217);
                _bgHover = Color.FromArgb(91, 33, 182);
                _borderCol = _bgNormal;
                _fgNormal = Color.White;
                break;
            default:
                _bgNormal = p.IsDark ? Color.FromArgb(51, 65, 85) : Color.White;
                _bgHover = p.IsDark ? Color.FromArgb(71, 85, 105) : Color.FromArgb(241, 245, 249);
                _borderCol = p.CardBorder;
                _fgNormal = p.TextPrimary;
                break;
        }
        Invalidate();
    }

    protected override void OnMouseEnter(EventArgs e) { _hovered = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hovered = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
    protected override void OnMouseDown(MouseEventArgs mevent) { _pressed = true; Invalidate(); base.OnMouseDown(mevent); }
    protected override void OnMouseUp(MouseEventArgs mevent) { _pressed = false; Invalidate(); base.OnMouseUp(mevent); }

    protected override void OnPaintBackground(PaintEventArgs pevent)
    {
        // Handled completely in OnPaint with solid opaque parent fill to prevent ghosting/black corners
    }

    protected override void OnPaint(PaintEventArgs pevent)
    {
        var g = pevent.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        var parentBg = GraphicsEx.FindOpaqueBackground(Parent, Color.White);
        using (var clear = new SolidBrush(parentBg))
            g.FillRectangle(clear, ClientRectangle);

        var rect = new Rectangle(1, 1, Math.Max(1, Width - 3), Math.Max(1, Height - 3));
        Color bg = !Enabled
            ? GraphicsEx.BlendOpaque(_bgNormal, parentBg, 0.42f)
            : _pressed
                ? ControlPaint.Dark(_bgHover, 0.05f)
                : _hovered ? _bgHover : _bgNormal;
        Color border = Enabled ? _borderCol : GraphicsEx.BlendOpaque(_borderCol, parentBg, 0.45f);
        Color fg = Enabled ? _fgNormal : GraphicsEx.BlendOpaque(_fgNormal, bg, 0.72f);

        using var path = GraphicsEx.CreateRoundedRect(rect, CornerRadius);
        using var brush = new SolidBrush(bg);
        using var pen = new Pen(border, 1f);
        g.FillPath(brush, path);
        g.DrawPath(pen, path);

        TextRenderer.DrawText(
            g,
            Text,
            Font,
            rect,
            fg,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
    }
}

/// <summary>
/// Clean Fluent-style left sidebar navigation button with active indicator pill.
/// </summary>
public sealed class NavButton : Control
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool IsActive { get; set; }
    private bool _hovered;
    private ThemePalette _palette = ThemePalette.Light;

    public NavButton(string text)
    {
        Text = text;
        Height = 40;
        Dock = DockStyle.Top;
        Cursor = Cursors.Hand;
        Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Regular);
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    public void ApplyPalette(ThemePalette p)
    {
        _palette = p;
        Invalidate();
    }

    protected override void OnMouseEnter(EventArgs e) { _hovered = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { _hovered = false; Invalidate(); base.OnMouseLeave(e); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        using (var clear = new SolidBrush(_palette.SidebarBg))
            g.FillRectangle(clear, ClientRectangle);

        var pillRect = new Rectangle(10, 3, Math.Max(1, Width - 20), Math.Max(1, Height - 6));
        if (IsActive || _hovered)
        {
            using var path = GraphicsEx.CreateRoundedRect(pillRect, 8);
            using var fill = new SolidBrush(IsActive ? _palette.ActiveNavBg : _palette.HoverBg);
            g.FillPath(fill, path);
        }

        if (IsActive)
        {
            var barRect = new Rectangle(14, 11, 3, Math.Max(4, Height - 22));
            using var barPath = GraphicsEx.CreateRoundedRect(barRect, 2);
            using var barBrush = new SolidBrush(_palette.Accent);
            g.FillPath(barBrush, barPath);
        }

        var textRect = new Rectangle(26, 0, Math.Max(1, Width - 34), Height);
        var fg = IsActive
            ? (_palette.IsDark ? Color.White : _palette.Accent)
            : _palette.TextSecondary;
        using var font = new Font(Font.FontFamily, Font.Size, IsActive ? FontStyle.Bold : FontStyle.Regular);
        TextRenderer.DrawText(
            g,
            Text,
            font,
            textRect,
            fg,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
    }
}

/// <summary>
/// Colored circular status dot + crisp label pill (replaces jagged monochrome WinForms emojis).
/// </summary>
public sealed class StatusBadge : Control
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color DotColor { get; set; } = Color.FromArgb(22, 163, 74);
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color PillBg { get; set; } = Color.FromArgb(240, 253, 244);
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public Color PillText { get; set; } = Color.FromArgb(22, 101, 52);

    public StatusBadge()
    {
        Height = 32;
        Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold);
        DoubleBuffered = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
    }

    protected override void OnPaintBackground(PaintEventArgs pevent)
    {
        // Handled in OnPaint
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        var parentBg = GraphicsEx.FindOpaqueBackground(Parent, Color.White);
        using (var clear = new SolidBrush(parentBg))
            g.FillRectangle(clear, ClientRectangle);

        var rect = new Rectangle(0, 1, Math.Max(1, Width - 1), Math.Max(1, Height - 3));
        using var path = GraphicsEx.CreateRoundedRect(rect, rect.Height / 2);
        using var fill = new SolidBrush(PillBg);
        g.FillPath(fill, path);

        int dotSize = 9;
        int dotY = (Height - dotSize) / 2;
        using var dotBrush = new SolidBrush(DotColor);
        g.FillEllipse(dotBrush, 12, dotY, dotSize, dotSize);

        var textRect = new Rectangle(28, 0, Math.Max(1, Width - 36), Height);
        TextRenderer.DrawText(
            g,
            Text,
            Font,
            textRect,
            PillText,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }
}

/// <summary>
/// Owner-drawn double-buffered ListView with true dark/light column headers, rows, checkboxes, and native dark scrollbars.
/// Eliminates the bright white Win32 column header strip in Dark Mode.
/// </summary>
public sealed class ThemedListView : ListView
{
    private ThemePalette _palette = ThemePalette.Light;
    private bool _autoSizing;
    private bool _userResizedColumns;
    private int[] _minColWidths = [];

    public ThemedListView()
    {
        Dock = DockStyle.Fill;
        DoubleBuffered = true;
        OwnerDraw = true;
        View = View.Details;
        FullRowSelect = true;
        GridLines = false;
        BorderStyle = BorderStyle.None;
        HeaderStyle = ColumnHeaderStyle.Nonclickable;
        ShowItemToolTips = true;
    }

    public void ConfigureColumnMins(params int[] minLogicalWidths)
    {
        _minColWidths = minLogicalWidths;
        _userResizedColumns = false;
    }

    public void ApplyPalette(ThemePalette p)
    {
        _palette = p;
        BackColor = p.CardBg;
        ForeColor = p.TextPrimary;
        ApplyNativeTheme();
        Invalidate(true);
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        ApplyNativeTheme();
        BeginInvoke(() =>
        {
            if (!IsDisposed && IsHandleCreated)
                AutoFitColumns();
        });
    }

    protected override void OnColumnWidthChanged(ColumnWidthChangedEventArgs e)
    {
        base.OnColumnWidthChanged(e);
        if (!_autoSizing && IsHandleCreated && Visible && (Control.MouseButtons & MouseButtons.Left) != 0)
            _userResizedColumns = true;
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        if (_autoSizing || !IsHandleCreated || IsDisposed) return;
        if (_userResizedColumns)
            FitLastColumn();
        else
            AutoFitColumns();
    }

    public void AutoFitColumns(bool force = false)
    {
        if (_autoSizing || IsDisposed || Columns.Count == 0 || (!force && _userResizedColumns)) return;
        if (force) _userResizedColumns = false;
        if (!IsHandleCreated) return;
        var currentFont = Font ?? Control.DefaultFont;
        double dpi = Math.Max(1.0, DeviceDpi / 96.0);
        int S(int px) => (int)Math.Round(px * dpi);

        _autoSizing = true;
        try
        {
            using var headerFont = new Font(currentFont.FontFamily, 8.6f, FontStyle.Bold);
            int padCell = S(18);
            int padCheck = CheckBoxes ? S(24) : 0;
            int totalUsed = 0;

            for (int c = 0; c < Columns.Count; c++)
            {
                int minW = c < _minColWidths.Length ? S(_minColWidths[c]) : S(80);
                int maxAuto = c == Columns.Count - 1 ? S(520) : S(340);

                int best = Math.Max(minW,
                    TextRenderer.MeasureText(Columns[c].Text ?? "", headerFont, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix).Width + padCell + S(8));

                int extraLeft = c == 0 ? padCheck : 0;
                int sampleCount = Math.Min(Items.Count, 120);
                for (int i = 0; i < sampleCount; i++)
                {
                    var item = Items[i];
                    if (item == null || c >= item.SubItems.Count) continue;
                    var txt = item.SubItems[c]?.Text;
                    if (string.IsNullOrEmpty(txt)) continue;
                    int w = TextRenderer.MeasureText(txt, currentFont, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix).Width + padCell + extraLeft + S(4);
                    if (w > best) best = w;
                }

                int chosen = Math.Min(best, maxAuto);
                if (c < Columns.Count - 1)
                {
                    if (Columns[c].Width != chosen)
                        Columns[c].Width = chosen;
                    totalUsed += chosen;
                }
                else
                {
                    int avail = ClientSize.Width > 40 ? ClientSize.Width - totalUsed - 4 : chosen;
                    int lastW = Math.Max(chosen, avail);
                    if (Columns[c].Width != lastW)
                        Columns[c].Width = lastW;
                }
            }
        }
        finally
        {
            _autoSizing = false;
        }
    }

    public void FitLastColumn()
    {
        if (_autoSizing || IsDisposed || !IsHandleCreated || Columns.Count == 0 || ClientSize.Width <= 40) return;
        _autoSizing = true;
        try
        {
            int used = 0;
            for (int i = 0; i < Columns.Count - 1; i++)
                used += Columns[i].Width;
            int remain = ClientSize.Width - used - 4;
            if (remain > Columns[^1].Width && remain > 80)
                Columns[^1].Width = remain;
        }
        finally
        {
            _autoSizing = false;
        }
    }

    private void ApplyNativeTheme()
    {
        if (!IsHandleCreated) return;
        _ = SetWindowTheme(Handle, _palette.IsDark ? "DarkMode_Explorer" : "Explorer", null);
        IntPtr hdr = SendMessage(Handle, 0x101F /* LVM_GETHEADER */, IntPtr.Zero, IntPtr.Zero);
        if (hdr != IntPtr.Zero)
            _ = SetWindowTheme(hdr, _palette.IsDark ? "DarkMode_ItemsView" : "ItemsView", null);
    }

    protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
    {
        var g = e.Graphics;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
        using var bg = new SolidBrush(_palette.SubtleBg);
        g.FillRectangle(bg, e.Bounds);

        using var border = new Pen(_palette.CardBorder, 1f);
        g.DrawLine(border, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
        if (e.ColumnIndex > 0)
            g.DrawLine(border, e.Bounds.Left, e.Bounds.Top + 5, e.Bounds.Left, e.Bounds.Bottom - 6);

        var textRect = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(1, e.Bounds.Width - 14), e.Bounds.Height);
        using var headerFont = new Font(Font.FontFamily, 8.6f, FontStyle.Bold);
        TextRenderer.DrawText(
            g,
            e.Header?.Text ?? "",
            headerFont,
            textRect,
            _palette.TextMuted,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }

    protected override void OnDrawItem(DrawListViewItemEventArgs e)
    {
        // Sub-items draw full row backgrounds cleanly
    }

    protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
    {
        if (e.Item == null || e.SubItem == null) return;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        bool selected = e.Item.Selected;
        Color rowBg = selected
            ? _palette.ActiveNavBg
            : (e.ItemIndex % 2 == 1
                ? GraphicsEx.BlendOpaque(_palette.SubtleBg, _palette.CardBg, 0.45f)
                : _palette.CardBg);

        using (var bg = new SolidBrush(rowBg))
            g.FillRectangle(bg, e.Bounds);

        using (var line = new Pen(GraphicsEx.BlendOpaque(_palette.CardBorder, _palette.CardBg, 0.55f), 1f))
            g.DrawLine(line, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);

        double dpi = Math.Max(1.0, DeviceDpi / 96.0);
        int textOffsetX = (int)Math.Round(8 * dpi);
        if (CheckBoxes && e.ColumnIndex == 0)
        {
            int boxSize = (int)Math.Round(15 * dpi);
            int bx = e.Bounds.X + (int)Math.Round(8 * dpi);
            int by = e.Bounds.Y + (e.Bounds.Height - boxSize) / 2;
            var boxRect = new Rectangle(bx, by, boxSize, boxSize);
            using var boxPath = GraphicsEx.CreateRoundedRect(boxRect, 3);

            if (e.Item.Checked)
            {
                using var fill = new SolidBrush(_palette.Accent);
                g.FillPath(fill, boxPath);
                using var checkPen = new Pen(Color.White, (float)(2.0 * dpi)) { StartCap = LineCap.Round, EndCap = LineCap.Round };
                g.DrawLines(checkPen, [
                    new Point(bx + (int)Math.Round(3 * dpi), by + (int)Math.Round(8 * dpi)),
                    new Point(bx + (int)Math.Round(6 * dpi), by + (int)Math.Round(11 * dpi)),
                    new Point(bx + (int)Math.Round(12 * dpi), by + (int)Math.Round(4 * dpi))
                ]);
            }
            else
            {
                using var fill = new SolidBrush(_palette.InputBg);
                using var pen = new Pen(_palette.TextMuted, 1.3f);
                g.FillPath(fill, boxPath);
                g.DrawPath(pen, boxPath);
            }
            textOffsetX = (int)Math.Round(30 * dpi);
        }

        Color fg = selected
            ? (_palette.IsDark ? Color.White : _palette.Accent)
            : (e.Item.ForeColor != Color.Empty && e.Item.ForeColor != SystemColors.WindowText ? e.Item.ForeColor : _palette.TextPrimary);

        var textRect = new Rectangle(e.Bounds.X + textOffsetX, e.Bounds.Y, Math.Max(1, e.Bounds.Width - textOffsetX - 6), e.Bounds.Height);
        TextRenderer.DrawText(
            g,
            e.SubItem.Text,
            Font,
            textRect,
            fg,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            var img = SmallImageList;
            SmallImageList = null;
            img?.Dispose();
        }
        base.Dispose(disposing);
    }

    [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hwnd, string? pszSubAppName, string? pszSubIdList);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
}

public sealed class ThemedMenuColorTable : ProfessionalColorTable
{
    private readonly ThemePalette _p;
    public ThemedMenuColorTable(ThemePalette p) => _p = p;

    public override Color MenuBorder => _p.CardBorder;
    public override Color MenuItemBorder => _p.ActiveNavBg;
    public override Color MenuItemSelected => _p.ActiveNavBg;
    public override Color MenuItemSelectedGradientBegin => _p.ActiveNavBg;
    public override Color MenuItemSelectedGradientEnd => _p.ActiveNavBg;
    public override Color ToolStripDropDownBackground => _p.CardBg;
    public override Color ImageMarginGradientBegin => _p.CardBg;
    public override Color ImageMarginGradientMiddle => _p.CardBg;
    public override Color ImageMarginGradientEnd => _p.CardBg;
    public override Color SeparatorDark => _p.CardBorder;
    public override Color SeparatorLight => _p.CardBg;
}

