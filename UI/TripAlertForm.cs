using System.Media;

namespace IPGuardBreaker.UI;

/// <summary>
/// Always-on-top, unmissable red alert dialog displayed whenever IPGuardBreaker
/// automatically trips the circuit breaker, with full high-DPI AutoSize layout.
/// </summary>
public sealed class TripAlertForm : Form
{
    public TripAlertForm(
        string reason,
        string title,
        string detail,
        Action onOpenMainWindow,
        ThemePalette? palette = null)
    {
        var p = palette ?? ThemePalette.Light;
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "IP 熔断卫士 · " + title;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        ShowInTaskbar = true;
        BackColor = p.CardBg;
        ForeColor = p.TextPrimary;
        Font = new Font("Microsoft YaHei UI", 9.5f);
        ClientSize = new Size(580, 310);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = Color.FromArgb(185, 28, 28),
            Padding = new Padding(18, 12, 18, 12),
            Margin = new Padding(0),
            ColumnCount = 1,
            RowCount = 2
        };
        header.Controls.Add(new Label
        {
            Text = title,
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei UI", 12.5f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4)
        }, 0, 0);
        header.Controls.Add(new Label
        {
            Text = "请核对规则覆盖范围，未核验的程序可能仍可联网。",
            ForeColor = Color.FromArgb(254, 226, 226),
            Font = new Font("Microsoft YaHei UI", 9f),
            AutoSize = true,
            Margin = new Padding(0)
        }, 0, 1);

        var body = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20, 14, 20, 10),
            Margin = new Padding(0),
            ColumnCount = 1,
            RowCount = 2,
            AutoScroll = true
        };
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var lblReason = new Label
        {
            Text = $"触发原因：\n{reason}",
            ForeColor = p.IsDark ? Color.FromArgb(252, 165, 165) : Color.FromArgb(127, 29, 29),
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
            MaximumSize = new Size(520, 0),
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 12)
        };
        var lblDetail = new Label
        {
            Text = detail + "\n请打开主界面查看详情，或手动恢复网络。",
            ForeColor = p.TextSecondary,
            Font = new Font("Microsoft YaHei UI", 9f),
            MaximumSize = new Size(520, 0),
            AutoSize = true,
            Margin = new Padding(0)
        };
        body.Controls.Add(lblReason, 0, 0);
        body.Controls.Add(lblDetail, 0, 1);
        void ReflowBody()
        {
            int w = Math.Max(260, body.ClientSize.Width - body.Padding.Horizontal - 12);
            lblReason.MaximumSize = new Size(w, 0);
            lblDetail.MaximumSize = new Size(w, 0);
        }
        body.SizeChanged += (_, _) => ReflowBody();
        Load += (_, _) => ReflowBody();

        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Padding = new Padding(16, 10, 16, 10),
            Margin = new Padding(0),
            BackColor = p.SubtleBg
        };

        var btnOk = new Button
        {
            Text = "我知道了",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12, 6, 12, 6),
            FlatStyle = FlatStyle.Flat,
            BackColor = p.IsDark ? Color.FromArgb(51, 65, 85) : Color.FromArgb(226, 232, 240),
            ForeColor = p.TextPrimary,
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        btnOk.FlatAppearance.BorderColor = p.CardBorder;
        btnOk.Click += (_, _) => Close();

        var btnOpen = new Button
        {
            Text = "打开主界面 / 去手动恢复",
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 6, 14, 6),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(185, 28, 28),
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Cursor = Cursors.Hand,
            Margin = new Padding(0, 0, 10, 0)
        };
        btnOpen.FlatAppearance.BorderSize = 0;
        btnOpen.Click += (_, _) =>
        {
            Close();
            onOpenMainWindow();
        };

        footer.Controls.Add(btnOk);
        footer.Controls.Add(btnOpen);

        root.Controls.Add(header, 0, 0);
        root.Controls.Add(body, 0, 1);
        root.Controls.Add(footer, 0, 2);
        Controls.Add(root);

        Shown += (_, _) =>
        {
            try { SystemSounds.Exclamation.Play(); } catch { }
            Activate();
        };
    }
}
