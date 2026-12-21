using System.Media;

namespace IPGuardBreaker.UI;

/// <summary>
/// Always-on-top, unmissable red alert dialog displayed whenever IPGuardBreaker
/// automatically trips the circuit breaker, so the user immediately knows why AI apps lost network
/// (even if Windows Focus Assist suppresses tray toast notifications).
/// </summary>
public sealed class TripAlertForm : Form
{
    public TripAlertForm(
        string reason,
        int exeCount,
        int filterCount,
        int killedSockets,
        Action onOpenMainWindow)
    {
        Text = "🔴 IP 熔断卫士 — 已自动切断网络";
        Size = new Size(540, 290);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        ShowInTaskbar = true;
        BackColor = Color.White;
        Font = new Font("Microsoft YaHei UI", 9.5f);

        var header = new Panel
        {
            Dock = DockStyle.Top,
            Height = 64,
            BackColor = Color.FromArgb(185, 28, 28),
            Padding = new Padding(18, 12, 18, 10)
        };
        header.Controls.Add(new Label
        {
            Text = "🔴 已自动熔断受保护软件的网络！",
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei UI", 13f, FontStyle.Bold),
            AutoSize = true,
            Location = new Point(18, 10)
        });
        header.Controls.Add(new Label
        {
            Text = "不是网络故障，是【IP 熔断卫士】为保护账号主动断开了联网",
            ForeColor = Color.FromArgb(254, 226, 226),
            Font = new Font("Microsoft YaHei UI", 8.8f),
            AutoSize = true,
            Location = new Point(20, 38)
        });

        var body = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(20, 14, 20, 10)
        };

        var lblReason = new Label
        {
            Text = $"触发原因：\n{reason}",
            ForeColor = Color.FromArgb(127, 29, 29),
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
            MaximumSize = new Size(485, 0),
            AutoSize = true,
            Location = new Point(20, 14)
        };

        var lblDetail = new Label
        {
            Text = $"执行结果：已拦截 {exeCount} 个受保护程序（{filterCount} 条 WFP 持久化规则），并立刻断开 {killedSockets} 条活动连接。\n" +
                   "恢复方式：请先检查并稳定您的代理节点，然后点击主界面的【🔓 手动恢复网络】。",
            ForeColor = Color.FromArgb(51, 65, 85),
            Font = new Font("Microsoft YaHei UI", 9f),
            MaximumSize = new Size(485, 0),
            AutoSize = true,
            Location = new Point(20, 82)
        };

        body.Controls.Add(lblReason);
        body.Controls.Add(lblDetail);

        var footer = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 56,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(16, 10, 16, 10),
            BackColor = Color.FromArgb(248, 250, 252)
        };

        var btnOk = new Button
        {
            Text = "我知道了（保持断网）",
            Width = 165,
            Height = 34,
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(226, 232, 240),
            ForeColor = Color.FromArgb(15, 23, 42),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        btnOk.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
        btnOk.Click += (_, _) => Close();

        var btnOpen = new Button
        {
            Text = "打开主界面 / 去手动恢复",
            Width = 190,
            Height = 34,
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

        Controls.Add(body);
        Controls.Add(footer);
        Controls.Add(header);

        Shown += (_, _) =>
        {
            try { SystemSounds.Exclamation.Play(); } catch { }
            Activate();
        };
    }
}
