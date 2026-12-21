using System.Drawing.Drawing2D;
using System.Net;
using System.Text;
using IPGuardBreaker.Core;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.UI;

public sealed class MainForm : Form
{
    private readonly AppConfig _config;
    private readonly WfpFirewallEngine _wfp = new();
    private readonly IpMonitorService _monitor;

    private bool _isTripped;
    private int _activeFilterCount;
    private HashSet<string> _blockedExeSnapshot = new(StringComparer.OrdinalIgnoreCase);
    private bool _allowRealExit;
    private bool _suppressListCheckEvent;
    private bool _suppressAutoStartEvent;
    private bool _startMinimizedPending;

    private System.Windows.Forms.Timer _uiTickTimer = null!;
    private System.Windows.Forms.Timer _antiUpdateTimer = null!;

    // Banner
    private Panel _bannerPanel = null!;
    private Label _bannerTitle = null!;
    private Label _bannerSubtitle = null!;

    // Dashboard labels
    private Label _lblCurrentIp = null!;
    private Label _lblCurrentGeo = null!;
    private Label _lblProxyChannel = null!;
    private Label _lblBaselineHeader = null!;
    private Label _lblBaselineIp = null!;
    private Label _lblBaselineGeo = null!;
    private Label _lblDeviation = null!;
    private Label _lblLastCheck = null!;

    // Primary buttons
    private Button _btnRestore = null!;
    private Button _btnManualTrip = null!;
    private Button _btnGraceSwitch = null!;
    private Button _btnLockBaseline = null!;
    private Button _btnToggleMonitor = null!;
    private Button _btnCheckNow = null!;

    // Settings controls
    private NumericUpDown _numMaxDeviations = null!;
    private NumericUpDown _numIntervalSec = null!;
    private NumericUpDown _numGraceSec = null!;
    private CheckBox _chkCountNetErr = null!;
    private CheckBox _chkMinimizeTray = null!;
    private CheckBox _chkAutoStandby = null!;
    private CheckBox _chkInstantBareTrip = null!;
    private CheckBox _chkAutoStart = null!;
    private CheckBox _chkBlockedRegion = null!;
    private TextBox _txtBlockedCodes = null!;
    private CheckBox _chkWhitelistMode = null!;

    // Tabs
    private ListView _lvTargets = null!;
    private ListView _lvWhitelist = null!;
    private ListView _lvHistory = null!;
    private Label _lblHistoryStats = null!;
    private RichTextBox _rtbLog = null!;

    // Tray & Alert
    private NotifyIcon _trayIcon = null!;
    private ToolStripMenuItem _trayMenuRestore = null!;
    private ToolStripMenuItem _trayMenuTrip = null!;
    private ToolStripMenuItem _trayMenuGrace = null!;
    private ToolStripMenuItem _trayMenuToggle = null!;
    private Icon? _currentTrayIcon;
    private TripAlertForm? _activeAlertForm;

    public MainForm(bool startMinimized = false)
    {
        _startMinimizedPending = startMinimized;
        _config = AppConfig.LoadOrCreateDefault();
        _monitor = new IpMonitorService(() => _config, () => _isTripped);

        InitializeLayout();
        InitializeTray();
        InitializeTimers();
        BindEvents();
        RefreshTargetList();
        RefreshWhitelistView();
        RefreshHistoryView();
        SyncInitialBreakerState();
        SyncAutoStartCheckbox();

        _monitor.Start();
        UpdateAllVisualStates();
        AppendLog(
            startMinimized
                ? "开机静默启动完成，已驻留托盘（开启代理后将自动启动监控）。"
                : "IPGuardBreaker v2.0 启动完成（支持归属地识别、禁区秒断、白名单、换节点宽限、防更新绕过）。",
            Color.LightSkyBlue);
    }

    protected override void SetVisibleCore(bool value)
    {
        if (_startMinimizedPending && value)
        {
            _startMinimizedPending = false;
            if (!IsHandleCreated)
                CreateHandle();
            base.SetVisibleCore(false);
            return;
        }
        base.SetVisibleCore(value);
    }

    private void InitializeLayout()
    {
        Text = "IPGuardBreaker v2.0 — IP 跳变网络熔断卫士";
        Size = new Size(980, 810);
        MinimumSize = new Size(900, 720);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Microsoft YaHei UI", 9.5f);
        BackColor = Color.FromArgb(245, 247, 250);

        // 1. Top Status Banner
        _bannerPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 76,
            Padding = new Padding(20, 12, 20, 10),
            BackColor = Color.FromArgb(22, 163, 74)
        };
        _bannerTitle = new Label
        {
            AutoSize = true,
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei UI", 13.5f, FontStyle.Bold),
            Location = new Point(20, 11),
            Text = "监控运行中 · 网络正常"
        };
        _bannerSubtitle = new Label
        {
            AutoSize = true,
            ForeColor = Color.FromArgb(235, 245, 240),
            Font = new Font("Microsoft YaHei UI", 9f),
            Location = new Point(22, 43),
            Text = "WFP 底层过滤引擎已就绪：熔断后同时拦直连/TUN 与本地代理 (127.0.0.1)，且需手动恢复"
        };
        _bannerPanel.Controls.Add(_bannerTitle);
        _bannerPanel.Controls.Add(_bannerSubtitle);

        var mainTable = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(14, 12, 14, 12),
            ColumnCount = 1,
            RowCount = 3
        };
        mainTable.RowStyles.Add(new RowStyle(SizeType.Absolute, 178)); // Dashboard card
        mainTable.RowStyles.Add(new RowStyle(SizeType.Absolute, 116)); // Settings panel (3 rows)
        mainTable.RowStyles.Add(new RowStyle(SizeType.Percent, 100));  // TabControl

        // 2. Dashboard Card
        var dashCard = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.White,
            BorderStyle = BorderStyle.FixedSingle,
            Padding = new Padding(14, 10, 14, 10),
            Margin = new Padding(0, 0, 0, 8)
        };

        var dashGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 104,
            ColumnCount = 3,
            RowCount = 1
        };
        dashGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 37));
        dashGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 37));
        dashGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 26));

        // Col 1: Current IP + Geo + Channel
        var pCur = new Panel { Dock = DockStyle.Fill };
        pCur.Controls.Add(new Label
        {
            Text = "当前出口 IP",
            ForeColor = Color.FromArgb(100, 116, 139),
            Font = new Font("Microsoft YaHei UI", 8.5f),
            Location = new Point(0, 0),
            AutoSize = true
        });
        _lblCurrentIp = new Label
        {
            Text = "检测中...",
            Font = new Font("Consolas", 15f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Location = new Point(0, 20),
            AutoSize = true
        };
        _lblCurrentGeo = new Label
        {
            Text = "归属地: 检测中...",
            ForeColor = Color.FromArgb(15, 118, 110),
            Font = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Bold),
            Location = new Point(0, 52),
            AutoSize = true
        };
        _lblProxyChannel = new Label
        {
            Text = "通道: 检测中...",
            ForeColor = Color.FromArgb(71, 85, 105),
            Font = new Font("Microsoft YaHei UI", 8.3f),
            Location = new Point(0, 74),
            AutoSize = true
        };
        pCur.Controls.AddRange([_lblCurrentIp, _lblCurrentGeo, _lblProxyChannel]);

        // Col 2: Baseline / Whitelist
        var pBase = new Panel { Dock = DockStyle.Fill };
        _lblBaselineHeader = new Label
        {
            Text = "锁定安全基准 IP（单 IP 严锁）",
            ForeColor = Color.FromArgb(100, 116, 139),
            Font = new Font("Microsoft YaHei UI", 8.5f),
            Location = new Point(0, 0),
            AutoSize = true
        };
        _lblBaselineIp = new Label
        {
            Text = string.IsNullOrWhiteSpace(_config.BaselineIp) ? "未锁定（等待首个IP）" : _config.BaselineIp,
            Font = new Font("Consolas", 15f, FontStyle.Bold),
            ForeColor = Color.FromArgb(37, 99, 235),
            Location = new Point(0, 20),
            AutoSize = true
        };
        _lblBaselineGeo = new Label
        {
            Text = !string.IsNullOrWhiteSpace(_config.BaselineGeoLabel)
                ? $"归属地: {_config.BaselineGeoLabel}"
                : "点击下方按钮可锁定或加入白名单",
            ForeColor = Color.FromArgb(71, 85, 105),
            Font = new Font("Microsoft YaHei UI", 8.5f),
            Location = new Point(0, 52),
            AutoSize = true
        };
        pBase.Controls.AddRange([_lblBaselineHeader, _lblBaselineIp, _lblBaselineGeo]);

        // Col 3: Deviation Counter
        var pDev = new Panel { Dock = DockStyle.Fill };
        pDev.Controls.Add(new Label
        {
            Text = "连续偏离计数",
            ForeColor = Color.FromArgb(100, 116, 139),
            Font = new Font("Microsoft YaHei UI", 8.5f),
            Location = new Point(0, 0),
            AutoSize = true
        });
        _lblDeviation = new Label
        {
            Text = $"0 / {_config.MaxAllowedDeviations + 1}",
            Font = new Font("Consolas", 15f, FontStyle.Bold),
            ForeColor = Color.FromArgb(22, 163, 74),
            Location = new Point(0, 20),
            AutoSize = true
        };
        _lblLastCheck = new Label
        {
            Text = "最近检测: --",
            ForeColor = Color.FromArgb(71, 85, 105),
            Font = new Font("Microsoft YaHei UI", 8.5f),
            Location = new Point(0, 54),
            AutoSize = true
        };
        pDev.Controls.AddRange([_lblDeviation, _lblLastCheck]);

        dashGrid.Controls.Add(pCur, 0, 0);
        dashGrid.Controls.Add(pBase, 1, 0);
        dashGrid.Controls.Add(pDev, 2, 0);

        // Action Buttons Row
        var actionFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 42,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            Padding = new Padding(0, 4, 0, 0)
        };

        _btnRestore = CreateStyledButton("🔓 手动恢复网络", Color.FromArgb(22, 163, 74), Color.White, 140);
        _btnRestore.Enabled = false;

        _btnManualTrip = CreateStyledButton("🔒 立即手动熔断", Color.FromArgb(220, 38, 38), Color.White, 140);

        _btnGraceSwitch = CreateStyledButton($"🔄 换节点宽限({_config.SwitchNodeGraceSeconds}s)", Color.FromArgb(124, 58, 237), Color.White, 158);

        _btnLockBaseline = CreateStyledButton("📌 锁定当前IP", Color.FromArgb(37, 99, 235), Color.White, 128);

        _btnToggleMonitor = CreateStyledButton("⏸ 暂停监控", Color.FromArgb(71, 85, 105), Color.White, 108);

        _btnCheckNow = CreateStyledButton("🔍 立即检测", Color.FromArgb(226, 232, 240), Color.FromArgb(15, 23, 42), 100);

        actionFlow.Controls.AddRange([_btnRestore, _btnManualTrip, _btnGraceSwitch, _btnLockBaseline, _btnToggleMonitor, _btnCheckNow]);

        dashCard.Controls.Add(dashGrid);
        dashCard.Controls.Add(actionFlow);

        // 3. Settings Panel (3 clean rows)
        var settingsPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.White,
            BorderStyle = BorderStyle.FixedSingle,
            Padding = new Padding(10, 4, 10, 4),
            Margin = new Padding(0, 0, 0, 8),
            ColumnCount = 1,
            RowCount = 3
        };
        settingsPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 33.3f));
        settingsPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 33.3f));
        settingsPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 33.4f));

        var row1 = CreateSettingsRow();
        var row2 = CreateSettingsRow();
        var row3 = CreateSettingsRow();

        // Row 1: Thresholds
        row1.Controls.Add(new Label { Text = "连续偏离超过", AutoSize = true, Margin = new Padding(0, 6, 3, 0) });
        _numMaxDeviations = new NumericUpDown { Minimum = 0, Maximum = 20, Value = _config.MaxAllowedDeviations, Width = 48, Margin = new Padding(0, 3, 3, 0) };
        row1.Controls.Add(_numMaxDeviations);
        row1.Controls.Add(new Label { Text = "次熔断  |  间隔", AutoSize = true, Margin = new Padding(0, 6, 3, 0) });
        _numIntervalSec = new NumericUpDown { Minimum = 2, Maximum = 300, Value = _config.CheckIntervalSeconds, Width = 52, Margin = new Padding(0, 3, 3, 0) };
        row1.Controls.Add(_numIntervalSec);
        row1.Controls.Add(new Label { Text = "秒  |  宽限", AutoSize = true, Margin = new Padding(0, 6, 3, 0) });
        _numGraceSec = new NumericUpDown { Minimum = 10, Maximum = 300, Value = _config.SwitchNodeGraceSeconds, Width = 54, Margin = new Padding(0, 3, 3, 0) };
        row1.Controls.Add(_numGraceSec);
        row1.Controls.Add(new Label { Text = "秒   ", AutoSize = true, Margin = new Padding(0, 6, 8, 0) });
        _chkCountNetErr = new CheckBox { Text = "探测失败计为偏离", AutoSize = true, Checked = _config.CountNetworkErrorAsDeviation, Margin = new Padding(0, 5, 12, 0) };
        _chkMinimizeTray = new CheckBox { Text = "关闭最小化到托盘", AutoSize = true, Checked = _config.MinimizeToTrayOnClose, Margin = new Padding(0, 5, 0, 0) };
        row1.Controls.AddRange([_chkCountNetErr, _chkMinimizeTray]);

        // Row 2: Smart automation & bare trip
        _chkAutoStandby = new CheckBox
        {
            Text = "仅开代理后自动监控(无代理待机)",
            AutoSize = true,
            Checked = _config.AutoStandbyWhenNoProxy,
            ForeColor = Color.FromArgb(29, 78, 216),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 5, 16, 0)
        };
        _chkInstantBareTrip = new CheckBox
        {
            Text = "未开代理运行 AI 立即瞬断",
            AutoSize = true,
            Checked = _config.InstantTripOnBareProtectedApp,
            ForeColor = Color.FromArgb(185, 28, 28),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 5, 16, 0)
        };
        _chkAutoStart = new CheckBox
        {
            Text = "开机免 UAC 静默自启到托盘",
            AutoSize = true,
            ForeColor = Color.FromArgb(22, 101, 52),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 5, 0, 0)
        };
        row2.Controls.AddRange([_chkAutoStandby, _chkInstantBareTrip, _chkAutoStart]);

        // Row 3: Blocked regions + Whitelist mode
        _chkBlockedRegion = new CheckBox
        {
            Text = "高危禁区 0 容忍瞬断:",
            AutoSize = true,
            Checked = _config.InstantTripOnBlockedRegion,
            ForeColor = Color.FromArgb(180, 83, 9),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 5, 6, 0)
        };
        _txtBlockedCodes = new TextBox
        {
            Text = _config.BlockedCountryCodes,
            Width = 235,
            Font = new Font("Consolas", 9f),
            Margin = new Padding(0, 3, 18, 0)
        };
        _chkWhitelistMode = new CheckBox
        {
            Text = "启用多 IP 安全白名单模式（允许白名单内任意节点切换）",
            AutoSize = true,
            Checked = _config.UseWhitelistMode,
            ForeColor = Color.FromArgb(15, 118, 110),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 5, 0, 0)
        };
        row3.Controls.AddRange([_chkBlockedRegion, _txtBlockedCodes, _chkWhitelistMode]);

        settingsPanel.Controls.Add(row1, 0, 0);
        settingsPanel.Controls.Add(row2, 0, 1);
        settingsPanel.Controls.Add(row3, 0, 2);

        // 4. Lower 4-Tab Workspace
        var tabs = new TabControl
        {
            Dock = DockStyle.Fill,
            Padding = new Point(12, 6)
        };

        tabs.TabPages.Add(BuildTargetsTab());
        tabs.TabPages.Add(BuildWhitelistTab());
        tabs.TabPages.Add(BuildHistoryTab());
        tabs.TabPages.Add(BuildLogTab());

        mainTable.Controls.Add(dashCard, 0, 0);
        mainTable.Controls.Add(settingsPanel, 0, 1);
        mainTable.Controls.Add(tabs, 0, 2);

        Controls.Add(mainTable);
        Controls.Add(_bannerPanel);
    }

    private static FlowLayoutPanel CreateSettingsRow() => new()
    {
        Dock = DockStyle.Fill,
        FlowDirection = FlowDirection.LeftToRight,
        WrapContents = false,
        Margin = new Padding(0)
    };

    private TabPage BuildTargetsTab()
    {
        var page = new TabPage("🛡 受保护软件") { BackColor = Color.White, Padding = new Padding(10) };

        var toolbar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38, FlowDirection = FlowDirection.LeftToRight, WrapContents = false };
        var btnAddExe = CreateStyledButton("+ 添加软件 (.exe)", Color.FromArgb(241, 245, 249), Color.FromArgb(15, 23, 42), 140, 30);
        var btnAddDir = CreateStyledButton("+ 添加文件夹 (防更新绕过)", Color.FromArgb(241, 245, 249), Color.FromArgb(15, 23, 42), 185, 30);
        var btnQuickScan = CreateStyledButton("⚡ 一键添加常用AI/浏览器", Color.FromArgb(239, 246, 255), Color.FromArgb(29, 78, 216), 185, 30);
        var btnRemove = CreateStyledButton("删除选中", Color.FromArgb(254, 242, 242), Color.FromArgb(185, 28, 28), 90, 30);

        btnAddExe.Click += (_, _) => AddExeTarget();
        btnAddDir.Click += (_, _) => AddDirectoryTarget();
        btnQuickScan.Click += (_, _) => ShowQuickAddDialog();
        btnRemove.Click += (_, _) => RemoveSelectedTargets();
        toolbar.Controls.AddRange([btnAddExe, btnAddDir, btnQuickScan, btnRemove]);

        _lvTargets = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            CheckBoxes = true,
            GridLines = true
        };
        _lvTargets.Columns.Add("保护对象", 220);
        _lvTargets.Columns.Add("类型", 65);
        _lvTargets.Columns.Add("匹配 EXE", 85);
        _lvTargets.Columns.Add("路径（熔断期间自动监测目录新增 EXE，防静默更新绕过）", 520);

        page.Controls.Add(_lvTargets);
        page.Controls.Add(toolbar);
        return page;
    }

    private TabPage BuildWhitelistTab()
    {
        var page = new TabPage("✅ 安全 IP 白名单") { BackColor = Color.White, Padding = new Padding(10) };

        var toolbar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38, FlowDirection = FlowDirection.LeftToRight, WrapContents = false };
        var btnAddCurrent = CreateStyledButton("+ 将当前出口 IP 加入白名单", Color.FromArgb(236, 253, 245), Color.FromArgb(22, 101, 52), 200, 30);
        var btnAddManual = CreateStyledButton("+ 手动添加 IP", Color.FromArgb(241, 245, 249), Color.FromArgb(15, 23, 42), 120, 30);
        var btnDelWl = CreateStyledButton("删除选中", Color.FromArgb(254, 242, 242), Color.FromArgb(185, 28, 28), 90, 30);
        var lblHint = new Label
        {
            Text = "提示：勾选上方【启用多 IP 安全白名单模式】后，白名单内任意节点切换均不会误熔断。",
            ForeColor = Color.FromArgb(100, 116, 139),
            AutoSize = true,
            Margin = new Padding(8, 7, 0, 0)
        };

        btnAddCurrent.Click += (_, _) => AddCurrentIpToWhitelist();
        btnAddManual.Click += (_, _) => AddManualIpToWhitelist();
        btnDelWl.Click += (_, _) => RemoveSelectedWhitelist();
        toolbar.Controls.AddRange([btnAddCurrent, btnAddManual, btnDelWl, lblHint]);

        _lvWhitelist = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true
        };
        _lvWhitelist.Columns.Add("安全 IP 地址", 160);
        _lvWhitelist.Columns.Add("归属地 / 运营商", 260);
        _lvWhitelist.Columns.Add("备注", 260);
        _lvWhitelist.Columns.Add("添加时间", 160);

        page.Controls.Add(_lvWhitelist);
        page.Controls.Add(toolbar);
        return page;
    }

    private TabPage BuildHistoryTab()
    {
        var page = new TabPage("📊 IP 跳变与稳定性历史") { BackColor = Color.White, Padding = new Padding(10) };

        var topBar = new FlowLayoutPanel { Dock = DockStyle.Top, Height = 38, FlowDirection = FlowDirection.LeftToRight, WrapContents = false };
        _lblHistoryStats = new Label
        {
            Text = "加载统计中...",
            ForeColor = Color.FromArgb(30, 41, 59),
            Font = new Font("Microsoft YaHei UI", 9f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 7, 18, 0)
        };
        var btnExport = CreateStyledButton("导出 CSV", Color.FromArgb(241, 245, 249), Color.FromArgb(15, 23, 42), 95, 28);
        var btnClear = CreateStyledButton("清空历史", Color.FromArgb(254, 242, 242), Color.FromArgb(185, 28, 28), 95, 28);

        btnExport.Click += (_, _) => ExportHistoryCsv();
        btnClear.Click += (_, _) =>
        {
            if (MessageBox.Show("确定清空所有 IP 历史记录吗？", "确认", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
            {
                IpHistoryStore.Clear();
                RefreshHistoryView();
            }
        };
        topBar.Controls.AddRange([_lblHistoryStats, btnExport, btnClear]);

        _lvHistory = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true
        };
        _lvHistory.Columns.Add("时间", 138);
        _lvHistory.Columns.Add("事件", 86);
        _lvHistory.Columns.Add("原 IP", 122);
        _lvHistory.Columns.Add("当前 IP", 122);
        _lvHistory.Columns.Add("归属地 / 运营商", 190);
        _lvHistory.Columns.Add("详情", 250);

        page.Controls.Add(_lvHistory);
        page.Controls.Add(topBar);
        return page;
    }

    private TabPage BuildLogTab()
    {
        var page = new TabPage("📜 实时监控日志") { BackColor = Color.White, Padding = new Padding(8) };
        _rtbLog = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(226, 232, 240),
            Font = new Font("Consolas", 9f),
            BorderStyle = BorderStyle.None
        };
        page.Controls.Add(_rtbLog);
        return page;
    }

    private static Button CreateStyledButton(string text, Color back, Color fore, int width, int height = 34)
    {
        var btn = new Button
        {
            Text = text,
            BackColor = back,
            ForeColor = fore,
            FlatStyle = FlatStyle.Flat,
            Width = width,
            Height = height,
            Cursor = Cursors.Hand,
            Font = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Bold),
            Margin = new Padding(0, 0, 8, 0)
        };
        btn.FlatAppearance.BorderSize = 1;
        btn.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
        return btn;
    }

    private void InitializeTray()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开主界面", null, (_, _) => ShowMainWindow());
        menu.Items.Add(new ToolStripSeparator());
        _trayMenuRestore = new ToolStripMenuItem("🔓 手动恢复网络", null, (_, _) => HandleManualRestore());
        _trayMenuGrace = new ToolStripMenuItem("🔄 换节点宽限 (30秒)", null, (_, _) => HandleGraceButtonClick());
        _trayMenuTrip = new ToolStripMenuItem("🔒 立即手动熔断", null, (_, _) => HandleManualTrip());
        _trayMenuToggle = new ToolStripMenuItem("⏸ 暂停监控", null, (_, _) => ToggleMonitoring());
        menu.Items.Add(_trayMenuRestore);
        menu.Items.Add(_trayMenuGrace);
        menu.Items.Add(_trayMenuTrip);
        menu.Items.Add(_trayMenuToggle);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("彻底退出程序", null, (_, _) => HandleRealExit());

        _trayIcon = new NotifyIcon
        {
            ContextMenuStrip = menu,
            Text = "IPGuardBreaker v2.0",
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();
        UpdateTrayIcon(Color.FromArgb(22, 163, 74));
    }

    private void InitializeTimers()
    {
        // 1-second UI ticker for live grace countdown
        _uiTickTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _uiTickTimer.Tick += (_, _) =>
        {
            if (_monitor.IsInGracePeriod)
            {
                UpdateAllVisualStates();
            }
        };
        _uiTickTimer.Start();

        // 10-second anti-update-bypass watcher while tripped
        _antiUpdateTimer = new System.Windows.Forms.Timer { Interval = 10000 };
        _antiUpdateTimer.Tick += (_, _) => CheckForNewExecutablesDuringTrip();
        _antiUpdateTimer.Start();
    }

    private void BindEvents()
    {
        _btnRestore.Click += (_, _) => HandleManualRestore();
        _btnManualTrip.Click += (_, _) => HandleManualTrip();
        _btnGraceSwitch.Click += (_, _) => HandleGraceButtonClick();
        _btnLockBaseline.Click += (_, _) => HandleLockBaseline();
        _btnToggleMonitor.Click += (_, _) => ToggleMonitoring();
        _btnCheckNow.Click += async (_, _) =>
        {
            _btnCheckNow.Enabled = false;
            try
            {
                await _monitor.CheckNowAsync(evaluateTrip: _monitor.IsRunning && !_monitor.IsInGracePeriod);
            }
            finally
            {
                _btnCheckNow.Enabled = true;
            }
        };

        _numMaxDeviations.ValueChanged += (_, _) =>
        {
            _config.MaxAllowedDeviations = (int)_numMaxDeviations.Value;
            _config.Save();
            UpdateAllVisualStates();
        };
        _numIntervalSec.ValueChanged += (_, _) =>
        {
            _config.CheckIntervalSeconds = (int)_numIntervalSec.Value;
            _config.Save();
        };
        _numGraceSec.ValueChanged += (_, _) =>
        {
            _config.SwitchNodeGraceSeconds = (int)_numGraceSec.Value;
            _config.Save();
            UpdateAllVisualStates();
        };
        _chkCountNetErr.CheckedChanged += (_, _) =>
        {
            _config.CountNetworkErrorAsDeviation = _chkCountNetErr.Checked;
            _config.Save();
        };
        _chkMinimizeTray.CheckedChanged += (_, _) =>
        {
            _config.MinimizeToTrayOnClose = _chkMinimizeTray.Checked;
            _config.Save();
        };
        _chkAutoStandby.CheckedChanged += (_, _) =>
        {
            _config.AutoStandbyWhenNoProxy = _chkAutoStandby.Checked;
            _config.Save();
            AppendLog(
                _config.AutoStandbyWhenNoProxy
                    ? "已启用【开代理后自动监控】：未开代理且无 AI 软件运行时将自动静默待机。"
                    : "已关闭自动待机，将持续监控出口 IP。",
                Color.LightSkyBlue);
            UpdateAllVisualStates();
        };
        _chkInstantBareTrip.CheckedChanged += (_, _) =>
        {
            _config.InstantTripOnBareProtectedApp = _chkInstantBareTrip.Checked;
            _config.Save();
            AppendLog(
                _config.InstantTripOnBareProtectedApp
                    ? "已启用【未开代理运行 AI 立即瞬断】：检测到裸连运行受保护软件将在 1 秒内直接熔断。"
                    : "已关闭裸连瞬断。",
                Color.Gold);
        };
        _chkBlockedRegion.CheckedChanged += (_, _) =>
        {
            _config.InstantTripOnBlockedRegion = _chkBlockedRegion.Checked;
            _config.Save();
            AppendLog(
                _config.InstantTripOnBlockedRegion
                    ? $"已启用【高危禁区 0 容忍瞬断】：命中 [{_config.BlockedCountryCodes}] 立即断网。"
                    : "已关闭高危禁区瞬断。",
                Color.Gold);
        };
        _txtBlockedCodes.Leave += (_, _) =>
        {
            var normalized = string.Join(",", _txtBlockedCodes.Text
                .Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim().ToUpperInvariant())
                .Distinct());
            _txtBlockedCodes.Text = normalized;
            _config.BlockedCountryCodes = normalized;
            _config.Save();
        };
        _chkWhitelistMode.CheckedChanged += (_, _) =>
        {
            _config.UseWhitelistMode = _chkWhitelistMode.Checked;
            // Automatically seed baseline IP into whitelist if whitelist is empty
            if (_config.UseWhitelistMode && _config.Whitelist.Count == 0 && !string.IsNullOrWhiteSpace(_config.BaselineIp))
            {
                _config.Whitelist.Add(new WhitelistIpEntry
                {
                    Ip = _config.BaselineIp,
                    GeoLabel = _config.BaselineGeoLabel ?? "",
                    Note = "原基准 IP",
                    AddedAt = DateTime.Now
                });
                RefreshWhitelistView();
            }
            _config.Save();
            AppendLog(
                _config.UseWhitelistMode
                    ? $"已切换为【多 IP 安全白名单模式】（当前白名单 {_config.Whitelist.Count} 个 IP）。"
                    : "已切换为【单 IP 严锁模式】。",
                Color.LightSkyBlue);
            UpdateAllVisualStates();
        };
        _chkAutoStart.CheckedChanged += (_, _) => HandleAutoStartToggle();

        _lvTargets.ItemChecked += (_, e) =>
        {
            if (_suppressListCheckEvent || e.Item.Tag is not ProtectedTarget target)
                return;
            target.Enabled = e.Item.Checked;
            _config.Save();
        };

        _monitor.BaselineAutoLocked += (ip, geo) => BeginInvoke(() =>
        {
            AppendLog($"已自动锁定首个安全基准 IP: {ip} [{geo}]", Color.LightSkyBlue);
            AppConfig.AppendAuditLog($"自动锁定基准 IP: {ip} [{geo}]");
            RefreshWhitelistView();
            UpdateAllVisualStates();
        });

        _monitor.ProbeCompleted += (result, deviations) => BeginInvoke(() => OnProbeCompletedUi(result, deviations));

        _monitor.TripTriggered += (reason, _) => BeginInvoke(() => TriggerCircuitBreaker(reason, isManual: false));

        _monitor.StandbyStateChanged += (standingBy, reason) => BeginInvoke(() =>
        {
            AppendLog(reason, standingBy ? Color.Silver : Color.LightGreen);
            AppConfig.AppendAuditLog(reason);
            if (standingBy)
            {
                _lblCurrentIp.Text = "待机中";
                _lblCurrentGeo.Text = "归属地: --";
                _lblProxyChannel.Text = "通道: 未开代理 (静默待机)";
            }
            else if (!reason.Contains("持续监控"))
            {
                _trayIcon.ShowBalloonTip(
                    3500,
                    reason.StartsWith("⚠️") ? "⚠️ 检测到未开代理运行 AI" : "🟢 代理已开启 · 自动启动监控",
                    reason,
                    reason.StartsWith("⚠️") ? ToolTipIcon.Warning : ToolTipIcon.Info);
            }
            UpdateAllVisualStates();
        });

        _monitor.GracePeriodEnded += (lockedIp, lockedGeo) => BeginInvoke(() =>
        {
            var msg = !string.IsNullOrWhiteSpace(lockedIp)
                ? $"🟢 换节点宽限结束，已自动锁定新基准 IP: {lockedIp} [{lockedGeo ?? "未知"}]，恢复全程保护！"
                : "🟢 换节点宽限结束，已恢复全程监控保护。";
            AppendLog(msg, Color.LightGreen);
            AppConfig.AppendAuditLog(msg);
            _trayIcon.ShowBalloonTip(4000, "换节点宽限结束", msg, ToolTipIcon.Info);
            RefreshWhitelistView();
            UpdateAllVisualStates();
        });

        _monitor.HistoryRecorded += _ => BeginInvoke(RefreshHistoryView);
    }

    private void SyncInitialBreakerState()
    {
        try
        {
            _activeFilterCount = _wfp.GetActiveBlockedFilterCount();
            if (_activeFilterCount > 0)
            {
                _isTripped = true;
                _blockedExeSnapshot = new HashSet<string>(
                    WfpFirewallEngine.ResolveTargetExecutables(_config.Targets),
                    StringComparer.OrdinalIgnoreCase);
                _config.BreakerTrippedPersisted = true;
                _config.Save();
                AppendLog(
                    $"检测到系统底层仍有 {_activeFilterCount} 条持久化 WFP 熔断规则正在生效！已保持熔断锁定状态，等待手动恢复。",
                    Color.OrangeRed);
            }
            else if (_config.BreakerTrippedPersisted)
            {
                _config.BreakerTrippedPersisted = false;
                _config.Save();
            }
        }
        catch (Exception ex)
        {
            AppendLog($"读取 WFP 熔断状态失败: {ex.Message}", Color.OrangeRed);
        }
    }

    private void CheckForNewExecutablesDuringTrip()
    {
        if (!_isTripped)
            return;

        try
        {
            var currentExes = WfpFirewallEngine.ResolveTargetExecutables(_config.Targets);
            var newlyAppeared = currentExes.Where(e => !_blockedExeSnapshot.Contains(e)).ToList();
            if (newlyAppeared.Count == 0)
                return;

            var blockResult = _wfp.BlockExecutables(currentExes, _config.LastTripReason ?? "熔断期间防更新绕过自动补齐");
            int killed = TcpConnectionTerminator.TerminateConnectionsForExecutables(newlyAppeared);
            _blockedExeSnapshot = new HashSet<string>(currentExes, StringComparer.OrdinalIgnoreCase);
            _activeFilterCount = blockResult.FiltersAdded;

            var names = string.Join(", ", newlyAppeared.Select(Path.GetFileName));
            var msg = $"🛡 防更新绕过：熔断期间检测到目录新增程序 ({names})，已自动补齐 WFP 规则（现共 {_activeFilterCount} 条）并断开 {killed} 条连接！";
            AppendLog(msg, Color.Gold);
            AppConfig.AppendAuditLog(msg);
            RefreshTargetList();
            UpdateAllVisualStates();
        }
        catch (Exception ex)
        {
            AppendLog($"防更新绕过补齐规则失败: {ex.Message}", Color.SandyBrown);
        }
    }

    private void OnProbeCompletedUi(IpProbeResult result, int deviations)
    {
        _lblLastCheck.Text = $"最近检测: {result.CheckedAt:HH:mm:ss}";
        _lblProxyChannel.Text = $"通道: {result.ProxyChannel}";

        if (result.Success && !string.IsNullOrWhiteSpace(result.IpAddress))
        {
            _lblCurrentIp.Text = result.IpAddress;
            var geoText = result.GeoInfo?.DisplayLabel ?? "归属地未知";
            var cc = result.GeoInfo?.CountryCode ?? "";
            bool isBlockedCountry = !string.IsNullOrWhiteSpace(cc) && _config.GetBlockedCountrySet().Contains(cc);
            _lblCurrentGeo.Text = isBlockedCountry ? $"⚠ 禁区: {geoText}" : $"归属地: {geoText}";
            _lblCurrentGeo.ForeColor = isBlockedCountry ? Color.FromArgb(220, 38, 38) : Color.FromArgb(15, 118, 110);

            if (!_isTripped && !_monitor.IsInGracePeriod && deviations > 0)
            {
                AppendLog(
                    $"⚠️ IP 偏离告警 ({deviations}/{_config.MaxAllowedDeviations + 1})：当前 {result.IpAddress} [{geoText}] ({result.ProxyChannel})",
                    Color.Gold);
                AppConfig.AppendAuditLog($"IP偏离({deviations}/{_config.MaxAllowedDeviations + 1}): 当前={result.IpAddress} [{geoText}], 通道={result.ProxyChannel}");

                if (deviations <= _config.MaxAllowedDeviations)
                {
                    _trayIcon.ShowBalloonTip(
                        4000,
                        "IP 偏离告警",
                        $"当前出口 IP {result.IpAddress} [{geoText}] 不在安全基准内，连续第 {deviations} 次（超过 {_config.MaxAllowedDeviations} 次将自动熔断）",
                        ToolTipIcon.Warning);
                }
            }
        }
        else
        {
            _lblCurrentIp.Text = "探测失败";
            _lblCurrentGeo.Text = "归属地: --";
            _lblCurrentGeo.ForeColor = Color.FromArgb(180, 83, 9);
            AppendLog($"探测失败 ({result.ProxyChannel}): {result.ErrorMessage}", Color.SandyBrown);
        }

        UpdateAllVisualStates();
    }

    private void TriggerCircuitBreaker(string reason, bool isManual)
    {
        if (_isTripped && !isManual)
            return;

        try
        {
            var exes = WfpFirewallEngine.ResolveTargetExecutables(_config.Targets);
            if (exes.Count == 0)
            {
                MessageBox.Show("当前没有启用的有效保护软件路径，无法执行熔断。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var blockResult = _wfp.BlockExecutables(exes, reason);
            int killedSockets = TcpConnectionTerminator.TerminateConnectionsForExecutables(exes);

            _isTripped = true;
            _activeFilterCount = blockResult.FiltersAdded;
            _blockedExeSnapshot = new HashSet<string>(exes, StringComparer.OrdinalIgnoreCase);

            _config.BreakerTrippedPersisted = true;
            _config.LastTripReason = reason;
            _config.LastTrippedAt = DateTime.Now;
            _config.Save();

            IpHistoryStore.Add(new IpHistoryEntry
            {
                EventType = isManual ? "手动熔断" : "自动熔断",
                PreviousIp = _config.BaselineIp ?? "",
                CurrentIp = _monitor.LastDetectedIp ?? "未知",
                GeoLabel = _monitor.LastDetectedGeo?.DisplayLabel ?? "",
                ProxyChannel = _monitor.LastProxyChannel,
                Detail = $"{reason} | 拦截 {blockResult.ExecutablesMatched} 个程序，断开 {killedSockets} 条连接"
            });
            RefreshHistoryView();

            AppendLog("============================================================", Color.OrangeRed);
            AppendLog($"🔴 熔断已触发！原因: {reason}", Color.OrangeRed);
            AppendLog(
                $"已为 {blockResult.ExecutablesMatched} 个可执行文件写入 {blockResult.FiltersAdded} 条持久化 WFP 拦截规则（IPv4+IPv6，含 127.0.0.1 代理），并强制断开 {killedSockets} 条活动 TCP 连接。",
                Color.Tomato);
            AppendLog("熔断期间还将每 10 秒监测目录新增 EXE 防自动更新绕过；仅在您点击【手动恢复网络】后解除。", Color.Gold);
            AppendLog("============================================================", Color.OrangeRed);

            foreach (var warn in blockResult.Warnings)
                AppendLog($"  [提示] {warn}", Color.SandyBrown);

            AppConfig.AppendAuditLog($"[TRIP] 原因={reason} | EXEs={blockResult.ExecutablesMatched} | WFP规则={blockResult.FiltersAdded} | 断开TCP={killedSockets}");

            _trayIcon.ShowBalloonTip(
                8000,
                "🔴 已自动熔断受保护软件网络！",
                $"{reason}\n已断网 {blockResult.ExecutablesMatched} 个程序并切断 {killedSockets} 条连接。请确认节点 IP 稳定后手动恢复。",
                ToolTipIcon.Error);

            UpdateAllVisualStates();

            if (!isManual)
            {
                ShowTopmostTripAlert(reason, blockResult.ExecutablesMatched, blockResult.FiltersAdded, killedSockets);
            }
        }
        catch (Exception ex)
        {
            AppendLog($"❌ 执行熔断失败: {ex.Message}", Color.Red);
            MessageBox.Show($"执行 WFP 熔断失败：\n{ex.Message}", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void HandleManualTrip()
    {
        var res = MessageBox.Show(
            "确定立即手动熔断受保护软件的网络吗？\n\n熔断后，Antigravity / Gemini 等目标程序将被彻底断网（直连、TUN 及本地代理均被拦截），直到您手动点击【手动恢复网络】。",
            "确认手动熔断",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);

        if (res == DialogResult.Yes)
            TriggerCircuitBreaker("用户手动触发紧急熔断", isManual: true);
    }

    private void HandleGraceButtonClick()
    {
        if (_isTripped)
        {
            MessageBox.Show("当前正处于【已熔断】状态，请先切好稳定节点后点击【🔓 手动恢复网络】。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (_monitor.IsInGracePeriod)
        {
            _monitor.EndGracePeriodNow(applyAutoLock: true);
            return;
        }

        int sec = _config.SwitchNodeGraceSeconds;
        _monitor.StartGracePeriod(sec, autoLockNewIp: true);
        if (!_monitor.IsRunning)
            _monitor.Start();

        AppendLog($"🟣 已开启【换节点宽限模式】({sec} 秒)：现在可安心在 Clash 切换节点，倒计时结束后将自动锁定新 IP 并恢复保护。", Color.Violet);
        AppConfig.AppendAuditLog($"开启换节点宽限 ({sec}秒)");
        _trayIcon.ShowBalloonTip(3000, $"🟣 换节点宽限已开启 ({sec}秒)", "可安心切换 Clash 节点，宽限结束后自动锁定新节点 IP。", ToolTipIcon.Info);
        UpdateAllVisualStates();
    }

    private void HandleManualRestore()
    {
        if (!_isTripped)
            return;

        var curIp = _monitor.LastDetectedIp ?? "未知";
        var curGeo = _monitor.LastDetectedGeo?.DisplayLabel ?? "未知归属地";
        var isAllowed = !string.IsNullOrWhiteSpace(_monitor.LastDetectedIp) && _config.IsIpAllowed(curIp);

        string prompt = isAllowed
            ? $"当前出口 IP ({curIp} [{curGeo}]) 在安全基准/白名单内。\n\n确定解除 WFP 断网规则并恢复网络吗？"
            : $"⚠️ 注意：当前出口 IP ({curIp} [{curGeo}]) 与当前安全基准/白名单不一致！\n\n" +
              "• 点【是(Y)】：恢复网络，并将当前 IP 设为新安全基准（白名单模式下同步加入白名单）\n" +
              "• 点【否(N)】：仅恢复网络（保留原基准/白名单，若 IP 仍不符将继续触发告警与熔断）\n" +
              "• 点【取消】：继续保持断网熔断状态";

        DialogResult choice;
        if (isAllowed)
        {
            var r = MessageBox.Show(prompt, "确认手动恢复网络", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (r != DialogResult.Yes) return;
            choice = DialogResult.No;
        }
        else
        {
            choice = MessageBox.Show(prompt, "确认手动恢复网络", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Warning);
            if (choice == DialogResult.Cancel) return;
        }

        try
        {
            int removed = _wfp.UnblockAll();
            _isTripped = false;
            _activeFilterCount = 0;
            _blockedExeSnapshot.Clear();
            _monitor.ResetDeviationCount();

            _config.BreakerTrippedPersisted = false;
            if (choice == DialogResult.Yes && !string.IsNullOrWhiteSpace(_monitor.LastDetectedIp))
            {
                _config.BaselineIp = _monitor.LastDetectedIp;
                _config.BaselineGeoLabel = _monitor.LastDetectedGeo?.DisplayLabel;
                _config.BaselineLockedAt = DateTime.Now;
                if (_config.UseWhitelistMode &&
                    !_config.Whitelist.Any(w => string.Equals(w.Ip, _monitor.LastDetectedIp, StringComparison.OrdinalIgnoreCase)))
                {
                    _config.Whitelist.Add(new WhitelistIpEntry
                    {
                        Ip = _monitor.LastDetectedIp,
                        GeoLabel = _monitor.LastDetectedGeo?.DisplayLabel ?? "",
                        Note = "恢复时加入",
                        AddedAt = DateTime.Now
                    });
                    RefreshWhitelistView();
                }
                AppendLog($"已同步将当前 IP ({_config.BaselineIp} [{_config.BaselineGeoLabel}]) 更新为新安全基准。", Color.LightSkyBlue);
            }
            _config.Save();

            IpHistoryStore.Add(new IpHistoryEntry
            {
                EventType = "手动恢复",
                PreviousIp = "",
                CurrentIp = curIp,
                GeoLabel = curGeo,
                ProxyChannel = _monitor.LastProxyChannel,
                Detail = $"用户手动恢复网络，清除 {removed} 条 WFP 规则"
            });
            RefreshHistoryView();

            AppendLog($"🟢 用户手动恢复网络成功！已清理 {removed} 条 WFP 拦截规则。", Color.LightGreen);
            AppConfig.AppendAuditLog($"[RESTORE] 手动恢复网络，清理 WFP 规则={removed}，基准IP={_config.BaselineIp}");

            _trayIcon.ShowBalloonTip(4000, "🟢 网络已手动恢复", $"已解除 {removed} 条 WFP 拦截规则，继续监控出口 IP。", ToolTipIcon.Info);
            UpdateAllVisualStates();
        }
        catch (Exception ex)
        {
            AppendLog($"❌ 恢复网络失败: {ex.Message}", Color.Red);
            MessageBox.Show($"清理 WFP 规则失败：\n{ex.Message}", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void HandleLockBaseline()
    {
        if (string.IsNullOrWhiteSpace(_monitor.LastDetectedIp))
        {
            MessageBox.Show("尚未获取到有效出口 IP，请先点【🔍 立即检测】或确认代理已开启。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var prevIp = _config.BaselineIp ?? "";
        var geo = _monitor.LastDetectedGeo?.DisplayLabel ?? "";
        _config.BaselineIp = _monitor.LastDetectedIp;
        _config.BaselineGeoLabel = geo;
        _config.BaselineLockedAt = DateTime.Now;
        _config.Save();
        _monitor.ResetDeviationCount();

        IpHistoryStore.Add(new IpHistoryEntry
        {
            EventType = "锁定基准",
            PreviousIp = prevIp,
            CurrentIp = _config.BaselineIp,
            GeoLabel = geo,
            ProxyChannel = _monitor.LastProxyChannel,
            Detail = "用户手动锁定安全基准 IP"
        });
        RefreshHistoryView();

        AppendLog($"📌 已手动锁定安全基准 IP: {_config.BaselineIp} [{geo}]（通道: {_monitor.LastProxyChannel}）", Color.LightSkyBlue);
        AppConfig.AppendAuditLog($"手动锁定基准 IP: {_config.BaselineIp} [{geo}]");
        UpdateAllVisualStates();
    }

    private void ToggleMonitoring()
    {
        if (_monitor.IsRunning)
        {
            _monitor.Stop();
            AppendLog("⏸ 监控已手动暂停。", Color.Silver);
        }
        else
        {
            _monitor.ResetDeviationCount();
            _monitor.Start();
            AppendLog("▶ 监控已恢复运行。", Color.LightGreen);
        }
        UpdateAllVisualStates();
    }

    private void UpdateAllVisualStates()
    {
        _lblBaselineHeader.Text = _config.UseWhitelistMode
            ? $"安全基准 + 白名单放行（共 {_config.Whitelist.Count} 个安全 IP）"
            : "锁定安全基准 IP（单 IP 严锁）";
        _lblBaselineIp.Text = string.IsNullOrWhiteSpace(_config.BaselineIp) ? "未锁定" : _config.BaselineIp;
        _lblBaselineGeo.Text = !string.IsNullOrWhiteSpace(_config.BaselineGeoLabel)
            ? $"{_config.BaselineGeoLabel}  ({(_config.BaselineLockedAt.HasValue ? _config.BaselineLockedAt.Value.ToString("MM-dd HH:mm") : "")})"
            : (_config.BaselineLockedAt.HasValue ? $"锁定于 {_config.BaselineLockedAt.Value:MM-dd HH:mm:ss}" : "点击下方按钮锁定当前 IP");

        int tripAt = _config.MaxAllowedDeviations + 1;
        _lblDeviation.Text = $"{_monitor.ConsecutiveDeviations} / {tripAt}";
        _lblDeviation.ForeColor = _isTripped
            ? Color.FromArgb(220, 38, 38)
            : _monitor.ConsecutiveDeviations > 0
                ? Color.FromArgb(217, 119, 6)
                : Color.FromArgb(22, 163, 74);

        _btnRestore.Enabled = _isTripped;
        _trayMenuRestore.Enabled = _isTripped;
        _btnToggleMonitor.Text = _monitor.IsRunning ? "⏸ 暂停监控" : "▶ 恢复监控";
        _trayMenuToggle.Text = _monitor.IsRunning ? "⏸ 暂停监控" : "▶ 恢复监控";

        if (_monitor.IsInGracePeriod)
        {
            int rem = _monitor.GraceRemainingSeconds;
            _btnGraceSwitch.Text = $"✅ 结束宽限({rem}s)";
            _trayMenuGrace.Text = $"✅ 提前结束宽限 ({rem}s)";
        }
        else
        {
            _btnGraceSwitch.Text = $"🔄 换节点宽限({_config.SwitchNodeGraceSeconds}s)";
            _trayMenuGrace.Text = $"🔄 换节点宽限 ({_config.SwitchNodeGraceSeconds}秒)";
        }

        if (_isTripped)
        {
            _bannerPanel.BackColor = Color.FromArgb(185, 28, 28);
            _bannerTitle.Text = $"🔴 已熔断 — 目标软件已彻底断网（{_activeFilterCount} 条 WFP 规则生效中）";
            _bannerSubtitle.Text = string.IsNullOrWhiteSpace(_config.LastTripReason)
                ? "请确认节点 IP 稳定后，点击下方【手动恢复网络】解除拦截"
                : $"触发原因: {_config.LastTripReason}";
            UpdateTrayIcon(Color.FromArgb(220, 38, 38));
            _trayIcon.Text = "IPGuardBreaker - 🔴 已熔断（需手动恢复）";
        }
        else if (_monitor.IsInGracePeriod)
        {
            int rem = _monitor.GraceRemainingSeconds;
            _bannerPanel.BackColor = Color.FromArgb(109, 40, 217);
            _bannerTitle.Text = $"🟣 换节点宽限中（剩余 {rem} 秒）— 可安心切换 Clash 节点";
            _bannerSubtitle.Text = "宽限期间暂停熔断保护，倒计时结束后将自动把当前干净节点 IP 锁定为新基准";
            UpdateTrayIcon(Color.FromArgb(124, 58, 237));
            _trayIcon.Text = $"IPGuardBreaker - 🟣 换节点宽限 ({rem}s)";
        }
        else if (!_monitor.IsRunning)
        {
            _bannerPanel.BackColor = Color.FromArgb(71, 85, 105);
            _bannerTitle.Text = "⚪ 监控已暂停";
            _bannerSubtitle.Text = "当前未检测 IP 变化；用 AI 打开代理后请点【恢复监控】";
            UpdateTrayIcon(Color.FromArgb(100, 116, 139));
            _trayIcon.Text = "IPGuardBreaker - ⚪ 已暂停";
        }
        else if (_monitor.IsStandingBy)
        {
            _bannerPanel.BackColor = Color.FromArgb(51, 65, 85);
            _bannerTitle.Text = "🔵 静默待机中 · 等待您开启 Clash 代理";
            _bannerSubtitle.Text = "当前未开代理且无受保护 AI 软件运行（零网络探测）；开启代理后自动监控，裸连开 AI 将立即瞬断";
            UpdateTrayIcon(Color.FromArgb(59, 130, 246));
            _trayIcon.Text = "IPGuardBreaker - 🔵 待机中（等待开代理）";
        }
        else if (_monitor.ConsecutiveDeviations > 0)
        {
            _bannerPanel.BackColor = Color.FromArgb(217, 119, 6);
            _bannerTitle.Text = $"🟠 警告：出口 IP 已连续偏离 {_monitor.ConsecutiveDeviations} 次（第 {tripAt} 次将自动熔断）";
            _bannerSubtitle.Text = $"当前 IP: {_monitor.LastDetectedIp ?? "--"} [{_monitor.LastDetectedGeo?.DisplayLabel ?? "--"}]";
            UpdateTrayIcon(Color.FromArgb(245, 158, 11));
            _trayIcon.Text = $"IPGuardBreaker - 🟠 IP偏离 {_monitor.ConsecutiveDeviations}/{tripAt}";
        }
        else
        {
            _bannerPanel.BackColor = Color.FromArgb(22, 163, 74);
            var modeLabel = _config.UseWhitelistMode ? $"白名单模式 ({_config.Whitelist.Count} IP)" : "单基准严锁";
            _bannerTitle.Text = $"🟢 监控运行中 · 出口 IP 正常（{modeLabel}）";
            _bannerSubtitle.Text = $"偏离超过 {_config.MaxAllowedDeviations} 次（第 {tripAt} 次）熔断" +
                                   (_config.InstantTripOnBlockedRegion ? " | 高危禁区 0 容忍瞬断" : "") +
                                   (_config.InstantTripOnBareProtectedApp ? " | 裸连开 AI 瞬断" : "");
            UpdateTrayIcon(Color.FromArgb(22, 163, 74));
            var cc = _monitor.LastDetectedGeo?.CountryCode;
            var ipSummary = _monitor.LastDetectedIp ?? "检测中";
            var trayText = string.IsNullOrWhiteSpace(cc)
                ? $"IPGuardBreaker - 🟢 {ipSummary}"
                : $"IPGuardBreaker - 🟢 {ipSummary} ({cc})";
            _trayIcon.Text = trayText.Length > 63 ? trayText[..63] : trayText;
        }
    }

    #region Target / Whitelist / History Operations

    private void RefreshTargetList()
    {
        _suppressListCheckEvent = true;
        _lvTargets.BeginUpdate();
        _lvTargets.Items.Clear();

        foreach (var target in _config.Targets)
        {
            var matched = WfpFirewallEngine.ResolveTargetExecutables([new ProtectedTarget
            {
                Name = target.Name,
                Path = target.Path,
                IsDirectory = target.IsDirectory,
                Enabled = true
            }]);

            var item = new ListViewItem(target.Name) { Checked = target.Enabled, Tag = target };
            item.SubItems.Add(target.IsDirectory ? "目录" : "文件");
            item.SubItems.Add($"{matched.Count} 个");
            item.SubItems.Add(target.Path);
            if (matched.Count == 0) item.ForeColor = Color.Gray;
            _lvTargets.Items.Add(item);
        }

        _lvTargets.EndUpdate();
        _suppressListCheckEvent = false;
    }

    private void RefreshWhitelistView()
    {
        _lvWhitelist.BeginUpdate();
        _lvWhitelist.Items.Clear();
        foreach (var entry in _config.Whitelist)
        {
            var item = new ListViewItem(entry.Ip) { Tag = entry };
            item.SubItems.Add(string.IsNullOrWhiteSpace(entry.GeoLabel) ? "--" : entry.GeoLabel);
            item.SubItems.Add(entry.Note);
            item.SubItems.Add(entry.AddedAt.ToString("yyyy-MM-dd HH:mm"));
            _lvWhitelist.Items.Add(item);
        }
        _lvWhitelist.EndUpdate();
    }

    private void RefreshHistoryView()
    {
        var entries = IpHistoryStore.Load();
        _lvHistory.BeginUpdate();
        _lvHistory.Items.Clear();

        var today = DateTime.Today;
        int todayJumps = entries.Count(e => e.Timestamp >= today && e.EventType == "IP跳变");
        int totalTrips = entries.Count(e => e.EventType.Contains("熔断") || e.EventType.Contains("瞬断"));
        _lblHistoryStats.Text = $"今日 IP 跳变: {todayJumps} 次   |   历史熔断/瞬断: {totalTrips} 次   |   记录总计: {entries.Count} 条";

        foreach (var e in entries.Take(300))
        {
            var item = new ListViewItem(e.Timestamp.ToString("MM-dd HH:mm:ss"));
            item.SubItems.Add(e.EventType);
            item.SubItems.Add(e.PreviousIp);
            item.SubItems.Add(e.CurrentIp);
            item.SubItems.Add(e.GeoLabel);
            item.SubItems.Add(e.Detail);

            if (e.EventType.Contains("熔断") || e.EventType.Contains("瞬断"))
                item.ForeColor = Color.FromArgb(185, 28, 28);
            else if (e.EventType == "IP跳变")
                item.ForeColor = Color.FromArgb(180, 83, 9);
            else if (e.EventType == "手动恢复" || e.EventType == "锁定基准")
                item.ForeColor = Color.FromArgb(22, 101, 52);

            _lvHistory.Items.Add(item);
        }
        _lvHistory.EndUpdate();
    }

    private void AddCurrentIpToWhitelist()
    {
        if (string.IsNullOrWhiteSpace(_monitor.LastDetectedIp))
        {
            MessageBox.Show("当前尚未检测到有效出口 IP。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var ip = _monitor.LastDetectedIp;
        var geo = _monitor.LastDetectedGeo?.DisplayLabel ?? "";
        var cc = _monitor.LastDetectedGeo?.CountryCode ?? "";

        if (!string.IsNullOrWhiteSpace(cc) && _config.GetBlockedCountrySet().Contains(cc))
        {
            var r = MessageBox.Show(
                $"⚠️ 当前 IP ({ip} [{geo}]) 属于高危禁区 ({cc})，确定仍要加入白名单吗？",
                "高危地区警告",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (r != DialogResult.Yes) return;
        }

        if (_config.Whitelist.Any(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase)))
        {
            MessageBox.Show($"IP {ip} 已在安全白名单中。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var note = PromptText("添加白名单备注", $"为 {ip} [{geo}] 输入备注（例如：日本主力节点）：", geo);
        if (note == null) return;

        _config.Whitelist.Add(new WhitelistIpEntry
        {
            Ip = ip,
            GeoLabel = geo,
            Note = note,
            AddedAt = DateTime.Now
        });
        _config.Save();
        RefreshWhitelistView();
        UpdateAllVisualStates();
        AppendLog($"✅ 已将 {ip} [{geo}] 加入安全 IP 白名单。", Color.LightGreen);
    }

    private void AddManualIpToWhitelist()
    {
        var ipText = PromptText("手动添加安全 IP", "请输入要放行的 IPv4/IPv6 地址：", "");
        if (string.IsNullOrWhiteSpace(ipText)) return;
        ipText = ipText.Trim();

        if (!IPAddress.TryParse(ipText, out var parsed))
        {
            MessageBox.Show("输入的 IP 地址格式不正确。", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        var ip = parsed.ToString();
        if (_config.Whitelist.Any(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase)))
        {
            MessageBox.Show($"IP {ip} 已在白名单中。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var note = PromptText("白名单备注", $"为 {ip} 输入备注（可选）：", "手动添加");
        if (note == null) return;

        var cachedGeo = _monitor.GeoLookup.GetCached(ip)?.DisplayLabel ?? "";
        _config.Whitelist.Add(new WhitelistIpEntry
        {
            Ip = ip,
            GeoLabel = cachedGeo,
            Note = note,
            AddedAt = DateTime.Now
        });
        _config.Save();
        RefreshWhitelistView();
        UpdateAllVisualStates();
        AppendLog($"✅ 已手动将 {ip} 加入安全 IP 白名单。", Color.LightGreen);
    }

    private void RemoveSelectedWhitelist()
    {
        if (_lvWhitelist.SelectedItems.Count == 0) return;
        foreach (ListViewItem item in _lvWhitelist.SelectedItems)
        {
            if (item.Tag is WhitelistIpEntry entry)
                _config.Whitelist.Remove(entry);
        }
        _config.Save();
        RefreshWhitelistView();
        UpdateAllVisualStates();
    }

    private void ExportHistoryCsv()
    {
        using var dlg = new SaveFileDialog
        {
            Title = "导出 IP 跳变与稳定性历史",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"IPGuard_History_{DateTime.Now:yyyyMMdd_HHmm}.csv"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var entries = IpHistoryStore.Load();
        var sb = new StringBuilder();
        sb.AppendLine("时间,事件,原IP,当前IP,归属地,代理通道,详情");
        foreach (var e in entries)
        {
            sb.AppendLine($"\"{e.Timestamp:yyyy-MM-dd HH:mm:ss}\",\"{CsvEsc(e.EventType)}\",\"{CsvEsc(e.PreviousIp)}\",\"{CsvEsc(e.CurrentIp)}\",\"{CsvEsc(e.GeoLabel)}\",\"{CsvEsc(e.ProxyChannel)}\",\"{CsvEsc(e.Detail)}\"");
        }
        File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
        MessageBox.Show($"已导出 {entries.Count} 条记录到：\n{dlg.FileName}", "导出成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private static string CsvEsc(string s) => (s ?? "").Replace("\"", "\"\"");

    private string? PromptText(string title, string label, string defaultValue)
    {
        using var f = new Form
        {
            Text = title,
            Size = new Size(440, 165),
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false
        };
        var lbl = new Label { Text = label, Location = new Point(14, 14), AutoSize = true };
        var txt = new TextBox { Text = defaultValue, Location = new Point(14, 42), Width = 394 };
        var ok = new Button { Text = "确定", DialogResult = DialogResult.OK, Location = new Point(236, 82), Width = 80, Height = 30 };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Location = new Point(326, 82), Width = 80, Height = 30 };
        f.AcceptButton = ok;
        f.CancelButton = cancel;
        f.Controls.AddRange([lbl, txt, ok, cancel]);
        return f.ShowDialog(this) == DialogResult.OK ? txt.Text : null;
    }

    private void AddExeTarget()
    {
        using var dlg = new OpenFileDialog { Title = "选择要纳入熔断保护的程序 (.exe)", Filter = "可执行文件 (*.exe)|*.exe" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        if (_config.Targets.Any(t => string.Equals(t.Path, dlg.FileName, StringComparison.OrdinalIgnoreCase))) return;

        _config.Targets.Add(new ProtectedTarget { Name = Path.GetFileNameWithoutExtension(dlg.FileName), Path = dlg.FileName, IsDirectory = false, Enabled = true });
        _config.Save();
        RefreshTargetList();
        AppendLog($"已添加保护程序: {dlg.FileName}", Color.LightSkyBlue);
        OfferReapplyIfTripped();
    }

    private void AddDirectoryTarget()
    {
        using var dlg = new FolderBrowserDialog { Description = "选择软件安装目录（自动覆盖其内部及子目录的所有 .exe，软件更新后仍有效）", UseDescriptionForTitle = true };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        if (_config.Targets.Any(t => string.Equals(t.Path, dlg.SelectedPath, StringComparison.OrdinalIgnoreCase))) return;

        _config.Targets.Add(new ProtectedTarget { Name = $"{Path.GetFileName(dlg.SelectedPath)} (目录全套)", Path = dlg.SelectedPath, IsDirectory = true, Enabled = true });
        _config.Save();
        RefreshTargetList();
        AppendLog($"已添加保护目录: {dlg.SelectedPath}", Color.LightSkyBlue);
        OfferReapplyIfTripped();
    }

    private void ShowQuickAddDialog()
    {
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var progFiles86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        var candidates = new (string Name, string Path, bool IsDir)[]
        {
            ("Google Chrome 浏览器", Path.Combine(progFiles, "Google", "Chrome", "Application", "chrome.exe"), false),
            ("Microsoft Edge 浏览器", Path.Combine(progFiles86, "Microsoft", "Edge", "Application", "msedge.exe"), false),
            ("Claude 桌面端", Path.Combine(localApp, "AnthropicClaude"), true),
            ("Cursor IDE", Path.Combine(localApp, "Programs", "cursor"), true),
            ("ChatGPT 桌面端", Path.Combine(localApp, "OpenAI", "ChatGPT"), true),
            ("VS Code", Path.Combine(localApp, "Programs", "Microsoft VS Code"), true)
        };

        var available = candidates
            .Where(c => (c.IsDir ? Directory.Exists(c.Path) : File.Exists(c.Path)) &&
                        !_config.Targets.Any(t => string.Equals(t.Path, c.Path, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        if (available.Count == 0)
        {
            MessageBox.Show("未检测到其他尚未添加的常见 AI 软件或浏览器。", "一键扫描", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        using var picker = new Form { Text = "选择要加入熔断保护的软件", Size = new Size(520, 320), StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false };
        var clb = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true };
        foreach (var item in available) clb.Items.Add($"{item.Name}  —  {item.Path}", false);
        var btnOk = new Button { Text = "添加所选", Dock = DockStyle.Bottom, Height = 36, DialogResult = DialogResult.OK };
        picker.Controls.AddRange([clb, btnOk]);

        if (picker.ShowDialog(this) != DialogResult.OK) return;

        int added = 0;
        for (int i = 0; i < clb.Items.Count; i++)
        {
            if (clb.GetItemChecked(i))
            {
                var c = available[i];
                _config.Targets.Add(new ProtectedTarget { Name = c.Name, Path = c.Path, IsDirectory = c.IsDir, Enabled = true });
                added++;
            }
        }
        if (added > 0)
        {
            _config.Save();
            RefreshTargetList();
            AppendLog($"通过一键扫描新增 {added} 项保护目标。", Color.LightSkyBlue);
            OfferReapplyIfTripped();
        }
    }

    private void RemoveSelectedTargets()
    {
        if (_lvTargets.SelectedItems.Count == 0) return;
        foreach (ListViewItem item in _lvTargets.SelectedItems)
            if (item.Tag is ProtectedTarget t) _config.Targets.Remove(t);
        _config.Save();
        RefreshTargetList();
    }

    private void OfferReapplyIfTripped()
    {
        if (!_isTripped) return;
        var r = MessageBox.Show("当前正处于熔断状态，是否立即将新添加的软件也加入断网拦截？", "同步熔断规则", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
        if (r == DialogResult.Yes)
            TriggerCircuitBreaker(_config.LastTripReason ?? "熔断期间更新保护名单", isManual: true);
    }

    #endregion

    private void SyncAutoStartCheckbox()
    {
        _suppressAutoStartEvent = true;
        try { _chkAutoStart.Checked = AutoStartManager.IsEnabled(); }
        catch { _chkAutoStart.Checked = false; }
        finally { _suppressAutoStartEvent = false; }
    }

    private void HandleAutoStartToggle()
    {
        if (_suppressAutoStartEvent) return;
        try
        {
            if (_chkAutoStart.Checked)
            {
                var exePath = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
                    throw new InvalidOperationException("无法定位当前可执行文件路径");
                AutoStartManager.Enable(exePath);
                AppendLog("✅ 已注册 Windows 任务计划（最高权限）：以后开机自动免 UAC 静默驻留托盘！", Color.LightGreen);
                AppConfig.AppendAuditLog("开启开机免 UAC 静默自启");
            }
            else
            {
                AutoStartManager.Disable();
                AppendLog("已取消开机静默自启任务计划。", Color.Silver);
                AppConfig.AppendAuditLog("取消开机免 UAC 静默自启");
            }
        }
        catch (Exception ex)
        {
            AppendLog($"❌ 设置开机自启失败: {ex.Message}", Color.OrangeRed);
            MessageBox.Show($"设置开机自启失败：\n{ex.Message}", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
            SyncAutoStartCheckbox();
        }
    }

    private void ShowTopmostTripAlert(string reason, int exeCount, int filterCount, int killedSockets)
    {
        try
        {
            if (_activeAlertForm != null && !_activeAlertForm.IsDisposed)
            {
                _activeAlertForm.Close();
                _activeAlertForm.Dispose();
            }
            _activeAlertForm = new TripAlertForm(reason, exeCount, filterCount, killedSockets, ShowMainWindow);
            _activeAlertForm.Show();
        }
        catch
        {
            ShowMainWindow();
        }
    }

    private void AppendLog(string message, Color color)
    {
        if (_rtbLog.IsDisposed) return;
        if (_rtbLog.Lines.Length > 450) _rtbLog.Clear();

        _rtbLog.SelectionStart = _rtbLog.TextLength;
        _rtbLog.SelectionLength = 0;
        _rtbLog.SelectionColor = Color.FromArgb(148, 163, 184);
        _rtbLog.AppendText($"[{DateTime.Now:HH:mm:ss}] ");
        _rtbLog.SelectionColor = color;
        _rtbLog.AppendText(message + Environment.NewLine);
        _rtbLog.ScrollToCaret();
    }

    private void UpdateTrayIcon(Color badgeColor)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            using var outer = new SolidBrush(Color.FromArgb(30, 41, 59));
            g.FillEllipse(outer, 1, 1, 30, 30);
            using var inner = new SolidBrush(badgeColor);
            g.FillEllipse(inner, 5, 5, 22, 22);
            using var pen = new Pen(Color.White, 2.2f);
            g.DrawEllipse(pen, 5, 5, 22, 22);
        }

        var hIcon = bmp.GetHicon();
        var newIcon = (Icon)Icon.FromHandle(hIcon).Clone();
        DestroyIcon(hIcon);

        _trayIcon.Icon = newIcon;
        _currentTrayIcon?.Dispose();
        _currentTrayIcon = newIcon;
    }

    private void ShowMainWindow()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void HandleRealExit()
    {
        if (_isTripped)
        {
            var res = MessageBox.Show(
                "当前处于【已熔断】状态！\n\n退出本程序后，底层 WFP 断网规则仍会继续持久生效，下次重新打开本程序点【手动恢复网络】才能解除。\n\n确定退出程序吗？",
                "退出确认",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning);
            if (res != DialogResult.Yes) return;
        }
        _allowRealExit = true;
        Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowRealExit && _config.MinimizeToTrayOnClose && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            _trayIcon.ShowBalloonTip(2500, "IPGuardBreaker 已在后台继续守卫", "双击右下角托盘图标可重新打开主界面。", ToolTipIcon.Info);
            return;
        }

        _uiTickTimer.Stop();
        _antiUpdateTimer.Stop();
        _monitor.Dispose();
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _currentTrayIcon?.Dispose();
        base.OnFormClosing(e);
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
