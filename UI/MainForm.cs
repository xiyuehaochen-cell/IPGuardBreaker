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

    private ThemePalette _palette = ThemePalette.Light;
    private bool _isTripped;
    private int _activeFilterCount;
    private HashSet<string> _blockedExeSnapshot = new(StringComparer.OrdinalIgnoreCase);
    private bool _allowRealExit;
    private bool _suppressListCheckEvent;
    private bool _suppressAutoStartEvent;
    private bool _startMinimizedPending;
    private bool _layoutInitialized;
    private int _currentPageIndex;

    private System.Windows.Forms.Timer _uiTickTimer = null!;
    private System.Windows.Forms.Timer _antiUpdateTimer = null!;

    // Root & Draggable Splitters
    private SplitContainer _shellSplit = null!;
    private SplitContainer _dashSplit = null!;
    private SplitContainer _ipSplitLeft = null!;
    private SplitContainer _ipSplitRight = null!;

    // Sidebar
    private Panel _sidebarPanel = null!;
    private Label _lblBrand = null!;
    private Label _lblBrandSub = null!;
    private StatusBadge _sidebarStatusBadge = null!;
    private readonly List<NavButton> _navButtons = new();
    private ModernButton _btnSidePrepareClose = null!;
    private ModernButton _btnSideTheme = null!;
    private ModernButton _btnSideResetLayout = null!;

    // Content Pages
    private Panel _contentHost = null!;
    private readonly List<Panel> _pages = new();
    private readonly List<RoundedCard> _allCards = new();
    private readonly List<ModernButton> _allButtons = new();

    // Dashboard controls
    private Label _lblDashTitle = null!;
    private Label _lblDashSubtitle = null!;
    private StatusBadge _dashStatusBadge = null!;
    private Label _lblCurrentIp = null!;
    private Label _lblCurrentGeo = null!;
    private Label _lblProxyChannel = null!;
    private Label _lblBaselineHeader = null!;
    private Label _lblBaselineIp = null!;
    private Label _lblBaselineGeo = null!;
    private Label _lblWhitelistPreview = null!;
    private Label _lblDeviation = null!;
    private Label _lblLastCheck = null!;

    private ModernButton _btnRestore = null!;
    private ModernButton _btnManualTrip = null!;
    private ModernButton _btnGraceSwitch = null!;
    private ModernButton _btnLockBaseline = null!;
    private ModernButton _btnToggleMonitor = null!;
    private ModernButton _btnCheckNow = null!;
    private RichTextBox _rtbMiniLog = null!;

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
    private CheckBox _chkWhitelistModeQuick = null!;

    // ListViews & Full Log
    private ListView _lvTargets = null!;
    private ListView _lvWhitelist = null!;
    private ListView _lvHistory = null!;
    private Label _lblHistoryStats = null!;
    private RichTextBox _rtbFullLog = null!;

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
        SwitchPage(0);

        _monitor.Start();
        ApplyTheme(_config.DarkMode);
        UpdateAllVisualStates();
        AppendLog(
            startMinimized
                ? "开机静默启动完成，已驻留托盘（开启代理后将自动启动监控）。"
                : "IPGuardBreaker v2.2.0 启动完成。",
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
        AutoScaleMode = AutoScaleMode.Dpi;
        Text = "IPGuardBreaker — IP 跳变网络熔断卫士";
        Font = new Font("Microsoft YaHei UI", 9.2f);
        StartPosition = FormStartPosition.CenterScreen;

        var workArea = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 720);
        int defaultW = Math.Max(960, Math.Min(1160, (int)(workArea.Width * 0.88)));
        int defaultH = Math.Max(640, Math.Min(780, (int)(workArea.Height * 0.88)));
        int initW = _config.WindowWidth >= 820 ? Math.Min(_config.WindowWidth, workArea.Width) : defaultW;
        int initH = _config.WindowHeight >= 560 ? Math.Min(_config.WindowHeight, workArea.Height) : defaultH;
        Size = new Size(initW, initH);
        MinimumSize = new Size(Math.Min(820, workArea.Width), Math.Min(540, workArea.Height));

        // Root draggable shell: [Left Sidebar] ↔ [Right Content Pages]
        _shellSplit = CreateStyledSplitter(Orientation.Vertical, splitterWidth: 6);

        BuildSidebar();
        _contentHost = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(22, 18, 22, 18)
        };

        _pages.Add(BuildDashboardPage());
        _pages.Add(BuildTargetsPage());
        _pages.Add(BuildWhitelistPage());
        _pages.Add(BuildHistoryPage());
        _pages.Add(BuildSettingsPage());
        _pages.Add(BuildFullLogPage());

        foreach (var p in _pages)
        {
            p.Dock = DockStyle.Fill;
            p.Visible = false;
            _contentHost.Controls.Add(p);
        }

        _shellSplit.Panel1.Controls.Add(_sidebarPanel);
        _shellSplit.Panel2.Controls.Add(_contentHost);
        Controls.Add(_shellSplit);

        Load += (_, _) =>
        {
            ApplyTheme(_config.DarkMode);
            ApplyInitialSplitterPositions();
        };
        Shown += (_, _) =>
        {
            if (!_layoutInitialized)
                ApplyInitialSplitterPositions();
        };
        _shellSplit.SplitterMoved += (_, _) => SaveLayoutIfReady();
        _dashSplit.SplitterMoved += (_, _) => SaveLayoutIfReady();
        _ipSplitLeft.SplitterMoved += (_, _) => SaveLayoutIfReady();
        _ipSplitRight.SplitterMoved += (_, _) => SaveLayoutIfReady();
        ResizeEnd += (_, _) => SaveLayoutIfReady();
    }

    private void BuildSidebar()
    {
        _sidebarPanel = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(0)
        };

        // Top Brand + Status (AutoSize TableLayoutPanel — zero overlap at 150%+ DPI!)
        var topBox = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(14, 16, 14, 12),
            Margin = new Padding(0)
        };
        topBox.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        topBox.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        topBox.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        topBox.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        _lblBrand = new Label
        {
            Text = "IPGuardBreaker",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(2, 0, 0, 4)
        };
        _lblBrandSub = new Label
        {
            Text = "v2.2 · WFP 网络熔断卫士",
            Font = new Font("Microsoft YaHei UI", 8.2f),
            AutoSize = true,
            Margin = new Padding(3, 0, 0, 12)
        };
        _sidebarStatusBadge = new StatusBadge
        {
            Text = "监控运行中",
            Dock = DockStyle.Fill,
            Height = 32,
            MinimumSize = new Size(0, 32),
            Margin = new Padding(0)
        };
        topBox.Controls.Add(_lblBrand, 0, 0);
        topBox.Controls.Add(_lblBrandSub, 0, 1);
        topBox.Controls.Add(_sidebarStatusBadge, 0, 2);

        // Bottom Utility Buttons
        var bottomBox = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12, 8, 12, 14),
            ColumnCount = 1,
            RowCount = 3
        };
        bottomBox.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        _btnSidePrepareClose = CreateModernButton("准备关代理 (收工检查)", ButtonVariant.Secondary, dockFill: true);
        _btnSideTheme = CreateModernButton("切换深色主题", ButtonVariant.Secondary, dockFill: true);
        _btnSideResetLayout = CreateModernButton("重置窗口布局", ButtonVariant.Secondary, dockFill: true);

        bottomBox.Controls.Add(_btnSidePrepareClose, 0, 0);
        bottomBox.Controls.Add(_btnSideTheme, 0, 1);
        bottomBox.Controls.Add(_btnSideResetLayout, 0, 2);

        // Middle Nav Buttons (DockStyle.Top stacks in reverse add order, so add bottom-to-top or inside Flow/Table)
        var navHost = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(0, 6, 0, 6),
            AutoScroll = true
        };

        string[] navTitles = ["总览监控", "受保护软件", "安全白名单", "跳变历史", "规则与设置", "实时日志"];
        for (int i = navTitles.Length - 1; i >= 0; i--)
        {
            int idx = i;
            var btn = new NavButton(navTitles[i]);
            btn.Click += (_, _) => SwitchPage(idx);
            _navButtons.Insert(0, btn);
            navHost.Controls.Add(btn);
        }

        _sidebarPanel.Controls.Add(navHost);
        _sidebarPanel.Controls.Add(topBox);
        _sidebarPanel.Controls.Add(bottomBox);
    }

    private Panel BuildDashboardPage()
    {
        var page = new Panel { BackColor = Color.Transparent };

        // Clean Header Row (No harsh full-width neon banner!)
        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 2,
            Padding = new Padding(0, 0, 0, 12),
            Margin = new Padding(0)
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _lblDashTitle = new Label
        {
            Text = "总览监控",
            Font = new Font("Microsoft YaHei UI", 15f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 3)
        };
        _lblDashSubtitle = new Label
        {
            Text = "WFP 底层熔断引擎待命中：同时拦截直连、TUN 与 127.0.0.1 本地代理",
            Font = new Font("Microsoft YaHei UI", 8.8f),
            AutoSize = true,
            Margin = new Padding(0)
        };
        _dashStatusBadge = new StatusBadge
        {
            Text = "监控运行中",
            Width = 152,
            Anchor = AnchorStyles.Right,
            Margin = new Padding(12, 8, 0, 0)
        };
        header.Controls.Add(_lblDashTitle, 0, 0);
        header.Controls.Add(_lblDashSubtitle, 0, 1);
        header.Controls.Add(_dashStatusBadge, 1, 0);
        header.SetRowSpan(_dashStatusBadge, 2);

        // Draggable Vertical Split inside Dashboard: [IP Cards + Actions] ↕ [Recent Activity Console]
        _dashSplit = CreateStyledSplitter(Orientation.Horizontal, splitterWidth: 8);

        var topArea = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
        topArea.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        topArea.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // 3 draggable IP Cards
        topArea.RowStyles.Add(new RowStyle(SizeType.AutoSize));     // Action Card

        // 3 Draggable Rounded IP Cards
        _ipSplitLeft = CreateStyledSplitter(Orientation.Vertical, splitterWidth: 8);
        _ipSplitRight = CreateStyledSplitter(Orientation.Vertical, splitterWidth: 8);

        var cardCur = CreateRoundedCard(new Padding(16, 14, 16, 14));
        var colCur = CreateVerticalStack();
        colCur.Controls.Add(CreateMutedLabel("当前出口 IP"), 0, 0);
        _lblCurrentIp = new Label
        {
            Text = "检测中...",
            Font = new Font("Consolas", 14.5f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 6)
        };
        _lblCurrentGeo = new Label
        {
            Text = "归属地: 检测中...",
            Font = new Font("Microsoft YaHei UI", 8.8f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 4)
        };
        _lblProxyChannel = new Label
        {
            Text = "通道: 检测中...",
            Font = new Font("Microsoft YaHei UI", 8.4f),
            AutoSize = true,
            Margin = new Padding(0)
        };
        colCur.Controls.Add(_lblCurrentIp, 0, 1);
        colCur.Controls.Add(_lblCurrentGeo, 0, 2);
        colCur.Controls.Add(_lblProxyChannel, 0, 3);
        cardCur.Controls.Add(colCur);

        var cardBase = CreateRoundedCard(new Padding(16, 14, 16, 14));
        cardBase.AutoScroll = true;
        var colBase = CreateVerticalStack();
        _lblBaselineHeader = CreateMutedLabel("锁定安全基准 IP");
        _lblBaselineIp = new Label
        {
            Text = string.IsNullOrWhiteSpace(_config.BaselineIp) ? "未锁定" : _config.BaselineIp,
            Font = new Font("Consolas", 14.5f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 6)
        };
        _lblBaselineGeo = new Label
        {
            Text = !string.IsNullOrWhiteSpace(_config.BaselineGeoLabel)
                ? _config.BaselineGeoLabel
                : "可锁定当前 IP 或切白名单模式",
            Font = new Font("Microsoft YaHei UI", 8.5f),
            AutoSize = true,
            Margin = new Padding(0)
        };
        _lblWhitelistPreview = new Label
        {
            Text = "",
            Font = new Font("Consolas", 10.2f, FontStyle.Bold),
            AutoSize = true,
            Visible = false,
            Margin = new Padding(0, 4, 0, 0)
        };
        colBase.Controls.Add(_lblBaselineHeader, 0, 0);
        colBase.Controls.Add(_lblBaselineIp, 0, 1);
        colBase.Controls.Add(_lblBaselineGeo, 0, 2);
        colBase.Controls.Add(_lblWhitelistPreview, 0, 3);
        cardBase.Controls.Add(colBase);

        var cardDev = CreateRoundedCard(new Padding(16, 14, 16, 14));
        var colDev = CreateVerticalStack();
        colDev.Controls.Add(CreateMutedLabel("连续偏离计数"), 0, 0);
        _lblDeviation = new Label
        {
            Text = $"0 / {_config.MaxAllowedDeviations + 1}",
            Font = new Font("Consolas", 14.5f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 6)
        };
        _lblLastCheck = new Label
        {
            Text = "最近检测: --",
            Font = new Font("Microsoft YaHei UI", 8.5f),
            AutoSize = true,
            Margin = new Padding(0)
        };
        colDev.Controls.Add(_lblDeviation, 0, 1);
        colDev.Controls.Add(_lblLastCheck, 0, 2);
        cardDev.Controls.Add(colDev);

        _ipSplitLeft.Panel1.Controls.Add(cardCur);
        _ipSplitRight.Panel1.Controls.Add(cardBase);
        _ipSplitRight.Panel2.Controls.Add(cardDev);
        _ipSplitLeft.Panel2.Controls.Add(_ipSplitRight);

        // Action Bar Card (Restrained, harmonious button hierarchy!)
        var actionCard = CreateRoundedCard(new Padding(14, 12, 14, 6));
        actionCard.Dock = DockStyle.Fill;
        actionCard.AutoSize = true;
        actionCard.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        actionCard.Margin = new Padding(0, 10, 0, 0);

        var actionFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Color.Transparent,
            Margin = new Padding(0)
        };

        _btnRestore = CreateModernButton("手动恢复网络", ButtonVariant.Success);
        _btnRestore.Enabled = false;
        _btnManualTrip = CreateModernButton("立即手动熔断", ButtonVariant.Danger);
        _btnGraceSwitch = CreateModernButton($"换节点宽限 ({_config.SwitchNodeGraceSeconds}s)", ButtonVariant.Purple);
        _btnLockBaseline = CreateModernButton("锁定当前 IP", ButtonVariant.Secondary);
        _btnToggleMonitor = CreateModernButton("暂停监控", ButtonVariant.Secondary);
        _btnCheckNow = CreateModernButton("立即检测", ButtonVariant.Secondary);

        actionFlow.Controls.AddRange([_btnRestore, _btnManualTrip, _btnGraceSwitch, _btnLockBaseline, _btnToggleMonitor, _btnCheckNow]);
        actionCard.Controls.Add(actionFlow);

        topArea.Controls.Add(_ipSplitLeft, 0, 0);
        topArea.Controls.Add(actionCard, 0, 1);

        // Bottom Recent Activity Card
        var logCard = CreateRoundedCard(new Padding(14, 12, 14, 14));
        var logTitle = CreateMutedLabel("实时监控动态（拖动上方分隔线可调节高度）");
        logTitle.Dock = DockStyle.Top;
        logTitle.Padding = new Padding(0, 0, 0, 8);

        _rtbMiniLog = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(226, 232, 240),
            Font = new Font("Consolas", 9.1f),
            BorderStyle = BorderStyle.None
        };
        logCard.Controls.Add(_rtbMiniLog);
        logCard.Controls.Add(logTitle);

        _dashSplit.Panel1.Controls.Add(topArea);
        _dashSplit.Panel2.Controls.Add(logCard);

        page.Controls.Add(_dashSplit);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildTargetsPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("受保护软件", "熔断触发时通过 WFP 底层规则彻底断网（同时拦截直连/TUN 与本地代理），并自动防范静默更新绕过");

        var card = CreateRoundedCard(new Padding(14, 12, 14, 14));
        var toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Color.Transparent,
            Padding = new Padding(0, 0, 0, 8)
        };
        var btnAddExe = CreateModernButton("+ 添加程序 (.exe)", ButtonVariant.Secondary);
        var btnAddDir = CreateModernButton("+ 添加目录 (防更新)", ButtonVariant.Secondary);
        var btnQuickScan = CreateModernButton("一键扫描常用 AI / 浏览器", ButtonVariant.Primary);
        var btnRemove = CreateModernButton("删除选中", ButtonVariant.Secondary);

        btnAddExe.Click += (_, _) => AddExeTarget();
        btnAddDir.Click += (_, _) => AddDirectoryTarget();
        btnQuickScan.Click += (_, _) => ShowQuickAddDialog();
        btnRemove.Click += (_, _) => RemoveSelectedTargets();
        toolbar.Controls.AddRange([btnAddExe, btnAddDir, btnQuickScan, btnRemove]);

        _lvTargets = CreateCleanListView(checkBoxes: true);
        _lvTargets.Columns.Add("保护对象", 250);
        _lvTargets.Columns.Add("类型", 70);
        _lvTargets.Columns.Add("匹配 EXE", 90);
        _lvTargets.Columns.Add("路径", 480);

        card.Controls.Add(_lvTargets);
        card.Controls.Add(toolbar);
        page.Controls.Add(card);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildWhitelistPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("安全 IP 白名单", "适合拥有多个固定干净节点或单节点双出口负载均衡的场景，白名单内切换不误报");

        var modeCard = CreateRoundedCard(new Padding(16, 12, 16, 12));
        modeCard.Dock = DockStyle.Top;
        modeCard.AutoSize = true;
        modeCard.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        modeCard.Margin = new Padding(0, 0, 0, 12);

        _chkWhitelistModeQuick = new CheckBox
        {
            Text = "启用多 IP 安全白名单模式（关闭则为单基准 IP 严锁模式）",
            AutoSize = true,
            Checked = _config.UseWhitelistMode,
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
            Margin = new Padding(0)
        };
        modeCard.Controls.Add(_chkWhitelistModeQuick);

        var spacer = new Panel { Dock = DockStyle.Top, Height = 12, BackColor = Color.Transparent };

        var card = CreateRoundedCard(new Padding(14, 12, 14, 14));
        var toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Color.Transparent,
            Padding = new Padding(0, 0, 0, 8)
        };
        var btnAddCurrent = CreateModernButton("+ 将当前出口 IP 加入白名单", ButtonVariant.Primary);
        var btnAddManual = CreateModernButton("+ 手动添加 IP", ButtonVariant.Secondary);
        var btnDelWl = CreateModernButton("删除选中", ButtonVariant.Secondary);

        btnAddCurrent.Click += (_, _) => AddCurrentIpToWhitelist();
        btnAddManual.Click += (_, _) => AddManualIpToWhitelist();
        btnDelWl.Click += (_, _) => RemoveSelectedWhitelist();
        toolbar.Controls.AddRange([btnAddCurrent, btnAddManual, btnDelWl]);

        _lvWhitelist = CreateCleanListView(checkBoxes: false);
        _lvWhitelist.Columns.Add("安全 IP 地址", 170);
        _lvWhitelist.Columns.Add("归属地 / 运营商", 260);
        _lvWhitelist.Columns.Add("备注", 240);
        _lvWhitelist.Columns.Add("添加时间", 160);

        card.Controls.Add(_lvWhitelist);
        card.Controls.Add(toolbar);

        page.Controls.Add(card);
        page.Controls.Add(spacer);
        page.Controls.Add(modeCard);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildHistoryPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("IP 跳变与稳定性历史", "持久记录出口 IP 变更、禁区拦截、熔断与手动恢复时间线，方便评估节点稳定性");

        var card = CreateRoundedCard(new Padding(14, 12, 14, 14));
        var topBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            BackColor = Color.Transparent,
            Padding = new Padding(0, 0, 0, 8)
        };
        _lblHistoryStats = new Label
        {
            Text = "加载统计中...",
            Font = new Font("Microsoft YaHei UI", 9.2f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(0, 8, 18, 6)
        };
        var btnExport = CreateModernButton("导出 CSV", ButtonVariant.Secondary);
        var btnClear = CreateModernButton("清空历史", ButtonVariant.Secondary);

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

        _lvHistory = CreateCleanListView(checkBoxes: false);
        _lvHistory.Columns.Add("时间", 140);
        _lvHistory.Columns.Add("事件", 92);
        _lvHistory.Columns.Add("原 IP", 130);
        _lvHistory.Columns.Add("当前 IP", 130);
        _lvHistory.Columns.Add("归属地 / 运营商", 200);
        _lvHistory.Columns.Add("详情", 260);

        card.Controls.Add(_lvHistory);
        card.Controls.Add(topBar);
        page.Controls.Add(card);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildSettingsPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("规则与设置", "所有修改会自动保存，无需额外点确认");

        var scroll = new Panel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            BackColor = Color.Transparent
        };

        var stack = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 3,
            BackColor = Color.Transparent,
            Margin = new Padding(0),
            Padding = new Padding(0, 0, 6, 12)
        };
        stack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        // Card A: Detection Parameters
        var cardA = CreateRoundedCard(new Padding(18, 14, 18, 14));
        cardA.Dock = DockStyle.Fill;
        cardA.AutoSize = true;
        cardA.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        cardA.Margin = new Padding(0, 0, 0, 12);

        var colA = CreateVerticalStack();
        colA.Controls.Add(CreateSectionTitle("探测与熔断阈值"), 0, 0);

        var rowA1 = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0, 8, 0, 6) };
        rowA1.Controls.Add(new Label { Text = "连续偏离超过", AutoSize = true, Margin = new Padding(0, 6, 6, 4) });
        _numMaxDeviations = new NumericUpDown { Minimum = 0, Maximum = 20, Value = _config.MaxAllowedDeviations, Width = 60, Margin = new Padding(0, 3, 6, 4) };
        rowA1.Controls.Add(_numMaxDeviations);
        rowA1.Controls.Add(new Label { Text = "次触发熔断     探测间隔", AutoSize = true, Margin = new Padding(0, 6, 6, 4) });
        _numIntervalSec = new NumericUpDown { Minimum = 2, Maximum = 300, Value = _config.CheckIntervalSeconds, Width = 62, Margin = new Padding(0, 3, 6, 4) };
        rowA1.Controls.Add(_numIntervalSec);
        rowA1.Controls.Add(new Label { Text = "秒     换节点宽限", AutoSize = true, Margin = new Padding(0, 6, 6, 4) });
        _numGraceSec = new NumericUpDown { Minimum = 10, Maximum = 300, Value = _config.SwitchNodeGraceSeconds, Width = 64, Margin = new Padding(0, 3, 6, 4) };
        rowA1.Controls.Add(_numGraceSec);
        rowA1.Controls.Add(new Label { Text = "秒", AutoSize = true, Margin = new Padding(0, 6, 0, 4) });

        _chkCountNetErr = new CheckBox
        {
            Text = "网络探测失败也计为偏离（默认关闭，避免断网/波动误熔断）",
            AutoSize = true,
            Checked = _config.CountNetworkErrorAsDeviation,
            Margin = new Padding(0, 4, 0, 0)
        };
        colA.Controls.Add(rowA1, 0, 1);
        colA.Controls.Add(_chkCountNetErr, 0, 2);
        cardA.Controls.Add(colA);

        // Card B: Protection Policies
        var cardB = CreateRoundedCard(new Padding(18, 14, 18, 14));
        cardB.Dock = DockStyle.Fill;
        cardB.AutoSize = true;
        cardB.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        cardB.Margin = new Padding(0, 0, 0, 12);

        var colB = CreateVerticalStack();
        colB.Controls.Add(CreateSectionTitle("防风控与智能待机策略"), 0, 0);

        _chkAutoStandby = new CheckBox
        {
            Text = "仅在开启代理后自动监控（未开代理且无受保护 AI 运行时零请求静默待机）",
            AutoSize = true,
            Checked = _config.AutoStandbyWhenNoProxy,
            Margin = new Padding(0, 10, 0, 8)
        };
        _chkInstantBareTrip = new CheckBox
        {
            Text = "未开代理裸连运行受保护 AI 时 1 秒内立即瞬断（不等 3 次探测）",
            AutoSize = true,
            Checked = _config.InstantTripOnBareProtectedApp,
            Margin = new Padding(0, 0, 0, 8)
        };
        _chkWhitelistMode = new CheckBox
        {
            Text = "启用多 IP 安全白名单模式（允许白名单内任意节点/双出口负载均衡切换）",
            AutoSize = true,
            Checked = _config.UseWhitelistMode,
            Margin = new Padding(0, 0, 0, 8)
        };

        var rowRegion = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0, 2, 0, 0) };
        _chkBlockedRegion = new CheckBox
        {
            Text = "高危禁区 0 容忍瞬断（国家/地区代码）：",
            AutoSize = true,
            Checked = _config.InstantTripOnBlockedRegion,
            Margin = new Padding(0, 5, 8, 4)
        };
        _txtBlockedCodes = new TextBox
        {
            Text = _config.BlockedCountryCodes,
            Width = 300,
            Font = new Font("Consolas", 9.5f),
            Margin = new Padding(0, 2, 0, 4)
        };
        rowRegion.Controls.AddRange([_chkBlockedRegion, _txtBlockedCodes]);

        colB.Controls.Add(_chkAutoStandby, 0, 1);
        colB.Controls.Add(_chkInstantBareTrip, 0, 2);
        colB.Controls.Add(_chkWhitelistMode, 0, 3);
        colB.Controls.Add(rowRegion, 0, 4);
        cardB.Controls.Add(colB);

        // Card C: System & Startup
        var cardC = CreateRoundedCard(new Padding(18, 14, 18, 14));
        cardC.Dock = DockStyle.Fill;
        cardC.AutoSize = true;
        cardC.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        cardC.Margin = new Padding(0);

        var colC = CreateVerticalStack();
        colC.Controls.Add(CreateSectionTitle("系统与启动行为"), 0, 0);
        _chkAutoStart = new CheckBox
        {
            Text = "开机免 UAC 静默自启并驻留托盘（通过 Windows 最高权限任务计划实现）",
            AutoSize = true,
            Margin = new Padding(0, 10, 0, 8)
        };
        _chkMinimizeTray = new CheckBox
        {
            Text = "点击窗口关闭按钮 (×) 时最小化到系统托盘继续后台守卫",
            AutoSize = true,
            Checked = _config.MinimizeToTrayOnClose,
            Margin = new Padding(0)
        };
        colC.Controls.Add(_chkAutoStart, 0, 1);
        colC.Controls.Add(_chkMinimizeTray, 0, 2);
        cardC.Controls.Add(colC);

        stack.Controls.Add(cardA, 0, 0);
        stack.Controls.Add(cardB, 0, 1);
        stack.Controls.Add(cardC, 0, 2);
        scroll.Controls.Add(stack);

        page.Controls.Add(scroll);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildFullLogPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("实时运行日志", "完整记录每次代理状态切换、IP 探测告警与 WFP 熔断/恢复详情");

        var card = CreateRoundedCard(new Padding(14, 14, 14, 14));
        _rtbFullLog = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(226, 232, 240),
            Font = new Font("Consolas", 9.3f),
            BorderStyle = BorderStyle.None
        };
        card.Controls.Add(_rtbFullLog);
        page.Controls.Add(card);
        page.Controls.Add(header);
        return page;
    }

    private void SwitchPage(int index)
    {
        _currentPageIndex = index;
        for (int i = 0; i < _pages.Count; i++)
            _pages[i].Visible = (i == index);

        for (int i = 0; i < _navButtons.Count; i++)
        {
            _navButtons[i].IsActive = (i == index);
            _navButtons[i].Invalidate();
        }
    }

    private RoundedCard CreateRoundedCard(Padding padding)
    {
        var card = new RoundedCard
        {
            Dock = DockStyle.Fill,
            Padding = padding
        };
        _allCards.Add(card);
        return card;
    }

    private ModernButton CreateModernButton(string text, ButtonVariant variant, bool dockFill = false)
    {
        var btn = new ModernButton
        {
            Text = text,
            Variant = variant
        };
        if (dockFill)
        {
            btn.AutoSize = false;
            btn.Dock = DockStyle.Fill;
            btn.Height = 34;
            btn.Margin = new Padding(0, 0, 0, 6);
        }
        _allButtons.Add(btn);
        return btn;
    }

    private static Panel CreatePageHeader(string title, string subtitle)
    {
        var host = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 2,
            Padding = new Padding(0, 0, 0, 14),
            Margin = new Padding(0),
            BackColor = Color.Transparent
        };
        host.Controls.Add(new Label
        {
            Text = title,
            Font = new Font("Microsoft YaHei UI", 14.5f, FontStyle.Bold),
            AutoSize = true,
            Tag = "header-title",
            Margin = new Padding(0, 0, 0, 3)
        }, 0, 0);
        host.Controls.Add(new Label
        {
            Text = subtitle,
            Font = new Font("Microsoft YaHei UI", 8.8f),
            AutoSize = true,
            Tag = "header-sub",
            Margin = new Padding(0)
        }, 0, 1);
        return host;
    }

    private static Label CreateMutedLabel(string text) => new()
    {
        Text = text,
        Font = new Font("Microsoft YaHei UI", 8.6f),
        AutoSize = true,
        Tag = "muted",
        Margin = new Padding(0, 0, 0, 2)
    };

    private static Label CreateSectionTitle(string text) => new()
    {
        Text = text,
        Font = new Font("Microsoft YaHei UI", 10.5f, FontStyle.Bold),
        AutoSize = true,
        Tag = "section-title",
        Margin = new Padding(0, 0, 0, 4)
    };

    private static TableLayoutPanel CreateVerticalStack()
    {
        var t = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 5,
            BackColor = Color.Transparent,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 5; i++)
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        return t;
    }

    private static ListView CreateCleanListView(bool checkBoxes)
    {
        var lv = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            CheckBoxes = checkBoxes,
            GridLines = false,
            BorderStyle = BorderStyle.None,
            HeaderStyle = ColumnHeaderStyle.Nonclickable
        };
        // Generous row height via transparent 1x28 ImageList spacer
        var spacer = new ImageList { ImageSize = new Size(1, 28) };
        lv.SmallImageList = spacer;
        return lv;
    }

    private SplitContainer CreateStyledSplitter(Orientation orientation, int splitterWidth)
    {
        var sc = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = orientation,
            SplitterWidth = splitterWidth,
            BorderStyle = BorderStyle.None
        };

        sc.Paint += (s, e) =>
        {
            if (s is not SplitContainer split) return;
            var rect = split.SplitterRectangle;
            using var bg = new SolidBrush(_palette.SplitterBg);
            e.Graphics.FillRectangle(bg, rect);

            using var grip = new SolidBrush(_palette.SplitterGrip);
            if (split.Orientation == Orientation.Horizontal)
            {
                int w = Math.Min(44, Math.Max(20, rect.Width / 8));
                int x = rect.Left + (rect.Width - w) / 2;
                int y = rect.Top + (rect.Height - 3) / 2;
                e.Graphics.FillRectangle(grip, x, y, w, 3);
            }
            else
            {
                int h = Math.Min(36, Math.Max(16, rect.Height / 4));
                int x = rect.Left + (rect.Width - 2) / 2;
                int y = rect.Top + (rect.Height - h) / 2;
                e.Graphics.FillRectangle(grip, x, y, 2, h);
            }
        };

        return sc;
    }

    private void ApplyInitialSplitterPositions()
    {
        try
        {
            ConfigureSplitterSafe(_shellSplit, 180, 560, 210, _config.OuterSplitterDistance);

            int desiredDashTop = Math.Max(205, (int)(_dashSplit.Height * 0.48));
            ConfigureSplitterSafe(_dashSplit, 180, 120, desiredDashTop, _config.TopSplitterDistance);

            ConfigureSplitterSafe(_ipSplitLeft, 180, 260, (int)(_ipSplitLeft.Width * 0.37), _config.IpLeftSplitterDistance);
            ConfigureSplitterSafe(_ipSplitRight, 180, 130, (int)(_ipSplitRight.Width * 0.60), _config.IpRightSplitterDistance);
            _layoutInitialized = true;
        }
        catch
        {
            // Ignore transient layout sizing before shown
        }
    }

    private static void ConfigureSplitterSafe(
        SplitContainer sc,
        int desiredMin1,
        int desiredMin2,
        int defaultPixelDistance,
        int savedDistance)
    {
        int total = sc.Orientation == Orientation.Horizontal ? sc.Height : sc.Width;
        int usable = total - sc.SplitterWidth;
        if (usable <= 60)
            return;

        int min1 = Math.Min(desiredMin1, Math.Max(25, usable / 3));
        int min2 = Math.Min(desiredMin2, Math.Max(25, usable / 3));
        int maxDist = usable - min2;
        if (maxDist <= min1)
            return;

        int defaultDist = Math.Clamp(defaultPixelDistance, min1, maxDist);
        int targetDist = savedDistance > 0 ? Math.Clamp(savedDistance, min1, maxDist) : defaultDist;

        sc.Panel1MinSize = 25;
        sc.Panel2MinSize = 25;
        sc.SplitterDistance = targetDist;
        sc.Panel1MinSize = min1;
        sc.Panel2MinSize = min2;
    }

    private void SaveLayoutIfReady()
    {
        if (!_layoutInitialized || WindowState != FormWindowState.Normal)
            return;

        _config.WindowWidth = Width;
        _config.WindowHeight = Height;
        _config.OuterSplitterDistance = _shellSplit.SplitterDistance;
        _config.TopSplitterDistance = _dashSplit.SplitterDistance;
        _config.IpLeftSplitterDistance = _ipSplitLeft.SplitterDistance;
        _config.IpRightSplitterDistance = _ipSplitRight.SplitterDistance;
        _config.Save();
    }

    private void HandleResetLayout()
    {
        _layoutInitialized = false;
        _config.WindowWidth = 0;
        _config.WindowHeight = 0;
        _config.OuterSplitterDistance = 0;
        _config.TopSplitterDistance = 0;
        _config.IpLeftSplitterDistance = 0;
        _config.IpRightSplitterDistance = 0;
        _config.Save();

        if (WindowState == FormWindowState.Maximized)
            WindowState = FormWindowState.Normal;

        var workArea = Screen.FromControl(this).WorkingArea;
        int defaultW = Math.Max(960, Math.Min(1160, (int)(workArea.Width * 0.88)));
        int defaultH = Math.Max(640, Math.Min(780, (int)(workArea.Height * 0.88)));
        Size = new Size(defaultW, defaultH);
        CenterToScreen();
        PerformLayout();
        ApplyInitialSplitterPositions();
        AppendLog("已重置窗口大小与所有区块默认布局。", Color.LightSkyBlue);
    }

    private void HandleThemeToggle()
    {
        _config.DarkMode = !_config.DarkMode;
        _config.Save();
        ApplyTheme(_config.DarkMode);
        UpdateAllVisualStates();
    }

    private void ApplyTheme(bool dark)
    {
        _palette = dark ? ThemePalette.Dark : ThemePalette.Light;

        BackColor = _palette.CanvasBg;
        _sidebarPanel.BackColor = _palette.SidebarBg;
        _contentHost.BackColor = _palette.CanvasBg;
        _lblBrand.ForeColor = _palette.TextPrimary;
        _lblBrandSub.ForeColor = _palette.TextMuted;
        _btnSideTheme.Text = dark ? "切换浅色主题" : "切换深色主题";

        foreach (var nav in _navButtons)
            nav.ApplyPalette(_palette);

        foreach (var card in _allCards)
        {
            card.BackColor = _palette.CardBg;
            card.FillColor = _palette.CardBg;
            card.BorderColor = _palette.CardBorder;
            card.Invalidate();
        }

        foreach (var btn in _allButtons)
            btn.ApplyPalette(_palette);

        foreach (var sc in new[] { _shellSplit, _dashSplit, _ipSplitLeft, _ipSplitRight })
        {
            sc.BackColor = _palette.SplitterBg;
            sc.Panel1.BackColor = _palette.CanvasBg;
            sc.Panel2.BackColor = _palette.CanvasBg;
            sc.Invalidate();
        }
        _shellSplit.Panel1.BackColor = _palette.SidebarBg;

        foreach (var page in _pages)
        {
            page.BackColor = _palette.CanvasBg;
            ApplyThemeRecursive(page);
        }

        _lblDashTitle.ForeColor = _palette.TextPrimary;
        _lblDashSubtitle.ForeColor = _palette.TextMuted;
        _lblCurrentIp.ForeColor = _palette.TextPrimary;
        _lblProxyChannel.ForeColor = _palette.TextMuted;
        _lblBaselineIp.ForeColor = _palette.Accent;
        _lblBaselineGeo.ForeColor = _palette.TextMuted;
        _lblWhitelistPreview.ForeColor = _palette.Accent;
        _lblLastCheck.ForeColor = _palette.TextMuted;
        _lblHistoryStats.ForeColor = _palette.TextPrimary;

        _rtbMiniLog.BackColor = Color.FromArgb(15, 23, 42);
        _rtbFullLog.BackColor = Color.FromArgb(15, 23, 42);

        if (IsHandleCreated)
        {
            int useDark = dark ? 1 : 0;
            _ = DwmSetWindowAttribute(Handle, 20, ref useDark, sizeof(int));
        }

        RefreshTargetList();
        RefreshHistoryView();
    }

    private void ApplyThemeRecursive(Control parent)
    {
        foreach (Control c in parent.Controls)
        {
            if (c == _rtbMiniLog || c == _rtbFullLog || c is ModernButton or StatusBadge or NavButton)
                continue;

            if (c is ListView lv)
            {
                lv.BackColor = _palette.CardBg;
                lv.ForeColor = _palette.TextPrimary;
            }
            else if (c is TextBox tb)
            {
                tb.BackColor = _palette.InputBg;
                tb.ForeColor = _palette.TextPrimary;
            }
            else if (c is NumericUpDown nud)
            {
                nud.BackColor = _palette.InputBg;
                nud.ForeColor = _palette.TextPrimary;
            }
            else if (c is CheckBox cb)
            {
                cb.ForeColor = _palette.TextPrimary;
            }
            else if (c is Label lbl && lbl != _lblCurrentIp && lbl != _lblCurrentGeo && lbl != _lblBaselineIp && lbl != _lblWhitelistPreview && lbl != _lblDeviation)
            {
                var tag = lbl.Tag as string;
                lbl.ForeColor = tag switch
                {
                    "header-title" or "section-title" => _palette.TextPrimary,
                    "header-sub" or "muted" => _palette.TextMuted,
                    _ => _palette.TextSecondary
                };
            }
            else if (c is FlowLayoutPanel or TableLayoutPanel && c.Parent is RoundedCard rcParent)
            {
                c.BackColor = rcParent.FillColor;
            }

            if (c.HasChildren)
                ApplyThemeRecursive(c);
        }
    }

    private void InitializeTray()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开主界面", null, (_, _) => ShowMainWindow());
        menu.Items.Add(new ToolStripSeparator());
        _trayMenuRestore = new ToolStripMenuItem("手动恢复网络", null, (_, _) => HandleManualRestore());
        _trayMenuGrace = new ToolStripMenuItem("换节点宽限 (30秒)", null, (_, _) => HandleGraceButtonClick());
        var trayMenuPrepareClose = new ToolStripMenuItem("准备关代理 (收工检查)", null, (_, _) => HandlePrepareCloseProxy());
        _trayMenuTrip = new ToolStripMenuItem("立即手动熔断", null, (_, _) => HandleManualTrip());
        _trayMenuToggle = new ToolStripMenuItem("暂停监控", null, (_, _) => ToggleMonitoring());
        menu.Items.AddRange([_trayMenuRestore, _trayMenuGrace, trayMenuPrepareClose, _trayMenuTrip, _trayMenuToggle]);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("彻底退出程序", null, (_, _) => HandleRealExit());

        _trayIcon = new NotifyIcon
        {
            ContextMenuStrip = menu,
            Text = "IPGuardBreaker v2.2",
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => ShowMainWindow();
        UpdateTrayIcon(Color.FromArgb(22, 163, 74));
    }

    private void InitializeTimers()
    {
        _uiTickTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _uiTickTimer.Tick += (_, _) =>
        {
            if (_monitor.IsInGracePeriod)
                UpdateAllVisualStates();
        };
        _uiTickTimer.Start();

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
        _btnSidePrepareClose.Click += (_, _) => HandlePrepareCloseProxy();
        _btnSideTheme.Click += (_, _) => HandleThemeToggle();
        _btnSideResetLayout.Click += (_, _) => HandleResetLayout();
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

        _numMaxDeviations.ValueChanged += (_, _) => { _config.MaxAllowedDeviations = (int)_numMaxDeviations.Value; _config.Save(); UpdateAllVisualStates(); };
        _numIntervalSec.ValueChanged += (_, _) => { _config.CheckIntervalSeconds = (int)_numIntervalSec.Value; _config.Save(); };
        _numGraceSec.ValueChanged += (_, _) => { _config.SwitchNodeGraceSeconds = (int)_numGraceSec.Value; _config.Save(); UpdateAllVisualStates(); };
        _chkCountNetErr.CheckedChanged += (_, _) => { _config.CountNetworkErrorAsDeviation = _chkCountNetErr.Checked; _config.Save(); };
        _chkMinimizeTray.CheckedChanged += (_, _) => { _config.MinimizeToTrayOnClose = _chkMinimizeTray.Checked; _config.Save(); };
        _chkAutoStandby.CheckedChanged += (_, _) =>
        {
            _config.AutoStandbyWhenNoProxy = _chkAutoStandby.Checked;
            _config.Save();
            AppendLog(_config.AutoStandbyWhenNoProxy ? "已启用代理感知自动待机。" : "已切换为持续监控。", Color.LightSkyBlue);
            UpdateAllVisualStates();
        };
        _chkInstantBareTrip.CheckedChanged += (_, _) =>
        {
            _config.InstantTripOnBareProtectedApp = _chkInstantBareTrip.Checked;
            _config.Save();
            AppendLog(_config.InstantTripOnBareProtectedApp ? "已启用未开代理裸连瞬断。" : "已关闭裸连瞬断。", Color.Gold);
        };
        _chkBlockedRegion.CheckedChanged += (_, _) =>
        {
            _config.InstantTripOnBlockedRegion = _chkBlockedRegion.Checked;
            _config.Save();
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

        void SyncWhitelistToggle(bool value)
        {
            _config.UseWhitelistMode = value;
            if (_chkWhitelistMode.Checked != value) _chkWhitelistMode.Checked = value;
            if (_chkWhitelistModeQuick.Checked != value) _chkWhitelistModeQuick.Checked = value;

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
            AppendLog(_config.UseWhitelistMode ? $"已切换为多 IP 安全白名单模式（当前 {_config.Whitelist.Count} 个 IP）。" : "已切换为单基准严锁模式。", Color.LightSkyBlue);
            UpdateAllVisualStates();
        }

        _chkWhitelistMode.CheckedChanged += (_, _) => SyncWhitelistToggle(_chkWhitelistMode.Checked);
        _chkWhitelistModeQuick.CheckedChanged += (_, _) => SyncWhitelistToggle(_chkWhitelistModeQuick.Checked);
        _chkAutoStart.CheckedChanged += (_, _) => HandleAutoStartToggle();

        _lvTargets.ItemChecked += (_, e) =>
        {
            if (_suppressListCheckEvent || e.Item.Tag is not ProtectedTarget target) return;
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
                    reason.StartsWith("⚠️") ? "检测到未开代理运行 AI" : "代理已开启 · 自动启动监控",
                    reason,
                    reason.StartsWith("⚠️") ? ToolTipIcon.Warning : ToolTipIcon.Info);
            }
            UpdateAllVisualStates();
        });

        _monitor.GracePeriodEnded += (lockedIp, lockedGeo) => BeginInvoke(() =>
        {
            var msg = !string.IsNullOrWhiteSpace(lockedIp)
                ? $"换节点宽限结束，已自动锁定新基准 IP: {lockedIp} [{lockedGeo ?? "未知"}]，恢复全程保护。"
                : "换节点宽限结束，已恢复全程监控保护。";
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
                _blockedExeSnapshot = new HashSet<string>(WfpFirewallEngine.ResolveTargetExecutables(_config.Targets), StringComparer.OrdinalIgnoreCase);
                _config.BreakerTrippedPersisted = true;
                _config.Save();
                AppendLog($"检测到系统底层仍有 {_activeFilterCount} 条持久化 WFP 熔断规则生效中，等待手动恢复。", Color.OrangeRed);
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
        if (!_isTripped) return;
        try
        {
            var currentExes = WfpFirewallEngine.ResolveTargetExecutables(_config.Targets);
            var newlyAppeared = currentExes.Where(e => !_blockedExeSnapshot.Contains(e)).ToList();
            if (newlyAppeared.Count == 0) return;

            var blockResult = _wfp.BlockExecutables(currentExes, _config.LastTripReason ?? "熔断期间防更新绕过自动补齐");
            int killed = TcpConnectionTerminator.TerminateConnectionsForExecutables(newlyAppeared);
            _blockedExeSnapshot = new HashSet<string>(currentExes, StringComparer.OrdinalIgnoreCase);
            _activeFilterCount = blockResult.FiltersAdded;

            var names = string.Join(", ", newlyAppeared.Select(Path.GetFileName));
            var msg = $"防更新绕过：检测到目录新增程序 ({names})，已自动补齐 WFP 规则并断开 {killed} 条连接。";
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
            _lblCurrentGeo.Text = isBlockedCountry ? $"禁区告警: {geoText}" : geoText;
            _lblCurrentGeo.ForeColor = isBlockedCountry ? _palette.Danger : _palette.Success;

            if (!_isTripped && !_monitor.IsInGracePeriod && deviations > 0)
            {
                AppendLog($"IP 偏离告警 ({deviations}/{_config.MaxAllowedDeviations + 1})：当前 {result.IpAddress} [{geoText}] ({result.ProxyChannel})", Color.Gold);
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
            _lblCurrentGeo.Text = "--";
            _lblCurrentGeo.ForeColor = _palette.Warning;
            AppendLog($"探测失败 ({result.ProxyChannel}): {result.ErrorMessage}", Color.SandyBrown);
        }

        UpdateAllVisualStates();
    }

    private void TriggerCircuitBreaker(string reason, bool isManual)
    {
        if (_isTripped && !isManual) return;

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
            AppendLog($"已触发熔断！原因: {reason}", Color.OrangeRed);
            AppendLog($"已拦截 {blockResult.ExecutablesMatched} 个程序（{blockResult.FiltersAdded} 条持久化 WFP 规则），断开 {killedSockets} 条活动 TCP 连接。", Color.Tomato);
            AppendLog("网络已持久锁定，仅在点击【手动恢复网络】后解除。", Color.Gold);
            AppendLog("============================================================", Color.OrangeRed);

            foreach (var warn in blockResult.Warnings)
                AppendLog($"  [提示] {warn}", Color.SandyBrown);

            AppConfig.AppendAuditLog($"[TRIP] 原因={reason} | EXEs={blockResult.ExecutablesMatched} | WFP规则={blockResult.FiltersAdded} | 断开TCP={killedSockets}");

            _trayIcon.ShowBalloonTip(
                8000,
                "已自动熔断受保护软件网络！",
                $"{reason}\n已断网 {blockResult.ExecutablesMatched} 个程序并切断 {killedSockets} 条连接。请确认节点稳定后手动恢复。",
                ToolTipIcon.Error);

            UpdateAllVisualStates();

            if (!isManual)
            {
                ShowTopmostTripAlert(reason, blockResult.ExecutablesMatched, blockResult.FiltersAdded, killedSockets);
            }
        }
        catch (Exception ex)
        {
            AppendLog($"执行熔断失败: {ex.Message}", Color.Red);
            MessageBox.Show($"执行 WFP 熔断失败：\n{ex.Message}", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void HandleManualTrip()
    {
        var res = MessageBox.Show(
            "确定立即手动熔断受保护软件的网络吗？\n\n熔断后目标程序将被彻底断网（直连、TUN 及本地代理均被拦截），直到您手动点击【手动恢复网络】。",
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
            MessageBox.Show("当前正处于【已熔断】状态，请先切好稳定节点后点击【手动恢复网络】。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (_monitor.IsInGracePeriod)
        {
            _monitor.EndGracePeriodNow(applyAutoLock: true);
            return;
        }

        int sec = _config.SwitchNodeGraceSeconds;
        _monitor.StartGracePeriod(sec, autoLockNewIp: true);
        if (!_monitor.IsRunning) _monitor.Start();

        AppendLog($"已开启换节点宽限模式 ({sec} 秒)，倒计时结束后自动锁定新 IP。", Color.Violet);
        AppConfig.AppendAuditLog($"开启换节点宽限 ({sec}秒)");
        _trayIcon.ShowBalloonTip(3000, $"换节点宽限已开启 ({sec}秒)", "可安心切换 Clash 节点，宽限结束后自动锁定新节点 IP。", ToolTipIcon.Info);
        UpdateAllVisualStates();
    }

    private void HandleManualRestore()
    {
        if (!_isTripped) return;

        var curIp = _monitor.LastDetectedIp ?? "未知";
        var curGeo = _monitor.LastDetectedGeo?.DisplayLabel ?? "未知归属地";
        var isAllowed = !string.IsNullOrWhiteSpace(_monitor.LastDetectedIp) && _config.IsIpAllowed(curIp);

        string prompt = isAllowed
            ? $"当前出口 IP ({curIp} [{curGeo}]) 在安全基准/白名单内。\n\n确定解除 WFP 断网规则并恢复网络吗？"
            : $"注意：当前出口 IP ({curIp} [{curGeo}]) 与当前安全基准/白名单不一致！\n\n" +
              "• 点【是(Y)】：恢复网络，并将当前 IP 设为新安全基准（白名单模式下同步加入）\n" +
              "• 点【否(N)】：仅恢复网络（保留原基准/白名单）\n" +
              "• 点【取消】：继续保持断网状态";

        DialogResult choice;
        if (isAllowed)
        {
            if (MessageBox.Show(prompt, "确认手动恢复网络", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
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
                if (_config.UseWhitelistMode && !_config.Whitelist.Any(w => string.Equals(w.Ip, _monitor.LastDetectedIp, StringComparison.OrdinalIgnoreCase)))
                {
                    _config.Whitelist.Add(new WhitelistIpEntry { Ip = _monitor.LastDetectedIp, GeoLabel = _monitor.LastDetectedGeo?.DisplayLabel ?? "", Note = "恢复时加入", AddedAt = DateTime.Now });
                    RefreshWhitelistView();
                }
            }
            _config.Save();

            IpHistoryStore.Add(new IpHistoryEntry { EventType = "手动恢复", PreviousIp = "", CurrentIp = curIp, GeoLabel = curGeo, ProxyChannel = _monitor.LastProxyChannel, Detail = $"清除 {removed} 条 WFP 规则" });
            RefreshHistoryView();

            AppendLog($"手动恢复网络成功！已清理 {removed} 条 WFP 拦截规则。", Color.LightGreen);
            AppConfig.AppendAuditLog($"[RESTORE] 手动恢复网络，清理 WFP 规则={removed}，基准IP={_config.BaselineIp}");
            _trayIcon.ShowBalloonTip(4000, "网络已手动恢复", $"已解除 {removed} 条 WFP 拦截规则。", ToolTipIcon.Info);
            UpdateAllVisualStates();
        }
        catch (Exception ex)
        {
            AppendLog($"恢复网络失败: {ex.Message}", Color.Red);
            MessageBox.Show($"清理 WFP 规则失败：\n{ex.Message}", "错误", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void HandleLockBaseline()
    {
        if (string.IsNullOrWhiteSpace(_monitor.LastDetectedIp))
        {
            MessageBox.Show("尚未获取到有效出口 IP，请先点【立即检测】或确认代理已开启。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var prevIp = _config.BaselineIp ?? "";
        var geo = _monitor.LastDetectedGeo?.DisplayLabel ?? "";
        _config.BaselineIp = _monitor.LastDetectedIp;
        _config.BaselineGeoLabel = geo;
        _config.BaselineLockedAt = DateTime.Now;
        _config.Save();
        _monitor.ResetDeviationCount();

        IpHistoryStore.Add(new IpHistoryEntry { EventType = "锁定基准", PreviousIp = prevIp, CurrentIp = _config.BaselineIp, GeoLabel = geo, ProxyChannel = _monitor.LastProxyChannel, Detail = "用户手动锁定安全基准 IP" });
        RefreshHistoryView();

        AppendLog($"已手动锁定安全基准 IP: {_config.BaselineIp} [{geo}]", Color.LightSkyBlue);
        AppConfig.AppendAuditLog($"手动锁定基准 IP: {_config.BaselineIp} [{geo}]");
        UpdateAllVisualStates();
    }

    private void ToggleMonitoring()
    {
        if (_monitor.IsRunning)
        {
            _monitor.Stop();
            AppendLog("监控已手动暂停。", Color.Silver);
        }
        else
        {
            _monitor.ResetDeviationCount();
            _monitor.Start();
            AppendLog("监控已恢复运行。", Color.LightGreen);
        }
        UpdateAllVisualStates();
    }

    private void HandlePrepareCloseProxy()
    {
        var running = ProxyStateDetector.FindRunningActiveProtectedApps(_config.Targets);
        if (running.Count == 0)
        {
            _monitor.ResetDeviationCount();
            AppendLog("收工检查通过：当前无受保护 AI 软件运行，可安全关闭 Clash 代理。", Color.LightGreen);
            MessageBox.Show("当前没有检测到任何受保护的 AI 软件在运行！\n\n现在可以放心关闭 Clash 代理，程序将自动进入静默待机，不会误熔断。", "准备关代理 — 检查通过", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var listText = string.Join("\n", running.Select(n => $"  • {n}"));
        var res = MessageBox.Show(
            $"检测到以下受保护软件仍在运行：\n\n{listText}\n\n" +
            "如果现在直接关闭 Clash，防裸连瞬断会立即触发熔断。\n\n" +
            "• 点【是(Y)】：先一键安全关闭以上软件，再关闭 Clash（最安全）\n" +
            "• 点【否(N)】：仅暂停熔断监控（由您稍后手动关闭）\n" +
            "• 点【取消】：保持当前监控不变",
            "准备关代理 — 发现运行中的 AI 软件",
            MessageBoxButtons.YesNoCancel,
            MessageBoxIcon.Warning);

        if (res == DialogResult.Yes)
        {
            int closed = ProxyStateDetector.CloseActiveProtectedApps(_config.Targets);
            _monitor.ResetDeviationCount();
            var stillRunning = ProxyStateDetector.FindRunningActiveProtectedApps(_config.Targets);
            if (stillRunning.Count == 0)
            {
                AppendLog($"收工清理完成：已关闭 {closed} 个受保护进程，现在可安全关闭 Clash。", Color.LightGreen);
                MessageBox.Show($"已关闭全部受保护软件（共 {closed} 个进程）。\n\n现在可以放心关闭 Clash 代理了！", "可以安全关代理", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            else
            {
                var remain = string.Join(", ", stillRunning);
                _monitor.Stop();
                UpdateAllVisualStates();
                MessageBox.Show($"以下进程未能自动关闭：{remain}\n\n已为您暂停监控，请手动关闭后再关 Clash。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        else if (res == DialogResult.No)
        {
            _monitor.Stop();
            AppendLog("已暂停监控，请关闭 AI 软件后再关 Clash。", Color.Silver);
            UpdateAllVisualStates();
        }
    }

    private void UpdateAllVisualStates()
    {
        if (_config.UseWhitelistMode)
        {
            var allIps = new List<(string Ip, string Label)>();
            foreach (var w in _config.Whitelist)
            {
                var shortGeo = string.IsNullOrWhiteSpace(w.GeoLabel)
                    ? (string.IsNullOrWhiteSpace(w.Note) ? "" : w.Note)
                    : w.GeoLabel.Split('·')[0].Trim();
                allIps.Add((w.Ip, shortGeo));
            }
            if (!string.IsNullOrWhiteSpace(_config.BaselineIp) &&
                !allIps.Any(x => string.Equals(x.Ip, _config.BaselineIp, StringComparison.OrdinalIgnoreCase)))
            {
                var shortGeo = string.IsNullOrWhiteSpace(_config.BaselineGeoLabel)
                    ? "基准"
                    : _config.BaselineGeoLabel.Split('·')[0].Trim();
                allIps.Insert(0, (_config.BaselineIp, shortGeo));
            }

            _lblBaselineHeader.Text = $"安全白名单模式（共 {allIps.Count} 个 IP）";
            _lblBaselineIp.Visible = false;
            _lblBaselineGeo.Visible = false;
            _lblWhitelistPreview.Visible = true;

            if (allIps.Count == 0)
            {
                _lblWhitelistPreview.Text = "暂无白名单 IP";
            }
            else
            {
                var cur = _monitor.LastDetectedIp;
                var lines = allIps.Select(x =>
                {
                    bool isCur = !string.IsNullOrWhiteSpace(cur) && string.Equals(cur, x.Ip, StringComparison.OrdinalIgnoreCase);
                    var mark = isCur ? "●" : "○";
                    var tag = string.IsNullOrWhiteSpace(x.Label) ? "" : $"  [{x.Label}]";
                    return $"{mark} {x.Ip}{tag}";
                });
                _lblWhitelistPreview.Text = string.Join(Environment.NewLine, lines);
            }
        }
        else
        {
            _lblBaselineHeader.Text = "锁定安全基准 IP（单 IP 严锁）";
            _lblBaselineIp.Visible = true;
            _lblBaselineGeo.Visible = true;
            _lblWhitelistPreview.Visible = false;
            _lblBaselineIp.Text = string.IsNullOrWhiteSpace(_config.BaselineIp) ? "未锁定" : _config.BaselineIp;
            _lblBaselineGeo.Text = !string.IsNullOrWhiteSpace(_config.BaselineGeoLabel)
                ? _config.BaselineGeoLabel
                : (_config.BaselineLockedAt.HasValue ? $"锁定于 {_config.BaselineLockedAt.Value:MM-dd HH:mm}" : "等待锁定");
        }

        int tripAt = _config.MaxAllowedDeviations + 1;
        _lblDeviation.Text = $"{_monitor.ConsecutiveDeviations} / {tripAt}";
        _lblDeviation.ForeColor = _isTripped
            ? _palette.Danger
            : _monitor.ConsecutiveDeviations > 0 ? _palette.Warning : _palette.Success;

        _btnRestore.Enabled = _isTripped;
        _trayMenuRestore.Enabled = _isTripped;
        _btnToggleMonitor.Text = _monitor.IsRunning ? "暂停监控" : "恢复监控";
        _trayMenuToggle.Text = _monitor.IsRunning ? "暂停监控" : "恢复监控";

        if (_monitor.IsInGracePeriod)
        {
            int rem = _monitor.GraceRemainingSeconds;
            _btnGraceSwitch.Text = $"结束宽限 ({rem}s)";
            _trayMenuGrace.Text = $"提前结束宽限 ({rem}s)";
        }
        else
        {
            _btnGraceSwitch.Text = $"换节点宽限 ({_config.SwitchNodeGraceSeconds}s)";
            _trayMenuGrace.Text = $"换节点宽限 ({_config.SwitchNodeGraceSeconds}秒)";
        }

        if (_isTripped)
        {
            SetStatusBadges("已熔断 · 需手动恢复", _palette.Danger, _palette.DangerSoft, _palette.Danger);
            _lblDashSubtitle.Text = string.IsNullOrWhiteSpace(_config.LastTripReason)
                ? $"已写入 {_activeFilterCount} 条持久化 WFP 拦截规则，确认节点稳定后请手动恢复"
                : $"触发原因: {_config.LastTripReason}";
            UpdateTrayIcon(Color.FromArgb(220, 38, 38));
            _trayIcon.Text = "IPGuardBreaker - 已熔断（需手动恢复）";
        }
        else if (_monitor.IsInGracePeriod)
        {
            int rem = _monitor.GraceRemainingSeconds;
            SetStatusBadges($"换节点宽限 ({rem}s)", _palette.Purple, _palette.PurpleSoft, _palette.Purple);
            _lblDashSubtitle.Text = "宽限期间暂停熔断，结束后自动锁定新节点 IP";
            UpdateTrayIcon(Color.FromArgb(124, 58, 237));
            _trayIcon.Text = $"IPGuardBreaker - 换节点宽限 ({rem}s)";
        }
        else if (!_monitor.IsRunning)
        {
            SetStatusBadges("监控已暂停", _palette.TextMuted, _palette.SubtleBg, _palette.TextSecondary);
            _lblDashSubtitle.Text = "当前未检测 IP 变化；用 AI 开启代理后请点【恢复监控】";
            UpdateTrayIcon(Color.FromArgb(100, 116, 139));
            _trayIcon.Text = "IPGuardBreaker - 已暂停";
        }
        else if (_monitor.IsStandingBy)
        {
            SetStatusBadges("静默待机中", _palette.Accent, _palette.AccentSoft, _palette.Accent);
            _lblDashSubtitle.Text = "未开代理且无受保护 AI 运行（零网络探测）；开启代理后自动监控";
            UpdateTrayIcon(Color.FromArgb(59, 130, 246));
            _trayIcon.Text = "IPGuardBreaker - 静默待机（等待开代理）";
        }
        else if (_monitor.ConsecutiveDeviations > 0)
        {
            SetStatusBadges($"IP 偏离 ({_monitor.ConsecutiveDeviations}/{tripAt})", _palette.Warning, _palette.WarningSoft, _palette.Warning);
            _lblDashSubtitle.Text = $"当前出口 {_monitor.LastDetectedIp ?? "--"} 不在安全基准内，连续超过 {_config.MaxAllowedDeviations} 次将自动熔断";
            UpdateTrayIcon(Color.FromArgb(245, 158, 11));
            _trayIcon.Text = $"IPGuardBreaker - IP偏离 {_monitor.ConsecutiveDeviations}/{tripAt}";
        }
        else
        {
            var modeLabel = _config.UseWhitelistMode ? $"白名单 ({_config.Whitelist.Count} IP)" : "单基准严锁";
            SetStatusBadges("监控运行中", _palette.Success, _palette.SuccessSoft, _palette.Success);
            _lblDashSubtitle.Text = $"当前策略：{modeLabel}  ·  连续偏离超过 {_config.MaxAllowedDeviations} 次熔断" +
                                    (_config.InstantTripOnBlockedRegion ? "  ·  禁区瞬断" : "") +
                                    (_config.InstantTripOnBareProtectedApp ? "  ·  裸连瞬断" : "");
            UpdateTrayIcon(Color.FromArgb(22, 163, 74));
            var cc = _monitor.LastDetectedGeo?.CountryCode;
            var ipSummary = _monitor.LastDetectedIp ?? "检测中";
            var trayText = string.IsNullOrWhiteSpace(cc) ? $"IPGuardBreaker - {ipSummary}" : $"IPGuardBreaker - {ipSummary} ({cc})";
            _trayIcon.Text = trayText.Length > 63 ? trayText[..63] : trayText;
        }
    }

    private void SetStatusBadges(string text, Color dot, Color bg, Color fg)
    {
        foreach (var b in new[] { _sidebarStatusBadge, _dashStatusBadge })
        {
            b.Text = text;
            b.DotColor = dot;
            b.PillBg = bg;
            b.PillText = fg;
            b.Invalidate();
        }
    }

    #region Targets / Whitelist / History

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
            if (matched.Count == 0) item.ForeColor = _palette.TextMuted;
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
        _lblHistoryStats.Text = $"今日跳变: {todayJumps} 次   ·   历史熔断/瞬断: {totalTrips} 次   ·   共 {entries.Count} 条记录";

        foreach (var e in entries.Take(300))
        {
            var item = new ListViewItem(e.Timestamp.ToString("MM-dd HH:mm:ss"));
            item.SubItems.Add(e.EventType);
            item.SubItems.Add(e.PreviousIp);
            item.SubItems.Add(e.CurrentIp);
            item.SubItems.Add(e.GeoLabel);
            item.SubItems.Add(e.Detail);

            if (e.EventType.Contains("熔断") || e.EventType.Contains("瞬断"))
                item.ForeColor = _palette.Danger;
            else if (e.EventType == "IP跳变")
                item.ForeColor = _palette.Warning;
            else if (e.EventType == "手动恢复" || e.EventType == "锁定基准")
                item.ForeColor = _palette.Success;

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
            if (MessageBox.Show($"当前 IP ({ip} [{geo}]) 属于高危禁区 ({cc})，确定仍要加入白名单吗？", "高危地区警告", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
        }

        if (_config.Whitelist.Any(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase)))
        {
            MessageBox.Show($"IP {ip} 已在安全白名单中。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var note = PromptText("添加白名单备注", $"为 {ip} [{geo}] 输入备注（例如：日本主力节点）：", geo);
        if (note == null) return;

        _config.Whitelist.Add(new WhitelistIpEntry { Ip = ip, GeoLabel = geo, Note = note, AddedAt = DateTime.Now });
        _config.Save();
        RefreshWhitelistView();
        UpdateAllVisualStates();
        AppendLog($"已将 {ip} [{geo}] 加入安全 IP 白名单。", Color.LightGreen);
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
        _config.Whitelist.Add(new WhitelistIpEntry { Ip = ip, GeoLabel = cachedGeo, Note = note, AddedAt = DateTime.Now });
        _config.Save();
        RefreshWhitelistView();
        UpdateAllVisualStates();
        AppendLog($"已手动将 {ip} 加入安全 IP 白名单。", Color.LightGreen);
    }

    private void RemoveSelectedWhitelist()
    {
        if (_lvWhitelist.SelectedItems.Count == 0) return;
        foreach (ListViewItem item in _lvWhitelist.SelectedItems)
            if (item.Tag is WhitelistIpEntry entry) _config.Whitelist.Remove(entry);
        _config.Save();
        RefreshWhitelistView();
        UpdateAllVisualStates();
    }

    private void ExportHistoryCsv()
    {
        using var dlg = new SaveFileDialog { Title = "导出 IP 跳变与稳定性历史", Filter = "CSV 文件 (*.csv)|*.csv", FileName = $"IPGuard_History_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var entries = IpHistoryStore.Load();
        var sb = new StringBuilder();
        sb.AppendLine("时间,事件,原IP,当前IP,归属地,代理通道,详情");
        foreach (var e in entries)
            sb.AppendLine($"\"{e.Timestamp:yyyy-MM-dd HH:mm:ss}\",\"{CsvEsc(e.EventType)}\",\"{CsvEsc(e.PreviousIp)}\",\"{CsvEsc(e.CurrentIp)}\",\"{CsvEsc(e.GeoLabel)}\",\"{CsvEsc(e.ProxyChannel)}\",\"{CsvEsc(e.Detail)}\"");
        File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
        MessageBox.Show($"已导出 {entries.Count} 条记录到：\n{dlg.FileName}", "导出成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private static string CsvEsc(string s) => (s ?? "").Replace("\"", "\"\"");

    private string? PromptText(string title, string label, string defaultValue)
    {
        using var f = new Form { Text = title, Size = new Size(440, 170), StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false };
        var lbl = new Label { Text = label, Location = new Point(14, 14), AutoSize = true };
        var txt = new TextBox { Text = defaultValue, Location = new Point(14, 42), Width = 394 };
        var ok = new Button { Text = "确定", DialogResult = DialogResult.OK, Location = new Point(236, 84), Width = 80, Height = 30 };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Location = new Point(326, 84), Width = 80, Height = 30 };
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
        using var dlg = new FolderBrowserDialog { Description = "选择软件安装目录（自动覆盖其内部及子目录的所有 .exe）", UseDescriptionForTitle = true };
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
            ("Google Chrome Beta", Path.Combine(progFiles, "Google", "Chrome Beta", "Application", "chrome.exe"), false),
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
        if (MessageBox.Show("当前正处于熔断状态，是否立即将新添加的软件也加入断网拦截？", "同步熔断规则", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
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
                AppendLog("已注册 Windows 任务计划（最高权限）：以后开机自动免 UAC 静默驻留托盘。", Color.LightGreen);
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
            AppendLog($"设置开机自启失败: {ex.Message}", Color.OrangeRed);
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
        var stamp = $"[{DateTime.Now:HH:mm:ss}] ";
        foreach (var rtb in new[] { _rtbMiniLog, _rtbFullLog })
        {
            if (rtb == null || rtb.IsDisposed) continue;
            if (rtb.Lines.Length > 450) rtb.Clear();

            rtb.SelectionStart = rtb.TextLength;
            rtb.SelectionLength = 0;
            rtb.SelectionColor = Color.FromArgb(148, 163, 184);
            rtb.AppendText(stamp);
            rtb.SelectionColor = color;
            rtb.AppendText(message + Environment.NewLine);
            rtb.ScrollToCaret();
        }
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

    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
