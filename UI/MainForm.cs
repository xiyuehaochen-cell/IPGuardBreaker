using System.Drawing.Drawing2D;
using System.Net;
using System.Text;
using IPGuardBreaker.Core;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.UI;

internal sealed partial class MainForm : Form
{
    private readonly AppConfig _config;
    private readonly Protection _protection = new(new WfpFirewallEngine());
    private readonly IpMonitorService _monitor;

    private ThemePalette _palette = ThemePalette.Light;
    private bool _isTripped;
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
    private CheckBox _chkSameRegionAsn = null!;
    private CheckBox _chkSameRegionAsnQuick = null!;
    private CheckBox _chkConflictVpnWarn = null!;

    // ListViews & Full Log
    private ThemedListView _lvTargets = null!;
    private ThemedListView _lvWhitelist = null!;
    private ThemedListView _lvHistory = null!;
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

    public MainForm(AppConfig config, bool startMinimized)
    {
        _startMinimizedPending = startMinimized;
        _config = config;
        _monitor = new IpMonitorService(config, () => _isTripped,
            ct =>
            {
                var baseline = _config.BaselineIp;
                return Task.Run(() => _network.ProbeAsync(baseline, ct), ct);
            }, LocalAsync, SaveConfig);
        InitializeLayout();
        InitializeTray();
        InitializeTimers();
        BindEvents();
        RefreshWhitelistView();
        SwitchPage(0);
        ApplyTheme(_config.DarkMode);
        UpdateAllVisualStates();
        AppendLog($"IPGuardBreaker v{AppVersion.Number} · 正在核对系统规则。", Color.LightSkyBlue);
    }

    // Called from the application message loop, including --minimized sessions.
    internal void StartServices() => Run(InitializeAsync);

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
        double initDpi = Math.Max(1.0, DeviceDpi / 96.0);
        int defaultW = Math.Clamp((int)Math.Round(1140 * initDpi), 960, (int)(workArea.Width * 0.90));
        int defaultH = Math.Clamp((int)Math.Round(760 * initDpi), 660, (int)(workArea.Height * 0.90));
        int minSavedW = (int)Math.Round(960 * initDpi);
        int minSavedH = (int)Math.Round(640 * initDpi);
        int initW = _config.WindowWidth >= minSavedW ? Math.Min(_config.WindowWidth, workArea.Width) : defaultW;
        int initH = _config.WindowHeight >= minSavedH ? Math.Min(_config.WindowHeight, workArea.Height) : defaultH;
        Size = new Size(initW, initH);
        MinimumSize = new Size(Math.Min((int)Math.Round(860 * initDpi), workArea.Width), Math.Min((int)Math.Round(580 * initDpi), workArea.Height));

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
            ApplyDpiInitialWindowSize();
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
            Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
            AutoSize = true,
            Margin = new Padding(2, 0, 0, 4)
        };
        _lblBrandSub = new Label
        {
            Text = $"v{AppVersion.Number} · 网络熔断卫士",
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
            Text = "正在核对保护范围和系统规则",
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
        header.RowCount = 3;
        _health = CreateMutedLabel("正在检查监控服务…");
        _health.Margin = new Padding(0, 6, 0, 1);
        _health.Cursor = Cursors.Hand;
        _health.Click += (_, _) => ShowDetails();
        header.Controls.Add(_health, 0, 2);
        header.Resize += (_, _) =>
        {
            int width = Math.Max(200, header.ClientSize.Width - 10);
            _health.MaximumSize = new Size(width, 0);
            _lblDashSubtitle.MaximumSize = new Size(Math.Max(150, width - _dashStatusBadge.Width - 16), 0);
        };
        header.SetColumnSpan(_health, 2);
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
        cardCur.AutoScroll = true;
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
        cardDev.AutoScroll = true;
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
        var actionCard = CreateRoundedCard(new Padding(14, 10, 14, 6));
        actionCard.Dock = DockStyle.Fill;
        actionCard.AutoSize = true;
        actionCard.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        actionCard.Margin = new Padding(0, 10, 0, 0);

        var actionFlow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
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

        void ReflowActionBar()
        {
            int w = Math.Max(220, topArea.ClientSize.Width - actionCard.Padding.Horizontal - 6);
            actionFlow.MaximumSize = new Size(w, 0);
        }
        topArea.SizeChanged += (_, _) => ReflowActionBar();
        page.VisibleChanged += (_, _) => { if (page.Visible) ReflowActionBar(); };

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
        var header = CreatePageHeader("受保护软件", "勾选项决定下次熔断范围。已生效的规则仅在手动恢复后移除。");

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
        var btnAddPkg = CreateModernButton("+ 添加商店应用 (MSIX)", ButtonVariant.Secondary);
        var btnQuickScan = CreateModernButton("一键扫描常用 AI / 浏览器", ButtonVariant.Primary);
        var btnRemove = CreateModernButton("删除选中", ButtonVariant.Secondary);

        btnAddExe.Click += (_, _) => AddExeTarget();
        btnAddDir.Click += (_, _) => AddDirectoryTarget();
        btnAddPkg.Click += (_, _) => ShowAddPackageDialog();
        btnQuickScan.Click += (_, _) => ShowQuickAddDialog();
        btnRemove.Click += (_, _) => RemoveSelectedTargets();
        toolbar.Controls.AddRange([btnAddExe, btnAddDir, btnAddPkg, btnQuickScan, btnRemove]);

        _lvTargets = CreateCleanListView(checkBoxes: true);
        _lvTargets.ItemCheck += (_, e) =>
        {
            if (!_suppressListCheckEvent && _lvTargets.Items[e.Index].Tag == null) e.NewValue = CheckState.Unchecked;
        };
        _lvTargets.Columns.Add("保护对象", 230);
        _lvTargets.Columns.Add("类型", 70);
        _lvTargets.Columns.Add("匹配数", 78);
        _lvTargets.Columns.Add("本次规则", 136);
        _lvTargets.Columns.Add("路径", 480);
        _lvTargets.ConfigureColumnMins(190, 56, 68, 115, 280);

        card.Controls.Add(_lvTargets);
        card.Controls.Add(toolbar);
        card.SizeChanged += (_, _) => toolbar.MaximumSize = new Size(Math.Max(200, card.ClientSize.Width - card.Padding.Horizontal - 4), 0);
        page.Controls.Add(card);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildWhitelistPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("安全 IP 白名单", "支持精确 IP 白名单，或开启「同国家 + 同运营商 (ASN)」动态放行。启用地区限制时，地区限制始终优先。");

        var modeCard = CreateRoundedCard(new Padding(16, 12, 16, 12));
        modeCard.Dock = DockStyle.Top;
        modeCard.AutoSize = true;
        modeCard.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        modeCard.Margin = new Padding(0, 0, 0, 12);

        var modeCol = CreateVerticalStack();
        _chkWhitelistModeQuick = new CheckBox
        {
            Text = "启用多 IP 安全白名单模式（关闭则为单基准 IP 模式）",
            AutoSize = true,
            Checked = _config.UseWhitelistMode,
            Font = new Font("Microsoft YaHei UI", 9.5f, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 6)
        };
        _chkSameRegionAsnQuick = new CheckBox
        {
            Text = "允许同国家 + 同运营商 (ASN) 动态 IP 放行（适合动态池/双出口节点；跨国、换运营商、进禁区仍熔断）",
            AutoSize = true,
            Checked = _config.AllowSameCountryAsn,
            Margin = new Padding(0)
        };
        modeCol.Controls.Add(_chkWhitelistModeQuick, 0, 0);
        modeCol.Controls.Add(_chkSameRegionAsnQuick, 0, 1);
        modeCard.Controls.Add(modeCol);
        void ReflowWhitelistMode()
        {
            int w = Math.Max(200, modeCard.ClientSize.Width - modeCard.Padding.Horizontal - 8);
            _chkWhitelistModeQuick.MaximumSize = new Size(w, 0);
            _chkSameRegionAsnQuick.MaximumSize = new Size(w, 0);
        }
        modeCard.Resize += (_, _) => ReflowWhitelistMode();
        page.VisibleChanged += (_, _) => { if (page.Visible) ReflowWhitelistMode(); };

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
        _lvWhitelist.ConfigureColumnMins(135, 210, 140, 145);

        card.Controls.Add(_lvWhitelist);
        card.Controls.Add(toolbar);
        card.SizeChanged += (_, _) => toolbar.MaximumSize = new Size(Math.Max(200, card.ClientSize.Width - card.Padding.Horizontal - 4), 0);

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

        btnExport.Click += (_, _) => Run(() => { ExportHistoryCsv(); return Task.CompletedTask; });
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
        _lvHistory.Columns.Add("时间", 160);
        _lvHistory.Columns.Add("事件", 130);
        _lvHistory.Columns.Add("原 IP", 145);
        _lvHistory.Columns.Add("当前 IP", 145);
        _lvHistory.Columns.Add("归属地 / 运营商", 240);
        _lvHistory.Columns.Add("详情", 280);
        _lvHistory.ConfigureColumnMins(132, 108, 122, 122, 190, 220);
        _lvHistory.DoubleClick += (_, _) => ShowSelectedHistoryDetail();

        card.Controls.Add(_lvHistory);
        card.Controls.Add(topBar);
        card.SizeChanged += (_, _) => topBar.MaximumSize = new Size(Math.Max(200, card.ClientSize.Width - card.Padding.Horizontal - 4), 0);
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
        stack.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        stack.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        stack.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // Card A: Detection Parameters
        var cardA = CreateRoundedCard(new Padding(18, 14, 18, 14));
        cardA.Dock = DockStyle.Fill;
        cardA.AutoSize = true;
        cardA.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        cardA.Margin = new Padding(0, 0, 0, 12);

        var colA = CreateVerticalStack(3);
        colA.Controls.Add(CreateSectionTitle("探测与熔断阈值"), 0, 0);

        var rowA1 = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            BackColor = Color.Transparent,
            Margin = new Padding(0, 8, 0, 6)
        };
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

        var colB = CreateVerticalStack(8);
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
            Text = "发现未开代理且有受保护程序运行时，1 秒后复核并触发熔断",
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
        _chkSameRegionAsn = new CheckBox
        {
            Text = "允许同国家 + 同运营商 (ASN) 动态 IP 放行（同机房换 IP 不熔断；跨国、换运营商、进禁区仍熔断）",
            AutoSize = true,
            Checked = _config.AllowSameCountryAsn,
            Margin = new Padding(0, 0, 0, 8)
        };
        _chkConflictVpnWarn = new CheckBox
        {
            Text = "检测到校园/企业 VPN 活跃时立即复核出口并提醒（与 TUN 并存时高危预警）",
            AutoSize = true,
            Checked = _config.WarnOnConflictVpn,
            Margin = new Padding(0, 0, 0, 8)
        };
        _chkBlockedRegion = new CheckBox
        {
            Text = "限制地区优先于白名单（下方填写两位地区代码，逗号分隔）",
            AutoSize = true,
            Checked = _config.InstantTripOnBlockedRegion,
            Margin = new Padding(0, 0, 0, 6)
        };
        _txtBlockedCodes = new TextBox
        {
            Text = _config.BlockedCountryCodes,
            Width = 360,
            Font = new Font("Consolas", 9.5f),
            Margin = new Padding(24, 0, 0, 4)
        };

        colB.Controls.Add(_chkAutoStandby, 0, 1);
        colB.Controls.Add(_chkInstantBareTrip, 0, 2);
        colB.Controls.Add(_chkWhitelistMode, 0, 3);
        colB.Controls.Add(_chkSameRegionAsn, 0, 4);
        colB.Controls.Add(_chkConflictVpnWarn, 0, 5);
        colB.Controls.Add(_chkBlockedRegion, 0, 6);
        colB.Controls.Add(_txtBlockedCodes, 0, 7);
        cardB.Controls.Add(colB);

        // Card C: System & Startup
        var cardC = CreateRoundedCard(new Padding(18, 14, 18, 14));
        cardC.Dock = DockStyle.Fill;
        cardC.AutoSize = true;
        cardC.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        cardC.Margin = new Padding(0);

        var colC = CreateVerticalStack(3);
        colC.Controls.Add(CreateSectionTitle("系统与启动行为"), 0, 0);
        _chkAutoStart = new CheckBox
        {
            Text = "登录后在托盘启动（使用 Windows 管理员任务计划）",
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

        void ReflowSettings()
        {
            int scrollW = scroll.ClientSize.Width;
            if (scrollW <= 100) return;
            int innerW = Math.Max(200, scrollW - SystemInformation.VerticalScrollBarWidth - 54);
            rowA1.MaximumSize = new Size(innerW, 0);
            foreach (var cb in new[] { _chkCountNetErr, _chkAutoStandby, _chkInstantBareTrip, _chkWhitelistMode, _chkSameRegionAsn, _chkConflictVpnWarn, _chkBlockedRegion, _chkAutoStart, _chkMinimizeTray })
                cb.MaximumSize = new Size(innerW, 0);
            _txtBlockedCodes.Width = Math.Clamp(innerW - 28, 180, 420);
        }
        scroll.SizeChanged += (_, _) => ReflowSettings();
        page.VisibleChanged += (_, _) => { if (page.Visible) ReflowSettings(); };

        page.Controls.Add(scroll);
        page.Controls.Add(header);
        return page;
    }

    private Panel BuildFullLogPage()
    {
        var page = new Panel { BackColor = Color.Transparent };
        var header = CreatePageHeader("实时运行日志", "完整记录每次代理状态切换、IP 探测告警与 WFP 熔断/恢复详情");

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
        var btnOpenDataDir = CreateModernButton("打开配置 / 日志目录", ButtonVariant.Secondary);
        var btnClearLog = CreateModernButton("清空当前视图", ButtonVariant.Secondary);
        btnOpenDataDir.Click += (_, _) => OpenConfigDirectory();
        btnClearLog.Click += (_, _) => { _rtbFullLog.Clear(); _rtbMiniLog.Clear(); };
        toolbar.Controls.AddRange([btnOpenDataDir, btnClearLog]);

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
        card.Controls.Add(toolbar);
        card.SizeChanged += (_, _) => toolbar.MaximumSize = new Size(Math.Max(200, card.ClientSize.Width - card.Padding.Horizontal - 4), 0);
        page.Controls.Add(card);
        page.Controls.Add(header);
        return page;
    }

    private void OpenConfigDirectory()
    {
        try
        {
            Directory.CreateDirectory(AppConfig.ConfigDirectory);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"\"{AppConfig.ConfigDirectory}\"",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"无法打开目录：{ex.Message}", "提示", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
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
        var subLabel = new Label
        {
            Text = subtitle,
            Font = new Font("Microsoft YaHei UI", 8.8f),
            AutoSize = true,
            Tag = "header-sub",
            Margin = new Padding(0)
        };
        host.Controls.Add(subLabel, 0, 1);
        host.Resize += (_, _) =>
        {
            int w = Math.Max(180, host.ClientSize.Width - 6);
            subLabel.MaximumSize = new Size(w, 0);
        };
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

    private static TableLayoutPanel CreateVerticalStack(int rows = 7)
    {
        var t = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = rows,
            BackColor = Color.Transparent,
            Margin = new Padding(0),
            Padding = new Padding(0)
        };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < rows; i++)
            t.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        return t;
    }

    private ThemedListView CreateCleanListView(bool checkBoxes)
    {
        var lv = new ThemedListView
        {
            CheckBoxes = checkBoxes
        };
        int rowHeight = (int)Math.Round(28 * Math.Max(1.0, DeviceDpi / 96.0));
        var spacer = new ImageList { ImageSize = new Size(1, Math.Max(28, rowHeight)) };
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

    private void ApplyDpiInitialWindowSize()
    {
        var workArea = Screen.FromControl(this).WorkingArea;
        double dpi = Math.Max(1.0, DeviceDpi / 96.0);
        int defaultW = Math.Clamp((int)Math.Round(1140 * dpi), 960, (int)(workArea.Width * 0.90));
        int defaultH = Math.Clamp((int)Math.Round(760 * dpi), 660, (int)(workArea.Height * 0.90));
        int minSavedW = (int)Math.Round(960 * dpi);
        int minSavedH = (int)Math.Round(640 * dpi);
        MinimumSize = new Size(Math.Min((int)Math.Round(860 * dpi), workArea.Width), Math.Min((int)Math.Round(580 * dpi), workArea.Height));

        bool hasValidSaved = _config.WindowWidth >= minSavedW && _config.WindowHeight >= minSavedH;
        int targetW = hasValidSaved ? Math.Min(_config.WindowWidth, workArea.Width) : defaultW;
        int targetH = hasValidSaved ? Math.Min(_config.WindowHeight, workArea.Height) : defaultH;
        if (Size.Width != targetW || Size.Height != targetH)
        {
            Size = new Size(targetW, targetH);
            CenterToScreen();
        }
        if (!hasValidSaved)
        {
            _config.OuterSplitterDistance = 0;
            _config.TopSplitterDistance = 0;
            _config.IpLeftSplitterDistance = 0;
            _config.IpRightSplitterDistance = 0;
        }
    }

    private void ApplyInitialSplitterPositions()
    {
        try
        {
            double dpiScale = Math.Max(1.0, DeviceDpi / 96.0);
            int S(int px) => (int)Math.Round(px * dpiScale);

            int defaultSideW = S(205);
            int minSideW = S(180);
            ConfigureSplitterSafe(_shellSplit, minSideW, S(540), defaultSideW, _config.OuterSplitterDistance);

            int minDashTop = S(255);
            int desiredDashTop = Math.Max(S(290), (int)(_dashSplit.Height * 0.56));
            int savedDashTop = _config.TopSplitterDistance >= minDashTop ? _config.TopSplitterDistance : 0;
            ConfigureSplitterSafe(_dashSplit, minDashTop, S(120), desiredDashTop, savedDashTop);

            // 3 IP cards: 36% Current IP | 42% Whitelist+ASN | 22% Deviation
            ConfigureSplitterSafe(_ipSplitLeft, S(200), S(320), (int)(_ipSplitLeft.Width * 0.36), _config.IpLeftSplitterDistance);
            ConfigureSplitterSafe(_ipSplitRight, S(210), S(140), (int)(_ipSplitRight.Width * 0.66), _config.IpRightSplitterDistance);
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
        SaveConfig();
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
        SaveConfig();

        if (WindowState == FormWindowState.Maximized)
            WindowState = FormWindowState.Normal;

        var workArea = Screen.FromControl(this).WorkingArea;
        double dpi = Math.Max(1.0, DeviceDpi / 96.0);
        int defaultW = Math.Clamp((int)Math.Round(1140 * dpi), 960, (int)(workArea.Width * 0.90));
        int defaultH = Math.Clamp((int)Math.Round(760 * dpi), 660, (int)(workArea.Height * 0.90));
        Size = new Size(defaultW, defaultH);
        CenterToScreen();
        PerformLayout();
        ApplyInitialSplitterPositions();
        _lvTargets.AutoFitColumns(force: true);
        _lvWhitelist.AutoFitColumns(force: true);
        _lvHistory.AutoFitColumns(force: true);
        AppendLog("已重置窗口大小与所有区块默认布局。", Color.LightSkyBlue);
    }

    private void HandleThemeToggle()
    {
        _config.DarkMode = !_config.DarkMode;
        SaveConfig();
        ApplyTheme(_config.DarkMode);
        UpdateAllVisualStates();
    }

    private void ApplyTheme(bool dark)
    {
        _palette = dark ? ThemePalette.Dark : ThemePalette.Light;

        BackColor = _palette.CanvasBg;
        _sidebarPanel.BackColor = _palette.SidebarBg;
        ApplyThemeRecursive(_sidebarPanel, _palette.SidebarBg);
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
            ApplyThemeRecursive(page, _palette.CanvasBg);
        }

        _lblDashTitle.ForeColor = _palette.TextPrimary;
        _lblDashTitle.BackColor = _palette.CanvasBg;
        _lblDashSubtitle.ForeColor = _palette.TextMuted;
        _lblDashSubtitle.BackColor = _palette.CanvasBg;
        _health.BackColor = _palette.CanvasBg;
        _lblCurrentIp.ForeColor = _palette.TextPrimary;
        _lblCurrentIp.BackColor = _palette.CardBg;
        _lblCurrentGeo.BackColor = _palette.CardBg;
        _lblProxyChannel.ForeColor = _palette.TextMuted;
        _lblProxyChannel.BackColor = _palette.CardBg;
        _lblBaselineIp.ForeColor = _palette.Accent;
        _lblBaselineIp.BackColor = _palette.CardBg;
        _lblBaselineGeo.ForeColor = _palette.TextMuted;
        _lblBaselineGeo.BackColor = _palette.CardBg;
        _lblWhitelistPreview.ForeColor = _palette.Accent;
        _lblWhitelistPreview.BackColor = _palette.CardBg;
        _lblDeviation.BackColor = _palette.CardBg;
        _lblLastCheck.ForeColor = _palette.TextMuted;
        _lblLastCheck.BackColor = _palette.CardBg;
        _lblHistoryStats.ForeColor = _palette.TextPrimary;
        _lblHistoryStats.BackColor = _palette.CardBg;
        _lblBrand.BackColor = _palette.SidebarBg;
        _lblBrandSub.BackColor = _palette.SidebarBg;

        _rtbMiniLog.BackColor = Color.FromArgb(15, 23, 42);
        _rtbFullLog.BackColor = Color.FromArgb(15, 23, 42);
        ApplyNativeControlTheme(_rtbMiniLog, true);
        ApplyNativeControlTheme(_rtbFullLog, true);

        if (_trayIcon?.ContextMenuStrip != null)
        {
            _trayIcon.ContextMenuStrip.Renderer = new ToolStripProfessionalRenderer(new ThemedMenuColorTable(_palette));
            _trayIcon.ContextMenuStrip.BackColor = _palette.CardBg;
            _trayIcon.ContextMenuStrip.ForeColor = _palette.TextPrimary;
            foreach (ToolStripItem item in _trayIcon.ContextMenuStrip.Items)
                item.ForeColor = _palette.TextPrimary;
        }

        if (IsHandleCreated)
        {
            int useDark = dark ? 1 : 0;
            _ = DwmSetWindowAttribute(Handle, 20, ref useDark, sizeof(int));
        }

        RefreshTargetList();
        RefreshHistoryView();
    }

    private void ApplyThemeRecursive(Control parent, Color surfaceBg)
    {
        foreach (Control c in parent.Controls)
        {
            if (c == _rtbMiniLog || c == _rtbFullLog || c is ModernButton or StatusBadge or NavButton)
                continue;

            Color childSurface = surfaceBg;
            if (c is RoundedCard rc)
            {
                childSurface = _palette.CardBg;
                rc.BackColor = _palette.CardBg;
                rc.FillColor = _palette.CardBg;
                rc.BorderColor = _palette.CardBorder;
                ApplyNativeControlTheme(rc, _palette.IsDark);
            }
            else if (c is ThemedListView tlv)
            {
                tlv.ApplyPalette(_palette);
            }
            else if (c is ListView lv)
            {
                lv.BackColor = _palette.CardBg;
                lv.ForeColor = _palette.TextPrimary;
                ApplyNativeControlTheme(lv, _palette.IsDark);
            }
            else if (c is TextBox tb)
            {
                tb.BackColor = _palette.InputBg;
                tb.ForeColor = _palette.TextPrimary;
                tb.BorderStyle = BorderStyle.FixedSingle;
                ApplyNativeControlTheme(tb, _palette.IsDark);
            }
            else if (c is NumericUpDown nud)
            {
                nud.BackColor = _palette.InputBg;
                nud.ForeColor = _palette.TextPrimary;
                nud.BorderStyle = BorderStyle.FixedSingle;
                ApplyNativeControlTheme(nud, _palette.IsDark);
            }
            else if (c is CheckBox cb)
            {
                cb.BackColor = surfaceBg;
                cb.ForeColor = _palette.TextPrimary;
            }
            else if (c is Label lbl && lbl != _lblCurrentIp && lbl != _lblCurrentGeo && lbl != _lblBaselineIp && lbl != _lblWhitelistPreview && lbl != _lblDeviation)
            {
                lbl.BackColor = surfaceBg;
                var tag = lbl.Tag as string;
                lbl.ForeColor = tag switch
                {
                    "header-title" or "section-title" => _palette.TextPrimary,
                    "header-sub" or "muted" => _palette.TextMuted,
                    _ => _palette.TextSecondary
                };
            }
            else if (c is Panel or FlowLayoutPanel or TableLayoutPanel && c is not SplitContainer)
            {
                c.BackColor = surfaceBg;
                if (c is ScrollableControl sc && sc.AutoScroll)
                    ApplyNativeControlTheme(c, _palette.IsDark);
            }

            if (c.HasChildren && c is not NumericUpDown)
                ApplyThemeRecursive(c, childSurface);
        }
    }

    private static void ApplyNativeControlTheme(Control c, bool dark)
    {
        if (!c.IsHandleCreated) return;
        _ = SetWindowTheme(c.Handle, dark ? "DarkMode_Explorer" : "Explorer", null);
    }

    private void InitializeTray()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("打开主界面", null, (_, _) => ShowMainWindow());
        menu.Items.Add("保护状态详情", null, (_, _) => ShowDetails());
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
            Text = $"IPGuardBreaker v{AppVersion.Number}",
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
            if (_ready && !Busy && !_restoring && Interlocked.Exchange(ref _inventoryDirty, 0) != 0)
                Poll(force: true);
            UpdateAllVisualStates();
        };
        _uiTickTimer.Start();

        _antiUpdateTimer = new System.Windows.Forms.Timer { Interval = 10000 };
        _antiUpdateTimer.Tick += (_, _) => Poll();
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
        _btnCheckNow.Click += (_, _) => Run(CheckManualAsync);

        _numMaxDeviations.ValueChanged += (_, _) => { _config.MaxAllowedDeviations = (int)_numMaxDeviations.Value; SaveConfig(); UpdateAllVisualStates(); };
        _numIntervalSec.ValueChanged += (_, _) => { _config.CheckIntervalSeconds = (int)_numIntervalSec.Value; SaveConfig(); };
        _numGraceSec.ValueChanged += (_, _) => { _config.SwitchNodeGraceSeconds = (int)_numGraceSec.Value; SaveConfig(); UpdateAllVisualStates(); };
        _chkCountNetErr.CheckedChanged += (_, _) => { _config.CountNetworkErrorAsDeviation = _chkCountNetErr.Checked; SaveConfig(); };
        _chkMinimizeTray.CheckedChanged += (_, _) => { _config.MinimizeToTrayOnClose = _chkMinimizeTray.Checked; SaveConfig(); };
        _chkAutoStandby.CheckedChanged += (_, _) =>
        {
            _config.AutoStandbyWhenNoProxy = _chkAutoStandby.Checked;
            SaveConfig();
            AppendLog(_config.AutoStandbyWhenNoProxy ? "已启用代理感知自动待机。" : "已切换为持续监控。", Color.LightSkyBlue);
            UpdateAllVisualStates();
        };
        _chkInstantBareTrip.CheckedChanged += (_, _) =>
        {
            _config.InstantTripOnBareProtectedApp = _chkInstantBareTrip.Checked;
            SaveConfig();
            AppendLog(_config.InstantTripOnBareProtectedApp ? "已启用未开代理裸连瞬断。" : "已关闭裸连瞬断。", Color.Gold);
        };
        _chkBlockedRegion.CheckedChanged += (_, _) =>
        {
            _config.InstantTripOnBlockedRegion = _chkBlockedRegion.Checked;
            SaveConfig();
        };
        _txtBlockedCodes.Leave += (_, _) =>
        {
            var normalized = string.Join(",", _txtBlockedCodes.Text
                .Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim().ToUpperInvariant())
                .Distinct());
            _txtBlockedCodes.Text = normalized;
            if (normalized.Length > 0 && normalized.Split(',').Any(c => c.Length != 2 || !c.All(char.IsAsciiLetter)))
            {
                _txtBlockedCodes.Text = _config.BlockedCountryCodes;
                AppendLog("地区代码应为两个英文字母。已保留之前的设置。", Color.SandyBrown);
                return;
            }
            _config.BlockedCountryCodes = normalized;
            SaveConfig();
        };

        void SyncWhitelistToggle(bool value)
        {
            if (_config.UseWhitelistMode == value) return;
            _config.UseWhitelistMode = value;
            if (_chkWhitelistMode.Checked != value) _chkWhitelistMode.Checked = value;
            if (_chkWhitelistModeQuick.Checked != value) _chkWhitelistModeQuick.Checked = value;

            if (value && !_config.TrustListInitialized && _config.Whitelist.Count == 0 &&
                _monitor.Current is { } active && active.IpAddress == _config.BaselineIp && TrustPolicy.CanTrust(_config, active))
            {
                _config.SetBaseline(active.IpAddress!, active.GeoInfo?.DisplayLabel, "首次启用时已确认的基准", active.CheckedAt,
                    active.GeoInfo?.CountryCode, active.GeoInfo?.Asn);
                RefreshWhitelistView();
            }
            if (value) _config.TrustListInitialized = true;
            _monitor.ResetDeviationCount();
            SaveConfig();
            AppendLog(_config.UseWhitelistMode ? $"已切换为多 IP 安全白名单模式（当前 {_config.Whitelist.Count} 个 IP）。" : "已切换为单基准模式。", Color.LightSkyBlue);
            if (_config.AllowSameCountryAsn) Run(BackfillTrustedRegionAsnAsync);
            UpdateAllVisualStates();
        }

        void SyncSameRegionAsnToggle(bool value)
        {
            if (_config.AllowSameCountryAsn == value) return;
            _config.AllowSameCountryAsn = value;
            if (_chkSameRegionAsn.Checked != value) _chkSameRegionAsn.Checked = value;
            if (_chkSameRegionAsnQuick.Checked != value) _chkSameRegionAsnQuick.Checked = value;
            _monitor.ResetDeviationCount();
            SaveConfig();
            AppendLog(value
                ? "已启用【同国家 + 同运营商 (ASN)】动态 IP 放行（跨国、换运营商、进禁区与裸连仍触发熔断）。"
                : "已关闭同区同运营商放行，恢复精确 IP 校验。", Color.LightSkyBlue);
            if (value) Run(BackfillTrustedRegionAsnAsync);
            UpdateAllVisualStates();
        }

        _chkWhitelistMode.CheckedChanged += (_, _) => SyncWhitelistToggle(_chkWhitelistMode.Checked);
        _chkWhitelistModeQuick.CheckedChanged += (_, _) => SyncWhitelistToggle(_chkWhitelistModeQuick.Checked);
        _chkSameRegionAsn.CheckedChanged += (_, _) => SyncSameRegionAsnToggle(_chkSameRegionAsn.Checked);
        _chkSameRegionAsnQuick.CheckedChanged += (_, _) => SyncSameRegionAsnToggle(_chkSameRegionAsnQuick.Checked);
        _chkConflictVpnWarn.CheckedChanged += (_, _) =>
        {
            _config.WarnOnConflictVpn = _chkConflictVpnWarn.Checked;
            SaveConfig();
            UpdateAllVisualStates();
        };
        _chkAutoStart.CheckedChanged += (_, _) => { if (!_suppressAutoStartEvent) Run(() => AutoStartAsync(true)); };

        _lvTargets.ItemChecked += (_, e) =>
        {
            if (_suppressListCheckEvent || e.Item.Tag is not ProtectedTarget target) return;
            target.Enabled = e.Item.Checked;
            SaveConfig();
            ScheduleScan();
            if (_isTripped && target.Enabled)
                BeginInvoke(() => OfferReapplyIfTripped([target]));
        };
        _monitor.ProbeCompleted += OnProbeCompletedUi;
        _monitor.TripTriggered += request => Run(() => TripAsync(request));
        _monitor.ConflictVpnChanged += OnConflictVpnChangedUi;
        _monitor.Changed += () => { RefreshWhitelistView(); RefreshHistoryView(); UpdateAllVisualStates(); };
        _monitor.Notice += message =>
        {
            if (_closing) return;
            AppendLog(message, _monitor.Fault != null ? Color.Tomato : Color.LightSkyBlue);
            AppConfig.AppendAuditLog(message);
            if (_monitor.Fault != null) Notify("监控意外停止", message, ToolTipIcon.Error);
            UpdateAllVisualStates();
        };
    }

    private void UpdateAllVisualStates()
    {
        var trustedAsns = _config.GetTrustedRegionAsns();
        if (_config.UseWhitelistMode)
        {
            var allIps = new List<(string Ip, string Label)>();
            foreach (var w in _config.Whitelist)
            {
                var shortGeo = !string.IsNullOrWhiteSpace(w.CountryCode) && !string.IsNullOrWhiteSpace(w.Asn)
                    ? $"{w.CountryCode} · {w.Asn}"
                    : string.IsNullOrWhiteSpace(w.GeoLabel)
                        ? (string.IsNullOrWhiteSpace(w.Note) ? "" : w.Note)
                        : w.GeoLabel.Split('·')[0].Trim();
                allIps.Add((w.Ip, shortGeo));
            }
            _lblBaselineHeader.Text = _config.AllowSameCountryAsn
                ? $"白名单 + 同区同运营商（{allIps.Count} IP / {trustedAsns.Count} 机房）"
                : $"安全白名单模式（共 {allIps.Count} 个 IP）";
            _lblBaselineIp.Visible = false;
            _lblBaselineGeo.Visible = false;
            _lblWhitelistPreview.Visible = true;

            if (allIps.Count == 0)
            {
                _lblWhitelistPreview.Text = "暂无白名单 IP";
            }
            else
            {
                var curProbe = _monitor.Current;
                var cur = curProbe?.IpAddress;
                var lines = new List<string>();
                if (_config.AllowSameCountryAsn)
                {
                    var asnSummary = trustedAsns.Count > 0
                        ? string.Join("，", trustedAsns.Select(a => $"{a.CountryCode} · {a.Asn}"))
                        : "待补全机房 ASN（请稍候或点立即检测）";
                    lines.Add($"机房放行: {asnSummary}");
                }
                bool curInExactList = !string.IsNullOrWhiteSpace(cur) &&
                    allIps.Any(x => string.Equals(cur, x.Ip, StringComparison.OrdinalIgnoreCase));
                if (_config.AllowSameCountryAsn && !curInExactList && !string.IsNullOrWhiteSpace(cur) &&
                    _config.IsRegionAsnTrusted(curProbe?.GeoInfo?.CountryCode, curProbe?.GeoInfo?.Asn))
                {
                    lines.Add($"● {cur}  [同机房动态放行]");
                }
                foreach (var x in allIps)
                {
                    bool isCur = !string.IsNullOrWhiteSpace(cur) && string.Equals(cur, x.Ip, StringComparison.OrdinalIgnoreCase);
                    var mark = isCur ? "●" : "○";
                    var tag = string.IsNullOrWhiteSpace(x.Label) ? "" : $"  [{x.Label}]";
                    lines.Add($"{mark} {x.Ip}{tag}");
                }
                _lblWhitelistPreview.Text = string.Join(Environment.NewLine, lines);
            }
        }
        else if (_config.AllowSameCountryAsn)
        {
            _lblBaselineHeader.Text = "同区同运营商放行（基于基准）";
            _lblBaselineIp.Visible = true;
            _lblBaselineGeo.Visible = true;
            _lblWhitelistPreview.Visible = false;
            _lblBaselineIp.Text = trustedAsns.Count > 0
                ? $"{trustedAsns[0].CountryCode} · {trustedAsns[0].Asn}"
                : (string.IsNullOrWhiteSpace(_config.BaselineIp) ? "未锁定" : _config.BaselineIp);
            _lblBaselineGeo.Text = string.IsNullOrWhiteSpace(_config.BaselineIp)
                ? "等待锁定基准以确定信任地区与运营商"
                : $"基准 {_config.BaselineIp}" + (string.IsNullOrWhiteSpace(_config.BaselineGeoLabel) ? "" : $" · {_config.BaselineGeoLabel}");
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

        RenderHealth();
    }

    private void SetStatusBadges(string text, Color dot, Color bg, Color fg)
    {
        foreach (var b in new[] { _sidebarStatusBadge, _dashStatusBadge })
        {
            if (b.Text == text && b.DotColor == dot && b.PillBg == bg && b.PillText == fg) continue;
            b.Text = text;
            b.DotColor = dot;
            b.PillBg = bg;
            b.PillText = fg;
            b.Invalidate();
        }
    }

    #region Targets / Whitelist / History

    private void RefreshWhitelistView()
    {
        _lvWhitelist.BeginUpdate();
        _lvWhitelist.Items.Clear();
        foreach (var entry in _config.Whitelist)
        {
            var item = new ListViewItem(entry.Ip) { Tag = entry };
            var geoText = string.IsNullOrWhiteSpace(entry.GeoLabel) ? "--" : entry.GeoLabel;
            if (!string.IsNullOrWhiteSpace(entry.Asn) && !geoText.Contains(entry.Asn, StringComparison.OrdinalIgnoreCase))
                geoText = geoText == "--" ? $"{entry.CountryCode} · {entry.Asn}".Trim(' ', '·') : $"{geoText} · {entry.Asn}";
            item.SubItems.Add(geoText);
            item.SubItems.Add(entry.Note);
            item.SubItems.Add(entry.AddedAt.ToString("yyyy-MM-dd HH:mm"));
            _lvWhitelist.Items.Add(item);
        }
        _lvWhitelist.EndUpdate();
        _lvWhitelist.AutoFitColumns();
    }

    private void ShowSelectedHistoryDetail()
    {
        if (_lvHistory.SelectedItems.Count == 0 || _lvHistory.SelectedItems[0].Tag is not IpHistoryEntry e) return;
        string msg = $"时间：{e.Timestamp:yyyy-MM-dd HH:mm:ss}\n" +
                     $"事件：{e.EventType}\n" +
                     $"原 IP：{(string.IsNullOrWhiteSpace(e.PreviousIp) ? "无" : e.PreviousIp)}\n" +
                     $"当前 IP：{(string.IsNullOrWhiteSpace(e.CurrentIp) ? "无" : e.CurrentIp)}\n" +
                     $"归属地：{(string.IsNullOrWhiteSpace(e.GeoLabel) ? "未知" : e.GeoLabel)}\n" +
                     $"通道：{(string.IsNullOrWhiteSpace(e.ProxyChannel) ? "未知" : e.ProxyChannel)}\n\n" +
                     $"详情：\n{(string.IsNullOrWhiteSpace(e.Detail) ? "无" : e.Detail)}";
        MessageBox.Show(this, msg, "跳变历史详情", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void RefreshHistoryView()
    {
        var entries = IpHistoryStore.Load();
        _lvHistory.BeginUpdate();
        _lvHistory.Items.Clear();

        var today = DateTime.Today;
        int todayJumps = entries.Count(e => e.Timestamp >= today && e.EventType == "IP跳变");
        var stats = IpHistoryStore.CountOperations(entries);
        _lblHistoryStats.Text = $"今日跳变 {todayJumps}  ·  熔断成功 {stats.Trips}  ·  部分 {stats.Partial}  ·  失败 {stats.Failures}  ·  共 {entries.Count} 条";

        foreach (var e in entries.Take(300))
        {
            var item = new ListViewItem(e.Timestamp.ToString("MM-dd HH:mm:ss"))
            {
                Tag = e,
                ToolTipText = $"{e.Timestamp:yyyy-MM-dd HH:mm:ss} · {e.EventType}\n{e.PreviousIp} → {e.CurrentIp}\n{e.GeoLabel}\n{e.Detail}"
            };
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
        _lvHistory.AutoFitColumns();
    }

    private void RemoveSelectedWhitelist()
    {
        if (_lvWhitelist.SelectedItems.Count == 0) return;
        _config.TrustListInitialized = true;
        foreach (ListViewItem item in _lvWhitelist.SelectedItems)
            if (item.Tag is WhitelistIpEntry entry) _config.Whitelist.Remove(entry);
        SaveConfig();
        RefreshWhitelistView();
        UpdateAllVisualStates();
    }

    private void ExportHistoryCsv()
    {
        using var dlg = new SaveFileDialog { Title = "导出 IP 跳变与稳定性历史", Filter = "CSV 文件 (*.csv)|*.csv", FileName = $"IPGuard_History_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var entries = IpHistoryStore.Load();
        var sb = new StringBuilder();
        sb.AppendLine("时间,事件,原IP,当前IP,归属地,代理通道,详情,操作编号,执行结果");
        foreach (var e in entries)
            sb.AppendLine($"\"{e.Timestamp:yyyy-MM-dd HH:mm:ss}\",\"{CsvEsc(e.EventType)}\",\"{CsvEsc(e.PreviousIp)}\",\"{CsvEsc(e.CurrentIp)}\",\"{CsvEsc(e.GeoLabel)}\",\"{CsvEsc(e.ProxyChannel)}\",\"{CsvEsc(e.Detail)}\",\"{(e.OperationId == Guid.Empty ? "" : e.OperationId.ToString("N"))}\",\"{CsvEsc(e.Outcome ?? "")}\"");
        File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(true));
        MessageBox.Show($"已导出 {entries.Count} 条记录到：\n{dlg.FileName}", "导出成功", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private static string CsvEsc(string? s)
    {
        string text = (s ?? "").Replace("\"", "\"\"");
        if (text.TrimStart().FirstOrDefault() is '=' or '+' or '-' or '@') text = "'" + text;
        return text;
    }

    private string? PromptText(string title, string label, string defaultValue)
    {
        using var f = new Form
        {
            Text = title,
            Font = Font,
            AutoScaleMode = AutoScaleMode.Dpi,
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = _palette.CardBg,
            ForeColor = _palette.TextPrimary,
            Padding = new Padding(18)
        };
        var layout = new TableLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 3,
            BackColor = _palette.CardBg
        };
        var lbl = new Label { Text = label, AutoSize = true, MaximumSize = new Size(440, 0), ForeColor = _palette.TextPrimary, Margin = new Padding(0, 0, 0, 8) };
        var txt = new TextBox
        {
            Text = defaultValue,
            Width = 420,
            BackColor = _palette.InputBg,
            ForeColor = _palette.TextPrimary,
            BorderStyle = BorderStyle.FixedSingle,
            Margin = new Padding(0, 0, 0, 14)
        };
        var btnRow = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            Dock = DockStyle.Fill,
            BackColor = _palette.CardBg,
            Margin = new Padding(0)
        };
        var cancel = new Button
        {
            Text = "取消",
            DialogResult = DialogResult.Cancel,
            AutoSize = true,
            Padding = new Padding(12, 5, 12, 5),
            FlatStyle = FlatStyle.Flat,
            BackColor = _palette.SubtleBg,
            ForeColor = _palette.TextPrimary
        };
        cancel.FlatAppearance.BorderSize = 0;
        var ok = new Button
        {
            Text = "确定",
            DialogResult = DialogResult.OK,
            AutoSize = true,
            Padding = new Padding(12, 5, 12, 5),
            FlatStyle = FlatStyle.Flat,
            BackColor = _palette.Accent,
            ForeColor = Color.White,
            Margin = new Padding(0, 0, 8, 0)
        };
        ok.FlatAppearance.BorderSize = 0;
        btnRow.Controls.Add(cancel);
        btnRow.Controls.Add(ok);
        layout.Controls.Add(lbl, 0, 0);
        layout.Controls.Add(txt, 0, 1);
        layout.Controls.Add(btnRow, 0, 2);
        f.AcceptButton = ok;
        f.CancelButton = cancel;
        f.Controls.Add(layout);
        return f.ShowDialog(this) == DialogResult.OK ? txt.Text : null;
    }

    private void AddExeTarget()
    {
        using var dlg = new OpenFileDialog { Title = "选择要纳入熔断保护的程序 (.exe)", Filter = "可执行文件 (*.exe)|*.exe" };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        if (_config.Targets.Any(t => string.Equals(t.Path, dlg.FileName, StringComparison.OrdinalIgnoreCase))) return;

        _config.Targets.Add(new ProtectedTarget { Name = Path.GetFileNameWithoutExtension(dlg.FileName), Path = dlg.FileName, IsDirectory = false, Enabled = true });
        SaveConfig();
        RefreshTargetList();
        AppendLog($"已添加保护程序: {dlg.FileName}", Color.LightSkyBlue);
        OfferReapplyIfTripped([_config.Targets[^1]]);
    }

    private void AddDirectoryTarget()
    {
        using var dlg = new FolderBrowserDialog { Description = "选择软件安装目录（自动覆盖其内部及子目录的所有 .exe）", UseDescriptionForTitle = true };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        if (_config.Targets.Any(t => string.Equals(t.Path, dlg.SelectedPath, StringComparison.OrdinalIgnoreCase))) return;

        _config.Targets.Add(new ProtectedTarget { Name = $"{Path.GetFileName(dlg.SelectedPath)} (目录全套)", Path = dlg.SelectedPath, IsDirectory = true, Enabled = true });
        SaveConfig();
        RefreshTargetList();
        AppendLog($"已添加保护目录: {dlg.SelectedPath}", Color.LightSkyBlue);
        OfferReapplyIfTripped([_config.Targets[^1]]);
    }

    private void ShowAddPackageDialog()
    {
        var discovered = MsixPackageHelper.DiscoverPackages()
            .Where(p => !_config.Targets.Any(t => t.IsPackage && string.Equals(t.Path, p.PackageFamilyName, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        if (discovered.Count == 0)
        {
            var manualPfn = PromptText(
                "添加商店应用 (MSIX)",
                "未自动检测到其他未添加的商店应用。\n可手动输入 PackageFamilyName（例如 Facebook.Muse_8xx8rvfyw5nnt）：",
                "");
            if (string.IsNullOrWhiteSpace(manualPfn)) return;
            manualPfn = manualPfn.Trim();
            if (!MsixPackageHelper.IsValidPackageFamilyName(manualPfn))
            {
                MessageBox.Show(this, "包家族名格式不正确（例如 Facebook.Muse_8xx8rvfyw5nnt）。", "格式错误", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (_config.Targets.Any(t => t.IsPackage && string.Equals(t.Path, manualPfn, StringComparison.OrdinalIgnoreCase)))
                return;
            var name = PromptText("显示名称", "为该商店应用设置保护名称：", $"{manualPfn.Split('_')[0]} (商店应用)");
            if (string.IsNullOrWhiteSpace(name)) return;
            _config.Targets.Add(new ProtectedTarget { Name = name.Trim(), Path = manualPfn, IsDirectory = false, IsPackage = true, Enabled = true });
            SaveConfig();
            ScheduleScan();
            AppendLog($"已添加商店应用包级保护: {name.Trim()} ({manualPfn})", Color.LightSkyBlue);
            OfferReapplyIfTripped([_config.Targets[^1]]);
            return;
        }

        using var picker = new Form
        {
            Text = "选择要加入包级保护的商店应用 (MSIX)",
            Font = Font,
            AutoScaleMode = AutoScaleMode.Dpi,
            ClientSize = new Size(620, 360),
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            BackColor = _palette.CardBg,
            ForeColor = _palette.TextPrimary,
            Padding = new Padding(14)
        };
        var hint = new Label
        {
            Text = "商店应用按 PackageFamilyName 跟踪：自动适配版本更新，并覆盖应用拉起的 WebView2 子进程（不误伤 Clash UI）。",
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(580, 0),
            ForeColor = _palette.TextMuted,
            Padding = new Padding(0, 0, 0, 8)
        };
        var clb = new CheckedListBox
        {
            Dock = DockStyle.Fill,
            CheckOnClick = true,
            BackColor = _palette.InputBg,
            ForeColor = _palette.TextPrimary,
            BorderStyle = BorderStyle.FixedSingle
        };
        foreach (var item in discovered) clb.Items.Add($"{item.DisplayName}  —  {item.PackageFamilyName}", false);
        var btnOk = new Button
        {
            Text = "添加所选商店应用",
            Dock = DockStyle.Bottom,
            Height = 38,
            DialogResult = DialogResult.OK,
            FlatStyle = FlatStyle.Flat,
            BackColor = _palette.Accent,
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei UI", 9.2f, FontStyle.Bold)
        };
        btnOk.FlatAppearance.BorderSize = 0;
        picker.Controls.AddRange([clb, hint, btnOk]);

        if (picker.ShowDialog(this) != DialogResult.OK) return;

        int added = 0;
        for (int i = 0; i < clb.Items.Count; i++)
        {
            if (clb.GetItemChecked(i))
            {
                var p = discovered[i];
                _config.Targets.Add(new ProtectedTarget { Name = p.DisplayName, Path = p.PackageFamilyName, IsDirectory = false, IsPackage = true, Enabled = true });
                added++;
            }
        }
        if (added > 0)
        {
            SaveConfig();
            ScheduleScan();
            AppendLog($"新增 {added} 项商店应用包级保护。", Color.LightSkyBlue);
            OfferReapplyIfTripped(_config.Targets.TakeLast(added).ToList());
        }
    }

    private void ShowQuickAddDialog()
    {
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var progFiles86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        var candidates = new List<(string Name, string Path, bool IsDir, bool IsPkg)>
        {
            ("Google Chrome 浏览器", Path.Combine(progFiles, "Google", "Chrome", "Application", "chrome.exe"), false, false),
            ("Google Chrome Beta", Path.Combine(progFiles, "Google", "Chrome Beta", "Application", "chrome.exe"), false, false),
            ("Microsoft Edge 浏览器", Path.Combine(progFiles86, "Microsoft", "Edge", "Application", "msedge.exe"), false, false),
            ("Claude 桌面端", Path.Combine(localApp, "AnthropicClaude"), true, false),
            ("Cursor IDE", Path.Combine(localApp, "Programs", "cursor"), true, false),
            ("ChatGPT 桌面端", Path.Combine(localApp, "OpenAI", "ChatGPT"), true, false),
            ("VS Code", Path.Combine(localApp, "Programs", "Microsoft VS Code"), true, false)
        };

        foreach (var pkg in MsixPackageHelper.DiscoverPackages())
            candidates.Add((pkg.DisplayName, pkg.PackageFamilyName, false, true));

        var available = candidates
            .Where(c => (c.IsPkg || (c.IsDir ? Directory.Exists(c.Path) : File.Exists(c.Path))) &&
                        !_config.Targets.Any(t => string.Equals(t.Path, c.Path, StringComparison.OrdinalIgnoreCase)))
            .ToList();

        if (available.Count == 0)
        {
            MessageBox.Show("未检测到其他尚未添加的常见 AI 软件或浏览器。", "一键扫描", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        using var picker = new Form
        {
            Text = "选择要加入熔断保护的软件",
            Font = Font,
            AutoScaleMode = AutoScaleMode.Dpi,
            ClientSize = new Size(560, 340),
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            BackColor = _palette.CardBg,
            ForeColor = _palette.TextPrimary,
            Padding = new Padding(14)
        };
        var clb = new CheckedListBox
        {
            Dock = DockStyle.Fill,
            CheckOnClick = true,
            BackColor = _palette.InputBg,
            ForeColor = _palette.TextPrimary,
            BorderStyle = BorderStyle.FixedSingle
        };
        foreach (var item in available) clb.Items.Add($"{item.Name}  —  {item.Path}", false);
        var btnOk = new Button
        {
            Text = "添加所选",
            Dock = DockStyle.Bottom,
            Height = 38,
            DialogResult = DialogResult.OK,
            FlatStyle = FlatStyle.Flat,
            BackColor = _palette.Accent,
            ForeColor = Color.White,
            Font = new Font("Microsoft YaHei UI", 9.2f, FontStyle.Bold)
        };
        btnOk.FlatAppearance.BorderSize = 0;
        picker.Controls.AddRange([clb, btnOk]);

        if (picker.ShowDialog(this) != DialogResult.OK) return;

        int added = 0;
        for (int i = 0; i < clb.Items.Count; i++)
        {
            if (clb.GetItemChecked(i))
            {
                var c = available[i];
                _config.Targets.Add(new ProtectedTarget { Name = c.Name, Path = c.Path, IsDirectory = c.IsDir, IsPackage = c.IsPkg, Enabled = true });
                added++;
            }
        }
        if (added > 0)
        {
            SaveConfig();
            ScheduleScan();
            AppendLog($"通过一键扫描新增 {added} 项保护目标。", Color.LightSkyBlue);
            OfferReapplyIfTripped(_config.Targets.TakeLast(added).ToList());
        }
    }

    private void RemoveSelectedTargets()
    {
        if (_lvTargets.SelectedItems.Count == 0) return;
        ScheduleScan();
        foreach (ListViewItem item in _lvTargets.SelectedItems)
            if (item.Tag is ProtectedTarget t) _config.Targets.Remove(t);
        SaveConfig();
        RefreshTargetList();
    }

    #endregion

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
        if (_currentTrayIcon != null && badgeColor == _trayColor) return;
        _trayColor = badgeColor;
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
                "当前处于【已熔断】状态！\n\n退出后不会清理现有规则。新增程序将不再巡检，下次打开可手动恢复。\n\n确定退出程序吗？",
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

        if (!_allowRealExit && _isTripped && e.CloseReason == CloseReason.UserClosing &&
            MessageBox.Show("退出后已有规则仍会保留。确定退出吗？", "退出确认", MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            e.Cancel = true;
            return;
        }
        if (!_closed && e.CloseReason != CloseReason.WindowsShutDown)
        {
            e.Cancel = true;
            if (!_closing) BeginShutdown();
            return;
        }
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _currentTrayIcon?.Dispose();
        base.OnFormClosing(e);
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SetWindowTheme(IntPtr hwnd, string? pszSubAppName, string? pszSubIdList);
}
