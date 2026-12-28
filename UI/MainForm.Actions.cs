using System.Net;
using IPGuardBreaker.Core;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.UI;

internal sealed partial class MainForm
{
    private int Choose(string title, string description, string safe, string action, string? alternative = null)
    {
        using var dialog = new Form
        {
            Text = title, Font = Font, AutoScaleMode = AutoScaleMode.Dpi,
            StartPosition = Visible ? FormStartPosition.CenterParent : FormStartPosition.CenterScreen,
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ShowInTaskbar = !Visible,
            FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false,
            BackColor = _palette.CardBg, ForeColor = _palette.TextPrimary, Padding = new Padding(20)
        };
        var stack = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 16, 0, 0) };
        var label = new Label { Text = description, AutoSize = true, MaximumSize = new Size(510, 0), UseMnemonic = false };
        int answer = 0;
        void Add(string text, int id)
        {
            var b = new Button { Text = text, AutoSize = true, Padding = new Padding(9, 5, 9, 5),
                ForeColor = id == 0 ? Color.White : _palette.TextPrimary,
                BackColor = id == 0 ? Color.FromArgb(37, 99, 235) : _palette.SubtleBg,
                FlatStyle = FlatStyle.Flat };
            b.FlatAppearance.BorderSize = 0;
            b.Click += (_, _) => { answer = id; dialog.Close(); };
            row.Controls.Add(b);
            if (id == 0) { dialog.CancelButton = b; dialog.AcceptButton = b; }
        }
        Add(safe, 0);
        Add(action, 1);
        if (alternative != null) Add(alternative, 2);
        stack.Controls.Add(label);
        stack.Controls.Add(row);
        dialog.Controls.Add(stack);
        if (Visible) dialog.ShowDialog(this); else dialog.ShowDialog();
        return answer;
    }

    private void OfferReapplyIfTripped(IReadOnlyList<ProtectedTarget> targets)
    {
        ScheduleScan();
        if (!_isTripped || _closing || _restoring || _confirmBeforeRepair) return;
        var previous = TripPolicy.Scope(_config);
        var extra = targets.Where(t => t.Enabled && !previous.Any(p =>
            p.Path.Equals(t.Path, StringComparison.OrdinalIgnoreCase))).ToArray();
        if (extra.Length == 0) return;
        int choice = Choose("新增保护目标", $"已添加 {extra.Length} 项。要现在对这些新目标应用拦截规则吗？\n本次已纳入的目录仍会自动检查更新。",
            "下次熔断生效", "本次也应用");
        if (choice == 0 || !_isTripped || _restoring) return;
        _config.TripScope = TripPolicy.Include(previous, extra);
        SaveConfig();
        Run(RepairAsync);
    }

    private void RefreshTargetList()
    {
        var active = _config.TripScope ?? [];
        var rows = _config.Targets.Concat(active.Where(t => !_config.Targets.Any(next =>
            next.Path.Equals(t.Path, StringComparison.OrdinalIgnoreCase)))).ToList();
        var selected = _lvTargets.SelectedItems.Cast<ListViewItem>().Select(i => (i.Tag as ProtectedTarget)?.Path).ToHashSet();
        _suppressListCheckEvent = true;
        _lvTargets.BeginUpdate();
        try
        {
            _lvTargets.Items.Clear();
            foreach (var t in rows)
            {
                var next = _config.Targets.Any(c => ReferenceEquals(c, t));
                var paths = _index.ByPath.GetValueOrDefault(t.Path) ?? [];
                bool included = active.Any(p => p.Path.Equals(t.Path, StringComparison.OrdinalIgnoreCase));
                int covered = paths.Count(p => _inspection.Verified.Contains(p, StringComparer.OrdinalIgnoreCase));
                string state = !_inspection.Known ? "待核验" : !_isTripped ? "待命" :
                    included || covered > 0 ? $"{covered}/{paths.Length} 已覆盖" : t.Enabled ? "下次生效" : "未启用";
                string tooltip = t.IsPackage
                    ? $"{t.Path}\n微软商店/MSIX 包级保护：自动追踪版本更新，并按 WIN://SYSAPPID 覆盖内嵌 WebView2"
                    : t.Path;
                var row = new ListViewItem(t.Name + (next ? "" : "（仅本次）"))
                {
                    Checked = next && t.Enabled, Tag = next ? t : null, ToolTipText = tooltip
                };
                row.SubItems.Add(t.IsPackage ? "商店包" : t.IsDirectory ? "目录" : "文件");
                row.SubItems.Add(paths.Length.ToString());
                row.SubItems.Add(state);
                row.SubItems.Add(t.Path);
                row.ForeColor = paths.Length == 0 ? _palette.TextMuted :
                    included && covered < paths.Length ? _palette.Warning : _palette.TextPrimary;
                _lvTargets.Items.Add(row);
                row.Selected = selected.Contains(t.Path);
            }
        }
        finally { _lvTargets.EndUpdate(); _suppressListCheckEvent = false; }
        _lvTargets.AutoFitColumns();
    }

    private void HandleGraceButtonClick()
    {
        if (_isTripped || _restoring || !_ready || _probing || _toggling) return;
        if (_monitor.IsInGracePeriod)
        {
            Run(async () =>
            {
                _probing = true;
                try { await _monitor.EndGracePeriodAsync(_shutdown.Token); }
                finally { _probing = false; }
            });
        }
        else
        {
            if (!_monitor.IsRunning) _monitor.Start();
            _monitor.StartGracePeriod(_config.SwitchNodeGraceSeconds);
            AppendLog("宽限已开启。结束时会重新检测，复核失败时保留原设置。", Color.Violet);
        }
        UpdateAllVisualStates();
    }

    private void ToggleMonitoring() => Run(async () =>
    {
        if (!_ready || _toggling) return;
        _toggling = true;
        try
        {
            if (_monitor.IsRunning) await _monitor.StopAsync();
            else { _monitor.ResetDeviationCount(); _monitor.Start(); }
        }
        finally { _toggling = false; }
    });

    private async Task CheckManualAsync()
    {
        if (_probing || _restoring || !_ready) return;
        _probing = true;
        UpdateAllVisualStates();
        try { await _monitor.CheckNowAsync(_monitor.IsRunning, _shutdown.Token); }
        finally { _probing = false; }
    }

    private void HandleLockBaseline() => Run(() => ConfirmCurrentAsync(true));
    private void AddCurrentIpToWhitelist() => Run(() => ConfirmCurrentAsync(false));

    private async Task ConfirmCurrentAsync(bool baseline)
    {
        if (_probing || _restoring) return;
        var shown = _monitor.Current;
        if (!TrustPolicy.CanTrust(_config, shown))
        {
            MessageBox.Show("当前出口未确认、归属地未知或命中地区限制，请先重新检测。", "暂不能信任");
            return;
        }
        string ip = shown!.IpAddress!;
        string? note = baseline ? "手动锁定" : PromptText("白名单备注", $"添加 {ip} 的备注（可选）", "");
        if (note == null) return;
        _probing = true;
        try
        {
            await _monitor.WithFreshAsync(p =>
            {
                if (!TrustPolicy.Same(shown, p) || !TrustPolicy.CanTrust(_config, p))
                {
                    MessageBox.Show("复核失败或出口已改变，未更改信任设置。", "请重新确认");
                    return Task.CompletedTask;
                }
                if (!baseline) AddVerifiedEntry(p, note);
                else
                {
                    string old = _config.BaselineIp ?? "";
                    TrustPolicy.TryTrust(_config, p, note);
                    _monitor.ResetDeviationCount();
                    SaveConfig();
                    IpHistoryStore.Add(new() { EventType = "锁定基准", PreviousIp = old, CurrentIp = ip, Detail = note,
                        GeoLabel = p.GeoInfo?.DisplayLabel ?? "", ProxyChannel = p.ProxyChannel });
                    AppendLog($"基准已更新为 {ip}。", Color.LightGreen);
                    RefreshHistoryView();
                    RefreshWhitelistView();
                }
                return Task.CompletedTask;
            }, _shutdown.Token);
        }
        finally { _probing = false; }
    }

    private void AddVerifiedEntry(IpProbeResult p, string note)
    {
        if (!TrustPolicy.CanTrust(_config, p)) { MessageBox.Show("归属地未知或命中地区限制，未加入白名单。"); return; }
        if (_config.Whitelist.Any(w => w.Ip == p.IpAddress)) { MessageBox.Show("此地址已在白名单中。"); return; }
        _config.Whitelist.Add(new()
        {
            Ip = p.IpAddress!,
            GeoLabel = p.GeoInfo?.DisplayLabel ?? "",
            CountryCode = p.GeoInfo?.CountryCode ?? "",
            Asn = p.GeoInfo?.Asn ?? "",
            Note = note
        });
        _config.TrustListInitialized = true;
        SaveConfig();
        RefreshWhitelistView();
        AppendLog($"已添加白名单地址 {p.IpAddress}。", Color.LightGreen);
    }

    private async Task BackfillTrustedRegionAsnAsync()
    {
        if (_closing) return;
        var ipsToFill = new List<string>();
        if (_config.UseWhitelistMode)
        {
            foreach (var w in _config.Whitelist)
                if (string.IsNullOrWhiteSpace(w.CountryCode) || string.IsNullOrWhiteSpace(w.Asn))
                    ipsToFill.Add(w.Ip);
        }
        else if (!string.IsNullOrWhiteSpace(_config.BaselineIp) &&
                 (string.IsNullOrWhiteSpace(_config.BaselineCountryCode) || string.IsNullOrWhiteSpace(_config.BaselineAsn)))
        {
            ipsToFill.Add(_config.BaselineIp);
        }
        if (ipsToFill.Count == 0) return;

        bool changed = false;
        var cur = _monitor.Current;
        if (cur?.Success == true && !string.IsNullOrWhiteSpace(cur.IpAddress) && cur.GeoInfo != null)
            changed |= _config.EnrichTrustedGeo(cur.IpAddress, cur.GeoInfo.CountryCode, cur.GeoInfo.Asn, cur.GeoInfo.DisplayLabel);

        var remaining = ipsToFill
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(ip =>
            {
                var cached = _network.GeoLookup.GetCached(ip);
                if (cached != null)
                {
                    changed |= _config.EnrichTrustedGeo(ip, cached.CountryCode, cached.Asn, cached.DisplayLabel);
                    return string.IsNullOrWhiteSpace(cached.CountryCode) || string.IsNullOrWhiteSpace(cached.Asn);
                }
                return true;
            })
            .ToList();

        if (remaining.Count > 0 && !_monitor.IsStandingBy)
        {
            var ct = _shutdown.Token;
            var proxyUri = NetworkProbe.ReadWindowsSystemProxy().ProxyUri;
            foreach (var ip in remaining.Take(10))
            {
                if (_closing || ct.IsCancellationRequested) break;
                var info = await Task.Run(() => _network.GeoLookup.LookupAsync(ip, proxyUri, ct), ct);
                if (_closing) return;
                changed |= _config.EnrichTrustedGeo(ip, info.CountryCode, info.Asn, info.DisplayLabel);
            }
        }

        if (changed && !_closing)
        {
            SaveConfig();
            RefreshWhitelistView();
            UpdateAllVisualStates();
            var asns = _config.GetTrustedRegionAsns();
            if (asns.Count > 0)
                AppendLog($"已自动补全受信任机房 ASN：{string.Join("，", asns.Select(a => $"{a.CountryCode} · {a.Asn}"))}。", Color.LightGreen);
        }
    }

    private void AddManualIpToWhitelist() => Run(async () =>
    {
        var input = PromptText("手动添加", "输入 IPv4 或 IPv6 地址", "");
        if (input == null) return;
        if (!IPAddress.TryParse(input.Trim(), out var parsed)) { MessageBox.Show("IP 格式不正确。"); return; }
        string ip = parsed.ToString();
        var note = PromptText("白名单备注", $"{ip} 的备注（可选）", "手动添加");
        if (note == null) return;
        var geo = _network.GeoLookup.GetCached(ip);
        if (geo == null && (_config.InstantTripOnBlockedRegion || _config.AllowSameCountryAsn))
        {
            if (Choose("核验地区与运营商", $"将通过 HTTPS 归属地服务查询 {ip}，用于检查地区限制与运营商 ASN。", "取消", "查询并添加") == 0) return;
            var ct = _shutdown.Token;
            geo = await Task.Run(() => _network.GeoLookup.LookupAsync(ip, NetworkProbe.ReadWindowsSystemProxy().ProxyUri, ct), ct);
            ct.ThrowIfCancellationRequested();
        }
        AddVerifiedEntry(new(true, ip, geo, null, "手动录入", null, DateTime.Now), note);
    });

    private void HandlePrepareCloseProxy() => Run(async () =>
    {
        if (_preparing || !_ready) return;
        _preparing = true;
        try
        {
            var ct = _shutdown.Token;
            var scope = TripPolicy.Copy(_config.Targets);
            var inventory = await Task.Run(() => TargetIndex.Scan(scope), ct);
            var paths = inventory.Select(scope);
            if (paths.Length == 0 || inventory.Errors.Length > 0)
            {
                MessageBox.Show("无法完整核对保护目录。请先检查受保护软件列表。");
                return;
            }
            var names = await Task.Run(() => ProxyStateDetector.FindRunningActiveProtectedApps(paths), ct);
            if (_closing) return;
            if (names.Count == 0) { MessageBox.Show("本次检查未发现正在运行的匹配程序。"); return; }
            int choice = Choose("准备关代理", $"仍在运行的程序有 {string.Join("、", names)}。\n仅发送正常关闭请求，请自行处理保存提示。不会强制结束程序。",
                "返回", "请求正常关闭", "仅暂停监控");
            if (choice == 0) return;
            if (choice == 2) { if (_monitor.IsRunning) await _monitor.StopAsync(); return; }
            await Task.Run(() => ProxyStateDetector.RequestClose(paths), ct);
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(2500, ct);
                names = await Task.Run(() => ProxyStateDetector.FindRunningActiveProtectedApps(paths), ct);
                if (ct.IsCancellationRequested) return;
                if (names.Count == 0) { MessageBox.Show("已复核，未发现仍在运行的匹配程序。"); return; }
                if (Choose("仍有程序在运行", $"{string.Join("、", names)}\n请处理这些程序的保存或退出提示。监控状态未更改。",
                    "返回处理", "继续等待") == 0) return;
            }
        }
        finally { _preparing = false; }
    });

    private async Task AutoStartAsync(bool change)
    {
        _chkAutoStart.Enabled = false;
        var requested = _chkAutoStart.Checked;
        try
        {
            if (change)
            {
                var exe = Environment.ProcessPath ?? throw new IOException("无法找到当前程序");
                if (requested) await Task.Run(() => AutoStartManager.Enable(exe));
                else await Task.Run(AutoStartManager.Disable);
            }
        }
        finally
        {
            bool enabled = await Task.Run(AutoStartManager.IsEnabled);
            _suppressAutoStartEvent = true;
            _chkAutoStart.Checked = enabled;
            _suppressAutoStartEvent = false;
            _chkAutoStart.Enabled = true;
        }
    }
}
