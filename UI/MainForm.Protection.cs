using IPGuardBreaker.Core;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.UI;

internal sealed partial class MainForm
{
    private readonly NetworkProbe _network = new();
    private readonly EnvironmentWatcher _envWatcher = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly SemaphoreSlim _rules = new(1, 1);
    private TargetIndex _index = TargetIndex.Empty;
    private Inspection _inspection = Inspection.Unknown("正在启动");
    private Color _trayColor;
    private Label _health = null!;
    private bool _ready, _closing, _closed, _restoring, _probing, _toggling, _preparing;
    private bool _scanQueued, _confirmBeforeRepair, _tripPending;
    private int _jobs, _pollNumber;
    private string? _saveError;
    private string? _lastSummary;
    private bool Busy => _rules.CurrentCount == 0;

    private async void Run(Func<Task> action)
    {
        if (_closing) return;
        _jobs++;
        try { await action(); }
        catch (OperationCanceledException) when (_closing) { }
        catch (Exception ex)
        {
            if (!_closing)
            {
                AppendLog(ex.Message, Color.Tomato);
                Notify("操作未完成", ex.Message, ToolTipIcon.Error);
            }
        }
        finally
        {
            _jobs--;
            if (!_closing) UpdateAllVisualStates();
        }
    }

    private async void BeginShutdown()
    {
        _closing = true;
        _allowRealExit = true;
        _antiUpdateTimer.Stop();
        _uiTickTimer.Stop();
        _envWatcher.Dispose();
        _activeAlertForm?.Close();
        _shutdown.Cancel();
        Enabled = false;
        _trayIcon.Visible = false;
        await Task.Yield();
        try
        {
            await _monitor.DisposeAsync();
            while (_jobs != 0) await Task.Delay(30);
            if (_saveError != null) SaveConfig();
        }
        catch (Exception ex) { AppConfig.AppendAuditLog($"退出时异常 · {ex.Message}"); }
        foreach (var watcher in _watchers.Values) watcher.Dispose();
        _watchers.Clear();
        _shutdown.Dispose();
        _rules.Dispose();
        _antiUpdateTimer.Dispose();
        _uiTickTimer.Dispose();
        _closed = true;
        Close();
    }

    private void SaveConfig()
    {
        try
        {
            _config.Save();
            if (_saveError != null) AppendLog("配置已重新保存。", Color.LightGreen);
            _saveError = null;
        }
        catch (Exception e)
        {
            if (_saveError != e.Message)
            {
                AppendLog($"配置未保存 · {e.Message}", Color.Tomato);
                Notify("配置未保存", "本次更改可能在退出后丢失。请查看实时日志。", ToolTipIcon.Warning);
            }
            _saveError = e.Message;
        }
    }

    private void Notify(string title, string message, ToolTipIcon kind)
    {
        if (_closing) return;
        _trayIcon.ShowBalloonTip(5000, title, message.Length <= 245 ? message : message[..241] + "…", kind);
    }

    private Task<LocalStatus> LocalAsync(CancellationToken ct)
    {
        var paths = _index.Select(_config.Targets);
        return Task.Run(() =>
        {
            var proxy = ProxyStateDetector.DetectProxyStatus();
            var apps = proxy.IsAnyProxyActive ? [] : ProxyStateDetector.FindRunningActiveProtectedApps(paths).ToArray();
            return new LocalStatus(proxy.IsAnyProxyActive, proxy.SummaryLabel, apps, proxy.TunActive, proxy.ActiveConflictVpns);
        }, ct);
    }

    private async Task InitializeAsync()
    {
        _chkAutoStart.Enabled = false;
        await _rules.WaitAsync();
        try
        {
            _isTripped = _config.BreakerTrippedPersisted;
            await ScanAsync();
            _inspection = await Task.Run(() => _protection.Inspect(Array.Empty<string>()));
            _confirmBeforeRepair = TripPolicy.NeedsStartupConfirmation(_isTripped, _inspection);
            if (_inspection.RuleCount > 0 || _isTripped)
            {
                _isTripped = true;
                _config.BreakerTrippedPersisted = true;
                _config.TripScope ??= TripPolicy.Copy(_config.Targets);
                SaveConfig();
                if (_confirmBeforeRepair)
                {
                    string warning = "配置记录了上次熔断，但系统中没有可确认的规则。可复核并补齐规则，或手动恢复以清除旧记录。";
                    Notify("熔断状态待确认", warning, ToolTipIcon.Warning);
                    AppendLog(warning, Color.Tomato);
                }
                else await ReconcileAsync("启动核验", null);
            }
            if (!_inspection.Known) ReportWarnings();
            if (_closing) return;
            _ready = true;
            _envWatcher.EnvironmentChanged += OnEnvironmentChanged;
            _envWatcher.Start();
            _monitor.Start();
            Run(() => AutoStartAsync(false));
        }
        finally { _rules.Release(); }
    }

    private const int WM_POWERBROADCAST = 0x0218;
    private const int PBT_APMRESUMESUSPEND = 0x0007;
    private const int PBT_APMRESUMEAUTOMATIC = 0x0012;

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WM_POWERBROADCAST)
        {
            int evt = m.WParam.ToInt32();
            if (evt == PBT_APMRESUMESUSPEND || evt == PBT_APMRESUMEAUTOMATIC)
                OnEnvironmentChanged("系统休眠唤醒");
        }
        base.WndProc(ref m);
    }

    private void OnEnvironmentChanged(string reason)
    {
        if (_closing || IsDisposed || !IsHandleCreated) return;
        try
        {
            BeginInvoke(() =>
            {
                if (_closing || IsDisposed) return;
                if (_monitor.IsRunning && !_isTripped && !_monitor.IsInGracePeriod)
                {
                    if (!_monitor.IsStandingBy || !reason.StartsWith("网卡", StringComparison.Ordinal))
                        AppendLog($"感知到{reason}，立即复核代理与出口状态。", Color.LightSkyBlue);
                    _monitor.WakeNow();
                }
            });
        }
        catch { }
    }

    private async Task ScanAsync()
    {
        var list = _config.Targets.Concat(_config.TripScope ?? []).Select(t => t with { }).ToArray();
        var index = await Task.Run(() => TargetIndex.Scan(list));
        if (!_index.Errors.SequenceEqual(index.Errors))
            foreach (string error in index.Errors) AppendLog(error, Color.SandyBrown);
        _index = index;
        UpdateWatchers(list);
        RefreshTargetList();
    }

    private void ScheduleScan()
    {
        if (_scanQueued || _closing) return;
        _scanQueued = true;
        Run(async () =>
        {
            await Task.Yield();
            await _rules.WaitAsync(_shutdown.Token);
            _scanQueued = false;
            try { await ScanAsync(); }
            finally { _rules.Release(); }
        });
    }

    private void Poll(bool force = false)
    {
        if (!_ready || _closing || Busy || _restoring) return;
        // During a trip scan every 10 seconds. Otherwise use the cached inventory for 30 seconds.
        if (!force && !_isTripped && _inspection.Known && ++_pollNumber % 3 != 0) return;
        Run(async () =>
        {
            await _rules.WaitAsync(_shutdown.Token);
            try
            {
                await ScanAsync();
                if (_closing || _tripPending) return;
                if (!_isTripped)
                {
                    var observation = await Task.Run(() => _protection.Inspect([]));
                    if (_isTripped || _closing) return;
                    _inspection = observation;
                    if (_inspection.RuleCount > 0)
                    {
                        _isTripped = true;
                        _monitor.CancelGrace();
                        _config.TripScope ??= TripPolicy.Copy(_config.Targets);
                        _config.BreakerTrippedPersisted = true;
                        SaveConfig();
                    }
                    else if (!_inspection.Known) ReportWarnings();
                }
                if (_isTripped && !_confirmBeforeRepair) await ReconcileAsync("巡检", null);
            }
            finally { _rules.Release(); }
        });
    }

    private void HandleManualTrip()
    {
        if (!_ready || Busy || _restoring) return;
        if (_isTripped)
        {
            if (_confirmBeforeRepair &&
                Choose("重新应用规则", "系统规则状态和上次配置不一致。确定为上次的保护范围重新应用规则吗？",
                    "取消", "重新应用") == 0) return;
            _confirmBeforeRepair = false;
            Run(RepairAsync);
            return;
        }
        if (MessageBox.Show("为所有已启用且匹配的程序写入持久化拦截规则？\n现有 IPv4 TCP 连接会尝试关闭，其他已有连接尚未核验。退出本工具不会清理规则。",
            "确认手动熔断", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2) == DialogResult.Yes)
            Run(() => TripAsync(new("用户手动触发", _monitor.Current, true)));
    }

    private async Task RepairAsync()
    {
        await _rules.WaitAsync(_shutdown.Token);
        try
        {
            if (!_isTripped || _restoring || _confirmBeforeRepair) return;
            await ScanAsync();
            await ReconcileAsync("手动复核", null);
        }
        finally { _rules.Release(); }
    }

    private async Task TripAsync(TripRequest request)
    {
        if (_isTripped || _closing || !_ready) return;
        _monitor.CancelGrace();
        _tripPending = true;
        _isTripped = true;
        _config.BreakerTrippedPersisted = true;
        _config.TripScope = TripPolicy.Copy(_config.Targets);
        _config.LastTripReason = request.Reason;
        _config.LastTrippedAt = DateTime.Now;
        _inspection = Inspection.Unknown("正在写入并复核规则");
        SaveConfig();
        UpdateAllVisualStates();
        await _rules.WaitAsync(); // A requested trip must finish before normal shutdown.
        try
        {
            await ScanAsync();
            await ReconcileAsync(request.Reason, request);
        }
        finally { _tripPending = false; _rules.Release(); }
    }

    private async Task ReconcileAsync(string reason, TripRequest? request)
    {
        var scope = TripPolicy.Scope(_config);
        var paths = _index.Select(scope);
        var previous = _inspection;
        var current = await Task.Run(() =>
        {
            if (request == null)
            {
                var observed = _protection.Inspect(paths);
                if (!observed.Known || observed.Full || paths.Length == 0) return observed;
            }
            return _protection.Inspect(paths, reason);
        });
        if (_index.Errors.Length != 0)
        {
            current.Warnings.AddRange(_index.Errors);
            current = current with { InventoryComplete = false };
        }
        _inspection = current;
        var added = current.Verified.Except(previous.Verified, StringComparer.OrdinalIgnoreCase).ToArray();
        var sockets = "已有连接未核验";
        if (added.Length > 0)
        {
            try { sockets = await Task.Run(() => TcpConnectionTerminator.CloseSummary(added)); }
            catch (Exception e) { sockets = "IPv4 TCP 处理异常 · " + e.Message; }
        }
        bool changed = previous.Summary != current.Summary || added.Length != 0 || !previous.Warnings.SequenceEqual(current.Warnings);
        if (request == null && !changed && reason == "巡检") return;
        RefreshTargetList();
        string detail = $"{current.Summary}。{sockets}。";
        if (paths.Length == 0) detail += "没有匹配到程序，请检查保护目录。";
        string title = request == null ? reason : request.Manual ? "手动熔断" : "自动熔断";
        string outcome = current.Full ? "规则已核验" : current.Status;
        if (request != null || changed)
        {
            IpHistoryStore.Add(new()
            {
                OperationId = Guid.NewGuid(), Outcome = request == null ? "maintenance" : current.Outcome,
                EventType = request == null ? "规则核验" : title + " · " + outcome,
                CurrentIp = request?.Probe?.IpAddress ?? "", PreviousIp = _config.BaselineIp ?? "",
                GeoLabel = request?.Probe?.GeoInfo?.DisplayLabel ?? "", ProxyChannel = request?.Probe?.ProxyChannel ?? "",
                Detail = $"{reason}。{detail}"
            });
            RefreshHistoryView();
        }
        AppendLog($"{title} · {reason} · {detail}", current.Full ? Color.Gold : Color.Tomato);
        AppConfig.AppendAuditLog($"{title} · {reason} · {detail}");
        ReportWarnings();
        if (request != null || !current.Full || reason == "手动复核")
            Notify($"{title} · {outcome}", detail, current.Full ? ToolTipIcon.Warning : ToolTipIcon.Error);
        if (request is { Manual: false } && !_closing)
        {
            _activeAlertForm?.Close();
            _activeAlertForm = new TripAlertForm(reason, title + " · " + outcome, detail, ShowMainWindow, _palette);
            _activeAlertForm.Show();
        }
        UpdateAllVisualStates();
    }

    private void ReportWarnings()
    {
        string summary = string.Join("\n", _inspection.Warnings);
        if (_lastSummary == summary) return;
        _lastSummary = summary;
        foreach (var warning in _inspection.Warnings.Take(20)) AppendLog(warning, Color.SandyBrown);
        if (summary.Length > 0) AppConfig.AppendAuditLog(summary);
    }

    private void HandleManualRestore()
    {
        if (!_ready || Busy || _restoring || (!_isTripped && _inspection.Known)) return;
        Run(RestoreAsync);
    }

    private async Task RestoreAsync()
    {
        _restoring = true;
        UpdateAllVisualStates();
        try
        {
            var shown = _monitor.Current;
            bool alreadyTrusted = shown != null && !string.IsNullOrWhiteSpace(shown.IpAddress) &&
                                  _config.IsAllowed(shown.IpAddress, shown.GeoInfo?.CountryCode, shown.GeoInfo?.Asn) &&
                                  !_config.IsForbidden(shown.GeoInfo?.CountryCode);
            bool canTrust = !alreadyTrusted && TrustPolicy.CanTrust(_config, shown);
            string description = shown == null
                ? "未确认当前出口。仅恢复不会信任旧地址。\n仅恢复会保留原有策略，监控仍可能再次熔断。"
                : alreadyTrusted
                    ? $"确认的出口为 {shown.IpAddress} · {shown.GeoInfo?.DisplayLabel} · {shown.ProxyChannel}。\n此地址已符合当前安全信任策略，恢复前将再次核对地址、地区与运营商。"
                    : $"确认的出口为 {shown.IpAddress} · {shown.GeoInfo?.DisplayLabel} · {shown.ProxyChannel}。\n" +
                      (canTrust
                          ? "当前地址尚未加入信任，恢复前将再次核对地址、地区与运营商。\n仅恢复会保留原有策略，监控仍可能再次熔断。"
                          : "当前地区受限或未知，不能将此地址设为可信。\n仅恢复会保留原有策略，监控仍可能再次熔断。");
            int answer = Choose(
                "手动恢复网络",
                description,
                "保持断网",
                alreadyTrusted ? "确认恢复网络" : "仅恢复网络",
                canTrust ? "信任此 IP 并恢复" : null);
            if (answer == 0 || _closing) return;
            await _rules.WaitAsync(_shutdown.Token);
            try
            {
                if (shown == null)
                {
                    if (answer == 1) await ClearRulesAsync(null, false);
                    return;
                }
                await _monitor.WithFreshAsync(async fresh =>
                {
                    bool sameOrTrustedAsn = TrustPolicy.Same(shown, fresh) ||
                        (answer == 1 && alreadyTrusted && _config.AllowSameCountryAsn &&
                         TrustPolicy.Valid(fresh) &&
                         shown.ProxyChannel == fresh.ProxyChannel &&
                         string.Equals(shown.GeoInfo?.CountryCode, fresh.GeoInfo?.CountryCode, StringComparison.OrdinalIgnoreCase) &&
                         string.Equals(shown.GeoInfo?.Asn, fresh.GeoInfo?.Asn, StringComparison.OrdinalIgnoreCase) &&
                         !_config.IsForbidden(fresh.GeoInfo?.CountryCode) &&
                         _config.IsAllowed(fresh.IpAddress!, fresh.GeoInfo?.CountryCode, fresh.GeoInfo?.Asn));
                    if (!sameOrTrustedAsn || (answer == 2 && !TrustPolicy.CanTrust(_config, fresh)))
                    {
                        MessageBox.Show("出口已变化、复核失败或策略发生变化。规则未清除，请重新确认。", "恢复已取消");
                        return;
                    }
                    await ClearRulesAsync(fresh, answer == 2);
                }, _shutdown.Token);
            }
            finally { _rules.Release(); }
        }
        finally { _restoring = false; }
    }

    private async Task ClearRulesAsync(IpProbeResult? verified, bool trust)
    {
        int count;
        try
        {
            var restored = await Task.Run(_protection.Restore);
            count = restored.Removed;
            if (restored.After.Rules.Count > 0)
                throw new IOException($"仍检测到 {restored.After.Rules.Count} 条本工具的规则。");
        }
        catch (Exception ex)
        {
            // Removing the rules may have succeeded even when read-back failed.
            // Do not silently install them again on the following poll.
            _confirmBeforeRepair = _isTripped;
            _inspection = Inspection.Unknown("恢复未核验 · " + ex.Message);
            ReportWarnings();
            Notify("未能确认规则已清理", ex.Message, ToolTipIcon.Error);
            return;
        }

        string old = _config.BaselineIp ?? "";
        _isTripped = false;
        _confirmBeforeRepair = false;
        _config.TripScope = null;
        _config.BreakerTrippedPersisted = false;
        _inspection = new([], [], 0, 0, []);
        _activeAlertForm?.Close();
        _monitor.ResetDeviationCount();
        bool trusted = trust && TrustPolicy.TryTrust(_config, verified, "恢复时确认");
        SaveConfig();
        string result = $"已核验清除 {count} 条规则，" + (trusted ? "已更新信任。" : "保留原信任设置。");
        if (_saveError != null) result += "配置未保存，请检查日志。";
        IpHistoryStore.Add(new() { OperationId = Guid.NewGuid(), EventType = "手动恢复", PreviousIp = old,
            CurrentIp = verified?.IpAddress ?? "未确认", GeoLabel = verified?.GeoInfo?.DisplayLabel ?? "",
            ProxyChannel = verified?.ProxyChannel ?? "", Detail = result });
        RefreshHistoryView();
        RefreshTargetList();
        RefreshWhitelistView();
        AppConfig.AppendAuditLog(result);
        AppendLog(result, _saveError == null ? Color.LightGreen : Color.Gold);
        Notify("拦截规则已清理", result, _saveError == null ? ToolTipIcon.Info : ToolTipIcon.Warning);
    }
}
