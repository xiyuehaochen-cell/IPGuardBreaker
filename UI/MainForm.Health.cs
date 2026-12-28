using IPGuardBreaker.Core;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.UI;

internal sealed partial class MainForm
{
    private void OnProbeCompletedUi(IpProbeResult result, int deviations)
    {
        if (_closing) return;
        if (!result.Success)
        {
            if (_monitor.Failures == 1 || _monitor.Failures % 10 == 0)
                AppendLog($"探测失败 {_monitor.Failures} 次 · {result.ErrorMessage}", Color.SandyBrown);
        }
        else if (!_isTripped && !_monitor.IsInGracePeriod && deviations > 0)
        {
            var warning = $"偏离 {deviations}/{_config.MaxAllowedDeviations + 1} · {result.IpAddress} · {result.ProxyChannel}";
            AppendLog(warning, Color.Gold);
            AppConfig.AppendAuditLog(warning);
            Notify("IP 偏离告警", warning, ToolTipIcon.Warning);
        }
        UpdateAllVisualStates();
    }

    private void OnConflictVpnChangedUi(string[] vpns, bool tunAndConflict)
    {
        if (_closing) return;
        if (vpns.Length == 0)
        {
            AppendLog("校园/企业 VPN 虚拟网卡已断开。", Color.LightSkyBlue);
            AppConfig.AppendAuditLog("校园/企业 VPN 已断开。");
        }
        else
        {
            string names = string.Join("、", vpns);
            if (tunAndConflict)
            {
                string msg = $"检测到 Clash TUN 与校园/企业 VPN ({names}) 同时活跃，极易发生路由劫持或 AI 流量泄露，建议关闭 TUN 改用纯系统代理！";
                AppendLog(msg, Color.Tomato);
                AppConfig.AppendAuditLog("[VPN冲突] " + msg);
                Notify("TUN 与校园/企业 VPN 冲突", msg, ToolTipIcon.Error);
            }
            else
            {
                string msg = _monitor.IsStandingBy
                    ? $"检测到校园/企业 VPN ({names}) 已连线（当前处于无代理待机，开启代理后将自动复核出口）。"
                    : $"检测到校园/企业 VPN ({names}) 已连线，正在立刻复核代理出口。请确认系统代理未被覆盖，且勿开启 TUN。";
                AppendLog(msg, Color.Gold);
                AppConfig.AppendAuditLog("[VPN感知] " + msg);
                Notify("检测到校园/企业 VPN 活跃", msg, ToolTipIcon.Warning);
            }
        }
        UpdateAllVisualStates();
    }

    private void ShowDetails()
    {
        var probe = _monitor.LastSuccess;
        var geo = probe?.GeoInfo;
        string verified = _inspection.Known ? (_isTripped ? _inspection.Summary : "未检测到本程序的拦截规则") : "未核验";
        string lookup = string.IsNullOrEmpty(geo?.Source) ? "待确认" : $"{geo.Source} · {geo.CachedAt:MM-dd HH:mm:ss}";
        string vpnLine = _monitor.ActiveConflictVpns.Length > 0
            ? $"\n冲突 VPN　{string.Join("、", _monitor.ActiveConflictVpns)}" + (_monitor.HasTunAndConflictVpn ? "（警告：与 TUN 并存！）" : "（请保持纯系统代理）")
            : "\n冲突 VPN　未检测到活跃校园/企业 VPN";
        string msg = $"{_health.Text}\n\n最近成功　{probe?.IpAddress ?? "无"}　{probe?.CheckedAt:MM-dd HH:mm:ss}\n" +
            $"本轮耗时　{_monitor.LastDuration.TotalSeconds:0.00} 秒\n归属地来源　{lookup}\n系统规则　{verified}{vpnLine}\n" +
            "熔断已覆盖 IPv4/IPv6 出站连接与入站响应四层规则；商店应用同步覆盖包内程序与 WIN://SYSAPPID 令牌（含内嵌 WebView2）。已有 IPv6 和 UDP 会话未核验。";
        if (_isTripped) msg += $"\n触发原因　{_config.LastTripReason ?? "见日志"}";
        if (_inspection.Warnings.Count > 0) msg += "\n" + string.Join("\n", _inspection.Warnings.Take(3));
        if (_saveError != null) msg += "\n配置未保存　" + _saveError;
        MessageBox.Show(msg, "保护状态详情", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void RenderHealth()
    {
        bool grace = _monitor.IsInGracePeriod;
        bool usable = _ready && !_closing;
        bool canChangeRules = usable && !Busy && !_restoring;
        _btnRestore.Enabled = _trayMenuRestore.Enabled = canChangeRules && (_isTripped || !_inspection.Known);
        _btnManualTrip.Enabled = _trayMenuTrip.Enabled = canChangeRules;
        _btnManualTrip.Text = _trayMenuTrip.Text = _isTripped ? "复核并补齐规则" : "立即手动熔断";
        _btnToggleMonitor.Enabled = _trayMenuToggle.Enabled = usable && !_toggling && !_restoring;
        _btnToggleMonitor.Text = _trayMenuToggle.Text = _monitor.IsRunning ? "暂停监控" : "恢复监控";
        _btnGraceSwitch.Enabled = _trayMenuGrace.Enabled = usable && !_restoring && !_isTripped && !_probing;
        _btnGraceSwitch.Text = _trayMenuGrace.Text = grace ? $"结束宽限 ({_monitor.GraceRemainingSeconds}s)" : $"换节点宽限 ({_config.SwitchNodeGraceSeconds}s)";
        _btnCheckNow.Enabled = usable && !_probing && !_restoring;
        var p = _monitor.Current;
        _btnLockBaseline.Enabled = usable && !_probing && !_restoring && !grace && TrustPolicy.CanTrust(_config, p);
        int total = _index.Select(_isTripped ? TripPolicy.Scope(_config) : _config.Targets).Length;
        string last = _monitor.LastSuccess?.CheckedAt.ToString("HH:mm:ss") ?? "尚无";
        string period = _monitor.ActualPeriod is { } elapsed && elapsed.TotalSeconds >= 0 ? $"{elapsed.TotalSeconds:0.#}s" : "—";
        string loop = _monitor.Fault != null ? "异常停止" : !_monitor.IsRunning ? "已暂停" : _monitor.IsStandingBy ? "待机" : "运行";
        string protection = !_inspection.Known ? "规则未核验" : _isTripped ? $"四层覆盖 {_inspection.Verified.Length}/{total}" : $"匹配 {total} 个程序";
        _health.Text = $"监控{loop}   ·   {protection}   ·   上次成功 {last}   ·   失败 {_monitor.Failures} 次   ·   间隔 {period}   ·   回显请求 {_network.LastRequestCount}   ·   查看详情 ›";
        _health.ForeColor = _monitor.Fault != null || _saveError != null || _monitor.Failures > 0 || total == 0 ||
            !_inspection.Known || _index.Errors.Length != 0 || (_config.WarnOnConflictVpn && _monitor.HasTunAndConflictVpn)
            ? _palette.Warning : _palette.TextMuted;
        _lblLastCheck.Text = _monitor.LastCheckedAt == null ? "等待检测" :
            $"最近 {_monitor.LastCheckedAt:HH:mm:ss} · {_monitor.LastDuration.TotalSeconds:0.#}s";
        _lblCurrentIp.Text = p?.IpAddress ?? (_monitor.IsStandingBy ? "静默待机" :
            _monitor.LastAttempt == null ? "等待检测" : _monitor.LastAttempt.Success ? "数据已过期" : "探测失败");
        _lblCurrentGeo.Text = p?.GeoInfo?.DisplayLabel ?? "归属地待确认";
        _lblCurrentGeo.ForeColor = _config.IsForbidden(p?.GeoInfo?.CountryCode) ? _palette.Danger :
            string.IsNullOrWhiteSpace(p?.GeoInfo?.CountryCode) ? _palette.Warning : _palette.Success;
        if (_config.WarnOnConflictVpn && _monitor.ActiveConflictVpns.Length > 0)
        {
            _lblProxyChannel.Text = $"{_monitor.LastProxyChannel}\n⚠ 校园/企业 VPN: {string.Join("、", _monitor.ActiveConflictVpns)}";
            _lblProxyChannel.ForeColor = _monitor.HasTunAndConflictVpn ? _palette.Danger : _palette.Warning;
        }
        else
        {
            _lblProxyChannel.Text = _monitor.LastProxyChannel;
            _lblProxyChannel.ForeColor = _palette.TextMuted;
        }

        string title, subtitle;
        int level;
        if (!_ready) (title, subtitle, level) = ("初始化", "正在核对系统规则与保护目录", 1);
        else if (_restoring) (title, subtitle, level) = ("恢复复核中", "正在确认恢复操作与规则状态", 1);
        else if (_confirmBeforeRepair) (title, subtitle, level) =
            ("熔断待确认", "旧配置与规则不一致。请复核补齐，或手动恢复。", 3);
        else if (_isTripped) (title, subtitle, level) =
            (_inspection.Full ? "已熔断 · 待恢复" : _inspection.Status, _inspection.Summary + " · 查看日志或手动恢复", 3);
        else if (!_inspection.Known) (title, subtitle, level) = ("规则状态未知", "无法核对系统规则，请查看日志。可手动清理。", 3);
        else if (_monitor.Fault != null) (title, subtitle, level) = ("监控意外停止", "查看日志后可使用“恢复监控”重新启动", 3);
        else if (!_monitor.IsRunning) (title, subtitle, level) = ("已暂停", "已暂停自动检测", 0);
        else if (grace) (title, subtitle, level) = ($"宽限 {_monitor.GraceRemainingSeconds}s", "宽限中暂停自动熔断，结束时将重新核对出口", 4);
        else if (total == 0 || _index.Errors.Length != 0)
            (title, subtitle, level) = ("检查保护目录", total == 0 ? "未匹配到任何受保护的程序" : "目录扫描不完整，请查看日志", 2);
        else if (_monitor.IsStandingBy) (title, subtitle, level) = ("静默待机", "等待检测到代理或受保护程序", 1);
        else if (p == null || _monitor.WaitingForConfirmation)
            (title, subtitle, level) = ("出口待确认", "当前没有可确认的结果，请检查网络后重试", 2);
        else if (_config.IsForbidden(p.GeoInfo?.CountryCode))
            (title, subtitle, level) = ("地区受限", "地区限制优先于白名单", 3);
        else if (_config.InstantTripOnBlockedRegion && string.IsNullOrWhiteSpace(p.GeoInfo?.CountryCode))
            (title, subtitle, level) = ("地区待确认", "当前无法核对地区，暂不自动新增信任", 2);
        else if (_monitor.ConsecutiveDeviations > 0 || !_config.IsAllowed(p.IpAddress!, p.GeoInfo?.CountryCode, p.GeoInfo?.Asn))
            (title, subtitle, level) = ("出口未受信任", "当前地址未通过基准、白名单或同区同运营商校验", 2);
        else if (_config.WarnOnConflictVpn && _monitor.HasTunAndConflictVpn)
            (title, subtitle, level) = ("VPN 与 TUN 冲突", $"检测到 TUN 与 {string.Join("、", _monitor.ActiveConflictVpns)} 并存，建议关闭 TUN 改用纯系统代理", 2);
        else
        {
            string modeLabel = (_config.UseWhitelistMode, _config.AllowSameCountryAsn) switch
            {
                (true, true) => "白名单 + 同区同运营商",
                (true, false) => "白名单",
                (false, true) => "单基准 + 同区同运营商",
                (false, false) => "单 IP 基准"
            };
            string vpnTag = _config.WarnOnConflictVpn && _monitor.ActiveConflictVpns.Length > 0
                ? $" · ⚠ 检测到 VPN（出口正常）"
                : "";
            (title, subtitle, level) = ("监控运行中",
                modeLabel + $" · 连续偏离 {_config.MaxAllowedDeviations + 1} 次触发" + vpnTag, 5);
        }

        if (_saveError != null)
        {
            subtitle = "配置未保存 · " + subtitle;
            if (level != 3) level = 2;
        }
        var (tint, tone) = level switch
        {
            1 => (_palette.Accent, _palette.AccentSoft), 2 => (_palette.Warning, _palette.WarningSoft),
            3 => (_palette.Danger, _palette.DangerSoft), 4 => (_palette.Purple, _palette.PurpleSoft),
            5 => (_palette.Success, _palette.SuccessSoft), _ => (_palette.TextMuted, _palette.SubtleBg)
        };
        _lblDashSubtitle.Text = subtitle;
        SetStatusBadges(title, tint, tone, tint);
        UpdateTrayIcon(tint);
        var tray = $"IPGuardBreaker · {title}" + (level == 5 ? $" · {p?.IpAddress}" : "") +
            (_saveError == null ? "" : " · 未保存");
        _trayIcon.Text = tray.Length > 63 ? tray[..63] : tray;
    }
}
