using System.Net;
using System.Net.Sockets;
using IPGuardBreaker.Models;
using Microsoft.Win32;

namespace IPGuardBreaker.Core;

public sealed record IpProbeResult(
    bool Success,
    string? IpAddress,
    IpGeoInfo? GeoInfo,
    string? EndpointUsed,
    string ProxyChannel,
    string? ErrorMessage,
    DateTime CheckedAt);

public sealed class IpMonitorService : IDisposable
{
    private static readonly string[] Ipv4PrimaryRace =
    [
        "https://checkip.amazonaws.com",
        "https://ipv4.icanhazip.com",
        "https://api4.ipify.org"
    ];

    private static readonly string[] Ipv4SecondaryRace =
    [
        "https://api-ipv4.ip.sb/ip",
        "https://v4.ident.me"
    ];

    private static readonly string[] Ipv6FallbackEndpoints =
    [
        "https://api6.ipify.org",
        "https://ipv6.icanhazip.com",
        "https://v6.ident.me",
        "https://api-ipv6.ip.sb/ip"
    ];

    private readonly SemaphoreSlim _probeLock = new(1, 1);
    private CancellationTokenSource? _loopCts;
    private Task? _loopTask;

    public IpGeoLookupService GeoLookup { get; } = new();

    public bool IsRunning { get; private set; }
    public bool IsStandingBy { get; private set; }
    public int ConsecutiveDeviations { get; private set; }
    public string? LastDetectedIp { get; private set; }
    public IpGeoInfo? LastDetectedGeo { get; private set; }
    public string LastProxyChannel { get; private set; } = "未检测";
    public DateTime? LastCheckedAt { get; private set; }

    // Switch-node grace period state
    public DateTime? GracePeriodUntil { get; private set; }
    public bool AutoLockAfterGrace { get; private set; }
    public bool IsInGracePeriod => GracePeriodUntil.HasValue && DateTime.Now < GracePeriodUntil.Value;
    public int GraceRemainingSeconds =>
        GracePeriodUntil.HasValue
            ? Math.Max(0, (int)Math.Ceiling((GracePeriodUntil.Value - DateTime.Now).TotalSeconds))
            : 0;

    public event Action<IpProbeResult, int>? ProbeCompleted;
    public event Action<string, IpProbeResult>? TripTriggered;
    public event Action<string, string>? BaselineAutoLocked;
    public event Action<bool, string>? StandbyStateChanged;
    public event Action<string?, string?>? GracePeriodEnded;
    public event Action<IpHistoryEntry>? HistoryRecorded;

    private readonly Func<AppConfig> _getConfig;
    private readonly Func<bool> _isBreakerTripped;

    public IpMonitorService(Func<AppConfig> getConfig, Func<bool> isBreakerTripped)
    {
        _getConfig = getConfig;
        _isBreakerTripped = isBreakerTripped;
    }

    public void Start()
    {
        if (IsRunning)
            return;

        IsRunning = true;
        _loopCts = new CancellationTokenSource();
        var token = _loopCts.Token;
        _loopTask = Task.Run(() => MonitorLoopAsync(token), token);
    }

    public void Stop()
    {
        if (!IsRunning)
            return;

        IsRunning = false;
        IsStandingBy = false;
        _loopCts?.Cancel();
        _loopCts?.Dispose();
        _loopCts = null;
    }

    public void ResetDeviationCount()
    {
        ConsecutiveDeviations = 0;
    }

    public void StartGracePeriod(int seconds, bool autoLockNewIp = true)
    {
        GracePeriodUntil = DateTime.Now.AddSeconds(Math.Clamp(seconds, 5, 300));
        AutoLockAfterGrace = autoLockNewIp;
        ConsecutiveDeviations = 0;
        IsStandingBy = false;
    }

    public void EndGracePeriodNow(bool applyAutoLock = true)
    {
        if (!GracePeriodUntil.HasValue)
            return;

        CompleteGracePeriod(applyAutoLock && AutoLockAfterGrace);
    }

    private void CompleteGracePeriod(bool shouldAutoLock)
    {
        GracePeriodUntil = null;
        ConsecutiveDeviations = 0;

        string? lockedIp = null;
        string? lockedGeo = null;

        if (shouldAutoLock && !string.IsNullOrWhiteSpace(LastDetectedIp))
        {
            var cfg = _getConfig();
            var cc = LastDetectedGeo?.CountryCode ?? "";
            var blockedSet = cfg.GetBlockedCountrySet();

            // Do not auto-lock a blocked-region IP unless blocked-region protection is turned off
            if (!cfg.InstantTripOnBlockedRegion || string.IsNullOrWhiteSpace(cc) || !blockedSet.Contains(cc))
            {
                var prevIp = cfg.BaselineIp ?? "";
                cfg.BaselineIp = LastDetectedIp;
                cfg.BaselineGeoLabel = LastDetectedGeo?.DisplayLabel;
                cfg.BaselineLockedAt = DateTime.Now;

                if (cfg.UseWhitelistMode &&
                    !cfg.Whitelist.Any(w => string.Equals(w.Ip, LastDetectedIp, StringComparison.OrdinalIgnoreCase)))
                {
                    cfg.Whitelist.Add(new WhitelistIpEntry
                    {
                        Ip = LastDetectedIp,
                        GeoLabel = LastDetectedGeo?.DisplayLabel ?? "",
                        Note = "换节点自动加入",
                        AddedAt = DateTime.Now
                    });
                }

                cfg.Save();
                lockedIp = LastDetectedIp;
                lockedGeo = LastDetectedGeo?.DisplayLabel;

                RecordHistory(new IpHistoryEntry
                {
                    EventType = "换节点",
                    PreviousIp = prevIp,
                    CurrentIp = LastDetectedIp,
                    GeoLabel = lockedGeo ?? "",
                    ProxyChannel = LastProxyChannel,
                    Detail = "换节点宽限结束，已自动锁定新基准 IP"
                });
            }
        }

        GracePeriodEnded?.Invoke(lockedIp, lockedGeo);
    }

    public async Task<IpProbeResult> CheckNowAsync(bool evaluateTrip = true, CancellationToken ct = default)
    {
        await _probeLock.WaitAsync(ct);
        try
        {
            var prevIp = LastDetectedIp;
            var result = await ProbeOnceAsync(ct);
            LastCheckedAt = result.CheckedAt;
            LastProxyChannel = result.ProxyChannel;

            if (result.Success && !string.IsNullOrWhiteSpace(result.IpAddress))
            {
                LastDetectedIp = result.IpAddress;
                LastDetectedGeo = result.GeoInfo;

                if (!string.IsNullOrWhiteSpace(prevIp) &&
                    !string.Equals(prevIp, result.IpAddress, StringComparison.OrdinalIgnoreCase))
                {
                    var cfg = _getConfig();
                    bool bothWhitelisted = cfg.UseWhitelistMode &&
                                           cfg.IsIpAllowed(prevIp) &&
                                           cfg.IsIpAllowed(result.IpAddress);

                    // Do not spam history with "IP跳变" when both IPs are explicitly trusted in whitelist
                    if (!bothWhitelisted)
                    {
                        RecordHistory(new IpHistoryEntry
                        {
                            EventType = IsInGracePeriod ? "宽限期切换" : "IP跳变",
                            PreviousIp = prevIp,
                            CurrentIp = result.IpAddress,
                            GeoLabel = result.GeoInfo?.DisplayLabel ?? "",
                            ProxyChannel = result.ProxyChannel,
                            Detail = IsInGracePeriod
                                ? "换节点宽限期内出口 IP 变更"
                                : $"检测到出口 IP 变更 ({prevIp} → {result.IpAddress})"
                        });
                    }
                }
            }

            if (evaluateTrip)
            {
                EvaluateResult(result);
            }
            else
            {
                ProbeCompleted?.Invoke(result, ConsecutiveDeviations);
            }

            return result;
        }
        finally
        {
            _probeLock.Release();
        }
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        bool initializedStandbyState = false;

        while (!ct.IsCancellationRequested)
        {
            var cfg = _getConfig();

            // Check if switch-node grace period just expired
            if (GracePeriodUntil.HasValue && DateTime.Now >= GracePeriodUntil.Value)
            {
                // Do one fresh probe before finalizing auto-lock so we lock the latest IP
                try
                {
                    await CheckNowAsync(evaluateTrip: false, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch { }

                CompleteGracePeriod(AutoLockAfterGrace);
            }

            if (IsInGracePeriod)
            {
                // During grace period: probe every 3s for live feedback, never trip
                try
                {
                    await CheckNowAsync(evaluateTrip: false, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch { }

                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                continue;
            }

            if (!_isBreakerTripped() && (cfg.AutoStandbyWhenNoProxy || cfg.InstantTripOnBareProtectedApp))
            {
                var proxyStatus = ProxyStateDetector.DetectProxyStatus();
                LastProxyChannel = proxyStatus.SummaryLabel;

                if (!proxyStatus.IsAnyProxyActive)
                {
                    var activeProtectedApps = ProxyStateDetector.FindRunningActiveProtectedApps(cfg.Targets);
                    if (activeProtectedApps.Count > 0 && cfg.InstantTripOnBareProtectedApp)
                    {
                        // 1-second double-confirm to avoid false trip during brief Clash config reload
                        try
                        {
                            await Task.Delay(TimeSpan.FromSeconds(1), ct);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }

                        var recheckProxy = ProxyStateDetector.DetectProxyStatus();
                        var recheckApps = ProxyStateDetector.FindRunningActiveProtectedApps(cfg.Targets);
                        if (!recheckProxy.IsAnyProxyActive && recheckApps.Count > 0 && !_isBreakerTripped() && !IsInGracePeriod)
                        {
                            IsStandingBy = false;
                            initializedStandbyState = true;
                            var appNames = string.Join(", ", recheckApps);
                            var reason = $"检测到未开代理裸连运行受保护软件 ({appNames})，已触发防裸连瞬断！";
                            var syntheticResult = new IpProbeResult(
                                false,
                                null,
                                null,
                                null,
                                recheckProxy.SummaryLabel,
                                "未开代理裸连拦截",
                                DateTime.Now);

                            RecordHistory(new IpHistoryEntry
                            {
                                EventType = "裸连瞬断",
                                PreviousIp = LastDetectedIp ?? "",
                                CurrentIp = "直连(未开代理)",
                                GeoLabel = "本地直连",
                                ProxyChannel = recheckProxy.SummaryLabel,
                                Detail = reason
                            });

                            TripTriggered?.Invoke(reason, syntheticResult);

                            try
                            {
                                await Task.Delay(TimeSpan.FromSeconds(2), ct);
                            }
                            catch (OperationCanceledException)
                            {
                                break;
                            }
                            continue;
                        }
                    }

                    if (cfg.AutoStandbyWhenNoProxy)
                    {
                        if (activeProtectedApps.Count == 0)
                        {
                            if (!IsStandingBy || !initializedStandbyState)
                            {
                                initializedStandbyState = true;
                                IsStandingBy = true;
                                ConsecutiveDeviations = 0;
                                StandbyStateChanged?.Invoke(true, "代理未开启且无受保护 AI 软件运行，自动进入静默待机（不发网络请求）。");
                            }

                            try
                            {
                                await Task.Delay(TimeSpan.FromSeconds(2), ct);
                            }
                            catch (OperationCanceledException)
                            {
                                break;
                            }
                            continue;
                        }
                        else if (IsStandingBy || !initializedStandbyState)
                        {
                            initializedStandbyState = true;
                            IsStandingBy = false;
                            StandbyStateChanged?.Invoke(
                                false,
                                $"⚠️ 代理未开启，但检测到受保护软件正在运行 ({string.Join(", ", activeProtectedApps)})，立即激活防裸连监控！");
                        }
                    }
                }
                else
                {
                    if (IsStandingBy)
                    {
                        IsStandingBy = false;
                        ConsecutiveDeviations = 0;
                        StandbyStateChanged?.Invoke(
                            false,
                            $"🟢 检测到代理已开启 ({proxyStatus.SummaryLabel})，等待 3 秒稳定后自动启动 IP 熔断监控！");
                        try
                        {
                            await Task.Delay(TimeSpan.FromSeconds(3), ct);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                    }
                    initializedStandbyState = true;
                }
            }
            else if (IsStandingBy)
            {
                IsStandingBy = false;
                initializedStandbyState = true;
                StandbyStateChanged?.Invoke(false, "已切换为持续监控模式。");
            }

            try
            {
                await CheckNowAsync(evaluateTrip: true, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Keep monitoring loop alive
            }

            var intervalSec = Math.Clamp(_getConfig().CheckIntervalSeconds, 2, 300);
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(intervalSec), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void EvaluateResult(IpProbeResult result)
    {
        var cfg = _getConfig();

        if (_isBreakerTripped() || IsInGracePeriod)
        {
            ProbeCompleted?.Invoke(result, ConsecutiveDeviations);
            return;
        }

        if (result.Success && !string.IsNullOrWhiteSpace(result.IpAddress))
        {
            var ip = result.IpAddress;
            var geoLabel = result.GeoInfo?.DisplayLabel ?? "未知归属地";
            var countryCode = result.GeoInfo?.CountryCode ?? "";

            // 1. High-risk blocked region instant trip (0-tolerance!)
            if (cfg.InstantTripOnBlockedRegion && !string.IsNullOrWhiteSpace(countryCode))
            {
                var blockedSet = cfg.GetBlockedCountrySet();
                bool explicitlyWhitelisted = cfg.UseWhitelistMode &&
                    cfg.Whitelist.Any(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase));

                if (blockedSet.Contains(countryCode) && !explicitlyWhitelisted)
                {
                    ConsecutiveDeviations = cfg.MaxAllowedDeviations + 1;
                    ProbeCompleted?.Invoke(result, ConsecutiveDeviations);

                    var reason = $"检测到高危禁区出口 IP！{ip} [{geoLabel}] 命中禁区代码 ({countryCode})，已立即瞬断！";
                    RecordHistory(new IpHistoryEntry
                    {
                        EventType = "禁区瞬断",
                        PreviousIp = cfg.BaselineIp ?? "",
                        CurrentIp = ip,
                        GeoLabel = geoLabel,
                        ProxyChannel = result.ProxyChannel,
                        Detail = reason
                    });
                    TripTriggered?.Invoke(reason, result);
                    return;
                }
            }

            // 2. Auto-lock first safe IP if no baseline & no whitelist yet
            if (string.IsNullOrWhiteSpace(cfg.BaselineIp) && (!cfg.UseWhitelistMode || cfg.Whitelist.Count == 0))
            {
                if (cfg.AutoLockFirstIp)
                {
                    cfg.BaselineIp = ip;
                    cfg.BaselineGeoLabel = geoLabel;
                    cfg.BaselineLockedAt = DateTime.Now;
                    if (cfg.UseWhitelistMode && cfg.Whitelist.Count == 0)
                    {
                        cfg.Whitelist.Add(new WhitelistIpEntry
                        {
                            Ip = ip,
                            GeoLabel = geoLabel,
                            Note = "首个自动锁定",
                            AddedAt = DateTime.Now
                        });
                    }
                    cfg.Save();
                    ConsecutiveDeviations = 0;
                    RecordHistory(new IpHistoryEntry
                    {
                        EventType = "锁定基准",
                        PreviousIp = "",
                        CurrentIp = ip,
                        GeoLabel = geoLabel,
                        ProxyChannel = result.ProxyChannel,
                        Detail = "首次启动自动锁定安全基准 IP"
                    });
                    BaselineAutoLocked?.Invoke(ip, geoLabel);
                }
                ProbeCompleted?.Invoke(result, ConsecutiveDeviations);
                return;
            }

            // 3. Check if current IP is allowed (single baseline OR whitelist)
            if (cfg.IsIpAllowed(ip))
            {
                ConsecutiveDeviations = 0;
                // Backfill geo label on baseline if it was previously unknown
                if (string.Equals(cfg.BaselineIp, ip, StringComparison.OrdinalIgnoreCase) &&
                    string.IsNullOrWhiteSpace(cfg.BaselineGeoLabel) &&
                    !string.IsNullOrWhiteSpace(result.GeoInfo?.CountryCode))
                {
                    cfg.BaselineGeoLabel = geoLabel;
                    cfg.Save();
                }
                ProbeCompleted?.Invoke(result, ConsecutiveDeviations);
                return;
            }

            // 4. IP deviated!
            ConsecutiveDeviations++;
            ProbeCompleted?.Invoke(result, ConsecutiveDeviations);

            if (ConsecutiveDeviations > cfg.MaxAllowedDeviations)
            {
                var expectedDesc = cfg.UseWhitelistMode
                    ? $"白名单 ({cfg.Whitelist.Count} 个安全IP)"
                    : $"基准 {cfg.BaselineIp}";
                var reason =
                    $"连续第 {ConsecutiveDeviations} 次检测到出口 IP 偏离！(当前: {ip} [{geoLabel}] ∉ {expectedDesc} | 通道: {result.ProxyChannel})";
                TripTriggered?.Invoke(reason, result);
            }
        }
        else
        {
            if (cfg.CountNetworkErrorAsDeviation && (!string.IsNullOrWhiteSpace(cfg.BaselineIp) || cfg.Whitelist.Count > 0))
            {
                ConsecutiveDeviations++;
                ProbeCompleted?.Invoke(result, ConsecutiveDeviations);

                if (ConsecutiveDeviations > cfg.MaxAllowedDeviations)
                {
                    var reason =
                        $"连续第 {ConsecutiveDeviations} 次出口 IP 探测失败 ({result.ErrorMessage ?? "网络不可达"} | 通道: {result.ProxyChannel})";
                    TripTriggered?.Invoke(reason, result);
                }
            }
            else
            {
                ProbeCompleted?.Invoke(result, ConsecutiveDeviations);
            }
        }
    }

    private void RecordHistory(IpHistoryEntry entry)
    {
        IpHistoryStore.Add(entry);
        HistoryRecorded?.Invoke(entry);
    }

    private async Task<IpProbeResult> ProbeOnceAsync(CancellationToken ct)
    {
        var (proxyUri, proxyLabel) = ReadWindowsSystemProxy();

        using var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            UseProxy = proxyUri != null,
            Proxy = proxyUri != null ? new WebProxy(proxyUri) : null
        };

        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(8)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("IPGuardBreaker/2.2");

        string? lastError = null;
        var cfg = _getConfig();
        bool baselineIsIpv4 = !string.IsNullOrWhiteSpace(cfg.BaselineIp) &&
                              IPAddress.TryParse(cfg.BaselineIp, out var baseAddr) &&
                              baseAddr.AddressFamily == AddressFamily.InterNetwork;

        // 1. Concurrent race across high-capacity IPv4 endpoints (fast & resilient during peak congestion)
        var (ok1, ip1, url1, err1) = await RaceEndpointsAsync(client, Ipv4PrimaryRace, AddressFamily.InterNetwork, ct);
        if (ok1 && ip1 != null)
        {
            var geo = await GeoLookup.LookupAsync(ip1, proxyUri, ct);
            return new IpProbeResult(true, ip1, geo, url1, proxyLabel, null, DateTime.Now);
        }
        if (err1 != null) lastError = err1;

        // 2. Secondary IPv4 race if primary group all failed
        var (ok2, ip2, url2, err2) = await RaceEndpointsAsync(client, Ipv4SecondaryRace, AddressFamily.InterNetwork, ct);
        if (ok2 && ip2 != null)
        {
            var geo = await GeoLookup.LookupAsync(ip2, proxyUri, ct);
            return new IpProbeResult(true, ip2, geo, url2, proxyLabel, null, DateTime.Now);
        }
        if (err2 != null) lastError = err2;

        // 3. Only fall back to IPv6 when baseline is NOT already an IPv4 address.
        if (!baselineIsIpv4)
        {
            var (ok6, ip6, url6, err6) = await RaceEndpointsAsync(client, Ipv6FallbackEndpoints, AddressFamily.InterNetworkV6, ct);
            if (ok6 && ip6 != null)
            {
                var geo = await GeoLookup.LookupAsync(ip6, proxyUri, ct);
                return new IpProbeResult(true, ip6, geo, url6, proxyLabel, null, DateTime.Now);
            }
            if (err6 != null) lastError = err6;
        }

        return new IpProbeResult(false, null, null, null, proxyLabel, lastError ?? "所有检测节点不可达", DateTime.Now);
    }

    private static async Task<(bool Ok, string? Ip, string? Endpoint, string? Error)> RaceEndpointsAsync(
        HttpClient client,
        string[] urls,
        AddressFamily expectedFamily,
        CancellationToken outerCt)
    {
        using var raceCts = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        var tasks = urls.Select(async u =>
        {
            var (ok, ip, err) = await TryFetchIpAsync(client, u, expectedFamily, raceCts.Token);
            return (ok, ip, url: u, err);
        }).ToList();

        string? lastErr = null;
        while (tasks.Count > 0)
        {
            var finished = await Task.WhenAny(tasks);
            tasks.Remove(finished);
            try
            {
                var res = await finished;
                if (res.ok && res.ip != null)
                {
                    raceCts.Cancel();
                    return (true, res.ip, res.url, null);
                }
                if (res.err != null) lastErr = res.err;
            }
            catch (OperationCanceledException) when (outerCt.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastErr = ex.Message;
            }
        }

        return (false, null, null, lastErr);
    }

    private static async Task<(bool Ok, string? Ip, string? Error)> TryFetchIpAsync(
        HttpClient client,
        string url,
        AddressFamily expectedFamily,
        CancellationToken ct)
    {
        try
        {
            using var resp = await client.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode)
                return (false, null, $"HTTP {(int)resp.StatusCode}");

            var raw = (await resp.Content.ReadAsStringAsync(ct)).Trim();
            if (IPAddress.TryParse(raw, out var parsed) && parsed.AddressFamily == expectedFamily)
                return (true, parsed.ToString(), null);

            return (false, null, "返回地址族不匹配或非有效 IP");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (false, null, ex.InnerException?.Message ?? ex.Message);
        }
    }

    public static (Uri? ProxyUri, string Label) ReadWindowsSystemProxy()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key == null)
                return (null, "直连 / TUN");

            var enabledObj = key.GetValue("ProxyEnable");
            int enabled = enabledObj is int i ? i : 0;
            var server = (key.GetValue("ProxyServer") as string)?.Trim();

            if (enabled != 1 || string.IsNullOrWhiteSpace(server))
                return (null, "直连 / TUN");

            string? chosen = null;
            if (server.Contains('='))
            {
                foreach (var part in server.Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    var kv = part.Split('=', 2);
                    if (kv.Length != 2) continue;
                    var scheme = kv[0].Trim().ToLowerInvariant();
                    var val = kv[1].Trim();
                    if (scheme == "https")
                    {
                        chosen = val;
                        break;
                    }
                    if (scheme == "http" && chosen == null)
                    {
                        chosen = val;
                    }
                }
            }
            else
            {
                chosen = server;
            }

            if (string.IsNullOrWhiteSpace(chosen))
                return (null, "直连 / TUN");

            var uriStr = chosen.Contains("://") ? chosen : $"http://{chosen}";
            if (Uri.TryCreate(uriStr, UriKind.Absolute, out var uri))
            {
                return (uri, $"系统代理 {uri.Host}:{uri.Port}");
            }
        }
        catch
        {
            // Fall through to direct
        }

        return (null, "直连 / TUN");
    }

    public void Dispose()
    {
        Stop();
        _probeLock.Dispose();
    }
}
