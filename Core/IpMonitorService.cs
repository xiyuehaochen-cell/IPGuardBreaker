using System.Diagnostics;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

internal sealed record LocalStatus(bool ProxyOn, string Label, string[] Running, bool TunOn = false, string[]? ConflictVpns = null);
internal sealed record TripRequest(string Reason, IpProbeResult? Probe, bool Manual = false);

internal static class TrustPolicy
{
    public static bool Valid(IpProbeResult? probe) =>
        probe is { Success: true } && System.Net.IPAddress.TryParse(probe.IpAddress, out _);

    public static bool CanTrust(AppConfig cfg, IpProbeResult? probe) =>
        Valid(probe) && (!cfg.InstantTripOnBlockedRegion ||
            (!string.IsNullOrWhiteSpace(probe!.GeoInfo?.CountryCode) && !cfg.IsForbidden(probe.GeoInfo.CountryCode)));

    public static bool Same(IpProbeResult? shown, IpProbeResult? current) =>
        Valid(shown) && Valid(current) && shown!.IpAddress == current!.IpAddress &&
        shown.GeoInfo?.CountryCode == current.GeoInfo?.CountryCode &&
        shown.GeoInfo?.Asn == current.GeoInfo?.Asn &&
        shown.ProxyChannel == current.ProxyChannel;

    public static bool TryTrust(AppConfig cfg, IpProbeResult? sample, string note)
    {
        if (!CanTrust(cfg, sample)) return false;
        cfg.SetBaseline(sample!.IpAddress!, sample.GeoInfo?.DisplayLabel, note, sample.CheckedAt,
            sample.GeoInfo?.CountryCode, sample.GeoInfo?.Asn);
        return true;
    }
}

// UI owns config and state. Only the injected I/O delegates run on worker threads.
// All probes (manual, scheduled, grace and confirmation) share a single gate.
internal sealed class IpMonitorService : IAsyncDisposable
{
    private readonly AppConfig _config;
    private readonly Func<bool> _tripped;
    private readonly Func<CancellationToken, Task<IpProbeResult>> _probe;
    private readonly Func<CancellationToken, Task<LocalStatus>> _local;
    private readonly Action _save;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly CancellationTokenSource _lifetime = new();
    private CancellationTokenSource? _loopCts;
    private Task _loop = Task.CompletedTask;
    private readonly object _delayLock = new();
    private CancellationTokenSource? _delay;
    private int _graceVersion, _loopVersion;
    private bool _disposed;
    private DateTime Now => _clock.GetLocalNow().DateTime;
    private DateTime? _graceUntil;
    public bool IsRunning { get; private set; }
    public bool IsStandingBy { get; private set; }
    public bool IsInGracePeriod => _graceUntil != null;
    public int GraceRemainingSeconds => Math.Max(0, (int)Math.Ceiling(((_graceUntil ?? Now) - Now).TotalSeconds));
    public int ConsecutiveDeviations { get; private set; }
    public int Failures { get; private set; }
    public string? Fault { get; private set; }
    public IpProbeResult? LastAttempt { get; private set; }
    public IpProbeResult? LastSuccess { get; private set; }
    public string LastProxyChannel { get; private set; } = "未检测";
    public string[] ActiveConflictVpns { get; private set; } = [];
    public bool IsTunActive { get; private set; }
    public bool HasTunAndConflictVpn => IsTunActive && ActiveConflictVpns.Length > 0;
    public string? LastDetectedIp => LastSuccess?.IpAddress;
    public DateTime? LastCheckedAt => LastAttempt?.CheckedAt;
    public TimeSpan? ActualPeriod { get; private set; }
    public TimeSpan LastDuration { get; private set; }
    public bool WaitingForConfirmation { get; private set; }
    public IpProbeResult? Current => TrustPolicy.Valid(LastAttempt) &&
        Now >= LastAttempt!.CheckedAt && Now - LastAttempt.CheckedAt <= TimeSpan.FromSeconds(Math.Max(15, _config.CheckIntervalSeconds * 2 + 5))
        ? LastAttempt : null;

    public event Action<IpProbeResult, int>? ProbeCompleted;
    public event Action<TripRequest>? TripTriggered;
    public event Action<string[], bool>? ConflictVpnChanged;
    public event Action<string>? Notice;
    public event Action? Changed;

    public IpMonitorService(AppConfig cfg, Func<bool> tripped, Func<CancellationToken, Task<IpProbeResult>> probe,
        Func<CancellationToken, Task<LocalStatus>> local, Action save, TimeProvider? clock = null)
    {
        _config = cfg;
        _tripped = tripped;
        _probe = probe;
        _local = local;
        _save = save;
        _clock = clock ?? TimeProvider.System;
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_loop.IsCompleted) return;
        _loopCts?.Dispose();
        _loopCts = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
        Fault = null;
        IsRunning = true;
        _loop = RunAsync(_loopCts.Token);
    }

    public async Task StopAsync()
    {
        _loopVersion++;
        _loopCts?.Cancel();
        CancelGrace();
        await _loop;
    }

    public void ResetDeviationCount() => ConsecutiveDeviations = 0;

    public void WakeNow()
    {
        if (_disposed || !IsRunning) return;
        lock (_delayLock)
        {
            try { _delay?.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    public void StartGracePeriod(int seconds)
    {
        if (_tripped()) return;
        _graceVersion++;
        _graceUntil = Now.AddSeconds(Math.Clamp(seconds, 5, 300));
        ResetDeviationCount();
        IsStandingBy = false;
        WakeNow();
    }

    public void CancelGrace()
    {
        _graceVersion++;
        _graceUntil = null;
    }

    public async Task EndGracePeriodAsync(CancellationToken ct = default)
    {
        if (!IsInGracePeriod) return;
        var generation = _graceVersion;
        await WithFreshAsync(p =>
        {
            if (!IsInGracePeriod || generation != _graceVersion || _tripped()) return Task.CompletedTask;
            CancelGrace();
            ResetDeviationCount();
            if (TrustPolicy.TryTrust(_config, p, "换节点复核"))
            {
                _save();
                Notice?.Invoke($"宽限结束，已复核并锁定 {p.IpAddress}。");
                IpHistoryStore.Add(new() { EventType = "换节点", CurrentIp = p.IpAddress!, GeoLabel = p.GeoInfo?.DisplayLabel ?? "",
                    ProxyChannel = p.ProxyChannel, Detail = "使用本次复核结果" });
            }
            else
            {
                WaitingForConfirmation = true;
                Notice?.Invoke("宽限结束，未能确认当前出口。保留原基准与白名单。");
                if (TrustPolicy.Valid(p) && _config.IsForbidden(p.GeoInfo?.CountryCode))
                    Evaluate(p);
            }
            Changed?.Invoke();
            return Task.CompletedTask;
        }, ct);
    }

    public async Task<IpProbeResult> CheckNowAsync(bool evaluateTrip = true, CancellationToken ct = default)
    {
        int generation = _loopVersion;
        IpProbeResult? output = null;
        await WithFreshAsync(p =>
        {
            output = p;
            if (evaluateTrip && generation == _loopVersion && !_tripped() && !IsInGracePeriod && !IsStandingBy) Evaluate(p);
            return Task.CompletedTask;
        }, ct);
        return output!;
    }

    public async Task WithFreshAsync(Func<IpProbeResult, Task> use, CancellationToken cancellation = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellation, _lifetime.Token);
        var ct = linked.Token;
        await _gate.WaitAsync(ct);
        try
        {
            var before = LastSuccess;
            var sw = Stopwatch.StartNew();
            IpProbeResult p;
            try { p = await _probe(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e) { p = new(false, null, null, null, LastProxyChannel, e.Message, Now); }
            ct.ThrowIfCancellationRequested();
            LastDuration = sw.Elapsed;
            if (LastAttempt != null) ActualPeriod = p.CheckedAt - LastAttempt.CheckedAt;
            LastAttempt = p;
            LastProxyChannel = p.ProxyChannel;
            if (TrustPolicy.Valid(p))
            {
                Failures = 0;
                LastSuccess = p;
                WaitingForConfirmation = false;
                if (before != null && p.IpAddress != before.IpAddress &&
                    !((_config.UseWhitelistMode || _config.AllowSameCountryAsn) &&
                      _config.IsAllowed(p.IpAddress!, p.GeoInfo?.CountryCode, p.GeoInfo?.Asn) &&
                      _config.IsAllowed(before.IpAddress!, before.GeoInfo?.CountryCode, before.GeoInfo?.Asn)))
                {
                    IpHistoryStore.Add(new() { EventType = IsInGracePeriod ? "宽限期切换" : "IP跳变",
                        PreviousIp = before.IpAddress!, CurrentIp = p.IpAddress!, GeoLabel = p.GeoInfo?.DisplayLabel ?? "",
                        ProxyChannel = p.ProxyChannel, Detail = "出口地址变化" });
                    Changed?.Invoke();
                }
            }
            else Failures++;
            await use(p);
            if (!ct.IsCancellationRequested) ProbeCompleted?.Invoke(p, ConsecutiveDeviations);
        }
        finally { _gate.Release(); }
    }

    private void Evaluate(IpProbeResult p)
    {
        var cfg = _config;
        if (!TrustPolicy.Valid(p))
        {
            if (!cfg.CountNetworkErrorAsDeviation ||
                (cfg.UseWhitelistMode ? cfg.Whitelist.Count == 0 : string.IsNullOrWhiteSpace(cfg.BaselineIp))) return;
        }
        else
        {
            if (cfg.IsForbidden(p.GeoInfo?.CountryCode))
            {
                ConsecutiveDeviations = cfg.MaxAllowedDeviations + 1;
                TripTriggered?.Invoke(new($"出口 {p.IpAddress} 命中地区限制 {p.GeoInfo!.CountryCode}", p));
                return;
            }
            if (!cfg.UseWhitelistMode && string.IsNullOrWhiteSpace(cfg.BaselineIp))
            {
                if (cfg.AutoLockFirstIp && TrustPolicy.TryTrust(cfg, p, "首次检测"))
                {
                    _save();
                    ResetDeviationCount();
                    Notice?.Invoke($"首次确认基准 {p.IpAddress}");
                    IpHistoryStore.Add(new() { EventType = "锁定基准", CurrentIp = p.IpAddress!,
                        GeoLabel = p.GeoInfo?.DisplayLabel ?? "", ProxyChannel = p.ProxyChannel, Detail = "首次检测" });
                    Changed?.Invoke();
                }
                else WaitingForConfirmation = true;
                return;
            }
            if (cfg.IsIpAllowed(p.IpAddress!) &&
                cfg.EnrichTrustedGeo(p.IpAddress!, p.GeoInfo?.CountryCode, p.GeoInfo?.Asn, p.GeoInfo?.DisplayLabel))
            {
                _save();
                Changed?.Invoke();
            }
            if (cfg.IsAllowed(p.IpAddress!, p.GeoInfo?.CountryCode, p.GeoInfo?.Asn))
            {
                ResetDeviationCount();
                return;
            }
        }

        ConsecutiveDeviations++;
        if (ConsecutiveDeviations > cfg.MaxAllowedDeviations)
        {
            string reason = TrustPolicy.Valid(p)
                ? (cfg.AllowSameCountryAsn && p.GeoInfo != null
                    ? $"连续偏离 {ConsecutiveDeviations} 次，当前地址 {p.IpAddress} ({p.GeoInfo.DisplayLabel})"
                    : $"连续偏离 {ConsecutiveDeviations} 次，当前地址 {p.IpAddress}")
                : $"探测失败计入偏离，累计 {ConsecutiveDeviations} 次";
            TripTriggered?.Invoke(new(reason, p));
        }
    }

    private async Task DelayAsync(int seconds, CancellationToken ct)
    {
        using var delay = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_delayLock) _delay = delay;
        try { await Task.Delay(TimeSpan.FromSeconds(seconds), _clock, delay.Token); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
        finally { lock (_delayLock) { if (ReferenceEquals(_delay, delay)) _delay = null; } }
    }

    private async Task RunAsync(CancellationToken ct)
    {
        await Task.Yield();
        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (IsInGracePeriod)
                {
                    if (GraceRemainingSeconds == 0) await EndGracePeriodAsync(ct);
                    else
                    {
                        await CheckNowAsync(false, ct);
                        if (IsInGracePeriod) await DelayAsync(Math.Min(3, GraceRemainingSeconds), ct);
                    }
                    continue;
                }
                if (!_tripped() && (_config.AutoStandbyWhenNoProxy || _config.InstantTripOnBareProtectedApp || _config.WarnOnConflictVpn))
                {
                    var status = await _local(ct);
                    ct.ThrowIfCancellationRequested();
                    if (IsInGracePeriod) continue;
                    LastProxyChannel = status.Label;
                    UpdateConflictVpnState(status);
                    if (!status.ProxyOn && status.Running.Length > 0 && _config.InstantTripOnBareProtectedApp)
                    {
                        await DelayAsync(1, ct);
                        if (IsInGracePeriod) continue;
                        status = await _local(ct);
                        ct.ThrowIfCancellationRequested();
                        UpdateConflictVpnState(status);
                        if (!status.ProxyOn && status.Running.Length > 0 && !_tripped() && !IsInGracePeriod && _config.InstantTripOnBareProtectedApp)
                        {
                            IsStandingBy = false;
                            LastAttempt = new(false, null, null, null, status.Label, "未检测到代理", Now);
                            TripTriggered?.Invoke(new($"未检测到代理，仍在运行 {string.Join("、", status.Running)}", LastAttempt));
                            await DelayAsync(2, ct);
                            continue;
                        }
                    }
                    if (!status.ProxyOn && status.Running.Length == 0 && _config.AutoStandbyWhenNoProxy && !_tripped())
                    {
                        if (!IsStandingBy)
                        {
                            IsStandingBy = true;
                            LastAttempt = null;
                            ResetDeviationCount();
                            Notice?.Invoke("静默待机，暂停自动网络请求。");
                        }
                        await DelayAsync(2, ct);
                        continue;
                    }
                }

                if (IsStandingBy)
                {
                    IsStandingBy = false;
                    LastAttempt = null;
                    Notice?.Invoke("退出待机，重新检测。");
                }
                if (IsInGracePeriod) continue;
                await CheckNowAsync(true, ct);
                if (!IsInGracePeriod) await DelayAsync(_config.CheckIntervalSeconds, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex) { Fault = ex.Message; }
        finally
        {
            IsRunning = false;
            IsStandingBy = false;
            CancelGrace();
            if (!_disposed) Notice?.Invoke(Fault == null ? "监控已暂停" : $"监控异常停止 · {Fault}");
        }
    }

    private void UpdateConflictVpnState(LocalStatus status)
    {
        var nextVpns = status.ConflictVpns ?? [];
        bool nextTun = status.TunOn;
        bool prevTunConflict = HasTunAndConflictVpn;
        bool listChanged = !nextVpns.SequenceEqual(ActiveConflictVpns, StringComparer.OrdinalIgnoreCase);
        ActiveConflictVpns = nextVpns;
        IsTunActive = nextTun;
        if (_config.WarnOnConflictVpn && (listChanged || HasTunAndConflictVpn != prevTunConflict))
            ConflictVpnChanged?.Invoke(nextVpns, HasTunAndConflictVpn);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        _lifetime.Cancel();
        await StopAsync();
        // Canceled waiters drain before the owned gate is disposed.
        await _gate.WaitAsync();
        _gate.Release();
        _gate.Dispose();
        _loopCts?.Dispose();
        _lifetime.Dispose();
    }
}
