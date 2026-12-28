using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Net;
using System.Net.Sockets;
using IPGuardBreaker.Core;
using IPGuardBreaker.Models;

const string A = "192.0.2.8", B = "198.51.100.7";
int total = 0, failures = 0;

static void Assert(bool ok, string message = "assertion failed")
{
    if (!ok) throw new InvalidOperationException(message);
}

async Task Test(string name, Func<Task> run)
{
    total++;
    var dir = Directory.CreateTempSubdirectory("ipguard-unittest-");
    AppConfig.TestDirectory = dir.FullName;
    try { await run().WaitAsync(TimeSpan.FromSeconds(12)); Console.WriteLine($"PASS  {name}"); }
    catch (Exception e) { Console.WriteLine($"FAIL  {name}  {e}"); failures++; }
    finally { AppConfig.TestDirectory = null; dir.Delete(true); }
}

static IpProbeResult Sample(string? ip = A, string code = "ZZ", string channel = "test", DateTime? at = null, string asn = "")
    => new(ip != null, ip, ip == null ? null : new IpGeoInfo { Ip = ip, CountryCode = code, Asn = asn, AsnChecked = true }, null,
        channel, ip == null ? "simulated failure" : null, at ?? DateTime.Now);

static IpMonitorService MonitorFor(AppConfig cfg, params IpProbeResult[] values)
{
    Queue<IpProbeResult> queue = new(values);
    return new(cfg, () => false, _ => Task.FromResult(queue.Dequeue()),
        _ => Task.FromResult(new LocalStatus(true, "test", [])), cfg.Save);
}

await Test("01 partial coverage excludes paths that failed to resolve", () =>
{
    var mem = new FakeStore { RejectB = true };
    var report = new Protection(mem).Inspect(["A", "B", "A"], "test");
    Assert(!report.Full && report.Verified.SequenceEqual(["A"]) && report.Expected.Length == 2 &&
        report.Active == 4 && report.Outcome == "partial");
    return Task.CompletedTask;
});

await Test("01 no valid App ID means no false success", () =>
{
    var mem = new FakeStore { RejectB = true };
    var state = new Protection(mem).Inspect(["B"], "test");
    Assert(!state.Full && state.Outcome == "failed" && mem.Writes == 0);
    return Task.CompletedTask;
});

await Test("01 interrupted transaction preserves pre-existing protection", () =>
{
    var mem = new FakeStore();
    var engine = new Protection(mem);
    engine.Inspect(["A"], "first");
    mem.FailWrite = true;
    var state = engine.Inspect(["A","B"], "second");
    Assert(!state.Full && state.Verified.SequenceEqual(["A"]) && mem.Clears == 0);
    return Task.CompletedTask;
});

await Test("01 missing IPv6 and disabled filters do not count", () =>
{
    var mem = new FakeStore();
    mem.Items.AddRange([new(1,"A",Families.V4), new(2,"A",Families.None)]);
    var state = new Protection(mem).Inspect(["A"]);
    Assert(!state.Full && state.Active == 1 && state.RuleCount == 2 && state.Verified.Length == 0);
    return Task.CompletedTask;
});

await Test("01 failure to read back leaves unknown state", () =>
{
    var mem = new FakeStore { FailRead = true };
    var state = new Protection(mem).Inspect(["A"], "test");
    Assert(!state.Full && !state.Known && state.Verified.Length == 0);
    return Task.CompletedTask;
});

await Test("01 verify removal and surface residual rules", () =>
{
    var mem = new FakeStore { KeepOne = true };
    var engine = new Protection(mem);
    engine.Inspect(["A"], "test");
    Assert(engine.Restore().After.Rules.Count == 1);
    mem.KeepOne = false;
    Assert(engine.Restore().After.Rules.Count == 0);
    return Task.CompletedTask;
});

await Test("03 cancel trust when address, country, channel or validity changes", () =>
{
    var x = Sample();
    Assert(TrustPolicy.Same(x, Sample()));
    foreach (var other in new[] { Sample(B), Sample(A, "XY"), Sample(A, "ZZ", "other"), Sample(null) })
        Assert(!TrustPolicy.Same(x, other));
    return Task.CompletedTask;
});

await Test("03 delayed restore cannot accept a different probe", async () =>
{
    var cfg = new AppConfig { BaselineIp = A, UseWhitelistMode = true };
    var mem = new FakeStore();
    var engine = new Protection(mem);
    engine.Inspect(["A"], "test");
    await using var mon = MonitorFor(cfg, Sample(A), Sample(B));
    var shown = await mon.CheckNowAsync(false);
    await mon.WithFreshAsync(now =>
    {
        if (TrustPolicy.Same(shown, now) && TrustPolicy.CanTrust(cfg, now))
        {
            engine.Restore();
            TrustPolicy.TryTrust(cfg, now, "test");
        }
        return Task.CompletedTask;
    });
    Assert(mem.Clears == 0 && cfg.BaselineIp == A && cfg.Whitelist.Count == 0);
});

await Test("04 failed fresh probe never reuses the previous IP", async () =>
{
    var cfg = new AppConfig { BaselineIp = A, UseWhitelistMode = true };
    await using var mon = MonitorFor(cfg, Sample(B), Sample(null));
    mon.StartGracePeriod(30);
    await mon.CheckNowAsync(false);
    await mon.EndGracePeriodAsync();
    Assert(mon.LastSuccess?.IpAddress == B && mon.Current == null && mon.Failures == 1);
    Assert(cfg.BaselineIp == A && cfg.Whitelist.Count == 0 && !mon.IsInGracePeriod);
});

await Test("04 successful manual grace completion uses new result", async () =>
{
    var cfg = new AppConfig { BaselineIp = A, UseWhitelistMode = true };
    await using var mon = MonitorFor(cfg, Sample(A), Sample(B));
    mon.StartGracePeriod(30);
    await mon.CheckNowAsync(false);
    await mon.EndGracePeriodAsync();
    Assert(cfg.BaselineIp == B && cfg.Whitelist.Single().Ip == B);
});

await Test("04 stale result does not qualify as a current address", async () =>
{
    var time = new ManualClock();
    var cfg = new AppConfig();
    await using var mon = new IpMonitorService(cfg, () => false, _ => Task.FromResult(Sample(at:time.GetLocalNow().DateTime)),
        _ => throw new NotSupportedException(), cfg.Save, time);
    await mon.CheckNowAsync();
    Assert(mon.Current != null);
    time.Advance(90);
    Assert(mon.Current == null && mon.LastSuccess?.IpAddress == A);
});

await Test("05 previously stored A cannot cover new B at startup", () =>
{
    var engine = new Protection(new FakeStore());
    engine.Inspect(["A"],"test");
    var check = engine.Inspect(["B"]);
    Assert(!check.Full && check.Active == 4 && check.Verified.Length == 0);
    Assert(engine.Inspect(["B"], "repair").Full);
    return Task.CompletedTask;
});

await Test("06 removing baseline from whitelist revokes trust", () =>
{
    var cfg = new AppConfig { UseWhitelistMode = true };
    cfg.SetBaseline(A, null, "test", DateTime.Now);
    cfg.Whitelist.Clear();
    cfg.Save();
    Assert(!AppConfig.LoadOrCreateDefault().IsIpAllowed(A));
    return Task.CompletedTask;
});

await Test("06 region checks override an explicit whitelist entry", async () =>
{
    var cfg = new AppConfig { UseWhitelistMode = true, BlockedCountryCodes = "XY" };
    cfg.SetBaseline(A, null, "", DateTime.Now);
    await using var mon = MonitorFor(cfg, Sample(A, "XY"));
    int count = 0;
    mon.TripTriggered += _ => count++;
    await mon.CheckNowAsync();
    Assert(count == 1 && !TrustPolicy.CanTrust(cfg, Sample(A,"XY")));
});

await Test("07 unknown region cannot be auto-trusted on startup or grace expiry", async () =>
{
    var cfg = new AppConfig();
    await using var mon = MonitorFor(cfg, Sample(A,""), Sample(B,""));
    await mon.CheckNowAsync();
    mon.StartGracePeriod(30);
    await mon.EndGracePeriodAsync();
    Assert(cfg.BaselineIp == null && cfg.Whitelist.Count == 0 && mon.WaitingForConfirmation);
});

await Test("07 reject pre-migration cache entries with no verified source and accept api.ip.sb with AsnChecked", () =>
{
    File.WriteAllText(AppConfig.GeoCacheFilePath, "[{\"Ip\":\"192.0.2.8\",\"CountryCode\":\"ZZ\"}]");
    Assert(new IpGeoLookupService().GetCached(A) == null);
    var now = DateTime.Now.ToString("O");
    File.WriteAllText(AppConfig.GeoCacheFilePath,
        $"[{{{{\"Ip\":\"192.0.2.8\",\"CountryCode\":\"JP\",\"Asn\":\"AS16509\",\"AsnChecked\":true,\"Source\":\"api.ip.sb\",\"CachedAt\":\"{now}\"}}}}]".Replace("{{", "{").Replace("}}", "}"));
    var cached = new IpGeoLookupService().GetCached(A);
    Assert(cached != null && cached.Source == "api.ip.sb" && cached.Asn == "AS16509");
    return Task.CompletedTask;
});

await Test("08 monitor fault becomes visible and is restartable", async () =>
{
    var cfg = new AppConfig();
    await using var mon = new IpMonitorService(cfg, () => false, _ => Task.FromResult(Sample()),
        _ => throw new IOException("local failure"), cfg.Save);
    for (int i=0; i<2; i++)
    {
        var end = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Notice(string _) => end.TrySetResult();
        mon.Notice += Notice;
        mon.Start();
        await end.Task;
        await mon.StopAsync();
        mon.Notice -= Notice;
        Assert(!mon.IsRunning && mon.Fault == "local failure");
    }
});

await Test("08 repeated start/stop awaits in-flight cancellation", async () =>
{
    var cfg = new AppConfig { AutoStandbyWhenNoProxy = false, InstantTripOnBareProtectedApp = false, WarnOnConflictVpn = false };
    var entered = new SemaphoreSlim(0);
    int active = 0, max = 0;
    await using var mon = new IpMonitorService(cfg, () => false, async ct =>
    {
        active++;
        max = Math.Max(max, active);
        entered.Release();
        try { await Task.Delay(Timeout.Infinite, ct); return Sample(); }
        finally { active--; }
    }, _ => throw new InvalidOperationException(), cfg.Save);
    for (int i=0; i<15; i++)
    {
        mon.Start();
        mon.Start();
        await entered.WaitAsync();
        await mon.StopAsync();
        Assert(active == 0 && !mon.IsRunning);
    }
    Assert(max == 1 && mon.Failures == 0 && mon.LastSuccess == null);
});

await Test("08 dispose cancels active and queued manual probes", async () =>
{
    var cfg = new AppConfig();
    var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var mon = new IpMonitorService(cfg, () => false, async ct =>
    {
        started.TrySetResult();
        await Task.Delay(Timeout.Infinite, ct);
        return Sample();
    }, _ => throw new InvalidOperationException(), cfg.Save);
    var first = mon.CheckNowAsync();
    await started.Task;
    var second = mon.CheckNowAsync();
    await mon.DisposeAsync();
    foreach (var pending in new[] { first, second })
    {
        try { await pending; throw new Exception("completed despite cancellation"); }
        catch (OperationCanceledException) { }
    }
});

await Test("09 old settings migrate with separate original copy", () =>
{
    var text = "{\"BaselineIp\":\"192.0.2.8\",\"CheckIntervalSeconds\":1,\"UseWhitelistMode\":true,\"Targets\":[]}";
    File.WriteAllText(AppConfig.ConfigFilePath, text);
    var cfg = AppConfig.LoadOrCreateDefault();
    Assert(File.ReadAllText(AppConfig.ConfigFilePath + ".pre-2.3") == text);
    Assert(cfg.CheckIntervalSeconds == 2 && cfg.SchemaVersion == 2 && cfg.BaselineIp == A && !cfg.IsIpAllowed(A));
    return Task.CompletedTask;
});

await Test("09 corrupt configuration retained on cancel and after approved recovery", () =>
{
    var cfg = new AppConfig { BaselineIp = A };
    cfg.Save();
    cfg.BaselineIp = B;
    cfg.Save();
    File.WriteAllText(AppConfig.ConfigFilePath, "{bad");
    try { AppConfig.LoadOrCreateDefault(_ => false); throw new Exception("missing cancel"); }
    catch (OperationCanceledException) { }
    Assert(File.ReadAllText(AppConfig.ConfigFilePath) == "{bad");
    var recovered = AppConfig.LoadOrCreateDefault(_ => true);
    Assert(recovered.BaselineIp == A &&
        File.ReadAllText(Directory.GetFiles(AppConfig.ConfigDirectory, "*.broken").Single()) == "{bad");
    return Task.CompletedTask;
});

await Test("09 concurrent complete saves always leave readable configuration", async () =>
{
    await Task.WhenAll(Enumerable.Range(0, 25).Select(i => Task.Run(() =>
        new AppConfig { BaselineIp = i % 2 == 0 ? A : B, WindowWidth = 1000 + i }.Save())));
    var cfg = AppConfig.LoadOrCreateDefault();
    Assert(cfg.BaselineIp is A or B && cfg.WindowWidth is >=1000 and <1025);
    Assert(!Directory.EnumerateFiles(AppConfig.ConfigDirectory,"*.tmp").Any());
});

await Test("10 deferred additions remain outside current trip across restart", () =>
{
    var cfg = new AppConfig { Targets = [new() { Path = "A" }] };
    cfg.TripScope = TripPolicy.Copy(cfg.Targets);
    cfg.Targets[0].Enabled = false;
    cfg.Targets.Add(new() { Path = "B" });
    cfg.Save();
    var loaded = AppConfig.LoadOrCreateDefault();
    Assert(TripPolicy.Scope(loaded).Single().Path == "A");
    Assert(TripPolicy.Include(TripPolicy.Scope(loaded), loaded.Targets).Count == 2);
    return Task.CompletedTask;
});

await Test("11 deferred directory refresh finds upgrades and ignores uninstallers", () =>
{
    var dir = AppConfig.ConfigDirectory;
    var targets = new ProtectedTarget[] { new() { Path = dir, IsDirectory = true } };
    File.WriteAllText(Path.Combine(dir, "App.exe"), "");
    File.WriteAllText(Path.Combine(dir, "Uninstall.exe"), "");
    var cache = TargetIndex.Scan(targets);
    Directory.CreateDirectory(Path.Combine(dir, "version"));
    File.WriteAllText(Path.Combine(dir, "version", "App.exe"), "");
    Assert(cache.Select(targets).Length == 1 && TargetIndex.Scan(targets).Select(targets).Length == 2);
    return Task.CompletedTask;
});

await Test("11 fast primary needs one request; simulated slow primary gets a fallback", async () =>
{
    string[] urls = ["https://one.invalid","https://two.invalid","https://three.invalid"];
    foreach (bool slow in new[] { false, true })
    {
        var network = new NetworkProbe();
        using var h = new FakeHttp(slow);
        using var client = new HttpClient(h);
        var result = await network.RaceEndpointsAsync(client, urls, AddressFamily.InterNetwork, default);
        Assert(result.Ok && result.Ip == A && h.Count == (slow ? 2 : 1));
        Assert(h.Canceled == (slow ? 1 : 0));
    }
});

await Test("12 count final outcomes once; ignore reasons and maintenance", () =>
{
    var id = Guid.NewGuid();
    var records = new IpHistoryEntry[] {
        new() { EventType = "禁区瞬断" }, new() { EventType = "自动熔断" },
        new() { OperationId = id, Outcome = "full" }, new() { OperationId = id, Outcome = "full" },
        new() { OperationId = Guid.NewGuid(), Outcome = "maintenance" },
        new() { OperationId = Guid.NewGuid(), Outcome = "partial" },
        new() { OperationId = Guid.NewGuid(), Outcome = "failed" }
    };
    Assert(IpHistoryStore.CountOperations(records) == (2,1,1));
    return Task.CompletedTask;
});

await Test("13 x64 layout and assembly version", () =>
{
    Assert(WfpFirewallEngine.LayoutOk && AppVersion.UserAgent == "IPGuardBreaker/2.6.0");
    return Task.CompletedTask;
});

await Test("14 offline self-test leaves the profile untouched", async () =>
{
    new AppConfig { BaselineIp = B }.Save();
    var old = File.ReadAllBytes(AppConfig.ConfigFilePath);
    Assert(await Diagnostics.RunAsync(false) == 0);
    Assert(old.SequenceEqual(File.ReadAllBytes(AppConfig.ConfigFilePath)));
    Assert(Directory.GetFiles(AppConfig.ConfigDirectory).Length == 1);
});

await Test("default threshold triggers once on the third consecutive deviation", async () =>
{
    var cfg = new AppConfig { BaselineIp = A };
    await using var mon = MonitorFor(cfg, Sample(B),Sample(A),Sample(B),Sample(B),Sample(B));
    int trips = 0;
    mon.TripTriggered += _ => trips++;
    for (int i=0; i<4; i++) await mon.CheckNowAsync();
    Assert(trips == 0 && mon.ConsecutiveDeviations == 2);
    await mon.CheckNowAsync();
    Assert(trips == 1);
});

await Test("network errors are counted separately by default", async () =>
{
    var cfg = new AppConfig { BaselineIp = A };
    await using var mon = MonitorFor(cfg, Sample(null), Sample(null), Sample(A));
    await mon.CheckNowAsync();
    await mon.CheckNowAsync();
    Assert(mon.Failures == 2 && mon.ConsecutiveDeviations == 0);
    await mon.CheckNowAsync();
    Assert(mon.Failures == 0 && mon.Current?.IpAddress == A);
});

await Test("02 close path requests normal window close and has no Process.Kill reference", () =>
{
    using var fs = File.OpenRead(typeof(ProxyStateDetector).Assembly.Location);
    using var pe = new PEReader(fs);
    var md = pe.GetMetadataReader();
    var methods = md.MemberReferences.Select(md.GetMemberReference).Select(r => md.GetString(r.Name)).ToList();
    Assert(methods.Contains("CloseMainWindow") && !methods.Contains("Kill"));
    return Task.CompletedTask;
});

await Test("04 consecutive grace sessions cannot reuse a stale completion", async () =>
{
    var cfg = new AppConfig { BaselineIp = A };
    var tcs = new TaskCompletionSource<IpProbeResult>(TaskCreationOptions.RunContinuationsAsynchronously);
    await using var mon = new IpMonitorService(cfg, () => false, _ => tcs.Task,
        _ => throw new NotSupportedException(), cfg.Save);
    mon.StartGracePeriod(30);
    var ending = mon.EndGracePeriodAsync();
    mon.StartGracePeriod(45);
    tcs.SetResult(Sample(B));
    await ending;
    Assert(cfg.BaselineIp == A && mon.IsInGracePeriod);
});

await Test("04 automatic grace expiration keeps the baseline on timeout", async () =>
{
    var cfg = new AppConfig { BaselineIp = A, AutoStandbyWhenNoProxy = false, InstantTripOnBareProtectedApp = false, WarnOnConflictVpn = false };
    var clock = new ManualClock();
    var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    await using var mon = new IpMonitorService(cfg, () => false, _ => Task.FromResult(Sample(null)),
        _ => throw new NotSupportedException(), cfg.Save, clock);
    mon.Changed += () => done.TrySetResult();
    mon.StartGracePeriod(10);
    clock.Advance(11);
    mon.Start();
    await done.Task;
    await mon.StopAsync();
    Assert(cfg.BaselineIp == A && !mon.IsInGracePeriod && mon.Failures >= 1);
});

await Test("05 stale config after restore cannot cause an automatic new block", () =>
{
    var policy = new Protection(new FakeStore());
    Assert(TripPolicy.NeedsStartupConfirmation(true, policy.Inspect([])));
    Assert(TripPolicy.NeedsStartupConfirmation(true, Inspection.Unknown("test")));
    Assert(!TripPolicy.NeedsStartupConfirmation(false, policy.Inspect([])));
    Assert(!TripPolicy.NeedsStartupConfirmation(true, policy.Inspect(["A"], "test")));
    return Task.CompletedTask;
});

await Test("07 unknown region allowed only with restriction explicitly disabled", () =>
{
    var cfg = new AppConfig { InstantTripOnBlockedRegion = false };
    Assert(TrustPolicy.CanTrust(cfg, Sample(A, "")) && !TrustPolicy.CanTrust(cfg, Sample(null)));
    return Task.CompletedTask;
});

await Test("08 standby performs no automatic network calls", async () =>
{
    var cfg = new AppConfig();
    int calls = 0;
    var idle = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    await using var mon = new IpMonitorService(cfg, () => false, _ => { calls++; return Task.FromResult(Sample()); },
        _ => Task.FromResult(new LocalStatus(false,"none",[])), cfg.Save);
    mon.Notice += _ => idle.TrySetResult();
    mon.Start();
    await idle.Task;
    Assert(mon.IsStandingBy);
    await mon.StopAsync();
    Assert(calls == 0);
});

await Test("09 failure to save after confirmed restore does not change rule outcome", () =>
{
    string root = AppConfig.ConfigDirectory;
    string file = Path.Combine(root,"invalid-directory");
    File.WriteAllText(file,"");
    var fake = new FakeStore();
    var engine = new Protection(fake);
    engine.Inspect(["A"], "test");
    var removal = engine.Restore();
    bool failed = false;
    try { AppConfig.TestDirectory = file; new AppConfig().Save(); }
    catch (IOException) { failed = true; }
    finally { AppConfig.TestDirectory = root; }
    Assert(failed && removal.Removed == 4 && removal.After.Rules.Count == 0);
    return Task.CompletedTask;
});

await Test("11 outer cancellation remains cancellation rather than a failed address", async () =>
{
    var network = new NetworkProbe();
    using var h = new FakeHttp(true);
    using var client = new HttpClient(h);
    using var cancel = new CancellationTokenSource();
    var race = network.RaceEndpointsAsync(client, ["https://one.invalid"], AddressFamily.InterNetwork, cancel.Token);
    cancel.Cancel();
    try { await race; throw new Exception("missing cancellation"); }
    catch (OperationCanceledException) { }
    Assert(h.Canceled == 1);
});

await Test("15 NormalizeAsn parses ipwho.is numeric and ipinfo.io org formats consistently", () =>
{
    Assert(IpGeoLookupService.NormalizeAsn("16509") == "AS16509");
    Assert(IpGeoLookupService.NormalizeAsn("as16509") == "AS16509");
    Assert(IpGeoLookupService.NormalizeAsn("AS16509 Amazon.com, Inc.") == "AS16509");
    Assert(IpGeoLookupService.NormalizeAsn("not-an-asn") == "");
    Assert(IpGeoLookupService.NormalizeAsn("") == "");
    return Task.CompletedTask;
});

await Test("15 SameCountryAsn allows dynamic IP within same country and ASN in single and whitelist modes", async () =>
{
    var cfgSingle = new AppConfig { AllowSameCountryAsn = true };
    cfgSingle.SetBaseline(A, "JP · Tokyo · Amazon.com, Inc. · AS16509", "test", DateTime.Now, "JP", "AS16509");
    await using var monSingle = MonitorFor(cfgSingle, Sample(B, "JP", asn: "AS16509"));
    int trips = 0;
    monSingle.TripTriggered += _ => trips++;
    await monSingle.CheckNowAsync();
    Assert(trips == 0 && monSingle.ConsecutiveDeviations == 0);

    var cfgWl = new AppConfig { UseWhitelistMode = true, AllowSameCountryAsn = true };
    cfgWl.SetBaseline(A, "JP · Tokyo · Amazon.com, Inc. · AS16509", "test", DateTime.Now, "JP", "AS16509");
    Assert(cfgWl.IsAllowed(B, "JP", "AS16509"));
    cfgWl.Whitelist.Clear();
    Assert(!cfgWl.IsAllowed(B, "JP", "AS16509"));
});

await Test("15 SameCountryAsn still trips on cross-country, cross-ASN, missing ASN, or blocked region", async () =>
{
    var cfg = new AppConfig { AllowSameCountryAsn = true, MaxAllowedDeviations = 0, BlockedCountryCodes = "CN,HK" };
    cfg.SetBaseline(A, "JP · Tokyo · Amazon.com, Inc. · AS16509", "test", DateTime.Now, "JP", "AS16509");

    // Cross-country same ASN -> trip
    Assert(!cfg.IsAllowed(B, "US", "AS16509"));
    // Cross-ASN same country -> trip
    Assert(!cfg.IsAllowed(B, "JP", "AS20473"));
    // Missing ASN -> fail-closed
    Assert(!cfg.IsAllowed(B, "JP", ""));

    int trips = 0;
    await using var mon = MonitorFor(cfg,
        Sample(B, "US", asn: "AS16509"),
        Sample(B, "JP", asn: "AS20473"),
        Sample(B, "HK", asn: "AS16509"));
    mon.TripTriggered += _ => trips++;
    await mon.CheckNowAsync();
    await mon.CheckNowAsync();
    await mon.CheckNowAsync();
    Assert(trips == 3);
});

await Test("15 EnrichTrustedGeo backfills missing CountryCode and ASN for legacy whitelist entries", () =>
{
    var cfg = new AppConfig { UseWhitelistMode = true, AllowSameCountryAsn = true };
    cfg.Whitelist.Add(new WhitelistIpEntry { Ip = A, GeoLabel = "JP · Tokyo · Amazon.com, Inc." });
    Assert(!cfg.IsAllowed(B, "JP", "AS16509"));
    Assert(cfg.EnrichTrustedGeo(A, "JP", "AS16509", "JP · Tokyo · Amazon.com, Inc. · AS16509"));
    Assert(cfg.IsAllowed(B, "JP", "AS16509"));
    return Task.CompletedTask;
});

await Test("16 4-layer WFP verification upgrades legacy 2-rule outbound trips without clearing existing rules", () =>
{
    var mem = new FakeStore();
    mem.Items.AddRange([new(1, "A", Families.V4), new(2, "A", Families.V6)]);
    var engine = new Protection(mem);
    var before = engine.Inspect(["A"]);
    Assert(!before.Full && before.Active == 2 && before.Verified.Length == 0 && before.Warnings.Any(w => w.Contains("入站")));
    var repaired = engine.Inspect(["A"], "upgrade-4layer");
    Assert(repaired.Full && repaired.Active == 4 && repaired.Verified.SequenceEqual(["A"]) && mem.Clears == 0);
    return Task.CompletedTask;
});

await Test("16 conflict VPN adapter classifier separates campus VPNs from Clash TUN and physical NICs", () =>
{
    Assert(ProxyStateDetector.IsConflictVpnAdapter("本地连接", "Sangfor aTrust VNIC"));
    Assert(ProxyStateDetector.IsConflictVpnAdapter("以太网 3", "Sangfor SSL VPN CS Support System VNIC"));
    Assert(ProxyStateDetector.IsConflictVpnAdapter("VPN", "Cisco AnyConnect Secure Mobility Client Virtual Miniport"));
    Assert(!ProxyStateDetector.IsConflictVpnAdapter("Meta", "Wintun Userspace Tunnel"));
    Assert(!ProxyStateDetector.IsConflictVpnAdapter("Mihomo", "Clash Meta Tunnel"));
    Assert(!ProxyStateDetector.IsConflictVpnAdapter("WLAN", "Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC"));
    return Task.CompletedTask;
});

await Test("16 conflict VPN state emits alerts on connect, TUN coexistence, and disconnect", async () =>
{
    var cfg = new AppConfig { BaselineIp = A, CheckIntervalSeconds = 2, WarnOnConflictVpn = true };
    var statuses = new Queue<LocalStatus>([
        new LocalStatus(true, "系统代理 127.0.0.1:7897", [], false, ["Sangfor aTrust VNIC"]),
        new LocalStatus(true, "系统代理 + TUN(Meta)", [], true, ["Sangfor aTrust VNIC"]),
        new LocalStatus(true, "系统代理 127.0.0.1:7897", [], false, [])
    ]);
    var events = new List<(string[] Vpns, bool TunConflict)>();
    var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var clock = new ManualClock();
    await using var mon = new IpMonitorService(cfg, () => false,
        _ => Task.FromResult(Sample(A, "JP", asn: "AS16509")),
        _ =>
        {
            var s = statuses.Count > 0 ? statuses.Dequeue() : new LocalStatus(true, "系统代理", [], false, []);
            return Task.FromResult(s);
        }, cfg.Save, clock);
    mon.ConflictVpnChanged += (vpns, tunConflict) =>
    {
        events.Add((vpns, tunConflict));
        if (events.Count == 3) done.TrySetResult();
    };
    mon.Start();
    for (int i = 0; i < 6 && !done.Task.IsCompleted; i++)
    {
        await Task.Delay(30);
        mon.WakeNow();
    }
    await done.Task;
    await mon.StopAsync();
    Assert(events.Count == 3);
    Assert(events[0].Vpns.SequenceEqual(["Sangfor aTrust VNIC"]) && !events[0].TunConflict);
    Assert(events[1].Vpns.SequenceEqual(["Sangfor aTrust VNIC"]) && events[1].TunConflict);
    Assert(events[2].Vpns.Length == 0 && !events[2].TunConflict);
});

await Test("16 WakeNow interrupts long polling delay immediately", async () =>
{
    var cfg = new AppConfig { BaselineIp = A, CheckIntervalSeconds = 300, AutoStandbyWhenNoProxy = false, InstantTripOnBareProtectedApp = false, WarnOnConflictVpn = false };
    int probes = 0;
    var second = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    await using var mon = new IpMonitorService(cfg, () => false, _ =>
    {
        if (Interlocked.Increment(ref probes) >= 2) second.TrySetResult();
        return Task.FromResult(Sample(A));
    }, _ => throw new NotSupportedException(), cfg.Save);
    mon.Start();
    while (Volatile.Read(ref probes) < 1) await Task.Delay(15);
    await Task.Delay(30);
    mon.WakeNow();
    await second.Task;
    await mon.StopAsync();
    Assert(probes >= 2);
});

await Test("16 EnvironmentWatcher starts, deduplicates no-op proxy and noisy adapter events, and disposes cleanly", () =>
{
    Assert(!EnvironmentWatcher.HasProxyChanged((true, "http://127.0.0.1:7897"), (true, "http://127.0.0.1:7897")));
    Assert(EnvironmentWatcher.HasProxyChanged((true, "http://127.0.0.1:7897"), (false, "")));
    Assert(EnvironmentWatcher.HasProxyChanged((false, ""), (true, "http://127.0.0.1:7897")));
    Assert(EnvironmentWatcher.HasProxyChanged((true, "http://127.0.0.1:7897"), (true, "http://127.0.0.1:7890")));
    Assert(EnvironmentWatcher.IsNoisyVirtualAdapter("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter"));
    Assert(EnvironmentWatcher.IsNoisyVirtualAdapter("本地连接* 2", "Microsoft Wi-Fi Direct Virtual Adapter #2"));
    Assert(!EnvironmentWatcher.IsNoisyVirtualAdapter("本地连接", "Sangfor aTrust VNIC"));
    Assert(!EnvironmentWatcher.IsNoisyVirtualAdapter("WLAN", "Realtek 8852BE Wireless LAN WiFi 6 PCI-E NIC"));
    using var watcher = new EnvironmentWatcher();
    watcher.Start();
    return Task.CompletedTask;
});

await Test("17 MSIX PackageFamilyName validation rejects malformed or SDDL injection strings", () =>
{
    Assert(MsixPackageHelper.IsValidPackageFamilyName("Facebook.Muse_8xx8rvfyw5nnt"));
    Assert(MsixPackageHelper.IsValidPackageFamilyName("OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"));
    Assert(!MsixPackageHelper.IsValidPackageFamilyName(""));
    Assert(!MsixPackageHelper.IsValidPackageFamilyName("NoUnderscore"));
    Assert(!MsixPackageHelper.IsValidPackageFamilyName("Bad\"Quote_8xx8rvfyw5nnt"));
    Assert(!MsixPackageHelper.IsValidPackageFamilyName("Bad)Paren_8xx8rvfyw5nnt"));
    Assert(!MsixPackageHelper.IsValidPackageFamilyName("Bad Space_8xx8rvfyw5nnt"));
    Assert(!MsixPackageHelper.IsValidPackageFamilyName(@"C:\Windows\System32"));
    Assert(MsixPackageHelper.TryParseTargetToken("msix:Facebook.Muse_8xx8rvfyw5nnt", out var pfn) && pfn == "Facebook.Muse_8xx8rvfyw5nnt");
    Assert(!MsixPackageHelper.TryParseTargetToken("msix:Bad\"Input_12345", out _));
    Assert(!MsixPackageHelper.TryParseTargetToken(@"C:\Apps\Muse.Root.exe", out _));
    return Task.CompletedTask;
});

await Test("17 MSIX WIN://SYSAPPID security descriptor serializes and normalizes deterministically", () =>
{
    string pfn = "Facebook.Muse_8xx8rvfyw5nnt";
    string sddl = MsixPackageHelper.BuildSysAppIdSddl(pfn);
    Assert(sddl.Contains("WIN://SYSAPPID Contains \"Facebook.Muse_8xx8rvfyw5nnt\""));
    byte[] sd1 = MsixPackageHelper.BuildSecurityDescriptorBytes(pfn);
    byte[] sd2 = MsixPackageHelper.BuildSecurityDescriptorBytes(pfn);
    Assert(sd1.Length > 40 && sd1.SequenceEqual(sd2));
    string key1 = MsixPackageHelper.NormalizeSecurityDescriptorKey(sd1);
    string key2 = MsixPackageHelper.NormalizeSecurityDescriptorKey(sd2);
    Assert(key1 == key2 && key1.StartsWith("sd:") && key1.Contains("FACEBOOK.MUSE_8XX8RVFYW5NNT"));
    return Task.CompletedTask;
});

await Test("17 TargetIndex resolves MSIX package EXEs plus token target and tracks version upgrades", () =>
{
    var root = AppConfig.ConfigDirectory;
    var v1 = Directory.CreateDirectory(Path.Combine(root, "App_7.19.0.0")).FullName;
    var v2 = Directory.CreateDirectory(Path.Combine(root, "App_7.20.0.0")).FullName;
    File.WriteAllText(Path.Combine(v1, "Muse.Root.exe"), "");
    File.WriteAllText(Path.Combine(v1, "Uninstall.exe"), "");
    File.WriteAllText(Path.Combine(v2, "Muse.Root.exe"), "");
    File.WriteAllText(Path.Combine(v2, "Muse.NewHelper.exe"), "");

    string activeDir = v1;
    MsixPackageHelper.TestInstallLocationsOverride = pfn => pfn == "Facebook.Muse_8xx8rvfyw5nnt" ? [activeDir] : [];
    try
    {
        var targets = new ProtectedTarget[]
        {
            new() { Name = "Meta Muse", Path = "Facebook.Muse_8xx8rvfyw5nnt", IsPackage = true, Enabled = true }
        };
        var idx1 = TargetIndex.Scan(targets);
        var items1 = idx1.Select(targets);
        Assert(idx1.Errors.Length == 0 && items1.Length == 2);
        Assert(items1.Contains(Path.Combine(v1, "Muse.Root.exe"), StringComparer.OrdinalIgnoreCase));
        Assert(items1.Contains("msix:Facebook.Muse_8xx8rvfyw5nnt", StringComparer.OrdinalIgnoreCase));

        // Simulate Microsoft Store auto-update moving install folder to 7.20.0.0
        activeDir = v2;
        var idx2 = TargetIndex.Scan(targets);
        var items2 = idx2.Select(targets);
        Assert(idx2.Errors.Length == 0 && items2.Length == 3);
        Assert(items2.Contains(Path.Combine(v2, "Muse.Root.exe"), StringComparer.OrdinalIgnoreCase));
        Assert(items2.Contains(Path.Combine(v2, "Muse.NewHelper.exe"), StringComparer.OrdinalIgnoreCase));
        Assert(items2.Contains("msix:Facebook.Muse_8xx8rvfyw5nnt", StringComparer.OrdinalIgnoreCase));
    }
    finally { MsixPackageHelper.TestInstallLocationsOverride = null; }
    return Task.CompletedTask;
});

await Test("17 AppConfig persists valid IsPackage targets and rejects invalid PackageFamilyName", () =>
{
    var cfg = new AppConfig
    {
        Targets = [new() { Name = "Meta Muse", Path = "Facebook.Muse_8xx8rvfyw5nnt", IsPackage = true, Enabled = true }]
    };
    cfg.Save();
    var loaded = AppConfig.LoadOrCreateDefault();
    Assert(loaded.Targets.Count == 1 && loaded.Targets[0].IsPackage && loaded.Targets[0].Path == "Facebook.Muse_8xx8rvfyw5nnt");

    File.WriteAllText(AppConfig.ConfigFilePath, "{\"SchemaVersion\":2,\"Targets\":[{\"Name\":\"Bad\",\"Path\":\"Not A Valid PFN\",\"IsPackage\":true,\"Enabled\":true}],\"Whitelist\":[]}");
    bool canceled = false;
    try { AppConfig.LoadOrCreateDefault(_ => false); }
    catch (OperationCanceledException) { canceled = true; }
    Assert(canceled);
    return Task.CompletedTask;
});

await Test("17 Protection verifies mixed EXE and msix token targets independently", () =>
{
    var store = new FakeStore();
    var engine = new Protection(store);
    var res = engine.Inspect([@"C:\Apps\Muse.Root.exe", "msix:Facebook.Muse_8xx8rvfyw5nnt"], "test");
    Assert(res.Full && res.Verified.Length == 2 && res.Active == 8);
    var cleared = engine.Restore();
    Assert(cleared.Removed == 8 && cleared.After.Rules.Count == 0);
    return Task.CompletedTask;
});

Console.WriteLine($"{total-failures}/{total} tests passed. Failures: {failures}");
return failures == 0 ? 0 : 1;

sealed class FakeStore : IRuleStore
{
    public List<Rule> Items = [];
    public bool RejectB, FailWrite, FailRead, KeepOne;
    public int Writes, Clears;
    public RuleState Read() => FailRead ? throw new IOException("read failure") : new(Items.ToArray());
    public string Resolve(string path) => RejectB && path == "B" ? throw new IOException("no ID") : path;
    public void AddMissing(IReadOnlyDictionary<string,string> paths, string reason)
    {
        Writes++;
        if (FailWrite) throw new IOException("write failure");
        foreach (var key in paths.Values)
            foreach (var family in new[] { Families.V4, Families.V6, Families.RecvV4, Families.RecvV6 })
                if (!Read().For(key).HasFlag(family))
                    Items.Add(new((ulong)Items.Count+1,key,family));
    }
    public int UnblockAll()
    {
        Clears++;
        int size = Items.Count;
        if (size > 0) Items.RemoveRange(0, KeepOne ? size-1 : size);
        return size-Items.Count;
    }
}

sealed class ManualClock : TimeProvider
{
    private DateTimeOffset _utc = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => _utc;
    public void Advance(int seconds) => _utc += TimeSpan.FromSeconds(seconds);
}

sealed class FakeHttp(bool slow) : HttpMessageHandler
{
    public int Count, Canceled;
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (Interlocked.Increment(ref Count) == 1 && slow)
        {
            try { await Task.Delay(Timeout.Infinite,ct); }
            catch (OperationCanceledException) { Canceled++; throw; }
        }
        return new(HttpStatusCode.OK) { Content = new StringContent("192.0.2.8") };
    }
}
