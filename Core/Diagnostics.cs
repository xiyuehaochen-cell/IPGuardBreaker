using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

internal static class Diagnostics
{
    private sealed class MemoryStore : IRuleStore
    {
        private readonly List<Rule> _rules = [];
        public RuleState Read() => new(_rules.ToArray());
        public string Resolve(string path) => path;
        public void AddMissing(IReadOnlyDictionary<string, string> paths, string reason)
        {
            foreach (var key in paths.Values) _rules.Add(new(1, key, Families.Both));
        }
        public int UnblockAll() { int n = _rules.Count; _rules.Clear(); return n; }
    }

    internal static async Task<int> RunAsync(bool checkNetwork)
    {
        var temp = Directory.CreateTempSubdirectory("IPGuardBreaker-check-");
        string? original = AppConfig.TestDirectory;
        AppConfig.TestDirectory = temp.FullName;
        var report = new List<string> { "IPGuardBreaker " + AppVersion.Number };
        bool passed = false;
        try
        {
            var config = new AppConfig();
            config.Save();
            config = AppConfig.LoadOrCreateDefault();
            var policy = new Protection(new MemoryStore());
            var t = new DateTime(2026, 1, 1, 12, 0, 0);
            await using var monitor = new IpMonitorService(config, () => false,
                _ => Task.FromResult(new IpProbeResult(true, "192.0.2.10",
                    new IpGeoInfo { CountryCode = "ZZ" }, null, "模拟", null, t)),
                _ => Task.FromResult(new LocalStatus(false, "模拟", [])), config.Save);
            await monitor.CheckNowAsync();
            bool configOk = AppConfig.LoadOrCreateDefault().BaselineIp == "192.0.2.10";
            bool rulesOk = policy.Inspect(["demo.exe"], "模拟").Full && policy.Restore().After.Rules.Count == 0;
            passed = configOk && rulesOk && WfpFirewallEngine.LayoutOk;
            report.Add($"Offline config / probe / simulated rules / x64 layout: {(passed ? "PASS" : "FAIL")}");
            report.Add("Native WFP / real apps / UI: SKIPPED");
            if (checkNetwork)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(35));
                var result = await new NetworkProbe().ProbeAsync(null, timeout.Token);
                report.Add("Network: " + (result.Success ? "PASS" : "FAIL"));
                passed &= result.Success;
            }
            else report.Add("Network: SKIPPED");
        }
        catch (Exception e) { passed = false; report.Add("FAIL " + e.GetType().Name); }
        finally
        {
            AppConfig.TestDirectory = original;
            try { temp.Delete(true); } catch { }
        }
        string text = string.Join(Environment.NewLine, report);
        Console.WriteLine(text);
        var reportPath = Path.Combine(Path.GetTempPath(), $"ipguard_selftest_{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(reportPath, text);
        return passed ? 0 : 2;
    }
}
