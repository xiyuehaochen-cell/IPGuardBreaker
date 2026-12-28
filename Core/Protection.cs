using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

[Flags] internal enum Families
{
    None = 0,
    V4 = 1,
    V6 = 2,
    RecvV4 = 4,
    RecvV6 = 8,
    All = V4 | V6 | RecvV4 | RecvV6
}
internal record Rule(ulong Id, string Key, Families Family);
internal sealed record RuleState(IReadOnlyList<Rule> Rules)
{
    public Families For(string key) => Rules.Where(r => r.Key == key)
        .Aggregate(Families.None, (f, r) => f | r.Family);
    public int Active => Rules.Count(r => r.Family != Families.None);
}

internal sealed record Inspection(string[] Expected, string[] Verified, int RuleCount,
    int Active, List<string> Warnings, bool Known = true, bool InventoryComplete = true)
{
    public bool Full => Known && InventoryComplete && Expected.Length > 0 && Verified.Length == Expected.Length;
    public string Status => !Known ? "规则状态未知" : Full ? "规则已覆盖" :
        Verified.Length > 0 || Active > 0 ? "规则部分覆盖" : "规则未生效";
    public string Summary => $"{Status} {Verified.Length}/{Expected.Length} 个程序 · 有效规则 {Active}/{RuleCount}";
    public string Outcome => Full ? "full" : Known && Active > 0 ? "partial" : "failed";
    public static Inspection Unknown(string message) => new([], [], 0, 0, [message], false);
}

internal interface IRuleStore
{
    RuleState Read();
    string Resolve(string path);
    void AddMissing(IReadOnlyDictionary<string, string> paths, string reason);
    int UnblockAll();
}

// A successful API call is never used as proof of coverage. Always read back actual rules.
internal sealed class Protection(IRuleStore store)
{
    internal Inspection Inspect(IEnumerable<string> exePaths, string? applyReason = null)
    {
        string[] targets = exePaths.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var keys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var messages = new List<string>();
        foreach (string path in targets)
        {
            try { keys[path] = store.Resolve(path); }
            catch (Exception e) { messages.Add($"{path} · {e.Message}"); }
        }

        if (applyReason != null && keys.Count > 0)
        {
            try { store.AddMissing(keys, applyReason); }
            catch (Exception e) { messages.Add($"写入规则未完成 · {e.Message}"); }
        }
        try
        {
            RuleState current = store.Read();
            var verified = new List<string>();
            foreach (var (path, key) in keys)
            {
                Families flags = current.For(key);
                if (flags == Families.All) verified.Add(path);
                else messages.Add($"{path} · 未核验 {Missing(flags)} 规则");
            }
            if (current.Active < current.Rules.Count)
                messages.Add($"有 {current.Rules.Count - current.Active} 条规则被禁用或不符合本版要求。");
            return new(targets, verified.ToArray(), current.Rules.Count, current.Active, messages);
        }
        catch (Exception e)
        {
            messages.Add($"读取规则失败 · {e.Message}");
            return new(targets, [], 0, 0, messages, false);
        }
    }

    internal (int Removed, RuleState After) Restore()
    {
        int removed = store.UnblockAll();
        return (removed, store.Read());
    }

    private static string Missing(Families flags)
    {
        var missing = new List<string>(4);
        if (!flags.HasFlag(Families.V4)) missing.Add("IPv4出站");
        if (!flags.HasFlag(Families.V6)) missing.Add("IPv6出站");
        if (!flags.HasFlag(Families.RecvV4)) missing.Add("IPv4入站");
        if (!flags.HasFlag(Families.RecvV6)) missing.Add("IPv6入站");
        return string.Join("、", missing);
    }
}

internal static class TripPolicy
{
    public static bool NeedsStartupConfirmation(bool savedTrip, Inspection observed) =>
        savedTrip && (!observed.Known || observed.RuleCount == 0);

    public static List<ProtectedTarget> Copy(IEnumerable<ProtectedTarget> targets) =>
        targets.Where(t => t.Enabled).Select(t => t with { }).ToList();

    public static List<ProtectedTarget> Include(IEnumerable<ProtectedTarget> scope, IEnumerable<ProtectedTarget> added) =>
        Copy(scope.Concat(added).Where(t => t.Enabled).DistinctBy(t => t.Path, StringComparer.OrdinalIgnoreCase));

    // The current trip is frozen independently of the next trip's editable target list.
    public static List<ProtectedTarget> Scope(AppConfig cfg) => Copy(cfg.TripScope ?? cfg.Targets);
}

internal sealed record TargetIndex(Dictionary<string, string[]> ByPath, string[] Errors)
{
    public static TargetIndex Empty => new(new(StringComparer.OrdinalIgnoreCase), []);
    public string[] Select(IEnumerable<ProtectedTarget> targets) => targets
        .Where(t => t.Enabled).SelectMany(t => ByPath.GetValueOrDefault(t.Path) ?? [])
        .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    public static TargetIndex Scan(IEnumerable<ProtectedTarget> targets)
    {
        var map = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        var errors = new List<string>();
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = false, MatchCasing = MatchCasing.CaseInsensitive
        };
        foreach (var target in targets.DistinctBy(t => t.Path, StringComparer.OrdinalIgnoreCase))
        {
            var found = new List<string>();
            try
            {
                if (target.IsPackage)
                {
                    string pfn = target.Path.Trim();
                    if (!MsixPackageHelper.IsValidPackageFamilyName(pfn))
                    {
                        errors.Add($"{target.Name} · 无效的商店应用包名 · {pfn}");
                    }
                    else
                    {
                        var installDirs = MsixPackageHelper.GetInstallLocations(pfn);
                        foreach (string dir in installDirs)
                        {
                            if (!Directory.Exists(dir)) continue;
                            foreach (string file in Directory.EnumerateFiles(dir, "*.exe", options))
                            {
                                string name = Path.GetFileName(file);
                                if (name.StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase) ||
                                    name.Equals("unins000.exe", StringComparison.OrdinalIgnoreCase)) continue;
                                found.Add(file);
                            }
                        }

                        if (installDirs.Length > 0 || MsixPackageHelper.HasRunningProcessForPackage(pfn))
                        {
                            // Package token identity rule: covers both package EXEs and child WebView2 (msedgewebview2.exe)
                            found.Add(MsixPackageHelper.BuildTargetToken(pfn));
                        }
                    }
                }
                else
                {
                    string path = Path.GetFullPath(Environment.ExpandEnvironmentVariables(target.Path.Trim()));
                    if (target.IsDirectory && Directory.Exists(path))
                    {
                        foreach (string file in Directory.EnumerateFiles(path, "*.exe", options))
                        {
                            string name = Path.GetFileName(file);
                            if (name.StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase) ||
                                name.Equals("unins000.exe", StringComparison.OrdinalIgnoreCase)) continue;
                            found.Add(file);
                        }
                    }
                    else if (!target.IsDirectory && File.Exists(path)) found.Add(path);
                }
            }
            catch (Exception ex) { errors.Add($"{target.Name} · 扫描未完成 · {ex.Message}"); }
            map[target.Path] = found
                .Where(f => !string.Equals(f, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }
        return new(map, errors.ToArray());
    }
}
