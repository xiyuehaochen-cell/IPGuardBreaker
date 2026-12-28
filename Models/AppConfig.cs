using System.Text.Json;

namespace IPGuardBreaker.Models;

public sealed record ProtectedTarget
{
    public string Name { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public bool IsDirectory { get; set; }
    public bool IsPackage { get; set; }
    public bool Enabled { get; set; } = true;
}

public sealed class WhitelistIpEntry
{
    public string Ip { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
    public string GeoLabel { get; set; } = string.Empty;
    public string CountryCode { get; set; } = string.Empty;
    public string Asn { get; set; } = string.Empty;
    public DateTime AddedAt { get; set; } = DateTime.Now;
}

public sealed class IpHistoryEntry
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public Guid OperationId { get; set; }
    public string? Outcome { get; set; }
    public string EventType { get; set; } = string.Empty; // 锁定基准 / IP跳变 / 禁区拦截 / 裸连瞬断 / 熔断 / 恢复 / 换节点
    public string PreviousIp { get; set; } = string.Empty;
    public string CurrentIp { get; set; } = string.Empty;
    public string GeoLabel { get; set; } = string.Empty;
    public string ProxyChannel { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
}

public sealed class AppConfig
{
    public int SchemaVersion { get; set; }
    public List<ProtectedTarget>? TripScope { get; set; }
    public bool TrustListInitialized { get; set; }
    public string? BaselineIp { get; set; }
    public string? BaselineGeoLabel { get; set; }
    public string? BaselineCountryCode { get; set; }
    public string? BaselineAsn { get; set; }
    public DateTime? BaselineLockedAt { get; set; }

    /// <summary>
    /// Trigger circuit breaker when consecutive deviations exceed this value.
    /// Default = 2 (meaning 3rd consecutive deviation triggers the breaker).
    /// </summary>
    public int MaxAllowedDeviations { get; set; } = 2;
    public int CheckIntervalSeconds { get; set; } = 5;
    public int SwitchNodeGraceSeconds { get; set; } = 30;

    public bool CountNetworkErrorAsDeviation { get; set; } = false;
    public bool AutoLockFirstIp { get; set; } = true;
    public bool AutoStandbyWhenNoProxy { get; set; } = true;
    public bool InstantTripOnBareProtectedApp { get; set; } = true;
    public bool InstantTripOnBlockedRegion { get; set; } = true;
    public string BlockedCountryCodes { get; set; } = "CN,HK,MO,RU,IR,KP,BY,CU,SY";
    public bool UseWhitelistMode { get; set; } = false;
    public bool AllowSameCountryAsn { get; set; } = false;
    public bool WarnOnConflictVpn { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool DarkMode { get; set; } = false;

    // Persisted user window & draggable pane layout
    public int WindowWidth { get; set; } = 0;
    public int WindowHeight { get; set; } = 0;
    public int OuterSplitterDistance { get; set; } = 0;
    public int TopSplitterDistance { get; set; } = 0;
    public int IpLeftSplitterDistance { get; set; } = 0;
    public int IpRightSplitterDistance { get; set; } = 0;

    public bool BreakerTrippedPersisted { get; set; } = false;
    public string? LastTripReason { get; set; }
    public DateTime? LastTrippedAt { get; set; }

    public List<ProtectedTarget> Targets { get; set; } = new();
    public List<WhitelistIpEntry> Whitelist { get; set; } = new();

    internal static string? TestDirectory { get; set; }
    public static string ConfigDirectory => TestDirectory ??
        System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "IPGuardBreaker");

    public static string ConfigFilePath => System.IO.Path.Combine(ConfigDirectory, "config.json");
    public static string HistoryFilePath => System.IO.Path.Combine(ConfigDirectory, "history.json");
    public static string GeoCacheFilePath => System.IO.Path.Combine(ConfigDirectory, "geo_cache.json");
    public static string EventLogPath => System.IO.Path.Combine(ConfigDirectory, "events.log");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public HashSet<string> GetBlockedCountrySet()
    {
        return (BlockedCountryCodes ?? string.Empty)
            .Split([',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries)
            .Select(c => c.Trim().ToUpperInvariant())
            .Where(c => c.Length >= 2)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public bool IsIpAllowed(string ip) => UseWhitelistMode
        ? Whitelist.Any(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase))
        : !string.IsNullOrEmpty(BaselineIp) && string.Equals(BaselineIp, ip, StringComparison.OrdinalIgnoreCase);

    public bool IsRegionAsnTrusted(string? countryCode, string? asn)
    {
        if (string.IsNullOrWhiteSpace(countryCode) || string.IsNullOrWhiteSpace(asn))
            return false;
        if (UseWhitelistMode)
        {
            return Whitelist.Any(w =>
                string.Equals(w.CountryCode, countryCode, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(w.Asn, asn, StringComparison.OrdinalIgnoreCase));
        }
        return !string.IsNullOrEmpty(BaselineIp) &&
               string.Equals(BaselineCountryCode, countryCode, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(BaselineAsn, asn, StringComparison.OrdinalIgnoreCase);
    }

    public bool IsAllowed(string ip, string? countryCode = null, string? asn = null) =>
        IsIpAllowed(ip) || (AllowSameCountryAsn && IsRegionAsnTrusted(countryCode, asn));

    public List<(string CountryCode, string Asn)> GetTrustedRegionAsns()
    {
        var list = new List<(string CountryCode, string Asn)>();
        if (UseWhitelistMode)
        {
            foreach (var w in Whitelist)
            {
                if (!string.IsNullOrWhiteSpace(w.CountryCode) && !string.IsNullOrWhiteSpace(w.Asn))
                    list.Add((w.CountryCode.ToUpperInvariant(), w.Asn.ToUpperInvariant()));
            }
        }
        else if (!string.IsNullOrEmpty(BaselineIp) &&
                 !string.IsNullOrWhiteSpace(BaselineCountryCode) &&
                 !string.IsNullOrWhiteSpace(BaselineAsn))
        {
            list.Add((BaselineCountryCode.ToUpperInvariant(), BaselineAsn.ToUpperInvariant()));
        }
        return list.Distinct().ToList();
    }

    public bool EnrichTrustedGeo(string ip, string? countryCode, string? asn, string? label = null)
    {
        if (string.IsNullOrWhiteSpace(ip) || (string.IsNullOrWhiteSpace(countryCode) && string.IsNullOrWhiteSpace(asn)))
            return false;
        bool changed = false;
        var cc = countryCode?.Trim().ToUpperInvariant() ?? "";
        var normAsn = asn?.Trim().ToUpperInvariant() ?? "";
        if (string.Equals(BaselineIp, ip, StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(BaselineCountryCode) && cc.Length == 2) { BaselineCountryCode = cc; changed = true; }
            if (string.IsNullOrWhiteSpace(BaselineAsn) && normAsn.Length > 0) { BaselineAsn = normAsn; changed = true; }
            if (!string.IsNullOrWhiteSpace(label) && string.IsNullOrWhiteSpace(BaselineGeoLabel)) { BaselineGeoLabel = label; changed = true; }
        }
        foreach (var w in Whitelist)
        {
            if (!string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase)) continue;
            if (string.IsNullOrWhiteSpace(w.CountryCode) && cc.Length == 2) { w.CountryCode = cc; changed = true; }
            if (string.IsNullOrWhiteSpace(w.Asn) && normAsn.Length > 0) { w.Asn = normAsn; changed = true; }
            if (!string.IsNullOrWhiteSpace(label) && string.IsNullOrWhiteSpace(w.GeoLabel)) { w.GeoLabel = label; changed = true; }
        }
        return changed;
    }

    public bool IsForbidden(string? country) => InstantTripOnBlockedRegion &&
        !string.IsNullOrWhiteSpace(country) && GetBlockedCountrySet().Contains(country);

    // Mutations and persistence are owned by the UI synchronization context.
    public void SetBaseline(string ip, string? label, string note, DateTime at, string? countryCode = null, string? asn = null)
    {
        BaselineIp = ip;
        BaselineGeoLabel = label;
        BaselineCountryCode = string.IsNullOrWhiteSpace(countryCode) ? null : countryCode.Trim().ToUpperInvariant();
        BaselineAsn = string.IsNullOrWhiteSpace(asn) ? null : asn.Trim().ToUpperInvariant();
        BaselineLockedAt = at;
        if (UseWhitelistMode)
        {
            var existing = Whitelist.FirstOrDefault(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase));
            if (existing == null)
            {
                Whitelist.Add(new WhitelistIpEntry
                {
                    Ip = ip,
                    GeoLabel = label ?? "",
                    CountryCode = BaselineCountryCode ?? "",
                    Asn = BaselineAsn ?? "",
                    Note = note,
                    AddedAt = at
                });
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(BaselineCountryCode)) existing.CountryCode = BaselineCountryCode;
                if (!string.IsNullOrWhiteSpace(BaselineAsn)) existing.Asn = BaselineAsn;
                if (!string.IsNullOrWhiteSpace(label)) existing.GeoLabel = label;
            }
        }
        TrustListInitialized |= UseWhitelistMode;
    }

    public static AppConfig LoadOrCreateDefault(Func<string, bool>? confirmRecovery = null)
    {
        Directory.CreateDirectory(ConfigDirectory);
        string path = ConfigFilePath;
        AppConfig cfg;
        try { cfg = ReadValidated(path); }
        catch (FileNotFoundException) when (!File.Exists(path + ".bak")) { return CreateDefault(); }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidDataException)
        {
            AppConfig? backup = null;
            try { backup = ReadValidated(path + ".bak"); } catch { }
            string action = backup == null ? "使用默认配置" : "从上一次有效备份恢复";
            string message = $"配置无法读取。{ex.Message}\n\n是否{action}？原文件将另存为 .broken 副本。取消将退出，不会覆盖文件。";
            if (confirmRecovery == null || !confirmRecovery(message))
                throw new OperationCanceledException("已取消配置恢复。", ex);
            if (File.Exists(path)) File.Move(path, path + "." + Guid.NewGuid().ToString("N") + ".broken");
            cfg = backup ?? CreateDefault();
            cfg.Save();
        }
        if (cfg.SchemaVersion < 2)
        {
            var prev = path + ".pre-2.3";
            if (!File.Exists(prev)) File.Copy(path, prev, false);
            cfg.TrustListInitialized = cfg.UseWhitelistMode || cfg.Whitelist.Count != 0;
            cfg.Save();
        }
        return cfg;
    }

    private static AppConfig ReadValidated(string path)
    {
        var cfg = JsonSerializer.Deserialize<AppConfig>(File.ReadAllText(path), JsonOptions)
            ?? throw new InvalidDataException("配置为空");
        if (cfg.SchemaVersion > 2) throw new NotSupportedException("配置来自更新版本，请使用对应版本的程序。");
        if (cfg.Targets == null || cfg.Whitelist == null ||
            cfg.Targets.Concat(cfg.TripScope ?? []).Any(t => t == null || string.IsNullOrWhiteSpace(t.Path) ||
                (t.IsPackage && !IPGuardBreaker.Core.MsixPackageHelper.IsValidPackageFamilyName(t.Path))) ||
            cfg.Whitelist.Any(w => w == null || !System.Net.IPAddress.TryParse(w.Ip, out _)) ||
            (!string.IsNullOrWhiteSpace(cfg.BaselineIp) && !System.Net.IPAddress.TryParse(cfg.BaselineIp, out _)))
            throw new InvalidDataException("目标或 IP 列表格式不正确");
        cfg.MaxAllowedDeviations = Math.Clamp(cfg.MaxAllowedDeviations, 0, 20);
        cfg.CheckIntervalSeconds = Math.Clamp(cfg.CheckIntervalSeconds, 2, 300);
        cfg.SwitchNodeGraceSeconds = Math.Clamp(cfg.SwitchNodeGraceSeconds, 10, 300);
        cfg.BlockedCountryCodes ??= "";
        return cfg;
    }

    public static AppConfig CreateDefault()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var targets = new List<ProtectedTarget>
        {
            new()
            {
                Name = "Antigravity (反重力全套)",
                Path = System.IO.Path.Combine(localAppData, "Programs", "antigravity"),
                IsDirectory = true,
                Enabled = true
            },
            new()
            {
                Name = "Google Gemini 桌面端全套",
                Path = System.IO.Path.Combine(localAppData, "Google", "Gemini"),
                IsDirectory = true,
                Enabled = true
            }
        };

        return new AppConfig
        {
            MaxAllowedDeviations = 2,
            CheckIntervalSeconds = 5,
            SwitchNodeGraceSeconds = 30,
            CountNetworkErrorAsDeviation = false,
            AutoLockFirstIp = true,
            AutoStandbyWhenNoProxy = true,
            InstantTripOnBareProtectedApp = true,
            InstantTripOnBlockedRegion = true,
            BlockedCountryCodes = "CN,HK,MO,RU,IR,KP,BY,CU,SY",
            UseWhitelistMode = false,
            AllowSameCountryAsn = false,
            WarnOnConflictVpn = true,
            MinimizeToTrayOnClose = true,
            Targets = targets,
            Whitelist = new List<WhitelistIpEntry>()
        };
    }

    private static readonly object WriterLock = new();
    public void Save()
    {
        lock (WriterLock)
        {
            SchemaVersion = 2;
            AtomicFile.Write(ConfigFilePath, JsonSerializer.Serialize(this, JsonOptions), true);
        }
    }

    public static void AppendAuditLog(string line)
    {
        try
        {
            Directory.CreateDirectory(ConfigDirectory);
            if (File.Exists(EventLogPath) && new FileInfo(EventLogPath).Length > 2_000_000)
                File.Move(EventLogPath, EventLogPath + ".1", true);
            File.AppendAllText(EventLogPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {line}{Environment.NewLine}");
        }
        catch
        {
            // Ignore logging failures
        }
    }
}

public static class IpHistoryStore
{
    public static (int Trips, int Failures, int Partial) CountOperations(IEnumerable<IpHistoryEntry> history)
    {
        var final = history.Where(e => e.Outcome != null && e.OperationId != Guid.Empty)
            .DistinctBy(e => e.OperationId).ToList();
        int legacy = history.Count(e => e.Outcome == null && e.EventType is "手动熔断" or "自动熔断");
        return (legacy + final.Count(e => e.Outcome == "full"),
            final.Count(e => e.Outcome == "failed"), final.Count(e => e.Outcome == "partial"));
    }

    private const int MaxEntries = 1000;
    private static readonly object SyncLock = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static List<IpHistoryEntry> Load()
    {
        lock (SyncLock)
        {
            try
            {
                if (File.Exists(AppConfig.HistoryFilePath))
                {
                    var json = File.ReadAllText(AppConfig.HistoryFilePath);
                    return JsonSerializer.Deserialize<List<IpHistoryEntry>>(json, JsonOptions) ?? new();
                }
            }
            catch
            {
                // Ignore corrupt history file
            }
            return new List<IpHistoryEntry>();
        }
    }

    public static void Add(IpHistoryEntry entry)
    {
        lock (SyncLock)
        {
            try
            {
                var list = Load();
                list.Insert(0, entry);
                if (list.Count > MaxEntries)
                {
                    list.RemoveRange(MaxEntries, list.Count - MaxEntries);
                }
                Directory.CreateDirectory(AppConfig.ConfigDirectory);
                AtomicFile.Write(AppConfig.HistoryFilePath, JsonSerializer.Serialize(list, JsonOptions));
            }
            catch
            {
                // Ignore history write failure
            }
        }
    }

    public static void Clear()
    {
        lock (SyncLock)
        {
            try
            {
                Directory.CreateDirectory(AppConfig.ConfigDirectory);
                AtomicFile.Write(AppConfig.HistoryFilePath, "[]");
            }
            catch
            {
                // Ignore
            }
        }
    }
}
