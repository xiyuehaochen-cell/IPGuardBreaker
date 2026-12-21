using System.Text.Json;

namespace IPGuardBreaker.Models;

public sealed class ProtectedTarget
{
    public string Name { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public bool IsDirectory { get; set; }
    public bool Enabled { get; set; } = true;
}

public sealed class WhitelistIpEntry
{
    public string Ip { get; set; } = string.Empty;
    public string Note { get; set; } = string.Empty;
    public string GeoLabel { get; set; } = string.Empty;
    public DateTime AddedAt { get; set; } = DateTime.Now;
}

public sealed class IpHistoryEntry
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public string EventType { get; set; } = string.Empty; // 锁定基准 / IP跳变 / 禁区拦截 / 裸连瞬断 / 熔断 / 恢复 / 换节点
    public string PreviousIp { get; set; } = string.Empty;
    public string CurrentIp { get; set; } = string.Empty;
    public string GeoLabel { get; set; } = string.Empty;
    public string ProxyChannel { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
}

public sealed class AppConfig
{
    public string? BaselineIp { get; set; }
    public string? BaselineGeoLabel { get; set; }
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

    public static string ConfigDirectory =>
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

    public bool IsIpAllowed(string ip)
    {
        if (UseWhitelistMode)
        {
            if (Whitelist.Any(w => string.Equals(w.Ip, ip, StringComparison.OrdinalIgnoreCase)))
                return true;
            if (!string.IsNullOrWhiteSpace(BaselineIp) &&
                string.Equals(BaselineIp, ip, StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }

        return !string.IsNullOrWhiteSpace(BaselineIp) &&
               string.Equals(BaselineIp, ip, StringComparison.OrdinalIgnoreCase);
    }

    public static AppConfig LoadOrCreateDefault()
    {
        Directory.CreateDirectory(ConfigDirectory);
        if (File.Exists(ConfigFilePath))
        {
            try
            {
                var json = File.ReadAllText(ConfigFilePath);
                var cfg = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
                if (cfg != null)
                {
                    cfg.Targets ??= new List<ProtectedTarget>();
                    cfg.Whitelist ??= new List<WhitelistIpEntry>();
                    cfg.MaxAllowedDeviations = Math.Clamp(cfg.MaxAllowedDeviations, 0, 20);
                    cfg.CheckIntervalSeconds = Math.Clamp(cfg.CheckIntervalSeconds, 2, 300);
                    cfg.SwitchNodeGraceSeconds = Math.Clamp(cfg.SwitchNodeGraceSeconds, 10, 300);
                    if (string.IsNullOrWhiteSpace(cfg.BlockedCountryCodes))
                        cfg.BlockedCountryCodes = "CN,HK,MO,RU,IR,KP,BY,CU,SY";
                    return cfg;
                }
            }
            catch
            {
                // Fall back to default config if corrupted
            }
        }

        var defaultCfg = CreateDefault();
        defaultCfg.Save();
        return defaultCfg;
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
            MinimizeToTrayOnClose = true,
            Targets = targets,
            Whitelist = new List<WhitelistIpEntry>()
        };
    }

    public void Save()
    {
        Directory.CreateDirectory(ConfigDirectory);
        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(ConfigFilePath, json);
    }

    public static void AppendAuditLog(string line)
    {
        try
        {
            Directory.CreateDirectory(ConfigDirectory);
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
                File.WriteAllText(AppConfig.HistoryFilePath, JsonSerializer.Serialize(list, JsonOptions));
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
                File.WriteAllText(AppConfig.HistoryFilePath, "[]");
            }
            catch
            {
                // Ignore
            }
        }
    }
}
