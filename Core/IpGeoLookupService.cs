using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

public sealed class IpGeoInfo
{
    public string Ip { get; set; } = string.Empty;
    public string CountryCode { get; set; } = string.Empty;
    public string CountryName { get; set; } = string.Empty;
    public string City { get; set; } = string.Empty;
    public string Isp { get; set; } = string.Empty;
    public DateTime CachedAt { get; set; } = DateTime.Now;

    public string DisplayLabel
    {
        get
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(CountryCode))
                parts.Add(CountryCode.ToUpperInvariant());
            if (!string.IsNullOrWhiteSpace(City))
                parts.Add(City);
            else if (!string.IsNullOrWhiteSpace(CountryName))
                parts.Add(CountryName);
            if (!string.IsNullOrWhiteSpace(Isp))
                parts.Add(Isp);
            return parts.Count > 0 ? string.Join(" · ", parts) : "未知归属地";
        }
    }
}

/// <summary>
/// Resolves country code, city, and ISP for any egress IP with persistent local caching
/// so repeated 5-second probes incur zero extra Geo-API traffic.
/// </summary>
public sealed class IpGeoLookupService
{
    private static readonly TimeSpan CacheTtl = TimeSpan.FromDays(7);
    private readonly ConcurrentDictionary<string, IpGeoInfo> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _fileLock = new();

    public IpGeoLookupService()
    {
        LoadCache();
    }

    public IpGeoInfo? GetCached(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip))
            return null;

        if (_cache.TryGetValue(ip, out var info) && (DateTime.Now - info.CachedAt) < CacheTtl)
            return info;

        return null;
    }

    public async Task<IpGeoInfo> LookupAsync(string ip, Uri? proxyUri, CancellationToken ct = default)
    {
        var cached = GetCached(ip);
        if (cached != null)
            return cached;

        using var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = TimeSpan.FromSeconds(3),
            UseProxy = proxyUri != null,
            Proxy = proxyUri != null ? new WebProxy(proxyUri) : null
        };
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(4)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("IPGuardBreaker/2.0");

        IpGeoInfo? resolved =
            await TryIpApiAsync(client, ip, ct) ??
            await TryIpWhoIsAsync(client, ip, ct) ??
            await TryIpInfoAsync(client, ip, ct);

        if (resolved != null && !string.IsNullOrWhiteSpace(resolved.CountryCode))
        {
            resolved.CachedAt = DateTime.Now;
            _cache[ip] = resolved;
            SaveCache();
            return resolved;
        }

        return new IpGeoInfo { Ip = ip };
    }

    private static async Task<IpGeoInfo?> TryIpApiAsync(HttpClient client, string ip, CancellationToken ct)
    {
        try
        {
            using var resp = await client.GetAsync(
                $"http://ip-api.com/json/{Uri.EscapeDataString(ip)}?fields=status,countryCode,country,city,isp,org",
                ct);
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            if (root.TryGetProperty("status", out var st) && st.GetString() != "success")
                return null;

            var cc = GetStr(root, "countryCode");
            if (string.IsNullOrWhiteSpace(cc)) return null;

            var isp = GetStr(root, "isp");
            if (string.IsNullOrWhiteSpace(isp)) isp = GetStr(root, "org");

            return new IpGeoInfo
            {
                Ip = ip,
                CountryCode = cc.ToUpperInvariant(),
                CountryName = GetStr(root, "country"),
                City = GetStr(root, "city"),
                Isp = TrimIsp(isp)
            };
        }
        catch
        {
            return null;
        }
    }

    private static async Task<IpGeoInfo?> TryIpWhoIsAsync(HttpClient client, string ip, CancellationToken ct)
    {
        try
        {
            using var resp = await client.GetAsync($"https://ipwho.is/{Uri.EscapeDataString(ip)}", ct);
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            if (root.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.False)
                return null;

            var cc = GetStr(root, "country_code");
            if (string.IsNullOrWhiteSpace(cc)) return null;

            string isp = "";
            if (root.TryGetProperty("connection", out var conn) && conn.ValueKind == JsonValueKind.Object)
            {
                isp = GetStr(conn, "isp");
                if (string.IsNullOrWhiteSpace(isp)) isp = GetStr(conn, "org");
            }

            return new IpGeoInfo
            {
                Ip = ip,
                CountryCode = cc.ToUpperInvariant(),
                CountryName = GetStr(root, "country"),
                City = GetStr(root, "city"),
                Isp = TrimIsp(isp)
            };
        }
        catch
        {
            return null;
        }
    }

    private static async Task<IpGeoInfo?> TryIpInfoAsync(HttpClient client, string ip, CancellationToken ct)
    {
        try
        {
            using var resp = await client.GetAsync($"https://ipinfo.io/{Uri.EscapeDataString(ip)}/json", ct);
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            var cc = GetStr(root, "country");
            if (string.IsNullOrWhiteSpace(cc)) return null;

            return new IpGeoInfo
            {
                Ip = ip,
                CountryCode = cc.ToUpperInvariant(),
                City = GetStr(root, "city"),
                Isp = TrimIsp(GetStr(root, "org"))
            };
        }
        catch
        {
            return null;
        }
    }

    private static string GetStr(JsonElement el, string prop)
    {
        return el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String
            ? (v.GetString() ?? "").Trim()
            : "";
    }

    private static string TrimIsp(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        return raw.Length > 28 ? raw[..28] + "…" : raw;
    }

    private void LoadCache()
    {
        lock (_fileLock)
        {
            try
            {
                if (!File.Exists(AppConfig.GeoCacheFilePath)) return;
                var json = File.ReadAllText(AppConfig.GeoCacheFilePath);
                var items = JsonSerializer.Deserialize<List<IpGeoInfo>>(json);
                if (items == null) return;

                foreach (var item in items)
                {
                    if (!string.IsNullOrWhiteSpace(item.Ip) && (DateTime.Now - item.CachedAt) < CacheTtl)
                    {
                        _cache[item.Ip] = item;
                    }
                }
            }
            catch
            {
                // Ignore corrupt cache
            }
        }
    }

    private void SaveCache()
    {
        lock (_fileLock)
        {
            try
            {
                Directory.CreateDirectory(AppConfig.ConfigDirectory);
                var items = _cache.Values
                    .OrderByDescending(v => v.CachedAt)
                    .Take(500)
                    .ToList();
                File.WriteAllText(
                    AppConfig.GeoCacheFilePath,
                    JsonSerializer.Serialize(items, new JsonSerializerOptions { WriteIndented = true }));
            }
            catch
            {
                // Ignore cache write errors
            }
        }
    }
}
