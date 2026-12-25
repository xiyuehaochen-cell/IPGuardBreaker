using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

public sealed record IpGeoInfo
{
    public string Source { get; init; } = "";
    public string Ip { get; init; } = string.Empty;
    public string CountryCode { get; init; } = string.Empty;
    public string CountryName { get; init; } = string.Empty;
    public string City { get; init; } = string.Empty;
    public string Isp { get; init; } = string.Empty;
    public string Asn { get; init; } = string.Empty;
    public bool AsnChecked { get; init; }
    public DateTime CachedAt { get; init; } = DateTime.Now;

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
            if (!string.IsNullOrWhiteSpace(Asn) &&
                (string.IsNullOrWhiteSpace(Isp) || !Isp.Contains(Asn, StringComparison.OrdinalIgnoreCase)))
                parts.Add(Asn);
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
        ct.ThrowIfCancellationRequested();
        var cached = GetCached(ip);
        if (cached != null)
            return cached;

        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = TimeSpan.FromSeconds(3),
            UseProxy = proxyUri != null,
            Proxy = proxyUri != null ? new WebProxy(proxyUri) : null
        };
        using var client = new HttpClient(handler)
        {
            MaxResponseContentBufferSize = 32768,
            Timeout = TimeSpan.FromSeconds(4)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppVersion.UserAgent);

        IpGeoInfo? resolved =
            await TryIpWhoIsAsync(client, ip, ct) ??
            await TryIpInfoAsync(client, ip, ct) ??
            await TryIpSbAsync(client, ip, ct);

        ct.ThrowIfCancellationRequested();
        if (resolved != null && !string.IsNullOrWhiteSpace(resolved.CountryCode))
        {
            resolved = resolved with { CachedAt = DateTime.Now };
            _cache[ip] = resolved;
            SaveCache();
            return resolved;
        }

        return new IpGeoInfo { Ip = ip };
    }

    private static async Task<IpGeoInfo?> TryIpWhoIsAsync(HttpClient client, string ip, CancellationToken ct)
    {
        try
        {
            using var resp = await client.GetAsync($"https://ipwho.is/{Uri.EscapeDataString(ip)}", ct);
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            if (!IPAddress.TryParse(GetStr(root, "ip"), out var echoed) ||
                !IPAddress.TryParse(ip, out var requested) || !echoed.Equals(requested)) return null;
            if (root.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.False)
                return null;

            var cc = GetStr(root, "country_code");
            if (!ValidCode(cc)) return null;

            string isp = "";
            string asn = "";
            if (root.TryGetProperty("connection", out var conn) && conn.ValueKind == JsonValueKind.Object)
            {
                isp = GetStr(conn, "isp");
                if (string.IsNullOrWhiteSpace(isp)) isp = GetStr(conn, "org");
                if (conn.TryGetProperty("asn", out var asnProp))
                {
                    if (asnProp.ValueKind == JsonValueKind.Number && asnProp.TryGetInt64(out var asnNum) && asnNum > 0)
                        asn = NormalizeAsn(asnNum.ToString());
                    else if (asnProp.ValueKind == JsonValueKind.String)
                        asn = NormalizeAsn(asnProp.GetString());
                }
            }

            return new IpGeoInfo
            {
                Ip = ip,
                CountryCode = cc.ToUpperInvariant(),
                Source = "ipwho.is",
                CountryName = GetStr(root, "country"),
                City = GetStr(root, "city"),
                Isp = TrimIsp(isp),
                Asn = asn,
                AsnChecked = true
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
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
            if (!IPAddress.TryParse(GetStr(root, "ip"), out var echoed) ||
                !IPAddress.TryParse(ip, out var requested) || !echoed.Equals(requested)) return null;
            var cc = GetStr(root, "country");
            if (!ValidCode(cc)) return null;

            var rawOrg = GetStr(root, "org");
            var asn = NormalizeAsn(rawOrg);
            var cleanIsp = StripLeadingAsn(rawOrg);

            return new IpGeoInfo
            {
                Ip = ip,
                CountryCode = cc.ToUpperInvariant(),
                City = GetStr(root, "city"),
                Source = "ipinfo.io",
                Isp = TrimIsp(cleanIsp),
                Asn = asn,
                AsnChecked = true
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            return null;
        }
    }

    private static async Task<IpGeoInfo?> TryIpSbAsync(HttpClient client, string ip, CancellationToken ct)
    {
        try
        {
            using var resp = await client.GetAsync($"https://api.ip.sb/geoip/{Uri.EscapeDataString(ip)}", ct);
            if (!resp.IsSuccessStatusCode) return null;

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var root = doc.RootElement;
            if (!IPAddress.TryParse(GetStr(root, "ip"), out var echoed) ||
                !IPAddress.TryParse(ip, out var requested) || !echoed.Equals(requested)) return null;
            var cc = GetStr(root, "country_code");
            if (!ValidCode(cc)) return null;

            string asn = "";
            if (root.TryGetProperty("asn", out var asnProp))
            {
                if (asnProp.ValueKind == JsonValueKind.Number && asnProp.TryGetInt64(out var asnNum) && asnNum > 0)
                    asn = NormalizeAsn(asnNum.ToString());
                else if (asnProp.ValueKind == JsonValueKind.String)
                    asn = NormalizeAsn(asnProp.GetString());
            }

            string isp = GetStr(root, "asn_organization");
            if (string.IsNullOrWhiteSpace(isp)) isp = GetStr(root, "isp");
            if (string.IsNullOrWhiteSpace(isp)) isp = GetStr(root, "organization");

            return new IpGeoInfo
            {
                Ip = ip,
                CountryCode = cc.ToUpperInvariant(),
                CountryName = GetStr(root, "country"),
                City = GetStr(root, "city"),
                Source = "api.ip.sb",
                Isp = TrimIsp(isp),
                Asn = asn,
                AsnChecked = true
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            return null;
        }
    }

    internal static string NormalizeAsn(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var trimmed = raw.Trim();
        var token = trimmed.Split([' ', '\t', ',', ';'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
        if (token.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
            token = token[2..];
        if (token.Length > 0 && token.All(char.IsAsciiDigit) && ulong.TryParse(token, out var num) && num > 0)
            return $"AS{num}";
        return "";
    }

    private static string StripLeadingAsn(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        var trimmed = raw.Trim();
        var firstSpace = trimmed.IndexOf(' ');
        if (firstSpace > 2 && !string.IsNullOrEmpty(NormalizeAsn(trimmed[..firstSpace])))
            return trimmed[(firstSpace + 1)..].Trim();
        return trimmed;
    }

    private static bool ValidCode(string code) => code.Length == 2 && code.All(char.IsAsciiLetter);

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
                    if (item.Source is ("ipwho.is" or "ipinfo.io" or "api.ip.sb") && !string.IsNullOrWhiteSpace(item.Ip) &&
                        ValidCode(item.CountryCode) && item.AsnChecked &&
                        item.CachedAt <= DateTime.Now && DateTime.Now - item.CachedAt < CacheTtl)
                    {
                        _cache[item.Ip] = item with { Asn = NormalizeAsn(item.Asn) };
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
                AtomicFile.Write(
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
