using System.Net;
using System.Net.Sockets;
using IPGuardBreaker.Models;
using Microsoft.Win32;

namespace IPGuardBreaker.Core;

internal sealed record IpProbeResult(
    bool Success,
    string? IpAddress,
    IpGeoInfo? GeoInfo,
    string? EndpointUsed,
    string ProxyChannel,
    string? ErrorMessage,
    DateTime CheckedAt);

internal sealed class NetworkProbe
{
    public IpGeoLookupService GeoLookup { get; } = new();
    public int LastRequestCount { get; private set; }
    private int _hedgeMs = 450;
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

    internal async Task<IpProbeResult> ProbeAsync(string? baseline, CancellationToken ct)
    {
        var (proxyUri, proxyLabel) = ReadWindowsSystemProxy();

        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            UseProxy = proxyUri != null,
            Proxy = proxyUri != null ? new WebProxy(proxyUri) : null
        };

        using var client = new HttpClient(handler)
        {
            MaxResponseContentBufferSize = 1024,
            Timeout = TimeSpan.FromSeconds(8)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd(AppVersion.UserAgent);

        string? lastError = null;
        LastRequestCount = 0;
        bool baselineIsIpv4 = !string.IsNullOrWhiteSpace(baseline) &&
                              IPAddress.TryParse(baseline, out var baseAddr) &&
                              baseAddr.AddressFamily == AddressFamily.InterNetwork;

        // Try the first endpoint immediately. Hedge slow or failed requests.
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

    internal async Task<(bool Ok, string? Ip, string? Endpoint, string? Error)> RaceEndpointsAsync(
        HttpClient client, string[] urls, AddressFamily expectedFamily, CancellationToken outerCt)
    {
        using var group = CancellationTokenSource.CreateLinkedTokenSource(outerCt);
        group.CancelAfter(TimeSpan.FromSeconds(8));
        var tasks = new List<Task<(bool ok, string? ip, string url, string? error)>>();
        var start = System.Diagnostics.Stopwatch.StartNew();
        int next = 0;
        string? error = null;
        async Task<(bool, string?, string, string?)> Fetch(string url)
        {
            try
            {
                var v = await TryFetchIpAsync(client, url, expectedFamily, group.Token).ConfigureAwait(false);
                return (v.Ok, v.Ip, url, v.Error);
            }
            catch (OperationCanceledException) { return (false, null, url, "探测超时"); }
        }
        void Launch()
        {
            LastRequestCount++;
            tasks.Add(Fetch(urls[next++]));
        }
        try
        {
            if (urls.Length > 0) Launch();
            while (tasks.Count != 0)
            {
                outerCt.ThrowIfCancellationRequested();
                var done = Task.WhenAny(tasks);
                if (next < urls.Length && !group.IsCancellationRequested)
                {
                    var delay = Task.Delay(_hedgeMs, group.Token);
                    if (await Task.WhenAny(done, delay).ConfigureAwait(false) == delay && !group.IsCancellationRequested)
                    {
                        Launch();
                        continue;
                    }
                }
                var task = await done.ConfigureAwait(false);
                tasks.Remove(task);
                var item = await task.ConfigureAwait(false);
                outerCt.ThrowIfCancellationRequested();
                if (item.ok)
                {
                    int estimate = Math.Clamp((int)start.ElapsedMilliseconds * 2, 250, 900);
                    _hedgeMs = (_hedgeMs * 3 + estimate) / 4;
                    return (true, item.ip, item.url, null);
                }
                error = item.error;
                if (next < urls.Length && !group.IsCancellationRequested) Launch();
            }
            outerCt.ThrowIfCancellationRequested();
            return (false, null, null, error);
        }
        finally
        {
            await group.CancelAsync().ConfigureAwait(false);
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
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

    internal static (Uri? ProxyUri, string Label) ReadWindowsSystemProxy()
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

}
