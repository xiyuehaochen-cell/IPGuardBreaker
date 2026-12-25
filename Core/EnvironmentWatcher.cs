using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace IPGuardBreaker.Core;

/// <summary>
/// Event-driven OS listener that wakes monitoring immediately when:
/// 1. Windows System Proxy registry key changes (e.g., Sangfor/aTrust overwrites ProxyEnable/ProxyServer)
/// 2. Network adapters or IP routes change (e.g., Campus VPN connects, TUN toggles, Wi-Fi reconnects)
/// </summary>
internal sealed class EnvironmentWatcher : IDisposable
{
    private const uint KEY_NOTIFY = 0x0010;
    private const uint REG_NOTIFY_CHANGE_LAST_SET = 0x00000004;
    private static readonly IntPtr HKEY_CURRENT_USER = new(unchecked((int)0x80000001));
    private const string InternetSettingsPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    private readonly ManualResetEventSlim _stop = new(false);
    private readonly AutoResetEvent _regEvent = new(false);
    private readonly object _debounceLock = new();
    private DateTime _lastEmitUtc = DateTime.MinValue;
    private (bool Enabled, string Server) _lastProxySnapshot;
    private Thread? _regThread;
    private bool _disposed;

    public event Action<string>? EnvironmentChanged;

    internal static (bool Enabled, string Server) ReadProxySnapshot()
    {
        var (uri, _) = NetworkProbe.ReadWindowsSystemProxy();
        return (uri != null, uri?.ToString() ?? "");
    }

    internal static bool HasProxyChanged((bool Enabled, string Server) prev, (bool Enabled, string Server) current) =>
        prev.Enabled != current.Enabled || !string.Equals(prev.Server, current.Server, StringComparison.OrdinalIgnoreCase);

    public void Start()
    {
        if (_disposed || _regThread != null) return;
        _lastProxySnapshot = ReadProxySnapshot();
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;

        _regThread = new Thread(WatchProxyRegistryLoop)
        {
            IsBackground = true,
            Name = "IPGuardBreaker.ProxyRegWatcher"
        };
        _regThread.Start();
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) => EmitDebounced("网卡或路由变化");
    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => EmitDebounced("网络状态变化");

    private void EmitDebounced(string reason)
    {
        if (_disposed) return;
        lock (_debounceLock)
        {
            var now = DateTime.UtcNow;
            if ((now - _lastEmitUtc).TotalMilliseconds < 300) return;
            _lastEmitUtc = now;
        }
        try { EnvironmentChanged?.Invoke(reason); } catch { }
    }

    private void WatchProxyRegistryLoop()
    {
        IntPtr hKey = IntPtr.Zero;
        try
        {
            int rc = RegOpenKeyExW(HKEY_CURRENT_USER, InternetSettingsPath, 0, KEY_NOTIFY, out hKey);
            if (rc != 0 || hKey == IntPtr.Zero) return;

            var waitHandles = new WaitHandle[] { _stop.WaitHandle, _regEvent };
            while (!_stop.IsSet)
            {
                _regEvent.Reset();
                int notifyRc = RegNotifyChangeKeyValue(
                    hKey,
                    false,
                    REG_NOTIFY_CHANGE_LAST_SET,
                    _regEvent.SafeWaitHandle.DangerousGetHandle(),
                    true);
                if (notifyRc != 0) break;

                int idx = WaitHandle.WaitAny(waitHandles);
                if (idx == 0 || _stop.IsSet) break;
                if (idx == 1)
                {
                    var current = ReadProxySnapshot();
                    if (!HasProxyChanged(_lastProxySnapshot, current))
                        continue; // Ignore no-op rewrites (e.g., Clash Proxy Guard periodic refresh)
                    _lastProxySnapshot = current;
                    string detail = current.Enabled ? $"系统代理切换为 {current.Server}" : "系统代理已关闭";
                    EmitDebounced(detail);
                }
            }
        }
        catch
        {
            // Registry watcher is best-effort; periodic polling remains active as fallback.
        }
        finally
        {
            if (hKey != IntPtr.Zero)
                _ = RegCloseKey(hKey);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;

        _stop.Set();
        try { _regThread?.Join(500); } catch { }
        _regEvent.Dispose();
        _stop.Dispose();
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(IntPtr hKey, string subKey, uint ulOptions, uint samDesired, out IntPtr phkResult);

    [DllImport("advapi32.dll")]
    private static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool bWatchSubtree, uint dwNotifyFilter, IntPtr hEvent, bool fAsynchronous);

    [DllImport("advapi32.dll")]
    private static extern int RegCloseKey(IntPtr hKey);
}
