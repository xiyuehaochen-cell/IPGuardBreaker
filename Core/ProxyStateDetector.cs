using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

public sealed record LocalProxyStatus(
    bool SystemProxyActive,
    string? SystemProxyLabel,
    bool TunActive,
    string? TunAdapterName,
    string[]? ConflictVpnAdapters = null)
{
    public bool IsAnyProxyActive => SystemProxyActive || TunActive;
    public string[] ActiveConflictVpns => ConflictVpnAdapters ?? [];
    public bool HasConflictVpn => ActiveConflictVpns.Length > 0;
    public bool HasTunAndConflictVpn => TunActive && HasConflictVpn;

    public string SummaryLabel
    {
        get
        {
            if (SystemProxyActive && TunActive)
                return $"{SystemProxyLabel} + TUN({TunAdapterName})";
            if (SystemProxyActive)
                return SystemProxyLabel ?? "系统代理";
            if (TunActive)
                return $"TUN({TunAdapterName})";
            return "未开代理 (直连)";
        }
    }
}

/// <summary>
/// Lightweight, zero-network-traffic detector for:
/// 1. Windows System Proxy & TUN virtual adapters (Mihomo / Clash / sing-box / Wintun)
/// 2. Active third-party campus/enterprise VPN adapters (Sangfor aTrust / EasyConnect / AnyConnect / etc.)
/// 3. Active protected AI processes (ignoring passive background helpers like GeminiAppLauncher)
/// </summary>
public static class ProxyStateDetector
{
    private static readonly string[] TunKeywords =
    [
        "mihomo", "meta tunnel", "clash", "sing-tun", "singbox", "v2ray", "nekobox", "wintun", "flclash"
    ];

    private static readonly string[] ConflictVpnKeywords =
    [
        "sangfor", "atrust", "easyconnect", "anyconnect", "cisco", "globalprotect", "pangp",
        "pulse secure", "ivanti", "juniper", "fortinet", "fortissl", "openvpn", "tap-windows",
        "wireguard", "array ssl", "hillstone", "secoclient", "topsec", "venustech"
    ];

    internal static bool IsTunAdapter(string? name, string? description)
    {
        var combined = $"{name} {description}".ToLowerInvariant();
        return TunKeywords.Any(k => combined.Contains(k));
    }

    internal static bool IsConflictVpnAdapter(string? name, string? description)
    {
        if (IsTunAdapter(name, description)) return false;
        var combined = $"{name} {description}".ToLowerInvariant();
        return ConflictVpnKeywords.Any(k => combined.Contains(k));
    }

    private static readonly HashSet<string> PassiveHelperExeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "GeminiAppLauncher.exe",
        "GeminiCrashpadHandler.exe",
        "elevate.exe",
        "agy-desktop-helper.exe",
        "RuntimeBroker.exe",
        "createdump.exe"
    };

    public static LocalProxyStatus DetectProxyStatus()
    {
        var (proxyUri, proxyLabel) = NetworkProbe.ReadWindowsSystemProxy();
        bool sysProxyOn = proxyUri != null;

        bool tunOn = false;
        string? tunName = null;
        var conflictVpns = new List<string>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                if (!tunOn && IsTunAdapter(nic.Name, nic.Description))
                {
                    tunOn = true;
                    tunName = nic.Name;
                }
                else if (IsConflictVpnAdapter(nic.Name, nic.Description))
                {
                    var label = string.IsNullOrWhiteSpace(nic.Description) ? nic.Name : nic.Description.Trim();
                    if (!conflictVpns.Contains(label, StringComparer.OrdinalIgnoreCase))
                        conflictVpns.Add(label);
                }
            }
        }
        catch
        {
            // Ignore adapter enumeration errors
        }

        return new LocalProxyStatus(sysProxyOn, sysProxyOn ? proxyLabel : null, tunOn, tunName, conflictVpns.ToArray());
    }

    /// <summary>
    /// Returns the list of currently running protected app names (excluding passive boot helpers).
    /// Matches both executable paths and MSIX PackageFamilyName tokens (covering child WebView2 processes).
    /// </summary>
    public static List<string> FindRunningActiveProtectedApps(IEnumerable<string> targets)
    {
        var protectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var protectedPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in targets)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            if (MsixPackageHelper.TryParseTargetToken(raw, out var pfn))
                protectedPackages.Add(pfn);
            else if (!PassiveHelperExeNames.Contains(Path.GetFileName(raw)))
                protectedPaths.Add(raw);
        }

        if (protectedPaths.Count == 0 && protectedPackages.Count == 0)
            return [];

        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var path = TryGetProcessPath((uint)proc.Id);
                if (path != null && protectedPaths.Contains(path))
                {
                    running.Add(Path.GetFileName(path));
                }
                else if (protectedPackages.Count > 0)
                {
                    var pfn = MsixPackageHelper.TryGetProcessPackageFamilyName((uint)proc.Id);
                    if (pfn != null && protectedPackages.Contains(pfn))
                    {
                        var exeName = path != null ? Path.GetFileName(path) : proc.ProcessName;
                        if (!PassiveHelperExeNames.Contains(exeName))
                            running.Add($"{exeName} ({pfn.Split('_')[0]})");
                    }
                }
            }
            catch
            {
                // Skip inaccessible processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        return running.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
    }

    // Never escalate a close request into a forced exit. The other app owns its save prompt.
    public static void RequestClose(IEnumerable<string> paths)
    {
        var protectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var protectedPackages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in paths)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            if (MsixPackageHelper.TryParseTargetToken(raw, out var pfn))
                protectedPackages.Add(pfn);
            else
                protectedPaths.Add(raw);
        }

        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    if (proc.HasExited || proc.MainWindowHandle == IntPtr.Zero) continue;
                    var path = TryGetProcessPath((uint)proc.Id);
                    bool matched = (path != null && protectedPaths.Contains(path) &&
                                    !PassiveHelperExeNames.Contains(Path.GetFileName(path))) ||
                                   (protectedPackages.Count > 0 &&
                                    MsixPackageHelper.TryGetProcessPackageFamilyName((uint)proc.Id) is { } pfn &&
                                    protectedPackages.Contains(pfn));
                    if (matched)
                        proc.CloseMainWindow();
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
        }
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private static string? TryGetProcessPath(uint pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
            return null;

        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            if (QueryFullProcessImageNameW(hProc, 0, sb, ref size))
                return Path.GetFullPath(sb.ToString());
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
