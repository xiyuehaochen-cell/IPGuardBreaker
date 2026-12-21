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
    string? TunAdapterName)
{
    public bool IsAnyProxyActive => SystemProxyActive || TunActive;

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
/// 2. Active protected AI processes (ignoring passive background helpers like GeminiAppLauncher)
/// </summary>
public static class ProxyStateDetector
{
    private static readonly string[] TunKeywords =
    [
        "mihomo", "meta tunnel", "clash", "sing-tun", "singbox", "v2ray", "nekobox", "wintun", "flclash"
    ];

    private static readonly HashSet<string> PassiveHelperExeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "GeminiAppLauncher.exe",
        "GeminiCrashpadHandler.exe",
        "elevate.exe",
        "agy-desktop-helper.exe"
    };

    public static LocalProxyStatus DetectProxyStatus()
    {
        var (proxyUri, proxyLabel) = IpMonitorService.ReadWindowsSystemProxy();
        bool sysProxyOn = proxyUri != null;

        bool tunOn = false;
        string? tunName = null;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                var combined = $"{nic.Name} {nic.Description}".ToLowerInvariant();
                if (TunKeywords.Any(k => combined.Contains(k)))
                {
                    tunOn = true;
                    tunName = nic.Name;
                    break;
                }
            }
        }
        catch
        {
            // Ignore adapter enumeration errors
        }

        return new LocalProxyStatus(sysProxyOn, sysProxyOn ? proxyLabel : null, tunOn, tunName);
    }

    /// <summary>
    /// Returns the list of currently running protected app names (excluding passive boot helpers).
    /// </summary>
    public static List<string> FindRunningActiveProtectedApps(IEnumerable<ProtectedTarget> targets)
    {
        var protectedPaths = new HashSet<string>(
            WfpFirewallEngine.ResolveTargetExecutables(targets)
                .Where(p => !PassiveHelperExeNames.Contains(Path.GetFileName(p))),
            StringComparer.OrdinalIgnoreCase);

        if (protectedPaths.Count == 0)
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

    /// <summary>
    /// Gracefully requests close on active protected apps, then terminates any stragglers
    /// so the user can safely turn off Clash without triggering bare-connection trips.
    /// </summary>
    public static int CloseActiveProtectedApps(IEnumerable<ProtectedTarget> targets)
    {
        var protectedPaths = new HashSet<string>(
            WfpFirewallEngine.ResolveTargetExecutables(targets)
                .Where(p => !PassiveHelperExeNames.Contains(Path.GetFileName(p))),
            StringComparer.OrdinalIgnoreCase);

        if (protectedPaths.Count == 0)
            return 0;

        var matchedProcs = new List<Process>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var path = TryGetProcessPath((uint)proc.Id);
                if (path != null && protectedPaths.Contains(path))
                {
                    matchedProcs.Add(proc);
                    continue;
                }
            }
            catch { }
            proc.Dispose();
        }

        // Phase 1: polite CloseMainWindow
        foreach (var p in matchedProcs)
        {
            try
            {
                if (!p.HasExited && p.MainWindowHandle != IntPtr.Zero)
                    p.CloseMainWindow();
            }
            catch { }
        }

        // Wait up to 2.5s for graceful exit
        var deadline = DateTime.UtcNow.AddMilliseconds(2500);
        while (DateTime.UtcNow < deadline && matchedProcs.Any(p => { try { return !p.HasExited; } catch { return false; } }))
        {
            Thread.Sleep(150);
        }

        // Phase 2: force close remaining protected processes
        int closed = 0;
        foreach (var p in matchedProcs)
        {
            try
            {
                if (!p.HasExited)
                {
                    p.Kill(entireProcessTree: false);
                }
                closed++;
            }
            catch { }
            finally
            {
                p.Dispose();
            }
        }

        return closed;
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
