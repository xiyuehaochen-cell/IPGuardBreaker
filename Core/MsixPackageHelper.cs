using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace IPGuardBreaker.Core;

/// <summary>
/// Resolves Microsoft Store / MSIX packaged applications by stable PackageFamilyName
/// (surviving automatic Store version upgrades) and maps process tokens via WIN://SYSAPPID
/// so child WebView2 (msedgewebview2.exe) processes belonging to a packaged app are covered
/// without affecting other WebView2 apps such as Clash Verge.
/// </summary>
public static partial class MsixPackageHelper
{
    public const string TargetPrefix = "msix:";

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SDDL_REVISION_1 = 1;
    private const uint OWNER_SECURITY_INFORMATION = 0x00000001;
    private const uint GROUP_SECURITY_INFORMATION = 0x00000002;
    private const uint DACL_SECURITY_INFORMATION = 0x00000004;
    private const int ERROR_SUCCESS = 0;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    private static readonly string[] SystemPackagePrefixes =
    [
        "Microsoft.Windows.",
        "MicrosoftWindows.",
        "Windows.",
        "Microsoft.UI.",
        "Microsoft.VCLibs.",
        "Microsoft.NET.",
        "Microsoft.DesktopAppInstaller",
        "Microsoft.Services.Store",
        "Microsoft.StorePurchaseApp",
        "Microsoft.SecHealthUI",
        "Microsoft.Xbox",
        "Microsoft.GamingApp",
        "Microsoft.Edge",
        "Microsoft.WebMediaExtensions",
        "Microsoft.HEIFImageExtension",
        "Microsoft.VP9VideoExtensions",
        "Microsoft.WebpImageExtension",
        "Microsoft.AV1VideoExtension",
        "Microsoft.ScreenSketch",
        "Microsoft.Paint",
        "Microsoft.WindowsNotepad",
        "Microsoft.WindowsTerminal",
        "Microsoft.WindowsCalculator",
        "Microsoft.WindowsStore",
        "Microsoft.Photos",
        "Microsoft.YourPhone",
        "Microsoft.Bing",
        "Microsoft.Todos",
        "Microsoft.OutlookForWindows",
        "Microsoft.MicrosoftOfficeHub",
        "Microsoft.Copilot",
        "Microsoft.WidgetsPlatformRuntime",
        "MicrosoftCorporationII.",
        "Microsoft.PowerShell",
        "NVIDIACorp.",
        "RealtekSemiconductorCorp.",
        "IntelCorporation.",
        "AdvancedMicroDevicesInc.",
        "SenaryTechnologyLimited."
    ];

    internal static Func<string, string[]>? TestInstallLocationsOverride { get; set; }

    [GeneratedRegex(@"^[A-Za-z0-9.-]{1,80}_[A-Za-z0-9]{5,20}$", RegexOptions.CultureInvariant)]
    private static partial Regex PackageFamilyNameRegex();

    public static bool IsValidPackageFamilyName(string? pfn) =>
        !string.IsNullOrWhiteSpace(pfn) && PackageFamilyNameRegex().IsMatch(pfn.Trim());

    public static string BuildTargetToken(string packageFamilyName)
    {
        var pfn = packageFamilyName.Trim();
        if (!IsValidPackageFamilyName(pfn))
            throw new ArgumentException($"无效的 MSIX 包家族名: {packageFamilyName}", nameof(packageFamilyName));
        return TargetPrefix + pfn;
    }

    public static bool TryParseTargetToken(string? item, out string packageFamilyName)
    {
        packageFamilyName = string.Empty;
        if (string.IsNullOrWhiteSpace(item) || !item.StartsWith(TargetPrefix, StringComparison.OrdinalIgnoreCase))
            return false;
        var candidate = item[TargetPrefix.Length..].Trim();
        if (!IsValidPackageFamilyName(candidate))
            return false;
        packageFamilyName = candidate;
        return true;
    }

    /// <summary>
    /// Builds a Conditional ACE Security Descriptor string matching FWP_ACTRL_MATCH_FILTER (0x1 = CC)
    /// exclusively for tokens carrying WIN://SYSAPPID containing the target PackageFamilyName.
    /// </summary>
    public static string BuildSysAppIdSddl(string packageFamilyName)
    {
        var pfn = packageFamilyName.Trim();
        if (!IsValidPackageFamilyName(pfn))
            throw new ArgumentException($"无效的 MSIX 包家族名: {packageFamilyName}", nameof(packageFamilyName));
        return $"O:SYG:SYD:(XA;;CC;;;WD;(WIN://SYSAPPID Contains \"{pfn}\"))";
    }

    public static byte[] BuildSecurityDescriptorBytes(string packageFamilyName)
    {
        string sddl = BuildSysAppIdSddl(packageFamilyName);
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, out var sdPtr, out var sdSize) ||
            sdPtr == IntPtr.Zero || sdSize == 0)
        {
            int err = Marshal.GetLastWin32Error();
            throw new Win32Exception(err, $"构造 MSIX 安全描述符失败 ({packageFamilyName}, 错误码: {err})");
        }

        try
        {
            var bytes = new byte[sdSize];
            Marshal.Copy(sdPtr, bytes, 0, bytes.Length);
            return bytes;
        }
        finally
        {
            LocalFree(sdPtr);
        }
    }

    public static string NormalizeSecurityDescriptorKey(byte[] sdBytes)
    {
        if (sdBytes == null || sdBytes.Length == 0)
            throw new InvalidDataException("安全描述符为空");

        uint secInfo = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sdBytes, SDDL_REVISION_1, secInfo, out var strPtr, out _) &&
            strPtr != IntPtr.Zero)
        {
            try
            {
                var sddl = Marshal.PtrToStringUni(strPtr);
                if (!string.IsNullOrWhiteSpace(sddl))
                    return "sd:" + sddl.Trim().ToUpperInvariant();
            }
            finally
            {
                LocalFree(strPtr);
            }
        }

        return "sd-raw:" + Convert.ToBase64String(sdBytes);
    }

    public static string[] GetInstallLocations(string packageFamilyName)
    {
        var pfn = packageFamilyName?.Trim() ?? string.Empty;
        if (!IsValidPackageFamilyName(pfn))
            return [];

        if (TestInstallLocationsOverride != null)
            return TestInstallLocationsOverride(pfn);

        if (!OperatingSystem.IsWindows())
            return [];

        try
        {
            uint count = 0, bufferLength = 0;
            int rc = GetPackagesByPackageFamily(pfn, ref count, null, ref bufferLength, null);
            if (rc != ERROR_INSUFFICIENT_BUFFER || count == 0 || bufferLength == 0)
                return [];

            var namePtrs = new IntPtr[count];
            var buffer = new char[bufferLength];
            rc = GetPackagesByPackageFamily(pfn, ref count, namePtrs, ref bufferLength, buffer);
            if (rc != ERROR_SUCCESS || count == 0)
                return [];

            var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < count; i++)
            {
                if (namePtrs[i] == IntPtr.Zero) continue;
                var fullName = Marshal.PtrToStringUni(namePtrs[i]);
                if (string.IsNullOrWhiteSpace(fullName)) continue;

                uint pathLen = 0;
                int prc = GetPackagePathByFullName(fullName, ref pathLen, null);
                if (prc != ERROR_INSUFFICIENT_BUFFER || pathLen == 0) continue;

                var sb = new StringBuilder((int)pathLen);
                if (GetPackagePathByFullName(fullName, ref pathLen, sb) == ERROR_SUCCESS)
                {
                    var dir = sb.ToString().Trim();
                    if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                        paths.Add(Path.GetFullPath(dir));
                }
            }

            return paths.ToArray();
        }
        catch
        {
            return [];
        }
    }

    public static string? TryGetProcessPackageFamilyName(uint pid)
    {
        if (!OperatingSystem.IsWindows() || pid == 0)
            return null;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
            return null;

        try
        {
            uint len = 0;
            int rc = GetPackageFamilyName(hProc, ref len, null);
            if (rc != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > 512)
                return null;

            var sb = new StringBuilder((int)len);
            if (GetPackageFamilyName(hProc, ref len, sb) == ERROR_SUCCESS)
            {
                var pfn = sb.ToString().Trim();
                return IsValidPackageFamilyName(pfn) ? pfn : null;
            }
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

    public static bool HasRunningProcessForPackage(string packageFamilyName)
    {
        if (!OperatingSystem.IsWindows() || !IsValidPackageFamilyName(packageFamilyName))
            return false;

        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                try
                {
                    var pfn = TryGetProcessPackageFamilyName((uint)proc.Id);
                    if (string.Equals(pfn, packageFamilyName, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                catch { }
            }
        }
        return false;
    }

    public static List<(string DisplayName, string PackageFamilyName, string InstallLocation)> DiscoverPackages(bool includeSystem = false)
    {
        var found = new Dictionary<string, (string DisplayName, string InstallLocation)>(StringComparer.OrdinalIgnoreCase);

        // Curated well-known Store / MSIX AI & communication apps
        var known = new (string Name, string Pfn)[]
        {
            ("Meta Muse (商店应用全套)", "Facebook.Muse_8xx8rvfyw5nnt"),
            ("ChatGPT (商店版)", "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"),
            ("Claude (商店版)", "Claude_pzs8sxrjxfjjc"),
            ("WhatsApp (商店版)", "5319275A.WhatsAppDesktop_cv1g1gvanyjgm")
        };

        foreach (var (name, pfn) in known)
        {
            var locs = GetInstallLocations(pfn);
            if (locs.Length > 0)
                found[pfn] = (name, locs[0]);
        }

        // Also discover any currently running non-system MSIX apps
        if (OperatingSystem.IsWindows())
        {
            foreach (var proc in Process.GetProcesses())
            {
                using (proc)
                {
                    try
                    {
                        var pfn = TryGetProcessPackageFamilyName((uint)proc.Id);
                        if (pfn == null || found.ContainsKey(pfn)) continue;
                        if (!includeSystem && SystemPackagePrefixes.Any(pre => pfn.StartsWith(pre, StringComparison.OrdinalIgnoreCase)))
                            continue;
                        var locs = GetInstallLocations(pfn);
                        string shortName = pfn.Split('_')[0];
                        found[pfn] = ($"{shortName} (商店应用)", locs.Length > 0 ? locs[0] : "运行中");
                    }
                    catch { }
                }
            }
        }

        return found
            .OrderBy(kv => kv.Value.DisplayName, StringComparer.OrdinalIgnoreCase)
            .Select(kv => (kv.Value.DisplayName, kv.Key, kv.Value.InstallLocation))
            .ToList();
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackagesByPackageFamily(
        string packageFamilyName,
        ref uint count,
        [Out] IntPtr[]? packageFullNames,
        ref uint bufferLength,
        [Out] char[]? buffer);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackagePathByFullName(
        string packageFullName,
        ref uint pathLength,
        StringBuilder? path);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetPackageFamilyName(
        IntPtr hProcess,
        ref uint packageFamilyNameLength,
        StringBuilder? packageFamilyName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        byte[] securityDescriptor,
        uint requestedStringSDRevision,
        uint securityInformation,
        out IntPtr stringSecurityDescriptor,
        out uint stringSecurityDescriptorLen);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
