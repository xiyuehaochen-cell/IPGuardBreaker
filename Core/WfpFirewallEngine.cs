using System.ComponentModel;
using System.Runtime.InteropServices;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

public sealed record BlockResult(int ExecutablesMatched, int FiltersAdded, List<string> Warnings);

/// <summary>
/// Windows Filtering Platform (WFP) native blocker.
/// Unlike Windows Defender Firewall, WFP custom sublayer BLOCK filters on
/// ALE_AUTH_CONNECT_V4/V6 block BOTH direct/TUN traffic AND loopback (127.0.0.1) proxy traffic.
/// Filters are persisted in BFE so they survive app exit and OS reboot until manually cleared.
/// </summary>
public sealed class WfpFirewallEngine
{
    public static readonly Guid ProviderKey = new("7E92A4C1-4B3D-4F18-9A6E-5C218D0F3B41");
    public static readonly Guid SubLayerKey = new("8F03B5D2-5C4E-4A29-8B7F-6D329E104C52");

    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    private const uint RPC_C_AUTHN_WINNT = 10;
    private const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001;
    private const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;
    private const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;

    private const uint FWP_UINT8 = 1;
    private const uint FWP_BYTE_BLOB_TYPE = 12;
    private const uint FWP_MATCH_EQUAL = 0;
    private const uint FWP_ACTION_BLOCK = 0x00001001; // FWP_ACTION_FLAG_TERMINATING | 0x0001

    private const uint ERROR_SUCCESS = 0;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;

    public static List<string> ResolveTargetExecutables(IEnumerable<ProtectedTarget> targets)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var target in targets)
        {
            if (!target.Enabled || string.IsNullOrWhiteSpace(target.Path))
                continue;

            var cleanPath = Environment.ExpandEnvironmentVariables(target.Path.Trim());
            if (target.IsDirectory)
            {
                if (!Directory.Exists(cleanPath))
                    continue;

                try
                {
                    foreach (var exe in Directory.EnumerateFiles(cleanPath, "*.exe", SearchOption.AllDirectories))
                    {
                        var fileName = Path.GetFileName(exe);
                        if (fileName.StartsWith("Uninstall", StringComparison.OrdinalIgnoreCase) ||
                            fileName.Equals("unins000.exe", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        result.Add(Path.GetFullPath(exe));
                    }
                }
                catch
                {
                    // Skip unreadable directories
                }
            }
            else if (File.Exists(cleanPath))
            {
                result.Add(Path.GetFullPath(cleanPath));
            }
        }

        return result.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public int GetActiveBlockedFilterCount()
    {
        IntPtr engine = OpenEngine();
        try
        {
            return EnumerateOwnFilterIds(engine).Count;
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    public BlockResult BlockExecutables(IEnumerable<string> exePaths, string reason)
    {
        var uniquePaths = exePaths
            .Where(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p))
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var warnings = new List<string>();
        IntPtr engine = OpenEngine();
        bool inTransaction = false;

        try
        {
            CheckStatus(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            inTransaction = true;

            EnsureProviderAndSubLayer(engine);

            // Clean any stale filters from previous trips before re-adding fresh set
            foreach (var oldId in EnumerateOwnFilterIds(engine))
            {
                var delStatus = FwpmFilterDeleteById0(engine, oldId);
                if (delStatus != ERROR_SUCCESS && delStatus != FWP_E_FILTER_NOT_FOUND)
                {
                    warnings.Add($"删除旧规则 {oldId} 失败: 0x{delStatus:X8}");
                }
            }

            int filtersAdded = 0;
            foreach (var exe in uniquePaths)
            {
                IntPtr appIdPtr = IntPtr.Zero;
                var appIdStatus = FwpmGetAppIdFromFileName0(exe, out appIdPtr);
                if (appIdStatus != ERROR_SUCCESS || appIdPtr == IntPtr.Zero)
                {
                    warnings.Add($"解析路径失败 ({Path.GetFileName(exe)}): 0x{appIdStatus:X8}");
                    continue;
                }

                try
                {
                    AddBlockFilter(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, appIdPtr, exe, reason, "IPv4");
                    filtersAdded++;
                    AddBlockFilter(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V6, appIdPtr, exe, reason, "IPv6");
                    filtersAdded++;
                }
                finally
                {
                    FwpmFreeMemory0(ref appIdPtr);
                }
            }

            CheckStatus(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            inTransaction = false;

            return new BlockResult(uniquePaths.Count, filtersAdded, warnings);
        }
        catch
        {
            if (inTransaction)
            {
                FwpmTransactionAbort0(engine);
            }
            throw;
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    public int UnblockAll()
    {
        IntPtr engine = OpenEngine();
        bool inTransaction = false;

        try
        {
            CheckStatus(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            inTransaction = true;

            var ids = EnumerateOwnFilterIds(engine);
            int removed = 0;
            foreach (var id in ids)
            {
                var status = FwpmFilterDeleteById0(engine, id);
                if (status == ERROR_SUCCESS)
                    removed++;
                else if (status != FWP_E_FILTER_NOT_FOUND)
                    CheckStatus(status, $"FwpmFilterDeleteById0({id})");
            }

            CheckStatus(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
            inTransaction = false;
            return removed;
        }
        catch
        {
            if (inTransaction)
            {
                FwpmTransactionAbort0(engine);
            }
            throw;
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    /// <summary>
    /// Diagnostic helper to validate P/Invoke struct layout and AppId resolution without admin rights.
    /// </summary>
    public static (int FilterStructSize, bool AppIdResolved) SelfTestStructLayout(string sampleExePath)
    {
        int size = Marshal.SizeOf<FWPM_FILTER0>();
        bool resolved = false;
        if (File.Exists(sampleExePath))
        {
            var st = FwpmGetAppIdFromFileName0(sampleExePath, out var ptr);
            if (st == ERROR_SUCCESS && ptr != IntPtr.Zero)
            {
                resolved = true;
                FwpmFreeMemory0(ref ptr);
            }
        }
        return (size, resolved);
    }

    private static IntPtr OpenEngine()
    {
        var status = FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out var engine);
        CheckStatus(status, "FwpmEngineOpen0 (请以管理员身份运行)");
        return engine;
    }

    private static void EnsureProviderAndSubLayer(IntPtr engine)
    {
        IntPtr pName = Marshal.StringToHGlobalUni("IPGuardBreaker Provider");
        IntPtr pDesc = Marshal.StringToHGlobalUni("IP跳变网络熔断卫士 WFP 提供程序");
        IntPtr sName = Marshal.StringToHGlobalUni("IPGuardBreaker SubLayer");
        IntPtr sDesc = Marshal.StringToHGlobalUni("IP跳变熔断拦截子层（同时拦截直连/TUN与本地代理回环）");
        IntPtr providerKeyPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());

        try
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = ProviderKey,
                displayData = new FWPM_DISPLAY_DATA0 { name = pName, description = pDesc },
                flags = FWPM_PROVIDER_FLAG_PERSISTENT
            };
            var pStatus = FwpmProviderAdd0(engine, ref provider, IntPtr.Zero);
            if (pStatus != ERROR_SUCCESS && pStatus != FWP_E_ALREADY_EXISTS)
                CheckStatus(pStatus, "FwpmProviderAdd0");

            Marshal.StructureToPtr(ProviderKey, providerKeyPtr, false);
            var subLayer = new FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                displayData = new FWPM_DISPLAY_DATA0 { name = sName, description = sDesc },
                flags = FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey = providerKeyPtr,
                weight = 0xFFFF
            };
            var sStatus = FwpmSubLayerAdd0(engine, ref subLayer, IntPtr.Zero);
            if (sStatus != ERROR_SUCCESS && sStatus != FWP_E_ALREADY_EXISTS)
                CheckStatus(sStatus, "FwpmSubLayerAdd0");
        }
        finally
        {
            Marshal.FreeHGlobal(pName);
            Marshal.FreeHGlobal(pDesc);
            Marshal.FreeHGlobal(sName);
            Marshal.FreeHGlobal(sDesc);
            Marshal.FreeHGlobal(providerKeyPtr);
        }
    }

    private static void AddBlockFilter(
        IntPtr engine,
        Guid layerKey,
        IntPtr appIdBlobPtr,
        string exePath,
        string reason,
        string protoLabel)
    {
        IntPtr fName = Marshal.StringToHGlobalUni($"IPGuardBreaker Block [{protoLabel}] {Path.GetFileName(exePath)}");
        IntPtr fDesc = Marshal.StringToHGlobalUni($"熔断拦截: {exePath} | 原因: {reason}");
        IntPtr providerKeyPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
        IntPtr conditionPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_CONDITION0>());

        try
        {
            Marshal.StructureToPtr(ProviderKey, providerKeyPtr, false);

            var cond = new FWPM_FILTER_CONDITION0
            {
                fieldKey = FWPM_CONDITION_ALE_APP_ID,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_VALUE0
                {
                    type = FWP_BYTE_BLOB_TYPE,
                    value = appIdBlobPtr
                }
            };
            Marshal.StructureToPtr(cond, conditionPtr, false);

            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayData = new FWPM_DISPLAY_DATA0 { name = fName, description = fDesc },
                flags = FWPM_FILTER_FLAG_PERSISTENT,
                providerKey = providerKeyPtr,
                layerKey = layerKey,
                subLayerKey = SubLayerKey,
                weight = new FWP_VALUE0 { type = FWP_UINT8, value = (IntPtr)15 },
                numFilterConditions = 1,
                filterCondition = conditionPtr,
                action = new FWPM_ACTION0 { type = FWP_ACTION_BLOCK }
            };

            var status = FwpmFilterAdd0(engine, ref filter, IntPtr.Zero, out _);
            CheckStatus(status, $"FwpmFilterAdd0({Path.GetFileName(exePath)}, {protoLabel})");
        }
        finally
        {
            Marshal.FreeHGlobal(fName);
            Marshal.FreeHGlobal(fDesc);
            Marshal.FreeHGlobal(providerKeyPtr);
            Marshal.FreeHGlobal(conditionPtr);
        }
    }

    private static List<ulong> EnumerateOwnFilterIds(IntPtr engine)
    {
        var ids = new List<ulong>();
        CheckStatus(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out var enumHandle), "FwpmFilterCreateEnumHandle0");

        try
        {
            while (true)
            {
                IntPtr entriesPtr = IntPtr.Zero;
                var status = FwpmFilterEnum0(engine, enumHandle, 256, out entriesPtr, out var count);
                CheckStatus(status, "FwpmFilterEnum0");

                if (count == 0 || entriesPtr == IntPtr.Zero)
                    break;

                try
                {
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr filterPtr = Marshal.ReadIntPtr(entriesPtr, i * IntPtr.Size);
                        if (filterPtr == IntPtr.Zero)
                            continue;

                        // Offset 40 = providerKey pointer on x64 FWPM_FILTER0
                        IntPtr provPtr = Marshal.ReadIntPtr(filterPtr, 40);
                        if (provPtr != IntPtr.Zero)
                        {
                            Guid provGuid = Marshal.PtrToStructure<Guid>(provPtr);
                            if (provGuid == ProviderKey)
                            {
                                // Offset 176 = filterId (UINT64) on x64 FWPM_FILTER0
                                ulong filterId = unchecked((ulong)Marshal.ReadInt64(filterPtr, 176));
                                ids.Add(filterId);
                            }
                        }
                    }
                }
                finally
                {
                    FwpmFreeMemory0(ref entriesPtr);
                }
            }
        }
        finally
        {
            FwpmFilterDestroyEnumHandle0(engine, enumHandle);
        }

        return ids;
    }

    private static void CheckStatus(uint status, string operation)
    {
        if (status != ERROR_SUCCESS)
        {
            throw new Win32Exception(unchecked((int)status), $"{operation} 失败 (错误码: 0x{status:X8})");
        }
    }

    #region Native WFP Structs (x64)

    [StructLayout(LayoutKind.Sequential)]
    private struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Explicit, Size = 16)]
    private struct FWP_VALUE0
    {
        [FieldOffset(0)] public uint type;
        [FieldOffset(8)] public IntPtr value;
    }

    [StructLayout(LayoutKind.Explicit, Size = 40)]
    private struct FWPM_FILTER_CONDITION0
    {
        [FieldOffset(0)] public Guid fieldKey;
        [FieldOffset(16)] public uint matchType;
        [FieldOffset(24)] public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Explicit, Size = 20)]
    private struct FWPM_ACTION0
    {
        [FieldOffset(0)] public uint type;
        [FieldOffset(4)] public Guid filterType;
    }

    [StructLayout(LayoutKind.Explicit, Size = 200)]
    private struct FWPM_FILTER0
    {
        [FieldOffset(0)] public Guid filterKey;
        [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
        [FieldOffset(32)] public uint flags;
        [FieldOffset(40)] public IntPtr providerKey;
        [FieldOffset(48)] public FWP_BYTE_BLOB providerData;
        [FieldOffset(64)] public Guid layerKey;
        [FieldOffset(80)] public Guid subLayerKey;
        [FieldOffset(96)] public FWP_VALUE0 weight;
        [FieldOffset(112)] public uint numFilterConditions;
        [FieldOffset(120)] public IntPtr filterCondition;
        [FieldOffset(128)] public FWPM_ACTION0 action;
        [FieldOffset(152)] public ulong rawContext;
        [FieldOffset(168)] public IntPtr reserved;
        [FieldOffset(176)] public ulong filterId;
        [FieldOffset(184)] public FWP_VALUE0 effectiveWeight;
    }

    #endregion

    #region Native WFP P/Invoke

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmEngineOpen0(
        string? serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmProviderAdd0(
        IntPtr engineHandle,
        ref FWPM_PROVIDER0 provider,
        IntPtr sd);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        ref FWPM_SUBLAYER0 subLayer,
        IntPtr sd);

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)]
    private static extern uint FwpmGetAppIdFromFileName0(
        string fileName,
        out IntPtr appId);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        ref FWPM_FILTER0 filter,
        IntPtr sd,
        out ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterCreateEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumTemplate,
        out IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterEnum0(
        IntPtr engineHandle,
        IntPtr enumHandle,
        uint numEntriesRequested,
        out IntPtr entries,
        out uint numEntriesReturned);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDestroyEnumHandle0(
        IntPtr engineHandle,
        IntPtr enumHandle);

    [DllImport("fwpuclnt.dll")]
    private static extern uint FwpmFilterDeleteById0(
        IntPtr engineHandle,
        ulong id);

    [DllImport("fwpuclnt.dll")]
    private static extern void FwpmFreeMemory0(ref IntPtr p);

    #endregion
}
