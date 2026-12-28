using System.ComponentModel;
using System.Runtime.InteropServices;
using IPGuardBreaker.Models;

namespace IPGuardBreaker.Core;

// Persistent, app-specific WFP rules. Coverage is assessed by Protection after commit.
internal sealed class WfpFirewallEngine : IRuleStore
{
    public static readonly Guid ProviderKey = new("7E92A4C1-4B3D-4F18-9A6E-5C218D0F3B41");
    public static readonly Guid SubLayerKey = new("8F03B5D2-5C4E-4A29-8B7F-6D329E104C52");

    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    private static readonly Guid FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
    private static readonly Guid FWPM_CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid FWPM_CONDITION_ALE_USER_ID = new("af043a0a-b34d-4f86-979c-c90371af6e66");

    private const uint RPC_C_AUTHN_WINNT = 10;
    private const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001;
    private const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001;
    private const uint FWPM_FILTER_FLAG_PERSISTENT = 0x00000001;

    private const uint FWP_UINT8 = 1;
    private const uint FWP_BYTE_BLOB_TYPE = 12;
    private const uint FWP_SECURITY_DESCRIPTOR_TYPE = 14;
    private const uint FWP_MATCH_EQUAL = 0;
    private const uint FWP_ACTION_BLOCK = 0x00001001; // FWP_ACTION_FLAG_TERMINATING | 0x0001

    private const uint ERROR_SUCCESS = 0;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;

    private const uint FWPM_FILTER_FLAG_DISABLED = 0x20;

    private static byte[] BlobBytes(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) throw new InvalidDataException("应用标识为空");
        var blob = Marshal.PtrToStructure<FWP_BYTE_BLOB>(ptr);
        if (blob.data == IntPtr.Zero || blob.size is 0 or > 131072)
            throw new InvalidDataException("应用标识长度无效");
        var bytes = new byte[blob.size];
        Marshal.Copy(blob.data, bytes, 0, bytes.Length);
        return bytes;
    }

    private static string BlobKey(IntPtr ptr) => Convert.ToBase64String(BlobBytes(ptr));

    public string Resolve(string path)
    {
        if (MsixPackageHelper.TryParseTargetToken(path, out var pfn))
        {
            var sdBytes = MsixPackageHelper.BuildSecurityDescriptorBytes(pfn);
            return MsixPackageHelper.NormalizeSecurityDescriptorKey(sdBytes);
        }
        CheckStatus(FwpmGetAppIdFromFileName0(path, out var ptr), "读取应用标识");
        try { return "app:" + BlobKey(ptr); }
        finally { if (ptr != IntPtr.Zero) FwpmFreeMemory0(ref ptr); }
    }

    public RuleState Read()
    {
        IntPtr engine = OpenEngine();
        try { return ReadRules(engine); }
        finally { FwpmEngineClose0(engine); }
    }

    public void AddMissing(IReadOnlyDictionary<string, string> paths, string reason)
    {
        if (paths.Count == 0) return;

        var appEntries = new List<(string Target, string Expected)>();
        var pkgEntries = new List<(string Target, string Pfn, string Expected)>();
        foreach (var (target, expected) in paths)
        {
            if (MsixPackageHelper.TryParseTargetToken(target, out var pfn))
                pkgEntries.Add((target, pfn, expected));
            else
                appEntries.Add((target, expected));
        }

        IntPtr engine = OpenEngine();
        try
        {
            // Commit standard executable ALE_APP_ID rules in Transaction 1 so any MSIX token rule issue
            // can never roll back core executable protection.
            if (appEntries.Count > 0)
            {
                bool inTx = false;
                try
                {
                    CheckStatus(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
                    inTx = true;
                    EnsureProviderAndSubLayer(engine);
                    var state = ReadRules(engine);
                    var processed = new HashSet<string>();
                    foreach (var (exe, expected) in appEntries)
                    {
                        if (!processed.Add(expected)) continue;
                        var flags = state.For(expected);
                        if (flags == Families.All) continue;
                        // Never delete old coverage to rebuild. Preserve it even if this transaction fails.
                        CheckStatus(FwpmGetAppIdFromFileName0(exe, out var appId), "复核应用标识");
                        try
                        {
                            if ("app:" + BlobKey(appId) != expected) throw new IOException($"程序路径发生变化 · {exe}");
                            AddMissingLayerFilters(engine, flags, FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, appId, Path.GetFileName(exe), reason);
                        }
                        finally { if (appId != IntPtr.Zero) FwpmFreeMemory0(ref appId); }
                    }
                    CheckStatus(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0");
                    inTx = false;
                }
                finally
                {
                    if (inTx) FwpmTransactionAbort0(engine);
                }
            }

            // Commit MSIX package token rules (WIN://SYSAPPID via ALE_USER_ID Conditional ACE) in Transaction 2
            // to block child WebView2 (msedgewebview2.exe) processes belonging to the package without touching Clash UI.
            if (pkgEntries.Count > 0)
            {
                bool inTx = false;
                try
                {
                    CheckStatus(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0(MSIX)");
                    inTx = true;
                    EnsureProviderAndSubLayer(engine);
                    var state = ReadRules(engine);
                    var processed = new HashSet<string>();
                    foreach (var (_, pfn, expected) in pkgEntries)
                    {
                        if (!processed.Add(expected)) continue;
                        var flags = state.For(expected);
                        if (flags == Families.All) continue;
                        byte[] sdBytes = MsixPackageHelper.BuildSecurityDescriptorBytes(pfn);
                        if (MsixPackageHelper.NormalizeSecurityDescriptorKey(sdBytes) != expected)
                            throw new IOException($"MSIX 令牌标识不一致 · {pfn}");
                        IntPtr sdDataPtr = Marshal.AllocHGlobal(sdBytes.Length);
                        IntPtr sdBlobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWP_BYTE_BLOB>());
                        try
                        {
                            Marshal.Copy(sdBytes, 0, sdDataPtr, sdBytes.Length);
                            Marshal.StructureToPtr(new FWP_BYTE_BLOB { size = (uint)sdBytes.Length, data = sdDataPtr }, sdBlobPtr, false);
                            AddMissingLayerFilters(engine, flags, FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, sdBlobPtr, $"MSIX:{pfn}", reason);
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(sdBlobPtr);
                            Marshal.FreeHGlobal(sdDataPtr);
                        }
                    }
                    CheckStatus(FwpmTransactionCommit0(engine), "FwpmTransactionCommit0(MSIX)");
                    inTx = false;
                }
                finally
                {
                    if (inTx) FwpmTransactionAbort0(engine);
                }
            }
        }
        finally
        {
            FwpmEngineClose0(engine);
        }
    }

    private static void AddMissingLayerFilters(
        IntPtr engine,
        Families flags,
        Guid conditionKey,
        uint conditionType,
        IntPtr blobPtr,
        string displayTarget,
        string reason)
    {
        if (!flags.HasFlag(Families.V4))
            AddBlockFilter(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V4, conditionKey, conditionType, blobPtr, displayTarget, reason, "IPv4-Out");
        if (!flags.HasFlag(Families.V6))
            AddBlockFilter(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V6, conditionKey, conditionType, blobPtr, displayTarget, reason, "IPv6-Out");
        if (!flags.HasFlag(Families.RecvV4))
            AddBlockFilter(engine, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, conditionKey, conditionType, blobPtr, displayTarget, reason, "IPv4-In");
        if (!flags.HasFlag(Families.RecvV6))
            AddBlockFilter(engine, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, conditionKey, conditionType, blobPtr, displayTarget, reason, "IPv6-In");
    }

    /// <summary>
    /// Non-destructive probe verifying whether the local Windows BFE accepts and round-trips
    /// a WIN://SYSAPPID Conditional ACE filter inside an aborted transaction (zero persistent side effects).
    /// </summary>
    internal static (bool Supported, string Detail) ProbeMsixTokenRuleSupport(string packageFamilyName)
    {
        string expected = MsixPackageHelper.NormalizeSecurityDescriptorKey(
            MsixPackageHelper.BuildSecurityDescriptorBytes(packageFamilyName));
        byte[] sdBytes = MsixPackageHelper.BuildSecurityDescriptorBytes(packageFamilyName);

        IntPtr engine = OpenEngine();
        bool inTx = false;
        try
        {
            CheckStatus(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin0");
            inTx = true;
            EnsureProviderAndSubLayer(engine);
            IntPtr sdDataPtr = Marshal.AllocHGlobal(sdBytes.Length);
            IntPtr sdBlobPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWP_BYTE_BLOB>());
            try
            {
                Marshal.Copy(sdBytes, 0, sdDataPtr, sdBytes.Length);
                Marshal.StructureToPtr(new FWP_BYTE_BLOB { size = (uint)sdBytes.Length, data = sdDataPtr }, sdBlobPtr, false);
                AddMissingLayerFilters(engine, Families.None, FWPM_CONDITION_ALE_USER_ID, FWP_SECURITY_DESCRIPTOR_TYPE, sdBlobPtr, $"MSIX:{packageFamilyName}", "self-test");
            }
            finally
            {
                Marshal.FreeHGlobal(sdBlobPtr);
                Marshal.FreeHGlobal(sdDataPtr);
            }

            var readBack = ReadRules(engine);
            bool matched = readBack.For(expected) == Families.All;
            return matched
                ? (true, $"BFE 接受并回读验证 4 层 WIN://SYSAPPID 规则 ({packageFamilyName})")
                : (false, $"BFE 写入后回读状态为 {readBack.For(expected)} (期望 All)");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
        finally
        {
            if (inTx) FwpmTransactionAbort0(engine);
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

            var ids = ReadRules(engine).Rules.Select(r => r.Id);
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

    internal static bool LayoutOk => IntPtr.Size == 8 && Marshal.SizeOf<FWPM_FILTER0>() == 200 &&
        Marshal.SizeOf<FWPM_FILTER_CONDITION0>() == 40 &&
        Marshal.OffsetOf<FWPM_FILTER0>(nameof(FWPM_FILTER0.filterId)).ToInt32() == 176;

    private static IntPtr OpenEngine()
    {
        if (!LayoutOk) throw new PlatformNotSupportedException("仅支持 Windows x64 结构布局");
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
        Guid conditionKey,
        uint conditionType,
        IntPtr blobPtr,
        string displayTarget,
        string reason,
        string protoLabel)
    {
        IntPtr fName = Marshal.StringToHGlobalUni($"IPGuardBreaker Block [{protoLabel}] {displayTarget}");
        IntPtr fDesc = Marshal.StringToHGlobalUni($"IPGuardBreaker · {displayTarget} · {protoLabel}");
        IntPtr providerKeyPtr = Marshal.AllocHGlobal(Marshal.SizeOf<Guid>());
        IntPtr conditionPtr = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_FILTER_CONDITION0>());

        try
        {
            Marshal.StructureToPtr(ProviderKey, providerKeyPtr, false);

            var cond = new FWPM_FILTER_CONDITION0
            {
                fieldKey = conditionKey,
                matchType = FWP_MATCH_EQUAL,
                conditionValue = new FWP_VALUE0
                {
                    type = conditionType,
                    value = blobPtr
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
            CheckStatus(status, $"FwpmFilterAdd0({displayTarget}, {protoLabel})");
        }
        finally
        {
            Marshal.FreeHGlobal(fName);
            Marshal.FreeHGlobal(fDesc);
            Marshal.FreeHGlobal(providerKeyPtr);
            Marshal.FreeHGlobal(conditionPtr);
        }
    }

    private static RuleState ReadRules(IntPtr engine)
    {
        var rules = new List<Rule>();
        CheckStatus(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out var enumHandle), "FwpmFilterCreateEnumHandle0");

        try
        {
            while (true)
            {
                IntPtr entriesPtr = IntPtr.Zero;
                var status = FwpmFilterEnum0(engine, enumHandle, 256, out entriesPtr, out var count);
                CheckStatus(status, "FwpmFilterEnum0");

                if (entriesPtr == IntPtr.Zero) break;

                try
                {
                    if (count == 0) break;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr filterPtr = Marshal.ReadIntPtr(entriesPtr, i * IntPtr.Size);
                        if (filterPtr == IntPtr.Zero)
                            continue;

                        var filter = Marshal.PtrToStructure<FWPM_FILTER0>(filterPtr);
                        if (filter.providerKey == IntPtr.Zero ||
                            Marshal.PtrToStructure<Guid>(filter.providerKey) != ProviderKey ||
                            filter.subLayerKey != SubLayerKey) continue;
                        var family = filter.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V4 ? Families.V4 :
                            filter.layerKey == FWPM_LAYER_ALE_AUTH_CONNECT_V6 ? Families.V6 :
                            filter.layerKey == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 ? Families.RecvV4 :
                            filter.layerKey == FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 ? Families.RecvV6 : Families.None;
                        string key = "";
                        if (family != Families.None && (filter.flags & FWPM_FILTER_FLAG_DISABLED) == 0 &&
                            (filter.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0 &&
                            filter.action.type == FWP_ACTION_BLOCK && filter.numFilterConditions == 1 &&
                            filter.filterCondition != IntPtr.Zero)
                        {
                            var c = Marshal.PtrToStructure<FWPM_FILTER_CONDITION0>(filter.filterCondition);
                            if (c.fieldKey == FWPM_CONDITION_ALE_APP_ID && c.matchType == FWP_MATCH_EQUAL &&
                                c.conditionValue.type == FWP_BYTE_BLOB_TYPE)
                                key = "app:" + BlobKey(c.conditionValue.value);
                            else if (c.fieldKey == FWPM_CONDITION_ALE_USER_ID && c.matchType == FWP_MATCH_EQUAL &&
                                c.conditionValue.type == FWP_SECURITY_DESCRIPTOR_TYPE)
                                key = MsixPackageHelper.NormalizeSecurityDescriptorKey(BlobBytes(c.conditionValue.value));
                        }
                        rules.Add(new Rule(filter.filterId, key, key.Length == 0 ? Families.None : family));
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

        return new RuleState(rules);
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
