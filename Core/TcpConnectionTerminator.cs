using System.Runtime.InteropServices;
using System.Text;

namespace IPGuardBreaker.Core;

/// <summary>
/// Immediately terminates existing IPv4 TCP connections owned by protected executables
/// using iphlpapi!SetTcpEntry (MIB_TCP_STATE_DELETE_TCB) without killing the app process.
/// </summary>
public static class TcpConnectionTerminator
{
    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const uint MIB_TCP_STATE_LISTEN = 2;
    private const uint MIB_TCP_STATE_DELETE_TCB = 12;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    public static string CloseSummary(IEnumerable<string> exePaths)
    {
        var targetSet = new HashSet<string>(
            exePaths.Where(p => !string.IsNullOrWhiteSpace(p)).Select(Path.GetFullPath),
            StringComparer.OrdinalIgnoreCase);

        if (targetSet.Count == 0) return "无可核验程序";

        int bufferSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufferSize <= 0)
            return "读取 IPv4 TCP 表失败";

        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        var pidPathCache = new Dictionary<uint, string?>();
        int closedCount = 0, failedCount = 0;

        try
        {
            uint ret = GetExtendedTcpTable(buffer, ref bufferSize, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 0)
                return "读取 IPv4 TCP 表失败";

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                if (row.dwState == MIB_TCP_STATE_LISTEN || row.dwOwningPid == 0)
                    continue;

                if (!pidPathCache.TryGetValue(row.dwOwningPid, out var procPath))
                {
                    procPath = TryGetProcessPath(row.dwOwningPid);
                    pidPathCache[row.dwOwningPid] = procPath;
                }

                if (procPath != null && targetSet.Contains(procPath))
                {
                    var killRow = new MIB_TCPROW
                    {
                        dwState = MIB_TCP_STATE_DELETE_TCB,
                        dwLocalAddr = row.dwLocalAddr,
                        dwLocalPort = row.dwLocalPort,
                        dwRemoteAddr = row.dwRemoteAddr,
                        dwRemotePort = row.dwRemotePort
                    };
                    if (SetTcpEntry(ref killRow) == 0)
                    {
                        closedCount++;
                    }
                    else failedCount++;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return $"主动关闭 IPv4 TCP {closedCount} 条，失败 {failedCount} 条。已有 IPv6 和 UDP 连接未核验";
    }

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
            {
                return Path.GetFullPath(sb.ToString());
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

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint SetTcpEntry(ref MIB_TCPROW pTcpRow);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
