using System.Security.Principal;
using IPGuardBreaker.Core;
using IPGuardBreaker.Models;
using IPGuardBreaker.UI;

namespace IPGuardBreaker;

internal static class Program
{
    private const string MutexName = @"Local\IPGuardBreaker_SingleInstance_Mutex_v1";

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Any(a => a.Equals("--self-test", StringComparison.OrdinalIgnoreCase)))
        {
            return RunSelfTest();
        }

        using var mutex = new Mutex(true, MutexName, out bool createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                "IPGuardBreaker 已在运行中，请查看右下角系统托盘图标。",
                "IPGuardBreaker",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return 0;
        }

        if (!IsAdministrator())
        {
            MessageBox.Show(
                "IPGuardBreaker 需要管理员权限才能操作 Windows 底层 WFP 网络过滤规则。\n请右键选择“以管理员身份运行”。",
                "需要管理员权限",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
            return 1;
        }

        bool startMinimized = args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(startMinimized));
        return 0;
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static int RunSelfTest()
    {
        var cfg = AppConfig.CreateDefault();
        var exes = WfpFirewallEngine.ResolveTargetExecutables(cfg.Targets);
        var sample = exes.FirstOrDefault() ?? Environment.ProcessPath ?? "";
        var (filterSize, appIdOk) = WfpFirewallEngine.SelfTestStructLayout(sample);
        var proxyStatus = ProxyStateDetector.DetectProxyStatus();
        var activeApps = ProxyStateDetector.FindRunningActiveProtectedApps(cfg.Targets);

        using var monitor = new IpMonitorService(() => cfg, () => false);
        var probe = monitor.CheckNowAsync(evaluateTrip: false).GetAwaiter().GetResult();

        // UI construction smoke test (catches WinForms layout/SplitContainer exceptions at build time!)
        bool uiOk = false;
        string uiErr = "";
        try
        {
            ApplicationConfiguration.Initialize();
            using var form = new MainForm(startMinimized: true);
            form.CreateControl();
            uiOk = true;
        }
        catch (Exception ex)
        {
            uiErr = ex.Message;
        }

        var report =
            $"FWPM_FILTER0_SIZE={filterSize} (expected 200){Environment.NewLine}" +
            $"APP_ID_RESOLVED={appIdOk} (sample={sample}){Environment.NewLine}" +
            $"RESOLVED_EXES_COUNT={exes.Count}{Environment.NewLine}" +
            $"PROXY_DETECTOR={proxyStatus.SummaryLabel} (AnyActive={proxyStatus.IsAnyProxyActive}){Environment.NewLine}" +
            $"ACTIVE_PROTECTED_APPS={string.Join(", ", activeApps)}{Environment.NewLine}" +
            $"AUTOSTART_ENABLED={AutoStartManager.IsEnabled()}{Environment.NewLine}" +
            $"UI_SMOKE_OK={uiOk} UI_ERR={uiErr}{Environment.NewLine}" +
            $"PROBE_OK={probe.Success} IP={probe.IpAddress} GEO={probe.GeoInfo?.DisplayLabel} CC={probe.GeoInfo?.CountryCode} ENDPOINT={probe.EndpointUsed} ERR={probe.ErrorMessage}";

        var reportPath = Path.Combine(Path.GetTempPath(), "ipguard_selftest.txt");
        File.WriteAllText(reportPath, report);
        return (filterSize == 200 && appIdOk && exes.Count > 0 && probe.Success && uiOk) ? 0 : 2;
    }
}
