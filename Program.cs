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
        try
        {
            if (args.Contains("--self-test", StringComparer.OrdinalIgnoreCase) ||
                args.Contains("--network-test", StringComparer.OrdinalIgnoreCase))
                return Diagnostics.RunAsync(args.Contains("--network-test", StringComparer.OrdinalIgnoreCase)).GetAwaiter().GetResult();

            int probeIdx = Array.FindIndex(args, a => string.Equals(a, "--wfp-probe", StringComparison.OrdinalIgnoreCase));
            if (probeIdx >= 0)
            {
                string pfn = probeIdx + 1 < args.Length ? args[probeIdx + 1] : "Facebook.Muse_8xx8rvfyw5nnt";
                var (ok, detail) = WfpFirewallEngine.ProbeMsixTokenRuleSupport(pfn);
                string line = $"WFP MSIX Token Probe ({pfn}): {(ok ? "PASS" : "FAIL")} · {detail}";
                Console.WriteLine(line);
                AppConfig.AppendAuditLog(line);
                return ok ? 0 : 2;
            }

            using var mutex = new Mutex(true, MutexName, out bool createdNew);
            if (!createdNew)
            {
                MessageBox.Show("IPGuardBreaker 已在运行，请查看系统托盘。", "IPGuardBreaker");
                return 0;
            }
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                MessageBox.Show("操作 Windows 网络过滤规则需要管理员权限。", "IPGuardBreaker");
                return 1;
            }
            ApplicationConfiguration.Initialize();
            var cfg = AppConfig.LoadOrCreateDefault(message => MessageBox.Show(message, "恢复配置",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes);
            using var main = new MainForm(cfg, args.Contains("--minimized", StringComparer.OrdinalIgnoreCase));
            _ = main.Handle;
            main.BeginInvoke(main.StartServices);
            Application.Run(main);
            return 0;
        }
        catch (OperationCanceledException) { return 1; }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "IPGuardBreaker 无法完成操作", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }
    }
}
