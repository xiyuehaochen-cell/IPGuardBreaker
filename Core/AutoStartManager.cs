using System.Diagnostics;
using System.Security.Principal;
using System.Text;

namespace IPGuardBreaker.Core;

/// <summary>
/// Manages passwordless, UAC-free logon auto-start via Windows Task Scheduler (RunLevel=HighestAvailable).
/// Uses explicit XML so laptops booting on battery work reliably and the task never times out after 72h.
/// </summary>
public static class AutoStartManager
{
    public const string TaskName = "IPGuardBreaker_AutoStart";

    public static bool IsEnabled()
    {
        var (exitCode, _) = RunSchtasks($"/Query /TN \"{TaskName}\"");
        return exitCode == 0;
    }

    public static void Enable(string exePath)
    {
        var userSid = WindowsIdentity.GetCurrent().User?.Value
            ?? throw new InvalidOperationException("无法获取当前用户 SID");

        var escapedExe = System.Security.SecurityElement.Escape(Path.GetFullPath(exePath));
        var escapedDir = System.Security.SecurityElement.Escape(Path.GetDirectoryName(Path.GetFullPath(exePath)) ?? "");

        var xml = $"""
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>IPGuardBreaker 开机免 UAC 静默自启（检测到开代理后自动启动 IP 熔断监控）</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{userSid}</UserId>
      <Delay>PT3S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{userSid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escapedExe}</Command>
      <Arguments>--minimized</Arguments>
      <WorkingDirectory>{escapedDir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
""";

        var tempXml = Path.Combine(Path.GetTempPath(), $"ipguard_task_{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(tempXml, xml, Encoding.Unicode);
            var (exitCode, output) = RunSchtasks($"/Create /TN \"{TaskName}\" /XML \"{tempXml}\" /F");
            if (exitCode != 0)
            {
                throw new InvalidOperationException($"注册开机任务计划失败 (退出码 {exitCode}): {output}");
            }
        }
        finally
        {
            try { if (File.Exists(tempXml)) File.Delete(tempXml); } catch { }
        }
    }

    public static void Disable()
    {
        var (exitCode, output) = RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
        if (exitCode != 0 && IsEnabled())
        {
            throw new InvalidOperationException($"删除开机任务计划失败 (退出码 {exitCode}): {output}");
        }
    }

    private static (int ExitCode, string Output) RunSchtasks(string arguments)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            }
        };
        proc.Start();
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEndAsync();
        if (!proc.WaitForExit(10000))
            throw new TimeoutException("任务计划程序超时，稍后重新核对设置。");
        if (!Task.WaitAll([stdout, stderr], 2000))
            throw new TimeoutException("未能读取任务计划程序的结果。");
        return (proc.ExitCode, (stdout.Result + " " + stderr.Result).Trim());
    }
}
