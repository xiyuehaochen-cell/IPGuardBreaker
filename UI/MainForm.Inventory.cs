using IPGuardBreaker.Models;

namespace IPGuardBreaker.UI;

internal sealed partial class MainForm
{
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private int _inventoryDirty;

    private void UpdateWatchers(IEnumerable<ProtectedTarget> targets)
    {
        if (_closing) return;
        var desired = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets.Where(t => t.Enabled && (t.IsDirectory || t.IsPackage)))
        {
            var watchDirs = target.IsPackage
                ? Core.MsixPackageHelper.GetInstallLocations(target.Path)
                : [Path.GetFullPath(Environment.ExpandEnvironmentVariables(target.Path.Trim()))];

            foreach (var path in watchDirs)
            {
                try
                {
                    if (path.StartsWith(@"\\") || !Directory.Exists(path) || !desired.Add(path) ||
                        _watchers.ContainsKey(path)) continue;
                    var watcher = new FileSystemWatcher(path, "*.exe")
                    {
                        IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName
                    };
                    void InvalidateIndex(object _, FileSystemEventArgs __) => Interlocked.Exchange(ref _inventoryDirty, 1);
                    watcher.Created += InvalidateIndex;
                    watcher.Renamed += InvalidateIndex;
                    watcher.Deleted += InvalidateIndex;
                    watcher.Error += (_, _) => Interlocked.Exchange(ref _inventoryDirty, 1);
                    try { watcher.EnableRaisingEvents = true; }
                    catch { watcher.Dispose(); throw; }
                    _watchers.Add(path, watcher);
                }
                catch (Exception e)
                {
                    // Periodic reconciliation remains active even without filesystem notifications.
                    if (!target.IsPackage)
                        AppendLog($"目录通知不可用，继续定期核对 · {e.Message}", Color.SandyBrown);
                }
            }
        }
        foreach (var path in _watchers.Keys.Except(desired, StringComparer.OrdinalIgnoreCase).ToList())
        {
            _watchers[path].Dispose();
            _watchers.Remove(path);
        }
    }
}
