using System.Text;

namespace IPGuardBreaker.Models;

internal static class AtomicFile
{
    public static void Write(string path, string text, bool backup = false)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(Encoding.UTF8.GetBytes(text));
                file.Flush(true);
            }
            if (File.Exists(path)) File.Replace(temp, path, backup ? path + ".bak" : null);
            else File.Move(temp, path);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}

internal static class AppVersion
{
    internal static string Number => typeof(AppVersion).Assembly.GetName().Version!.ToString(3);
    internal static string UserAgent => $"IPGuardBreaker/{Number}";
}
