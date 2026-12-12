using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;

namespace SecureAppLocker.Core
{
    /// <summary>
    /// Client-side named-pipe server authentication.
    ///
    /// Pipe ACLs control who may connect to a server, but they do not
    /// stop a standard user from squatting a pipe name before the real
    /// server starts and harvesting whatever clients send (the master
    /// password travels over SecureAppLocker_CommandPipe). Before
    /// sending anything sensitive, clients therefore verify the
    /// process on the other end: expected executable name, and either
    /// Session 0 (the real services) or an install location a standard
    /// user cannot write to (Program Files, or next to / one level
    /// above the calling executable for portable layouts).
    /// Fails closed on any error.
    /// </summary>
    public static class PipeServerGuard
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(
            SafeHandle pipe, out uint serverProcessId);

        public static bool IsExpectedServer(
            NamedPipeClientStream client, params string[] expectedExeNames)
        {
            try
            {
                if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out uint pid) ||
                    pid == 0)
                    return false;

                using var process = Process.GetProcessById((int)pid);
                string? exePath = process.MainModule?.FileName;
                if (string.IsNullOrEmpty(exePath))
                    return false;

                string exeName = Path.GetFileName(exePath);
                bool nameOk = false;
                foreach (string expected in expectedExeNames)
                {
                    if (string.Equals(exeName, expected, StringComparison.OrdinalIgnoreCase))
                    {
                        nameOk = true;
                        break;
                    }
                }
                if (!nameOk)
                    return false;

                // The real Windows services run in Session 0; an
                // interactive squatter cannot.
                if (process.SessionId == 0)
                    return true;

                // Console/dev runs: only trust binaries in locations a
                // standard user cannot write to, or in our own install
                // layout ({app}\UI, {app}\Manager, {app}\Service, ...).
                string fullPath = Path.GetFullPath(exePath);
                foreach (string root in TrustedRoots())
                {
                    if (!string.IsNullOrEmpty(root) &&
                        fullPath.StartsWith(
                            Path.GetFullPath(root).TrimEnd('\\') + "\\",
                            StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

        private static string[] TrustedRoots()
        {
            string baseDir = AppContext.BaseDirectory;
            string? parent = Path.GetDirectoryName(
                baseDir.TrimEnd(Path.DirectorySeparatorChar));
            return new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                baseDir,
                parent ?? string.Empty,
            };
        }
    }
}
