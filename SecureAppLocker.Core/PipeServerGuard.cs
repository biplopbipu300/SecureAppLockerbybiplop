using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

namespace SecureAppLocker.Core
{
    /// <summary>
    /// Minimal process identity lookup that works across privilege
    /// and session boundaries.
    ///
    /// Process.MainModule requires PROCESS_VM_READ on the target, so
    /// the non-elevated UI companion got Access Denied reading the
    /// SYSTEM service's module list and every guard check failed
    /// closed before the password was even sent ("Error contacting
    /// Service" on local unlock, dead tray/hotkey). OpenProcess with
    /// PROCESS_QUERY_LIMITED_INFORMATION + QueryFullProcessImageName
    /// is explicitly allowed for this and needs no elevation.
    /// </summary>
    public static class ProcessImage
    {
        private const uint ProcessQueryLimitedInformation = 0x1000;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(
            uint desiredAccess, bool inheritHandle, uint processId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(
            IntPtr process, uint flags, StringBuilder exeName, ref uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ProcessIdToSessionId(
            uint processId, out uint sessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static bool TryGetImagePath(uint processId, out string exePath)
        {
            exePath = string.Empty;
            if (processId == 0)
                return false;

            IntPtr handle = OpenProcess(
                ProcessQueryLimitedInformation, false, processId);
            if (handle == IntPtr.Zero)
                return false;
            try
            {
                var buffer = new StringBuilder(1024);
                uint size = (uint)buffer.Capacity;
                if (!QueryFullProcessImageName(handle, 0, buffer, ref size))
                    return false;
                exePath = buffer.ToString(0, (int)size);
                return exePath.Length > 0;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        public static bool TryGetSessionId(uint processId, out uint sessionId)
        {
            sessionId = uint.MaxValue;
            return processId != 0 &&
                   ProcessIdToSessionId(processId, out sessionId);
        }
    }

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
    /// Fails closed on any error, with a diagnostic reason available
    /// so failures are no longer silent.
    /// </summary>
    public static class PipeServerGuard
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(
            SafeHandle pipe, out uint serverProcessId);

        public static bool IsExpectedServer(
            NamedPipeClientStream client, params string[] expectedExeNames)
            => IsExpectedServer(client, out _, expectedExeNames);

        public static bool IsExpectedServer(
            NamedPipeClientStream client, out string failureReason,
            params string[] expectedExeNames)
        {
            failureReason = string.Empty;
            try
            {
                if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out uint pid) ||
                    pid == 0)
                {
                    failureReason = "could not identify pipe server process";
                    return false;
                }

                if (!ProcessImage.TryGetImagePath(pid, out string exePath))
                {
                    failureReason =
                        $"could not read image path of pipe server pid {pid} " +
                        $"(win32 {Marshal.GetLastWin32Error()})";
                    return false;
                }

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
                {
                    failureReason =
                        $"pipe server is '{exeName}' (pid {pid}), expected " +
                        string.Join("/", expectedExeNames);
                    return false;
                }

                // The real Windows services run in Session 0; an
                // interactive squatter cannot.
                if (ProcessImage.TryGetSessionId(pid, out uint sessionId) &&
                    sessionId == 0)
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
                failureReason =
                    $"pipe server '{exePath}' (pid {pid}, session {sessionId}) " +
                    "is not in Session 0 or a trusted install location";
                return false;
            }
            catch (Exception ex)
            {
                failureReason = $"guard check threw {ex.GetType().Name}: {ex.Message}";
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

    /// <summary>
    /// Executables that must never be added to the protected list:
    /// locking the shell, logon, or AppLock by Biplop itself bricks
    /// the session or the product. Enforced centrally in
    /// ConfigManager.Normalize so every entry point (Manager browse,
    /// Start-menu picker, backup import, direct config edit) is
    /// covered, not just one UI path.
    /// </summary>
    public static class ProtectedAppDenylist
    {
        private static readonly string[] DeniedNames =
        {
            "explorer.exe", "winlogon.exe", "dwm.exe", "ctfmon.exe",
            "csrss.exe", "smss.exe", "lsass.exe", "services.exe",
            "svchost.exe", "fontdrvhost.exe", "sihost.exe",
            "SecureAppLocker.Manager.exe", "SecureAppLocker.UI.exe",
            "SecureAppLocker.Service.exe", "SecureAppLocker.RemoteAgent.exe",
        };

        public static bool IsDenied(string? name, string? originalFileName = null)
        {
            foreach (string candidate in new[] { name, originalFileName })
            {
                if (string.IsNullOrWhiteSpace(candidate))
                    continue;
                string fileName = Path.GetFileName(candidate.Trim());
                if (fileName.StartsWith("SecureAppLocker", StringComparison.OrdinalIgnoreCase) ||
                    fileName.StartsWith("AppLockByBiplop", StringComparison.OrdinalIgnoreCase) ||
                    fileName.StartsWith("AppLock by Biplop", StringComparison.OrdinalIgnoreCase))
                    return true;
                foreach (string denied in DeniedNames)
                {
                    if (string.Equals(fileName, denied, StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(fileName,
                            Path.GetFileNameWithoutExtension(denied),
                            StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            return false;
        }
    }
}
