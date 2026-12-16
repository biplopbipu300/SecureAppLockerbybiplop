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
    /// is denied for SYSTEM services (win32 5); only used for
    /// non-service interactive servers, never as a required
    /// check for the registered service.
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

        // --- SCM lookup: the authoritative service PID -------------
        // Opening a SYSTEM service process from the non-elevated UI
        // is denied on real installs even with
        // PROCESS_QUERY_LIMITED_INFORMATION (process DACL), which
        // made every guard check fail closed before the password
        // was sent. The Service Control Manager, by contrast,
        // answers SERVICE_QUERY_STATUS for standard users, and the
        // PID it reports cannot be spoofed by a pipe squatter:
        // only the registered service process has that PID.
        private const uint ScManagerConnect = 0x0001;
        private const uint ServiceQueryStatus = 0x0004;
        private const int ScStatusProcessInfo = 0;

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(
            string? machineName, string? databaseName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenService(
            IntPtr scManager, string serviceName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(
            IntPtr service, int infoLevel, byte[] buffer,
            uint bufferSize, out uint bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr handle);

        /// <summary>
        /// PID of the running registered service, or 0.
        /// <paramref name="registered"/> distinguishes "service
        /// exists but is stopped / query failed" (must fail
        /// closed: a squatter could be holding the pipe name)
        /// from "not registered at all" (dev/console run, where
        /// the exe-name + trusted-path fallback may apply).
        /// </summary>
        public static uint GetServiceProcessId(
            string serviceName, out bool registered)
        {
            registered = true;
            IntPtr scm = OpenSCManager(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero)
                return 0;
            try
            {
                IntPtr svc = OpenService(scm, serviceName, ServiceQueryStatus);
                if (svc == IntPtr.Zero)
                {
                    // 1060 = ERROR_SERVICE_DOES_NOT_EXIST.
                    registered = Marshal.GetLastWin32Error() != 1060;
                    return 0;
                }
                try
                {
                    // SERVICE_STATUS_PROCESS layout (9 DWORDs):
                    // dwServiceType, dwCurrentState,
                    // dwControlsAccepted, dwWin32ExitCode,
                    // dwServiceSpecificExitCode, dwCheckPoint,
                    // dwWaitHint, dwProcessId, dwServiceFlags.
                    // dwProcessId is therefore at offset 28, NOT
                    // 32 (that is dwServiceFlags, normally 0 --
                    // reading it made v1.2.1 think the registered
                    // service was stopped and fail closed).
                    var buffer = new byte[64];
                    if (!QueryServiceStatusEx(svc, ScStatusProcessInfo,
                            buffer, (uint)buffer.Length, out _))
                        return 0;
                    return BitConverter.ToUInt32(buffer, 28);
                }
                finally { CloseServiceHandle(svc); }
            }
            finally { CloseServiceHandle(scm); }
        }

        // --- Toolhelp snapshot: exe name without opening process ---
        private const uint Th32csSnapProcess = 0x00000002;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(
            uint flags, uint processId);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ProcessEntry32
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExeFile;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32First(
            IntPtr snapshot, ref ProcessEntry32 entry);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool Process32Next(
            IntPtr snapshot, ref ProcessEntry32 entry);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static string? GetProcessExeName(uint processId)
        {
            IntPtr snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
            if (snapshot == new IntPtr(-1))
                return null;
            try
            {
                var entry = new ProcessEntry32
                {
                    dwSize = (uint)Marshal.SizeOf<ProcessEntry32>(),
                    szExeFile = string.Empty,
                };
                if (!Process32First(snapshot, ref entry))
                    return null;
                do
                {
                    if (entry.th32ProcessID == processId)
                        return entry.szExeFile;
                } while (Process32Next(snapshot, ref entry));
                return null;
            }
            finally { CloseHandle(snapshot); }
        }

        private static bool TryGetServerPid(
            NamedPipeClientStream client, out uint pid, out string failureReason)
        {
            failureReason = string.Empty;
            if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out pid) ||
                pid == 0)
            {
                failureReason = "could not identify pipe server process";
                return false;
            }
            return true;
        }

        /// <summary>
        /// Verify the pipe server is the registered Windows service
        /// (exact PID match via SCM). This is the check for every
        /// pipe that carries the master password. Falls back to
        /// exe-name + Session 0 / trusted-path only when the
        /// service is not registered (dev/console runs), never
        /// when it is registered but the PID differs (squatter).
        /// </summary>
        public static bool IsExpectedService(
            NamedPipeClientStream client, string serviceName,
            string expectedExeName)
            => IsExpectedService(client, out _, serviceName, expectedExeName);

        public static bool IsExpectedService(
            NamedPipeClientStream client, out string failureReason,
            string serviceName, string expectedExeName)
        {
            if (!TryGetServerPid(client, out uint pid, out failureReason))
                return false;

            uint servicePid = GetServiceProcessId(serviceName, out bool registered);
            if (servicePid != 0)
            {
                if (pid == servicePid)
                {
                    failureReason = string.Empty;
                    return true;
                }
                failureReason =
                    $"pipe server pid {pid} is not {serviceName} " +
                    $"(service pid {servicePid}); possible pipe squatter";
                return false;
            }

            if (registered)
            {
                // Registered service is stopped (or SCM query
                // failed): whoever owns the pipe name now is not
                // the service. Fail closed — never fall back to
                // name/path checks for a password pipe.
                failureReason =
                    $"{serviceName} is registered but not running; " +
                    $"refusing pipe server pid {pid}";
                return false;
            }

            // Service not registered at all: dev or portable run.
            // Require the expected exe in Session 0 or a trusted
            // install location, as before.
            return IsExpectedServerPid(pid, out failureReason, expectedExeName);
        }

        public static bool IsExpectedServer(
            NamedPipeClientStream client, params string[] expectedExeNames)
            => IsExpectedServer(client, out _, expectedExeNames);

        public static bool IsExpectedServer(
            NamedPipeClientStream client, out string failureReason,
            params string[] expectedExeNames)
        {
            if (!TryGetServerPid(client, out uint pid, out failureReason))
                return false;
            return IsExpectedServerPid(pid, out failureReason, expectedExeNames);
        }

        private static bool IsExpectedServerPid(
            uint pid, out string failureReason, params string[] expectedExeNames)
        {
            failureReason = string.Empty;
            try
            {
                // Exe name from the Toolhelp snapshot: no process
                // handle needed, works across privilege/session
                // boundaries where OpenProcess is denied.
                string? exeName = GetProcessExeName(pid);
                string exePath = string.Empty;
                if (exeName == null &&
                    ProcessImage.TryGetImagePath(pid, out exePath))
                    exeName = Path.GetFileName(exePath);
                if (string.IsNullOrEmpty(exeName))
                {
                    failureReason =
                        $"could not identify pipe server pid {pid}";
                    return false;
                }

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

                // Interactive server (UI/Manager): only trust
                // binaries in locations a standard user cannot
                // write to, or in our own install layout. If the
                // image path cannot be read (elevated Manager from
                // non-elevated tray), the exe name + same-session
                // check is the fallback; those pipes carry no
                // password (ACTIVATE / pause-clear notices only).
                if (string.IsNullOrEmpty(exePath))
                    ProcessImage.TryGetImagePath(pid, out exePath);
                if (!string.IsNullOrEmpty(exePath))
                {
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

                if (ProcessImage.TryGetSessionId(pid, out sessionId) &&
                    ProcessImage.TryGetSessionId(
                        (uint)System.Diagnostics.Process.GetCurrentProcess().Id,
                        out uint ownSession) &&
                    sessionId == ownSession)
                    return true;

                failureReason =
                    $"pipe server '{exeName}' (pid {pid}, session {sessionId}) " +
                    "image path unreadable and session mismatch";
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
