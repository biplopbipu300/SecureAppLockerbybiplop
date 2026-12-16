using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace SecureAppLocker.Core
{
    /// <summary>
    /// Mutual service watchdog: each SYSTEM service keeps the other
    /// alive. Force-uninstall tools (IObit etc.) run as admin, stop
    /// and delete both services, then delete files -- bypassing the
    /// Inno uninstaller's master-password guard entirely, because
    /// that guard only runs inside the registered uninstaller.
    /// This guard raises the bar: a stopped peer is restarted, a
    /// deleted peer is re-registered and restarted, and every such
    /// event is logged as tampering. Combined with the service
    /// DACL (installer denies stop/delete to Administrators), a
    /// casual force-uninstall fails; a knowledgeable admin can
    /// still reset the DACL (WRITE_DAC is retained deliberately so
    /// legitimate upgrade/uninstall can relax it) and remove the
    /// app. No normal Windows app can fully stop an admin with
    /// physical access -- only PPL/ELAM signed services can.
    ///
    /// Legitimate upgrade/uninstall: the installer writes a pause
    /// flag (ProgramData, admin-only ACL) before stopping services
    /// and removes it afterwards; the guard honours a fresh flag
    /// and ignores a stale one (&gt;30 min, e.g. crashed setup).
    /// </summary>
    public static class ServiceTamperGuard
    {
        public static string PauseFlagPath =>
            Path.Combine(
                Environment.GetFolderPath(
                    Environment.SpecialFolder.CommonApplicationData),
                "SecureAppLocker", "tamper-guard.pause");

        private static bool IsPaused()
        {
            try
            {
                var info = new FileInfo(PauseFlagPath);
                return info.Exists &&
                       DateTime.UtcNow - info.LastWriteTimeUtc <
                           TimeSpan.FromMinutes(30);
            }
            catch { return false; }
        }

        private static int RunSc(string arguments)
        {
            try
            {
                var psi = new ProcessStartInfo(
                    Path.Combine(
                        Environment.GetFolderPath(
                            Environment.SpecialFolder.System),
                        "sc.exe"),
                    arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                using var process = Process.Start(psi);
                if (process == null)
                    return -1;
                process.WaitForExit(15000);
                return process.HasExited ? process.ExitCode : -1;
            }
            catch { return -1; }
        }

        /// <summary>
        /// Watch <paramref name="peerServiceName"/> forever: restart
        /// it if stopped, re-register + start it if deleted (while
        /// its binary still exists). Logs via <paramref name="log"/>.
        /// </summary>
        public static async Task WatchPeerAsync(
            string peerServiceName,
            string peerDisplayName,
            string peerExePath,
            Action<string> log,
            CancellationToken token)
        {
            var lastLogUtc = DateTime.MinValue;
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(5), token);
                    if (IsPaused())
                        continue;

                    uint pid = PipeServerGuard.GetServiceProcessId(
                        peerServiceName, out bool registered);
                    if (pid != 0)
                        continue;

                    bool throttled =
                        DateTime.UtcNow - lastLogUtc < TimeSpan.FromMinutes(1);
                    if (!registered)
                    {
                        if (!File.Exists(peerExePath))
                            continue; // genuinely uninstalled
                        if (!throttled)
                        {
                            log($"TAMPER: peer service {peerServiceName} " +
                                "was deleted while its binary exists; " +
                                "re-registering and restarting it.");
                            lastLogUtc = DateTime.UtcNow;
                        }
                        RunSc($"create \"{peerServiceName}\" " +
                              $"binPath= \"\\\"{peerExePath}\\\"\" " +
                              $"start= auto obj= LocalSystem " +
                              $"DisplayName= \"{peerDisplayName}\"");
                        RunSc($"failure \"{peerServiceName}\" reset= 86400 " +
                              "actions= restart/5000/restart/10000/restart/30000");
                        RunSc($"failureflag \"{peerServiceName}\" 1");
                    }
                    else if (!throttled)
                    {
                        log($"TAMPER: peer service {peerServiceName} " +
                            "is stopped; restarting it.");
                        lastLogUtc = DateTime.UtcNow;
                    }
                    RunSc($"start \"{peerServiceName}\"");
                }
                catch (OperationCanceledException) { return; }
                catch { /* watchdog must never die on one bad tick */ }
            }
        }
    }
}
