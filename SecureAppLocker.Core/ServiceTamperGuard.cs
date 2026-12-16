using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace SecureAppLocker.Core
{
    /// <summary>
    /// Mutual service watchdog + service-DACL tamper resistance.
    ///
    /// Why v1.2.3 failed live against IObit Uninstaller: the DACL
    /// denied STOP/DELETE to Administrators, but the Administrators
    /// ALLOW ace still carried WRITE_DAC (WD), WRITE_OWNER (WO) and
    /// SERVICE_CHANGE_CONFIG (DC), and the service object owner was
    /// whoever created it (the admin installer) -- an owner is
    /// implicitly granted READ_CONTROL + WRITE_DAC. Any admin tool
    /// could therefore simply rewrite the DACL, then stop/delete
    /// both services; the 5 s peer watchdog never stood a chance
    /// once both processes were killed/stopped together. The pause
    /// flag also lived in an admin-writable folder, so an admin
    /// tool could forge it and silence the watchdog.
    ///
    /// v1.2.4 design:
    ///  - Hardened SDDL: owner SYSTEM, deny STOP/DELETE/WRITE_DAC/
    ///    WRITE_OWNER to Administrators, deny STOP/DELETE to Users,
    ///    deny WRITE_DAC/WRITE_OWNER to OWNER RIGHTS (revokes the
    ///    implicit owner grant), Administrators keep only query +
    ///    start. No DC, so binPath/start-type cannot be rewritten.
    ///  - The ONLY way back is authenticated: the main service
    ///    accepts TAMPER_RELAX|&lt;master password or recovery code&gt;
    ///    on the command pipe (same lockout gate as unlock), then
    ///    as SYSTEM relaxes both DACLs, pauses its own watchdog
    ///    in memory (no forgeable flag file), and stops the agent.
    ///    Upgrade and uninstall therefore require the master
    ///    password, exactly like uninstall already did.
    ///  - Each service re-asserts the hardened DACL on itself and
    ///    its peer every tick while not paused, so a DACL relaxed
    ///    by a tool that found a way in is re-hardened within
    ///    seconds unless the tool also wins the stop race.
    ///  - Peer stopped -> restart; peer deleted but binary present
    ///    -> re-register (hardened) + restart. 2 s tick.
    ///
    /// Honest limit: an admin holds SeTakeOwnershipPrivilege and
    /// SeDebugPrivilege, so a determined admin tool can take
    /// ownership of the service objects/files/registry keys, kill
    /// both SYSTEM processes, and delete everything. No normal
    /// Windows app can fully stop that; only PPL/ELAM signed
    /// services resist admins. This raises the bar from "one-click
    /// force uninstall" to deliberate privilege abuse, and the
    /// strongest real layer remains a standard daily account.
    /// </summary>
    public static class ServiceTamperGuard
    {
        public const string MainServiceName = "SecureAppLockerService";
        public const string AgentServiceName = "SecureAppLockerRemoteAgent";

        // Keep in sync with installer/SecureAppLocker.iss and
        // tests/run-pipe-integration.ps1 (CI asserts this SDDL).
        public const string HardenedSddl =
            "O:SYG:SYD:(D;;WPSDWDWO;;;BA)(D;;WPSD;;;BU)" +
            "(D;;WDWO;;;OW)(A;;GA;;;SY)" +
            "(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)";

        public const string RelaxedSddl =
            "O:SYG:SYD:(A;;GA;;;SY)" +
            "(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)" +
            "(A;;LCSWLOCRRC;;;IU)";

        // In-memory only: a pause flag file in ProgramData could be
        // forged by any admin tool (folder is admins-full).
        private static DateTime _pausedUntilUtc = DateTime.MinValue;

        public static bool IsPaused() => DateTime.UtcNow < _pausedUntilUtc;

        public static void Pause(TimeSpan duration) =>
            _pausedUntilUtc = DateTime.UtcNow + duration;

        private static (int exitCode, string output) RunSc(string arguments)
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
                    return (-1, string.Empty);
                string output = process.StandardOutput.ReadToEnd();
                process.WaitForExit(15000);
                return (process.HasExited ? process.ExitCode : -1, output);
            }
            catch { return (-1, string.Empty); }
        }

        /// <summary>
        /// Semantic hardened-DACL check on sdshow output. Never
        /// compare against <see cref="HardenedSddl"/> textually:
        /// Windows normalizes SDDL on readback (GA expanded to
        /// explicit rights, owner/group omitted, audit SACL
        /// appended -- CI run #43), so exact matching reports a
        /// correctly hardened DACL as drifted and re-asserts it
        /// every tick. Parse the DACL ACEs instead.
        /// </summary>
        public static bool IsHardenedSddl(string sdShow)
        {
            int daclStart = sdShow.IndexOf("D:", StringComparison.Ordinal);
            if (daclStart < 0)
                return false;
            string dacl = sdShow.Substring(daclStart + 2);
            int saclStart = dacl.IndexOf("S:(", StringComparison.Ordinal);
            if (saclStart >= 0)
                dacl = dacl.Substring(0, saclStart);

            // Aggregate two-letter rights codes per
            // "<type>:<account>"; normalization may split an
            // account across several ACEs.
            var rightsByAce =
                new System.Collections.Generic.Dictionary<string,
                    System.Collections.Generic.HashSet<string>>();
            int pos = 0;
            while (pos < dacl.Length)
            {
                int open = dacl.IndexOf('(', pos);
                if (open < 0) break;
                int close = dacl.IndexOf(')', open);
                if (close < 0) break;
                string[] fields = dacl
                    .Substring(open + 1, close - open - 1)
                    .Split(';');
                pos = close + 1;
                if (fields.Length < 6)
                    continue;
                string key = fields[0] + ":" + fields[5];
                if (!rightsByAce.TryGetValue(key, out var codes))
                {
                    codes = new System.Collections.Generic.HashSet<string>();
                    rightsByAce[key] = codes;
                }
                string rights = fields[2];
                for (int i = 0; i + 1 < rights.Length; i += 2)
                    codes.Add(rights.Substring(i, 2));
            }

            bool HasAll(string key, params string[] wanted)
            {
                if (!rightsByAce.TryGetValue(key, out var codes))
                    return false;
                foreach (string code in wanted)
                    if (!codes.Contains(code))
                        return false;
                return true;
            }
            bool HasNone(string key, params string[] unwanted)
            {
                if (!rightsByAce.TryGetValue(key, out var codes))
                    return false;
                foreach (string code in unwanted)
                    if (codes.Contains(code))
                        return false;
                return true;
            }

            return HasAll("D:BA", "WP", "SD", "WD", "WO") &&
                   HasAll("D:BU", "WP", "SD") &&
                   HasAll("D:OW", "WD", "WO") &&
                   HasNone("A:BA", "WP", "SD", "DC", "WD", "WO", "GA") &&
                   rightsByAce.ContainsKey("A:SY");
        }

        public static bool IsHardened(string serviceName)
        {
            var (code, output) = RunSc($"sdshow \"{serviceName}\"");
            return code == 0 && IsHardenedSddl(output);
        }

        /// <summary>Re-assert the hardened DACL if it drifted.</summary>
        public static void EnsureHardened(
            string serviceName, Action<string> log, ref DateTime lastLogUtc)
        {
            uint pid = PipeServerGuard.GetServiceProcessId(
                serviceName, out bool registered);
            if (!registered)
                return;
            if (IsHardened(serviceName))
                return;
            var (code, _) = RunSc(
                $"sdset \"{serviceName}\" {HardenedSddl}");
            if (DateTime.UtcNow - lastLogUtc >= TimeSpan.FromMinutes(1))
            {
                log($"TAMPER: service {serviceName} DACL was not " +
                    $"hardened; re-asserted it (sc sdset exit {code}).");
                lastLogUtc = DateTime.UtcNow;
            }
        }

        /// <summary>
        /// Authenticated relax (master password already verified by
        /// the caller): relax both DACLs as SYSTEM, pause this
        /// process's watchdog in memory, stop the agent so its
        /// watchdog cannot restart the main service mid-setup.
        /// A peer service that is not registered at all (CI pipe
        /// test creates only the main service; a partially removed
        /// install can lack the agent) is not a failure -- there
        /// is no DACL to relax and no watchdog to stop. v1.2.4
        /// required both sdset calls to exit 0, so correct-password
        /// TAMPER_RELAX always returned ERROR wherever the agent
        /// service was absent (CI run #45). Detail is a single
        /// pipe-safe line for the ERROR reply; never contains the
        /// password.
        /// </summary>
        public static (bool ok, string detail) RelaxAll(
            Action<string> log)
        {
            Pause(TimeSpan.FromMinutes(30));

            (bool ok, string detail) RelaxOne(string serviceName)
            {
                PipeServerGuard.GetServiceProcessId(
                    serviceName, out bool registered);
                if (!registered)
                    return (true, $"{serviceName} not registered, skipped");
                var (code, output) = RunSc(
                    $"sdset \"{serviceName}\" {RelaxedSddl}");
                if (code == 0)
                    return (true, $"{serviceName} relaxed");
                string reason = output
                    .Replace('|', ' ')
                    .Replace('\r', ' ')
                    .Replace('\n', ' ')
                    .Trim();
                if (reason.Length > 160)
                    reason = reason.Substring(0, 160);
                return (false,
                    $"{serviceName} sdset exit {code}: {reason}");
            }

            // Agent first: its watchdog would otherwise restart us.
            var agent = RelaxOne(AgentServiceName);
            var main = RelaxOne(MainServiceName);
            PipeServerGuard.GetServiceProcessId(
                AgentServiceName, out bool agentRegistered);
            if (agentRegistered)
                RunSc($"stop \"{AgentServiceName}\"");
            string detail = $"{agent.detail}; {main.detail}";
            log("Tamper protection relax after master-password " +
                $"verification: {detail}; agent stop " +
                (agentRegistered ? "requested." : "skipped."));
            return (agent.ok && main.ok, detail);
        }

        /// <summary>
        /// Watch <paramref name="peerServiceName"/> forever and keep
        /// both DACLs hardened. Logs via <paramref name="log"/>.
        /// </summary>
        public static async Task WatchPeerAsync(
            string peerServiceName,
            string peerDisplayName,
            string peerExePath,
            Action<string> log,
            CancellationToken token,
            string? selfServiceName = null)
        {
            var lastLogUtc = DateTime.MinValue;
            var lastDaclLogUtc = DateTime.MinValue;
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), token);
                    if (IsPaused())
                        continue;

                    if (selfServiceName != null)
                        EnsureHardened(selfServiceName, log,
                                       ref lastDaclLogUtc);
                    EnsureHardened(peerServiceName, log,
                                   ref lastDaclLogUtc);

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
                        // Re-registered peer must not come back with
                        // the default (admin-full) DACL.
                        RunSc($"sdset \"{peerServiceName}\" {HardenedSddl}");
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
