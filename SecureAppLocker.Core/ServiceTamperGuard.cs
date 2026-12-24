using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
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
    ///  - Hardened SDDL: owner SYSTEM, ALLOW-ONLY. SYSTEM gets GA;
    ///    Administrators/interactive users get only query + start.
    ///    STOP/DELETE/WRITE_DAC/WRITE_OWNER/CHANGE_CONFIG are
    ///    simply not granted to anyone but SYSTEM, so admin tools
    ///    are denied by absence. Explicit deny ACEs must NOT be
    ///    used here: the LocalSystem token also carries the
    ///    Administrators/Users group SIDs, and a deny ACE matching
    ///    those groups is evaluated against the service's own
    ///    relax/re-harden calls too -- CI run #47 proved it:
    ///    sc.exe sdset as SYSTEM failed OpenService with error 5
    ///    on its own hardened DACL, so TAMPER_RELAX could never
    ///    succeed. (sc.exe also requests broader access than the
    ///    WRITE_DAC it needs; service-side DACL writes therefore
    ///    use the native API requesting WRITE_DAC only.)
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
        // Allow-only: see class doc. No deny ACEs -- they would
        // match the Administrators/Users SIDs in the LocalSystem
        // token and block the service relaxing its own DACL.
        public const string HardenedSddl =
            "O:SYG:SYD:(A;;GA;;;SY)" +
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
                // Drain BOTH streams concurrently and enforce the
                // timeout: ReadToEnd-before-WaitForExit with an
                // unread stderr deadlocked forever if sc.exe wrote
                // >4 KB to stderr or hung -- and RelaxAll runs
                // under the password gate, so one hang locked out
                // every unlock until service restart.
                var stdoutTask = process.StandardOutput.ReadToEndAsync();
                var stderrTask = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(15000))
                {
                    try { process.Kill(entireProcessTree: true); } catch { }
                    return (-1, string.Empty);
                }
                string output = stdoutTask.GetAwaiter().GetResult();
                _ = stderrTask.GetAwaiter().GetResult();
                return (process.ExitCode, output);
            }
            catch { return (-1, string.Empty); }
        }

        // --- Native service-DACL access (service-side only) ---
        // sc.exe sdset opens the service requesting far more than
        // WRITE_DAC, so against the hardened DACL OpenService
        // itself fails with error 5 even for SYSTEM (CI run #47).
        // Request exactly the one right each operation needs.
        private const uint ScManagerConnect = 0x0001;
        private const uint WriteDac = 0x00040000;
        private const uint ReadControl = 0x00020000;
        private const uint DaclSecurityInformation = 0x00000004;
        private const uint SddlRevision1 = 1;

        [DllImport("advapi32.dll", SetLastError = true,
            CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenSCManager(
            string? machineName, string? databaseName,
            uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true,
            CharSet = CharSet.Unicode)]
        private static extern IntPtr OpenService(
            IntPtr scManager, string serviceName, uint desiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CloseServiceHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true,
            CharSet = CharSet.Unicode)]
        private static extern bool
            ConvertStringSecurityDescriptorToSecurityDescriptor(
                string stringSecurityDescriptor, uint stringSDRevision,
                out IntPtr securityDescriptor,
                out uint securityDescriptorSize);

        [DllImport("advapi32.dll", SetLastError = true,
            CharSet = CharSet.Unicode)]
        private static extern bool
            ConvertSecurityDescriptorToStringSecurityDescriptor(
                IntPtr securityDescriptor, uint requestedStringSDRevision,
                uint securityInformation, out IntPtr stringSecurityDescriptor,
                out uint stringSecurityDescriptorLen);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetServiceObjectSecurity(
            IntPtr service, uint securityInformation,
            IntPtr securityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceObjectSecurity(
            IntPtr service, uint securityInformation,
            byte[] securityDescriptor, uint bufferSize,
            out uint bytesNeeded);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        /// <summary>
        /// Set a service DACL requesting WRITE_DAC only. Detail is
        /// a single pipe-safe line naming the failing stage and
        /// Win32 error; never contains any password.
        /// </summary>
        public static (bool ok, string detail) SetServiceDacl(
            string serviceName, string sddl)
        {
            IntPtr scm = OpenSCManager(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero)
                return (false, $"{serviceName} OpenSCManager " +
                    $"failed win32 {Marshal.GetLastWin32Error()}");
            try
            {
                IntPtr svc = OpenService(scm, serviceName, WriteDac);
                if (svc == IntPtr.Zero)
                    return (false, $"{serviceName} OpenService " +
                        $"(WRITE_DAC) failed win32 " +
                        $"{Marshal.GetLastWin32Error()}");
                try
                {
                    if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                            sddl, SddlRevision1, out IntPtr sd, out _))
                        return (false, $"{serviceName} " +
                            "ConvertStringSecurityDescriptor failed " +
                            $"win32 {Marshal.GetLastWin32Error()}");
                    try
                    {
                        if (!SetServiceObjectSecurity(svc,
                                DaclSecurityInformation, sd))
                            return (false, $"{serviceName} " +
                                "SetServiceObjectSecurity failed " +
                                $"win32 {Marshal.GetLastWin32Error()}");
                        return (true, $"{serviceName} DACL set");
                    }
                    finally { LocalFree(sd); }
                }
                finally { CloseServiceHandle(svc); }
            }
            finally { CloseServiceHandle(scm); }
        }

        /// <summary>Current DACL as SDDL, or null on failure.</summary>
        public static string? GetServiceDaclSddl(string serviceName)
        {
            IntPtr scm = OpenSCManager(null, null, ScManagerConnect);
            if (scm == IntPtr.Zero)
                return null;
            try
            {
                IntPtr svc = OpenService(scm, serviceName, ReadControl);
                if (svc == IntPtr.Zero)
                    return null;
                try
                {
                    var buffer = new byte[4096];
                    if (!QueryServiceObjectSecurity(svc,
                            DaclSecurityInformation, buffer,
                            (uint)buffer.Length, out uint needed))
                    {
                        if (needed == 0 || needed > 65536)
                            return null;
                        buffer = new byte[needed];
                        if (!QueryServiceObjectSecurity(svc,
                                DaclSecurityInformation, buffer,
                                (uint)buffer.Length, out _))
                            return null;
                    }
                    // Pin the buffer: the descriptor is
                    // self-relative, conversion reads it in place.
                    var pin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
                    try
                    {
                        if (!ConvertSecurityDescriptorToStringSecurityDescriptor(
                                pin.AddrOfPinnedObject(), SddlRevision1,
                                DaclSecurityInformation, out IntPtr text,
                                out _))
                            return null;
                        try
                        {
                            return Marshal.PtrToStringUni(text);
                        }
                        finally { LocalFree(text); }
                    }
                    finally { pin.Free(); }
                }
                finally { CloseServiceHandle(svc); }
            }
            finally { CloseServiceHandle(scm); }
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

            bool HasNone(string key, params string[] unwanted)
            {
                if (!rightsByAce.TryGetValue(key, out var codes))
                    return false;
                foreach (string code in unwanted)
                    if (codes.Contains(code))
                        return false;
                return true;
            }

            // Allow-only hardened DACL: SYSTEM fully allowed,
            // Administrators present but granted none of the
            // dangerous rights, and NO other allow ACE grants
            // them either. Any deny ACE carrying WP/SD/WD/WO is
            // the old (broken) form: it matches group SIDs in the
            // LocalSystem token and blocks TAMPER_RELAX, so it
            // counts as drifted and gets re-asserted.
            if (!rightsByAce.ContainsKey("A:SY") ||
                !HasNone("A:BA", "WP", "SD", "DC", "WD", "WO", "GA"))
                return false;
            foreach (var entry in rightsByAce)
            {
                bool dangerous =
                    entry.Value.Contains("WP") ||
                    entry.Value.Contains("SD") ||
                    entry.Value.Contains("WD") ||
                    entry.Value.Contains("WO");
                if (entry.Key.StartsWith("D:", StringComparison.Ordinal))
                {
                    if (dangerous)
                        return false;
                }
                else if (entry.Key != "A:SY" &&
                         (dangerous || entry.Value.Contains("DC") ||
                          entry.Value.Contains("GA")))
                {
                    return false;
                }
            }
            return true;
        }

        public static bool IsHardened(string serviceName)
        {
            string? sddl = GetServiceDaclSddl(serviceName);
            return sddl != null && IsHardenedSddl(sddl);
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
            var (ok, detail) = SetServiceDacl(
                serviceName, HardenedSddl);
            if (DateTime.UtcNow - lastLogUtc >= TimeSpan.FromMinutes(1))
            {
                log($"TAMPER: service {serviceName} DACL was not " +
                    $"hardened; re-assert {(ok ? "succeeded" : "FAILED")}" +
                    $" ({detail}).");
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
        /// required both DACL relaxes to succeed, so correct-password
        /// TAMPER_RELAX always returned ERROR wherever the agent
        /// service was absent (CI run #45). Detail is a single
        /// pipe-safe line for the ERROR reply; never contains the
        /// password.
        /// </summary>
        public static (bool ok, string detail) RelaxAll(
            Action<string> log)
        {

            (bool ok, string detail) RelaxOne(string serviceName)
            {
                PipeServerGuard.GetServiceProcessId(
                    serviceName, out bool registered);
                if (!registered)
                    return (true, $"{serviceName} not registered, skipped");
                var (ok, detail) = SetServiceDacl(
                    serviceName, RelaxedSddl);
                return ok
                    ? (true, $"{serviceName} relaxed")
                    : (false, detail);
            }

            // Agent first: its watchdog would otherwise restart us.
            var agent = RelaxOne(AgentServiceName);
            var main = RelaxOne(MainServiceName);
            bool ok = agent.ok && main.ok;
            // Pause the watchdog only once relax actually worked;
            // pausing first left a 30-minute unguarded window on
            // failure.
            if (ok)
                Pause(TimeSpan.FromMinutes(30));
            PipeServerGuard.GetServiceProcessId(
                AgentServiceName, out bool agentRegistered);
            bool agentStopped = !agentRegistered;
            if (agentRegistered && ok)
            {
                RunSc($"stop \"{AgentServiceName}\"");
                // Confirm, don't assume: a still-running agent
                // re-hardens both DACLs within seconds and setup
                // then fails despite a SUCCESS reply.
                for (int i = 0; i < 50; i++)
                {
                    uint pid = PipeServerGuard.GetServiceProcessId(
                        AgentServiceName, out _);
                    if (pid == 0) { agentStopped = true; break; }
                    System.Threading.Thread.Sleep(200);
                }
            }
            string detail = $"{agent.detail}; {main.detail}" +
                (agentStopped ? "" : "; agent did not stop");
            log("Tamper protection relax after master-password " +
                $"verification: {detail}; agent stop " +
                (agentRegistered ? "requested." : "skipped."));
            return (ok && agentStopped, detail);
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
                        SetServiceDacl(peerServiceName, HardenedSddl);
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
