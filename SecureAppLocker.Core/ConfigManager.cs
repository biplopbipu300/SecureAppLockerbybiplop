using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace SecureAppLocker.Core
{
    public static class ConfigManager
    {

        public static readonly System.Text.Json.JsonSerializerOptions JsonOptions = new System.Text.Json.JsonSerializerOptions
        {
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
            // A hand-edited or imported config with camelCase keys
            // must not deserialize to an empty default (which then
            // overwrote the real apps list and password hash).
            PropertyNameCaseInsensitive = true,
            WriteIndented = false
        };

        public static string GetConfigFilePath()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appFolder = Path.Combine(programData, "SecureAppLocker");
            
            if (!Directory.Exists(appFolder))
            {
                Directory.CreateDirectory(appFolder);
            }
            
            return Path.Combine(appFolder, "config.dat");
        }

        public static string GetLockoutFilePath()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appFolder = Path.Combine(programData, "SecureAppLocker");

            if (!Directory.Exists(appFolder))
            {
                Directory.CreateDirectory(appFolder);
            }

            return Path.Combine(appFolder, "lockout.dat");
        }

        public static void EnforceSecurityACLs()
        {
            try
            {
                using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                var principal = new System.Security.Principal.WindowsPrincipal(identity);
                bool isSystemOrAdmin = principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator) || 
                                       principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.SystemOperator) ||
                                       identity.IsSystem;

                if (!isSystemOrAdmin)
                {
                    // If not running elevated or as SYSTEM, we cannot manipulate ACLs. Return gracefully.
                    return;
                }

                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string appFolder = Path.Combine(programData, "SecureAppLocker");

                if (!Directory.Exists(appFolder))
                    Directory.CreateDirectory(appFolder);

                // Purge every pre-existing explicit ACE, not just add
                // ours: a standard user who pre-creates this folder
                // under ProgramData would otherwise keep full control
                // of config.dat / remote-agent.json forever. Ownership
                // is taken by Administrators for the same reason.
                SecurePath(appFolder, isDirectory: true);
                foreach (string file in Directory.GetFiles(appFolder))
                {
                    try { SecurePath(file, isDirectory: false); }
                    catch { /* one locked file must not skip the rest */ }
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Gracefully degrade if somehow permissions are strictly blocked despite elevation
            }
        }

        private static void SecurePath(string path, bool isDirectory)
        {
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            InheritanceFlags inheritance = isDirectory
                ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
                : InheritanceFlags.None;

            if (isDirectory)
            {
                var info = new DirectoryInfo(path);
                var security = info.GetAccessControl();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                foreach (FileSystemAccessRule rule in security.GetAccessRules(
                    includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
                    security.RemoveAccessRule(rule);
                security.SetOwner(adminSid);
                security.AddAccessRule(new FileSystemAccessRule(systemSid,
                    FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
                security.AddAccessRule(new FileSystemAccessRule(adminSid,
                    FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
                info.SetAccessControl(security);
            }
            else
            {
                var info = new FileInfo(path);
                var security = info.GetAccessControl();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                foreach (FileSystemAccessRule rule in security.GetAccessRules(
                    includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
                    security.RemoveAccessRule(rule);
                security.SetOwner(adminSid);
                security.AddAccessRule(new FileSystemAccessRule(systemSid,
                    FileSystemRights.FullControl, AccessControlType.Allow));
                security.AddAccessRule(new FileSystemAccessRule(adminSid,
                    FileSystemRights.FullControl, AccessControlType.Allow));
                info.SetAccessControl(security);
            }
        }

        /// <summary>
        /// Coerce a config from disk / IPC / backup into a shape the
        /// service can safely enforce: no null lists or entries (a
        /// JSON null used to crash the process watcher, silently
        /// disabling enforcement), numeric ranges clamped to what
        /// Manager's UI allows, unknown unlock modes folded to
        /// AppSpecific, absurd pause deadlines dropped.
        /// </summary>
        public static LockerConfig Normalize(LockerConfig config)
        {
            config.ProtectedApps = (config.ProtectedApps ?? new System.Collections.Generic.List<AppLockRule>())
                .FindAll(a => a != null && !string.IsNullOrWhiteSpace(a.Name) &&
                              !ProtectedAppDenylist.IsDenied(a.Name, a.OriginalFileName));
            foreach (var app in config.ProtectedApps)
            {
                app.Name = app.Name.Trim();
                app.OriginalFileName = (app.OriginalFileName ?? string.Empty).Trim();
                app.ProductName = (app.ProductName ?? string.Empty).Trim();
            }
            config.TrustedParents = (config.TrustedParents ?? new System.Collections.Generic.List<string>())
                .FindAll(p => !string.IsNullOrWhiteSpace(p));
            config.TrustedCommands = (config.TrustedCommands ?? new System.Collections.Generic.List<TrustedCommandRule>())
                .FindAll(c => c != null && !string.IsNullOrWhiteSpace(c.CommandSnippet));
            foreach (var cmd in config.TrustedCommands)
            {
                cmd.ParentProcess = (cmd.ParentProcess ?? string.Empty).Trim();
                cmd.CommandSnippet = cmd.CommandSnippet.Trim();
            }
            config.UsbKeys = (config.UsbKeys ?? new System.Collections.Generic.List<UsbKeyRule>())
                .FindAll(k => k != null && !string.IsNullOrWhiteSpace(k.KeyHash));

            config.UnlockMode = string.Equals(config.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase)
                ? "Global" : "AppSpecific";
            config.TimeoutMinutes = config.TimeoutMinutes < 0
                ? 5 : Math.Min(config.TimeoutMinutes, 1440);
            config.PollingIntervalMs = Math.Clamp(config.PollingIntervalMs, 50, 2000);
            config.MaxFailedAttempts = Math.Clamp(config.MaxFailedAttempts, 3, 20);
            config.LockoutDurationMinutes = Math.Clamp(config.LockoutDurationMinutes, 1, 60);
            config.MasterPasswordHash = config.MasterPasswordHash ?? string.Empty;
            config.EncryptedRecoveryCode = config.EncryptedRecoveryCode ?? string.Empty;
            config.Language = string.IsNullOrWhiteSpace(config.Language) ? "en" : config.Language.Trim();
            config.HotkeyModifiers &= 0x000F;
            config.HotkeyVirtualKey = Math.Clamp(config.HotkeyVirtualKey, 0, 0xFE);
            if (config.PausedUntilUtc.HasValue &&
                config.PausedUntilUtc.Value > DateTime.UtcNow.AddDays(7))
                config.PausedUntilUtc = null;
            // Empty hash = first-run setup required; protection must
            // not run without a master password to unlock with.
            if (string.IsNullOrEmpty(config.MasterPasswordHash))
                config.IsActive = false;
            return config;
        }

        public static LockerConfig LoadConfig()
        {
            return TryLoadConfig(out LockerConfig config)
                ? config
                : Normalize(new LockerConfig());
        }

        /// <summary>
        /// False when a config file exists but cannot be parsed/read,
        /// so callers with a last-known-good config (the service) can
        /// keep enforcing it instead of silently dropping to an
        /// inactive default because of a torn write or tampering.
        /// A missing file is first run: creates the default, returns true.
        /// </summary>
        public static bool TryLoadConfig(out LockerConfig config)
            => TryLoadConfig(out config, createIfMissing: true);

        /// <param name="createIfMissing">
        /// False for read-only checks (uninstall verification): a
        /// missing file is reported, never created as a side effect.
        /// </param>
        public static bool TryLoadConfig(out LockerConfig config, bool createIfMissing)
        {
            string configPath = GetConfigFilePath();

            if (!File.Exists(configPath))
            {
                if (!createIfMissing)
                {
                    config = Normalize(new LockerConfig());
                    return false;
                }
                try
                {
                    config = CreateDefaultConfig(configPath);
                    return true;
                }
                catch
                {
                    config = Normalize(new LockerConfig());
                    return false;
                }
            }

            if (TryParseConfigFile(configPath, out config))
                return true;

            // config.dat.bak is written on every save as the last
            // known-good copy; until now nothing ever read it, so
            // one torn/corrupt config silently disabled protection
            // AND made TAMPER_RELAX/uninstall verification fail
            // (no hash to verify against). Fall back to it and
            // restore it over the corrupt file when writable.
            string backupPath = configPath + ".bak";
            if (TryParseConfigFile(backupPath, out config))
            {
                Console.WriteLine("config.dat unreadable; recovered from config.dat.bak.");
                try { File.Copy(backupPath, configPath, overwrite: true); }
                catch { /* read-only caller: recovery in memory still counts */ }
                return true;
            }

            config = Normalize(new LockerConfig());
            return false;
        }

        private static bool TryParseConfigFile(string path, out LockerConfig config)
        {
            config = Normalize(new LockerConfig());
            if (!File.Exists(path))
                return false;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var reader = new StreamReader(fs, Encoding.UTF8);
                    string json = reader.ReadToEnd();
                    var parsed = JsonSerializer.Deserialize<LockerConfig>(json, JsonOptions);
                    if (parsed != null)
                    {
                        config = Normalize(parsed);
                        return true;
                    }
                    return false;
                }
                catch (IOException) when (attempt < 2)
                {
                    System.Threading.Thread.Sleep(100);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"Error loading config {path}: {ex.Message}");
                    return false;
                }
            }
            return false;
        }

        private static readonly object SaveLock = new object();

        public static void SaveConfigLocal(LockerConfig config)
        {
            // Watcher thread, pipe handlers and the legacy-password
            // upgrade can all save concurrently; a fixed temp name
            // let them interleave/truncate each other's writes.
            lock (SaveLock)
            {
                SaveConfigLocalLocked(config);
            }
        }

        private static void SaveConfigLocalLocked(LockerConfig config)
        {
            string path = GetConfigFilePath();
            string json = System.Text.Json.JsonSerializer.Serialize(config, JsonOptions);

            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // CRITICAL: Strip Read-Only or Hidden attributes if they exist to prevent UnauthorizedAccessException
            if (File.Exists(path))
            {
                var attributes = File.GetAttributes(path);
                if ((attributes & (FileAttributes.ReadOnly | FileAttributes.Hidden)) != 0)
                {
                    File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly & ~FileAttributes.Hidden);
                }
            }

            // Write to a unique temp file, keep the previous config
            // as config.dat.bak (last known-good for recovery), then
            // atomically replace.
            string tempPath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(tempPath, json);
                if (File.Exists(path))
                {
                    try { File.Copy(path, path + ".bak", overwrite: true); }
                    catch { /* backup is best-effort, never block the save */ }
                }
                File.Move(tempPath, path, overwrite: true);
            }
            finally
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); }
                catch { }
            }
        }

        public static async Task<bool> SaveConfigViaIPCAsync(LockerConfig config)
        {
            // Impersonation level is explicit: the service authenticates
            // this client by impersonating it and requiring an elevated
            // administrator token before accepting UPDATE_CONFIG.
            using var pipeClient = new NamedPipeClientStream(
                ".",
                "SecureAppLocker_ConfigPipe",
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Impersonation);
            
            // If it fails to connect within 2 seconds, it will throw a TimeoutException
            await pipeClient.ConnectAsync(2000);

            // Never hand the full config (password hash included) to a
            // squatter on the config pipe name.
            if (!PipeServerGuard.IsExpectedService(pipeClient, out string guardReason, "SecureAppLockerService", "SecureAppLocker.Service.exe"))
                throw new Exception($"Config pipe server is not the AppLock by Biplop service: {guardReason}");

            string jsonPayload = System.Text.Json.JsonSerializer.Serialize(config, JsonOptions);
            // Shared raw-byte helper (reader+writer on one pipe can
            // lose the reply when the service closes after answering),
            // with a timeout covering write and read.
            using var timeout = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(15));
            string? response = await PipeLineClient.SendAsync(
                pipeClient, $"UPDATE_CONFIG|{jsonPayload}", timeout.Token);
            
            if (response == "SUCCESS")
            {
                return true;
            }
            
            throw new Exception($"Server rejected the config. Response: {response ?? "NULL"}");
        }

        private static LockerConfig CreateDefaultConfig(string configPath)
        {
            // No default password. Empty hash means first-run setup is
            // required; Manager (elevated) forces setting a master
            // password + recovery code, and protection stays inactive
            // until then.
            var defaultConfig = new LockerConfig
            {
                MasterPasswordHash = string.Empty,
                EncryptedRecoveryCode = string.Empty,
                IsActive = false
            };

            SaveConfigLocal(defaultConfig);
            return defaultConfig;
        }
    }
}