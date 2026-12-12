using System;
using System.Collections.Generic;

namespace SecureAppLocker.Core
{
    public class AppLockRule
    {
        public string Name { get; set; } = string.Empty;
        public bool IsEnabled { get; set; } = true;
        public string OriginalFileName { get; set; } = string.Empty;
        public string ProductName { get; set; } = string.Empty;
    }

    public class AuditLogEntry
    {
        public DateTime Timestamp { get; set; }
        public string AppKey { get; set; } = string.Empty;
        public string ParentProcess { get; set; } = string.Empty;
        public string CommandLine { get; set; } = string.Empty;
    }

    public class TrustedCommandRule
    {
        public string ParentProcess { get; set; } = string.Empty;
        public string CommandSnippet { get; set; } = string.Empty;
    }

    public class UsbKeyRule
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Label { get; set; } = string.Empty;
        public string HardwareId { get; set; } = string.Empty;
        public string VolumeGuid { get; set; } = string.Empty;
        public string KeyHash { get; set; } = string.Empty;
        public DateTime AddedAtUtc { get; set; } = DateTime.UtcNow;
    }

    public class LockerConfig
    {
        public List<AppLockRule> ProtectedApps { get; set; } = new List<AppLockRule>();
        public List<string> TrustedParents { get; set; } = new List<string>();
        
        public List<TrustedCommandRule> TrustedCommands { get; set; } = new List<TrustedCommandRule>();
        
        public string UnlockMode { get; set; } = "AppSpecific";
        public int TimeoutMinutes { get; set; } = 5;
        public int PollingIntervalMs { get; set; } = 300;
        // PBKDF2 hash (see PasswordHasher). Empty = first-run setup
        // required; there is no default password. Legacy installs may
        // hold a DPAPI blob here until upgraded on successful verify.
        public string MasterPasswordHash { get; set; } = string.Empty;
        // PBKDF2 hash of the recovery code (name kept for config compat).
        public string EncryptedRecoveryCode { get; set; } = string.Empty;
        // Protection stays off until a master password has been set.
        public bool IsActive { get; set; } = false;
        public bool EnableLogging { get; set; } = true;
        public bool AutoUnlockOnMatch { get; set; } = false;
        public string Language { get; set; } = "en";
        public DateTime? PausedUntilUtc { get; set; } = null;
        public List<UsbKeyRule> UsbKeys { get; set; } = new List<UsbKeyRule>();
        public bool EnableFailedAttemptLockout { get; set; } = true;
        public int MaxFailedAttempts { get; set; } = 5;
        public int LockoutDurationMinutes { get; set; } = 5;

        // Global hotkey that locks immediately (sends LOCK_NOW to the service).
        // HotkeyModifiers uses Win32 RegisterHotKey modifier bits:
        // MOD_ALT=0x0001, MOD_CONTROL=0x0002, MOD_SHIFT=0x0004, MOD_WIN=0x0008.
        // Default is Ctrl+Alt+L (0x0003, virtual-key 0x4C = 'L').
        public bool HotkeyEnabled { get; set; } = true;
        public int HotkeyModifiers { get; set; } = 0x0003;
        public int HotkeyVirtualKey { get; set; } = 0x4C;
    }
}
