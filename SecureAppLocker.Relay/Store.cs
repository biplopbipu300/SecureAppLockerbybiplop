using System.Security.Cryptography;
using System.Text.Json;
using SecureAppLocker.Protocol;

namespace SecureAppLocker.Relay;

// ---------------------------------------------------------------------
// Relay data model + storage.
//
// Storage choice: a single JSON file (relay-data.json in the data
// directory), guarded by a lock, written atomically (tmp + move).
// Rationale: this relay is single-instance by design (one admin,
// family/team scale — see docs/DESIGN.md), so a database server or
// SQLite dependency buys little and adds deployment/migration cost.
// Trade-off, documented in docs/RELAY-DEPLOY.md: run exactly ONE
// relay instance against a data directory; back up that directory.
// Secrets at rest: account passwords are PBKDF2 hashes; session
// tokens, device credentials, and pairing codes are SHA-256 hashes.
// Device master passwords are never stored (they transit in a signed
// command envelope to the PC and are verified only there).
// ---------------------------------------------------------------------

public sealed class RelayUser
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    /// <summary>Admin | User</summary>
    public string Role { get; set; } = "User";
    public bool Disabled { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public bool IsAdmin => Role == "Admin";
}

public sealed class RelayDevice
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    /// <summary>SHA-256 hash of the device credential (raw shown once).</summary>
    public string CredentialHash { get; set; } = string.Empty;
    public string? AgentVersion { get; set; }
    public DateTimeOffset PairedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastSeenUtc { get; set; }
    public bool Revoked { get; set; }
    public DeviceStatus? LastStatus { get; set; }
}

/// <summary>Which user may do what with which device. Admins implicitly
/// have full access to every device; assignments govern regular users.</summary>
public sealed class DeviceAssignment
{
    public string DeviceId { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public bool CanView { get; set; } = true;
    public bool CanLock { get; set; }
    public bool CanUnlock { get; set; }
}

public sealed class PairingCode
{
    /// <summary>SHA-256 hash of the normalized code (raw shown once).</summary>
    public string CodeHash { get; set; } = string.Empty;
    public string CreatedByUserId { get; set; } = string.Empty;
    /// <summary>User the paired device is assigned to (may be the admin).</summary>
    public string OwnerUserId { get; set; } = string.Empty;
    public bool CanView { get; set; } = true;
    public bool CanLock { get; set; } = true;
    public bool CanUnlock { get; set; }
    public DateTimeOffset ExpiresAtUtc { get; set; }
    public DateTimeOffset? RedeemedAtUtc { get; set; }
}

public sealed class RelaySession
{
    /// <summary>SHA-256 hash of the cookie token.</summary>
    public string TokenHash { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public DateTimeOffset ExpiresAtUtc { get; set; }
}

public sealed class AuditEntry
{
    public DateTimeOffset AtUtc { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>Username, "device:&lt;name&gt;", or "system".</summary>
    public string Actor { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string? DeviceId { get; set; }
    public string? DeviceName { get; set; }
    public string Result { get; set; } = string.Empty;
    public string? Detail { get; set; }
}

public sealed class RelayData
{
    public List<RelayUser> Users { get; set; } = new();
    public List<RelayDevice> Devices { get; set; } = new();
    public List<DeviceAssignment> Assignments { get; set; } = new();
    public List<PairingCode> PairingCodes { get; set; } = new();
    public List<RelaySession> Sessions { get; set; } = new();
    public List<AuditEntry> Audit { get; set; } = new();
}

public sealed class RelayStore
{
    private const int MaxAuditEntries = 5000;
    private readonly object _gate = new();
    private readonly string _filePath;
    private readonly JsonSerializerOptions _json = new() { WriteIndented = true };
    private RelayData _data;

    public RelayStore(string dataDirectory)
    {
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "relay-data.json");
        _data = Load();
    }

    private RelayData Load()
    {
        if (!File.Exists(_filePath))
            return new RelayData();
        string json = File.ReadAllText(_filePath);
        var data = JsonSerializer.Deserialize<RelayData>(json, _json) ?? new RelayData();
        // A hand-edited / partially migrated file must not NRE the
        // whole relay on first use. (Unparseable JSON still fails
        // startup loudly rather than reopening first-run setup.)
        data.Users ??= new();
        data.Devices ??= new();
        data.Assignments ??= new();
        data.PairingCodes ??= new();
        data.Sessions ??= new();
        data.Audit ??= new();
        return data;
    }

    /// <summary>Run <paramref name="work"/> under the store lock and
    /// persist afterwards. All reads/writes go through here so the
    /// in-memory model and the file never diverge.</summary>
    public T Mutate<T>(Func<RelayData, T> work)
    {
        lock (_gate)
        {
            T result = work(_data);
            Prune(_data);
            Save();
            return result;
        }
    }

    public void Mutate(Action<RelayData> work) =>
        Mutate<object?>(data => { work(data); return null; });

    /// <summary>Read-only access under the lock (no save).</summary>
    public T Read<T>(Func<RelayData, T> work)
    {
        lock (_gate)
        {
            return work(_data);
        }
    }

    public void Audit(string actor, string action, string result,
        RelayDevice? device = null, string? detail = null)
    {
        // Cap every field: some inputs are attacker-controlled
        // (e.g. the username on a failed login).
        static string Cap(string? value, int max) =>
            value == null ? string.Empty
            : value.Length > max ? value[..max] : value;
        Mutate(data => data.Audit.Add(new AuditEntry
        {
            Actor = Cap(actor, 128),
            Action = Cap(action, 64),
            Result = Cap(result, 64),
            DeviceId = device?.Id,
            DeviceName = device == null ? null : Cap(device.Name, 64),
            Detail = detail == null ? null : Cap(detail, 256),
        }));
    }

    private void Prune(RelayData data)
    {
        var now = DateTimeOffset.UtcNow;
        data.Sessions.RemoveAll(s => s.ExpiresAtUtc <= now);
        data.PairingCodes.RemoveAll(p =>
            p.ExpiresAtUtc <= now.AddHours(-1) || p.RedeemedAtUtc != null);
        if (data.Audit.Count > MaxAuditEntries)
            data.Audit.RemoveRange(0, data.Audit.Count - MaxAuditEntries);
    }

    private void Save()
    {
        string tmp = _filePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_data, _json));
        if (!OperatingSystem.IsWindows())
        {
            // Hashes + audit trail: owner-only on Unix.
            File.SetUnixFileMode(tmp,
                UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        File.Move(tmp, _filePath, overwrite: true);
    }
}

/// <summary>Owns the relay ECDSA command-signing key. Source order:
/// RELAY_SIGNING_KEY_PEM env var, else signing-key.pem in the data
/// directory (generated on first run). Losing/rotating this key means
/// agents reject commands until re-paired — back it up with the data.</summary>
public sealed class SigningKeyProvider : IDisposable
{
    public ECDsa Key { get; }
    public string PublicKeyPem { get; }

    public SigningKeyProvider(string dataDirectory)
    {
        string? envPem = Environment.GetEnvironmentVariable("RELAY_SIGNING_KEY_PEM");
        if (!string.IsNullOrWhiteSpace(envPem))
        {
            Key = CommandSigning.ImportPrivateKeyPem(envPem.Replace("\\n", "\n"));
        }
        else
        {
            string keyPath = Path.Combine(dataDirectory, "signing-key.pem");
            if (File.Exists(keyPath))
            {
                Key = CommandSigning.ImportPrivateKeyPem(File.ReadAllText(keyPath));
            }
            else
            {
                Key = CommandSigning.CreateKey();
                Directory.CreateDirectory(dataDirectory);
                if (OperatingSystem.IsWindows())
                {
                    File.WriteAllText(keyPath, CommandSigning.ExportPrivateKeyPem(Key));
                }
                else
                {
                    // Create owner-only from the first byte; writing
                    // then chmod-ing leaves a readable window.
                    var options = new FileStreamOptions
                    {
                        Mode = FileMode.CreateNew,
                        Access = FileAccess.Write,
                        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    };
                    using var stream = new FileStream(keyPath, options);
                    using var writer = new StreamWriter(stream);
                    writer.Write(CommandSigning.ExportPrivateKeyPem(Key));
                }
            }
        }
        PublicKeyPem = CommandSigning.ExportPublicKeyPem(Key);
    }

    public void Dispose() => Key.Dispose();
}

/// <summary>Live device presence: deviceId -> SignalR connectionId.
/// In-memory only; a relay restart simply marks devices offline until
/// their agents reconnect (they do, with backoff).</summary>
public sealed class DeviceConnections
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _byDevice = new();

    public void Set(string deviceId, string connectionId) => _byDevice[deviceId] = connectionId;

    public void Remove(string deviceId, string connectionId)
    {
        // Only remove if this connection is still the registered one
        // (a reconnect may already have replaced it).
        ((IDictionary<string, string>)_byDevice).Remove(
            new KeyValuePair<string, string>(deviceId, connectionId));
    }

    public bool TryGet(string deviceId, out string connectionId) =>
        _byDevice.TryGetValue(deviceId, out connectionId!);

    public bool IsOnline(string deviceId) => _byDevice.ContainsKey(deviceId);
}

/// <summary>Tiny fixed-window rate limiter for login/pairing attempts.</summary>
public sealed class RateLimiter
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, List<DateTimeOffset>> _hits = new();

    /// <returns>True if the attempt is allowed (and records it).</returns>
    public bool TryAcquire(string key, int maxAttempts, TimeSpan window)
    {
        var now = DateTimeOffset.UtcNow;
        // Bound memory: attacker-chosen keys (IP+username) would
        // otherwise accumulate forever.
        if (_hits.Count > 4096)
        {
            foreach (var entry in _hits)
            {
                lock (entry.Value)
                {
                    entry.Value.RemoveAll(t => t <= now.AddHours(-1));
                    if (entry.Value.Count == 0)
                        _hits.TryRemove(entry.Key, out _);
                }
            }
        }
        var list = _hits.GetOrAdd(key, _ => new List<DateTimeOffset>());
        lock (list)
        {
            list.RemoveAll(t => t <= now - window);
            if (list.Count >= maxAttempts)
                return false;
            list.Add(now);
            return true;
        }
    }
}
