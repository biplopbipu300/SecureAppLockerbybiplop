namespace SecureAppLocker.Protocol;

/// <summary>
/// Wire protocol between Relay, RemoteAgent, and the web app.
/// JSON over HTTPS (web API + pairing) and SignalR (device hub).
/// Property names serialize camelCase (System.Text.Json web defaults
/// on the relay; the agent configures the same options).
/// </summary>
public static class CommandTypes
{
    public const string Lock = "lock";
    public const string Unlock = "unlock";
    /// <summary>Timed pause (protection suspended, then auto-rearms).
    /// Carries password + minutes exactly like <see cref="Unlock"/>
    /// and requires the same canUnlock permission.</summary>
    public const string Pause = "pause";
    public const string Status = "status";
}

/// <summary>
/// Device-connection transports. The ASP.NET relay speaks SignalR;
/// the Cloudflare Workers relay speaks raw WebSocket (JSON text
/// frames carrying the same envelopes/results/status). The relay
/// announces its transport in <see cref="PairResponse.Transport"/>;
/// the agent persists it and can also auto-detect it from the relay
/// URL when it is absent.
/// </summary>
public static class RelayTransports
{
    public const string SignalR = "signalr";
    public const string WebSocket = "websocket";
}

/// <summary>
/// One remote command, created and ECDSA-signed by the relay,
/// verified by the agent before anything touches the local service.
/// Expires at most 60 seconds after issue; nonce is single-use
/// (agent keeps a replay cache). The unlock master password rides
/// inside <see cref="Password"/> only for the transit relay -> agent
/// over TLS; the relay never persists or logs it, and only the local
/// Windows service verifies it (with its failed-attempt lockout).
/// </summary>
public sealed class CommandEnvelope
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string DeviceId { get; set; } = string.Empty;
    /// <summary>lock | unlock | pause | status (see <see cref="CommandTypes"/>).</summary>
    public string Type { get; set; } = string.Empty;
    /// <summary>Duration in minutes (unlock/pause only; clamped 1..240).</summary>
    public int Minutes { get; set; }
    /// <summary>Device master password (unlock/pause only). Never logged/stored.</summary>
    public string? Password { get; set; }
    public long IssuedAtUnix { get; set; }
    public long ExpiresAtUnix { get; set; }
    public string Nonce { get; set; } = string.Empty;
    /// <summary>Base64 ECDSA P-256 signature over the canonical form.</summary>
    public string Signature { get; set; } = string.Empty;
}

public sealed class CommandResult
{
    public string CommandId { get; set; } = string.Empty;
    public bool Success { get; set; }
    /// <summary>Machine-readable outcome: ok, invalid_password,
    /// locked_out, expired, replay, bad_signature, service_unavailable,
    /// unknown_command. Never contains secrets.</summary>
    public string Code { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    /// <summary>Seconds remaining when Code == locked_out.</summary>
    public int? LockoutSeconds { get; set; }
    public DeviceStatus? Status { get; set; }
}

/// <summary>Snapshot reported by the agent from the local service.</summary>
public sealed class DeviceStatus
{
    /// <summary>Protection switch on the PC (service IsActive).</summary>
    public bool ProtectionActive { get; set; }
    /// <summary>True when apps are currently locked (no live
    /// unlock of any kind and no pause).</summary>
    public bool Locked { get; set; }
    public DateTimeOffset? PausedUntilUtc { get; set; }
    /// <summary>Global unlock expiry (remote unlock, or global-mode
    /// local unlock): every protected app is open until then.</summary>
    public DateTimeOffset? UnlockedUntilUtc { get; set; }
    /// <summary>Latest expiry of an unlock granted locally on the PC
    /// with the master password (per-app mode included). Lets the
    /// web app show "Unlocked on PC" instead of a stale "Locked"
    /// after a relay lock is undone at the keyboard. Null when no
    /// local unlock is live; older agents simply omit it.</summary>
    public DateTimeOffset? LocalUnlockedUntilUtc { get; set; }
    public bool UsbUnlocked { get; set; }
    public DateTimeOffset ReportedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>Agent -> relay pairing redemption (POST /api/pair).</summary>
public sealed class PairRequest
{
    public string Code { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string? AgentVersion { get; set; }
}

/// <summary>Relay -> agent pairing result. Credential and relay public
/// key are shown exactly once; the agent DPAPI-protects them at rest.
/// The relay stores only a SHA-256 hash of the credential.</summary>
public sealed class PairResponse
{
    public string DeviceId { get; set; } = string.Empty;
    public string DeviceCredential { get; set; } = string.Empty;
    /// <summary>PEM SubjectPublicKeyInfo of the relay command-signing key.
    /// The agent pins this and rejects commands signed by any other key.</summary>
    public string RelayPublicKeyPem { get; set; } = string.Empty;
    /// <summary>Transport this relay expects the agent to connect with:
    /// "signalr" | "websocket" (see <see cref="RelayTransports"/>).
    /// Null/absent from older relays; the agent then auto-detects
    /// from the relay URL.</summary>
    public string? Transport { get; set; }
}
