using System.Text.Json;
using SecureAppLocker.Core;
using SecureAppLocker.Protocol;

namespace SecureAppLocker.RemoteAgent;

/// <summary>
/// Enrollment state at %ProgramData%\SecureAppLocker\remote-agent.json
/// (same ACL-protected folder as config.dat: SYSTEM + Administrators).
///
/// Written by two parties:
///  - Manager (elevated): RelayUrl + PairingCode + DeviceName, when the
///    admin enters a one-time pairing code from the web app.
///  - This agent: after pairing, DeviceId + DPAPI-protected credential
///    + pinned relay public key; PairingCode is cleared.
///
/// A non-empty PairingCode always means "pair (or re-pair) now", which
/// keeps Manager's side trivial and makes re-pairing after revocation
/// just "enter a fresh code".
/// </summary>
public sealed class AgentConfig
{
    public string RelayUrl { get; set; } = string.Empty;
    public string PairingCode { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public string DeviceId { get; set; } = string.Empty;
    /// <summary>Base64 DPAPI (LocalMachine) blob of the device credential.</summary>
    public string CredentialProtected { get; set; } = string.Empty;
    /// <summary>Pinned relay command-signing public key (PEM, not secret).</summary>
    public string RelayPublicKeyPem { get; set; } = string.Empty;
    /// <summary>Transport announced by the relay at pairing:
    /// "signalr" | "websocket". Empty in configs paired before this
    /// field existed; ResolveTransport then auto-detects.</summary>
    public string Transport { get; set; } = string.Empty;
    public DateTimeOffset? PairedAtUtc { get; set; }

    public bool IsPaired =>
        !string.IsNullOrEmpty(DeviceId) &&
        !string.IsNullOrEmpty(CredentialProtected) &&
        !string.IsNullOrEmpty(RelayPublicKeyPem);

    /// <summary>
    /// Effective transport: an explicit Transport from pairing wins;
    /// otherwise auto-detect — a *.workers.dev relay is the
    /// Cloudflare Workers relay (raw WebSocket), anything else is
    /// the ASP.NET relay (SignalR). The SignalR default keeps
    /// pre-existing paired configs working unchanged.
    /// </summary>
    public string ResolveTransport()
    {
        string? transport = Transport?.Trim();
        if (string.Equals(transport, RelayTransports.WebSocket,
                StringComparison.OrdinalIgnoreCase))
            return RelayTransports.WebSocket;
        if (string.Equals(transport, RelayTransports.SignalR,
                StringComparison.OrdinalIgnoreCase))
            return RelayTransports.SignalR;
        if (Uri.TryCreate(RelayUrl, UriKind.Absolute, out Uri? uri) &&
            uri.Host.EndsWith(".workers.dev", StringComparison.OrdinalIgnoreCase))
            return RelayTransports.WebSocket;
        return RelayTransports.SignalR;
    }

    public string? GetCredential()
    {
        if (string.IsNullOrEmpty(CredentialProtected))
            return null;
        try
        {
            return CryptoHelper.UnprotectLocalData(
                Convert.FromBase64String(CredentialProtected));
        }
        catch
        {
            return null; // corrupt/foreign blob: treat as unpaired
        }
    }

    public void SetCredential(string credential)
    {
        CredentialProtected = Convert.ToBase64String(
            CryptoHelper.ProtectLocalData(credential));
    }

    public void ClearPairing()
    {
        DeviceId = string.Empty;
        CredentialProtected = string.Empty;
        RelayPublicKeyPem = string.Empty;
        Transport = string.Empty;
        PairedAtUtc = null;
    }
}

public static class AgentConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };

    public static string FilePath
    {
        get
        {
            string programData = Environment.GetFolderPath(
                Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(programData, "SecureAppLocker", "remote-agent.json");
        }
    }

    public static AgentConfig Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var config = JsonSerializer.Deserialize<AgentConfig>(
                    File.ReadAllText(FilePath), JsonOptions);
                if (config != null)
                    return config;
            }
        }
        catch
        {
            // Corrupt enrollment file: start clean rather than crash-loop.
            // Manager can rewrite RelayUrl/PairingCode to recover.
        }
        return new AgentConfig { DeviceName = Environment.MachineName };
    }

    public static void Save(AgentConfig config)
    {
        string path = FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(config, JsonOptions));
        File.Move(tmp, path, overwrite: true);
    }

    public static DateTime LastWriteUtc =>
        File.Exists(FilePath) ? File.GetLastWriteTimeUtc(FilePath) : DateTime.MinValue;
}
