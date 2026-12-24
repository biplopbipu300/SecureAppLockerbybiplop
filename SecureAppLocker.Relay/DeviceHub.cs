using System.Threading.Channels;
using Microsoft.AspNetCore.SignalR;
using SecureAppLocker.Protocol;

namespace SecureAppLocker.Relay;

/// <summary>
/// SignalR hub the Windows RemoteAgent connects to (outbound from the
/// PC; no inbound ports on the device). Authentication is the device
/// credential issued at pairing, sent as headers on connect and
/// checked against its stored SHA-256 hash. Commands are pushed to
/// the agent as client invocations ("ExecuteCommand") whose return
/// value is the CommandResult; the agent reports status via
/// "ReportStatus". The web app never connects here (it uses the HTTP
/// API + SSE), so this hub is device-only.
/// </summary>
public sealed class DeviceHub : Hub
{
    public const string DeviceIdHeader = "X-Device-Id";
    public const string DeviceCredentialHeader = "X-Device-Credential";

    private readonly RelayStore _store;
    private readonly DeviceConnections _connections;
    private readonly EventBroadcaster _events;
    private readonly RateLimiter _limiter;
    private readonly ILogger<DeviceHub> _logger;

    public DeviceHub(RelayStore store, DeviceConnections connections,
        EventBroadcaster events, RateLimiter limiter, ILogger<DeviceHub> logger)
    {
        _store = store;
        _connections = connections;
        _events = events;
        _limiter = limiter;
        _logger = logger;
    }

    private string? DeviceId => Context.Items.TryGetValue("deviceId", out var v) ? v as string : null;

    public override Task OnConnectedAsync()
    {
        var http = Context.GetHttpContext();
        string? deviceId = http?.Request.Headers[DeviceIdHeader].FirstOrDefault();
        string? credential = http?.Request.Headers[DeviceCredentialHeader].FirstOrDefault();

        string ip = http?.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (!_limiter.TryAcquire($"hub:{ip}", maxAttempts: 60,
                window: TimeSpan.FromMinutes(5)))
        {
            _logger.LogWarning("Rejected device hub connection (rate limited).");
            Context.Abort();
            return Task.CompletedTask;
        }

        RelayDevice? device = null;
        if (!string.IsNullOrEmpty(deviceId) && !string.IsNullOrEmpty(credential))
        {
            device = _store.Read(data => data.Devices.FirstOrDefault(d =>
                d.Id == deviceId && !d.Revoked &&
                Tokens.MatchesHash(credential, d.CredentialHash)));
        }

        if (device == null)
        {
            // Unknown/revoked device or bad credential: drop the
            // connection. Deliberately no detail about which part failed.
            _logger.LogWarning("Rejected device hub connection (bad credential or revoked).");
            Context.Abort();
            return Task.CompletedTask;
        }

        Context.Items["deviceId"] = device.Id;
        _connections.Set(device.Id, Context.ConnectionId);
        _store.Mutate(data =>
        {
            var d = data.Devices.FirstOrDefault(x => x.Id == device.Id);
            if (d != null) d.LastSeenUtc = DateTimeOffset.UtcNow;
        });
        _store.Audit($"device:{device.Name}", "device_online", "ok", device);
        _events.PublishDevicesChanged();
        return base.OnConnectedAsync();
    }

    public override Task OnDisconnectedAsync(Exception? exception)
    {
        if (DeviceId is { } deviceId)
        {
            _connections.Remove(deviceId, Context.ConnectionId);
            _store.Mutate(data =>
            {
                var d = data.Devices.FirstOrDefault(x => x.Id == deviceId);
                if (d != null) d.LastSeenUtc = DateTimeOffset.UtcNow;
            });
            _events.PublishDevicesChanged();
        }
        return base.OnDisconnectedAsync(exception);
    }

    /// <summary>Agent -> relay status snapshot (on connect + periodic).</summary>
    public Task ReportStatus(DeviceStatus? status)
    {
        if (DeviceId is not { } deviceId || status == null)
            return Task.CompletedTask;

        var now = DateTimeOffset.UtcNow;
        if (status.PausedUntilUtc is { } paused &&
            (paused < now.AddDays(-1) || paused > now.AddDays(7)))
            status.PausedUntilUtc = null;
        if (status.UnlockedUntilUtc is { } unlocked &&
            (unlocked < now.AddDays(-1) || unlocked > now.AddDays(7)))
            status.UnlockedUntilUtc = null;
        if (status.LocalUnlockedUntilUtc is { } localUnlocked &&
            (localUnlocked < now.AddDays(-1) || localUnlocked > now.AddDays(7)))
            status.LocalUnlockedUntilUtc = null;
        status.ReportedAtUtc = now;
        _store.Mutate(data =>
        {
            var d = data.Devices.FirstOrDefault(x => x.Id == deviceId);
            if (d != null && !d.Revoked)
            {
                d.LastStatus = status;
                d.LastSeenUtc = DateTimeOffset.UtcNow;
            }
        });
        _events.PublishDevicesChanged();
        return Task.CompletedTask;
    }
}

/// <summary>
/// Server-Sent Events fan-out for the web app: a lightweight "devices
/// changed" ping; the client then refetches /api/devices. Avoids
/// shipping the SignalR JS client in the PWA shell (&lt;100 KB budget)
/// while keeping status live without polling.
/// </summary>
public sealed class EventBroadcaster
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, Channel<string>> _subscribers = new();

    public (Guid Id, ChannelReader<string> Reader) Subscribe()
    {
        var channel = Channel.CreateBounded<string>(
            new BoundedChannelOptions(16) { FullMode = BoundedChannelFullMode.DropOldest });
        var id = Guid.NewGuid();
        _subscribers[id] = channel;
        return (id, channel.Reader);
    }

    public void Unsubscribe(Guid id)
    {
        if (_subscribers.TryRemove(id, out var channel))
            channel.Writer.TryComplete();
    }

    public void PublishDevicesChanged()
    {
        foreach (var channel in _subscribers.Values)
            channel.Writer.TryWrite("devices");
    }
}
