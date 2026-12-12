using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureAppLocker.Protocol;

namespace SecureAppLocker.RemoteAgent;

/// <summary>
/// RemoteAgent: outbound-only bridge between the cloud relay and the
/// local SecureAppLocker service.
///
///  - Pairs with a one-time code entered in Manager (enrollment file).
///  - Maintains a SignalR connection to the relay with reconnect/backoff.
///  - Verifies every command envelope (pinned relay ECDSA key, expiry
///    &lt;=60 s, single-use nonce) before touching the local service.
///  - Executes via the existing SecureAppLocker_CommandPipe protocol:
///    REMOTE_LOCK_NOW, REMOTE_UNLOCK|{minutes}|{password},
///    GET_TRAY_STATUS. The master password is verified only by the
///    local service, with its failed-attempt lockout.
///  - No inbound ports, no secrets in logs.
/// </summary>
public sealed class AgentWorker : BackgroundService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    private readonly ILogger<AgentWorker> _logger;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private readonly ConcurrentDictionary<string, long> _seenNonces = new();

    public AgentWorker(ILogger<AgentWorker> logger) => _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        int backoffSeconds = 2;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var config = AgentConfigStore.Load();

                if (string.IsNullOrWhiteSpace(config.RelayUrl))
                {
                    // Remote access not configured yet; poll enrollment file.
                    await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(config.PairingCode))
                {
                    bool paired = await TryPairAsync(config, stoppingToken);
                    await Task.Delay(
                        TimeSpan.FromSeconds(paired ? 1 : 30), stoppingToken);
                    continue;
                }

                if (!config.IsPaired || config.GetCredential() == null)
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken);
                    continue;
                }

                await RunConnectionAsync(config, stoppingToken);
                backoffSeconds = 2; // clean disconnect: reconnect promptly
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    "Remote agent loop error ({Type}): {Message}. Retrying in {Backoff}s.",
                    ex.GetType().Name, ex.Message, backoffSeconds);
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(backoffSeconds), stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                backoffSeconds = Math.Min(backoffSeconds * 2, 60);
            }
        }
    }

    // ---------------------------- pairing ----------------------------

    private async Task<bool> TryPairAsync(AgentConfig config, CancellationToken ct)
    {
        string relay = config.RelayUrl.TrimEnd('/');
        string deviceName = string.IsNullOrWhiteSpace(config.DeviceName)
            ? Environment.MachineName
            : config.DeviceName;
        try
        {
            using var response = await _http.PostAsJsonAsync(
                $"{relay}/api/pair",
                new PairRequest
                {
                    Code = config.PairingCode.Trim(),
                    DeviceName = deviceName,
                    AgentVersion = typeof(AgentWorker).Assembly
                        .GetName().Version?.ToString() ?? "0.1.0",
                },
                JsonOptions, ct);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning(
                    "Pairing rejected by relay ({Status}). Code may be expired; " +
                    "generate a new one in the web app and re-enter it in Manager.",
                    (int)response.StatusCode);
                return false;
            }

            var pair = await response.Content.ReadFromJsonAsync<PairResponse>(JsonOptions, ct);
            if (pair == null || string.IsNullOrEmpty(pair.DeviceCredential))
            {
                _logger.LogWarning("Pairing response from relay was incomplete.");
                return false;
            }

            config.DeviceId = pair.DeviceId;
            config.SetCredential(pair.DeviceCredential);
            config.RelayPublicKeyPem = pair.RelayPublicKeyPem;
            config.PairedAtUtc = DateTimeOffset.UtcNow;
            config.PairingCode = string.Empty; // one-time code consumed
            AgentConfigStore.Save(config);
            _logger.LogInformation("Paired with relay as device {DeviceId}.", pair.DeviceId);
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning("Pairing attempt failed ({Type}): {Message}",
                ex.GetType().Name, ex.Message);
            return false;
        }
    }

    // --------------------------- connection --------------------------

    private async Task RunConnectionAsync(AgentConfig config, CancellationToken ct)
    {
        string relay = config.RelayUrl.TrimEnd('/');
        string credential = config.GetCredential()!;
        DateTime configStamp = AgentConfigStore.LastWriteUtc;
        var revoked = new TaskCompletionSource();

        await using var connection = new HubConnectionBuilder()
            .WithUrl($"{relay}/hubs/device", options =>
            {
                options.Headers["X-Device-Id"] = config.DeviceId;
                options.Headers["X-Device-Credential"] = credential;
            })
            .AddJsonProtocol(options =>
            {
                options.PayloadSerializerOptions.PropertyNamingPolicy =
                    JsonNamingPolicy.CamelCase;
                options.PayloadSerializerOptions.PropertyNameCaseInsensitive = true;
            })
            .WithAutomaticReconnect(new[]
            {
                TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5),
                TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30),
                TimeSpan.FromSeconds(60),
            })
            .Build();

        connection.On<CommandEnvelope, CommandResult>(
            "ExecuteCommand", envelope => ExecuteCommandAsync(config, envelope));
        connection.On("Revoked", () =>
        {
            _logger.LogWarning("Device was unpaired/revoked by the admin. Clearing pairing.");
            var current = AgentConfigStore.Load();
            current.ClearPairing();
            AgentConfigStore.Save(current);
            revoked.TrySetResult();
        });
        connection.Reconnected += async _ =>
        {
            _logger.LogInformation("Reconnected to relay.");
            await ReportStatusAsync(connection, ct);
        };

        await connection.StartAsync(ct);
        _logger.LogInformation("Connected to relay at {Relay}.", relay);
        await ReportStatusAsync(connection, ct);

        // Periodic status + enrollment-file watch. If Manager writes a
        // new pairing code / relay URL, drop the connection and let the
        // outer loop re-pair / reconnect with the new settings.
        while (!ct.IsCancellationRequested && !revoked.Task.IsCompleted)
        {
            await Task.Delay(TimeSpan.FromSeconds(15), ct);
            if (AgentConfigStore.LastWriteUtc != configStamp)
            {
                var current = AgentConfigStore.Load();
                if (!string.IsNullOrWhiteSpace(current.PairingCode) ||
                    !string.Equals(current.RelayUrl, config.RelayUrl,
                        StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogInformation("Enrollment changed; restarting connection.");
                    return;
                }
                configStamp = AgentConfigStore.LastWriteUtc;
            }
            if (connection.State == HubConnectionState.Connected)
                await ReportStatusAsync(connection, ct);
        }
    }

    private async Task ReportStatusAsync(HubConnection connection, CancellationToken ct)
    {
        try
        {
            var status = await QueryStatusAsync(ct);
            if (status != null)
                await connection.InvokeAsync("ReportStatus", status, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug("Status report failed: {Message}", ex.Message);
        }
    }

    // ---------------------------- commands ---------------------------

    private async Task<CommandResult> ExecuteCommandAsync(
        AgentConfig config, CommandEnvelope envelope)
    {
        CommandResult Fail(string code, string message) => new()
        {
            CommandId = envelope.Id, Success = false, Code = code, Message = message,
        };

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (!string.Equals(envelope.DeviceId, config.DeviceId, StringComparison.Ordinal))
            return Fail("wrong_device", "Command was addressed to another device.");
        if (envelope.ExpiresAtUnix < now || envelope.IssuedAtUnix > now + 30 ||
            envelope.ExpiresAtUnix - envelope.IssuedAtUnix > 60)
            return Fail("expired", "Command expired before it could run.");
        PruneNonces(now);
        if (!_seenNonces.TryAdd(envelope.Nonce, envelope.ExpiresAtUnix))
            return Fail("replay", "Command nonce was already used.");
        if (!CommandSigning.Verify(config.RelayPublicKeyPem, envelope))
            return Fail("bad_signature", "Command signature verification failed.");

        try
        {
            switch (envelope.Type)
            {
                case CommandTypes.Lock:
                {
                    string? reply = await SendPipeAsync("REMOTE_LOCK_NOW");
                    return reply == "SUCCESS"
                        ? new CommandResult
                        {
                            CommandId = envelope.Id, Success = true, Code = "ok",
                            Message = "Locked.", Status = await QueryStatusAsync(default),
                        }
                        : Fail("service_unavailable", "Local service did not confirm the lock.");
                }
                case CommandTypes.Unlock:
                {
                    // Pipe protocol is line-based; a newline in the
                    // password cannot be represented (same limitation as
                    // the local prompt path).
                    if (string.IsNullOrEmpty(envelope.Password) ||
                        envelope.Password.Contains('\n') ||
                        envelope.Password.Contains('\r'))
                        return Fail("invalid_password", "Invalid master password.");

                    int minutes = Math.Clamp(envelope.Minutes, 1, 240);
                    string? reply = await SendPipeAsync(
                        $"REMOTE_UNLOCK|{minutes}|{envelope.Password}");
                    envelope.Password = null;

                    if (reply == "SUCCESS")
                    {
                        return new CommandResult
                        {
                            CommandId = envelope.Id, Success = true, Code = "ok",
                            Message = $"Unlocked for {minutes} minutes.",
                            Status = await QueryStatusAsync(default),
                        };
                    }
                    if (reply != null && reply.StartsWith("LOCKED_OUT|", StringComparison.Ordinal))
                    {
                        int.TryParse(reply.AsSpan("LOCKED_OUT|".Length), out int seconds);
                        return new CommandResult
                        {
                            CommandId = envelope.Id, Success = false,
                            Code = "locked_out", LockoutSeconds = seconds,
                            Message = "Too many failed attempts on the device.",
                        };
                    }
                    if (reply != null && reply.StartsWith("INVALID", StringComparison.Ordinal))
                        return Fail("invalid_password", "Invalid master password.");
                    return Fail("service_unavailable", "Local service did not respond.");
                }
                case CommandTypes.Status:
                {
                    var status = await QueryStatusAsync(default);
                    return status == null
                        ? Fail("service_unavailable", "Local service did not respond.")
                        : new CommandResult
                        {
                            CommandId = envelope.Id, Success = true, Code = "ok",
                            Message = "Status reported.", Status = status,
                        };
                }
                default:
                    return Fail("unknown_command", "Unknown command type.");
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Command {Type} failed ({ErrorType}): {Message}",
                envelope.Type, ex.GetType().Name, ex.Message);
            return Fail("service_unavailable", "Local service is unavailable.");
        }
        finally
        {
            envelope.Password = null;
        }
    }

    private void PruneNonces(long nowUnix)
    {
        foreach (var entry in _seenNonces)
        {
            if (entry.Value < nowUnix)
                _seenNonces.TryRemove(entry.Key, out _);
        }
    }

    // ------------------------- local service -------------------------

    private async Task<DeviceStatus?> QueryStatusAsync(CancellationToken ct)
    {
        string? reply = await SendPipeAsync("GET_TRAY_STATUS", ct);
        if (string.IsNullOrEmpty(reply))
            return null;

        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string part in reply.Split(';'))
        {
            int eq = part.IndexOf('=');
            if (eq > 0)
                fields[part[..eq]] = part[(eq + 1)..];
        }

        DateTimeOffset? FromMs(string key) =>
            fields.TryGetValue(key, out string? raw) &&
            long.TryParse(raw, out long ms) && ms > 0
                ? DateTimeOffset.FromUnixTimeMilliseconds(ms)
                : null;

        bool active = fields.TryGetValue("ACTIVE", out string? a) && a == "1";
        bool usb = fields.TryGetValue("USB", out string? u) && u == "1";
        var pausedUntil = FromMs("PAUSED_UNTIL");
        var unlockedUntil = FromMs("GLOBAL_UNTIL");
        var now = DateTimeOffset.UtcNow;
        bool locked = active && !usb &&
            !(pausedUntil > now) && !(unlockedUntil > now);

        return new DeviceStatus
        {
            ProtectionActive = active,
            Locked = locked,
            PausedUntilUtc = pausedUntil,
            UnlockedUntilUtc = unlockedUntil,
            UsbUnlocked = usb,
            ReportedAtUtc = now,
        };
    }

    private static async Task<string?> SendPipeAsync(
        string request, CancellationToken ct = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        using var client = new NamedPipeClientStream(
            ".", "SecureAppLocker_CommandPipe",
            PipeDirection.InOut, PipeOptions.Asynchronous);
        await client.ConnectAsync(3000, timeout.Token);
        using var writer = new StreamWriter(client) { AutoFlush = true };
        using var reader = new StreamReader(client);
        await writer.WriteLineAsync(request.AsMemory(), timeout.Token);
        return await reader.ReadLineAsync(timeout.Token);
    }
}
