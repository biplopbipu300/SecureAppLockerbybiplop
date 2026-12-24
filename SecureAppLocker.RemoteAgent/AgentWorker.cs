using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net.Http.Json;
using System.Net.WebSockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SecureAppLocker.Core;
using SecureAppLocker.Protocol;

namespace SecureAppLocker.RemoteAgent;

/// <summary>
/// RemoteAgent: outbound-only bridge between the cloud relay and the
/// local SecureAppLocker service.
///
///  - Pairs with a one-time code entered in Manager (enrollment file).
///  - Maintains a connection to the relay with reconnect/backoff:
///    SignalR for the ASP.NET relay, raw WebSocket for the
///    Cloudflare Workers relay (see AgentConfig.ResolveTransport).
///  - Verifies every command envelope (pinned relay ECDSA key, expiry
///    &lt;=60 s, single-use nonce) before touching the local service.
///  - Executes via the existing SecureAppLocker_CommandPipe protocol:
///    REMOTE_LOCK_NOW, REMOTE_UNLOCK|{minutes}|{password},
    ///    REMOTE_PAUSE|{minutes}|{password},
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
    private readonly HttpClient _http = new(
        new HttpClientHandler { AllowAutoRedirect = false })
    { Timeout = TimeSpan.FromSeconds(30) };
    private DateTimeOffset _lastWebSocketFrameUtc = DateTimeOffset.UtcNow;
    private readonly ConcurrentDictionary<string, long> _seenNonces = new();

    public AgentWorker(ILogger<AgentWorker> logger) => _logger = logger;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Mutual tamper guard: keep the main service alive
        // (restart if stopped, re-register if deleted). Runs even
        // when remote access is not configured, so local
        // protection survives force-uninstall attempts.
        string serviceExe = Path.Combine(
            Path.GetDirectoryName(AppContext.BaseDirectory.TrimEnd(
                Path.DirectorySeparatorChar)) ?? AppContext.BaseDirectory,
            "Service", "SecureAppLocker.Service.exe");
        _ = Task.Run(() => ServiceTamperGuard.WatchPeerAsync(
            "SecureAppLockerService",
            "AppLock by Biplop Service",
            serviceExe,
            msg => _logger.LogWarning("{Message}", msg),
            stoppingToken,
            ServiceTamperGuard.AgentServiceName), stoppingToken);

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

                if (!IsValidRelayUrl(config.RelayUrl))
                {
                    // Pairing codes, device credentials and unlock
                    // passwords must never travel over plain HTTP
                    // (loopback dev relays excepted).
                    _logger.LogWarning(
                        "Relay URL is not a valid https:// address; refusing to pair or connect. " +
                        "Fix it in Manager > Protection > Remote Access.");
                    await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(config.PairingCode))
                {
                    // Codes live 10 minutes; retrying an expired one
                    // forever poisons the relay rate limit and blocks
                    // a fresh code. Drop it and wait for a new one.
                    if (AgentConfigStore.LastWriteUtc <
                        DateTime.UtcNow.AddMinutes(-11))
                    {
                        _logger.LogWarning(
                            "Pairing code expired; clearing it. Generate a " +
                            "new code in the web app and enter it in Manager.");
                        config.PairingCode = string.Empty;
                        AgentConfigStore.Save(config);
                        continue;
                    }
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
                    await Task.Delay(
                        TimeSpan.FromSeconds(backoffSeconds) +
                        TimeSpan.FromMilliseconds(Random.Shared.Next(0, 1000)),
                        stoppingToken);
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
                if ((int)response.StatusCode == 401)
                {
                    // Dead code: stop retrying, it only exhausts the
                    // relay rate limit and blocks a fresh code.
                    config.PairingCode = string.Empty;
                    AgentConfigStore.Save(config);
                }
                return false;
            }

            var pair = await response.Content.ReadFromJsonAsync<PairResponse>(JsonOptions, ct);
            if (pair == null || string.IsNullOrEmpty(pair.DeviceCredential) ||
                string.IsNullOrEmpty(pair.DeviceId) ||
                string.IsNullOrEmpty(pair.RelayPublicKeyPem) ||
                (pair.Transport != null &&
                 !string.Equals(pair.Transport, RelayTransports.SignalR, StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(pair.Transport, RelayTransports.WebSocket, StringComparison.OrdinalIgnoreCase)))
            {
                // Do not consume the (now spent) code into a
                // half-paired state; surface it instead.
                _logger.LogWarning("Pairing response from relay was incomplete or invalid.");
                return false;
            }

            config.DeviceId = pair.DeviceId;
            config.SetCredential(pair.DeviceCredential);
            config.RelayPublicKeyPem = pair.RelayPublicKeyPem;
            if (!string.IsNullOrWhiteSpace(pair.Transport))
                config.Transport = pair.Transport.Trim();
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
        if (string.Equals(config.ResolveTransport(), RelayTransports.WebSocket,
                StringComparison.OrdinalIgnoreCase))
            await RunWebSocketConnectionAsync(config, ct);
        else
            await RunSignalRConnectionAsync(config, ct);
    }

    private async Task RunSignalRConnectionAsync(AgentConfig config, CancellationToken ct)
    {
        string relay = config.RelayUrl.TrimEnd('/');
        string credential = config.GetCredential()!;
        DateTime configStamp = AgentConfigStore.LastWriteUtc;
        var revoked = new TaskCompletionSource();
        var closed = new TaskCompletionSource();
        var connectedAt = DateTimeOffset.UtcNow;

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
            ClearPairingIfCurrent(config);
            revoked.TrySetResult();
        });
        // Automatic reconnect eventually gives up; without this the
        // loop below would sit on a dead connection forever.
        connection.Closed += _ =>
        {
            closed.TrySetResult();
            return Task.CompletedTask;
        };
        var statusTracker = new StatusTracker();
        connection.Reconnected += async _ =>
        {
            _logger.LogInformation("Reconnected to relay.");
            await ReportStatusAsync(connection, statusTracker, force: true, ct);
        };

        await connection.StartAsync(ct);
        connectedAt = DateTimeOffset.UtcNow;
        _logger.LogInformation("Connected to relay at {Relay}.", relay);
        await ReportStatusAsync(connection, statusTracker, force: true, ct);

        // Event-driven status (local poll, send on change) +
        // enrollment-file watch. If Manager writes a new pairing
        // code / relay URL, drop the connection and let the outer
        // loop re-pair / reconnect with the new settings.
        while (!ct.IsCancellationRequested && !revoked.Task.IsCompleted &&
               !closed.Task.IsCompleted)
        {
            await Task.Delay(StatusPollInterval, ct);
            if (EnrollmentChanged(config, ref configStamp))
            {
                _logger.LogInformation("Enrollment changed; restarting connection.");
                return;
            }
            if (connection.State == HubConnectionState.Connected)
                await ReportStatusAsync(connection, statusTracker, force: false, ct);
        }

        if (closed.Task.IsCompleted && !revoked.Task.IsCompleted &&
            DateTimeOffset.UtcNow - connectedAt < TimeSpan.FromSeconds(60))
        {
            // Short-lived connection: throw so the outer loop backs
            // off instead of hammering a rejecting relay.
            throw new IOException("Relay connection closed shortly after connecting.");
        }
    }

    // Clear pairing only if the enrollment file still describes this
    // device: Manager may already have written a fresh pairing code
    // for a re-pair, which a late "revoked" must not wipe.
    private static void ClearPairingIfCurrent(AgentConfig config)
    {
        var current = AgentConfigStore.Load();
        if (!string.IsNullOrWhiteSpace(current.PairingCode) ||
            !string.Equals(current.DeviceId, config.DeviceId, StringComparison.Ordinal))
            return;
        current.ClearPairing();
        AgentConfigStore.Save(current);
    }

    internal static bool IsValidRelayUrl(string? relayUrl)
    {
        if (!Uri.TryCreate(relayUrl?.Trim(), UriKind.Absolute, out Uri? uri))
            return false;
        if (!string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment))
            return false;
        if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            return true;
        return string.Equals(uri.Scheme, "http", StringComparison.OrdinalIgnoreCase) &&
               uri.IsLoopback;
    }

    private async Task ReportStatusAsync(
        HubConnection connection, StatusTracker tracker, bool force,
        CancellationToken ct)
    {
        try
        {
            var status = await QueryStatusAsync(ct);
            if (status != null && tracker.ShouldSend(status, force))
            {
                await connection.InvokeAsync("ReportStatus", status, ct);
                tracker.MarkSent(status);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug("Status report failed: {Message}", ex.Message);
        }
    }

    // --------------------- websocket connection ----------------------
    // Raw WebSocket transport for the Cloudflare Workers relay (free
    // tier; no SignalR there). Wire format: single JSON text frames,
    // camelCase:
    //   relay -> agent  {"type":"command","envelope":{...}}
    //                   {"type":"revoked"} | {"type":"pong"}
    //   agent -> relay  {"type":"command_result","result":{...}}
    //                   {"type":"status","status":{...}}
    //                   {"type":"ping"}  (verbatim, see below)
    // Status is event-driven (3 s local poll, send on change,
    // 60 s heartbeat) and a ping every 30 s keeps relay-side
    // hibernation effective. No inner reconnect
    // loop: disconnects return/throw to ExecuteAsync, whose backoff
    // and enrollment re-checks govern reconnects.

    private const int MaxWebSocketMessageBytes = 64 * 1024;
    // Must stay exactly this string: the relay registers a
    // hibernation auto-response for it, answering {"type":"pong"}
    // without waking the Durable Object.
    private const string WebSocketPing = "{\"type\":\"ping\"}";

    private async Task RunWebSocketConnectionAsync(AgentConfig config, CancellationToken ct)
    {
        string relay = config.RelayUrl.TrimEnd('/');
        string credential = config.GetCredential()!;
        DateTime configStamp = AgentConfigStore.LastWriteUtc;

        using var socket = new ClientWebSocket();
        socket.Options.SetRequestHeader("Authorization", $"Bearer {credential}");
        socket.Options.SetRequestHeader("X-Device-Id", config.DeviceId);
        // The app-level ping below replaces protocol keep-alives,
        // which would defeat relay-side hibernation.
        socket.Options.KeepAliveInterval = Timeout.InfiniteTimeSpan;

        using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            connectTimeout.CancelAfter(TimeSpan.FromSeconds(30));
            await socket.ConnectAsync(BuildWebSocketUri(relay), connectTimeout.Token);
        }
        var connectedAt = DateTimeOffset.UtcNow;
        _lastWebSocketFrameUtc = connectedAt;
        _logger.LogInformation("Connected to relay at {Relay} (websocket).", relay);

        using var sendLock = new SemaphoreSlim(1, 1);
        using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        CancellationToken token = connectionCts.Token;

        var statusTracker = new StatusTracker();
        await SendWebSocketStatusAsync(socket, sendLock, statusTracker,
            force: true, token);

        Task<bool> receiveTask = ReceiveWebSocketLoopAsync(config, socket, sendLock, token);
        Task statusTask = WebSocketStatusLoopAsync(socket, sendLock, statusTracker, token);
        Task pingTask = WebSocketPingLoopAsync(socket, sendLock, token);
        Task watchTask = EnrollmentWatchLoopAsync(config, configStamp, token);

        Exception? failure = null;
        try
        {
            Task finished = await Task.WhenAny(receiveTask, statusTask, pingTask, watchTask);
            if (finished.IsFaulted)
                failure = finished.Exception?.InnerException ?? finished.Exception;
            // Normal completion = revoked or enrollment changed (both
            // logged by their loops); cancellation = shutting down.
        }
        finally
        {
            connectionCts.Cancel();
            try
            {
                await Task.WhenAll(receiveTask, statusTask, pingTask, watchTask);
            }
            catch
            {
                // Sibling loops fault/cancel during teardown; the
                // first finisher above already decided the outcome.
            }
            await TryCloseWebSocketAsync(socket);
        }

        ct.ThrowIfCancellationRequested();
        if (failure != null)
        {
            if (DateTimeOffset.UtcNow - connectedAt >= TimeSpan.FromSeconds(60))
            {
                // Healthy connection dropped: reconnect promptly
                // instead of backing off.
                _logger.LogWarning(
                    "WebSocket connection lost ({Type}): {Message}. Reconnecting.",
                    failure.GetType().Name, failure.Message);
                return;
            }
            // Short-lived connection: throw so the outer loop's
            // backoff prevents hammering a rejecting relay.
            throw failure;
        }
    }

    private static Uri BuildWebSocketUri(string relay)
    {
        var uri = new Uri(relay, UriKind.Absolute);
        var builder = new UriBuilder(uri)
        {
            Scheme = string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)
                ? "wss"
                : "ws",
            Path = uri.AbsolutePath.TrimEnd('/') + "/ws/device",
            Query = string.Empty,
            Fragment = string.Empty,
            UserName = string.Empty,
            Password = string.Empty,
        };
        if (uri.IsDefaultPort)
            builder.Port = -1; // don't carry :443/:80 into the ws URI
        return builder.Uri;
    }

    /// <returns>True when the relay revoked this device.</returns>
    private async Task<bool> ReceiveWebSocketLoopAsync(
        AgentConfig config, ClientWebSocket socket,
        SemaphoreSlim sendLock, CancellationToken ct)
    {
        var buffer = new byte[8192];
        using var message = new MemoryStream();
        while (!ct.IsCancellationRequested)
        {
            WebSocketReceiveResult result = await socket.ReceiveAsync(
                new ArraySegment<byte>(buffer), ct);
            _lastWebSocketFrameUtc = DateTimeOffset.UtcNow;
            if (result.MessageType == WebSocketMessageType.Close)
                throw new IOException("Relay closed the WebSocket connection.");
            if (result.MessageType != WebSocketMessageType.Text)
                throw new InvalidDataException("Relay sent a non-text WebSocket frame.");

            message.Write(buffer, 0, result.Count);
            if (message.Length > MaxWebSocketMessageBytes)
            {
                await TryCloseWebSocketAsync(socket, WebSocketCloseStatus.MessageTooBig);
                throw new InvalidDataException("Relay sent an oversized WebSocket message.");
            }
            if (!result.EndOfMessage)
                continue;

            bool revoked = await HandleWebSocketMessageAsync(
                config, socket, sendLock,
                new ReadOnlyMemory<byte>(message.GetBuffer(), 0, (int)message.Length), ct);
            message.SetLength(0);
            if (revoked)
                return true;
        }
        return false;
    }

    /// <returns>True when the relay revoked this device.</returns>
    private async Task<bool> HandleWebSocketMessageAsync(
        AgentConfig config, ClientWebSocket socket, SemaphoreSlim sendLock,
        ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        string? type;
        CommandEnvelope? envelope = null;
        try
        {
            using var document = JsonDocument.Parse(payload);
            JsonElement root = document.RootElement;
            type = root.ValueKind == JsonValueKind.Object &&
                   root.TryGetProperty("type", out JsonElement typeElement) &&
                   typeElement.ValueKind == JsonValueKind.String
                ? typeElement.GetString()
                : null;
            if (type == "command" &&
                root.TryGetProperty("envelope", out JsonElement envelopeElement))
            {
                envelope = JsonSerializer.Deserialize<CommandEnvelope>(
                    envelopeElement, JsonOptions);
            }
        }
        catch (JsonException)
        {
            // Never log the payload: a command frame can carry the
            // master password.
            _logger.LogWarning("Ignoring malformed message from relay.");
            return false;
        }

        switch (type)
        {
            case "command":
            {
                if (envelope == null)
                {
                    _logger.LogWarning("Ignoring command message without an envelope.");
                    return false;
                }
                // Same verification + execution path as SignalR,
                // sequential: one command at a time, as on the hub.
                // (Ping/status run on their own loops meanwhile.)
                CommandResult result = await ExecuteCommandAsync(config, envelope);
                string reply = JsonSerializer.Serialize(
                    new { type = "command_result", result }, JsonOptions);
                await SendWebSocketTextAsync(socket, sendLock, reply, ct);
                return false;
            }
            case "revoked":
                _logger.LogWarning(
                    "Device was unpaired/revoked by the admin. Clearing pairing.");
                ClearPairingIfCurrent(config);
                return true;
            case "pong":
                return false; // reply to our ping; nothing to do
            default:
                _logger.LogDebug("Ignoring unknown relay message type.");
                return false;
        }
    }

    private async Task WebSocketStatusLoopAsync(
        ClientWebSocket socket, SemaphoreSlim sendLock,
        StatusTracker tracker, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(StatusPollInterval, ct);
            await SendWebSocketStatusAsync(socket, sendLock, tracker,
                force: false, ct);
        }
    }

    private async Task WebSocketPingLoopAsync(
        ClientWebSocket socket, SemaphoreSlim sendLock, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
            // Half-open connection (NAT/firewall silently dropped
            // it): pings go nowhere and no pong ever returns. Force
            // a reconnect instead of looking "online" forever.
            if (DateTimeOffset.UtcNow - _lastWebSocketFrameUtc >
                TimeSpan.FromSeconds(100))
                throw new IOException("Relay stopped answering WebSocket pings.");
            await SendWebSocketTextAsync(socket, sendLock, WebSocketPing, ct);
        }
    }

    private async Task SendWebSocketStatusAsync(
        ClientWebSocket socket, SemaphoreSlim sendLock,
        StatusTracker tracker, bool force, CancellationToken ct)
    {
        DeviceStatus? status;
        try
        {
            status = await QueryStatusAsync(ct);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // Local service unavailable/slow: skip this report, keep
            // the connection (parity with SignalR ReportStatusAsync).
            // Send failures below still propagate and tear down.
            _logger.LogDebug("Status report failed: {Message}", ex.Message);
            return;
        }
        if (status == null || !tracker.ShouldSend(status, force))
            return;
        string text = JsonSerializer.Serialize(
            new { type = "status", status }, JsonOptions);
        await SendWebSocketTextAsync(socket, sendLock, text, ct);
        tracker.MarkSent(status);
    }

    private static async Task SendWebSocketTextAsync(
        ClientWebSocket socket, SemaphoreSlim sendLock, string text, CancellationToken ct)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        // ClientWebSocket allows only one outstanding send; status,
        // ping, and command results race here.
        await sendLock.WaitAsync(ct);
        try
        {
            await socket.SendAsync(
                new ArraySegment<byte>(bytes), WebSocketMessageType.Text,
                endOfMessage: true, ct);
        }
        finally
        {
            sendLock.Release();
        }
    }

    private static async Task TryCloseWebSocketAsync(
        ClientWebSocket socket,
        WebSocketCloseStatus status = WebSocketCloseStatus.NormalClosure)
    {
        try
        {
            if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await socket.CloseAsync(status, "closing", timeout.Token);
            }
        }
        catch
        {
            try { socket.Abort(); } catch { /* already disposed */ }
        }
    }

    // ------------------------ enrollment watch -----------------------

    private async Task EnrollmentWatchLoopAsync(
        AgentConfig config, DateTime configStamp, CancellationToken ct)
    {
        DateTime stamp = configStamp;
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(15), ct);
            if (EnrollmentChanged(config, ref stamp))
            {
                _logger.LogInformation("Enrollment changed; restarting connection.");
                return;
            }
        }
    }

    /// <summary>
    /// True when Manager rewrote the enrollment file in a way that
    /// requires dropping the current connection and letting the outer
    /// loop re-pair/reconnect: a new pairing code, a different relay
    /// URL or transport, or a cleared/changed device (local unpair).
    /// Benign rewrites just refresh <paramref name="configStamp"/>.
    /// </summary>
    private static bool EnrollmentChanged(AgentConfig config, ref DateTime configStamp)
    {
        if (AgentConfigStore.LastWriteUtc == configStamp)
            return false;
        var current = AgentConfigStore.Load();
        if (!string.IsNullOrWhiteSpace(current.PairingCode) ||
            !string.Equals(current.RelayUrl ?? string.Empty,
                config.RelayUrl ?? string.Empty, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(current.Transport ?? string.Empty,
                config.Transport ?? string.Empty, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(current.DeviceId ?? string.Empty,
                config.DeviceId ?? string.Empty, StringComparison.Ordinal))
            return true;
        configStamp = AgentConfigStore.LastWriteUtc;
        return false;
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
        if (string.IsNullOrEmpty(envelope.Id) ||
            string.IsNullOrEmpty(envelope.Nonce) || envelope.Nonce.Length < 16)
            return Fail("bad_signature", "Command envelope is malformed.");
        // 30 s clock-skew allowance on issue time; expiry is strict.
        if (envelope.ExpiresAtUnix < now || envelope.IssuedAtUnix > now + 30 ||
            envelope.ExpiresAtUnix <= envelope.IssuedAtUnix ||
            envelope.ExpiresAtUnix - envelope.IssuedAtUnix > 60)
            return Fail("expired", "Command expired before it could run.");
        // Verify before recording the nonce, so a forged envelope
        // cannot burn a legitimate command's nonce.
        if (!CommandSigning.Verify(config.RelayPublicKeyPem, envelope))
            return Fail("bad_signature", "Command signature verification failed.");
        PruneNonces(now);
        if (!_seenNonces.TryAdd(envelope.Nonce, envelope.ExpiresAtUnix))
            return Fail("replay", "Command nonce was already used.");

        try
        {
            switch (envelope.Type)
            {
                case CommandTypes.Lock:
                {
                    string? reply = await SendPipeAsync("REMOTE_LOCK_NOW", timeoutSeconds: 12);
                    return reply == "SUCCESS"
                        ? new CommandResult
                        {
                            CommandId = envelope.Id, Success = true, Code = "ok",
                            Message = "Locked.", Status = await QueryStatusAsync(new CancellationTokenSource(TimeSpan.FromSeconds(2)).Token),
                        }
                        : Fail("service_unavailable", "Local service did not confirm the lock.");
                }
                case CommandTypes.Unlock:
                case CommandTypes.Pause:
                {
                    bool isPause = envelope.Type == CommandTypes.Pause;
                    // Pipe protocol is line-based; a newline in the
                    // password cannot be represented (same limitation as
                    // the local prompt path).
                    if (string.IsNullOrEmpty(envelope.Password) ||
                        envelope.Password.Contains('\n') ||
                        envelope.Password.Contains('\r'))
                        return Fail("invalid_password", "Invalid master password.");

                    int minutes = Math.Clamp(envelope.Minutes, 1, 240);
                    // Budget: relay times out at 20s, so the pipe
                    // call gets 12s and the follow-up status query
                    // 2s; previously 10s + 10s could exceed the relay
                    // deadline even on success ("cannot reach
                    // service" after the unlock was applied).
                    string? reply = await SendPipeAsync(
                        $"{(isPause ? "REMOTE_PAUSE" : "REMOTE_UNLOCK")}|{minutes}|{envelope.Password}",
                        timeoutSeconds: 12);
                    envelope.Password = null;

                    if (reply == "SUCCESS")
                    {
                        return new CommandResult
                        {
                            CommandId = envelope.Id, Success = true, Code = "ok",
                            Message = isPause
                                ? $"Paused for {minutes} minutes."
                                : $"Unlocked for {minutes} minutes.",
                            Status = await QueryStatusAsync(new CancellationTokenSource(TimeSpan.FromSeconds(2)).Token),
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
                    if (reply == "BUSY")
                        return Fail("service_unavailable",
                            "Local service is busy verifying another attempt; try again in a moment.");
                    if (reply == "ERROR")
                        return Fail("service_unavailable",
                            "Local service rejected the command (agent/service mismatch).");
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

    // Event-driven status: poll the local service every few
    // seconds (a named pipe on this PC -- free) and report to the
    // relay only when the meaningful state changed, plus a
    // heartbeat report at least every minute so last-seen stays
    // fresh. A relay lock undone at the keyboard therefore shows
    // in the web app within seconds, while free-tier relay usage
    // stays at a handful of messages per actual lock/unlock.
    private static readonly TimeSpan StatusPollInterval =
        TimeSpan.FromSeconds(3);
    private static readonly TimeSpan StatusHeartbeatInterval =
        TimeSpan.FromSeconds(60);

    /// <summary>Remembers the last status actually sent on one
    /// connection, so unchanged polls never reach the relay.</summary>
    private sealed class StatusTracker
    {
        private string? _lastSentKey;
        private DateTimeOffset _lastSentUtc = DateTimeOffset.MinValue;
        private bool _confirmPending;

        public bool ShouldSend(DeviceStatus status, bool force)
        {
            if (force || _lastSentKey == null)
                return true;
            if (!string.Equals(Key(status), _lastSentKey,
                    StringComparison.Ordinal))
                return true;
            // One confirm re-send on the next poll after a change:
            // the relay floors changed-status writes at 1/s/device
            // (anti-spam), so a lock+unlock inside that second
            // could drop the final state until the heartbeat. The
            // confirm (3 s later) always lands. Cost: one extra
            // message per real change.
            if (_confirmPending)
                return true;
            return DateTimeOffset.UtcNow - _lastSentUtc >=
                StatusHeartbeatInterval;
        }

        public void MarkSent(DeviceStatus status)
        {
            string key = Key(status);
            _confirmPending = !string.Equals(key, _lastSentKey,
                StringComparison.Ordinal);
            _lastSentKey = key;
            _lastSentUtc = DateTimeOffset.UtcNow;
        }

        // Everything the web app renders, minus ReportedAtUtc.
        private static string Key(DeviceStatus s) => string.Join("|",
            s.ProtectionActive, s.Locked, s.UsbUnlocked,
            s.PausedUntilUtc?.ToUnixTimeMilliseconds(),
            s.UnlockedUntilUtc?.ToUnixTimeMilliseconds(),
            s.LocalUnlockedUntilUtc?.ToUnixTimeMilliseconds());
    }

    private async Task<DeviceStatus?> QueryStatusAsync(CancellationToken ct)
    {
        string? reply;
        try { reply = await SendPipeAsync("GET_TRAY_STATUS", ct); }
        catch { return null; } // status is best-effort, never fail a command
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
        var now = DateTimeOffset.UtcNow;
        // Expired timestamps normalize to null so the meaningful-
        // status comparison sees the transition (unlock lapsing
        // must flip the web app back to Locked promptly) and the
        // PWA never renders a stale "until" time. Older services
        // omit LOCAL_UNLOCK_UNTIL; FromMs then yields null.
        DateTimeOffset? Live(string key) =>
            FromMs(key) is { } until && until > now ? until : null;
        var pausedUntil = Live("PAUSED_UNTIL");
        var unlockedUntil = Live("GLOBAL_UNTIL");
        var localUnlockedUntil = Live("LOCAL_UNLOCK_UNTIL");
        bool locked = active && !usb && pausedUntil == null &&
            unlockedUntil == null && localUnlockedUntil == null;

        return new DeviceStatus
        {
            ProtectionActive = active,
            Locked = locked,
            PausedUntilUtc = pausedUntil,
            UnlockedUntilUtc = unlockedUntil,
            LocalUnlockedUntilUtc = localUnlockedUntil,
            UsbUnlocked = usb,
            ReportedAtUtc = now,
        };
    }

    private static async Task<string?> SendPipeAsync(
        string request, CancellationToken ct = default, int timeoutSeconds = 10)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        using var client = new NamedPipeClientStream(
            ".", "SecureAppLocker_CommandPipe",
            PipeDirection.InOut, PipeOptions.Asynchronous,
            System.Security.Principal.TokenImpersonationLevel.Impersonation);
        await client.ConnectAsync(3000, timeout.Token);
        // The unlock password rides this pipe: never send it to a
        // squatter on the pipe name.
        if (!PipeServerGuard.IsExpectedService(client, out string guardReason, "SecureAppLockerService",
                "SecureAppLocker.Service.exe"))
            throw new InvalidOperationException(
                $"Command pipe server is not the AppLock by Biplop service: {guardReason}");
        return await PipeLineClient.SendAsync(client, request, timeout.Token);
    }
}
