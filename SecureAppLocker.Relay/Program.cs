using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.SignalR;
using SecureAppLocker.Protocol;
using SecureAppLocker.Relay;

// =====================================================================
// SecureAppLocker Relay — cloud rendezvous between the web app (PWA)
// and paired Windows devices (RemoteAgent). See docs/DESIGN.md and
// docs/RELAY-DEPLOY.md.
//
// Auth model:
//  - Web users: username/password (PBKDF2), server-side session behind
//    an HttpOnly SameSite=Strict cookie; mutating API calls also need
//    an X-Requested-With header (CSRF defense in depth).
//  - Devices: credential issued once at pairing, stored hashed,
//    presented as a header on the SignalR hub connection.
//  - Commands: ECDSA-signed envelopes, <=60 s expiry, single-use
//    nonce; offline devices fail fast, unlocks are never queued.
//  - The relay never stores/logs a device master password and cannot
//    unlock by itself: unlock passwords transit inside the signed
//    envelope to the PC, where the local service verifies them with
//    its failed-attempt lockout.
// =====================================================================

var builder = WebApplication.CreateBuilder(args);

// PaaS hosts (Railway/Render/Fly) inject PORT; honor it so web-dashboard
// deploys work without extra configuration.
string? portEnv = Environment.GetEnvironmentVariable("PORT");
if (!string.IsNullOrWhiteSpace(portEnv))
{
    builder.WebHost.UseUrls($"http://+:{portEnv}");
}

string dataDirectory = Environment.GetEnvironmentVariable("RELAY_DATA_DIR")
    ?? Path.Combine(AppContext.BaseDirectory, "data");

builder.Services.AddSingleton(new RelayStore(dataDirectory));
builder.Services.AddSingleton(new SigningKeyProvider(dataDirectory));
builder.Services.AddSingleton<DeviceConnections>();
builder.Services.AddSingleton<EventBroadcaster>();
builder.Services.AddSingleton<RateLimiter>();
builder.Services.AddSignalR(options =>
{
    options.EnableDetailedErrors = false;
    options.MaximumReceiveMessageSize = 64 * 1024;
}).AddJsonProtocol(options =>
{
    // Match the agent + HTTP API: camelCase, case-insensitive reads.
    options.PayloadSerializerOptions.PropertyNamingPolicy =
        System.Text.Json.JsonNamingPolicy.CamelCase;
    options.PayloadSerializerOptions.PropertyNameCaseInsensitive = true;
});
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.ForwardLimit = 1;
    if (Environment.GetEnvironmentVariable("RELAY_TRUST_PROXY") == "true")
    {
        // Behind a TLS-terminating proxy (Fly.io, nginx, Caddy...):
        // trust its X-Forwarded-* headers. Only enable this when the
        // relay port is reachable exclusively through that proxy,
        // otherwise clients could spoof their IP / scheme.
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
    }
});

var app = builder.Build();
app.UseForwardedHeaders();

app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    headers["X-Frame-Options"] = "DENY";
    headers["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self'; style-src 'self'; " +
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; " +
        "base-uri 'self'; form-action 'self'";
    if (context.Request.IsHttps)
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    if (context.Request.Path.StartsWithSegments("/api"))
        headers["Cache-Control"] = "no-store";
    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

const string SessionCookie = "sal_session";
const int PairingCodeMinutes = 10;
const int SessionDays = 7;
// Verified against when a username does not exist, so login timing
// does not reveal which usernames are valid.
string dummyPasswordHash = RelayPasswordHasher.Hash("timing-equalizer-not-a-real-password");

// ----------------------------- helpers ------------------------------

RelayUser? CurrentUser(HttpContext ctx, RelayStore store)
{
    if (!ctx.Request.Cookies.TryGetValue(SessionCookie, out string? token) ||
        string.IsNullOrEmpty(token))
        return null;
    string tokenHash = Tokens.Hash(token);
    return store.Read(data =>
    {
        var session = data.Sessions.FirstOrDefault(s =>
            s.TokenHash == tokenHash && s.ExpiresAtUtc > DateTimeOffset.UtcNow);
        if (session == null) return null;
        var user = data.Users.FirstOrDefault(u => u.Id == session.UserId);
        return user is { Disabled: false } ? user : null;
    });
}

string? CurrentSessionTokenHash(HttpContext ctx) =>
    ctx.Request.Cookies.TryGetValue(SessionCookie, out string? token) &&
    !string.IsNullOrEmpty(token)
        ? Tokens.Hash(token)
        : null;

bool CsrfOk(HttpContext ctx) =>
    ctx.Request.Headers["X-Requested-With"].FirstOrDefault() == "XMLHttpRequest";

IResult Error(int status, string message) =>
    Results.Json(new { error = message }, statusCode: status);

bool ValidUsername(string? username) =>
    username != null && Regex.IsMatch(username, "^[A-Za-z0-9_.-]{3,32}$");

bool ValidPassword(string? password) => password is { Length: >= 10 and <= 256 };

void StartSession(HttpContext ctx, RelayStore store, RelayUser user)
{
    string token = Tokens.NewToken();
    store.Mutate(data => data.Sessions.Add(new RelaySession
    {
        TokenHash = Tokens.Hash(token),
        UserId = user.Id,
        ExpiresAtUtc = DateTimeOffset.UtcNow.AddDays(SessionDays),
    }));
    ctx.Response.Cookies.Append(SessionCookie, token, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = ctx.Request.IsHttps,
        Path = "/",
        MaxAge = TimeSpan.FromDays(SessionDays),
        IsEssential = true,
    });
}

object UserDto(RelayUser u) => new
{
    id = u.Id, username = u.Username, role = u.Role,
    disabled = u.Disabled, createdAtUtc = u.CreatedAtUtc,
};

(bool View, bool Lock, bool Unlock) Permissions(
    RelayData data, RelayUser user, RelayDevice device)
{
    if (user.IsAdmin) return (true, true, true);
    var a = data.Assignments.FirstOrDefault(
        x => x.DeviceId == device.Id && x.UserId == user.Id);
    return a == null ? (false, false, false) : (a.CanView, a.CanLock, a.CanUnlock);
}

object DeviceDto(RelayData data, RelayUser user, RelayDevice device,
    DeviceConnections connections)
{
    var perms = Permissions(data, user, device);
    var assignment = data.Assignments.FirstOrDefault(x => x.DeviceId == device.Id);
    var owner = assignment == null
        ? null
        : data.Users.FirstOrDefault(u => u.Id == assignment.UserId);
    return new
    {
        id = device.Id,
        name = device.Name,
        online = connections.IsOnline(device.Id),
        lastSeenUtc = device.LastSeenUtc,
        pairedAtUtc = device.PairedAtUtc,
        agentVersion = device.AgentVersion,
        ownerUserId = owner?.Id,
        ownerUsername = owner?.Username,
        status = device.LastStatus,
        permissions = new { canView = perms.View, canLock = perms.Lock, canUnlock = perms.Unlock },
        // The assignment's own permissions. Distinct from
        // `permissions` for admins (who always have all three);
        // the PWA Manage form must edit these, not the admin's.
        // Null when the device is unassigned (Cloudflare parity).
        assignmentPermissions = assignment == null ? (object?)null : new
        {
            canView = assignment.CanView,
            canLock = assignment.CanLock,
            canUnlock = assignment.CanUnlock,
        },
    };
}

// ------------------------- setup & auth -----------------------------

app.MapGet("/healthz", (RelayStore store) => Results.Json(new
{
    status = "ok",
    needsSetup = store.Read(d => d.Users.Count == 0),
}));

// Optional first-run hardening, mirroring the Cloudflare relay's
// SETUP_TOKEN secret: when RELAY_SETUP_TOKEN is set, claiming the
// admin account also requires that token (PWA sends setupToken).
string? setupToken = Environment.GetEnvironmentVariable("RELAY_SETUP_TOKEN");
bool SetupTokenRequired() => !string.IsNullOrEmpty(setupToken);
bool SetupTokenOk(string? given)
{
    if (!SetupTokenRequired()) return true;
    // Compare SHA-256 digests in fixed time so neither length nor
    // prefix leaks through timing (same approach as Cloudflare).
    byte[] givenHash = SHA256.HashData(Encoding.UTF8.GetBytes(given ?? string.Empty));
    byte[] requiredHash = SHA256.HashData(Encoding.UTF8.GetBytes(setupToken!));
    return CryptographicOperations.FixedTimeEquals(givenHash, requiredHash);
}

app.MapGet("/api/setup/status", (RelayStore store) => Results.Json(new
{
    needsSetup = store.Read(d => d.Users.Count == 0),
    setupTokenRequired = SetupTokenRequired(),
}));

app.MapPost("/api/setup", (HttpContext ctx, SetupRequest req, RelayStore store, RateLimiter limiter) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    string setupIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    if (!limiter.TryAcquire($"setup:{setupIp}", maxAttempts: 10,
            window: TimeSpan.FromMinutes(5)))
        return Error(429, "Too many setup attempts. Try again in a few minutes.");
    if (!SetupTokenOk(req.SetupToken))
        return Error(401, "Invalid setup token.");
    if (!ValidUsername(req.Username))
        return Error(400, "Username must be 3-32 characters (letters, digits, _ . -).");
    if (!ValidPassword(req.Password))
        return Error(400, "Password must be at least 10 characters.");

    // Hash before taking the store lock (PBKDF2 is ~0.3 s; holding
    // the lock through it stalls every other request).
    string passwordHash = RelayPasswordHasher.Hash(req.Password!);
    RelayUser? created = store.Mutate(data =>
    {
        if (data.Users.Count > 0) return null; // setup already done
        var admin = new RelayUser
        {
            Username = req.Username!,
            PasswordHash = passwordHash,
            Role = "Admin",
        };
        data.Users.Add(admin);
        return admin;
    });
    if (created == null) return Error(409, "Setup has already been completed.");

    store.Audit(created.Username, "admin_setup", "ok");
    StartSession(ctx, store, created);
    return Results.Json(UserDto(created));
});

app.MapPost("/api/auth/login",
    (HttpContext ctx, LoginRequest req, RelayStore store, RateLimiter limiter) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    string ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    if (!limiter.TryAcquire($"login:{ip}:{(req.Username ?? "").ToLowerInvariant()}",
            maxAttempts: 10, window: TimeSpan.FromMinutes(5)))
        return Error(429, "Too many login attempts. Try again in a few minutes.");

    var user = store.Read(data => data.Users.FirstOrDefault(u =>
        string.Equals(u.Username, req.Username, StringComparison.OrdinalIgnoreCase)));
    // Always run a PBKDF2 verify (dummy hash for unknown users).
    bool passwordOk = RelayPasswordHasher.Verify(
        req.Password, user?.PasswordHash ?? dummyPasswordHash);

    if (user == null || !passwordOk || user.Disabled)
    {
        store.Audit(req.Username ?? "?", "login", "failed");
        return Error(401, "Invalid username or password.");
    }

    store.Audit(user.Username, "login", "ok");
    StartSession(ctx, store, user);
    return Results.Json(UserDto(user));
});

app.MapPost("/api/auth/logout", (HttpContext ctx, RelayStore store) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    if (ctx.Request.Cookies.TryGetValue(SessionCookie, out string? token) &&
        !string.IsNullOrEmpty(token))
    {
        string tokenHash = Tokens.Hash(token);
        store.Mutate(data => data.Sessions.RemoveAll(s => s.TokenHash == tokenHash));
    }
    ctx.Response.Cookies.Delete(SessionCookie, new CookieOptions { Path = "/" });
    return Results.Json(new { ok = true });
});

app.MapGet("/api/auth/me", (HttpContext ctx, RelayStore store) =>
{
    var user = CurrentUser(ctx, store);
    return user == null ? Error(401, "Not signed in.") : Results.Json(UserDto(user));
});

// Self-service relay-account password change: verify the current
// password (rate-limited, failures audited), then invalidate every
// OTHER session; the session making the change stays signed in.
app.MapPost("/api/me/password",
    (HttpContext ctx, ChangePasswordRequest req, RelayStore store, RateLimiter limiter) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    if (!limiter.TryAcquire($"password-change:{user.Id}",
            maxAttempts: 10, window: TimeSpan.FromMinutes(5)))
        return Error(429, "Too many password attempts. Try again in a few minutes.");
    if (!ValidPassword(req.NewPassword))
        return Error(400, "Password must be at least 10 characters.");
    if (!RelayPasswordHasher.Verify(req.CurrentPassword, user.PasswordHash))
    {
        store.Audit(user.Username, "password_changed", "failed");
        return Error(401, "Current password is incorrect.");
    }

    string newPasswordHash = RelayPasswordHasher.Hash(req.NewPassword!);
    string? currentTokenHash = CurrentSessionTokenHash(ctx);
    store.Mutate(data =>
    {
        var target = data.Users.FirstOrDefault(u => u.Id == user.Id);
        if (target == null) return;
        target.PasswordHash = newPasswordHash;
        data.Sessions.RemoveAll(s =>
            s.UserId == user.Id && s.TokenHash != currentTokenHash);
    });
    store.Audit(user.Username, "password_changed", "ok");
    return Results.Json(new { ok = true });
});

// ----------------------------- devices ------------------------------

app.MapGet("/api/devices",
    (HttpContext ctx, RelayStore store, DeviceConnections connections) =>
{
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    var devices = store.Read(data => data.Devices
        .Where(d => !d.Revoked && Permissions(data, user, d).View)
        .OrderBy(d => d.Name)
        .Select(d => DeviceDto(data, user, d, connections))
        .ToList());
    return Results.Json(devices);
});

async Task<CommandResult> DispatchAsync(
    RelayUser actor, RelayDevice device, string type, int minutes, string? password,
    RelayStore store, SigningKeyProvider signing, DeviceConnections connections,
    IHubContext<DeviceHub> hub, EventBroadcaster events)
{
    string action = type switch
    {
        CommandTypes.Lock => "remote_lock",
        CommandTypes.Unlock => "remote_unlock",
        CommandTypes.Pause => "remote_pause",
        _ => "remote_status",
    };
    // Unlock and pause both carry password + minutes in the
    // signed envelope; the relay never stores/logs the password.
    bool carriesPassword = type is CommandTypes.Unlock or CommandTypes.Pause;

    if (!connections.TryGet(device.Id, out string connectionId))
    {
        // Fail fast; never queue (especially unlocks) for offline PCs.
        store.Audit(actor.Username, action, "offline", device);
        return new CommandResult
        {
            Success = false, Code = "offline",
            Message = "Device is offline.",
        };
    }

    var now = DateTimeOffset.UtcNow;
    var envelope = new CommandEnvelope
    {
        DeviceId = device.Id,
        Type = type,
        Minutes = carriesPassword ? Math.Clamp(minutes, 1, 240) : 0,
        Password = carriesPassword ? password : null,
        IssuedAtUnix = now.ToUnixTimeSeconds(),
        ExpiresAtUnix = now.AddSeconds(60).ToUnixTimeSeconds(),
        Nonce = Tokens.NewToken(16),
    };
    CommandSigning.Sign(signing.Key, envelope);

    CommandResult result;
    try
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        result = await hub.Clients.Client(connectionId)
            .InvokeAsync<CommandResult>("ExecuteCommand", envelope, timeout.Token);
    }
    catch (Exception)
    {
        result = new CommandResult
        {
            CommandId = envelope.Id, Success = false, Code = "timeout",
            Message = "Device did not respond in time.",
        };
    }
    finally
    {
        envelope.Password = null; // drop the secret reference promptly
    }

    // The agent is authenticated but not trusted to shape stored /
    // audited data: whitelist the code, cap the message, and drop
    // absurd status timestamps.
    string[] knownCodes =
    {
        "ok", "invalid_password", "locked_out", "expired", "replay",
        "bad_signature", "service_unavailable", "unknown_command",
        "wrong_device", "offline", "timeout",
    };
    if (!knownCodes.Contains(result.Code))
        result.Code = "service_unavailable";
    result.Message = (result.Message ?? string.Empty) is { Length: > 200 } m
        ? m[..200] : result.Message ?? string.Empty;
    result.CommandId = envelope.Id;
    if (result.LockoutSeconds is < 0 or > 86400)
        result.LockoutSeconds = null;
    if (result.Status != null)
    {
        var status = result.Status;
        var statusNow = DateTimeOffset.UtcNow;
        if (status.PausedUntilUtc is { } paused &&
            (paused < statusNow.AddDays(-1) || paused > statusNow.AddDays(7)))
            status.PausedUntilUtc = null;
        if (status.UnlockedUntilUtc is { } unlocked &&
            (unlocked < statusNow.AddDays(-1) || unlocked > statusNow.AddDays(7)))
            status.UnlockedUntilUtc = null;
        if (status.LocalUnlockedUntilUtc is { } localUnlocked &&
            (localUnlocked < statusNow.AddDays(-1) || localUnlocked > statusNow.AddDays(7)))
            status.LocalUnlockedUntilUtc = null;
        status.ReportedAtUtc = statusNow;
        store.Mutate(data =>
        {
            var d = data.Devices.FirstOrDefault(x => x.Id == device.Id);
            if (d != null)
            {
                d.LastStatus = status;
                d.LastSeenUtc = DateTimeOffset.UtcNow;
            }
        });
    }
    store.Audit(actor.Username, action, result.Code, device,
        carriesPassword ? $"minutes={envelope.Minutes}" : null);
    events.PublishDevicesChanged();
    return result;
}

async Task<IResult> DeviceCommandAsync(
    HttpContext ctx, string id, string type, UnlockRequest? unlock,
    RelayStore store, SigningKeyProvider signing, DeviceConnections connections,
    IHubContext<DeviceHub> hub, EventBroadcaster events, RateLimiter limiter)
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    // Bound command spam / audit flooding per user+device+type.
    // Password-carrying commands (unlock/pause) get the tighter
    // Cloudflare-parity limit; guessing is also bounded by the
    // PC's own failed-attempt lockout.
    bool carriesPassword = type is CommandTypes.Unlock or CommandTypes.Pause;
    if (!limiter.TryAcquire($"cmd:{user.Id}:{id}:{type}",
            maxAttempts: carriesPassword ? 10 : 30,
            window: carriesPassword
                ? TimeSpan.FromMinutes(5) : TimeSpan.FromMinutes(1)))
        return Error(429, "Too many commands. Try again in a minute.");

    var (device, perms) = store.Read(data =>
    {
        var d = data.Devices.FirstOrDefault(x => x.Id == id && !x.Revoked);
        return (d, d == null ? (false, false, false) : Permissions(data, user, d));
    });
    if (device == null || !perms.Item1) return Error(404, "Device not found.");
    if (type == CommandTypes.Lock && !perms.Item2)
    {
        store.Audit(user.Username, "remote_lock", "denied", device);
        return Error(403, "You do not have lock permission for this device.");
    }
    // Pause requires the unlock permission: it suspends
    // protection just like an unlock window does.
    if (carriesPassword && !perms.Item3)
    {
        store.Audit(user.Username,
            type == CommandTypes.Pause ? "remote_pause" : "remote_unlock",
            "denied", device);
        return Error(403, "You do not have unlock permission for this device.");
    }
    if (carriesPassword)
    {
        string label = type == CommandTypes.Pause ? "Pause" : "Unlock";
        if (string.IsNullOrEmpty(unlock?.Password) || unlock.Password.Length > 256)
            return Error(400, $"{label} requires the device master password.");
        if (unlock.Minutes is < 1 or > 240) // null (omitted) is allowed
            return Error(400, $"{label} duration must be 1-240 minutes.");
    }

    var result = await DispatchAsync(user, device, type,
        unlock?.Minutes ?? 5, unlock?.Password,
        store, signing, connections, hub, events);
    return Results.Json(result);
}

app.MapPost("/api/devices/{id}/lock", (
    HttpContext ctx, string id, RelayStore store, SigningKeyProvider signing,
    DeviceConnections connections, IHubContext<DeviceHub> hub, EventBroadcaster events,
    RateLimiter limiter) =>
    DeviceCommandAsync(ctx, id, CommandTypes.Lock, null,
        store, signing, connections, hub, events, limiter));

app.MapPost("/api/devices/{id}/status", (
    HttpContext ctx, string id, RelayStore store, SigningKeyProvider signing,
    DeviceConnections connections, IHubContext<DeviceHub> hub, EventBroadcaster events,
    RateLimiter limiter) =>
    DeviceCommandAsync(ctx, id, CommandTypes.Status, null,
        store, signing, connections, hub, events, limiter));

app.MapPost("/api/devices/{id}/unlock", (
    HttpContext ctx, string id, UnlockRequest req, RelayStore store,
    SigningKeyProvider signing, DeviceConnections connections,
    IHubContext<DeviceHub> hub, EventBroadcaster events, RateLimiter limiter) =>
    DeviceCommandAsync(ctx, id, CommandTypes.Unlock, req,
        store, signing, connections, hub, events, limiter));

app.MapPost("/api/devices/{id}/pause", (
    HttpContext ctx, string id, UnlockRequest req, RelayStore store,
    SigningKeyProvider signing, DeviceConnections connections,
    IHubContext<DeviceHub> hub, EventBroadcaster events, RateLimiter limiter) =>
    DeviceCommandAsync(ctx, id, CommandTypes.Pause, req,
        store, signing, connections, hub, events, limiter));

app.MapPost("/api/devices/lock-all", async (
    HttpContext ctx, RelayStore store, SigningKeyProvider signing,
    DeviceConnections connections, IHubContext<DeviceHub> hub, EventBroadcaster events) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");

    var targets = store.Read(data => data.Devices
        .Where(d => !d.Revoked && Permissions(data, user, d).Lock)
        .ToList());
    var results = await Task.WhenAll(targets.Select(async device =>
    {
        var result = await DispatchAsync(user, device, CommandTypes.Lock, 0, null,
            store, signing, connections, hub, events);
        return new { deviceId = device.Id, name = device.Name, result };
    }));
    return Results.Json(results);
});

// Admin: assign/reassign a device to a user with permissions.
app.MapPut("/api/devices/{id}/assignment", (
    HttpContext ctx, string id, AssignmentRequest req,
    RelayStore store, EventBroadcaster events) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    if (!user.IsAdmin) return Error(403, "Admin only.");

    string? error = store.Mutate(data =>
    {
        var device = data.Devices.FirstOrDefault(d => d.Id == id && !d.Revoked);
        if (device == null) return "Device not found.";
        // Validate first: Mutate persists even on the error path, so
        // removing before this check used to wipe the assignment
        // when the user id was wrong.
        if (!string.IsNullOrEmpty(req.UserId) &&
            data.Users.All(u => u.Id != req.UserId))
            return "User not found.";
        data.Assignments.RemoveAll(a => a.DeviceId == id);
        if (!string.IsNullOrEmpty(req.UserId))
        {
            data.Assignments.Add(new DeviceAssignment
            {
                DeviceId = id, UserId = req.UserId,
                // Lock/unlock without view is unusable (commands
                // require view first); normalize instead of
                // storing a dead permission set.
                CanView = req.CanView || req.CanLock || req.CanUnlock,
                CanLock = req.CanLock, CanUnlock = req.CanUnlock,
            });
        }
        return null;
    });
    if (error != null) return Error(404, error);
    store.Audit(user.Username, "device_assignment", "ok",
        store.Read(d => d.Devices.FirstOrDefault(x => x.Id == id)));
    events.PublishDevicesChanged();
    return Results.Json(new { ok = true });
});

// Admin: revoke (unpair) a device. Credential stops working at once.
app.MapDelete("/api/devices/{id}", async (
    HttpContext ctx, string id, RelayStore store,
    DeviceConnections connections, IHubContext<DeviceHub> hub,
    EventBroadcaster events) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    if (!user.IsAdmin) return Error(403, "Admin only.");

    var device = store.Mutate(data =>
    {
        var d = data.Devices.FirstOrDefault(x => x.Id == id && !x.Revoked);
        if (d == null) return null;
        d.Revoked = true;
        d.CredentialHash = string.Empty;
        data.Assignments.RemoveAll(a => a.DeviceId == id);
        return d;
    });
    if (device == null) return Error(404, "Device not found.");

    if (connections.TryGet(id, out string connectionId))
    {
        try { await hub.Clients.Client(connectionId).SendAsync("Revoked"); }
        catch { /* agent may already be gone; credential is dead anyway */ }
    }
    store.Audit(user.Username, "device_revoked", "ok", device);
    events.PublishDevicesChanged();
    return Results.Json(new { ok = true });
});

// --------------------------- pairing --------------------------------

app.MapPost("/api/pairing-codes", (
    HttpContext ctx, PairingCodeRequest req, RelayStore store) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    if (!user.IsAdmin) return Error(403, "Admin only.");

    string ownerId = string.IsNullOrEmpty(req.OwnerUserId) ? user.Id : req.OwnerUserId;
    if (store.Read(d => d.Users.All(u => u.Id != ownerId || u.Disabled)))
        return Error(404, "Owner user not found.");

    string code = Tokens.NewPairingCode();
    var expires = DateTimeOffset.UtcNow.AddMinutes(PairingCodeMinutes);
    store.Mutate(data => data.PairingCodes.Add(new PairingCode
    {
        CodeHash = Tokens.Hash(Tokens.NormalizePairingCode(code)),
        CreatedByUserId = user.Id,
        OwnerUserId = ownerId,
        CanView = req.CanView || req.CanLock || req.CanUnlock,
        CanLock = req.CanLock,
        CanUnlock = req.CanUnlock,
        ExpiresAtUtc = expires,
    }));
    store.Audit(user.Username, "pairing_code_created", "ok");
    // Raw code is returned exactly once; only its hash is stored.
    return Results.Json(new { code, expiresAtUtc = expires });
});

// Agent redeems a pairing code. No cookie auth (the one-time code is
// the credential); rate-limited per IP.
app.MapPost("/api/pair", (
    HttpContext ctx, PairRequest req, RelayStore store,
    SigningKeyProvider signing, RateLimiter limiter, EventBroadcaster events) =>
{
    string ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
    if (!limiter.TryAcquire($"pair:{ip}", maxAttempts: 10,
            window: TimeSpan.FromMinutes(5)))
        return Error(429, "Too many pairing attempts. Try again in a few minutes.");

    string codeHash = Tokens.Hash(Tokens.NormalizePairingCode(req.Code));
    string deviceName = string.IsNullOrWhiteSpace(req.DeviceName)
        ? "Windows PC"
        : req.DeviceName.Trim()[..Math.Min(64, req.DeviceName.Trim().Length)];
    string credential = Tokens.NewToken();

    RelayDevice? device = store.Mutate(data =>
    {
        var pairing = data.PairingCodes.FirstOrDefault(p =>
            p.CodeHash == codeHash && p.RedeemedAtUtc == null &&
            p.ExpiresAtUtc > DateTimeOffset.UtcNow);
        if (pairing == null) return null;
        if (data.Users.All(u => u.Id != pairing.OwnerUserId || u.Disabled))
            return null; // owner gone/disabled: do not create an orphan device
        pairing.RedeemedAtUtc = DateTimeOffset.UtcNow; // one-time use

        var created = new RelayDevice
        {
            Name = deviceName,
            CredentialHash = Tokens.Hash(credential),
            AgentVersion = req.AgentVersion is { Length: > 32 } v ? v[..32] : req.AgentVersion,
        };
        data.Devices.Add(created);
        data.Assignments.Add(new DeviceAssignment
        {
            DeviceId = created.Id,
            UserId = pairing.OwnerUserId,
            CanView = pairing.CanView,
            CanLock = pairing.CanLock,
            CanUnlock = pairing.CanUnlock,
        });
        return created;
    });
    if (device == null)
    {
        store.Audit("device:pairing", "device_paired", "failed",
            detail: "invalid or expired code");
        return Error(401, "Pairing code is invalid or expired.");
    }

    store.Audit($"device:{device.Name}", "device_paired", "ok", device);
    events.PublishDevicesChanged();
    return Results.Json(new PairResponse
    {
        DeviceId = device.Id,
        DeviceCredential = credential,
        RelayPublicKeyPem = signing.PublicKeyPem,
        Transport = RelayTransports.SignalR,
    });
});

// ------------------------- user management --------------------------

app.MapGet("/api/users", (HttpContext ctx, RelayStore store) =>
{
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    if (!user.IsAdmin) return Error(403, "Admin only.");
    return Results.Json(store.Read(d =>
        d.Users.OrderBy(u => u.Username).Select(UserDto).ToList()));
});

app.MapPost("/api/users", (HttpContext ctx, CreateUserRequest req, RelayStore store) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    if (!user.IsAdmin) return Error(403, "Admin only.");
    if (!ValidUsername(req.Username))
        return Error(400, "Username must be 3-32 characters (letters, digits, _ . -).");
    if (!ValidPassword(req.Password))
        return Error(400, "Password must be at least 10 characters.");
    string role = req.Role == "Admin" ? "Admin" : "User";

    string newPasswordHash = RelayPasswordHasher.Hash(req.Password!);
    RelayUser? created = store.Mutate(data =>
    {
        if (data.Users.Any(u => string.Equals(
                u.Username, req.Username, StringComparison.OrdinalIgnoreCase)))
            return null;
        var newUser = new RelayUser
        {
            Username = req.Username!,
            PasswordHash = newPasswordHash,
            Role = role,
        };
        data.Users.Add(newUser);
        return newUser;
    });
    if (created == null) return Error(409, "That username is already taken.");
    store.Audit(user.Username, "user_created", "ok", detail: created.Username);
    return Results.Json(UserDto(created));
});

app.MapPut("/api/users/{id}", (
    HttpContext ctx, string id, UpdateUserRequest req, RelayStore store) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var actor = CurrentUser(ctx, store);
    if (actor == null) return Error(401, "Not signed in.");
    if (!actor.IsAdmin) return Error(403, "Admin only.");
    if (req.NewPassword != null && !ValidPassword(req.NewPassword))
        return Error(400, "Password must be at least 10 characters.");

    string? resetPasswordHash = req.NewPassword == null
        ? null : RelayPasswordHasher.Hash(req.NewPassword);
    string? error = store.Mutate(data =>
    {
        var target = data.Users.FirstOrDefault(u => u.Id == id);
        if (target == null) return "User not found.";
        bool losingAdmin = target.IsAdmin &&
            (req.Role == "User" || req.Disabled == true);
        if (losingAdmin && data.Users.Count(u => u.IsAdmin && !u.Disabled) <= 1)
            return "Cannot demote or disable the last active admin.";
        if (req.Role is "Admin" or "User") target.Role = req.Role;
        if (req.Disabled.HasValue) target.Disabled = req.Disabled.Value;
        if (resetPasswordHash != null)
        {
            target.PasswordHash = resetPasswordHash;
            // Password reset signs the user out everywhere.
            data.Sessions.RemoveAll(s => s.UserId == id);
        }
        if (target.Disabled)
            data.Sessions.RemoveAll(s => s.UserId == id);
        return null;
    });
    if (error != null) return Error(error == "User not found." ? 404 : 400, error);
    store.Audit(actor.Username, "user_updated", "ok",
        detail: store.Read(d => d.Users.FirstOrDefault(u => u.Id == id)?.Username));
    return Results.Json(new { ok = true });
});

app.MapDelete("/api/users/{id}", (HttpContext ctx, string id, RelayStore store) =>
{
    if (!CsrfOk(ctx)) return Error(400, "Missing request header.");
    var actor = CurrentUser(ctx, store);
    if (actor == null) return Error(401, "Not signed in.");
    if (!actor.IsAdmin) return Error(403, "Admin only.");
    if (actor.Id == id) return Error(400, "You cannot delete your own account.");

    string? error = store.Mutate(data =>
    {
        var target = data.Users.FirstOrDefault(u => u.Id == id);
        if (target == null) return "User not found.";
        if (target.IsAdmin && data.Users.Count(u => u.IsAdmin && !u.Disabled) <= 1)
            return "Cannot delete the last active admin.";
        data.Users.Remove(target);
        data.Sessions.RemoveAll(s => s.UserId == id);
        data.Assignments.RemoveAll(a => a.UserId == id);
        return null;
    });
    if (error != null) return Error(error == "User not found." ? 404 : 400, error);
    store.Audit(actor.Username, "user_deleted", "ok");
    return Results.Json(new { ok = true });
});

// ------------------------------ audit -------------------------------

app.MapGet("/api/audit", (HttpContext ctx, RelayStore store) =>
{
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");
    int limit = int.TryParse(ctx.Request.Query["limit"], out int n)
        ? Math.Clamp(n, 1, 500) : 100;
    var entries = store.Read(data => data.Audit
        .Where(e => user.IsAdmin || e.Actor == user.Username)
        .OrderByDescending(e => e.AtUtc)
        .Take(limit)
        .ToList());
    return Results.Json(entries);
});

// --------------------------- live events ----------------------------
// SSE ping when devices change; the PWA refetches /api/devices.

app.MapGet("/api/events", async (
    HttpContext ctx, RelayStore store, EventBroadcaster events) =>
{
    var user = CurrentUser(ctx, store);
    if (user == null) return Error(401, "Not signed in.");

    ctx.Response.Headers["Content-Type"] = "text/event-stream";
    ctx.Response.Headers["Cache-Control"] = "no-cache";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";
    var (id, reader) = events.Subscribe();
    try
    {
        await ctx.Response.WriteAsync("event: ready\ndata: {}\n\n", ctx.RequestAborted);
        await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
        while (!ctx.RequestAborted.IsCancellationRequested)
        {
            using var heartbeat = CancellationTokenSource.CreateLinkedTokenSource(
                ctx.RequestAborted);
            heartbeat.CancelAfter(TimeSpan.FromSeconds(25));
            try
            {
                string message = await reader.ReadAsync(heartbeat.Token);
                await ctx.Response.WriteAsync(
                    $"event: {message}\ndata: {{}}\n\n", ctx.RequestAborted);
            }
            catch (OperationCanceledException) when (!ctx.RequestAborted.IsCancellationRequested)
            {
                await ctx.Response.WriteAsync(": heartbeat\n\n", ctx.RequestAborted);
            }
            await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
        }
    }
    catch (OperationCanceledException)
    {
        // Client disconnected; normal.
    }
    finally
    {
        events.Unsubscribe(id);
    }
    return Results.Empty;
});

app.MapHub<DeviceHub>("/hubs/device");

// SPA fallback (but never swallow API/hub 404s).
app.MapFallback(async ctx =>
{
    if (ctx.Request.Path.StartsWithSegments("/api") ||
        ctx.Request.Path.StartsWithSegments("/hubs"))
    {
        ctx.Response.StatusCode = StatusCodes.Status404NotFound;
        await ctx.Response.WriteAsJsonAsync(new { error = "Not found." });
        return;
    }
    ctx.Response.ContentType = "text/html; charset=utf-8";
    await ctx.Response.SendFileAsync(
        Path.Combine(app.Environment.WebRootPath, "index.html"));
});

app.Run();

// ------------------------- request DTOs -----------------------------

public sealed record SetupRequest(string? Username, string? Password, string? SetupToken);
public sealed record LoginRequest(string? Username, string? Password);
public sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword);
// Minutes null = omitted (defaults to 5, Cloudflare parity);
// when present it must be 1-240.
public sealed record UnlockRequest(string? Password, int? Minutes);
public sealed record PairingCodeRequest(
    string? OwnerUserId, bool CanView, bool CanLock, bool CanUnlock);
public sealed record AssignmentRequest(
    string? UserId, bool CanView, bool CanLock, bool CanUnlock);
public sealed record CreateUserRequest(string? Username, string? Password, string? Role);
public sealed record UpdateUserRequest(string? Role, bool? Disabled, string? NewPassword);
