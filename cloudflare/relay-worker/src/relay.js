// SecureAppLocker relay as a single Durable Object.
//
// One DO instance (idFromName("relay")) owns all state in its
// SQLite storage and holds every device WebSocket. That gives the
// same single-instance consistency model as the ASP.NET relay
// (JSON file + lock) with zero servers to run: on the Workers Free
// plan this costs $0 and needs no card.
//
// Device sockets use the WebSocket Hibernation API: idle PCs cost
// no DO duration, and the agent's {"type":"ping"} heartbeat is
// answered by an auto-response without waking the DO at all.
// PWA live updates use a hibernatable WebSocket too (SSE would pin
// the DO awake for the whole connection and burn duration quota);
// the PWA falls back to SSE/polling against the ASP.NET relay.
//
// API shapes intentionally match SecureAppLocker.Relay (Program.cs)
// so the same PWA in SecureAppLocker.Relay/wwwroot works against
// both relays unchanged.

import {
  hashPassword, verifyPassword, newToken, newId, sha256Hex,
  newPairingCode, normalizePairingCode, signEnvelope,
  generateSigningKey, importSigningKey, timingSafeEqual,
} from "./crypto.js";

const SESSION_COOKIE = "sal_session";
const SESSION_DAYS = 7;
const PAIRING_CODE_MINUTES = 10;
const COMMAND_TIMEOUT_MS = 20_000;
const MAX_AUDIT_ENTRIES = 5000;
const STATUS_WRITE_THROTTLE_MS = 60_000;

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; " +
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; " +
    "base-uri 'self'; form-action 'self'",
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function error(status, message) {
  return json({ error: message }, status);
}

function nowIso() {
  return new Date().toISOString();
}

function validUsername(username) {
  return typeof username === "string" && /^[A-Za-z0-9_.-]{3,32}$/.test(username);
}

function validPassword(password) {
  return typeof password === "string" &&
    password.length >= 10 && password.length <= 256;
}

export class RelayDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    // In-memory only; rebuilt after hibernation/eviction. Losing
    // them is harmless (rate windows reset, pending commands time
    // out, status throttle writes once more).
    this.pending = new Map();       // commandId -> {resolve, timer}
    this.rateHits = new Map();      // key -> [epochMs]
    this.statusWrites = new Map();  // deviceId -> {at, json}
    this.signingKey = null;         // {key: CryptoKey, publicKeyPem}
    this.dummyHash = null;

    // Answer agent heartbeats without waking the DO. The agent
    // sends exactly this string; see docs/CLOUDFLARE-RELAY.md.
    try {
      ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}'));
    } catch {
      // Older local runtimes may not support auto-response; the
      // message handler below answers ping as a fallback.
    }

    ctx.blockConcurrencyWhile(async () => {
      this.initSchema();
    });
  }

  initSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY, username TEXT NOT NULL,
        username_lower TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'User', disabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY, name TEXT NOT NULL,
        credential_hash TEXT NOT NULL DEFAULT '', agent_version TEXT,
        paired_at TEXT NOT NULL, last_seen TEXT,
        revoked INTEGER NOT NULL DEFAULT 0, last_status TEXT);
      CREATE TABLE IF NOT EXISTS assignments (
        device_id TEXT PRIMARY KEY, user_id TEXT NOT NULL,
        can_view INTEGER NOT NULL DEFAULT 1,
        can_lock INTEGER NOT NULL DEFAULT 0,
        can_unlock INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE IF NOT EXISTS pairing_codes (
        code_hash TEXT PRIMARY KEY, created_by TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        can_view INTEGER NOT NULL DEFAULT 1,
        can_lock INTEGER NOT NULL DEFAULT 1,
        can_unlock INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL, redeemed_at INTEGER);
      CREATE TABLE IF NOT EXISTS audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL,
        actor TEXT NOT NULL, action TEXT NOT NULL,
        device_id TEXT, device_name TEXT,
        result TEXT NOT NULL, detail TEXT);
    `);
  }

  // ------------------------- small helpers -------------------------

  one(query, ...bindings) {
    return this.sql.exec(query, ...bindings).toArray()[0] ?? null;
  }

  all(query, ...bindings) {
    return this.sql.exec(query, ...bindings).toArray();
  }

  audit(actor, action, result, device = null, detail = null) {
    this.sql.exec(
      `INSERT INTO audit (at, actor, action, device_id, device_name, result, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      nowIso(), actor, action, device?.id ?? null, device?.name ?? null,
      result, detail);
    // Cap + prune expired rows. Deletes that match nothing write
    // no rows, so this is quota-cheap.
    this.sql.exec(
      `DELETE FROM audit WHERE id <=
         (SELECT COALESCE(MAX(id), 0) - ? FROM audit)`, MAX_AUDIT_ENTRIES);
    const now = Date.now();
    this.sql.exec("DELETE FROM sessions WHERE expires_at <= ?", now);
    this.sql.exec(
      "DELETE FROM pairing_codes WHERE expires_at <= ? OR redeemed_at IS NOT NULL",
      now - 3_600_000);
  }

  rateLimit(key, maxAttempts, windowMs) {
    const now = Date.now();
    const hits = (this.rateHits.get(key) ?? [])
      .filter((t) => t > now - windowMs);
    if (hits.length >= maxAttempts) {
      this.rateHits.set(key, hits);
      return false;
    }
    hits.push(now);
    this.rateHits.set(key, hits);
    return true;
  }

  clientIp(request) {
    return request.headers.get("cf-connecting-ip") ??
      request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
      "unknown";
  }

  csrfOk(request) {
    return request.headers.get("x-requested-with") === "XMLHttpRequest";
  }

  async readJson(request) {
    try {
      const text = await request.text();
      if (text.length > 64 * 1024) return null;
      return text ? JSON.parse(text) : {};
    } catch {
      return null;
    }
  }

  async currentUser(request) {
    const cookie = request.headers.get("cookie") ?? "";
    const match = cookie.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
    if (!match) return null;
    const tokenHash = await sha256Hex(decodeURIComponent(match[1]));
    const row = this.one(
      `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0`,
      tokenHash, Date.now());
    return row ? this.userFromRow(row) : null;
  }

  userFromRow(row) {
    return {
      id: row.id, username: row.username, passwordHash: row.password_hash,
      role: row.role, disabled: row.disabled === 1,
      createdAtUtc: row.created_at, isAdmin: row.role === "Admin",
    };
  }

  userDto(user) {
    return {
      id: user.id, username: user.username, role: user.role,
      disabled: user.disabled, createdAtUtc: user.createdAtUtc,
    };
  }

  async startSession(user) {
    const token = newToken();
    const tokenHash = await sha256Hex(token);
    this.sql.exec(
      "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
      tokenHash, user.id, Date.now() + SESSION_DAYS * 86_400_000);
    // Secure always: workers.dev/custom domains are HTTPS, and
    // browsers accept Secure cookies on http://localhost for dev.
    return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Secure; ` +
      `Path=/; Max-Age=${SESSION_DAYS * 86_400}`;
  }

  permissions(user, deviceId) {
    if (user.isAdmin) return { canView: true, canLock: true, canUnlock: true };
    const a = this.one(
      "SELECT * FROM assignments WHERE device_id = ? AND user_id = ?",
      deviceId, user.id);
    if (!a) return { canView: false, canLock: false, canUnlock: false };
    return {
      canView: a.can_view === 1, canLock: a.can_lock === 1,
      canUnlock: a.can_unlock === 1,
    };
  }

  deviceSocket(deviceId) {
    return this.ctx.getWebSockets(`device:${deviceId}`)[0] ?? null;
  }

  deviceDto(user, row) {
    const assignment = this.one(
      `SELECT a.user_id, u.username FROM assignments a
       LEFT JOIN users u ON u.id = a.user_id WHERE a.device_id = ?`, row.id);
    let status = null;
    try { status = row.last_status ? JSON.parse(row.last_status) : null; }
    catch { status = null; }
    return {
      id: row.id,
      name: row.name,
      online: this.deviceSocket(row.id) !== null,
      lastSeenUtc: row.last_seen,
      pairedAtUtc: row.paired_at,
      agentVersion: row.agent_version,
      ownerUserId: assignment?.user_id ?? null,
      ownerUsername: assignment?.username ?? null,
      status,
      permissions: this.permissions(user, row.id),
    };
  }

  broadcastDevicesChanged() {
    for (const ws of this.ctx.getWebSockets("events")) {
      try { ws.send(JSON.stringify({ type: "devices" })); } catch { /* gone */ }
    }
  }

  async ensureSigningKey() {
    if (this.signingKey) return this.signingKey;
    const row = this.one("SELECT value FROM meta WHERE key = 'signing_key'");
    let stored = row ? JSON.parse(row.value) : null;
    if (!stored) {
      stored = await generateSigningKey();
      // INSERT OR IGNORE + re-read: two concurrent first requests
      // must converge on one key, or agents pin different keys.
      this.sql.exec(
        "INSERT OR IGNORE INTO meta (key, value) VALUES ('signing_key', ?)",
        JSON.stringify(stored));
      stored = JSON.parse(
        this.one("SELECT value FROM meta WHERE key = 'signing_key'").value);
    }
    this.signingKey = {
      key: await importSigningKey(stored.privateJwk),
      publicKeyPem: stored.publicKeyPem,
    };
    return this.signingKey;
  }

  // ----------------------------- routing ----------------------------

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    try {
      if (path === "/healthz" && method === "GET") {
        return json({ status: "ok", needsSetup: this.userCount() === 0 });
      }
      if (path === "/ws/device") return this.handleDeviceSocket(request);
      if (path === "/api/events/ws") return this.handleEventsSocket(request);
      if (path === "/api/events") {
        // SSE is intentionally not implemented here: a held-open
        // HTTP stream pins the DO awake and burns free-plan
        // duration. The PWA uses /api/events/ws on this relay and
        // SSE only against the ASP.NET relay.
        return error(404, "Not found.");
      }
      if (path === "/api/setup/status" && method === "GET") {
        return json({ needsSetup: this.userCount() === 0 });
      }
      if (path === "/api/setup" && method === "POST") {
        return this.handleSetup(request);
      }
      if (path === "/api/auth/login" && method === "POST") {
        return this.handleLogin(request);
      }
      if (path === "/api/auth/logout" && method === "POST") {
        return this.handleLogout(request);
      }
      if (path === "/api/auth/me" && method === "GET") {
        const user = await this.currentUser(request);
        return user ? json(this.userDto(user)) : error(401, "Not signed in.");
      }
      if (path === "/api/devices" && method === "GET") {
        return this.handleListDevices(request);
      }
      if (path === "/api/devices/lock-all" && method === "POST") {
        return this.handleLockAll(request);
      }
      const deviceMatch = path.match(/^\/api\/devices\/([^/]+)(\/.*)?$/);
      if (deviceMatch) {
        const [, id, rest = ""] = deviceMatch;
        if (rest === "/lock" && method === "POST") {
          return this.handleDeviceCommand(request, id, "lock", null);
        }
        if (rest === "/status" && method === "POST") {
          return this.handleDeviceCommand(request, id, "status", null);
        }
        if (rest === "/unlock" && method === "POST") {
          const body = await this.readJson(request);
          return this.handleDeviceCommand(request, id, "unlock", body);
        }
        if (rest === "/assignment" && method === "PUT") {
          return this.handleAssignment(request, id);
        }
        if (rest === "" && method === "DELETE") {
          return this.handleRevokeDevice(request, id);
        }
      }
      if (path === "/api/pairing-codes" && method === "POST") {
        return this.handleCreatePairingCode(request);
      }
      if (path === "/api/pair" && method === "POST") {
        return this.handlePair(request);
      }
      if (path === "/api/users" && method === "GET") {
        return this.handleListUsers(request);
      }
      if (path === "/api/users" && method === "POST") {
        return this.handleCreateUser(request);
      }
      const userMatch = path.match(/^\/api\/users\/([^/]+)$/);
      if (userMatch && method === "PUT") {
        return this.handleUpdateUser(request, userMatch[1]);
      }
      if (userMatch && method === "DELETE") {
        return this.handleDeleteUser(request, userMatch[1]);
      }
      if (path === "/api/audit" && method === "GET") {
        return this.handleAudit(request, url);
      }
      return error(404, "Not found.");
    } catch (err) {
      // Never leak internals (or anything from a command envelope).
      console.error("relay error", err?.name ?? "Error");
      return error(500, "Internal error.");
    }
  }

  userCount() {
    return this.one("SELECT COUNT(*) AS n FROM users").n;
  }

  // --------------------------- setup & auth -------------------------

  async handleSetup(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const body = await this.readJson(request);
    if (!validUsername(body?.username)) {
      return error(400, "Username must be 3-32 characters (letters, digits, _ . -).");
    }
    if (!validPassword(body?.password)) {
      return error(400, "Password must be at least 10 characters.");
    }
    // Hash first, then check+insert with no await in between, so
    // two concurrent first-run requests cannot both create admins.
    const passwordHash = await hashPassword(body.password);
    if (this.userCount() > 0) {
      return error(409, "Setup has already been completed.");
    }
    const admin = {
      id: newId(), username: body.username, passwordHash,
      role: "Admin", disabled: false, createdAtUtc: nowIso(), isAdmin: true,
    };
    this.sql.exec(
      `INSERT INTO users (id, username, username_lower, password_hash, role, disabled, created_at)
       VALUES (?, ?, ?, ?, 'Admin', 0, ?)`,
      admin.id, admin.username, admin.username.toLowerCase(),
      passwordHash, admin.createdAtUtc);
    this.audit(admin.username, "admin_setup", "ok");
    const cookie = await this.startSession(admin);
    return json(this.userDto(admin), 200, { "Set-Cookie": cookie });
  }

  async handleLogin(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const body = await this.readJson(request);
    const username = typeof body?.username === "string" ? body.username : "";
    if (!this.rateLimit(
        `login:${this.clientIp(request)}:${username.toLowerCase()}`,
        10, 5 * 60_000)) {
      return error(429, "Too many login attempts. Try again in a few minutes.");
    }
    const row = this.one(
      "SELECT * FROM users WHERE username_lower = ?", username.toLowerCase());
    const user = row ? this.userFromRow(row) : null;
    // Always run a PBKDF2 verify (dummy hash for unknown users) so
    // timing does not reveal which usernames exist.
    if (!this.dummyHash) {
      this.dummyHash = await hashPassword("timing-equalizer-not-a-real-password");
    }
    const passwordOk = await verifyPassword(
      body?.password, user?.passwordHash ?? this.dummyHash);
    if (!user || !passwordOk || user.disabled) {
      this.audit(username || "?", "login", "failed");
      return error(401, "Invalid username or password.");
    }
    this.audit(user.username, "login", "ok");
    const cookie = await this.startSession(user);
    return json(this.userDto(user), 200, { "Set-Cookie": cookie });
  }

  async handleLogout(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const cookie = request.headers.get("cookie") ?? "";
    const match = cookie.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
    if (match) {
      const tokenHash = await sha256Hex(decodeURIComponent(match[1]));
      this.sql.exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash);
    }
    return json({ ok: true }, 200, {
      "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0`,
    });
  }

  // ----------------------------- devices ----------------------------

  async handleListDevices(request) {
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const rows = this.all(
      "SELECT * FROM devices WHERE revoked = 0 ORDER BY name");
    return json(rows
      .filter((row) => this.permissions(user, row.id).canView)
      .map((row) => this.deviceDto(user, row)));
  }

  async dispatch(actor, device, type, minutes, password) {
    const action = type === "lock" ? "remote_lock"
      : type === "unlock" ? "remote_unlock" : "remote_status";
    const socket = this.deviceSocket(device.id);
    if (!socket) {
      // Fail fast; never queue (especially unlocks) for offline PCs.
      this.audit(actor.username, action, "offline", device);
      return { commandId: "", success: false, code: "offline",
               message: "Device is offline.", lockoutSeconds: null, status: null };
    }
    const now = Math.floor(Date.now() / 1000);
    const envelope = {
      id: newId(),
      deviceId: device.id,
      type,
      minutes: type === "unlock" ? Math.min(240, Math.max(1, minutes | 0)) : 0,
      password: type === "unlock" ? password : null,
      issuedAtUnix: now,
      expiresAtUnix: now + 60,
      nonce: newToken(16),
      signature: "",
    };
    const { key } = await this.ensureSigningKey();
    await signEnvelope(key, envelope);

    const result = await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(envelope.id);
        resolve({ commandId: envelope.id, success: false, code: "timeout",
                  message: "Device did not respond in time.",
                  lockoutSeconds: null, status: null });
      }, COMMAND_TIMEOUT_MS);
      this.pending.set(envelope.id, { resolve, timer });
      try {
        socket.send(JSON.stringify({ type: "command", envelope }));
      } catch {
        clearTimeout(timer);
        this.pending.delete(envelope.id);
        resolve({ commandId: envelope.id, success: false, code: "offline",
                  message: "Device is offline.",
                  lockoutSeconds: null, status: null });
      }
    });
    envelope.password = null; // drop the secret reference promptly

    if (result.status) {
      this.storeStatus(device.id, result.status, true);
    }
    this.audit(actor.username, action, result.code, device,
      type === "unlock" ? `minutes=${envelope.minutes}` : null);
    this.broadcastDevicesChanged();
    return result;
  }

  async handleDeviceCommand(request, id, type, unlockBody) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const row = this.one(
      "SELECT * FROM devices WHERE id = ? AND revoked = 0", id);
    const perms = row ? this.permissions(user, id)
      : { canView: false, canLock: false, canUnlock: false };
    if (!row || !perms.canView) return error(404, "Device not found.");
    if (type === "lock" && !perms.canLock) {
      return error(403, "You do not have lock permission for this device.");
    }
    if (type === "unlock" && !perms.canUnlock) {
      return error(403, "You do not have unlock permission for this device.");
    }
    if (type === "unlock" &&
        (typeof unlockBody?.password !== "string" ||
         unlockBody.password.length === 0 ||
         unlockBody.password.length > 256)) {
      return error(400, "Unlock requires the device master password.");
    }
    const device = { id: row.id, name: row.name };
    const result = await this.dispatch(
      user, device, type,
      typeof unlockBody?.minutes === "number" ? unlockBody.minutes : 5,
      unlockBody?.password ?? null);
    return json(result);
  }

  async handleLockAll(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const rows = this.all("SELECT * FROM devices WHERE revoked = 0")
      .filter((row) => this.permissions(user, row.id).canLock);
    const results = [];
    for (const row of rows) {
      const result = await this.dispatch(
        user, { id: row.id, name: row.name }, "lock", 0, null);
      results.push({ deviceId: row.id, name: row.name, result });
    }
    return json(results);
  }

  async handleAssignment(request, id) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    if (!user.isAdmin) return error(403, "Admin only.");
    const body = await this.readJson(request);
    const row = this.one(
      "SELECT * FROM devices WHERE id = ? AND revoked = 0", id);
    if (!row) return error(404, "Device not found.");
    if (body?.userId &&
        !this.one("SELECT id FROM users WHERE id = ?", body.userId)) {
      return error(404, "User not found.");
    }
    this.sql.exec("DELETE FROM assignments WHERE device_id = ?", id);
    if (body?.userId) {
      this.sql.exec(
        `INSERT INTO assignments (device_id, user_id, can_view, can_lock, can_unlock)
         VALUES (?, ?, ?, ?, ?)`,
        id, body.userId, body.canView ? 1 : 0,
        body.canLock ? 1 : 0, body.canUnlock ? 1 : 0);
    }
    this.audit(user.username, "device_assignment", "ok",
      { id: row.id, name: row.name });
    this.broadcastDevicesChanged();
    return json({ ok: true });
  }

  async handleRevokeDevice(request, id) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    if (!user.isAdmin) return error(403, "Admin only.");
    const row = this.one(
      "SELECT * FROM devices WHERE id = ? AND revoked = 0", id);
    if (!row) return error(404, "Device not found.");
    this.sql.exec(
      "UPDATE devices SET revoked = 1, credential_hash = '' WHERE id = ?", id);
    this.sql.exec("DELETE FROM assignments WHERE device_id = ?", id);
    for (const ws of this.ctx.getWebSockets(`device:${id}`)) {
      try {
        ws.send(JSON.stringify({ type: "revoked" }));
        ws.close(1000, "revoked");
      } catch { /* agent may already be gone; credential is dead anyway */ }
    }
    this.audit(user.username, "device_revoked", "ok",
      { id: row.id, name: row.name });
    this.broadcastDevicesChanged();
    return json({ ok: true });
  }

  // ----------------------------- pairing ----------------------------

  async handleCreatePairingCode(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    if (!user.isAdmin) return error(403, "Admin only.");
    const body = await this.readJson(request);
    const ownerId = body?.ownerUserId || user.id;
    if (!this.one("SELECT id FROM users WHERE id = ?", ownerId)) {
      return error(404, "Owner user not found.");
    }
    const code = newPairingCode();
    const codeHash = await sha256Hex(normalizePairingCode(code));
    const expiresAt = Date.now() + PAIRING_CODE_MINUTES * 60_000;
    this.sql.exec(
      `INSERT INTO pairing_codes
         (code_hash, created_by, owner_user_id, can_view, can_lock, can_unlock, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      codeHash, user.id, ownerId,
      body?.canView ? 1 : 0, body?.canLock ? 1 : 0,
      body?.canUnlock ? 1 : 0, expiresAt);
    this.audit(user.username, "pairing_code_created", "ok");
    // Raw code is returned exactly once; only its hash is stored.
    return json({ code, expiresAtUtc: new Date(expiresAt).toISOString() });
  }

  async handlePair(request) {
    // No cookie auth: the one-time code is the credential.
    if (!this.rateLimit(`pair:${this.clientIp(request)}`, 10, 5 * 60_000)) {
      return error(429, "Too many pairing attempts. Try again in a few minutes.");
    }
    const body = await this.readJson(request);
    const codeHash = await sha256Hex(normalizePairingCode(body?.code));
    const deviceName = (typeof body?.deviceName === "string" &&
        body.deviceName.trim())
      ? body.deviceName.trim().slice(0, 64) : "Windows PC";
    const credential = newToken();
    const credentialHash = await sha256Hex(credential);
    const { publicKeyPem } = await this.ensureSigningKey();

    // Check + redeem + create with no await in between: one-time
    // use holds even under concurrent redemption attempts.
    const pairing = this.one(
      `SELECT * FROM pairing_codes WHERE code_hash = ?
       AND redeemed_at IS NULL AND expires_at > ?`, codeHash, Date.now());
    if (!pairing) {
      this.audit("device:pairing", "device_paired", "failed", null,
        "invalid or expired code");
      return error(401, "Pairing code is invalid or expired.");
    }
    this.sql.exec(
      "UPDATE pairing_codes SET redeemed_at = ? WHERE code_hash = ?",
      Date.now(), codeHash);
    const device = { id: newId(), name: deviceName };
    this.sql.exec(
      `INSERT INTO devices
         (id, name, credential_hash, agent_version, paired_at, last_seen, revoked)
       VALUES (?, ?, ?, ?, ?, NULL, 0)`,
      device.id, device.name, credentialHash,
      typeof body?.agentVersion === "string" ? body.agentVersion : null,
      nowIso());
    this.sql.exec(
      `INSERT INTO assignments (device_id, user_id, can_view, can_lock, can_unlock)
       VALUES (?, ?, ?, ?, ?)`,
      device.id, pairing.owner_user_id, pairing.can_view,
      pairing.can_lock, pairing.can_unlock);
    this.audit(`device:${device.name}`, "device_paired", "ok", device);
    this.broadcastDevicesChanged();
    return json({
      deviceId: device.id,
      deviceCredential: credential,
      relayPublicKeyPem: publicKeyPem,
      transport: "websocket",
    });
  }

  // ------------------------- user management ------------------------

  async requireAdmin(request) {
    const user = await this.currentUser(request);
    if (!user) return { response: error(401, "Not signed in.") };
    if (!user.isAdmin) return { response: error(403, "Admin only.") };
    return { user };
  }

  async handleListUsers(request) {
    const { user, response } = await this.requireAdmin(request);
    if (response) return response;
    return json(this.all("SELECT * FROM users ORDER BY username")
      .map((row) => this.userDto(this.userFromRow(row))));
  }

  async handleCreateUser(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const { user: actor, response } = await this.requireAdmin(request);
    if (response) return response;
    const body = await this.readJson(request);
    if (!validUsername(body?.username)) {
      return error(400, "Username must be 3-32 characters (letters, digits, _ . -).");
    }
    if (!validPassword(body?.password)) {
      return error(400, "Password must be at least 10 characters.");
    }
    const passwordHash = await hashPassword(body.password);
    // Check + insert synchronously after hashing (see handleSetup).
    if (this.one("SELECT id FROM users WHERE username_lower = ?",
        body.username.toLowerCase())) {
      return error(409, "That username is already taken.");
    }
    const created = {
      id: newId(), username: body.username, passwordHash,
      role: body.role === "Admin" ? "Admin" : "User",
      disabled: false, createdAtUtc: nowIso(),
    };
    this.sql.exec(
      `INSERT INTO users (id, username, username_lower, password_hash, role, disabled, created_at)
       VALUES (?, ?, ?, ?, ?, 0, ?)`,
      created.id, created.username, created.username.toLowerCase(),
      passwordHash, created.role, created.createdAtUtc);
    this.audit(actor.username, "user_created", "ok", null, created.username);
    return json(this.userDto(created));
  }

  activeAdminCount() {
    return this.one(
      "SELECT COUNT(*) AS n FROM users WHERE role = 'Admin' AND disabled = 0").n;
  }

  async handleUpdateUser(request, id) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const { user: actor, response } = await this.requireAdmin(request);
    if (response) return response;
    const body = await this.readJson(request);
    if (body?.newPassword != null && !validPassword(body.newPassword)) {
      return error(400, "Password must be at least 10 characters.");
    }
    const newHash = body?.newPassword != null
      ? await hashPassword(body.newPassword) : null;
    // Guards + update synchronously after any hashing.
    const row = this.one("SELECT * FROM users WHERE id = ?", id);
    if (!row) return error(404, "User not found.");
    const target = this.userFromRow(row);
    const losingAdmin = target.isAdmin &&
      (body?.role === "User" || body?.disabled === true);
    if (losingAdmin && this.activeAdminCount() <= 1) {
      return error(400, "Cannot demote or disable the last active admin.");
    }
    if (body?.role === "Admin" || body?.role === "User") {
      this.sql.exec("UPDATE users SET role = ? WHERE id = ?", body.role, id);
    }
    if (typeof body?.disabled === "boolean") {
      this.sql.exec("UPDATE users SET disabled = ? WHERE id = ?",
        body.disabled ? 1 : 0, id);
    }
    if (newHash) {
      this.sql.exec(
        "UPDATE users SET password_hash = ? WHERE id = ?", newHash, id);
      // Password reset signs the user out everywhere.
      this.sql.exec("DELETE FROM sessions WHERE user_id = ?", id);
    }
    if (body?.disabled === true) {
      this.sql.exec("DELETE FROM sessions WHERE user_id = ?", id);
    }
    this.audit(actor.username, "user_updated", "ok", null, target.username);
    return json({ ok: true });
  }

  async handleDeleteUser(request, id) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const { user: actor, response } = await this.requireAdmin(request);
    if (response) return response;
    if (actor.id === id) {
      return error(400, "You cannot delete your own account.");
    }
    const row = this.one("SELECT * FROM users WHERE id = ?", id);
    if (!row) return error(404, "User not found.");
    const target = this.userFromRow(row);
    if (target.isAdmin && this.activeAdminCount() <= 1) {
      return error(400, "Cannot delete the last active admin.");
    }
    this.sql.exec("DELETE FROM users WHERE id = ?", id);
    this.sql.exec("DELETE FROM sessions WHERE user_id = ?", id);
    this.sql.exec("DELETE FROM assignments WHERE user_id = ?", id);
    this.audit(actor.username, "user_deleted", "ok");
    return json({ ok: true });
  }

  // ------------------------------ audit -----------------------------

  async handleAudit(request, url) {
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const parsed = Number.parseInt(url.searchParams.get("limit") ?? "", 10);
    const limit = Number.isInteger(parsed)
      ? Math.min(500, Math.max(1, parsed)) : 100;
    const rows = user.isAdmin
      ? this.all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", limit)
      : this.all(
          "SELECT * FROM audit WHERE actor = ? ORDER BY id DESC LIMIT ?",
          user.username, limit);
    return json(rows.map((r) => ({
      atUtc: r.at, actor: r.actor, action: r.action,
      deviceId: r.device_id, deviceName: r.device_name,
      result: r.result, detail: r.detail,
    })));
  }

  // --------------------------- websockets ---------------------------

  async handleDeviceSocket(request) {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return error(426, "WebSocket upgrade required.");
    }
    const deviceId = request.headers.get("x-device-id") ?? "";
    const auth = request.headers.get("authorization") ?? "";
    const credential = auth.startsWith("Bearer ")
      ? auth.slice("Bearer ".length)
      : (request.headers.get("x-device-credential") ?? "");
    let device = null;
    if (deviceId && credential) {
      const credentialHash = await sha256Hex(credential);
      const row = this.one(
        "SELECT * FROM devices WHERE id = ? AND revoked = 0", deviceId);
      if (row && timingSafeEqual(credentialHash, row.credential_hash)) {
        device = { id: row.id, name: row.name };
      }
    }
    if (!device) {
      // Deliberately no detail about which part failed.
      return error(401, "Unauthorized.");
    }
    // One live socket per device: a reconnect replaces the old one.
    for (const old of this.ctx.getWebSockets(`device:${device.id}`)) {
      try { old.close(4000, "replaced"); } catch { /* already gone */ }
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, [`device:${device.id}`]);
    server.serializeAttachment({ kind: "device", deviceId: device.id });
    this.sql.exec("UPDATE devices SET last_seen = ? WHERE id = ?",
      nowIso(), device.id);
    this.audit(`device:${device.name}`, "device_online", "ok", device);
    this.broadcastDevicesChanged();
    return new Response(null, { status: 101, webSocket: client });
  }

  async handleEventsSocket(request) {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return error(426, "WebSocket upgrade required.");
    }
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, ["events"]);
    server.serializeAttachment({ kind: "events", userId: user.id });
    server.send(JSON.stringify({ type: "ready" }));
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    const attachment = ws.deserializeAttachment() ?? {};
    if (typeof message !== "string" || message.length > 64 * 1024) return;
    if (message === '{"type":"ping"}') {
      // Normally answered by auto-response without waking us; this
      // covers runtimes where auto-response is unavailable.
      try { ws.send('{"type":"pong"}'); } catch { /* gone */ }
      return;
    }
    if (attachment.kind !== "device") return;
    let parsed;
    try { parsed = JSON.parse(message); } catch { return; }

    if (parsed?.type === "status" && parsed.status) {
      this.storeStatus(attachment.deviceId, parsed.status, false);
    } else if (parsed?.type === "command_result" && parsed.result) {
      const pending = this.pending.get(parsed.result.commandId);
      if (pending) {
        clearTimeout(pending.timer);
        this.pending.delete(parsed.result.commandId);
        pending.resolve({
          commandId: parsed.result.commandId ?? "",
          success: parsed.result.success === true,
          code: typeof parsed.result.code === "string" ? parsed.result.code : "error",
          message: typeof parsed.result.message === "string" ? parsed.result.message : "",
          lockoutSeconds: parsed.result.lockoutSeconds ?? null,
          status: parsed.result.status ?? null,
        });
      }
    }
  }

  async webSocketClose(ws) {
    const attachment = ws.deserializeAttachment() ?? {};
    if (attachment.kind !== "device") return;
    const others = this.ctx.getWebSockets(`device:${attachment.deviceId}`)
      .filter((s) => s !== ws);
    if (others.length === 0) {
      this.sql.exec("UPDATE devices SET last_seen = ? WHERE id = ?",
        nowIso(), attachment.deviceId);
      this.broadcastDevicesChanged();
    }
  }

  async webSocketError(ws) {
    return this.webSocketClose(ws);
  }

  /**
   * Persist a device status snapshot, throttled for free-plan
   * quota: unchanged statuses write at most once a minute per
   * device (the agent reports every 60 s on this transport).
   * Broadcasts only when the meaningful state changed.
   */
  storeStatus(deviceId, status, force) {
    const snapshot = { ...status, reportedAtUtc: nowIso() };
    const comparable = JSON.stringify({ ...snapshot, reportedAtUtc: "" });
    const previous = this.statusWrites.get(deviceId);
    const changed = !previous || previous.json !== comparable;
    const now = Date.now();
    if (!force && !changed && previous && now - previous.at < STATUS_WRITE_THROTTLE_MS) {
      return;
    }
    this.statusWrites.set(deviceId, { at: now, json: comparable });
    this.sql.exec(
      `UPDATE devices SET last_status = ?, last_seen = ?
       WHERE id = ? AND revoked = 0`,
      JSON.stringify(snapshot), nowIso(), deviceId);
    if (changed || force) this.broadcastDevicesChanged();
  }
}
