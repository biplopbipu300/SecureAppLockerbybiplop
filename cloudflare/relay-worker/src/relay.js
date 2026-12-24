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
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; " +
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; " +
    "base-uri 'self'; form-action 'self'; object-src 'none'; " +
    "manifest-src 'self'; worker-src 'self'",
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      // API payloads (sessions, devices, audit, pairing codes)
      // must never sit in a browser/proxy cache.
      "Cache-Control": "no-store",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function error(status, message, extraHeaders = {}) {
  return json({ error: message }, status, extraHeaders);
}

function tooManyRequests(message, retryAfterSeconds) {
  return error(429, message, { "Retry-After": String(retryAfterSeconds) });
}

function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Strip control/bidi-override chars and cap length for stored text. */
function cleanText(value, maxLength) {
  if (typeof value !== "string") return "";
  return value
    .replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "")
    .trim().slice(0, maxLength);
}

/**
 * Permission invariant: lock/unlock without view is meaningless
 * (the device would be invisible yet lockable via lock-all), so
 * granting either implies view. Applied on every write, and
 * permissions() enforces it for rows written before this rule.
 */
function normalizePermissions(body) {
  const canLock = body?.canLock === true;
  const canUnlock = body?.canUnlock === true;
  return { canView: body?.canView === true || canLock || canUnlock, canLock, canUnlock };
}

function validPermissionFields(body) {
  return ["canView", "canLock", "canUnlock"].every(
    (k) => body[k] === undefined || typeof body[k] === "boolean");
}

function validIsoOrNull(value) {
  if (typeof value !== "string" || value.length > 40) return null;
  const t = Date.parse(value);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

/**
 * A device is only semi-trusted: keep exactly the known status
 * fields with known types, whatever the agent (or a compromised
 * PC) sends. Prevents stored junk bloating SQLite / breaking PWA.
 */
function sanitizeStatus(status) {
  if (!isRecord(status)) return null;
  return {
    protectionActive: status.protectionActive === true,
    locked: status.locked === true,
    pausedUntilUtc: validIsoOrNull(status.pausedUntilUtc),
    unlockedUntilUtc: validIsoOrNull(status.unlockedUntilUtc),
    // Local master-password unlock on the PC (per-app included);
    // older agents omit it and it sanitizes to null.
    localUnlockedUntilUtc: validIsoOrNull(status.localUnlockedUntilUtc),
    usbUnlocked: status.usbUnlocked === true,
  };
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
    this.pending = new Map();       // commandId -> {resolve, timer, deviceId, socket}
    this.rateHits = new Map();      // key -> [epochMs]
    this.statusWrites = new Map();  // deviceId -> {at, json}
    this.onlineAudits = new Map();  // deviceId -> epochMs of last device_online audit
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
      nowIso(), cleanText(String(actor ?? "?"), 64) || "?", action,
      device?.id ?? null,
      device?.name ? cleanText(device.name, 64) : null,
      result, detail ? cleanText(String(detail), 128) : null);
    // Cap + prune expired rows. Deletes that match nothing write
    // no rows, so this is quota-cheap.
    this.sql.exec(
      `DELETE FROM audit WHERE id <=
         (SELECT COALESCE(MAX(id), 0) - ? FROM audit)`, MAX_AUDIT_ENTRIES);
    const now = Date.now();
    this.sql.exec("DELETE FROM sessions WHERE expires_at <= ?", now);
    this.sql.exec(
      `DELETE FROM pairing_codes
       WHERE expires_at <= ? OR (redeemed_at IS NOT NULL AND redeemed_at <= ?)`,
      now - 3_600_000, now - 3_600_000);
  }

  rateHitsFor(key, windowMs) {
    const now = Date.now();
    const hits = (this.rateHits.get(key) ?? [])
      .filter((t) => t > now - windowMs);
    if (hits.length) this.rateHits.set(key, hits);
    else this.rateHits.delete(key);
    return hits;
  }

  /** Peek without recording (for failure-only limits like login). */
  rateOk(key, maxAttempts, windowMs) {
    return this.rateHitsFor(key, windowMs).length < maxAttempts;
  }

  rateRecord(key, windowMs) {
    // Keys are partly attacker-controlled (username/IP): sweep
    // expired buckets so the map cannot grow without bound.
    if (this.rateHits.size > 2000) {
      const cutoff = Date.now() - windowMs;
      for (const [k, hits] of this.rateHits) {
        const live = hits.filter((t) => t > cutoff);
        if (live.length) this.rateHits.set(k, live);
        else this.rateHits.delete(k);
      }
    }
    const hits = this.rateHitsFor(key, windowMs);
    hits.push(Date.now());
    this.rateHits.set(key, hits);
  }

  rateLimit(key, maxAttempts, windowMs) {
    if (!this.rateOk(key, maxAttempts, windowMs)) return false;
    this.rateRecord(key, windowMs);
    return true;
  }

  rateClear(key) {
    this.rateHits.delete(key);
  }

  retryAfterSeconds(key, windowMs) {
    const hits = this.rateHitsFor(key, windowMs);
    if (!hits.length) return 1;
    return Math.max(1, Math.ceil((hits[0] + windowMs - Date.now()) / 1000));
  }

  clientIp(request) {
    // cf-connecting-ip is set (and overwritten) by Cloudflare.
    // X-Forwarded-For is client-spoofable here, so it is ignored;
    // local dev without the header shares one bucket.
    const ip = request.headers.get("cf-connecting-ip")?.trim();
    return ip && ip.length <= 64 ? ip : "unknown";
  }

  originOk(request) {
    const origin = request.headers.get("origin");
    if (!origin) return true; // native clients send no Origin
    try {
      return new URL(origin).host === new URL(request.url).host;
    } catch {
      return false;
    }
  }

  csrfOk(request) {
    // SameSite=Strict cookie + custom header (forces CORS preflight
    // cross-origin) + Origin check when the browser sends one.
    return request.headers.get("x-requested-with") === "XMLHttpRequest" &&
      this.originOk(request);
  }

  async readJson(request) {
    // Stream with a hard byte cap: request.text() would buffer an
    // unbounded body before any length check could run.
    const MAX = 64 * 1024;
    const declared = Number(request.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > MAX) return null;
    try {
      if (!request.body) return {};
      const reader = request.body.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX) {
          await reader.cancel().catch(() => {});
          return null;
        }
        chunks.push(value);
      }
      const bytes = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
      const text = new TextDecoder().decode(bytes);
      return text ? JSON.parse(text) : {};
    } catch {
      return null;
    }
  }

  sessionToken(request) {
    const cookie = request.headers.get("cookie") ?? "";
    const match = cookie.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
    if (!match) return null;
    try {
      return decodeURIComponent(match[1]);
    } catch {
      return null; // malformed %-encoding must 401, not 500
    }
  }

  async currentUser(request) {
    const token = this.sessionToken(request);
    if (!token || token.length > 128) return null;
    const tokenHash = await sha256Hex(token);
    const row = this.one(
      `SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0`,
      tokenHash, Date.now());
    if (!row) return null;
    const user = this.userFromRow(row);
    user.sessionTokenHash = tokenHash; // internal; never in userDto
    return user;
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
    if (!a || a.can_view !== 1) {
      return { canView: false, canLock: false, canUnlock: false };
    }
    return {
      canView: true, canLock: a.can_lock === 1,
      canUnlock: a.can_unlock === 1,
    };
  }

  deviceSocket(deviceId) {
    return this.ctx.getWebSockets(`device:${deviceId}`)[0] ?? null;
  }

  deviceDto(user, row) {
    const assignment = this.one(
      `SELECT a.user_id, a.can_view, a.can_lock, a.can_unlock, u.username
       FROM assignments a
       LEFT JOIN users u ON u.id = a.user_id WHERE a.device_id = ?`, row.id);
    let status = null;
    try {
      const parsed = row.last_status ? JSON.parse(row.last_status) : null;
      const clean = sanitizeStatus(parsed);
      // Sanitize on read too, so rows stored before sanitizeStatus
      // existed cannot hand junk to the PWA.
      status = clean
        ? { ...clean, reportedAtUtc: validIsoOrNull(parsed.reportedAtUtc) }
        : null;
    } catch { status = null; }
    return {
      id: row.id,
      name: row.name,
      online: this.deviceSocket(row.id) !== null,
      lastSeenUtc: row.last_seen,
      pairedAtUtc: row.paired_at,
      agentVersion: row.agent_version,
      ownerUserId: assignment?.username ? assignment.user_id : null,
      ownerUsername: assignment?.username ?? null,
      status,
      permissions: this.permissions(user, row.id),
      // The assignment's own permissions. Distinct from
      // `permissions` for admins (who always have all three);
      // the PWA Manage form must edit these, not the admin's.
      assignmentPermissions: assignment ? {
        canView: assignment.can_view === 1,
        canLock: assignment.can_lock === 1,
        canUnlock: assignment.can_unlock === 1,
      } : null,
    };
  }

  closeEventSockets(match) {
    for (const ws of this.ctx.getWebSockets("events")) {
      let attachment = {};
      try { attachment = ws.deserializeAttachment() ?? {}; } catch { /* gone */ }
      if (match(attachment)) {
        try { ws.close(4001, "session ended"); } catch { /* gone */ }
      }
    }
  }

  broadcastDevicesChanged() {
    // Re-validate each event socket's session: logout, disable,
    // delete and password reset must stop live updates at once,
    // not whenever the socket happens to drop.
    const valid = new Map();
    for (const ws of this.ctx.getWebSockets("events")) {
      let attachment = {};
      try { attachment = ws.deserializeAttachment() ?? {}; } catch { /* gone */ }
      const hash = attachment.sessionTokenHash;
      if (!hash) {
        try { ws.close(4001, "session ended"); } catch { /* gone */ }
        continue;
      }
      if (!valid.has(hash)) {
        valid.set(hash, this.one(
          `SELECT s.token_hash FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ? AND s.expires_at > ? AND u.disabled = 0`,
          hash, Date.now()) !== null);
      }
      if (!valid.get(hash)) {
        try { ws.close(4001, "session ended"); } catch { /* gone */ }
        continue;
      }
      try { ws.send(JSON.stringify({ type: "devices" })); } catch { /* gone */ }
    }
  }

  /** Resolve pending commands fast when their device goes away. */
  failPending(deviceId, socket = null) {
    for (const [commandId, pending] of this.pending) {
      if (pending.deviceId !== deviceId) continue;
      if (socket && pending.socket !== socket) continue;
      clearTimeout(pending.timer);
      this.pending.delete(commandId);
      pending.resolve({
        commandId, success: false, code: "offline",
        message: "Device disconnected before responding.",
        lockoutSeconds: null, status: null,
      });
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
      if (path === "/healthz" && (method === "GET" || method === "HEAD")) {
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
        return json({
          needsSetup: this.userCount() === 0,
          setupTokenRequired: typeof this.env?.SETUP_TOKEN === "string" &&
            this.env.SETUP_TOKEN.length > 0,
        });
      }
      if (path === "/api/setup" && method === "POST") {
        return this.handleSetup(request);
      }
      if (path === "/api/auth/login" && method === "POST") {
        return this.handleLogin(request);
      }
      if ((path === "/api/recovery/reset-admin" ||
           path === "/api/recovery/wipe") && method === "POST") {
        return this.handleRecovery(request, path.endsWith("/wipe"));
      }
      if (path === "/api/auth/logout" && method === "POST") {
        return this.handleLogout(request);
      }
      if (path === "/api/auth/me" && method === "GET") {
        const user = await this.currentUser(request);
        return user ? json(this.userDto(user)) : error(401, "Not signed in.");
      }
      if (path === "/api/me/password" && method === "POST") {
        return this.handleChangePassword(request);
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
        if (rest === "/pause" && method === "POST") {
          const body = await this.readJson(request);
          return this.handleDeviceCommand(request, id, "pause", body);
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
    const setupKey = `setup:${this.clientIp(request)}`;
    if (!this.rateLimit(setupKey, 20, 5 * 60_000)) {
      return tooManyRequests(
        "Too many setup attempts. Try again in a few minutes.",
        this.retryAfterSeconds(setupKey, 5 * 60_000));
    }
    const body = await this.readJson(request);
    if (!isRecord(body)) return error(400, "Invalid request body.");
    // Optional hardening for the first-run window: if the operator
    // set a SETUP_TOKEN secret (wrangler secret put SETUP_TOKEN)
    // before first run, claiming admin also requires that token,
    // so merely finding the URL first is not enough.
    const requiredToken = this.env?.SETUP_TOKEN;
    if (typeof requiredToken === "string" && requiredToken.length > 0) {
      const given = typeof body.setupToken === "string" ? body.setupToken : "";
      const [givenHash, requiredHash] = await Promise.all([
        sha256Hex(given), sha256Hex(requiredToken)]);
      if (!timingSafeEqual(givenHash, requiredHash)) {
        return error(401, "Invalid setup token.");
      }
    }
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
    if (!isRecord(body)) return error(400, "Invalid request body.");
    const username = typeof body.username === "string"
      ? body.username.slice(0, 64) : "";
    // Failure-only limits: successful sign-ins (family NAT, several
    // devices) never lock anyone out; guessing does. The per-IP cap
    // also slows password spraying across usernames.
    const ip = this.clientIp(request);
    const userKey = `login:${ip}:${username.toLowerCase()}`;
    const ipKey = `login-ip:${ip}`;
    if (!this.rateOk(userKey, 10, 5 * 60_000) ||
        !this.rateOk(ipKey, 30, 5 * 60_000)) {
      return tooManyRequests(
        "Too many login attempts. Try again in a few minutes.",
        Math.max(this.retryAfterSeconds(userKey, 5 * 60_000),
          this.retryAfterSeconds(ipKey, 5 * 60_000)));
    }
    const row = this.one(
      "SELECT * FROM users WHERE username_lower = ?", username.toLowerCase());
    const user = row ? this.userFromRow(row) : null;
    // Always run a PBKDF2 verify (dummy hash for unknown users) so
    // timing does not reveal which usernames exist.
    if (!this.dummyHash) {
      this.dummyHash = await hashPassword("timing-equalizer-not-a-real-password");
    }
    const password = typeof body.password === "string" &&
        body.password.length <= 256 ? body.password : "";
    const passwordOk = await verifyPassword(
      password, user?.passwordHash ?? this.dummyHash);
    if (!user || !passwordOk || user.disabled) {
      this.rateRecord(userKey, 5 * 60_000);
      this.rateRecord(ipKey, 5 * 60_000);
      this.audit(username || "?", "login", "failed");
      return error(401, "Invalid username or password.");
    }
    this.rateClear(userKey);
    this.audit(user.username, "login", "ok");
    const cookie = await this.startSession(user);
    return json(this.userDto(user), 200, { "Set-Cookie": cookie });
  }

  async handleLogout(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    const token = this.sessionToken(request);
    if (token && token.length <= 128) {
      const tokenHash = await sha256Hex(token);
      this.sql.exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash);
      this.closeEventSockets((a) => a.sessionTokenHash === tokenHash);
    }
    if (user) this.audit(user.username, "logout", "ok");
    return json({ ok: true }, 200, {
      "Set-Cookie": `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0`,
    });
  }

  /**
   * Self-service relay-account password change. Verifies the
   * current password (failure-only rate limit + audit, like
   * login), then invalidates every OTHER session; the session
   * making the change stays signed in.
   */
  async handleChangePassword(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const body = await this.readJson(request);
    if (!isRecord(body)) return error(400, "Invalid request body.");
    if (!validPassword(body.newPassword)) {
      return error(400, "Password must be at least 10 characters.");
    }
    const changeKey = `password-change:${user.id}`;
    if (!this.rateOk(changeKey, 10, 5 * 60_000)) {
      return tooManyRequests(
        "Too many password attempts. Try again in a few minutes.",
        this.retryAfterSeconds(changeKey, 5 * 60_000));
    }
    const currentPassword = typeof body.currentPassword === "string" &&
        body.currentPassword.length <= 256 ? body.currentPassword : "";
    const currentOk = await verifyPassword(currentPassword, user.passwordHash);
    if (!currentOk) {
      this.rateRecord(changeKey, 5 * 60_000);
      this.audit(user.username, "password_changed", "failed");
      return error(401, "Current password is incorrect.");
    }
    const newHash = await hashPassword(body.newPassword);
    // Update + session pruning synchronously after hashing.
    this.sql.exec(
      "UPDATE users SET password_hash = ? WHERE id = ?", newHash, user.id);
    this.sql.exec(
      "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
      user.id, user.sessionTokenHash);
    this.closeEventSockets((a) =>
      a.userId === user.id && a.sessionTokenHash !== user.sessionTokenHash);
    this.rateClear(changeKey);
    this.audit(user.username, "password_changed", "ok");
    return json({ ok: true });
  }

  /**
   * Owner recovery for a forgotten admin password. Disabled
   * (404, indistinguishable from unknown route) unless the
   * operator set a RECOVERY_TOKEN secret in Cloudflare — setting
   * it proves account ownership. Two actions:
   *  - reset-admin {token, username?, newPassword}: resets that
   *    admin's password (default: earliest admin), invalidates
   *    their sessions, devices/pairing untouched.
   *  - wipe {token, confirm:"WIPE"}: deletes ALL relay state
   *    (users, sessions, devices, assignments, pairing codes,
   *    audit, signing key) back to first-run setup.
   * Operator must delete the secret immediately after use; while
   * set, anyone holding the token owns the relay.
   */
  async handleRecovery(request, wipe) {
    const required = this.env?.RECOVERY_TOKEN;
    if (typeof required !== "string" || required.length < 16) {
      return error(404, "Not found.");
    }
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const ip = this.clientIp(request);
    const key = `recovery:${ip}`;
    if (!this.rateOk(key, 5, 15 * 60_000)) {
      return tooManyRequests(
        "Too many recovery attempts. Try again in a few minutes.",
        this.retryAfterSeconds(key, 15 * 60_000));
    }
    const body = await this.readJson(request);
    if (!isRecord(body)) return error(400, "Invalid request body.");
    const given = typeof body.token === "string" ? body.token : "";
    const [givenHash, requiredHash] = await Promise.all([
      sha256Hex(given), sha256Hex(required)]);
    if (!timingSafeEqual(givenHash, requiredHash)) {
      this.rateRecord(key, 15 * 60_000);
      this.audit("recovery", wipe ? "relay_wipe" : "admin_password_reset",
        "failed", null, "invalid recovery token");
      return error(401, "Invalid recovery token.");
    }
    if (wipe) {
      if (body.confirm !== "WIPE") {
        return error(400, 'Wipe requires {"confirm":"WIPE"}.');
      }
      // Close every socket, fail pending, then delete all state.
      for (const ws of this.ctx.getWebSockets()) {
        try { ws.close(4001, "relay wiped"); } catch { /* gone */ }
      }
      for (const [commandId, pending] of this.pending) {
        clearTimeout(pending.timer);
        pending.resolve({
          commandId, success: false, code: "offline",
          message: "Relay was wiped.", lockoutSeconds: null, status: null,
        });
      }
      this.pending.clear();
      this.signingKey = null;
      this.dummyHash = null;
      for (const table of ["sessions", "assignments", "pairing_codes",
          "devices", "users", "audit", "meta"]) {
        this.sql.exec(`DELETE FROM ${table}`);
      }
      // Audit table was just wiped; this entry is the fresh log's
      // first line, proving when the wipe happened.
      this.audit("recovery", "relay_wipe", "ok", null,
        "all relay state deleted via RECOVERY_TOKEN");
      this.rateClear(key);
      return json({ ok: true, needsSetup: true });
    }
    if (!validPassword(body.newPassword)) {
      return error(400, "Password must be at least 10 characters.");
    }
    const username = typeof body.username === "string"
      ? body.username.toLowerCase() : null;
    const row = username
      ? this.one(
          "SELECT * FROM users WHERE username_lower = ? AND role = 'Admin'",
          username)
      : this.one(
          "SELECT * FROM users WHERE role = 'Admin' ORDER BY created_at LIMIT 1");
    if (!row) return error(404, "Admin account not found.");
    const newHash = await hashPassword(body.newPassword);
    this.sql.exec(
      "UPDATE users SET password_hash = ?, disabled = 0 WHERE id = ?",
      newHash, row.id);
    this.sql.exec("DELETE FROM sessions WHERE user_id = ?", row.id);
    this.closeEventSockets((a) => a.userId === row.id);
    this.rateClear(key);
    this.audit("recovery", "admin_password_reset", "ok", null, row.username);
    return json({ ok: true, username: row.username });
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
      : type === "unlock" ? "remote_unlock"
      : type === "pause" ? "remote_pause" : "remote_status";
    // Unlock and pause both carry password + minutes in the
    // signed envelope; the relay never stores/logs the password.
    const carriesPassword = type === "unlock" || type === "pause";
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
      minutes: carriesPassword ? Math.min(240, Math.max(1, minutes | 0)) : 0,
      password: carriesPassword ? password : null,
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
      this.pending.set(envelope.id, { resolve, timer, deviceId: device.id, socket });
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
      carriesPassword ? `minutes=${envelope.minutes}` : null);
    this.broadcastDevicesChanged();
    return result;
  }

  async handleDeviceCommand(request, id, type, body) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const row = this.one(
      "SELECT * FROM devices WHERE id = ? AND revoked = 0", id);
    const perms = row ? this.permissions(user, id)
      : { canView: false, canLock: false, canUnlock: false };
    if (!row || !perms.canView) return error(404, "Device not found.");
    if (type === "lock" && !perms.canLock) {
      this.audit(user.username, "remote_lock", "denied", { id: row.id, name: row.name });
      return error(403, "You do not have lock permission for this device.");
    }
    // Pause requires the unlock permission: it suspends
    // protection just like an unlock window does.
    if ((type === "unlock" || type === "pause") && !perms.canUnlock) {
      this.audit(user.username,
        type === "pause" ? "remote_pause" : "remote_unlock",
        "denied", { id: row.id, name: row.name });
      return error(403, "You do not have unlock permission for this device.");
    }
    if (type === "unlock" || type === "pause") {
      const label = type === "pause" ? "Pause" : "Unlock";
      if (!isRecord(body) ||
          typeof body.password !== "string" ||
          body.password.length === 0 ||
          body.password.length > 256) {
        return error(400, `${label} requires the device master password.`);
      }
      if (body.minutes !== undefined &&
          (!Number.isInteger(body.minutes) ||
           body.minutes < 1 || body.minutes > 240)) {
        return error(400, `${label} duration must be 1-240 minutes.`);
      }
    }
    // Bound command spam (incl. unlock password guessing through a
    // stolen session; the PC's own lockout is the second layer).
    const cmdKey = `cmd:${user.id}:${id}:${type}`;
    const [maxCmd, cmdWindow] =
      (type === "unlock" || type === "pause") ? [10, 5 * 60_000] : [60, 60_000];
    if (!this.rateLimit(cmdKey, maxCmd, cmdWindow)) {
      return tooManyRequests("Too many commands. Wait a moment and retry.",
        this.retryAfterSeconds(cmdKey, cmdWindow));
    }
    const device = { id: row.id, name: row.name };
    const result = await this.dispatch(
      user, device, type,
      typeof body?.minutes === "number" ? body.minutes : 5,
      body?.password ?? null);
    return json(result);
  }

  async handleLockAll(request) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    // Lock-all previously had no rate limit and bypassed the
    // per-device command buckets: a stolen session could spam
    // signed dispatches + audit writes and burn DO quota.
    const lockAllKey = `lockall:${user.id}`;
    if (!this.rateLimit(lockAllKey, 20, 60_000)) {
      return tooManyRequests("Too many lock-all requests. Wait a moment and retry.",
        this.retryAfterSeconds(lockAllKey, 60_000));
    }
    const rows = this.all("SELECT * FROM devices WHERE revoked = 0")
      .filter((row) => this.permissions(user, row.id).canLock);
    // Parallel: sequential dispatch would take 20 s x N devices
    // when several PCs are unresponsive.
    const results = await Promise.all(rows.map(async (row) => ({
      deviceId: row.id, name: row.name,
      result: await this.dispatch(user, { id: row.id, name: row.name }, "lock", 0, null),
    })));
    return json(results);
  }

  async handleAssignment(request, id) {
    if (!this.csrfOk(request)) return error(400, "Missing request header.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    if (!user.isAdmin) return error(403, "Admin only.");
    const body = await this.readJson(request);
    // A malformed body must never silently unassign the device.
    if (!isRecord(body) || !validPermissionFields(body) ||
        (body.userId !== undefined && body.userId !== null &&
         typeof body.userId !== "string")) {
      return error(400, "Invalid assignment.");
    }
    const row = this.one(
      "SELECT * FROM devices WHERE id = ? AND revoked = 0", id);
    if (!row) return error(404, "Device not found.");
    if (body.userId) {
      const owner = this.one("SELECT id, disabled FROM users WHERE id = ?", body.userId);
      if (!owner) return error(404, "User not found.");
      if (owner.disabled === 1) {
        return error(400, "Cannot assign a device to a disabled user.");
      }
    }
    const perms = normalizePermissions(body);
    this.sql.exec("DELETE FROM assignments WHERE device_id = ?", id);
    if (body.userId) {
      this.sql.exec(
        `INSERT INTO assignments (device_id, user_id, can_view, can_lock, can_unlock)
         VALUES (?, ?, ?, ?, ?)`,
        id, body.userId, perms.canView ? 1 : 0,
        perms.canLock ? 1 : 0, perms.canUnlock ? 1 : 0);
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
    this.failPending(id);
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
    if (!isRecord(body) || !validPermissionFields(body) ||
        (body.ownerUserId !== undefined && body.ownerUserId !== null &&
         typeof body.ownerUserId !== "string")) {
      return error(400, "Invalid pairing request.");
    }
    const codeKey = `pairing-code:${user.id}`;
    if (!this.rateLimit(codeKey, 20, 10 * 60_000)) {
      return tooManyRequests("Too many pairing codes. Wait a few minutes.",
        this.retryAfterSeconds(codeKey, 10 * 60_000));
    }
    const ownerId = body.ownerUserId || user.id;
    const owner = this.one("SELECT id, disabled FROM users WHERE id = ?", ownerId);
    if (!owner) return error(404, "Owner user not found.");
    if (owner.disabled === 1) {
      return error(400, "Cannot pair a device for a disabled user.");
    }
    const perms = normalizePermissions(body);
    const code = newPairingCode();
    const codeHash = await sha256Hex(normalizePairingCode(code));
    const expiresAt = Date.now() + PAIRING_CODE_MINUTES * 60_000;
    this.sql.exec(
      `INSERT INTO pairing_codes
         (code_hash, created_by, owner_user_id, can_view, can_lock, can_unlock, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      codeHash, user.id, ownerId,
      perms.canView ? 1 : 0, perms.canLock ? 1 : 0,
      perms.canUnlock ? 1 : 0, expiresAt);
    this.audit(user.username, "pairing_code_created", "ok");
    // Raw code is returned exactly once; only its hash is stored.
    return json({ code, expiresAtUtc: new Date(expiresAt).toISOString() });
  }

  async handlePair(request) {
    // No cookie auth: the one-time code is the credential.
    if (!this.originOk(request)) return error(400, "Invalid origin.");
    const pairKey = `pair:${this.clientIp(request)}`;
    if (!this.rateOk(pairKey, 10, 5 * 60_000)) {
      return tooManyRequests(
        "Too many pairing attempts. Try again in a few minutes.",
        this.retryAfterSeconds(pairKey, 5 * 60_000));
    }
    const body = await this.readJson(request);
    if (!isRecord(body) || typeof body.code !== "string") {
      this.rateRecord(pairKey, 5 * 60_000);
      return error(401, "Pairing code is invalid or expired.");
    }
    const codeHash = await sha256Hex(normalizePairingCode(body.code));
    const deviceName = cleanText(body.deviceName, 64) || "Windows PC";
    const agentVersion = cleanText(body.agentVersion, 32) || null;
    const credential = newToken();
    const credentialHash = await sha256Hex(credential);
    const { publicKeyPem } = await this.ensureSigningKey();

    // Check + redeem + create with no await in between: one-time
    // use holds even under concurrent redemption attempts.
    const pairing = this.one(
      `SELECT * FROM pairing_codes WHERE code_hash = ?
       AND redeemed_at IS NULL AND expires_at > ?`, codeHash, Date.now());
    if (!pairing) {
      this.rateRecord(pairKey, 5 * 60_000);
      this.audit("device:pairing", "device_paired", "failed", null,
        "invalid or expired code");
      return error(401, "Pairing code is invalid or expired.");
    }
    const owner = this.one(
      "SELECT id, disabled FROM users WHERE id = ?", pairing.owner_user_id);
    if (!owner || owner.disabled === 1) {
      // Owner deleted/disabled after the code was issued: burn the
      // code rather than create a device assigned to a ghost.
      this.sql.exec("DELETE FROM pairing_codes WHERE code_hash = ?", codeHash);
      this.rateRecord(pairKey, 5 * 60_000);
      this.audit("device:pairing", "device_paired", "failed", null,
        "pairing owner unavailable");
      return error(401, "Pairing code is invalid or expired.");
    }
    this.sql.exec(
      "UPDATE pairing_codes SET redeemed_at = ? WHERE code_hash = ?",
      Date.now(), codeHash);
    // Re-pairing the same PC (same owner + device name) replaces the
    // old entry instead of leaving a duplicate offline card behind.
    const stale = this.all(
      `SELECT d.id FROM devices d
       JOIN assignments a ON a.device_id = d.id
       WHERE d.revoked = 0 AND a.user_id = ? AND d.name = ?`,
      pairing.owner_user_id, deviceName);
    for (const row of stale) {
      this.sql.exec(
        "UPDATE devices SET revoked = 1, credential_hash = '' WHERE id = ?",
        row.id);
      this.sql.exec("DELETE FROM assignments WHERE device_id = ?", row.id);
      this.failPending(row.id);
      for (const ws of this.ctx.getWebSockets(`device:${row.id}`)) {
        try { ws.close(1000, "replaced"); } catch { /* already gone */ }
      }
    }
    const device = { id: newId(), name: deviceName };
    this.sql.exec(
      `INSERT INTO devices
         (id, name, credential_hash, agent_version, paired_at, last_seen, revoked)
       VALUES (?, ?, ?, ?, ?, NULL, 0)`,
      device.id, device.name, credentialHash, agentVersion, nowIso());
    this.sql.exec(
      `INSERT INTO assignments (device_id, user_id, can_view, can_lock, can_unlock)
       VALUES (?, ?, ?, ?, ?)`,
      device.id, pairing.owner_user_id,
      (pairing.can_view === 1 || pairing.can_lock === 1 ||
       pairing.can_unlock === 1) ? 1 : 0,
      pairing.can_lock, pairing.can_unlock);
    this.rateClear(pairKey);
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
    if (!isRecord(body)) return error(400, "Invalid request body.");
    if (!validUsername(body.username)) {
      return error(400, "Username must be 3-32 characters (letters, digits, _ . -).");
    }
    if (!validPassword(body.password)) {
      return error(400, "Password must be at least 10 characters.");
    }
    if (body.role !== undefined && body.role !== "Admin" && body.role !== "User") {
      return error(400, "Role must be Admin or User.");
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
    if (!isRecord(body) ||
        (body.role !== undefined && body.role !== "Admin" && body.role !== "User") ||
        (body.disabled !== undefined && typeof body.disabled !== "boolean") ||
        (body.role === undefined && body.disabled === undefined &&
         body.newPassword === undefined)) {
      return error(400, "Nothing valid to update.");
    }
    if (body.newPassword != null && !validPassword(body.newPassword)) {
      return error(400, "Password must be at least 10 characters.");
    }
    const newHash = body.newPassword != null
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
    if (body.disabled === true) {
      this.sql.exec("DELETE FROM sessions WHERE user_id = ?", id);
    }
    if (newHash || body.disabled === true) {
      this.closeEventSockets((a) => a.userId === id);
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
    this.sql.exec(
      "DELETE FROM pairing_codes WHERE owner_user_id = ? AND redeemed_at IS NULL", id);
    this.closeEventSockets((a) => a.userId === id);
    this.audit(actor.username, "user_deleted", "ok", null, target.username);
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
      const wsKey = `device-ws:${this.clientIp(request)}`;
      if (!this.rateOk(wsKey, 30, 5 * 60_000)) {
        return tooManyRequests("Too many connection attempts.",
          this.retryAfterSeconds(wsKey, 5 * 60_000));
      }
      this.rateRecord(wsKey, 5 * 60_000);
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
    // Throttle: a flapping agent must not flood the audit log
    // (and push out security entries) or burn write quota.
    const lastOnlineAudit = this.onlineAudits.get(device.id) ?? 0;
    if (Date.now() - lastOnlineAudit > 5 * 60_000) {
      this.onlineAudits.set(device.id, Date.now());
      this.audit(`device:${device.name}`, "device_online", "ok", device);
    }
    this.broadcastDevicesChanged();
    return new Response(null, { status: 101, webSocket: client });
  }

  async handleEventsSocket(request) {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return error(426, "WebSocket upgrade required.");
    }
    if (!this.originOk(request)) return error(400, "Invalid origin.");
    const user = await this.currentUser(request);
    if (!user) return error(401, "Not signed in.");
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server, ["events"]);
    server.serializeAttachment({
      kind: "events", userId: user.id,
      sessionTokenHash: user.sessionTokenHash,
    });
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
    } else if (parsed?.type === "command_result" && isRecord(parsed.result)) {
      const pending = this.pending.get(parsed.result.commandId);
      // A result only counts from the device the command was sent
      // to; another paired PC cannot fake an unlock outcome.
      if (pending && pending.deviceId === attachment.deviceId) {
        clearTimeout(pending.timer);
        this.pending.delete(parsed.result.commandId);
        pending.resolve({
          commandId: parsed.result.commandId,
          success: parsed.result.success === true,
          code: cleanText(parsed.result.code, 64) || "error",
          message: cleanText(parsed.result.message, 256),
          lockoutSeconds: Number.isFinite(parsed.result.lockoutSeconds)
            ? Math.max(0, Math.min(86_400, Math.round(parsed.result.lockoutSeconds)))
            : null,
          status: sanitizeStatus(parsed.result.status),
        });
      }
    }
  }

  async webSocketClose(ws) {
    const attachment = ws.deserializeAttachment() ?? {};
    if (attachment.kind !== "device") return;
    this.failPending(attachment.deviceId, ws);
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
   * device (the agent sends on change plus a 60 s heartbeat).
   * Broadcasts only when the meaningful state changed.
   */
  storeStatus(deviceId, status, force) {
    const clean = sanitizeStatus(status);
    if (!clean) return;
    if (!this.one("SELECT id FROM devices WHERE id = ? AND revoked = 0", deviceId)) {
      return;
    }
    const snapshot = { ...clean, reportedAtUtc: nowIso() };
    const comparable = JSON.stringify({ ...snapshot, reportedAtUtc: "" });
    const previous = this.statusWrites.get(deviceId);
    const changed = !previous || previous.json !== comparable;
    const now = Date.now();
    if (!force && !changed && previous && now - previous.at < STATUS_WRITE_THROTTLE_MS) {
      return;
    }
    // Changed-status spam (alternating two snapshots) previously
    // wrote SQLite + broadcast on every message. Hard floor:
    // at most one status write per second per device.
    if (!force && previous && now - previous.at < 1000) {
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
