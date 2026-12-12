import { DatabaseSync } from "node:sqlite";
import assert from "node:assert";
import { RelayDO } from "../src/relay.js";
import { canonicalEnvelope } from "../src/crypto.js";

// --- mock Durable Object context backed by node:sqlite ---
const db = new DatabaseSync(":memory:");
const sockets = []; // {ws, tags}
class MockWS {
  constructor() { this.sent = []; this.attachment = null; this.closed = null; }
  send(m) { this.sent.push(m); }
  close(code, reason) { this.closed = { code, reason }; }
  serializeAttachment(a) { this.attachment = a; }
  deserializeAttachment() { return this.attachment; }
}
globalThis.WebSocketPair = class {
  constructor() { this[0] = new MockWS(); this[1] = new MockWS(); }
};
globalThis.WebSocketRequestResponsePair = class {
  constructor(req, res) { this.req = req; this.res = res; }
};
const ctx = {
  storage: {
    sql: {
      exec(query, ...bindings) {
        const stmts = query.split(";").map(s => s.trim()).filter(Boolean);
        let rows = [];
        for (const s of stmts) {
          const stmt = db.prepare(s);
          if (/^\s*(SELECT|WITH)/i.test(s)) rows = stmt.all(...bindings);
          else stmt.run(...bindings);
        }
        return { toArray: () => rows };
      },
    },
  },
  acceptWebSocket(ws, tags) { sockets.push({ ws, tags }); },
  getWebSockets(tag) {
    return sockets.filter(s => !tag || s.tags.includes(tag))
      .filter(s => !s.ws.closed).map(s => s.ws);
  },
  setWebSocketAutoResponse(pair) { ctx.autoResponse = pair; },
  async blockConcurrencyWhile(fn) { await fn(); },
};

// Workers allows `new Response(null, {status: 101, webSocket})`; Node doesn't.
const NativeResponse = globalThis.Response;
globalThis.Response = class extends NativeResponse {
  constructor(body, init = {}) {
    if (init.status === 101) {
      super(null, { status: 200 });
      Object.defineProperty(this, "status", { value: 101 });
      this.webSocket = init.webSocket;
    } else super(body, init);
  }
};

const relay = new RelayDO(ctx, {});
await new Promise(r => setTimeout(r, 50)); // schema init

const req = (path, { method = "GET", body, cookie, headers = {} } = {}) =>
  relay.fetch(new Request(`https://relay.example${path}`, {
    method,
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "XMLHttpRequest",
      ...(cookie ? { Cookie: cookie } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  }));

// healthz + setup
let res = await req("/healthz");
assert.deepEqual(await res.json(), { status: "ok", needsSetup: true });
res = await req("/api/setup", { method: "POST", body: { username: "admin", password: "correct horse battery" } });
assert.equal(res.status, 200);
const adminCookie = res.headers.get("set-cookie").split(";")[0];
assert.match(adminCookie, /^sal_session=/);
res = await req("/api/setup", { method: "POST", body: { username: "evil", password: "correct horse battery" } });
assert.equal(res.status, 409, "second setup must 409");

// login wrong/right
res = await req("/api/auth/login", { method: "POST", body: { username: "admin", password: "wrong wrong wrong" } });
assert.equal(res.status, 401);
res = await req("/api/auth/login", { method: "POST", body: { username: "ghost", password: "wrong wrong wrong" } });
assert.equal(res.status, 401);
res = await req("/api/auth/me", { cookie: adminCookie });
assert.equal((await res.json()).username, "admin");

// pairing code + pair
res = await req("/api/pairing-codes", { method: "POST", cookie: adminCookie, body: { canView: true, canLock: true, canUnlock: true } });
const { code } = await res.json();
assert.match(code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
res = await req("/api/pair", { method: "POST", body: { code: "XXXX-XXXX", deviceName: "PC" } });
assert.equal(res.status, 401);
res = await req("/api/pair", { method: "POST", body: { code, deviceName: "Test PC", agentVersion: "0.1.0" } });
assert.equal(res.status, 200);
const pair = await res.json();
assert.equal(pair.transport, "websocket");
assert.match(pair.relayPublicKeyPem, /BEGIN PUBLIC KEY/);
res = await req("/api/pair", { method: "POST", body: { code, deviceName: "PC2" } });
assert.equal(res.status, 401, "code is one-time");

// device offline lock fails fast
res = await req(`/api/devices/${pair.deviceId}/lock`, { method: "POST", cookie: adminCookie, body: {} });
assert.equal((await res.json()).code, "offline");

// device websocket connect (bad cred then good)
res = await relay.fetch(new Request("https://relay.example/ws/device", {
  headers: { Upgrade: "websocket", "X-Device-Id": pair.deviceId, Authorization: "Bearer wrong" },
}));
assert.equal(res.status, 401);
res = await relay.fetch(new Request("https://relay.example/ws/device", {
  headers: { Upgrade: "websocket", "X-Device-Id": pair.deviceId, Authorization: `Bearer ${pair.deviceCredential}` },
}));
assert.equal(res.status, 101);
const deviceWs = sockets.find(s => s.tags.includes(`device:${pair.deviceId}`)).ws;

// status report
await relay.webSocketMessage(deviceWs, JSON.stringify({
  type: "status",
  status: { protectionActive: true, locked: true, pausedUntilUtc: null, unlockedUntilUtc: null, usbUnlocked: false, reportedAtUtc: new Date().toISOString() },
}));
res = await req("/api/devices", { cookie: adminCookie });
let devices = await res.json();
assert.equal(devices[0].online, true);
assert.equal(devices[0].status.locked, true);
assert.equal(devices[0].ownerUsername, "admin");

// lock command: capture envelope, verify signature, reply result
const lockPromise = req(`/api/devices/${pair.deviceId}/lock`, { method: "POST", cookie: adminCookie, body: {} });
await new Promise(r => setTimeout(r, 100));
const cmdMsg = JSON.parse(deviceWs.sent.at(-1));
assert.equal(cmdMsg.type, "command");
const env = cmdMsg.envelope;
assert.equal(env.type, "lock");
assert.ok(env.expiresAtUnix - env.issuedAtUnix <= 60);
// verify ECDSA signature against stored public JWK
const stored = JSON.parse(db.prepare("SELECT value FROM meta WHERE key='signing_key'").get().value);
const pub = await crypto.subtle.importKey("jwk", stored.publicJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
const sig = Uint8Array.from(atob(env.signature), c => c.charCodeAt(0));
assert.equal(sig.length, 64, "raw r||s P1363 signature");
const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, sig,
  new TextEncoder().encode(await canonicalEnvelope(env)));
assert.ok(ok, "envelope signature verifies");
await relay.webSocketMessage(deviceWs, JSON.stringify({
  type: "command_result",
  result: { commandId: env.id, success: true, code: "ok", message: "Locked.", lockoutSeconds: null,
            status: { protectionActive: true, locked: true, usbUnlocked: false, reportedAtUtc: new Date().toISOString() } },
}));
res = await lockPromise;
assert.equal((await res.json()).success, true);

// unlock carries password inside envelope only
const unlockPromise = req(`/api/devices/${pair.deviceId}/unlock`, { method: "POST", cookie: adminCookie, body: { password: "master123", minutes: 15 } });
await new Promise(r => setTimeout(r, 100));
const unlockEnv = JSON.parse(deviceWs.sent.at(-1)).envelope;
assert.equal(unlockEnv.password, "master123");
assert.equal(unlockEnv.minutes, 15);
await relay.webSocketMessage(deviceWs, JSON.stringify({
  type: "command_result",
  result: { commandId: unlockEnv.id, success: false, code: "invalid_password", message: "Invalid master password.", lockoutSeconds: null, status: null },
}));
assert.equal((await (await unlockPromise).json()).code, "invalid_password");
// password must not be in audit or anywhere in DB
const dump = JSON.stringify(db.prepare("SELECT * FROM audit").all());
assert.ok(!dump.includes("master123"), "password leaked into audit");

// user management + permissions
res = await req("/api/users", { method: "POST", cookie: adminCookie, body: { username: "kid", password: "kidpassword1", role: "User" } });
const kid = await res.json();
res = await req("/api/auth/login", { method: "POST", body: { username: "kid", password: "kidpassword1" } });
const kidCookie = res.headers.get("set-cookie").split(";")[0];
res = await req("/api/devices", { cookie: kidCookie });
assert.equal((await res.json()).length, 0, "unassigned user sees nothing");
res = await req(`/api/devices/${pair.deviceId}/assignment`, { method: "PUT", cookie: adminCookie, body: { userId: kid.id, canView: true, canLock: true, canUnlock: false } });
assert.equal(res.status, 200);
res = await req(`/api/devices/${pair.deviceId}/unlock`, { method: "POST", cookie: kidCookie, body: { password: "x", minutes: 5 } });
assert.equal(res.status, 403, "lock-only user cannot unlock");
// last-admin guards
res = await req("/api/users", { cookie: adminCookie });
const adminId = (await res.json()).find(u => u.username === "admin").id;
res = await req(`/api/users/${adminId}`, { method: "PUT", cookie: adminCookie, body: { disabled: true } });
assert.equal(res.status, 400);
res = await req(`/api/users/${adminId}`, { method: "DELETE", cookie: adminCookie, body: {} });
assert.equal(res.status, 400, "self-delete blocked");

// audit visibility
res = await req("/api/audit?limit=50", { cookie: kidCookie });
const kidAudit = await res.json();
assert.ok(kidAudit.every(e => e.actor === "kid"));

// events websocket
res = await relay.fetch(new Request("https://relay.example/api/events/ws", {
  headers: { Upgrade: "websocket", Cookie: adminCookie },
}));
assert.equal(res.status, 101);

// revoke: socket gets revoked + credential dead
res = await req(`/api/devices/${pair.deviceId}`, { method: "DELETE", cookie: adminCookie, body: {} });
assert.equal(res.status, 200);
assert.ok(deviceWs.sent.some(m => JSON.parse(m).type === "revoked"));
res = await relay.fetch(new Request("https://relay.example/ws/device", {
  headers: { Upgrade: "websocket", "X-Device-Id": pair.deviceId, Authorization: `Bearer ${pair.deviceCredential}` },
}));
assert.equal(res.status, 401, "revoked credential rejected");

console.log("ALL RELAY TESTS PASSED");
