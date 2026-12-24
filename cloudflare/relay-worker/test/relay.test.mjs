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
assert.equal(devices[0].status.localUnlockedUntilUtc, null,
  "older agents omit localUnlockedUntilUtc; it sanitizes to null");
assert.equal(devices[0].ownerUsername, "admin");

// local master-password unlock on the PC is reported truthfully
// (wait out the relay's 1 s changed-status write floor first)
await new Promise(r => setTimeout(r, 1100));
const localUntil = new Date(Date.now() + 5 * 60_000).toISOString();
await relay.webSocketMessage(deviceWs, JSON.stringify({
  type: "status",
  status: { protectionActive: true, locked: false, pausedUntilUtc: null, unlockedUntilUtc: null, localUnlockedUntilUtc: localUntil, usbUnlocked: false, reportedAtUtc: new Date().toISOString() },
}));
res = await req("/api/devices", { cookie: adminCookie });
devices = await res.json();
assert.equal(devices[0].status.locked, false);
assert.equal(devices[0].status.localUnlockedUntilUtc, localUntil);

// junk local-unlock timestamps are sanitized away, not stored
await new Promise(r => setTimeout(r, 1100));
await relay.webSocketMessage(deviceWs, JSON.stringify({
  type: "status",
  status: { protectionActive: true, locked: true, pausedUntilUtc: null, unlockedUntilUtc: null, localUnlockedUntilUtc: "not-a-date", usbUnlocked: false, reportedAtUtc: new Date().toISOString() },
}));
res = await req("/api/devices", { cookie: adminCookie });
devices = await res.json();
assert.equal(devices[0].status.locked, true);
assert.equal(devices[0].status.localUnlockedUntilUtc, null);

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


// ======================= expanded audit tests =======================

const sha256HexTest = async (text) => [...new Uint8Array(
  await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)))]
  .map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join("");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function connectDevice(deviceId, credential) {
  const r = await relay.fetch(new Request("https://relay.example/ws/device", {
    headers: { Upgrade: "websocket", "X-Device-Id": deviceId, Authorization: `Bearer ${credential}` },
  }));
  assert.equal(r.status, 101);
  return sockets.filter((s) => s.tags.includes(`device:${deviceId}`)).at(-1).ws;
}
async function makePairingCode(body) {
  const r = await req("/api/pairing-codes", { method: "POST", cookie: adminCookie, body });
  assert.equal(r.status, 200);
  return (await r.json()).code;
}
async function pairDevice(code, deviceName = "PC") {
  const r = await req("/api/pair", { method: "POST", body: { code, deviceName } });
  assert.equal(r.status, 200);
  return r.json();
}

// security headers + cache control on API
res = await req("/healthz");
assert.equal(res.headers.get("cache-control"), "no-store");
assert.match(res.headers.get("content-security-policy"), /object-src 'none'/);
assert.match(res.headers.get("permissions-policy"), /camera=\(\)/);
res = await relay.fetch(new Request("https://relay.example/healthz", { method: "HEAD" }));
assert.equal(res.status, 200, "HEAD /healthz");

// CSRF header + Origin checks
res = await relay.fetch(new Request("https://relay.example/api/devices/lock-all", {
  method: "POST", headers: { Cookie: adminCookie, "Content-Type": "application/json" }, body: "{}",
}));
assert.equal(res.status, 400, "missing CSRF header rejected");
res = await req("/api/devices/lock-all", {
  method: "POST", cookie: adminCookie, body: {},
  headers: { Origin: "https://evil.example" },
});
assert.equal(res.status, 400, "cross-origin mutation rejected");
res = await req("/api/devices/lock-all", {
  method: "POST", cookie: adminCookie, body: {},
  headers: { Origin: "https://relay.example" },
});
assert.equal(res.status, 200, "same-origin mutation accepted");

// malformed cookie -> 401, never 500
res = await req("/api/auth/me", { cookie: "sal_session=%E0%A4%A" });
assert.equal(res.status, 401);

// session expiry
res = await req("/api/auth/login", { method: "POST", body: { username: "kid", password: "kidpassword1" } });
const expiringCookie = res.headers.get("set-cookie").split(";")[0];
db.prepare("UPDATE sessions SET expires_at = ? WHERE token_hash = ?")
  .run(Date.now() - 1000, await sha256HexTest(expiringCookie.split("=")[1]));
res = await req("/api/auth/me", { cookie: expiringCookie });
assert.equal(res.status, 401, "expired session rejected");

// pairing: lock without view is normalized to view+lock; admin sees
// assignmentPermissions distinct from admin's own all-true perms
let code2 = await makePairingCode({ ownerUserId: kid.id, canView: false, canLock: true, canUnlock: false });
const pair2 = await pairDevice(code2, "Kid PC");
res = await req("/api/devices", { cookie: kidCookie });
devices = await res.json();
let kidDevice = devices.find((d) => d.id === pair2.deviceId);
assert.ok(kidDevice, "lock grant implies view so owner can see device");
assert.deepEqual(kidDevice.permissions, { canView: true, canLock: true, canUnlock: false });
res = await req("/api/devices", { cookie: adminCookie });
const adminView = (await res.json()).find((d) => d.id === pair2.deviceId);
assert.deepEqual(adminView.permissions, { canView: true, canLock: true, canUnlock: true });
assert.deepEqual(adminView.assignmentPermissions,
  { canView: true, canLock: true, canUnlock: false },
  "Manage form edits assignment perms, not admin perms");

// permission matrix: view-only user
res = await req("/api/users", { method: "POST", cookie: adminCookie, body: { username: "viewer", password: "viewerpass1", role: "User" } });
const viewer = await res.json();
res = await req("/api/auth/login", { method: "POST", body: { username: "viewer", password: "viewerpass1" } });
const viewerCookie = res.headers.get("set-cookie").split(";")[0];
res = await req(`/api/devices/${pair2.deviceId}/assignment`, { method: "PUT", cookie: adminCookie, body: { userId: viewer.id, canView: true, canLock: false, canUnlock: false } });
assert.equal(res.status, 200);
res = await req(`/api/devices/${pair2.deviceId}/lock`, { method: "POST", cookie: viewerCookie, body: {} });
assert.equal(res.status, 403, "view-only cannot lock");
res = await req(`/api/devices/${pair2.deviceId}/unlock`, { method: "POST", cookie: viewerCookie, body: { password: "x", minutes: 5 } });
assert.equal(res.status, 403, "view-only cannot unlock");
res = await req(`/api/devices/${pair2.deviceId}/status`, { method: "POST", cookie: viewerCookie, body: {} });
assert.equal((await res.json()).code, "offline", "view-only may check status (offline here)");
res = await req("/api/audit?limit=100", { cookie: adminCookie });
assert.ok((await res.json()).some((e) => e.actor === "viewer" && e.result === "denied"),
  "denied commands are audited");

// legacy row lock-without-view: invisible + not lockable + not in lock-all
db.prepare("UPDATE assignments SET can_view = 0, can_lock = 1 WHERE device_id = ?").run(pair2.deviceId);
res = await req("/api/devices", { cookie: viewerCookie });
assert.equal((await res.json()).length, 0);
res = await req(`/api/devices/${pair2.deviceId}/lock`, { method: "POST", cookie: viewerCookie, body: {} });
assert.equal(res.status, 404);
res = await req("/api/devices/lock-all", { method: "POST", cookie: viewerCookie, body: {} });
assert.equal((await res.json()).length, 0, "lock-all respects view invariant");
db.prepare("UPDATE assignments SET can_view = 1, can_lock = 1, can_unlock = 1 WHERE device_id = ?").run(pair2.deviceId);

// malformed assignment body must not unassign; string booleans rejected
res = await relay.fetch(new Request(`https://relay.example/api/devices/${pair2.deviceId}/assignment`, {
  method: "PUT",
  headers: { Cookie: adminCookie, "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
  body: "{not json",
}));
assert.equal(res.status, 400);
assert.ok(db.prepare("SELECT * FROM assignments WHERE device_id = ?").get(pair2.deviceId),
  "assignment survived malformed body");
res = await req(`/api/devices/${pair2.deviceId}/assignment`, { method: "PUT", cookie: adminCookie, body: { userId: viewer.id, canView: true, canLock: true, canUnlock: "false" } });
assert.equal(res.status, 400, "string boolean rejected, not truthy-granted");

// pairing expiry + owner deleted/disabled
const expiredCode = await makePairingCode({ canView: true, canLock: true });
db.prepare("UPDATE pairing_codes SET expires_at = ? WHERE code_hash = ?")
  .run(Date.now() - 1000, await sha256HexTest(expiredCode.replace("-", "")));
res = await req("/api/pair", { method: "POST", body: { code: expiredCode, deviceName: "Late PC" } });
assert.equal(res.status, 401, "expired pairing code rejected");
res = await req("/api/users", { method: "POST", cookie: adminCookie, body: { username: "tempuser", password: "temppassword1", role: "User" } });
const tempUser = await res.json();
const orphanCode = await makePairingCode({ ownerUserId: tempUser.id, canView: true, canLock: true });
res = await req(`/api/users/${tempUser.id}`, { method: "DELETE", cookie: adminCookie, body: {} });
assert.equal(res.status, 200);
res = await req("/api/pair", { method: "POST", body: { code: orphanCode, deviceName: "Orphan PC" } });
assert.equal(res.status, 401, "code for deleted owner cannot pair");
res = await req(`/api/users/${viewer.id}`, { method: "PUT", cookie: adminCookie, body: { disabled: true } });
assert.equal(res.status, 200);
res = await req("/api/pairing-codes", { method: "POST", cookie: adminCookie, body: { ownerUserId: viewer.id, canView: true } });
assert.equal(res.status, 400, "cannot pair for disabled user");
res = await req(`/api/devices/${pair2.deviceId}/assignment`, { method: "PUT", cookie: adminCookie, body: { userId: viewer.id, canView: true } });
assert.equal(res.status, 400, "cannot assign to disabled user");
res = await req(`/api/users/${viewer.id}`, { method: "PUT", cookie: adminCookie, body: { disabled: false } });
assert.equal(res.status, 200);

// pairing code typed lowercase with a space; device name sanitized
const messyCode = await makePairingCode({ canView: true, canLock: true, canUnlock: true });
res = await req("/api/pair", { method: "POST", body: {
  code: messyCode.toLowerCase().replace("-", " "),
  deviceName: "Evil\u202e <script>alert(1)</script>",
  agentVersion: "v".repeat(200),
} });
assert.equal(res.status, 200, "lowercase/space pairing code accepted");
const pair3 = await res.json();
res = await req("/api/devices", { cookie: adminCookie });
const evilDevice = (await res.json()).find((d) => d.id === pair3.deviceId);
assert.ok(!evilDevice.name.includes("\u202e"), "bidi override stripped from device name");
assert.ok(evilDevice.agentVersion.length <= 32, "agentVersion capped");

// invalid user updates
res = await req(`/api/users/${viewer.id}`, { method: "PUT", cookie: adminCookie, body: { role: "SuperAdmin" } });
assert.equal(res.status, 400);
res = await req(`/api/users/${viewer.id}`, { method: "PUT", cookie: adminCookie, body: {} });
assert.equal(res.status, 400, "empty update rejected, not fake-ok");
res = await req("/api/users", { method: "POST", cookie: adminCookie, body: { username: "badrole", password: "badrolepass1", role: "root" } });
assert.equal(res.status, 400);

// oversized / non-object pair body -> 401, not 500
res = await relay.fetch(new Request("https://relay.example/api/pair", {
  method: "POST", headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ code: 12345, deviceName: "x".repeat(70000) }),
}));
assert.equal(res.status, 401);

// connect both devices; status sanitization
const ws2 = await connectDevice(pair2.deviceId, pair2.deviceCredential);
const ws3 = await connectDevice(pair3.deviceId, pair3.deviceCredential);
await relay.webSocketMessage(ws2, JSON.stringify({
  type: "status",
  status: {
    protectionActive: "yes", locked: true, pausedUntilUtc: "not-a-date",
    unlockedUntilUtc: null, usbUnlocked: false,
    evil: "<script>alert(1)</script>", reportedAtUtc: "1970-01-01T00:00:00Z",
  },
}));
res = await req("/api/devices", { cookie: adminCookie });
const sanitized = (await res.json()).find((d) => d.id === pair2.deviceId).status;
assert.deepEqual(Object.keys(sanitized).sort(),
  ["localUnlockedUntilUtc", "locked", "pausedUntilUtc", "protectionActive", "reportedAtUtc", "unlockedUntilUtc", "usbUnlocked"]);
assert.equal(sanitized.protectionActive, false, "non-boolean status coerced");
assert.equal(sanitized.pausedUntilUtc, null, "invalid date dropped");

// unlock duration validation
for (const minutes of [0, 999, 1.5, "15"]) {
  res = await req(`/api/devices/${pair2.deviceId}/unlock`, {
    method: "POST", cookie: adminCookie, body: { password: "master", minutes },
  });
  assert.equal(res.status, 400, `minutes=${minutes} rejected`);
}

// envelope: tampering breaks signature; nonce unique; 60 s expiry
const unlockP = req(`/api/devices/${pair2.deviceId}/unlock`, {
  method: "POST", cookie: adminCookie, body: { password: "master123", minutes: 30 },
});
await sleep(100);
const unlockEnv2 = JSON.parse(ws2.sent.at(-1)).envelope;
assert.equal(unlockEnv2.expiresAtUnix - unlockEnv2.issuedAtUnix, 60);
for (const tamper of [
  { ...unlockEnv2, minutes: 240 },
  { ...unlockEnv2, type: "lock" },
  { ...unlockEnv2, password: "other" },
  { ...unlockEnv2, expiresAtUnix: unlockEnv2.expiresAtUnix + 3600 },
  { ...unlockEnv2, deviceId: pair3.deviceId },
]) {
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, pub, sig,
    new TextEncoder().encode(await canonicalEnvelope(tamper)));
  // sig belongs to the earlier lock envelope; verify with this envelope's own sig:
  const ownSig = Uint8Array.from(atob(unlockEnv2.signature), (c) => c.charCodeAt(0));
  const tamperValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, pub, ownSig,
    new TextEncoder().encode(await canonicalEnvelope(tamper)));
  assert.equal(tamperValid, false, "tampered envelope must not verify");
  assert.equal(valid, false);
}
await relay.webSocketMessage(ws2, JSON.stringify({
  type: "command_result",
  result: { commandId: unlockEnv2.id, success: true, code: "ok", message: "Unlocked.", lockoutSeconds: null, status: null },
}));
assert.equal((await (await unlockP).json()).success, true);

// cross-device command_result cannot resolve another device's command
const lockP = req(`/api/devices/${pair2.deviceId}/lock`, { method: "POST", cookie: adminCookie, body: {} });
await sleep(100);
const lockEnv2 = JSON.parse(ws2.sent.at(-1)).envelope;
assert.notEqual(lockEnv2.nonce, unlockEnv2.nonce, "nonces are unique per command");
let lockResolved = false;
lockP.then(() => { lockResolved = true; });
await relay.webSocketMessage(ws3, JSON.stringify({
  type: "command_result",
  result: { commandId: lockEnv2.id, success: true, code: "ok", message: "fake", lockoutSeconds: null, status: null },
}));
await sleep(100);
assert.equal(lockResolved, false, "other device cannot fake a result");
await relay.webSocketMessage(ws2, JSON.stringify({
  type: "command_result",
  result: { commandId: lockEnv2.id, success: true, code: "ok", message: "Locked.", lockoutSeconds: null, status: null },
}));
assert.equal((await (await lockP).json()).message, "Locked.");

// lock-all dispatches in parallel: both envelopes out before any reply
const before2 = ws2.sent.length, before3 = ws3.sent.length;
const lockAllP = req("/api/devices/lock-all", { method: "POST", cookie: adminCookie, body: {} });
await sleep(150);
assert.ok(ws2.sent.length > before2 && ws3.sent.length > before3,
  "lock-all sent to all devices without waiting for first reply");
for (const ws of [ws2, ws3]) {
  const envN = JSON.parse(ws.sent.at(-1)).envelope;
  await relay.webSocketMessage(ws, JSON.stringify({
    type: "command_result",
    result: { commandId: envN.id, success: true, code: "ok", message: "Locked.", lockoutSeconds: null, status: null },
  }));
}
res = await lockAllP;
const lockAllResults = await res.json();
assert.ok(lockAllResults.length >= 2 && lockAllResults.every((r) => r.result.success));

// events socket dies with logout and with disable
async function connectEvents(cookie) {
  const r = await relay.fetch(new Request("https://relay.example/api/events/ws", {
    headers: { Upgrade: "websocket", Cookie: cookie },
  }));
  assert.equal(r.status, 101);
  return sockets.filter((s) => s.tags.includes("events")).at(-1).ws;
}
res = await req("/api/auth/login", { method: "POST", body: { username: "kid", password: "kidpassword1" } });
const kidCookie2 = res.headers.get("set-cookie").split(";")[0];
let eventsWs = await connectEvents(kidCookie2);
res = await req("/api/auth/logout", { method: "POST", cookie: kidCookie2, body: {} });
assert.equal(res.status, 200);
assert.equal(eventsWs.closed?.code, 4001, "logout closes event socket");
res = await req("/api/audit?limit=100", { cookie: adminCookie });
assert.ok((await res.json()).some((e) => e.actor === "kid" && e.action === "logout"));
res = await req("/api/auth/login", { method: "POST", body: { username: "kid", password: "kidpassword1" } });
const kidCookie3 = res.headers.get("set-cookie").split(";")[0];
eventsWs = await connectEvents(kidCookie3);
res = await req(`/api/users/${kid.id}`, { method: "PUT", cookie: adminCookie, body: { disabled: true } });
assert.equal(res.status, 200);
assert.equal(eventsWs.closed?.code, 4001, "disable closes event socket");
res = await req("/api/auth/me", { cookie: kidCookie3 });
assert.equal(res.status, 401, "disable kills sessions");
res = await req(`/api/users/${kid.id}`, { method: "PUT", cookie: adminCookie, body: { disabled: false } });
assert.equal(res.status, 200);

// ---- isolated instances: setup token, login rate limit, success not counted
function makeRelay(env = {}) {
  const db2 = new DatabaseSync(":memory:");
  const sockets2 = [];
  const ctx2 = {
    storage: { sql: { exec(query, ...bindings) {
      const stmts = query.split(";").map((x) => x.trim()).filter(Boolean);
      let rows = [];
      for (const stmtText of stmts) {
        const stmt = db2.prepare(stmtText);
        if (/^\s*(SELECT|WITH)/i.test(stmtText)) rows = stmt.all(...bindings);
        else stmt.run(...bindings);
      }
      return { toArray: () => rows };
    } } },
    acceptWebSocket(ws, tags) { sockets2.push({ ws, tags }); },
    getWebSockets(tag) {
      return sockets2.filter((x) => !tag || x.tags.includes(tag))
        .filter((x) => !x.ws.closed).map((x) => x.ws);
    },
    setWebSocketAutoResponse() {},
    async blockConcurrencyWhile(fn) { await fn(); },
  };
  const relay2 = new RelayDO(ctx2, env);
  const req2 = (path, { method = "GET", body, cookie, headers = {} } = {}) =>
    relay2.fetch(new Request(`https://relay.example${path}`, {
      method,
      headers: {
        "Content-Type": "application/json",
        "X-Requested-With": "XMLHttpRequest",
        ...(cookie ? { Cookie: cookie } : {}),
        ...headers,
      },
      body: body ? JSON.stringify(body) : undefined,
    }));
  return { relay2, req2 };
}

{
  const { req2 } = makeRelay({ SETUP_TOKEN: "s3cret-setup-token" });
  await sleep(20);
  let r = await req2("/api/setup/status");
  assert.deepEqual(await r.json(), { needsSetup: true, setupTokenRequired: true });
  r = await req2("/api/setup", { method: "POST", body: { username: "admin", password: "correct horse battery" } });
  assert.equal(r.status, 401, "setup without token rejected");
  r = await req2("/api/setup", { method: "POST", body: { username: "admin", password: "correct horse battery", setupToken: "wrong" } });
  assert.equal(r.status, 401, "setup with wrong token rejected");
  r = await req2("/api/setup", { method: "POST", body: { username: "admin", password: "correct horse battery", setupToken: "s3cret-setup-token" } });
  assert.equal(r.status, 200, "setup with token accepted");
}
{
  const { req2 } = makeRelay();
  await sleep(20);
  let r = await req2("/api/setup", { method: "POST", body: { username: "admin", password: "correct horse battery" } });
  assert.equal(r.status, 200);
  // successful logins do not consume the failure budget
  for (let i = 0; i < 12; i++) {
    r = await req2("/api/auth/login", { method: "POST", body: { username: "admin", password: "correct horse battery" } });
    assert.equal(r.status, 200, `successful login ${i + 1} not rate-limited`);
  }
  for (let i = 0; i < 10; i++) {
    r = await req2("/api/auth/login", { method: "POST", body: { username: "admin", password: "wrong wrong wrong" } });
    assert.equal(r.status, 401);
  }
  r = await req2("/api/auth/login", { method: "POST", body: { username: "admin", password: "correct horse battery" } });
  assert.equal(r.status, 429, "11th attempt after 10 failures is rate-limited");
  assert.ok(Number(r.headers.get("retry-after")) > 0, "Retry-After present");
}


// ---- remote pause: permission, signed envelope, audit, offline ----
// lock-only user cannot pause (pause needs canUnlock, like unlock)
res = await req("/api/users", { method: "POST", cookie: adminCookie, body: { username: "lockonly", password: "lockonlypass1", role: "User" } });
const lockOnly = await res.json();
res = await req("/api/auth/login", { method: "POST", body: { username: "lockonly", password: "lockonlypass1" } });
const lockOnlyCookie = res.headers.get("set-cookie").split(";")[0];
res = await req(`/api/devices/${pair3.deviceId}/assignment`, { method: "PUT", cookie: adminCookie, body: { userId: lockOnly.id, canView: true, canLock: true, canUnlock: false } });
assert.equal(res.status, 200);
res = await req(`/api/devices/${pair3.deviceId}/pause`, { method: "POST", cookie: lockOnlyCookie, body: { password: "master123", minutes: 15 } });
assert.equal(res.status, 403, "lock-only user cannot pause");
res = await req("/api/audit?limit=100", { cookie: adminCookie });
assert.ok((await res.json()).some((e) =>
  e.actor === "lockonly" && e.action === "remote_pause" && e.result === "denied"),
  "denied pause is audited");
// pause duration validation mirrors unlock
for (const minutes of [0, 241, 1.5, "15"]) {
  res = await req(`/api/devices/${pair2.deviceId}/pause`, {
    method: "POST", cookie: adminCookie, body: { password: "master", minutes },
  });
  assert.equal(res.status, 400, `pause minutes=${minutes} rejected`);
}
res = await req(`/api/devices/${pair2.deviceId}/pause`, {
  method: "POST", cookie: adminCookie, body: { minutes: 15 },
});
assert.equal(res.status, 400, "pause without password rejected");
// signed pause envelope carries type/minutes/password; audit does not
const pauseP = req(`/api/devices/${pair2.deviceId}/pause`, {
  method: "POST", cookie: adminCookie, body: { password: "pause-master-9", minutes: 30 },
});
await sleep(100);
const pauseEnv = JSON.parse(ws2.sent.at(-1)).envelope;
assert.equal(pauseEnv.type, "pause");
assert.equal(pauseEnv.minutes, 30);
assert.equal(pauseEnv.password, "pause-master-9");
assert.equal(pauseEnv.expiresAtUnix - pauseEnv.issuedAtUnix, 60);
const pauseSig = Uint8Array.from(atob(pauseEnv.signature), (c) => c.charCodeAt(0));
assert.ok(await crypto.subtle.verify(
  { name: "ECDSA", hash: "SHA-256" }, pub, pauseSig,
  new TextEncoder().encode(await canonicalEnvelope(pauseEnv))),
  "pause envelope signature verifies");
assert.equal(await crypto.subtle.verify(
  { name: "ECDSA", hash: "SHA-256" }, pub, pauseSig,
  new TextEncoder().encode(await canonicalEnvelope({ ...pauseEnv, type: "unlock" }))),
  false, "pause envelope cannot be replayed as unlock");
await relay.webSocketMessage(ws2, JSON.stringify({
  type: "command_result",
  result: { commandId: pauseEnv.id, success: true, code: "ok", message: "Paused for 30 minutes.", lockoutSeconds: null,
            status: { protectionActive: true, locked: false, pausedUntilUtc: new Date(Date.now() + 30 * 60000).toISOString(), unlockedUntilUtc: null, usbUnlocked: false, reportedAtUtc: new Date().toISOString() } },
}));
res = await pauseP;
assert.equal((await res.json()).success, true);
res = await req("/api/audit?limit=100", { cookie: adminCookie });
const pauseAudit = (await res.json()).find((e) =>
  e.action === "remote_pause" && e.result === "ok");
assert.ok(pauseAudit, "remote_pause audited");
assert.equal(pauseAudit.detail, "minutes=30");
assert.ok(!JSON.stringify(db.prepare("SELECT * FROM audit").all())
  .includes("pause-master-9"), "pause password leaked into audit");
// offline pause fails fast, never queued
const offlineCode = await makePairingCode({ canView: true, canLock: true, canUnlock: true });
const offlinePair = await pairDevice(offlineCode, "Offline PC");
res = await req(`/api/devices/${offlinePair.deviceId}/pause`, {
  method: "POST", cookie: adminCookie, body: { password: "master123", minutes: 15 },
});
assert.equal((await res.json()).code, "offline", "offline pause fails fast");
res = await req("/api/audit?limit=100", { cookie: adminCookie });
assert.ok((await res.json()).some((e) =>
  e.action === "remote_pause" && e.result === "offline"),
  "offline pause is audited");

// ---- self-service password change ----
res = await req("/api/auth/login", { method: "POST", body: { username: "viewer", password: "viewerpass1" } });
const viewerSessionA = res.headers.get("set-cookie").split(";")[0];
res = await req("/api/auth/login", { method: "POST", body: { username: "viewer", password: "viewerpass1" } });
const viewerSessionB = res.headers.get("set-cookie").split(";")[0];
res = await req("/api/me/password", { method: "POST", body: { currentPassword: "viewerpass1", newPassword: "viewernewpass1" } });
assert.equal(res.status, 401, "password change requires sign-in");
res = await req("/api/me/password", { method: "POST", cookie: viewerSessionA, body: { currentPassword: "wrong wrong wrong", newPassword: "viewernewpass1" } });
assert.equal(res.status, 401, "wrong current password rejected");
res = await req("/api/me/password", { method: "POST", cookie: viewerSessionA, body: { currentPassword: "viewerpass1", newPassword: "short" } });
assert.equal(res.status, 400, "short new password rejected (min 10, like user creation)");
res = await req("/api/me/password", { method: "POST", cookie: viewerSessionA, body: { currentPassword: "viewerpass1", newPassword: "viewernewpass1" } });
assert.equal(res.status, 200, "password change succeeds");
assert.deepEqual(await res.json(), { ok: true });
res = await req("/api/auth/me", { cookie: viewerSessionA });
assert.equal(res.status, 200, "current session survives password change");
res = await req("/api/auth/me", { cookie: viewerSessionB });
assert.equal(res.status, 401, "other sessions invalidated by password change");
res = await req("/api/auth/login", { method: "POST", body: { username: "viewer", password: "viewerpass1" } });
assert.equal(res.status, 401, "old password no longer works");
res = await req("/api/auth/login", { method: "POST", body: { username: "viewer", password: "viewernewpass1" } });
assert.equal(res.status, 200, "new password works");
res = await req("/api/audit?limit=100", { cookie: adminCookie });
const pwAudit = (await res.json()).filter((e) => e.action === "password_changed");
assert.ok(pwAudit.some((e) => e.actor === "viewer" && e.result === "ok"),
  "password change audited");
assert.ok(pwAudit.some((e) => e.actor === "viewer" && e.result === "failed"),
  "failed password change audited");
assert.ok(!JSON.stringify(db.prepare("SELECT * FROM audit").all())
  .includes("viewernewpass1"), "new password leaked into audit");

// legacy stored status is sanitized on read
db.prepare("UPDATE devices SET last_status = ? WHERE id = ?").run(
  JSON.stringify({ protectionActive: true, locked: true, evil: "<script>x</script>",
    pausedUntilUtc: "junk", reportedAtUtc: "2026-01-01T00:00:00Z" }), pair2.deviceId);
res = await req("/api/devices", { cookie: adminCookie });
const legacyStatus = (await res.json()).find((d) => d.id === pair2.deviceId).status;
assert.ok(!("evil" in legacyStatus));
assert.equal(legacyStatus.pausedUntilUtc, null);

// crypto helpers edge cases
const { normalizePairingCode, newPairingCode, verifyPassword, timingSafeEqual } =
  await import("../src/crypto.js");
assert.equal(normalizePairingCode(12345), "");
assert.equal(normalizePairingCode(null), "");
assert.equal(normalizePairingCode(" abcd - efgh "), "ABCDEFGH");
for (let i = 0; i < 200; i++) {
  assert.match(newPairingCode(), /^[A-HJ-KM-NP-Z2-9]{4}-[A-HJ-KM-NP-Z2-9]{4}$/);
}
assert.equal(await verifyPassword("x", "garbage"), false);
assert.equal(await verifyPassword(null, "garbage"), false);
assert.equal(timingSafeEqual("abc", "abc"), true);
assert.equal(timingSafeEqual("abc", "abd"), false);
assert.equal(timingSafeEqual(null, "abc"), false);

// ---- owner recovery: reset-admin + wipe, secret-gated ----
{
  // disabled without RECOVERY_TOKEN (404, like unknown route)
  const { req2 } = makeRelay();
  await sleep(20);
  let r = await req2("/api/setup", { method: "POST", body: { username: "admin", password: "correct horse battery" } });
  assert.equal(r.status, 200);
  r = await req2("/api/recovery/reset-admin", { method: "POST", body: { token: "whatever-token-123", newPassword: "newpassword123" } });
  assert.equal(r.status, 404, "recovery disabled without secret");
  r = await req2("/api/recovery/wipe", { method: "POST", body: { token: "whatever-token-123", confirm: "WIPE" } });
  assert.equal(r.status, 404, "wipe disabled without secret");
}
{
  const { req2 } = makeRelay({ RECOVERY_TOKEN: "owner-recovery-secret-42" });
  await sleep(20);
  let r = await req2("/api/setup", { method: "POST", body: { username: "biplopbipu", password: "forgotten-password" } });
  assert.equal(r.status, 200);
  const cookie = r.headers.get("set-cookie").split(";")[0];
  // pair a device so we can prove reset preserves it
  r = await req2("/api/pairing-codes", { method: "POST", cookie, body: { canView: true, canLock: true, canUnlock: true } });
  const { code } = await r.json();
  r = await req2("/api/pair", { method: "POST", body: { code, deviceName: "HAMDI2024" } });
  assert.equal(r.status, 200);
  // wrong token rejected, password unchanged
  r = await req2("/api/recovery/reset-admin", { method: "POST", body: { token: "wrong-token-wrong-token", newPassword: "newpassword123" } });
  assert.equal(r.status, 401, "wrong recovery token rejected");
  r = await req2("/api/auth/login", { method: "POST", body: { username: "biplopbipu", password: "newpassword123" } });
  assert.equal(r.status, 401, "password unchanged after wrong token");
  // correct token resets; old session invalidated; device preserved
  r = await req2("/api/recovery/reset-admin", { method: "POST", body: { token: "owner-recovery-secret-42", newPassword: "newpassword123" } });
  assert.equal(r.status, 200, "recovery reset accepted");
  assert.equal((await r.json()).username, "biplopbipu");
  r = await req2("/api/auth/me", { cookie });
  assert.equal(r.status, 401, "admin sessions invalidated by reset");
  r = await req2("/api/auth/login", { method: "POST", body: { username: "biplopbipu", password: "forgotten-password" } });
  assert.equal(r.status, 401, "old password fails after reset");
  r = await req2("/api/auth/login", { method: "POST", body: { username: "biplopbipu", password: "newpassword123" } });
  assert.equal(r.status, 200, "new password works after reset");
  const cookie2 = r.headers.get("set-cookie").split(";")[0];
  r = await req2("/api/devices", { cookie: cookie2 });
  const devices = await r.json();
  assert.equal(devices.length, 1, "device preserved across password reset");
  assert.equal(devices[0].name, "HAMDI2024");
  r = await req2("/api/audit?limit=100", { cookie: cookie2 });
  assert.ok((await r.json()).some((e) =>
    e.action === "admin_password_reset" && e.result === "ok"),
    "recovery reset audited");
  // wipe requires confirm, then everything goes back to setup
  r = await req2("/api/recovery/wipe", { method: "POST", body: { token: "owner-recovery-secret-42" } });
  assert.equal(r.status, 400, "wipe without confirm rejected");
  r = await req2("/api/recovery/wipe", { method: "POST", body: { token: "owner-recovery-secret-42", confirm: "WIPE" } });
  assert.equal(r.status, 200, "wipe accepted");
  assert.deepEqual(await r.json(), { ok: true, needsSetup: true });
  r = await req2("/healthz");
  assert.deepEqual(await r.json(), { status: "ok", needsSetup: true },
    "needsSetup after wipe");
  r = await req2("/api/auth/login", { method: "POST", body: { username: "biplopbipu", password: "newpassword123" } });
  assert.equal(r.status, 401, "old admin gone after wipe");
  r = await req2("/api/setup", { method: "POST", body: { username: "freshadmin", password: "freshpassword1" } });
  assert.equal(r.status, 200, "fresh setup works after wipe");
  const cookie3 = r.headers.get("set-cookie").split(";")[0];
  r = await req2("/api/devices", { cookie: cookie3 });
  assert.deepEqual(await r.json(), [], "devices wiped");
}

console.log("ALL RELAY TESTS PASSED");
