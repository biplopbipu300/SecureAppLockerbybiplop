# AppLock by Biplop Cloudflare relay — completely free, no card

The AppLock by Biplop relay (formerly SecureAppLocker) has two
interchangeable implementations with the same API,
same PWA, and same command security:

| | ASP.NET relay | Cloudflare relay |
|---|---|---|
| Code | `SecureAppLocker.Relay` (Docker) | `cloudflare/relay-worker` (Worker + Durable Object) |
| Hosting | VPS / Fly / Railway / home server | Cloudflare Workers **Free plan** |
| Cost / card | ~$2–7/mo, or free VM tiers that ask for a card | **$0, no card** |
| Device transport | SignalR (`/hubs/device`) | Raw WebSocket (`/ws/device`) |
| PWA live updates | SSE (`/api/events`) | WebSocket (`/api/events/ws`) |
| Storage | JSON file in a data directory | Durable Object SQLite |
| Account password hashing | PBKDF2 600k iterations | PBKDF2 100k (Workers runtime ceiling) |

Pick Cloudflare if you want zero cost and zero server maintenance.
Pick the ASP.NET relay if you want to self-host everything.

## Architecture

```
Phone/browser ──HTTPS──┐
                       ├─ Cloudflare Worker ── Static Assets (PWA shell,
Windows PC ────WSS─────┘        │               shared wwwroot, no Worker
  RemoteAgent                   │               invocation, no quota cost)
                                ▼
                        Durable Object "relay" (single instance)
                        ├─ SQLite: users, sessions, devices,
                        │   assignments, pairing_codes, audit, meta
                        ├─ Device WebSockets (Hibernation API)
                        └─ PWA event WebSockets (Hibernation API)
```

- **One Durable Object** (`idFromName("relay")`) owns all state, the
  same single-instance consistency model as the ASP.NET relay's
  JSON-file-plus-lock. It is created near the first request's
  location and stays there; at family/team scale the extra latency
  for far-away devices is irrelevant next to a 20 s command timeout.
- **Plain JavaScript, zero dependencies** (`src/index.js`,
  `src/relay.js`, `src/crypto.js`). Wrangler bundles it as-is;
  `node --check` and a zero-dependency test
  (`cloudflare/relay-worker/test/relay.test.mjs`, mock DO +
  `node:sqlite`) validate it without any install.
- **PWA assets** are served by Workers Static Assets straight from
  `SecureAppLocker.Relay/wwwroot` — one source of truth for both
  relays. Asset hits don't invoke the Worker. `wwwroot/_headers`
  carries the CSP/security headers for the shell (the ASP.NET relay
  sets the same headers in code). The service worker caches only
  the shell; `/api/`, `/ws/`, `/hubs/` are always network-only.

## Deploy (no card, ~5 minutes)

You need: a free Cloudflare account and Node.js ≥ 22 on your PC
(or use the Git integration and skip Node entirely).

1. **Create the account** at <https://dash.cloudflare.com/sign-up>
   (email + password; the Workers Free plan asks for no card).
   Verify your email.
2. **Pick a workers.dev subdomain** when prompted (or later under
   Workers & Pages → your account subdomain). Your relay will live
   at `https://<worker-name>.<your-subdomain>.workers.dev`
   (the production deployment is
   `https://applockbybiplop.biplopbipu300.workers.dev`, worker name
   `applockbybiplop` in `wrangler.toml`).
3. **Deploy — option A, Wrangler CLI:**
   ```bash
   cd cloudflare/relay-worker
   npm install          # installs wrangler (dev dependency)
   npx wrangler login   # opens the browser to authorize
   npm run deploy       # = wrangler deploy
   ```
   Wrangler creates the Worker, uploads the PWA assets, and applies
   the Durable Object SQLite migration from `wrangler.toml`.
4. **Deploy — option B, Git integration (no Node):** in the
   dashboard, Workers & Pages → Create → Workers → *Import a
   repository*, select this repo, set the root directory to
   `cloudflare/relay-worker`, build command empty, deploy command
   `npx wrangler deploy`. Every push then redeploys. (The repo is
   private; Cloudflare's GitHub app needs access to it.)
5. **First run:** open your `*.workers.dev` URL. The PWA shows
   "Create admin account" exactly once — you are the admin. Do this
   **before sharing the URL with anyone**: whoever completes setup
   first becomes admin and setup then locks permanently. Protect the
   Cloudflare account with a strong password + 2FA (it holds the
   relay database and signing key). Then
   Pair device → generate a code → on the PC, Manager → Protection
   → Remote Access → relay address = your workers.dev URL, enter
   the code → Pair this PC. The agent detects the `*.workers.dev`
   host (and the pairing response's `transport: "websocket"`) and
   connects over raw WebSocket automatically.
6. **Custom domain (optional):** if the domain's DNS is on
   Cloudflare, uncomment the `routes` line in `wrangler.toml` (or
   add it in the dashboard under the Worker's Settings → Domains &
   Routes). Pairing still works: the pairing response tells the
   agent to use the WebSocket transport regardless of hostname.
   Already-paired PCs keep using the old address until re-paired,
   so pick the final hostname before pairing devices you care about.

Local development without an account: `npm run dev`
(`wrangler dev`, local DO/SQLite emulation at
`http://localhost:8787`), and `npm test` for the logic test.
Note: local workerd does **not** enforce the PBKDF2 100k ceiling —
the code stays at/under it regardless.

## Wire protocol (agent ↔ relay)

Pairing is identical to the ASP.NET relay: `POST /api/pair`
`{code, deviceName, agentVersion}` →
`{deviceId, deviceCredential, relayPublicKeyPem, transport}`.
This relay returns `transport: "websocket"`; the ASP.NET relay
returns `"signalr"`. The agent stores it in the enrollment file
(`"transport"` in `remote-agent.json`); an explicit value wins,
otherwise `*.workers.dev` implies websocket and anything else
implies SignalR (back-compat for existing pairings).

Device connection: `GET /ws/device` WebSocket upgrade
(`https`→`wss`, `http`→`ws` for local dev) with headers

```
Authorization: Bearer <deviceCredential>
X-Device-Id: <deviceId>
```

(The agent is a native client and can set headers; browsers cannot,
which is why the PWA event socket below uses the session cookie
instead. `X-Device-Credential` is also accepted for parity with the
SignalR hub.) Unknown/revoked device or bad credential → `401`,
no detail. One live socket per device; a reconnect replaces the
old socket (close code 4000).

Messages are single JSON text frames, camelCase, ≤ 64 KB:

| Direction | Message |
|---|---|
| relay → agent | `{"type":"command","envelope":{…CommandEnvelope…}}` |
| relay → agent | `{"type":"revoked"}` (then the relay closes the socket) |
| relay → agent | `{"type":"pong"}` |
| agent → relay | `{"type":"command_result","result":{…CommandResult…}}` |
| agent → relay | `{"type":"status","status":{…DeviceStatus…}}` |
| agent → relay | `{"type":"ping"}` — exactly this string, every 30 s |

The ping is answered by a Durable Object **auto-response**, so an
idle PC never wakes the DO. Status is event-driven: the agent
polls the local service every 3 s (a named pipe on the PC, free)
and reports only when the meaningful state changed -- including
a local master-password unlock (`localUnlockedUntilUtc`, per-app
unlocks included), so the web app flips from Locked to "Unlocked
on PC" within seconds -- plus one confirm re-send and a 60 s
heartbeat. The relay throttles unchanged-status writes to once
a minute per device and floors changed writes at 1/s/device.
Commands fail fast when the device socket is absent (`offline`),
time out after 20 s, and are never queued — identical semantics
to the ASP.NET relay. Envelope verification (pinned ECDSA key,
≤ 60 s expiry, single-use nonce) happens in the agent, unchanged.

PWA live updates: `GET /api/events/ws` WebSocket upgrade,
authenticated by the `sal_session` cookie (same-origin browser
socket). Server sends `{"type":"ready"}` then `{"type":"devices"}`
on changes; the PWA refetches `/api/devices`. The PWA tries this
first and falls back to SSE `/api/events` (ASP.NET relay only;
this relay returns 404 there, by design — a held-open SSE stream
would pin the DO awake and burn free-plan duration) and to 20 s
polling. That is the only PWA-visible divergence; every other
`/api/*` route, shape, status code, and error message matches the
ASP.NET relay.

## Security properties

Same as the ASP.NET relay unless noted:

- First-run admin setup exactly once (409 afterwards); no public
  sign-up; admins create users, assign devices, set per-user
  view/lock/unlock permissions; last-admin and self-delete guards;
  password reset/disable kills sessions.
- Sessions: random token, SHA-256 hash at rest, `HttpOnly;
  SameSite=Strict; Secure` cookie, 7 days. Mutations require the
  `X-Requested-With: XMLHttpRequest` CSRF header. Login and pairing
  are rate-limited (10 / 5 min / IP, in DO memory — windows reset
  if the DO is evicted, which only weakens throttling briefly).
  Login runs a dummy PBKDF2 verify for unknown usernames.
- Account passwords: PBKDF2-HMAC-SHA256, 16-byte salt, same stored
  format as the ASP.NET relay — **but 100,000 iterations**, the
  hard ceiling of the Workers WebCrypto runtime (ASP.NET uses
  600,000). A hash above 100k can never verify on Workers, so
  accounts cannot be imported from the ASP.NET relay; create them
  fresh here. If a free-plan deployment ever hits CPU limits
  (error 1102) on login, lower `PBKDF2_ITERATIONS` in
  `src/crypto.js` — the count is stored per-hash, so existing
  hashes keep verifying.
- Pairing codes: one-time, 10-minute expiry, SHA-256 hash at rest,
  owner + permissions baked in at creation.
- Device credentials: shown once at pairing, SHA-256 hash at rest,
  DPAPI-protected on the PC. Revocation wipes the credential,
  pushes `revoked`, and closes the socket immediately.
- Commands: ECDSA P-256 signed envelopes, canonical form
  byte-identical to `SecureAppLocker.Protocol.CommandSigning`
  (including the uppercase-hex SHA-256 of the password, never the
  password itself in the signed string). WebCrypto signatures are
  raw `r||s` (IEEE P1363), which .NET verifies natively, so the
  agent's existing verification path is reused untouched.
- Unlock password transits only inside the envelope over TLS,
  is never persisted or logged by the relay, and is verified only
  by the Windows service with its failed-attempt lockout. A
  compromised relay still cannot unlock a PC by itself (it does
  not know the master password); payload encryption to a
  per-device key remains future hardening for both relays.
- Signing key: generated once, stored as JWK in the DO's SQLite
  `meta` table; the public key (SPKI PEM) is delivered at pairing
  and pinned by the agent. There is no export endpoint by design —
  anyone with Cloudflare account access already controls the
  relay. **Backup story:** the DO storage *is* the database
  (users, devices, audit, signing key). Cloudflare does not offer
  a one-click export of DO SQLite on the free plan; losing the
  Worker/DO (account loss, deleting the Worker) means recreating
  the admin, users, and re-pairing every PC. Treat the Cloudflare
  account login as the keys to the relay: strong password + 2FA.
  Audit entries are capped at 5,000.

## Free-plan quota math

Workers Free limits that matter (daily, reset 00:00 UTC):
100,000 Worker requests, 10 ms CPU/request, Durable Objects:
100,000 requests (incoming WebSocket messages count 20:1),
13,000 GB-s duration, 5M SQLite rows read, 100k rows written,
5 GB stored.

Rough per-device-per-day estimate, PC on 24 h:

| Traffic | Count | Billed as |
|---|---|---|
| Ping every 30 s (auto-response, DO stays asleep) | 2,880 msgs | ~144 DO requests, ~0 duration |
| Status heartbeat every 60 s + on change (throttled writes) | ~1,440 msgs | ~72 DO requests, ≤1,440 rows written |
| PWA open 1 h (20 s polling + actions) | ~200 HTTP | ~200 Worker + DO requests |
| Lock/unlock commands | ~20 | ~20 requests, ~40 audit rows |
| Static PWA shell | cached by service worker | 0 Worker invocations |

Total per device ≈ **< 500 billed requests/day** against 100,000 —
dozens of devices fit comfortably. The binding constraints at
extreme scale would be DO duration if sockets were *not*
hibernating (they are) and the single-DO throughput, both far
above family/team use. CPU: PBKDF2 login is the heaviest path
(~25 ms native derivation; see the iteration note above);
everything else is small JSON/SQLite work.

## Limits & differences vs the ASP.NET relay

- PBKDF2 100k ceiling (above). No account import between relays.
- No SSE endpoint; PWA uses the events WebSocket here.
- Rate-limit windows are in DO memory (reset on eviction).
- Single DO = single region; no horizontal scaling. Fine at this
  scale; the ASP.NET relay is likewise single-instance.
- Data lives in your Cloudflare account; no file to back up, but
  also no file to export (see backup story above).
- `*.workers.dev` hostname is free and HTTPS by default; a custom
  domain needs its DNS on Cloudflare (free plan is fine).

## Forgotten admin password / wipe & start fresh (owner recovery)

Cloudflare-only (the ASP.NET relay has no recovery endpoint; its
operator already has filesystem access to the data file). Both
endpoints are **disabled (404) unless a `RECOVERY_TOKEN` secret
is set** on the Worker — setting it in your Cloudflare account
is the ownership proof. While it is set, anyone holding the
token owns the relay: use a long random value, never share it,
and **delete the secret immediately after use**.

1. Cloudflare dashboard → Workers & Pages → `applockbybiplop` →
   Settings → Variables and Secrets → Add → type **Secret**,
   name `RECOVERY_TOKEN`, value = a long random string you invent
   (≥16 chars, e.g. from a password generator). Save/deploy.
2. Wait ~1 minute for the deploy, then run ONE of:

   Reset admin password (devices/pairing preserved):
   ```bash
   curl -X POST https://applockbybiplop.biplopbipu300.workers.dev/api/recovery/reset-admin \
     -H "Content-Type: application/json" -H "X-Requested-With: XMLHttpRequest" \
     -d '{"token":"<your RECOVERY_TOKEN>","username":"biplopbipu","newPassword":"<new password, 10+ chars>"}'
   ```

   Full wipe (users, devices, pairing, audit, signing key all
   deleted; back to first-run setup; PCs must re-pair):
   ```bash
   curl -X POST https://applockbybiplop.biplopbipu300.workers.dev/api/recovery/wipe \
     -H "Content-Type: application/json" -H "X-Requested-With: XMLHttpRequest" \
     -d '{"token":"<your RECOVERY_TOKEN>","confirm":"WIPE"}'
   ```
   On Windows PowerShell use `curl.exe` with the same arguments
   (plain `curl` there is an alias with different syntax), or
   run the JSON body from a file: `-d "@body.json"`.
3. Success returns `{"ok":true,...}`. Wrong token → 401
   (rate-limited, audited). No secret set → 404.
4. **Delete the `RECOVERY_TOKEN` secret** in the same dashboard
   screen. Then sign in with the new password, or (after wipe)
   open the relay URL, create the new admin, and re-pair each PC
   with a fresh pairing code.

## Test checklist

1. `cd cloudflare/relay-worker && npm test` — logic test passes
   (setup 409, login, pairing one-time use, signed lock envelope
   verifies, unlock password absent from audit/DB, permissions
   403, last-admin guards, revoke kills credential).
2. `npm run dev` → open `http://localhost:8787`, create admin,
   generate pairing code. Point a test PC's Manager relay address
   at `http://localhost:8787` — wait, the agent requires the relay
   to be reachable from the PC; for LAN testing use
   `npx wrangler dev --ip 0.0.0.0` and the PC's LAN address, and
   note cookies are `Secure` (accepted on localhost; LAN HTTP may
   need the deployed HTTPS URL for the PWA instead).
3. Deploy (`npm run deploy`), open the workers.dev URL, create
   the real admin, pair the PC, confirm it appears online.
4. Lock from the PWA → prompt re-arms on the PC; audit entry
   appears. Unlock with wrong password → invalid + lockout
   counting; correct password + duration → unlocked-until shown;
   Ctrl+Alt+L re-locks; Win+L wipes the remote unlock.
5. Stop the RemoteAgent service → device shows offline within a
   minute; Lock/Unlock fail fast with "offline"; restart the
   service → reconnects, nothing queued executes.
6. Permissions: lock-only user sees the device, no Unlock button,
   direct API unlock → 403; unassigned user sees nothing.
7. Revoke in the PWA → agent clears pairing; reconnect rejected;
   re-pair with a fresh code works.
8. Replay/expired envelope: covered agent-side (same verification
   code as SignalR path); tamper tests from the phase-3 checklist
   apply unchanged.
9. Free-plan sanity: Cloudflare dashboard → Workers → metrics
   after a day of use; requests should be in the hundreds, and
   login must not produce error 1102 (see PBKDF2 note).
