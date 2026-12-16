# AppLock by Biplop (formerly SecureAppLocker) — Hotkey + Remote Web App Design

Date: 2026-12-12 (status updated for 1.0.0, same day; rebranded to
AppLock by Biplop in 1.2.0 — internal names unchanged)
Base: fork of osmanonurkoc/SecureAppLocker (MIT), C#/.NET 10, WinUI 3,
NT Service (SYSTEM) + UI companion + Manager, Named Pipe IPC.

> **Status:** phases 1–4 below are implemented. Local protection,
> first-run setup and Ctrl+Alt+L are verified on the owner's Windows
> PC; the Cloudflare relay is deployed live at
> `applockbybiplop.biplopbipu300.workers.dev` (admin creation may
> still be pending owner action — setup works exactly once). The
> installer CI artifact (build #14, after the Inno preprocessor fix)
> and the end-to-end production sequence are gated on
> [PRODUCTION-CHECKLIST.md](PRODUCTION-CHECKLIST.md), which also holds
> the full feature matrix. Sections below are the design record;
> where a sketch and the implementation differ, the implementation
> notes at the end of each phase win.

## Verdict
Both requested features are possible without rearchitecting the app.
The service already exposes the needed commands on its command pipe:
`LOCK_NOW`, `UNLOCK|{appKey}|{password}`, `VERIFY_MASTER|{password}`,
`GET_TRAY_STATUS`, with failed-attempt lockout enforced in the service
(`SecureAppLocker.Service/Worker.cs`). New features are new *front doors*
to those commands; the service stays the only authority.

## 1. Hotkey lock (easy, local)
- Where: `SecureAppLocker.UI` (user session; a service in Session 0 cannot
  receive hotkeys). Register a global hotkey with Win32 `RegisterHotKey`
  on a hidden message window; handle `WM_HOTKEY`.
- Default: `Ctrl+Alt+L` = Lock Now. Optional second hotkey
  `Ctrl+Alt+Shift+L` = Lock Now + lock Windows session (`LockWorkStation`).
- Action: send `LOCK_NOW` on `SecureAppLocker_CommandPipe`. Existing
  handler cancels any timed pause, clears `_authCache`, `_approvedPids`,
  `_safePids`, notifies tray/manager, writes audit log.
- Settings: add to `LockerConfig` (Core): `HotkeyEnabled`,
  `HotkeyModifiers`, `HotkeyVirtualKey`, `HotkeyAlsoLocksWindows`.
  Manager gets a "press your shortcut" recorder + conflict error if
  `RegisterHotKey` fails (another app owns the combo).
- No password needed to lock: locking is fail-secure. Unlocking still
  requires the master password prompt as today.

## 2. Remote lock/unlock from a dedicated web app
Never expose the Named Pipe or a raw command port to a network.
Add a small gateway that authenticates, then translates to pipe commands.

### Option A — LAN-only web app (recommended MVP)
- New component `SecureAppLocker.Remote` (or hosted in UI companion):
  ASP.NET Core minimal API / Kestrel serving a PWA over HTTPS on the LAN,
  e.g. `https://<pc-name>:47821`. Phone on same Wi-Fi installs the PWA.
- Pairing: Manager shows a QR code containing URL + one-time pairing code.
  Phone pairs once, receives a device token (stored hashed on PC,
  revocable in Manager per device).
- Auth: device token for status + LOCK (fail-secure, low friction);
  master password (verified by the service via `VERIFY_MASTER` /
  `UNLOCK`) additionally required for UNLOCK, every time or with a
  short re-auth window. Existing service lockout applies to remote
  attempts too — do not create a second, weaker password check.
- TLS: self-signed cert generated at install; QR code carries cert
  fingerprint for pinning instructions. No port forwarding, firewall
  rule scoped to Private network profile only.
- Commands: `GET /api/status`, `POST /api/lock`,
  `POST /api/unlock {scope: global|app, appKey, minutes, password}`,
  `POST /api/pause {minutes, password}`. All actions audit-logged
  with device name + source IP.

### Option B — From anywhere (cloud relay, phase 2)
- PC gateway makes an *outbound* WSS connection to a relay server
  (no inbound ports on the PC). Web app authenticates to the relay
  (account + passkey/WebAuthn), relay forwards signed, expiring
  commands; PC verifies device key signature before acting.
- Unlock still requires master password verified on the PC, so a
  compromised relay/account alone cannot unlock apps.
- Costs: hosting, accounts, abuse/rate-limiting, push/status sync.
  Only build if LAN-only is not enough.

### Security rules (both options)
- Lock is easy, unlock is hard: asymmetric friction, by design.
- Short unlock windows (reuse existing timeout), auto re-lock,
  session lock (Win+L) always wipes remote unlocks too.
- Rate-limit + lockout shared with local prompt; revoke devices;
  audit log every remote action; remote feature off by default,
  enabled explicitly in Manager.

## Build plan
1. Fork upstream, rebrand, keep MIT notice. GitHub Actions
   `windows-latest` build (upstream workflow) -> self-contained win-x64 zip.
2. Hotkey in UI + config fields + Manager recorder. Test on Windows.
3. LAN remote gateway + PWA + QR pairing + Manager device list.
4. Installer (Inno Setup): service registration, ACLs, firewall rule
   (Private only), autostart UI, uninstall password.
5. Optional phase 2: cloud relay for anywhere access.

## Decision (2026-12-12)
User chose **from anywhere** — build Option B (cloud relay), not LAN-only.

### Chosen architecture (personal, single-owner first)
Keep it single-owner/single-PC first: no public multi-tenant SaaS, no
open sign-ups. That removes most account/abuse surface.

Components:
1. `SecureAppLocker.RemoteAgent` on the PC (user-session companion, or
   hosted in the UI app): outbound WSS to relay, heartbeat/presence,
   verifies signed commands, forwards to the service command pipe,
   reports status (locked/unlocked/paused, protected apps, last action).
   No inbound ports, no port forwarding, works behind NAT/CGNAT.
2. Relay server: ASP.NET Core + SignalR (same stack as the app),
   Docker-deployable to a small VPS / Fly.io / similar. Holds only:
   owner account (passkey/WebAuthn), enrolled PC public key, enrolled
   web-device public keys, presence, and short-lived command envelopes.
   It never sees the master password in usable form for unlock:
   unlock password is sent over the relay inside the TLS/WSS channel
   to the PC and verified only by the service; relay stores/logs none.
   Stronger phase: encrypt command payload to the PC's public key so
   the relay cannot read it at all.
3. Dedicated web app (PWA): passkey login, shows PC online/offline and
   lock state, one-tap Lock, Unlock requires master password + duration,
   pause, device management, audit history. Installable on phone home screen.

Command envelope: {id, type: lock|unlock|pause|status, scope, minutes,
issuedAt, expiresAt (<=60s), nonce, deviceId, signature}. PC rejects
expired, replayed (nonce cache), or unsigned/badly-signed commands.
Offline PC: commands fail fast with "PC offline" — never queue an unlock.

Enrollment: Manager shows one-time enrollment code/QR -> PC agent and
web device each register a public key with the relay. Revocation in
Manager or web app takes effect immediately at relay and PC.

Build order:
1. Fork + hotkey (local, testable first).
2. Relay + PWA + RemoteAgent with Lock + status only.
3. Add Unlock/Pause with master-password verification + lockout parity.
4. Installer, enrollment UX, audit/alerts, hardening pass.

Needed from user to go live: a GitHub account/repo for fork + Windows
builds, somewhere to host the relay (small VPS or Fly.io-type account),
and a Windows PC to test on. Code/design can start before all three.

### Pairing model (clarified 2026-12-12)
The web app pairs with Windows devices (plural). Pairing-first, not
account-first:
- Each Windows PC generates its own device keypair on install; private
  key stays on that PC (DPAPI-protected).
- Manager on the PC shows a QR / one-time pairing code (short expiry,
  single use). Scanning it in the web app pairs that PC to the web app:
  both sides store each other's public key; relay only routes between
  paired endpoints and holds no master passwords.
- Web app shows a device list: name, online/offline, locked/unlocked/
  paused, last seen. Lock/unlock/pause per device, plus "Lock all".
- Each PC keeps its own master password (verified on that PC) and its
  own protected-app list; pairing does not merge configs.
- Unpair/revoke from either side: PC Manager or web app. Revoked device
  keys are rejected by relay and PC immediately.
- Adding a second/third PC = repeat QR pairing; no new account needed.

### UI/UX direction (2026-12-12)
User requirement: super clean, optimized, fast, beautiful UI/UX.
- Windows: native WinUI 3 / Fluent, Mica, system light/dark, no webview
  shells, no heavy custom chrome. One primary action per screen.
  Password prompt: single field, auto-focus, instant feedback, shake on
  error, auto-unlock on match optional. Manager: Settings-style nav,
  status first (protected/paused, until when), everything else secondary.
- Web app PWA: no heavy framework; small vanilla/lean bundle, cached
  shell, instant open, optimistic Lock with confirmed state from PC,
  skeleton-free status (last known + live update), big touch targets,
  one-tap Lock / Lock all, Unlock as a focused sheet with duration chips.
- Performance budgets: web shell <100 KB gzipped, interactive <1s on
  mid phone; hotkey-to-locked <100 ms locally; remote lock round-trip
  target <1s when PC online. No polling in UI; push/websocket status.
- Motion: subtle, purposeful (state change, sheet), respects reduced
  motion. Accessibility: contrast, focus rings, labels, keyboard-first
  on desktop.

### Installer + admin / user management (2026-12-12)
User is the admin; installs on Windows devices and manages users.

Installer (Inno Setup, built in GitHub Actions windows runner):
- One setup.exe: installs Service + UI + Manager + RemoteAgent,
  registers NT Service (SYSTEM, auto-start, restart on failure),
  ACLs on config/log folders, autostart UI companion, Start Menu +
  context-menu entries, uninstall password, clean upgrade/uninstall.
- Enrollment during install: admin generates a one-time enrollment
  code/link in web app; installer accepts it (typed, QR, or silent
  `/ENROLL=<code>` for deploying to several PCs) so the device pairs
  to the admin automatically on first start — no manual QR step needed
  when admin is physically installing.
- Silent install support for admin deployment; code-signing note
  (unsigned installer will trigger SmartScreen; signing cert optional).

User management (web app + relay):
- Roles: Admin (the user) — full control: users, devices, policies,
  lock/unlock/pause, audit. User — only devices assigned to them,
  permissions per user (view status / lock only / request unlock /
  unlock with password). No public sign-up; admin invites users.
- Model: Admin -> Users -> Devices (a device assigned to one user,
  admin sees all). Policies per user/device: protected apps, timeout,
  pause allowance, hotkey on/off.
- Every action audit-logged with actor (admin/user/device), target
  device, time, result. Admin can revoke user, unpair device, reset
  device master password via recovery flow.
- Transparency: installed agent is visible on the device (tray,
  Manager, prompt) with admin contact shown; designed for devices the
  admin owns/manages (family/team), not covert monitoring.

### SECURITY HARDENING — must fix before remote/installer rollout
Verified in upstream code 2026-12-12: config pipe accepts
UPDATE_CONFIG|<json> from any Interactive user with no client
authentication (CreateCommonPipeSecurity grants Interactive ReadWrite;
StartConfigPipeServerAsync saves config unchecked). A standard user on
a managed device can disable protection / replace password. This
contradicts the earlier "strong against standard user" claim.
Phase 2 hardening before remote unlock or admin deployment:
- Authenticate IPC clients: config pipe only for elevated/admin Manager
  (check client token via pipe impersonation / process + elevation),
  command pipe commands split by privilege (lock/status low, unlock
  password-verified, config admin-only).
- Password storage: Argon2id/PBKDF2 slow hash + constant-time compare,
  not DPAPI-reversible plaintext. Force first-run password setup
  (no default 1234 with protection on).
- UI trigger pipe: restrict/squat-proof so other users cannot spoof
  the password prompt to phish the master password.
- Treat process identity (name/metadata/parent/PID) as spoofable;
  document polling race; do not implement the upstream README's
  BSOD-on-termination claim (removed from this fork's README).


### Phase 2 hardening — implemented (2026-12-12; first-run setup + prompt + hotkey verified on Windows, full standard-user bypass test in PRODUCTION-CHECKLIST §5)
- Config pipe: admin-only ACL (BuiltinAdministrators + SYSTEM, Network
  denied) AND service-side impersonation check
  (`RunAsClient` + `WindowsPrincipal.IsInRole(Administrator)`, client
  PID logged, fail-closed, `ERROR` reply, audit-logged rejection).
  Manager client explicitly requests Impersonation level. No first-run
  exception: Manager is requireAdministrator, so setup saves through
  the same authenticated path. Command pipe audited: LOCK_NOW/status/
  settings are low-privilege and fail-secure/read-only; UNLOCK,
  TRUSTED_RUN and VERIFY_MASTER are password-verified with lockout;
  no config-changing command exists there. CANCEL (clear pending
  prompt) remains low-privilege — worst case a local user dismisses a
  prompt for an app that stays locked.
- Passwords: `SecureAppLocker.Core/PasswordHasher.cs` —
  PBKDF2-HMAC-SHA256, 600k iterations, 16-byte salt, 32-byte hash,
  versioned `pbkdf2-sha256$...` format, constant-time compare.
  Legacy DPAPI values verify once and upgrade on success (service
  verify path and Manager local fallback; recovery code rehashed on
  recovery use). Recovery codes are hash-only now: "view recovery"
  regenerates a fresh code instead of displaying the old one.
- No default password: default config has empty hash + IsActive=false;
  LoadConfig forces IsActive=false while hash is empty; service does
  not enforce while hash is empty; Manager forces first-run setup
  (password + recovery code) before the dashboard and refuses to
  enable protection before setup.
- Trigger/Manager pipes: BuiltinUsers removed; Interactive + SYSTEM
  only, Network denied on trigger pipe. Residual risk: a process in
  the same interactive session can still send TRIGGER/TRAY_STATUS or
  squat the pipe name before the UI starts, spoofing a prompt.
  Closing that needs signed service->UI messages (per-install key,
  SYSTEM+UI only) — planned with the remote-agent work, not done here.
  Process-identity spoofing and the polling race also remain as
  documented upstream limitations.

### Phase 3 remote — implemented (2026-12-12; CI green, relay logic tests pass, end-to-end Windows sequence in PRODUCTION-CHECKLIST §4)
Vertical slice built: `SecureAppLocker.Protocol` (net10.0 DTOs,
PBKDF2, ECDSA command signing), `SecureAppLocker.Relay` (ASP.NET Core
net10.0, Linux/Docker; cookie-session auth, admin/user management with
per-device assignments+permissions, one-time 10-min pairing codes,
SignalR device hub, SSE live status for the PWA, audit log, JSON-file
store in a data directory — single instance by design),
`SecureAppLocker.RemoteAgent` (Windows service
SecureAppLockerRemoteAgent; enrollment file
%ProgramData%\SecureAppLocker\remote-agent.json written by Manager's
new Protection → Remote Access card; DPAPI-protected credential,
pinned relay signing key, reconnect/backoff, status reporting), PWA
in Relay/wwwroot (vanilla, ~34 KB shell, installable, offline shell
cache; API never cached), service commands REMOTE_LOCK_NOW /
REMOTE_UNLOCK|minutes|password (timed REMOTE_GLOBAL_UNLOCK honored
regardless of UnlockMode; wiped by lock/hotkey/session-lock) and
REMOTE_PAUSE|minutes|password (session-0 only, same password gate +
lockout as remote unlock, requires canUnlock; persists
PausedUntilUtc, clears unlock caches, auto-rearms at expiry;
`POST /api/devices/{id}/pause` on both relays, audit `remote_pause`),
self-service relay password change (`POST /api/me/password` on both
relays: current-password verify, other sessions invalidated, audit
`password_changed`), relay
Dockerfile + docker-compose + docs/RELAY-DEPLOY.md.

Decisions/deviations from the sketch above:
- Pairing is admin-generated code -> agent redemption (device
  credential + pinned relay ECDSA public key), not per-PC keypairs /
  QR yet. QR can wrap the same code later; payload encryption to a
  device key remains the stronger future phase.
- Unlock password transits relay->agent inside the signed envelope
  over TLS; relay never stores/logs it; service verifies + lockout.
- Web live updates use SSE, not SignalR JS (shell-size budget).
- Relay storage is a JSON file, not SQLite: simplest robust option
  at single-admin scale; exactly one instance per data directory.
- Passkey/WebAuthn login not yet; password + rate limit + Secure
  HttpOnly SameSite=Strict session cookie for now.


### Cloudflare free relay — implemented and deployed (2026-12-12, `applockbybiplop.biplopbipu300.workers.dev`, healthz OK)
Second relay implementation for the user's completely-free/no-card
hosting requirement: `cloudflare/relay-worker` (plain JS, zero
dependencies; one Durable Object with SQLite storage owning users/
sessions/devices/assignments/pairing codes/audit/signing key;
device + PWA-event WebSockets via the Hibernation API with
ping auto-response; PWA shell served by Workers Static Assets from
the shared `SecureAppLocker.Relay/wwwroot`). API shapes, pairing,
permissions, audit, and ECDSA-signed 60 s command envelopes match
the ASP.NET relay; RemoteAgent gained a raw-WebSocket transport
selected by pairing-response `transport` field or `*.workers.dev`
auto-detect (SignalR remains default for self-host). Known
divergences: PBKDF2 100k iterations (Workers WebCrypto ceiling vs
600k self-host; no account import between relays), no SSE endpoint
(PWA uses events WebSocket here, SSE on ASP.NET), rate-limit
windows in DO memory, data backup = Cloudflare account security
(no DO SQLite export on free plan; loss means re-pairing). Quota
estimate <500 billed requests/device/day vs 100k free. Full
details + deploy/test steps: docs/CLOUDFLARE-RELAY.md. Logic-tested
locally with a mock DO + node:sqlite harness and deployed live
(Git integration auto-deploys from main); Windows end-to-end pairing
is PRODUCTION-CHECKLIST §4.

### Phase 4 installer — implemented (2026-12-12; CI builds #9–#13 failed on an Inno preprocessor line, fixed; build #14 artifact + clean-VM test in PRODUCTION-CHECKLIST §1–§2)
Inno Setup 6 script `installer/SecureAppLocker.iss` + `docs/INSTALLER.md`:
installs Service/Manager/UI/RemoteAgent to fixed
`{autopf}\SecureAppLocker` subfolders (x64, admin, no directory page —
SYSTEM binaries must never live in a user-writable path), registers
SecureAppLockerService + SecureAppLockerRemoteAgent as SYSTEM
auto-start with restart-on-failure, `%ProgramData%\SecureAppLocker`
ACL'd to SYSTEM+Administrators only (verified: UI never reads it,
Manager is elevated, services are SYSTEM), UI autostart for all users
(HKLM Run), Start Menu + optional desktop shortcut, "Run via
SecureAppLocker" Explorer verb (UI already implements --trusted-run),
optional wizard enrollment page + silent `/ENROLL=`/`/RELAYURL=`
(writes remote-agent.json, code never logged), upgrade-in-place via
fixed AppId with service stop/start sequencing and config/pairing
preserved, uninstall stops/deletes services and asks (or `/PURGE`)
about deleting ProgramData. Tray "Open Manager" now probes the
installed `..\Manager` subfolder layout as well as side-by-side.
Deviations: no uninstall password yet — no safe verifier exists
(installer-side hash check would be a weaker password oracle);
uninstall requires admin, service-verified check is future work.
Unsigned installer -> SmartScreen warning until code signing.
Self-contained publish (~248 MB installed) kept deliberately;
framework-dependent/single-file/trimming trade-offs in INSTALLER.md
(trimming rejected for WinUI). CI ISCC step (choco install innosetup
if missing — not guaranteed preinstalled on windows-latest) was added
via the GitHub web UI; reference YAML in docs/INSTALLER.md.
