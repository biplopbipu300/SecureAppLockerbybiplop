# Changelog

All notable changes to AppLock by Biplop (formerly SecureAppLocker;
based on the original SecureAppLocker by Osman Onur Koç, MIT).
Format loosely follows [Keep a Changelog](https://keepachangelog.com);
versions follow [Semantic Versioning](https://semver.org).

## [1.2.6] — 2026-12-24

### Added
- **Clean install option:** unchecked wizard task (silent:
  `/CLEANINSTALL`) deletes existing settings, protected apps and
  pairing so first run starts fresh. With existing data present
  it requires the master password before anything is touched, so
  it cannot bypass protection.

### Changed
- **Master password minimum is now 6 characters** (was 8) in
  Manager setup/change/recovery and the prompt's silent
  auto-unlock. Existing longer passwords are unaffected; lockout
  protections unchanged.

### Fixed
- **Relay web app no longer says "Locked" after a local unlock:**
  the service now reports the latest local (per-app included)
  unlock expiry, the agent polls locally every 3 s and reports
  to the relay only on change (plus a 60 s heartbeat and one
  confirm re-send), and the device card shows "Unlocked on PC
  until …". Free-tier usage stays at a few messages per actual
  lock/unlock.

## [1.2.4] — 2026-12-16

### Added
- **Hidden from uninstallers:** setup now creates no
  Add/Remove Programs entry (`CreateUninstallRegKey=no`), and
  upgrading deletes the old entry, so IObit-style program lists
  never show the app. `unins000.exe` stays in the install folder;
  uninstall via Manager → About → Uninstall, master-password
  gated (the uninstaller's own password guard still applies).
  Honest limit: deep-scan tools that walk Program Files or
  services can still find the files — hiding removes the
  listing, not the installation.

### Fixed
- **Force-uninstall resistance actually enforced:** v1.2.3's
  service DACL denied STOP/DELETE to Administrators but left
  them WRITE_DAC, WRITE_OWNER and CHANGE_CONFIG, with the
  creating admin as object owner (implicit WRITE_DAC) — IObit
  Uninstaller simply rewrote the DACL and removed a fresh
  1.2.3 install (2 services, 1.2 GB) without the master
  password, while local unlock itself worked. Now: owner
  SYSTEM, allow-only DACL (SYSTEM full; Administrators query +
  start only; STOP/DELETE/WRITE_DAC/WRITE_OWNER/CHANGE_CONFIG
  granted to nobody else — explicit deny ACEs were tried first
  and blocked the service's own authenticated relax, because
  the LocalSystem token carries the Administrators/Users group
  SIDs; service-side DACL writes use the native API requesting
  WRITE_DAC only, not `sc.exe`),
  DACL readback verified at install (setup fails loudly if it
  does not stick), both services re-assert the hardened DACL
  every 2 s and re-register peers hardened, install-folder
  delete-deny for Administrators/Users, and no forgeable pause
  flag. The only way back is `TAMPER_RELAX` with the master
  password/recovery code verified by the running service
  (same lockout gate as unlock), so **upgrade now also
  requires the master password** (silent: `/MASTERPASSWORD=`).
  CI asserts the hardened SDDL, that admin `sc stop` is
  denied, wrong-password relax fails, and correct-password
  relax restores stoppability. Honest limit unchanged: an
  admin can take ownership / kill SYSTEM processes with
  SeDebugPrivilege; only PPL/ELAM resists that.
- **TAMPER_RELAX with a missing peer service:** relax required
  both services' `sc sdset` to succeed, so correct-password
  relax returned `ERROR` wherever the RemoteAgent service was
  not registered (CI creates only the main service). A missing
  peer is now skipped, and failures reply `ERROR|<reason>`.

## [1.2.3] — 2026-12-16

### Added
- **Force-uninstall resistance:** the master-password guard only
  runs inside the registered uninstaller, so admin force-uninstall
  tools (e.g. IObit) bypassed it by stopping/deleting services
  and files directly. Now: (1) both services get a DACL denying
  STOP/DELETE to Administrators and Users (legitimate setup
  relaxes it for upgrade, and for uninstall only after the
  master password is verified); (2) the two services watch each
  other — a stopped peer is restarted, a deleted peer is
  re-registered and restarted, logged as tampering. Honest
  limit: a knowledgeable admin can still reset the DACL and
  remove the app; no normal Windows app can fully stop an admin
  with physical access. This stops casual force-uninstall tools.

## [1.2.2] — 2026-12-16

### Fixed
- **Local unlock still failing in 1.2.1 (SCM offset bug):**
  `QueryServiceStatusEx` parsing read `dwProcessId` at byte
  offset 32, which is actually `dwServiceFlags` (normally 0).
  The guard therefore believed the registered service was
  stopped and failed closed, so Manager login and the unlock
  prompt still could not reach the service while it was running.
  Correct offset is 28. Image-path reading is never required
  when the SCM PID matches.
- **Precise errors + diagnostics:** Manager login now shows the
  exact pipe-guard rejection reason instead of a generic
  "cannot reach service", and the login dialog has a one-click
  Copy diagnostics button (versions, service PIDs, PING result,
  last log lines; never the password).

### Added
- **Windows CI pipe integration test** (`tests/`): registers
  the real service, then verifies PING and VERIFY_MASTER
  (correct + wrong password) through the same guard/client code
  as the UI under a restricted token. See
  `docs/ci-integration-test.md` for the workflow step to add.

## [1.2.1] — 2026-12-16

### Fixed
- **Local unlock "Error contacting Service" (root cause):** the
  pipe-server guard verified the SYSTEM service by opening its
  process, which Windows denies to the non-elevated UI companion
  even with PROCESS_QUERY_LIMITED_INFORMATION — so the guard
  failed closed before the master password was ever sent, while
  elevated Manager (config save, uninstall) worked. The guard now
  verifies the pipe server PID against the registered Windows
  service PID from the Service Control Manager (queryable by
  standard users, unspoofable by a pipe squatter), with exe-name
  lookup via Toolhelp snapshot instead of opening the process.
  Every password-carrying pipe (UI prompt, tray/hotkey, Manager
  login, config save, RemoteAgent) uses the service-PID check.
- **Diagnostics:** service answers `PING`/`PONG`; Manager banner
  pings the unlock pipe and shows the precise failure reason;
  UI logs every pipe failure reason (never the password) to
  `%LocalAppData%\SecureAppLocker\ui_crash.log`.
- **Upgrade survival:** installer now proves the old UI/Manager
  processes are gone (verified taskkill with poll, abort otherwise),
  stops any service still running at configure time, and no longer
  treats `sc start` 1056 (already running = old binary) as success.
  The service watchdog only accepts a UI companion running from the
  expected install path and terminates a wrong-path/old UI holding
  the single-instance mutex.
- Silent auto-unlock no longer spends PBKDF2 verifications on
  candidates shorter than the 8-character master-password
  minimum, and its debounce is 400 ms; password-gate wait is
  aligned inside the client timeout.

## [1.2.0] — 2026-12-16

Rebrand + overhaul fixes.

### Changed
- **Rebranded to AppLock by Biplop** (formerly SecureAppLocker):
  violet `#6D28D9` → rose `#BE185D` palette (dark accents `#C4B5FD`
  / `#F9A8D4`) across app/tray/PWA icons, WinUI accent colour, and
  the relay web app (manifest name "AppLock by Biplop", short name
  "AppLock", service-worker shell cache v5). Product metadata,
  language strings, and docs updated; MIT attribution to Osman Onur
  Koç / upstream kept. Internal names are unchanged on purpose —
  service names, pipe names, mutexes, exe/project names, ProgramData
  and registry paths, the setup file name
  (`SecureAppLocker-Setup-1.2.0.exe`), the Cloudflare worker name,
  session cookie, and Durable Object class — so upgrades, existing
  installs, and pairings keep working.
- **Installer:** relay pairing is done after install in Manager →
  Protection → Remote Access; the installer no longer has a pairing
  page (silent `/ENROLL=` + `/RELAYURL=` pre-enrollment remains).
  Building the installer requires Inno Setup **6.6 or newer**.

### Fixed
- Local master-password unlock after a relay lock failed with
  "Error contacting Service": the pipe-server guard read the SYSTEM
  service's `Process.MainModule` from the non-elevated UI, which
  Windows denies. It now uses `QueryFullProcessImageName`, and pipe
  servers drain replies before disconnecting so fast replies
  (lock/unlock confirmations) cannot be lost. Local protection,
  hotkey/tray lock, and local unlock work fully offline with no
  relay pairing; the relay is an optional extra.
- Lock (tray / hotkey / relay) immediately force-closes
  already-open protected programs. Warning: unsaved work in those
  programs is discarded.
- Uninstall is password-protected and fails closed on a corrupt
  config: master password or recovery code, limited attempts;
  silent uninstall uses `/UNINSTALLPASSWORD=`.
- Protected apps added/removed/toggled in Manager now save
  immediately (previously a separate Save click was required and
  other settings saves silently discarded the change), system-tool
  rules stay visible, and a corrupt config can no longer be
  overwritten with an empty one.
- No tray Exit; closing the prompt only hides it, and the service
  watchdog relaunches the UI companion (tray/hotkey/prompt) if its
  process is killed.

## [1.1.0] — 2026-12-13

Overhaul: every pipe client uses one raw-byte helper (local password
prompt could not connect to the service), Lock force-closes already
open protected programs, uninstall requires the master password
(silent: /UNINSTALLPASSWORD=).

## [1.0.1] — 2026-12-13

Smoothness fixes from first live install: installer service
registration (double-quoted binPath), relay address prefilled in
installer + Manager, RemoteAgent pipe reply loss
(ObjectDisposedException on lock/unlock), duplicate device card on
re-pairing, Manager pairing status refresh.

## [1.0.0] — 2026-12-12

First production release: local app locking + hotkey lock + remote
lock/unlock from anywhere + admin user management + Windows installer,
with a completely free (no-card) Cloudflare relay as the default
hosting. Production sign-off is gated on
[docs/PRODUCTION-CHECKLIST.md](docs/PRODUCTION-CHECKLIST.md)
(installer CI artifact, clean-VM install, end-to-end remote sequence).

### Added
- **Versioning:** all components stamped 1.0.0 via
  `Directory.Build.props`.
- **Production checklist + feature matrix**
  (`docs/PRODUCTION-CHECKLIST.md`): every user-facing feature with
  implementation status, test evidence, and the exact remaining
  verification step; go/no-go criteria for rollout.
- Product README (install, first-run, pairing, Cloudflare vs
  self-host, user management, security model, honest limitations,
  troubleshooting) and a documentation consistency sweep.

### Known limitations at 1.0.0
- Installer and executables are unsigned (SmartScreen warning).
- No uninstall password (uninstall requires administrator), no QR
  pairing, no passkey login, no per-device payload encryption yet.
- Cloudflare relay data has no free-plan export; account loss means
  re-pairing. See README "Honest limitations".

## Pre-1.0 development (2026-12-12, phases 1–4)

Built the same day in phases; listed here so 1.0.0's contents are
traceable. Based on
[osmanonurkoc/SecureAppLocker](https://github.com/osmanonurkoc/SecureAppLocker)
(MIT).

### Phase 4 — Windows installer
- Inno Setup 6 installer: Service, Manager, UI and RemoteAgent to
  Program Files; both services SYSTEM auto-start with
  restart-on-failure; `%ProgramData%\SecureAppLocker` locked to
  SYSTEM + Administrators; tray autostart for all users; Start Menu
  and "Run via SecureAppLocker" context-menu entries.
- Pairing during install (wizard page or silent
  `/ENROLL=<code> /RELAYURL=<url>`), clean upgrade-in-place preserving
  config/pairing, uninstall with optional data purge (`/PURGE`).

### Phase 3 — Remote lock/unlock + user management
- Cloud relay + installable PWA + `SecureAppLocker.RemoteAgent`
  (outbound-only connection, no inbound ports). One-time 10-minute
  pairing codes; device list with live status; one-tap Lock and
  Lock-all; remote unlock (5/15/30/60 min) verified on the PC with
  failed-attempt lockout; offline devices fail fast, never queued.
- ECDSA-signed, 60-second, single-use-nonce command envelopes; relay
  signing key pinned by the agent at pairing; device credentials
  DPAPI-protected on the PC, hashed at the relay; instant revocation.
- Admin user management: create/disable/reset/delete users, assign
  devices, per-user view/lock/unlock permissions, audit log
  (Activity), last-admin/self-delete guards, no public sign-up,
  first-run admin setup exactly once.
- Two interchangeable relays with the same API/PWA/security:
  **Cloudflare Workers + Durable Objects** (free plan, no card;
  deployed at `applockbybiplop.biplopbipu300.workers.dev`) and
  **self-hosted ASP.NET Core + Docker**. The agent auto-selects its
  transport (raw WebSocket vs SignalR) at pairing.

### Phase 2 — Security hardening
- Fixed a verified upstream flaw: the config pipe accepted a new
  configuration from any logged-in user with no authentication.
  Config changes now require an elevated administrator Manager
  (admin-only pipe ACL + service-side impersonation check).
- Master password and recovery code stored as PBKDF2-HMAC-SHA256
  hashes (600k iterations, constant-time compare); legacy DPAPI
  values upgrade automatically on first successful login. Recovery
  codes are hash-only ("view" regenerates a fresh code).
- **No default password:** first launch forces master-password +
  recovery-code setup, with protection off until then.

### Phase 1 — Hotkey lock
- **Ctrl+Alt+L** locks now from anywhere: cancels timed pauses and
  re-arms all protected apps immediately. Manager toggle
  (Protection → Hotkey Lock); graceful, logged failure if another app
  owns the combination.

### Base (upstream import)
- WinUI 3 Manager + password prompt, SYSTEM watchdog service,
  protected-app list with metadata matching, System Tools Hardening,
  timed pause/auto-rearm, USB key unlock, trusted exceptions + audit
  log, config export/import, multi-language UI.
