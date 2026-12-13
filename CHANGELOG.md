# Changelog

All notable changes to this version of SecureAppLocker.
Format loosely follows [Keep a Changelog](https://keepachangelog.com);
versions follow [Semantic Versioning](https://semver.org).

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
