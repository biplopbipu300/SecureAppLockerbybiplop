# 🔒 AppLock by Biplop

*Formerly SecureAppLocker — same app, new name and violet → rose
look. Internal names (services, install/data folders, setup file
name) are unchanged, so upgrades and existing pairings keep working.*

Lock the Windows apps that matter — locally with a master password and a
hotkey, and remotely from anywhere with a clean installable web app.
Built for one admin managing a handful of PCs and 4–15 users
(family/team), running **completely free**: the cloud relay runs on
Cloudflare Workers' free plan, no card required.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows_10%20%7C%2011%20x64-0078D4.svg)]()
[![Framework](https://img.shields.io/badge/.NET-10.0-512BD4.svg)]()
[![UI](https://img.shields.io/badge/WinUI-3.0-0078D4.svg)]()
[![Version](https://img.shields.io/badge/version-1.2.0-6D28D9.svg)](CHANGELOG.md)

> **Status:** v1.2.0 — rebranded to **AppLock by Biplop** (violet
> `#6D28D9` → rose `#BE185D` palette across icons, Manager/prompt
> accent, and the web app) on top of the v1.1.0 overhaul (local-unlock
> pipe fix, Lock force-closes already-open protected programs,
> password-protected uninstall). Local protection, hotkey lock,
> first-run setup and the Cloudflare relay are built and the relay is
> deployed; the final production sign-off (installer artifact +
> clean-VM + end-to-end remote sequence) is tracked in
> [docs/PRODUCTION-CHECKLIST.md](docs/PRODUCTION-CHECKLIST.md). Treat
> that checklist as the go/no-go gate before rolling out to other PCs.

## What it does

**On each Windows PC**

- **App locking:** a `SYSTEM` background service watches for protected
  apps and kills them instantly, then shows a WinUI 3 password prompt.
  Apps are matched by executable metadata (`OriginalFilename` /
  `ProductName`), not just file name, so simple renames don't bypass it.
- **Hotkey lock:** **Ctrl+Alt+L** anywhere re-arms everything
  immediately — cancels timed pauses and unlock windows. No password
  needed to lock (locking is the fail-secure direction). Toggle in
  Manager → Protection → *Hotkey Lock*.
- **Timed pause with auto-rearm** (5/15/30/60 min), per-app or global
  unlock windows, auto-unlock-on-password-match, failed-attempt
  lockout, and Win+L wiping all unlock caches.
- **System Tools Hardening:** optionally lock Command Prompt,
  PowerShell, Terminal, Registry Editor, MMC/`services.msc`,
  `msconfig` and Task Manager behind the master password too.
- **USB key unlock:** register USB drives as physical keys; while one
  is plugged in prompts are bypassed, unplugging re-locks instantly.
- **Trusted exceptions & audit log:** parent/child process validation,
  wildcard rules, "Run via AppLock by Biplop" right-click Trusted Run,
  and a reviewable log of blocked background launches.
- **Config backup:** export/import settings as JSON (merge or replace;
  password hashes, recovery code and USB keys are never exported).
- **Languages:** live-switchable JSON translations with English fallback.

**From anywhere (web app)**

- **Installable PWA** (phone home screen / desktop) showing every
  paired PC: online/offline, locked / unlocked-until / paused /
  protection-off, last seen — updated live.
- **One-tap Lock** per device, plus **Lock all**. Locking never needs
  a password.
- **Remote unlock** (5/15/30/60 min) requires that PC's master
  password, verified **on the PC** with the same failed-attempt
  lockout as the local prompt. The relay never stores it and cannot
  unlock a PC by itself.
- **Remote pause** (same durations, same master-password check and
  unlock permission) suspends protection on a PC and auto-rearms
  when the pause expires; it can be extended, and Lock / Ctrl+Alt+L
  clears it immediately.
- **User management:** you are the admin. Create users, assign each PC
  to a user, and set per-user **view / lock / unlock** permissions.
  No public sign-up. Every remote action is audit-logged
  (Activity tab).
- **Pairing** is a one-time, 10-minute code from the web app, entered
  after install in Manager → Protection → Remote Access (the
  installer no longer has a pairing page; silent deployment can still
  pre-enroll with `/ENROLL=` + `/RELAYURL=`). PCs
  connect **outbound only** — no inbound ports, no port forwarding,
  works behind NAT/CGNAT. Offline PCs fail fast; unlocks and pauses are
  never queued.

## Install (Windows PC)

Requirements: Windows 10 1809+ or Windows 11, **x64**, administrator
rights to install. The installer is self-contained (no .NET runtime
to pre-install); expect ~250 MB installed.

1. Download `SecureAppLocker-Setup-1.2.0.exe` from the CI artifact /
   release (see [docs/INSTALLER.md](docs/INSTALLER.md); the setup
   file name keeps the legacy SecureAppLocker name for CI
   compatibility). The installer is currently **unsigned**, so
   SmartScreen will warn:
   *More info → Run anyway*.
2. Run it as administrator. It installs Service, Manager, UI companion
   and RemoteAgent to `C:\Program Files\SecureAppLocker`, registers
   both services (SYSTEM, auto-start, restart on failure), locks
   `%ProgramData%\SecureAppLocker` to SYSTEM + Administrators,
   autostarts the tray/prompt companion for all users, and adds Start
   Menu + "Run via AppLock by Biplop" entries. Pairing is done
   later in Manager (step 3 / Remote access below), not in the
   installer. Silent deployment may still pre-enroll:
   ```bat
   SecureAppLocker-Setup-1.2.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
       /RELAYURL=https://<your-relay> /ENROLL=<one-time-pairing-code>
   ```
3. **First run:** open **AppLock by Biplop Manager** (runs elevated).
   There is **no default password** — first launch forces you to set a
   master password and shows a generated recovery code. Save that code
   somewhere safe and offline; it is shown once and stored only as a
   hash. Protection stays **off** until you turn it on.
4. Add protected apps (Start Menu picker or browse for an `.exe`),
   then turn on the **Master Protection Switch**. Test with something
   harmless (e.g. Notepad) before protecting anything critical.

Upgrades install in place and preserve config + pairing.
Uninstalling requires administrator **and the PC's master
password** (silent uninstall: `/UNINSTALLPASSWORD=<master password>`;
see [docs/INSTALLER.md](docs/INSTALLER.md)); uninstall asks whether
to also delete `%ProgramData%\SecureAppLocker` (default: keep).

## Remote access: free Cloudflare relay (recommended) or self-host

Two interchangeable relay implementations, same web app, pairing,
permissions and signed-command security:

| | Cloudflare relay | Self-hosted relay |
|---|---|---|
| Code | `cloudflare/relay-worker` | `SecureAppLocker.Relay` (Docker) |
| Cost | **$0, no card** (Workers Free plan) | Your VPS/home server |
| HTTPS | Free `*.workers.dev` subdomain | Your domain + Caddy/platform TLS |
| Maintenance | None | You patch/backup the host |
| Guide | [docs/CLOUDFLARE-RELAY.md](docs/CLOUDFLARE-RELAY.md) | [docs/RELAY-DEPLOY.md](docs/RELAY-DEPLOY.md), [docs/FREE-HOSTING.md](docs/FREE-HOSTING.md) |

The current production relay is deployed at
<https://applockbybiplop.biplopbipu300.workers.dev>.

> ⚠️ **First-run admin setup works exactly once** — whoever completes
> it first becomes admin, then setup locks permanently. Create your
> admin account **before** sharing the relay URL with anyone, use a
> strong password (min. 10 characters), and protect the Cloudflare
> account itself with 2FA: it holds the relay's entire database.

Pairing a PC: web app → **Pair device** → choose the user + permissions
→ **Generate pairing code** → on the PC, Manager → Protection →
**Remote Access** → relay address + code → **Pair this PC**. Repeat per
PC; each PC keeps its own master password and protected-app list.
Revoke anytime from the device card (**Manage → Unpair device**) — the
device credential dies immediately.

## User management

Admin → **Users**: create users (Admin/User role, temporary password
you hand over), disable/enable, reset passwords (signs them out
everywhere), delete. Every user can change their own relay password
from **Account** (current password required; other sessions are
signed out, the current one stays). Device assignment and view/lock/unlock
permissions live under each device card's **Manage** section and are
baked in at pairing time. Admins see and control every device; users
only see devices assigned to them, with only the buttons their
permissions allow (the API enforces the same rules — hiding a button
is never the security boundary). **Activity** shows the audit log:
admins see everything, users see their own actions. Guards prevent
deleting/disabling the last admin or yourself.

## Security model

- **Standard users are the protected-against case, and it's strong:**
  the watchdog runs as `SYSTEM`; config/password data lives in a
  folder only SYSTEM + Administrators can touch; configuration changes
  over IPC are accepted only from an elevated administrator Manager
  (admin-only pipe ACL + service-side impersonation check).
- **Passwords** (master, recovery code, relay accounts) are stored as
  PBKDF2-HMAC-SHA256 hashes (600k iterations on Windows/self-host;
  100k on Cloudflare, its runtime ceiling) — never reversible, never
  in backups, never stored by the relay for device unlock.
- **Remote commands** are ECDSA P-256 signed envelopes, ≤ 60 s expiry,
  single-use nonce; the agent pins the relay's public key at pairing
  and rejects expired/replayed/unsigned commands. Device credentials
  are DPAPI-protected on the PC and hashed at the relay.
- **Fail-secure:** if the password-prompt UI is killed, protected apps
  are killed without a prompt until the UI restarts. Session lock
  (Win+L), hotkey lock and remote lock all wipe unlock caches.

## Honest limitations

- **A local administrator can ultimately bypass it** (stop services,
  take ownership, Safe Mode). System Tools Hardening raises the bar a
  lot, but this is not corporate endpoint security and does not
  encrypt files — it locks app execution, not data at rest. Best for
  parental controls (child on a standard account), shared-PC privacy,
  and personal productivity.
- Process identity checks are inherently racy/spoofable at the edges
  (polling interval is adjustable, 50–2000 ms); a determined local
  attacker with admin is out of scope.
- A fully compromised relay host could send *lock* commands and
  observe unlock passwords in transit (it still cannot unlock without
  knowing a PC's master password). Encrypting unlock payloads to a
  per-device key, QR pairing, passkey login, and code signing are
  future work. (Uninstall already requires the master password,
  checked against its stored PBKDF2 hash with limited attempts; a
  Windows administrator can still delete the files manually.)
- The Cloudflare relay's data has no free-plan export: losing the
  Cloudflare account/Worker means recreating users and re-pairing
  every PC. The self-hosted relay is single-instance by design —
  back up its data directory.
- x64 only; no ARM64 installer. Launch arguments / initial elevation
  of an intercepted launch are not preserved (use the prompt's
  *Run as Administrator* checkbox or Trusted Run instead). Bulk
  package-manager upgrades (winget/Scoop) may be blocked while
  hardening is on — use a timed pause first.

## Troubleshooting

- **Prompt doesn't appear right after logon:** the service starts
  before the UI companion; wait a few seconds and launch the app again.
- **Ctrl+Alt+L does nothing:** another app owns the combination, or the
  toggle is off. Check `ui_hotkey.log` next to the UI executable.
- **Device shows offline:** check the `SecureAppLockerRemoteAgent`
  service is running and the PC has internet; commands fail fast
  rather than queue. Re-pair with a fresh code if the credential was
  revoked.
- **Forgot the master password:** use the recovery code in Manager's
  login/recovery dialog (offline, no internet needed). Forgot both?
  An administrator must uninstall/purge and reinstall — by design there
  is no back door.
- **Forgot a web-app password:** an admin resets it in Users. Forgot
  the only admin password? See the recovery notes in
  [docs/PRODUCTION-CHECKLIST.md](docs/PRODUCTION-CHECKLIST.md).
- **SmartScreen / antivirus warnings:** expected while unsigned;
  verify you got the installer from your own CI/release.

Support is best-effort and personal: this is a private deployment, not
a commercial product. Design and internals:
[docs/DESIGN.md](docs/DESIGN.md). Release history:
[CHANGELOG.md](CHANGELOG.md).

## Development

Windows components build in GitHub Actions (`windows-latest`,
self-contained win-x64 publish of Service/Manager/UI/RemoteAgent, plus
the Inno Setup installer). Binary icons are generated at build time by
`scripts/generate-icons.py`, not stored in git. Relay logic tests:
`cd cloudflare/relay-worker && npm test`. Translation files live in
`Languages/` (single-file JSON, English fallback, live Reload in
Manager → Language; validate with `scripts/Validate-Languages.ps1`).

## Attribution & license

AppLock by Biplop is based on
[osmanonurkoc/SecureAppLocker](https://github.com/osmanonurkoc/SecureAppLocker)
by Osman Onur Koç, used under the MIT License — see [LICENSE](LICENSE).
This version (hotkey lock, security hardening, remote relay + web app,
user management, installer, rebrand) is a private personal derivative
and is not affiliated with or supported by the upstream project.
