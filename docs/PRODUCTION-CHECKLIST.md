# Production checklist — AppLock by Biplop (formerly SecureAppLocker)

The go/no-go gate for calling 1.0.0 "production ready" and rolling it
out to other PCs/users. Work top to bottom; check items off with date
+ initials. **Status snapshot: 2026-12-12.** Other agents may be fixing
code in parallel — the integrator reconciles this file against the
final build before sign-off.

Evidence key used in the feature matrix:

| Code | Meaning |
|---|---|
| `WIN` | Verified manually on the owner's Windows PC (2026-12-12: forced password+recovery setup, Notepad password prompt, Ctrl+Alt+L re-lock) |
| `CI` | Compiles green in GitHub Actions Windows CI (builds #4 hardening, #6 relay/agent; zero warnings) — compile evidence only, not behavior |
| `AUTO` | Automated logic tests pass (`cloudflare/relay-worker` test suite: one-time pairing, offline fail-fast, signed-envelope verification, lock-only user blocked from unlock, revocation kills credential, unlock password never stored) |
| `LIVE` | Deployed and responding (Cloudflare relay `healthz` OK at `applockbybiplop.biplopbipu300.workers.dev`; admin setup was still pending at last check) |
| `—` | No test evidence yet |

---

## 1. Release artifact

- [ ] CI build **#14** (first build after the Inno Setup `#13#10`
  preprocessor fix) is green **and** produces the
  `SecureAppLocker-Setup-x64` installer artifact. Record build number,
  commit, artifact name/size: __________
- [ ] Installer file is named/stamped **1.0.0**
  (`SecureAppLocker-Setup-1.0.0.exe`, AppVersion 1.0.0) — not 0.1.0
  and not a date-stamped version. *(Integrator: installer `.iss`
  default and workflow `version_tag` default still say 0.1.0 as of
  this writing; the release build must pass 1.0.0 explicitly or the
  defaults must be bumped. Update: installer `.iss` default is now
  1.0.0; workflow default still to confirm — integrator owns it.)*
- [ ] Manager → About shows **Version 1.0.0** (runtime value from
  assembly informational version, not the XAML placeholder).
- [ ] Download the exact artifact that will be deployed and use that
  file for every test below (no rebuilding between test and rollout).

## 2. Clean-VM install

On a clean Windows 10/11 x64 VM (snapshot first), as admin, using the
release artifact:

- [ ] Interactive install: modern wizard, no directory page, optional
  desktop-shortcut task, enrollment page can be left blank, "Open
  Manager" finish option works. Note any SmartScreen/AV prompt text.
- [ ] Services: `sc.exe qc SecureAppLockerService` and
  `sc.exe qc SecureAppLockerRemoteAgent` → `AUTO_START`, `LocalSystem`,
  correct `C:\Program Files\SecureAppLocker\...` paths, both
  `RUNNING`; `sc.exe qfailure` shows restart actions (5s/10s/30s).
- [ ] ACLs: `icacls "%ProgramData%\SecureAppLocker"` → only SYSTEM +
  Administrators full control. Standard user opening the folder is
  denied; `C:\Program Files\SecureAppLocker` is not user-writable.
- [ ] Tray icon appears at logon; right-click an `.exe` → "Run via
  SecureAppLocker" entry exists; Start Menu entry exists.
- [ ] Installed size and installer download size recorded: __________

## 3. Admin creation + Cloudflare account security

- [ ] Open <https://applockbybiplop.biplopbipu300.workers.dev> and
  complete **Create admin account** (works exactly once — do this
  before sharing the URL with anyone). Strong unique password,
  stored in a password manager.
- [ ] Confirm setup is now locked: sign out, reload — login form only,
  no setup form; second setup attempt is rejected (409).
- [ ] Cloudflare account: strong unique password + **2FA enabled**,
  recovery codes saved offline. (This account holds the relay DB,
  signing key and all pairings — it *is* the keys to the relay.)
- [ ] GitHub account (repo + CI) also has 2FA; repo stays private.

## 4. Pairing + remote sequence (end to end, in this order)

Use the clean VM (or a spare PC) + a phone browser/PWA:

- [ ] **Pair:** web app → Pair device → assign to admin, view+lock+
  unlock → generate code → Manager → Protection → Remote Access →
  relay URL + code → Pair this PC. Device appears **online** within
  seconds with correct status pill. Pairing code cannot be reused;
  an expired (>10 min) code is rejected.
- [ ] **Remote lock:** unlock something locally (or pause), then Lock
  from the web app → protected app prompts again on the PC; Activity
  tab shows the lock with actor + result; status pill updates live
  without manual refresh.
- [ ] **Remote unlock:** Unlock with **wrong** master password →
  rejected, counts toward lockout; repeat to lockout → web app shows
  locked-out message with seconds; after expiry, Unlock with correct
  password at each duration chip (5/15/30/60) → pill shows
  "Unlocked until …", apps open without prompt, and protection
  re-arms when the window expires. Ctrl+Alt+L and Win+L each wipe a
  live remote unlock immediately.
- [ ] **Remote pause:** Pause with **wrong** master password →
  rejected, counts toward the same lockout as unlock; Pause with
  correct password (15 min) → pill shows "Paused until …", apps open
  without prompt, Activity shows `remote_pause`; Extend pause works;
  Lock (web), Ctrl+Alt+L and tray Lock Now each clear a live pause;
  pause auto-rearms at expiry; restarting the service mid-pause keeps
  the pause (persisted); saving unrelated Manager settings while
  paused does not clear it. A lock-only user has no Pause button and
  a direct API pause returns 403.
- [ ] **Self-service password change:** sign in on two browsers;
  Account → Change password with wrong current → rejected; correct
  current + new password → this browser stays signed in, the other
  is signed out, old password login fails, new one works; Activity
  shows `password_changed` (ok + failed).
- [ ] **Lock all:** with ≥2 paired PCs online (or 1 online + 1
  offline), Lock all → toast reports correct "Locked X of Y".
- [ ] **Offline:** stop `SecureAppLockerRemoteAgent` (or disconnect
  network) → device shows offline/last-seen within ~1 minute; Lock
  and Unlock fail fast with an offline message (no hang, nothing
  queued); restart service/reconnect → back online, and **no queued
  command executes** on reconnect.
- [ ] **Permissions:** create a test user; assign the PC with
  view+lock only (no unlock) → user sees device, Lock works, no
  Unlock button, and a direct API unlock attempt returns 403.
  Unassign → user sees no devices. Disable the user → their session
  dies / login rejected. Reset their password → old password fails,
  new one works. Delete the test user.
- [ ] **Revoke:** Manage → Unpair device → agent clears pairing,
  reconnect is rejected, device disappears; re-pair with a fresh code
  works. Also test Manager-side **Unpair** button.
- [ ] **Audit:** Activity tab contains pair/lock/unlock (ok + failed)/
  lock-all/permission/revoke entries with correct actor, device,
  time, result; a non-admin user sees only their own actions.

## 5. Standard-user bypass test

As a **standard (non-admin)** Windows user on the test PC, with
protection on and Notepad (or similar) protected:

- [ ] Protected app prompts; wrong passwords lock out; Cancel leaves
  the app locked (not launched).
- [ ] Cannot stop/pause/kill either service (Task Manager,
  `services.msc`); cannot write/delete
  `C:\Program Files\SecureAppLocker` or
  `%ProgramData%\SecureAppLocker`; cannot read `config.dat`.
- [ ] Cannot change configuration via Manager (elevation prompt;
  cancelling it leaves config unchanged) and cannot uninstall
  (admin prompt).
- [ ] Renaming a protected exe (copy to a new name) still prompts
  (metadata match); launching it via a script/other app still prompts
  or is silently blocked + audit-logged per trusted-exceptions rules.
- [ ] With System Tools Hardening on: cmd/PowerShell/Terminal/regedit/
  mmc/services.msc/msconfig/Task Manager all prompt.
- [ ] Killing the UI companion → protected apps are killed without a
  prompt (fail-secure) until UI restarts; document actual behavior.

## 6. Reboot persistence

- [ ] Reboot the test PC → both services auto-start, tray companion
  autostarts at logon (also for a standard user), protection still
  enforced, pairing intact (device online in web app), protected-app
  list and settings unchanged, no password re-setup demanded.

## 7. Upgrade / uninstall

- [ ] **Upgrade:** run the 1.0.0 installer over an existing install
  (no uninstall first) → services stop/start cleanly, version
  updates, config + pairing + protected apps preserved, no duplicate
  services/shortcuts/autostart entries.
- [ ] **Silent install** on a fresh VM:
  `SecureAppLocker-Setup-1.0.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /RELAYURL=<url> /ENROLL=<fresh code>`
  → no UI, services running, device pairs itself and appears online.
  Plain silent install without enrollment also works.
- [ ] **Uninstall (keep data):** interactive uninstall → services
  gone (`sc.exe query` fails), autostart/context-menu/shortcuts
  removed, data-deletion prompt defaults to No; reinstall → settings
  + pairing restored.
- [ ] **Uninstall (purge):** silent uninstall with `/PURGE` removes
  `%ProgramData%\SecureAppLocker`; fresh install then demands
  first-run password setup again.

## 8. Backup & recovery

- [ ] **PC:** recovery code saved offline for every PC; test the
  recovery flow on the VM (Manager login → recovery → reset master
  password → old password dead, new one works, recovery code still
  valid or regenerated per current behavior — record which).
  Export config JSON; import it (Merge and Replace) on the VM and
  confirm apps/settings/hardening/trusted rules restore and password/
  recovery/USB keys are untouched.
- [ ] **Relay (Cloudflare):** accept and document: no free-plan
  export of Durable Object data. Recovery from account/Worker loss =
  recreate admin + users + re-pair every PC. Mitigation in place:
  Cloudflare 2FA (§3), list of users/devices/permissions kept offline
  so recreation is mechanical. Record that list's location: ________
- [ ] **Relay (self-host, if used):** back up the relay data directory
  (`relay-data.json` + `signing-key.pem`) and **test a restore** on a
  scratch host: users/devices/pairings survive, agents reconnect
  without re-pairing. Losing the signing key = re-pair everything.
- [ ] **Admin lockout:** know the recovery path if the only web-admin
  password is forgotten (Cloudflare: no reset endpoint by design —
  account-level recovery/redeploy + re-pair; self-host: data-dir
  surgery). Decide whether a second admin account is kept as break-
  glass: ________

## 9. Optional but recommended

- [ ] **Code signing:** obtain OV/EV or Azure Trusted Signing cert,
  sign installer + exes, confirm SmartScreen no longer warns on a
  clean VM. Until then, every install needs *More info → Run anyway*
  — brief users so they don't learn to click through warnings from
  anyone else. (Paid — conflicts with the $0 constraint; owner
  decision.)
- [ ] **Custom domain** for the relay (DNS on Cloudflare, free plan
  OK): set it **before** pairing PCs you care about — already-paired
  PCs keep the old address until re-paired. Re-test pairing + agent
  transport detection on the custom hostname (pairing response must
  still select WebSocket transport).
- [ ] PWA installed on the admin's phone (Add to Home Screen), opens
  standalone, shell loads offline, live status resumes on reconnect.

## 10. Go / no-go criteria

**GO** (roll out to the 4–15 users) only when **all** are true:

- [ ] §1 artifact exists, is stamped 1.0.0, and is the exact file
  tested in §2/§4–§7.
- [ ] §2 clean-VM install, §5 standard-user bypass, §6 reboot,
  §7 upgrade/uninstall all pass with no unresolved defects.
- [ ] §3 admin created + Cloudflare/GitHub 2FA on.
- [ ] §4 full remote sequence passes (pair → lock → unlock incl.
  wrong-password lockout → lock-all → offline fail-fast → permissions
  403 → revoke/re-pair → audit correct).
- [ ] §8 recovery code + config export tested; relay-loss recovery
  path documented and accepted by the owner.
- [ ] Every feature-matrix row below is either verified or explicitly
  accepted as a known limitation by the owner (initial + date).

**NO-GO** if any of: installer artifact missing/mis-versioned; a
standard user can bypass, stop services, or rewrite config; remote
unlock works without the PC master password or while offline-queued;
permissions are only hidden in UI but not enforced by the API;
revocation doesn't kill the credential; admin setup is still open on
a shared URL.

---

## 11. Feature matrix (complete, end to end)

Status as read from source on 2026-12-12. "Remaining verification" is
the exact step still needed; rows already verified say so. Flagged
⚠️ = stub / half-wired / known gap — integrator to reconcile after
parallel code fixes.

### 11.1 Installer

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Interactive install (wizard, fixed Program Files dir, no dir page) | Implemented | CI (apps compile); installer CI builds #9–#13 failed on Inno script, fix committed, build #14 unknown | §1 + §2 on clean VM |
| Service registration (both services, SYSTEM, auto-start, restart-on-failure) | Implemented | — | §2 `sc.exe qc/qfailure` checks |
| ProgramData ACL lockdown (SYSTEM+Admins) | Implemented | — | §2 `icacls` + standard-user denial |
| Tray autostart (HKLM Run, all users), Start Menu, optional desktop shortcut | Implemented | — | §2 + §6 (standard-user logon) |
| "Run via SecureAppLocker" Explorer context menu | Implemented | — | §2 right-click test |
| Enrollment during install (wizard page) | Implemented | — | Install with fresh code on VM → device online |
| Silent install + `/ENROLL` `/RELAYURL` | Implemented | — | §7 silent test |
| Upgrade in place (config/pairing preserved) | Implemented | — | §7 upgrade test |
| Uninstall (keep data default / `/PURGE`, silent uninstall) | Implemented | — | §7 both paths |
| Uninstall password | ⚠️ Not implemented (by design; admin required) | Documented | Owner accepts, or schedule service-verified check post-1.0 |
| Code signing / SmartScreen | ⚠️ Unsigned | Documented | §9 owner decision (paid cert vs $0 constraint) |
| Version stamp 1.0.0 | Implemented in `.iss` default (1.0.0; workflow default still to confirm) | Source read | Integrator confirms workflow passes/defaults 1.0.0; §1 check |
| ARM64 installer | Not implemented (x64 only) | Documented | Accept for 1.0 |

### 11.2 First-run setup & Manager access

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Forced master-password + recovery-code setup, no default password, protection off until enabled | Implemented | WIN | Re-confirm on clean VM (§2/§7 purge path) |
| Manager login gate (master password; recovery entry point) | Implemented | CI | Wrong password rejected; recovery path (§8); lockout behavior in Manager login — confirm it shares service lockout |
| Manager runs elevated (`requireAdministrator`) | Implemented | CI | Standard user gets UAC prompt; cancel = no config change (§5) |
| Single-instance Manager (tray re-activates existing window) | Implemented | — | Open Manager twice; tray double-click while open |

### 11.3 Manager — Apps page

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Select from Start Menu (search, multi-select) | Implemented | CI | Pick 2–3 real apps on VM, save, confirm prompts |
| Browse & Add Executable (metadata read) | Implemented | CI | Add portable exe; renamed copy still matched (§5) |
| Blocked Executables list (remove entries) | Implemented | CI | Remove app → no longer prompts after save |
| System Hardening Tools (Managed) list display | Implemented | CI | List matches hardening set when enabled |
| Save Configuration (authenticated config IPC) | Implemented | CI, WIN (config saved on owner PC) | Standard-user config-write attempt rejected + audit-logged (§5) |

### 11.4 Manager — Protection page

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Master Protection Switch (arm/disarm all) | Implemented | WIN (protection enforced) | Toggle off → apps open; on → prompt; persists across reboot (§6) |
| Temporary Pause 5/15/30/60m + Resume Now + auto-rearm | Implemented | CI | Pause 5m → apps open, status shows paused-until, auto re-arms at expiry with Manager closed; Resume Now re-arms instantly |
| System Hardening toggle | Implemented | CI | §5 hardening tool prompts; winget-style bulk update behavior noted |
| Unlock Mode: App Specific vs Global | Implemented | CI | Both modes: unlock one app, check other protected app behavior |
| Timeout Duration (0–1440 min) | Implemented | CI | Short timeout (1 min) expires and re-prompts |
| Process Scanning Interval (50–2000 ms) | Implemented | CI | 50 ms vs 2000 ms: lock latency + CPU sanity |
| Save Settings | Implemented | CI | Change + save + reopen Manager → values persisted |
| Auto-Unlock on Password Match toggle | Implemented | CI | On: correct password unlocks without Enter; wrong/partial never unlocks; off: Enter required |
| Hotkey Lock toggle (Ctrl+Alt+L) | Implemented | WIN | Toggle off → hotkey inert; on → re-locks; conflict case logs to `ui_hotkey.log` |
| Remote Access card: status text, relay URL + pairing code, Pair this PC, Unpair | Implemented | CI, AUTO (relay side) | §4 pair/unpair from Manager; bad code/URL error messages are clear |
| Failed Attempt Lockout toggle + Max Attempts (3–20) + Duration (1–60 min) + Save | Implemented | CI | Set 3 attempts/1 min → prompt, remote unlock and Manager login all lock out consistently |

### 11.5 Manager — USB Keys page

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Register USB drive (`.salkey`, volume GUID + hardware ID binding) | Implemented | CI | Register a real drive on VM; key file present; status shows connected |
| USB-present bypass; unplug re-locks immediately | Implemented | CI | Plug in → no prompts, tray/web status "USB unlocked"; unplug → prompts return, caches cleared |
| Key list / remove key / Refresh status | Implemented | CI | Remove key → that drive no longer bypasses; copied `.salkey` on another drive does not bypass |

### 11.6 Manager — Password page

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Change Password (current + new + confirm) | Implemented | CI | Wrong current rejected; after change old password dead everywhere (prompt, remote unlock, Manager login) |
| View Recovery Key (regenerates fresh code, hash-only storage) | Implemented | WIN (setup code shown) | Regenerate → old code invalid, new code resets password (§8) |
| Recovery reset flow (code + new password) | Implemented | CI | §8 end-to-end on VM; invalid code rejected |

### 11.7 Manager — Backup & Logs page

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Export JSON | Implemented | CI | Export contains apps/settings/hardening/trusted rules; contains **no** password hash/recovery/USB secrets (inspect file) |
| Import JSON (Merge / Replace All, summary dialog) | Implemented | CI | Both modes on VM (§8); malformed file rejected gracefully |
| File Activity Logging toggle | Implemented | CI | Off → audit.log stops growing; on → resumes |
| Open Audit Log button | Implemented | CI | Opens correct `audit.log` |

### 11.8 Manager — Audit Logs page

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Trusted Parents list (add via Trust Parent, remove) | Implemented | CI | Trust a parent → its launches bypass; remove → blocked again |
| Trusted Commands list (wildcard `*` support, remove) | Implemented | CI | Wildcard rule matches versioned filename; non-matching still blocked |
| Blocked Ghost Processes list (Refresh, Clear All, Ignore) | Implemented | CI | Trigger a background launch → entry appears with parent/cmdline; Ignore/Clear behave |

### 11.9 Manager — Language & About pages

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Display Language switch (live, Manager + prompt), Reload, language meta | Implemented | CI | Switch to Türkçe (`Languages/tr.json`) → Manager + prompt + tray localized; missing keys fall back to English; Reload picks up an edited file |
| Open Languages Folder | Implemented | CI | Opens the folder the app actually reads |
| About: version display + Copy version | Implemented (runtime version; XAML placeholder 1.2.0 overwritten) | CI | Shows 1.0.0 after version bump (§1) |
| About: Check for Updates / Download on GitHub | ⚠️ Half-wired: checker targets this fork's releases, but repo is private — unauthenticated API likely 404s | Source read | Test on VM; if it errors, fix (auth/skip) or accept + document; silent check on startup must not nag/error visibly |
| About: Links & Resources + License link | Implemented (repo/releases/issues/license → this fork; upstream kept as a labelled credit link, MIT attribution in tagline) | Source read | Verify each link opens the fork (repo is private — links need GitHub sign-in) |
| Language: Contribute link | Implemented (→ fork wiki Translation-Guide) | Source read | Verify wiki page exists on the fork |

### 11.10 Password prompt (UI companion)

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Prompt on protected launch (app name/path/icon, autofocus, topmost) | Implemented | WIN (Notepad) | A few real apps; prompt appears promptly after logon (§6 timing) |
| Correct password unlocks (per unlock mode/timeout); Enter/OK | Implemented | WIN | App-specific vs global + timeout expiry |
| Wrong password: error feedback, attempt counting, lockout countdown | Implemented | CI | Lockout UI counts down and blocks input; shared with remote attempts |
| Cancel / close prompt → app stays locked | Implemented | CI | §5 |
| Caps Lock warning | Implemented | CI | Toggle Caps Lock → warning shows/hides live |
| Run as Administrator checkbox | Implemented | CI | Unlock elevated app → actually elevated; standard unlock unaffected |
| Auto-unlock on match (when enabled) | Implemented | CI | See §11.4 |
| Trusted Run prompt variant (context menu, one-time parent immunity, elevation preserved) | Implemented | CI | Trusted-run an exe → runs once without adding to list; child processes per rules; next launch prompts again |
| Fail-secure when UI killed (apps killed, no prompt) | Implemented (upstream behavior) | — | §5 kill-UI test; recovery by restarting UI |
| Launch arguments of intercepted launch | ⚠️ Not preserved (documented limitation) | Documented | Accept; Trusted Run is the workaround |

### 11.11 Tray & hotkey

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Tray icon + status tooltip (active/paused/unlocked/USB/disabled, remaining time) | Implemented | CI | Drive each state, check icon/tooltip; Explorer restart re-adds icon |
| Tray menu: status line, Open Manager (default), Lock Now | Implemented (Lock Now shown whenever protection is active — paused/global/USB/app-specific unlocks; hidden only when disabled; re-lock while fully locked is a harmless cache wipe) | Source read | Test Lock Now from pause, global unlock, USB unlock and app-specific unlock; confirm hidden when protection off |
| Tray double-click opens/activates Manager | Implemented | CI | Installed subfolder layout + already-open case |
| Ctrl+Alt+L hotkey lock (cancels pause/unlocks) | Implemented | WIN | From pause, global unlock, remote unlock, USB unlock states; toggle off/on (§11.4) |
| Win+L session lock wipes unlock caches | Implemented | CI | Unlock, Win+L, log back in → prompt again |

### 11.12 RemoteAgent (PC side)

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Pairing redemption (code → device credential + pinned relay key, DPAPI storage, code cleared) | Implemented | AUTO (relay side), CI | §4; inspect `remote-agent.json` — no plaintext credential/code left |
| Outbound connection, reconnect/backoff, presence/status reporting | Implemented | CI | §4 offline/online; network drop + restore; relay restart |
| Transport auto-select (WebSocket for Cloudflare, SignalR self-host) | Implemented | AUTO, CI | Pair against both relays (§11.14) |
| Signed-envelope verification (expiry ≤60 s, nonce replay, bad signature) | Implemented | AUTO | Tamper/replay covered by tests; confirm agent rejects after revoke (§4) |
| Remote lock / remote unlock execution + lockout parity | Implemented | AUTO, CI | §4 full sequence on real PC |
| Remote pause execution (`REMOTE_PAUSE`, session-0 only, password gate + lockout, persisted `PausedUntilUtc`, unlock caches cleared) | Implemented | AUTO (relay envelope/permission/offline) | Windows/manual: §4 pause sequence on real PC (wrong password counts to lockout, pause survives service restart, LOCK_NOW/hotkey clears it, auto-rearm at expiry, open Manager save does not wipe it) |
| Revocation handling (clears pairing, stops reconnecting) | Implemented | AUTO | §4 revoke; agent doesn't hammer relay afterwards |

### 11.13 Web app (PWA)

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| First-run admin setup (exactly once) | Implemented | AUTO, LIVE (setup pending at last check) | §3 |
| Login / logout / session persistence; wrong-password + rate-limit behavior | Implemented | AUTO | Login on phone + desktop; logout kills session; 10-fail rate limit |
| Devices tab: cards, online/last-seen, status pills (locked/unlocked-until/paused/protection-off/USB/offline), owner name | Implemented | AUTO | §4 each pill state on real PC |
| Live updates (events WebSocket on Cloudflare, SSE self-host, polling fallback) | Implemented | AUTO | Status changes appear without refresh on both relays |
| Lock (per device) + toast result | Implemented | AUTO | §4 |
| Lock all (+ partial-failure count) | Implemented | AUTO | §4 with an offline device in the mix |
| Unlock sheet: password + duration chips 5/15/30/60, wrong-password and locked-out errors | Implemented | AUTO | §4 all durations + errors |
| Remote pause: Pause / Extend pause button (canUnlock only) reusing the unlock sheet in pause mode, `POST /api/devices/{id}/pause` on both relays | Implemented | AUTO (CF: lock-only 403 + denied audit, signed envelope type/minutes, password absent from audit, offline fail-fast) | Windows/manual: §4 pause sequence; ASP.NET relay pause against a SignalR-paired PC |
| Self-service password change: Account button + sheet (current + new + confirm, min 10), `POST /api/me/password` on both relays, other sessions invalidated, current kept | Implemented | AUTO (CF: wrong current 401 + audited, short new 400, old login fails / new works, other session 401, current session survives) | Manual: change password in PWA against both relays; second browser/device signed out; ASP.NET relay end-to-end |
| Pair device tab (admin): owner select, view/lock/unlock checkboxes, code + expiry + relay address display | Implemented | AUTO | §4; non-admin cannot see tab or call API |
| Users tab (admin): list, create (role select), reset password, disable/enable, delete; last-admin/self guards | Implemented | AUTO | §4 permissions sequence; guard messages clear |
| Device Manage (admin): reassign owner, edit permissions, Save assignment, Unpair | Implemented | AUTO | Change permissions → user UI + API reflect immediately |
| Activity tab: audit list (100), Refresh; admin=all, user=own | Implemented | AUTO | §4 audit checks |
| Permission-gated UI (buttons/tabs hidden) **and** API enforcement (403) | Implemented | AUTO | §4 direct-API checks |
| PWA install (manifest, icons, service-worker shell cache, offline shell) | Implemented | — | §9 install on Android + iOS Safari; offline open shows shell, API never cached |
| Mobile layout / touch targets / dark-light readability | Implemented | — | Phone pass: every tab + unlock sheet, no overflow |

### 11.14 Relays

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Cloudflare relay deployed (Workers + Durable Object, free plan, HTTPS) | Implemented | LIVE, AUTO | §3 + §4 against production URL; check dashboard metrics after a day (requests in hundreds, no error 1102 on login) |
| Cloudflare: pairing, signed commands, permissions, revoke, audit cap | Implemented | AUTO | §4 (production) |
| Relay parity: `assignmentPermissions` in DeviceDto (actual assignment or null) + setup-token (`SETUP_TOKEN` / `RELAY_SETUP_TOKEN`, `setupTokenRequired` in setup status) on both relays | Implemented | AUTO (CF assignmentPermissions + setup token); ASP.NET source parity | Manual: fresh ASP.NET relay with `RELAY_SETUP_TOKEN` set — setup form asks for token, wrong token 401, correct token creates admin; Manage form shows assignment (not admin) permissions against ASP.NET relay |
| Cloudflare custom domain (optional) | Implemented (config documented) | — | §9 if adopted; re-pair + transport check |
| Self-host relay (Docker Compose, Caddy HTTPS, `RELAY_TRUST_PROXY`, healthz) | Implemented | CI | Deploy on scratch host/VM; pair a PC via SignalR; §4 sequence abbreviated; backup/restore (§8) |
| Self-host free-VM stack (`deploy/`, Oracle guide) | Implemented | — | Only if adopted; note Oracle signup needs a card (breaks no-card rule) — Cloudflare is the default |
| Relay security: hashed passwords/sessions/credentials/codes, CSRF header, Secure HttpOnly SameSite=Strict cookie, rate limits | Implemented | AUTO | Spot-check headers/cookies in browser devtools on production |
| Account import between relays | ⚠️ Not supported (PBKDF2 100k vs 600k) | Documented | Accept; recreate users if switching relays |

### 11.15 Cross-cutting

| Feature | Status | Evidence | Remaining verification |
|---|---|---|---|
| Standard-user security (services, ACLs, config IPC auth) | Implemented | CI | §5 full bypass test — **release blocker if it fails** |
| Reboot persistence (services, tray, protection, pairing) | Implemented | — | §6 |
| Performance: prompt latency, hotkey-to-locked, remote round-trip, idle CPU | Implemented (design budgets) | — | Eyeball on VM + phone; note numbers: __________ |
| Accessibility: keyboard-only Manager/prompt/web, focus visibility, contrast | Partial (native controls; not audited) | — | Keyboard pass on prompt + web unlock sheet |
| Docs match product (README, DESIGN, INSTALLER, relay guides) | Done in 1.0.0 docs pass | — | Integrator re-checks after parallel code fixes land |
