# Seamless architecture decision (2026-12-24)

User authorized a full rewrite if that is the smart call, top priority
seamless local lock/unlock, remote secondary.

## Decision: targeted rewrite of the hot paths, not a from-scratch rewrite

A clean rewrite was rejected for one concrete reason: this codebase's
hard parts are not the features, they are the proven-in-CI/live
privilege-boundary contracts (SCM PID pipe guard, allow-only service
DACL + native WRITE_DAC relax, drain-before-dispose pipe replies,
fail-closed uninstall, config corruption handling). Each took a failed
release to learn. A rewrite re-rolls all of them with no Windows
machine in the loop to catch regressions — that is how you get *more*
jitter and lockouts, not fewer. The fork origin no longer matters:
the hot paths below are now ours and redesigned; the plumbing that
already works is kept.

What other Windows app lockers do (researched 2026-12-24): SYSTEM
service + interactive UI split (same as ours), fast window/process
loops (0.1 s) rather than slow polling, direct TerminateProcess,
process-DACL anti-termination, PBKDF2 ~100k. None of the credible
ones use a kernel driver or IFEO debugger interception for consumer
app locking; ETW/WMI process-start events are either heavyweight
(WMI) or require elevation/session plumbing with worse latency
variance than a tight poll with cheap per-tick work. Polling is not
the jitter source — expensive per-tick work and kill+relaunch are.

## Jitter sources found and fixed in v1.2.5

1. **Kill + relaunch on every unlock** (biggest): detected app was
   killed, password prompt shown, app relaunched from scratch after
   unlock (splash, state loss). Now: **suspend** the process
   (NtSuspendProcess) the moment it is detected, prompt, and
   **resume the same process** on correct password
   (`SUCCESS_RESUMED` reply; UI skips relaunch). Cancel, prompt
   expiry (2 min), and any relock kill the suspended process.
   Suspend-denied targets fall back to kill+relaunch. Trade-off,
   stated honestly: while the prompt is up, a determined user with
   Process Explorer could resume their own suspended process;
   explicit lock/cancel/expiry still force-closes.
2. **300 ms default poll** → 100 ms default, and per-tick cost cut:
   direct-name match is a precomputed dictionary; version-info
   metadata verdicts are cached per exe path instead of re-reading
   FileVersionInfo for every new process.
3. **Prompt password wiped on re-trigger** (double-click while
   typing): same-app re-trigger now just refocuses.
4. **Settings round-trip resetting prompt state**: a failed
   GET_UI_SETTINGS no longer flips language or clears the lockout
   countdown.
5. PBKDF2 600k on the unlock path is kept (OWASP-grade; ~0.3 s is
   the security cost, and silent auto-unlock already overlaps it
   with typing). Lowering it to feel faster would weaken the master
   key against offline attack — not a good trade.

## Production bugs fixed in the same pass

- Session-lock detection was inverted (Win+L never relocked;
  unlocking Windows force-closed apps). WTS lock=0, unlock=1.
- Corrupt config: `config.dat.bak` was written but never read;
  now recovered from and restored. Previously one torn write
  disabled protection *and* blocked uninstall/relax.
- `RunSc` could hang forever (unread stderr + ReadToEnd before
  timeout) while TAMPER_RELAX held the password gate — permanent
  unlock lockout. Both streams drained, timeout enforced, kill on
  expiry. RelaxAll now pauses the watchdog only after success and
  confirms the agent actually stopped.
- UI watchdog killed the legit UI when its image path was
  unreadable (kill/relaunch loop).
- Renamed protected app that could not be inspected got permanent
  safe verdict; now retried, never cached safe on failure.
- Disk-side config changes left stale immunity caches; security-
  relevant changes now clear them. `_appConfig` is volatile.
- Lockout state clamped (skewed clock/tampered file could lock out
  forever). Explicit lock clears USB unlock.
- Manager recovery dialog crashed on service-unreachable
  (async-void, dead false branch, deferral never completed).
- Relay: lock-all rate-limited; changed-status spam floored at
  1 write/s/device.
- Installer: tamper layers restored before silent-failure raise;
  password temp file written UTF-8 (helper reads UTF-8);
  service-state parsing no longer depends on the localized
  `STATE` label.

## Known remaining risks (not fixed, by decision)

- An elevated process can still disable protection via
  UPDATE_CONFIG (admin token only, no master proof) or by editing
  config.dat (Administrators have FullControl). Fixing this properly
  means master-proof on config writes + SYSTEM-only config folder +
  Manager reading config over the pipe — a real redesign of the
  Manager contract that must be live-tested step by step, not
  bundled into this pass. A knowledgeable admin can always take
  ownership regardless; this stops casual tools, not admins.
- Relay transiently learns the master password on remote unlock
  (never stored/logged). E2E encryption to an agent key needs a
  protocol v2 with re-pairing; remote is secondary per user.
- Service-down management lockout (Manager login needs the pipe).
- Local `.github/workflows/build.yml` is stale vs the remote
  (remote builds installer + pipe test; local copy does not).
  Do not push the local workflow over the remote one.

## Needs live Windows proof (v1.2.5)

Suspend/resume unlock (app resumes instantly, no second instance),
cancel kills suspended app, prompt expiry kills it, hotkey lock
force-closes running + suspended apps, Win+L relocks and unlocking
Windows does NOT force-close, wrong password, relay lock/unlock,
IObit force-uninstall attempt, hidden from uninstall lists,
upgrade over 1.2.4 preserving config/pairing.
