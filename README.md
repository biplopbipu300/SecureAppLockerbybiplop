

# 🔒 SecureAppLocker

A lightweight, system-level application locker for Windows. Built with a modern **WinUI 3** interface and a robust background NT Service, it intercepts and locks specified applications instantly, requiring a master password for access.

Designed with a **"Fail-Secure"** architecture to prioritize your privacy and keep your personal apps strictly personal.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows_10%20%7C%2011-0078D4.svg)]()
[![Framework](https://img.shields.io/badge/.NET-10.0-512BD4.svg)]()
[![UI](https://img.shields.io/badge/WinUI-3.0-0078D4.svg)]()

## 🔀 This fork (private personal version)

This is a private, personal version based on
[osmanonurkoc/SecureAppLocker](https://github.com/osmanonurkoc/SecureAppLocker)
(MIT — see [LICENSE](LICENSE); upstream credit to Osman Onur Koç).
It is not affiliated with or supported by the upstream project.
Design notes live in [docs/DESIGN.md](docs/DESIGN.md).
Binary icons are not stored in git; they are generated at build time by
`scripts/generate-icons.py` (CI does this automatically).

**Added so far**

- **Hotkey lock:** press **Ctrl+Alt+L** anywhere to lock now — cancels any
  timed pause and re-arms all protected apps immediately. Toggle it in
  Manager → Protection → *Hotkey Lock*. If another app already owns the
  combination, registration fails gracefully and is logged to
  `ui_hotkey.log` next to the UI executable.
- **Security hardening (phase 2):** configuration changes are accepted
  only from an elevated administrator Manager (admin-only config-pipe
  ACL plus impersonation check in the service — a standard user can no
  longer rewrite the config over IPC); master password and recovery
  code are stored as PBKDF2-HMAC-SHA256 hashes (600k iterations,
  legacy DPAPI values upgrade automatically on first successful
  login); and there is **no default password** — first launch forces
  setting a master password and recovery code, with protection off
  until then.

- **Remote lock/unlock from anywhere (phase 3):** a cloud relay
  serves a dedicated
  installable web app (PWA) and routes ECDSA-signed, 60-second
  commands to paired Windows PCs running `SecureAppLocker.RemoteAgent`
  (outbound connection only, no inbound ports). Pairing is a one-time
  code from the web app entered in Manager → Protection → Remote
  Access. Locking is one tap (per device or lock-all); unlocking
  requires that PC's master password, verified on the PC with the
  usual failed-attempt lockout — the relay never stores it and cannot
  unlock by itself. Two interchangeable relay implementations, same
  API/PWA/security: **Cloudflare Workers + Durable Objects**
  (`cloudflare/relay-worker`, completely free, no card, see
  [docs/CLOUDFLARE-RELAY.md](docs/CLOUDFLARE-RELAY.md)) or
  **self-hosted ASP.NET Core + Docker** (`SecureAppLocker.Relay`,
  see [docs/RELAY-DEPLOY.md](docs/RELAY-DEPLOY.md)). The agent
  auto-selects its transport (raw WebSocket vs SignalR) at pairing.
- **User management (phase 3):** the owner is admin; admins create
  users, assign devices, and set per-user view/lock/unlock
  permissions. Every remote action is audit-logged.

- **Windows installer (phase 4):** Inno Setup script
  (`installer/SecureAppLocker.iss`, see
  [docs/INSTALLER.md](docs/INSTALLER.md)) installing Service, Manager,
  UI and RemoteAgent to Program Files, registering both services as
  SYSTEM auto-start with restart-on-failure, locking
  `%ProgramData%\SecureAppLocker` to SYSTEM + Administrators,
  autostarting the UI companion for all users, adding Start Menu /
  "Run via SecureAppLocker" context-menu entries, and accepting
  silent enrollment (`/ENROLL=<code> /RELAYURL=<url>`) for deploying
  to several PCs. Implemented, pending first ISCC/CI build and
  clean-VM verification.

**Roadmap**

- Service-verified uninstall password (uninstall currently requires
  administrator; see docs/INSTALLER.md for why a fake check was not
  shipped) and code signing to remove SmartScreen warnings.
- QR pairing, passkey login, and encrypting unlock payloads to a
  per-device key so even a compromised relay cannot observe them.
- Super clean, fast, beautiful UI/UX throughout (native WinUI 3 on
  Windows, lean installable web app for remote control).

---

## 🛡️ SECURITY NOTES

**IMPORTANT PLEASE READ:**
This software is designed to enforce application locking on shared or personal computers. While it employs strong system-level defenses, it is important to understand its boundaries based on Windows user privileges.

**🛡️ Standard User Protection (Highly Secure):**
For a standard, non-admin Windows account, this locker is virtually unbreakable:
* **Service-Level Execution:** The core watchdog runs as a Windows NT Service under the `SYSTEM` account. A Standard User cannot stop, pause, or kill this service via Task Manager.
* **ACL File Protection:** Configuration files and encrypted password hashes are protected by strict Access Control Lists (ACLs). Standard users cannot read, modify, or delete the lock rules or password files to bypass the system.

**⚠️ Local Administrator Bypasses & Mitigation:**
Because the Windows OS inherently grants ultimate control to Local Administrators, a user with Admin privileges theoretically has the power to bypass this software. Historically, an admin could bypass the locker by taking ownership of configuration folders, altering registry keys, or disabling the NT Service via `services.msc`.

To combat this, the **System Tools Hardening** feature allows you to comprehensively lock down the operating system. When enabled, SecureAppLocker actively blocks access to the entire suite of core OS utilities an admin would need to safely dismantle the service, including:
* Command Prompt, PowerShell, and Windows Terminal
* Registry Editor (`regedit.exe`)
* Microsoft Management Console (`mmc.exe` and `services.msc`)
* System Configuration (`msconfig.exe`)
* Task Manager (`taskmgr.exe`)

While the core background service is designed to trigger a system BSOD if forcefully terminated (neutralizing brute-force process kills), an administrator could normally bypass this defense by gracefully stopping the service via Task Manager or `services.msc`. By placing all of these administrative tools behind the Master Password, System Tools Hardening effectively seals off these vulnerabilities. With these tools secured, booting Windows into Safe Mode (which prevents third-party services from starting) remains the only viable bypass route for a local administrator.

*(Note: uninstalling requires administrator rights. A service-verified uninstall password is planned; this build does not have one — see docs/INSTALLER.md.)*

**USE CASES:**
* **✓** Parental controls (Highly effective if the child uses a Standard Windows account)
* **✓** Privacy from roommates, friends, or family sharing the PC
* **✓** Personal productivity (blocking distracting apps)

**NOT SUITABLE FOR:**
* **✗** Corporate/business endpoint security
* **✗** Protecting highly sensitive/financial data from malicious IT experts
* **✗** Full disk/file encryption (it only locks the app executable, not the raw files on the disk)

---

## ✨ Key Features

* **🎛️ Master Protection Switch & Timed Pause (Auto-Rearm):** Toggle the Master Protection Switch in the Protection tab to turn all locks on or off, or pause protection for **5, 15, 30, or 60 minutes**. The background service tracks the timer, so protection turns back on automatically even if Manager is closed. Activity logging can be toggled separately in the **Backup & Logs** tab, with an **Open Audit Log** button to open `audit.log` directly.
* **🔓 Auto-Unlock on Password Match:** Optionally enable automatic unlocking in the **Protection** tab so apps unlock as soon as the entered password matches, without pressing Enter.
* **🔌 Hardware USB Key Unlock:** Register one or more USB drives as physical unlock keys. Each key writes a hidden 256-bit `.salkey` file bound to the drive's Volume GUID and storage hardware ID. While an authorized drive is plugged in, password prompts are bypassed; unplugging it clears all active unlock caches immediately.
* **📦 Portable Configuration Backup (Export / Import JSON):** Export and import your protected apps, System Hardening state, trusted exceptions, and general settings as JSON with **Merge** or **Replace All** modes. Master password hashes, recovery keys, and USB keys are excluded from backups.
* **📋 Start Menu App Picker:** Pick installed Win32 apps from the built-in Start Menu scanner with search and multi-select, or browse for any `.exe` manually.
* **🛡️ System Tools Hardening:** Instantly protect critical operating system binaries to prevent local administrators from easily bypassing the locker.
* **🔒 Strict Parent-Child Process Validation:** The background service uses NTDLL to trace the execution tree of any launched process. If a protected application is spawned by a parent process that is currently unlocked or explicitly trusted, the password prompt is bypassed. This ensures legitimate wrapper scripts and background environments function uninterrupted, while unauthorized invocations remain blocked.
* **🔍 Audit Logging & Trusted Exceptions UI:** Gain precise control over when locked applications can be invoked by other programs. When an unauthorized background call is intercepted (e.g., a browser extension calling `cmd.exe`), the service silently blocks the process and logs the event instead of throwing a password prompt. You can review these logs in the "Audit Logs" tab and choose to "Trust Parent" or "Trust Command" to selectively whitelist specific executions. You can also use the "Clear All" or individual "Ignore" buttons to manage and clean up your log history.
* **✳️ Wildcard (\*) Support:** The Trusted Exceptions system fully supports wildcard characters. Instead of constantly updating exception lists for dynamically changing installer paths (e.g., `VSCodeUserSetup-x64-1.132.0.tmp`), you can define a rule using an asterisk like `VSCodeUserSetup-*.tmp`. The engine securely converts this into a regex pattern to grant seamless access to future updates while keeping your ghost process lists clean.
* **🖱️ Context Menu "Trusted Run":** A "Run via SecureAppLocker" option is integrated directly into the Windows right-click context menu. This allows you to launch any executable with a temporary, one-time "Parent Immunity" after verifying your master password, supporting both standard and elevated administrator privileges. Once the application closes, the temporary clearance vanishes.
* **🛡️ Elevate from Password Prompt:** Check the **Run as Administrator** option directly inside the password prompt to launch an unlocked application with elevated privileges in a single step, while keeping the standard unlock timeout active.
* **⚡ Smart Metadata Detection:** Does not just rely on easily spoofable `.exe` file names. It extracts and verifies the `OriginalFilename` and `ProductName` directly from the executable's metadata to prevent simple rename bypasses.
* **⏱️ Granular Timeout Controls:** Temporarily unlock specific apps for a custom duration (e.g., 5, 15, or 60 minutes), or use "Global Unlock" to freely use all protected apps for a defined time window.
* **🔄 State Management & SafePID Resets:** Internal process caching is strictly maintained. SafePIDs and active application immunities are immediately purged and reset whenever the configuration is updated or the Windows session is locked, ensuring no permissions linger.
* **⚙️ Adjustable Micro-Polling:** Control the background service's process scanning interval directly from the UI. Find your perfect balance between CPU performance and millisecond-level instant locking.
* **🔒 Zero-Trust Session Lock (Auto-Reset):** Integrates tightly with Windows Terminal Services (WTS). The moment you lock your Windows session (Win+L), all active unlocked app caches are instantly wiped. Your apps are immediately secure when you step away.
* **🧱 Fail-Secure Architecture:** If the user forcefully closes the password prompt (UI), the background service enters *Lockdown Mode*. Protected apps will be instantly killed without a prompt, locking out the user completely until the UI is manually restarted.
* **🔌 Session-Independent IPC:** Uses robust Named Pipes to communicate securely between the SYSTEM-level background service (Session 0) and the user-level UI (Session 1).
* **🔑 Offline Recovery & Uninstaller Protection:** Generates a locally encrypted DPAPI recovery key so you can reset your Master Password without needing an internet connection. Furthermore, the installer demands a custom uninstall password to stop unauthorized removals.
* **🌍 Dynamic Multi-Language Support:** Switch the interface language for both Manager and the Password Prompt live from the **Language** tab using single-file external JSON translations in the `Languages` folder. Missing keys automatically fall back to built-in English, and translators can test edits instantly via the **Reload** button.
* **🎨 WinUI 3 Settings-Style UI & Update Checks:** A horizontal Windows 11 Settings-style dashboard with Mica backdrop, split navigation (`Apps`, `Protection`, `USB Keys`, `Password`, `Backup & Logs`, `Audit Logs`, `Language`, and `About`), and built-in GitHub Releases update checking.

## 🚀 Getting Started

### System Requirements
* **OS:** Windows 10 (Version 1809 or later) or Windows 11.
* **Privileges:** Local Administrator rights are required to install and run the background service.

### Initial Setup & Installation
1. **Download:** Grab the latest installer from the **Releases** page.
2. **Install:** Run the setup as administrator. It installs the UI components and registers the `SecureAppLockerService` and `SecureAppLockerRemoteAgent` background services with Windows. Optionally pair the PC during install with a one-time code from the web app (or later in Manager). There is no uninstall password in this build; uninstalling requires administrator rights.
3. **First Launch:** Open **SecureAppLocker Manager** from your Start menu (it runs elevated). There is **no default password**: first launch forces you to set a master password and shows a generated recovery key — save that key somewhere safe offline.
4. **Add Protected Apps:** Protection is **OFF** until you turn the Master Protection Switch on. Use **Select from Start Menu...** to pick installed Win32 apps from a searchable list, or click **Browse & Add Executable...** to add any `.exe` manually. The manager automatically reads the executable's internal metadata for accurate tracking.

## 🧠 How It Works (Under the Hood)

Windows has strict boundaries between background services and the user's desktop interface (Session 0 Isolation). SecureAppLocker elegantly solves this by splitting the workload:
1. **The Watchdog (NT Service):** Runs silently as `SYSTEM`. Its only job is to aggressively monitor processes. When a locked app is launched, it kills it instantly and sends a signal through a Named Pipe.
2. **The UI Companion:** Runs in the user's session. It listens for the service's signals and displays the modern WinUI 3 password prompt. If authenticated, it tells the service to whitelist the app temporarily.

### ⚠️ Known Behaviors & Best Practices

*   **Startup Synchronization Delay:** Because the core watchdog runs at the system level (`SYSTEM`), it initializes and begins protecting your computer before you even log into Windows. However, the Password Prompt UI (`SecureAppLocker.UI`) is a user-level application triggered via the Windows Registry upon login. This creates a brief timing gap. If you attempt to launch a protected application immediately after logging into Windows, the service will instantly lock and kill the app, but the password prompt UI may not appear right away because it is still booting up in the background. If this happens, simply wait a few seconds for your startup programs to load, and try launching the application again.
*   **Initial Launch Arguments & Elevation Loss:** The default double-click Password Prompt UI cannot capture original launch arguments or automatically preserve an initial "Run as Administrator" request from the intercepted launch. Once authenticated, the UI launches the application without the original parameters. If you need elevated privileges, check the **Run as Administrator** box directly inside the password prompt before unlocking. To launch an application with custom command-line arguments or one-time parent immunity, use the **"Run via SecureAppLocker"** right-click context menu option instead.
*   **Handling Bulk Package Managers (Winget, Scoop):** When using command-line package managers to perform bulk application upgrades, the operating system often breaks the process tree by delegating the actual installation tasks to background OS services or COM objects. Because of this broken chain, parent-child immunity cannot reliably propagate to the extracted setup files. If you have **System Tools Hardening** enabled, these bulk updates will likely be intercepted and blocked. Use the **Temporary Pause (Auto-Rearm)** buttons (for example, 15 or 30 minutes) in the Manager **Protection** tab before running bulk upgrades with Winget, Scoop, or similar tools.

## 🤖 Development & Vibe Coding

**Full Transparency:** This project was brought to life with the support of **"vibe coding"** (roughly 50% AI assistance).

However, do not let that fool you. This is not raw, unchecked output. Every single line of code was meticulously reviewed, manually refactored, and heavily battle-tested. The application underwent long-duration stress tests, edge-case evaluations, and complex IPC/Session 0 deadlock scenarios to ensure maximum stability, zero memory leaks, and a perfectly reliable "fail-secure" environment.

## 🤝 Contributing & Bug Reports

Contributions, feature requests, translations, and bug reports are highly welcome!
* **Found a bug?** The Windows process architecture can be tricky across different setups. Please open an **Issue** with steps to reproduce, and specify your Windows version.
* **Want to contribute?** Feel free to fork the repository, create a feature branch, and submit a **Pull Request**.

### 🌍 Adding or Updating a Translation

SecureAppLocker uses single-file flat JSON translations with automatic English fallback. No coding tools or recompilation are required.

👉 **[Read the step-by-step Translation Guide on the Wiki](https://github.com/osmanonurkoc/SecureAppLocker/wiki/Translation-Guide)** (covers Notepad editing, live testing, browser-only Pull Requests, and an Issue fallback).

Quick checklist before opening a Pull Request:
1. Copy `Languages/en.template.json` to `Languages/<code>.json` using the language's [ISO 639-1 code](https://en.wikipedia.org/wiki/List_of_ISO_639_language_codes), update `meta` (keep `version` current and preserve original authors when updating an existing file), and translate the values under `strings`.
2. **Quality & fit:** Do not submit raw, unreviewed machine translations, and keep button and tab labels concise so text does not overflow.
3. **Test live (required):** Drop the file into **Language > Open Languages Folder**, click **Reload**, and check every tab in Manager plus the password prompt.
4. **Validate (required for PRs):** Run the validation script from the repository root (compatible with built-in Windows PowerShell 5.1 and PowerShell 7) and confirm there are no errors. GitHub Actions also runs this check automatically on translation PRs:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\Validate-Languages.ps1
   ```

## 📄 License

This project is licensed under the [MIT License](LICENSE).

----------

*Created by [@osmanonurkoc](https://osmanonurkoc.com)*
