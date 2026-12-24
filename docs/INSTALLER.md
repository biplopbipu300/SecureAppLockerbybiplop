# AppLock by Biplop Windows installer

One Inno Setup script (**Inno Setup 6.6 or newer** required to
build) — `installer/SecureAppLocker.iss` — produces
`SecureAppLocker-Setup-<version>.exe` (e.g.
`SecureAppLocker-Setup-1.2.6.exe`; the file/script names keep the
legacy SecureAppLocker name) containing the four Windows components
from the CI publish output. AppLock by Biplop was formerly
SecureAppLocker and is based on the original project by Osman Onur
Koç (MIT). Status: implemented; the clean-VM checklist below /
docs/PRODUCTION-CHECKLIST.md remain the verification gate. Do not
ship an installer that has not passed that checklist.

## What it installs

| Piece | Location | Notes |
|---|---|---|
| Service (watchdog) | `C:\Program Files\SecureAppLocker\Service\` | NT service `SecureAppLockerService`, SYSTEM, auto-start, restart on failure (5s/10s/30s, counter resets daily, `failureflag=1`) |
| RemoteAgent | `...\RemoteAgent\` | NT service `SecureAppLockerRemoteAgent`, same service settings; outbound relay connection only |
| Manager | `...\Manager\` | Start Menu shortcut (+ optional desktop shortcut task); runs elevated (`requireAdministrator` manifest) |
| UI companion | `...\UI\` | Tray + password prompt + Ctrl+Alt+L; autostart for **all users** via `HKLM\...\Run\SecureAppLockerUI` |
| Data | `%ProgramData%\SecureAppLocker\` | `config.dat`, `lockout.dat`, `remote-agent.json`, audit logs. ACL: **SYSTEM + Administrators full control, nobody else** |
| Context menu | Explorer, `.exe` files | "Run via AppLock by Biplop" → `SecureAppLocker.UI.exe --trusted-run "%1"` (the UI already implements Trusted Run; installer only registers the verb under `HKLM\Software\Classes\exefile\shell`) |

Decisions worth knowing:

- **x64 only, admin required, fixed install dir.** `PrivilegesRequired=admin`,
  `ArchitecturesAllowed=x64compatible`, directory page disabled and
  `{autopf}\SecureAppLocker` hard-coded. This is deliberate: SYSTEM
  services execute from the install folder, so it must never be a
  standard-user-writable path. (ARM64 would need its own publish +
  installer variant; not built today.)
- **Data-folder ACL is least-privilege, verified against the code:**
  the UI companion never reads `%ProgramData%\SecureAppLocker` (it
  talks to the service over named pipes), Manager is always elevated,
  and both services run as SYSTEM — so standard users need **no**
  access, not even read. The installer sets this via Inno `Permissions`
  plus a recursive `icacls` with well-known SIDs (`S-1-5-18`,
  `S-1-5-32-544`) so folders left over from manual test installs are
  locked down too; the service's `EnforceSecurityACLs()` remains as a
  startup backstop.
- **Upgrade = same AppId, in place.** Setup stops RemoteAgent then the
  watchdog (waiting up to ~30 s each), kills tray/Manager backstops,
  replaces files, re-points existing services with `sc config`
  (handles already-exists), reapplies ACLs, restarts services.
  `%ProgramData%` config and pairing are preserved.
- **Hidden from uninstallers.** Setup creates no Add/Remove
  Programs entry (`CreateUninstallRegKey=no`) and upgrading
  deletes the old entry, so IObit-style program lists never show
  the app. `unins000.exe` remains in the install folder; the
  supported path is Manager → About → Uninstall (master-password
  gated, uninstaller guard still applies). Honest limit:
  deep-scan tools walking Program Files/services can still find
  the files — hiding removes the listing, not the installation.
- **Clean install (opt-in, default off).** The wizard task
  "Clean install - delete existing settings, protected apps and
  pairing" (silent: `/CLEANINSTALL`, or `/TASKS=cleaninstall`)
  wipes `%ProgramData%\SecureAppLocker` (config + backup, lockout
  state, pairing enrollment, audit log) after the new binaries are
  in place and before services start, so first run is fresh: new
  master password in Manager, re-add protected apps, re-pair.
  When existing data is present, setup authenticates the master
  password (or recovery code) **before touching anything** —
  wizard prompt, or `/MASTERPASSWORD=` / `/UNINSTALLPASSWORD=`
  when silent — so clean install cannot bypass protection; a
  wrong/cancelled password aborts with the old installation
  untouched. If the installed files are missing but data remains
  (e.g. a force-uninstaller deleted the program folder), clean
  install fails closed: install normally first, then re-run setup
  with clean install. A wipe that cannot delete the old data is
  reported as a setup failure (silent setup exits non-zero) with
  the previous configuration left in place.
- **Uninstall** requires administrator **and the PC's master
  password**, then stops + deletes both services, kills UI/Manager,
  removes autostart/shortcuts/context menu, and asks whether to also
  delete `%ProgramData%\SecureAppLocker` (default **No**; silent:
  `/PURGE` to delete, otherwise kept).
- **Uninstall password.** The uninstaller checks the entered master
  password against the stored PBKDF2 hash (limited attempts — after
  repeated failures the uninstall is blocked), so a standard user
  who somehow gets an admin prompt still cannot remove protection
  without the master password. Silent uninstall passes it as
  `/UNINSTALLPASSWORD=<master password>` (see below). Honest limit:
  a Windows administrator can still delete the files/services
  manually — this raises the bar, it is not tamper-proof against
  admins.

## Pairing: after install, in Manager (silent pre-enrollment optional)

The installer has **no pairing page**. After installing, pair the PC
in Manager → Protection → Remote Access with a one-time code from
the web app (10-minute expiry, single use) and the relay address.

For silent deployment only, setup can still pre-enroll: with
`/ENROLL=` + `/RELAYURL=` it pre-writes
`%ProgramData%\SecureAppLocker\remote-agent.json` (`relayUrl` +
`pairingCode` + `deviceName`, camelCase as Manager/agent expect)
before starting RemoteAgent, which redeems it on first start and
clears the code. A relay URL alone never overwrites an existing
enrollment (that would unpair a working PC); supplying a fresh code
intentionally re-pairs.

Silent deployment (admin shell / deployment tool):

```bat
SecureAppLocker-Setup-1.2.6.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
    /RELAYURL=https://relay.example.com /ENROLL=<one-time-pairing-code>
```

Plain silent install without pairing (pair later in Manager):

```bat
SecureAppLocker-Setup-1.2.6.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

Silent uninstall requires the master password via
`/UNINSTALLPASSWORD=` (keep data / purge data):

```bat
"C:\Program Files\SecureAppLocker\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /UNINSTALLPASSWORD=<master password>
"C:\Program Files\SecureAppLocker\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /UNINSTALLPASSWORD=<master password> /PURGE
```

The pairing code is never written to the setup log by the script.
Caveats that remain true of any command-line secret: it is visible in
the process command line while setup runs and in shell/deployment
history — acceptable for a one-time 10-minute code; generate it
immediately before deploying, one code per PC.

## Building the installer

Prerequisites: **Inno Setup 6.6 or newer**, the four publish
folders and generated icons, exactly as CI produces them:

```powershell
python scripts\generate-icons.py
dotnet restore SecureAppLocker.sln -r win-x64
dotnet publish SecureAppLocker.Service\SecureAppLocker.Service.csproj       -c Release -r win-x64 --self-contained true --no-restore -o .\publish\Service
dotnet publish SecureAppLocker.Manager\SecureAppLocker.Manager.csproj       -c Release -r win-x64 --self-contained true --no-restore -o .\publish\Manager
dotnet publish SecureAppLocker.UI\SecureAppLocker.UI.csproj                 -c Release -r win-x64 --self-contained true --no-restore -o .\publish\UI
dotnet publish SecureAppLocker.RemoteAgent\SecureAppLocker.RemoteAgent.csproj -c Release -r win-x64 --self-contained true --no-restore -o .\publish\RemoteAgent
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" /DMyAppVersion=1.2.6 installer\SecureAppLocker.iss
# -> installer\Output\SecureAppLocker-Setup-1.2.6.exe
```

Optional defines: `/DPublishDir=<path>` (default `..\publish` relative
to `installer\`), `/DOutputDir=<path>` (default `installer\Output`).

### CI (GitHub Actions `windows-latest`)

Assumption, stated plainly: Inno Setup is **not guaranteed** to be
preinstalled on the `windows-latest` image (it has come and gone across
image versions), so the workflow installs it with Chocolatey only if
ISCC is missing — and the installed version must be **6.6 or newer**.
Reference YAML for the installer step in
`.github/workflows/build.yml` (keep the workflow and this doc in
sync):

```yaml
    - name: Build Installer (Inno Setup)
      shell: pwsh
      run: |
        $iscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
        if (-not (Test-Path $iscc)) {
          choco install innosetup -y --no-progress
        }
        $version = "${{ github.event.inputs.version_tag }}"
        if ([string]::IsNullOrEmpty($version)) { $version = "v1.2.4" }
        $version = $version.TrimStart('v')
        & $iscc "/DMyAppVersion=$version" installer\SecureAppLocker.iss
        if ($LASTEXITCODE -ne 0) { throw "ISCC failed with $LASTEXITCODE" }
```

Upload the installer as its own artifact (`SecureAppLocker-Setup-x64`):

```yaml
    - name: Upload Installer Artifact
      uses: actions/upload-artifact@v6
      with:
        name: SecureAppLocker-Setup-x64
        path: ./installer/Output/SecureAppLocker-Setup-*.exe
```

For releases, extend the existing `softprops/action-gh-release` step's
`files:` to also include the installer:

```yaml
        files: |
          SecureAppLocker-Release-${{ github.event.inputs.version_tag }}.zip
          installer/Output/SecureAppLocker-Setup-*.exe
```

## Size: why ~248 MB, and options

The publish artifact is ~248 MB because each of the four components is
published **self-contained**: each carries its own copy of the .NET 10
runtime, and Manager/UI additionally carry the Windows App SDK
(`WindowsAppSDKSelfContained=true`). Inno's LZMA2 solid compression
shrinks the *installer download* a lot (identical runtime DLLs across
components compress extremely well — expect roughly 60–90 MB; record
the measured size in docs/PRODUCTION-CHECKLIST.md §2), but installed
size stays ~248 MB.

Options, in order of recommendation:

1. **Keep self-contained (recommended for now).** Zero prerequisites on
   target PCs — important when installing on family/team machines the
   admin doesn't fully control. Disk is cheap; a broken install from a
   missing runtime is not.
2. **Framework-dependent publish** (`--self-contained false`, drop
   `WindowsAppSDKSelfContained`): each component shrinks to a few MB,
   but every PC then needs the .NET 10 Desktop Runtime **and** the
   Windows App SDK runtime preinstalled, or the installer must chain
   Microsoft's bootstrapper installers (more moving parts, reboot
   prompts, version drift). Worth it only if download size becomes a
   real complaint. Exact workflow change if chosen: replace
   `--self-contained true` with `--self-contained false` on all four
   publish steps **and** add runtime detection/chaining to the `.iss`
   first — do not ship the flag change alone.
3. **Single-file publish** (`-p:PublishSingleFile=true`): cosmetic
   (one exe per component), similar total size, slower cold start
   (self-extraction), and WinUI 3 single-file has known asset/XAML
   pitfalls. Not recommended.
4. **Trimming** (`-p:PublishTrimmed=true`): **do not.** Manager/UI
   csproj already pin `PublishTrimmed=False`; WinUI 3 + reflection-heavy
   XAML/JSON code paths break under trimming in ways that only show at
   runtime. The size saving is not worth silent breakage in a security
   tool.

Code signing: the installer (and exes) are unsigned, so SmartScreen
will warn ("Windows protected your PC" → More info → Run anyway) and
some AV may flag the service-registration behavior. A code-signing
certificate (OV/EV or Azure Trusted Signing) is the fix when this
goes beyond personal/family deployment; Inno supports `SignTool` once
a cert exists.

## Clean-Windows test checklist

On a clean Windows 10/11 x64 VM (snapshot first), as admin:

1. **Install:** run setup interactively → wizard is modern/branded
   (AppLock by Biplop), no directory page, no pairing page, optional
   desktop-shortcut task. Finish with "Open Manager" checked; pair
   later in Manager → Protection → Remote Access.
2. **Services:** `sc.exe qc SecureAppLockerService` and
   `sc.exe qc SecureAppLockerRemoteAgent` → `AUTO_START`,
   `LocalSystem`, correct `C:\Program Files\SecureAppLocker\...` paths;
   both `RUNNING`; `sc.exe qfailure` shows restart actions.
3. **ACLs:** `icacls "%ProgramData%\SecureAppLocker"` → only SYSTEM +
   Administrators full control, no Users/Authenticated Users. As a
   standard user, opening the folder is denied.
4. **First run:** Manager forces master-password + recovery-code setup
   (no default password), protection off until enabled.
5. **Protect + hotkey:** protect Notepad, enable protection, launch
   Notepad → prompt; unlock; press Ctrl+Alt+L; relaunch → prompt again.
   Tray icon present; tray → Open Manager works from the installed
   subfolder layout; right-click an `.exe` → "Run via AppLock by Biplop"
   prompts and grants one-time run.
6. **Pair:** generate a code in the web app; pair via Manager card
   (or reinstall silent with `/ENROLL` + `/RELAYURL` on a second VM);
   device appears online; remote Lock/Unlock work; wrong password
   counts toward lockout.
7. **Reboot persistence:** restart VM → services auto-start, UI
   companion autostarts at logon for a standard user too, protection
   still enforced, pairing intact.
8. **Upgrade:** run a newer setup over the top (no uninstall) →
   services stop/start cleanly, version updates, config + pairing +
   protected-apps list preserved, no duplicate services/shortcuts.
9. **Silent:** fresh VM, silent install with `/ENROLL`/`/RELAYURL` →
   no UI, services running, device pairs itself; silent uninstall
   with `/UNINSTALLPASSWORD=` (wrong password blocked) without
   `/PURGE` keeps `%ProgramData%`, with `/PURGE` removes it.
10. **Uninstall:** interactive uninstall asks for the master
   password (wrong password blocked, then Cancel) → with the correct
   password, services gone
    (`sc.exe query` fails), autostart value + context menu + shortcuts
    removed, prompt offers data deletion (default No); reinstall
    after keeping data → settings/pairing restored.
11. **Standard-user abuse:** as standard user — cannot stop services,
    cannot write `C:\Program Files\SecureAppLocker` or
    `%ProgramData%\SecureAppLocker`, cannot uninstall (admin prompt).

## Known limitations / future work

- Uninstall requires the master password (see above); a Windows
  administrator can still remove files/services manually.
- No code signing yet → SmartScreen warning.
- x64 only; no ARM64 installer.
- Enrollment code on the command line is briefly visible to local
  process inspection (one-time, 10-minute code; documented above).
- If a service refuses to stop during upgrade, setup aborts with a
  message instead of force-killing it — deliberate, to avoid leaving
  protection half-removed.
