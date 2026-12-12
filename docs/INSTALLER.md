# SecureAppLocker Windows installer

One Inno Setup 6 script — `installer/SecureAppLocker.iss` —
produces `SecureAppLocker-Setup-<version>.exe` containing the four
Windows components from the CI publish output. Status: implemented for 1.0.0. CI builds #9–#13 failed on an Inno
preprocessor error in this script (a line starting with `#13#10`);
that line is fixed, and the first green installer build (#14) plus
the clean-VM checklist below / docs/PRODUCTION-CHECKLIST.md are the
remaining verification. Do not ship an installer that has not passed
that checklist.

## What it installs

| Piece | Location | Notes |
|---|---|---|
| Service (watchdog) | `C:\Program Files\SecureAppLocker\Service\` | NT service `SecureAppLockerService`, SYSTEM, auto-start, restart on failure (5s/10s/30s, counter resets daily, `failureflag=1`) |
| RemoteAgent | `...\RemoteAgent\` | NT service `SecureAppLockerRemoteAgent`, same service settings; outbound relay connection only |
| Manager | `...\Manager\` | Start Menu shortcut (+ optional desktop shortcut task); runs elevated (`requireAdministrator` manifest) |
| UI companion | `...\UI\` | Tray + password prompt + Ctrl+Alt+L; autostart for **all users** via `HKLM\...\Run\SecureAppLockerUI` |
| Data | `%ProgramData%\SecureAppLocker\` | `config.dat`, `lockout.dat`, `remote-agent.json`, audit logs. ACL: **SYSTEM + Administrators full control, nobody else** |
| Context menu | Explorer, `.exe` files | "Run via SecureAppLocker" → `SecureAppLocker.UI.exe --trusted-run "%1"` (the UI already implements Trusted Run; installer only registers the verb under `HKLM\Software\Classes\exefile\shell`) |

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
- **Uninstall** stops + deletes both services, kills UI/Manager,
  removes autostart/shortcuts/context menu, then asks whether to also
  delete `%ProgramData%\SecureAppLocker` (default **No**; silent:
  `/PURGE` to delete, otherwise kept).
- **No uninstall password — on purpose.** There is no safe mechanism
  to check one yet: the master password exists only as a PBKDF2 hash
  in `config.dat`, and an installer-side check would need a trusted
  verifier (the service) plus lockout parity, or it becomes a weaker
  second password oracle. Faking it with a stored hash comparison in
  the uninstaller would be security theatre. Uninstall already
  requires administrator. Future work: uninstaller asks the running
  service to `VERIFY_MASTER` (with lockout) before proceeding, with a
  recovery-code path for forgotten passwords. Note this corrects the
  upstream README's claim of an uninstall password — this build does
  not have one.

## Enrollment during install

Pairing is the same one-time-code flow as Manager → Protection →
Remote Access (code from the web app, 10-minute expiry, single use).
The installer just pre-writes `%ProgramData%\SecureAppLocker\remote-agent.json`
(`relayUrl` + `pairingCode` + `deviceName`, camelCase as Manager/agent
expect) before starting RemoteAgent, which redeems it on first start
and clears the code. A relay URL alone never overwrites an existing
enrollment (that would unpair a working PC); supplying a fresh code
intentionally re-pairs.

Interactive: optional wizard page after the tasks page (relay address +
masked pairing-code field; both blank = pair later in Manager).

Silent deployment (admin shell / deployment tool):

```bat
SecureAppLocker-Setup-1.0.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
    /RELAYURL=https://relay.example.com /ENROLL=<one-time-pairing-code>
```

Plain silent install without pairing:

```bat
SecureAppLocker-Setup-1.0.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

Silent uninstall (keep data / purge data):

```bat
"C:\Program Files\SecureAppLocker\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
"C:\Program Files\SecureAppLocker\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /PURGE
```

The pairing code is never written to the setup log by the script.
Caveats that remain true of any command-line secret: it is visible in
the process command line while setup runs and in shell/deployment
history — acceptable for a one-time 10-minute code; generate it
immediately before deploying, one code per PC.

## Building the installer

Prerequisites: the four publish folders and generated icons, exactly
as CI produces them:

```powershell
python scripts\generate-icons.py
dotnet restore SecureAppLocker.sln -r win-x64
dotnet publish SecureAppLocker.Service\SecureAppLocker.Service.csproj       -c Release -r win-x64 --self-contained true --no-restore -o .\publish\Service
dotnet publish SecureAppLocker.Manager\SecureAppLocker.Manager.csproj       -c Release -r win-x64 --self-contained true --no-restore -o .\publish\Manager
dotnet publish SecureAppLocker.UI\SecureAppLocker.UI.csproj                 -c Release -r win-x64 --self-contained true --no-restore -o .\publish\UI
dotnet publish SecureAppLocker.RemoteAgent\SecureAppLocker.RemoteAgent.csproj -c Release -r win-x64 --self-contained true --no-restore -o .\publish\RemoteAgent
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" /DMyAppVersion=1.0.0 installer\SecureAppLocker.iss
# -> installer\Output\SecureAppLocker-Setup-1.0.0.exe
```

Optional defines: `/DPublishDir=<path>` (default `..\publish` relative
to `installer\`), `/DOutputDir=<path>` (default `installer\Output`).

### CI (GitHub Actions `windows-latest`)

Assumption, stated plainly: Inno Setup is **not guaranteed** to be
preinstalled on the `windows-latest` image (it has come and gone across
image versions), so the workflow installs it with Chocolatey only if
ISCC is missing. Reference YAML for the installer step in
`.github/workflows/build.yml` (added via the GitHub web UI; keep the
workflow and this doc in sync — as of the 1.0.0 docs pass the local
workflow copy had no installer step and its `version_tag` default was
still `v0.1.0`, both for the integrator to reconcile):

```yaml
    - name: Build Installer (Inno Setup)
      shell: pwsh
      run: |
        $iscc = "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
        if (-not (Test-Path $iscc)) {
          choco install innosetup -y --no-progress
        }
        $version = "${{ github.event.inputs.version_tag }}"
        if ([string]::IsNullOrEmpty($version)) { $version = "v1.0.0" }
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

1. **Install:** run setup interactively → wizard is modern/branded,
   no directory page, optional desktop-shortcut task, enrollment page
   can be left blank. Finish with "Open Manager" checked.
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
   subfolder layout; right-click an `.exe` → "Run via SecureAppLocker"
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
   without `/PURGE` keeps `%ProgramData%`, with `/PURGE` removes it.
10. **Uninstall:** interactive uninstall → services gone
    (`sc.exe query` fails), autostart value + context menu + shortcuts
    removed, prompt offers data deletion (default No); reinstall
    after keeping data → settings/pairing restored.
11. **Standard-user abuse:** as standard user — cannot stop services,
    cannot write `C:\Program Files\SecureAppLocker` or
    `%ProgramData%\SecureAppLocker`, cannot uninstall (admin prompt).

## Known limitations / future work

- Uninstall password: future, service-verified (see above).
- No code signing yet → SmartScreen warning.
- x64 only; no ARM64 installer.
- Enrollment code on the command line is briefly visible to local
  process inspection (one-time, 10-minute code; documented above).
- If a service refuses to stop during upgrade, setup aborts with a
  message instead of force-killing it — deliberate, to avoid leaving
  protection half-removed.
