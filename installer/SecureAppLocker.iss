; AppLock by Biplop Windows installer (Inno Setup 6.6 or later).
; Internal names (install folder, service names, ProgramData folder,
; registry key/value names, executable names) intentionally keep the
; SecureAppLocker name so upgrades from earlier versions are in place.
;
; Build (from repo root, after `dotnet publish` of the four Windows
; projects into .\publish\Service, Manager, UI and RemoteAgent, and
; after scripts\generate-icons.py has produced the icon assets):
;
;   ISCC.exe /DMyAppVersion=1.2.6 installer\SecureAppLocker.iss
;
; Optional defines:
;   /DMyAppVersion=x.y.z   version stamped into the installer (default 1.2.6)
;   /DPublishDir=<path>    publish output root (default ..\publish)
;   /DOutputDir=<path>     installer output dir (default installer\Output)
;
; There is no relay setup in the wizard: pair later in Manager, under
; Protection, Remote Access. Silent deployment may enroll instead
; (pairing code is one-time, 10-minute expiry; it is never written to
; the setup log by this script). /ENROLL and /RELAYURL must be given
; together; there is no default relay address:
;
;   SecureAppLocker-Setup-1.2.6.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
;       /RELAYURL=https://relay.example.com /ENROLL=<pairing-code>
;
; Clean install (delete existing settings, protected apps and
; pairing, first run starts fresh) is an unchecked task in the
; wizard, or /CLEANINSTALL for silent setup. When existing data
; is present it requires the master password (wizard prompt, or
; /MASTERPASSWORD= / /UNINSTALLPASSWORD= when silent) before
; anything is wiped -- it must not become a protection bypass.
;
; See docs\INSTALLER.md for the full deployment + test guide.

#ifndef MyAppVersion
  #define MyAppVersion "1.2.6"
#endif
#ifndef PublishDir
  #define PublishDir "..\publish"
#endif
#ifndef OutputDir
  #define OutputDir "Output"
#endif

#define MyAppName "AppLock by Biplop"
; An unsigned installer will trigger SmartScreen; see docs\INSTALLER.md.
#define MyAppPublisher "Biplop"
#define ServiceExe "Service\SecureAppLocker.Service.exe"
#define AgentExe "RemoteAgent\SecureAppLocker.RemoteAgent.exe"
#define ManagerExe "Manager\SecureAppLocker.Manager.exe"
#define UiExe "UI\SecureAppLocker.UI.exe"

[Setup]
; Fixed AppId: upgrades must keep this GUID so Inno upgrades in place
; and preserves %ProgramData%\SecureAppLocker (config + enrollment).
AppId={{7C10C0D9-C350-4C00-BFC7-66B524D0BE8A}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
; Quad version derived from MyAppVersion, which must stay x.y.z with
; each part within the 65535 per-part limit for Windows version
; resources.
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoCompany={#MyAppPublisher}
; Fixed install dir under Program Files, deliberately not user-selectable:
; the SYSTEM services execute from here, so the folder must never be
; writable by standard users. The folder name is hardcoded (not derived
; from the display name) so the AppLock by Biplop rebrand still upgrades
; the existing SecureAppLocker folder in place.
DefaultDirName={autopf}\SecureAppLocker
DisableDirPage=yes
UsePreviousAppDir=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
LicenseFile=..\LICENSE
; Generated at build time by scripts\generate-icons.py (not in git).
SetupIconFile=..\SecureAppLocker.Manager\Assets\logo.ico
; Hidden from Add/Remove Programs and uninstaller program lists
; (IObit etc.): no uninstall registry entry is created, so casual
; force-uninstall tools never see the app to remove it. The
; uninstaller itself (unins000.exe) still lives in {app} and is
; launched from Manager -> About -> Uninstall, behind the master
; password; its own password guard still applies. Honest limit:
; deep-scan tools that walk Program Files/services can still find
; the files -- hiding removes the listing, not the installation.
CreateUninstallRegKey=no
WizardStyle=modern
Compression=lzma2/ultra64
SolidCompression=yes
CloseApplications=yes
CloseApplicationsFilter=SecureAppLocker*.exe
RestartApplications=no
OutputDir={#OutputDir}
OutputBaseFilename=SecureAppLocker-Setup-{#MyAppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut to AppLock by Biplop Manager"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
Name: "cleaninstall"; Description: "&Clean install - delete existing settings, protected apps and pairing"; GroupDescription: "Existing settings:"; Flags: unchecked

[Dirs]
Name: "{app}\Service"
Name: "{app}\Manager"
Name: "{app}\UI"
Name: "{app}\RemoteAgent"
; Config/enrollment/audit data. SYSTEM + Administrators only: the UI
; companion never reads this folder (it talks to the service over named
; pipes), Manager is elevated, both services run as SYSTEM. Standard
; users get no access at all, so config.dat / remote-agent.json can
; neither be read nor tampered with. ACLs are re-applied with icacls
; after install (see ApplyDataFolderAcls) to also fix pre-existing
; folders from manual test installs.
Name: "{commonappdata}\SecureAppLocker"; Permissions: system-full admins-full

[Files]
Source: "{#PublishDir}\Service\*"; DestDir: "{app}\Service"; Excludes: "*.pdb"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#PublishDir}\Manager\*"; DestDir: "{app}\Manager"; Excludes: "*.pdb"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#PublishDir}\UI\*"; DestDir: "{app}\UI"; Excludes: "*.pdb"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#PublishDir}\RemoteAgent\*"; DestDir: "{app}\RemoteAgent"; Excludes: "*.pdb"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{commonprograms}\{#MyAppName}\AppLock by Biplop Manager"; Filename: "{app}\{#ManagerExe}"; WorkingDir: "{app}\Manager"; IconFilename: "{app}\{#ManagerExe}"; Comment: "Configure AppLock by Biplop (administrator)"
Name: "{commondesktop}\AppLock by Biplop Manager"; Filename: "{app}\{#ManagerExe}"; WorkingDir: "{app}\Manager"; IconFilename: "{app}\{#ManagerExe}"; Tasks: desktopicon

[Registry]
; UI companion (tray + password prompt + Ctrl+Alt+L hotkey) for every
; user at logon. The service enforces from boot; the prompt appears
; once a user session exists.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SecureAppLockerUI"; ValueData: """{app}\{#UiExe}"""; Flags: uninsdeletevalue
; "Run via AppLock by Biplop" (Trusted Run): the UI already implements
; --trusted-run <target> (password-verified one-time parent immunity),
; so the installer only registers the Explorer verb. The registry key
; name keeps the old internal name; only the display value is rebranded.
; HKLM\Software\Classes (not HKCR) so it applies machine-wide and
; uninstalls cleanly.
Root: HKLM; Subkey: "Software\Classes\exefile\shell\SecureAppLockerTrustedRun"; ValueType: string; ValueName: ""; ValueData: "Run via AppLock by Biplop"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\exefile\shell\SecureAppLockerTrustedRun"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#UiExe},0"
Root: HKLM; Subkey: "Software\Classes\exefile\shell\SecureAppLockerTrustedRun\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#UiExe}"" --trusted-run ""%1"""

[Run]
; Offer to open Manager (first-run master-password setup) at the end of
; an interactive install. Services are already registered + started by
; CurStepChanged(ssPostInstall) before [Run] entries execute.
Filename: "{app}\{#UiExe}"; Flags: nowait skipifsilent shellexec runasoriginaluser
Filename: "{app}\{#ManagerExe}"; Description: "Open AppLock by Biplop Manager to finish setup"; Flags: postinstall nowait skipifsilent shellexec

[Code]
const
  ServiceName = 'SecureAppLockerService';
  AgentServiceName = 'SecureAppLockerRemoteAgent';

var
  ServicesFailed: Boolean;
  VerifiedUninstallPassword: String;
  { Clean install: set in PrepareToInstall after authentication;
    the wipe itself runs in ssPostInstall, once the new binaries
    are in place but before enrollment/service start. }
  CleanInstallPending: Boolean;
  CleanInstallFailed: Boolean;
  { Master password already verified during this setup run
    (clean-install authentication), reused for TAMPER_RELAX so
    the user is not prompted twice. }
  VerifiedMasterPassword: String;

{ ---------- small helpers ---------- }

function RunTool(const Exe, Params: String; var ResultCode: Integer): Boolean;
begin
  Result := Exec(Exe, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if not Result then
    Log('Failed to launch ' + Exe + ' ' + Params);
end;

function ScExe: String;
begin
  Result := ExpandConstant('{sys}\sc.exe');
end;

{ Returns the raw `sc query` output, or '' if the service does not exist. }
function QueryService(const Name: String): String;
var
  TmpFile: String;
  ResultCode: Integer;
  Lines: TArrayOfString;
  I: Integer;
begin
  Result := '';
  TmpFile := ExpandConstant('{tmp}\sal-svc-query.txt');
  if Exec(ExpandConstant('{cmd}'),
          '/C ""' + ScExe + '" query "' + Name + '" > "' + TmpFile + '" 2>&1"',
          '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    if (ResultCode = 0) and LoadStringsFromFile(TmpFile, Lines) then
      for I := 0 to GetArrayLength(Lines) - 1 do
        Result := Result + Lines[I] + #13#10;
  end;
  DeleteFile(TmpFile);
end;

function ServiceExists(const Name: String): Boolean;
begin
  Result := QueryService(Name) <> '';
end;

{ Numeric sc.exe STATE code for a service: 1 = stopped, 2 = start
  pending, 4 = running. Returns 0 when the service does not exist
  (empty query output) and -1 when the output cannot be parsed.
  The state word in sc.exe output is localized, the code is not. }
function ServiceStateCode(const Name: String): Integer;
var
  Output: String;
  StatePos, I: Integer;
begin
  Output := QueryService(Name);
  if Output = '' then
  begin
    Result := 0;
    Exit;
  end;
  Result := -1;
  StatePos := Pos('STATE', Output);
  if StatePos = 0 then
  begin
    { Localized label (STATUS/ETAT/ESTADO/...): the state code is
      the second " : <digit>" field, after TYPE. }
    StatePos := Pos(' : ', Output);
    if StatePos > 0 then
      StatePos := Pos(' : ', Copy(Output, StatePos + 3, Length(Output)));
    if StatePos > 0 then
      { Land so the +5 digit scan below starts on the code. }
      StatePos := StatePos + Pos(' : ', Output);
  end;
  if StatePos > 0 then
  begin
    I := StatePos + 5;
    while (I <= Length(Output)) and
          (not ((Output[I] >= '0') and (Output[I] <= '9'))) do
      Inc(I);
    if I <= Length(Output) then
    begin
      Result := 0;
      while (I <= Length(Output)) and
            (Output[I] >= '0') and (Output[I] <= '9') do
      begin
        Result := Result * 10 + Ord(Output[I]) - Ord('0');
        Inc(I);
      end;
    end;
  end;
end;

function ServiceIsStopped(const Name: String): Boolean;
var
  Code: Integer;
begin
  Code := ServiceStateCode(Name);
  { A nonexistent service (0) counts as stopped, as before. }
  Result := (Code = 0) or (Code = 1);
end;

{ Poll (up to about 15 s) for a service to reach STATE 4 (RUNNING).
  A stopped service keeps being polled, so the failure-recovery
  restarts configured below get their chance; a nonexistent service
  fails at once. }
function WaitForServiceRunning(const Name: String): Boolean;
var
  Tries, Code: Integer;
begin
  Result := False;
  for Tries := 0 to 30 do
  begin
    Code := ServiceStateCode(Name);
    if Code = 4 then
    begin
      Result := True;
      Exit;
    end;
    if Code = 0 then
      Exit;
    if Tries < 30 then
      Sleep(500);
  end;
end;

{ ---------- tamper resistance (force-uninstall tools) ---------- }

{ The master-password guard only runs inside this uninstaller.
  Force-uninstall tools (IObit etc.) run as admin, stop/delete the
  services and delete files directly, never invoking it. Two
  v1.2.3 failed live: admins retained WRITE_DAC/WRITE_OWNER/
  CHANGE_CONFIG and object ownership, so IObit rewrote the DACL
  and removed everything. v1.2.4 removes all of those; see
  HardenedSddl below. Neither layer stops a knowledgeable admin
  (take-ownership / SeDebugPrivilege); only PPL/ELAM does. }
{ Hardened SDDL (keep in sync with ServiceTamperGuard.HardenedSddl;
  CI asserts it): owner SYSTEM, ALLOW-ONLY. SYSTEM gets GA;
  Administrators/interactive users get only query + start.
  STOP/DELETE/WRITE_DAC/WRITE_OWNER/CHANGE_CONFIG are simply not
  granted to anyone but SYSTEM. Explicit deny ACEs must NOT be
  used: the LocalSystem token carries the Administrators/Users
  group SIDs, so deny ACEs matched the service's own relax call
  and TAMPER_RELAX failed with error 5 (CI run #47). The only
  way back is TAMPER_RELAX with the master password, verified
  by the running service, which relaxes both DACLs as SYSTEM
  via the native API requesting WRITE_DAC only. }
function HardenedSddl: String;
begin
  Result := 'O:SYG:SYD:(A;;GA;;;SY)' +
    '(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)';
end;

function RelaxedSddl: String;
begin
  Result := 'O:SYG:SYD:(A;;GA;;;SY)' +
    '(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)' +
    '(A;;LCSWLOCRRC;;;IU)';
end;

procedure SetTamperGuardPause(const Paused: Boolean);
var
  FlagPath: String;
begin
  { Legacy only: <=1.2.3 watchdogs honour this flag; v1.2.4 pause
    is in-memory in the service because a flag file in an
    admin-writable folder could be forged by force-uninstall
    tools. Writing it during upgrade keeps the old watchdog from
    restarting services setup is stopping; new code ignores it. }
  FlagPath := ExpandConstant(
    '{commonappdata}\SecureAppLocker\tamper-guard.pause');
  if Paused then
  begin
    ForceDirectories(ExpandConstant('{commonappdata}\SecureAppLocker'));
    SaveStringToFile(FlagPath, 'setup', False);
  end
  else
    DeleteFile(FlagPath);
end;

{ Semantic hardened-DACL readback. Never compare sdshow output
  to HardenedSddl textually: Windows normalizes SDDL on readback
  (GA expanded to explicit rights, O:SYG:SY omitted, audit SACL
  appended -- CI run #43), so exact matching false-fails a DACL
  that is actually applied and would report ServicesFailed on
  every good install. Parse the DACL ACEs instead (allow-only
  form): allow SY present, allow BA present with none of
  WP/SD/DC/WD/WO/GA, no other allow ACE grants those rights,
  and no deny ACE carries WP/SD/WD/WO (the old deny form blocks
  the service's own TAMPER_RELAX -- CI run #47). }
function SddlAceField(const Ace: String;
  const FieldIndex: Integer): String;
var
  I, Field, Start: Integer;
begin
  Result := '';
  Field := 0;
  Start := 1;
  for I := 1 to Length(Ace) + 1 do
  begin
    if (I > Length(Ace)) or (Ace[I] = ';') then
    begin
      if Field = FieldIndex then
      begin
        Result := Copy(Ace, Start, I - Start);
        Exit;
      end;
      Field := Field + 1;
      Start := I + 1;
    end;
  end;
end;

function SddlRightsContain(const Rights, Code: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  I := 1;
  while I + 1 <= Length(Rights) do
  begin
    if Copy(Rights, I, 2) = Code then
    begin
      Result := True;
      Exit;
    end;
    I := I + 2;
  end;
end;

function SddlIsHardened(const SdShow: String): Boolean;
var
  Dacl, Ace, AceType, Rights, Account: String;
  AllowBA, AllowSY: String;
  BadDeny, BadAllow: Boolean;
  DPos, SaclPos, OpenPos, ClosePos: Integer;
begin
  Result := False;
  DPos := Pos('D:(', SdShow);
  if DPos = 0 then Exit;
  Dacl := Copy(SdShow, DPos + 2, Length(SdShow));
  SaclPos := Pos('S:(', Dacl);
  if SaclPos > 0 then
    Dacl := Copy(Dacl, 1, SaclPos - 1);
  AllowBA := ''; AllowSY := '';
  BadDeny := False; BadAllow := False;
  while True do
  begin
    OpenPos := Pos('(', Dacl);
    if OpenPos = 0 then Break;
    ClosePos := Pos(')', Dacl);
    if ClosePos = 0 then Break;
    Ace := Copy(Dacl, OpenPos + 1, ClosePos - OpenPos - 1);
    Delete(Dacl, 1, ClosePos);
    AceType := SddlAceField(Ace, 0);
    Rights := SddlAceField(Ace, 2);
    Account := SddlAceField(Ace, 5);
    if AceType = 'D' then
    begin
      if SddlRightsContain(Rights, 'WP') or
         SddlRightsContain(Rights, 'SD') or
         SddlRightsContain(Rights, 'WD') or
         SddlRightsContain(Rights, 'WO') then
        BadDeny := True;
    end
    else if AceType = 'A' then
    begin
      if Account = 'BA' then
        AllowBA := AllowBA + Rights
      else if Account = 'SY' then
        AllowSY := AllowSY + Rights
      else if SddlRightsContain(Rights, 'WP') or
              SddlRightsContain(Rights, 'SD') or
              SddlRightsContain(Rights, 'DC') or
              SddlRightsContain(Rights, 'WD') or
              SddlRightsContain(Rights, 'WO') or
              SddlRightsContain(Rights, 'GA') then
        BadAllow := True;
    end;
  end;
  Result :=
    (not BadDeny) and
    (not BadAllow) and
    (AllowBA <> '') and
    not SddlRightsContain(AllowBA, 'WP') and
    not SddlRightsContain(AllowBA, 'SD') and
    not SddlRightsContain(AllowBA, 'DC') and
    not SddlRightsContain(AllowBA, 'WD') and
    not SddlRightsContain(AllowBA, 'WO') and
    not SddlRightsContain(AllowBA, 'GA') and
    (AllowSY <> '');
end;

function ServiceDaclIsHardened(const Name: String): Boolean;
var
  TmpFile: String;
  ResultCode, I: Integer;
  Lines: TArrayOfString;
  Output: String;
begin
  Result := False;
  Output := '';
  TmpFile := ExpandConstant('{tmp}\sal-sdshow.txt');
  if Exec(ExpandConstant('{cmd}'),
          '/C ""' + ScExe + '" sdshow "' + Name + '" > "' +
          TmpFile + '" 2>&1"',
          '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and
     (ResultCode = 0) and LoadStringsFromFile(TmpFile, Lines) then
  begin
    for I := 0 to GetArrayLength(Lines) - 1 do
      Output := Output + Lines[I];
    Result := SddlIsHardened(Output);
    if not Result then
      Log('sdshow for ' + Name + ': ' + Output);
  end;
  DeleteFile(TmpFile);
end;

procedure RelaxServiceDacl(const Name: String);
var
  ResultCode: Integer;
begin
  { Works only pre-1.2.4 (admins held WRITE_DAC) or after an
    authenticated TAMPER_RELAX. On a hardened service this fails
    harmlessly -- that is the point. }
  if ServiceExists(Name) then
    RunTool(ScExe, 'sdset "' + Name + '" ' + RelaxedSddl, ResultCode);
end;

procedure ApplyServiceDacl(const Name: String);
var
  ResultCode: Integer;
begin
  if (not RunTool(ScExe, 'sdset "' + Name + '" ' + HardenedSddl,
        ResultCode)) or (ResultCode <> 0) then
  begin
    Log('Applying hardened DACL to service ' + Name +
        ' exited with ' + IntToStr(ResultCode));
    ServicesFailed := True;
    Exit;
  end;
  { Readback: sdset success is not proof the DACL stuck. Fail
    loudly (ServicesFailed) instead of silently shipping the
    v1.2.4 situation again. }
  if not ServiceDaclIsHardened(Name) then
  begin
    Log('Hardened DACL readback FAILED for service ' + Name);
    ServicesFailed := True;
  end
  else
    Log('Hardened DACL verified for service ' + Name);
end;

{ Inno has SaveStringsToUTF8File (array form), not a single-string
  variant. Passwords may contain non-ANSI characters, so write
  UTF-8 exactly as the service helper reads it. }
function SavePasswordToUTF8File(const FileName, Password: String): Boolean;
var
  Lines: TArrayOfString;
begin
  SetArrayLength(Lines, 1);
  Lines[0] := Password;
  Result := SaveStringsToUTF8File(FileName, Lines, False);
end;

{ Ask the running service to relax tamper protection after
  verifying the master password / recovery code. Uses the
  installed service binary as the pipe client. }
function RequestTamperRelax(const Password: String): Boolean;
var
  TmpFile: String;
  ResultCode: Integer;
begin
  Result := False;
  TmpFile := ExpandConstant('{tmp}\sal-relax-pw.txt');
  if not SavePasswordToUTF8File(TmpFile, Password) then Exit;
  if Exec(ExpandConstant('{app}\{#ServiceExe}'),
          '--request-tamper-relax "' + TmpFile + '"', '',
          SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode = 0;
  DeleteFile(TmpFile);
  Log('Tamper relax request result: ' + IntToStr(Ord(Result)));
end;

{ Deny delete on the install folder for Administrators/Users so
  force-uninstall file deletion fails casually; relaxed by setup
  after authentication (or directly on pre-1.2.4 installs, where
  admins own the files anyway). An admin can take ownership --
  honest limit, this only raises the bar. }
procedure ApplyAppFolderDeleteDeny(const Apply: Boolean);
var
  ResultCode: Integer;
  AppDir: String;
begin
  AppDir := ExpandConstant('{app}');
  if Apply then
  begin
    RunTool(ExpandConstant('{sys}\icacls.exe'),
      '"' + AppDir + '" /deny "*S-1-5-32-544:(OI)(CI)(DE,DC)" ' +
      '"*S-1-5-32-545:(OI)(CI)(DE,DC)" /T /C /Q', ResultCode);
    Log('App folder delete-deny apply exit ' + IntToStr(ResultCode));
  end
  else
  begin
    RunTool(ExpandConstant('{sys}\icacls.exe'),
      '"' + AppDir + '" /remove:d "*S-1-5-32-544" ' +
      '"*S-1-5-32-545" /T /C /Q', ResultCode);
    Log('App folder delete-deny remove exit ' + IntToStr(ResultCode));
  end;
end;

{ Stop a service and wait (up to ~30 s) for it to actually stop, so its
  binaries can be replaced / deleted. Returns False only on timeout. }
function StopServiceAndWait(const Name: String): Boolean;
var
  ResultCode, Tries: Integer;
begin
  Result := True;
  if ServiceIsStopped(Name) then
    Exit;
  { Legitimate stop (upgrade, or uninstall after the master
    password was verified): relax the tamper DACL first. }
  RelaxServiceDacl(Name);
  Log('Stopping service ' + Name);
  RunTool(ScExe, 'stop "' + Name + '"', ResultCode);
  Tries := 0;
  while (not ServiceIsStopped(Name)) and (Tries < 60) do
  begin
    Sleep(500);
    Inc(Tries);
  end;
  Result := ServiceIsStopped(Name);
  if not Result then
    Log('Timed out waiting for service ' + Name + ' to stop');
end;

function ProcessIsRunning(const ImageName: String): Boolean;
var
  TmpFile: String;
  ResultCode, I: Integer;
  Lines: TArrayOfString;
begin
  Result := False;
  TmpFile := ExpandConstant('{tmp}\sal-tasklist.txt');
  if Exec(ExpandConstant('{cmd}'),
          '/C ""' + ExpandConstant('{sys}\tasklist.exe') +
          '" /FI "IMAGENAME eq ' + ImageName + '" /NH > "' +
          TmpFile + '" 2>&1"',
          '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    if LoadStringsFromFile(TmpFile, Lines) then
      for I := 0 to GetArrayLength(Lines) - 1 do
        if Pos(Lowercase(ImageName), Lowercase(Lines[I])) > 0 then
          Result := True;
  end;
  DeleteFile(TmpFile);
end;

{ Kill and PROVE the process is gone. An unverified taskkill let an
  old UI survive an upgrade, hold the single-instance mutex, and
  keep the old broken unlock path alive while setup reported
  success. Returns False if the process is still running. }
function KillProcess(const ImageName: String): Boolean;
var
  ResultCode, Tries: Integer;
begin
  for Tries := 0 to 9 do
  begin
    if not ProcessIsRunning(ImageName) then
    begin
      Result := True;
      Exit;
    end;
    RunTool(ExpandConstant('{sys}\taskkill.exe'),
            '/IM "' + ImageName + '" /F', ResultCode);
    Sleep(500);
  end;
  Result := not ProcessIsRunning(ImageName);
  if not Result then
    Log('Process ' + ImageName + ' is still running after taskkill');
end;

{ ---------- service registration ---------- }

procedure ConfigureService(const Name, DisplayName, Description, ExeRelPath: String);
var
  ResultCode: Integer;
  BinPath: String;
begin
  { The stored binPath value itself must be quoted: the app folder is under
    Program Files, and an unquoted service path with spaces is both
    a start-up failure risk and a classic privilege-escalation hole. }
  BinPath := ExpandConstant('{app}\') + ExeRelPath;
  { A service still running here (failure-recovery restart, manual
    start) would keep the OLD binary alive: sc config only changes
    the next start, and sc start then returns 1056. Stop it first
    so the binary that starts below is provably the new one. }
  if ServiceExists(Name) and (not ServiceIsStopped(Name)) then
  begin
    Log('Service ' + Name + ' running at configure time; stopping it');
    if not StopServiceAndWait(Name) then
      ServicesFailed := True;
  end;
  if ServiceExists(Name) then
  begin
    { Upgrade / repair: point the existing service at the (possibly new)
      binary and re-assert account + start type. Config in ProgramData
      is untouched, so pairing and settings survive. }
    Log('Reconfiguring existing service ' + Name);
    if (not RunTool(ScExe, 'config "' + Name + '" binPath= "\"' + BinPath +
        '\"" start= auto obj= LocalSystem DisplayName= "' + DisplayName + '"',
        ResultCode)) or (ResultCode <> 0) then
      ServicesFailed := True;
  end
  else
  begin
    Log('Creating service ' + Name);
    if (not RunTool(ScExe, 'create "' + Name + '" binPath= "\"' + BinPath +
        '\"" start= auto obj= LocalSystem DisplayName= "' + DisplayName + '"',
        ResultCode)) or (ResultCode <> 0) then
      ServicesFailed := True;
  end;
  if (not RunTool(ScExe, 'description "' + Name + '" "' + Description + '"',
        ResultCode)) or (ResultCode <> 0) then
  begin
    Log('Setting description for service ' + Name +
        ' failed, sc exit code ' + IntToStr(ResultCode));
    ServicesFailed := True;
  end;
  { Restart on failure: 5 s, then 10 s, then 30 s; failure counter
    resets after a day. failureflag=1 also applies recovery actions
    when the service stops with a non-zero exit code (not only on
    crash), which is what we want for a watchdog. }
  if (not RunTool(ScExe, 'failure "' + Name +
        '" reset= 86400 actions= restart/5000/restart/10000/restart/30000',
        ResultCode)) or (ResultCode <> 0) then
  begin
    Log('Setting failure actions for service ' + Name +
        ' failed, sc exit code ' + IntToStr(ResultCode));
    ServicesFailed := True;
  end;
  if (not RunTool(ScExe, 'failureflag "' + Name + '" 1', ResultCode)) or
     (ResultCode <> 0) then
  begin
    Log('Setting failure flag for service ' + Name +
        ' failed, sc exit code ' + IntToStr(ResultCode));
    ServicesFailed := True;
  end;
  { Harden BEFORE start so there is no window where the running
    service can be stopped/deleted by an admin tool. }
  ApplyServiceDacl(Name);
  if not RunTool(ScExe, 'start "' + Name + '"', ResultCode) then
  begin
    Log('Could not launch sc.exe to start service ' + Name);
    ServicesFailed := True;
  end
  else
  begin
    if ResultCode <> 0 then
    begin
      { 1056 (already running) is NOT success here: it means an
        old binary survived and the new one never started. }
      Log('sc start for service ' + Name + ' exited with ' +
          IntToStr(ResultCode));
      ServicesFailed := True;
    end;
    { sc start returning is not proof the service stayed up: it can
      accept the start and exit a moment later. Only STATE 4
      (RUNNING) within about 15 s counts as started. }
    if not WaitForServiceRunning(Name) then
    begin
      Log('Service ' + Name + ' did not reach RUNNING state');
      ServicesFailed := True;
    end;
  end;
end;

{ ---------- ProgramData ACLs ---------- }

procedure ApplyDataFolderAcls;
var
  ResultCode: Integer;
  DataDir: String;
begin
  DataDir := ExpandConstant('{commonappdata}\SecureAppLocker');
  ForceDirectories(DataDir);
  { Well-known SIDs (language-independent): S-1-5-18 = SYSTEM,
    S-1-5-32-544 = Administrators. Remove inheritance, grant full
    control to those two only, recurse so files left by a manual test
    install (config.dat, remote-agent.json, logs) are locked down too. }
  { /grant:r alone does not remove pre-existing explicit grants
    (e.g. Users full control on a folder a standard user created
    before install), so remove the usual suspects explicitly and
    take ownership for Administrators. S-1-5-32-545 = Users,
    S-1-1-0 = Everyone, S-1-5-11 = Authenticated Users,
    S-1-3-0 = Creator Owner. }
  if (not RunTool(ExpandConstant('{sys}\icacls.exe'),
        '"' + DataDir + '" /inheritance:r' +
        ' /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"' +
        ' /remove:g "*S-1-5-32-545" "*S-1-1-0" "*S-1-5-11" "*S-1-3-0"' +
        ' /setowner "*S-1-5-32-544" /T /C /Q',
        ResultCode)) or (ResultCode <> 0) then
    Log('icacls on ' + DataDir + ' exited with ' + IntToStr(ResultCode) +
        '; the service re-applies ACLs at startup as a backstop');
end;

{ ---------- enrollment (silent /ENROLL + /RELAYURL only) ---------- }

{ No relay setup in the wizard: interactive installs pair later in
  Manager. Enrollment at install time happens only when both
  /ENROLL and /RELAYURL are passed (silent deployment); there is no
  default relay address, and no enrollment file is written when
  /ENROLL is absent. }

function JsonEscape(const S: String): String;
var
  I: Integer;
  C: Char;
begin
  Result := '';
  for I := 1 to Length(S) do
  begin
    C := S[I];
    if C = '"' then Result := Result + '\"'
    else if C = '\' then Result := Result + '\\'
    else if Ord(C) < 32 then Result := Result + '\u' + Format('%.4x', [Ord(C)])
    else Result := Result + C;
  end;
end;

function IsAlphaNumChar(const C: Char): Boolean;
begin
  Result := ((C >= '0') and (C <= '9')) or
            ((C >= 'A') and (C <= 'Z')) or
            ((C >= 'a') and (C <= 'z'));
end;

{ Extract the first XXXX-XXXX code (alphanumeric, as issued by the
  relay and as Manager accepts) from the raw value, so a pasted
  "Pairing code: abcd-1234" block works, and uppercase it. Returns
  False when no such pattern is present. }
function NormalizePairingCode(const Raw: String;
  var Normalized: String): Boolean;
var
  I, J: Integer;
  Matches: Boolean;
begin
  Result := False;
  Normalized := '';
  if Length(Raw) < 9 then
    Exit;
  for I := 1 to Length(Raw) - 8 do
  begin
    if Raw[I + 4] = '-' then
    begin
      Matches := True;
      for J := 0 to 8 do
        if (J <> 4) and (not IsAlphaNumChar(Raw[I + J])) then
          Matches := False;
      if Matches then
      begin
        Normalized := Uppercase(Copy(Raw, I, 9));
        Result := True;
        Exit;
      end;
    end;
  end;
end;

function IsValidPort(const S: String): Boolean;
var
  I, Value: Integer;
begin
  Result := False;
  if (Length(S) = 0) or (Length(S) > 5) then
    Exit;
  for I := 1 to Length(S) do
    if (S[I] < '0') or (S[I] > '9') then
      Exit;
  Value := StrToIntDef(S, 0);
  Result := (Value >= 1) and (Value <= 65535);
end;

function IsValidIPv4(const S: String): Boolean;
var
  I, Parts, PartValue, PartLength: Integer;
begin
  Result := False;
  Parts := 1;
  PartValue := 0;
  PartLength := 0;
  for I := 1 to Length(S) do
  begin
    if S[I] = '.' then
    begin
      if (PartLength = 0) or (PartValue > 255) then
        Exit;
      Inc(Parts);
      PartValue := 0;
      PartLength := 0;
    end
    else if (S[I] >= '0') and (S[I] <= '9') then
    begin
      PartValue := PartValue * 10 + Ord(S[I]) - Ord('0');
      Inc(PartLength);
      if PartLength > 3 then
        Exit;
    end
    else
      Exit;
  end;
  Result := (Parts = 4) and (PartLength > 0) and (PartValue <= 255);
end;

function IsLoopbackHost(const HostLower: String): Boolean;
begin
  Result := (HostLower = 'localhost') or (HostLower = '::1') or
            ((Pos('127.', HostLower) = 1) and IsValidIPv4(HostLower));
end;

function IsValidHostName(const HostLower: String): Boolean;
var
  I: Integer;
  NumericDotsOnly: Boolean;
begin
  Result := False;
  if Length(HostLower) = 0 then
    Exit;
  if (not IsAlphaNumChar(HostLower[1])) or
     (not IsAlphaNumChar(HostLower[Length(HostLower)])) then
    Exit;
  if Pos('..', HostLower) > 0 then
    Exit;
  NumericDotsOnly := True;
  for I := 1 to Length(HostLower) do
  begin
    if (not IsAlphaNumChar(HostLower[I])) and (HostLower[I] <> '-') and
       (HostLower[I] <> '.') and (HostLower[I] <> '_') then
      Exit;
    if ((HostLower[I] < '0') or (HostLower[I] > '9')) and
       (HostLower[I] <> '.') then
      NumericDotsOnly := False;
  end;
  { A digits-and-dots host must be a real IPv4 address. }
  if NumericDotsOnly and (not IsValidIPv4(HostLower)) then
    Exit;
  Result := True;
end;

function IsValidRelayUrl(const Url: String): Boolean;
var
  T, Lower, Rest, HostPort, Host, Port: String;
  I, SlashPos, ColonPos, BracketPos: Integer;
  IsHttps: Boolean;
begin
  { https anywhere, http only on loopback (dev relay). The pairing
    code and later the device credential / unlock passwords transit
    this address, so plain http to a remote host is refused. The
    host must be present, and spaces, query, fragment and userinfo
    are all rejected. }
  Result := False;
  T := Trim(Url);
  Lower := Lowercase(T);
  for I := 1 to Length(T) do
    if (Ord(T[I]) <= 32) or (T[I] = '"') or (T[I] = '\') or
       (T[I] = '<') or (T[I] = '>') or (T[I] = '?') or
       (T[I] = '#') or (T[I] = '@') then
      Exit;
  if Pos('https://', Lower) = 1 then
  begin
    IsHttps := True;
    Rest := Copy(T, 9, Length(T));
  end
  else if Pos('http://', Lower) = 1 then
  begin
    IsHttps := False;
    Rest := Copy(T, 8, Length(T));
  end
  else
    Exit;
  SlashPos := Pos('/', Rest);
  if SlashPos > 0 then
    HostPort := Copy(Rest, 1, SlashPos - 1)
  else
    HostPort := Rest;
  if HostPort = '' then
    Exit;
  Port := '';
  if HostPort[1] = '[' then
  begin
    { Bracketed IPv6 host, e.g. http://[::1]:8080 }
    BracketPos := Pos(']', HostPort);
    if BracketPos <= 2 then
      Exit;
    Host := Copy(HostPort, 2, BracketPos - 2);
    if Pos(':', Host) = 0 then
      Exit;
    for I := 1 to Length(Host) do
      if (not IsAlphaNumChar(Host[I])) and (Host[I] <> ':') and
         (Host[I] <> '.') then
        Exit;
    if BracketPos < Length(HostPort) then
    begin
      if HostPort[BracketPos + 1] <> ':' then
        Exit;
      Port := Copy(HostPort, BracketPos + 2, Length(HostPort));
      if not IsValidPort(Port) then
        Exit;
    end;
  end
  else
  begin
    ColonPos := Pos(':', HostPort);
    if ColonPos > 0 then
    begin
      Host := Copy(HostPort, 1, ColonPos - 1);
      Port := Copy(HostPort, ColonPos + 1, Length(HostPort));
      if not IsValidPort(Port) then
        Exit;
    end
    else
      Host := HostPort;
    if not IsValidHostName(Lowercase(Host)) then
      Exit;
  end;
  if Host = '' then
    Exit;
  if IsHttps then
    Result := True
  else
    Result := IsLoopbackHost(Lowercase(Host));
end;

function NormalizeRelayUrl(const Url: String): String;
begin
  Result := Trim(Url);
  while (Length(Result) > 1) and (Result[Length(Result)] = '/') do
    Result := Copy(Result, 1, Length(Result) - 1);
end;

{ Replace the string value of every top-level "Key" entry in a JSON
  object, leaving all other content untouched. Found reports whether
  the key was present. Returns False when the JSON is malformed or
  the key holds a non-string value, in which case the caller must
  not write the result over the existing file. }
function ReplaceJsonStringValues(var Json: String;
  const Key, Value: String; var Found: Boolean): Boolean;
var
  I, J, Depth, StrStart, StrEnd, ValueStart, ValueEnd: Integer;
  EscapedValue, Content: String;
  Escaped, IsKey, TopClosed: Boolean;
begin
  Result := True;
  Found := False;
  EscapedValue := JsonEscape(Value);
  I := 1;
  Depth := 0;
  TopClosed := False;
  while I <= Length(Json) do
  begin
    if TopClosed and (Ord(Json[I]) > 32) then
    begin
      Result := False;
      Exit;
    end;
    if Json[I] = '"' then
    begin
      StrStart := I;
      Inc(I);
      Escaped := False;
      StrEnd := 0;
      while (I <= Length(Json)) and (StrEnd = 0) do
      begin
        if Escaped then
          Escaped := False
        else if Json[I] = '\' then
          Escaped := True
        else if Json[I] = '"' then
          StrEnd := I;
        Inc(I);
      end;
      if StrEnd = 0 then
      begin
        Result := False;
        Exit;
      end;
      IsKey := False;
      J := I;
      if Depth = 1 then
      begin
        Content := Copy(Json, StrStart + 1, StrEnd - StrStart - 1);
        if Content = Key then
        begin
          while (J <= Length(Json)) and (Ord(Json[J]) <= 32) do
            Inc(J);
          if (J <= Length(Json)) and (Json[J] = ':') then
            IsKey := True;
        end;
      end;
      if IsKey then
      begin
        Inc(J);
        while (J <= Length(Json)) and (Ord(Json[J]) <= 32) do
          Inc(J);
        if (J > Length(Json)) or (Json[J] <> '"') then
        begin
          Result := False;
          Exit;
        end;
        ValueStart := J;
        Inc(J);
        Escaped := False;
        ValueEnd := 0;
        while (J <= Length(Json)) and (ValueEnd = 0) do
        begin
          if Escaped then
            Escaped := False
          else if Json[J] = '\' then
            Escaped := True
          else if Json[J] = '"' then
            ValueEnd := J;
          Inc(J);
        end;
        if ValueEnd = 0 then
        begin
          Result := False;
          Exit;
        end;
        Json := Copy(Json, 1, ValueStart) + EscapedValue +
                Copy(Json, ValueEnd, Length(Json));
        Found := True;
        I := ValueStart + Length(EscapedValue) + 2;
      end;
    end
    else
    begin
      if (Json[I] = '{') or (Json[I] = '[') then
        Inc(Depth)
      else if (Json[I] = '}') or (Json[I] = ']') then
      begin
        Dec(Depth);
        if Depth < 0 then
        begin
          Result := False;
          Exit;
        end;
        if Depth = 0 then
          TopClosed := True;
      end;
      Inc(I);
    end;
  end;
  if Depth <> 0 then
    Result := False;
end;

{ Insert missing relayUrl / pairingCode entries just before the
  closing brace of a JSON object the caller has already checked.
  Existing entries are left exactly as they are. }
function InsertJsonStringValues(var Json: String;
  const RelayUrl, PairingCode: String;
  const NeedRelay, NeedCode: Boolean): Boolean;
var
  ClosePos, I: Integer;
  Insertion: String;
  EmptyObject: Boolean;
begin
  Result := False;
  if (not NeedRelay) and (not NeedCode) then
  begin
    Result := True;
    Exit;
  end;
  ClosePos := Length(Json);
  while (ClosePos > 0) and (Ord(Json[ClosePos]) <= 32) do
    Dec(ClosePos);
  if (ClosePos = 0) or (Json[ClosePos] <> '}') then
    Exit;
  EmptyObject := True;
  for I := 1 to ClosePos - 1 do
    if (Json[I] <> '{') and (Ord(Json[I]) > 32) then
      EmptyObject := False;
  Insertion := '';
  if not EmptyObject then
    Insertion := ',' + #13#10;
  if NeedRelay then
    Insertion := Insertion + '  "relayUrl": "' +
                 JsonEscape(RelayUrl) + '"';
  if NeedRelay and NeedCode then
    Insertion := Insertion + ',' + #13#10;
  if NeedCode then
    Insertion := Insertion + '  "pairingCode": "' +
                 JsonEscape(PairingCode) + '"';
  Insertion := Insertion + #13#10;
  Json := Copy(Json, 1, ClosePos - 1) + Insertion +
          Copy(Json, ClosePos, Length(Json));
  Result := True;
end;

{ Write the enrollment file for a supplied pairing code. When a
  file already exists (possibly already paired), only its relayUrl
  and pairingCode values are replaced or inserted; deviceId,
  credentialProtected, relayPublicKeyPem and every other field are
  preserved, so re-pairing never destroys the stored credential
  before the agent redeems the new code. If the existing file
  cannot be merged safely it is left unchanged. The new content
  goes to a temporary file first and is moved into place, so a
  failed write does not truncate the existing file. Returns False
  with ErrorMsg set on any failure; the caller surfaces it. The
  pairing code itself is never logged. }
function WriteEnrollment(const RelayUrl, PairingCode: String;
  var ErrorMsg: String): Boolean;
var
  DataDir, Path, TmpPath, Json, Existing: String;
  Lines: TArrayOfString;
  I, FirstPos, LastPos, PrevPos: Integer;
  FoundRelay, FoundCode, Fresh: Boolean;
begin
  Result := False;
  ErrorMsg := '';
  DataDir := ExpandConstant('{commonappdata}\SecureAppLocker');
  Path := DataDir + '\remote-agent.json';
  TmpPath := Path + '.tmp';
  ForceDirectories(DataDir);
  Fresh := True;
  Json := '';
  if FileExists(Path) then
  begin
    if not LoadStringsFromFile(Path, Lines) then
    begin
      ErrorMsg := 'Remote pairing was not set up: the existing ' +
        'enrollment file could not be read, so it was left ' +
        'unchanged. Pair later in Manager under Protection, ' +
        'Remote Access.';
      Log('Enrollment failed: could not read existing ' + Path);
      Exit;
    end;
    Existing := '';
    for I := 0 to GetArrayLength(Lines) - 1 do
    begin
      if I > 0 then
        Existing := Existing + #13#10;
      Existing := Existing + Lines[I];
    end;
    if Trim(Existing) <> '' then
    begin
      Fresh := False;
      FirstPos := 1;
      while (FirstPos <= Length(Existing)) and
            (Ord(Existing[FirstPos]) <= 32) do
        Inc(FirstPos);
      LastPos := Length(Existing);
      while (LastPos > 0) and (Ord(Existing[LastPos]) <= 32) do
        Dec(LastPos);
      PrevPos := LastPos - 1;
      while (PrevPos > 0) and (Ord(Existing[PrevPos]) <= 32) do
        Dec(PrevPos);
      Json := Existing;
      if (Existing[FirstPos] <> '{') or (Existing[LastPos] <> '}') or
         ((PrevPos > 0) and (Existing[PrevPos] = ',')) or
         (not ReplaceJsonStringValues(Json, 'relayUrl', RelayUrl,
              FoundRelay)) or
         (not ReplaceJsonStringValues(Json, 'pairingCode', PairingCode,
              FoundCode)) or
         (not InsertJsonStringValues(Json, RelayUrl, PairingCode,
              not FoundRelay, not FoundCode)) then
      begin
        ErrorMsg := 'Remote pairing was not set up: the existing ' +
          'enrollment file could not be updated safely, so it was ' +
          'left unchanged. Pair later in Manager under Protection, ' +
          'Remote Access.';
        Log('Enrollment failed: existing ' + Path +
            ' could not be merged safely; left unchanged');
        Exit;
      end;
    end;
  end;
  if Fresh then
    Json := '{' + #13#10 +
      '  "relayUrl": "' + JsonEscape(RelayUrl) + '",' + #13#10 +
      '  "pairingCode": "' + JsonEscape(PairingCode) + '",' + #13#10 +
      '  "deviceName": "' + JsonEscape(GetComputerNameString) + '"' + #13#10 +
      '}' + #13#10;
  SetArrayLength(Lines, 1);
  Lines[0] := Json;
  if not SaveStringsToUTF8File(TmpPath, Lines, False) then
  begin
    ErrorMsg := 'Remote pairing was not set up: the enrollment ' +
      'file could not be written. Pair later in Manager under ' +
      'Protection, Remote Access.';
    Log('Enrollment failed: could not write ' + TmpPath);
    DeleteFile(TmpPath);
    Exit;
  end;
  if FileExists(Path) and (not DeleteFile(Path)) then
  begin
    ErrorMsg := 'Remote pairing was not set up: the existing ' +
      'enrollment file could not be replaced, so it was left ' +
      'unchanged. Pair later in Manager under Protection, ' +
      'Remote Access.';
    Log('Enrollment failed: could not replace ' + Path);
    DeleteFile(TmpPath);
    Exit;
  end;
  if not RenameFile(TmpPath, Path) then
  begin
    if FileCopy(TmpPath, Path, False) then
      DeleteFile(TmpPath)
    else
    begin
      ErrorMsg := 'Remote pairing was not set up: the enrollment ' +
        'file could not be written. Pair later in Manager under ' +
        'Protection, Remote Access.';
      Log('Enrollment failed: could not move ' + TmpPath +
          ' into place as ' + Path);
      Exit;
    end;
  end;
  Log('Enrollment file written (relay pairing will be attempted ' +
      'by the Remote Agent)');
  Result := True;
end;

{ Upgrades from the SecureAppLocker-branded versions leave their
  Start Menu folder behind. Remove its shortcuts, and the folder
  itself only if nothing else is in it. }
procedure RemoveOldStartMenuShortcuts;
var
  Folder: String;
  FindRec: TFindRec;
begin
  Folder := ExpandConstant('{commonprograms}\SecureAppLocker');
  if not DirExists(Folder) then
    Exit;
  if FindFirst(Folder + '\*.lnk', FindRec) then
  begin
    try
      repeat
        DeleteFile(Folder + '\' + FindRec.Name);
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
  RemoveDir(Folder);
end;

{ ---------- install / upgrade sequencing ---------- }

function PromptForMasterPassword(const Caption: String): String;
var
  Form: TSetupForm;
  Label1: TNewStaticText;
  PasswordEdit: TPasswordEdit;
  OKButton, CancelButton: TNewButton;
begin
  Result := '';
  Form := CreateCustomForm(ScaleX(360), ScaleY(130), False, False);
  try
    Form.Caption := Caption;
    Label1 := TNewStaticText.Create(Form);
    Label1.Parent := Form;
    Label1.Left := ScaleX(16);
    Label1.Top := ScaleY(16);
    Label1.Width := ScaleX(328);
    Label1.WordWrap := True;
    Label1.Caption := 'Enter the AppLock by Biplop master password or recovery code:';
    PasswordEdit := TPasswordEdit.Create(Form);
    PasswordEdit.Parent := Form;
    PasswordEdit.Left := ScaleX(16);
    PasswordEdit.Top := ScaleY(52);
    PasswordEdit.Width := ScaleX(328);
    OKButton := TNewButton.Create(Form);
    OKButton.Parent := Form;
    OKButton.Left := ScaleX(176);
    OKButton.Top := ScaleY(92);
    OKButton.Width := ScaleX(80);
    OKButton.Caption := 'Continue';
    OKButton.ModalResult := mrOk;
    OKButton.Default := True;
    CancelButton := TNewButton.Create(Form);
    CancelButton.Parent := Form;
    CancelButton.Left := ScaleX(264);
    CancelButton.Top := ScaleY(92);
    CancelButton.Width := ScaleX(80);
    CancelButton.Caption := 'Cancel';
    CancelButton.ModalResult := mrCancel;
    Form.ActiveControl := PasswordEdit;
    if Form.ShowModal() = mrOk then
      Result := PasswordEdit.Text;
  finally
    Form.Free();
  end;
end;

function TryStopBothServices: Boolean;
begin
  Result := StopServiceAndWait(AgentServiceName) and
            StopServiceAndWait(ServiceName);
end;

{ ---------- clean install ---------- }

function DataDirPath: String;
begin
  Result := ExpandConstant('{commonappdata}\SecureAppLocker');
end;

{ Any data a clean install would destroy. Mirrors the service
  binary's --verify-uninstall fail-closed set, plus the config
  itself: a deleted config.dat with enrollment/backup left
  behind must not read as "nothing to protect". }
function ExistingDataPresent: Boolean;
var
  Dir: String;
begin
  Dir := DataDirPath;
  Result := FileExists(Dir + '\config.dat') or
            FileExists(Dir + '\config.dat.bak') or
            FileExists(Dir + '\remote-agent.json') or
            FileExists(Dir + '\lockout.dat');
end;

{ Verify a master password / recovery code against the stored
  hash via the installed service binary (--verify-uninstall:
  exit 0 = correct, or genuinely no master password set;
  1 = wrong, or corrupt/missing config with other data present).
  False when the binary is absent: verification is impossible,
  and clean install/uninstall must fail closed, not guess. }
function VerifyExistingMasterPassword(const Password: String): Boolean;
var
  TmpFile: String;
  ResultCode: Integer;
begin
  Result := False;
  if not FileExists(ExpandConstant('{app}\{#ServiceExe}')) then
    Exit;
  TmpFile := ExpandConstant('{tmp}\sal-verify-pw.txt');
  if not SavePasswordToUTF8File(TmpFile, Password) then Exit;
  if Exec(ExpandConstant('{app}\{#ServiceExe}'),
          '--verify-uninstall "' + TmpFile + '"', '',
          SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode = 0;
  DeleteFile(TmpFile);
end;

{ Bare flag support: /CLEANINSTALL carries no =value, which
  the param constant cannot distinguish from absent. }
function HasSetupParam(const Name: String): Boolean;
var
  I: Integer;
  Arg: String;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    Arg := Uppercase(ParamStr(I));
    if (Arg = '/' + Name) or (Pos('/' + Name + '=', Arg) = 1) then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function CleanInstallRequested: Boolean;
begin
  Result := WizardIsTaskSelected('cleaninstall') or
            HasSetupParam('CLEANINSTALL');
end;

{ Authenticate a requested clean install BEFORE setup touches
  services, DACLs or files, so a failed/cancelled authentication
  leaves the existing installation exactly as it was. Returns ''
  to proceed (CleanInstallPending set when a wipe is owed), or
  the error PrepareToInstall should abort with. }
function AuthenticateCleanInstall: String;
var
  Password: String;
  Attempt: Integer;
begin
  Result := '';
  CleanInstallPending := False;
  if not CleanInstallRequested then
    Exit;
  if not ExistingDataPresent then
  begin
    { Nothing to wipe and nothing to bypass: fresh PC. }
    CleanInstallPending := True;
    Exit;
  end;
  if not FileExists(ExpandConstant('{app}\{#ServiceExe}')) then
  begin
    Result := 'Clean install cannot verify the master password ' +
      'because the installed AppLock by Biplop files are missing. ' +
      'Install normally first, then run setup again and choose ' +
      'clean install.';
    Exit;
  end;
  Password := ExpandConstant('{param:MASTERPASSWORD|}');
  if Password = '' then
    Password := ExpandConstant('{param:UNINSTALLPASSWORD|}');
  if Password <> '' then
  begin
    if VerifyExistingMasterPassword(Password) then
    begin
      VerifiedMasterPassword := Password;
      CleanInstallPending := True;
    end
    else
      Result := 'Clean install blocked: wrong master password ' +
        'or recovery code.';
    Exit;
  end;
  { No password supplied: succeeds only when no master password
    is set yet (never-configured install). }
  if VerifyExistingMasterPassword('') then
  begin
    CleanInstallPending := True;
    Exit;
  end;
  if WizardSilent then
  begin
    Result := 'Clean install requires the master password ' +
      '(silent setup: pass /CLEANINSTALL with ' +
      '/MASTERPASSWORD=<master password>).';
    Exit;
  end;
  for Attempt := 1 to 3 do
  begin
    Password := PromptForMasterPassword(
      'AppLock by Biplop Clean Install');
    if Password = '' then
    begin
      Result := 'Clean install cancelled. Nothing was changed.';
      Exit;
    end;
    if VerifyExistingMasterPassword(Password) then
    begin
      VerifiedMasterPassword := Password;
      CleanInstallPending := True;
      Exit;
    end;
    MsgBox('Wrong master password or recovery code. ' +
      'Clean install blocked.', mbError, MB_OK);
  end;
  Result := 'Clean install blocked: wrong master password ' +
    'or recovery code.';
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Password: String;
  Attempt, ResultCode: Integer;
  Relaxed: Boolean;
begin
  { Clean-install authentication first: aborting here leaves
    services, DACLs and settings untouched. }
  Result := AuthenticateCleanInstall;
  if Result <> '' then
    Exit;
  if ServiceExists(ServiceName) or ServiceExists(AgentServiceName) then
  begin
    { Upgrade/repair. Pre-1.2.4 services can be relaxed directly
      (admins held WRITE_DAC -- the v1.2.4 bypass). Hardened
      1.2.4+ services cannot: setup must authenticate with the
      master password and the running service relaxes its own
      DACLs. That is deliberate -- a fake "upgrade" by a
      force-uninstall tool must not work either. }
    SetTamperGuardPause(True);
    if not TryStopBothServices then
    begin
      { Ensure the main service is up so it can verify the
        password over the pipe (admins keep SERVICE_START). }
      RunTool(ScExe, 'start "' + ServiceName + '"', ResultCode);
      WaitForServiceRunning(ServiceName);
      Relaxed := False;
      Password := VerifiedMasterPassword;
      if Password = '' then
        Password := ExpandConstant('{param:MASTERPASSWORD|}');
      if Password <> '' then
        Relaxed := RequestTamperRelax(Password)
      else if not WizardSilent then
      begin
        for Attempt := 1 to 3 do
        begin
          Password := PromptForMasterPassword(
            'AppLock by Biplop Upgrade');
          if Password = '' then
            Break;
          if RequestTamperRelax(Password) then
          begin
            Relaxed := True;
            Break;
          end;
          MsgBox('Wrong master password or recovery code, or the ' +
            'service could not be reached.', mbError, MB_OK);
        end;
      end;
      if Relaxed then
        TryStopBothServices;
    end;
    if not (ServiceIsStopped(AgentServiceName) and
            ServiceIsStopped(ServiceName)) then
    begin
      Result := 'The AppLock by Biplop services could not be ' +
        'stopped. Upgrading requires the master password ' +
        '(silent setup: pass /MASTERPASSWORD=<master password>).';
      Exit;
    end;
    { Authenticated (or pre-1.2.4): files may be replaced now. }
    ApplyAppFolderDeleteDeny(False);
  end;
  if Result = '' then
  begin
    if not KillProcess('SecureAppLocker.UI.exe') then
      Result := 'The AppLock by Biplop tray companion could not be ' +
        'closed. End SecureAppLocker.UI.exe in Task Manager ' +
        'and run setup again.';
    if (Result = '') and
       (not KillProcess('SecureAppLocker.Manager.exe')) then
      Result := 'The AppLock by Biplop Manager could not be closed. ' +
        'Close it and run setup again.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  RelayUrl, PairingCode, NormalizedCode, EnrollmentError: String;
begin
  if CurStep = ssPostInstall then
  begin
    ServicesFailed := False;
    CleanInstallFailed := False;
    EnrollmentError := '';
    { Upgrades from <=1.2.3: delete the old Add/Remove Programs
      entry (CreateUninstallRegKey=no only stops creating a new
      one; Inno does not remove a previous version's key). }
    RegDeleteKeyIncludingSubkeys(HKLM,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\' +
      '{7C10C0D9-C350-4C00-BFC7-66B524D0BE8A}_is1');
    RegDeleteKeyIncludingSubkeys(HKLM,
      'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\' +
      'Uninstall\{7C10C0D9-C350-4C00-BFC7-66B524D0BE8A}_is1');
    RegDeleteKeyIncludingSubkeys(HKCU,
      'Software\Microsoft\Windows\CurrentVersion\Uninstall\' +
      '{7C10C0D9-C350-4C00-BFC7-66B524D0BE8A}_is1');
    RemoveOldStartMenuShortcuts;
    { Clean install wipe: new binaries are in place, services
      are still stopped, enrollment/service configuration below
      has not run -- so the first start is a genuine first run
      (new master password in Manager, re-add apps, re-pair).
      Authentication already happened in PrepareToInstall.
      Deletes config (+.bak), lockout state, pairing enrollment,
      audit log and the legacy tamper-guard pause flag with the
      rest of the data folder; ApplyDataFolderAcls recreates it
      with the locked-down ACLs. }
    if CleanInstallPending then
    begin
      Log('Clean install: deleting existing data in ' + DataDirPath);
      DelTree(DataDirPath, True, True, True);
      if ExistingDataPresent then
      begin
        CleanInstallFailed := True;
        Log('Clean install: existing data could not be fully deleted');
      end;
    end;
    ApplyDataFolderAcls;
    { Enrollment only from /ENROLL + /RELAYURL together; no wizard
      page and no default relay. Without /ENROLL nothing is written
      and any existing pairing is left exactly as it is. Failures
      are collected and surfaced after the services are configured,
      so a bad pairing parameter never leaves the PC unprotected. }
    RelayUrl := Trim(ExpandConstant('{param:RELAYURL|}'));
    PairingCode := Trim(ExpandConstant('{param:ENROLL|}'));
    if (RelayUrl = '') and (PairingCode <> '') then
      EnrollmentError := 'Remote pairing was not set up: /ENROLL ' +
        'requires /RELAYURL as well (there is no default relay ' +
        'address). Pair later in Manager under Protection, ' +
        'Remote Access.'
    else if (PairingCode = '') and (RelayUrl <> '') then
      EnrollmentError := 'Remote pairing was not set up: /RELAYURL ' +
        'requires /ENROLL as well. Pair later in Manager under ' +
        'Protection, Remote Access.'
    else if PairingCode <> '' then
    begin
      if not IsValidRelayUrl(RelayUrl) then
        EnrollmentError := 'Remote pairing was not set up: the ' +
          'relay address must be a valid https:// address (http ' +
          'is allowed only on loopback), with no userinfo, query ' +
          'or fragment. Pair later in Manager under Protection, ' +
          'Remote Access.'
      else if not NormalizePairingCode(PairingCode, NormalizedCode) then
        EnrollmentError := 'Remote pairing was not set up: the ' +
          'pairing code must be in XXXX-XXXX format. Pair later ' +
          'in Manager under Protection, Remote Access.'
      else
        WriteEnrollment(NormalizeRelayUrl(RelayUrl), NormalizedCode,
          EnrollmentError);
    end;
    if EnrollmentError <> '' then
      Log('Enrollment not completed: ' + EnrollmentError);
    { ACLs again after writing the enrollment file, so the pairing
      code is never sitting in a folder with inherited permissions. }
    ApplyDataFolderAcls;
    ConfigureService(ServiceName, 'AppLock by Biplop Service',
      'AppLock by Biplop background watchdog: enforces application locking.',
      '{#ServiceExe}');
    ConfigureService(AgentServiceName, 'AppLock by Biplop Remote Agent',
      'AppLock by Biplop remote agent: outbound relay connection for ' +
      'remote lock/unlock. No inbound ports.',
      '{#AgentExe}');
    { Restore tamper layers BEFORE reporting failure: raising
      first left the watchdog paused and the app folder without
      delete-deny on every failed silent install. }
    SetTamperGuardPause(False);
    ApplyAppFolderDeleteDeny(True);
    if WizardSilent then
    begin
      { Silent deployment must not report success when the services
        are not running, a requested enrollment failed, or a
        requested clean install did not actually wipe. Tamper
        layers were already restored above, before this raise. }
      if CleanInstallFailed then
        RaiseException('Clean install did not delete the existing ' +
          'AppLock by Biplop settings; the previous configuration ' +
          'is still in place. See the setup log.')
      else if ServicesFailed and (EnrollmentError <> '') then
        RaiseException('AppLock by Biplop services could not be ' +
          'registered or started, and remote pairing was not set ' +
          'up. See the setup log.')
      else if ServicesFailed then
        RaiseException('AppLock by Biplop services could not be ' +
          'registered or started. See the setup log.')
      else if EnrollmentError <> '' then
        RaiseException(EnrollmentError);
    end
    else
    begin
      if CleanInstallFailed then
        MsgBox('AppLock by Biplop was installed, but the clean ' +
               'install could not delete the existing settings; ' +
               'the previous configuration is still in place. ' +
               'See the setup log.', mbError, MB_OK);
      if ServicesFailed then
        MsgBox('AppLock by Biplop was installed, but a Windows ' +
               'service could not be registered or started. ' +
               'Re-running setup (repair) usually fixes this; see ' +
               'docs\INSTALLER.md troubleshooting.', mbError, MB_OK);
      if EnrollmentError <> '' then
        MsgBox(EnrollmentError, mbError, MB_OK);
    end;
  end;
end;

{ ---------- uninstall ---------- }

{ Uninstall requires the master password or recovery code
  (verified against the PBKDF2 hash by the service binary itself,
  via its --verify-uninstall helper). Silent uninstall must pass
  /UNINSTALLPASSWORD=<password>. An administrator can always
  bypass this by deleting files manually; the guard stops casual
  removal by other users of the PC. }
function VerifyUninstallPassword(const Password: String): Boolean;
begin
  Result := VerifyExistingMasterPassword(Password);
end;

function InitializeUninstall(): Boolean;
var
  Password: String;
  Attempt: Integer;
begin
  Result := False;
  VerifiedUninstallPassword := '';
  Password := ExpandConstant('{param:UNINSTALLPASSWORD|}');
  if Password <> '' then
  begin
    Result := VerifyUninstallPassword(Password);
    if Result then
      VerifiedUninstallPassword := Password
    else
      Log('Uninstall blocked: wrong master password or recovery code (silent).');
    Exit;
  end;
  if UninstallSilent then
  begin
    Result := VerifyUninstallPassword('');
    if not Result then
      Log('Silent uninstall blocked: pass /UNINSTALLPASSWORD=<master password>.');
    Exit;
  end;
  for Attempt := 1 to 3 do
  begin
    Password := PromptForMasterPassword(
      'AppLock by Biplop Uninstall');
    if Password = '' then Exit;
    if VerifyUninstallPassword(Password) then
    begin
      VerifiedUninstallPassword := Password;
      Result := True;
      Exit;
    end;
    MsgBox('Wrong master password or recovery code. Uninstall blocked.', mbError, MB_OK);
  end;
end;


procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  DataDir: String;
  Purge: Boolean;
begin
  if CurUninstallStep = usUninstall then
  begin
    { Master password already verified in InitializeUninstall.
      Only now pause the watchdog and relax DACLs (inside
      StopServiceAndWait) so legitimate removal can proceed. }
    SetTamperGuardPause(True);
    { Hardened services: only the running service can relax its
      DACL, after verifying the password InitializeUninstall
      already checked. Pre-1.2.4: direct relax in
      StopServiceAndWait still works as fallback. }
    if VerifiedUninstallPassword <> '' then
      RequestTamperRelax(VerifiedUninstallPassword);
    ApplyAppFolderDeleteDeny(False);
    StopServiceAndWait(AgentServiceName);
    StopServiceAndWait(ServiceName);
    if not KillProcess('SecureAppLocker.UI.exe') then
      Log('UI companion still running during uninstall');
    if not KillProcess('SecureAppLocker.Manager.exe') then
      Log('Manager still running during uninstall');
    if ServiceExists(AgentServiceName) then
      RunTool(ScExe, 'delete "' + AgentServiceName + '"', ResultCode);
    if ServiceExists(ServiceName) then
      RunTool(ScExe, 'delete "' + ServiceName + '"', ResultCode);
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    { Runtime leftovers Inno does not own. }
    DeleteFile(ExpandConstant('{app}\UI\ui_hotkey.log'));
    DataDir := ExpandConstant('{commonappdata}\SecureAppLocker');
    Purge := ExpandConstant('{param:PURGE|}') <> '';
    if (not Purge) and (not UninstallSilent) and DirExists(DataDir) then
      Purge := MsgBox('Also delete AppLock by Biplop settings, master-' +
        'password data, pairing and audit logs in ' + DataDir + '?' +
        Chr(13) + Chr(10) + Chr(13) + Chr(10) + 'Choose No to keep them for a future reinstall.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    if Purge then
      DelTree(DataDir, True, True, True);
  end;
end;
