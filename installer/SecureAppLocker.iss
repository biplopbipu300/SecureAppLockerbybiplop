; SecureAppLocker Windows installer (Inno Setup 6).
;
; Build (from repo root, after `dotnet publish` of the four Windows
; projects into .\publish\{Service,Manager,UI,RemoteAgent} and after
; scripts\generate-icons.py has produced the icon assets):
;
;   ISCC.exe /DMyAppVersion=1.1.0 installer\SecureAppLocker.iss
;
; Optional defines:
;   /DMyAppVersion=x.y.z   version stamped into the installer (default 1.1.0)
;   /DPublishDir=<path>    publish output root (default ..\publish)
;   /DOutputDir=<path>     installer output dir (default installer\Output)
;
; Silent deployment / enrollment (pairing code is one-time, 10-minute
; expiry; it is never written to the setup log by this script):
;
;   SecureAppLocker-Setup-1.1.0.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
;       /RELAYURL=https://relay.example.com /ENROLL=<pairing-code>
;
; See docs\INSTALLER.md for the full deployment + test guide.

#ifndef MyAppVersion
  #define MyAppVersion "1.1.0"
#endif
#ifndef PublishDir
  #define PublishDir "..\publish"
#endif
#ifndef OutputDir
  #define OutputDir "Output"
#endif

#define MyAppName "SecureAppLocker"
; Placeholder until a publisher identity / code-signing certificate exists.
; An unsigned installer will trigger SmartScreen; see docs\INSTALLER.md.
#define MyAppPublisher "SecureAppLocker (personal build)"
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
; Fixed quad version: CI date versions (0.1.261212) exceed the 65535
; per-part limit for Windows version resources.
VersionInfoVersion=1.1.0.0
VersionInfoProductName={#MyAppName}
VersionInfoCompany={#MyAppPublisher}
; Fixed install dir under Program Files, deliberately not user-selectable:
; the SYSTEM services execute from here, so the folder must never be
; writable by standard users. {autopf} = Program Files on x64.
DefaultDirName={autopf}\{#MyAppName}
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
UninstallDisplayIcon={app}\{#ManagerExe}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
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
Name: "desktopicon"; Description: "Create a &desktop shortcut to SecureAppLocker Manager"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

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
Name: "{commonprograms}\{#MyAppName}\SecureAppLocker Manager"; Filename: "{app}\{#ManagerExe}"; WorkingDir: "{app}\Manager"; IconFilename: "{app}\{#ManagerExe}"; Comment: "Configure SecureAppLocker (administrator)"
Name: "{commondesktop}\SecureAppLocker Manager"; Filename: "{app}\{#ManagerExe}"; WorkingDir: "{app}\Manager"; IconFilename: "{app}\{#ManagerExe}"; Tasks: desktopicon

[Registry]
; UI companion (tray + password prompt + Ctrl+Alt+L hotkey) for every
; user at logon. The service enforces from boot; the prompt appears
; once a user session exists.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "SecureAppLockerUI"; ValueData: """{app}\{#UiExe}"""; Flags: uninsdeletevalue
; "Run via SecureAppLocker" (Trusted Run): the UI already implements
; --trusted-run <target> (password-verified one-time parent immunity),
; so the installer only registers the Explorer verb. HKLM\Software\Classes
; (not HKCR) so it applies machine-wide and uninstalls cleanly.
Root: HKLM; Subkey: "Software\Classes\exefile\shell\SecureAppLockerTrustedRun"; ValueType: string; ValueName: ""; ValueData: "Run via SecureAppLocker"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\exefile\shell\SecureAppLockerTrustedRun"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\{#UiExe},0"
Root: HKLM; Subkey: "Software\Classes\exefile\shell\SecureAppLockerTrustedRun\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#UiExe}"" --trusted-run ""%1"""

[Run]
; Offer to open Manager (first-run master-password setup) at the end of
; an interactive install. Services are already registered + started by
; CurStepChanged(ssPostInstall) before [Run] entries execute.
Filename: "{app}\{#UiExe}"; Flags: nowait skipifsilent shellexec runasoriginaluser
Filename: "{app}\{#ManagerExe}"; Description: "Open SecureAppLocker Manager to finish setup"; Flags: postinstall nowait skipifsilent shellexec

[Code]
const
  ServiceName = 'SecureAppLockerService';
  AgentServiceName = 'SecureAppLockerRemoteAgent';

var
  EnrollPage: TInputQueryWizardPage;
  ServicesFailed: Boolean;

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

function ServiceIsStopped(const Name: String): Boolean;
var
  Output: String;
  StatePos, I: Integer;
begin
  Output := QueryService(Name);
  if Output = '' then
  begin
    Result := True;
    Exit;
  end;
  { Parse the numeric STATE code (1 = stopped): the state word in
    sc.exe output is localized, the code is not. }
  Result := False;
  StatePos := Pos('STATE', Output);
  if StatePos > 0 then
  begin
    I := StatePos + 5;
    while (I <= Length(Output)) and
          (not ((Output[I] >= '0') and (Output[I] <= '9'))) do
      Inc(I);
    Result := (I <= Length(Output)) and (Output[I] = '1');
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

procedure KillProcess(const ImageName: String);
var
  ResultCode: Integer;
begin
  RunTool(ExpandConstant('{sys}\taskkill.exe'),
          '/IM "' + ImageName + '" /F', ResultCode);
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
  RunTool(ScExe, 'description "' + Name + '" "' + Description + '"', ResultCode);
  { Restart on failure: 5 s, then 10 s, then 30 s; failure counter
    resets after a day. failureflag=1 also applies recovery actions
    when the service stops with a non-zero exit code (not only on
    crash), which is what we want for a watchdog. }
  RunTool(ScExe, 'failure "' + Name +
    '" reset= 86400 actions= restart/5000/restart/10000/restart/30000',
    ResultCode);
  RunTool(ScExe, 'failureflag "' + Name + '" 1', ResultCode);
  if (not RunTool(ScExe, 'start "' + Name + '"', ResultCode)) or
     ((ResultCode <> 0) and (ResultCode <> 1056)) then { 1056 = already running }
  begin
    Log('Service ' + Name + ' failed to start, sc exit code ' +
        IntToStr(ResultCode));
    ServicesFailed := True;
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

{ ---------- enrollment (/ENROLL, /RELAYURL, wizard page) ---------- }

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

procedure WriteEnrollment(const RelayUrl, PairingCode: String);
var
  DataDir, Path, Json: String;
  Lines: TArrayOfString;
begin
  DataDir := ExpandConstant('{commonappdata}\SecureAppLocker');
  Path := DataDir + '\remote-agent.json';
  { A relay URL alone must not unpair an already-paired PC, so only
    write when a pairing code is supplied, or when no enrollment file
    exists yet. A supplied code intentionally re-pairs: the agent
    redeems it, stores the new DPAPI-protected credential, and clears
    the code from this file. The code itself is never logged. }
  if (PairingCode = '') and FileExists(Path) then
    Exit;
  ForceDirectories(DataDir);
  Json := '{' + #13#10 +
    '  "relayUrl": "' + JsonEscape(RelayUrl) + '",' + #13#10 +
    '  "pairingCode": "' + JsonEscape(PairingCode) + '",' + #13#10 +
    '  "deviceName": "' + JsonEscape(GetComputerNameString) + '"' + #13#10 +
    '}' + #13#10;
  SetArrayLength(Lines, 1);
  Lines[0] := Json;
  if SaveStringsToUTF8File(Path, Lines, False) then
    Log('Enrollment file written (relay pairing ' +
        'will be attempted by the Remote Agent)')
  else
    Log('WARNING: could not write enrollment file ' + Path);
end;

function ParamOrPageValue(const ParamName: String; PageIndex: Integer): String;
begin
  { Command-line parameters win over wizard fields, so silent and
    interactive-with-params installs behave identically. }
  Result := Trim(ExpandConstant('{param:' + ParamName + '|}'));
  if (Result = '') and (EnrollPage <> nil) then
    Result := Trim(EnrollPage.Values[PageIndex]);
end;

{ ---------- wizard ---------- }

procedure InitializeWizard;
begin
  EnrollPage := CreateInputQueryPage(wpSelectTasks,
    'Remote Access (optional)',
    'Pair this PC with your SecureAppLocker web app',
    'Generate a one-time pairing code in the web app (Pair device), ' +
    'then enter the code here (relay address is prefilled). Leave the code blank ' +
    'to skip — you can pair later in Manager > Protection > Remote Access.');
  EnrollPage.Add('Relay address (e.g. https://relay.example.com):', False);
  EnrollPage.Add('One-time pairing code:', True);
  EnrollPage.Values[0] := ExpandConstant('{param:RELAYURL|https://applockbybiplop.biplopbipu300.workers.dev}');
  EnrollPage.Values[1] := ExpandConstant('{param:ENROLL|}');
end;

function IsValidRelayUrl(const Url: String): Boolean;
var
  Lower: String;
begin
  { https anywhere, http only on loopback (dev relay). The pairing
    code and later the device credential / unlock passwords transit
    this address, so plain http to a remote host is refused. }
  Lower := Lowercase(Trim(Url));
  Result := ((Pos('https://', Lower) = 1) and (Pos('@', Lower) = 0)) or
            (Pos('http://localhost/', Lower) = 1) or
            (Lower = 'http://localhost') or
            (Pos('http://localhost:', Lower) = 1) or
            (Pos('http://127.0.0.1/', Lower) = 1) or
            (Lower = 'http://127.0.0.1') or
            (Pos('http://127.0.0.1:', Lower) = 1);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  RelayUrl, PairingCode: String;
begin
  Result := True;
  if (EnrollPage <> nil) and (CurPageID = EnrollPage.ID) then
  begin
    RelayUrl := Trim(EnrollPage.Values[0]);
    PairingCode := Trim(EnrollPage.Values[1]);
    if (PairingCode <> '') and (not IsValidRelayUrl(RelayUrl)) then
    begin
      MsgBox('Enter the relay address (starting with https://) ' +
             'together with the pairing code, or clear the code to ' +
             'pair later from Manager.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

{ ---------- install / upgrade sequencing ---------- }

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  { Upgrade path: stop both services before any file is replaced, so
    running binaries are never locked. RemoteAgent first (it depends
    on the main service's command pipe), then the watchdog. }
  if not StopServiceAndWait(AgentServiceName) then
    Result := 'The SecureAppLocker Remote Agent service did not stop. ' +
              'Stop it manually (services.msc) and run setup again.';
  if (Result = '') and (not StopServiceAndWait(ServiceName)) then
    Result := 'The SecureAppLocker service did not stop. ' +
              'Stop it manually (services.msc) and run setup again.';
  if Result = '' then
  begin
    { Tray/UI and Manager hold files under the app folder open; CloseApplications
      asks nicely first, this is the backstop for the tray companion
      (which has no main window to close). Services are already stopped,
      so killing the UI here cannot trigger lockdown mode. }
    KillProcess('SecureAppLocker.UI.exe');
    KillProcess('SecureAppLocker.Manager.exe');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  RelayUrl, PairingCode: String;
begin
  if CurStep = ssPostInstall then
  begin
    ServicesFailed := False;
    ApplyDataFolderAcls;
    RelayUrl := ParamOrPageValue('RELAYURL', 0);
    PairingCode := ParamOrPageValue('ENROLL', 1);
    if (PairingCode <> '') and (not IsValidRelayUrl(RelayUrl)) then
    begin
      { Silent installs never see the wizard validation; never write
        a pairing code destined for a non-https relay. }
      Log('Enrollment skipped: relay address is not https (or loopback http).');
      if not WizardSilent then
        MsgBox('Remote pairing was skipped: the relay address must ' +
               'start with https://. You can pair later in Manager.',
               mbError, MB_OK);
    end
    else if (RelayUrl <> '') or (PairingCode <> '') then
      WriteEnrollment(RelayUrl, PairingCode);
    { ACLs again after writing the enrollment file, so the pairing
      code is never sitting in a folder with inherited permissions. }
    ApplyDataFolderAcls;
    ConfigureService(ServiceName, 'SecureAppLocker Service',
      'SecureAppLocker background watchdog: enforces application locking.',
      '{#ServiceExe}');
    ConfigureService(AgentServiceName, 'SecureAppLocker Remote Agent',
      'SecureAppLocker remote agent: outbound relay connection for ' +
      'remote lock/unlock. No inbound ports.',
      '{#AgentExe}');
    if ServicesFailed and WizardSilent then
      { Silent deployment must not report success when the services
        are not running. }
      RaiseException('SecureAppLocker services could not be ' +
        'registered or started. See the setup log.')
    else if ServicesFailed then
      MsgBox('SecureAppLocker was installed, but a Windows service ' +
             'could not be registered or started. Re-running setup ' +
             '(repair) usually fixes this; see docs\INSTALLER.md ' +
             'troubleshooting.', mbError, MB_OK);
  end;
end;

{ ---------- uninstall ---------- }

{ Uninstall requires the master password (verified against the
  PBKDF2 hash by the service binary itself). Silent uninstall must
  pass /UNINSTALLPASSWORD=<password>. An administrator can always
  bypass this by deleting files manually; the guard stops casual
  removal by other users of the PC. }
function VerifyUninstallPassword(const Password: String): Boolean;
var
  TmpFile: String;
  ResultCode: Integer;
begin
  Result := False;
  TmpFile := ExpandConstant('{tmp}\sal-uninstall-pw.txt');
  if not SaveStringToFile(TmpFile, Password, False) then Exit;
  if Exec(ExpandConstant('{app}\{#ServiceExe}'),
          '--verify-uninstall "' + TmpFile + '"', '',
          SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Result := ResultCode = 0;
  DeleteFile(TmpFile);
end;

function InitializeUninstall(): Boolean;
var
  Form: TSetupForm;
  Label1: TNewStaticText;
  PasswordEdit: TPasswordEdit;
  OKButton, CancelButton: TNewButton;
  Password: String;
  Attempt: Integer;
begin
  Result := False;
  Password := ExpandConstant('{param:UNINSTALLPASSWORD|}');
  if Password <> '' then
  begin
    Result := VerifyUninstallPassword(Password);
    if not Result then
      Log('Uninstall blocked: wrong master password (silent).');
    Exit;
  end;
  if UninstallSilent then
  begin
    { No password supplied: only allow if none is set (helper
      returns success for empty password only in that case). }
    Result := VerifyUninstallPassword('');
    if not Result then
      Log('Silent uninstall blocked: pass /UNINSTALLPASSWORD=<master password>.');
    Exit;
  end;
  for Attempt := 1 to 3 do
  begin
    Form := CreateCustomForm();
    try
      Form.Caption := 'SecureAppLocker Uninstall';
      Form.ClientWidth := ScaleX(360);
      Form.ClientHeight := ScaleY(130);
      Label1 := TNewStaticText.Create(Form);
      Label1.Parent := Form;
      Label1.Left := ScaleX(16);
      Label1.Top := ScaleY(16);
      Label1.Width := ScaleX(328);
      Label1.WordWrap := True;
      Label1.Caption := 'Enter the SecureAppLocker master password to uninstall:';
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
      OKButton.Caption := 'Uninstall';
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
      if Form.ShowModal() <> mrOk then Exit;
      Password := PasswordEdit.Text;
    finally
      Form.Free();
    end;
    if VerifyUninstallPassword(Password) then
    begin
      Result := True;
      Exit;
    end;
    MsgBox('Wrong master password. Uninstall blocked.', mbError, MB_OK);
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
    { Master password already verified in InitializeUninstall. }
    StopServiceAndWait(AgentServiceName);
    StopServiceAndWait(ServiceName);
    KillProcess('SecureAppLocker.UI.exe');
    KillProcess('SecureAppLocker.Manager.exe');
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
      Purge := MsgBox('Also delete SecureAppLocker settings, master-' +
        'password data, pairing and audit logs in ' + DataDir + '?' +
        Chr(13) + Chr(10) + Chr(13) + Chr(10) + 'Choose No to keep them for a future reinstall.',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
    if Purge then
      DelTree(DataDir, True, True, True);
  end;
end;
