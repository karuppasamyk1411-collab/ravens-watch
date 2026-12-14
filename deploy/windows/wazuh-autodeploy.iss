; ============================================================================
;  Wazuh Auto-Deploy for Windows
;
;  Build:  iscc wazuh-autodeploy.iss
;  Output: dist\wazuh-autodeploy-setup.exe
;
;  Wraps the Wazuh agent MSI, Sysmon and the channel configuration into one
;  wizard. The heavy lifting is in wazuh-deploy.ps1, which is bundled and run
;  after the wizard collects its inputs.
;
;  Permissive enrollment: the wizard collects a password because the manager
;  may require one, but the script detects the real mode and warns rather than
;  failing when the manager ignores it.
; ============================================================================

#define AppName        "Wazuh Auto-Deploy"
#define AppVersion     "1.0.3"
#define AppPublisher   "GOAD Lab"
; Deploy ROOT, one level above this .iss (which lives in deploy\windows\).
; SourcePath is the folder holding the script, so appending ".." makes DeployDir
; resolve to deploy\. The references below are written against that root
; ({#DeployDir}\windows\file) - do not also drop the \windows\ segment or the
; paths double up into deploy\windows\windows\.
; The old hardcoded "E:\CyberSecurity\Deploy" made iscc fail on every other machine.
#define DeployDir      AddBackslash(SourcePath) + ".."
; Prints the resolved value in the iscc output - verify it before trusting a build.
#pragma message DeployDir

; Wazuh agent version to request. Minor version skew against the manager is
; tolerated; see the version note in wazuh-deploy.ps1.
#define WazuhVersion   "4.14.10"

[Setup]
AppId={{8F2C1A44-9E3B-4D7A-B1C6-5A2E7D9F3B10}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\WazuhAutoDeploy
DisableDirPage=yes
DisableProgramGroupPage=yes
OutputDir={#DeployDir}\windows\dist
OutputBaseFilename=wazuh-autodeploy-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName={#AppName} {#AppVersion}
; No license page: this is an internal lab tool.
; No "run now" checkbox: it runs as part of the install.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
; The deployable logic lives in one script so the .exe and the plain .ps1
; distribute the same behaviour.
Source: "{#DeployDir}\windows\wazuh-deploy.ps1";   DestDir: "{app}"; Flags: ignoreversion
Source: "{#DeployDir}\windows\sysmon-goad.xml";    DestDir: "{app}"; Flags: ignoreversion

[Run]
; Runs after files are copied. The PowerShell script performs every step and
; writes its result to a log the wizard echoes on failure.
;
; NOTE on -Password: powershell.exe strips an empty quoted argument, so
;   -Password ""  binds the parameter to nothing and the script dies with
;   "Missing an argument for parameter 'Password'".
; The password switch is therefore emitted by GetPasswordArg, which returns
; either  -Password "value"  or  -NoPassword  and never an empty string.
;
; NOTE on elevation: PrivilegesRequired=admin elevates Setup, but a [Run] entry
; still launches with the invoking user's token unless 'runascurrentuser' is
; absent AND 'postinstall' is used. In practice the reliable fix is to write the
; result somewhere persistent and mark the entry postinstall, which Inno runs in
; the elevated context after the install completes.
;
; NOTE on the result path: {tmp} is a virtual directory that Inno deletes before
; CurStepChanged fires, so the wizard could never read the result. Write to
; {commonappdata} instead, which persists.
Filename: "powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\wazuh-deploy.ps1"" -ManagerHost ""{code:GetManagerHost}"" -AgentName ""{code:GetAgentName}"" {code:GetPasswordArg} -SysmonConfig ""{app}\sysmon-goad.xml"" -ResultFile ""{commonappdata}\WazuhAutoDeploy\deploy-result.txt"""; \
  StatusMsg: "Deploying Wazuh agent, Sysmon and channel configuration..."; \
  Flags: waituntilterminated runhidden

[UninstallRun]
; Stop the agent service before the uninstaller removes the payload. Agent and
; Sysmon themselves are left installed deliberately: both are shared tooling and
; are removed with their own uninstallers.
Filename: "sc.exe"; Parameters: "stop WazuhSvc"; \
  Flags: runhidden waituntilterminated; RunOnceId: "StopWazuhSvc"

[Code]
var
  ManagerPage: TInputQueryWizardPage;
  PasswordPage: TInputQueryWizardPage;

procedure InitializeWizard;
begin
  { Manager IP + agent name, pre-filled with the lab defaults. }
  ManagerPage := CreateInputQueryPage(wpWelcome,
    'Manager connection',
    'Where should this host report?',
    'The manager address is pre-filled for the GOAD lab. Change it for a different deployment.');
  ManagerPage.Add('Manager IP address:', False);
  ManagerPage.Add('Agent name:', False);
  ManagerPage.Values[0] := '192.168.56.50';
  ManagerPage.Values[1] := ExpandConstant('{computername}');

  { Enrollment password. Optional: the manager may not require one. }
  PasswordPage := CreateInputQueryPage(ManagerPage.ID,
    'Enrollment password (optional)',
    'Leave blank if the manager does not require one',
    'If the manager runs with use_password=no this is ignored and a warning is shown at the end. Leave blank unless you know the manager requires it.');
  PasswordPage.Add('Password:', True);
  PasswordPage.Values[0] := '';
end;

function GetManagerHost(Param: String): String;
begin
  Result := Trim(ManagerPage.Values[0]);
end;

function GetAgentName(Param: String): String;
begin
  Result := Trim(ManagerPage.Values[1]);
end;

function GetPassword(Param: String): String;
begin
  Result := PasswordPage.Values[0];
end;

{ Returns a complete argument fragment. Never returns an empty quoted string,
  because powershell.exe strips those and the parameter fails to bind. }
function GetPasswordArg(Param: String): String;
var
  P: String;
begin
  P := Trim(PasswordPage.Values[0]);
  if P <> '' then
    Result := '-Password "' + P + '"'
  else
    Result := '-NoPassword';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = ManagerPage.ID then begin
    if Trim(ManagerPage.Values[0]) = '' then begin
      MsgBox('Enter the manager IP address.', mbError, MB_OK);
      Result := False;
    end;
    if Trim(ManagerPage.Values[1]) = '' then begin
      MsgBox('Enter an agent name.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function GetDeployLog(): String;
var
  S: AnsiString;
  Path: String;
begin
  { Must match the -ResultFile path in [Run]: commonappdata persists, the
    virtual tmp directory does not survive into CurStepChanged. }
  Path := ExpandConstant('{commonappdata}\WazuhAutoDeploy\deploy-result.txt');
  Result := '';
  if FileExists(Path) then begin
    if LoadStringFromFile(Path, S) then
      Result := String(S);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Report: String;
  Where: String;
begin
  if CurStep = ssPostInstall then begin
    Where := ExpandConstant('{commonappdata}\WazuhAutoDeploy\deploy-result.txt');
    Report := GetDeployLog();

    { Never show a dialog in silent/unattended runs. /SUPPRESSMSGBOXES only
      suppresses Inno's own dialogs; a MsgBox() called from [Code] still
      blocks, which hangs an unattended install forever with no exit. }
    if WizardSilent then begin
      if Pos('RESULT: OK', Report) > 0 then
        Log('deploy result: OK')
      else if Report <> '' then
        Log('deploy result: not confirmed')
      else
        Log('deploy result: no result file at ' + Where);
      Exit;
    end;

    if Pos('RESULT: OK', Report) > 0 then
      MsgBox('Wazuh agent deployed and enrolled.' + #13#10 + #13#10 + Report,
             mbInformation, MB_OK)
    else if Report <> '' then
      MsgBox('Deployment finished but enrollment did not confirm.' + #13#10 +
             'Detail is below; full log: ' + Where + #13#10 + #13#10 + Report,
             mbError, MB_OK)
    else
      MsgBox('The deploy script produced no result file.' + #13#10 +
             'Expected: ' + Where + #13#10 +
             'Check %TEMP%\wazuh-deploy.log for details.',
             mbError, MB_OK);
  end;
end;
