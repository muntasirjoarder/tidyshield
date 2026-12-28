; Built by build.ps1
#ifndef OldName
#define OldName "ScanMe"   ; the app's first name: replaced, and its history kept
#endif
[Setup]
AppId={{C2B7D9A4-51E6-4F0B-8E3A-94D1B60F7A25}
AppName=TidyShield
AppVersion={#AppVersion}
AppPublisher=Muntasir Joarder
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\TidyShield
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
UsedUserAreasWarning=no
AppMutex=Local\TidyShieldWindow,Local\{#OldName}Window
LicenseFile=..\LICENSE
SetupIconFile=build\TidyShield.ico
UninstallDisplayIcon={app}\TidyShield.exe
WizardStyle=modern
OutputDir=build
OutputBaseFilename=TidyShield-Setup-{#AppVersion}

[Tasks]
Name: desktop; Description: "Put a shortcut on the desktop"
Name: monthly; Description: "Scan every 4 weeks and tell me if something needs fixing (never changes anything)"; Flags: unchecked

[InstallDelete]
; no leftovers from an older version
Type: filesandordirs; Name: "{app}\tools"
Type: filesandordirs; Name: "{app}\ui"

[Dirs]
; made by the code below, so the uninstaller must be told to remove it
Name: "{app}"; Flags: uninsalwaysuninstall

[Files]
Source: "build\app\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{autoprograms}\TidyShield"; Filename: "{app}\TidyShield.exe"
Name: "{autodesktop}\TidyShield"; Filename: "{app}\TidyShield.exe"; Tasks: desktop

[Run]
Filename: "{app}\TidyShield.exe"; Parameters: "--schedule month"; StatusMsg: "Setting up the automatic scan..."; Tasks: monthly
Filename: "{app}\TidyShield.exe"; Description: "Open TidyShield"; Flags: postinstall nowait skipifsilent runascurrentuser

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""TidyShield scan"" /F"; Flags: runhidden; RunOnceId: "task"

[UninstallDelete]
Type: filesandordirs; Name: "{localappdata}\TidyShield"

[Code]
// Files can belong to the person installing, and Windows lets an owner change them even without admin rights. TidyShield runs as
// administrator, so that would let any program they start take over the PC. S-1-3-4 (owner rights) takes that away.
procedure CurStepChanged(Step: TSetupStep);
var Code: Integer; Old, Data: String;
begin
  if Step <> ssInstall then exit;
  Old := ExpandConstant('{autopf}\{#OldName}\unins000.exe'); Data := ExpandConstant('{commonappdata}\');
  if FileExists(Old) then begin
    // its scripts are still in Windows' logs: keep them, so the first scan recognises them
    if DirExists(Data + '{#OldName}') and ForceDirectories(Data + '{#OldName}\own') then begin
      CopyFile(ExtractFilePath(Old) + 'tools\app\Engine.ps1', Data + '{#OldName}\own\old-engine.ps1', False);
      CopyFile(ExtractFilePath(Old) + 'tools\pc_attack_surface_scan.ps1', Data + '{#OldName}\own\old-scan.ps1', False);
    end;
    if not Exec(Old, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      RaiseException('{#OldName} could not be removed. Uninstall it in Settings > Apps, then try again.');
    if DirExists(Data + '{#OldName}') and not DirExists(Data + 'TidyShield') then
      if not RenameFile(Data + '{#OldName}', Data + 'TidyShield') then
        MsgBox('Your {#OldName} history could not be moved. It is still in ' + Data + '{#OldName}', mbInformation, MB_OK);
  end;
  if not ForceDirectories(ExpandConstant('{app}')) or
     not Exec(ExpandConstant('{sys}\icacls.exe'), ExpandConstant('"{app}" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX *S-1-3-4:(OI)(CI)RX'), '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    RaiseException('The program folder could not be protected. Nothing was installed.');
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if (Step = usPostUninstall) and DirExists(ExpandConstant('{commonappdata}\TidyShield')) then
    if SuppressibleMsgBox('Also delete your TidyShield history, reports and backups?' + #13#10#13#10 + 'Programs you blocked are kept in the same folder and would be deleted for good.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      DelTree(ExpandConstant('{commonappdata}\TidyShield'), True, True, True);
end;
