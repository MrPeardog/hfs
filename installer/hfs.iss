; Inno Setup script for the HFS beta installer. Build with installer\build.ps1 (which builds the release programs first).
#define AppName "HFS - Hurst Forensic Suite"
#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#define AppBeta "beta35"
#define RepoRoot ".."

[Setup]
AppId={{6B0E4B52-8B8C-4F0A-9E5E-48465304A001}
AppName={#AppName}
AppVersion={#AppVersion} {#AppBeta}
AppVerName={#AppName} {#AppVersion} {#AppBeta}
AppPublisher=HFS beta
DefaultDirName={autopf}\HFS
DefaultGroupName=HFS
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=HFS-Setup-{#AppVersion}-{#AppBeta}
SetupIconFile=hfs.ico
UninstallDisplayIcon={app}\hfs-gui.exe
InfoBeforeFile=BETA-README.txt
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes
ChangesEnvironment=yes
VersionInfoVersion={#AppVersion}.0
VersionInfoDescription={#AppName} setup
CloseApplications=yes

[InstallDelete]
; Anything an earlier version left in its documentation folder goes before the new files are written.
Type: filesandordirs; Name: "{app}\docs"
Type: filesandordirs; Name: "{app}\python"
Type: filesandordirs; Name: "{app}\av"

[Components]
Name: "main"; Description: "HFS program files"; Types: full compact custom; Flags: fixed
Name: "scripting"; Description: "Scripting (Python 3.14 runtime and the hfs package, about 28 MB): run your own .py scripts from the Scripts window"; Types: full
Name: "antivirus"; Description: "Antivirus (ClamAV 1.5.4 engine, about 25 MB; GPL, runs as a separate program; virus definitions are downloaded afterwards with 'hfs av update')"; Types: full

[Types]
Name: "full"; Description: "Full installation (with Python scripting and the antivirus engine)"
Name: "compact"; Description: "Program only (use your own Python for scripting, or none)"
Name: "custom"; Description: "Custom installation"; Flags: iscustom

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "assoc"; Description: "Open &.hfscase case files with HFS"; GroupDescription: "File types:"
Name: "addtopath"; Description: "Add the &hfs command-line program to my PATH"; GroupDescription: "Command line:"; Flags: unchecked

[Files]
Source: "{#RepoRoot}\target\release\hfs-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\target\release\hfs.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "hfs.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "BETA-README.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#RepoRoot}\docs\*.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "stage\python\*"; DestDir: "{app}\python"; Flags: ignoreversion recursesubdirs createallsubdirs; Components: scripting
Source: "stage\av\*"; DestDir: "{app}\av"; Flags: ignoreversion recursesubdirs createallsubdirs; Components: antivirus

[UninstallDelete]
Type: filesandordirs; Name: "{app}\av"
; Python writes __pycache__ folders into its own folder while scripts run.
Type: filesandordirs; Name: "{app}\python"

[Icons]
Name: "{autoprograms}\HFS"; Filename: "{app}\hfs-gui.exe"; IconFilename: "{app}\hfs.ico"
Name: "{autoprograms}\HFS beta notes"; Filename: "{app}\BETA-README.txt"
Name: "{autodesktop}\HFS"; Filename: "{app}\hfs-gui.exe"; IconFilename: "{app}\hfs.ico"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Classes\.hfscase"; ValueType: string; ValueName: ""; ValueData: "HFS.Case"; Flags: uninsdeletevalue uninsdeletekeyifempty; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\HFS.Case"; ValueType: string; ValueName: ""; ValueData: "HFS case file"; Flags: uninsdeletekey; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\HFS.Case\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\hfs.ico"; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\HFS.Case\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\hfs-gui.exe"" ""%1"""; Tasks: assoc
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\hfs-gui.exe"; Description: "Start HFS now"; Flags: nowait postinstall skipifsilent

[Code]
const
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{6B0E4B52-8B8C-4F0A-9E5E-48465304A001}_is1';

{ The uninstall command of an earlier HFS (per-user or all-users install), or '' when there is none. }
function PreviousUninstaller(var Version: string): string;
var
  S: string;
begin
  Result := '';
  Version := '';
  if not RegQueryStringValue(HKCU, UninstallKey, 'UninstallString', S) then
    if not RegQueryStringValue(HKLM, UninstallKey, 'UninstallString', S) then
    begin
      { No registry entry (it can go missing): an earlier copy in the folder this setup would install to. }
      S := ExpandConstant('{autopf}\HFS\unins000.exe');
      if not FileExists(S) then
        exit;
      Version := 'earlier copy';
      Result := S;
      exit;
    end;
  if not RegQueryStringValue(HKCU, UninstallKey, 'DisplayVersion', Version) then
    RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', Version);
  Result := RemoveQuotes(S);
end;

{ Run the earlier version's own uninstaller first and wait until it has really finished (it hands over to a copy of
  itself, so the first process ends early). Cases, hash sets, keyword lists and settings live outside the program
  folder and are not touched. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Uninst, Version: string;
  Code, Waited: Integer;
begin
  Result := '';
  Uninst := PreviousUninstaller(Version);
  if (Uninst = '') or not FileExists(Uninst) then exit;
  WizardForm.PreparingLabel.Caption := 'Removing the earlier version (' + Version + ')...';
  WizardForm.PreparingLabel.Visible := True;
  if not Exec(Uninst, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, Code) then
  begin
    Result := 'The earlier version of HFS (' + Version + ') could not be removed (' + SysErrorMessage(Code) + '). Close HFS and run its uninstaller from Settings > Apps, then run this setup again.';
    exit;
  end;
  Waited := 0;
  while FileExists(Uninst) and (Waited < 60000) do
  begin
    Sleep(250);
    Waited := Waited + 250;
  end;
  if FileExists(Uninst) then
    Result := 'The earlier version of HFS (' + Version + ') is still being removed or is in use. Close HFS, then run this setup again.';
end;

function NeedsAddPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Path) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Lowercase(Dir) + ';', ';' + Lowercase(Path) + ';') = 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Path, Dir: string;
  P: Integer;
begin
  if CurUninstallStep <> usPostUninstall then exit;
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Path) then exit;
  Dir := ExpandConstant('{app}');
  P := Pos(';' + Lowercase(Dir), Lowercase(Path));
  if P > 0 then
  begin
    Delete(Path, P, Length(Dir) + 1);
    RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Path);
  end;
end;
