; SecureOrNot? Windows Native installer (Inno Setup 7)
#ifndef Root
  #define Root "C:\Projects\SecureOrNot-WindowsNative"
#endif
#ifndef Staging
  #define Staging AddBackslash(Root) + "dist\staging\SecureOrNot"
#endif
#ifndef Split
  #define Split 0
#endif

#define AppName "SecureOrNot?"
#define AppShortName "SecureOrNot"
#define AppVersion "1.1.0-win-native"
#define AppPublisher "SecureOrNot"
#define AppExe "SecureOrNot.exe"
#define AppGuid "{{6F1D9B9E-3C6A-4D6E-9B8E-2F7C7A1E5D42}"

[Setup]
AppId={#AppGuid}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
VersionInfoVersion=1.1.0.0
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Windows Native Setup
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={autopf}\{#AppShortName}
DefaultGroupName={#AppShortName}
DisableProgramGroupPage=yes
DisableDirPage=no
AllowNoIcons=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#Root}\dist\installer
OutputBaseFilename=SecureOrNot-Setup
SetupIconFile={#Root}\packaging\SecureOrNot.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
Compression=lzma2/fast
SolidCompression=no
WizardStyle=modern
ShowLanguageDialog=yes
SetupLogging=yes
#if Split != 0
DiskSpanning=yes
DiskSliceSize=2000000000
#endif

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#Staging}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppShortName}\{#AppShortName}"; Filename: "{app}\{#AppExe}"; AppUserModelID: "SecureOrNot.Desktop"
Name: "{autodesktop}\{#AppShortName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon; AppUserModelID: "SecureOrNot.Desktop"

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
function WebView2Version(): String;
var
  Versions: array[0..2] of String;
  I: Integer;
  Value: String;
begin
  Result := '';
  Versions[0] := 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Versions[1] := 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  Versions[2] := 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  for I := 0 to 2 do
    if Result = '' then
    begin
      if RegQueryStringValue(HKLM, Versions[I], 'pv', Value) then Result := Value
      else if RegQueryStringValue(HKCU, Versions[I], 'pv', Value) then Result := Value;
    end;
end;

function InitializeSetup(): Boolean;
var
  Ver: String;
begin
  Result := True;
  Ver := WebView2Version();
  if (Ver = '') and (not WizardSilent()) then
  begin
    MsgBox('SecureOrNot? için Microsoft Edge WebView2 Runtime gerekli ancak kurulu değil.' + #13#10 +
           'Lütfen resmî Microsoft WebView2 Evergreen Runtime''ı kurun.' + #13#10#13#10 +
           'Microsoft Edge WebView2 Runtime is required but was not found.', mbInformation, MB_OK);
  end;
end;

procedure PatchPdfVenv();
var
  ConfigPath: String;
  Lines: TArrayOfString;
  I: Integer;
  Trimmed: String;
begin
  ConfigPath := ExpandConstant('{app}\runtime\pdf\pyvenv.cfg');
  if LoadStringsFromFile(ConfigPath, Lines) then
  begin
    for I := 0 to GetArrayLength(Lines) - 1 do
    begin
      Trimmed := Trim(Lines[I]);
      if Pos('home', Trimmed) = 1 then
        Lines[I] := 'home = ' + ExpandConstant('{app}\runtime\python314')
      else if Pos('executable', Trimmed) = 1 then
        Lines[I] := 'executable = ' + ExpandConstant('{app}\runtime\python314\python.exe');
    end;
    SaveStringsToFile(ConfigPath, Lines, False);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    PatchPdfVenv();
  end;
end;
