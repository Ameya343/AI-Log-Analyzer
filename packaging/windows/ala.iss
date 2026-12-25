; Inno Setup script for ALA (AI Log Analyzer).
; Build with:  iscc /DMyAppVersion=1.0.0 packaging\windows\ala.iss
; Produces:    dist\ALA-Setup-<version>.exe
; Run packaging\windows\build.ps1 first so dist\ala\ exists (it also calls iscc).
;
; ALA is installed for the person who runs the installer, without administrator rights. The configuration, the
; database and the master key stay in that person's own profile, where other users of the computer cannot read them.

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#define MyAppName "AI Log Analyzer"
#define MyAppExe "ala.exe"
#define MyAppPublisher "ALA"
#define MyData "{localappdata}\ALA"

[Setup]
; never change AppId: Windows recognises an older installation by it
AppId={{CB85D44D-F25F-4A0E-9C88-951C5FD8991D}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\ALA
DefaultGroupName=ALA
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\..\dist
OutputBaseFilename=ALA-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName={#MyAppName} {#MyAppVersion}
UninstallDisplayIcon={app}\{#MyAppExe}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[InstallDelete]
; an upgrade must not leave rules or modules of the old version behind
Type: filesandordirs; Name: "{app}\_internal"

[Files]
; the whole PyInstaller one-folder output
Source: "..\..\dist\ala\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
; the starting configuration: an upgrade keeps the existing one, and uninstalling keeps it with the data
Source: "ala.yaml"; DestDir: "{#MyData}"; Flags: onlyifdoesntexist uninsneveruninstall

[Icons]
; cmd /K keeps the window open, so the setup code or an error can be read
Name: "{group}\Start ALA"; Filename: "{cmd}"; Parameters: "/K """"{app}\{#MyAppExe}"" --config ""{#MyData}\ala.yaml"" serve"""; WorkingDir: "{#MyData}"; IconFilename: "{app}\{#MyAppExe}"
Name: "{group}\Open the ALA console"; Filename: "http://127.0.0.1:8443"
Name: "{group}\ALA command prompt"; Filename: "{cmd}"; Parameters: "/K ""set ""ALA_CONFIG={#MyData}\ala.yaml"" & set ""PATH={app};%PATH%"" & ala --help"""; WorkingDir: "{#MyData}"
Name: "{group}\Uninstall ALA"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\{#MyAppExe}"; Parameters: "--version"; Flags: runhidden; StatusMsg: "Checking the installation..."
Filename: "{cmd}"; Parameters: "/K """"{app}\{#MyAppExe}"" --config ""{#MyData}\ala.yaml"" serve"""; WorkingDir: "{#MyData}"; Description: "Start ALA now"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_internal"
