; Installer facoltativo per Windows: stesso certo.exe del portable, solo per l'utente
; corrente e senza diritti di amministratore. Gli aggiornamenti li gestisce l'app.
#define Versione GetVersionNumbersString("..\target\release\certo.exe")
#define V Copy(Versione, 1, RPos(".", Versione) - 1)

[Setup]
AppId=Certo
AppName=Certo
AppVersion={#V}
AppPublisher=Certo contributors
AppPublisherURL=https://github.com/nicolafilippetto/certo
VersionInfoVersion={#Versione}
UninstallDisplayName=Certo
UninstallDisplayIcon={app}\certo.exe
DefaultDirName={autopf}\Certo
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
DisableProgramGroupPage=yes
DisableDirPage=yes
SetupIconFile=..\assets\icon.ico
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputDir=..\target\release
OutputBaseFilename=Certo-Windows-Installer
CloseApplications=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "it"; MessagesFile: "compiler:Languages\Italian.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "..\target\release\certo.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Certo"; Filename: "{app}\certo.exe"
Name: "{autodesktop}\Certo"; Filename: "{app}\certo.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\certo.exe"; Description: "{cm:LaunchProgram,Certo}"; Flags: nowait postinstall skipifsilent

; Ciò che l'app crea accanto a sé: impostazioni e versione precedente.
[UninstallDelete]
Type: files; Name: "{app}\certo.json"
Type: files; Name: "{app}\certo.exe.old"
