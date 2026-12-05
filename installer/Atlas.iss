; Atlas installer. Python and every runtime dependency are included by PyInstaller.
#ifndef AppVersion
  #define AppVersion "4.0.1"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\Atlas"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef AppId
  #define AppId "F2799CBC-263C-4A3E-841F-95AF9B3875E6"
#endif
#define AppName "Atlas"
#define AppPublisher "Mercy Technology"
#define RepositoryURL "https://github.com/DieumerciMahamba/atlas-mercy-technology"

[Setup]
AppId={{{#AppId}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName=Atlas {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#RepositoryURL}
AppSupportURL=https://wa.me/243895999082
AppUpdatesURL={#RepositoryURL}/releases/latest
AppContact=mercytechcorp@gmail.com
VersionInfoCompany={#AppPublisher}
VersionInfoDescription=Atlas - Installation de la boite a outils Windows
VersionInfoProductName=Atlas
VersionInfoProductVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\Mercy Technology\Atlas
DefaultGroupName=Mercy Technology\Atlas
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.10240
OutputDir={#OutputDir}
OutputBaseFilename=Atlas-Setup-{#AppVersion}-x64
SetupIconFile=..\assets\atlas.ico
UninstallDisplayIcon={app}\Atlas.exe
LicenseFile=..\LICENSE
InfoBeforeFile=before-install.fr.txt
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
WizardSizePercent=110,110
WizardResizable=yes
DisableWelcomePage=no
CloseApplications=no
RestartApplications=no
AlwaysRestart=no
Uninstallable=yes
UninstallDisplayName=Atlas - Mercy Technology
SetupLogging=yes

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; GroupDescription: "Raccourcis :"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: ".atlas\*"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Mercy Technology\Atlas"; Filename: "{app}\Atlas.exe"; WorkingDir: "{app}"; Comment: "Analyse du stockage et maintenance Windows"
Name: "{autodesktop}\Atlas"; Filename: "{app}\Atlas.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\Atlas.exe"; Description: "Ouvrir Atlas"; Flags: nowait postinstall skipifsilent

[Code]
function StopAtlas(const Directory: String): Boolean;
var
  ExitCode: Integer;
begin
  Result := True;
  if FileExists(AddBackslash(Directory) + 'Atlas.exe') then
  begin
    Result := Exec(AddBackslash(Directory) + 'Atlas.exe', '--stop-for-install',
      Directory, SW_HIDE, ewWaitUntilTerminated, ExitCode);
    if Result then
      Result := ExitCode = 0;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if not StopAtlas(ExpandConstant('{app}')) then
    Result := 'Atlas est encore actif. Terminez les nettoyages ou réparations Windows en cours, puis cliquez sur Réessayer. Aucune operation ne sera interrompue de force.';
end;

function InitializeUninstall(): Boolean;
begin
  Result := StopAtlas(ExpandConstant('{app}'));
  if not Result then
    MsgBox('Atlas est encore actif. Terminez les nettoyages ou réparations Windows avant de désinstaller.', mbError, MB_OK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Command: String;
  OwnCommand: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    OwnCommand := '"' + ExpandConstant('{app}\Atlas.exe') + '"';
    if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'AtlasMercyTechnology', Command) then
      if Pos(OwnCommand, Command) = 1 then
        RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'AtlasMercyTechnology');
  end;
end;
