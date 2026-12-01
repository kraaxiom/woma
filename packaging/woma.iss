; packaging/woma.iss — Installateur Windows de WOMA (Inno Setup 6)
;
; Compilé par packaging\build_windows.ps1 après le build Nuitka :
;   ISCC.exe /DAppVersion=1.0.0 packaging\woma.iss
; Entrée  : dist\desktop.dist\ (WOMA.exe + bibliothèques + Tor intégré)
; Sortie  : dist\installer\WOMA-Setup-<version>.exe
;
; Comportement :
;   - contrat de licence + engagement d'usage autorisé à accepter (assets\LICENCE.txt),
;     copié aussi dans le dossier d'installation ;
;   - installation pour tous les utilisateurs dans C:\Program Files\WOMA (droits admin) ;
;   - raccourci menu Démarrer (+ bureau en option) avec l'icône WOMA ;
;   - ajout du dossier d'installation au PATH système (commande « woma »),
;     retiré proprement à la désinstallation ;
;   - WOMA ouvert → l'installateur/désinstalleur demande de le fermer (AppMutex) ;
;   - les données de chaque utilisateur (%APPDATA%\WOMA : compte, rapports, clé
;     de signature) ne sont JAMAIS livrées et sont conservées à la désinstallation.

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#define AppName "WOMA"
#define AppExe "WOMA.exe"

[Setup]
; Identifiant fixe : ne jamais le changer (sert aux mises à jour et à la désinstallation)
AppId={{8E960F49-C77E-4F63-BCB2-970AC67E6461}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=KRA Axiom
AppComments=WOMA - Web OWASP Massive Auditor
VersionInfoVersion={#AppVersion}
VersionInfoCompany=KRA Axiom
VersionInfoDescription=Installation de WOMA
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
SetupIconFile=assets\woma.ico
; Licence GNU GPL v3 + rappel légal d'usage autorisé : à accepter pour installer
; (LICENCE.txt est assemblé par build_windows.ps1 depuis LICENCE-entete.txt + COPYING.txt)
LicenseFile=assets\LICENCE.txt
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
OutputDir=..\dist\installer
OutputBaseFilename=WOMA-Setup-{#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
; PATH modifié → les autres programmes sont prévenus sans redémarrage
ChangesEnvironment=yes
; WOMA en cours d'exécution (mutex créé par desktop.py)
AppMutex=WOMA_Desktop_Running,Global\WOMA_Desktop_Running
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "Créer un raccourci sur le Bureau"; GroupDescription: "Raccourcis :"

[Files]
Source: "..\dist\desktop.dist\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "assets\LICENCE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\COPYING.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Comment: "Lancer WOMA"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; Comment: "Lancer WOMA"; Tasks: desktopicon

[Run]
; Lancé avec le compte de l'utilisateur (pas en administrateur) : ses données
; iront dans son propre %APPDATA%\WOMA.
Filename: "{app}\{#AppExe}"; Description: "Lancer WOMA maintenant"; Flags: postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  EnvKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

{ Vrai si Dir figure déjà dans le PATH système (comparaison insensible à la casse) }
function PathContains(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', Path) then
  begin
    Result := False;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Path) + ';') > 0;
end;

{ Ajoute le dossier d'installation au PATH système, une seule fois }
procedure AddToPath(Dir: string);
var
  Path: string;
begin
  if PathContains(Dir) then
    exit;
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', Path) then
    Path := '';
  if (Path <> '') and (Copy(Path, Length(Path), 1) <> ';') then
    Path := Path + ';';
  RegWriteExpandStringValue(HKLM, EnvKey, 'Path', Path + Dir);
end;

{ Retire le dossier d'installation du PATH système, sans toucher au reste }
procedure RemoveFromPath(Dir: string);
var
  Path, Upper, Target: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKLM, EnvKey, 'Path', Path) then
    exit;
  Path := ';' + Path + ';';
  Upper := Uppercase(Path);
  Target := ';' + Uppercase(Dir) + ';';
  P := Pos(Target, Upper);
  while P > 0 do
  begin
    Delete(Path, P, Length(Target) - 1);
    Upper := Uppercase(Path);
    P := Pos(Target, Upper);
  end;
  { Retire les ';' ajoutés aux extrémités }
  if Copy(Path, 1, 1) = ';' then
    Delete(Path, 1, 1);
  if Copy(Path, Length(Path), 1) = ';' then
    Delete(Path, Length(Path), 1);
  RegWriteExpandStringValue(HKLM, EnvKey, 'Path', Path);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    AddToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromPath(ExpandConstant('{app}'));
end;
