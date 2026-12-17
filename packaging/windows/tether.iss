; Tether installer for Windows, built with Inno Setup 6 (https://jrsoftware.org/isinfo.php).
; The release workflow runs:  iscc /DAppVersion=0.1.0 /DSourceExe=path\to\tether.exe packaging\windows\tether.iss
; Inno Setup adds an uninstaller, listed in Settings > Apps.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\target\release\tether.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
; Fixed id so upgrades replace the old version instead of installing beside it.
AppId={{6F0B7C2E-3D41-4C8B-9E7A-5A1F2C9D8E40}
AppName=Tether
AppVersion={#AppVersion}
AppVerName=Tether {#AppVersion}
AppPublisher=Tether contributors
AppPublisherURL=https://github.com/p1e2r/tether
AppSupportURL=https://github.com/p1e2r/tether/issues
VersionInfoVersion={#AppVersion}
VersionInfoProductName=Tether
VersionInfoDescription=Tether installer
DefaultDirName={autopf}\Tether
DefaultGroupName=Tether
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=tether-{#AppVersion}-windows-x86_64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\tether.exe
UninstallDisplayName=Tether
CloseApplications=yes

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
; A Windows service needs an installation for all users (administrator).
Name: "service"; Description: "Run as a service: share this computer whenever it is on, without the window (unattended access)"; GroupDescription: "Unattended access:"; Flags: unchecked; Check: IsAdminInstallMode

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "tether.exe"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Tether"; Filename: "{app}\tether.exe"
Name: "{autodesktop}\Tether"; Filename: "{app}\tether.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\tether.exe"; Parameters: "service install"; StatusMsg: "Installing the Tether service..."; Flags: runhidden waituntilterminated; Tasks: service
; An upgrade stopped the service (see PrepareToInstall); start it again if it is there.
Filename: "{sys}\sc.exe"; Parameters: "start Tether"; Flags: runhidden waituntilterminated; Check: IsAdminInstallMode and not WizardIsTaskSelected('service')
Filename: "{app}\tether.exe"; Description: "{cm:LaunchProgram,Tether}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Stop and remove the Windows service, if it was installed.
Filename: "{app}\tether.exe"; Parameters: "service uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveService"
; Stop a running copy (the app, or "tether host") so its file can be removed.
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM tether.exe"; Flags: runhidden; RunOnceId: "StopTether"

[Code]
// An upgrade replaces tether.exe, which the service may be running: stop it first.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  if IsAdminInstallMode then
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop Tether', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
