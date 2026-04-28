; Script generado para Inno Setup
; Detector de Anomalías - Instalador Profesional

#define MyAppName "Anomaly Detector"
#define MyAppVersion "1.5"
#define MyAppPublisher "CyberIA Solutions, SRL."
#define MyAppURL "https://anomalydetector.cyberiasolutionsrd.com/"
#define MyAppExeName "AnomalyDetector.exe"

[Setup]
; Identificadores únicos (GUID)
AppId={{A1B2C3D4-E5F6-7890-1234-56789ABCDEF0}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=EULA.txt
; Icono del instalador
SetupIconFile=app_icon.ico
; Compresion
Compression=lzma
SolidCompression=yes
; Estilo Moderno
WizardStyle=modern
OutputDir=Output
OutputBaseFilename=Setup_AnomalyDetectorPro

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Archivos generados por PyInstaller (ajustar ruta si es necesario)
Source: "dist\AnomalyDetector\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\AnomalyDetector\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Npcap Installer (Debe estar en la carpeta del proyecto si lo incluimos, si no, lo descargamos)
; Source: "npcap-dist\npcap-1.79.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Ejecutar Npcap si no existe (Chequeo básico)
; Filename: "{tmp}\npcap-1.79.exe"; Parameters: "/loopback_support=yes"; StatusMsg: "Instalando Npcap (Requerido)..."; Check: NeedNpcap
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
// Función para verificar si Npcap está instalado (buscando el driver o archivo)
function NeedNpcap(): Boolean;
begin
  // Lógica simplificada: Si no encontramos el driver, devolvemos True
  Result := not FileExists(ExpandConstant('{sys}\wpcap.dll'));
end;
