; peakguard.iss — PeakGuard Windows kurulum programı (Inno Setup 6)
;
; TR: PeakGuard-Setup-<sürüm>-windows-x64.exe üretir. Tek dosya, çift tıkla:
;       1. Sihirbaz NOC'tan alınan cihaz adresini sorar (Güvenlik Olayları > Uç cihazlar > Uç cihaz ekle).
;       2. Backend'i, kurulum betiklerini ve ayar şablonunu Program Files\PeakGuard'a açar.
;       3. Install-PeakGuard.ps1'i çalıştırır: Npcap yoksa npcap.com'dan indirip kurulum penceresini açar
;          (ücretsiz Npcap'te sessiz kurulum yoktur; OEM dosyası verilirse sessiz kurulur), yönetilen
;          ayarı yazar, SYSTEM servis görevini kurar, USB'yi sıkılaştırır, masaüstü arayüzünü kurar ve
;          NOC bağlantısını doğrular.
;     Sessiz kurulum (toplu dağıtım):
;       PeakGuard-Setup.exe /VERYSILENT /DEVICEURL="https://noc.olympeak.com.tr/api/guard/pg_..."
;       İsteğe bağlı: /DNSFILTER=1 (2. aşama oltalama süzgeci), /NPCAP="C:\yol\npcap-oem.exe"
;
;     Derleme (CI, .github/workflows/peakguard.yml):
;       iscc /DMyAppVersion=<sürüm> installer\peakguard.iss
;     Beklenen: ..\dist\backend\wiretap-backend\  (PyInstaller ONEDIR)
;               ..\dist\ui\PeakGuard-UI-Setup.exe  (electron-builder NSIS; yoksa arayüzsüz kurulur)

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0-dev"
#endif
#ifndef SourceDir
  #define SourceDir ".."
#endif

[Setup]
; Sabit yükseltme kimliği — sürümler arasında DEĞİŞTİRMEYİN (Wiretap'inkinden farklı).
AppId={{B4E2A7C1-3F6D-4B8E-A1C9-6D2F8E0B5A73}
AppName=PeakGuard
AppVersion={#MyAppVersion}
AppVerName=PeakGuard {#MyAppVersion}
AppPublisher=Olympeak Bilişim Teknolojileri
AppPublisherURL=https://olympeak.com.tr
AppSupportURL=https://olympeak.com.tr
DefaultDirName={autopf}\PeakGuard
DisableDirPage=yes
DisableProgramGroupPage=yes
OutputDir={#SourceDir}\dist\installer
OutputBaseFilename=PeakGuard-Setup-{#MyAppVersion}-windows-x64
SetupIconFile={#SourceDir}\installer\peakguard.ico
UninstallDisplayIcon={app}\wiretap-backend.exe
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
CloseApplications=no
; AGPL-3.0: kaynak kodu müşteriye açık (olympeakio/wiretap)
LicenseFile={#SourceDir}\LICENSE

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#SourceDir}\dist\backend\wiretap-backend\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourceDir}\deploy\peakguard\Install-PeakGuard.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#SourceDir}\deploy\peakguard\Set-PeakGuardDns.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#SourceDir}\deploy\peakguard\Uninstall-PeakGuard.ps1"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#SourceDir}\packaging\peakguard.toml"; DestDir: "{app}\setup"; Flags: ignoreversion
Source: "{#SourceDir}\dist\ui\PeakGuard-UI-Setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall skipifsourcedoesntexist

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\setup\Uninstall-PeakGuard.ps1"""; Flags: runhidden waituntilterminated; RunOnceId: "PeakGuardUninstall"

[Code]
var
  UrlPage: TInputQueryWizardPage;
  DnsPage: TInputOptionWizardPage;

function CleanUrl(S: String): String;
begin
  S := Trim(S);
  StringChangeEx(S, '"', '', True);
  while (Length(S) > 0) and (S[Length(S)] = '/') do
    S := Copy(S, 1, Length(S) - 1);
  Result := S;
end;

{ Ayrıntılı doğrulamayı Install-PeakGuard.ps1 yapar; burada bariz hataları erkenden yakala. }
function UrlLooksValid(S: String): Boolean;
begin
  Result := (Pos('https://', S) = 1) and (Pos('/api/guard/pg_', S) > 0)
    and (Pos(' ', S) = 0) and (Pos('''', S) = 0) and (Pos('&', S) = 0);
end;

{ Yükseltme: önceki kurulumun cihaz adresini yönetilen ayardan oku (noc_heartbeat_url = ".../heartbeat"). }
function ExistingDeviceUrl: String;
var
  Lines: TArrayOfString;
  I, P: Integer;
  L: String;
begin
  Result := '';
  if not LoadStringsFromFile(ExpandConstant('{commonappdata}\PeakGuard\peakguard.toml'), Lines) then Exit;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    L := Trim(Lines[I]);
    if Pos('noc_heartbeat_url', L) = 1 then
    begin
      P := Pos('"', L);
      if P > 0 then
      begin
        L := Copy(L, P + 1, Length(L));
        P := Pos('"', L);
        if P > 0 then L := Copy(L, 1, P - 1);
        if Pos('/heartbeat', L) = Length(L) - Length('/heartbeat') + 1 then
          Result := Copy(L, 1, Length(L) - Length('/heartbeat'));
      end;
    end;
  end;
end;

{ Çalışan servis dosyaları kilitler: kopyalamadan önce durdur. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Exec('schtasks.exe', '/End /TN PeakGuard', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec('taskkill.exe', '/F /IM wiretap-backend.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure InitializeWizard;
begin
  UrlPage := CreateInputQueryPage(wpWelcome,
    'NOC bağlantısı',
    'Bu bilgisayarın Olympeak NOC''a bağlanacağı adres',
    'NOC panelinde Güvenlik Olayları > Uç cihazlar > Uç cihaz ekle ile üretilen cihaz adresini yapıştırın.' + #13#10 +
    'Adres bu bilgisayara özeldir; başka bilgisayarda kullanmayın.');
  UrlPage.Add('Cihaz adresi:', False);
  UrlPage.Values[0] := ExpandConstant('{param:DEVICEURL|}');
  if UrlPage.Values[0] = '' then UrlPage.Values[0] := ExistingDeviceUrl;

  DnsPage := CreateInputOptionPage(UrlPage.ID,
    'Oltalama süzgeci',
    'DNS filtresi (2. aşama)',
    'Önerilen: ilk 1–2 hafta kapalı bırakın; PeakGuard önce bu bilgisayarın olağan davranışını öğrensin. ' +
    'Daha sonra Set-PeakGuardDns.ps1 -Enable ile açılabilir.',
    False, False);
  DnsPage.Add('Oltalama ve zararlı alan adı süzgecini şimdi aç');
  DnsPage.Values[0] := ExpandConstant('{param:DNSFILTER|0}') = '1';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = UrlPage.ID then
  begin
    UrlPage.Values[0] := CleanUrl(UrlPage.Values[0]);
    if not UrlLooksValid(UrlPage.Values[0]) then
    begin
      MsgBox('Cihaz adresi geçersiz görünüyor. https://…/api/guard/pg_… biçiminde olmalı.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function InitializeSetup: Boolean;
var
  U: String;
begin
  Result := True;
  { Sessiz kurulumda adres zorunlu: sihirbaz gösterilmediği için sorulamaz. }
  if WizardSilent then
  begin
    U := CleanUrl(ExpandConstant('{param:DEVICEURL|}'));
    if U = '' then U := ExistingDeviceUrl;
    if not UrlLooksValid(U) then
    begin
      Log('PeakGuard: /DEVICEURL eksik ya da geçersiz.');
      Result := False;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Params, Url, Npcap, UiExe: String;
  Code: Integer;
begin
  if CurStep <> ssPostInstall then Exit;
  if WizardSilent then
  begin
    Url := CleanUrl(ExpandConstant('{param:DEVICEURL|}'));
    if Url = '' then Url := ExistingDeviceUrl;
  end
  else Url := UrlPage.Values[0];

  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\setup\Install-PeakGuard.ps1') + '"' +
    ' -NonInteractive -DeviceUrl "' + Url + '"' +
    ' -BackendDir "' + ExpandConstant('{app}') + '"' +
    ' -InstallDir "' + ExpandConstant('{app}') + '"' +
    ' -ConfigTemplate "' + ExpandConstant('{app}\setup\peakguard.toml') + '"';
  UiExe := ExpandConstant('{tmp}\PeakGuard-UI-Setup.exe');
  if FileExists(UiExe) then Params := Params + ' -UiInstaller "' + UiExe + '"';
  Npcap := ExpandConstant('{param:NPCAP|}');
  if Npcap <> '' then Params := Params + ' -NpcapInstaller "' + Npcap + '"';
  if (WizardSilent and (ExpandConstant('{param:DNSFILTER|0}') = '1')) or ((not WizardSilent) and DnsPage.Values[0]) then
    Params := Params + ' -EnableDnsFilter';

  WizardForm.StatusLabel.Caption := 'PeakGuard yapılandırılıyor (Npcap gerekirse indirilecek)…';
  if not Exec('powershell.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
  begin
    if not WizardSilent then
      MsgBox('PeakGuard yapılandırması tamamlanamadı.' + #13#10 +
             'Ayrıntı: ' + ExpandConstant('{commonappdata}\PeakGuard\install.log') + #13#10 +
             'Sorunu giderip kurulumu yeniden çalıştırabilirsiniz.', mbError, MB_OK);
    Log('PeakGuard: Install-PeakGuard.ps1 çıkış kodu ' + IntToStr(Code));
  end;
end;
