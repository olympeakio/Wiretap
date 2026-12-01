<#
.SYNOPSIS
    PeakGuard — Olympeak uç nokta kurulumu (Windows, sessiz).
    PeakGuard — Olympeak endpoint install (Windows, silent).

.DESCRIPTION
    TR: Müşteri bilgisayarına PeakGuard'ı "her zaman açık" koruma olarak kurar:
        * Npcap'i kontrol eder (lisansı gereği paketle dağıtılamaz),
        * PyInstaller ile derlenmiş backend'i %ProgramFiles%\PeakGuard'a kopyalar,
        * NOC'un bu bilgisayara verdiği cihaz adresiyle
          %ProgramData%\PeakGuard\peakguard.toml dosyasını yazar ve
          yalnızca SYSTEM + Yöneticiler erişebilecek şekilde kilitler,
        * bilgisayar açılışında SYSTEM olarak çalışan, çökerse yeniden
          başlayan bir zamanlanmış görev kaydeder (yalnızca 127.0.0.1).
        Kullanıcı oturum açmasa ya da PeakGuard penceresini hiç açmasa da
        izleme ve NOC bildirimi çalışır; UAC sorusu çıkmaz.

    EN: Installs PeakGuard as an always-on headless service: checks Npcap,
        copies the frozen backend, writes the managed config with the
        NOC-issued device URL (ACL: SYSTEM + Administrators only) and
        registers a SYSTEM startup task with restart-on-failure.

.EXAMPLE
    # Teknisyen, NOC'ta "Uç cihaz ekle" ile aldığı adresle çalıştırır:
    powershell -ExecutionPolicy Bypass -File Install-PeakGuard.ps1 `
        -DeviceUrl "https://noc.olympeak.com.tr/api/guard/pg_XXXXXXXX"
#>
param(
    # NOC'un verdiği cihaz adresi. Verilmezse kurulum sırasında sorulur.
    [string]$DeviceUrl = '',
    # Derlenmiş backend klasörü (dist\backend\wiretap-backend)
    [string]$BackendDir = (Join-Path $PSScriptRoot 'wiretap-backend'),
    [string]$ConfigTemplate = (Join-Path $PSScriptRoot 'peakguard.toml'),
    [string]$InstallDir = "$env:ProgramFiles\PeakGuard",
    [string]$ConfigDir  = "$env:ProgramData\PeakGuard",
    # 8000 yerine nadir bir port: POS/PMS/yerel web sunucularıyla çakışmasın (arayüz portu service.json'dan okur)
    [int]$Port = 47811,
    # İsteğe bağlı: masaüstü arayüzü kurulumu (electron-builder NSIS .exe).
    # Verilirse sessizce (/S) kurulur; arayüz servise salt okunur bağlanır.
    # Verilmezse kurulum klasöründe PeakGuard-Setup*.exe aranır.
    [string]$UiInstaller = '',
    # Npcap OEM kurulum dosyası (varsa sessiz kurulur). Yoksa ücretsiz sürüm npcap.com'dan indirilir
    # ve kurulum penceresi açılır (ücretsiz sürümde sessiz kurulum yoktur).
    [string]$NpcapInstaller = '',
    # USB sıkılaştırma (AutoRun kapalı, Defender çıkarılabilir sürücü taraması açık) varsayılan uygulanır.
    [switch]$SkipUsbHardening,
    # 2. aşama: DNS filtresini de aç (Set-PeakGuardDns.ps1 -Enable). Önce 1–2 hafta izleme önerilir.
    [switch]$EnableDnsFilter,
    # Kurulum programı (PeakGuard-Setup.exe) içinden çağrılırken: soru sorma, adres yoksa hata ver.
    [switch]$NonInteractive,
    # Kurulum kaydı (destek için). Boşsa %ProgramData%\PeakGuard\install.log — cihaz adresi (jeton)
    # içerdiği için yapılandırma klasöründe, yalnız SYSTEM + Yöneticiler okuyabilir.
    [string]$LogPath = ''
)
$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
if (-not $LogPath) { $LogPath = Join-Path $ConfigDir 'install.log' }
try { Start-Transcript -Path $LogPath -Force | Out-Null } catch { }
function Fail($msg) {
    Write-Host "HATA / ERROR: $msg" -ForegroundColor Red
    try { Stop-Transcript | Out-Null } catch { }
    exit 1
}
function Write-Utf8NoBom([string]$path, [string]$text) {
    # Windows PowerShell 5.1 "-Encoding UTF8" BOM ekler; PeakGuard'ın TOML okuyucusu için BOM'suz yazılır.
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}

# 0) Yönetici kontrolü / admin check
$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Fail 'Bu betik yönetici olarak çalıştırılmalı.' }

# 1) Cihaz adresi doğrulama / device URL validation — https only, no
#    trailing slash, no quotes (it is written into a TOML string).
$UrlPattern = '^https://[A-Za-z0-9.\-]+(:\d+)?/[A-Za-z0-9._~/\-]+$'
if (-not $DeviceUrl -and $NonInteractive) { Fail 'Cihaz adresi verilmedi.' }
if (-not $DeviceUrl) {
    Write-Host ''
    Write-Host 'NOC panelinde Güvenlik Olayları > Uç cihazlar > Uç cihaz ekle ile aldığınız adresi yapıştırın.' -ForegroundColor Cyan
    $DeviceUrl = Read-Host 'Cihaz adresi'
}
$DeviceUrl = $DeviceUrl.Trim().Trim('"').TrimEnd('/')
if ($DeviceUrl -notmatch $UrlPattern) {
    Fail 'Cihaz adresi https:// ile başlamalı ve yalnızca adres karakterleri içermeli.'
}

# 2) Npcap — PeakGuard ile birlikte dağıtılamaz (lisans). Kurulu değilse:
#    - OEM kurulum dosyası verildiyse sessiz kurulur;
#    - yoksa en güncel ücretsiz sürüm npcap.com'dan indirilir ve kurulum penceresi açılır
#      (ücretsiz sürümde sessiz kurulum yok: teknisyen yalnız "I Agree" / "Install"a basar).
$npcap = Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
if (-not (Test-Path $npcap)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if ($NpcapInstaller -and (Test-Path $NpcapInstaller)) {
        Write-Host 'Npcap OEM sessiz kuruluyor…'
        Start-Process -FilePath $NpcapInstaller -ArgumentList '/S', '/winpcap_mode=yes', '/loopback_support=yes' -Wait
    } else {
        Write-Host 'Npcap kurulu değil; npcap.com''dan indiriliyor…'
        $dl = $null
        try {
            $page = Invoke-WebRequest -UseBasicParsing -Uri 'https://npcap.com/' -TimeoutSec 30
            $m = [regex]::Match($page.Content, 'dist/npcap-(\d+\.\d+)\.exe')
            if ($m.Success) { $dl = "https://npcap.com/dist/npcap-$($m.Groups[1].Value).exe" }
        } catch { }
        if (-not $dl) { $dl = 'https://npcap.com/dist/npcap-1.88.exe' }   # bilinen son sürüm (Mayıs 2026)
        $tmp = Join-Path $env:TEMP ([IO.Path]::GetFileName($dl))
        try { Invoke-WebRequest -UseBasicParsing -Uri $dl -OutFile $tmp -TimeoutSec 300 }
        catch { Fail "Npcap indirilemedi ($dl). İnternet bağlantısını kontrol edin ya da npcap.com'dan elle kurun." }
        $sig = Get-AuthenticodeSignature $tmp
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Insecure\.Com') {
            Remove-Item -Force $tmp -ErrorAction SilentlyContinue
            Fail 'İndirilen Npcap dosyasının imzası doğrulanamadı; kurulum durduruldu.'
        }
        Write-Host ''
        Write-Host 'Npcap kurulum penceresi açılıyor. "WinPcap API-compatible mode" işaretli kalsın; I Agree > Install > Finish.' -ForegroundColor Cyan
        Start-Process -FilePath $tmp -ArgumentList '/winpcap_mode=yes', '/loopback_support=yes' -Wait
        Remove-Item -Force $tmp -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $npcap)) { Fail 'Npcap kurulmadı. Kurulumu tamamlayıp bu betiği yeniden çalıştırın.' }
    Write-Host '  Npcap kuruldu.'
}

$srcExe = Join-Path $BackendDir 'wiretap-backend.exe'
if (-not (Test-Path $srcExe)) { Fail "Backend bulunamadı: $srcExe" }
# Servis HER ZAMAN kurulum klasöründen çalışır (kaynak klasör — ör. İndirilenler — silinebilir).
$exe = Join-Path $InstallDir 'wiretap-backend.exe'
if (-not (Test-Path $ConfigTemplate)) { Fail "Şablon bulunamadı: $ConfigTemplate" }

# 3) Varsa eski görevi durdur / stop a previous install
if (Get-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue
}

# 4) Dosyalar / files
$DataDir = Join-Path $ConfigDir 'data'
New-Item -ItemType Directory -Force -Path $InstallDir, $ConfigDir, $DataDir | Out-Null
# Kurulum programı dosyaları zaten hedefe açtıysa (kaynak = hedef) kopyalama atlanır.
$sameDir = ((Resolve-Path $BackendDir).Path.TrimEnd('\') -eq (Resolve-Path $InstallDir).Path.TrimEnd('\'))
if (-not $sameDir) { Copy-Item -Recurse -Force -Path (Join-Path $BackendDir '*') -Destination $InstallDir }
if (-not (Test-Path $exe)) { Fail "Backend kurulum klasörüne kopyalanamadı: $exe" }

function Lock-Down($path) {
    # TR: Mirası kes, yalnızca SYSTEM + Yöneticiler tam yetki.
    $acl = Get-Acl $path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { $acl.RemoveAccessRule($rule) | Out-Null }
    $inherit = if ((Get-Item $path).PSIsContainer) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    foreach ($id in 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $id, 'FullControl', $inherit, 'None', 'Allow')))
    }
    Set-Acl -Path $path -AclObject $acl
}

# 5) Yönetilen yapılandırma / managed config
$cfgPath = Join-Path $ConfigDir 'peakguard.toml'
Write-Utf8NoBom $cfgPath ((Get-Content -Raw -Encoding UTF8 $ConfigTemplate).Replace('__DEVICE_URL__', $DeviceUrl))
Lock-Down $ConfigDir          # klasör + içindekiler (veri, token, ayar)

# 6) API jetonu — kayıtta değil, kilitli dosyada / API token in a locked file
$bytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$token = -join ($bytes | ForEach-Object { $_.ToString('x2') })
Set-Content -Encoding ASCII -NoNewline -Path (Join-Path $DataDir 'api_token.txt') -Value $token

# 6b) Arayüz için salt okunur jeton + servis bilgisi / viewer token for the UI
#     ui\ klasörünü Users OKUYABİLİR (yazamaz); masaüstü arayüzü buradan
#     port + görüntüleyici jetonunu alır. Ana jeton data\ içinde kilitli kalır.
$UiDir = Join-Path $ConfigDir 'ui'
New-Item -ItemType Directory -Force -Path $UiDir | Out-Null
$vbytes = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($vbytes)
$viewer = -join ($vbytes | ForEach-Object { $_.ToString('x2') })
Set-Content -Encoding ASCII -NoNewline -Path (Join-Path $UiDir 'viewer_token.txt') -Value $viewer
Set-Content -Encoding ASCII -Path (Join-Path $UiDir 'service.json') -Value ('{"port": ' + $Port + '}')
$uacl = Get-Acl $UiDir
$uacl.SetAccessRuleProtection($true, $false)
foreach ($rule in @($uacl.Access)) { $uacl.RemoveAccessRule($rule) | Out-Null }
foreach ($id in 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') {
    $uacl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
$uacl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    'BUILTIN\Users', 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -Path $UiDir -AclObject $uacl
# ConfigDir'in kendisine Users için yalnızca "klasörü geç/listele" izni —
# ui\ alt klasörüne ulaşabilsinler, data\ ve peakguard.toml'u okuyamasınlar.
$cacl = Get-Acl $ConfigDir
$cacl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    'BUILTIN\Users', 'Traverse,ListDirectory', 'None', 'None', 'Allow')))
Set-Acl -Path $ConfigDir -AclObject $cacl

# 7) Başlatıcı + zamanlanmış görev / launcher + scheduled task
#    WIRETAP_BIND sabit 127.0.0.1 — kalıcı "lan_bind" ayarı API'yi ağa açamaz.
$launcher = Join-Path $InstallDir 'run-peakguard.cmd'
@"
@echo off
set "WIRETAP_DATA_DIR=$DataDir"
set "WIRETAP_BIND=127.0.0.1"
set "WIRETAP_PORT=$Port"
set "WIRETAP_VIEWER_TOKEN_FILE=$(Join-Path $UiDir 'viewer_token.txt')"
set "WIRETAP_PRINT_TOKEN=0"
"$exe"
"@ | Set-Content -Encoding ASCII -Path $launcher

$action    = New-ScheduledTaskAction -Execute $launcher -WorkingDirectory $InstallDir
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -RestartCount 999 `
    -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName 'PeakGuard' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force `
    -Description 'PeakGuard — Olympeak uç nokta güvenliği (Wiretap tabanlı)' | Out-Null
Start-ScheduledTask -TaskName 'PeakGuard'

# 7b) USB sıkılaştırma / USB hardening
#     - AutoRun/AutoPlay tüm sürücü türlerinde kapalı (USB'den kendiliğinden çalışan zararlıya karşı)
#     - Defender çıkarılabilir sürücüleri de tarasın; PeakGuard takılan belleği ayrıca hemen taratır
if (-not $SkipUsbHardening) {
    $pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    New-Item -Path $pol -Force | Out-Null
    Set-ItemProperty -Path $pol -Name NoDriveTypeAutoRun -Type DWord -Value 255
    Set-ItemProperty -Path $pol -Name NoAutorun -Type DWord -Value 1
    try { Set-MpPreference -DisableRemovableDriveScanning $false -ErrorAction Stop }
    catch { Write-Host '  Uyarı: Defender ayarı yapılamadı (başka bir antivirüs etkin olabilir).' -ForegroundColor Yellow }
    Write-Host '  USB: AutoRun kapalı, Defender çıkarılabilir sürücü taraması açık.'
}

# 8) İsteğe bağlı masaüstü arayüzü / optional desktop UI — verilmediyse klasörde aranır
if (-not $UiInstaller) {
    $found = Get-ChildItem -Path $PSScriptRoot -Filter 'PeakGuard-Setup*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $UiInstaller = $found.FullName }
}
if ($UiInstaller) {
    if (-not (Test-Path $UiInstaller)) { Fail "Arayüz kurulum dosyası bulunamadı: $UiInstaller" }
    Start-Process -FilePath $UiInstaller -ArgumentList '/S', '/allusers' -Wait
    Write-Host '  Masaüstü arayüzü kuruldu (servise salt okunur bağlanır).'
}

# 9) İsteğe bağlı DNS filtresi (2. aşama) / optional DNS filter
if ($EnableDnsFilter) {
    $dnsScript = Join-Path $PSScriptRoot 'Set-PeakGuardDns.ps1'
    if (-not (Test-Path $dnsScript)) { Fail "Bulunamadı: $dnsScript" }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $dnsScript -Enable -ConfigDir $ConfigDir
}

# 10) Doğrulama: servis ayakta mı, NOC'a ulaştı mı? / verify service + NOC link
Write-Host ''
Write-Host 'Servis ve NOC bağlantısı kontrol ediliyor…'
$hdr = @{ 'X-Wiretap-Token' = $viewer }
$hb = $null
for ($i = 0; $i -lt 24; $i++) {
    Start-Sleep -Seconds 5
    try { $hb = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/noc/heartbeat" -Headers $hdr -TimeoutSec 5 } catch { $hb = $null }
    if ($hb -and $hb.last_ok) { break }
}
if (-not $hb) {
    Write-Host '  UYARI: PeakGuard servisi yanıt vermedi. Bilgisayarı yeniden başlatıp NOC panelini kontrol edin.' -ForegroundColor Yellow
} elseif (-not $hb.last_ok) {
    Write-Host "  UYARI: Servis çalışıyor ama NOC'a ulaşamadı ($($hb.last_error)). Güvenlik duvarı / internet erişimini kontrol edin." -ForegroundColor Yellow
} else {
    Write-Host '  NOC bağlantısı tamam.' -ForegroundColor Green
}

Write-Host ''
Write-Host 'PeakGuard kuruldu.' -ForegroundColor Green
Write-Host "  Ayar dosyası : $cfgPath"
Write-Host "  NOC          : $DeviceUrl"
Write-Host '  Birkaç dakika içinde NOC panelinde bu bilgisayar "çevrimiçi" görünmelidir.'
try { Stop-Transcript | Out-Null } catch { }
