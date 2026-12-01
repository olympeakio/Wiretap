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
    [Parameter(Mandatory = $true)]
    [string]$DeviceUrl,
    # Derlenmiş backend klasörü (dist\backend\wiretap-backend)
    [string]$BackendDir = (Join-Path $PSScriptRoot 'wiretap-backend'),
    [string]$ConfigTemplate = (Join-Path $PSScriptRoot 'peakguard.toml'),
    [string]$InstallDir = "$env:ProgramFiles\PeakGuard",
    [string]$ConfigDir  = "$env:ProgramData\PeakGuard",
    [int]$Port = 8000,
    # İsteğe bağlı: masaüstü arayüzü kurulumu (electron-builder NSIS .exe).
    # Verilirse sessizce (/S) kurulur; arayüz servise salt okunur bağlanır.
    [string]$UiInstaller = ''
)
$ErrorActionPreference = 'Stop'

function Fail($msg) { Write-Host "HATA / ERROR: $msg" -ForegroundColor Red; exit 1 }

# 0) Yönetici kontrolü / admin check
$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Fail 'Bu betik yönetici olarak çalıştırılmalı.' }

# 1) Cihaz adresi doğrulama / device URL validation — https only, no
#    trailing slash, no quotes (it is written into a TOML string).
$DeviceUrl = $DeviceUrl.Trim().TrimEnd('/')
if ($DeviceUrl -notmatch '^https://[A-Za-z0-9.\-]+(:\d+)?/[A-Za-z0-9._~/\-]+$') {
    Fail 'DeviceUrl https:// ile başlamalı ve yalnızca adres karakterleri içermeli.'
}

# 2) Npcap — paketle dağıtılamaz, ayrıca kurulmalı
$npcap = Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
if (-not (Test-Path $npcap)) {
    Fail 'Npcap kurulu değil. https://npcap.com adresinden kurun ("WinPcap API-compatible mode" işaretli), sonra bu betiği yeniden çalıştırın.'
}

$exe = Join-Path $BackendDir 'wiretap-backend.exe'
if (-not (Test-Path $exe)) { Fail "Backend bulunamadı: $exe" }
if (-not (Test-Path $ConfigTemplate)) { Fail "Şablon bulunamadı: $ConfigTemplate" }

# 3) Varsa eski görevi durdur / stop a previous install
if (Get-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue
}

# 4) Dosyalar / files
$DataDir = Join-Path $ConfigDir 'data'
New-Item -ItemType Directory -Force -Path $InstallDir, $ConfigDir, $DataDir | Out-Null
Copy-Item -Recurse -Force -Path (Join-Path $BackendDir '*') -Destination $InstallDir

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
(Get-Content -Raw -Encoding UTF8 $ConfigTemplate).Replace('__DEVICE_URL__', $DeviceUrl) |
    Set-Content -Encoding UTF8 -Path $cfgPath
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

# 8) İsteğe bağlı masaüstü arayüzü / optional desktop UI
if ($UiInstaller) {
    if (-not (Test-Path $UiInstaller)) { Fail "Arayüz kurulum dosyası bulunamadı: $UiInstaller" }
    Start-Process -FilePath $UiInstaller -ArgumentList '/S', '/allusers' -Wait
    Write-Host '  Masaüstü arayüzü kuruldu (servise salt okunur bağlanır).'
}

Write-Host ''
Write-Host 'PeakGuard kuruldu.' -ForegroundColor Green
Write-Host "  Ayar dosyası : $cfgPath"
Write-Host "  NOC          : $DeviceUrl"
Write-Host '  Birkaç dakika içinde NOC panelinde bu bilgisayar "çevrimiçi" görünmelidir.'
