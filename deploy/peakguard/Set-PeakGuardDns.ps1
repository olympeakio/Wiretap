<#
.SYNOPSIS
    PeakGuard DNS filtresi — aç / geri al (Windows).
    PeakGuard DNS filter — enable / revert (Windows).

.DESCRIPTION
    TR: 2. aşama koruması. PeakGuard'ın DNS güvenlik duvarını 127.0.0.1:53'te
        açar (oltalama + zararlı alan adı listeleri, şifreli Quad9 üst sunucusu)
        ve bilgisayarın etkin fiziksel bağdaştırıcılarında DNS'i şu sıraya getirir:
            1. 127.0.0.1           (PeakGuard — engellenen alan adı NOC'a alarm olur)
            2. önceki DNS sunucusu (yoksa 9.9.9.9)
        İkinci sunucu bilinçli bir "fail-open" yedektir: PeakGuard servisi durursa
        Windows ikinciye geçer, resepsiyonun interneti kesilmez (yalnız süzme durur;
        NOC'ta zaten "Sinyal kesildi" alarmı açılır).
        Önceki ayarlar %ProgramData%\PeakGuard\dns-backup.json dosyasına bir kez
        yazılır; -Revert bunları geri yükler.

    EN: Phase-2 protection: enables PeakGuard's DNS firewall on 127.0.0.1:53 and
        points active physical adapters at it with the previous resolver as a
        fail-open fallback. -Revert restores the backed-up settings.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Set-PeakGuardDns.ps1 -Enable
    powershell -ExecutionPolicy Bypass -File .\Set-PeakGuardDns.ps1 -Revert
#>
param(
    [switch]$Enable,
    [switch]$Revert,
    [string]$ConfigDir = "$env:ProgramData\PeakGuard",
    [string]$Fallback  = '9.9.9.9'
)
$ErrorActionPreference = 'Stop'
function Fail($msg) { Write-Host "HATA / ERROR: $msg" -ForegroundColor Red; exit 1 }
function Write-Utf8NoBom([string]$path, [string]$text) {
    # Windows PowerShell 5.1 "-Encoding UTF8" BOM ekler; PeakGuard'ın TOML okuyucusu için BOM'suz yazılır.
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}

$isAdmin = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Fail 'Bu betik yönetici olarak çalıştırılmalı.' }
if ($Enable -eq $Revert) { Fail '-Enable ya da -Revert seçeneklerinden birini verin.' }

$cfgPath    = Join-Path $ConfigDir 'peakguard.toml'
$backupPath = Join-Path $ConfigDir 'dns-backup.json'
if (-not (Test-Path $cfgPath)) { Fail "PeakGuard kurulu değil: $cfgPath bulunamadı." }

# TOML'daki PeakGuard DNS bloğu — işaretli, böylece geri alırken tam bu blok silinir.
$BlockStart = '# >>> peakguard-dns (Set-PeakGuardDns.ps1) >>>'
$BlockEnd   = '# <<< peakguard-dns <<<'
function Remove-DnsBlock([string]$text) {
    $pattern = '(?s)\r?\n?' + [regex]::Escape($BlockStart) + '.*?' + [regex]::Escape($BlockEnd) + '\r?\n?'
    return [regex]::Replace($text, $pattern, "`r`n")
}

function Restart-PeakGuard {
    if (Get-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        Start-ScheduledTask -TaskName 'PeakGuard'
    }
}

$adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up')

if ($Enable) {
    if ($adapters.Count -eq 0) { Fail 'Etkin fiziksel ağ bağdaştırıcısı bulunamadı.' }

    # 1) Yedek — yalnız ilk kez (tekrar çalıştırmak özgün ayarları ezmesin).
    if (-not (Test-Path $backupPath)) {
        $backup = foreach ($a in $adapters) {
            $reg = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
            $static = (Get-ItemProperty -Path $reg -Name NameServer -ErrorAction SilentlyContinue).NameServer
            $current = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses
            [pscustomobject]@{
                ifIndex = $a.ifIndex; name = $a.Name; guid = "$($a.InterfaceGuid)"
                dhcp = [string]::IsNullOrWhiteSpace($static)       # NameServer boş = DNS DHCP'den
                servers = @($current)
            }
        }
        $backup | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 -Path $backupPath
    }
    $saved = @(Get-Content -Raw $backupPath | ConvertFrom-Json)

    # 2) Yönetilen ayar dosyasına DNS bloğu (önce eskisi silinir → tekrar çalıştırmak güvenli).
    $toml = Remove-DnsBlock (Get-Content -Raw -Encoding UTF8 $cfgPath)
    $toml = $toml.TrimEnd() + "`r`n`r`n$BlockStart`r`n" +
        "dnsfw_enabled = true`r`n" +
        "dnsfw_bind_port = 53`r`n" +
        "dnsfw_categories = [""malicious_netapi"", ""phishing_openphish""]`r`n" +
        "dnsfw_upstream_mode = ""quad9""`r`n" +
        "$BlockEnd`r`n"
    Write-Utf8NoBom $cfgPath $toml
    Restart-PeakGuard
    Start-Sleep -Seconds 5

    # 3) Bağdaştırıcılar: 127.0.0.1 + yedek sunucu (fail-open).
    foreach ($a in $adapters) {
        $prev = ($saved | Where-Object { $_.guid -eq "$($a.InterfaceGuid)" } | Select-Object -First 1)
        $fb = @($prev.servers | Where-Object { $_ -and $_ -ne '127.0.0.1' }) | Select-Object -First 1
        if (-not $fb) { $fb = $Fallback }
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('127.0.0.1', $fb)
        Write-Host "  $($a.Name): 127.0.0.1, $fb"
    }
    Clear-DnsClientCache
    Write-Host 'PeakGuard DNS filtresi açıldı. Engellenen oltalama/zararlı alan adları NOC''a alarm olarak gider.' -ForegroundColor Green
    exit 0
}

# ---- Revert / geri al ----
if (Test-Path $backupPath) {
    $saved = @(Get-Content -Raw $backupPath | ConvertFrom-Json)
    foreach ($b in $saved) {
        $a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { "$($_.InterfaceGuid)" -eq $b.guid } | Select-Object -First 1
        if (-not $a) { continue }
        if ($b.dhcp -or @($b.servers).Count -eq 0) {
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
            Write-Host "  $($a.Name): DHCP"
        } else {
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($b.servers)
            Write-Host "  $($a.Name): $(@($b.servers) -join ', ')"
        }
    }
    Remove-Item -Force $backupPath
} else {
    Write-Host 'Yedek bulunamadı; bağdaştırıcılar değiştirilmedi.' -ForegroundColor Yellow
}
# Kapalı durum da işaretli blok içinde yazılır: tekrar -Enable/-Revert aynı anahtarı ikinci kez eklemez
# (TOML'da yinelenen anahtar tüm dosyayı geçersiz kılar ve NOC bağlantısı kaybolur).
$toml = Remove-DnsBlock (Get-Content -Raw -Encoding UTF8 $cfgPath)
Write-Utf8NoBom $cfgPath ($toml.TrimEnd() + "`r`n`r`n$BlockStart`r`ndnsfw_enabled = false`r`n$BlockEnd`r`n")
Restart-PeakGuard
Clear-DnsClientCache
Write-Host 'PeakGuard DNS filtresi kapatıldı, önceki DNS ayarları geri yüklendi.' -ForegroundColor Green
