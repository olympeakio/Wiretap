<#
.SYNOPSIS
    PeakGuard'ı kaldırır (Windows). Inno Setup kaldırıcısı bunu çağırır; elle de çalışır.
    Removes PeakGuard (Windows). Called by the Inno Setup uninstaller.

.DESCRIPTION
    TR: Servis görevini durdurur ve siler, DNS filtresi açıksa eski DNS ayarlarını geri yükler,
        %ProgramData%\PeakGuard (ayar, veri, jetonlar) klasörünü siler.
        USB sıkılaştırması (AutoRun kapalı) güvenlik için yerinde bırakılır.
        Npcap kaldırılmaz (başka programlar — ör. Wireshark — kullanıyor olabilir).
#>
param([string]$ConfigDir = "$env:ProgramData\PeakGuard")
$ErrorActionPreference = 'Continue'

if (Get-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName 'PeakGuard' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName 'PeakGuard' -Confirm:$false -ErrorAction SilentlyContinue
}
Get-Process -Name 'wiretap-backend' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# DNS filtresi açıksa önce bağdaştırıcıları eski haline döndür (yoksa bilgisayar 127.0.0.1'e sorar).
if (Test-Path (Join-Path $ConfigDir 'dns-backup.json')) {
    $dnsScript = Join-Path $PSScriptRoot 'Set-PeakGuardDns.ps1'
    if (Test-Path $dnsScript) {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $dnsScript -Revert -ConfigDir $ConfigDir
    }
}

if (Test-Path $ConfigDir) { Remove-Item -Recurse -Force $ConfigDir -ErrorAction SilentlyContinue }
Write-Host 'PeakGuard kaldırıldı.'
exit 0
