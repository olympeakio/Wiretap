@echo off
rem PeakGuard - Olympeak uc nokta korumasi kurulumu (Windows)
rem Cift tiklayin. Yonetici izni istenir, cihaz adresi sorulur; gereken her sey otomatik kurulur.
rem Komut satirindan: PeakGuard-Kur.cmd "https://noc.olympeak.com.tr/api/guard/pg_..."
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
  if "%~1"=="" (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  ) else (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '\"%~1\"' -Verb RunAs"
  )
  exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-PeakGuard.ps1" -DeviceUrl "%~1"
echo.
pause
