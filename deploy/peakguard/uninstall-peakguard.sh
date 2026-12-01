#!/bin/sh
# PeakGuard'ı kaldırır (macOS ve Linux). Linux paketlerinin kaldırma betiği de bunu çağırır.
#   sudo sh uninstall-peakguard.sh [--keep-files]
# --keep-files: yalnız servisi durdur/kaldır, uygulama dosyalarına dokunma (paket yöneticisi siler).
# Ayar, veri ve jetonlar silinir. libpcap kaldırılmaz (başka programlar kullanabilir).
set -u
KEEP=0
[ "${1:-}" = "--keep-files" ] && KEEP=1
[ "$(id -u)" -eq 0 ] || exec sudo sh "$0" "$@"

case "$(uname -s)" in
  Darwin)
    launchctl bootout system/tr.com.olympeak.peakguard >/dev/null 2>&1 || true
    rm -f /Library/LaunchDaemons/tr.com.olympeak.peakguard.plist
    rm -rf "/Library/Application Support/PeakGuard"
    ;;
  Linux)
    systemctl disable --now peakguard.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/peakguard.service
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf /etc/peakguard /var/lib/peakguard
    [ "$KEEP" = 1 ] || rm -rf /opt/peakguard
    ;;
esac
echo "PeakGuard kaldırıldı."
