#!/bin/sh
# Yalnız kaldırmada (güncellemede değil) servisi ve ayarları sil; dosyaları paket yöneticisi siler.
# deb: $1 = remove | upgrade ; rpm: $1 = 0 (kaldırma) | 1 (güncelleme)
case "${1:-}" in
  remove|purge|0) sh /opt/peakguard/setup/uninstall-peakguard.sh --keep-files || true ;;
esac
exit 0
