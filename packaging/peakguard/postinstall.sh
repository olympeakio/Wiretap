#!/bin/sh
# .deb/.rpm kurulum sonrası: adres PEAKGUARD_DEVICE_URL ile verildiyse ya da önceki kurulum varsa
# servis kendiliğinden kurulup NOC'a bağlanır; yoksa talimat yazılır (paket kurulumu bozulmaz).
sh /opt/peakguard/setup/install-peakguard.sh --packaged || \
  echo "PeakGuard yapılandırılamadı; sudo peakguard-setup \"<cihaz adresi>\" ile yeniden deneyin."
exit 0
