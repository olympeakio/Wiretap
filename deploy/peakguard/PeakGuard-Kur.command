#!/bin/sh
# PeakGuard — macOS kurulumu: Finder'da çift tıklayın (ilk seferde sağ tık > Aç).
# Terminal açılır, Mac parolanız ve NOC'tan aldığınız cihaz adresi sorulur; gerisi otomatik.
cd "$(dirname "$0")" || exit 1
sh ./install-peakguard.sh "$@"
echo
printf 'Pencereyi kapatmak için Enter… '
read -r _ </dev/tty
