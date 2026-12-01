#!/bin/sh
# PeakGuard macOS DMG — CI'da (macos-latest) çalışır.
#   build-dmg.sh <sürüm> <backend klasörü> <arayüz .zip ya da boş>
# Çıktı: dist/installer/PeakGuard-<sürüm>-macos.dmg
#   İçerik: "PeakGuard Kurulum.app" (cihaz adresini sorar, kurar) + BENİOKU.txt
set -eu
VER="$1"; BACKEND="$2"; UI_ZIP="${3:-}"
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
HERE="$ROOT/deploy/peakguard"
WORK=$(mktemp -d)
APP="$WORK/stage/PeakGuard Kurulum.app"
mkdir -p "$WORK/stage"

osacompile -o "$APP" "$HERE/macos/installer.applescript"
PAY="$APP/Contents/Resources/payload"
mkdir -p "$PAY"
cp -R "$BACKEND" "$PAY/wiretap-backend"
cp "$HERE/install-peakguard.sh" "$HERE/uninstall-peakguard.sh" "$ROOT/packaging/peakguard.toml" "$PAY/"
[ -n "$UI_ZIP" ] && [ -f "$UI_ZIP" ] && cp "$UI_ZIP" "$PAY/PeakGuard.zip"
# Uygulama simgesi: Olympeak ikonu
ICONSET="$WORK/applet.iconset"; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$ROOT/packaging/peakguard-icon-1024.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2)); sips -z $d $d "$ROOT/packaging/peakguard-icon-1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/applet.icns"
/usr/libexec/PlistBuddy -c "Set :CFBundleName PeakGuard Kurulum" "$APP/Contents/Info.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string $VER" "$APP/Contents/Info.plist" 2>/dev/null || true
# Yerel (ad-hoc) imza: yeniden imzalanmazsa payload eklemek applet imzasını bozar
codesign --force --deep --sign - "$APP"

cat > "$WORK/stage/BENİOKU.txt" <<TXT
PeakGuard $VER — Olympeak uç nokta koruması

1. "PeakGuard Kurulum" uygulamasına sağ tıklayın > Aç (ilk seferde macOS onay ister).
2. NOC panelindeki cihaz adresini yapıştırın, Mac parolanızı girin.
3. Kurulum bitince bilgisayar birkaç dakika içinde NOC'ta "Çevrimiçi" görünür.

Ek bileşen gerekmez. Kaldırmak için: sudo sh "/Library/Application Support/PeakGuard/app/uninstall-peakguard.sh"
Kaynak kodu (AGPL-3.0): https://github.com/olympeakio/wiretap
TXT

mkdir -p "$ROOT/dist/installer"
OUT="$ROOT/dist/installer/PeakGuard-$VER-macos.dmg"
rm -f "$OUT"
hdiutil create -volname "PeakGuard $VER" -srcfolder "$WORK/stage" -ov -format UDZO "$OUT"
rm -rf "$WORK"
echo "$OUT"
