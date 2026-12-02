#!/bin/bash
# PeakGuard macOS .dmg — kendi Mac'inde tek komutla derleme
#
#   curl -fsSL https://raw.githubusercontent.com/olympeakio/Wiretap/peakguard/deploy/peakguard/macos/mac-derle.sh | bash
#
# Homebrew / Xcode gerekmez. Python (uv ile) ve Node geçici klasöre indirilir;
# sisteme hiçbir şey kurulmaz. Çıktı: Masaüstü/PeakGuard-<sürüm>-macos.dmg
# İsteğe bağlı: PEAKGUARD_VERSION=1.10.1  PEAKGUARD_BRANCH=peakguard
set -euo pipefail

VER="${PEAKGUARD_VERSION:-1.10.1}"
BRANCH="${PEAKGUARD_BRANCH:-peakguard}"
WORK="${TMPDIR:-/tmp}/peakguard-derle"
OUTDIR="$HOME/Desktop"

say() { printf '\n\033[1;34m▶ %s\033[0m\n' "$*"; }

[ "$(uname -s)" = "Darwin" ] || { echo "Bu betik yalnızca macOS'ta çalışır."; exit 1; }
case "$(uname -m)" in arm64) NARCH=arm64 ;; x86_64) NARCH=x64 ;; *) echo "Desteklenmeyen işlemci"; exit 1 ;; esac

rm -rf "$WORK"; mkdir -p "$WORK/tools"; cd "$WORK"

say "1/6 Kaynak kodu indiriliyor ($BRANCH)"
curl -fsSL "https://codeload.github.com/olympeakio/Wiretap/tar.gz/refs/heads/$BRANCH" | tar -xz
SRC="$WORK/$(ls -d Wiretap-* | head -1)"

# Vite 8 en az Node 20.19 / 22.12 ister; güncel Node 22 LTS kullanılır.
NODE_VER=$(curl -fsSL https://nodejs.org/dist/latest-v22.x/SHASUMS256.txt | sed -n 's/.*node-v\([0-9.]*\)-darwin-.*/\1/p' | head -1 || true)
NODE_VER="${NODE_VER:-22.20.0}"
say "2/6 Node.js $NODE_VER ve Python 3.11 hazırlanıyor (geçici)"
curl -fsSL "https://nodejs.org/dist/v$NODE_VER/node-v$NODE_VER-darwin-$NARCH.tar.gz" | tar -xz -C tools
export PATH="$WORK/tools/node-v$NODE_VER-darwin-$NARCH/bin:$PATH"
export UV_INSTALL_DIR="$WORK/tools/uv" UV_PYTHON_INSTALL_DIR="$WORK/tools/py" UV_CACHE_DIR="$WORK/tools/uvcache"
curl -LsSf https://astral.sh/uv/install.sh | INSTALLER_NO_MODIFY_PATH=1 sh >/dev/null
"$UV_INSTALL_DIR/uv" venv -q --python 3.11 "$WORK/venv"
PY="$WORK/venv/bin/python"
"$UV_INSTALL_DIR/uv" pip install -q --python "$PY" -r "$SRC/backend/requirements.txt" pyinstaller

say "3/6 Arayüz (frontend) derleniyor"
(cd "$SRC/frontend" && npm ci --silent && npm run build --silent)

say "4/6 Servis (PyInstaller) derleniyor"
(cd "$SRC/backend" && "$PY" -m PyInstaller --noconfirm backend.spec --distpath ../dist/backend >/dev/null)
mkdir -p "$SRC/dist/backend/wiretap-backend/frontend_dist"
cp -R "$SRC/frontend/dist/." "$SRC/dist/backend/wiretap-backend/frontend_dist/"

say "5/6 Masaüstü uygulaması (Electron) derleniyor"
(cd "$SRC/electron" && npm ci --silent \
  && npm version "$VER" --no-git-tag-version --allow-same-version >/dev/null \
  && CSC_IDENTITY_AUTO_DISCOVERY=false npm run build:mac)
mkdir -p "$SRC/dist/ui"
cp "$(ls "$SRC"/dist/installer/*.zip | head -1)" "$SRC/dist/ui/PeakGuard.zip"
rm -rf "$SRC/dist/installer"

say "6/6 DMG oluşturuluyor"
sh "$SRC/deploy/peakguard/macos/build-dmg.sh" "$VER" "$SRC/dist/backend/wiretap-backend" "$SRC/dist/ui/PeakGuard.zip"
cp "$SRC/dist/installer/PeakGuard-$VER-macos.dmg" "$OUTDIR/"

cd "$HOME"; rm -rf "$WORK"
say "Hazır: $OUTDIR/PeakGuard-$VER-macos.dmg"
open -R "$OUTDIR/PeakGuard-$VER-macos.dmg" 2>/dev/null || true
