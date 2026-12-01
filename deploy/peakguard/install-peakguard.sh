#!/bin/sh
# PeakGuard — Olympeak uç nokta koruması kurulumu (macOS ve Linux).
#
# TR: Tek komutla her şeyi kurar; gereken bileşenler kendiliğinden yüklenir:
#       sudo ./install-peakguard.sh "https://noc.olympeak.com.tr/api/guard/pg_..."
#     Adres verilmezse sorulur. macOS'ta PeakGuard-Kur.command'a çift tıklamak da yeter.
#     - Linux : libpcap, ca-certificates, curl, iptables paket yöneticisiyle kurulur
#               (apt, dnf, yum, zypper, pacman, apk). Servis: systemd (peakguard.service).
#     - macOS : libpcap sistemle gelir, ek bileşen gerekmez. Servis: LaunchDaemon.
#     Yönetilen ayar: Linux /etc/peakguard/peakguard.toml, macOS /Library/Application Support/PeakGuard/peakguard.toml
#     (yalnız root okur/yazar). Masaüstü arayüzü için salt okunur jeton ui/ altında.
#
# EN: One-shot installer for macOS and Linux; installs dependencies, the
#     backend, the managed config and an always-on service, then verifies the
#     NOC link. Usage: sudo ./install-peakguard.sh "<device-url>" [--ui <file>] [--port N]
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
DEVICE_URL="${PEAKGUARD_DEVICE_URL:-}"
UI_FILE=""
PORT=47811   # yaygın 8000 yerine: POS/PMS/yerel web sunucularıyla çakışmasın
# --packaged: .deb/.rpm kurulum betiğinden çağrıldı — bağımlılıkları paket yöneticisi kurdu,
# backend zaten yerinde; adres yoksa paket kurulumunu bozmadan talimat verip çıkar.
PACKAGED=0
# --no-prompt: asla soru sorma (paket kurulum betiği; apt sahte terminal verdiği için soru kurulumu kilitlerdi)
NOPROMPT=0

if [ -t 1 ]; then R='\033[31m'; G='\033[32m'; Y='\033[33m'; N='\033[0m'; else R=''; G=''; Y=''; N=''; fi
fail() { printf "${R}HATA / ERROR: %s${N}\n" "$1" >&2; exit 1; }
info() { printf '%s\n' "$1"; }
ok()   { printf "${G}%s${N}\n" "$1"; }
warn() { printf "${Y}%s${N}\n" "$1"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --ui)   UI_FILE="${2:-}"; shift 2 ;;
    --port) PORT="${2:-47811}"; shift 2 ;;
    --packaged) PACKAGED=1; shift ;;
    --no-prompt) NOPROMPT=1; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *)      DEVICE_URL="$1"; shift ;;
  esac
done

# 0) root — gerekirse sudo ile kendini yeniden başlatır (parola bir kez sorulur)
if [ "$(id -u)" -ne 0 ]; then
  info "Yönetici (root) yetkisi gerekiyor; parolanız sorulacak."
  set -- --port "$PORT"
  [ -n "$UI_FILE" ] && set -- "$@" --ui "$UI_FILE"
  [ -n "$DEVICE_URL" ] && set -- "$DEVICE_URL" "$@"
  exec sudo sh "$0" "$@"
fi

OS=$(uname -s)
case "$OS" in
  Darwin) BASE="/Library/Application Support/PeakGuard"; CONF_DIR="$BASE"; APP_DIR="$BASE/app"; DATA_DIR="$BASE/data" ;;
  Linux)  CONF_DIR="/etc/peakguard"; APP_DIR="/opt/peakguard"; DATA_DIR="/var/lib/peakguard" ;;
  *)      fail "Desteklenmeyen sistem: $OS" ;;
esac
UI_DIR="$CONF_DIR/ui"

# 1) Cihaz adresi — verilmediyse önceki kurulumdan (güncelleme), o da yoksa sorulur
CFG="$CONF_DIR/peakguard.toml"
if [ -z "$DEVICE_URL" ] && [ -f "$CFG" ]; then
  DEVICE_URL=$(sed -n 's|^noc_heartbeat_url *= *"\(.*\)/heartbeat".*|\1|p' "$CFG" | head -n 1)
  [ -n "$DEVICE_URL" ] && info "Önceki kurulumun cihaz adresi kullanılıyor."
fi
if [ -z "$DEVICE_URL" ] && { [ "$NOPROMPT" = 1 ] || ! { [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; }; }; then
  if [ "$PACKAGED" = 1 ]; then
    info "PeakGuard dosyaları kuruldu. NOC'a bağlamak için:  sudo peakguard-setup \"<cihaz adresi>\""
    exit 0
  fi
  fail "Cihaz adresi verilmedi."
fi
if [ -z "$DEVICE_URL" ]; then
  info ""
  info "NOC panelinde Güvenlik Olayları > Uç cihazlar > Uç cihaz ekle ile aldığınız adresi yapıştırın."
  printf 'Cihaz adresi: '
  read -r DEVICE_URL </dev/tty
fi
DEVICE_URL=$(printf '%s' "$DEVICE_URL" | tr -d '"[:space:]' | sed 's:/*$::')
printf '%s' "$DEVICE_URL" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9._~/-]+$' \
  || fail "Cihaz adresi https:// ile başlamalı ve yalnızca adres karakterleri içermeli."
case "$PORT" in ''|*[!0-9]*) fail "Geçersiz port: $PORT" ;; esac

BACKEND_SRC="$HERE/wiretap-backend"
[ -d "$BACKEND_SRC" ] || BACKEND_SRC="$HERE/../wiretap-backend"     # paket düzeni: /opt/peakguard/{setup,wiretap-backend}
TEMPLATE="$HERE/peakguard.toml"
[ -x "$BACKEND_SRC/wiretap-backend" ] || fail "Backend bulunamadı: $BACKEND_SRC/wiretap-backend"
[ -f "$TEMPLATE" ] || fail "Şablon bulunamadı: $TEMPLATE"

# 2) Bağımlılıklar / dependencies
install_linux_deps() {
  # Zorunlu: libpcap (paket yakalama), ca-certificates + curl (NOC'a HTTPS, kurulum doğrulaması).
  # İsteğe bağlı: iptables (PeakGuard'ın engelleme kuralları). Bazı dağıtımlarda nftables sürümüyle
  # çakışabildiği için ayrı denenir; kurulamazsa yalnız uyarı verilir.
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # Ubuntu 24.04+ / Debian 13: paket adı libpcap0.8t64 (eski ad yalnız sanal paket, apt reddeder)
    if apt-cache show libpcap0.8t64 >/dev/null 2>&1; then PCAP=libpcap0.8t64; else PCAP=libpcap0.8; fi
    apt-get install -y -qq "$PCAP" ca-certificates curl >/dev/null
    OPT="apt-get install -y -qq iptables"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q libpcap ca-certificates curl >/dev/null; OPT="dnf install -y -q iptables"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q libpcap ca-certificates curl >/dev/null; OPT="yum install -y -q iptables"
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive -q install libpcap1 ca-certificates curl >/dev/null; OPT="zypper --non-interactive -q install iptables"
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed libpcap ca-certificates curl >/dev/null; OPT=""
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache libpcap ca-certificates curl >/dev/null; OPT="apk add --no-cache iptables"
  else
    fail "Paket yöneticisi bulunamadı; libpcap'i elle kurun."
  fi
  if ! command -v iptables >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1; then
    if [ -n "$OPT" ]; then $OPT >/dev/null 2>&1 || warn "  iptables kurulamadı; engelleme kuralları uygulanamaz (izleme çalışır)."
    else warn "  iptables/nftables yok; engelleme kuralları uygulanamaz (izleme çalışır)."; fi
  fi
}

if [ "$OS" = "Linux" ] && [ "$PACKAGED" = 1 ]; then
  info "Bileşenler paket yöneticisiyle kuruldu."
elif [ "$OS" = "Linux" ]; then
  info "Gerekli bileşenler kuruluyor (libpcap, ca-certificates, curl)…"
  install_linux_deps
  ldconfig -p 2>/dev/null | grep -q 'libpcap\.so' || [ -e /usr/lib/libpcap.so.1 ] || [ -e /usr/lib64/libpcap.so.1 ] \
    || warn "  libpcap bulunamadı; paket kurulumu tamamlanmamış olabilir."
  command -v systemctl >/dev/null 2>&1 || fail "systemd bulunamadı; bu dağıtım şimdilik desteklenmiyor."
else
  [ -e /usr/lib/libpcap.A.dylib ] || [ -e /usr/lib/libpcap.dylib ] || info "  (libpcap macOS ile birlikte gelir.)"
fi
ok "  Bileşenler hazır."

# 3) Önceki kurulumu durdur
if [ "$OS" = "Linux" ]; then
  systemctl stop peakguard.service >/dev/null 2>&1 || true
else
  launchctl bootout system/tr.com.olympeak.peakguard >/dev/null 2>&1 || true
fi

# 4) Dosyalar
umask 022
mkdir -p "$APP_DIR" "$CONF_DIR" "$DATA_DIR" "$UI_DIR"
SRC_REAL=$(cd "$BACKEND_SRC" && pwd -P)
DST_REAL=$( [ -d "$APP_DIR/wiretap-backend" ] && cd "$APP_DIR/wiretap-backend" && pwd -P || echo "")
if [ "$SRC_REAL" != "$DST_REAL" ]; then          # paket kurulumunda kaynak = hedef: silme!
  rm -rf "$APP_DIR/wiretap-backend"
  cp -R "$BACKEND_SRC" "$APP_DIR/wiretap-backend"
fi
if [ "$OS" = "Darwin" ]; then
  # İmzasız indirilen dosyalar karantinada açılmaz (Gatekeeper)
  xattr -dr com.apple.quarantine "$APP_DIR/wiretap-backend" 2>/dev/null || true
fi
chmod 755 "$APP_DIR/wiretap-backend/wiretap-backend"
# Kaldırma betiği kurulum yanına (BENİOKU ve paket kaldırma bunu kullanır)
if [ "$PACKAGED" = 0 ] && [ -f "$HERE/uninstall-peakguard.sh" ] && [ "$(cd "$HERE" && pwd -P)" != "$(cd "$APP_DIR" && pwd -P)" ]; then
  cp "$HERE/uninstall-peakguard.sh" "$APP_DIR/uninstall-peakguard.sh"; chmod 755 "$APP_DIR/uninstall-peakguard.sh"
fi

# 5) Yönetilen ayar — yalnız root (adres jeton içerir)
sed "s|__DEVICE_URL__|$DEVICE_URL|g" "$TEMPLATE" > "$CFG.tmp" && mv "$CFG.tmp" "$CFG"
chown root "$CFG"; chmod 600 "$CFG"
chmod 700 "$DATA_DIR"
# Yapılandırma klasörü: herkes yalnız içinden geçebilsin (ui/ alt klasörüne ulaşmak için), listeleyemesin
chmod 711 "$CONF_DIR"

# 6) Jetonlar — ana jeton kilitli, arayüz jetonu salt okunur ve herkese açık
rand_hex() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
( umask 077; rand_hex > "$DATA_DIR/api_token.txt" )
rand_hex > "$UI_DIR/viewer_token.txt"
printf '{"port": %s}\n' "$PORT" > "$UI_DIR/service.json"
chmod 755 "$UI_DIR"; chmod 644 "$UI_DIR/viewer_token.txt" "$UI_DIR/service.json"
VIEWER=$(cat "$UI_DIR/viewer_token.txt")

# 7) Servis
if [ "$OS" = "Linux" ]; then
  cat > /etc/systemd/system/peakguard.service <<UNIT
[Unit]
Description=PeakGuard — Olympeak uç nokta koruması (Wiretap tabanlı)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$APP_DIR/wiretap-backend
ExecStart=$APP_DIR/wiretap-backend/wiretap-backend
Environment=WIRETAP_DATA_DIR=$DATA_DIR
Environment=WIRETAP_BIND=127.0.0.1
Environment=WIRETAP_PORT=$PORT
Environment=WIRETAP_VIEWER_TOKEN_FILE=$UI_DIR/viewer_token.txt
Environment=WIRETAP_PRINT_TOKEN=0
Restart=always
RestartSec=10
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now peakguard.service >/dev/null
else
  PLIST=/Library/LaunchDaemons/tr.com.olympeak.peakguard.plist
  cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>tr.com.olympeak.peakguard</string>
  <key>ProgramArguments</key><array><string>$APP_DIR/wiretap-backend/wiretap-backend</string></array>
  <key>WorkingDirectory</key><string>$APP_DIR/wiretap-backend</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>WIRETAP_DATA_DIR</key><string>$DATA_DIR</string>
    <key>WIRETAP_BIND</key><string>127.0.0.1</string>
    <key>WIRETAP_PORT</key><string>$PORT</string>
    <key>WIRETAP_VIEWER_TOKEN_FILE</key><string>$UI_DIR/viewer_token.txt</string>
    <key>WIRETAP_PRINT_TOKEN</key><string>0</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$DATA_DIR/peakguard.log</string>
</dict>
</plist>
PLIST
  chown root:wheel "$PLIST"; chmod 644 "$PLIST"
  launchctl bootstrap system "$PLIST"
fi

# 8) İsteğe bağlı masaüstü arayüzü — verilmediyse klasörde aranır
if [ -z "$UI_FILE" ]; then
  if [ "$OS" = "Darwin" ]; then
    for f in "$HERE"/PeakGuard*.zip "$HERE"/PeakGuard.app; do [ -e "$f" ] && UI_FILE="$f" && break; done
  else
    for f in "$HERE"/[Pp]eak[Gg]uard*.deb "$HERE"/[Pp]eak[Gg]uard*.rpm "$HERE"/PeakGuard*.AppImage; do [ -e "$f" ] && UI_FILE="$f" && break; done
  fi
fi
if [ -n "$UI_FILE" ] && [ ! -e "$UI_FILE" ]; then warn "  Arayüz dosyası bulunamadı, atlanıyor: $UI_FILE"; UI_FILE=""; fi
if [ -n "$UI_FILE" ]; then
  info "Masaüstü arayüzü kuruluyor…"
  case "$UI_FILE" in
    *.zip) TMPD=$(mktemp -d); ditto -x -k "$UI_FILE" "$TMPD"; rm -rf /Applications/PeakGuard.app
           cp -R "$TMPD/PeakGuard.app" /Applications/ && rm -rf "$TMPD" ;;
    *.app) rm -rf /Applications/PeakGuard.app; cp -R "$UI_FILE" /Applications/ ;;
    *.deb) apt-get install -y -qq "$UI_FILE" >/dev/null ;;
    *.rpm) (command -v dnf >/dev/null 2>&1 && dnf install -y -q "$UI_FILE") || yum install -y -q "$UI_FILE" ;;
    *.AppImage) install -m 755 "$UI_FILE" "$APP_DIR/PeakGuard.AppImage" ;;
    *) warn "  Tanınmayan arayüz dosyası: $UI_FILE" ;;
  esac
  [ "$OS" = "Darwin" ] && xattr -dr com.apple.quarantine /Applications/PeakGuard.app 2>/dev/null || true
fi

# 9) Doğrulama: servis ve NOC bağlantısı
info ""
info "Servis ve NOC bağlantısı kontrol ediliyor…"
HB=""
i=0
while [ $i -lt 24 ]; do
  sleep 5
  HB=$(curl -fsS -m 5 -H "X-Wiretap-Token: $VIEWER" "http://127.0.0.1:$PORT/noc/heartbeat" 2>/dev/null || true)
  case "$HB" in *'"last_ok":null'*|'') ;; *) break ;; esac
  i=$((i + 1))
done
if [ -z "$HB" ]; then
  warn "  UYARI: PeakGuard servisi yanıt vermedi. Günlük: $( [ "$OS" = Linux ] && echo 'journalctl -u peakguard' || echo "$DATA_DIR/peakguard.log" )"
elif printf '%s' "$HB" | grep -q '"last_ok":null'; then
  warn "  UYARI: Servis çalışıyor ama NOC'a ulaşamadı. İnternet / güvenlik duvarı erişimini kontrol edin."
else
  ok "  NOC bağlantısı tamam."
fi

info ""
ok "PeakGuard kuruldu."
info "  Ayar dosyası : $CFG"
info "  NOC          : $DEVICE_URL"
