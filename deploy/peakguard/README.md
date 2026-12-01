# PeakGuard — uç nokta kurulumu (Windows)

PeakGuard, Olympeak'in [Wiretap](https://github.com/aixisstudio/Wiretap) fork'udur
(AGPL-3.0). Müşteri bilgisayarında **her zaman açık** çalışır: paketleri yerinde
analiz eder, uyarı/kritik alarmları ve birkaç dakikada bir "çalışıyorum" sinyalini
Olympeak NOC'a gönderir.

## Kurulum dosyaları

Kurulum dosyalarını GitHub Actions üretir (`.github/workflows/peakguard.yml`):
`peakguard-v1.10.0` gibi bir etiket gönderin, dosyalar Release'e eklenir.

| Sistem | Dosya | Otomatik kurulan bileşenler |
|---|---|---|
| Windows 10/11 | `PeakGuard-Setup-<sürüm>-windows-x64.exe` | Npcap (npcap.com'dan indirilir, imzası doğrulanır, kurulum penceresi açılır) |
| macOS (Apple Silicon) | `PeakGuard-<sürüm>-macos.dmg` | Gerekmez (libpcap macOS ile gelir) |
| Linux (Debian/Ubuntu) | `peakguard_<sürüm>-1_amd64.deb` | libpcap, ca-certificates, curl (apt) |
| Linux (RHEL/Fedora/openSUSE) | `peakguard-<sürüm>-1.x86_64.rpm` | libpcap, ca-certificates, curl (dnf/yum/zypper) |

Cihaz adresi: NOC panelinde **Güvenlik Olayları › Uç cihazlar › Uç cihaz ekle**.

### Windows

1. `PeakGuard-Setup-….exe`'ye çift tıklayın (yönetici izni istenir).
2. Cihaz adresini yapıştırın. Oltalama süzgecini şimdilik kapalı bırakın.
3. Npcap kurulu değilse indirilir ve kurulum penceresi açılır: **I Agree › Install › Finish**.
   (Ücretsiz Npcap'te sessiz kurulum yoktur; bu tek tıklık adım lisans gereğidir.)
4. Kurulum biter; masaüstü arayüzü de kurulur ve servise salt okunur bağlanır.

Toplu dağıtım (GPO/Intune/RMM):

```
PeakGuard-Setup-<sürüm>-windows-x64.exe /VERYSILENT /DEVICEURL="https://noc.olympeak.com.tr/api/guard/pg_…"
  /DNSFILTER=1                 oltalama süzgecini de aç (2. aşama)
  /NPCAP="C:\yol\npcap-oem.exe" Npcap OEM lisansınız varsa: tamamen sessiz kurulum
```

Güncelleme: yeni `.exe`'yi çalıştırın; önceki cihaz adresi kendiliğinden kullanılır.
Kaldırma: Ayarlar › Uygulamalar › PeakGuard (servis durur, DNS ayarı geri alınır, ayarlar silinir).

### macOS

1. DMG'yi açın, **PeakGuard Kurulum**'a sağ tık › **Aç** (imzasız olduğu için ilk seferde gerekir).
2. Cihaz adresini yapıştırın, Mac parolanızı girin.
3. Servis LaunchDaemon olarak kurulur; masaüstü arayüzü /Applications'a eklenir.

Kaldırma: `sudo sh "/Library/Application Support/PeakGuard/app/uninstall-peakguard.sh"`

### Linux

```bash
sudo PEAKGUARD_DEVICE_URL="https://noc.olympeak.com.tr/api/guard/pg_…" apt install ./peakguard_<sürüm>-1_amd64.deb
sudo PEAKGUARD_DEVICE_URL="https://noc.olympeak.com.tr/api/guard/pg_…" dnf install ./peakguard-<sürüm>-1.x86_64.rpm
```

Adres verilmezse paket yine kurulur; sonra `sudo peakguard-setup "<cihaz adresi>"`.
Güncellemede önceki adres korunur. Kaldırma: `sudo apt remove peakguard` / `sudo dnf remove peakguard`.
Masaüstü arayüzü isteğe bağlı: `PeakGuard-UI-*.AppImage` ya da `peakguard-ui` paketi.

### Betiklerle kurulum (paket olmadan)

Kurulum dosyası yoksa aynı işi betikler yapar:
Windows `PeakGuard-Kur.cmd` (çift tık), macOS `PeakGuard-Kur.command` (çift tık),
Linux `sudo ./install-peakguard.sh "<adres>"` — yanında `wiretap-backend/` ve `peakguard.toml` olmalı.

## Npcap lisansı (önemli)

Ücretsiz Npcap bir kuruluşta **en fazla 5 bilgisayarda** kullanılabilir ve başkasına dağıtılamaz
(PeakGuard bu yüzden Npcap'i paketlemez, kurulumda npcap.com'dan indirtir). 5'ten fazla bilgisayarlı
müşterilerde ya da sessiz toplu kurulum için **Npcap OEM** lisansı gerekir; OEM kurulum dosyası
`/NPCAP=` ile verilirse tamamen sessiz kurulur.

## Ne kurulur

| Öğe | Konum |
|---|---|
| Backend | `%ProgramFiles%\PeakGuard` |
| Yönetilen ayar | `%ProgramData%\PeakGuard\peakguard.toml` (yalnızca SYSTEM + Yöneticiler) |
| Veri (SQLite, token) | `%ProgramData%\PeakGuard\data` (yalnızca SYSTEM + Yöneticiler) |
| Zamanlanmış görev | `PeakGuard` — açılışta SYSTEM olarak, çökerse 1 dk sonra yeniden başlar |

API yalnızca `127.0.0.1` üzerinde dinler.

## NOC'a giden veriler

- **Alarm** (`<cihaz-adresi>/alert`): yalnızca `warning` ve `critical` seviyeler.
  `{"alert": {...}, "source": "wiretap", "product": "peakguard", "version", "hostname", "text"}`
- **Heartbeat** (`<cihaz-adresi>/heartbeat`, varsayılan 300 sn):
  `{"source": "peakguard", "type": "heartbeat", "version", "hostname", "os", "ts", "uptime_s", "capture_running"}`

Paket içeriği ve trafik dökümü gönderilmez.

## USB bellek ve Microsoft Defender

PeakGuard dosya taramaz; dosyalar Microsoft Defender'ın işidir. PeakGuard ikisini birleştirir:

| Olay | Alarm | NOC'a gider mi |
|---|---|---|
| Defender gerçek zamanlı koruması kapalı | `DEFENDER_DISABLED` (kritik) | Evet |
| Defender imzaları 3 günden eski | `DEFENDER_OUTDATED` (uyarı) | Evet |
| Defender bir zararlı buldu (olay 1116) | `DEFENDER_THREAT` (kritik) | Evet |
| Zararlı USB bellekte | `USB_THREAT` (kritik) | Evet |
| USB bellek takıldı → Defender ile hemen taranır | `USB_INSERTED` (bilgi) | Hayır, yalnız yerel |

Başka bir antivirüs kuruluysa Defender pasif moddadır; bu bir arıza sayılmaz, alarm üretilmez.
Kurulum ayrıca AutoRun'ı kapatır ve Defender'ın çıkarılabilir sürücü taramasını açar
(`-SkipUsbHardening` ile atlanır).

E-posta ekleri de aynı yoldan yakalanır: Defender ek dosyayı bulduğunda `DEFENDER_THREAT` gelir.

## DNS filtresi (2. aşama, oltalama)

```powershell
powershell -ExecutionPolicy Bypass -File .\Set-PeakGuardDns.ps1 -Enable    # aç
powershell -ExecutionPolicy Bypass -File .\Set-PeakGuardDns.ps1 -Revert    # geri al
```

- PeakGuard'ın DNS güvenlik duvarı `127.0.0.1:53`'te açılır: oltalama (OpenPhish) ve zararlı
  alan adı (NetAPI) listeleri, üst sunucu şifreli Quad9.
- Etkin fiziksel bağdaştırıcıların DNS'i `127.0.0.1` + önceki sunucu (yoksa `9.9.9.9`) olur.
  İkinci sunucu bilinçli bir yedektir: servis durursa internet kesilmez, yalnız süzme durur
  (NOC'ta zaten "Sinyal kesildi" alarmı açılır).
- Engellenen oltalama/zararlı alan adı NOC'a `DNS_BLOCKED` (uyarı) olarak gider; aynı alan adı
  10 dakikada bir kez. Reklam/sosyal medya engelleri alarm üretmez.
- Önceki ayarlar `%ProgramData%\PeakGuard\dns-backup.json` dosyasına bir kez yazılır.
- Kurulumla birlikte açmak için: `Install-PeakGuard.ps1 ... -EnableDnsFilter`.
- Ofiste MikroTik zaten NextDNS ile süzüyorsa bu adım en çok **ofis dışına çıkan dizüstü
  bilgisayarlar** için değerlidir.

## Aşamalar

- **1. aşama (varsayılan): önce izle.** Otomatik engelleme, kilitleme ve
  "bağlantıda sor" kapalıdır. Tuzak dosyalar ve bütünlük izleme açıktır.
  Flow DNA bu sürede her uygulamanın normal davranışını öğrenir.
- **2. aşama:** 1–2 hafta sonra `peakguard.toml` içindeki 2. aşama satırları
  açılır (kill-switch, otomatik yanıt, tehdit listeleri).

## Masaüstü arayüzü

`-UiInstaller .\PeakGuard-Setup.exe` verilirse arayüz de sessizce kurulur.
Arayüz açıldığında kendi backend'ini **başlatmaz**; `%ProgramData%\PeakGuard\ui\`
altındaki `service.json` ve `viewer_token.txt` ile çalışan servise bağlanır:

- Personel trafiği, alarmları, haritayı görür; üstte **"Olympeak yönetiminde"**
  rozeti çıkar.
- Görüntüleyici jetonu **salt okunurdur**: ayar değiştirme, kural silme, yakalamayı
  durdurma, servisi kapatma istekleri 403 ile reddedilir. "Durdur" düğmesi gizlenir.
- Arayüzü kapatmak korumayı durdurmaz; servis çalışmaya devam eder.
- Servis yanıt vermiyorsa arayüz ikinci bir backend başlatmaz, uyarı gösterir.

| Dosya | Kim okuyabilir |
|---|---|
| `ui\service.json`, `ui\viewer_token.txt` | Users (salt okunur) |
| `data\api_token.txt` (ana jeton), `peakguard.toml` | yalnızca SYSTEM + Yöneticiler |

## Bilinen sınırlar

- Kurulum betiği Windows üzerinde henüz sahada denenmedi.
