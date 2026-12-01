# PeakGuard — uç nokta kurulumu (Windows)

PeakGuard, Olympeak'in [Wiretap](https://github.com/aixisstudio/Wiretap) fork'udur
(AGPL-3.0). Müşteri bilgisayarında **her zaman açık** çalışır: paketleri yerinde
analiz eder, uyarı/kritik alarmları ve birkaç dakikada bir "çalışıyorum" sinyalini
Olympeak NOC'a gönderir.

## Kurulum paketinin içeriği

```
PeakGuard-Kurulum\
  Install-PeakGuard.ps1     ← bu klasördeki betik
  Set-PeakGuardDns.ps1      ← DNS filtresini açar / geri alır (2. aşama)
  peakguard.toml            ← packaging/peakguard.toml (şablon)
  wiretap-backend\          ← PyInstaller çıktısı (dist/backend/wiretap-backend)
  PeakGuard-Setup.exe       ← (isteğe bağlı) electron-builder NSIS arayüz kurulumu
```

## Teknisyen adımları

1. Bilgisayara **Npcap** kurun (npcap.com, "WinPcap API-compatible mode" işaretli).
   Npcap'in lisansı paketle birlikte dağıtılmasına izin vermez.
2. NOC panelinde ilgili çalışma alanı → lokasyon → **Uç cihaz ekle** ile bu
   bilgisayara özel adresi alın (`https://noc.olympeak.com.tr/api/guard/pg_…`).
3. Yönetici PowerShell'de:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Install-PeakGuard.ps1 `
       -DeviceUrl "https://noc.olympeak.com.tr/api/guard/pg_XXXXXXXX"
   ```

4. Birkaç dakika içinde bilgisayar NOC'ta "çevrimiçi" görünür.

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
