# AlfSec

AlfSec, siber güvenliğe yeni başlayanlar için Türkçe açıklamalar ve anlaşılır
raporlar sunan, Node.js ile geliştirilmiş savunma odaklı bir güvenlik
konsoludur. Yerleşik motorları ve Web GUI kontrol paneli, desteklenen
kontrollerde harici güvenlik araçları veya root yetkisi olmadan çalışır.
Kurulu sistem araçları yalnızca isteğe bağlı ek veri ve uyumluluk sağlar.

AlfSec; Linux/Debian, Termux/Android, Windows ve macOS üzerinde çalışmak üzere
tasarlanmıştır. Proje ESM modüllerini kullanır, harici npm paketi gerektirmez
ve Node.js **18.14 veya üzerini** ister.

> **Önemli:** “Rootless” ifadesi AlfSec’in çalışması ve yerleşik kontrolleri
> içindir. Sisteme Node.js veya isteğe bağlı paket kurarken işletim sistemi
> paket yöneticisi izin isteyebilir.

## Öne çıkan özellikler

- Yerleşik Node.js motorlarıyla temel kontroller; opsiyonel araç olmadan da
  kullanılabilir.
- Yerel varsayılan Web GUI; tek oturumluk token, API istek kilidi ve güvenlik
  başlıkları.
- Yetkilendirme onayı ve özel/yerel hedef sınırları.
- Türkçe risk değerlendirmeleri, açıklamalar ve önerilen güvenlik adımları.
- Analiz raporlarını Web GUI’den JSON veya HTML olarak indirme.
- Harici araç çağrılarında izin listesi ve `execFile` (`shell: false`).

## 10 yerleşik güvenlik modülü

| Modül | Ne yapar? | Kapsam ve sınırlar |
|---|---|---|
| **Yerel Ağ & Port Keşfi** | Node.js TCP bağlantılarıyla 20 yaygın portu kontrol eder; bağlantı kabul eden servislerden sınırlı banner bilgisi almaya çalışır. | Tek bir loopback veya özel IP, açık `--onay` ve yetkili kullanım gerekir. Yerleşik motor CIDR veya genel internet taramaz. |
| **Web & TLS Güvenlik Denetimi** | HTTPS yanıtında CSP, HSTS, X-Frame-Options/frame-ancestors, MIME, Referrer-Policy, CORS ve çerez bayraklarını inceler; TLS sertifika bilgilerini raporlar. | Yalnızca geçerli HTTPS hedefleri. Özel/yerel IP’lere çözümlenen hedefler reddedilir. |
| **Web Dizin Kontrolü** | Sabit ve sınırlı bir yol listesini (robots.txt, sitemap.xml, security.txt ve bazı yaygın yollar) HEAD istekleriyle kontrol eder. | Yalnızca tek bir açıkça onaylanmış yerel/özel IP. Genel sitelerde dizin keşfi yapmaz. |
| **OSINT (DNS / WHOIS)** | Yerleşik DNS ile A, AAAA, MX, NS, TXT ve DMARC kayıtlarını sorgular. Varsa `dig` ve `whois` ek veri sağlayabilir. | Terminaldeki ek OSINT komutları sertifika şeffaflığı ve IP/ASN bilgisi için üçüncü taraf servislere bağlanabilir; bu sorguların hedefe ait olduğundan emin olun. |
| **Gizlilik & Tor Durum Kontrolü** | Yerel Tor SOCKS portunun (127.0.0.1:9050) erişilebilirliğini ve ağ arayüzlerini gösterir. | Tor başlatmaz, trafiği yönlendirmez, çıkış IP’si veya DNS/HTTP sızıntısı doğrulamaz; anonimlik ya da kill-switch garantisi vermez. |
| **Kriptografi Laboratuvarı** | Yerel AES-256-GCM şifreleme/çözme; SHA-256/SHA-512 ve HMAC özetleri; yaklaşık parola gücü hesabı ve hash türü tahmini. | Hash uzunluğundan algoritma tahmini kesin kanıt değildir. Güç tahmini parola sözlüklerini ve tekrar kullanımını hesaba katmaz. |
| **JWT & Kodlama Analizörü** | JWT başlık/payload verisini çözümler; `alg: none` ve geçmiş `exp` gibi sinyalleri gösterir. Base64, Hex, URL ve HTML dönüştürmeleri sunar. | JWT imzası doğrulanmaz. Çözümlenmiş tokenı geçerli veya güvenilir kabul etmeyin. Kodlama şifreleme değildir. |
| **Statik Dosya & Hash Analizi** | SHA-256, tanınan magic-byte türü ve bazı URL/IP/gizli anahtar benzeri metin kalıplarını raporlar. | Çalışma klasörü içindeki normal dosyalar, en fazla 10 MiB. Bu bir zararlı yazılım tarayıcısı değildir. |
| **Canlı Soket Görünümü** | Linux’ta `/proc/net/tcp`, `tcp6`, `udp` ve `udp6` tablolarını salt okunur şekilde görüntüler. | `/proc` olmayan veya erişimi kısıtlı sistemlerde sonuç sınırlı/boş olabilir. Paket yakalama veya bağlantı engelleme yapmaz. |
| **Güvenlik Raporu & Rehber** | Risk rozeti, “Bu Sonuç Ne Anlama Geliyor?” açıklaması ve önerilen adım üretir; Web GUI’den JSON/HTML rapor indirir. | Rapor bulguları otomatik ve sınırlı kontrollerin sonucudur; uzman incelemesinin yerine geçmez. |

## Kurulum

### Debian / Linux

Node.js 18.14+ ve npm kurulu değilse önce dağıtımınızın desteklediği Node.js
paket kaynağını kullanın. AlfSec’in kurulum betiği gerekli olduğunda Node.js
ve npm kurulumunu başlatmayı dener.

```sh
sudo apt update
sudo apt install -y git nodejs npm
git clone https://github.com/Berkay5642/alfsec.git
cd alfsec
npm link
```

Betik üzerinden kurulum da kullanılabilir:

```sh
bash install.sh
```

Bu komut Node.js/npm varlığını ve Node sürümünü kontrol eder, ardından
`npm link --global` çalıştırır. Global npm dizininizin izinlerine göre
`npm link` için kullanıcı veya yönetici yapılandırması gerekebilir.

### Termux / Android

Termux’ta paket kurulumu root gerektirmez:

```sh
pkg update
pkg install -y nodejs-lts git
git clone https://github.com/Berkay5642/alfsec.git
cd alfsec
npm link
```

`nodejs-lts` paketi yoksa `pkg install nodejs` kullanabilirsiniz. Ardından
`alfsec doktor` ile Node.js ve araç durumunu doğrulayın.

### İsteğe bağlı sistem araçları

Yerleşik motorları kullanmak için bunları kurmanız gerekmez. Opsiyonel araç
kurulumunu betikten ayrıca başlatabilirsiniz:

```sh
bash install.sh --tools
```

Betik Termux’ta `pkg`, Debian/Ubuntu’da `apt-get`, macOS’ta `brew` ve
Windows’ta `winget` kullanmayı dener. Kurulacak araçlar arasında Nmap, Tor,
curl, OpenSSL, whois, DNS araçları, traceroute ve netcat bulunur. Bu araçları
kurmak için paket yöneticisi izinleri gerekebilir; araçlar yüklü olmasa da
yerleşik modüller kullanılabilir. Kurulum betiği root yetkisini kendiliğinden
elde etmeye çalışmaz.

### Windows ve macOS

Node.js 18.14+ ve npm’i kurduktan sonra Git ile depoyu klonlayıp `npm link`
çalıştırın. `install.sh` bir Bash betiğidir; Windows’ta Git Bash/WSL, macOS’ta
Terminal kullanılabilir. İsteğe bağlı araçlar olmadan yerleşik modüller
çalışmaya devam eder.

## CLI kullanım rehberi

```sh
alfsec doktor
alfsec --help
alfsec motor report
alfsec motor network 127.0.0.1 --onay
alfsec motor paths 127.0.0.1 --onay
alfsec motor osint example.com
alfsec motor crypto hash "örnek metin"
alfsec motor crypto encrypt "gizli metin" "parola"
alfsec motor jwt decode "header.payload.signature"
alfsec motor file package.json
alfsec motor sockets
```

Başlıca komutlar:

- `alfsec doktor`: platformu, yerleşik motorları ve opsiyonel araçları listeler.
- `alfsec motor <modül> ...`: Yerleşik modüllerden birini çalıştırır. Modül
  adları: `network`, `web`, `paths`, `osint`, `privacy`, `crypto`, `jwt`,
  `file`, `sockets`, `report`.
- `alfsec tara <hedef> --onay`: kurulu Nmap ile sınırlı yerel tarama. Yalnızca
  loopback/özel hedefler ve guard’ın kabul ettiği kapsam geçerlidir.
- `alfsec denetle example.com [json|html] [dosya-adı]`: HTTPS güvenlik
  başlıklarını denetler ve istenirse raporu dosyaya yazar.
- `alfsec --help`: etkileşimli konsol ve mevcut komutların yardım listesini
  gösterir.

Yerleşik TCP motoru tek bir yerel/özel IP’de 20 sabit portu dener. Yerleşik
yol kontrolü tek bir yerel/özel IP’de altı sabit yolu dener; protokol ve port
Web GUI/API isteklerinde doğrulanır. Her iki kontrol de açık onay ister.

## Web GUI kontrol paneli

Varsayılan port 3000’dir; sunucu varsayılan olarak yalnızca `127.0.0.1`
üzerinde dinler:

```sh
alfsec web
# Alternatif:
alfsec --gui --port 3030
```

LAN’daki tablet veya başka bir cihazdan erişmek için sunucuyu açıkça tüm
arayüzlere bağlayın:

```sh
alfsec web --host 0.0.0.0 --port 3000
```

1. Başlangıçta terminalde gösterilen panel adresini açın. LAN modunda AlfSec
   kullanılabilir yerel ağ adreslerini de yazdırır.
2. Terminalde yazdırılan oturum tokenını paneldeki parola alanına elle girin.
3. Bağlandıktan sonra sistem doktoru ve 10 modül görünür; analiz sonuçlarından
   JSON veya HTML rapor indirebilirsiniz.

Token, API çağrılarında `X-AlfSec-Token` başlığıyla gönderilir. API tokenı,
Origin/Host doğrulamasını, hız sınırını ve tarama kilidini uygular. Tokenı
paylaşmayın. LAN modu HTTP kullanır; ağ üzerindeki trafik şifrelenmez. Bu modu
yalnızca güvendiğiniz ağlarda kullanın ve paneli internete açık biçimde
yayınlamayın.

## Güvenlik mimarisi ve sınırlar

- **CSP ve HTTP başlıkları:** Web paneli `Content-Security-Policy`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` ve
  `Referrer-Policy: no-referrer` başlıklarını uygular.
- **Komut enjeksiyonu koruması:** Harici komutlar sabit izin listesinden,
  argüman dizileriyle ve `execFile` (`shell: false`) kullanılarak çağrılır.
  Yerleşik motorlar sistem komutu çalıştırmaya ihtiyaç duymaz.
- **Hedef doğrulama:** `src/security/target.js` aktif kontrolleri loopback ve
  özel/yerel hedeflerle sınırlar; açık onay gerekir. Genel internet hedefleri
  için port veya yol keşfi yapılmaz. HTTPS denetimi de özel/ayrılmış hedeflere
  erişimi engeller.
- **Veri sınırları:** Dosya analizi çalışma dizini dışına çıkamaz ve 10 MiB
  sınırına tabidir. API istek boyutu, isteğin hızı ve saklanan rapor sayısı
  sınırlıdır.
- **Rootless yaklaşım:** AlfSec tünel başlatmaz, sistem yönlendirmesini ya da
  güvenlik duvarını değiştirmez ve paket dinlemesi yapmaz.

## Yasal uyarı

AlfSec’i **yalnızca sahibi olduğunuz veya açıkça denetleme izniniz bulunan
sistemlerde**, eğitim ve savunma amacıyla kullanın. Yetkisiz tarama, erişim
denemesi veya veri toplama hukuka ve hizmet koşullarına aykırı olabilir.
`--onay` teknik bir hedef kilididir; hukuki izin yerine geçmez. Sonuçlar
otomatik ve kapsamı sınırlı olduğundan karar vermeden önce bulguları
doğrulayın. AlfSec’in kullanımından doğan sorumluluk kullanıcıya aittir.

## Testler

```sh
npm test
```

## CLI tanımları

`package.json` içindeki `bin` eşlemesi `alfsec: ./alfsec.js` şeklindedir.
`alfsec.js` çalıştırılabilir Node.js shebang’iyle başlar:

```text
#!/usr/bin/env node
```
