# AlfSec

AlfSec; savunma amaçlı güvenlik kontrolleri, yerel ortam tanılama,
kriptografik yardımcılar ve raporlamaya yönelik, bağımlılıksız bir Node.js
ESM konsol uygulamasıdır. Node.js 18.14 veya üzeri gerekir.

## Kurulum ve kullanım

```sh
npm link
alfsec doktor
alfsec denetle example.com
alfsec denetle example.com html alfsec-rapor.html
alfsec tara 192.168.1.1 --onay
alfsec --help
```

AlfSec'in web paneli ve `motor` komutları Node.js yerleşik motorlarıyla
harici araç veya root yetkisi olmadan çalışır. `doktor`, bu motorları daima
hazır gösterir; `nmap`, `curl`, `whois`, `dig`, `tor`, `openssl`, `traceroute`
ve `nc` yalnızca opsiyonel araç olarak raporlanır. Kurulu `curl`, `dig` ve
`whois` mevcut güvenli web/OSINT kontrollerini zenginleştirebilir. Harici
programlar izin listesi ve `execFile` (`shell: false`) üzerinden çağrılır.

İsteğe bağlı araçları kurmak için `./install.sh --tools` kullanılabilir.
Paket yöneticisi izin isteyebilir; kurulum zorunlu değildir ve araçlar
olmaksızın yerleşik modüller kullanılabilir.

```sh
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

## Aktif tarama güvenlik sınırları

Aktif yerel TCP/yol kontrolü için açık `--onay` gerekir. Yerleşik TCP motoru
yalnızca tek `localhost`, loopback veya özel IP hedefini ve 20 sabit portu
kontrol eder; yerel yol kontrolü altı sabit yolla sınırlıdır. Genel internet
hedefleri ve CIDR aralıkları bu iki yerleşik motorda reddedilir. Eski Nmap
komutu en fazla 16 adreslik özel IPv4 CIDR desteğini korur.

```sh
alfsec tara localhost --onay
alfsec tara 192.168.1.0/28 --onay
```

Tarama sonuçları yalnızca sahibi olduğunuz veya denetleme izniniz bulunan
cihazlar için kullanılmalıdır. `--onay`, genel hedeflere tarama izni vermez.

Tor kontrolü yalnızca yerel SOCKS portunun erişilebilirliğine bakar. AlfSec
Tor, WireGuard veya başka bir tünel başlatmaz, durdurmaz, VPN rotası
değiştirmez ya da anonimlik/kill-switch garantisi vermez. Dosya analizi
yalnızca çalışma klasörü içindeki en fazla 10 MiB normal dosyalara erişir.
JWT analizi imza doğrulamaz.

## HTTPS raporu ve Web paneli

`denetle`, HSTS, CSP, clickjacking, MIME, Referrer-Policy ve CORS ayarlarını
raporlar. Özel/yerel IP'lere veya bu adreslere çözümlenen alan adlarına
HTTP isteği göndermez. Rapor dosyaları mevcut dizine yazılır ve üzerine
yazılmaz.

Yerel web panelini varsayılan olarak yalnızca loopback arayüzünde başlatın:

```sh
alfsec web
alfsec --gui --port 3030
```

Başlangıçta tek oturumluk token terminale yazılır; panelde elle girilmelidir.
API isteklerinde token, Origin/Host doğrulaması, istek hız sınırı ve tarama
kilidi uygulanır. İçerik Güvenlik Politikası ve diğer HTTP güvenlik başlıkları
da tüm yanıtlarda etkindir. Özel ağdaki cihazlardan erişim gerekiyorsa açıkça
LAN arayüzüne bağlayın:

```sh
alfsec web --host 0.0.0.0 --port 3000
```

LAN modu şifrelenmemiş HTTP kullanır; yalnızca güvendiğiniz ağlarda kullanın.
Aktif yerel ağ/yol kontrolleri panelde ayrıca hedef ve yetki onayı ister.
Web başlık/TLS denetimi ve DNS sorguları yerleşik motorlarla çalışır; varsa
opsiyonel araçlar ek veri sağlar.

## Test

```sh
npm test
```
