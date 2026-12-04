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

`doktor`, `nmap`, `curl`, `whois`, `dig`, `cipherghost`, `tor` ve
`wg-quick` varlığını denetler; eksikler için platforma uygun kurulum
önerileri verir. `whois_sorgu` ve `dns_detay` mevcutsa `whois`/`dig`
kullanır. HTTPS başlık raporu mevcutsa DNS pinlemeli `curl` kullanır, aksi
halde yerleşik Node.js istemcisine geçer. Harici programlar `execFile`
(`shell: false`) ile, sabit/ doğrulanmış argüman dizileri kullanılarak
çalıştırılır.

## Aktif tarama güvenlik sınırları

Nmap taraması için açık `--onay` gerekir. Yalnızca `localhost`, loopback,
RFC1918 özel IP adresleri ve en çok 16 adres içeren özel IPv4 CIDR (`/28`
ile `/32`) kabul edilir. Genel internet hedefleri, CIDR dışı alan adları ve
komut enjeksiyonu biçimli girdiler reddedilir. Nmap kapsamı ilk 20 yaygın
portla ve süre/çıktı sınırlarıyla kısıtlıdır.

```sh
alfsec tara localhost --onay
alfsec tara 192.168.1.0/28 --onay
```

Tarama sonuçları yalnızca sahibi olduğunuz veya denetleme izniniz bulunan
cihazlar için kullanılmalıdır. `--onay`, genel hedeflere tarama izni vermez.

Tor, WireGuard ve CipherGhost için yalnızca kurulu olma/yerel Tor SOCKS
portu kontrol edilir. AlfSec bu araçları başlatmaz, durdurmaz, VPN rotası
değiştirmez veya anonimlik/kill-switch garantisi vermez.

## HTTPS raporu ve GUI

`denetle`, HSTS, CSP, clickjacking, MIME, Referrer-Policy ve CORS ayarlarını
raporlar. Özel/yerel IP'lere veya bu adreslere çözümlenen alan adlarına
HTTP isteği göndermez. Rapor dosyaları mevcut dizine yazılır ve üzerine
yazılmaz.

GUI yalnızca `127.0.0.1:8080` üzerinde dinler; CSRF tokenı, dar komut izin
listesi, istek sınırı ve tarayıcı güvenlik başlıkları kullanır.

## Test

```sh
npm test
```
