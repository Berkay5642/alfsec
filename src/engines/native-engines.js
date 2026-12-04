import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { parseScanTarget } from "../security/target.js";

export const NATIVE_ENGINES = [
  { id: "network", name: "Yerel ağ & port kontrolü", ready: true },
  { id: "web", name: "Web & TLS güvenlik denetimi", ready: true },
  { id: "paths", name: "Yerel web yolu kontrolü", ready: true },
  { id: "osint", name: "DNS & alan adı bilgisi", ready: true },
  { id: "privacy", name: "Yerel gizlilik sinyalleri", ready: true },
  { id: "crypto", name: "Kriptografi laboratuvarı", ready: true },
  { id: "jwt", name: "JWT & kodlama analizi", ready: true },
  { id: "file", name: "Yerel dosya bütünlüğü", ready: true },
  { id: "sockets", name: "Yerel soket görünümü", ready: true },
  { id: "report", name: "Güvenlik raporu", ready: true }
];

const COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017];
const LOCAL_PATHS = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/.env", "/admin/", "/login/"];
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const FILE_LIMIT = 10 * 1024 * 1024;

function assertText(value, label, max = 4096) {
  if (typeof value !== "string" || !value.trim() || value.length > max || value.includes("\0")) {
    throw new Error(`${label} geçersiz veya uzunluğu sınırı aşıyor.`);
  }
  return value;
}

function report(kind, target, title, checks, meaning, nextStep) {
  return {
    id: crypto.randomUUID(),
    generatedAt: new Date().toISOString(),
    kind,
    title,
    target,
    checks,
    summary: { meaning, nextStep }
  };
}

function check(name, value, risk, explanation, recommendation = null, present = true) {
  return { name, value, risk, explanation, recommendation, present };
}

function connectPort(host, port, timeoutMs = 700) {
  return new Promise(resolve => {
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => finish(false), timeoutMs);
    let data = "";
    const finish = (open, error = null) => {
      clearTimeout(timer);
      socket.destroy();
      resolve({ open, banner: data.trim().slice(0, 160), error });
    };
    socket.setEncoding("utf8");
    socket.once("connect", () => {
      if (data) finish(true);
      else {
        const bannerTimer = setTimeout(() => finish(true), 250);
        socket.once("data", chunk => {
          data += chunk;
          clearTimeout(bannerTimer);
          finish(true);
        });
        socket.once("error", () => {
          clearTimeout(bannerTimer);
          finish(true);
        });
      }
    });
    socket.once("error", error => finish(false, error.code ?? "connection-error"));
  });
}

async function scanPorts(input) {
  if (input.confirm !== true) throw new Error("Aktif yerel ağ kontrolü için açık yetki onayı gereklidir.");
  const parsed = parseScanTarget(input.target, { onay: true });
  if (parsed.hosts !== 1) throw new Error("Yerleşik port kontrolü tek bir yerel IP hedefiyle sınırlıdır.");
  const host = parsed.value;
  const results = [];
  for (let offset = 0; offset < COMMON_PORTS.length; offset += 8) {
    const batch = COMMON_PORTS.slice(offset, offset + 8);
    const found = await Promise.all(batch.map(async port => ({ port, ...(await connectPort(host, port)) })));
    results.push(...found.filter(item => item.open));
  }
  const checks = results.length
    ? results.map(item => check(
      `${item.port}/tcp`,
      item.banner || "TCP bağlantısı kabul edildi; banner alınamadı.",
      [21, 23, 445, 3306, 3389, 5432, 6379].includes(item.port) ? "Yüksek" : "İncelenmeli",
      "Yerel cihazda TCP portu erişilebilir.",
      "Servisin gerekli olup olmadığını cihaz sahibi olarak doğrulayın; gereksizse servisi kapatın veya erişimi sınırlayın."
    ))
    : [check("Açık TCP portları", "Sınırlı port listesinde açık port gözlenmedi.", "Düşük", "Bu kontrol yalnızca yaygın TCP portlarını dener.", "Güvenlik duvarı ve servis envanterini ayrıca gözden geçirin.")];
  return report("network", host, "Yerel TCP port kontrolü", checks,
    "Sınırlı TCP bağlantı kontrolü, yalnızca seçilen yerel cihazın erişilebilir servislerini gösterir.",
    "Yalnızca yönettiğiniz sistemlerde çalıştırın; bulunan servisleri güncel tutup gereksiz olanları kapatın.");
}

function requestLocalPath(base, pathname) {
  return new Promise(resolve => {
    const client = base.protocol === "https:" ? https : http;
    const request = client.request({
      protocol: base.protocol,
      hostname: base.hostname,
      port: base.port || (base.protocol === "https:" ? 443 : 80),
      method: "HEAD",
      path: pathname,
      timeout: 1800,
      headers: { "User-Agent": "AlfSec-local-audit/1.0", Connection: "close" }
    }, response => {
      response.resume();
      resolve({ status: response.statusCode ?? 0 });
    });
    request.once("timeout", () => request.destroy(new Error("timeout")));
    request.once("error", () => resolve({ status: 0 }));
    request.end();
  });
}

async function scanLocalPaths(input) {
  if (input.confirm !== true) throw new Error("Yerel yol kontrolü için açık yetki onayı gereklidir.");
  const safe = parseScanTarget(input.target, { onay: true });
  if (safe.hosts !== 1) throw new Error("Yol kontrolü tek bir yerel cihazla sınırlıdır.");
  if (input.protocol !== undefined && !["http", "https"].includes(input.protocol)) throw new Error("Protokol http veya https olmalıdır.");
  const protocol = input.protocol === "https" ? "https:" : "http:";
  const host = safe.value.includes(":") ? `[${safe.value}]` : safe.value;
  const port = input.port === undefined || input.port === "" ? "" : Number(input.port);
  if (port !== "" && (!Number.isInteger(port) || port < 1 || port > 65535)) throw new Error("Port 1-65535 arasında olmalıdır.");
  const base = new URL(`${protocol}//${host}${port ? `:${port}` : ""}`);
  const outcomes = [];
  for (let offset = 0; offset < LOCAL_PATHS.length; offset += 2) {
    const batch = await Promise.all(LOCAL_PATHS.slice(offset, offset + 2).map(async pathname => ({
      pathname, ...(await requestLocalPath(base, pathname))
    })));
    outcomes.push(...batch);
  }
  const visible = outcomes.filter(item => item.status >= 200 && item.status < 400);
  const checks = visible.length
    ? visible.map(item => check(item.pathname, `HTTP ${item.status}`, item.pathname.includes(".env") ? "Yüksek" : "İncelenmeli",
      "Önceden tanımlı bir yol yerel web sunucusunda yanıt verdi.",
      item.pathname.includes(".env") ? "Bu yapılandırma yolunun dışarıdan erişimini engelleyin ve sızıntı ihtimalini inceleyin." : "Bu kaynağın herkese açık olması gerekip gerekmediğini doğrulayın."))
    : [check("Yaygın yollar", "Bu sınırlı listede erişilebilir hassas yol bulunmadı.", "Düşük", "Kontrol yalnızca sabit ve küçük bir yol listesini denedi.", "Web sunucusu erişim kurallarını düzenli gözden geçirin.")];
  return report("paths", base.origin, "Yerel web yolları kontrolü", checks,
    "Yalnızca açıkça onaylanan tek yerel hedefte altı sabit yol kontrol edilmiştir; genel hedefler kabul edilmez.",
    "Hassas yapılandırma veya yönetim kaynaklarını web kök dizini dışında tutun.");
}

async function resolveRecord(method, domain) {
  try {
    const values = await dns[method](domain);
    return Array.isArray(values) ? values.flat(Infinity).map(value => typeof value === "string" ? value : JSON.stringify(value)) : [];
  } catch (error) {
    if (["ENODATA", "ENOTFOUND", "ESERVFAIL", "ETIMEOUT", "EREFUSED"].includes(error.code)) return [];
    throw error;
  }
}

async function inspectDns(input) {
  const domain = assertText(input.target, "Alan adı", 253).toLowerCase().replace(/\.$/, "");
  if (!DOMAIN_RE.test(domain) || domain.includes("..")) throw new Error("Geçerli bir alan adı girin.");
  const queries = [
    ["A", "resolve4", domain], ["AAAA", "resolve6", domain], ["MX", "resolveMx", domain],
    ["NS", "resolveNs", domain], ["TXT", "resolveTxt", domain], ["DMARC", "resolveTxt", `_dmarc.${domain}`]
  ];
  const values = await Promise.all(queries.map(async ([name, method, query]) => [name, await resolveRecord(method, query)]));
  const checks = values.map(([name, records]) => check(
    name,
    records.length ? records.join(" | ") : "Kayıt bulunamadı veya DNS yanıtı yok.",
    name === "DMARC" && !records.length ? "İncelenmeli" : "Düşük",
    `${name} kaydı DNS üzerinden pasif olarak sorgulandı.`,
    name === "DMARC" && !records.length ? "E-posta politikanız için bir DMARC kaydı değerlendirin." : null,
    records.length > 0
  ));
  return report("osint", domain, "Yerleşik DNS özeti", checks,
    "DNS yanıtları alan adı çözümleme ve posta güvenliği yapılandırmasını özetler; kayıtların varlığı tek başına güvenlik garantisi değildir.",
    "SPF/DMARC kayıtlarını alan adı yöneticinizle gözden geçirin. WHOIS/alt alan adı keşfi bu yerleşik sorgunun kapsamında değildir.");
}

async function inspectPrivacy() {
  const proxy = await new Promise(resolve => {
    const socket = net.connect({ host: "127.0.0.1", port: 9050 });
    const timer = setTimeout(() => finish(false), 500);
    const finish = available => {
      clearTimeout(timer);
      socket.destroy();
      resolve(available);
    };
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
  const interfaces = Object.entries(os.networkInterfaces()).flatMap(([name, records]) =>
    (records ?? []).filter(record => !record.internal).map(record => ({ name, address: record.address, family: record.family }))
  );
  return report("privacy", "Yerel sistem", "Yerel gizlilik sinyalleri", [
    check("Tor SOCKS", proxy ? "127.0.0.1:9050 bağlantı kabul ediyor." : "Yerel SOCKS portunda yanıt yok.", proxy ? "Düşük" : "İncelenmeli",
      "Bu salt-okunur bağlantı kontrolü Tor çıkışını veya trafik yönlendirmesini doğrulamaz.",
      "Tor kullanıyorsanız ayrıca tarayıcı ve DNS yapılandırmasını doğrulayın.", true),
    check("Ağ arayüzleri", interfaces.map(item => `${item.name}: ${item.address}`).join(" | ") || "Harici arayüz bulunamadı.",
      "İncelenmeli", "İşletim sisteminin bildirdiği yerel arayüzler.", "Beklenmeyen arayüzleri işletim sistemi ağ ayarlarından inceleyin.")
  ], "Bu motor yalnızca yerel arayüzleri ve Tor SOCKS portunun erişilebilirliğini kontrol eder; anonimlik, VPN veya sızıntı garantisi vermez.",
  "Hassas kullanım için VPN/Tor uygulamasının kendi güvenlik kılavuzunu izleyin; AlfSec kill-switch sağlamaz.");
}

function cryptoLab(input) {
  const action = input.action;
  let value;
  if (action === "encrypt") {
    const text = assertText(input.text, "Metin", 65536);
    const password = assertText(input.password, "Parola", 4096);
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.scryptSync(password, salt, 32);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
    value = [salt, iv, cipher.getAuthTag(), ciphertext].map(part => part.toString("base64url")).join(".");
  } else if (action === "decrypt") {
    const password = assertText(input.password, "Parola", 4096);
    const parts = assertText(input.text, "Şifreli veri", 131072).split(".");
    if (parts.length !== 4) throw new Error("Şifreli veri biçimi geçersiz.");
    const [salt, iv, tag, data] = parts.map(part => Buffer.from(part, "base64url"));
    if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) throw new Error("Şifreli veri bileşenleri geçersiz.");
    const key = crypto.scryptSync(password, salt, 32);
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    value = Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
  } else if (action === "hash") {
    const text = assertText(input.text, "Metin", 65536);
    value = { sha256: crypto.createHash("sha256").update(text).digest("hex"), sha512: crypto.createHash("sha512").update(text).digest("hex") };
  } else if (action === "identify-hash") {
    const hash = assertText(input.text, "Hash", 256);
    const names = { 32: "MD5", 40: "SHA-1", 56: "SHA-224 veya SHA-512/224", 64: "SHA-256 veya SHA3-256", 96: "SHA-384", 128: "SHA-512 veya SHA3-512" };
    value = /^[a-f0-9]+$/i.test(hash) ? names[hash.length] ?? "Bilinmeyen hex hash türü" : "Hex hash biçimi değil";
  } else if (action === "hmac") {
    const text = assertText(input.text, "Metin", 65536);
    const key = assertText(input.password, "HMAC anahtarı", 4096);
    value = crypto.createHmac("sha256", key).update(text).digest("hex");
  } else if (action === "password") {
    const password = assertText(input.text, "Parola", 4096);
    const alphabet = (/[a-z]/.test(password) ? 26 : 0) +
      (/[A-Z]/.test(password) ? 26 : 0) +
      (/\d/.test(password) ? 10 : 0) +
      (/[^A-Za-z0-9]/.test(password) ? 33 : 0);
    const bits = alphabet ? Math.round(password.length * Math.log2(alphabet) * 100) / 100 : 0;
    value = { length: password.length, estimatedBits: bits, assessment: bits >= 80 ? "Güçlü" : bits >= 50 ? "Orta" : "Zayıf" };
  } else {
    throw new Error("Kripto işlemi encrypt, decrypt, hash, identify-hash, hmac veya password olmalıdır.");
  }
  return report("crypto", "Yerel girdi", "Kriptografi laboratuvarı", [
    check(action, typeof value === "string" ? value : JSON.stringify(value), "Düşük",
      "İşlem Node.js crypto ile yerel olarak yapıldı; girdi ağ üzerinden gönderilmedi.", null)
  ], "Kriptografik işlem yerel olarak gerçekleştirildi.", "Parolaları ve anahtarları güvenli biçimde yönetin; şifreli çıktıyı doğrulanmış kanaldan paylaşın.");
}

function inspectJwt(input) {
  const token = assertText(input.token, "JWT", 16384);
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("JWT üç noktalı bölümden oluşmalıdır.");
  const decode = part => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  const header = decode(parts[0]);
  const payload = decode(parts[1]);
  const checks = [];
  if (header.alg === "none") checks.push(check("Algoritma", "alg=none", "Yüksek", "İmzasız JWT kabul edilmemelidir.", "Sunucu tarafında izinli imza algoritmalarını zorunlu tutun."));
  else checks.push(check("Algoritma", String(header.alg ?? "tanımsız"), "İncelenmeli", "JWT içeriği çözümlendi ancak imza doğrulanmadı.", "İmza ve algoritmayı güvenilir sunucu anahtarıyla doğrulayın."));
  if (Number.isFinite(payload.exp) && payload.exp * 1000 < Date.now()) checks.push(check("Süre", new Date(payload.exp * 1000).toISOString(), "Yüksek", "Token süresi geçmiş görünüyor.", "Süresi geçmiş tokenları reddedin."));
  else checks.push(check("Süre", payload.exp ? new Date(payload.exp * 1000).toISOString() : "exp alanı yok", payload.exp ? "Düşük" : "İncelenmeli",
    "Payload zaman alanı kontrol edildi; imza doğrulanmadı.", payload.exp ? null : "Token süresi (exp) tanımlayın."));
  checks.push(check("Başlık / payload", JSON.stringify({ header, payload }), "İncelenmeli", "Bu yalnızca kod çözmedir; tokenın geçerliliğini kanıtlamaz.", "Tokenı asla yalnızca decode ederek güvenilir saymayın."));
  return report("jwt", "Yerel girdi", "JWT güvenlik ön incelemesi", checks,
    "JWT içeriği yerel olarak çözümlendi; imza doğrulanmadı ve bu çıktı token doğrulaması yerine geçmez.",
    "Kimlik doğrulama sisteminizde imzayı, issuer/audience alanlarını ve geçerlilik süresini doğrulayın.");
}

function encodingLab(input) {
  const value = assertText(input.text, "Kodlanacak metin", 65536);
  const action = input.action;
  let output;
  if (action === "base64-encode") output = Buffer.from(value).toString("base64");
  else if (action === "base64-decode") {
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
      throw new Error("Base64 girdi biçimi geçersiz.");
    }
    output = Buffer.from(value, "base64").toString("utf8");
  }
  else if (action === "hex-encode") output = Buffer.from(value).toString("hex");
  else if (action === "hex-decode") {
    if (!/^(?:[0-9a-f]{2})*$/i.test(value)) throw new Error("Hex girdi çift sayıda onaltılık karakter içermelidir.");
    output = Buffer.from(value, "hex").toString("utf8");
  } else if (action === "url-encode") output = encodeURIComponent(value);
  else if (action === "url-decode") output = decodeURIComponent(value);
  else if (action === "html-encode") output = value.replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[character]);
  else if (action === "html-decode") output = value.replace(/&(?:amp|lt|gt|quot|#39);/g, entity => ({
    "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'"
  })[entity]);
  else throw new Error("Kodlama işlemi desteklenmiyor.");
  return report("jwt", "Yerel girdi", "Kodlama dönüştürücüsü", [check(action, output, "Düşük", "Dönüşüm yerel olarak yapıldı.")],
    "Kodlama şifreleme değildir ve tek başına gizlilik sağlamaz.", "Gizli verileri kodlamak yerine uygun şifreleme kullanın.");
}

function magicType(buffer) {
  if (buffer.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) return "ELF";
  if (buffer.subarray(0, 2).equals(Buffer.from("MZ"))) return "Windows PE";
  if (buffer.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) return "ZIP";
  if (buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return "PNG";
  if (buffer.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return "JPEG";
  if (buffer.subarray(0, 4).toString() === "GIF8") return "GIF";
  if (buffer.subarray(0, 5).toString() === "%PDF-") return "PDF";
  return "Tanımlanamayan";
}

async function inspectFile(input) {
  const requested = assertText(input.path, "Dosya yolu", 1024);
  const root = await fs.realpath(process.cwd());
  const candidate = path.resolve(root, requested);
  if (candidate !== root && !candidate.startsWith(`${root}${path.sep}`)) throw new Error("Dosya çalışma klasörünün dışında.");
  const resolved = await fs.realpath(candidate);
  if (resolved !== root && !resolved.startsWith(`${root}${path.sep}`)) throw new Error("Dosya çalışma klasörünün dışında.");
  const stat = await fs.stat(resolved);
  if (!stat.isFile() || stat.size > FILE_LIMIT) throw new Error("Yalnızca 10 MiB boyutuna kadar normal dosyalar kabul edilir.");
  const data = await fs.readFile(resolved);
  const type = magicType(data);
  const expectedTypes = { ".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".gif": "GIF", ".pdf": "PDF", ".zip": "ZIP", ".exe": "Windows PE", ".dll": "Windows PE" };
  const expectedType = expectedTypes[path.extname(resolved).toLowerCase()];
  const extensionMismatch = Boolean(expectedType && type !== expectedType);
  const text = data.toString("utf8");
  const patterns = [
    ["Gizli anahtar benzeri dize", /(?:api[_-]?key|secret|password)\s*[:=]\s*["']?[A-Za-z0-9/_+=.-]{12,}/i],
    ["URL", /https?:\/\/[^\s"'<>]{4,}/i],
    ["IPv4 metni", /\b(?:\d{1,3}\.){3}\d{1,3}\b/]
  ];
  const signals = patterns.filter(([, pattern]) => pattern.test(text)).map(([name]) => name);
  return report("file", path.relative(root, resolved), "Yerel dosya bütünlüğü", [
    check("SHA-256", crypto.createHash("sha256").update(data).digest("hex"), "Düşük", "Dosyanın kriptografik özeti."),
    check("Magic-byte türü", type, extensionMismatch ? "İncelenmeli" : "Düşük",
      `Uzantı: ${path.extname(resolved) || "yok"}.${expectedType ? ` Beklenen tür: ${expectedType}.` : ""} Tür bilgisi yalnızca imzaya dayanır.`,
      extensionMismatch ? "Uzantı ile dosya imzası uyuşmuyor; kaynağı doğrulayın." : null, !extensionMismatch),
    check("İçerik göstergeleri", signals.join(", ") || "Bilinen basit desen bulunmadı.", signals.length ? "İncelenmeli" : "Düşük",
      "Bu desen taraması zararlı yazılım tespiti değildir.", "Bulunan gizli anahtarları gerekirse iptal edip yenileyin.", signals.length === 0)
  ], "Dosya çalışma klasörü içinden okundu; SHA-256 ve sınırlı imza/metin göstergeleri hesaplandı.",
  "Beklenmeyen dosya türü veya gizli anahtar bulgularını kaynağıyla doğrulayın; bu kontrol zararlı yazılım tarayıcısı değildir.");
}

function decodeProcAddress(value) {
  const [hexAddress, hexPort] = value.split(":");
  if (hexAddress.length === 8) {
    const bytes = Buffer.from(hexAddress, "hex");
    return `${[...bytes].reverse().join(".")}:${Number.parseInt(hexPort, 16)}`;
  }
  if (hexAddress.length === 32) {
    const bytes = Buffer.from(hexAddress, "hex");
    const groups = [];
    for (let offset = 0; offset < bytes.length; offset += 4) {
      groups.push(Buffer.from(bytes.subarray(offset, offset + 4)).reverse().toString("hex"));
    }
    return `${groups.join(":")}:${Number.parseInt(hexPort, 16)}`;
  }
  return `${hexAddress}:${Number.parseInt(hexPort, 16)}`;
}

async function inspectSockets() {
  const rows = [];
  for (const filename of ["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"]) {
    try {
      const contents = await fs.readFile(filename, "utf8");
      for (const line of contents.split(/\r?\n/).slice(1)) {
        const fields = line.trim().split(/\s+/);
        if (fields.length < 4) continue;
        rows.push({ protocol: filename.includes("udp") ? "UDP" : "TCP", local: decodeProcAddress(fields[1]), remote: decodeProcAddress(fields[2]), state: fields[3] });
      }
    } catch (error) {
      if (error.code !== "ENOENT" && error.code !== "EACCES") throw error;
    }
  }
  return report("sockets", "Yerel sistem", "Yerel soket görünümü", [
    check("Linux /proc soket tablosu", rows.length ? `${rows.length} soket kaydı; ${JSON.stringify(rows.slice(0, 80))}` : "Bu işletim sisteminde /proc soket tablosu yok veya boş.",
      "İncelenmeli", "Salt-okunur yerel TCP/UDP uç noktaları; süreç eşlemesi veya paket yakalama yapılmaz.",
      "Bilinmeyen uzak uç noktaları işletim sistemi araçlarıyla inceleyin.", rows.length > 0)
  ], "Bu görünüm yalnızca Linux /proc/net tablolarını okuyabilir; başka işletim sistemlerinde veri sınırlıdır.",
  "Beklenmeyen bağlantıları sistem yöneticisi araçlarıyla doğrulayın; AlfSec bağlantıları engellemez.");
}

export async function runNativeModule(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Modül girdisi geçersiz.");
  switch (input.kind) {
    case "network": return scanPorts(input);
    case "paths": return scanLocalPaths(input);
    case "osint": return inspectDns(input);
    case "privacy": return inspectPrivacy();
    case "crypto": return cryptoLab(input);
    case "jwt": return input.action === "decode" ? inspectJwt(input) : encodingLab(input);
    case "file": return inspectFile(input);
    case "sockets": return inspectSockets();
    case "report":
      return report("report", "Yerel sistem", "AlfSec yerleşik modül kataloğu",
        NATIVE_ENGINES.map(engine => check(engine.name, "Yerleşik motor hazır.", "Düşük",
          "Node.js yerleşik modülleriyle çalışır; harici araç veya root yetkisi gerektirmez.")),
        "Bu rapor, çalıştırılabilir yerleşik motorların envanteridir.",
        "Her analiz raporunu JSON veya HTML olarak indirin; üretim sistemlerinde bulguları ayrıca doğrulayın.");
    default: throw new Error("Yerleşik modül türü tanınmadı.");
  }
}
