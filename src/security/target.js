import net from "node:net";

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export function parseHttpsTarget(input) {
  const raw = String(input ?? "").trim();
  if (!raw || raw.length > 2048) throw new Error("Hedef boş veya çok uzun.");

  const url = new URL(/^https:\/\//i.test(raw) ? raw : `https://${raw}`);
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("Yalnızca kimlik bilgisi içermeyen HTTPS hedefleri kabul edilir.");
  }
  if (url.port && url.port !== "443") {
    throw new Error("Yalnızca HTTPS varsayılan portu (443) kabul edilir.");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    throw new Error("Yerel hedefler bu denetimde kabul edilmez.");
  }
  if (net.isIP(host)) {
    if (isNonPublicAddress(host)) throw new Error("Özel veya ayrılmış IP hedefi kabul edilmez.");
  } else {
    const labels = host.endsWith(".") ? host.slice(0, -1).split(".") : host.split(".");
    if (host.length > 253 || labels.length < 2 || labels.some(label => !DOMAIN_LABEL.test(label))) {
      throw new Error("Geçerli bir alan adı girin.");
    }
  }

  url.hash = "";
  return url;
}

export function isNonPublicAddress(address) {
  const value = String(address).toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const family = net.isIP(value);
  if (family === 4) {
    const [a, b, c] = value.split(".").map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && c === 0) || (b === 0 && c === 2))) ||
      (a === 192 && b === 88 && c === 99) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113);
  }
  if (family === 6) {
    const normalized = value.replace(/^0+:0+:0+:0+:0+:ffff:/, "");
    if (net.isIP(normalized) === 4) return isNonPublicAddress(normalized);
    if (value === "::" || value === "::1" || value.startsWith("fc") ||
      value.startsWith("fd") || value.startsWith("fe8") ||
      value.startsWith("fe9") || value.startsWith("fea") ||
      value.startsWith("feb") || value.startsWith("fec") ||
      value.startsWith("ff") ||
      value.startsWith("2001:db8")) return true;
    return !/^[23][0-9a-f]{0,3}:/i.test(value);
  }
  return true;
}

export function parseScanTarget(input, { onay = false } = {}) {
  if (!onay) throw new Error("Aktif tarama için hedef sahipliğini/onayını doğrulayın: --onay gerekli.");
  const raw = String(input ?? "").trim().toLowerCase();
  if (!raw || raw.length > 64 || /[\s@?#]/.test(raw)) {
    throw new Error("Tarama hedefi tek bir IP, localhost veya en fazla 16 adresli özel IPv4 CIDR olmalıdır.");
  }

  if (raw === "localhost" || raw === "127.0.0.1" || raw === "::1") {
    return { value: raw, kind: "loopback", hosts: 1 };
  }

  const cidrMatch = raw.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
  if (cidrMatch) {
    const [, address, prefixText] = cidrMatch;
    const prefix = Number(prefixText);
    if (net.isIP(address) !== 4 || prefix < 28 || prefix > 32 || !isPrivateIpv4(address)) {
      throw new Error("CIDR yalnızca özel IPv4 ağlarında /28 ile /32 arasında olabilir (en çok 16 adres).");
    }
    const hosts = 2 ** (32 - prefix);
    const mask = prefix === 32 ? 0xffffffff : (0xffffffff << (32 - prefix)) >>> 0;
    const start = (ipv4ToNumber(address) & mask) >>> 0;
    const end = start + hosts - 1;
    if (!isPrivateIpv4(ipv4FromNumber(end))) {
      throw new Error("CIDR aralığı tamamen özel IPv4 adreslerinden oluşmalıdır.");
    }
    return { value: `${ipv4FromNumber(start)}/${prefix}`, kind: "private-network", hosts };
  }

  if (net.isIP(raw) === 4 && isPrivateIpv4(raw)) {
    return { value: raw, kind: "private-host", hosts: 1 };
  }
  if (net.isIP(raw) === 6 && /^f[cd]/i.test(raw)) {
    return { value: raw, kind: "private-host", hosts: 1 };
  }

  throw new Error("Aktif tarama yalnızca localhost veya özel/yerel ağ adreslerinde kullanılabilir; genel internet hedefleri desteklenmez.");
}

function isPrivateIpv4(address) {
  const [a, b] = address.split(".").map(Number);
  return (a === 10) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

function ipv4ToNumber(address) {
  return address.split(".").reduce((value, part) => ((value << 8) | Number(part)) >>> 0, 0);
}

function ipv4FromNumber(value) {
  return [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join(".");
}
