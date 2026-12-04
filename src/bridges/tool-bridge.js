import { execFile as nodeExecFile } from "node:child_process";
import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { isNonPublicAddress, parseHttpsTarget, parseScanTarget } from "../security/target.js";
import { NATIVE_ENGINES } from "../engines/native-engines.js";

const RECOMMENDATIONS = {
  nmap: {
    debian: "sudo apt install nmap",
    termux: "pkg install nmap",
    macos: "brew install nmap",
    windows: "winget install Insecure.Nmap"
  },
  curl: {
    debian: "sudo apt install curl",
    termux: "pkg install curl",
    macos: "brew install curl",
    windows: "winget install cURL.cURL"
  },
  whois: {
    debian: "sudo apt install whois",
    termux: "pkg install whois",
    macos: "brew install whois",
    windows: "winget install Sysinternals.Whois"
  },
  dig: {
    debian: "sudo apt install dnsutils",
    termux: "pkg install dnsutils",
    macos: "brew install bind",
    windows: "winget install ISC.BIND"
  },
  tor: {
    debian: "sudo apt install tor",
    termux: "pkg install tor",
    macos: "brew install tor",
    windows: "winget install TorProject.Tor"
  },
  openssl: {
    debian: "sudo apt install openssl",
    termux: "pkg install openssl",
    macos: "brew install openssl",
    windows: "winget install ShiningLight.OpenSSL"
  },
  traceroute: {
    debian: "sudo apt install traceroute",
    termux: "pkg install traceroute",
    macos: "Traceroute genellikle macOS ile gelir.",
    windows: "tracert Windows ile gelir."
  },
  nc: {
    debian: "sudo apt install netcat-openbsd",
    termux: "pkg install netcat-openbsd",
    macos: "brew install netcat",
    windows: "Netcat genellikle sistem paket yöneticisiyle kurulabilir."
  }
};

const TOOL_ALLOWLIST = new Set(["nmap", "curl", "whois", "dig", "tor", "openssl", "traceroute", "nc"]);
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$/i;

function platformKey() {
  if (process.env.PREFIX?.toLowerCase().includes("com.termux")) return "termux";
  if (process.platform === "win32") return "windows";
  if (process.platform === "darwin") return "macos";
  return "debian";
}

function isAvailable(command) {
  if (!TOOL_ALLOWLIST.has(command)) return false;
  const suffixes = process.platform === "win32"
    ? (process.env.PATHEXT || ".EXE;.CMD;.BAT").split(";")
    : [""];
  for (const directory of (process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    for (const suffix of suffixes) {
      try {
        const stat = fs.statSync(path.join(directory, `${command}${suffix}`));
        if (stat.isFile() && (process.platform === "win32" || (stat.mode & 0o111) !== 0)) return true;
      } catch {
        continue;
      }
    }
  }
  return false;
}

function execFileText(command, args, { timeout = 10000, maxBuffer = 1024 * 1024, execFileImpl = nodeExecFile } = {}) {
  if (!TOOL_ALLOWLIST.has(command) || !Array.isArray(args) ||
      args.some(argument => typeof argument !== "string" || argument.includes("\0"))) {
    return Promise.reject(new Error("Harici araç komutu veya argümanları izin listesinde değil."));
  }
  return new Promise((resolve, reject) => {
    execFileImpl(command, args, {
      shell: false,
      windowsHide: true,
      encoding: "utf8",
      timeout,
      maxBuffer
    }, (error, stdout = "", stderr = "") => {
      if (error) {
        error.stdout = stdout;
        error.stderr = stderr;
        return reject(error);
      }
      resolve({ stdout, stderr });
    });
  });
}

export function runTool(command, args, options = {}) {
  return execFileText(command, args, options);
}

function xmlDecode(value) {
  return value.replace(/&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-f]+);/gi, entity => {
    const entities = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'" };
    if (entities[entity]) return entities[entity];
    const code = entity.startsWith("&#x")
      ? Number.parseInt(entity.slice(3, -1), 16)
      : Number.parseInt(entity.slice(2, -1), 10);
    return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
  });
}

function xmlAttributes(tag) {
  const attributes = Object.create(null);
  for (const match of tag.matchAll(/([a-zA-Z_:][\w:.-]*)="([^"]*)"/g)) {
    attributes[match[1]] = xmlDecode(match[2]);
  }
  return attributes;
}

export function parseNmapXml(xml) {
  if (typeof xml !== "string" || xml.length > 2 * 1024 * 1024 || !/<nmaprun\b/.test(xml)) {
    throw new Error("Nmap yanıtı geçersiz veya boyut sınırını aştı.");
  }
  const hosts = [];
  for (const hostMatch of xml.matchAll(/<host\b[\s\S]*?<\/host>/g)) {
    const block = hostMatch[0];
    const address = block.match(/<address\b[^>]*addr="([^"]+)"/)?.[1] ?? "Bilinmiyor";
    const ports = [];
    for (const portMatch of block.matchAll(/<port\b[^>]*>([\s\S]*?)<\/port>/g)) {
      const portAttributes = xmlAttributes(`<port ${portMatch[0].match(/^<port\b([^>]*)>/)?.[1] ?? ""}>`);
      const state = portMatch[1].match(/<state\b[^>]*state="([^"]+)"/)?.[1] ?? "unknown";
      if (state !== "open") continue;
      const serviceTag = portMatch[1].match(/<service\b[^>]*>/)?.[0];
      const service = serviceTag ? xmlAttributes(serviceTag) : {};
      ports.push({
        port: Number(portAttributes.portid),
        protocol: portAttributes.protocol ?? "tcp",
        service: service.name ?? "bilinmiyor",
        product: [service.product, service.version].filter(Boolean).join(" "),
        risk: [21, 23, 445, 3306, 3389, 5432, 6379].includes(Number(portAttributes.portid))
          ? "Yüksek - servisi doğrulayın"
          : "İncelenmeli"
      });
    }
    hosts.push({ address: xmlDecode(address), ports });
  }
  return {
    hosts,
    openPortCount: hosts.reduce((count, host) => count + host.ports.length, 0)
  };
}

export function inspectTools(names = Object.keys(RECOMMENDATIONS)) {
  const platform = platformKey();
  return names.map(name => ({
    name,
    available: isAvailable(name),
    install: RECOMMENDATIONS[name]?.[platform] ?? "Lütfen işletim sisteminizin paket yöneticisini kullanın."
  }));
}

export function inspectEnvironment() {
  return {
    platform: process.env.PREFIX?.toLowerCase().includes("com.termux")
      ? "Android / Termux"
      : `${os.type()} ${os.release()}`,
    architecture: os.arch(),
    node: process.version,
    engines: NATIVE_ENGINES,
    tools: inspectTools()
  };
}

export async function scanWithNmap(input, { onay = false, execFileImpl = nodeExecFile } = {}) {
  const target = parseScanTarget(input, { onay });
  if (!isAvailable("nmap")) {
    throw new Error(`nmap yüklü değil. Kurulum önerisi: ${RECOMMENDATIONS.nmap[platformKey()]}`);
  }
  const args = [
    "-sT", "-Pn", "-T3", "--top-ports", "20", "--max-retries", "1",
    "--host-timeout", "30s", "-oX", "-", "--", target.value
  ];
  let result;
  try {
    result = await execFileText("nmap", ["-sV", ...args], { timeout: 45000, maxBuffer: 2 * 1024 * 1024, execFileImpl });
  } catch (error) {
    if (error.stdout && /<nmaprun\b/.test(error.stdout)) result = { stdout: error.stdout, stderr: error.stderr };
    else throw new Error(`nmap çalıştırılamadı: ${error.message}`);
  }
  const parsed = parseNmapXml(result.stdout);
  return {
    target: target.value,
    hostsInScope: target.hosts,
    ...parsed,
    summary: parsed.openPortCount
      ? "Açık portlar bu cihazda ağ servisi bulunduğunu gösterir. Her servisin gerekliliğini ve erişim kuralını cihaz sahibi olarak doğrulayın."
      : "Bu sınırlı kontrolde açık port bulunmadı; bu sonuç tüm servislerin kapalı olduğunu kanıtlamaz.",
    nextStep: parsed.openPortCount
      ? "Gereksiz servisleri kapatın, gerekli olanları güncel tutun ve güvenlik duvarı erişimini sınırlandırın."
      : "Cihazın güvenlik duvarı ve servis envanterini düzenli olarak gözden geçirin."
  };
}

function validateDomain(domain) {
  const value = String(domain ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!DOMAIN_RE.test(value) || value.includes("..")) throw new Error("Geçerli bir alan adı girin.");
  return value;
}

export async function queryWhois(domain, options = {}) {
  const value = validateDomain(domain);
  if (!isAvailable("whois")) {
    throw new Error(`whois yüklü değil. Kurulum önerisi: ${RECOMMENDATIONS.whois[platformKey()]}`);
  }
  const { stdout } = await execFileText("whois", [value], options);
  const fields = [
    [/^(registrar|sponsoring registrar)\s*:\s*(.+)$/im, "Kayıt kuruluşu"],
    [/^(creation date|created on|registered on)\s*:\s*(.+)$/im, "Kayıt tarihi"],
    [/^(registry expiry date|expiration date|expiry date|expires on)\s*:\s*(.+)$/im, "Bitiş tarihi"],
    [/^(name server|nserver)\s*:\s*(.+)$/im, "İsim sunucusu"]
  ];
  return {
    domain: value,
    details: fields.flatMap(([pattern, label]) => {
      const match = stdout.match(pattern);
      return match ? [{ label, value: match[2].trim() }] : [];
    }),
    meaning: "WHOIS alan adı kayıt bilgilerini özetler; kayıt kuruluşunun verisi eksik veya gizlenmiş olabilir."
  };
}

export async function queryDns(domain, options = {}) {
  const value = validateDomain(domain);
  if (!isAvailable("dig")) {
    throw new Error(`dig yüklü değil. Kurulum önerisi: ${RECOMMENDATIONS.dig[platformKey()]}`);
  }
  const records = {};
  for (const [type, name] of [
    ["A", value], ["AAAA", value], ["MX", value], ["TXT", value],
    ["NS", value], ["DMARC", `_dmarc.${value}`]
  ]) {
    const queryType = type === "DMARC" ? "TXT" : type;
    const { stdout } = await execFileText("dig", ["+time=2", "+tries=1", "+noall", "+answer", name, queryType], options);
    records[type] = stdout.split(/\r?\n/).filter(Boolean).map(line => {
      const fields = line.trim().split(/\s+/);
      return fields.slice(4).join(" ").replace(/^"|"$/g, "");
    });
  }
  return { domain: value, records };
}

export async function curlHead(input, { execFileImpl = nodeExecFile } = {}) {
  const target = parseHttpsTarget(input);
  const host = target.hostname.replace(/^\[|\]$/g, "");
  const addresses = await resolvePublicTarget(host);
  const selected = addresses[0];
  const resolveAddress = selected.family === 6 ? `[${selected.address}]` : selected.address;
  const { stdout } = await execFileText("curl", [
    "--head", "--silent", "--show-error", "--max-time", "8",
    "--max-redirs", "0", "--proto", "=https", "--noproxy", "*",
    "--resolve", `${host}:443:${resolveAddress}`, "--", target.toString()
  ], { timeout: 10000, maxBuffer: 128 * 1024, execFileImpl });
  const blocks = stdout.split(/\r?\n\r?\n/).filter(block => /^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(block));
  const block = blocks.at(-1);
  if (!block) throw new Error("curl yanıtında geçerli HTTP başlıkları bulunamadı.");
  const lines = block.split(/\r?\n/);
  const status = Number(lines[0].match(/\s(\d{3})(?:\s|$)/)?.[1]);
  if (!Number.isInteger(status)) throw new Error("curl HTTP durum kodunu ayrıştıramadı.");
  const headers = Object.create(null);
  for (const line of lines.slice(1)) {
    const separator = line.indexOf(":");
    if (separator <= 0) continue;
    const key = line.slice(0, separator).trim().toLowerCase();
    const value = line.slice(separator + 1).trim();
    headers[key] = headers[key] ? `${headers[key]}, ${value}` : value;
  }
  return { status, headers, finalUrl: target.toString(), body: "" };
}

export async function inspectTlsCertificate(input) {
  const target = parseHttpsTarget(input);
  const host = target.hostname.replace(/^\[|\]$/g, "");
  const addresses = await resolvePublicTarget(host);
  const lookup = (_hostname, options, callback) => {
    if (options?.all) callback(null, addresses);
    else callback(null, addresses[0].address, addresses[0].family);
  };
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port: 443,
      servername: net.isIP(host) ? undefined : host,
      rejectUnauthorized: false,
      lookup
    });
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new Error("TLS sertifika kontrolü zaman aşımına uğradı.")), 8000);
    socket.once("secureConnect", () => {
      const certificate = socket.getPeerCertificate();
      finish(null, {
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ?? null,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher()?.name ?? null,
        subject: certificate.subject?.CN ?? null,
        issuer: certificate.issuer?.O ?? certificate.issuer?.CN ?? null,
        validFrom: certificate.valid_from ?? null,
        validTo: certificate.valid_to ?? null,
        fingerprint256: certificate.fingerprint256 ?? null
      });
    });
    socket.once("error", error => finish(error));
  });
}

async function resolvePublicTarget(host) {
  const addresses = await dns.lookup(host, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address }) => isNonPublicAddress(address))) {
    throw new Error("İstek engellendi: hedef özel veya ayrılmış bir IP adresine çözülüyor.");
  }
  return addresses;
}

export async function inspectPrivacyTools() {
  const tools = inspectTools(["tor"]);
  const torProxy = await new Promise(resolve => {
    const socket = net.connect({ host: "127.0.0.1", port: 9050 });
    const timer = setTimeout(() => {
      socket.destroy();
      resolve(false);
    }, 750);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.destroy();
      resolve(true);
    });
    socket.once("error", () => {
      clearTimeout(timer);
      resolve(false);
    });
  });
  let torVersion = "çalıştırılamadı";
  if (tools.find(tool => tool.name === "tor")?.available) {
    try {
      const { stdout, stderr } = await execFileText("tor", ["--version"], { timeout: 3000, maxBuffer: 8192 });
      torVersion = (stdout || stderr).split(/\r?\n/)[0].trim() || "sürüm bilgisi alınamadı";
    } catch (error) {
      torVersion = error.message;
    }
  }
  return {
    tools,
    torProxy,
    torVersion,
    guidance: "Bu denetim yalnızca Tor sürümünü ve yerel SOCKS portunu kontrol eder; VPN/Tor başlatmaz, durdurmaz veya trafiği yönlendirmez."
  };
}
