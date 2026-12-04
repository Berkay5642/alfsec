import { createServer } from "node:http";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  curlHead,
  inspectEnvironment,
  inspectTlsCertificate,
  inspectTools,
  queryDns,
  queryWhois
} from "../bridges/tool-bridge.js";
import { renderSecurityReport, createWebReport } from "../core/security-report.js";
import { isNonPublicAddress, parseHttpsTarget, parseScanTarget } from "../security/target.js";
import { runNativeModule } from "../engines/native-engines.js";

const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));
const publicDirectory = path.resolve(moduleDirectory, "../../public");
const MAX_BODY_BYTES = 128 * 1024;
const REPORT_TTL_MS = 30 * 60 * 1000;
const RATE_WINDOW_MS = 60 * 1000;
const RATE_MAX_REQUESTS = 60;

const STATIC_FILES = new Map([
  ["/", ["index.html", "text/html; charset=utf-8"]],
  ["/index.html", ["index.html", "text/html; charset=utf-8"]],
  ["/style.css", ["style.css", "text/css; charset=utf-8"]],
  ["/app.js", ["app.js", "text/javascript; charset=utf-8"]]
]);

function securityHeaders(response) {
  response.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("Cross-Origin-Resource-Policy", "same-origin");
}

function send(response, status, body, contentType = "application/json; charset=utf-8", headers = {}) {
  securityHeaders(response);
  response.writeHead(status, { "Content-Type": contentType, ...headers });
  response.end(body);
}

function json(response, status, value, headers = {}) {
  return send(response, status, `${JSON.stringify(value)}\n`, "application/json; charset=utf-8", headers);
}

function tokenMatches(expected, provided) {
  if (typeof provided !== "string" || provided.length !== expected.length) return false;
  return timingSafeEqual(Buffer.from(expected), Buffer.from(provided));
}

function validateListenHost(host) {
  if (host === "0.0.0.0" || host === "::") return;
  parseScanTarget(host, { onay: true });
}

function localAddresses() {
  const found = new Set();
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (entry.internal || !["IPv4", "IPv6", 4, 6].includes(entry.family)) continue;
      const address = entry.address.replace(/%.*$/, "");
      if (address.startsWith("10.") || address.startsWith("192.168.") ||
          /^172\.(1[6-9]|2\d|3[01])\./.test(address) ||
          /^f[cd]/i.test(address)) found.add(address);
    }
  }
  return [...found];
}

function validRequestHost(value, port) {
  if (typeof value !== "string" || value.length > 255) return false;
  try {
    const url = new URL(`http://${value}`);
    if (url.port !== String(port) || url.username || url.password) return false;
    parseScanTarget(url.hostname.replace(/^\[|\]$/g, ""), { onay: true });
    return true;
  } catch {
    return false;
  }
}

function clientOriginAllowed(request) {
  const origin = request.headers.origin;
  if (origin === undefined) return true;
  try {
    const parsed = new URL(origin);
    return parsed.protocol === "http:" && parsed.host === request.headers.host;
  } catch {
    return false;
  }
}

async function readJson(request) {
  const contentType = String(request.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    const error = new Error("Content-Type application/json gerekli.");
    error.status = 415;
    throw error;
  }
  const length = Number(request.headers["content-length"] ?? 0);
  if (length > MAX_BODY_BYTES) {
    const error = new Error("İstek gövdesi izin verilen boyutu aşıyor.");
    error.status = 413;
    throw error;
  }
  const chunks = [];
  let bytes = 0;
  for await (const chunk of request) {
    bytes += chunk.length;
    if (bytes > MAX_BODY_BYTES) {
      const error = new Error("İstek gövdesi izin verilen boyutu aşıyor.");
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("JSON nesnesi gerekli.");
    return value;
  } catch {
    const error = new Error("İstek gövdesi geçerli JSON nesnesi değil.");
    error.status = 400;
    throw error;
  }
}

async function nativeHttpsHead(input) {
  const target = parseHttpsTarget(input);
  const hostname = target.hostname.replace(/^\[|\]$/g, "");
  const addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address }) => isNonPublicAddress(address))) {
    throw new Error("İstek engellendi: hedef özel veya ayrılmış IP adresine çözülüyor.");
  }
  return new Promise((resolve, reject) => {
    const request = https.request({
      hostname,
      port: 443,
      method: "HEAD",
      agent: false,
      headers: { "User-Agent": "AlfSec/11.0 security-audit" },
      lookup: (_name, options, callback) => {
        if (options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      }
    });
    let settled = false;
    const finish = (error, response) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      request.destroy();
      if (error) reject(error);
      else resolve(response);
    };
    const timer = setTimeout(() => finish(new Error("HTTPS başlık isteği zaman aşımına uğradı.")), 8000);
    request.once("response", response => {
      const result = {
        status: response.statusCode,
        headers: response.headers,
        finalUrl: target.toString(),
        body: ""
      };
      response.resume();
      response.once("end", () => finish(null, result));
      response.once("error", error => finish(error));
    });
    request.once("error", error => finish(error));
    request.end();
  });
}

async function getWebHeaders(url) {
  if (inspectTools(["curl"])[0].available) return curlHead(url);
  return nativeHttpsHead(url);
}

function makeReport(kind, target, result) {
  const report = {
    id: randomUUID(),
    generatedAt: new Date().toISOString(),
    kind,
    title: "AlfSec güvenlik raporu",
    target: target || "Yerel sistem",
    checks: [],
    summary: { meaning: "", nextStep: "" },
    details: result
  };

  if (kind === "web") {
    report.title = "Web ve TLS güvenlik denetimi";
    report.checks = result.checks;
    report.summary = result.summary;
    report.details = { status: result.status, finalUrl: result.finalUrl, tls: result.tls };
  } else if (kind === "nmap") {
    report.title = "Yerel ağ ve port denetimi";
    report.checks = result.hosts.flatMap(host => host.ports.map(port => ({
      name: `${host.address} · ${port.port}/${port.protocol}`,
      present: true,
      value: [port.service, port.product].filter(Boolean).join(" / "),
      risk: port.risk.startsWith("Yüksek") ? "Yüksek" : "İncelenmeli",
      explanation: "Bu portta yanıt veren bir ağ servisi bulundu.",
      recommendation: "Servisin gerekli olup olmadığını doğrulayın ve erişimini sınırlandırın."
    })));
    if (!report.checks.length) {
      report.checks.push({
        name: "Açık portlar",
        present: true,
        value: "Bu sınırlı kontrolde açık port bulunmadı.",
        risk: "Düşük",
        explanation: "Bu sonuç yalnızca sınırlı port listesini ve hedef yanıtını kapsar.",
        recommendation: "Servis envanteri ve güvenlik duvarı kurallarını ayrıca doğrulayın."
      });
    }
    report.summary = { meaning: result.summary, nextStep: result.nextStep };
  } else if (kind === "osint") {
    report.title = "DNS ve WHOIS özeti";
    const records = result.dns?.records ?? {};
    report.checks = Object.entries(records).map(([type, values]) => ({
      name: type,
      present: values.length > 0,
      value: values.length ? values.join(" | ") : "Kayıt yok veya araç sorgulayamadı.",
      risk: "İncelenmeli",
      explanation: `${type} DNS sorgusu sonucu.`,
      recommendation: null
    }));
    report.checks.push({
      name: "WHOIS",
      present: Boolean(result.whois),
      value: result.whois?.details?.map(item => `${item.label}: ${item.value}`).join(" | ") ?? result.whoisError,
      risk: "Düşük",
      explanation: "Alan adı kayıt bilgisi; bazı kayıtlar gizli veya mevcut olmayabilir.",
      recommendation: null
    });
    report.summary = {
      meaning: "DNS kayıtları alan adının çözümleme ve posta yapılandırmasını özetler; WHOIS kayıt bilgileri sağlayıcıya göre değişebilir.",
      nextStep: "SPF/DMARC kayıtlarını ve alan adı kayıt bilgilerini alan adı yöneticinizle doğrulayın."
    };
  } else {
    report.title = "Gizlilik ve tünel araçları durumu";
    report.checks = result.tools.map(tool => ({
      name: tool.name,
      present: tool.available,
      value: tool.available ? "Kurulu" : `Kurulu değil. ${tool.install}`,
      risk: tool.available ? "Düşük" : "İncelenmeli",
      explanation: "Sistem araç varlığı kontrolü; trafiğin bu araç üzerinden yönlendirildiğini kanıtlamaz.",
      recommendation: tool.available ? null : tool.install
    }));
    report.checks.push({
      name: "Tor SOCKS portu",
      present: result.torProxy,
      value: result.torProxy ? "127.0.0.1:9050 bağlantı kabul ediyor." : "Yerel proxy bağlantısı yok.",
      risk: "İncelenmeli",
      explanation: result.guidance,
      recommendation: null
    });
    report.summary = {
      meaning: "Bu kart yalnızca kurulu araçları ve yerel durum sinyallerini gösterir; VPN/Tor tünelini etkinleştirmez veya doğrulanmış anonimlik sağlamaz.",
      nextStep: "VPN veya Tor yapılandırmasını işletim sistemi düzeyinde yönetin; bağlantı ve DNS sızıntı testlerini ayrıca doğrulayın."
    };
  }
  return report;
}

export async function performScan(input) {
  if (!["nmap", "network", "paths", "web", "osint", "privacy", "crypto", "jwt", "file", "sockets"].includes(input.kind)) {
    const error = new Error("Bilinmeyen analiz türü.");
    error.status = 400;
    throw error;
  }
  if (input.kind === "nmap" || input.kind === "network") {
    if (input.confirm !== true) {
      const error = new Error("Aktif tarama için onay kutusunu işaretleyin.");
      error.status = 400;
      throw error;
    }
    parseScanTarget(input.target, { onay: true });
    return runNativeModule({ ...input, kind: "network" });
  }
  if (input.kind === "web") {
    const target = parseHttpsTarget(input.target);
    const result = await createWebReport(target.toString(), getWebHeaders);
    let certificate;
    try {
      certificate = await inspectTlsCertificate(target.toString());
    } catch (error) {
      certificate = { error: error.message };
    }
    const tlsCheck = {
      name: "TLS sertifikası",
      present: certificate.authorized === true,
      value: certificate.error ?? `${certificate.protocol ?? "?"} · ${certificate.issuer ?? "Yayıncı bilinmiyor"} · Bitiş: ${certificate.validTo ?? "bilinmiyor"}`,
      risk: certificate.authorized === true ? "Düşük" : "İncelenmeli",
      explanation: certificate.authorized === true ? "Sertifika zinciri sistem güven deposunda doğrulandı." : `Sertifika doğrulaması başarısız: ${certificate.authorizationError ?? certificate.error ?? "bilinmiyor"}`,
      recommendation: certificate.authorized === true ? null : "Sertifika zincirini, alan adı eşleşmesini ve geçerlilik tarihini kontrol edin."
    };
    result.checks.push(tlsCheck);
    result.tls = certificate;
    return makeReport("web", target.origin, result);
  }
  if (input.kind === "paths" && input.confirm !== true) {
    const error = new Error("Yerel yol kontrolü için açık yetki onayı gereklidir.");
    error.status = 400;
    throw error;
  }
  if (input.kind === "osint") {
    const report = await runNativeModule(input);
    const tools = inspectTools(["dig", "whois"]);
    const optional = await Promise.allSettled([
      tools.find(tool => tool.name === "dig")?.available ? queryDns(input.target) : Promise.resolve(null),
      tools.find(tool => tool.name === "whois")?.available ? queryWhois(input.target) : Promise.resolve(null)
    ]);
    report.details = {
      nativeDns: report.checks.map(({ name, value }) => ({ name, value })),
      dig: optional[0].status === "fulfilled" ? optional[0].value : { error: optional[0].reason.message },
      whois: optional[1].status === "fulfilled" ? optional[1].value : { error: optional[1].reason.message },
      optionalTools: tools
    };
    if (optional[0].status === "fulfilled" && optional[0].value) {
      report.checks.push({
        name: "dig (opsiyonel)",
        present: true,
        value: JSON.stringify(optional[0].value.records),
        risk: "Düşük",
        explanation: "Opsiyonel dig köprüsü native DNS sonuçlarına ek olarak çalıştırıldı."
      });
    } else if (optional[0].status === "rejected") {
      report.checks.push({
        name: "dig (opsiyonel)",
        present: false,
        value: optional[0].reason.message,
        risk: "İncelenmeli",
        explanation: "Yerleşik DNS sonucu korunmuştur; opsiyonel dig sorgusu tamamlanamadı."
      });
    }
    if (optional[1].status === "fulfilled" && optional[1].value) {
      report.checks.push({
        name: "WHOIS (opsiyonel)",
        present: true,
        value: optional[1].value.details.map(item => `${item.label}: ${item.value}`).join(" | ") || "WHOIS yanıtı ayrıştırıldı, özet alan bulunamadı.",
        risk: "Düşük",
        explanation: "WHOIS yalnızca kuruluysa ek kayıt özeti sağlar."
      });
    } else if (optional[1].status === "rejected") {
      report.checks.push({
        name: "WHOIS (opsiyonel)",
        present: false,
        value: optional[1].reason.message,
        risk: "İncelenmeli",
        explanation: "Yerleşik DNS sonucu korunmuştur; opsiyonel WHOIS sorgusu tamamlanamadı."
      });
    }
    return report;
  }
  return runNativeModule(input);
}

export function createWebServer({ host = "127.0.0.1", port = 3000, token = randomBytes(32).toString("base64url"), scan = performScan, doctor = inspectEnvironment } = {}) {
  validateListenHost(host);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("Port 0-65535 arasında bir tam sayı olmalıdır.");
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error("Oturum tokenı geçersiz.");

  let busy = false;
  const reports = new Map();
  const limits = new Map();
  let actualPort = port;

  const handler = async (request, response) => {
    if (!validRequestHost(request.headers.host, actualPort)) return send(response, 400, "Geçersiz Host başlığı.", "text/plain; charset=utf-8");
    let url;
    try {
      url = new URL(request.url, `http://${request.headers.host}`);
    } catch {
      return send(response, 400, "Geçersiz URL.", "text/plain; charset=utf-8");
    }

    if (request.method === "GET" && STATIC_FILES.has(url.pathname)) {
      const [filename, contentType] = STATIC_FILES.get(url.pathname);
      try {
        return send(response, 200, fs.readFileSync(path.join(publicDirectory, filename)), contentType);
      } catch (error) {
        return json(response, 500, { error: `Arayüz dosyası okunamadı: ${error.message}` });
      }
    }

    if (!url.pathname.startsWith("/api/")) return send(response, 404, "Bulunamadı.", "text/plain; charset=utf-8");
    if (request.method !== "GET" && request.method !== "POST") {
      return send(response, 405, "Yöntem desteklenmiyor.", "text/plain; charset=utf-8", { Allow: "GET, POST" });
    }
    if (!tokenMatches(token, String(request.headers["x-alfsec-token"] ?? ""))) {
      return json(response, 403, { error: "Oturum tokenı gerekli veya geçersiz." });
    }
    if (!clientOriginAllowed(request)) return json(response, 403, { error: "İstek kaynağı reddedildi." });

    const client = request.socket.remoteAddress ?? "unknown";
    const now = Date.now();
    const counter = limits.get(client) ?? { start: now, count: 0 };
    if (now - counter.start >= RATE_WINDOW_MS) {
      counter.start = now;
      counter.count = 0;
    }
    counter.count++;
    limits.set(client, counter);
    if (limits.size > 256) {
      for (const [address, item] of limits) {
        if (now - item.start >= RATE_WINDOW_MS) limits.delete(address);
      }
      while (limits.size > 256) limits.delete(limits.keys().next().value);
    }
    if (counter.count > RATE_MAX_REQUESTS) return json(response, 429, { error: "İstek hızı sınırına ulaşıldı." });

    if (request.method === "GET" && url.pathname === "/api/doctor") {
      return json(response, 200, await doctor());
    }
    if (request.method !== "POST") return json(response, 404, { error: "API yolu bulunamadı." });

    let body;
    try {
      body = await readJson(request);
    } catch (error) {
      return json(response, error.status ?? 400, { error: error.message });
    }

    if (url.pathname === "/api/scan") {
      if (busy) return json(response, 429, { error: "Başka bir analiz sürüyor. Tamamlanmasını bekleyin." });
      busy = true;
      try {
        const report = await scan(body);
        reports.set(report.id, { report, createdAt: Date.now() });
        while (reports.size > 32) reports.delete(reports.keys().next().value);
        return json(response, 200, report);
      } catch (error) {
        return json(response, error.status ?? 400, { error: error.message });
      } finally {
        busy = false;
      }
    }

    if (url.pathname === "/api/report") {
      const format = body.format;
      const saved = reports.get(body.id);
      if (!saved || Date.now() - saved.createdAt > REPORT_TTL_MS) {
        reports.delete(body.id);
        return json(response, 404, { error: "Rapor bulunamadı veya süresi doldu." });
      }
      if (!["json", "html"].includes(format)) return json(response, 400, { error: "Rapor biçimi json veya html olmalıdır." });
      const contentType = format === "json" ? "application/json; charset=utf-8" : "text/html; charset=utf-8";
      const filename = `alfsec-${saved.report.kind}-${saved.report.id}.${format}`;
      const content = renderSecurityReport(saved.report, format);
      return send(response, 200, content, contentType, { "Content-Disposition": `attachment; filename="${filename}"` });
    }
    return json(response, 404, { error: "API yolu bulunamadı." });
  };

  const server = createServer((request, response) => {
    handler(request, response).catch(error => {
      if (response.headersSent) response.destroy(error);
      else json(response, error.status ?? 500, { error: error.message || "Sunucu hatası." });
    });
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.maxHeadersCount = 50;
  return { server, token, get port() { return actualPort; }, setPort(value) { actualPort = value; } };
}

export async function startWebServer({ host = "127.0.0.1", port = 3000 } = {}) {
  const application = createWebServer({ host, port });
  await new Promise((resolve, reject) => {
    application.server.once("error", reject);
    application.server.listen(port, host, resolve);
  });
  const address = application.server.address();
  application.setPort(typeof address === "object" && address ? address.port : port);
  const localUrl = `http://localhost:${application.port}`;
  console.log(`[AlfSec] Yerel panel: ${localUrl}`);
  if (host === "0.0.0.0" || host === "::") {
    for (const address of localAddresses()) console.log(`[AlfSec] Yerel ağ paneli: http://${address}:${application.port}`);
    console.warn("[AlfSec] LAN erişimi açık. HTTP kullanıldığından tokenı yalnızca güvendiğiniz ağlarda girin.");
  } else if (host !== "127.0.0.1" && host !== "::1" && host !== "localhost") {
    console.log(`[AlfSec] Panel: http://${host}:${application.port}`);
  }
  console.log(`[AlfSec] Oturum tokenı (yalnızca bu oturum için): ${application.token}`);
  console.log("[AlfSec] Tokenı paneldeki oturum alanına elle girin; anahtar HTML yanıtına eklenmez.");
  return application;
}
