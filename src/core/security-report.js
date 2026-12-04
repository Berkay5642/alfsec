import fs from "node:fs";
import path from "node:path";
import { parseHttpsTarget } from "../security/target.js";

const CHECKS = [
  ["strict-transport-security", "HSTS", "HTTPS bağlantılarının zorunlu tutulmasına yardımcı olur."],
  ["content-security-policy", "CSP", "Tarayıcının sayfada çalıştırabileceği kaynakları sınırlar."],
  ["x-content-type-options", "MIME koruması", "İçeriğin yanlış türde yorumlanmasını önler."],
  ["referrer-policy", "Referrer politikası", "Gezinme sırasında gönderilen kaynak bilgisini sınırlar."]
];

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, character => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[character]);
}

export async function createWebReport(input, request) {
  const target = parseHttpsTarget(input);
  const response = await request(target.toString(), {
    followRedirects: true,
    maxRedirects: 3,
    maxBody: 50000,
    requireHttps: true
  });
  const headers = response.headers;
  const csp = String(headers["content-security-policy"] ?? "");
  const checks = CHECKS.map(([header, name, explanation]) => ({
    name,
    present: Boolean(headers[header]),
    value: headers[header] ?? null,
    explanation,
    recommendation: headers[header] ? null : `${name} başlığını web sunucunuzda yapılandırın.`
  }));
  checks.push({
    name: "Clickjacking koruması",
    present: Boolean(headers["x-frame-options"] || /frame-ancestors/i.test(csp)),
    value: headers["x-frame-options"] ?? (csp.match(/frame-ancestors[^;]*/i)?.[0] ?? null),
    explanation: "Sayfanın yetkisiz sitelerde çerçeve içine alınmasını sınırlar.",
    recommendation: headers["x-frame-options"] || /frame-ancestors/i.test(csp)
      ? null
      : "CSP içinde frame-ancestors 'self' tanımlayın."
  });
  checks.push({
    name: "CORS kısıtlaması",
    present: headers["access-control-allow-origin"] !== "*",
    value: headers["access-control-allow-origin"] ?? null,
    explanation: "Kaynaklar arası erişim politikasını gösterir.",
    recommendation: headers["access-control-allow-origin"] === "*"
      ? "CORS izinlerini yalnızca gereken origin'lerle sınırlandırın."
      : null
  });
  const cookies = Array.isArray(headers["set-cookie"])
    ? headers["set-cookie"]
    : headers["set-cookie"] ? [headers["set-cookie"]] : [];
  for (const [index, cookie] of cookies.entries()) {
    const httpOnly = /;\s*httponly\b/i.test(cookie);
    const secure = /;\s*secure\b/i.test(cookie);
    const sameSite = /;\s*samesite=(strict|lax|none)\b/i.test(cookie);
    const missing = [
      !httpOnly && "HttpOnly",
      !secure && "Secure",
      !sameSite && "SameSite"
    ].filter(Boolean);
    checks.push({
      name: `Çerez ${index + 1} bayrakları`,
      present: missing.length === 0,
      value: `Cookie adı: ${cookie.split(";")[0].split("=", 1)[0]}`,
      explanation: "Oturum çerezleri için tarayıcı güvenlik bayrakları.",
      recommendation: missing.length ? `Uygunsa şu bayrakları ekleyin: ${missing.join(", ")}.` : null,
      risk: missing.length ? "İncelenmeli" : "Düşük"
    });
  }

  return {
    generatedAt: new Date().toISOString(),
    target: target.origin,
    finalUrl: response.finalUrl,
    status: response.status,
    checks,
    summary: {
      meaning: "Bu sonuçlar yalnızca HTTPS yanıt başlıklarının pasif denetimidir; kapsamlı zafiyet testi değildir.",
      nextStep: checks.some(check => !check.present)
        ? "Eksik başlıkları uygulamanızın sahibi olarak web sunucusu yapılandırmasında değerlendirin."
        : "Başlıklar temel kontrol listesini karşılıyor; uygulama ve sunucu güncellemelerini sürdürün."
    }
  };
}

export function renderSecurityReport(report, format) {
  if (!report || typeof report !== "object" || !["json", "html"].includes(format)) {
    throw new Error("Rapor biçimi veya verisi geçersiz.");
  }
  if (format === "json") return `${JSON.stringify(report, null, 2)}\n`;
  const checks = Array.isArray(report.checks) ? report.checks : [];
  const meaning = report.summary?.meaning ?? report.meaning ?? "Bu rapor otomatik güvenlik kontrollerini özetler.";
  const nextStep = report.summary?.nextStep ?? report.nextStep ?? "Sonuçları sistem sahibi olarak doğrulayın.";
  const details = report.details === undefined ? "" : JSON.stringify(report.details, null, 2);
  return `<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AlfSec güvenlik raporu</title><style>body{font:16px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#172033}li{margin:1rem 0}.ok{color:#087443}.missing{color:#a12727}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f4f8;padding:1rem}</style></head><body><h1>${escapeHtml(report.title ?? "AlfSec güvenlik raporu")}</h1><p>Hedef: ${escapeHtml(report.target ?? "Yerel sistem")} | Tarih: ${escapeHtml(report.generatedAt ?? "")}</p><ul>${checks.map(check => `<li class="${check.present ? "ok" : "missing"}"><strong>${escapeHtml(check.name)}: ${check.present ? "Mevcut" : "Eksik"}</strong><p>${escapeHtml(check.explanation ?? "")}</p>${check.value !== undefined ? `<p>Sonuç: ${escapeHtml(typeof check.value === "string" ? check.value : JSON.stringify(check.value))}</p>` : ""}${check.recommendation ? `<p>Öneri: ${escapeHtml(check.recommendation)}</p>` : ""}</li>`).join("")}</ul><h2>Bu Sonuç Ne Anlama Geliyor?</h2><p>${escapeHtml(meaning)}</p><h2>Nasıl Kapatılır? / Önerilen Güvenlik Adımı</h2><p>${escapeHtml(nextStep)}</p>${details ? `<h2>Teknik Ayrıntılar</h2><pre>${escapeHtml(details)}</pre>` : ""}</body></html>\n`;
}

export function exportWebReport(report, filename, format) {
  const extension = format === "html" ? "html" : format === "json" ? "json" : null;
  if (!extension || typeof filename !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}\.(json|html)$/i.test(filename) ||
      path.extname(filename).slice(1).toLowerCase() !== extension) {
    throw new Error("Dosya adı yalnızca geçerli bir .json veya .html adı olabilir (örn. alfsec-rapor.json).");
  }
  const contents = renderSecurityReport(report, extension);
  const outputPath = path.resolve(process.cwd(), filename);
  fs.writeFileSync(outputPath, contents, { encoding: "utf8", mode: 0o600, flag: "wx" });
  return outputPath;
}
