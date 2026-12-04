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

export function exportWebReport(report, filename, format) {
  const extension = format === "html" ? "html" : format === "json" ? "json" : null;
  if (!extension || typeof filename !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}\.(json|html)$/i.test(filename) ||
      path.extname(filename).slice(1).toLowerCase() !== extension) {
    throw new Error("Dosya adı yalnızca geçerli bir .json veya .html adı olabilir (örn. alfsec-rapor.json).");
  }
  const contents = extension === "json"
    ? `${JSON.stringify(report, null, 2)}\n`
    : `<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>AlfSec güvenlik raporu</title><style>body{font:16px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#172033}li{margin:1rem 0}.ok{color:#087443}.missing{color:#a12727}</style><h1>AlfSec HTTPS güvenlik raporu</h1><p>Hedef: ${escapeHtml(report.target)} | HTTP ${report.status}</p><ul>${report.checks.map(check => `<li class="${check.present ? "ok" : "missing"}"><strong>${escapeHtml(check.name)}: ${check.present ? "Mevcut" : "Eksik"}</strong><p>${escapeHtml(check.explanation)}</p>${check.recommendation ? `<p>Öneri: ${escapeHtml(check.recommendation)}</p>` : ""}</li>`).join("")}</ul><h2>Bu Sonuç Ne Anlama Geliyor?</h2><p>${escapeHtml(report.summary.meaning)}</p><h2>Önerilen Güvenlik Adımı</h2><p>${escapeHtml(report.summary.nextStep)}</p></html>\n`;
  const outputPath = path.resolve(process.cwd(), filename);
  fs.writeFileSync(outputPath, contents, { encoding: "utf8", mode: 0o600, flag: "wx" });
  return outputPath;
}
