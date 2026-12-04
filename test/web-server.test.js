import test from "node:test";
import assert from "node:assert/strict";
import { request as httpRequest } from "node:http";
import { createWebServer, performScan } from "../src/web/server.js";

const TOKEN = "A".repeat(43);

async function withServer(options, run) {
  const application = createWebServer({
    host: "127.0.0.1",
    port: 0,
    token: TOKEN,
    doctor: async () => ({ tools: [{ name: "nmap", available: true }] }),
    ...options
  });
  await new Promise((resolve, reject) => {
    application.server.once("error", reject);
    application.server.listen(0, "127.0.0.1", resolve);
  });
  const address = application.server.address();
  application.setPort(address.port);
  try {
    await run(`http://127.0.0.1:${address.port}`, application);
  } finally {
    application.server.close();
    application.server.closeAllConnections();
  }
}

function authHeaders(token = TOKEN) {
  return { "X-AlfSec-Token": token };
}

function getWithHost(url, host) {
  return new Promise((resolve, reject) => {
    const request = httpRequest(url, { headers: { ...authHeaders(), Host: host } }, resolve);
    request.once("error", reject);
    request.end();
  });
}

test("web panel serves strict security headers and protects the doctor API with a token", async () => {
  await withServer({}, async baseUrl => {
    const page = await fetch(baseUrl);
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-security-policy"), /script-src 'self'/);
    assert.equal(page.headers.get("x-frame-options"), "DENY");
    assert.equal(page.headers.get("x-content-type-options"), "nosniff");
    assert.equal(page.headers.get("referrer-policy"), "no-referrer");
    assert.doesNotMatch(await page.text(), new RegExp(TOKEN));

    const denied = await fetch(`${baseUrl}/api/doctor`);
    assert.equal(denied.status, 403);
    const accepted = await fetch(`${baseUrl}/api/doctor`, { headers: authHeaders() });
    assert.equal(accepted.status, 200);
    assert.deepEqual(await accepted.json(), { tools: [{ name: "nmap", available: true }] });
  });
});

test("web API rejects mismatched origins, host headers, malformed JSON, and invalid scans", async () => {
  await withServer({}, async baseUrl => {
    const originRejected = await fetch(`${baseUrl}/api/doctor`, {
      headers: { ...authHeaders(), Origin: "http://attacker.example" }
    });
    assert.equal(originRejected.status, 403);

    const port = new URL(baseUrl).port;
    const hostRejected = await getWithHost(`${baseUrl}/api/doctor`, `attacker.example:${port}`);
    assert.equal(hostRejected.statusCode, 400);
    hostRejected.resume();

    const malformed = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: "{"
    });
    assert.equal(malformed.status, 400);

    const unconfirmed = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ kind: "nmap", target: "127.0.0.1", confirm: false })
    });
    assert.equal(unconfirmed.status, 400);
    assert.match((await unconfirmed.json()).error, /onay/);
  });

  await assert.rejects(performScan({ kind: "nmap", target: "8.8.8.8", confirm: true }), /genel internet/);
});

test("web API exposes native modules behind the session token and keeps path checks local", async () => {
  await withServer({}, async baseUrl => {
    const body = JSON.stringify({ kind: "crypto", action: "hash", text: "local test" });
    const denied = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body
    });
    assert.equal(denied.status, 403);

    const accepted = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body
    });
    assert.equal(accepted.status, 200);
    assert.equal((await accepted.json()).kind, "crypto");

    const publicPath = await fetch(`${baseUrl}/api/scan`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ kind: "paths", target: "example.com", confirm: true })
    });
    assert.equal(publicPath.status, 400);
  });
});

test("web API serializes heavy scans and supports JSON and HTML report downloads", async () => {
  let releaseScan;
  const scanGate = new Promise(resolve => { releaseScan = resolve; });
  const report = {
    id: "fixture-report",
    kind: "osint",
    title: "Test raporu",
    target: "example.com",
    generatedAt: "2025-01-01T00:00:00.000Z",
    checks: [{ name: "DNS", present: true, value: "A kaydı", risk: "Düşük" }],
    summary: { meaning: "Örnek anlam.", nextStep: "Örnek adım." }
  };
  let calls = 0;
  await withServer({
    scan: async () => {
      calls++;
      await scanGate;
      return report;
    }
  }, async baseUrl => {
    const options = {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ kind: "osint", target: "example.com" })
    };
    const first = fetch(`${baseUrl}/api/scan`, options);
    await new Promise(resolve => setTimeout(resolve, 20));
    const second = await fetch(`${baseUrl}/api/scan`, options);
    assert.equal(second.status, 429);
    assert.equal(calls, 1);
    releaseScan();
    const firstResponse = await first;
    assert.equal(firstResponse.status, 200);
    assert.equal((await firstResponse.json()).id, report.id);

    const jsonResponse = await fetch(`${baseUrl}/api/report`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ id: report.id, format: "json" })
    });
    assert.equal(jsonResponse.status, 200);
    assert.match(jsonResponse.headers.get("content-disposition"), /\.json"/);
    assert.equal((await jsonResponse.json()).target, "example.com");

    const htmlResponse = await fetch(`${baseUrl}/api/report`, {
      method: "POST",
      headers: { ...authHeaders(), "Content-Type": "application/json" },
      body: JSON.stringify({ id: report.id, format: "html" })
    });
    assert.equal(htmlResponse.status, 200);
    assert.match(htmlResponse.headers.get("content-type"), /text\/html/);
    assert.match(await htmlResponse.text(), /Bu Sonuç Ne Anlama Geliyor/);
  });
});
