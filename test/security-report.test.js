import test from "node:test";
import assert from "node:assert/strict";
import { createWebReport, exportWebReport } from "../src/core/security-report.js";

test("report captures missing headers and includes beginner guidance", async () => {
  const report = await createWebReport("example.com", async () => ({
    status: 200,
    finalUrl: "https://example.com/",
    headers: { "content-security-policy": "default-src 'self'" }
  }));
  assert.equal(report.target, "https://example.com");
  assert.equal(report.checks.find(check => check.name === "CSP").present, true);
  assert.equal(report.checks.find(check => check.name === "HSTS").present, false);
  assert.ok(report.summary.meaning);
  assert.ok(report.summary.nextStep);
});

test("web report checks cookie flags without exposing cookie values", async () => {
  const report = await createWebReport("example.com", async () => ({
    status: 200,
    finalUrl: "https://example.com/",
    headers: { "set-cookie": ["session=secret; Path=/; Secure"] }
  }));
  const cookie = report.checks.find(check => check.name === "Çerez 1 bayrakları");
  assert.equal(cookie.present, false);
  assert.match(cookie.recommendation, /HttpOnly/);
  assert.doesNotMatch(cookie.value, /secret/);
});

test("report export rejects path traversal and wrong extension", () => {
  assert.throws(() => exportWebReport({}, "../report.json", "json"));
  assert.throws(() => exportWebReport({}, "report.txt", "json"));
});
