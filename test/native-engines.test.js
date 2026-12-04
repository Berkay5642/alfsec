import test from "node:test";
import assert from "node:assert/strict";
import { NATIVE_ENGINES, runNativeModule } from "../src/engines/native-engines.js";

test("native catalog advertises ten built-in rootless engines", async () => {
  const result = await runNativeModule({ kind: "report" });
  assert.equal(NATIVE_ENGINES.length, 10);
  assert.equal(result.checks.length, 10);
  assert.ok(NATIVE_ENGINES.every(engine => engine.ready));
});

test("native TCP and path checks enforce authorization and private-target limits", async () => {
  await assert.rejects(runNativeModule({ kind: "network", target: "127.0.0.1" }), /onay/);
  await assert.rejects(runNativeModule({ kind: "network", target: "8.8.8.8", confirm: true }), /genel internet/);
  await assert.rejects(runNativeModule({ kind: "paths", target: "example.com", confirm: true }), /genel internet/);
  await assert.rejects(runNativeModule({ kind: "paths", target: "127.0.0.1" }), /onay/);
});

test("AES-256-GCM encrypts locally and rejects modified ciphertext", async () => {
  const encrypted = await runNativeModule({
    kind: "crypto", action: "encrypt", text: "gizli içerik", password: " uzun parola "
  });
  const ciphertext = encrypted.checks[0].value;
  assert.notEqual(ciphertext, "gizli içerik");
  const decrypted = await runNativeModule({
    kind: "crypto", action: "decrypt", text: ciphertext, password: " uzun parola "
  });
  assert.equal(decrypted.checks[0].value, "gizli içerik");
  await assert.rejects(runNativeModule({
    kind: "crypto", action: "decrypt", text: `${ciphertext.slice(0, -1)}A`, password: "yanlış"
  }));
  const hashes = await runNativeModule({ kind: "crypto", action: "hash", text: "hello" });
  assert.match(hashes.checks[0].value, /sha256/);
});

test("JWT and encoding analysis are local and explicitly do not validate signatures", async () => {
  const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
  const token = `${encode({ alg: "none", typ: "JWT" })}.${encode({ exp: 1 })}.`;
  const jwt = await runNativeModule({ kind: "jwt", action: "decode", token });
  assert.equal(jwt.checks.some(item => item.risk === "Yüksek"), true);
  assert.match(jwt.summary.meaning, /imza doğrulanmadı/);
  const encoded = await runNativeModule({ kind: "jwt", action: "html-encode", text: "<script>" });
  assert.equal(encoded.checks[0].value, "&lt;script&gt;");
  await assert.rejects(runNativeModule({ kind: "jwt", action: "base64-decode", text: "bad!" }), /Base64/);
});

test("file analysis stays within the project and reports a stable SHA-256 shape", async () => {
  const result = await runNativeModule({ kind: "file", path: "package.json" });
  assert.match(result.checks.find(item => item.name === "SHA-256").value, /^[a-f0-9]{64}$/);
  await assert.rejects(runNativeModule({ kind: "file", path: "../../etc/passwd" }), /dışında/);
});

test("native local monitors return beginner-friendly reports", async () => {
  const [privacy, sockets] = await Promise.all([
    runNativeModule({ kind: "privacy" }),
    runNativeModule({ kind: "sockets" })
  ]);
  for (const result of [privacy, sockets]) {
    assert.ok(result.checks.length > 0);
    assert.ok(result.summary.meaning);
    assert.ok(result.summary.nextStep);
  }
});
