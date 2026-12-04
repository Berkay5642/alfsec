import test from "node:test";
import assert from "node:assert/strict";
import { isNonPublicAddress, parseHttpsTarget, parseScanTarget } from "../src/security/target.js";

test("HTTPS target parser only accepts safe public host syntax", () => {
  assert.equal(parseHttpsTarget("example.com").origin, "https://example.com");
  assert.throws(() => parseHttpsTarget("http://example.com"));
  assert.throws(() => parseHttpsTarget("https://user:pass@example.com"));
  assert.throws(() => parseHttpsTarget("https://127.0.0.1"));
  assert.throws(() => parseHttpsTarget("https://example.com:8443"));
});

test("address classifier blocks private and reserved destinations", () => {
  for (const address of ["127.0.0.1", "10.0.0.2", "172.20.1.1", "192.168.1.5", "::1", "fe80::1"]) {
    assert.equal(isNonPublicAddress(address), true, address);
  }
  assert.equal(isNonPublicAddress("8.8.8.8"), false);
  assert.equal(isNonPublicAddress("2606:4700:4700::1111"), false);
});

test("active scan guard requires explicit approval and only permits bounded private scope", () => {
  assert.throws(() => parseScanTarget("192.168.1.1"), /--onay/);
  assert.deepEqual(parseScanTarget("localhost", { onay: true }), {
    value: "localhost",
    kind: "loopback",
    hosts: 1
  });
  assert.deepEqual(parseScanTarget("10.0.0.13/28", { onay: true }), {
    value: "10.0.0.0/28",
    kind: "private-network",
    hosts: 16
  });
  assert.throws(() => parseScanTarget("10.0.0.0/27", { onay: true }), /\/28/);
  assert.throws(() => parseScanTarget("8.8.8.8", { onay: true }), /genel internet/);
  assert.throws(() => parseScanTarget("192.168.1.1; touch /tmp/x", { onay: true }));
});
