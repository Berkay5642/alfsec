import test from "node:test";
import assert from "node:assert/strict";
import { parseNmapXml, runTool } from "../src/bridges/tool-bridge.js";

test("Nmap XML parser emits readable open-port records and omits closed ports", () => {
  const result = parseNmapXml(`<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.168.1.4" addrtype="ipv4"/>
        <ports>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.0"/></port>
          <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
        </ports>
      </host>
    </nmaprun>`);
  assert.equal(result.openPortCount, 1);
  assert.deepEqual(result.hosts[0].ports[0], {
    port: 22,
    protocol: "tcp",
    service: "ssh",
    product: "OpenSSH 9.0",
    risk: "İncelenmeli"
  });
});

test("Nmap parser rejects malformed and oversized output", () => {
  assert.throws(() => parseNmapXml("not xml"));
  assert.throws(() => parseNmapXml(`<nmaprun>${"x".repeat(2 * 1024 * 1024)}</nmaprun>`));
});

test("tool bridge uses execFile with shell disabled and rejects unlisted commands", async () => {
  let observed;
  const result = await runTool("whois", ["example.com"], {
    execFileImpl(command, args, options, callback) {
      observed = { command, args, shell: options.shell };
      callback(null, "Registrar: Example", "");
    }
  });
  assert.deepEqual(observed, { command: "whois", args: ["example.com"], shell: false });
  assert.equal(result.stdout, "Registrar: Example");
  await assert.rejects(runTool("bash", ["-c", "echo unsafe"]), /izin listesinde değil/);
});
