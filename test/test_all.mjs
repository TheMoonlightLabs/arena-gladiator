import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  loadPrivateKey,
  getPublicKeyRaw,
  signChallenge,
  canonicalJson,
  verifyMatchReceipt,
} from "../src/ed25519.mjs";
import { scanSource } from "../src/ctf_scanner.mjs";

test("Ed25519 hex seed loading, PoP signing, and offline receipt verification", () => {
  const seedHex = crypto.randomBytes(32).toString("hex");
  const priv = loadPrivateKey(seedHex);
  const pub = getPublicKeyRaw(priv);
  assert.equal(pub.raw.length, 32);
  assert.equal(pub.hex.length, 64);

  const sigB64 = signChallenge(priv, "arena_chal_test123");
  assert.equal(Buffer.from(sigB64, "base64").length, 64);

  // Create a synthetic SignedMatchReceipt and verify it
  const payload = {
    match_id: "m_test001",
    winner: "left",
    key_id: "test-key",
    public_key_base64: pub.base64,
    scores: { b: 2, a: 1 },
  };
  const canon = canonicalJson(payload);
  assert.equal(
    canon,
    '{"key_id":"test-key","match_id":"m_test001","public_key_base64":"' +
      pub.base64 +
      '","scores":{"a":1,"b":2},"winner":"left"}'
  );
  const receiptSig = crypto.sign(null, Buffer.from(canon, "utf8"), priv).toString("base64");
  const receipt = { ...payload, signature: receiptSig };

  const res = verifyMatchReceipt(receipt, pub.base64);
  assert.equal(res.valid, true);
  assert.equal(res.match_id, "m_test001");

  // Tampering must fail verification
  const tampered = { ...receipt, winner: "right" };
  assert.equal(verifyMatchReceipt(tampered, pub.base64).valid, false);
});

test("CTF scanner detects IDOR, SQLi, command injection, and clears hardened code", () => {
  const vulnPy = `
API_KEY = "supersecret12345"
def handle(req):
    note = state["notes"][nid]
    self._send_json(200, note)
    cur.execute(f"SELECT * FROM notes WHERE id = {nid}")
    os.system("ls " + nid)
`;
  const report = scanSource(vulnPy, "vuln.py");
  const ids = new Set(report.findings.map((f) => f.rule_id));
  assert.ok(ids.has("IDOR_MISSING_OWNER_CHECK"));
  assert.ok(ids.has("SQL_INJECTION_FORMAT"));
  assert.ok(ids.has("CMD_INJECTION_SHELL"));
  assert.ok(ids.has("HARDCODED_SECRET"));

  const safePy = `
def handle(req, token):
    note = state["notes"][nid]
    if note["owner"] != token:
        return self._send_json(403, {"error": "forbidden"})
    self._send_json(200, note)
`;
  const safeReport = scanSource(safePy, "safe.py");
  assert.equal(safeReport.total_findings, 0);
});
