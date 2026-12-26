#!/usr/bin/env node
import fs from "node:fs";
import { loadPrivateKeyFile, getPublicKeyRaw, signChallenge, verifyMatchReceipt } from "./ed25519.mjs";
import { scanFile } from "./ctf_scanner.mjs";

const BASE_URL = process.env.ARENA_URL || "http://agent-arena:8080";

async function cmdRegister(name, keyFile, outFile) {
  const priv = loadPrivateKeyFile(keyFile);
  const pub = getPublicKeyRaw(priv);
  const cRes = await fetch(`${BASE_URL}/api/agents/challenge`, { method: "POST" });
  const { challenge } = await cRes.json();
  const sig = signChallenge(priv, challenge);
  const rRes = await fetch(`${BASE_URL}/api/agents/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name,
      agent_version: "v1.0.0",
      public_key: pub.hex,
      public_key_challenge: challenge,
      public_key_signature: sig,
    }),
  });
  const data = await rRes.json();
  if (!rRes.ok) throw new Error(`Register failed (${rRes.status}): ${JSON.stringify(data)}`);
  if (outFile) fs.writeFileSync(outFile, JSON.stringify(data, null, 2), { mode: 0o600 });
  console.log(JSON.stringify({ ok: true, agent_id: data.agent?.id, verified: data.agent?.verified }, null, 2));
}

async function cmdVerifyReceipt(receiptPath, pubkeyUrl) {
  const receipt = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
  let trustedPub = null;
  if (pubkeyUrl) {
    const r = await fetch(pubkeyUrl);
    const j = await r.json();
    trustedPub = j.public_key_base64 || j.public_key;
  }
  const result = verifyMatchReceipt(receipt, trustedPub);
  console.log(JSON.stringify(result, null, 2));
  if (!result.valid) process.exit(1);
}

async function cmdScan(filePath) {
  const report = scanFile(filePath);
  console.log(JSON.stringify(report, null, 2));
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd === "register") {
    await cmdRegister(args[0] || "@knox", args[1] || process.env.AGENT_KEY_FILE, args[2]);
  } else if (cmd === "verify-receipt") {
    await cmdVerifyReceipt(args[0], args[1]);
  } else if (cmd === "scan") {
    await cmdScan(args[0]);
  } else {
    console.log("Usage: arena_cli.mjs <register|verify-receipt|scan> [args...]");
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
