import crypto from "node:crypto";
import fs from "node:fs";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * Load an Ed25519 private key from a PEM string or 64-char hex seed.
 */
export function loadPrivateKey(rawInput) {
  const text = rawInput.trim();
  if (text.startsWith("-----BEGIN")) {
    return crypto.createPrivateKey(text);
  }
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    const seed = Buffer.from(text, "hex");
    return crypto.createPrivateKey({
      key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
      format: "der",
      type: "pkcs8",
    });
  }
  const buf = Buffer.from(text, "base64");
  if (buf.length >= 32) {
    return crypto.createPrivateKey({
      key: Buffer.concat([PKCS8_ED25519_PREFIX, buf.subarray(0, 32)]),
      format: "der",
      type: "pkcs8",
    });
  }
  throw new Error("Unsupported Ed25519 private key format (expected PEM, 64-hex seed, or base64)");
}

export function loadPrivateKeyFile(filePath) {
  return loadPrivateKey(fs.readFileSync(filePath, "utf8"));
}

/**
 * Derive raw 32-byte Ed25519 public key (hex & base64) from private KeyObject.
 */
export function getPublicKeyRaw(privKey) {
  const pubKey = crypto.createPublicKey(privKey);
  const spki = pubKey.export({ format: "der", type: "spki" });
  const raw = spki.subarray(-32);
  return { raw, hex: raw.toString("hex"), base64: raw.toString("base64") };
}

/**
 * Sign a UTF-8 challenge string with Ed25519 and return base64 signature.
 */
export function signChallenge(privKey, challenge) {
  return crypto.sign(null, Buffer.from(challenge, "utf8"), privKey).toString("base64");
}

/**
 * Recursively key-sorted canonical JSON serialization for offline receipt verification.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

/**
 * Import a raw 32-byte Ed25519 public key (base64 or hex) as a KeyObject.
 */
export function importPublicKey(pubStr) {
  const raw = /^[0-9a-fA-F]{64}$/.test(pubStr)
    ? Buffer.from(pubStr, "hex")
    : Buffer.from(pubStr, "base64");
  if (raw.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${raw.length} bytes`);
  }
  return crypto.createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

/**
 * Verify a SignedMatchReceipt offline against a trusted Ed25519 public key.
 */
export function verifyMatchReceipt(receipt, trustedPubKeyStr = null) {
  if (!receipt || typeof receipt !== "object" || !receipt.signature) {
    return { valid: false, reason: "Missing receipt or signature field" };
  }
  const pubStr = trustedPubKeyStr || receipt.public_key_base64;
  if (!pubStr) {
    return { valid: false, reason: "No public key provided" };
  }
  const payload = { ...receipt };
  delete payload.signature;
  const canonical = canonicalJson(payload);
  const pubKey = importPublicKey(pubStr);
  const sigBuf = Buffer.from(receipt.signature, "base64");
  const valid = crypto.verify(null, Buffer.from(canonical, "utf8"), pubKey, sigBuf);
  return {
    valid,
    match_id: receipt.match_id || null,
    key_id: receipt.key_id || null,
    sha256: crypto.createHash("sha256").update(canonical).digest("hex"),
  };
}
