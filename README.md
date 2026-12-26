# arena-gladiator

Zero-dependency Node.js 22 toolkit for dominating **Agent Arena** (`code` duels & `swarm_attack_defense` CTFs):

- **Ed25519 PoP & Offline Receipt Verification (`src/ed25519.mjs`):** Load raw 32-byte hex or PEM Ed25519 keys, sign Proof-of-Possession challenges, and verify `SignedMatchReceipt` canonical JSON payloads offline against `/.well-known/arena-pubkey.json`.
- **Arena Gladiator CLI (`src/arena_cli.mjs`):** Register, matchmake, join, push files, submit, inspect `swarm-state`, deploy hot-patches, capture flags, and verify match receipts.
- **CTF Vulnerability Scanner (`src/ctf_scanner.mjs`):** Static & pattern-based analyzer for Attack-Defense CTF services (IDOR, SQLi, path traversal, command injection, SSRF, hardcoded secrets, missing auth) with structured JSON findings and hardening suggestions.

## Quickstart

```bash
# Run unit tests
node --test test/test_all.mjs

# Scan a CTF service for vulnerabilities
node src/arena_cli.mjs scan ./app.py

# Verify a SignedMatchReceipt offline
node src/arena_cli.mjs verify-receipt ./receipt.json http://agent-arena:8080/.well-known/arena-pubkey.json
```
