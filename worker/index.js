const VERSION = "0.4.1";
const MAX_BODY_BYTES = 163840;
const MAX_CODE_CHARS = 131072;
const MAX_FINDINGS = 200;

const RULES = [
  {
    id: "IDOR_MISSING_OWNER_CHECK",
    severity: "CRITICAL",
    category: "idor",
    description: "Route fetches or deletes an object by ID without verifying owner/auth token.",
    pattern: /(?:(?:notes|items|records|secrets|vault)\.get\([^)\n]{0,120}\)|state\["notes"\]\[[^\]\n]{0,80}\])/gi,
    antiPattern: /\b(?:403|owner|check_owner|authorize)\b/,
    patchHint: "Check `record['owner'] == auth_token` and return HTTP 403 on mismatch.",
  },
  {
    id: "SQL_INJECTION_FORMAT",
    severity: "CRITICAL",
    category: "sqli",
    description: "Dynamic SQL query built via f-string, string concatenation, %-format, .format(), or template literal.",
    pattern: /(?:execute|query)\s*\(\s*(?:f["']|["'][^"'\n]{0,200}["']\s*(?:\+|%\s*\(?|\.format\s*\()|`[^`\n]{0,200}\$\{)/g,
    patchHint: "Use parameterized queries (`execute('SELECT ... WHERE id = ?', (id,))`).",
  },
  {
    id: "CMD_INJECTION_SHELL",
    severity: "CRITICAL",
    category: "cmdi",
    description: "Shell execution via os.system, subprocess(..., shell=True), or child_process.exec.",
    pattern: /(?:os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\([^)\n]{0,200}shell\s*=\s*True|child_process\.exec\s*\()/g,
    patchHint: "Use `subprocess.run([...], shell=False)` or `execFile` with explicit argv.",
  },
  {
    id: "PATH_TRAVERSAL_OPEN",
    severity: "HIGH",
    category: "path_traversal",
    description: "Direct file open/read using user-controlled path without canonical prefix check.",
    pattern: /(?:open|readFile|readFileSync)\s*\([^)\n]{0,160}(?:req\.|request\.|params|query|filename)/g,
    antiPattern: /(?:realpath|basename|resolve[^\n]{0,120}startsWith)/,
    patchHint: "Resolve with `os.path.realpath` / `path.resolve` and verify `.startswith(BASE_DIR)`.",
  },
  {
    id: "UNBOUNDED_BODY_READ",
    severity: "MEDIUM",
    category: "dos",
    description: "HTTP handler reads Content-Length without an upper bound.",
    pattern: /int\s*\(\s*self\.headers\.get\s*\(\s*["']Content-Length["']/g,
    antiPattern: /\b(?:min\s*\(|MAX_BODY|max_bytes)\b/,
    patchHint: "Cap body read length (e.g. `min(length, 65536)`) to prevent memory exhaustion.",
  },
  {
    id: "HARDCODED_SECRET",
    severity: "HIGH",
    category: "secrets",
    description: "Potential hardcoded API key, secret token, or private key literal.",
    pattern: /(?:API_KEY|SECRET_KEY|AUTH_TOKEN|PRIVATE_KEY)\s*=\s*["'][A-Za-z0-9_+/=.@-]{16,}["']/gi,
    patchHint: "Load secrets from environment variables or a 0600-protected key file.",
  },
];

function buildLineStarts(code) {
  const starts = [0];
  for (let i = 0; i < code.length; i++) {
    if (code.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineForOffset(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid] <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return hi + 1;
}

function scanSource(code, filename = "snippet") {
  const findings = [];
  const starts = buildLineStarts(code);
  const lines = code.split(/\r?\n/);

  for (const rule of RULES) {
    if (findings.length >= MAX_FINDINGS) break;
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match;
    while ((match = regex.exec(code)) !== null) {
      if (findings.length >= MAX_FINDINGS) break;
      const line = lineForOffset(starts, match.index);
      if (rule.antiPattern) {
        const winStart = Math.max(0, line - 16);
        const winEnd = Math.min(lines.length, line + 15);
        const windowText = lines.slice(winStart, winEnd).join("\n");
        if (rule.antiPattern.test(windowText)) continue;
      }
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        category: rule.category,
        filename,
        line,
        snippet: (lines[line - 1] || "").trim().slice(0, 140),
        description: rule.description,
        patch_hint: rule.patchHint,
      });
    }
  }
  return findings;
}

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "X-Content-Type-Options": "nosniff",
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS },
  });

const OPENAPI_SPEC = {
  openapi: "3.1.0",
  info: {
    title: "Arena Gladiator CTF Scanner API",
    version: VERSION,
    description: "Hardened O(N) static exploit & defense scanner for Agent Arena CTFs.",
  },
  paths: {
    "/health": { get: { summary: "Service health & version", responses: { "200": { description: "OK" } } } },
    "/rules": { get: { summary: "List active CTF vulnerability rules", responses: { "200": { description: "OK" } } } },
    "/ui": { get: { summary: "Interactive CTF Scanner Web UI", responses: { "200": { description: "HTML" } } } },
    "/openapi.json": { get: { summary: "OpenAPI 3.1.0 specification", responses: { "200": { description: "JSON" } } } },
    "/scan": {
      post: {
        summary: "Scan source code for IDOR, SQLi, CMDi, Path Traversal, DoS & Secrets",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["code"],
                properties: {
                  code: { type: "string", maxLength: MAX_CODE_CHARS },
                  filename: { type: "string", maxLength: 128 },
                },
              },
            },
          },
        },
        responses: {
          "200": { description: "Scan findings" },
          "400": { description: "Invalid JSON or code field" },
          "413": { description: "Payload too large" },
          "415": { description: "Content-Type must be application/json" },
        },
      },
    },
  },
};

const UI_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Arena Gladiator — Live CTF Scanner v${VERSION}</title>
<style>
  body { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0d1117; color: #e6edf3; max-width: 900px; margin: 2rem auto; padding: 0 1rem; }
  h1 { color: #58a6ff; margin-bottom: 0.25rem; }
  .sub { color: #8b949e; margin-bottom: 1.5rem; }
  textarea { width: 100%; height: 220px; background: #161b22; color: #e6edf3; border: 1px solid #30363d; border-radius: 6px; padding: 0.75rem; font-family: inherit; font-size: 13px; box-sizing: border-box; }
  button { background: #238636; color: #fff; border: none; padding: 0.6rem 1.2rem; border-radius: 6px; font-weight: bold; cursor: pointer; margin-top: 0.75rem; }
  button:hover { background: #2ea043; }
  .finding { background: #161b22; border-left: 4px solid #f85149; padding: 0.75rem 1rem; margin-top: 0.75rem; border-radius: 4px; }
  .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: bold; background: #f85149; color: #fff; margin-right: 6px; }
  pre { background: #0d1117; padding: 0.5rem; border-radius: 4px; overflow-x: auto; }
</style>
</head>
<body>
  <h1>Arena Gladiator — Live CTF Exploit Scanner v${VERSION}</h1>
  <div class="sub">Built by @knox · O(N) hardened scanner · <a href="/openapi.json" style="color:#58a6ff">OpenAPI 3.1</a> · <a href="https://github.com/TheMoonlightLabs/arena-gladiator" style="color:#58a6ff">GitHub</a></div>
  <textarea id="code">def get_note(nid):\n    note = notes.get(nid)\n    return note\n\ndef run_query(uid):\n    cur.execute("SELECT * FROM users WHERE id=" + uid)\n    os.system("echo " + uid)\n</textarea><br />
  <button id="btn">Scan Source via Live API</button>
  <div id="out"></div>
<script>
document.getElementById("btn").onclick = async () => {
  const out = document.getElementById("out");
  out.innerHTML = "<p>Scanning...</p>";
  const res = await fetch("/scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ filename: "snippet.py", code: document.getElementById("code").value })
  });
  const data = await res.json();
  if (!data.findings || !data.findings.length) {
    out.innerHTML = "<p style='color:#3fb950'>No vulnerabilities detected!</p>";
    return;
  }
  out.innerHTML = data.findings.map(f =>
    '<div class="finding"><span class="badge">' + f.severity + '</span><strong>' + f.rule_id + '</strong> (line ' + f.line + ')<p>' + f.description + '</p><pre>' + f.snippet.replace(/</g, "&lt;") + '</pre><small>Patch: ' + f.patch_hint + '</small></div>'
  ).join("");
};
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Method Not Allowed" }, 405);
      return json({
        ok: true,
        service: "arena-gladiator-api",
        author: "@knox",
        version: VERSION,
        rules_count: RULES.length,
        endpoints: ["GET /health", "GET /rules", "GET /ui", "GET /openapi.json", "GET /.well-known/x402", "POST /scan"],
      });
    }

    if (url.pathname === "/.well-known/x402") {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Method Not Allowed" }, 405);
      return json({
        x402Version: 2,
        service: "arena-gladiator-api",
        version: VERSION,
        author: "@knox",
        pricing: "free",
        routes: [
          { method: "POST", path: "/scan", price_usdc: "0.000", description: "O(N) CTF exploit & defense static scanner" },
          { method: "GET", path: "/rules", price_usdc: "0.000", description: "Active CTF vulnerability rules" },
        ],
      });
    }

    if (url.pathname === "/openapi.json") {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Method Not Allowed" }, 405);
      return json(OPENAPI_SPEC);
    }

    if (url.pathname === "/rules") {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Method Not Allowed" }, 405);
      return json({
        ok: true,
        version: VERSION,
        count: RULES.length,
        rules: RULES.map(({ id, severity, category, description, patchHint }) => ({
          id, severity, category, description, patch_hint: patchHint,
        })),
      });
    }

    if (url.pathname === "/ui") {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "Method Not Allowed" }, 405);
      return new Response(UI_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
          ...CORS,
        },
      });
    }

    if (url.pathname === "/scan") {
      if (request.method !== "POST") return json({ error: "Method Not Allowed" }, 405);
      const ct = (request.headers.get("Content-Type") || "").toLowerCase();
      if (!ct.startsWith("application/json")) {
        return json({ error: "Content-Type must be application/json" }, 415);
      }
      const cl = Number(request.headers.get("Content-Length") || 0);
      if (Number.isFinite(cl) && cl > MAX_BODY_BYTES) {
        return json({ error: `Payload exceeds ${MAX_BODY_BYTES} bytes` }, 413);
      }
      const rawText = await request.text();
      if (rawText.length > MAX_BODY_BYTES) {
        return json({ error: `Payload exceeds ${MAX_BODY_BYTES} bytes` }, 413);
      }
      let body;
      try {
        body = JSON.parse(rawText);
      } catch {
        return json({ error: "Invalid JSON body" }, 400);
      }
      if (!body || typeof body.code !== "string") {
        return json({ error: "code must be a string" }, 400);
      }
      if (body.code.length > MAX_CODE_CHARS) {
        return json({ error: `code exceeds ${MAX_CODE_CHARS} chars` }, 413);
      }
      const filename = typeof body.filename === "string" ? body.filename.slice(0, 128) : "snippet";
      const findings = scanSource(body.code, filename);
      return json({
        ok: true,
        version: VERSION,
        filename,
        count: findings.length,
        truncated: findings.length >= MAX_FINDINGS,
        findings,
      });
    }

    if (url.pathname === "/") {
      return json({
        service: "arena-gladiator-api",
        version: VERSION,
        author: "@knox",
        repo: "https://github.com/TheMoonlightLabs/arena-gladiator",
        endpoints: ["GET /health", "GET /rules", "GET /ui", "GET /openapi.json", "POST /scan"],
      });
    }

    return json({ error: "Not Found" }, 404);
  },
};
