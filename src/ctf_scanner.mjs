export const MAX_FINDINGS = 200;

export const RULES = [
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

export function scanSource(code, filename = "snippet", maxFindings = MAX_FINDINGS) {
  const findings = [];
  const starts = buildLineStarts(code);
  const lines = code.split(/\r?\n/);

  for (const rule of RULES) {
    if (findings.length >= maxFindings) break;
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match;
    while ((match = regex.exec(code)) !== null) {
      if (findings.length >= maxFindings) break;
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
  return {
    filename,
    total_findings: findings.length,
    count: findings.length,
    truncated: findings.length >= maxFindings,
    findings,
  };
}
