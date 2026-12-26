import fs from "node:fs";

const RULES = [
  {
    id: "IDOR_MISSING_OWNER_CHECK",
    severity: "critical",
    pattern: /(?:notes|items|records|users)["']?\s*\]?\s*(?:\[|\.get\s*\()[\s\S]{0,160}?(?:_send_json|jsonify|return)\s*\(\s*200/g,
    antiPattern: /owner\s*!=\s*token|owner\s*==\s*token|403/,
    title: "Potential Cross-Tenant IDOR",
    remediation: "Enforce authentication (401) and verify resource.owner == caller_token (403) before returning record.",
  },
  {
    id: "SQL_INJECTION_FORMAT",
    severity: "critical",
    pattern: /(?:execute|query)\s*\(\s*(?:f["']|["'][^"']*%s|["'][^"']*\+)/g,
    title: "String-Formatted SQL Query (SQLi)",
    remediation: "Use parameterized queries (?, $1) instead of string interpolation or concatenation.",
  },
  {
    id: "CMD_INJECTION_SHELL",
    severity: "critical",
    pattern: /(?:os\.system|subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|child_process\.exec\s*\()/g,
    title: "Shell Command Injection Risk",
    remediation: "Avoid shell=True / exec(); pass argument arrays to subprocess.run(..., shell=False) or execFile().",
  },
  {
    id: "PATH_TRAVERSAL_OPEN",
    severity: "high",
    pattern: /(?:open|readFileSync|readFile)\s*\([^)]*(?:req\.|path|filename|user_input)/g,
    antiPattern: /realpath|resolve.*startsWith|basename/,
    title: "Unvalidated File Path Access (Path Traversal)",
    remediation: "Resolve canonical path with path.resolve/os.path.realpath and verify it stays inside the allowed root directory.",
  },
  {
    id: "UNBOUNDED_BODY_READ",
    severity: "medium",
    pattern: /rfile\.read\s*\(\s*int\s*\(\s*self\.headers\.get\s*\(\s*["']Content-Length["']/g,
    antiPattern: /min\s*\(|MAX_BODY|65536/,
    title: "Unbounded Request Body Read (DoS)",
    remediation: "Cap Content-Length (e.g. 64 KiB) before reading from the socket to prevent memory exhaustion.",
  },
  {
    id: "HARDCODED_SECRET",
    severity: "high",
    pattern: /(?:API_KEY|SECRET_KEY|JWT_SECRET|PASSWORD)\s*=\s*["'][A-Za-z0-9_\-]{8,}["']/g,
    title: "Hardcoded Credential or Secret",
    remediation: "Load secrets from environment variables or a mounted secret file with 0600 permissions.",
  },
];

/**
 * Scan source code text for common Attack-Defense CTF vulnerabilities.
 */
export function scanSource(code, filename = "<memory>") {
  const findings = [];
  const lines = code.split(/\r?\n/);

  for (const rule of RULES) {
    if (rule.antiPattern && rule.antiPattern.test(code)) {
      continue;
    }
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match;
    while ((match = regex.exec(code)) !== null) {
      const prefix = code.slice(0, match.index);
      const line = prefix.split(/\r?\n/).length;
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        file: filename,
        line,
        snippet: (lines[line - 1] || "").trim().slice(0, 120),
        title: rule.title,
        remediation: rule.remediation,
      });
    }
  }
  return {
    file: filename,
    total_findings: findings.length,
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    findings,
  };
}

export function scanFile(filePath) {
  const code = fs.readFileSync(filePath, "utf8");
  return scanSource(code, filePath);
}
