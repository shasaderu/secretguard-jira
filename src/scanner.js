// SecretGuard core — framework-free secret scanner for Jira issue text.
// Deterministic, no network, no LLM. Findings never contain the raw secret.

const PATTERNS = [
  { type: 'private-key', severity: 'critical', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { type: 'aws-access-key', severity: 'critical', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { type: 'github-token', severity: 'critical', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g },
  { type: 'github-fine-grained', severity: 'critical', re: /\bgithub_pat_[A-Za-z0-9_]{50,}\b/g },
  { type: 'stripe-secret', severity: 'critical', re: /\b[rs]k_live_[A-Za-z0-9]{16,}\b/g },
  { type: 'slack-token', severity: 'high', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: 'google-api-key', severity: 'high', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: 'jwt', severity: 'medium', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { type: 'bearer-token', severity: 'high', re: /\bBearer\s+([A-Za-z0-9._~+/=-]{20,})/g, group: 1 },
  { type: 'basic-auth-url', severity: 'high', re: /\bhttps?:\/\/[^/\s:@]+:([^/\s:@]{4,})@/g, group: 1 },
  { type: 'assigned-secret', severity: 'high',
    re: /\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?([^\s"']{8,})/gi, group: 1 },
];

const PLACEHOLDER = /^(?:x+|\*+|<[^>]*>|\$\{[^}]*\}|your[-_].*|example.*|changeme|placeholder|redacted|test[-_]?key|dummy.*)$/i;

function fingerprint(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(16).padStart(8, '0');
}

function redact(s) {
  return s.length <= 8 ? '••••' : `${s.slice(0, 4)}••••${s.slice(-2)}`;
}

function entropy(s) {
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  return -Object.values(freq).reduce((a, n) => { const p = n / s.length; return a + p * Math.log2(p); }, 0);
}

const SEVERITY_WEIGHT = { critical: 40, high: 25, medium: 10 };

export function scanText(text) {
  const findings = [];
  const seen = new Set();
  const lines = String(text ?? '').split('\n');
  lines.forEach((line, i) => {
    for (const p of PATTERNS) {
      p.re.lastIndex = 0;
      let m;
      while ((m = p.re.exec(line)) !== null) {
        const secret = p.group ? m[p.group] : m[0];
        if (!secret || PLACEHOLDER.test(secret)) continue;
        // Generic assignments need some randomness, else "password: hunter2hunter" noise wins.
        if (p.type === 'assigned-secret' && entropy(secret) < 2.8) continue;
        const fp = fingerprint(secret);
        if (seen.has(fp)) continue;
        seen.add(fp);
        findings.push({ type: p.type, severity: p.severity, line: i + 1, redacted: redact(secret), fingerprint: fp });
      }
    }
  });
  const score = Math.min(100, findings.reduce((a, f) => a + SEVERITY_WEIGHT[f.severity], 0));
  const verdict = findings.some(f => f.severity === 'critical') ? 'ROTATE_NOW'
    : findings.length ? 'REVIEW' : 'CLEAN';
  return { verdict, score, findings };
}

export function remediationSubtask(finding, issueKey) {
  return {
    summary: `[SecretGuard] Rotate leaked ${finding.type} found in ${issueKey} (fp ${finding.fingerprint})`,
    description: `A ${finding.severity} secret (${finding.redacted}, fingerprint ${finding.fingerprint}) ` +
      `was detected on line ${finding.line}. Rotate/revoke it first, then edit the issue to remove it. ` +
      `Deleting the text alone does not un-leak a credential.`,
  };
}
