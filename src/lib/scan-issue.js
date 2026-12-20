// Scan every text surface of an issue and label where each finding lives.
import { scanText } from '../scanner.js';

const WEIGHT = { critical: 40, high: 25, medium: 10 };

/**
 * @param {{summary?: string, description?: string, comments?: string[]}} parts
 * Findings are redacted by the scanner; raw secrets never leave this module.
 */
export function scanIssueParts({ summary = '', description = '', comments = [] } = {}) {
  const sources = [
    ['summary', summary],
    ['description', description],
    ...comments.map((c, i) => [`comment ${i + 1}`, c]),
  ];
  const findings = [];
  const seen = new Set();
  for (const [source, text] of sources) {
    if (!text) continue;
    for (const f of scanText(text).findings) {
      if (seen.has(f.fingerprint)) continue;
      seen.add(f.fingerprint);
      findings.push({ ...f, source });
    }
  }
  const score = Math.min(100, findings.reduce((a, f) => a + WEIGHT[f.severity], 0));
  const verdict = findings.some((f) => f.severity === 'critical')
    ? 'ROTATE_NOW'
    : findings.length
      ? 'REVIEW'
      : 'CLEAN';
  return { verdict, score, findings };
}

/** Agent/human-readable one-block summary. Redacted values only. */
export function formatScanResult(issueKey, result) {
  const head = `${issueKey}: ${result.verdict} (risk score ${result.score}/100, ` +
    `${result.findings.length} finding${result.findings.length === 1 ? '' : 's'})`;
  if (!result.findings.length) {
    return `${head}\nNo leaked credentials detected in summary, description or comments.`;
  }
  const lines = result.findings.map(
    (f) => `- [${f.severity}] ${f.type} in ${f.source} line ${f.line}: ${f.redacted} (fingerprint ${f.fingerprint})`,
  );
  return [
    head,
    ...lines,
    'Next step: rotate/revoke each credential first, then edit the issue to remove it. ' +
      'Deleting the text alone does not un-leak a credential. ' +
      'Open the SecretGuard panel on the issue to create rotation subtasks.',
  ].join('\n');
}
