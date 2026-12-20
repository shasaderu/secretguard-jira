// Rovo MCP tool handler (actionVerb: GET, read-only).
// Exposed via the rovo:mcp module in manifest.yml so Rovo Studio agents and
// third-party MCP clients can ask "does SEC-42 contain a leaked secret?"
// The write path (rotation subtasks) deliberately stays behind a human
// click in the issue panel; agents can detect, humans remediate.
import { scanIssue } from './forge-jira.js';
import { formatScanResult } from './lib/scan-issue.js';

export async function scanIssueForSecrets(payload) {
  const issueKey = payload?.issueKey ?? payload?.context?.extension?.issue?.key;
  if (!issueKey) {
    return 'SecretGuard: no issue key provided. Pass an issueKey such as SEC-42.';
  }
  try {
    const result = await scanIssue(issueKey);
    return formatScanResult(result.issueKey, result);
  } catch (err) {
    return `SecretGuard could not scan ${issueKey}: ${err.message}`;
  }
}
