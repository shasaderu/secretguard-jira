// Thin Forge/Jira layer. All calls run asUser(): SecretGuard can only see
// and modify issues the invoking user already has access to. No external
// network calls; raw secrets are never logged or returned.
import api, { route } from '@forge/api';
import { adfToText } from './lib/adf.js';
import { scanIssueParts } from './lib/scan-issue.js';
import { planRemediation, pickSubtaskType, pickTaskType, buildCreatePayload } from './lib/remediation.js';

const ISSUE_KEY_RE = /^[A-Za-z][A-Za-z0-9_]*-\d+$/;
const MAX_COMMENTS = 500;

export function normalizeIssueKey(raw) {
  const key = String(raw ?? '').trim().toUpperCase();
  if (!ISSUE_KEY_RE.test(key)) throw new Error(`Invalid issue key: ${raw ?? '(empty)'}`);
  return key;
}

async function jiraJson(response, what) {
  if (!response.ok) {
    const body = (await response.text().catch(() => '')).slice(0, 300);
    throw new Error(`${what} failed (HTTP ${response.status})${body ? `: ${body}` : ''}`);
  }
  return response.json();
}

export async function fetchIssue(issueKey) {
  const res = await api.asUser().requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,project,issuetype,subtasks`,
  );
  return jiraJson(res, `Fetch ${issueKey}`);
}

async function fetchCommentTexts(issueKey) {
  const texts = [];
  let startAt = 0;
  while (texts.length < MAX_COMMENTS) {
    const res = await api.asUser().requestJira(
      route`/rest/api/3/issue/${issueKey}/comment?startAt=${startAt}&maxResults=100&orderBy=created`,
    );
    const page = await jiraJson(res, `Fetch comments for ${issueKey}`);
    const comments = page.comments ?? [];
    for (const c of comments) texts.push(adfToText(c.body));
    startAt += comments.length;
    if (!comments.length || startAt >= (page.total ?? texts.length)) break;
  }
  return texts;
}

/** Scan summary + description + comments of an issue. Read-only. */
export async function scanIssue(issueKey) {
  const key = normalizeIssueKey(issueKey);
  const [issue, comments] = await Promise.all([fetchIssue(key), fetchCommentTexts(key)]);
  const result = scanIssueParts({
    summary: issue.fields?.summary ?? '',
    description: adfToText(issue.fields?.description),
    comments,
  });
  return { issueKey: key, issue, commentsScanned: comments.length, ...result };
}

async function fetchIssueTypes(projectKey) {
  const res = await api.asUser().requestJira(
    route`/rest/api/3/issue/createmeta/${projectKey}/issuetypes`,
  );
  if (!res.ok) return [];
  const data = await res.json().catch(() => ({}));
  return data.values ?? data.issueTypes ?? [];
}

/**
 * Create one rotation subtask per finding. Re-scans server-side (client
 * findings are never trusted) and dedupes against existing subtasks.
 * Only reachable from the issue panel button — a human click, never MCP.
 */
export async function createRemediationSubtasks(issueKey) {
  const { issue, findings, verdict } = await scanIssue(issueKey);
  const key = normalizeIssueKey(issueKey);
  if (!findings.length) return { issueKey: key, verdict, created: [], skipped: [], errors: [] };

  const projectKey = issue.fields?.project?.key ?? key.split('-')[0];
  const existingSummaries = (issue.fields?.subtasks ?? []).map((s) => s.fields?.summary ?? '');
  const { toCreate, skipped } = planRemediation(findings, existingSummaries, key);

  const issueTypes = await fetchIssueTypes(projectKey);
  const parentIsSubtask = Boolean(issue.fields?.issuetype?.subtask);
  // A subtask cannot have subtasks: file a regular Task in the project instead.
  const issueType = parentIsSubtask
    ? (pickTaskType(issueTypes) ?? { name: 'Task' })
    : (pickSubtaskType(issueTypes) ?? { name: 'Subtask' });

  const created = [];
  const errors = [];
  for (const item of toCreate) {
    const payload = buildCreatePayload({
      projectKey,
      parentKey: parentIsSubtask ? null : key,
      issueType,
      summary: item.summary,
      description: item.description,
    });
    const res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      created.push({ key: data.key ?? null, type: item.finding.type, fingerprint: item.finding.fingerprint });
    } else if (!parentIsSubtask && !issueType.id && issueType.name === 'Subtask') {
      // Some projects name it "Sub-task"; retry once with that spelling.
      const retry = buildCreatePayload({
        projectKey, parentKey: key, issueType: { name: 'Sub-task' },
        summary: item.summary, description: item.description,
      });
      const res2 = await api.asUser().requestJira(route`/rest/api/3/issue`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(retry),
      });
      if (res2.ok) {
        const data = await res2.json().catch(() => ({}));
        created.push({ key: data.key ?? null, type: item.finding.type, fingerprint: item.finding.fingerprint });
      } else {
        errors.push({ type: item.finding.type, status: res2.status });
      }
    } else {
      errors.push({ type: item.finding.type, status: res.status });
    }
  }
  return { issueKey: key, verdict, created, skipped, errors };
}
