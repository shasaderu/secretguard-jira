// Pure remediation planning: what subtasks to create, deduped by fingerprint.
import { remediationSubtask } from '../scanner.js';
import { textToAdf } from './adf.js';

/**
 * Skip findings that already have a SecretGuard subtask (matched by the
 * fingerprint embedded in the subtask summary), so re-clicking the panel
 * button never creates duplicates.
 */
export function planRemediation(findings, existingSubtaskSummaries, issueKey) {
  const existing = (existingSubtaskSummaries ?? []).join('\n');
  const toCreate = [];
  const skipped = [];
  for (const finding of findings) {
    if (existing.includes(finding.fingerprint)) {
      skipped.push(finding.fingerprint);
    } else {
      toCreate.push({ finding, ...remediationSubtask(finding, issueKey) });
    }
  }
  return { toCreate, skipped };
}

/** Pick a sub-task issue type from a createmeta issuetypes list. */
export function pickSubtaskType(issueTypes) {
  const types = issueTypes ?? [];
  return (
    types.find((t) => t.subtask && /sub-?task/i.test(t.name ?? '')) ??
    types.find((t) => t.subtask) ??
    null
  );
}

/** Pick a regular (non-subtask) type, preferring Task. Used when the
 *  scanned issue is itself a subtask and cannot have subtasks. */
export function pickTaskType(issueTypes) {
  const types = (issueTypes ?? []).filter((t) => !t.subtask);
  return types.find((t) => /^task$/i.test(t.name ?? '')) ?? types[0] ?? null;
}

export function buildCreatePayload({ projectKey, parentKey, issueType, summary, description }) {
  const fields = {
    project: { key: projectKey },
    summary,
    description: textToAdf(description),
    labels: ['secretguard', 'security'],
  };
  if (parentKey) fields.parent = { key: parentKey };
  if (issueType?.id) fields.issuetype = { id: String(issueType.id) };
  else if (issueType?.name) fields.issuetype = { name: issueType.name };
  return { fields };
}
