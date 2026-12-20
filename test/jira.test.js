import assert from 'node:assert';
import { adfToText, textToAdf } from '../src/lib/adf.js';
import { scanIssueParts, formatScanResult } from '../src/lib/scan-issue.js';
import { planRemediation, pickSubtaskType, pickTaskType, buildCreatePayload } from '../src/lib/remediation.js';

const FAKE_AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';
const FAKE_GH = 'ghp_' + 'B'.repeat(36);

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok -', name); };

const doc = (text) => ({
  type: 'doc', version: 1,
  content: [{ type: 'paragraph', content: [{ type: 'text', text }] }],
});

check('adfToText extracts nested text with line breaks', () => {
  const adf = {
    type: 'doc', version: 1,
    content: [
      { type: 'paragraph', content: [{ type: 'text', text: 'first' }] },
      { type: 'codeBlock', content: [{ type: 'text', text: 'second' }] },
    ],
  };
  assert.equal(adfToText(adf), 'first\nsecond\n');
  assert.equal(adfToText(null), '');
});

check('textToAdf round-trips through adfToText', () => {
  assert.equal(adfToText(textToAdf('hello world')).trim(), 'hello world');
});

check('scanIssueParts labels sources and dedupes across surfaces', () => {
  const r = scanIssueParts({
    summary: 'Deploy broke',
    description: `debug key ${FAKE_AWS}`,
    comments: ['same key again ' + FAKE_AWS, `and a token ${FAKE_GH}`],
  });
  assert.equal(r.verdict, 'ROTATE_NOW');
  assert.equal(r.findings.length, 2); // AWS deduped, GitHub token separate
  assert.equal(r.findings[0].source, 'description');
  assert.equal(r.findings[1].source, 'comment 2');
  assert.ok(!JSON.stringify(r).includes(FAKE_AWS));
  assert.ok(!JSON.stringify(r).includes(FAKE_GH));
});

check('scanIssueParts clean issue', () => {
  const r = scanIssueParts({ summary: 'x', description: 'all good', comments: [] });
  assert.equal(r.verdict, 'CLEAN'); assert.equal(r.score, 0);
});

check('formatScanResult is agent-readable and redacted', () => {
  const r = scanIssueParts({ description: FAKE_AWS });
  const out = formatScanResult('SEC-42', r);
  assert.match(out, /SEC-42: ROTATE_NOW/);
  assert.match(out, /rotate\/revoke/i);
  assert.ok(!out.includes(FAKE_AWS));
});

check('planRemediation dedupes by fingerprint in existing subtasks', () => {
  const { findings } = scanIssueParts({ description: `${FAKE_AWS} ${FAKE_GH}` });
  const existing = [`[SecretGuard] Rotate leaked aws-access-key found in SEC-42 (fp ${findings[0].fingerprint})`];
  const plan = planRemediation(findings, existing, 'SEC-42');
  assert.equal(plan.toCreate.length, 1);
  assert.equal(plan.skipped.length, 1);
  assert.match(plan.toCreate[0].summary, /github-token/);
});

check('pickSubtaskType / pickTaskType', () => {
  const types = [
    { id: '10001', name: 'Task', subtask: false },
    { id: '10002', name: 'Subtask', subtask: true },
    { id: '10003', name: 'Bug', subtask: false },
  ];
  assert.equal(pickSubtaskType(types).id, '10002');
  assert.equal(pickTaskType(types).id, '10001');
  assert.equal(pickSubtaskType([]), null);
});

check('buildCreatePayload builds a subtask create body with ADF', () => {
  const p = buildCreatePayload({
    projectKey: 'SEC', parentKey: 'SEC-42',
    issueType: { id: '10002' }, summary: 'Rotate it', description: 'Do it now.',
  });
  assert.equal(p.fields.project.key, 'SEC');
  assert.equal(p.fields.parent.key, 'SEC-42');
  assert.equal(p.fields.issuetype.id, '10002');
  assert.equal(p.fields.description.type, 'doc');
});

console.log(`\n${n} tests passed`);
