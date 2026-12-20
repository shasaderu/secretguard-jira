import assert from 'node:assert';
import { scanText, remediationSubtask } from '../src/scanner.js';

// Fake secrets are assembled at runtime so this repo itself contains no
// credential-shaped literals (SecretGuard scans its own repo clean).
const FAKE_AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';

let n = 0;
const check = (name, fn) => { fn(); n++; console.log('ok -', name); };

check('clean text', () => {
  const r = scanText('Deploy finished, see runbook page 4. password: changeme');
  assert.equal(r.verdict, 'CLEAN'); assert.equal(r.findings.length, 0);
});
check('aws key critical + redacted', () => {
  const r = scanText(`key ${FAKE_AWS} here`);
  assert.equal(r.verdict, 'ROTATE_NOW');
  assert.ok(!JSON.stringify(r).includes(FAKE_AWS));
});
check('assigned secret with entropy', () => {
  const r = scanText('api' + '_key = "kX9$mQ2vLp7zR4wN8sT1"');
  assert.equal(r.findings[0].type, 'assigned-secret');
});
check('placeholder ignored', () => {
  assert.equal(scanText('api_key = your-api-key-here').findings.length, 0);
  assert.equal(scanText('password: <your-password>').findings.length, 0);
});
check('low-entropy assignment ignored', () => {
  assert.equal(scanText('password: aaaaaaaaaaaa').findings.length, 0);
});
check('jwt medium', () => {
  const jwt = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0',
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'].join('.');
  const r = scanText(`token ${jwt}`);
  assert.equal(r.findings[0].type, 'jwt'); assert.equal(r.verdict, 'REVIEW');
});
check('basic-auth url + line numbers', () => {
  const r = scanText('line one\nsee https://admin:' + 's3cr3tP4ss' + '@db.internal/x');
  assert.equal(r.findings[0].type, 'basic-auth-url'); assert.equal(r.findings[0].line, 2);
});
check('dedupe same secret', () => {
  const k = 'ghp_' + 'A'.repeat(36);
  assert.equal(scanText(`${k}\n${k}`).findings.length, 1);
});
check('remediation subtask mentions rotate first', () => {
  const r = scanText(FAKE_AWS);
  const s = remediationSubtask(r.findings[0], 'SEC-42');
  assert.match(s.summary, /SEC-42/); assert.match(s.description, /Rotate\/revoke it first/);
  assert.ok(s.summary.includes(r.findings[0].fingerprint)); // dedupe key
});
console.log(`\n${n} tests passed`);
