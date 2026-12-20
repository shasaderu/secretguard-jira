import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Button, Heading, Lozenge, SectionMessage, Stack, Text,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const VERDICT = {
  ROTATE_NOW: { label: 'ROTATE NOW', appearance: 'removed' },
  REVIEW: { label: 'REVIEW', appearance: 'inprogress' },
  CLEAN: { label: 'CLEAN', appearance: 'success' },
};

const App = () => {
  const [scan, setScan] = useState(null);
  const [busy, setBusy] = useState('scan');
  const [created, setCreated] = useState(null);
  const [error, setError] = useState(null);

  const runScan = async () => {
    setBusy('scan');
    setError(null);
    try {
      setScan(await invoke('scanIssue'));
    } catch (e) {
      setError(e.message ?? 'Scan failed.');
    } finally {
      setBusy(null);
    }
  };

  useEffect(() => { runScan(); }, []);

  const createSubtasks = async () => {
    setBusy('create');
    setError(null);
    try {
      setCreated(await invoke('createRemediationSubtasks'));
    } catch (e) {
      setError(e.message ?? 'Could not create subtasks.');
    } finally {
      setBusy(null);
    }
  };

  const verdict = scan ? VERDICT[scan.verdict] : null;

  return (
    <Stack space="space.150">
      <Heading as="h3">SecretGuard</Heading>
      <Text>
        Scans this issue (summary, description, comments) for leaked
        credentials. Findings are redacted — the raw secret is never shown,
        logged or sent anywhere.
      </Text>

      {busy === 'scan' && <Text>Scanning…</Text>}
      {error && (
        <SectionMessage appearance="error" title="Something went wrong">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {scan && (
        <Stack space="space.100">
          <Text>
            <Lozenge appearance={verdict.appearance}>{verdict.label}</Lozenge>
            {`  Risk score ${scan.score}/100 · ${scan.findings.length} finding(s) · ${scan.commentsScanned} comment(s) scanned`}
          </Text>
          {scan.findings.map((f) => (
            <Text key={f.fingerprint}>
              {`[${f.severity}] ${f.type} — ${f.source} line ${f.line} — ${f.redacted} (fp ${f.fingerprint})`}
            </Text>
          ))}
          {scan.verdict === 'CLEAN' ? (
            <Text>No leaked credentials detected. 🎉</Text>
          ) : (
            <Text>
              Rotate/revoke first, then edit the issue to remove the secret.
              Deleting the text alone does not un-leak a credential.
            </Text>
          )}
        </Stack>
      )}

      {created && (
        <SectionMessage appearance="success" title="Remediation subtasks">
          <Text>
            {created.created.length
              ? `Created: ${created.created.map((c) => c.key).join(', ')}.`
              : 'No new subtasks created.'}
            {created.skipped.length
              ? ` ${created.skipped.length} already existed (deduped by fingerprint).`
              : ''}
            {created.errors.length
              ? ` ${created.errors.length} failed — check your create-issue permission.`
              : ''}
          </Text>
        </SectionMessage>
      )}

      <Stack space="space.100">
        <Button onClick={runScan} isDisabled={busy !== null}>
          {busy === 'scan' ? 'Scanning…' : 'Re-scan issue'}
        </Button>
        {scan && scan.findings.length > 0 && (
          <Button
            appearance="primary"
            onClick={createSubtasks}
            isDisabled={busy !== null}
          >
            {busy === 'create' ? 'Creating…' : 'Create rotation subtasks'}
          </Button>
        )}
      </Stack>
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
