// Issue-panel resolver. The panel passes no issue key: it is taken from
// the Forge extension context, so the UI cannot point the write action at
// a different issue than the one being viewed.
import Resolver from '@forge/resolver';
import { scanIssue, createRemediationSubtasks } from './forge-jira.js';

const resolver = new Resolver();

function contextIssueKey(req) {
  const key = req?.context?.extension?.issue?.key;
  if (!key) throw new Error('No issue in context. Open SecretGuard from a Jira issue.');
  return key;
}

resolver.define('scanIssue', async (req) => {
  const { issueKey, verdict, score, findings, commentsScanned } =
    await scanIssue(contextIssueKey(req));
  return { issueKey, verdict, score, findings, commentsScanned };
});

resolver.define('createRemediationSubtasks', async (req) =>
  createRemediationSubtasks(contextIssueKey(req)),
);

export const handler = resolver.getDefinitions();
