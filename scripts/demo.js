// Local demo without a Jira site: `npm run demo`
// Scans a fake issue whose description + comment contain (fake) leaked keys.
import { scanIssueParts, formatScanResult } from '../src/lib/scan-issue.js';
import { planRemediation } from '../src/lib/remediation.js';

const issue = {
  summary: 'Prod deploy failing since 02:00',
  description: [
    'Tried redeploying with the CI key, still 403:',
    'aws key: ' + 'AKIA' + 'IOSFODNN7EXAMPLE',
    'Runbook says password: changeme after first login.',
  ].join('\n'),
  comments: [
    'Also the bot token for the repo: ' + 'ghp_' + 'C'.repeat(36),
    'api_key = your-api-key-here (placeholder, should not flag)',
  ],
};

const result = scanIssueParts(issue);
console.log(formatScanResult('SEC-42', result));
console.log('\nRemediation subtasks the panel would create:');
for (const item of planRemediation(result.findings, [], 'SEC-42').toCreate) {
  console.log(`- ${item.summary}`);
}
