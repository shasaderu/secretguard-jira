# SecretGuard for Jira 🔐

**Find leaked credentials hiding in Jira issues — and turn them into rotation work, before someone else finds them first.**

Built for **Codegeist 2026** (Atlassian Forge). Targets the *Best app with Atlassian MCP* bonus: SecretGuard exposes a read-only `rovo:mcp` tool so Rovo agents and third-party MCP clients can ask *"does SEC-42 contain a leaked secret?"* — while the write path (creating rotation subtasks) stays behind a human click in the issue panel. **Agents detect, humans remediate.**

## The problem

Secrets leak into Jira constantly: a cloud key pasted into a debugging comment, a bot token in a description, a database URL with the password inline. Code scanners never see them — they only scan repos. The ticket then sits there, readable by everyone with project access, indexed by search, sometimes for years. And the usual fix ("just delete the comment") doesn't help: **deleting the text does not un-leak a credential. Rotation does.**

SecretGuard closes that loop inside Jira:

1. **Scan** — deterministic pattern + entropy scanner over the issue summary, description and all comments (11 patterns: private keys, AWS, GitHub ×2, Stripe, Slack, Google, JWT, Bearer tokens, basic-auth URLs, assigned secrets with an entropy gate so placeholder passwords stay quiet).
2. **Verdict** — `ROTATE_NOW` / `REVIEW` / `CLEAN` with a 0–100 risk score. Findings are **redacted + fingerprinted**; the raw secret is never shown, logged, stored or sent anywhere.
3. **Remediate** — one click in the issue panel creates a rotation subtask per finding ("Rotate/revoke it first, then edit the issue…"), deduped by fingerprint so re-clicking never duplicates.
4. **Ask an agent** — the same scan is a read-only MCP tool (`scan-issue-for-secrets`, `actionVerb: GET`) for Rovo Studio agents and external MCP clients.

## Security model

- **Runs on Atlassian**: no external network calls, no LLM, no paid APIs, no storage of findings.
- **Least privilege**: scopes are only `read:jira-work` + `write:jira-work`. Every API call runs `api.asUser()`, so the app can never see or modify an issue the invoking user couldn't.
- **Read-only MCP**: the agent-facing tool cannot modify anything. Subtask creation re-scans server-side (client-supplied findings are never trusted) and only happens from the panel, on the issue being viewed (key taken from Forge context, not the request).
- **Redaction by construction**: scanner output contains type, severity, location, a redacted preview (`AKIA••••LE`) and an FNV-1a fingerprint — never the secret itself. This repo even scans itself clean: fake secrets in tests/demo are assembled at runtime.

## Try it locally (no Jira needed)

```bash
npm test     # 17 tests: scanner core + ADF / scan / remediation logic
npm run demo # scans a fake issue, prints verdict + subtasks it would create
```

## Install on a Jira site

Prerequisites: Node ≥ 22, Forge CLI ≥ 13.3.0 (`npm install -g @forge/cli@latest`), a free Atlassian Cloud developer site (https://go.atlassian.com/cloud-dev) with Jira, and Rovo activated if you want the MCP tool in Rovo Studio.

```bash
npm install
forge login          # your Atlassian account
forge register       # assigns the real app.id into manifest.yml
forge deploy         # builds + deploys (development environment)
forge install        # select Jira, confirm scopes, enter your site URL
```

Then open any issue: the **SecretGuard** panel appears on the right. For the MCP tool, in Jira open **Ask Rovo → Create agent → Tools → Add tools → Connected apps → SecretGuard → "Scan issue for secrets"**, publish the agent, and ask it to scan an issue key. (After any scope change, re-run `forge deploy` + `forge install`.)

## Demo script (< 5 min video)

Seed first: create an issue *"Prod deploy failing since 02:00"* and paste a **fake** leaked key into the description — join `AKIA` + `IOSFODNN7EXAMPLE` with no space (AWS's documented example key). Add a comment with a fake GitHub token: `ghp_` + 36 characters. Also add a placeholder password assignment (the word changeme as its value) somewhere to show placeholders don't false-positive.

1. **(0:00) Hook** — "This ticket has been sitting in Jira for a week. So has this AWS key." Show the seeded issue.
2. **(0:30) Panel scan** — open SecretGuard panel → `ROTATE NOW`, score 80/100, two redacted findings with exact locations. Point out `changeme` was ignored and no raw secret is displayed.
3. **(1:30) Remediate** — click *Create rotation subtasks* → two subtasks appear under the issue. Click again → "already existed (deduped by fingerprint)".
4. **(2:30) MCP tool** — switch to Rovo, ask the agent *"Scan SEC-42 for leaked secrets"* → same verdict, redacted, read-only. Emphasise: the agent can detect but cannot modify; remediation needs a human click.
5. **(3:45) Clean issue + close** — scan a normal issue → `CLEAN`. Recap: Runs on Atlassian, asUser-only, no external calls, rotate-first guidance built in.

## Architecture

```
manifest.yml            jira:issuePanel + rovo:mcp tool + action, scopes, app.rovo metadata
src/scanner.js          framework-free deterministic scanner (11 patterns, entropy gate)
src/lib/adf.js          Atlassian Document Format <-> plain text
src/lib/scan-issue.js   scan summary+description+comments, label sources, format for agents
src/lib/remediation.js  dedupe-by-fingerprint planning, subtask payload building (pure)
src/forge-jira.js       thin @forge/api layer (asUser only): fetch, scan, create subtasks
src/index.js            issue-panel resolver (issue key from Forge context)
src/mcp.js              rovo:mcp tool handler (read-only)
src/frontend/index.jsx  UI Kit issue panel
test/                   17 tests, zero test dependencies (node:assert)
scripts/demo.js         offline demo against a fake issue
```

The scanner core has no Forge dependency, so it is unit-tested directly and could be reused for Confluence pages or bulk project scans later.

## Limitations (honest)

- Pattern-based: catches well-known credential shapes + high-entropy assignments; it will miss novel formats and cannot tell a revoked key from a live one (hence *rotate first*).
- Scans one issue at a time (summary, description, comments). Attachments and issue history/changelog are not scanned — another reason rotation beats deletion.
- Subtask creation needs the user's create-issue permission in that project; if the scanned issue is itself a subtask, a regular Task is created instead.

## License

MIT
