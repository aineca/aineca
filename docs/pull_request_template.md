<!-- Forgejo fills in new pull requests with this text. Keep the sections. -->

## What and why

<!-- What changes, for whom, and why. A fix for an audit finding names its id
only: never how to exploit it. -->

## Security

Answer each point with OK, N/A or why not (see "Security checklist" in CLAUDE.md).

| Point | Answer |
| --- | --- |
| Authorisation checked on the server, on every route touched | |
| SQL parameterised only | |
| No outside input in a shell command | |
| CSRF on every form; GET and HEAD change nothing; exempt routes take no cookie | |
| Templates escape; `Markup` and `safe` only on cleaned text | |
| No secret or key in a log or an error message | |
| Secrets compared in constant time | |
| Audit in the same transaction, committed before a job is queued | |
| No new dependency without its reason (ADR, pyproject, lock files) | |
| Every outside input through the central validation, with its tests | |
| Scanner exceptions: on the line, with their reason | |

Attack surfaces touched: <!-- routes, API, forms, files read, commands,
jobs, signer, database roles, packaging; or "none" -->

## Deviations

<!-- Any gap with the roadmap or an ADR, and why; or "None". -->

## Independent review

<!-- Findings of the review by a session that did not write the change, and
what was done about each. -->

## Checks

- [ ] Version bumped (`python scripts/version.py bump`)
- [ ] Tests: a test that fails before the fix, for each finding fixed
- [ ] User help (en, fr), French texts, `docs/openapi.json` updated if needed
