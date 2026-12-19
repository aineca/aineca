# ADR 0013: Linting and certificate quality (AD-13)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review)
- Date: 2026-12-13

## Decision

- Code: ruff (lint and format, docstring rules on), mypy strict on `src/`,
  bandit, pip-audit, semgrep (registry rules python, flask and owasp-top-ten)
  and gitleaks on the whole history.
- Certificates: zlint and pkilint run on every test certificate issued in CI,
  with pkilint's ETSI checks for eIDAS profiles once those profiles arrive.

## Consequences

- Phase 0 CI runs the code checks on every push, and pre-commit runs the same
  checks locally. A failing lint, type, test, audit or translation check turns
  the pipeline red.
- Certificate linting joins CI in phase 1, with the certificate profiles
  (ADR 0029). Roots and subordinate CAs of every key type, and a certificate
  from each profile template with EC, RSA and ML-DSA keys, are signed by the
  signer's code and must pass both linters without a warning.
- zlint runs its RFC and community checks, pkilint its PKIX checks. The rules
  that browsers set for public CAs (CA/Browser Forum) do not apply to a
  private PKI and are left out.
- pkilint is a development dependency, pinned like the others. zlint is a Go
  program without a package: CI downloads a release pinned by its SHA-256, and
  the tests read its path from `TEST_ZLINT`.
- The security scanners block the merge. Their exceptions are written one by
  one where the finding is, with the reason; none is turned off globally.
- semgrep is a development tool only. It pins older versions of tools that
  the development requirements need, so it has its own lock file
  (`requirements/semgrep.txt`) and its own environment in CI. gitleaks is a Go
  program, downloaded like zlint and pinned by its SHA-256.
- semgrep's rule sets come from its registry at each run, unpinned: a rule can
  change or disappear between two runs, so a run cannot be replayed exactly.
  Their licence does not allow keeping a copy here. Tests and the vendored
  htmx are left out of semgrep (`.semgrepignore`, with the reasons).
