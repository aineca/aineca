# ADR 0013: Linting and certificate quality (AD-13)

- Status: Proposed
- Date: 2026-12-13

## Decision

- Code: ruff (lint and format, docstring rules on), mypy strict on `src/`,
  bandit, pip-audit.
- Certificates: zlint and pkilint run on every test certificate issued in CI,
  with pkilint's ETSI checks for eIDAS profiles.

## Consequences

- Phase 0 CI runs the code checks on every push, and pre-commit runs the same
  checks locally. A failing lint, type, test, audit or translation check turns
  the pipeline red.
- Certificate linting joins CI in phase 1 with the first issued certificate.
