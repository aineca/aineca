# ADR 0041: The signer counts only approvals that the audit chain holds

- Status: Proposed (decided by Max on 2026-12-17)
- Date: 2026-12-17
- Completes: [ADR 0026](0026-audit-chain.md),
  [ADR 0037](0037-registration-officers-and-subscribers.md)

## Context

The signer reads a request's approvals from the database before it signs. The
web tier writes those rows. A row written without an officer's decision would
therefore be counted, and leave no trace in the audit chain.

## Decision

- **An approval counts only with its audit entry.** Before signing, the
  signer finds, for each approval it counts, the `request.approve` entry of
  the same request by the same officer, in a part of the chain that verifies
  up to the last signed checkpoint. An approval without one is not counted,
  the request fails with a reason, and the refusal is recorded.
- **Approvals signed by the officer come in phase 2.** The officer's
  authenticator will sign the decision itself, so that the signer can check it
  without trusting the web tier or the database. The roadmap gets this item.

## Consequences

- This check is only as strong as the chain: it needs the database roles that
  keep the web tier from rewriting the audit tables, done in the same series
  of changes.
- An approval recorded by an older version without its entry no longer
  counts: such requests must be approved again.
