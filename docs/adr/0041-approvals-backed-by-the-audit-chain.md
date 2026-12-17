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
  signer finds, for each approval it counts, the `request.approve` entry with
  outcome `done` for the same request and the same round of decisions, whose
  details name the officer's account by its id. The chain must verify from the
  last signed checkpoint to that entry: entries written since the checkpoint
  count once the signer has checked their links. An approval without such an
  entry is not counted, the request fails with a reason, and the refusal is
  recorded.
- The `request.approve` entry therefore carries the round of decisions and the
  officer's account id.
- **Approvals signed by the officer come in phase 2.** The officer's
  authenticator will sign the decision itself, so that the signer can check it
  without trusting the web tier or the database. The roadmap gets this item.

## Consequences

- This check is only as strong as the chain: it needs the database roles that
  keep the web tier from rewriting the audit tables, done in the same series
  of changes.
- An approval recorded by an older version without its entry no longer
  counts: such requests must be approved again.
