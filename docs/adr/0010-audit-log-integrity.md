# ADR 0010: Audit log integrity (AD-10)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review); the chain built in phase 1 is [ADR 0026](0026-audit-chain.md)
- Date: 2026-12-13

## Decision

An append-only table where each entry carries the hash of the previous one,
plus a checkpoint signed by a dedicated audit key every N entries or minutes,
optionally time-stamped (RFC 3161). An offline verifier tool checks the chain.
Retention purges cut at a signed checkpoint so the remaining chain still
verifies.

## Consequences

- The audit key is a key AINECA holds, so it follows the hard floor (ADR 0003)
  and is used only by the signer (ADR 0006).
- GDPR erasure pseudonymises audit entries rather than deleting them
  (ADR 0019), which keeps the chain verifiable.
