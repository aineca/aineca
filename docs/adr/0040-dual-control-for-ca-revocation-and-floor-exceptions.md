# ADR 0040: Two CA administrators to revoke a CA or to open a floor exception

- Status: Proposed (decided by Max on 2026-12-17)
- Date: 2026-12-17
- Amends: "dual control left for later" in
  [ADR 0027](0027-accounts-sign-in-and-roles.md), and who sets the exception of
  [ADR 0016](0016-end-entity-key-floor-exception.md)

## Context

In phase 1 only requests for certificates need more than one person. A single
CA administrator can revoke a whole CA, which ends every certificate under it,
or let a profile accept end-entity keys below the cryptographic floor. The
roadmap asks for dual control on such actions.

## Decision

- **Two actions need two CA administrators**: revoking a CA, and turning on
  (or widening) a profile's exception to the floor.
- **One proposes, another approves.** The first CA administrator proposes the
  action, with its reason; nothing changes yet. A second, different CA
  administrator approves it, and only then is it carried out. Either of them,
  or another CA administrator, can refuse or withdraw it before.
- **The multi-approval of requests is reused**: the same rules (never twice,
  never by the one who proposed), the same pages and the same audit entries,
  each written before the action.
- Turning an exception off, or narrowing it, still needs a single CA
  administrator: it only makes AINECA stricter.

## Consequences

- An installation needs two active CA administrators to revoke a CA. The help
  says so, so that the second is named before an emergency.
- Per-CA rights and the key custodian role stay postponed, as ADR 0027 said.
