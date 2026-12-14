# ADR 0003: Cryptographic floor scope (AD-3)

- Status: Accepted (decided by Max on 2026-12-13)
- Date: 2026-12-13

## Context

AINECA enforces a cryptographic floor: EC P-384 or larger, RSA 3072 or larger
(ADR 0017), and ML-DSA. The question is which keys it applies to and whether it
can be overridden.

## Decision

- A hard floor with no override for every key AINECA holds: CA keys, OCSP
  responder keys and audit keys.
- End-entity keys follow the same floor by default. A CA admin can allow legacy
  key types per profile; such a profile is shown in red and the change is
  written to the audit log (ADR 0016).

## Consequences

- The key store interface (`aineca.keystore.KeyAlgorithm`) cannot express an
  algorithm below the floor, so no code path can generate or hold one.
- Profile validation (phase 1) checks end-entity keys against the floor unless
  the profile carries an audited exception.
- Clients that only produce weak keys need a profile exception, which is
  deliberate and visible.
