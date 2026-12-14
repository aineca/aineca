# ADR 0002: PQC hierarchy strategy (AD-2)

- Status: Accepted (decided by Max on 2026-12-13)
- Date: 2026-12-13

## Context

AINECA must offer post-quantum certificates while relying parties still mostly
validate classical chains only.

## Options

1. Two parallel hierarchies: classical (EC P-384) and ML-DSA-87.
2. Composite ML-DSA plus ECDSA certificates.
3. ML-DSA only.

## Decision

Option 1: parallel classical and ML-DSA hierarchies, with certificate profiles
choosing which hierarchy issues.

## Consequences

- Browsers and most TLS clients do not validate ML-DSA chains yet, so ML-DSA
  only would break most relying parties today.
- Composite signatures are still settling at the IETF and few verifiers accept
  them.
- Parallel hierarchies work everywhere now and let each relying party move when
  it is ready, at the cost of operating two hierarchies (two roots, two sets of
  CRLs and OCSP responders).
- Profiles carry the hierarchy choice, so the profile model (phase 1) must
  reference an issuing CA per hierarchy.
