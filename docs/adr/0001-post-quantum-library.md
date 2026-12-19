# ADR 0001: Post-quantum library (AD-1)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review)
- Date: 2026-12-13

## Context

AINECA must issue ML-DSA certificates from phase 1 and keep doing so in every
later phase. It needs a library that signs X.509 certificates, CSRs and CRLs
with ML-DSA as well as classical algorithms.

pyca/cryptography signs X.509 certificates, CSRs and CRLs with ML-DSA since
49.0.0 (June 2026) and verifies ML-DSA X.509 since 50.0.0; it needs OpenSSL 3.5
or later, or AWS-LC. The latest release is 51.0.1 (3 December 2026). SLH-DSA is
not available yet.

## Options

1. pyca/cryptography only.
2. liboqs through liboqs-python.
3. Both.

## Decision

pyca/cryptography only, pinned at 51.x or later. liboqs is added later only if
SLH-DSA is needed before pyca/cryptography ships it.

## Consequences

- One mainstream, well-audited cryptography library for classical and
  post-quantum work.
- liboqs is labelled research-grade and would add a C library outside Debian
  main; avoiding it keeps the dependency and audit surface small.
- SLH-DSA is out of reach until pyca/cryptography supports it.
- Debian 13's python3-cryptography is too old (ADR 0014).
- The dependency is added in phase 1 with the first code that uses it.

## Source

- [pyca/cryptography changelog](https://cryptography.io/en/latest/changelog)
- [Trail of Bits: Shipping post-quantum cryptography to Python](https://blog.trailofbits.com/2026/06/30/shipping-post-quantum-cryptography-to-python/)
