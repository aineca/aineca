# ADR 0012: ASN.1 and protocols (AD-12)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review); protocols come in later phases
- Date: 2026-12-13

## Decision

- pyca/cryptography covers X.509, CRL and OCSP. CMP and some SCEP and EST
  structures need ASN.1 beyond it, so pyasn1 with pyasn1-alt-modules is used
  for those only.
- ACME, EST and SCEP servers are written in AINECA and tested against certbot,
  lego, acme.sh, libest-based clients and sscep (CMP is deferred, ADR 0021).

## Consequences

- pyasn1 and pyasn1-alt-modules join with the first protocol that needs them
  (phase 3 or 4). pyasn1 is already installed as a dependency of webauthn
  (ADR 0027); the first protocol declares it in its own right.
- Protocol endpoints live in the `protocols` blueprint and are enabled per
  deployment; SCEP is behind a feature flag and off by default.
