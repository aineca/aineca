# ADR 0012: ASN.1 and protocols (AD-12)

- Status: Proposed
- Date: 2026-12-13

## Decision

- pyca/cryptography covers X.509, CRL and OCSP. CMP and some SCEP and EST
  structures need ASN.1 beyond it, so pyasn1 with pyasn1-alt-modules is used
  for those only.
- ACME, EST and SCEP servers are written in AINECA and tested against certbot,
  lego, acme.sh, libest-based clients and sscep (CMP is deferred, ADR 0021).

## Consequences

- pyasn1 and pyasn1-alt-modules join with the first protocol that needs them
  (phase 3 or 4).
- Protocol endpoints live in the `protocols` blueprint and are enabled per
  deployment; SCEP is behind a feature flag and off by default.
