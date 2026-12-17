# ADR 0016: End-entity keys below the floor

- Status: Accepted (decided by Max on 2026-12-13); who opens the exception amended
  by [ADR 0040](0040-dual-control-for-ca-revocation-and-floor-exceptions.md)
- Date: 2026-12-13

## Context

The crypto floor as first stated would reject most real clients for
end-entity keys: certbot generates P-256 keys by default, most SCEP and MDM
devices send RSA-2048, and many smartcards and tokens cannot hold large RSA
keys.

## Decision

A hard floor with no override for every key AINECA holds. End-entity keys follow
the same floor by default, with a per-profile legacy exception that only a CA
admin can set, shown in red and written to the audit log.

## Consequences

- Profiles (phase 1) carry an optional, audited legacy key exception.
- The exception never applies to CA, OCSP or audit keys (ADR 0003).
