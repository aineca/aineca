# ADR 0019: GDPR deletion and issued certificates

- Status: Accepted (agreed by Max on 2026-12-13)
- Date: 2026-12-13

## Context

GDPR self-service deletion cannot delete issued certificates. A certificate
already in CRLs, Certificate Transparency logs, backups and the audit chain
cannot be erased.

## Decision

Self-service "delete" means: revoke the certificates, stop processing, and
pseudonymise personal data in the database after the retention period. Audit
entries are pseudonymised rather than removed. The privacy notice must say so.

## Consequences

- The data model (phase 1) separates personal data from certificate records so
  it can be pseudonymised without breaking the audit chain (ADR 0010).
- Retention jobs (phase 2) run on the job queue.
