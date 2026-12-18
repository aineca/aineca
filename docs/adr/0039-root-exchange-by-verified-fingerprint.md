# ADR 0039: In phase 1, the offline root exchange is checked by fingerprint

- Status: Accepted (decided by Max on 2026-12-17; to apply as written, he
  confirmed on 2026-12-18)
- Date: 2026-12-17
- Amends: the roadmap's phase 1 item "signed batch exchange with the offline
  root"; completes [ADR 0025](0025-signer-and-ca-ceremonies.md)

## Context

The roadmap plans signed batches between the offline root and the online
instance. Phase 1 carries files instead: the request of a subordinate CA goes
to the root machine, and the signed certificate comes back. Nothing proves on
the way that a file is the one the other side produced, except a fingerprint
that people compare.

## Decision

- **For phase 1, the SHA-256 fingerprint is the check.** `aineca-signer
  create-request` prints the request's SHA-256, which the operators write in
  the ceremony record. At the root, `sign-subordinate` needs that value
  (`--request-sha256`) and refuses a request with another one. The
  certificate's SHA-256 is printed when it is signed. Importing a CA
  certificate signed by an offline root needs that value, typed in from the
  ceremony record, and refuses a file with another one.
- **The comparison is written down** in the ceremony record, by the
  operators and witnesses who read the values.
- **Signed batches are postponed** to a later phase. They will carry requests,
  certificates and CRLs between the two sides with a signature that the
  receiving side checks itself.

## Consequences

- The safety of the exchange rests on a value written down and carried
  apart from the files. The help for ceremonies says so, and shows where each
  value appears.
- The phase 1 exit criteria no longer include signed batches; the roadmap and
  the threat model are updated.
- The import form, where the fingerprint was optional, now asks for it when
  the CA's issuer is not held by this instance: when no signer of the
  instance has said it holds the key that signed the certificate. The same
  holds for a CA's renewed certificate, on the pages and through the API.
