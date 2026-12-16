# ADR 0032: CA certificate profiles and renewal of a CA's certificate

- Status: Proposed (Max asked on 2026-12-15 for web-made profiles for roots and
  intermediates, and for CAs that can be updated but never removed)
- Date: 2026-12-15
- Amends: the path length of subordinate CAs in
  [ADR 0025](0025-signer-and-ca-ceremonies.md)

## Context

Ceremonies wrote fixed extensions into CA certificates: every subordinate CA had a
path length of 0, so no intermediate CA was possible, and no certificate said
where to find a CRL. An offline root machine has no database to read a profile
from. Importing a certificate under an existing name was refused, so a renewed CA
could not take the place of the former one.

## Decision

- **CA profiles are separate from certificate profiles**: their own pages, API
  and tables. They have other fields, no officers and no issuing CA, and nobody
  can request a certificate under one. Versions work the same way, and the
  database refuses to change them.
- **A profile travels as a file.** The same version always gives the same JSON
  file. The ceremony commands take `--profile` and `--profile-sha256`, and refuse a
  file with another fingerprint. They check its content again with the rules of the
  web pages, and refuse a field they do not know rather than ignore it.
- **The file can also be fetched by a command** (added on 2026-12-16, at Max's
  request). A CA administrator makes a command with a token that works once, within
  15 minutes, for one version, without signing in. Valkey keeps the token's hash
  only, and both steps are audited. The token travels in a header, out of proxy logs.
  It protects access, not the content: the ceremony still checks the fingerprint.
  The page advises against it on the machine of a root in use, which stays offline.
- **What a profile sets**: key types on the crypto floor, without exception; the
  rules of the subject; the path length; the longest and usual validity, within
  30 years for a root and 15 for a subordinate CA; and, for a subordinate CA, the
  addresses of its issuer's CRL and certificate.
- **The path length of a subordinate CA is free within its issuer's.** The signer
  refuses one that its issuer does not allow. Without a profile it stays 0.
- **Profiles are optional**, so that existing ceremonies keep working.
- **A renewed certificate replaces the former one** only with the same public key,
  subject and key identifier, the same place (root or subordinate) and a start no
  earlier. Everything already issued then still chains to it. The audit entry keeps
  the former certificate. A new key makes a new CA.

## Consequences

- Addresses use plain HTTP, as RFC 5280 clients expect: what they point to is
  signed.
- A file already downloaded outlives the disabling of its profile. The audit log
  shows which profile each ceremony used.
- Name constraints, policies and purposes of CA certificates wait for the advanced
  editor of phase 2. An older signer will refuse a file that uses them.
