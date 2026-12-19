# ADR 0025: Signer service and CA key ceremonies

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review); path length of subordinate CAs amended by
  [ADR 0032](0032-ca-profiles-and-renewal.md); the check of the exchange with the
  offline root in [ADR 0039](0039-root-exchange-by-verified-fingerprint.md); the
  key event log and the ceremonies' audit trail replaced by
  [ADR 0026](0026-audit-chain.md)
- Date: 2026-12-14

## Context

Phase 1 step 3 makes the signer real and creates the first CAs: an offline
root and an issuing CA for each hierarchy of ADR 0002 (P-384 and ML-DSA-87).
pyca/cryptography builds X.509 structures only with a private key in memory,
but a key store never hands one out (ADR 0006), and a PKCS#11 key cannot leave
its token.

## Decision

- **Key store configuration**: `[keystores.<name>]` tables in the
  configuration file, read only by the signer: `backend` (`software` or
  `pkcs11`), the directory or the module and token label, and an optional
  `secret_file` for tests and demos. The setting cannot come from the
  environment.
- **Secret at start-up**: `aineca-signer serve <name>` reads the passphrase or
  PIN from its systemd credential `keystore-secret`
  (`LoadCredentialEncrypted=` from `/etc/aineca/credentials/<name>.cred`, as
  ADR 0023 decided). It refuses to start when the secret is missing, wrong, or
  when the store fails its checks. Only a demo store, in demo mode, starts
  without one.
- **Ceremonies** are `aineca-signer` subcommands: `init-store`,
  `generate-key`, `list-keys`, `destroy-key`, `create-root`,
  `create-request` and `sign-subordinate`. They run as the signer user, on
  the signer host or on an offline root machine, and need no database, Valkey
  or web secret key.
- **Signing X.509 with a key store**: the structure is laid out with a
  throwaway key of the same algorithm, the key store signs the to-be-signed
  bytes, and the signature (and, for a request, the public key) is put in
  place. Every result is parsed and verified before it is written, so a wrong
  assembly cannot leave the signer. asn1crypto, already present for
  python-pkcs11, re-encodes certificates; requests are assembled in DER,
  because asn1crypto does not know ML-DSA keys.
- **Hierarchies never mix**: a classical CA certifies only EC and RSA keys,
  an ML-DSA CA only ML-DSA keys. Root certificates are valid for at most
  30 years, subordinate CAs for at most 15 and never beyond their issuer.
  Subordinate CAs get a path length of 0. Certificates are signed with ECDSA
  with SHA-384 (SHA-512 for P-521), RSA PKCS#1 v1.5 with SHA-384, or pure
  ML-DSA.
- **Carrying a request to the offline root**: `create-request` prints the
  request's SHA-256, and `sign-subordinate` refuses a request unless it is
  given that fingerprint. A request swapped on the way is therefore refused.
  The signed request bundles of the threat model remain planned.
- **Key event log**: each ceremony step and each key event is appended and
  synced to `/var/lib/aineca-signer/key-events.jsonl` (JSON Lines, 0600). The
  audit chain of ADR 0010 imports this log when it arrives.
- **Demo mode**: one global setting, `demo_mode`, replaces `demo_jobs`. It
  shows a banner on every page, enables the demo job page, and allows
  software key stores without a passphrase (ADR 0023).

## Consequences

- The web tier stays free of key code: `aineca.signer` and `aineca.keystore`
  remain outside every web import (unit test).
- CA certificates are PEM files for now. The CA model (database records,
  the CA pages, profiles) builds on them later in phase 1.
- The signer's job allow-list is still empty: issuing end-entity
  certificates adds the first signer job.
- Both hierarchies validate with pyca/cryptography's RFC 5280 path validation
  in the tests. OpenSSL 3.5 (Debian 13) also validates the ML-DSA chain;
  OpenSSL 3.0 cannot.
