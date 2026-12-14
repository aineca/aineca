# ADR 0024: PKCS#11 key store

- Status: Accepted (ML-DSA placement decided by Max on 2026-12-14); the rest
  Proposed
- Date: 2026-12-14

## Context

ADR 0006 puts keys either in the software key store or in a PKCS#11 token,
behind one interface, with SoftHSMv2 in CI on every push from phase 1. The
backend must work on SoftHSMv2 now and on slow USB HSMs (Pico HSM, Nitrokey
HSM 2) from phase 4, none of which has ML-DSA.

## Decision

- **Library**: python-pkcs11 0.10 (MIT), whose only dependency is asn1crypto
  (MIT, pure Python). Both are pinned by hash like every other dependency.
- **A store is one token**, found by its label in a PKCS#11 module. Opening
  logs in as the user with the PIN and keeps one read-write session until the
  store is closed. PKCS#11 shares the login state between all sessions of a
  process, so one process opens a given token once: a second open in the same
  process is refused with a clear error. This matches one signer per store.
- **Keys** are generated on the token with `CKA_TOKEN`, `CKA_PRIVATE`,
  `CKA_SENSITIVE`, not `CKA_EXTRACTABLE`, signing only (no decrypt, unwrap or
  derive), and a random 16-byte `CKA_ID`.
- **Signing** hashes the message in the signer and asks the token for the raw
  mechanism: `CKM_ECDSA` (the signer DER-encodes r and s), `CKM_RSA_PKCS` with
  a SHA-384 `DigestInfo`, `CKM_RSA_PKCS_PSS` with SHA-384, MGF1-SHA-384 and a
  48-byte salt. Every token has the raw mechanisms, while hash-and-sign ones
  vary: SoftHSMv2 2.6 has no `CKM_ECDSA_SHA384`. The message is not secret, so
  hashing outside the token loses nothing.
- **Opening checks every private key on the token**, as the software key store
  does: an extractable or non-sensitive key, a key without `CKA_ID` or without
  its public half, a duplicate identifier, or a key below the floor refuses the
  whole store. A conforming key made by another tool is accepted.
- **ML-DSA**: decided by Max on 2026-12-14, ML-DSA keys stay in the
  passphrase-protected software key store until a PKCS#11 token with ML-DSA is
  available, as the roadmap already planned for USB HSMs. The PKCS#11 backend
  generates EC and RSA keys only, and `supported_algorithms()` says so, from
  the token's mechanisms.
- **Destroying a key** destroys every object with its `CKA_ID`, through the
  interface's confirmed and audited `destroy_key` (ADR 0023).

## Consequences

- The tests shared by both backends (`tests/keystore_contract.py`) run on
  SoftHSMv2 in CI on every push, in the unit tests job; ML-DSA cases are skipped
  there because the token does not support them, which the tests state.
- A missing SoftHSMv2 fails CI (`TEST_REQUIRE_SERVICES=1`) instead of skipping.
- The parallel ML-DSA-87 hierarchy (ADR 0002) uses the software key store for
  its CA keys; the classical P-384 hierarchy can use either.
- Adding ML-DSA to this backend later means mapping `CKM_ML_DSA` and its
  parameter sets, which python-pkcs11 already exposes.
