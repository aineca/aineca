# ADR 0006: Signer and PKCS#11 (AD-6)

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review);
  [ADR 0024](0024-pkcs11-key-store.md) keeps ML-DSA keys in the software store
  until a token offers ML-DSA
- Date: 2026-12-13

## Context

Private keys must never live in web workers. Keys live either in a software
key store or in a PKCS#11 token, and some tokens are slow.

## Decision

- **Library**: python-pkcs11, which supports PKCS#11 up to 3.2 and has ML-DSA
  tested on SoftHSMv2.
- **Design**: one signer worker per key store (token slot) keeps a long-lived
  logged-in session and serialises operations, so a slow HSM queues jobs
  instead of blocking web workers. The software key store implements the same
  interface.
- **Test HSM**: SoftHSMv2 in CI on every push from phase 1, also the MVP demo.
  From phase 4, a USB HSM (Pico HSM by default) in a nightly hardware job,
  swapped for the Nitrokey HSM 2 before each release.

## Consequences

- Phase 0 ships the `KeyStore` interface (`aineca.keystore`), shaped by
  PKCS#11, and the `aineca-signer` entry point. The signer consumes only its
  own queue (`signer:<store>`) and runs only functions on an allow-list, so
  write access to Valkey cannot make it run arbitrary code.
- The signer runs as a separate system user (`aineca-signer`) with its own
  0700 state directory, so the web tier cannot read software key files.
- A unit test checks that creating and using the web application never imports
  `aineca.keystore` or `aineca.signer`.
- python-pkcs11 is added in phase 1 with the PKCS#11 backend.
