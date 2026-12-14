# ADR 0007: Software keystore passphrase (AD-7)

- Status: Superseded by [ADR 0023](0023-passphrase-for-every-software-key-store.md)
- Date: 2026-12-13

## Context

A passphrase-less CA key on disk means anyone who reads the file owns the PKI.
See also ADR 0018.

## Decision

CA keys need a passphrase or an HSM. Passphrase-less keys are allowed only for
the OCSP responder and other short-lived delegated keys, and in a clearly
labelled demo mode.

## Consequences

- The software key store (phase 1) encrypts CA keys under a passphrase read
  from a file or the environment, never from the configuration file in clear.
- Demo mode must be visibly labelled in the user interface.
