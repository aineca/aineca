# ADR 0018: Passphrase or HSM mandatory for CA keys

- Status: Superseded by [ADR 0023](0023-passphrase-for-every-software-key-store.md)
- Date: 2026-12-13

## Context

An optional passphrase on CA keys is a footgun: a passphrase-less CA key on
disk means anyone who reads the file owns the PKI.

## Decision

A passphrase or an HSM is mandatory for CA keys. Passphrase-less keys are
allowed only for the OCSP responder and other short-lived delegated keys, and
in a clearly labelled demo mode. This is the same decision as ADR 0007, which
records it as an architecture decision.

## Consequences

- The software key store refuses to create or load an unprotected CA key
  outside demo mode.
