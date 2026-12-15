# ADR 0023: A passphrase for every software key store

- Status: Accepted (decided by Max on 2026-12-14)
- Date: 2026-12-14
- Supersedes: [ADR 0007](0007-software-keystore-passphrase.md) and
  [ADR 0018](0018-ca-key-passphrase-mandatory.md)

## Context

ADR 0007 and 0018 required a passphrase or an HSM for CA keys, but allowed
passphrase-less keys for the OCSP responder and other short-lived delegated
keys, so that those services could start without a person present. A key in
clear on disk is still readable by anyone who gets the file or a backup.

systemd can hand a service an encrypted credential: `LoadCredentialEncrypted=`
decrypts it at start, with the host's credential key or a TPM2, and exposes it
to that service only, under `$CREDENTIALS_DIRECTORY`.

## Decision

- Every software key store has a passphrase outside demo mode, including the
  stores holding OCSP responder and other delegated keys. There is no
  passphrase-less exception any more.
- A store that must start unattended (OCSP, CRL signing) gets its passphrase
  from systemd: the passphrase is encrypted with `systemd-creds encrypt` and the
  signer unit loads it with `LoadCredentialEncrypted=`. No key and no
  passphrase is stored in clear.
- A passphrase has at least 16 characters, except in demo mode.
- Demo mode stays the only way to have a store without a passphrase. It is a
  global setting, shown by a permanent banner on every page.
- Destroying a key (`KeyStore.destroy_key`) needs the operator to confirm by
  repeating the key's identifier, and a reason. The request is written to the
  audit log before anything is destroyed, and refused if it cannot be written;
  the outcome is written afterwards. Keys are never exported.

## Consequences

- The software key store refuses to create or open a store without a
  passphrase, or with one shorter than 16 characters, outside demo mode
  (ADR 0022).
- The `aineca-signer@` unit gains a `LoadCredentialEncrypted=` line, and the
  signer reads the passphrase from `$CREDENTIALS_DIRECTORY` (phase 1, step 3).
  The administrator guide explains `systemd-creds encrypt`.
- Bound to a TPM2 (`--with-key=tpm2`), the credential cannot be decrypted on
  another machine or from a backup. With the host key only, root on the host
  can still decrypt it: that host's root already controls the signer.
- An offline root's passphrase is still typed by a person at each ceremony.
