# ADR 0022: Software key store format

- Status: Accepted (decided by Max on 2026-12-19, end of phase 1 review)
- Date: 2026-12-14

## Context

ADR 0023 requires a passphrase of at least 16 characters on every software key
store outside a clearly labelled demo mode. The roadmap asks for Argon2id to derive the key
from the passphrase. The format must also fit the key store interface shared
with PKCS#11 (ADR 0006), keep keys below the floor out (ADR 0003), and let the
signer detect a key file that was altered on disk.

PKCS#8 `EncryptedPrivateKeyInfo` was considered and rejected: pyca/cryptography
encrypts it with PBKDF2 or scrypt, not Argon2id, and it authenticates nothing
outside the key itself (label, algorithm, store).

## Decision

One directory per store, private to the `aineca-signer` user (mode 0700, owned
by the signer; any other mode is refused):

- `keystore.json`: format and version, the store's name, the protection, the
  Argon2id parameters and salt, and a check value.
- `<key id>.key`: one JSON file per key (mode 0600). The key identifier is 16
  random bytes in hexadecimal, like a PKCS#11 `CKA_ID`.

**Protected store** (the only kind outside demo mode):

- A 256-bit key-encryption key is derived from the passphrase with Argon2id
  and a random 16-byte salt. Default parameters: t=4, m=256 MiB, p=4 (about
  0.35 s on the development machine). Parameters below RFC 9106's second
  recommended option (t=3, m=64 MiB) are refused, both when creating a store and
  when opening one.
- The check value is a fixed string sealed with AES-256-GCM under that key,
  with the rest of `keystore.json` as authenticated data. A wrong passphrase
  fails this check; changed parameters or salt fail it too.
- Each private key, as unencrypted PKCS#8 DER, is sealed with AES-256-GCM
  under that key with a random 96-bit nonce. The authenticated data is the key
  file's header: format, version, store name, key identifier, label, algorithm
  and public key. A changed label, algorithm, public key, or a ciphertext moved
  from another file, fails decryption.

**Passphrase**: at least 16 characters (counted in UTF-8; random binary
passphrases are counted in bytes), except in demo mode, both when creating
and when opening a store.

**Demo store**: created without a passphrase, only in demo mode. Its keys are
stored in clear and it opens only in demo mode. A protected store whose
`keystore.json` is edited to look unprotected is refused (its keys are sealed).

**Opening** derives the key once, then loads and checks every key: header
against ciphertext, actual key type against the declared algorithm and against
the floor, derived public key against the stored one. Any failure refuses the
whole store, naming the file. Unlocked keys stay in the signer's memory until
the store is closed.

**Destroying a key** unlinks its file and syncs the directory. The file is not
overwritten, which gives no guarantee on journalling file systems or SSDs; its
content is sealed anyway. Backups keep their sealed copy.

**Dependencies**: Argon2id, AES-GCM, ML-DSA and the floor checks all come from
pyca/cryptography (ADR 0001), added to the runtime dependencies here. No other
library is needed.

## Consequences

- The passphrase is read once when the signer starts; Argon2id's cost is paid
  once per start, not per signature.
- The floor is enforced three times: the interface cannot name a weaker
  algorithm, generation only makes floor keys, and loading refuses a planted
  weaker key.
- Python cannot reliably erase memory: the derived key and unlocked keys are
  dropped on close but may linger in the signer's memory until reused. The
  signer's separate user and, for stronger guarantees, an HSM address this.
- Changing the passphrase or the Argon2id parameters means re-sealing every
  key: `aineca-signer change-passphrase` does it (amendment below).
- `aineca.cryptofloor` holds the floor rules without any key store code, so
  profile validation (web side) can check end-entity keys without importing
  `aineca.keystore`.

## Amendment (2026-12-19)

`aineca-signer change-passphrase <store>` seals every key again under a new
passphrase, with a new salt and the current default Argon2id parameters. It
checks every key first. The old metadata is kept in `keystore.json.previous`
until every key file has been replaced whole; meanwhile the store does not open,
and running the command again with the same two passphrases finishes the
change; copies left by a write that stopped before its rename are removed. The store directory is locked (`flock`) while a store opens, a key is
written or destroyed, or the passphrase changes, and a store opened before a change refuses
to write a key. The step is audited as `keystore.passphrase`. The file format
does not change.
