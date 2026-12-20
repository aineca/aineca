# ADR 0033: Publishing revocations with CRLs and OCSP

- Status: Accepted (decided by Max on 2026-12-16); amended on 2026-12-20
- Date: 2026-12-15

## Context

Revocations were recorded but no program could see them. Phase 1 asks for CRLs and
an OCSP responder whose key store is opened through systemd-creds
([ADR 0023](0023-passphrase-for-every-software-key-store.md)). Keys never reach the
web workers, yet those are what clients talk to. Root key stores are offline. The
threat model announced nonce support for OCSP.

## Decision

- **Everything is signed ahead of time by signers, and the web application only
  serves files.** Answering a client needs no key and no job. A flood of requests
  costs database reads, never signatures.
- **The signer that holds a CA's key makes its CRL**: full, numbered, valid for 7
  days, made anew every day and whenever what it lists changes. Each signer looks
  every ten minutes for what is due among its keys; a revocation also queues a
  job. No timer unit is needed, and no job names anything but a CA.
- **An offline CA has its CRL made in a ceremony** (`aineca-signer create-crl`), from
  the last one, and imported. The import checks the issuer, the signature, the dates
  and the number, and refuses a CRL that forgets a known revocation. The
  subordinate CAs it lists are marked as revoked. When a signer serves the issuer's
  key, a CA administrator revokes a subordinate CA in the web pages.
- **A revoked CA issues nothing**, nor do the CAs below it: both the approval and the
  signer check it.
- **OCSP keys live in a key store of their own**, with its own signer. A CA's signer
  certifies, for 30 days and again after 15, the key it finds itself in that store,
  named by its configuration. It never takes a key from the database, so writing to
  the database is not enough to get a forged responder certified. Each hierarchy has
  its own OCSP key.
- **OCSP responses are signed in advance** for every valid certificate, for 24 hours,
  and again after 12, with SHA-1 and with SHA-256 as the hash naming the CA. SHA-1
  only identifies the CA there: the signatures follow the crypto floor. Unknown
  certificates get `unauthorized`, and a certificate just revoked `tryLater` until
  its new response is signed, never `good`.
- **A signer never takes a revocation back** (2026-12-20). It reads what a CRL
  lists from the CRL itself, once it has checked the CA's signature, never from
  the columns beside it. It writes down the last CRL it signed for each CA name
  and key in its state directory, and lists again whatever that CRL listed,
  with a higher number, even when the database has lost or replaced it; the
  audit entry of the new CRL names what it listed again. A file there that the
  CA did not sign stops its CRLs, and the failure is recorded. What any CA of
  the same key revoked (older releases could import a key twice), each of them
  lists, and no OCSP response says `good` for a serial number revoked under one
  of them, or listed by the CA's last CRL.
- **No nonce.** RFC 6960 and RFC 9654 let a responder leave it out, and a response
  signed in advance cannot hold one. The short validity bounds a replay to a day.
- **OCSP answers for end-entity certificates only.** CAs are few: their issuer's CRL
  covers them.
- **Addresses** are under `/pki/`, in plain HTTP, from the `validation_url` setting
  and never from a request. The signer writes them in each certificate, with OCSP only
  once the CA has certified an OCSP key.
- **OCSP requests are not logged**, neither by the application nor by the access log.
- **Subscribers ask for a revocation**, and one officer of the profile decides, even
  under a profile that needs several approvals: revoking protects, and must be quick.

## Consequences

- The signers of the CAs must run on the machine of the OCSP key store, to read its
  public keys. Splitting them over several machines (phase 5) needs another way to
  trust the OCSP key, such as a ceremony.
- An OCSP signer that stops is noticed after 12 hours at the latest by clients, and a
  CA's signer that stops after 6 days.
- Each certificate needs two signatures every 12 hours. A slow HSM limits how many
  certificates OCSP can cover; the CRL has no such limit.
- Renewing the OCSP key is automatic; replacing it needs a new key and a restart of
  its signer.
- Whoever can write to the database can no longer hide a revocation once a signer
  has published it (ADR 0042). Whoever owns the database can still hide one that
  no CRL listed yet, as ADR 0026 says of other records: the audit chain shows it.
- Keep each signer's state directory in the backups: lost, the signer goes on
  from what the database holds.
- Delta and partitioned CRLs are not needed at this size, for now.
