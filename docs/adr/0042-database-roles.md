# ADR 0042: Three database roles, and a signer that remembers its checkpoints

- Status: Accepted (decided by Max on 2026-12-17); amended on 2026-12-20
  (Max: protections in the database and in the signer)
- Date: 2026-12-17
- Completes: [ADR 0026](0026-audit-chain.md)

## Context

The web tier's PostgreSQL role owned the tables. A table's owner can turn its
triggers off, so that role could change or delete audit entries, recompute
the chain and delete the checkpoints. The signer then signed the rewritten
chain with the real audit key, and the verification answered "ok", with the
same key fingerprint. Only the copy in syslog on another machine showed it.

The signer's role could also move the head of the chain itself, and so stop
every later entry.

## Decision

- **Three roles.** `aineca-owner` owns the tables and runs the migrations;
  `aineca` is the web tier's, also used by `aineca-worker` and the `audit` and
  `user` commands; `aineca-signer` is the signer's. With PostgreSQL on the same
  machine each one is a system user and a role of the same name, signing in by
  peer authentication, without password. `aineca-manage db` runs as
  `aineca-owner`, every other command as `aineca`.
- **The web role owns nothing.** It reads and writes AINECA's tables, but on the
  audit chain it may only read and add entries: no change, no deletion, no
  checkpoint, no truncation, no schema change. The personal values the chain
  refers to (ADR 0019) it may only read and add. `db upgrade` gives it these
  rights again each time, as it does for the signer.
- **The head of the chain moves only with its entries.** A function of the
  owner locks the head; a trigger of the owner moves it when an entry that
  follows it is added, and refuses one that does not. Neither the web tier nor
  the signer may write the head.
- **The package hands over older installations.** When PostgreSQL is local and
  the web role still owns the tables or the database, the package gives them to
  `aineca-owner`, then the web role its rights. `aineca-manage db handover`
  prints the same SQL, for a database on another machine. `db upgrade` and the
  `grant-*` commands refuse to run as a role that does not own the tables, or
  while the web role still owns the tables, the database or the schema, or may
  create in it. Until the migration that adds the head's function has run, the
  roles keep the right on the head that the code before it needs.
- **Each login is read only where it is used.** The owner's and the signer's
  addresses, when they carry a password, are in files that only `aineca-manage
  db` and the signer read, when they use them: the web tier never holds them.
- **Shared roles are said, not refused.** One role for everything still works,
  for development and for databases whose administrator decides so, but `db
  upgrade` and the signer say it each time they start.
- **The signer remembers its last checkpoint outside the database.** It writes
  the checkpoint's entry number and the SHA-256 of its statement in its own
  state directory (`/var/lib/aineca-signer-state/<store>` since 2026-12-18,
  `/var/lib/aineca-signer` before). It refuses to sign while the
  latest checkpoint in the database is not that one, or the next one it signed
  itself if it stopped before writing it down. It starts from the hash named in
  that checkpoint's signed statement, not from a column beside it. The refusal
  is recorded.
- **Each checkpoint is also an entry.** The signer adds an `audit.checkpoint`
  entry with the checkpoint's number, hash and statement hash, so that its
  copy reaches syslog. The note of the latest checkpoint alone is no reason to
  sign again, nor counts as an entry waiting for a checkpoint.
- ADR 0026 gave the signer the right to update the head's two columns: it no
  longer has it.
- **What the signers sign is theirs to add** (2026-12-20). The web role adds no
  certificate, no OCSP key certificate and no OCSP response, and changes no CRL;
  of an OCSP response it may only bring the next update closer, so that it is
  signed again. It still adds the CRLs made in a ceremony, which it checks.
- **Revocations are kept by the database** (2026-12-20). Triggers of the owner
  keep a revoked CA revoked and never let it be deleted, give no new CA the key
  of another (the CAs that older releases imported twice keep their rows), and
  keep each CA's CRL with the highest number. No CRL is ever changed.

## Consequences

- Whoever controls the web tier can still add false entries, but no longer
  change or delete one, nor the checkpoints: the signed checkpoints and the
  syslog copy keep what was there.
- Whoever owns the database (a PostgreSQL superuser, root) can still rewrite
  everything, but the signer refuses to sign past its last checkpoint, and the
  syslog copy elsewhere keeps the checkpoints' hashes.
- Whoever controls the web tier can also add an entry whose hash is wrong:
  the trigger checks its place in the chain, not its hash, which only Python
  computes. The signer then refuses every later checkpoint, and says which
  entry. This stops the signing, and shows the intrusion, without hiding
  anything. Signing past such an entry, once an administrator has recorded it,
  is left to a later decision.
- A new system user, `aineca-owner`, and new settings, `owner_database_url` and
  the files of both logins.
- Whoever controls the web tier can no longer take back a revocation that the
  signers published: see ADR 0033 for what the signers themselves keep.
- A signer whose state directory is lost starts again from what the database
  holds: keep `/var/lib/aineca-signer-state` and `/var/lib/aineca-signer` in
  the backups. After restoring a
  database older than the last checkpoint, the signer refuses until an
  administrator, having verified the chain, deletes its note.
